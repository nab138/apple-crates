use super::*;
use crate::{DeviceFamily, Metadata};
use apple_codesign_quick::Bundle;
use macho::{CPU_SUBTYPE_ARM64E, CPU_TYPE_ARM64, DependencyKind, LoadCommandEdits, MachO};
use plist::{Dictionary, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn write_u32(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

const MH_EXECUTE: u32 = 2;
const MH_DYLIB: u32 = 6;
const ARM64: i32 = 0;

fn test_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("The clock should be after 1970.")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("ipa-{name}-{nanos}"));
    fs::create_dir_all(&path).unwrap();
    path
}

/// An arm64 Mach-O with a __TEXT section 4096 bytes in, linking `dependencies`.
fn macho(file_type: u32, cpu_subtype: i32, dependencies: &[&str]) -> Vec<u8> {
    let content_offset = 4096;
    let mut data = vec![0; content_offset + 16];
    for (offset, value) in [
        (0, 0xfeed_facf),
        (4, CPU_TYPE_ARM64 as u32),
        (8, cpu_subtype as u32),
        (12, file_type),
        (16, 1),
        (20, 72 + 80),
        (32, 0x19),
        (36, 72 + 80),
        (32 + 64, 1),
        (32 + 72 + 48, content_offset as u32),
    ] {
        write_u32(&mut data, offset, value);
    }
    data[40..46].copy_from_slice(b"__TEXT");
    let length = data.len() as u64;
    write_u64(&mut data, 32 + 48, length);
    write_u64(&mut data, 32 + 72 + 40, 16);
    let mut macho = MachO::parse(&data).unwrap();
    macho
        .edit_load_commands(&LoadCommandEdits {
            dependencies: dependencies
                .iter()
                .map(|path| Dependency {
                    kind: DependencyKind::Load,
                    path: path.to_string(),
                })
                .collect(),
            ..LoadCommandEdits::default()
        })
        .unwrap();
    macho.into_bytes().unwrap()
}

enum Entry<'e> {
    File(&'e str, Vec<u8>),
    Link(&'e str, &'e str),
}

fn tar(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for entry in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        match entry {
            Entry::File(path, bytes) => {
                header.set_size(bytes.len() as u64);
                header.set_entry_type(tar::EntryType::Regular);
                builder
                    .append_data(&mut header, path, bytes.as_slice())
                    .unwrap();
            }
            Entry::Link(path, target) => {
                header.set_size(0);
                header.set_entry_type(tar::EntryType::Symlink);
                builder.append_link(&mut header, path, target).unwrap();
            }
        }
    }
    builder.into_inner().unwrap()
}

fn compress(suffix: &str, tar: Vec<u8>) -> Vec<u8> {
    match suffix {
        "gz" => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(&tar).unwrap();
            encoder.finish().unwrap()
        }
        "xz" => {
            let mut output = Vec::new();
            lzma_rs::xz_compress(&mut tar.as_slice(), &mut output).unwrap();
            output
        }
        "zst" => ruzstd::encoding::compress_to_vec(
            tar.as_slice(),
            ruzstd::encoding::CompressionLevel::Fastest,
        ),
        _ => tar,
    }
}

fn deb(dir: &Path, name: &str, suffix: &str, control: &str, data: &[Entry<'_>]) -> PathBuf {
    let path = dir.join(format!("{name}.deb"));
    let mut builder = ar::Builder::new(fs::File::create(&path).unwrap());
    let members = [
        (String::from("debian-binary"), b"2.0\n".to_vec()),
        (
            String::from("control.tar.gz"),
            compress(
                "gz",
                tar(&[Entry::File("./control", control.as_bytes().to_vec())]),
            ),
        ),
        (format!("data.tar.{suffix}"), compress(suffix, tar(data))),
    ];
    for (member, bytes) in members {
        let header = ar::Header::new(member.into_bytes(), bytes.len() as u64);
        builder.append(&header, bytes.as_slice()).unwrap();
    }
    path
}

fn filter(bundle: &str) -> Vec<u8> {
    let filter = Dictionary::from_iter([(
        "Filter",
        Value::Dictionary(Dictionary::from_iter([(
            "Bundles",
            Value::Array(vec![Value::from(bundle)]),
        )])),
    )]);
    let mut bytes = Vec::new();
    plist::to_writer_xml(&mut bytes, &filter).unwrap();
    bytes
}

fn app(frameworks: &[&str]) -> App {
    App {
        info: Dictionary::new(),
        path: "/tmp/Example.ipa".into(),
        size: 0,
        metadata: Metadata {
            name: "Example".to_string(),
            bundle_id: "com.example.app".to_string(),
            version: "1.0".to_string(),
            build: "1".to_string(),
            executable: "Example".to_string(),
            minimum_os: "15.0".to_string(),
            device_families: vec![DeviceFamily::IPhone],
        },
        frameworks: frameworks.iter().map(|name| name.to_string()).collect(),
        included_tweaks: Vec::new(),
        nested_bundles: Vec::new(),
        icon: None,
        entitlements: None,
    }
}

/// A rootless tweak linking Substrate, UIKit, a helper of its own and something nobody has.
fn rootless_tweak(dir: &Path, bundle: &str) -> Tweak {
    let dylib = macho(
        MH_DYLIB,
        ARM64,
        &[
            "@rpath/CydiaSubstrate.framework/CydiaSubstrate",
            "/System/Library/Frameworks/UIKit.framework/UIKit",
            "/var/jb/usr/lib/libhelper.dylib",
            "/var/jb/usr/lib/libmissing.dylib",
        ],
    );
    let path = deb(
        dir,
        "tweak",
        "xz",
        "Package: com.example.tweak\nName: Example Tweak\nVersion: 1.2\nDepends: mobilesubstrate\n",
        &[
            Entry::File(
                "./var/jb/Library/MobileSubstrate/DynamicLibraries/Tweak.dylib",
                dylib,
            ),
            Entry::File(
                "./var/jb/Library/MobileSubstrate/DynamicLibraries/Tweak.plist",
                filter(bundle),
            ),
            Entry::File(
                "./var/jb/usr/lib/libhelper.dylib",
                macho(MH_DYLIB, ARM64, &[]),
            ),
            Entry::File(
                "./var/jb/Library/PreferenceBundles/Tweak.bundle/Info.plist",
                b"settings".to_vec(),
            ),
            Entry::File("./var/jb/usr/share/doc/tweak/README", b"readme".to_vec()),
        ],
    );
    read(&path).unwrap()
}

fn ellekit(dir: &Path) -> Tweak {
    let path = deb(
        dir,
        "ellekit",
        "zst",
        "Package: ellekit\nName: ElleKit\n",
        &[
            Entry::File(
                "./var/jb/usr/lib/libellekit.dylib",
                macho(MH_DYLIB, ARM64, &[]),
            ),
            Entry::Link(
                "./var/jb/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
                "../../../usr/lib/libellekit.dylib",
            ),
            Entry::Link("./var/jb/usr/lib/libsubstrate.dylib", "libellekit.dylib"),
        ],
    );
    read(&path).unwrap()
}

fn destinations(tweak: &Tweak) -> Vec<(String, bool)> {
    tweak
        .files
        .iter()
        .map(|file| (file.destination.display().to_string(), file.injected))
        .collect()
}

#[test]
fn packages_are_read_with_their_rootless_layout_and_notes() {
    let dir = test_dir("package");
    let tweak = rootless_tweak(&dir, "com.example.app");
    assert_eq!(tweak.kind, TweakKind::Package);
    assert_eq!(tweak.name, "Example Tweak");
    assert_eq!(tweak.version.as_deref(), Some("1.2"));
    assert_eq!(
        destinations(&tweak),
        [
            (String::from("Tweak.dylib"), true),
            (String::from("libhelper.dylib"), false),
        ]
    );
    assert_eq!(
        tweak.left_out,
        [
            "Its page in the Settings app, which needs a jailbreak",
            "usr/share/doc/tweak/README",
        ]
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn links_in_a_package_become_copies() {
    let dir = test_dir("links");
    let ellekit = ellekit(&dir);
    let library = macho(MH_DYLIB, ARM64, &[]);
    let files: BTreeMap<String, &Vec<u8>> = ellekit
        .files
        .iter()
        .map(|file| (file.destination.display().to_string(), &file.contents))
        .collect();
    assert_eq!(files["CydiaSubstrate.framework/CydiaSubstrate"], &library);
    assert_eq!(files["libsubstrate.dylib"], &library);
    assert_eq!(files["libellekit.dylib"], &library);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn dependencies_resolve_across_tweaks() {
    let dir = test_dir("resolve");
    let tweak = rootless_tweak(&dir, "com.example.app");

    let alone = resolve(&app(&[]), std::slice::from_ref(&tweak));
    let messages: Vec<&str> = alone.problems[0]
        .iter()
        .filter(|problem| problem.level == Level::Warning)
        .map(|problem| problem.message.as_str())
        .collect();
    assert_eq!(messages.len(), 2, "{messages:?}");
    assert!(messages[0].contains("Substrate API") || messages[1].contains("Substrate API"));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("libmissing.dylib"))
    );
    assert!(alone.blocking().is_none());

    let together = resolve(&app(&[]), &[tweak.clone(), ellekit(&dir)]);
    assert!(
        together.problems[0]
            .iter()
            .all(|problem| !problem.message.contains("Substrate API"))
    );
    assert_eq!(
        together.rewrites["@rpath/CydiaSubstrate.framework/CydiaSubstrate"],
        "@rpath/CydiaSubstrate.framework/CydiaSubstrate"
    );
    assert_eq!(
        together.rewrites["/var/jb/usr/lib/libhelper.dylib"],
        "@rpath/libhelper.dylib"
    );
    assert!(
        together.problems[1]
            .iter()
            .any(|problem| problem.message.starts_with("Nothing in it is loaded"))
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn one_copy_of_the_substrate_api_is_used() {
    let dir = test_dir("substrate");
    let tweak = rootless_tweak(&dir, "com.example.app");

    // The app's own copy wins, and ElleKit's are left out instead of clashing with it.
    let app_copy = resolve(
        &app(&["CydiaSubstrate.framework"]),
        &[tweak.clone(), ellekit(&dir)],
    );
    assert!(app_copy.blocking().is_none());
    assert!(
        app_copy.problems[0]
            .iter()
            .all(|problem| !problem.message.contains("Substrate API"))
    );
    assert!(
        app_copy.problems[1]
            .iter()
            .any(|problem| problem.message.contains("the app's own is used"))
    );
    assert_eq!(app_copy.skipped.len(), 3);

    // Without one in the app, the first tweak's copy is kept.
    let second = dir.join("libsubstrate.dylib");
    fs::write(&second, macho(MH_DYLIB, ARM64, &[])).unwrap();
    let two = resolve(&app(&[]), &[tweak, ellekit(&dir), read(&second).unwrap()]);
    assert!(two.blocking().is_none());
    assert!(
        two.problems[2]
            .iter()
            .any(|problem| problem.message.contains("ElleKit's is used"))
    );
    assert_eq!(
        two.rewrites["@rpath/CydiaSubstrate.framework/CydiaSubstrate"],
        SUBSTRATE_INSTALL_NAME
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unloadable_and_clashing_tweaks_block_signing() {
    let dir = test_dir("blocking");
    let arm64e = dir.join("Arm64e.dylib");
    fs::write(&arm64e, macho(MH_DYLIB, CPU_SUBTYPE_ARM64E, &[])).unwrap();
    let injection = resolve(&app(&[]), &[read(&arm64e).unwrap()]);
    assert!(injection.blocking().unwrap().message.contains("arm64e"));

    let kit = dir.join("Kit.dylib");
    fs::write(&kit, macho(MH_DYLIB, ARM64, &[])).unwrap();
    let injection = resolve(&app(&["Kit.dylib"]), &[read(&kit).unwrap()]);
    assert_eq!(
        injection.blocking().unwrap().message,
        "The app already has Frameworks/Kit.dylib"
    );
    let twice = resolve(&app(&[]), &[read(&kit).unwrap(), read(&kit).unwrap()]);
    assert!(twice.blocking().unwrap().message.contains("both put"));

    fs::write(dir.join("notes.txt"), b"text").unwrap();
    assert!(matches!(read(&dir.join("notes.txt")), Err(Error::Kind(_))));
    fs::write(dir.join("Broken.dylib"), b"text").unwrap();
    assert!(matches!(
        read(&dir.join("Broken.dylib")),
        Err(Error::NotMachO { .. })
    ));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn filters_for_other_apps_are_warned_about() {
    let dir = test_dir("filters");
    let injection = resolve(&app(&[]), &[rootless_tweak(&dir, "com.other.app")]);
    assert!(
        injection.problems[0]
            .iter()
            .any(|problem| problem.message.contains("com.other.app, not this app"))
    );
    let universal = resolve(&app(&[]), &[rootless_tweak(&dir, "com.apple.UIKit")]);
    assert!(
        universal.problems[0]
            .iter()
            .all(|problem| !problem.message.contains("filter"))
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn injection_writes_the_tweaks_and_loads_them() {
    let dir = test_dir("inject");
    let tweak = rootless_tweak(&dir, "com.example.app");
    let ellekit = ellekit(&dir);
    let bundle_path = dir.join("Example.app");
    fs::create_dir_all(&bundle_path).unwrap();
    let info = Dictionary::from_iter([
        ("CFBundleIdentifier", "com.example.app"),
        ("CFBundleExecutable", "Example"),
    ]);
    plist::to_file_xml(bundle_path.join("Info.plist"), &info).unwrap();
    fs::write(
        bundle_path.join("Example"),
        macho(MH_EXECUTE, ARM64, &["/usr/lib/libSystem.B.dylib"]),
    )
    .unwrap();

    let tweaks = [tweak, ellekit];
    let injection = resolve(&app(&[]), &tweaks);
    let mut bundle = Bundle::open(&bundle_path).unwrap();
    assert!(!is_encrypted(&mut bundle).unwrap());
    let chosen = [
        Chosen {
            tweak: &tweaks[0],
            weak: true,
        },
        Chosen {
            tweak: &tweaks[1],
            weak: false,
        },
    ];
    inject(&mut bundle, &chosen, &[], &injection).unwrap();

    let executable = bundle.executable_mut().unwrap();
    let slice = &executable.slices()[0];
    assert!(slice.dependencies().unwrap().contains(&Dependency {
        kind: DependencyKind::Weak,
        path: String::from("@rpath/Tweak.dylib"),
    }));
    assert_eq!(slice.rpaths().unwrap(), [FRAMEWORKS_RPATH]);

    let frameworks = bundle_path.join(FRAMEWORKS);
    let injected = MachO::parse(&fs::read(frameworks.join("Tweak.dylib")).unwrap()).unwrap();
    let paths: Vec<String> = injected.slices()[0]
        .dependencies()
        .unwrap()
        .into_iter()
        .map(|dependency| dependency.path)
        .collect();
    assert!(paths.contains(&String::from("@rpath/libhelper.dylib")));
    assert!(paths.contains(&String::from(SUBSTRATE_INSTALL_NAME)));
    let framework_info: Dictionary =
        plist::from_file(frameworks.join("CydiaSubstrate.framework/Info.plist")).unwrap();
    assert_eq!(
        framework_info["CFBundleIdentifier"].as_string(),
        Some("com.example.app.CydiaSubstrate")
    );
    // Injecting again would overwrite the app's files, so it is refused.
    assert!(matches!(
        inject(&mut bundle, &chosen, &[], &injection),
        Err(InjectError::Exists(_))
    ));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn included_tweaks_are_replaced_removed_or_made_optional() {
    let dir = test_dir("included");
    let bundle_path = dir.join("Example.app");
    fs::create_dir_all(bundle_path.join(FRAMEWORKS)).unwrap();
    let info = Dictionary::from_iter([
        ("CFBundleIdentifier", "com.example.app"),
        ("CFBundleExecutable", "Example"),
    ]);
    plist::to_file_xml(bundle_path.join("Info.plist"), &info).unwrap();
    let old_load = "@executable_path/Frameworks/AdBlock.dylib";
    let other_load = "@executable_path/Frameworks/Other.dylib";
    fs::write(
        bundle_path.join("Example"),
        macho(
            MH_EXECUTE,
            ARM64,
            &["/usr/lib/libSystem.B.dylib", old_load, other_load],
        ),
    )
    .unwrap();
    for name in ["AdBlock.dylib", "Other.dylib"] {
        fs::write(
            bundle_path.join(FRAMEWORKS).join(name),
            macho(MH_DYLIB, ARM64, &[]),
        )
        .unwrap();
    }
    let included = |file: &str, load: &str| IncludedTweak {
        file: file.to_string(),
        load: Dependency {
            kind: DependencyKind::Load,
            path: load.to_string(),
        },
        install_name: format!("/Library/MobileSubstrate/DynamicLibraries/{file}"),
    };
    let mut app = app(&["AdBlock.dylib", "Other.dylib"]);
    app.included_tweaks = vec![
        included("AdBlock.dylib", old_load),
        included("Other.dylib", other_load),
    ];

    // A newer AdBlock replaces the included one, and Other is kept but made optional.
    let newer = dir.join("AdBlock.dylib");
    fs::write(&newer, macho(MH_DYLIB, ARM64, &[])).unwrap();
    let tweaks = [read(&newer).unwrap()];
    let mut overrides = crate::Overrides::default();
    overrides.set_included_tweak(&app.included_tweaks[1], false, true);
    let changes = included_changes(&app, &overrides, &tweaks);
    assert!(changes[0].removed && !changes[1].removed && changes[1].weak);
    let injection = resolve(&app, &tweaks);
    assert!(injection.blocking().is_none());
    assert!(
        injection.problems[0][0]
            .message
            .contains("Replaces the AdBlock.dylib")
    );

    let mut bundle = Bundle::open(&bundle_path).unwrap();
    let chosen = [Chosen {
        tweak: &tweaks[0],
        weak: false,
    }];
    inject(&mut bundle, &chosen, &changes, &injection).unwrap();
    let dependencies = bundle.executable_mut().unwrap().slices()[0]
        .dependencies()
        .unwrap();
    let paths: Vec<(&str, DependencyKind)> = dependencies
        .iter()
        .map(|dependency| (dependency.path.as_str(), dependency.kind))
        .collect();
    assert!(!paths.iter().any(|(path, _)| *path == old_load));
    assert!(paths.contains(&("@rpath/AdBlock.dylib", DependencyKind::Load)));
    assert!(paths.contains(&(other_load, DependencyKind::Weak)));
    assert!(bundle_path.join(FRAMEWORKS).join("AdBlock.dylib").exists());
    fs::remove_dir_all(dir).unwrap();
}
