// Reads a real container read-only. Run with
// `APFS_IMAGE=/path/Disk.img cargo test -p apfs-patch --test real_image -- --ignored --nocapture`.
// `APFS_BASE` is the container offset (default 0). `APFS_FIXTURE_DIR` makes `extract_fixtures` copy the files named in `FIXTURES` there.
use std::path::PathBuf;

use apfs_patch::{ApfsImage, FileKind, VolumeRole};

fn image() -> PathBuf {
    PathBuf::from(std::env::var("APFS_IMAGE").expect("APFS_IMAGE names the image to read"))
}

// Where the container starts in the file; `APFS_BASE` overrides it (a restored iPhone disk has a
// partition table in front, so the container sits at 20480).
fn base() -> u64 {
    std::env::var("APFS_BASE")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn system_index(path: &std::path::Path) -> usize {
    let volumes = ApfsImage::volumes_at(path, base()).expect("the volumes list");
    volumes
        .iter()
        .find(|volume| volume.role == VolumeRole::System)
        .map(|volume| volume.index)
        .expect("a System volume")
}

#[test]
#[ignore]
fn lists_volumes() {
    for volume in ApfsImage::volumes_at(&image(), base()).expect("the volumes list") {
        println!("{volume:?}");
    }
}

#[test]
#[ignore]
fn reads_the_system_volume() {
    let path = image();
    let mut volume =
        ApfsImage::open_volume_read_only_at(&path, base(), system_index(&path)).expect("open");
    let root = volume.read_dir("/").expect("read /");
    println!("{} entries in /", root.len());
    assert!(root.iter().any(|entry| entry.name == "usr"));
    let launchd = volume.stat("sbin/launchd").expect("stat launchd");
    assert_eq!(launchd.kind, FileKind::File);
    let bytes = volume.read_file("sbin/launchd").expect("read launchd");
    assert_eq!(bytes.len() as u64, launchd.size);
    // Mach-O fat or thin magic.
    assert!(matches!(
        bytes.get(..4),
        Some([0xCA, 0xFE, 0xBA, 0xBE]) | Some([0xCF, 0xFA, 0xED, 0xFE])
    ));
    let map = volume.file_map("sbin/launchd").expect("map");
    let written = volume.write_range(&map, 0, &[0]);
    assert!(written.is_err(), "a read-only image must refuse to write");
}

const FIXTURES: &[&str] = &[
    "usr/libexec/seputil",
    "usr/libexec/seputil.bak",
    "usr/libexec/launchd_cache_loader",
    "usr/libexec/launchd_cache_loader.bak",
    "usr/libexec/mobileactivationd",
    "usr/libexec/mobileactivationd.bak",
    "sbin/launchd",
    "sbin/launchd.bak",
    "usr/bin/vphoned",
    "System/Library/xpc/launchd.plist",
    "System/Library/xpc/launchd.plist.bak",
    "System/Library/LaunchDaemons/vphoned.plist",
    "usr/lib/libmisfix.plist",
];

const LISTINGS: &[&str] = &[
    "/",
    "/usr/lib",
    "/System/Library/Extensions/AppleParavirtGPUMetalIOGPUFamily.bundle",
    "/System/Library/Caches",
    "/usr/lib/vphone",
    "/System/Cryptexes",
];

#[test]
#[ignore]
fn extract_fixtures() {
    let out = PathBuf::from(std::env::var("APFS_FIXTURE_DIR").expect("APFS_FIXTURE_DIR"));
    let path = image();
    let mut volume =
        ApfsImage::open_volume_read_only_at(&path, base(), system_index(&path)).expect("open");

    let mut wanted: Vec<String> = FIXTURES.iter().map(|name| name.to_string()).collect();
    let usr_lib = volume.read_dir("usr/lib").expect("read usr/lib");
    for entry in &usr_lib {
        let name = &entry.name;
        let fix = name.starts_with("lib") && name.contains("fix") && name.ends_with(".dylib");
        if name.contains("vphone") || fix {
            if entry.kind == FileKind::Directory {
                for inner in volume
                    .read_dir(&format!("usr/lib/{name}"))
                    .expect("read dir")
                {
                    wanted.push(format!("usr/lib/{name}/{}", inner.name));
                }
            } else {
                wanted.push(format!("usr/lib/{name}"));
            }
        }
    }
    let mut report = String::new();
    for name in &wanted {
        match volume.read_file(name) {
            Ok(bytes) => {
                let target = out.join(name);
                std::fs::create_dir_all(target.parent().expect("a parent")).expect("mkdir");
                std::fs::write(&target, &bytes).expect("write fixture");
                report.push_str(&format!("OK   {name} {}\n", bytes.len()));
            }
            Err(error) => report.push_str(&format!("FAIL {name}: {error}\n")),
        }
    }
    for dir in LISTINGS {
        report.push_str(&format!("\n== {dir}\n"));
        match volume.read_dir(dir) {
            Ok(entries) => {
                for entry in entries {
                    let full = format!("{}/{}", dir.trim_end_matches('/'), entry.name);
                    let line = match volume.stat(&full) {
                        Ok(stat) => match entry.kind {
                            FileKind::Symlink => format!(
                                "l {} -> {}",
                                entry.name,
                                volume.read_link(&full).unwrap_or_else(|e| e.to_string())
                            ),
                            kind => format!(
                                "{kind:?} {} {} mode={:o}",
                                entry.name, stat.size, stat.mode
                            ),
                        },
                        Err(error) => format!("? {} {error}", entry.name),
                    };
                    report.push_str(&line);
                    report.push('\n');
                }
            }
            Err(error) => report.push_str(&format!("{error}\n")),
        }
    }
    // With following on, the dyld cache link is resolved from the volume root.
    volume.follow_symlinks = true;
    report.push_str(&format!(
        "\nfollowing: {:?}\n",
        volume.stat("System/Library/Caches/com.apple.dyld")
    ));
    volume.follow_symlinks = false;
    for link in ["/vh", "System/Library/Caches/com.apple.dyld"] {
        report.push_str(&format!(
            "\nreadlink {link}: {:?}\n",
            volume.read_link(link)
        ));
    }
    std::fs::create_dir_all(&out).expect("mkdir");
    std::fs::write(out.join("REPORT.txt"), &report).expect("write report");
    println!("{report}");
}

#[derive(Default)]
struct Tree {
    files: u64,
    dirs: u64,
    symlinks: u64,
    others: u64,
    bytes: u64,
    compressed: Vec<String>,
    compressed_bytes: u64,
    sparse: Vec<String>,
    unreadable: Vec<String>,
    owned: Vec<String>,
    hard_links: Vec<String>,
}

fn walk(volume: &mut ApfsImage<std::fs::File>, path: &str, tree: &mut Tree) {
    for entry in volume.read_dir(path).expect("read_dir") {
        let full = format!("{}/{}", path.trim_end_matches('/'), entry.name);
        let stat = volume.stat(&full).expect("stat");
        if stat.uid != 0 || stat.gid != 0 {
            tree.owned.push(format!("{full} {}:{}", stat.uid, stat.gid));
        }
        match entry.kind {
            FileKind::Directory => {
                tree.dirs += 1;
                walk(volume, &full, tree);
            }
            FileKind::Symlink => {
                tree.symlinks += 1;
                volume.read_link(&full).expect("read_link");
            }
            FileKind::File => {
                tree.files += 1;
                if stat.nlink > 1 {
                    tree.hard_links.push(format!("{full} nlink={}", stat.nlink));
                }
                if stat.compressed {
                    tree.compressed_bytes += stat.size;
                    tree.compressed.push(full.clone());
                }
                match volume.read_file(&full) {
                    Ok(bytes) => {
                        assert_eq!(bytes.len() as u64, stat.size, "{full}");
                        tree.bytes += stat.size;
                    }
                    Err(apfs_patch::ApfsError::Unsupported { what, .. })
                        if what.contains("sparse") =>
                    {
                        tree.sparse.push(full)
                    }
                    Err(error) => tree.unreadable.push(format!("{full}: {error}")),
                }
            }
            FileKind::Other => tree.others += 1,
        }
    }
}

// Walks every volume of the container, reading every file, and prints what it holds.
#[test]
#[ignore]
fn walks_every_volume() {
    let path = image();
    for info in ApfsImage::volumes_at(&path, base()).expect("the volumes list") {
        println!("{info:?}");
        let mut volume =
            ApfsImage::open_volume_read_only_at(&path, base(), info.index).expect("open");
        let mut tree = Tree::default();
        walk(&mut volume, "/", &mut tree);
        println!(
            "files={} dirs={} symlinks={} others={} bytes={}",
            tree.files, tree.dirs, tree.symlinks, tree.others, tree.bytes
        );
        println!(
            "decmpfs-compressed: {} files, {} bytes uncompressed, first {:?}",
            tree.compressed.len(),
            tree.compressed_bytes,
            &tree.compressed[..tree.compressed.len().min(3)]
        );
        println!("sparse: {:?}", tree.sparse);
        println!("unreadable: {:?}", tree.unreadable);
        println!(
            "uid/gid not 0: {} {:?}",
            tree.owned.len(),
            &tree.owned[..tree.owned.len().min(20)]
        );
        println!(
            "nlink > 1: {} {:?}",
            tree.hard_links.len(),
            &tree.hard_links[..tree.hard_links.len().min(20)]
        );
    }
}

// The same reads through a source that is not a file: the whole image in memory.
struct Memory(Vec<u8>);

impl apfs_patch::ReadAt for Memory {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let from = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.0.len());
        let to = (from + buf.len()).min(self.0.len());
        buf[..to - from].copy_from_slice(&self.0[from..to]);
        Ok(to - from)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.0.len() as u64)
    }
}

// Only for a small image (the cryptex); a whole disk would not fit in memory.
#[test]
#[ignore]
fn a_memory_source_matches_the_file() {
    let path = image();
    let memory = Memory(std::fs::read(&path).expect("read the image"));
    let from_file = ApfsImage::volumes_at(&path, base()).expect("volumes");
    let from_memory = ApfsImage::volumes_with_at(&memory, base()).expect("volumes");
    assert_eq!(from_file, from_memory);
    let index = from_file[0].index;
    let mut file = ApfsImage::open_volume_read_only_at(&path, base(), index).expect("open");
    let mut mem = ApfsImage::open_volume_read_only_with_at(&memory, base(), index).expect("open");
    let mut pending = vec![String::from("/")];
    let mut compared = 0;
    while let Some(dir) = pending.pop() {
        let entries = file.read_dir(&dir).expect("read_dir");
        assert_eq!(entries, mem.read_dir(&dir).expect("read_dir"));
        for entry in entries {
            let full = format!("{}/{}", dir.trim_end_matches('/'), entry.name);
            assert_eq!(
                file.stat(&full).expect("stat"),
                mem.stat(&full).expect("stat")
            );
            match entry.kind {
                FileKind::Directory => pending.push(full),
                FileKind::File => {
                    if let Ok(bytes) = file.read_file(&full) {
                        assert_eq!(bytes, mem.read_file(&full).expect("read"));
                        compared += 1;
                    }
                }
                _ => {}
            }
        }
    }
    println!("{compared} files compared");
}

// The cryptex image's files, read through the decmpfs code, against the copy the installer wrote
// into the guest's System volume as plain files.
// `APFS_CRYPTEX_IMAGE=.../094-96441-094.dmg APFS_GUEST_IMAGE=.../Disk.img APFS_GUEST_BASE=20480
// cargo test -p apfs-patch --test real_image --release cryptex_matches -- --ignored --nocapture`
// The guest copy lives under `System/Cryptexes/App/` (override with `APFS_GUEST_PREFIX`).
#[derive(Default)]
struct Golden {
    files: usize,
    links: usize,
    by_type: std::collections::BTreeMap<String, usize>,
    compared: usize,
    bytes: u64,
    missing: Vec<String>,
    different: Vec<String>,
    refused: Vec<String>,
}

fn compare_tree(
    cryptex: &mut ApfsImage<std::fs::File>,
    guest: &mut ApfsImage<std::fs::File>,
    prefix: &str,
    path: &str,
    golden: &mut Golden,
) {
    for entry in cryptex.read_dir(path).expect("read_dir") {
        let full = format!("{}/{}", path.trim_end_matches('/'), entry.name);
        let there = format!("{prefix}{full}");
        match entry.kind {
            FileKind::Directory => compare_tree(cryptex, guest, prefix, &full, golden),
            FileKind::Symlink => {
                golden.links += 1;
                let ours = cryptex.read_link(&full).expect("read_link");
                match guest.read_link(&there) {
                    Ok(theirs) if theirs == ours => {}
                    Ok(theirs) => golden
                        .different
                        .push(format!("{full}: link {ours} against {theirs}")),
                    Err(_) => golden.missing.push(full),
                }
            }
            FileKind::File => {
                golden.files += 1;
                let stat = cryptex.stat(&full).expect("stat");
                let label = match (stat.compressed, stat.decmpfs_type) {
                    (false, _) => String::from("plain"),
                    (true, Some(kind)) => format!("type {kind}"),
                    (true, None) => String::from("type ?"),
                };
                *golden.by_type.entry(label).or_default() += 1;
                let ours = match cryptex.read_file(&full) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        golden.refused.push(format!("{full}: {error}"));
                        continue;
                    }
                };
                assert_eq!(ours.len() as u64, stat.size, "{full} against its stat size");
                match guest.read_file(&there) {
                    Ok(theirs) if theirs == ours => {
                        golden.compared += 1;
                        golden.bytes += ours.len() as u64;
                    }
                    Ok(theirs) => {
                        let first = ours.iter().zip(&theirs).position(|(a, b)| a != b);
                        let changed = ours.iter().zip(&theirs).filter(|(a, b)| a != b).count();
                        golden.different.push(format!(
                            "{full}: {} bytes against {}, first difference at {first:?}, {changed} bytes differ",
                            ours.len(),
                            theirs.len()
                        ));
                    }
                    Err(error) => golden.missing.push(format!("{full} ({error})")),
                }
            }
            FileKind::Other => {}
        }
    }
}

#[test]
#[ignore]
fn cryptex_matches_the_installed_copy() {
    let cryptex_path = PathBuf::from(
        std::env::var("APFS_CRYPTEX_IMAGE").expect("APFS_CRYPTEX_IMAGE names the cryptex image"),
    );
    let guest_path = PathBuf::from(
        std::env::var("APFS_GUEST_IMAGE").expect("APFS_GUEST_IMAGE names the installed disk"),
    );
    let guest_base: u64 = std::env::var("APFS_GUEST_BASE")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let prefix =
        std::env::var("APFS_GUEST_PREFIX").unwrap_or_else(|_| String::from("System/Cryptexes/App"));
    let prefix = format!("/{}", prefix.trim_matches('/'));
    let mut cryptex = ApfsImage::open_volume_read_only(&cryptex_path, 0).expect("open cryptex");
    let mut guest =
        ApfsImage::open_volume_read_only_at(&guest_path, guest_base, 0).expect("open guest");
    let started = std::time::Instant::now();
    let mut golden = Golden::default();
    compare_tree(&mut cryptex, &mut guest, &prefix, "/", &mut golden);
    println!(
        "elapsed (cryptex and guest reads together): {:?}",
        started.elapsed()
    );
    println!("files={} symlinks={}", golden.files, golden.links);
    println!("by compression: {:?}", golden.by_type);
    println!(
        "compared identical: {} files, {} bytes",
        golden.compared, golden.bytes
    );
    println!("refused: {:#?}", golden.refused);
    println!("missing in the guest: {:#?}", golden.missing);
    println!("different: {:#?}", golden.different);
    assert!(golden.refused.is_empty(), "no cryptex file may be refused");
}

// How long reading every cryptex file takes by itself.
#[test]
#[ignore]
fn reads_every_cryptex_file() {
    let path = PathBuf::from(
        std::env::var("APFS_CRYPTEX_IMAGE").expect("APFS_CRYPTEX_IMAGE names the cryptex image"),
    );
    let mut cryptex = ApfsImage::open_volume_read_only(&path, 0).expect("open cryptex");
    let started = std::time::Instant::now();
    let mut pending = vec![String::from("/")];
    let (mut files, mut bytes) = (0, 0u64);
    while let Some(dir) = pending.pop() {
        for entry in cryptex.read_dir(&dir).expect("read_dir") {
            let full = format!("{}/{}", dir.trim_end_matches('/'), entry.name);
            match entry.kind {
                FileKind::Directory => pending.push(full),
                FileKind::File => {
                    bytes += cryptex.read_file(&full).expect("read").len() as u64;
                    files += 1;
                }
                _ => {}
            }
        }
    }
    println!("{files} files, {bytes} bytes in {:?}", started.elapsed());
}

// A guest whose root snapshot was renamed has one snapshot with the disabled prefix, and a dry run
// finds nothing left to rename. Opens the file read-only only.
#[test]
#[ignore]
fn lists_the_snapshots_of_the_system_volume() {
    let path = image();
    let index = system_index(&path);
    let mut volume =
        ApfsImage::open_volume_read_only_at(&path, base(), index).expect("open the System volume");
    let snapshots = volume.snapshots().expect("the snapshots list");
    for snapshot in &snapshots {
        println!("{snapshot:?}");
    }
    for node in volume.snapshot_tree_nodes().expect("the tree nodes") {
        println!("{node:?}");
    }
    assert!(!snapshots.is_empty());
    let renamed = apfs_patch::rename_root_snapshot(&path, base(), index, true).expect("a dry run");
    println!("{renamed:?}");
}

// The pristine seal of a restored volume: its root snapshot's hash tree recomputes to the root
// hash in the snapshot's name. With `APFS_SNAPSHOT_HASH` set (the 64 hex digits of the name's
// suffix) the computed hash must equal it.
#[test]
#[ignore]
fn verifies_the_seal_of_the_root_snapshot_and_reports_the_live_volume() {
    let path = image();
    let index = system_index(&path);
    let mut volume = ApfsImage::open_volume_read_only_at(&path, base(), index).expect("opens");
    let snapshots = volume.snapshots().expect("snapshots");
    let root = snapshots
        .iter()
        .find(|snapshot| snapshot.name.contains(".rn-") || snapshot.name.contains("update-"))
        .expect("a root snapshot");
    println!("root snapshot {} at xid {}", root.name, root.xid);
    let pristine = volume.verify_seal(Some(root.xid)).expect("verifies");
    println!("snapshot: {pristine:?}");
    assert!(
        root.name
            .to_lowercase()
            .ends_with(&pristine.root_hash_hex())
    );
    assert!(pristine.is_intact());
    if let Ok(expected) = std::env::var("APFS_SNAPSHOT_HASH") {
        assert_eq!(pristine.root_hash_hex(), expected.to_lowercase());
    }
    let live = volume.verify_seal(None).expect("verifies");
    println!("live: {live:?}");
    assert!(live.seal_broken || live.hashes_wrong == 0);
}
