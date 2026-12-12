use crate::archive::{extract, package};
use crate::icon::{
    IPAD_ICON_NAMES, IPAD_PRIMARY_ICON_NAME, IPHONE_ICON_NAMES, IPHONE_PRIMARY_ICON_NAME,
    write_icon_variants,
};
use crate::info::{apply_info_metadata, parse_plist, plist_string, required_plist_string};
use crate::tweak::{self, Chosen, IncludedChange, Injection, Tweak};
use crate::{DeviceFamily, Error, Field, Metadata, io_error};
use apple_codesign_quick::{
    Bundle, BundleInputs, BundleSigner, CertificateIdentity, ProvisioningProfile,
    RustCryptoCmsSigner, SigningIdentity,
};
use macho::DependencyKind;
use plist::{Dictionary, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use tempfile::{Builder as TempBuilder, TempDir};
use walkdir::WalkDir;

pub struct SigningRequest {
    pub source: PathBuf,
    /// The folder the app is extracted and signed in, inside a folder of its own.
    pub work_dir: PathBuf,
    pub metadata: Metadata,
    /// Bundle identifiers to replace in nested bundles.
    pub bundle_ids: BTreeMap<String, String>,
    pub icon: Option<PathBuf>,
    pub strip_extensions: bool,
    pub removed_extensions: Vec<String>,
    pub team_id: String,
    pub main_entitlements: Option<Dictionary>,
    pub info_plist: Option<Dictionary>,
    /// Provisioning profiles by signed bundle identifier.
    pub profiles: BTreeMap<String, Vec<u8>>,
    /// PKCS#8 DER.
    pub private_key_der: Vec<u8>,
    pub certificate_der: Vec<u8>,
    /// Tweaks to inject, each with whether it is linked weakly, and how they fit together.
    pub tweaks: Vec<(Tweak, bool)>,
    /// Tweaks the IPA already has, and what to do with them.
    pub included: Vec<IncludedChange>,
    pub injection: Injection,
}

/// A signed app bundle, deleted when dropped.
pub struct SignedBundle {
    pub path: PathBuf,
    _work_dir: TempDir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Extracting { completed: usize, total: usize },
    Signing,
    Packaging { completed: usize, total: usize },
}

/// Sign the app into a bundle ready to install.
pub async fn sign(
    request: SigningRequest,
    mut progress: impl FnMut(Progress) + Send,
) -> Result<SignedBundle, Error> {
    let (work_dir, path) = stage(request, &mut progress).await?;
    Ok(SignedBundle {
        path,
        _work_dir: work_dir,
    })
}

/// Sign the app and save it as an IPA at `output_path`.
pub async fn sign_to_ipa(
    request: SigningRequest,
    output_path: &Path,
    mut progress: impl FnMut(Progress) + Send,
) -> Result<(), Error> {
    let (work_dir, _) = stage(request, &mut progress).await?;
    let output_dir = output_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Write beside the destination, so that an interruption keeps any existing file.
    let temporary = TempBuilder::new()
        .prefix(".ipa-")
        .suffix(".ipa.tmp")
        .tempfile_in(output_dir)
        .map_err(io_error("create a file in", output_dir))?
        .into_temp_path();
    package(work_dir.path(), &temporary, &mut progress).await?;
    temporary
        .persist(output_path)
        .map_err(|error| io_error("save", output_path)(error.error))
}

/// Extract, patch and sign the app in a temporary folder.
async fn stage(
    request: SigningRequest,
    progress: &mut (impl FnMut(Progress) + Send),
) -> Result<(TempDir, PathBuf), Error> {
    let work_dir = TempBuilder::new()
        .prefix("ipa-")
        .tempdir_in(&request.work_dir)
        .map_err(io_error("create a folder in", &request.work_dir))?;

    extract(&request.source, work_dir.path(), progress).await?;
    let app_path = root_app_bundle(work_dir.path())?;
    progress(Progress::Signing);
    let staged = app_path.clone();
    tokio::task::spawn_blocking(move || {
        strip_extensions(
            &staged,
            request.strip_extensions,
            &request.removed_extensions,
        )?;
        patch_app_bundle(
            &staged,
            &request.metadata,
            request.icon.as_deref(),
            request.info_plist.clone(),
        )?;
        patch_nested_bundle_ids(&staged, &request.bundle_ids)?;
        // Checking, injecting and signing share one parse of the executable.
        let mut bundle = Bundle::open(&staged)?;
        if tweak::is_encrypted(&mut bundle)? {
            return Err(Error::Encrypted);
        }
        let changes_included = request.included.iter().any(|change| {
            change.removed || change.weak != (change.tweak.load.kind == DependencyKind::Weak)
        });
        if !request.tweaks.is_empty() || changes_included {
            let chosen: Vec<Chosen<'_>> = request
                .tweaks
                .iter()
                .map(|(tweak, weak)| Chosen { tweak, weak: *weak })
                .collect();
            tweak::inject(&mut bundle, &chosen, &request.included, &request.injection)?;
        }
        sign_staged_app(&mut bundle, &request)
    })
    .await??;
    Ok((work_dir, app_path))
}

fn root_app_bundle(staging_root: &Path) -> Result<PathBuf, Error> {
    let payload = staging_root.join("Payload");
    let mut apps: Vec<PathBuf> = fs::read_dir(&payload)
        .map_err(io_error("read", &payload))?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "app"))
        .collect();
    match apps.len() {
        1 => Ok(apps.remove(0)),
        0 => Err(Error::NoApp),
        count => Err(Error::ManyApps(count)),
    }
}

fn strip_extensions(app_path: &Path, all: bool, removed: &[String]) -> Result<(), Error> {
    if !all && removed.is_empty() {
        return Ok(());
    }
    let mut entries = WalkDir::new(app_path).follow_links(false).into_iter();
    let mut extensions = Vec::new();
    while let Some(entry) = entries.next() {
        let entry = entry?;
        let extension = entry.file_type().is_dir()
            && entry
                .path()
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("appex"));
        if extension
            && (all || {
                let info = read_info(&entry.path().join("Info.plist"))?;
                plist_string(&info, "CFBundleIdentifier")
                    .is_some_and(|id| removed.iter().any(|removed| removed == id))
            })
        {
            extensions.push(entry.into_path());
            entries.skip_current_dir();
        }
    }
    for path in extensions {
        fs::remove_dir_all(&path).map_err(io_error("remove", &path))?;
    }
    Ok(())
}

fn patch_app_bundle(
    app_path: &Path,
    metadata: &Metadata,
    icon: Option<&Path>,
    replacement: Option<Dictionary>,
) -> Result<(), Error> {
    validate_metadata(metadata)?;
    let info_path = app_path.join("Info.plist");
    let mut info = read_info(&info_path)?;

    let old_executable =
        required_plist_string(&info, "Info.plist", "CFBundleExecutable")?.to_string();
    validate_executable_name(&old_executable)?;
    validate_executable_name(&metadata.executable)?;
    if old_executable != metadata.executable {
        let new_path = app_path.join(&metadata.executable);
        if new_path.exists() {
            return Err(Error::ExecutableExists(metadata.executable.clone()));
        }
        let old_path = app_path.join(&old_executable);
        fs::rename(&old_path, &new_path).map_err(io_error("rename", &old_path))?;
    }

    if let Some(replacement) = replacement {
        info = replacement;
    }
    apply_info_metadata(&mut info, metadata);
    if let Some(icon) = icon {
        patch_icon(app_path, &mut info, icon, &metadata.device_families)?;
    }
    write_info(&info_path, info)
}

fn read_info(path: &Path) -> Result<Dictionary, Error> {
    let bytes = fs::read(path).map_err(io_error("read", path))?;
    parse_plist(&bytes, &path.display().to_string())
}

fn write_info(path: &Path, info: Dictionary) -> Result<(), Error> {
    Value::Dictionary(info)
        .to_file_binary(path)
        .map_err(|source| Error::Plist {
            label: path.display().to_string(),
            source,
        })
}

fn patch_nested_bundle_ids(
    app_path: &Path,
    replacements: &BTreeMap<String, String>,
) -> Result<(), Error> {
    for entry in WalkDir::new(app_path).follow_links(false) {
        let entry = entry?;
        if entry.file_type().is_file() && entry.file_name() == "Info.plist" {
            // Not every Info.plist-named file is a bundle's.
            if let Ok(mut info) = read_info(entry.path())
                && let Some(replacement) =
                    plist_string(&info, "CFBundleIdentifier").and_then(|bundle_id| {
                        replacements.get(bundle_id).filter(|new| *new != bundle_id)
                    })
            {
                info.insert(
                    "CFBundleIdentifier".to_string(),
                    Value::String(replacement.clone()),
                );
                write_info(entry.path(), info)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_metadata(metadata: &Metadata) -> Result<(), Error> {
    match Field::ALL
        .into_iter()
        .find(|field| field.get(metadata).trim().is_empty())
    {
        Some(field) => Err(Error::EmptyField(field.label().to_lowercase())),
        None => Ok(()),
    }
}

pub(crate) fn validate_executable_name(name: &str) -> Result<(), Error> {
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(Error::ExecutablePath(name.to_string())),
    }
}

fn patch_icon(
    app_path: &Path,
    info: &mut Dictionary,
    icon: &Path,
    device_families: &[DeviceFamily],
) -> Result<(), Error> {
    if !icon
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("png"))
    {
        return Err(Error::IconNotPNG);
    }
    write_icon_variants(app_path, icon)?;

    let names =
        |names: &[&str]| Value::Array(names.iter().map(|name| Value::from(*name)).collect());
    let icons = |icon_names: &[&str]| {
        let mut primary = Dictionary::new();
        primary.insert("CFBundleIconFiles".to_string(), names(icon_names));
        let mut icons = Dictionary::new();
        icons.insert(
            "CFBundlePrimaryIcon".to_string(),
            Value::Dictionary(primary),
        );
        Value::Dictionary(icons)
    };
    let supports_ipad = device_families.contains(&DeviceFamily::IPad);
    let supports_iphone = device_families.contains(&DeviceFamily::IPhone);
    let (primary, primary_names) = if supports_iphone || !supports_ipad {
        (IPHONE_PRIMARY_ICON_NAME, IPHONE_ICON_NAMES)
    } else {
        (IPAD_PRIMARY_ICON_NAME, IPAD_ICON_NAMES)
    };
    info.remove("CFBundleIconName");
    info.insert("CFBundleIconFile".to_string(), Value::from(primary));
    info.insert("CFBundleIconFiles".to_string(), names(primary_names));
    info.insert("CFBundleIcons".to_string(), icons(primary_names));
    if supports_ipad {
        info.insert("CFBundleIconFiles~ipad".to_string(), names(IPAD_ICON_NAMES));
        info.insert("CFBundleIcons~ipad".to_string(), icons(IPAD_ICON_NAMES));
    } else {
        info.remove("CFBundleIconFiles~ipad");
        info.remove("CFBundleIcons~ipad");
    }
    Ok(())
}

fn sign_staged_app(bundle: &mut Bundle, request: &SigningRequest) -> Result<(), Error> {
    let profile = |bundle_id: &str| -> Result<ProvisioningProfile, Error> {
        let data = request
            .profiles
            .get(bundle_id)
            .ok_or_else(|| Error::MissingProfile(bundle_id.to_string()))?;
        let profile = ProvisioningProfile::parse(data).map_err(|source| Error::Profile {
            bundle_id: bundle_id.to_string(),
            source,
        })?;
        validate_profile(&profile, bundle_id, request)?;
        Ok(profile)
    };
    let root_bundle_id = &request.metadata.bundle_id;
    let root_profile = profile(root_bundle_id)?;

    let signer = RustCryptoCmsSigner::from_der(
        &request.private_key_der,
        &request.certificate_der,
        root_profile
            .certificate_chain_der()
            .iter()
            .map(Vec::as_slice),
    )?;
    // The profiles were checked against request.team_id, so the certificate has to agree.
    let identity = CertificateIdentity::new(&signer)?;
    if identity.team_id().as_ref() != request.team_id {
        return Err(Error::CertificateTeam {
            team: identity.team_id().as_ref().to_string(),
            expected: request.team_id.clone(),
        });
    }

    // Every profile is checked, as before, even one for a bundle the app no longer has.
    let mut entitlements: BTreeMap<&str, Dictionary> = BTreeMap::new();
    for bundle_id in request.profiles.keys() {
        let values = match (bundle_id == root_bundle_id, &request.main_entitlements) {
            (true, Some(main_entitlements)) => main_entitlements.clone(),
            (true, None) => root_profile.entitlements().clone(),
            (false, _) => profile(bundle_id)?.entitlements().clone(),
        };
        entitlements.insert(bundle_id, values);
    }

    let bundles = bundle
        .bundle_identifiers()?
        .into_iter()
        .filter_map(|(path, bundle_id)| {
            let profile = request.profiles.get(&bundle_id)?;
            let entitlements = entitlements.get(bundle_id.as_str())?.clone();
            Some((
                path,
                BundleInputs {
                    entitlements,
                    profile: Some(profile.clone()),
                },
            ))
        })
        .collect();
    BundleSigner {
        identity: SigningIdentity::Certificate(identity),
        bundles,
    }
    .sign(bundle)?;
    Ok(())
}

fn validate_profile(
    profile: &ProvisioningProfile,
    bundle_id: &str,
    request: &SigningRequest,
) -> Result<(), Error> {
    let includes_certificate = profile
        .plist()
        .get("DeveloperCertificates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_data)
        .any(|certificate| certificate == request.certificate_der);
    let expected = if bundle_id
        .strip_prefix(&request.team_id)
        .is_some_and(|suffix| suffix.starts_with('.'))
    {
        bundle_id.to_string()
    } else {
        format!("{}.{bundle_id}", request.team_id)
    };
    let identifier = profile
        .entitlements()
        .get("application-identifier")
        .and_then(Value::as_string)
        .ok_or_else(|| Error::ProfileIdentifier(bundle_id.to_string()))?;
    let matches = identifier == expected
        || identifier
            .strip_suffix('*')
            .is_some_and(|prefix| expected.starts_with(prefix));

    match (
        profile.team_id() == request.team_id,
        includes_certificate,
        matches,
    ) {
        (true, true, true) => Ok(()),
        (false, _, _) => Err(Error::ProfileTeam {
            bundle_id: bundle_id.to_string(),
            team: profile.team_id().to_string(),
            expected: request.team_id.clone(),
        }),
        (true, false, _) => Err(Error::ProfileCertificate(bundle_id.to_string())),
        (true, true, false) => Err(Error::ProfileMismatch {
            identifier: identifier.to_string(),
            bundle_id: bundle_id.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(executable: &str) -> Metadata {
        Metadata {
            name: "Patched App".to_string(),
            bundle_id: "com.example.patched".to_string(),
            version: "2.0".to_string(),
            build: "42".to_string(),
            executable: executable.to_string(),
            minimum_os: "16.0".to_string(),
            device_families: vec![DeviceFamily::IPhone, DeviceFamily::IPad],
        }
    }

    fn write_test_app(app_path: &Path, executable: &str) {
        fs::create_dir_all(app_path).unwrap();
        fs::write(app_path.join(executable), b"executable").unwrap();
        let mut info = Dictionary::new();
        info.insert(
            "CFBundleIdentifier".to_string(),
            Value::from("com.example.original"),
        );
        info.insert("CFBundleExecutable".to_string(), Value::from(executable));
        write_info(&app_path.join("Info.plist"), info).unwrap();
    }

    #[test]
    fn stripping_extensions_keeps_nested_apps_and_frameworks() {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("Payload/Test.app");
        let extension = app.join("PlugIns/Widget.appex");
        let nested_app = app.join("Watch/WatchApp.app");
        let nested_extension = nested_app.join("PlugIns/Companion.appex");
        let framework = app.join("Frameworks/Example.framework");
        for path in [&extension, &nested_app, &nested_extension, &framework] {
            fs::create_dir_all(path).unwrap();
            fs::write(path.join("content"), b"test").unwrap();
        }

        strip_extensions(&app, true, &[]).unwrap();

        assert!(!extension.exists());
        assert!(!nested_extension.exists());
        assert!(nested_app.exists());
        assert!(framework.exists());
    }

    #[test]
    fn removing_one_extension_keeps_the_others() {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("Test.app");
        let widget = app.join("PlugIns/Widget.appex");
        let share = app.join("PlugIns/Share.appex");
        for (path, id) in [
            (&widget, "com.example.widget"),
            (&share, "com.example.share"),
        ] {
            write_test_app(path, "Executable");
            let mut info = read_info(&path.join("Info.plist")).unwrap();
            info.insert("CFBundleIdentifier".into(), Value::from(id));
            write_info(&path.join("Info.plist"), info).unwrap();
        }
        strip_extensions(&app, false, &["com.example.widget".into()]).unwrap();
        assert!(!widget.exists());
        assert!(share.join("Executable").exists());
    }

    #[test]
    fn patching_updates_metadata_and_renames_the_executable() {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("Payload/Test.app");
        write_test_app(&app, "Original");

        patch_app_bundle(&app, &metadata("Patched"), None, None).unwrap();

        assert!(!app.join("Original").exists());
        assert!(app.join("Patched").exists());
        let info = read_info(&app.join("Info.plist")).unwrap();
        assert_eq!(
            plist_string(&info, "CFBundleIdentifier"),
            Some("com.example.patched")
        );
        assert_eq!(
            plist_string(&info, "CFBundleDisplayName"),
            Some("Patched App")
        );
        assert_eq!(plist_string(&info, "CFBundleExecutable"), Some("Patched"));
        assert_eq!(
            info.get("UIDeviceFamily")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(2)
        );
    }

    #[test]
    fn replacement_info_is_used_and_executable_is_renamed_from_the_original() {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("Test.app");
        write_test_app(&app, "Original");
        let replacement = Dictionary::from_iter([
            ("CFBundleExecutable", Value::from("Patched")),
            ("CustomKey", Value::Array(vec![Value::from("custom value")])),
        ]);
        patch_app_bundle(&app, &metadata("Patched"), None, Some(replacement)).unwrap();
        assert!(!app.join("Original").exists());
        assert!(app.join("Patched").exists());
        let info = read_info(&app.join("Info.plist")).unwrap();
        assert_eq!(info["CFBundleExecutable"], Value::from("Patched"));
        assert_eq!(
            info["CFBundleIdentifier"],
            Value::from("com.example.patched")
        );
        assert_eq!(
            info["CustomKey"],
            Value::Array(vec![Value::from("custom value")])
        );
    }

    #[test]
    fn executable_names_must_be_file_names() {
        assert!(validate_executable_name("App").is_ok());
        for name in ["", "../App", "Sub/App", "/App"] {
            assert!(validate_executable_name(name).is_err(), "accepted {name}");
        }
    }

    #[test]
    fn nested_bundle_ids_follow_the_replacement_map() {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("Payload/Test.app");
        let extension = app.join("PlugIns/Widget.appex");
        let framework = app.join("Frameworks/Example.framework");
        for (path, bundle_id) in [
            (&extension, "com.example.app.widget"),
            (&framework, "com.example.framework"),
        ] {
            fs::create_dir_all(path).unwrap();
            let mut info = Dictionary::new();
            info.insert("CFBundleIdentifier".to_string(), Value::from(bundle_id));
            write_info(&path.join("Info.plist"), info).unwrap();
        }

        patch_nested_bundle_ids(
            &app,
            &BTreeMap::from([(
                "com.example.app.widget".to_string(),
                "com.example.app.TEAM.widget".to_string(),
            )]),
        )
        .unwrap();

        let bundle_id = |path: &Path| {
            plist_string(
                &read_info(&path.join("Info.plist")).unwrap(),
                "CFBundleIdentifier",
            )
            .map(ToString::to_string)
        };
        assert_eq!(
            bundle_id(&extension).as_deref(),
            Some("com.example.app.TEAM.widget")
        );
        assert_eq!(
            bundle_id(&framework).as_deref(),
            Some("com.example.framework")
        );
    }

    #[test]
    fn icon_override_generates_variants_and_updates_the_info_plist() {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("Payload/Test.app");
        write_test_app(&app, "Test");
        let icon = temp.path().join("override.png");
        image::RgbaImage::from_pixel(180, 180, image::Rgba([20, 40, 80, 255]))
            .save(&icon)
            .unwrap();

        patch_app_bundle(&app, &metadata("Test"), Some(&icon), None).unwrap();

        assert!(app.join("SuperSideloaderIcon60@3x.png").exists());
        assert!(app.join("SuperSideloaderIcon83_5@2x.png").exists());
        let info = read_info(&app.join("Info.plist")).unwrap();
        let count = |key: &str| info.get(key).and_then(Value::as_array).map(Vec::len);
        assert_eq!(count("CFBundleIconFiles"), Some(IPHONE_ICON_NAMES.len()));
        assert_eq!(count("CFBundleIconFiles~ipad"), Some(IPAD_ICON_NAMES.len()));
        assert!(info.contains_key("CFBundleIcons~ipad"));
    }
}
