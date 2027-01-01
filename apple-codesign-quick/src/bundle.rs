use crate::error::{CodeSignError, Result};
use crate::macho::DEFAULT_CMS_BLOB_RESERVATION;
use crate::signature::{CmsSigner, EMPTY_REQUIREMENTS_BLOB};
use crate::signer::{SigningIdentity, SigningInputs, sign_file, sign_parsed, write_macho};
use code_resources::FileHash;
use isideload_vfs::fs;
use macho::MachO;
use plist::Dictionary;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Component, Path, PathBuf};

mod code_resources;

pub use code_resources::CodeResourcesMaps;

const FAIRPLAY_DIR: &str = "SC_Info";
const CODE_SIGNATURE_DIR: &str = "_CodeSignature";
const CODE_RESOURCES_FILE: &str = "CodeResources";
const PROVISIONING_PROFILE_FILE: &str = "embedded.mobileprovision";

// Wherever they are (Frameworks/, PlugIns/, Watch/, AppClips/, Extensions/...), these get their own signature.
const NESTED_BUNDLE_EXTENSIONS: [&str; 4] = ["app", "appex", "framework", "xctest"];
// Real apps nest about four deep (app, Watch app, extension, framework); a crafted IPA shouldn't
// get to recurse until the stack runs out.
const MAX_NESTING_DEPTH: usize = 16;

#[deprecated(
    note = "Use BundleSigner, whose inputs are by path and whose team comes from the certificate"
)]
pub struct BundleSigningSettings<'a> {
    pub team_id: String,
    pub main_entitlements: Dictionary,
    pub entitlements_by_bundle_id: BTreeMap<String, Dictionary>,
    pub cms_signer: Option<&'a dyn CmsSigner>,
    pub embedded_mobileprovision: Option<&'a [u8]>,
    pub embedded_mobileprovisions_by_bundle_id: BTreeMap<String, &'a [u8]>,
    pub cms_blob_reservation: usize,
}

#[allow(deprecated)]
impl<'a> BundleSigningSettings<'a> {
    pub fn new(
        team_id: impl Into<String>,
        main_entitlements: Dictionary,
        cms_signer: Option<&'a dyn CmsSigner>,
    ) -> Self {
        BundleSigningSettings {
            team_id: team_id.into(),
            main_entitlements,
            entitlements_by_bundle_id: BTreeMap::new(),
            cms_signer,
            embedded_mobileprovision: None,
            embedded_mobileprovisions_by_bundle_id: BTreeMap::new(),
            cms_blob_reservation: DEFAULT_CMS_BLOB_RESERVATION,
        }
    }
}

/// What one bundle is signed with.
#[derive(Debug, Clone, Default)]
pub struct BundleInputs {
    pub entitlements: Dictionary,
    /// Embedded as `embedded.mobileprovision`. Needs a certificate identity.
    pub profile: Option<Vec<u8>>,
}

/// Signs a bundle and everything in it.
pub struct BundleSigner<'lt> {
    pub identity: SigningIdentity<'lt>,
    /// By path relative to the root bundle, "" for the root. A bundle left out gets no entitlements and no
    /// profile, as Xcode signs frameworks.
    pub bundles: BTreeMap<PathBuf, BundleInputs>,
}

impl BundleSigner<'_> {
    /// Sign `bundle` and every bundle nested in it, innermost first.
    pub fn sign(&self, bundle: &mut Bundle) -> Result<()> {
        if let SigningIdentity::AdHoc = self.identity
            && let Some((path, _)) = self
                .bundles
                .iter()
                .find(|(_, inputs)| inputs.profile.is_some())
        {
            return Err(CodeSignError::ProfileWithAdHocSignature(path.clone()));
        }
        let paths = bundle.bundle_identifiers()?;
        if let Some(unknown) = self.bundles.keys().find(|path| !paths.contains_key(*path)) {
            return Err(CodeSignError::UnknownBundle(unknown.clone()));
        }

        let (cms_signer, cms_blob_reservation) = self.identity.cms();
        let signing = Signing {
            root: bundle.path.clone(),
            team_id: self.identity.team_id(),
            cms_signer,
            cms_blob_reservation,
            inputs: Inputs::ByPath(&self.bundles),
            no_entitlements: Dictionary::new(),
        };
        bundle.sign_base(&signing, 0).map(|_| ())
    }
}

/// Where each bundle's entitlements and profile come from.
#[allow(deprecated)]
enum Inputs<'lt> {
    /// The deprecated settings, by bundle identifier, with fallbacks for the root.
    Settings(&'lt BundleSigningSettings<'lt>),
    /// A `BundleSigner`'s, by path from the root.
    ByPath(&'lt BTreeMap<PathBuf, BundleInputs>),
}

/// A bundle signing with nothing left to decide but each bundle's inputs.
struct Signing<'lt> {
    root: PathBuf,
    team_id: Option<&'lt str>,
    cms_signer: Option<&'lt dyn CmsSigner>,
    cms_blob_reservation: usize,
    inputs: Inputs<'lt>,
    no_entitlements: Dictionary,
}

impl Signing<'_> {
    #[allow(deprecated)]
    fn bundle_inputs(&self, bundle: &Bundle, is_root: bool) -> (&Dictionary, Option<&[u8]>) {
        match self.inputs {
            Inputs::Settings(settings) => (
                settings
                    .entitlements_by_bundle_id
                    .get(&bundle.identifier)
                    .or(is_root.then_some(&settings.main_entitlements))
                    .unwrap_or(&self.no_entitlements),
                settings
                    .embedded_mobileprovisions_by_bundle_id
                    .get(&bundle.identifier)
                    .copied()
                    .or(settings.embedded_mobileprovision.filter(|_| is_root)),
            ),
            Inputs::ByPath(bundles) => {
                match bundle
                    .path
                    .strip_prefix(&self.root)
                    .ok()
                    .and_then(|path| bundles.get(path))
                {
                    Some(inputs) => (&inputs.entitlements, inputs.profile.as_deref()),
                    None => (&self.no_entitlements, None),
                }
            }
        }
    }

    fn signing_inputs<'s>(
        &'s self,
        identifier: &'s str,
        entitlements: &'s Dictionary,
    ) -> SigningInputs<'s> {
        SigningInputs {
            identifier,
            team_id: self.team_id,
            entitlements,
            requirements: &EMPTY_REQUIREMENTS_BLOB,
            info_plist: None,
            code_resources: None,
            cms_signer: self.cms_signer,
            cms_blob_reservation: self.cms_blob_reservation,
        }
    }
}

/// An app, extension, test or framework bundle with code. Its nested bundles and executable are read on first
/// use and kept, so edits made through them are what gets signed.
pub struct Bundle {
    path: PathBuf,
    app_info: Dictionary,
    identifier: String,
    executable_name: String,
    nested: Option<Vec<Bundle>>,
    executable: Option<MachO>,
}

impl fmt::Debug for Bundle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Bundle")
            .field("path", &self.path)
            .field("identifier", &self.identifier)
            .field("executable_name", &self.executable_name)
            .finish_non_exhaustive()
    }
}

impl Bundle {
    /// Open a bundle with code: its Info.plist needs `CFBundleIdentifier` and a `CFBundleExecutable` that
    /// stays inside the bundle.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let info_path = path.join("Info.plist");
        reject_symlink(&info_path)?;
        let metadata = fs::metadata(&info_path);
        if !metadata.is_ok() || !metadata.unwrap().is_file() {
            return Err(CodeSignError::MissingInfoPlist(info_path));
        }

        let info_data = fs::read(&info_path).map_err(CodeSignError::io(&info_path))?;
        let app_info: Dictionary = plist::from_bytes(&info_data)?;
        let info_string = |key: &'static str| {
            app_info
                .get(key)
                .and_then(plist::Value::as_string)
                .map(String::from)
                .ok_or(CodeSignError::MissingInfoString(key))
        };
        let identifier = info_string("CFBundleIdentifier")?;
        let executable_name = info_string("CFBundleExecutable")?;
        bundle_file(&path, &executable_name)?;
        Ok(Bundle {
            path,
            app_info,
            identifier,
            executable_name,
            nested: None,
            executable: None,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The Info.plist as read when opening, which signing writes back.
    pub fn info(&self) -> &Dictionary {
        &self.app_info
    }

    pub fn identifier(&self) -> &str {
        &self.identifier
    }

    pub fn executable_path(&self) -> PathBuf {
        self.path.join(&self.executable_name)
    }

    #[deprecated(note = "Use identifier, which opening has already checked")]
    pub fn bundle_identifier(&self) -> Result<&str> {
        Ok(&self.identifier)
    }

    #[deprecated(note = "Use executable_path, which opening has already checked")]
    pub fn executable_name(&self) -> Result<&str> {
        Ok(&self.executable_name)
    }

    /// The bundles directly inside this one, opened on first call.
    pub fn nested(&mut self) -> Result<&mut [Bundle]> {
        match &mut self.nested {
            Some(nested) => Ok(nested),
            nested @ None => {
                let contents =
                    BundleContents::collect(&self.path, &self.path.join(&self.executable_name))?;
                Ok(nested.insert(contents.nested))
            }
        }
    }

    /// The executable, parsed on first call and kept until signing writes it back.
    pub fn executable_mut(&mut self) -> Result<&mut MachO> {
        match &mut self.executable {
            Some(executable) => Ok(executable),
            executable @ None => {
                let path = self.path.join(&self.executable_name);
                let data = crate::file_bytes::read_file_bytes(&path)?;
                let macho =
                    MachO::parse(data.as_slice()).map_err(CodeSignError::from_macho(&path))?;
                Ok(executable.insert(macho))
            }
        }
    }

    /// Sign the bundle and every bundle nested in it, innermost first.
    #[deprecated(note = "Use BundleSigner::sign")]
    #[allow(deprecated)]
    pub fn sign(&mut self, settings: &BundleSigningSettings<'_>) -> Result<CodeResourcesMaps> {
        let signing = Signing {
            root: self.path.clone(),
            team_id: Some(&settings.team_id),
            cms_signer: settings.cms_signer,
            cms_blob_reservation: settings.cms_blob_reservation,
            inputs: Inputs::Settings(settings),
            no_entitlements: Dictionary::new(),
        };
        self.sign_base(&signing, 0)
    }

    /// Every bundle in this one, this one included as "", by path relative to it, with its identifier:
    /// the keys `BundleSigner::bundles` takes.
    pub fn bundle_identifiers(&mut self) -> Result<BTreeMap<PathBuf, String>> {
        let mut identifiers = BTreeMap::new();
        let root = self.path.clone();
        self.collect_identifiers(&root, &mut identifiers, 0)?;
        Ok(identifiers)
    }

    fn collect_identifiers(
        &mut self,
        root: &Path,
        identifiers: &mut BTreeMap<PathBuf, String>,
        depth: usize,
    ) -> Result<()> {
        if depth > MAX_NESTING_DEPTH {
            return Err(CodeSignError::InvalidBundlePath(self.path.clone()));
        }
        if let Ok(relative) = self.path.strip_prefix(root) {
            identifiers.insert(relative.to_path_buf(), self.identifier.clone());
        }
        for nested in self.nested()? {
            nested.collect_identifiers(root, identifiers, depth + 1)?;
        }
        Ok(())
    }

    fn sign_base(&mut self, signing: &Signing<'_>, depth: usize) -> Result<CodeResourcesMaps> {
        if depth > MAX_NESTING_DEPTH {
            return Err(CodeSignError::InvalidBundlePath(self.path.clone()));
        }
        let is_root = depth == 0;
        let executable_path = bundle_file(&self.path, &self.executable_name)?;

        // Decrypted App Store apps still carry their FairPlay files, which are not ours to seal.
        let fairplay_dir = self.path.join(FAIRPLAY_DIR);
        if fs::metadata(&fairplay_dir).is_ok() {
            fs::remove_dir_all(&fairplay_dir).map_err(CodeSignError::io(&fairplay_dir))?;
        }

        let code_signature_dir = self.path.join(CODE_SIGNATURE_DIR);
        reject_symlink(&code_signature_dir)?;
        fs::create_dir_all(&code_signature_dir).map_err(CodeSignError::io(&code_signature_dir))?;
        let code_resources_path = code_signature_dir.join(CODE_RESOURCES_FILE);
        if fs::metadata(&code_resources_path).is_ok() {
            fs::remove_file(&code_resources_path)
                .map_err(CodeSignError::io(&code_resources_path))?;
        }

        let info_plist = {
            let mut data = Vec::new();
            plist::to_writer_binary(&mut data, &self.app_info)?;
            data
        };
        write_file(&self.path.join("Info.plist"), &info_plist)?;

        let (entitlements, mobileprovision) = signing.bundle_inputs(self, is_root);
        if let Some(mobileprovision) = mobileprovision {
            write_file(&self.path.join(PROVISIONING_PROFILE_FILE), mobileprovision)?;
        }

        // The contents are read again, for files added since `nested`, keeping the bundles opened then.
        let contents = BundleContents::collect(&self.path, &executable_path)?;
        let mut opened = self.nested.take().unwrap_or_default();
        let mut nested: Vec<Bundle> = contents
            .nested
            .into_iter()
            .map(
                |found| match opened.iter().position(|bundle| bundle.path == found.path) {
                    Some(index) => opened.swap_remove(index),
                    None => found,
                },
            )
            .collect();
        let bundle_path = &self.path;
        let (signed_nested, resources): (Result<Vec<_>>, Result<Vec<_>>) = rayon::join(
            || {
                nested
                    .par_iter_mut()
                    .map(|nested| nested.sign_base(signing, depth + 1))
                    .collect()
            },
            || {
                sign_libraries(&contents.libraries, signing)?;
                contents
                    .resources
                    .par_iter()
                    .map(|path| FileHash::of_file(bundle_path, path))
                    .collect()
            },
        );

        let mut code_resources = CodeResourcesMaps::default();
        for (bundle, signed) in nested.iter().zip(signed_nested?) {
            code_resources.insert_nested(
                &self.path,
                &bundle.path,
                &bundle.executable_name,
                signed,
            )?;
        }
        for hash in resources? {
            code_resources.insert_hash(hash);
        }
        self.nested = Some(nested);

        let code_resources_data = code_resources.encode()?;
        write_file(&code_resources_path, &code_resources_data)?;

        let inputs = SigningInputs {
            info_plist: Some(&info_plist),
            code_resources: Some(&code_resources_data),
            ..signing.signing_inputs(&self.identifier, entitlements)
        };
        match self.executable.take() {
            Some(mut executable) => {
                sign_parsed(&executable_path, &mut executable, &inputs)?;
                write_macho(&executable_path, executable)?;
            }
            None => sign_file(&executable_path, &inputs)?,
        }

        Ok(code_resources)
    }
}

#[deprecated(note = "Use Bundle::open and BundleSigner::sign")]
#[allow(deprecated)]
pub fn sign_bundle(path: impl Into<PathBuf>, settings: &BundleSigningSettings<'_>) -> Result<()> {
    Bundle::open(path)?.sign(settings)?;
    Ok(())
}

/// What a bundle signs and seals besides its main executable, each list sorted by path.
#[derive(Debug, Default)]
struct BundleContents {
    nested: Vec<Bundle>,
    libraries: Vec<PathBuf>,
    resources: Vec<PathBuf>,
}

impl BundleContents {
    fn collect(bundle_path: &Path, executable_path: &Path) -> Result<Self> {
        let code_signature_dir = bundle_path.join(CODE_SIGNATURE_DIR);

        let mut contents = BundleContents::default();
        let mut directories = vec![bundle_path.to_path_buf()];
        while let Some(directory) = directories.pop() {
            for entry in fs::read_dir(&directory).map_err(CodeSignError::io(&directory))? {
                let entry = entry.map_err(CodeSignError::io(&directory))?;
                let path = entry.path();
                let file_type = entry.file_type().map_err(CodeSignError::io(&path))?;

                // Symbolic links are neither, and are skipped.
                if file_type.is_dir() {
                    match nested_bundle(&path)? {
                        Some(bundle) => contents.nested.push(bundle),
                        None if path != code_signature_dir => directories.push(path),
                        None => {}
                    }
                } else if file_type.is_file() && path != executable_path {
                    if path.extension() == Some(OsStr::new("dylib")) {
                        contents.libraries.push(path.clone());
                    }
                    contents.resources.push(path);
                }
            }
        }

        contents
            .nested
            .sort_by(|left, right| left.path.cmp(&right.path));
        contents.libraries.sort();
        contents.resources.sort();
        Ok(contents)
    }
}

/// Open `path` if it is a nested bundle with code. Anything else, resource-only bundles and Info.plists
/// we can't make sense of included, is sealed as plain files. An executable leading out of the bundle
/// is an error, not something to seal.
fn nested_bundle(path: &Path) -> Result<Option<Bundle>> {
    let has_bundle_extension = path
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|extension| {
            NESTED_BUNDLE_EXTENSIONS
                .iter()
                .any(|candidate| extension.eq_ignore_ascii_case(candidate))
        });

    let info_path = path.join("Info.plist");
    match has_bundle_extension.then(|| Bundle::open(path)) {
        Some(Ok(bundle)) => Ok(Some(bundle)),
        Some(Err(CodeSignError::InvalidBundlePath(invalid))) if invalid != info_path => {
            Err(CodeSignError::InvalidBundlePath(invalid))
        }
        Some(Err(_)) | None => Ok(None),
    }
}

fn sign_libraries(libraries: &[PathBuf], signing: &Signing<'_>) -> Result<()> {
    libraries.par_iter().try_for_each(|path| {
        let identifier = path
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(|| CodeSignError::InvalidBundlePath(path.clone()))?;
        sign_file(
            path,
            &signing.signing_inputs(identifier, &signing.no_entitlements),
        )
    })
}

/// `name` in the bundle, as long as it doesn't lead out of it: Info.plist comes from the IPA.
fn bundle_file(bundle_path: &Path, name: &str) -> Result<PathBuf> {
    let path = bundle_path.join(name);
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => reject_symlink(&path).map(|()| path),
        _ => Err(CodeSignError::InvalidBundlePath(path)),
    }
}

// Same thing for symbolic links: we never write through them.
fn reject_symlink(path: &Path) -> Result<()> {
    if path.is_symlink() {
        Err(CodeSignError::InvalidBundlePath(path.to_path_buf()))
    } else {
        Ok(())
    }
}

fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    reject_symlink(path)?;
    fs::write(path, data).map_err(CodeSignError::io(path))
}

#[cfg(test)]
#[allow(deprecated)]
pub(crate) mod tests {
    use super::*;
    use crate::macho::{parse_macho_entitlements, tests::test_macho};
    use plist::Value;
    use sha1::Digest as _;

    pub(crate) fn test_dir(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("The clock should be after 1970.")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "apple-codesign-{name}-{}-{nanos}",
            std::process::id()
        ))
    }

    fn write_bundle(path: &Path, bundle_id: &str, executable: Option<&str>) {
        fs::create_dir_all(path).unwrap();
        let mut info = Dictionary::from_iter([("CFBundleIdentifier", bundle_id)]);
        if let Some(executable) = executable {
            info.insert("CFBundleExecutable".to_string(), executable.into());
            fs::write(path.join(executable), test_macho()).unwrap();
        }
        plist::to_file_xml(path.join("Info.plist"), &info).unwrap();
    }

    fn entitlements(bundle_id: &str) -> Dictionary {
        Dictionary::from_iter([("application-identifier", format!("TEAMID.{bundle_id}"))])
    }

    /// Nested bundles in the order `Bundle::sign` finishes them: children before their parent.
    fn signing_order(bundle: &Bundle) -> Vec<PathBuf> {
        let executable_path = bundle.path.join(bundle.executable_name().unwrap());
        let contents = BundleContents::collect(&bundle.path, &executable_path).unwrap();
        contents
            .nested
            .iter()
            .flat_map(|nested| {
                let mut order = signing_order(nested);
                order.push(nested.path.clone());
                order
            })
            .collect()
    }

    #[test]
    fn nested_bundles_are_signed_innermost_first() {
        let root = test_dir("nested-bundles");
        let nested = [
            (
                "AppClips/Clip.app/Frameworks/ClipKit.framework",
                "com.example.app.Clip.ClipKit",
                "ClipKit",
            ),
            ("AppClips/Clip.app", "com.example.app.Clip", "Clip"),
            ("Extensions/Kit.appex", "com.example.app.Kit", "Kit"),
            (
                "Frameworks/Shared.framework",
                "com.example.Shared",
                "Shared",
            ),
            (
                "PlugIns/Runner.xctest/Frameworks/RunnerLib.framework",
                "com.example.RunnerLib",
                "RunnerLib",
            ),
            ("PlugIns/Runner.xctest", "com.example.app.Runner", "Runner"),
            ("PlugIns/Widget.appex", "com.example.app.Widget", "Widget"),
            (
                "Watch/Watch.app/PlugIns/Watch Extension.appex/Frameworks/WatchKit.framework",
                "com.example.WatchKit",
                "WatchKit",
            ),
            (
                "Watch/Watch.app/PlugIns/Watch Extension.appex",
                "com.example.app.watchkitapp.watchkitextension",
                "Watch Extension",
            ),
            ("Watch/Watch.app", "com.example.app.watchkitapp", "Watch"),
        ];
        write_bundle(&root, "com.example.app", Some("App"));
        for (path, bundle_id, executable) in nested {
            write_bundle(&root.join(path), bundle_id, Some(executable));
        }
        // A resource bundle and a loose library are sealed by their parent, not signed on their own.
        write_bundle(
            &root.join("Resources.bundle"),
            "com.example.app.resources",
            None,
        );
        write_bundle(
            &root.join("Frameworks/Codeless.framework"),
            "com.example.codeless",
            None,
        );
        let broken = root.join("Resources.bundle/Broken.framework");
        fs::create_dir_all(&broken).unwrap();
        fs::write(broken.join("Info.plist"), b"not a property list").unwrap();
        fs::write(root.join("Frameworks/libPatch.dylib"), test_macho()).unwrap();

        let bundle = Bundle::open(&root).unwrap();
        let expected_order: Vec<PathBuf> =
            nested.iter().map(|(path, ..)| root.join(path)).collect();
        assert_eq!(signing_order(&bundle), expected_order);

        let mut settings =
            BundleSigningSettings::new("TEAMID", entitlements("com.example.app"), None);
        settings.entitlements_by_bundle_id = nested
            .iter()
            .map(|(_, bundle_id, _)| (bundle_id.to_string(), entitlements(bundle_id)))
            .collect();
        Bundle::open(&root).unwrap().sign(&settings).unwrap();

        let all_bundles = nested
            .iter()
            .map(|(path, bundle_id, executable)| (root.join(path), *bundle_id, *executable))
            .chain([(root.clone(), "com.example.app", "App")]);
        for (path, bundle_id, executable) in all_bundles {
            let executable = path.join(executable);
            let embedded =
                parse_macho_entitlements(&executable, &fs::read(&executable).unwrap()).unwrap();
            assert_eq!(
                embedded,
                Some(entitlements(bundle_id)),
                "{bundle_id} has the wrong entitlements."
            );

            // Every enclosing bundle sealed the final, signed executable: it was signed before them.
            let signed_sha256 = sha2::Sha256::digest(fs::read(&executable).unwrap()).to_vec();
            for parent in path
                .ancestors()
                .skip(1)
                .filter(|parent| parent.starts_with(&root))
            {
                let sealed_path = parent.join(CODE_SIGNATURE_DIR).join(CODE_RESOURCES_FILE);
                if !fs::metadata(&sealed_path).is_ok() {
                    continue;
                }
                let sealed: Dictionary = plist::from_file(&sealed_path).unwrap();
                let relative = code_resources::relative_path(parent, &executable).unwrap();
                let hash2 = sealed["files2"]
                    .as_dictionary()
                    .and_then(|files2| files2.get(&relative))
                    .and_then(Value::as_dictionary)
                    .and_then(|entry| entry.get("hash2"))
                    .and_then(Value::as_data);
                assert_eq!(
                    hash2,
                    Some(signed_sha256.as_slice()),
                    "{relative} is not sealed by {}.",
                    parent.display()
                );
            }
        }

        let sealed: Dictionary =
            plist::from_file(root.join("_CodeSignature/CodeResources")).unwrap();
        let files2 = sealed["files2"].as_dictionary().unwrap();
        assert!(files2.contains_key("Resources.bundle/Info.plist"));
        assert!(files2.contains_key("Frameworks/Codeless.framework/Info.plist"));
        assert!(files2.contains_key("Resources.bundle/Broken.framework/Info.plist"));
        assert!(files2.contains_key("Frameworks/libPatch.dylib"));
        assert!(
            parse_macho_entitlements(
                Path::new("libPatch.dylib"),
                &fs::read(root.join("Frameworks/libPatch.dylib")).unwrap()
            )
            .unwrap()
            .is_some()
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn executables_and_symlinks_cannot_lead_out_of_the_bundle() {
        let root = test_dir("escapes");
        write_bundle(&root, "com.example.app", Some("App"));
        let mut info: Dictionary = plist::from_file(root.join("Info.plist")).unwrap();
        info.insert("CFBundleExecutable".to_string(), "../App".into());
        plist::to_file_xml(root.join("Info.plist"), &info).unwrap();

        // Opening refuses it now; signing used to.
        let settings = BundleSigningSettings::new("TEAMID", Dictionary::new(), None);
        let error = Bundle::open(&root)
            .and_then(|mut bundle| bundle.sign(&settings))
            .unwrap_err();
        assert!(matches!(error, CodeSignError::InvalidBundlePath(_)));

        info.insert("CFBundleExecutable".to_string(), "App".into());
        plist::to_file_xml(root.join("Info.plist"), &info).unwrap();
        let outside = test_dir("escapes-outside");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(CODE_SIGNATURE_DIR)).unwrap();
        let error = Bundle::open(&root).unwrap().sign(&settings).unwrap_err();
        assert!(matches!(error, CodeSignError::InvalidBundlePath(_)));
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);

        fs::remove_file(root.join(CODE_SIGNATURE_DIR)).unwrap();
        fs::rename(root.join("Info.plist"), outside.join("Info.plist")).unwrap();
        std::os::unix::fs::symlink(outside.join("Info.plist"), root.join("Info.plist")).unwrap();
        let error = Bundle::open(&root).unwrap_err();
        assert!(matches!(error, CodeSignError::InvalidBundlePath(_)));

        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn direct_dylibs_are_hashed_from_their_final_signed_contents() {
        let test_root = test_dir("dylib-resources");
        let dylib = test_root.join("Frameworks/Patch.dylib");
        fs::create_dir_all(dylib.parent().unwrap()).unwrap();
        fs::write(&dylib, b"unsigned").unwrap();

        let contents = BundleContents::collect(&test_root, &test_root.join("Main")).unwrap();
        assert_eq!(contents.libraries, vec![dylib.clone()]);
        assert_eq!(contents.resources, vec![dylib.clone()]);

        fs::write(&dylib, b"signed").unwrap();
        let hash = FileHash::of_file(&test_root, &contents.resources[0]).unwrap();
        let expected_sha256: [u8; 32] = sha2::Sha256::digest(b"signed").into();
        assert_eq!(hash.sha256, expected_sha256);

        fs::remove_dir_all(test_root).unwrap();
    }

    #[test]
    fn bundle_signer_uses_inputs_by_path_and_keeps_edits() {
        let root = test_dir("bundle-signer");
        write_bundle(&root, "com.example.app", Some("App"));
        write_bundle(
            &root.join("PlugIns/Runner.xctest"),
            "com.example.app.Runner",
            Some("Runner"),
        );
        write_bundle(
            &root.join("PlugIns/Widget.appex"),
            "com.example.app.Widget",
            Some("Widget"),
        );
        write_bundle(
            &root.join("Frameworks/Kit.framework"),
            "com.example.Kit",
            Some("Kit"),
        );

        let mut bundle = Bundle::open(&root).unwrap();
        let identifiers: Vec<String> = bundle
            .nested()
            .unwrap()
            .iter()
            .map(|nested| nested.identifier().to_string())
            .collect();
        assert_eq!(
            identifiers,
            [
                "com.example.Kit",
                "com.example.app.Runner",
                "com.example.app.Widget",
            ]
        );
        // An edit to the parsed executable is what gets signed.
        let tweak = macho::Dependency {
            kind: macho::DependencyKind::Weak,
            path: String::from("@rpath/Tweak.dylib"),
        };
        bundle
            .executable_mut()
            .unwrap()
            .edit_load_commands(&macho::LoadCommandEdits {
                dependencies: vec![tweak.clone()],
                ..macho::LoadCommandEdits::default()
            })
            .unwrap();

        let signer = BundleSigner {
            identity: SigningIdentity::AdHoc,
            bundles: BTreeMap::from([
                (
                    PathBuf::new(),
                    BundleInputs {
                        entitlements: entitlements("com.example.app"),
                        profile: None,
                    },
                ),
                (
                    PathBuf::from("PlugIns/Runner.xctest"),
                    BundleInputs {
                        entitlements: entitlements("com.example.app.Runner"),
                        profile: None,
                    },
                ),
                (
                    PathBuf::from("PlugIns/Widget.appex"),
                    BundleInputs {
                        entitlements: entitlements("com.example.app.Widget"),
                        profile: None,
                    },
                ),
            ]),
        };
        signer.sign(&mut bundle).unwrap();

        let read =
            |path: PathBuf| parse_macho_entitlements(&path, &fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            read(root.join("App")),
            Some(entitlements("com.example.app"))
        );
        assert_eq!(
            read(root.join("PlugIns/Runner.xctest/Runner")),
            Some(entitlements("com.example.app.Runner"))
        );
        assert_eq!(
            read(root.join("PlugIns/Widget.appex/Widget")),
            Some(entitlements("com.example.app.Widget"))
        );
        // Left out, so signed with no entitlements.
        assert_eq!(
            read(root.join("Frameworks/Kit.framework/Kit")),
            Some(Dictionary::new())
        );
        let signed = MachO::parse(&fs::read(root.join("App")).unwrap()).unwrap();
        assert!(signed.slices()[0].dependencies().unwrap().contains(&tweak));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bundle_signer_refuses_unknown_paths_and_ad_hoc_profiles() {
        let root = test_dir("bundle-signer-refusals");
        write_bundle(&root, "com.example.app", Some("App"));
        let original = fs::read(root.join("App")).unwrap();

        let unknown = BundleSigner {
            identity: SigningIdentity::AdHoc,
            bundles: BTreeMap::from([(
                PathBuf::from("PlugIns/Gone.appex"),
                BundleInputs::default(),
            )]),
        };
        let error = unknown.sign(&mut Bundle::open(&root).unwrap()).unwrap_err();
        assert!(matches!(error, CodeSignError::UnknownBundle(_)));

        let profile = BundleSigner {
            identity: SigningIdentity::AdHoc,
            bundles: BTreeMap::from([(
                PathBuf::new(),
                BundleInputs {
                    entitlements: Dictionary::new(),
                    profile: Some(b"profile".to_vec()),
                },
            )]),
        };
        let error = profile.sign(&mut Bundle::open(&root).unwrap()).unwrap_err();
        assert!(matches!(error, CodeSignError::ProfileWithAdHocSignature(_)));
        // Both were refused before anything was written.
        assert_eq!(fs::read(root.join("App")).unwrap(), original);
        assert!(!root.join(CODE_SIGNATURE_DIR).exists());

        fs::remove_dir_all(root).unwrap();
    }
}
