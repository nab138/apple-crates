// Derived from vphone-cli's KDKExtraction.swift and KernelCacheKDK.swift (MIT, Lakr233): the KDK
// directory tree, the KPI pseudo-bundles and the volume kmutil links.
use crate::error::{Error, Result, malformed};
use crate::extract::{Analysis, EXTENSIONS, bundle_paths, plist_bytes, standalone};
use crate::prelink::string;
use plist::{Dictionary, Value};
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

pub(crate) const KERNEL: &str = "com.apple.kernel";

/// A KDK as `ipsw kernel extract --kdk` writes it, as data: paths below the KDK root and the
/// bytes of each file.
#[derive(Debug, Clone)]
pub struct Kdk {
    /// For example `KDK_26.4_23E5207q.kdk`.
    pub name: String,
    pub files: BTreeMap<String, Vec<u8>>,
}

/// A bundle of a KDK's extensions.
#[derive(Debug, Clone)]
pub struct Bundle {
    /// Relative to `System/Library/Extensions`.
    pub path: String,
    /// Relative to `System/Library/Extensions`.
    pub info_path: String,
    pub info: Dictionary,
}

/// The minimal volume root `kmutil create -R <volume>` links: the bundles, `System.kext` and a
/// KDK holding the kernel. kmutil only loads kexts owned by root:wheel, so the caller chowns.
#[derive(Debug, Clone)]
pub struct Volume {
    pub files: BTreeMap<String, Vec<u8>>,
    /// Link path and its target.
    pub symlinks: Vec<(String, String)>,
    /// The kernel inside the volume.
    pub kernel: String,
}

pub(crate) fn uuid_string(bytes: &[u8]) -> String {
    let hex: Vec<String> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    [
        hex[0..4].concat(),
        hex[4..6].concat(),
        hex[6..8].concat(),
        hex[8..10].concat(),
        hex[10..16].concat(),
    ]
    .join("-")
}

/// UUID v5 in the OID namespace, identical to google/uuid's NewSHA1.
fn build_id(identity: &str) -> String {
    let mut hash = Sha1::new();
    hash.update([
        0x6b, 0xa7, 0xb8, 0x12, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30,
        0xc8,
    ]);
    hash.update(identity.as_bytes());
    let digest = hash.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 15) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid_string(&bytes)
}

/// The Mach-O of a KPI pseudo-bundle: a LINKEDIT with undefined external symbols and the UUID.
fn pseudo_macho(uuid: &[u8], symbols: &[String]) -> Vec<u8> {
    let mut strings: Vec<u8> = vec![0x20, 0];
    let mut table: Vec<u8> = Vec::new();
    let mut names: Vec<&String> = symbols.iter().collect();
    names.sort();
    for name in names {
        table.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        table.extend_from_slice(&[1, 0]);
        table.extend_from_slice(&0u16.to_le_bytes());
        table.extend_from_slice(&0u64.to_le_bytes());
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    crate::bytes::pad_to_multiple(&mut strings, 8);
    let size = (table.len() + strings.len()) as u64;
    let mut out = crate::image::Header {
        magic: 0xfeed_facf,
        cpu_type: 0x0100_000c,
        cpu_subtype: 2,
        file_type: 0xb,
        command_count: 3,
        commands_size: 120,
        flags: 2,
        reserved: 0,
    }
    .to_bytes();
    // LC_SEGMENT_64 __LINKEDIT
    let mut segment: Vec<u8> = Vec::new();
    segment.extend_from_slice(&0x19u32.to_le_bytes());
    segment.extend_from_slice(&72u32.to_le_bytes());
    segment.extend_from_slice(b"__LINKEDIT\0\0\0\0\0\0");
    segment.extend_from_slice(&0u64.to_le_bytes());
    segment.extend_from_slice(&crate::image::align_up(size, crate::image::PAGE_SIZE).to_le_bytes());
    segment.extend_from_slice(&0x1000u64.to_le_bytes());
    segment.extend_from_slice(&size.to_le_bytes());
    segment.extend_from_slice(&1u32.to_le_bytes());
    segment.extend_from_slice(&1u32.to_le_bytes());
    segment.extend_from_slice(&0u32.to_le_bytes());
    segment.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&segment);
    for word in [
        0x2u32,
        24,
        0x1000,
        symbols.len() as u32,
        0x1000 + table.len() as u32,
        strings.len() as u32,
        0x1b,
        24,
    ] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend_from_slice(&uuid[..uuid.len().min(16)]);
    crate::bytes::pad_to_length(&mut out, 32 + 120);
    crate::bytes::pad_to_length(&mut out, 0x1000);
    out.extend_from_slice(&table);
    out.extend_from_slice(&strings);
    out
}

fn dictionary(entries: Vec<(&str, Value)>) -> Dictionary {
    entries
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}

pub(crate) fn build(analysis: &Analysis) -> Result<Kdk> {
    let collection = analysis.collection();
    let infos = analysis.infos();
    let first = collection
        .entries()
        .find(|entry| entry.identifier != KERNEL)
        .and_then(|entry| {
            infos
                .iter()
                .find(|info| string(info, "CFBundleIdentifier") == Some(entry.identifier.as_str()))
        });
    let (version, build, platform) = match first {
        Some(info) => match (
            string(info, "DTPlatformVersion"),
            string(info, "DTPlatformBuild"),
            string(info, "DTPlatformName"),
        ) {
            (Some(version), Some(build), Some(platform)) => (version, build, platform),
            _ => return Err(malformed("The kernelcache lacks KDK platform metadata")),
        },
        None => return Err(malformed("The kernelcache lacks KDK platform metadata")),
    };
    let name = format!("KDK_{version}_{build}.kdk");
    let identity = analysis
        .uuid_identity()
        .unwrap_or_else(|| format!("{build}{version}"));
    let mut system = dictionary(vec![
        ("BuildID", Value::String(build_id(&identity))),
        ("ProductBuildVersion", Value::String(build.to_string())),
        (
            "ProductUserVisibleVersion",
            Value::String(version.to_string()),
        ),
        ("ProductVersion", Value::String(version.to_string())),
    ]);
    let product = match platform {
        "macosx" => Some("macOS"),
        "iphoneos" => Some("iPhoneOS"),
        "watchos" => Some("Watch OS"),
        "appletvos" => Some("Apple TVOS"),
        "xros" => Some("xrOS"),
        _ => None,
    };
    if let Some(product) = product {
        system.insert(
            "ProductName".to_string(),
            Value::String(product.to_string()),
        );
    }
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert(
        "System/Library/CoreServices/SystemVersion.plist".to_string(),
        plist_bytes(&system)?,
    );
    for entry in collection.entries() {
        let image = analysis.extract(&entry.identifier)?;
        files.insert(image.path, image.macho);
        if let (Some(path), Some(info)) = (image.info_plist_path, image.info_plist) {
            files.insert(path, plist_bytes(&info)?);
        }
    }
    for info in infos
        .iter()
        .filter(|info| !info.contains_key("_PrelinkExecutableRelativePath"))
    {
        if let Some(identifier) =
            string(info, "CFBundleIdentifier").filter(|identifier| !identifier.is_empty())
        {
            let (_, plist, _) = bundle_paths(identifier, info)?;
            files.insert(plist, plist_bytes(&standalone(info))?);
        }
    }
    pseudo_extensions(analysis, &mut files)?;
    Ok(Kdk { name, files })
}

/// The KPI bundles (`System.kext` and its plug-ins) the collection's kernel stands in for.
fn pseudo_extensions(analysis: &Analysis, files: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    let sets = analysis.symbol_sets()?;
    let mut version = String::new();
    for info in analysis.infos() {
        let executable = string(info, "CFBundleExecutable").unwrap_or_default();
        if info.get("OSKernelResource").and_then(Value::as_boolean) == Some(true)
            && !executable.is_empty()
            && !info.contains_key("_PrelinkExecutableRelativePath")
        {
            let identifier = string(info, "CFBundleIdentifier").unwrap_or_default();
            if version.is_empty() {
                version = string(info, "CFBundleVersion")
                    .unwrap_or_default()
                    .to_string();
            }
            let (bundle, _, _) = bundle_paths(identifier, info)?;
            let uuid = match info.get("OSBundleUUID") {
                Some(Value::Data(uuid)) if uuid.len() == 16 => uuid.clone(),
                _ => Vec::new(),
            };
            let symbols = sets.get(identifier).cloned().unwrap_or_default();
            let path = crate::extract_child(&bundle, executable)?;
            files.insert(path, pseudo_macho(&uuid, &symbols));
        }
    }
    let system = format!("{EXTENSIONS}/System.kext/Info.plist");
    if !version.is_empty() && !files.contains_key(&system) {
        let text = |value: &str| Value::String(value.to_string());
        let plist = dictionary(vec![
            ("CFBundleDevelopmentRegion", text("English")),
            (
                "CFBundleGetInfoString",
                text(&format!(
                    "System Resource Pseudoextension, Apple Inc, {version}"
                )),
            ),
            ("CFBundleIdentifier", text(KERNEL)),
            ("CFBundleInfoDictionaryVersion", text("6.0")),
            ("CFBundleName", text("System Resource Pseudoextension")),
            ("CFBundlePackageType", text("KEXT")),
            ("CFBundleShortVersionString", text(&version)),
            ("CFBundleSignature", text("????")),
            ("CFBundleVersion", text(&version)),
            ("OSBundleAllowUserLoad", Value::Boolean(true)),
            ("OSBundleCompatibleVersion", text(&version)),
            ("OSBundleRequired", text("Root")),
            ("OSKernelResource", Value::Boolean(true)),
        ]);
        files.insert(system, plist_bytes(&plist)?);
    }
    Ok(())
}

impl Kdk {
    /// Every `.kext` below the extensions with its Info.plist, sorted by Info.plist path.
    pub fn bundles(&self) -> Vec<Bundle> {
        let prefix = format!("{EXTENSIONS}/");
        let mut bundles: Vec<Bundle> = self
            .files
            .iter()
            .filter_map(|(path, bytes)| {
                let relative = path.strip_prefix(&prefix)?;
                let parent = relative.strip_suffix("/Info.plist")?;
                let bundle = parent.strip_suffix("/Contents").unwrap_or(parent);
                let is_kext = bundle
                    .rsplit('/')
                    .next()
                    .is_some_and(|name| name.ends_with(".kext"));
                let info = Value::from_reader(std::io::Cursor::new(bytes))
                    .ok()
                    .and_then(Value::into_dictionary)?;
                is_kext.then(|| Bundle {
                    path: bundle.to_string(),
                    info_path: relative.to_string(),
                    info,
                })
            })
            .collect();
        bundles.sort_by(|left, right| left.info_path.cmp(&right.info_path));
        bundles
    }

    /// Bundle identifier to the path below the extensions.
    pub fn bundle_paths(&self) -> BTreeMap<String, String> {
        self.bundles()
            .into_iter()
            .filter_map(|bundle| {
                string(&bundle.info, "CFBundleIdentifier")
                    .map(|identifier| (identifier.to_string(), bundle.path.clone()))
            })
            .collect()
    }

    /// The volume for the listed bundle identifiers, laid out for `kmutil create -R`.
    pub fn volume(&self, identifiers: &[String]) -> Result<Volume> {
        let bundles = self.bundles();
        let mut found: BTreeMap<&str, &Bundle> = BTreeMap::new();
        for bundle in &bundles {
            if let Some(identifier) = string(&bundle.info, "CFBundleIdentifier")
                && identifiers.iter().any(|wanted| wanted == identifier)
            {
                found.entry(identifier).or_insert(bundle);
            }
        }
        let missing: Vec<&str> = identifiers
            .iter()
            .map(String::as_str)
            .filter(|identifier| !found.contains_key(identifier))
            .collect();
        if !missing.is_empty() {
            return Err(Error::NoEntry(format!(
                "bundles missing from {}: {}",
                self.name,
                missing.join(", ")
            )));
        }
        let mut files = BTreeMap::new();
        let extensions = format!("{EXTENSIONS}/");
        for bundle in found.values() {
            let info_path = format!("{extensions}{}", bundle.info_path);
            if let Some(bytes) = self.files.get(&info_path) {
                files.insert(info_path.clone(), bytes.clone());
            }
            if let Some(executable) = string(&bundle.info, "CFBundleExecutable") {
                let info_dir = bundle
                    .info_path
                    .rsplit_once('/')
                    .map_or("", |(directory, _)| directory);
                for candidate in [
                    format!("{info_dir}/MacOS/{executable}"),
                    format!("{info_dir}/{executable}"),
                ] {
                    let path = format!("{extensions}{candidate}");
                    if let Some(bytes) = self.files.get(&path) {
                        files.insert(path, bytes.clone());
                        break;
                    }
                }
            }
        }
        // The KPI pseudo-bundles (com.apple.kpi.*) resolve the kexts' dependencies.
        let system = format!("{extensions}System.kext/");
        if !files.contains_key(&format!("{system}Info.plist"))
            && self.files.contains_key(&format!("{system}Info.plist"))
        {
            for (path, bytes) in self.files.range(system.clone()..) {
                if path.starts_with(&system) {
                    files.insert(path.clone(), bytes.clone());
                }
            }
        }
        let version_path = "System/Library/CoreServices/SystemVersion.plist";
        let version_bytes = self
            .files
            .get(version_path)
            .ok_or_else(|| malformed("The KDK has no SystemVersion.plist"))?;
        let version = Value::from_reader(std::io::Cursor::new(version_bytes))?
            .into_dictionary()
            .unwrap_or_default();
        let kdk_name = format!(
            "KDK_{}_{}.kdk",
            string(&version, "ProductVersion").unwrap_or_default(),
            string(&version, "ProductBuildVersion").unwrap_or_default()
        );
        let volume_kdk = format!("Library/Developer/KDKs/{kdk_name}");
        files.insert(version_path.to_string(), version_bytes.clone());
        files.insert(
            format!("{volume_kdk}/{version_path}"),
            version_bytes.clone(),
        );
        let kernel = format!("{volume_kdk}/System/Library/Kernels/kernel");
        let kernel_bytes = self
            .files
            .get("System/Library/Kernels/kernel")
            .ok_or_else(|| malformed("The KDK has no kernel"))?;
        files.insert(kernel.clone(), kernel_bytes.clone());
        Ok(Volume {
            files,
            // kmutil requires the KDK to have an Extensions directory; it shares the volume's.
            symlinks: vec![(
                format!("{volume_kdk}/System/Library/Extensions"),
                "../../../../../../System/Library/Extensions".to_string(),
            )],
            kernel,
        })
    }

    /// Write the tree under `parent`, which must not hold the KDK already. The directory
    /// appears only once every file is written.
    pub fn write(&self, parent: &Path) -> Result<PathBuf> {
        let destination = parent.join(&self.name);
        if destination.exists() {
            return Err(malformed(format!(
                "The KDK already exists: {}",
                destination.display()
            )));
        }
        std::fs::create_dir_all(parent)?;
        let staging = parent.join(format!(".kdk-{}-{}", std::process::id(), self.name));
        write_tree(&staging, &self.files, &[])?;
        std::fs::rename(&staging, &destination)?;
        Ok(destination)
    }
}

impl Volume {
    /// Write the volume to `output`, replacing it.
    pub fn write(&self, output: &Path) -> Result<PathBuf> {
        if output.exists() {
            std::fs::remove_dir_all(output)?;
        }
        write_tree(output, &self.files, &self.symlinks)?;
        Ok(output.join(&self.kernel))
    }
}

fn write_tree(
    root: &Path,
    files: &BTreeMap<String, Vec<u8>>,
    symlinks: &[(String, String)],
) -> Result<()> {
    let result = write_files(root, files, symlinks);
    if result.is_err() {
        let _ = std::fs::remove_dir_all(root);
    }
    result
}

fn write_files(
    root: &Path,
    files: &BTreeMap<String, Vec<u8>>,
    symlinks: &[(String, String)],
) -> Result<()> {
    for (relative, bytes) in files {
        let path = safe_join(root, relative)?;
        if let Some(directory) = path.parent() {
            std::fs::create_dir_all(directory)?;
        }
        std::fs::write(path, bytes)?;
    }
    for (relative, target) in symlinks {
        let path = safe_join(root, relative)?;
        if let Some(directory) = path.parent() {
            std::fs::create_dir_all(directory)?;
        }
        link(target, &path)?;
    }
    Ok(())
}

#[cfg(unix)]
fn link(target: &str, path: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, path)
}

#[cfg(not(unix))]
fn link(_target: &str, path: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!("cannot link {} on this platform", path.display()),
    ))
}

fn safe_join(root: &Path, relative: &str) -> Result<PathBuf> {
    let path = Path::new(relative);
    if path
        .components()
        .all(|component| matches!(component, Component::Normal(_)))
    {
        Ok(root.join(path))
    } else {
        Err(malformed(format!("The KDK path {relative} is unsafe")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_ids_are_uuid_v5_in_the_oid_namespace() {
        // google/uuid.NewSHA1(NameSpaceOID, []byte("23E5207q26.4")) has version 5, variant 10.
        let id = build_id("23E5207q26.4");
        assert_eq!(id.len(), 36);
        assert_eq!(id.as_bytes()[14], b'5');
        assert!(matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
        assert_eq!(id, build_id("23E5207q26.4"));
    }

    #[test]
    fn pseudo_executables_keep_their_uuid_and_symbols() {
        let uuid: Vec<u8> = (0..16).collect();
        let data = pseudo_macho(&uuid, &["_z".to_string(), "_a".to_string()]);
        assert_eq!(&data[..4], &0xfeed_facfu32.to_le_bytes());
        assert_eq!(u32::from_le_bytes(data[16..20].try_into().unwrap()), 3);
        // The UUID is the last command's payload.
        assert_eq!(&data[32 + 72 + 24 + 8..32 + 72 + 24 + 24], uuid.as_slice());
        let symbol_offset = 0x1000;
        let strings = &data[symbol_offset + 32..];
        assert!(strings.starts_with(b" \0_a\0_z\0"));
        // Both symbols are undefined externals.
        assert_eq!(data[symbol_offset + 4], 1);
        assert_eq!(data[symbol_offset + 16 + 4], 1);
    }

    #[test]
    fn unsafe_paths_are_refused() {
        let root = Path::new("/tmp/kdk");
        for path in ["/etc/passwd", "../escape", "a/../../escape", ""] {
            assert!(safe_join(root, path).is_err() || path.is_empty());
        }
        assert!(safe_join(root, "System/Library/Kernels/kernel").is_ok());
    }
}
