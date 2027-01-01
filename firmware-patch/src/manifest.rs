// Ports FirmwarePatcher/Manifest/FirmwareManifest.swift (the hybrid BuildManifest.plist/Restore.plist
// writer, "fw manifest") and FirmwarePatcher/Manifest/ManifestHashPatcher.swift (the digest rehash).
//
// `generate` merges a cloudOS boot chain (vresearch101ap) with vphone600 runtime components and the
// iPhone OS images into one DFU erase-install build identity, and writes the hybrid BuildManifest and
// Restore plists. `patch` is the ManifestHashPatcher: it rewrites those digests to match the files
// the restore-image steps produced. Everything is plist manipulation through the `plist` crate, and
// written byte-for-byte as CoreFoundation does through `crate::plist_xml`.

use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;
use crate::device_tree::{Family, GuestDevice};
use crate::record::PatchRecord;
use plist::{Dictionary, Value};
use sha2::{Digest, Sha384};
use std::path::{Path, PathBuf};

const COMPONENT: &str = "Manifest";
/// `FirmwareRestoreImagePatchSet.digestRehash`, the one ManifestHashPatcher record's ID.
const DIGEST_REHASH_PATCH: &str = "filesystem-exp-digest_rehash";
/// Where a board-presenting guest's installed device tree is kept (`FirmwareManifest.guestDeviceTreePath`).
pub const GUEST_DEVICE_TREE_PATH: &str = "Firmware/all_flash/DeviceTree.vphone600ap.guest.im4p";
/// `FirmwareManifest.osEnvironmentKey`: the identity key buildEraseIdentity drops.
const OS_ENVIRONMENT_KEY: &str = "Ap,OSEnvironment";

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("File not found: {0}")]
    FileNotFound(String),
    #[error("Invalid plist: {0}")]
    InvalidPlist(String),
    #[error("Unable to find the {0}.")]
    IdentityNotFound(String),
    #[error("Missing required key: {0}")]
    MissingKey(String),
}

impl From<ManifestError> for PatchError {
    fn from(error: ManifestError) -> PatchError {
        PatchError::Message {
            component: COMPONENT,
            message: error.to_string(),
        }
    }
}

type Result<T> = std::result::Result<T, ManifestError>;

// MARK: - Plist helpers

fn load_plist(url: &Path) -> Result<Dictionary> {
    if !url.exists() {
        return Err(ManifestError::FileNotFound(url.display().to_string()));
    }
    Value::from_file(url)
        .ok()
        .and_then(|value| value.into_dictionary())
        .ok_or_else(|| ManifestError::InvalidPlist(url.display().to_string()))
}

fn parse_plist(blob: &[u8], label: &str) -> Result<Dictionary> {
    Value::from_reader(std::io::Cursor::new(blob))
        .ok()
        .and_then(|value| value.into_dictionary())
        .ok_or_else(|| ManifestError::InvalidPlist(label.to_string()))
}

fn write_plist(dict: &Dictionary, url: &Path) -> Result<()> {
    let bytes = crate::plist_xml::to_xml(&Value::Dictionary(dict.clone()));
    std::fs::write(url, bytes).map_err(|_| ManifestError::FileNotFound(url.display().to_string()))
}

fn dict<'a>(value: &'a Value, key: &str) -> Option<&'a Dictionary> {
    value.as_dictionary()?.get(key)?.as_dictionary()
}

fn string(value: &Value, key: &str) -> Option<String> {
    value
        .as_dictionary()?
        .get(key)?
        .as_string()
        .map(str::to_string)
}

fn identities(manifest: &Dictionary, label: &str) -> Result<Vec<Dictionary>> {
    manifest
        .get("BuildIdentities")
        .and_then(Value::as_array)
        .map(|array| {
            array
                .iter()
                .filter_map(|value| value.as_dictionary().cloned())
                .collect()
        })
        .ok_or_else(|| ManifestError::MissingKey(format!("BuildIdentities in {label}")))
}

// MARK: - Identity discovery

/// Whether a build identity is a research variant (`FirmwareManifest.isResearch`).
fn is_research(identity: &Dictionary) -> bool {
    let value = Value::Dictionary(identity.clone());
    for component in ["LLB", "iBSS", "iBEC"] {
        let path = dict(&value, "Manifest")
            .and_then(|manifest| manifest.get(component))
            .and_then(Value::as_dictionary)
            .and_then(|entry| entry.get("Info"))
            .and_then(Value::as_dictionary)
            .and_then(|info| info.get("Path"))
            .and_then(Value::as_string)
            .unwrap_or_default();
        if path.is_empty() {
            continue;
        }
        let last = path.rsplit('/').next().unwrap_or(path);
        let parts: Vec<&str> = last.split('.').collect();
        if parts.len() == 4 {
            return parts[2].contains("RESEARCH");
        }
    }
    let variant = dict(&value, "Info")
        .and_then(|info| info.get("Variant"))
        .and_then(Value::as_string)
        .unwrap_or_default();
    variant.to_lowercase().contains("research")
}

fn info_string(identity: &Dictionary, key: &str) -> String {
    identity
        .get("Info")
        .and_then(Value::as_dictionary)
        .and_then(|info| info.get(key))
        .and_then(Value::as_string)
        .unwrap_or_default()
        .to_string()
}

/// Release and research identity indices for `device_class` (`FirmwareManifest.findCloudOS`).
fn find_cloud_os(identities: &[Dictionary], device_class: &str) -> Result<(usize, usize)> {
    let mut release = None;
    let mut research = None;
    for (index, identity) in identities.iter().enumerate() {
        if info_string(identity, "DeviceClass") != device_class {
            continue;
        }
        if is_research(identity) {
            research.get_or_insert(index);
        } else {
            release.get_or_insert(index);
        }
    }
    let release = release.ok_or_else(|| {
        ManifestError::IdentityNotFound(format!(
            "release identity for {device_class} in the cloudOS BuildManifest"
        ))
    })?;
    let research = research.ok_or_else(|| {
        ManifestError::IdentityNotFound(format!(
            "research identity for {device_class} in the cloudOS BuildManifest"
        ))
    })?;
    Ok((release, research))
}

/// The runtime (device tree, SEP, kernel) source: vphone600ap's, or the research board when a cloudOS
/// has no vphone600 components (`FirmwareManifest.findRuntime`).
fn find_runtime(identities: &[Dictionary], research_board: (usize, usize)) -> (usize, usize) {
    find_cloud_os(identities, "vphone600ap").unwrap_or(research_board)
}

/// The first iPhone erase identity, preferring `device_class` (`FirmwareManifest.findIPhoneErase`).
fn find_iphone_erase(identities: &[Dictionary], device_class: &str) -> Result<usize> {
    let mut first = None;
    for (index, identity) in identities.iter().enumerate() {
        let variant = info_string(identity, "Variant").to_lowercase();
        if variant.contains("research")
            || variant.contains("upgrade")
            || variant.contains("recovery")
        {
            continue;
        }
        if info_string(identity, "DeviceClass").to_lowercase() == device_class.to_lowercase() {
            return Ok(index);
        }
        first.get_or_insert(index);
    }
    first.ok_or_else(|| {
        ManifestError::IdentityNotFound("erase identity in the iPhone BuildManifest".to_string())
    })
}

/// Deep-copy one Manifest entry of an identity (`FirmwareManifest.entry`).
fn entry(identities: &[Dictionary], index: usize, key: &str) -> Result<Value> {
    identities[index]
        .get("Manifest")
        .and_then(Value::as_dictionary)
        .and_then(|manifest| manifest.get(key))
        .cloned()
        .ok_or_else(|| ManifestError::MissingKey(format!("{key} in identity #{index}")))
}

// MARK: - Build identity construction

/// Build the single DFU erase identity (`FirmwareManifest.buildEraseIdentity`).
#[allow(clippy::too_many_arguments)]
fn build_erase_identity(
    cloud: &[Dictionary],
    iphone: &[Dictionary],
    prod: usize,
    res: usize,
    vp: usize,
    vpr: usize,
    i_erase: usize,
) -> Result<Dictionary> {
    let mut bi = cloud[prod].clone();
    bi.insert("Manifest".to_string(), Value::Dictionary(Dictionary::new()));
    bi.insert("Ap,ProductType".to_string(), "ComputeModule14,2".into());
    bi.insert("Ap,Target".to_string(), "VRESEARCH101AP".into());
    bi.insert("Ap,TargetType".to_string(), "vresearch101".into());
    bi.insert("ApBoardID".to_string(), "0x90".into());
    bi.insert("ApChipID".to_string(), "0xFE01".into());
    bi.insert("ApSecurityDomain".to_string(), "0x01".into());

    // The iOS userland boots only once `filesystem-exp-trusted_darwinos` restores the environment.
    bi.remove(OS_ENVIRONMENT_KEY);

    for key in ["NeRDEpoch", "RestoreAttestationMode"] {
        bi.remove(key);
        if let Some(info) = bi.get_mut("Info").and_then(Value::as_dictionary_mut) {
            info.remove(key);
        }
    }

    if let Some(info) = bi.get_mut("Info").and_then(Value::as_dictionary_mut) {
        info.insert("FDRSupport".to_string(), false.into());
        info.insert(
            "Variant".to_string(),
            "Darwin Cloud Customer Erase Install (IPSW)".into(),
        );
        let mut contents = Dictionary::new();
        for (key, value) in [
            ("BasebandFirmware", "Release"),
            ("DCP", "DarwinProduction"),
            ("DFU", "DarwinProduction"),
            ("Firmware", "DarwinProduction"),
            ("InitiumBaseband", "Production"),
            ("InstalledKernelCache", "Production"),
            ("InstalledSPTM", "Production"),
            ("OS", "Production"),
            ("RestoreKernelCache", "Production"),
            ("RestoreRamDisk", "Production"),
            ("RestoreSEP", "DarwinProduction"),
            ("RestoreSPTM", "Production"),
            ("SEP", "DarwinProduction"),
            ("VinylFirmware", "Release"),
        ] {
            contents.insert(key.to_string(), value.into());
        }
        info.insert("VariantContents".to_string(), Value::Dictionary(contents));
    }

    let mut manifest = Dictionary::new();
    // Boot chain (vresearch101 — matches DFU hardware).
    manifest.insert("LLB".to_string(), entry(cloud, prod, "LLB")?);
    manifest.insert("iBSS".to_string(), entry(cloud, prod, "iBSS")?);
    manifest.insert("iBEC".to_string(), entry(cloud, prod, "iBEC")?);
    manifest.insert("iBoot".to_string(), entry(cloud, res, "iBoot")?);
    // Security monitors.
    manifest.insert(
        "Ap,RestoreSecurePageTableMonitor".to_string(),
        entry(cloud, prod, "Ap,RestoreSecurePageTableMonitor")?,
    );
    manifest.insert(
        "Ap,RestoreTrustedExecutionMonitor".to_string(),
        entry(cloud, prod, "Ap,RestoreTrustedExecutionMonitor")?,
    );
    manifest.insert(
        "Ap,SecurePageTableMonitor".to_string(),
        entry(cloud, prod, "Ap,SecurePageTableMonitor")?,
    );
    manifest.insert(
        "Ap,TrustedExecutionMonitor".to_string(),
        entry(cloud, res, "Ap,TrustedExecutionMonitor")?,
    );
    // Device tree (vphone600ap — MKB dt=1 for keybag-less boot).
    manifest.insert("DeviceTree".to_string(), entry(cloud, vp, "DeviceTree")?);
    manifest.insert(
        "RestoreDeviceTree".to_string(),
        entry(cloud, vp, "RestoreDeviceTree")?,
    );
    // SEP (vphone600).
    manifest.insert("SEP".to_string(), entry(cloud, vp, "SEP")?);
    manifest.insert("RestoreSEP".to_string(), entry(cloud, vp, "RestoreSEP")?);
    // Kernel (vphone600, patched by fw patch).
    manifest.insert("KernelCache".to_string(), entry(cloud, vpr, "KernelCache")?);
    manifest.insert(
        "RestoreKernelCache".to_string(),
        entry(cloud, vp, "RestoreKernelCache")?,
    );
    // Recovery mode, which vphone600ap carries and the research board may not.
    if let Ok(recovery) = entry(cloud, vp, "RecoveryMode") {
        manifest.insert("RecoveryMode".to_string(), recovery);
    }
    // CloudOS erase ramdisk.
    manifest.insert(
        "RestoreRamDisk".to_string(),
        entry(cloud, prod, "RestoreRamDisk")?,
    );
    manifest.insert(
        "RestoreTrustCache".to_string(),
        entry(cloud, prod, "RestoreTrustCache")?,
    );
    // iPhone OS image.
    manifest.insert(
        "Ap,SystemVolumeCanonicalMetadata".to_string(),
        entry(iphone, i_erase, "Ap,SystemVolumeCanonicalMetadata")?,
    );
    manifest.insert("OS".to_string(), entry(iphone, i_erase, "OS")?);
    manifest.insert(
        "StaticTrustCache".to_string(),
        entry(iphone, i_erase, "StaticTrustCache")?,
    );
    manifest.insert(
        "SystemVolume".to_string(),
        entry(iphone, i_erase, "SystemVolume")?,
    );

    bi.insert("Manifest".to_string(), Value::Dictionary(manifest));
    Ok(bi)
}

/// Hashes the unchanged guest components for a tvOS hybrid ticket (`normalizeGuestComponentDigests`).
/// Other families keep their entries unchanged.
fn normalize_guest_component_digests(
    mut identity: Dictionary,
    device: &GuestDevice,
    restore_dir: &Path,
) -> Result<Dictionary> {
    if device.family != Family::AppleTV {
        return Ok(identity);
    }
    let mut manifest = identity
        .get("Manifest")
        .and_then(Value::as_dictionary)
        .cloned()
        .ok_or_else(|| {
            ManifestError::MissingKey("Manifest in the hybrid build identity".to_string())
        })?;
    for name in [
        "Ap,SystemVolumeCanonicalMetadata",
        "OS",
        "StaticTrustCache",
        "SystemVolume",
    ] {
        let mut component = manifest
            .get(name)
            .and_then(Value::as_dictionary)
            .cloned()
            .ok_or_else(|| ManifestError::MissingKey(format!("Safe Path for {name}")))?;
        let path = component
            .get("Info")
            .and_then(Value::as_dictionary)
            .and_then(|info| info.get("Path"))
            .and_then(Value::as_string)
            .ok_or_else(|| ManifestError::MissingKey(format!("Path for {name}")))?
            .to_string();
        let data = std::fs::read(restore_dir.join(&path))
            .map_err(|_| ManifestError::FileNotFound(path.clone()))?;
        component.insert(
            "Digest".to_string(),
            Value::Data(Sha384::digest(&data).to_vec()),
        );
        manifest.insert(name.to_string(), Value::Dictionary(component));
    }
    identity.insert("Manifest".to_string(), Value::Dictionary(manifest));
    Ok(identity)
}

/// Points a board-presenting guest's installed `DeviceTree` at a copy of the vphone600 tree
/// (`separateGuestDeviceTree`). An XS Max identity is returned unchanged.
fn separate_guest_device_tree(
    device: &GuestDevice,
    identity: Dictionary,
    restore_dir: &Path,
) -> Result<Dictionary> {
    if !device.presents_board() {
        return Ok(identity);
    }
    let mut manifest = identity
        .get("Manifest")
        .and_then(Value::as_dictionary)
        .cloned()
        .ok_or_else(|| {
            ManifestError::MissingKey("DeviceTree in the hybrid build identity".to_string())
        })?;
    let mut device_tree = manifest
        .get("DeviceTree")
        .and_then(Value::as_dictionary)
        .cloned()
        .ok_or_else(|| {
            ManifestError::MissingKey("DeviceTree in the hybrid build identity".to_string())
        })?;
    let mut info = device_tree
        .get("Info")
        .and_then(Value::as_dictionary)
        .cloned()
        .ok_or_else(|| {
            ManifestError::MissingKey("DeviceTree in the hybrid build identity".to_string())
        })?;
    let path = info
        .get("Path")
        .and_then(Value::as_string)
        .ok_or_else(|| {
            ManifestError::MissingKey("DeviceTree in the hybrid build identity".to_string())
        })?
        .to_string();
    let source = restore_dir.join(&path);
    let destination = restore_dir.join(GUEST_DEVICE_TREE_PATH);
    if !source.exists() {
        return Err(ManifestError::FileNotFound(source.display().to_string()));
    }
    if destination.exists() {
        let _ = std::fs::remove_file(&destination);
    }
    std::fs::copy(&source, &destination)
        .map_err(|_| ManifestError::FileNotFound(destination.display().to_string()))?;
    info.insert("Path".to_string(), GUEST_DEVICE_TREE_PATH.into());
    device_tree.insert("Info".to_string(), Value::Dictionary(info));
    manifest.insert("DeviceTree".to_string(), Value::Dictionary(device_tree));
    let mut separated = identity;
    separated.insert("Manifest".to_string(), Value::Dictionary(manifest));
    Ok(separated)
}

// MARK: - Restore.plist

fn build_restore_plist(
    cloud_rp: &Dictionary,
    iphone_rp: &Dictionary,
    board_config: &str,
) -> Result<Dictionary> {
    let iphone_map = iphone_rp
        .get("DeviceMap")
        .and_then(Value::as_array)
        .filter(|array| !array.is_empty())
        .ok_or_else(|| {
            ManifestError::MissingKey("DeviceMap in iPhone Restore.plist".to_string())
        })?;
    let cloud_map = cloud_rp
        .get("DeviceMap")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ManifestError::MissingKey("DeviceMap in cloudOS Restore.plist".to_string())
        })?;

    let guest_entry = iphone_map
        .iter()
        .find(|entry| {
            string(entry, "BoardConfig").map(|value| value.to_lowercase())
                == Some(board_config.to_lowercase())
        })
        .cloned()
        .unwrap_or_else(|| iphone_map[0].clone());
    let mut device_map = vec![guest_entry];
    for entry in cloud_map {
        if let Some(config) = string(entry, "BoardConfig")
            && (config == "vphone600ap" || config == "vresearch101ap")
        {
            device_map.push(entry.clone());
        }
    }

    let iphone_type_ids = iphone_rp
        .get("SupportedProductTypeIDs")
        .and_then(Value::as_dictionary)
        .ok_or_else(|| ManifestError::MissingKey("SupportedProductTypeIDs".to_string()))?;
    let cloud_type_ids = cloud_rp
        .get("SupportedProductTypeIDs")
        .and_then(Value::as_dictionary)
        .ok_or_else(|| ManifestError::MissingKey("SupportedProductTypeIDs".to_string()))?;
    let mut merged_type_ids = Dictionary::new();
    for category in ["DFU", "Recovery"] {
        let mut list: Vec<Value> = iphone_type_ids
            .get(category)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        list.extend(
            cloud_type_ids
                .get(category)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        );
        merged_type_ids.insert(category.to_string(), Value::Array(list));
    }

    let mut product_types: Vec<Value> = iphone_rp
        .get("SupportedProductTypes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    product_types.extend(
        cloud_rp
            .get("SupportedProductTypes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
    );

    let sys_restore_fs = iphone_rp
        .get("SystemRestoreImageFileSystems")
        .cloned()
        .ok_or_else(|| {
            ManifestError::MissingKey(
                "SystemRestoreImageFileSystems in iPhone Restore.plist".to_string(),
            )
        })?;

    let mut restore = Dictionary::new();
    if let Some(value) = cloud_rp.get("ProductBuildVersion") {
        restore.insert("ProductBuildVersion".to_string(), value.clone());
    }
    if let Some(value) = cloud_rp.get("ProductVersion") {
        restore.insert("ProductVersion".to_string(), value.clone());
    }
    restore.insert("DeviceMap".to_string(), Value::Array(device_map));
    restore.insert(
        "SupportedProductTypeIDs".to_string(),
        Value::Dictionary(merged_type_ids),
    );
    restore.insert(
        "SupportedProductTypes".to_string(),
        Value::Array(product_types),
    );
    restore.insert("SystemRestoreImageFileSystems".to_string(), sys_restore_fs);
    Ok(restore)
}

// MARK: - Public API

/// Generate the hybrid BuildManifest.plist and Restore.plist in `iphone_dir` from the iPhone and
/// cloudOS restore trees (`FirmwareManifest.generate`). The caller resolves `device`.
pub fn generate(iphone_dir: &Path, cloudos_dir: &Path, device: &GuestDevice) -> Result<()> {
    let cloud_bm = load_plist(&cloudos_dir.join("BuildManifest.plist"))?;
    let iphone_bm = load_plist(&iphone_dir.join("BuildManifest.plist"))?;
    let cloud_rp = load_plist(&cloudos_dir.join("Restore.plist"))?;
    let iphone_rp = load_plist(&iphone_dir.join("Restore.plist"))?;

    let cloud_identities = identities(&cloud_bm, "cloudOS BuildManifest")?;
    let iphone_identities = identities(&iphone_bm, "iPhone BuildManifest")?;

    let (prod, res) = find_cloud_os(&cloud_identities, "vresearch101ap")?;
    let (vp, vpr) = find_runtime(&cloud_identities, (prod, res));
    let i_erase = find_iphone_erase(&iphone_identities, &device.device_class)?;

    let source_identity = build_erase_identity(
        &cloud_identities,
        &iphone_identities,
        prod,
        res,
        vp,
        vpr,
        i_erase,
    )?;
    let build_identity = normalize_guest_component_digests(source_identity, device, iphone_dir)?;
    let guest_identity = separate_guest_device_tree(device, build_identity, iphone_dir)?;

    let mut build_manifest = Dictionary::new();
    build_manifest.insert(
        "BuildIdentities".to_string(),
        Value::Array(vec![Value::Dictionary(guest_identity)]),
    );
    for key in ["ManifestVersion", "ProductBuildVersion", "ProductVersion"] {
        if let Some(value) = cloud_bm.get(key) {
            build_manifest.insert(key.to_string(), value.clone());
        }
    }
    build_manifest.insert(
        "SupportedProductTypes".to_string(),
        Value::Array(vec!["iPhone99,11".into()]),
    );

    let restore = build_restore_plist(&cloud_rp, &iphone_rp, &device.device_class)?;

    write_plist(&build_manifest, &iphone_dir.join("BuildManifest.plist"))?;
    write_plist(&restore, &iphone_dir.join("Restore.plist"))?;
    Ok(())
}

/// Resolve a component's file path from a restore tree's BuildManifest.plist
/// (`FirmwarePipeline.manifestComponentPath`): every build identity must name the same relative path.
pub fn manifest_component_path(component: &str, restore_dir: &Path) -> Result<String> {
    let manifest = load_plist(&restore_dir.join("BuildManifest.plist"))?;
    let build_identities = identities(&manifest, "BuildManifest.plist")?;
    let mut paths: Vec<String> = build_identities
        .iter()
        .filter_map(|identity| {
            identity
                .get("Manifest")
                .and_then(Value::as_dictionary)
                .and_then(|manifest| manifest.get(component))
                .and_then(Value::as_dictionary)
                .and_then(|entry| entry.get("Info"))
                .and_then(Value::as_dictionary)
                .and_then(|info| info.get("Path"))
                .and_then(Value::as_string)
                .map(str::to_string)
        })
        .collect();
    paths.sort();
    paths.dedup();
    match paths.as_slice() {
        [path] if is_plain_relative_path(path) => Ok(path.clone()),
        [path] => Err(ManifestError::InvalidPlist(format!(
            "BuildManifest.plist has unsafe {component} path: {path}"
        ))),
        _ => Err(ManifestError::InvalidPlist(format!(
            "BuildManifest.plist names {} distinct {component} paths, expected one",
            paths.len()
        ))),
    }
}

/// A plain relative path (`CustomFirmwareDaemons.isPlainRelativePath`): no absolute root, no `..`.
fn is_plain_relative_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path
            .split('/')
            .any(|component| component == ".." || component.is_empty())
}

// MARK: - ManifestHashPatcher

/// Img4PayloadType-renamed components, whose IM4P type tag `patchIm4pTypeTag` rewrites before hashing.
const RENAMED_COMPONENTS: [&str; 14] = [
    "RestoreKernelCache",
    "RestoreDeviceTree",
    "RestoreSEP",
    "RestoreLogo",
    "RestoreTrustCache",
    "RestoreDCP",
    "Ap,RestoreDCP2",
    "Ap,RestoreTMU",
    "Ap,RestoreCIO",
    "Ap,DCP2",
    "Ap,RestoreSecureM3Firmware",
    "Ap,RestoreSecurePageTableMonitor",
    "Ap,RestoreTrustedExecutionMonitor",
    "Ap,RestorecL4",
];

/// Rewrites the build manifest's component digests to match the actual files (`ManifestHashPatcher`).
/// The patch needs the restore tree beside the manifest, so the pipeline drives it with
/// [`patch_with_dir`]. Called directly, it has no tree and reports that.
pub fn patch(_buffer: &mut Buffer, _context: &Context) -> Patches {
    Err(PatchError::not_ported("manifest", "manifest"))
}

/// The ManifestHashPatcher with its restore directory, as the pipeline runs it.
pub fn patch_with_dir(buffer: &mut Buffer, context: &Context, restore_dir: &Path) -> Patches {
    let records = Records::new(COMPONENT, context);
    if !records.allows(DIGEST_REHASH_PATCH) {
        return Ok(records.finish());
    }
    let manifest = parse_plist(&buffer.data, "BuildManifest.plist")?;
    let rebuilt = apply_hash_patches(&manifest, restore_dir)?;
    let bytes = crate::plist_xml::to_xml(&Value::Dictionary(rebuilt));
    buffer.data = bytes;
    // The record carries no bytes: the rewritten file is the whole manifest (upstream's component "").
    Ok(vec![PatchRecord {
        after_disasm: String::new(),
        before_disasm: String::new(),
        component: String::new(),
        file_offset: 0,
        original_bytes: Vec::new(),
        patch_description: "Updated the file hashes according to the actual files".to_string(),
        patch_id: DIGEST_REHASH_PATCH.to_string(),
        patched_bytes: Vec::new(),
        virtual_address: None,
    }])
}

fn apply_hash_patches(manifest: &Dictionary, restore_dir: &Path) -> Result<Dictionary> {
    let mut manifest = manifest.clone();
    let build_identities = manifest
        .get("BuildIdentities")
        .and_then(Value::as_array)
        .ok_or_else(|| ManifestError::MissingKey("BuildIdentities in BuildManifest".to_string()))?;
    if build_identities.len() != 1 {
        return Err(ManifestError::MissingKey(
            "BuildIdentities in BuildManifest".to_string(),
        ));
    }
    let mut build_identity = build_identities[0]
        .as_dictionary()
        .cloned()
        .ok_or_else(|| ManifestError::MissingKey("BuildIdentity in BuildIdentities".to_string()))?;
    let identity_manifest = build_identity
        .get("Manifest")
        .and_then(Value::as_dictionary)
        .cloned()
        .ok_or_else(|| ManifestError::MissingKey("Manifest in BuildIdentity".to_string()))?;

    let mut new_manifest = Dictionary::new();
    for (component, value) in identity_manifest.iter() {
        let mut component_dict = value
            .as_dictionary()
            .cloned()
            .ok_or_else(|| ManifestError::MissingKey("component in build identity".to_string()))?;
        let info = component_dict
            .get("Info")
            .and_then(Value::as_dictionary)
            .cloned()
            .ok_or_else(|| {
                ManifestError::MissingKey("Info in build identity component".to_string())
            })?;
        let path = info
            .get("Path")
            .and_then(Value::as_string)
            .ok_or_else(|| {
                ManifestError::MissingKey("Path in build identity component info".to_string())
            })?
            .to_string();
        let component_url = restore_dir.join(&path);
        let component_data = std::fs::read(&component_url)
            .map_err(|_| ManifestError::FileNotFound(component_url.display().to_string()))?;
        // AEA-wrapped components (decrypted digest) are a NotPorted gap: aea decryption is not here.
        if component_data.starts_with(b"AEA1") {
            return Err(ManifestError::InvalidPlist(format!(
                "{path} is AEA-wrapped; decrypted digest hashing is not ported"
            )));
        }
        let payload_type = info.get("Img4PayloadType").and_then(Value::as_string);
        let final_data = patch_im4p_type_tag(component, payload_type, &component_data)?;
        component_dict.insert(
            "Digest".to_string(),
            Value::Data(Sha384::digest(&final_data).to_vec()),
        );
        new_manifest.insert(component.clone(), Value::Dictionary(component_dict));
    }

    build_identity.insert("Manifest".to_string(), Value::Dictionary(new_manifest));
    manifest.insert(
        "BuildIdentities".to_string(),
        Value::Array(vec![Value::Dictionary(build_identity)]),
    );
    Ok(manifest)
}

/// Rename an IM4P-wrapped component to its declared Img4PayloadType before hashing (`patchIm4pTypeTag`).
fn patch_im4p_type_tag(
    component: &str,
    declared_type: Option<&str>,
    data: &[u8],
) -> Result<Vec<u8>> {
    if !RENAMED_COMPONENTS.contains(&component) {
        return Ok(data.to_vec());
    }
    let declared = declared_type.ok_or_else(|| {
        ManifestError::MissingKey("Img4PayloadType in build identity component info".to_string())
    })?;
    let im4p = crate::im4p::IM4P::parse(data.to_vec())
        .map_err(|error| ManifestError::InvalidPlist(error.to_string()))?;
    im4p.renamed(declared)
        .map(|renamed| renamed.data)
        .map_err(|error| ManifestError::InvalidPlist(error.to_string()))
}

// MARK: - Convenience for the pipeline

/// The restore tree's `*_Restore` directory under `vm_directory` (`FirmwarePipeline.findRestoreDirectory`):
/// the newest-named directory whose name contains `Restore`.
pub fn find_restore_directory(vm_directory: &Path) -> Result<PathBuf> {
    let mut candidates: Vec<PathBuf> = std::fs::read_dir(vm_directory)
        .map_err(|_| ManifestError::FileNotFound(vm_directory.display().to_string()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.contains("Restore"))
        })
        .collect();
    // Newest name first; a stable tie-break that matches the oracle's single restore tree.
    candidates.sort_by(|left, right| right.file_name().cmp(&left.file_name()));
    candidates.into_iter().next().ok_or_else(|| {
        ManifestError::FileNotFound(format!(
            "Restore directory in {}. Run fw prepare first.",
            vm_directory.display()
        ))
    })
}

// vvv Oracle: vphone-cli's own `fw manifest` outputs vvv

#[cfg(test)]
mod tests;
