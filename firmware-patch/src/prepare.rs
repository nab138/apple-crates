// Ports the merge-and-manifest core of VPhoneCommand/Firmware/VPhoneFirmwarePreparer.swift (the
// vphone-linux overlay): the "fw prepare" step that builds one restore tree from the extracted iPhone
// and cloudOS IPSWs. It merges the cloudOS boot chain and runtime components into the iPhone tree,
// preserves the iPhone BuildManifest, and writes the hybrid manifest (`manifest::generate`).
//
// Extraction, downloads, OTA staging and GPU-driver recovery are host- and network-specific and stay
// outside this crate; `prepare` takes the two already-extracted trees. It patches nothing — that is
// the pipeline's job.

use crate::component::PatchError;
use crate::device_tree::GuestDevice;
use crate::manifest;
use std::path::Path;

/// The firmware subdirectories whose cloudOS copies are merged whole into the iPhone tree.
const MERGED_SUBDIRECTORIES: [&str; 5] = ["agx", "all_flash", "ane", "dfu", "pmp"];

/// One `fw prepare`: the extracted iPhone IPSW (which becomes the restore tree) and cloudOS IPSW.
pub struct Preparation<'a> {
    /// The extracted iPhone IPSW directory, merged into and left as the restore tree.
    pub iphone_dir: &'a Path,
    /// The extracted cloudOS IPSW directory, read from.
    pub cloudos_dir: &'a Path,
    /// The guest device the restore tree is built for.
    pub device: GuestDevice,
}

/// Merge the cloudOS components into the iPhone tree and write the hybrid manifest
/// (`VPhoneFirmwarePreparer.prepare`, less extraction and the host-specific staging).
pub fn prepare(preparation: &Preparation) -> Result<(), PatchError> {
    let iphone = preparation.iphone_dir;
    let cloud = preparation.cloudos_dir;

    make_user_writable(iphone)?;
    merge_cloud_os(cloud, iphone)?;
    // The pre-merge iPhone manifest, kept for the base iOS version the pipeline later reads.
    clone(
        &iphone.join("BuildManifest.plist"),
        &iphone.join("iPhone-BuildManifest.plist"),
    )?;
    manifest::generate(iphone, cloud, &preparation.device)?;
    Ok(())
}

/// Copy the cloudOS boot chain and runtime components into the iPhone tree (`mergeCloudOS`).
fn merge_cloud_os(cloud: &Path, iphone: &Path) -> Result<(), PatchError> {
    copy_matching(cloud, iphone, true, |name| name.starts_with("kernelcache."))?;
    for subdirectory in MERGED_SUBDIRECTORIES {
        let source = cloud.join("Firmware").join(subdirectory);
        let destination = iphone.join("Firmware").join(subdirectory);
        if !source.exists() {
            return Err(missing(&source));
        }
        std::fs::create_dir_all(&destination).map_err(io)?;
        copy_matching(&source, &destination, true, |_| true)?;
    }
    let cloud_firmware = cloud.join("Firmware");
    let iphone_firmware = iphone.join("Firmware");
    copy_matching(&cloud_firmware, &iphone_firmware, true, |name| {
        name.ends_with(".im4p")
    })?;
    copy_matching(cloud, iphone, false, |name| name.ends_with(".dmg"))?;
    copy_matching(&cloud_firmware, &iphone_firmware, false, |name| {
        name.ends_with(".dmg.trustcache")
    })?;
    Ok(())
}

/// Copy the entries of `source` matching `predicate` into `destination` (`copyMatching`).
fn copy_matching(
    source: &Path,
    destination: &Path,
    overwrite: bool,
    predicate: impl Fn(&str) -> bool,
) -> Result<(), PatchError> {
    if !source.exists() {
        return Err(missing(source));
    }
    let mut names: Vec<String> = std::fs::read_dir(source)
        .map_err(io)?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| predicate(name))
        .collect();
    names.sort();
    for name in names {
        let to = destination.join(&name);
        if !overwrite && to.exists() {
            continue;
        }
        clone(&source.join(&name), &to)?;
    }
    Ok(())
}

/// Copy one file, replacing the destination (`clone`; the APFS clonefile fast path is just a copy here).
fn clone(source: &Path, destination: &Path) -> Result<(), PatchError> {
    if !source.exists() {
        return Err(missing(source));
    }
    if destination.exists() {
        std::fs::remove_file(destination).map_err(io)?;
    }
    std::fs::copy(source, destination).map_err(io)?;
    Ok(())
}

/// Add the owner-write bit to every regular file in `directory` (`makeUserWritable`).
fn make_user_writable(directory: &Path) -> Result<(), PatchError> {
    for entry in std::fs::read_dir(directory).map_err(io)? {
        let path = entry.map_err(io)?.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(io)?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            make_user_writable(&path)?;
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = metadata.permissions();
            permissions.set_mode(permissions.mode() | 0o200);
            std::fs::set_permissions(&path, permissions).map_err(io)?;
        }
    }
    Ok(())
}

fn missing(path: &Path) -> PatchError {
    PatchError::Message {
        component: "prepare",
        message: format!("A firmware component is missing: {}", path.display()),
    }
}

fn io(error: std::io::Error) -> PatchError {
    PatchError::Message {
        component: "prepare",
        message: error.to_string(),
    }
}
