// Derived from dyld-1378, kernel-collection-builder/AppCacheBuilder.cpp (the stable_partition in
// assignSegmentRegionsAndOffsets, 482). Licensed under the Apple Public Source License 2.0.

use crate::error::{BuildError, Result};
use crate::image::KERNEL_ID;
use crate::options::{BuildOptions, Layout};
use crate::prelink::read_prelink_info;
use macho::Slice;

/// Whether the collection `base` has the kernel's `__TEXT_EXEC` before or after the kexts', which
/// is the layout its kernel boots in.
pub fn detect_layout(base: &[u8]) -> Result<Layout> {
    let collection = Slice::parse(base.to_vec())?;
    let mut kernel = None;
    let mut first_kext: Option<u64> = None;
    for entry in collection.fileset_entries()? {
        let header = base.get(entry.file_offset as usize..).ok_or_else(|| {
            BuildError::Layout(format!("the entry {} is outside the file", entry.entry_id))
        })?;
        let image = Slice::parse(header.to_vec())?;
        let text_exec = image
            .segments()?
            .into_iter()
            .find(|segment| segment.name == "__TEXT_EXEC")
            .map(|segment| segment.vm_address);
        if let Some(address) = text_exec {
            if entry.entry_id == KERNEL_ID {
                kernel = Some(address);
            } else {
                first_kext = Some(first_kext.map_or(address, |first| first.min(address)));
            }
        }
    }
    match (kernel, first_kext) {
        (Some(kernel), Some(kext)) if kernel > kext => Ok(Layout::KernelLast),
        (Some(_), Some(_)) => Ok(Layout::KernelFirst),
        _ => Err(BuildError::Layout(
            "the collection has no kernel and kext code to compare".to_string(),
        )),
    }
}

/// The length of the build root that kmutil linked the base in, from the absolute path it
/// recorded for a codeless kext, or `None` if the collection has no codeless kext.
pub fn build_root_len(base: &[u8]) -> Option<usize> {
    const EXTENSIONS: &str = "/System/Library/Extensions/";
    let info = read_prelink_info(base).ok()?;
    info.get("_PrelinkInfoDictionary")?
        .as_array()?
        .iter()
        .filter_map(|bundle| {
            bundle
                .as_dictionary()?
                .get("_CodelessKextBundlePath")?
                .as_string()
        })
        .find_map(|path| path.find(EXTENSIONS))
}

impl BuildOptions {
    /// The options that link what `base` was linked with: its layout, its build root and the
    /// keys of its prelink info that are not about a kext.
    pub fn from_base(base: &[u8]) -> Result<BuildOptions> {
        let mut options = BuildOptions::new(detect_layout(base)?);
        options.volume_root_len = build_root_len(base).unwrap_or(0);
        let info = read_prelink_info(base)?;
        for (key, value) in info {
            if key != "_PrelinkInfoDictionary" && key != "_PrelinkKCID" {
                options.extra_prelink_info.insert(key, value);
            }
        }
        // The subtype with its capability bits, which Slice hides.
        options.cpu_subtype = base
            .get(8..12)
            .map(|bytes| i32::from_le_bytes(bytes.try_into().expect("four bytes")));
        Ok(options)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_is_not_a_collection() {
        assert!(detect_layout(&[0; 16]).is_err());
    }
}
