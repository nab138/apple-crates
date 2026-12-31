// Ports FirmwarePatcher/Restore/RestoreRamDiskSealPatcher.swift (and vphone-linux's overlay of it):
// the iOS 27 APFS seal-volume hash-type patch for the cloudOS restore ramdisk.
//
// The ramdisk carries `System/Library/Filesystems/apfs.fs/apfs_sealvolume`, whose root-hash algorithm
// field must change from sha256 (1) to sha3_256_4k (0x106); that edits a page inside an executable
// mapping, so its CodeDirectory slot hashes are re-attested, which changes the Mach-O's cdhash, which
// the restore trust cache (see `trustcache`) must then follow. apple-crates' restore-seal-patch
// already does this offline, with no mount; here the ramdisk's APFS container is read in memory and
// the planned edits are written into it by physical offset.

use crate::binary::Buffer;
use crate::component::{PatchError, Patches};
use crate::context::Context;
use crate::record::PatchRecord;
use apfs_patch::{ApfsImage, Extent, ReadAt};
use restore_seal_patch::{SEALVOLUME_PATH, plan_sealvolume_patch};

pub(crate) const COMPONENT: &str = "RestoreRamDisk";
const PATCH_ID: &str = "restoreramdisk-boot-apfs_sha3_hash";
const SHA256_TYPE: u32 = 1;
const SHA3_256_4K_TYPE: u32 = 0x106;

/// The cdhash change the restore trust cache must follow (upstream's `RestoreRamDiskSealPatchContext`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealOutcome {
    pub old_cdhash: [u8; 20],
    pub new_cdhash: [u8; 20],
}

/// A `ReadAt` over the in-memory ramdisk image, so the APFS reader needs no file.
struct Bytes<'a>(&'a [u8]);

impl ReadAt for Bytes<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let start = offset as usize;
        if start >= self.0.len() {
            return Ok(0);
        }
        let end = (start + buf.len()).min(self.0.len());
        buf[..end - start].copy_from_slice(&self.0[start..end]);
        Ok(end - start)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.0.len() as u64)
    }
}

/// Patch the restore ramdisk's apfs_sealvolume, discarding the cdhash (the trust-cache component needs
/// it, so the pipeline uses [`patch_ramdisk`] and threads the outcome through).
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    Ok(patch_ramdisk(buffer, context)?.0)
}

/// Patch the ramdisk and return the cdhash change for the trust cache (`findAll`).
pub fn patch_ramdisk(
    buffer: &mut Buffer,
    context: &Context,
) -> std::result::Result<(Vec<PatchRecord>, Option<SealOutcome>), PatchError> {
    let id = format!("{PATCH_ID}.hash_type");
    if !context.gate.allows_reporting(&id, COMPONENT) {
        return Ok((Vec::new(), None));
    }

    // Read apfs_sealvolume out of the in-memory APFS container, then release the borrow so the planned
    // edits can be written back into the same buffer.
    let (map, sealvolume) = {
        let mut image = ApfsImage::open_volume_read_only_with(Bytes(&buffer.data), 0)
            .map_err(|error| message(error.to_string()))?;
        let map = image
            .resolve(SEALVOLUME_PATH)
            .map_err(|error| message(error.to_string()))?;
        let bytes = image
            .read_all(&map)
            .map_err(|error| message(error.to_string()))?;
        (map, bytes)
    };

    let plan = plan_sealvolume_patch(&sealvolume).map_err(|error| message(error.to_string()))?;
    let field_offset = plan
        .edits
        .first()
        .map(|(offset, _)| *offset as usize)
        .ok_or_else(|| message("apfs_sealvolume seal plan produced no edits".to_string()))?;
    for (offset, replacement) in &plan.edits {
        write_logical(&mut buffer.data, map.extents(), *offset, replacement)?;
    }

    let record = PatchRecord {
        after_disasm: format!("hash type {SHA3_256_4K_TYPE:#x} (sha3_256_4k)"),
        before_disasm: format!("hash type {SHA256_TYPE} (sha256)"),
        component: COMPONENT.to_string(),
        file_offset: field_offset,
        original_bytes: SHA256_TYPE.to_le_bytes().to_vec(),
        patch_description: "Use iOS 27's sha3_256_4k algorithm for the APFS root hash".to_string(),
        patch_id: id,
        patched_bytes: SHA3_256_4K_TYPE.to_le_bytes().to_vec(),
        virtual_address: None,
    };
    Ok((
        vec![record],
        Some(SealOutcome {
            old_cdhash: plan.old_cdhash,
            new_cdhash: plan.new_cdhash,
        }),
    ))
}

/// Write `bytes` at a logical file offset inside the ramdisk, mapping it to the container's physical
/// bytes through the file's extents (what `ApfsImage::write_range` does, over an in-memory image).
fn write_logical(
    data: &mut [u8],
    extents: &[Extent],
    offset: u64,
    bytes: &[u8],
) -> std::result::Result<(), PatchError> {
    let mut written = 0usize;
    let mut cursor = offset;
    let end = offset + bytes.len() as u64;
    while cursor < end {
        let extent = extents
            .iter()
            .find(|extent| extent.logical <= cursor && cursor < extent.logical + extent.length)
            .ok_or_else(|| {
                message(format!(
                    "apfs_sealvolume offset {cursor} lies outside its extents"
                ))
            })?;
        let within = cursor - extent.logical;
        let chunk = ((extent.length - within) as usize).min(bytes.len() - written);
        let physical = (extent.physical_byte + within) as usize;
        data.get_mut(physical..physical + chunk)
            .ok_or_else(|| message("apfs_sealvolume edit runs past the ramdisk image".to_string()))?
            .copy_from_slice(&bytes[written..written + chunk]);
        written += chunk;
        cursor += chunk as u64;
    }
    Ok(())
}

pub(crate) fn message(text: String) -> PatchError {
    PatchError::Message {
        component: COMPONENT,
        message: text,
    }
}
