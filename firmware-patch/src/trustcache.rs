// Ports the RestoreTrustCacheSealPatcher half of FirmwarePatcher/Restore/RestoreRamDiskSealPatcher.swift:
// the restore trust cache follows the apfs_sealvolume re-attestation. It is distinct from
// binary::trust_cache (the parser). The old and new cdhashes come from the ramdisk seal step
// (`restore_ramdisk::SealOutcome`), so the trust-cache patch runs after it, with that outcome;
// standalone it has no cdhash to point at and says so. The rebuild reuses apple-crates
// restore-seal-patch, which swaps the one matching entry and re-sorts.

use crate::binary::Buffer;
use crate::component::{PatchError, Patches};
use crate::context::Context;
use crate::record::PatchRecord;
use crate::restore_ramdisk::SealOutcome;

const COMPONENT: &str = "RestoreTrustCache";
const PATCH_ID: &str = "restoreramdisk-boot-apfs_sha3_hash.trustcache";

/// The trust-cache patch needs the ramdisk's cdhash change; standalone it has none, so the pipeline
/// drives it with [`patch_trustcache`] after the ramdisk seal.
pub fn patch(_buffer: &mut Buffer, _context: &Context) -> Patches {
    Err(PatchError::not_ported("trustcache", "trustcache"))
}

/// Point the restore trust cache at the re-attested apfs_sealvolume (`RestoreTrustCacheSealPatcher`).
pub fn patch_trustcache(buffer: &mut Buffer, context: &Context, seal: &SealOutcome) -> Patches {
    if !context.gate.allows_reporting(PATCH_ID, COMPONENT) {
        return Ok(Vec::new());
    }
    let rebuilt =
        restore_seal_patch::patch_trust_cache(&buffer.data, seal.old_cdhash, seal.new_cdhash)
            .map_err(|error| message(error.to_string()))?;
    if rebuilt.len() != buffer.data.len() {
        return Err(message(
            "trust-cache rebuild changed the file length".to_string(),
        ));
    }
    // The record covers the one contiguous span that changed, as upstream's does.
    let first = (0..buffer.data.len()).find(|&index| buffer.data[index] != rebuilt[index]);
    let last = (0..buffer.data.len()).rfind(|&index| buffer.data[index] != rebuilt[index]);
    let (first, last) = match (first, last) {
        (Some(first), Some(last)) => (first, last),
        _ => {
            return Err(message(
                "trust-cache replacement changed no bytes".to_string(),
            ));
        }
    };
    let range = first..last + 1;
    let record = PatchRecord {
        after_disasm: hex(&seal.new_cdhash),
        before_disasm: hex(&seal.old_cdhash),
        component: COMPONENT.to_string(),
        file_offset: range.start,
        original_bytes: buffer.data[range.clone()].to_vec(),
        patch_description: "Trust the re-attested apfs_sealvolume used for iOS 27 sealing"
            .to_string(),
        patch_id: PATCH_ID.to_string(),
        patched_bytes: rebuilt[range].to_vec(),
        virtual_address: None,
    };
    buffer.data = rebuilt;
    Ok(vec![record])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn message(text: String) -> PatchError {
    PatchError::Message {
        component: COMPONENT,
        message: text,
    }
}
