// Ports FirmwarePatcher/Kernel/KernelExperimentalPatcher.swift and Kernel/ExperimentalPatches/*.swift.
//
// The experimental kernel patcher. Its one patch, the hv_vmm_present concealment, now lives in the
// public CFW pipeline; the implementation is in `hypervisor.rs` and this is the orchestrator that
// runs it (upstream's `KernelExperimentalPatcher.findAll`).

use crate::binary::Buffer;
use crate::component::{Patches, Records};
use crate::context::Context;
use crate::kernel::base::KernelCfwBase;
use crate::kernel::hypervisor;

/// Run the experimental kernel patches (the hv_vmm_present rename).
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let cfw = KernelCfwBase::parse(buffer)?;
    let mut records = Records::new("kernelcache", context);
    hypervisor::hv_vmm_rename(&cfw, buffer, &mut records)?;
    Ok(records.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::im4p::IM4P;
    use crate::oracle;

    // There is no committed oracle for hv_vmm (it is off in every oracle run and `patch-component`
    // has no experimental component), so this is a self-consistency check on real firmware: the
    // OID rename lands on the real `\0hv_vmm_present\0` cstring and flips `h`→`X`.
    #[test]
    fn hv_vmm_rename_on_pristine_kernelcache() {
        let dir = match oracle::oracle_directory() {
            Some(dir) => dir,
            None => {
                eprintln!("FIRMWARE_PATCH_ORACLE unset; skipping hv_vmm sanity check");
                return;
            }
        };
        let bytes = std::fs::read(dir.join("pristine/kernelcache.research.vphone600")).unwrap();
        let payload = IM4P::parse(bytes).unwrap().payload().unwrap();
        let mut buffer = Buffer::new(payload);
        let context = Context::unrestricted();
        let records = patch(&mut buffer, &context).unwrap();

        let rename: Vec<_> = records
            .iter()
            .filter(|r| r.patch_id == "kernel-exp-hv_vmm.oid_rename")
            .collect();
        assert_eq!(rename.len(), 1, "exactly one OID rename");
        let record = rename[0];
        assert_eq!(record.original_bytes, vec![0x68]);
        assert_eq!(record.patched_bytes, vec![0x58]);
        // The 15 bytes from the rename offset spell "hv_vmm_present" in the original image.
        let start = record.file_offset;
        assert_eq!(&buffer.original[start..start + 14], b"hv_vmm_present");
        // Internal-caller mangles all flip 'h'->'X' too.
        for record in records
            .iter()
            .filter(|r| r.patch_id == "kernel-exp-hv_vmm.internal_caller_mangle")
        {
            assert_eq!(record.original_bytes, vec![0x68]);
            assert_eq!(record.patched_bytes, vec![0x58]);
        }
        eprintln!(
            "hv_vmm: 1 oid_rename + {} internal_caller_mangle record(s)",
            records.len() - 1
        );
    }
}
