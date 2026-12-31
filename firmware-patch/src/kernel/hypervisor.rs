// Ports FirmwarePatcher/Kernel/ExperimentalPatches/KernelExperimentalPatchHvVmmRename.swift.
//
// The `hv_vmm_present` sysctl concealment: rename the OID name cstring and mangle every
// kernel-internal `kern.hv_vmm_present` caller so they resolve the renamed OID. Pure byte search
// and single-byte writes — no disassembly, no caves. Off in `standard`; there is no oracle record
// for it (every oracle run leaves it disabled), so this port is unverified against vphone-cli.

use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;
use crate::kernel::base::KernelCfwBase;

/// The hypervisor concealment patch as a standalone component run.
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let cfw = KernelCfwBase::parse(buffer)?;
    let mut records = Records::new("kernelcache", context);
    hv_vmm_rename(&cfw, buffer, &mut records)?;
    Ok(records.finish())
}

/// Apply Part A (OID name rename) and Part B (kernel-internal caller byte-5 mangle).
pub fn hv_vmm_rename(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    rename_oid_name(cfw, buffer, records)?;
    mangle_internal_callers(cfw, buffer, records)?;
    Ok(())
}

/// Part A: `\0hv_vmm_present\0` → `\0Xv_vmm_present\0` (byte 1 of the 16-byte needle). Requires
/// exactly one occurrence and refuses an already-patched or ambiguous image.
fn rename_oid_name(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    if !records.allows("kernel-exp-hv_vmm.oid_rename") {
        return Ok(());
    }
    const NEEDLE: &[u8] = b"\0hv_vmm_present\0";
    const PATCHED: &[u8] = b"\0Xv_vmm_present\0";
    let original = buffer.find_all(NEEDLE, None);
    let patched = buffer.find_all(PATCHED, None);
    if original.len() != 1 || !patched.is_empty() {
        return Ok(());
    }
    let cstring_start = original[0] + 1;
    if buffer.data.get(cstring_start).copied() != Some(0x68) {
        return Ok(());
    }
    let va = cfw.base().file_offset_to_va(cstring_start);
    records.emit(
        buffer,
        cstring_start,
        &[0x58],
        va,
        "kernel-exp-hv_vmm.oid_rename",
        "Part A: rename OID name 'h' -> 'X' ('hv_vmm_present' -> 'Xv_vmm_present')",
    )?;
    Ok(())
}

/// Part B: for each kernel-internal `kern.hv_vmm_present` form, flip byte 5 (`'h'`→`'X'`).
fn mangle_internal_callers(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    if !records.allows("kernel-exp-hv_vmm.internal_caller_mangle") {
        return Ok(());
    }
    // (needle, mangle delta within the needle). Form (i): NUL-delimited cstring, delta 6. Form
    // (ii): sandbox-profile name-token terminated by \x0f, delta 5.
    let forms: [(&[u8], usize); 2] = [
        (b"\0kern.hv_vmm_present\0", 6),
        (b"kern.hv_vmm_present\x0f", 5),
    ];
    for (needle, delta) in forms {
        for needle_off in buffer.find_all(needle, None) {
            let mangle_off = needle_off + delta;
            if buffer.data.get(mangle_off).copied() != Some(0x68) {
                continue;
            }
            let va = cfw.base().file_offset_to_va(mangle_off);
            records.emit(
                buffer,
                mangle_off,
                &[0x58],
                va,
                "kernel-exp-hv_vmm.internal_caller_mangle",
                "Part B: byte-5 mangle 'h' -> 'X' ('kern.hv_vmm_present' -> 'kern.Xv_vmm_present')",
            )?;
        }
    }
    Ok(())
}
