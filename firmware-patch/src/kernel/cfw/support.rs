// Shared helpers for the kernel custom-firmware patchers, ported from pieces of
// KernelCustomFirmwarePatcherBase.swift and the sandbox ops-table discovery that
// KernelCustomFirmwarePatchSandboxExtended.swift / KernelCustomFirmwarePatchHookCredLabel.swift /
// KernelCustomFirmwarePatchFpfsScopedOpen.swift each carry a copy of.
//
// These stay raw-word based (no Capstone register-name mapping, which this crate does not expose):
// register identity and width come from decoding the instruction word directly.

use crate::binary::{Buffer, find as find_bytes};
use crate::context::Context;
use crate::kernel::base::KernelCfwBase;

/// Whether this run applies the iOS-27-only kernel patches: the pipeline sets `applyIOS27` from the
/// iPhone base ProductVersion, so a 27 base turns them on and a 26.x/18.x base leaves them off.
pub fn apply_ios27(context: &Context) -> bool {
    context.ios_major() == Some(27)
}

/// Whether that 27 userland runs on a pre-27 cloudOS kernel (such as 26.4), which needs the
/// compatibility shims that a 27-era kernel already behaves like natively.
pub fn apply_ios27_legacy_kernel(context: &Context) -> bool {
    apply_ios27(context) && context.cloud_os.is_none_or(|version| version.major < 27)
}

/// Locate the Sandbox `mac_policy_ops` table through the `mac_policy_conf` struct: a tagged pointer
/// to `"Sandbox\0"`, the next to `"Seatbelt sandbox policy\0"`, and `mpc_ops` at conf+32.
///
/// Upstream restricts the scan to `__DATA_CONST`/`__DATA`; the base here does not expose the
/// segment table, so this scans the whole image on an 8-byte stride. The triple pointer match
/// (two exact string file offsets eight bytes apart) is unique, so the found table is the same.
pub fn find_sandbox_ops_table(buffer: &Buffer) -> Option<usize> {
    let seatbelt_off = buffer.find_string("Seatbelt sandbox policy", 0)?;
    let sandbox_pat = find_bytes(&buffer.data, b"\0Sandbox\0", 0..buffer.len())?;
    let sandbox_off = (sandbox_pat + 1) as u64; // skip the leading NUL

    let mut i = 0usize;
    let limit = buffer.len().saturating_sub(40);
    while i <= limit {
        let val = buffer.u64_at(i).unwrap_or(0);
        if val != 0 && val & (1 << 63) == 0 && val & 0x7FF_FFFF_FFFF == sandbox_off {
            let val2 = buffer.u64_at(i + 8).unwrap_or(0);
            if val2 & (1 << 63) == 0 && val2 & 0x7FF_FFFF_FFFF == seatbelt_off as u64 {
                let val_ops = buffer.u64_at(i + 32).unwrap_or(0);
                if val_ops & (1 << 63) == 0 {
                    return Some((val_ops & 0x7FF_FFFF_FFFF) as usize);
                }
            }
        }
        i += 8;
    }
    None
}

/// Retarget an arm64e auth-rebase chained pointer to `target_foff`, keeping the high 32 PAC/auth
/// bits and replacing the low 32 with the new target. Returns `None` when the pointer is not tagged.
pub fn retarget_auth_rebase(orig: u64, target_foff: usize) -> Option<[u8; 8]> {
    if orig & (1 << 63) == 0 {
        return None;
    }
    let new_val = (orig & !0xFFFF_FFFF) | (target_foff as u64 & 0xFFFF_FFFF);
    Some(new_val.to_le_bytes())
}

/// The virtual address of `offset`, for the record log (the oracle compares bytes, not VA).
pub fn va(cfw: &KernelCfwBase, offset: usize) -> Option<u64> {
    cfw.base().file_offset_to_va(offset)
}

/// Whether `offset` lies in any executable code range.
pub fn in_code(cfw: &KernelCfwBase, offset: usize) -> bool {
    cfw.is_in_code_range(offset)
}
