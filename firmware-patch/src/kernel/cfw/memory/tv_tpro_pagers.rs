// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Memory/KernelCustomFirmwarePatchTVTPROPagers.swift.
//
// Default `sprr_tpro_pagers` to zero so plain-arm64 tvOS dyld can make DATA_CONST writable. Opt-in.

use crate::binary::Buffer;
use crate::component::{PatchError, Records};
use crate::kernel::base::KernelCfwBase;

/// Default the TV TPRO pager tunable to zero (opt-in; off in every preset a VM gets by default).
pub fn tv_tpro_pagers(
    _cfw: &KernelCfwBase,
    _buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    if !records.allows("kernel-exp-tv_tpro_pagers") {
        return Ok(());
    }
    Err(PatchError::not_ported(
        "kernelcache",
        "kernel-exp-tv_tpro_pagers",
    ))
}
