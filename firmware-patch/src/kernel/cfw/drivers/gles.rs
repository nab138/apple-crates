// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Drivers/KernelCustomFirmwarePatchParavirtGLES.swift.
//
// Name AppleMetalGLRenderer as the paravirtual GPU's OpenGL ES renderer.

use crate::binary::Buffer;
use crate::component::{PatchError, Records};
use crate::kernel::base::KernelCfwBase;

/// Name the paravirtual GPU's GLES renderer.
pub fn paravirt_gles(
    _cfw: &KernelCfwBase,
    _buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    if !records.allows("kernel-cfw-paravirt_gles_renderer") {
        return Ok(());
    }
    Err(PatchError::not_ported(
        "kernelcache",
        "kernel-cfw-paravirt_gles_renderer",
    ))
}
