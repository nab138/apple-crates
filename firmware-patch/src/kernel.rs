// Ports FirmwarePatcher/Kernel/KernelPatcher.swift: the kernelcache patcher, which runs the base
// patches and, for a custom firmware, the CFW and experimental patches.

pub mod base;
pub mod cfw;
pub mod experimental;
pub mod hypervisor;

use crate::binary::Buffer;
use crate::component::Patches;
use crate::context::Context;

/// Patch a kernelcache: the base patches first, then — for a custom firmware — the CFW patches,
/// and the experimental/hypervisor patches when the plan turns them on, concatenating every record
/// in the order the Swift pipeline applies the patchers.
///
/// The regular and dev variants run only the base patches (`KernelPatcher`); the jb/exp variants
/// add the CFW patcher and, gated on `kernel-exp-hv_vmm`, the experimental one. The gate decides
/// per record which sites are written, so a disabled patch set writes nothing.
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let mut records = base::patch(buffer, context)?;
    records.extend(cfw::patch(buffer, context)?);
    // KernelExperimentalPatcher (the public CFW firmware's hv_vmm rename) runs after base + CFW,
    // and only when its one patch is on; the hypervisor leaf is its single member.
    if context.any_enabled(&["kernel-exp-hv_vmm"]) {
        records.extend(experimental::patch(buffer, context)?);
        records.extend(hypervisor::patch(buffer, context)?);
    }
    Ok(records)
}
