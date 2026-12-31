// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Frida/*.swift.
//
// The Frida Stalker kernel relaxations (`com.vphone.patchset.kernel.frida`). Every one of them is
// off in `standard` and in every oracle run — the set is opt-in and no preset a VM gets by default
// includes it (FirmwareKernelFridaPatchSet.swift). Per the kernel-cfw-b task these manual-only
// `kernel-exp-frida-*` patches stay NotPorted with a reason: they have no oracle coverage here, so
// there is nothing to verify a port against. Each is visibly unavailable (a `NotPorted` the
// aggregator skips) rather than a silent success.

use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;
use crate::kernel::base::KernelCfwBase;

use super::process::{Step, run_steps};

/// Run the Frida subsystem's patches. All stay NotPorted (manual-only, no oracle coverage), so this
/// emits nothing; `run_steps` skips each NotPorted patch without discarding the rest.
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let cfw = KernelCfwBase::parse(buffer)?;
    let mut records = Records::new(super::process::COMPONENT, context);
    let steps: [Step; 5] = [
        thread_set_state_entitlement,
        vm_map_delete_immutable_code,
        tpro_off,
        syscall_filter_off,
        fork_inherit_invalid_code,
    ];
    run_steps(&cfw, buffer, &mut records, &steps)?;
    Ok(records.finish())
}

macro_rules! frida_unported {
    ($name:ident, $id:literal) => {
        /// Manual-only Frida relaxation: not ported (no oracle coverage on this build).
        pub fn $name(
            _cfw: &KernelCfwBase,
            _buffer: &mut Buffer,
            records: &mut Records,
        ) -> Result<(), PatchError> {
            if !records.allows($id) {
                return Ok(());
            }
            Err(PatchError::not_ported("kernelcache", $id))
        }
    };
}

frida_unported!(
    thread_set_state_entitlement,
    "kernel-exp-frida_thread_set_state_entitlement_flag"
);
frida_unported!(
    vm_map_delete_immutable_code,
    "kernel-exp-frida_vm_map_delete_immutable_code"
);
frida_unported!(tpro_off, "kernel-exp-frida_tpro_off");
frida_unported!(syscall_filter_off, "kernel-exp-frida_syscall_filter_off");
frida_unported!(
    fork_inherit_invalid_code,
    "kernel-exp-frida_fork_inherit_invalid_code"
);
