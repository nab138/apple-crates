// Ports FirmwarePatcher/Kernel/KernelCustomFirmwarePatcher.swift and
// KernelCustomFirmwarePatcherBase.swift: the kernel custom-firmware patches.
//
// `patch` runs every member in `findAll()`'s exact flat order across the three groups, over one
// shared `KernelCfwBase`/buffer/`Records`, because the code-cave cursor is the working buffer itself
// (`find_code_cave` scans it) — so a cave patch's emitted offset depends on every cave allocated
// before it across all subsystems. A per-subsystem grouping cannot reproduce that interleaving:
// upstream places task3 (drivers) between the early and the late process/code_signing patches, so
// both subsystems straddle the groups. Each member still self-gates on the preset via
// `records.allows()`; the `if ios27` blocks and the aks / paravirt-user-clients branches reproduce
// `findAll`'s version applicability (the gate itself is preset on/off only). The per-subsystem
// `patch()` entry points remain for the unit tests.

pub mod code_signing;
pub mod drivers;
pub mod frida;
pub(crate) mod hypervisor;
pub mod keystore;
pub mod memory;
pub mod process;
pub mod sandbox;
pub mod storage;

mod support;

use crate::arm64::Disassembler;
use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;
use crate::kernel::base::KernelCfwBase;

/// Swallow a still-unported member's `NotPorted` so its ported siblings' records stand, while any
/// real error still aborts the run — as the former per-subsystem aggregator skipped a NotPorted
/// subsystem. gles, the frida set and tv_tpro_pagers are the members this currently covers.
fn optional(result: Result<(), PatchError>) -> Result<(), PatchError> {
    match result {
        Err(PatchError::NotPorted { .. }) => Ok(()),
        other => other,
    }
}

/// Run every kernel custom-firmware patch in `findAll()` order and return the concatenated records.
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let mut cfw = KernelCfwBase::parse(buffer)?;
    let disasm = Disassembler::new().ok();
    let mut records = Records::new(process::COMPONENT, context);
    let ios27 = support::apply_ios27(context);
    let legacy_ios27 = support::apply_ios27_legacy_kernel(context);

    // applyTVTPROPagers is off in every preset a VM receives, so its patch (NotPorted) never runs.

    // --- Group A ---
    optional(code_signing::patch_amfi_cdhash_in_trustcache(
        &cfw,
        buffer,
        &mut records,
    ))?;
    optional(process::task_conversion_eval(&cfw, buffer, &mut records))?;
    optional(sandbox::patch_sandbox_hooks_extended(
        &cfw,
        buffer,
        legacy_ios27,
        &mut records,
    ))?;
    optional(sandbox::patch_iouc_failed_macf(&cfw, buffer, &mut records))?;
    if ios27 {
        optional(sandbox::patch_iouc_failed_sandbox(
            &cfw,
            buffer,
            &mut records,
        ))?;
        optional(process::arm64e_x1(&cfw, buffer, &mut records))?;
        optional(process::cssc(&cfw, buffer, &mut records))?;
        if legacy_ios27 {
            if let Some(disasm) = disasm.as_ref() {
                optional(storage::patch_diskimages2(
                    &cfw,
                    buffer,
                    disasm,
                    &mut records,
                ))?;
            }
            optional(memory::shared_region_size(&cfw, buffer, &mut records))?;
        }
    } else {
        optional(sandbox::patch_paravirt_user_clients_narrow(
            &cfw,
            buffer,
            &mut records,
        ))?;
    }
    if keystore::apply_aks_unlock_bag5(context) {
        optional(keystore::patch_aks_unlock_bag_count5(
            &cfw,
            buffer,
            &mut records,
        ))?;
    }

    // --- Group B ---
    optional(code_signing::patch_post_validation_additional(
        &cfw,
        buffer,
        &mut records,
    ))?;
    optional(sandbox::patch_proc_security_policy(
        &mut cfw,
        buffer,
        &mut records,
    ))?;
    optional(process::proc_pidinfo(&cfw, buffer, &mut records))?;
    optional(memory::port_to_map(&cfw, buffer, &mut records))?;
    optional(storage::patch_bsd_init_auth(
        &mut cfw,
        buffer,
        disasm.as_ref(),
        &mut records,
    ))?;
    optional(storage::patch_dounmount(&cfw, buffer, &mut records))?;
    optional(storage::patch_io_secure_bsd_root(
        &cfw,
        buffer,
        &mut records,
    ))?;
    optional(code_signing::patch_load_dylinker(
        &cfw,
        buffer,
        &mut records,
    ))?;
    optional(sandbox::patch_mac_mount(&cfw, buffer, &mut records))?;
    optional(drivers::nvram_verify_permission(&cfw, buffer, &mut records))?;
    optional(memory::shared_region_map(&cfw, buffer, &mut records))?;
    optional(process::spawn_validate_persona(&cfw, buffer, &mut records))?;
    optional(process::task_for_pid(&cfw, buffer, &mut records))?;
    optional(process::thid_should_crash(&cfw, buffer, &mut records))?;
    optional(memory::vm_fault_enter_prepare(&cfw, buffer, &mut records))?;
    optional(memory::vm_map_protect(&cfw, buffer, &mut records))?;
    // Opt-in Frida support (off in standard); each member stays NotPorted.
    optional(frida::thread_set_state_entitlement(
        &cfw,
        buffer,
        &mut records,
    ))?;
    optional(frida::vm_map_delete_immutable_code(
        &cfw,
        buffer,
        &mut records,
    ))?;
    optional(frida::tpro_off(&cfw, buffer, &mut records))?;
    optional(frida::syscall_filter_off(&cfw, buffer, &mut records))?;
    optional(frida::fork_inherit_invalid_code(&cfw, buffer, &mut records))?;
    optional(drivers::paravirt_display_refresh(
        &cfw,
        buffer,
        &mut records,
    ))?;
    optional(drivers::paravirt_task3(&cfw, buffer, &mut records))?;
    optional(drivers::paravirt_gles(&cfw, buffer, &mut records))?;

    // --- Group C ---
    optional(code_signing::patch_cred_label_update_execve(
        &cfw,
        buffer,
        disasm.as_ref(),
        &mut records,
    ))?;
    optional(code_signing::patch_hook_cred_label_update_execve(
        &cfw,
        buffer,
        &mut records,
    ))?;
    optional(process::kcall10(&cfw, buffer, &mut records))?;
    optional(process::syscallmask(&cfw, buffer, &mut records))?;
    if ios27 {
        optional(sandbox::patch_exec_security_policy_kill(
            &cfw,
            buffer,
            &mut records,
        ))?;
        if legacy_ios27 {
            optional(sandbox::patch_container_manager_upcall(
                &cfw,
                buffer,
                &mut records,
            ))?;
            optional(drivers::iomfb_swapend(&cfw, buffer, &mut records))?;
            optional(sandbox::patch_fpfs_scoped_vnode_open(
                &cfw,
                buffer,
                &mut records,
            ))?;
        }
    }

    Ok(records.finish())
}

#[cfg(test)]
mod tests;
