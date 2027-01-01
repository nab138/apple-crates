// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Sandbox/*.swift.
//
// The kernel CFW sandbox patches: the extended-hook allow-stub retargeting, the IOUC MACF and
// Sandbox gate bypasses, proc_security_policy stub, ___mac_mount twin bypass, and the iOS-27-only
// exec/ container / fpfs patches plus the 26.x paravirt user-client allowlist.

use crate::arm64::{self, constants, encoder, inst};
use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;
use crate::kernel::base::KernelCfwBase;

use super::support::{self, apply_ios27, va};

const COMPONENT: &str = "kernelcache";

pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let mut cfw = KernelCfwBase::parse(buffer)?;
    let mut records = Records::new(COMPONENT, context);
    let ios27 = apply_ios27(context);

    // Group A.
    patch_sandbox_hooks_extended(&cfw, buffer, ios27, &mut records)?;
    patch_iouc_failed_macf(&cfw, buffer, &mut records)?;
    // iOS-27 gate / its 26.x counterpart.
    if ios27 {
        patch_iouc_failed_sandbox(&cfw, buffer, &mut records)?;
    } else {
        patch_paravirt_user_clients_narrow(&cfw, buffer, &mut records)?;
    }
    // Group B.
    patch_proc_security_policy(&mut cfw, buffer, &mut records)?;
    patch_mac_mount(&cfw, buffer, &mut records)?;
    // Group C (iOS-27 only).
    if ios27 {
        patch_exec_security_policy_kill(&cfw, buffer, &mut records)?;
        patch_container_manager_upcall(&cfw, buffer, &mut records)?;
        patch_fpfs_scoped_vnode_open(&cfw, buffer, &mut records)?;
    }
    Ok(records.finish())
}

// MARK: - proc_security_policy stub

pub(crate) fn patch_proc_security_policy(
    cfw: &mut KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let policy = match cfw.find_proc_security_policy(buffer) {
        Some(off) => off,
        None => return Ok(()),
    };
    let va0 = cfw.base().file_offset_to_va(policy);
    let va1 = cfw.base().file_offset_to_va(policy + 4);
    records.emit(
        buffer,
        policy,
        &arm64::encode_u32(constants::MOV_X0_0),
        va0,
        "kernel-boot-proc_security_policy.mov_x0_0",
        "mov x0,#0 [_proc_security_policy]",
    )?;
    records.emit(
        buffer,
        policy + 4,
        &arm64::encode_u32(constants::RET),
        va1,
        "kernel-boot-proc_security_policy.ret",
        "ret [_proc_security_policy]",
    )?;
    Ok(())
}

// MARK: - Sandbox extended hooks -> allow stub

pub(crate) fn patch_sandbox_hooks_extended(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    ios27: bool,
    records: &mut Records,
) -> Result<(), PatchError> {
    let ops_table = match support::find_sandbox_ops_table(buffer) {
        Some(table) => table,
        None => return Ok(()),
    };
    let allow_stub = match find_sandbox_allow_stub(cfw, buffer) {
        Some(stub) => stub,
        None => return Ok(()),
    };

    let mut indices: Vec<usize> = vec![
        201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 245, 249, 250, 252, 254, 255, 256, 257,
        258, 259, 260, 261, 264, 265, 270, 275, 276, 277, 278, 279, 280, 281, 282, 283, 316,
    ];
    if ios27 {
        indices.push(124);
    } else {
        indices.push(267);
    }

    for idx in indices {
        let entry_off = ops_table + idx * 8;
        if entry_off + 8 > buffer.len() {
            continue;
        }
        let entry_raw = buffer.u64_at(entry_off).unwrap_or(0);
        if entry_raw == 0 {
            continue;
        }
        if let Some(new_bytes) = support::retarget_auth_rebase(entry_raw, allow_stub) {
            // The sandbox-ext records carry no virtual address upstream.
            let id = format!("kernel-boot-sandbox_ext.{idx}");
            records.emit(
                buffer,
                entry_off,
                &new_bytes,
                None,
                &id,
                "ops -> allow stub",
            )?;
        }
    }
    Ok(())
}

/// The common Sandbox allow stub `mov x0,#0 ; ret` — the highest-address instance in sandbox text.
fn find_sandbox_allow_stub(cfw: &KernelCfwBase, buffer: &Buffer) -> Option<usize> {
    let (start, end) = cfw.base().sandbox_text_range(buffer);
    let mut best = None;
    let mut off = start;
    while off + 8 < end {
        if buffer.u32_at(off) == Some(constants::MOV_X0_0)
            && buffer.u32_at(off + 4) == Some(constants::RET)
        {
            best = Some(off);
        }
        off += 4;
    }
    best
}

// MARK: - IOUC MACF gate

pub(crate) fn patch_iouc_failed_macf(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let fail_off = match buffer.find_string("IOUC %s failed MACF in process %s", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let refs = cfw.base().find_string_refs(buffer, fail_off);
    for reference in &refs {
        let adrp_off = reference.adrp_offset;
        let func_start = match cfw.base().find_function_start(buffer, adrp_off, 0x4000) {
            Some(start) => start,
            None => continue,
        };
        let func_end = cfw.find_func_end(buffer, func_start, 0x2000);
        let search_start = func_start.max(adrp_off.saturating_sub(0x120));
        let search_end = func_end.min(adrp_off + 4);

        let mut off = search_start;
        while off + 4 < search_end {
            if let Some(bl_target) = cfw.base().decode_bl(buffer, off) {
                let cbz = buffer.u32_at(off + 4).unwrap_or(0);
                if inst::is_cbz_w(cbz)
                    && inst::rd(cbz) == 0
                    && has_macf_aggregator_shape(cfw, buffer, bl_target)
                    && let Some((allow_target, _)) = cfw.decode_branch_target(buffer, off + 4)
                    && allow_target > off
                    && allow_target < func_end
                    && adrp_off > off + 4
                    && adrp_off < func_end.min(off + 0x80)
                    && let Some(bytes) = encoder::b((off + 4) as i64, allow_target as i64)
                {
                    records.emit(
                        buffer,
                        off + 4,
                        &bytes,
                        va(cfw, off + 4),
                        "kernel-boot-iouc_macf_gate",
                        "b [IOUC MACF deny -> allow]",
                    )?;
                    return Ok(());
                }
            }
            off += 4;
        }
    }
    Ok(())
}

/// LDR X10,[X10,#0x9e8] then BLRAA/BLRAB/BLR X10 — the MACF aggregator shape.
fn has_macf_aggregator_shape(cfw: &KernelCfwBase, buffer: &Buffer, callee: usize) -> bool {
    if callee >= buffer.len() {
        return false;
    }
    let func_end = cfw.find_func_end(buffer, callee, 0x400);
    let mut saw_slot = false;
    let mut saw_call = false;
    let mut off = callee;
    while off < func_end {
        let word = buffer.u32_at(off).unwrap_or(0);
        if word == constants::LDR_X10_X10_0X9E8 {
            saw_slot = true;
        }
        // BLR/BLRAA/BLRAB X10 — the indirect dispatch. The modifier register (SP, x17, …) is free,
        // so match the opcode on Rn==10 only, as upstream's `op.hasPrefix("x10")` does.
        let rn = (word >> 5) & 0x1F;
        let is_blr = word & 0xFFFF_FC1F == 0xD63F_0000;
        let is_blraa = word & 0xFFFF_FC00 == 0xD73F_0800;
        let is_blrab = word & 0xFFFF_FC00 == 0xD73F_0C00;
        if rn == 10 && (is_blr || is_blraa || is_blrab) {
            saw_call = true;
        }
        if saw_slot && saw_call {
            return true;
        }
        off += 4;
    }
    false
}

// MARK: - IOUC sandbox gate (iOS-27)

pub(crate) fn patch_iouc_failed_sandbox(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let fail_off = match buffer.find_string("IOUC %s failed sandbox in process %s", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    for reference in cfw.base().find_string_refs(buffer, fail_off) {
        let adrp_off = reference.adrp_offset;
        let func_start = match cfw.base().find_function_start(buffer, adrp_off, 0x4000) {
            Some(start) => start,
            None => continue,
        };
        let func_end = cfw.find_func_end(buffer, func_start, 0x2000);

        if let Some((deny_entry, allow_target)) =
            find_sandbox_gate(cfw, buffer, func_start, func_end, adrp_off)
            && let Some(bytes) = encoder::b(deny_entry as i64, allow_target as i64)
        {
            records.emit(
                buffer,
                deny_entry,
                &bytes,
                va(cfw, deny_entry),
                "kernel-boot-iouc_sandbox_gate",
                "b [IOUC sandbox deny -> allow]",
            )?;
            return Ok(());
        }
    }
    Ok(())
}

/// The CBNZ-deny / B.EQ-allow pair of the IOUC sandbox gate, shared by the paravirt allowlist.
fn find_sandbox_gate(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    func_start: usize,
    func_end: usize,
    adrp_off: usize,
) -> Option<(usize, usize)> {
    let mut off = func_start;
    while off < adrp_off {
        let insn = buffer.u32_at(off).unwrap_or(0);
        if inst::is_cbnz_w(insn)
            && let Some((deny_entry, _)) = cfw.decode_branch_target(buffer, off)
            && deny_entry <= adrp_off
            && adrp_off < deny_entry + 0x60
            && deny_entry > func_start
            && deny_entry < func_end
        {
            // The allow target is a nearby B.EQ (the NotPermitted accept), within a small window.
            let mut back = off.saturating_sub(4);
            let floor = off.saturating_sub(0x14);
            while back > func_start && back >= floor {
                let word = buffer.u32_at(back).unwrap_or(0);
                if inst::is_beq(word)
                    && let Some((target, _)) = cfw.decode_branch_target(buffer, back)
                    && target > func_start
                    && target < func_end
                {
                    return Some((deny_entry, target));
                }
                if back < 4 {
                    break;
                }
                back -= 4;
            }
        }
        off += 4;
    }
    None
}

// MARK: - ___mac_mount twin bypass

pub(crate) fn patch_mac_mount(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let str_off = match buffer.find_string("mount_common()", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let refs = cfw.base().find_string_refs(buffer, str_off);
    let mount_common = match refs.first().and_then(|r| {
        cfw.base()
            .find_function_start(buffer, r.adrp_offset, 0x4000)
    }) {
        Some(off) => off,
        None => return Ok(()),
    };

    let (code_start, code_end) = cfw
        .base()
        .code_ranges()
        .first()
        .copied()
        .unwrap_or((0, buffer.len()));
    let search_start = code_start.max(mount_common.saturating_sub(0x5000));
    let search_end = code_end.min(mount_common + 0x5000);

    let mut candidates: std::collections::BTreeMap<usize, (usize, usize)> =
        std::collections::BTreeMap::new();
    let mut off = search_start;
    while off < search_end {
        if cfw.base().decode_bl(buffer, off) == Some(mount_common)
            && let Some(caller) = cfw.base().find_function_start(buffer, off, 0x4000)
            && caller != mount_common
            && !candidates.contains_key(&caller)
        {
            let caller_end = cfw.find_func_end(buffer, caller, 0x1200);
            if let Some(sites) =
                match_upstream_mount_wrapper(cfw, buffer, caller, caller_end, mount_common)
            {
                candidates.insert(caller, sites);
            }
        }
        off += 4;
    }

    if candidates.len() != 1 {
        return Ok(());
    }
    let (branch_off, mov_off) = *candidates.values().next().unwrap();

    let clear_bytes = match encode_mov_x_zero_for_ldrb_dest(buffer, mov_off) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };
    records.emit(
        buffer,
        branch_off,
        &arm64::encode_u32(constants::NOP),
        va(cfw, branch_off),
        "kernel-boot-mac_mount.flag_gate",
        "NOP [___mac_mount upstream flag gate]",
    )?;
    records.emit(
        buffer,
        mov_off,
        &clear_bytes,
        va(cfw, mov_off),
        "kernel-boot-mac_mount.state_clear",
        "mov x,xzr [___mac_mount upstream state clear]",
    )?;
    Ok(())
}

fn match_upstream_mount_wrapper(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    start: usize,
    end: usize,
    mount_common: usize,
) -> Option<(usize, usize)> {
    let mut calls = false;
    let mut off = start;
    while off < end {
        if cfw.base().decode_bl(buffer, off) == Some(mount_common) {
            calls = true;
            break;
        }
        off += 4;
    }
    if !calls {
        return None;
    }
    let flag_gate = find_flag_gate(buffer, start, end)?;
    let state_gate = find_state_gate(buffer, start, end)?;
    Some((flag_gate, state_gate))
}

/// Unique `tbnz wN,#5,<deny>` where the deny block starts with `mov w?,#1`.
fn find_flag_gate(buffer: &Buffer, start: usize, end: usize) -> Option<usize> {
    let mut hits = Vec::new();
    let mut off = start;
    while off + 4 < end {
        let word = buffer.u32_at(off).unwrap_or(0);
        if is_tbnz(word)
            && tb_bit(word) == 5
            && is_w_test(word)
            && let Some(target) = tb_target(word, off)
            && target >= start
            && target < end
        {
            let tword = buffer.u32_at(target).unwrap_or(0);
            // mov w?,#1 (MOVZ W,#1).
            if tword & 0xFFFF_FFE0 == 0x5280_0020 {
                hits.push(off);
            }
        }
        off += 4;
    }
    if hits.len() == 1 { Some(hits[0]) } else { None }
}

/// Unique `ldrb wN,[xBase,#imm] ; tbz/tbnz wN,#6,<target>` (same register); returns the LDRB.
fn find_state_gate(buffer: &Buffer, start: usize, end: usize) -> Option<usize> {
    let mut hits = Vec::new();
    let mut off = start;
    while off + 8 <= end {
        let ldr = buffer.u32_at(off).unwrap_or(0);
        let br = buffer.u32_at(off + 4).unwrap_or(0);
        let is_ldrb = ldr & 0xFFC0_0000 == 0x3940_0000; // LDRB Wt unsigned
        let is_tb = (br & 0x7E00_0000) == 0x3600_0000; // TBZ/TBNZ
        if is_ldrb && is_tb && tb_bit(br) == 6 && is_w_test(br) && inst::rd(br) == inst::rd(ldr) {
            hits.push(off);
        }
        off += 4;
    }
    if hits.len() == 1 { Some(hits[0]) } else { None }
}

fn encode_mov_x_zero_for_ldrb_dest(buffer: &Buffer, off: usize) -> Option<[u8; 4]> {
    let word = buffer.u32_at(off)?;
    if word & 0xFFC0_0000 != 0x3940_0000 {
        return None;
    }
    let rd = inst::rd(word);
    if rd >= 31 {
        return None;
    }
    Some(encoder::mov_x(rd, 31))
}

fn is_tbnz(word: u32) -> bool {
    word & 0x7F00_0000 == 0x3700_0000
}

/// The tested bit index of a TBZ/TBNZ.
fn tb_bit(word: u32) -> u32 {
    (((word >> 31) & 1) << 5) | ((word >> 19) & 0x1F)
}

/// Whether a TBZ/TBNZ tests a W register (bit index < 32).
fn is_w_test(word: u32) -> bool {
    (word >> 31) & 1 == 0
}

fn tb_target(word: u32, pc: usize) -> Option<usize> {
    let imm14 = ((word >> 5) & 0x3FFF) as i64;
    let signed = (imm14 << 50) >> 50;
    let target = pc as i64 + signed * 4;
    if target >= 0 {
        Some(target as usize)
    } else {
        None
    }
}

// MARK: - exec ip_mac_return SECURITY_POLICY kill (iOS-27)

pub(crate) fn patch_exec_security_policy_kill(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let (ks, ke) = match cfw.kern_text_range() {
        Some(range) => range,
        None => return Ok(()),
    };
    const MOVZ_W0_9: u32 = 0x5280_0120;
    const MOVZ_W1_8: u32 = 0x5280_0101;

    let mut hits = Vec::new();
    let mut off = ks;
    while off + 8 <= ke {
        if buffer.u32_at(off) == Some(MOVZ_W0_9) && buffer.u32_at(off + 4) == Some(MOVZ_W1_8) {
            let cbz_off = off.wrapping_sub(4);
            let ldr_off = off.wrapping_sub(8);
            if cbz_off >= ks {
                let cbz = buffer.u32_at(cbz_off).unwrap_or(0);
                let ldr = buffer.u32_at(ldr_off).unwrap_or(0);
                let is_cbz_w = inst::is_cbz_w(cbz);
                let is_ldr_w = ldr & 0xFFC0_0000 == 0xB940_0000;
                if is_cbz_w
                    && is_ldr_w
                    && let Some((target, _)) = cfw.decode_branch_target(buffer, cbz_off)
                    && target > off + 8
                {
                    hits.push(cbz_off);
                }
            }
        }
        off += 4;
    }
    if hits.len() != 1 {
        return Ok(());
    }
    let cbz_off = hits[0];
    let target = match cfw.decode_branch_target(buffer, cbz_off) {
        Some((target, _)) => target,
        None => return Ok(()),
    };
    if let Some(bytes) = encoder::b(cbz_off as i64, target as i64) {
        records.emit(
            buffer,
            cbz_off,
            &bytes,
            va(cfw, cbz_off),
            "kernel-boot-exec_security_policy_kill",
            "cbz -> b [exec ip_mac_return SECURITY_POLICY kill bypass]",
        )?;
    }
    Ok(())
}

// MARK: - container-manager exec upcall (iOS-27)

pub(crate) fn patch_container_manager_upcall(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let str_off = match buffer.find_string("failed to upcall to containermanagerd", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let mut hits = Vec::new();
    for reference in cfw.base().find_string_refs(buffer, str_off) {
        let adrp_off = reference.adrp_offset;
        if adrp_off < 8 {
            continue;
        }
        let cbz_off = adrp_off - 4;
        let bl_off = adrp_off - 8;
        let cbz = buffer.u32_at(cbz_off).unwrap_or(0);
        let bl = buffer.u32_at(bl_off).unwrap_or(0);
        if inst::is_cbz_w(cbz)
            && inst::rd(cbz) == 0
            && inst::is_bl(bl)
            && let Some((target, _)) = cfw.decode_branch_target(buffer, cbz_off)
            && target < cbz_off
            && support::in_code(cfw, target)
        {
            hits.push((cbz_off, target));
        }
    }
    if hits.len() != 1 {
        return Ok(());
    }
    let (cbz_off, target) = hits[0];
    if let Some(bytes) = encoder::b(cbz_off as i64, target as i64) {
        records.emit(
            buffer,
            cbz_off,
            &bytes,
            va(cfw, cbz_off),
            "kernel-boot-container_manager_upcall_force_success",
            "cbz w0 -> b [force container-manager exec upcall success]",
        )?;
    }
    Ok(())
}

// MARK: - fpfs scoped vnode_check_open (iOS-27)

const VNODE_CHECK_OPEN_INDEX: usize = 267;

pub(crate) fn patch_fpfs_scoped_vnode_open(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let ops_table = match support::find_sandbox_ops_table(buffer) {
        Some(table) => table,
        None => return Ok(()),
    };
    let entry_off = ops_table + VNODE_CHECK_OPEN_INDEX * 8;
    if entry_off + 8 > buffer.len() {
        return Ok(());
    }
    let entry_raw = buffer.u64_at(entry_off).unwrap_or(0);
    if entry_raw & (1 << 63) == 0 {
        return Ok(());
    }
    let real_hook = match cfw.decode_chained_ptr(buffer, entry_raw) {
        Some(off) if support::in_code(cfw, off) => off,
        _ => return Ok(()),
    };

    let cave_off = match cfw.find_code_cave(buffer, 20 * 4, 4) {
        Some(off) => off,
        None => return Ok(()),
    };
    let cave_bytes = match build_scoped_open_cave(cave_off, real_hook) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };
    let new_entry = match support::retarget_auth_rebase(entry_raw, cave_off) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };
    records.emit(
        buffer,
        entry_off,
        &new_entry,
        None,
        "kernel-boot-fpfs_scoped_open.ops_retarget",
        "ops[267] -> FileProvider-scoped vnode_check_open trampoline",
    )?;
    records.emit(
        buffer,
        cave_off,
        &cave_bytes,
        None,
        "kernel-boot-fpfs_scoped_open.cave",
        "trampoline: FileProvider daemons -> real check, else allow",
    )?;
    Ok(())
}

/// Build the x10 half-word materialisation for an 8-byte p_comm prefix.
fn movk_x10(hw: [u16; 4]) -> [u32; 4] {
    let mut out = [0u32; 4];
    out[0] = 0xD280_0000 | (u32::from(hw[0]) << 5) | 10; // movz x10,#hw0
    for i in 1..4 {
        out[i] = 0xF280_0000 | ((i as u32) << 21) | (u32::from(hw[i]) << 5) | 10;
    }
    out
}

fn build_scoped_open_cave(cave_off: usize, real_hook: usize) -> Option<Vec<u8>> {
    let mut w: Vec<u32> = vec![
        0xD538_D088, // mrs x8, tpidr_el1
        0xF941_F908, // ldr x8,[x8,#0x3F0]  ; uthread
        0xF940_0D08, // ldr x8,[x8,#0x18]   ; proc
        0x9115_B108, // add x8,x8,#0x56C    ; &p_comm
        0xF940_0109, // ldr x9,[x8]         ; p_comm[0:8]
    ];
    w.extend_from_slice(&movk_x10([0x6552, 0x6F73, 0x766C, 0x7265])); // "Resolver"
    w.push(0xEB0A_013F); // cmp x9,x10
    let beq_a = w.len();
    w.push(0);
    w.extend_from_slice(&movk_x10([0x6966, 0x656C, 0x7270, 0x766F])); // "fileprov"
    w.push(0xEB0A_013F); // cmp x9,x10
    let beq_b = w.len();
    w.push(0);
    w.push(0xD280_0000); // mov x0,#0
    w.push(0xD65F_03C0); // ret
    let enforce = w.len();
    w.push(0); // b <realHook>

    let beq = |from: usize| -> u32 {
        let imm19 = (((enforce - from) as i64) & 0x7FFFF) as u32;
        0x5400_0000 | (imm19 << 5)
    };
    w[beq_a] = beq(beq_a);
    w[beq_b] = beq(beq_b);
    let b_data = encoder::b((cave_off + enforce * 4) as i64, real_hook as i64)?;
    w[enforce] = u32::from_le_bytes(b_data);

    if w.len() != 20 {
        return None;
    }
    let mut data = Vec::with_capacity(80);
    for word in w {
        data.extend_from_slice(&arm64::encode_u32(word));
    }
    Some(data)
}

// MARK: - paravirt user-client narrow allowlist (26.x/18.x)

const ALLOWED_CLASS_PREFIXES: [[u16; 4]; 4] = [
    [0x7041, 0x6C70, 0x5065, 0x7261], // "ApplePar"
    [0x7041, 0x6C70, 0x5665, 0x6469], // "AppleVid"
    [0x7041, 0x6C70, 0x5665, 0x7269], // "AppleVir"
    [0x4F49, 0x7553, 0x6672, 0x6361], // "IOSurfac"
];

pub(crate) fn patch_paravirt_user_clients_narrow(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let fail_off = match buffer.find_string("IOUC %s failed sandbox in process %s", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    for reference in cfw.base().find_string_refs(buffer, fail_off) {
        let adrp_off = reference.adrp_offset;
        let func_start = match cfw.base().find_function_start(buffer, adrp_off, 0x4000) {
            Some(start) => start,
            None => continue,
        };
        let func_end = cfw.find_func_end(buffer, func_start, 0x2000);
        let (deny_entry, allow_target) =
            match find_sandbox_gate(cfw, buffer, func_start, func_end, adrp_off) {
                Some(pair) => pair,
                None => continue,
            };

        let site = adrp_off - 8;
        let deny_continue = adrp_off - 4;
        if site <= deny_entry {
            continue;
        }
        let displaced = buffer.u32_at(site).unwrap_or(0);
        // ldr Xt,[sp,#imm].
        if displaced & 0xFFC0_0000 != 0xF940_0000 || (displaced >> 5) & 0x1F != 31 {
            continue;
        }

        let word_count = 2 + ALLOWED_CLASS_PREFIXES.len() * 6 + 2 + 1;
        let cave_off = match cfw.find_code_cave(buffer, word_count * 4, 4) {
            Some(off) => off,
            None => return Ok(()),
        };
        let cave_bytes =
            match build_allowlist_cave(cave_off, displaced, deny_continue, allow_target) {
                Some(bytes) => bytes,
                None => return Ok(()),
            };
        let redirect = match encoder::b(site as i64, cave_off as i64) {
            Some(bytes) => bytes,
            None => return Ok(()),
        };
        records.emit(
            buffer,
            site,
            &redirect,
            va(cfw, site),
            "kernel-cfw-paravirt_user_clients.redirect",
            "ldr Xt,[sp,#imm] -> b cave [paravirt user-client allowlist]",
        )?;
        records.emit(
            buffer,
            cave_off,
            &cave_bytes,
            va(cfw, cave_off),
            "kernel-cfw-paravirt_user_clients.cave",
            "allow paravirt user clients, else deny",
        )?;
        return Ok(());
    }
    Ok(())
}

fn build_allowlist_cave(
    cave_off: usize,
    displaced: u32,
    deny_continue: usize,
    allow_target: usize,
) -> Option<Vec<u8>> {
    let build_const = |hw: [u16; 4]| -> [u32; 4] {
        let mut out = [0u32; 4];
        out[0] = 0xD280_0000 | (u32::from(hw[0]) << 5) | 10;
        for i in 1..4 {
            out[i] = 0xF280_0000 | ((i as u32) << 21) | (u32::from(hw[i]) << 5) | 10;
        }
        out
    };

    let mut w: Vec<u32> = vec![
        0,           // cbz x0, Ldeny
        0xF940_0009, // ldr x9,[x0]
    ];
    let mut beq_sites = Vec::new();
    for hw in ALLOWED_CLASS_PREFIXES {
        w.extend_from_slice(&build_const(hw));
        w.push(0xEB0A_013F); // cmp x9,x10
        beq_sites.push(w.len());
        w.push(0); // b.eq Lallow
    }
    let deny_idx = w.len();
    w.push(displaced);
    let deny_branch_idx = w.len();
    w.push(0); // b <denyContinue>
    let allow_idx = w.len();
    w.push(0); // Lallow: b <allowTarget>

    // cbz x0, Ldeny.
    w[0] = 0xB400_0000 | (((deny_idx as u32) & 0x7FFFF) << 5);
    for &site in &beq_sites {
        let imm19 = (((allow_idx - site) as i64) & 0x7FFFF) as u32;
        w[site] = 0x5400_0000 | (imm19 << 5);
    }
    let deny_b = encoder::b(
        (cave_off + deny_branch_idx * 4) as i64,
        deny_continue as i64,
    )?;
    let allow_b = encoder::b((cave_off + allow_idx * 4) as i64, allow_target as i64)?;
    w[deny_branch_idx] = u32::from_le_bytes(deny_b);
    w[allow_idx] = u32::from_le_bytes(allow_b);

    let mut data = Vec::with_capacity(w.len() * 4);
    for word in w {
        data.extend_from_slice(&arm64::encode_u32(word));
    }
    Some(data)
}
