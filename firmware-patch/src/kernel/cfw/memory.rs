// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Memory/*.swift.
//
// The kernel CFW memory patches: skip the kernel-map panic (port_to_map), force the root-vs-preboot
// gate (shared_region_map), force the cs_bypass fast path (vm_fault_enter_prepare), bypass the W^X
// downgrade (vm_map_protect), plus the iOS-27 shared-region widening and the opt-in TV TPRO pager
// default. Decisions use raw-word decoding (see process.rs) rather than Capstone register names.

use crate::arm64::{self, inst};
use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;
use crate::kernel::base::KernelCfwBase;

use super::process::{
    cmp_reg, cmp_w_imm, decode_logical_imm, is_b_cond, is_b_cond_any, is_cmp, ldst_unscaled,
    ldst_unsigned, movz_w, test_bit_branch, word,
};

mod shared_region_size;
mod tv_tpro_pagers;

pub use shared_region_size::shared_region_size;
pub use tv_tpro_pagers::tv_tpro_pagers;

/// Run the memory subsystem's custom-firmware patches.
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let cfw = KernelCfwBase::parse(buffer)?;
    let mut records = Records::new(super::process::COMPONENT, context);
    super::process::run_steps(
        &cfw,
        buffer,
        &mut records,
        &[
            tv_tpro_pagers,
            port_to_map,
            shared_region_map,
            shared_region_size,
            vm_fault_enter_prepare,
            vm_map_protect,
        ],
    )?;
    Ok(records.finish())
}

// MARK: - port_to_map

/// Replace the conditional branch guarding the kernel-map panic with an unconditional one.
pub fn port_to_map(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let id = "kernel-boot-port_to_map.skip_panic";
    if !records.allows(id) {
        return Ok(());
    }
    let str_off = match buffer.find_string("userspace has control access to a kernel map", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let refs = cfw.base().find_string_refs(buffer, str_off);
    for reference in &refs {
        let adrp_off = reference.adrp_offset;
        let scan_limit = adrp_off.saturating_sub(0x60);
        let mut back = adrp_off.saturating_sub(4);
        while back >= scan_limit {
            if back + 8 <= buffer.len()
                && let (Some(i0), Some(i1)) = (word(buffer, back), word(buffer, back + 4))
                && is_cmp(i0)
                && is_b_cond_any(i1)
                && let Some((target, _)) = cfw.decode_branch_target(buffer, back + 4)
                && target > adrp_off
                && let Some(bytes) = arm64::encoder::b((back + 4) as i64, target as i64)
            {
                records.emit(
                    buffer,
                    back + 4,
                    &bytes,
                    cfw.base().file_offset_to_va(back + 4),
                    id,
                    "b [_convert_port_to_map skip panic]",
                )?;
                return Ok(());
            }
            if back < 4 {
                break;
            }
            back -= 4;
        }
    }
    Ok(())
}

// MARK: - shared_region_map

/// Force `cmp x0, x0` in the root-vs-preboot gate of `shared_region_map_and_slide_setup`.
pub fn shared_region_map(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let id = "kernel-boot-shared_region_map";
    if !records.allows(id) {
        return Ok(());
    }
    let str_off = match buffer.find_string("/private/preboot/Cryptexes", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let refs = cfw.base().find_string_refs(buffer, str_off);
    let func_start = match refs.first().and_then(|r| {
        cfw.base()
            .find_function_start(buffer, r.adrp_offset, 0x4000)
    }) {
        Some(func) => func,
        None => return Ok(()),
    };
    let func_end = cfw.find_func_end(buffer, func_start, 0x2000);

    let mut hits: Vec<usize> = Vec::new();
    for reference in &refs {
        let adrp_off = reference.adrp_offset;
        if adrp_off < func_start || adrp_off >= func_end {
            continue;
        }
        if let Some(site) = root_mount_cmp(cfw, buffer, func_start, adrp_off) {
            hits.push(site);
        }
    }
    if hits.len() != 1 {
        return Ok(());
    }
    let site = hits[0];
    records.emit(
        buffer,
        site,
        &arm64::encode_u32(arm64::CMP_X0_X0),
        cfw.base().file_offset_to_va(site),
        id,
        "cmp x0,x0 [_shared_region_map_and_slide_setup]",
    )?;
    Ok(())
}

/// `cmp Xm, Xn ; b.eq #forward ; str xzr, [...]` ending at `str_ref_off`.
fn root_mount_cmp(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    func_start: usize,
    str_ref_off: usize,
) -> Option<usize> {
    let scan_start = func_start.max(str_ref_off.saturating_sub(0x24));
    let scan_end = str_ref_off.min(scan_start + 0x24);
    if scan_start >= scan_end {
        return None;
    }
    let mut off = scan_start;
    while off < scan_end {
        let cmp = word(buffer, off)?;
        let beq = word(buffer, off + 4)?;
        let next = word(buffer, off + 8)?;
        if cmp_reg(cmp).is_some()
            && inst::is_beq(beq)
            && let Some((target, _)) = cfw.decode_branch_target(buffer, off + 4)
            && target > off + 4
            && is_str_xzr(next)
        {
            return Some(off);
        }
        off += 4;
    }
    None
}

/// Whether the word stores XZR (`str xzr, [...]`).
fn is_str_xzr(w: u32) -> bool {
    ldst_unsigned(w)
        .or_else(|| ldst_unscaled(w))
        .map(|ls| !ls.is_load && ls.rt == 31 && ls.width == 64)
        .unwrap_or(false)
}

// MARK: - vm_fault_enter_prepare

/// NOP the TBZ gate so the cs_bypass fast path in `vm_fault_enter_prepare` is taken unconditionally.
pub fn vm_fault_enter_prepare(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let id = "kernel-boot-vm_fault_enter_prepare";
    if !records.allows(id) {
        return Ok(());
    }
    let mut candidate_funcs: Vec<usize> = Vec::new();
    if let Some(func) = cfw.resolve_symbol("_vm_fault_enter_prepare") {
        candidate_funcs.push(func);
    }
    if let Some(str_off) = buffer.find_string("vm_fault_enter_prepare", 0) {
        for reference in cfw.base().find_string_refs(buffer, str_off) {
            if let Some(func) =
                cfw.base()
                    .find_function_start(buffer, reference.adrp_offset, 0x4000)
            {
                candidate_funcs.push(func);
            }
        }
    }
    candidate_funcs.sort_unstable();
    candidate_funcs.dedup();

    let mut sites: Vec<usize> = Vec::new();
    for func_start in candidate_funcs {
        let func_end = cfw.find_func_end(buffer, func_start, 0x4000);
        let site = cs_bypass_gate(buffer, func_start, func_end, 0)
            .or_else(|| cs_bypass_gate(buffer, func_start, func_end, 4));
        if let Some(site) = site
            && !sites.contains(&site)
        {
            sites.push(site);
        }
    }
    if sites.len() != 1 {
        return Ok(());
    }
    let site = sites[0];
    records.emit(
        buffer,
        site,
        &arm64::encode_u32(arm64::NOP),
        cfw.base().file_offset_to_va(site),
        id,
        "NOP [_vm_fault_enter_prepare]",
    )?;
    Ok(())
}

fn cs_bypass_gate(
    buffer: &Buffer,
    start: usize,
    end: usize,
    stack_reloads: usize,
) -> Option<usize> {
    // Pass 1: registers loaded from [*, #0x28] (W) in the first 0x120 bytes.
    let mut flag_regs: Vec<u32> = Vec::new();
    let prologue_end = end.min(start + 0x120);
    let mut off = start;
    while off < prologue_end {
        if let Some(w) = word(buffer, off)
            && let Some(ls) = ldst_unsigned(w)
            && ls.is_load
            && ls.width == 32
            && ls.disp == 0x28
            && !flag_regs.contains(&ls.rt)
        {
            flag_regs.push(ls.rt);
        }
        off += 4;
    }
    if flag_regs.is_empty() {
        return None;
    }

    // Pass 2: tbz Wflags,#3 / mov Wt,#0 / (frame reloads) / b.
    let mut hits: Vec<usize> = Vec::new();
    off = (start + 0x80).max(start);
    while off + 8 < end {
        if let Some(tbb) = test_bit_branch(buffer, off)
            && !tbb.nonzero
            && tbb.bit == 3
            && flag_regs.contains(&tbb.rt)
        {
            let mov = word(buffer, off + 4)?;
            let is_mov0 = movz_w(mov).map(|(_, imm)| imm == 0).unwrap_or(false);
            if is_mov0 {
                let mut b_off = off + 8;
                while b_off - (off + 8) < stack_reloads * 4 && b_off + 4 <= end {
                    let reload = word(buffer, b_off)?;
                    let is_frame_reload = (ldst_unsigned(reload).or_else(|| ldst_unscaled(reload)))
                        .map(|ls| ls.is_load && (ls.rn == 29 || ls.rn == 31))
                        .unwrap_or(false);
                    if !is_frame_reload {
                        break;
                    }
                    b_off += 4;
                }
                if let Some(b) = word(buffer, b_off)
                    && b & 0xFC00_0000 == 0x1400_0000
                {
                    hits.push(off);
                }
            }
        }
        off += 4;
    }
    (hits.len() == 1).then(|| hits[0])
}

// MARK: - vm_map_protect

/// Rewrite the W^X-downgrade gate's conditional branch to an unconditional one (shapes A and C).
pub fn vm_map_protect(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let id = "kernel-boot-vm_map_protect";
    if !records.allows(id) {
        return Ok(());
    }
    let str_off = match buffer.find_string("vm_map_protect(", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let refs = cfw.base().find_string_refs(buffer, str_off);
    let func_start = match refs.first().and_then(|r| {
        cfw.base()
            .find_function_start(buffer, r.adrp_offset, 0x4000)
    }) {
        Some(func) => func,
        None => return Ok(()),
    };
    let func_end = cfw.find_func_end(buffer, func_start, 0x2000);

    // Shape A (explicit skip branch), then Shape C (fused ccmp).
    let gate = write_downgrade_gate(cfw, buffer, func_start, func_end)
        .or_else(|| fused_write_downgrade_gate(cfw, buffer));
    if let Some((br_off, target)) = gate
        && let Some(bytes) = arm64::encoder::b(br_off as i64, target as i64)
    {
        records.emit(
            buffer,
            br_off,
            &bytes,
            cfw.base().file_offset_to_va(br_off),
            id,
            "b [_vm_map_protect skip W^X downgrade]",
        )?;
    }
    Ok(())
}

/// Shape A (26.1/26.3): `mov wMask,#6 ; bics wzr,wMask,wProt ; b.ne skip ; tbnz wFlags,#22,skip`.
fn write_downgrade_gate(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    start: usize,
    end: usize,
) -> Option<(usize, usize)> {
    let mut hits: Vec<(usize, usize)> = Vec::new();
    let mut off = start;
    while off + 0x10 < end {
        if let Some(hit) = shape_a_at(cfw, buffer, off, end) {
            hits.push(hit);
        }
        off += 4;
    }
    (hits.len() == 1).then(|| hits[0])
}

fn shape_a_at(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    off: usize,
    end: usize,
) -> Option<(usize, usize)> {
    let (mask_reg, imm) = movz_w(word(buffer, off)?)?;
    if imm != 6 {
        return None;
    }
    // bics wzr, wMask, wProt.
    let bics = word(buffer, off + 4)?;
    if bics & 0x7FE0_0000 != 0x6A20_0000 || inst::rd(bics) != 31 || inst::rn(bics) != mask_reg {
        return None;
    }
    let prot_reg = inst::rm(bics);
    // b.ne skip (forward).
    let bne = word(buffer, off + 8)?;
    if !is_b_cond(bne, 1) {
        return None;
    }
    let (skip_target, _) = cfw.decode_branch_target(buffer, off + 8)?;
    if skip_target <= off + 8 {
        return None;
    }
    // tbnz wFlags, #22, skip.
    let tbnz = test_bit_branch(buffer, off + 12)?;
    if !tbnz.nonzero || tbnz.bit != 22 || tbnz.target != skip_target {
        return None;
    }
    let search_end = skip_target.min(end);
    write_clear_between(buffer, off + 16, search_end, prot_reg)?;
    Some((off + 8, skip_target))
}

/// Shape C (26.4+): the same gate with the entry-flag test folded into a `ccmp`.
fn fused_write_downgrade_gate(cfw: &KernelCfwBase, buffer: &Buffer) -> Option<(usize, usize)> {
    let mut hits: Vec<(usize, usize)> = Vec::new();
    for &(start, end) in cfw.base().code_ranges() {
        let mut off = start;
        while off + 0x18 < end {
            // Prefilter: window must open with mov wMask,#6 (movz) or orr wMask,wzr,#imm.
            let w = word(buffer, off).unwrap_or(0);
            let passes_prefilter = movz_w(w).map(|(_, imm)| imm == 6).unwrap_or(false)
                || (inst::is_orr_imm_w(w) && inst::rn(w) == 31);
            if passes_prefilter && let Some(hit) = shape_c_at(cfw, buffer, off, start, end) {
                hits.push(hit);
            }
            off += 4;
        }
    }
    (hits.len() == 1).then(|| hits[0])
}

fn shape_c_at(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    off: usize,
    range_start: usize,
    range_end: usize,
) -> Option<(usize, usize)> {
    // mov wMask, #6.
    let (mask_reg, imm) = movz_w(word(buffer, off)?)?;
    if imm != 6 {
        return None;
    }
    // bic wMask, wMask, wProt (non-flag-setting).
    let bic = word(buffer, off + 4)?;
    if bic & 0x7FE0_0000 != 0x0A20_0000 || inst::rd(bic) != mask_reg || inst::rn(bic) != mask_reg {
        return None;
    }
    let prot_reg = inst::rm(bic);
    // cmp wMask, #0.
    let (cmp_rn, cmp_imm) = cmp_w_imm(word(buffer, off + 8)?)?;
    if cmp_rn != mask_reg || cmp_imm != 0 {
        return None;
    }
    // ccmp wFlags, #0, #nzcv, eq.
    let ccmp = word(buffer, off + 12)?;
    if ccmp & 0xFFE0_0C10 != 0x7A40_0800
        || (ccmp >> 12) & 0xF != 0 // cond == eq
        || (ccmp >> 16) & 0x1F != 0
    // imm5 == 0
    {
        return None;
    }
    let flags_reg = (ccmp >> 5) & 0x1F;
    // b.ne skip (forward).
    let bne = word(buffer, off + 16)?;
    if !is_b_cond(bne, 1) {
        return None;
    }
    let (skip_target, _) = cfw.decode_branch_target(buffer, off + 16)?;
    if skip_target <= off + 16 {
        return None;
    }
    entry_flag_mask(buffer, off, range_start, flags_reg)?;
    let search_start = off + 16 + 4;
    let search_end = skip_target.min(range_end);
    write_clear_between(buffer, search_start, search_end, prot_reg)?;
    Some((off + 16, skip_target))
}

/// Scan back for `and wFlags, wFlags, #bit` isolating a single entry-flag bit (e.g. `1 << 22` on
/// 26.4, `1 << 18` on 27.x).
fn entry_flag_mask(buffer: &Buffer, before: usize, limit: usize, reg: u32) -> Option<usize> {
    let floor = limit.max(before.saturating_sub(0x20));
    let mut off = before.checked_sub(4)?;
    while off >= floor {
        if let Some(w) = word(buffer, off)
            && w & 0xFF80_0000 == 0x1200_0000
            && inst::rd(w) == reg
            && inst::rn(w) == reg
            && let Some(imm) = decode_logical_imm(w, false)
            && imm > 0
            && imm & (imm - 1) == 0
        {
            return Some(off);
        }
        if off < 4 {
            break;
        }
        off -= 4;
    }
    None
}

/// Scan `[start, end)` for `and wProt, wProt, #imm` that clears the middle protection bit.
fn write_clear_between(buffer: &Buffer, start: usize, end: usize, prot_reg: u32) -> Option<usize> {
    let mut off = start;
    while off < end {
        if let Some(w) = word(buffer, off)
            && w & 0xFF80_0000 == 0x1200_0000
            && inst::rd(w) == prot_reg
            && inst::rn(w) == prot_reg
            && let Some(imm) = decode_logical_imm(w, false)
            && imm & 0x7 == 0x3
        {
            return Some(off);
        }
        off += 4;
    }
    None
}
