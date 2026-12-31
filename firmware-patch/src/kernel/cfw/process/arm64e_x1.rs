// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Process/KernelCustomFirmwarePatchArm64eX1.swift.
//
// The iOS-27 ARM64E_X1 admission (subtype-12 binaries, exec PAC, authenticated shared region). Only
// applies to a 27 userland; a 26.x base leaves it gated off. Upstream decides every site with
// Capstone operands; this port decodes the raw instruction words instead (`super`'s shared decoders
// plus the local predicates below), because `Instruction::Register` carries only Capstone's opaque
// id. The site selection — and therefore the bytes the oracle checks — is identical.

use std::collections::HashMap;

use super::{
    LoadStore, cmp_reg, cmp_w_imm, decode_logical_imm, ldst_unscaled, ldst_unsigned, movz_w, word,
};
use crate::arm64::encoder::{Condition, b, b_cond, ccmp_w_imm, cmp_w_imm as enc_cmp_w_imm};
use crate::arm64::inst;
use crate::binary::Buffer;
use crate::component::{PatchError, Records};
use crate::kernel::base::KernelCfwBase;

/// One admission site: its instruction offset, the W register the subtype is compared through, and
/// its record name.
struct Site {
    offset: usize,
    register: u32,
    name: &'static str,
}

/// Admit subtype-12 binaries and select the authenticated shared region (iOS 27 only).
pub fn arm64e_x1(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let id = "kernel-boot-arm64e_x1";
    if !records.allows(id) {
        return Ok(());
    }
    // iOS-27-only applicability: a 26.x userland admits no subtype-12 binaries, so the patch is a
    // no-op there even though the preset lists it (the gate is preset on/off; version gating is ours,
    // like the sandbox/storage/keystore iOS-27 patches). The standard 26.6.2 oracle carries no
    // arm64e_x1 records, so emitting here would be spurious and would shift the later code caves.
    if !super::super::support::apply_ios27(records.context()) {
        return Ok(());
    }
    let (start, end) = match cfw.kern_text_range() {
        Some(range) => range,
        None => return Ok(()),
    };

    // The BL index over the kernel code ranges (target file offset -> caller offsets), rebuilt here
    // from the public `decode_bl`; the base keeps its own copy private.
    let bl_index = build_bl_index(cfw, buffer);

    // ml_grade_binary: the unique subtype decision (cbz-returns-grade head, cmp/b.eq/tst/mov/cinc/and
    // tail) anchored on the per-CPU load + BL xref that starts the function.
    let grade = match find_grade(cfw, buffer, start, end, &bl_index) {
        Some(grade) => grade,
        None => {
            patch_host_subtype_arm64e_x1_grade(cfw, buffer, start, end, id, &bl_index, records)?;
            return Ok(());
        }
    };

    // The single exec IMGPF_NOJOP PAC gate among ml_grade_binary's callers.
    let empty = Vec::new();
    let callers = bl_index.get(&grade.entry).unwrap_or(&empty);
    let mut exec_sites: Vec<(usize, u32)> = Vec::new();
    for &caller in callers {
        let region = caller + 4;
        // 32 instructions from caller+4; a 9-instruction window centred on each `index`.
        for index in 2..26usize {
            let w0 = region + (index - 2) * 4;
            if w0 + 9 * 4 > buffer.len() {
                break;
            }
            if let Some(register) = exec_pac_gate(cfw, buffer, w0) {
                exec_sites.push((region + index * 4, register));
            }
        }
    }
    if exec_sites.len() != 1 {
        return Ok(());
    }
    let (exec_offset, exec_register) = exec_sites[0];

    // The authenticated shared-region PAC gate following the exec gate.
    let shared = match shared_region_gate(cfw, buffer, exec_offset) {
        Some(shared) => shared,
        None => return Ok(()),
    };

    let sites = [
        Site {
            offset: grade.compare,
            register: 1,
            name: "grade",
        },
        Site {
            offset: exec_offset,
            register: exec_register,
            name: "exec_ptrauth",
        },
        Site {
            offset: shared.0,
            register: shared.1,
            name: "exec_shared_region",
        },
    ];

    let cave = match cfw.find_code_cave(buffer, sites.len() * 12, 4) {
        Some(cave) => cave,
        None => return Ok(()),
    };

    // Build every trampoline and redirect first, so a failed encoding aborts before any write.
    let mut writes: Vec<(usize, Vec<u8>, String)> = Vec::new();
    for (index, site) in sites.iter().enumerate() {
        let trampoline = cave + index * 12;
        let entry = b(site.offset as i64, trampoline as i64);
        let cmp = enc_cmp_w_imm(site.register, 12);
        // NZCV=0110 makes subtype 12 equivalent to CMP Wn,#2 with Wn=2.
        let ccmp = ccmp_w_imm(site.register, 2, 6, Condition::Ne);
        let resume = b((trampoline + 8) as i64, (site.offset + 4) as i64);
        let (entry, cmp, ccmp, resume) = match (entry, cmp, ccmp, resume) {
            (Some(entry), Some(cmp), Some(ccmp), Some(resume)) => (entry, cmp, ccmp, resume),
            _ => return Ok(()),
        };
        let mut cave_bytes = Vec::with_capacity(12);
        cave_bytes.extend_from_slice(&cmp);
        cave_bytes.extend_from_slice(&ccmp);
        cave_bytes.extend_from_slice(&resume);
        writes.push((trampoline, cave_bytes, format!("{}.cave", site.name)));
        writes.push((site.offset, entry.to_vec(), site.name.to_string()));
    }

    for (offset, data, name) in &writes {
        let va = cfw.base().file_offset_to_va(*offset);
        records.emit(
            buffer,
            *offset,
            data,
            va,
            &format!("{id}.{name}"),
            &format!("ARM64E_X1 subtype 12 or legacy subtype 2 [{name}]"),
        )?;
    }
    Ok(())
}

/// The outcome of the ml_grade_binary search: the function entry (for its callers) and the
/// `cmp w1, #2` instruction offset the `.grade` record patches.
struct Grade {
    entry: usize,
    compare: usize,
}

/// 27-era research-board kernels already grade subtype 12 in `ml_grade_binary`, but gate that arm
/// on `cpu_datap->cpu_subtype == 12` while booting with `cpu_subtype == 2`. Route the
/// `cpu_subtype == 2` branch to the subtype-12 arm. Returns `Ok(true)` if applied.
fn patch_host_subtype_arm64e_x1_grade(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    start: usize,
    end: usize,
    id: &str,
    bl_index: &HashMap<usize, Vec<usize>>,
    records: &mut Records,
) -> Result<bool, PatchError> {
    struct HostSubtypeGrade {
        entry: usize,
        branch_offset: usize,
        x1_host_arm: usize,
    }

    let mut candidates: Vec<HostSubtypeGrade> = Vec::new();
    let mut off = start + 16;
    while off + 36 <= end {
        let w0 = unwrap_or_zero(word(buffer, off));
        if is_mrs(w0)
            && let Some((entry, branch_offset, x1_host_arm)) =
                match_host_subtype_grade(cfw, buffer, off)
        {
            candidates.push(HostSubtypeGrade {
                entry,
                branch_offset,
                x1_host_arm,
            });
        }
        off += 4;
    }
    if candidates.len() != 1 {
        return Ok(false);
    }
    let candidate = &candidates[0];

    let mut callers: Vec<usize> = Vec::new();
    for entry in cfw.base().function_entries(buffer, candidate.entry) {
        if let Some(list) = bl_index.get(&entry) {
            callers.extend_from_slice(list);
        }
    }
    let exec_callers = callers
        .into_iter()
        .filter(|&caller| x1_native_exec_pac_gate(cfw, buffer, caller + 4))
        .count();
    if exec_callers != 1 {
        return Ok(false);
    }

    let Some(replacement) = b_cond(
        candidate.branch_offset as i64,
        candidate.x1_host_arm as i64,
        Condition::Eq,
    ) else {
        return Ok(false);
    };
    let va = cfw.base().file_offset_to_va(candidate.branch_offset);
    records.emit(
        buffer,
        candidate.branch_offset,
        &replacement,
        va,
        &format!("{id}.host_subtype_grade"),
        "ARM64E_X1 subtype 12 admission on subtype-2 kernel [ml_grade_binary]",
    )?;
    Ok(true)
}

fn match_host_subtype_grade(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    mrs_off: usize,
) -> Option<(usize, usize, usize)> {
    let w = |at: usize| word(buffer, at);
    // head: mrs Xt, ... ; ldr Xper, [Xt, #...] ; ldr Whost, [Xper, #8] ; cmp #1 ; b.eq ; cmp #2 ; b.eq ; cmp #12 ; b.ne reject
    let tpidr_reg = inst::rd(w(mrs_off)?);
    let per_cpu = decode_ldr(w(mrs_off + 4)?)?;
    if per_cpu.rn != tpidr_reg || per_cpu.width != 64 {
        return None;
    }
    let subtype_load = decode_ldr(w(mrs_off + 8)?)?;
    if subtype_load.rn != per_cpu.rt || subtype_load.disp != 8 {
        return None;
    }
    let host_subtype = subtype_load.rt;
    if cmp_w_imm(w(mrs_off + 12)?) != Some((host_subtype, 1))
        || !super::is_b_cond(w(mrs_off + 16)?, Condition::Eq as u32)
        || cmp_w_imm(w(mrs_off + 20)?) != Some((host_subtype, 2))
        || !super::is_b_cond(w(mrs_off + 24)?, Condition::Eq as u32)
        || cmp_w_imm(w(mrs_off + 28)?) != Some((host_subtype, 12))
        || !super::is_b_cond(w(mrs_off + 32)?, Condition::Ne as u32)
    {
        return None;
    }
    let arm64e_host_arm = cfw.decode_branch_target(buffer, mrs_off + 24)?.0;
    let reject = cfw.decode_branch_target(buffer, mrs_off + 32)?.0;
    if !returns_grade(buffer, reject, 0) {
        return None;
    }

    // Prologue: mov wT, #12 ; movk wT, #0x100, lsl #16 ; cmp w0, wT ; b.ne reject.
    let entry = mrs_off.checked_sub(16)?;
    let (t_reg, mov_imm) = movz_w(w(entry)?)?;
    if mov_imm != 12 {
        return None;
    }
    let movk = w(entry + 4)?;
    if movk & 0xFFE0_0000 != 0x72A0_0000
        || inst::rd(movk) != t_reg
        || inst::mov_imm16(movk) != 0x100
    {
        return None;
    }
    let cmp_w = w(entry + 8)?;
    if cmp_w >> 31 != 0 || cmp_reg(cmp_w) != Some((0, t_reg)) {
        return None;
    }
    if !super::is_b_cond(w(entry + 12)?, Condition::Ne as u32)
        || cfw.decode_branch_target(buffer, entry + 12)?.0 != reject
    {
        return None;
    }

    let branch_offset = mrs_off + 24;
    let x1_host_arm = branch_offset + 12;
    if arm64e_host_arm == x1_host_arm {
        return None;
    }

    // Subtype-2-only arm: cbz w1 -> all(9) ; cmp w1,#1 ; b.eq v8(10) ; cmp w1,#2 ; b.eq arm64eGrade ; b reject.
    let cbz2 = w(arm64e_host_arm)?;
    if !inst::is_cbz_w(cbz2) || inst::rd(cbz2) != 1 {
        return None;
    }
    let all = cfw.decode_branch_target(buffer, arm64e_host_arm)?.0;
    if !returns_grade(buffer, all, 9)
        || cmp_w_imm(w(arm64e_host_arm + 4)?) != Some((1, 1))
        || !super::is_b_cond(w(arm64e_host_arm + 8)?, Condition::Eq as u32)
    {
        return None;
    }
    let v8 = cfw.decode_branch_target(buffer, arm64e_host_arm + 8)?.0;
    if !returns_grade(buffer, v8, 10)
        || cmp_w_imm(w(arm64e_host_arm + 12)?) != Some((1, 2))
        || !super::is_b_cond(w(arm64e_host_arm + 16)?, Condition::Eq as u32)
        || cfw.decode_b_branch(buffer, arm64e_host_arm + 20) != Some(reject)
    {
        return None;
    }
    let arm64e_grade = cfw.decode_branch_target(buffer, arm64e_host_arm + 16)?.0;

    // Subtype-12 arm: cmp w1,#1 ; b.gt highSubtypes ; cbz w1,all ; cmp w1,#1 ; b.eq v8 ; b reject.
    let cbz12 = w(x1_host_arm + 8)?;
    if cmp_w_imm(w(x1_host_arm)?) != Some((1, 1))
        || !super::is_b_cond(w(x1_host_arm + 4)?, Condition::Gt as u32)
        || !inst::is_cbz_w(cbz12)
        || inst::rd(cbz12) != 1
        || cfw.decode_branch_target(buffer, x1_host_arm + 8)?.0 != all
        || cmp_w_imm(w(x1_host_arm + 12)?) != Some((1, 1))
        || !super::is_b_cond(w(x1_host_arm + 16)?, Condition::Eq as u32)
        || cfw.decode_branch_target(buffer, x1_host_arm + 16)?.0 != v8
        || cfw.decode_b_branch(buffer, x1_host_arm + 20) != Some(reject)
    {
        return None;
    }
    let high_subtypes = cfw.decode_branch_target(buffer, x1_host_arm + 4)?.0;

    // High subtypes: cmp w1,#2 ; b.eq arm64eGrade ; cmp w1,#12 ; b.ne reject ; tst w2,#0x0F000000 ; mov wM,#13 ; b (arm64eGrade+8).
    let tst_hi = w(high_subtypes + 16)?;
    let (m_reg, imm13) = movz_w(w(high_subtypes + 20)?)?;
    if cmp_w_imm(w(high_subtypes)?) != Some((1, 2))
        || !super::is_b_cond(w(high_subtypes + 4)?, Condition::Eq as u32)
        || cfw.decode_branch_target(buffer, high_subtypes + 4)?.0 != arm64e_grade
        || cmp_w_imm(w(high_subtypes + 8)?) != Some((1, 12))
        || !super::is_b_cond(w(high_subtypes + 12)?, Condition::Ne as u32)
        || cfw.decode_branch_target(buffer, high_subtypes + 12)?.0 != reject
        || !is_tst_imm_w(tst_hi)
        || inst::rn(tst_hi) != 2
        || decode_logical_imm(tst_hi, false) != Some(0x0F00_0000)
        || imm13 != 13
        || cfw.decode_b_branch(buffer, high_subtypes + 24) != Some(arm64e_grade + 8)
    {
        return None;
    }

    // grade2 at arm64e_grade: tst w2,#0x0F000000 ; mov wM,#11 ; cinc wM,wM ; and w0,wM,w2 ; ret.
    let tst_g2 = w(arm64e_grade)?;
    let cinc = w(arm64e_grade + 8)?;
    let and_w = w(arm64e_grade + 12)?;
    if !is_tst_imm_w(tst_g2)
        || inst::rn(tst_g2) != 2
        || decode_logical_imm(tst_g2, false) != Some(0x0F00_0000)
        || movz_w(w(arm64e_grade + 4)?) != Some((m_reg, 11))
        || !is_csinc_w(cinc)
        || inst::rd(cinc) != m_reg
        || inst::rn(cinc) != m_reg
        || !is_and_shifted_reg_w(and_w)
        || inst::rd(and_w) != 0
        || inst::rn(and_w) != m_reg
        || inst::rm(and_w) != 2
        || w(arm64e_grade + 16)? != crate::arm64::constants::RET
    {
        return None;
    }

    Some((entry, branch_offset, x1_host_arm))
}

fn x1_native_exec_pac_gate(cfw: &KernelCfwBase, buffer: &Buffer, at: usize) -> bool {
    let w = |off: usize| word(buffer, off);
    let (Some(i0), Some(i1), Some(i2), Some(i3), Some(i4), Some(i5), Some(i6), Some(i7), Some(i8)) = (
        w(at),
        w(at + 4),
        w(at + 8),
        w(at + 12),
        w(at + 16),
        w(at + 20),
        w(at + 24),
        w(at + 28),
        w(at + 32),
    ) else {
        return false;
    };
    if !inst::is_cbz_w(i0) || inst::rd(i0) != 0 {
        return false;
    }
    let Some((ebadarch, _)) = cfw.decode_branch_target(buffer, at) else {
        return false;
    };
    let Some(load) = decode_ldr(i1) else {
        return false;
    };
    if load.disp != 8 || !is_and_imm_w(i2) || inst::rn(i2) != load.rt {
        return false;
    }
    let mask_reg = inst::rd(i2);
    let Some(mask_imm) = decode_logical_imm(i2, false) else {
        return false;
    };
    if mask_imm != 0x00FF_FFFF && mask_imm != 0x0FFF_FFFF {
        return false;
    }
    if cmp_w_imm(i3) != Some((mask_reg, 12)) || !super::is_b_cond(i4, Condition::Eq as u32) {
        return false;
    }
    let Some((caps_check, _)) = cfw.decode_branch_target(buffer, at + 16) else {
        return false;
    };
    if caps_check != at + 28
        || cmp_w_imm(i5) != Some((mask_reg, 2))
        || !super::is_b_cond(i6, Condition::Ne as u32)
        || cfw.decode_branch_target(buffer, at + 24).is_none()
        || !is_tst_imm_w(i7)
        || inst::rn(i7) != load.rt
        || decode_logical_imm(i7, false) != Some(0x0F00_0000)
        || !super::is_b_cond(i8, Condition::Eq as u32)
        || cfw.decode_branch_target(buffer, at + 32).is_none()
    {
        return false;
    }
    w(ebadarch).and_then(movz_w) == Some((0, 86))
}

/// Build the kernel BL index (target -> callers) from the code ranges, using the public `decode_bl`.
fn build_bl_index(cfw: &KernelCfwBase, buffer: &Buffer) -> HashMap<usize, Vec<usize>> {
    let mut index: HashMap<usize, Vec<usize>> = HashMap::new();
    for &(start, end) in cfw.base().code_ranges() {
        let mut off = start;
        while off + 4 <= end {
            if let Some(target) = cfw.base().decode_bl(buffer, off) {
                index.entry(target).or_default().push(off);
            }
            off += 4;
        }
    }
    index
}

/// Find the unique `cmp w1, #2` whose surrounding tail is ml_grade_binary's, and whose function
/// entry is found uniquely from the per-CPU load ahead of it.
fn find_grade(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    start: usize,
    end: usize,
    bl_index: &HashMap<usize, Vec<usize>>,
) -> Option<Grade> {
    let mut grades: Vec<Grade> = Vec::new();
    let mut off = start + 12;
    while off + 28 <= end {
        if cmp_w_imm(word(buffer, off)?) == Some((1, 2))
            && grade_tail(cfw, buffer, off)
            && let Some(entry) = grade_entry(buffer, start, off, bl_index)
        {
            grades.push(Grade {
                entry,
                compare: off,
            });
        }
        off += 4;
    }
    (grades.len() == 1).then(|| grades.into_iter().next().unwrap())
}

/// The 11-instruction tail around the `cmp w1, #2` at `compare` (indices `compare-12 .. compare+28`),
/// matching ml_grade_binary's grade computation.
fn grade_tail(cfw: &KernelCfwBase, buffer: &Buffer, compare: usize) -> bool {
    // i[0]=cbz w1 -> returns 9; i[1]=cmp w1,#1; i[2]=b.eq -> returns 10; i[4]=b.ne -> returns 0.
    let i0 = compare.wrapping_sub(12);
    let i1 = compare.wrapping_sub(8);
    let i2 = compare.wrapping_sub(4);
    let i4 = compare + 4;
    let w0 = match word(buffer, i0) {
        Some(w) => w,
        None => return false,
    };
    if !inst::is_cbz_w(w0) || inst::rd(w0) != 1 {
        return false;
    }
    let all = match cfw.decode_branch_target(buffer, i0) {
        Some((target, _)) => target,
        None => return false,
    };
    if !returns_grade(buffer, all, 9) {
        return false;
    }
    if cmp_w_imm(unwrap_or_zero(word(buffer, i1))) != Some((1, 1)) {
        return false;
    }
    let w2 = unwrap_or_zero(word(buffer, i2));
    if !super::is_b_cond(w2, Condition::Eq as u32) {
        return false;
    }
    let v8 = match cfw.decode_branch_target(buffer, i2) {
        Some((target, _)) => target,
        None => return false,
    };
    if !returns_grade(buffer, v8, 10) {
        return false;
    }
    let w4 = unwrap_or_zero(word(buffer, i4));
    if !super::is_b_cond(w4, Condition::Ne as u32) {
        return false;
    }
    let reject = match cfw.decode_branch_target(buffer, i4) {
        Some((target, _)) => target,
        None => return false,
    };
    if !returns_grade(buffer, reject, 0) {
        return false;
    }
    // i[5]=tst w2,#0x0F000000; i[6]=mov wM,#11; i[7]=cinc wM,wM; i[8]=and w0,wM,w2; i[9]=ret.
    let i5 = unwrap_or_zero(word(buffer, compare + 8));
    if !is_tst_imm_w(i5) || inst::rn(i5) != 2 || decode_logical_imm(i5, false) != Some(0x0F00_0000)
    {
        return false;
    }
    let i6 = unwrap_or_zero(word(buffer, compare + 12));
    let mov_reg = match movz_w(i6) {
        Some((rd, 11)) => rd,
        _ => return false,
    };
    let i7 = unwrap_or_zero(word(buffer, compare + 16));
    if !is_csinc_w(i7) || inst::rd(i7) != mov_reg || inst::rn(i7) != mov_reg {
        return false;
    }
    let i8 = unwrap_or_zero(word(buffer, compare + 20));
    if !is_and_shifted_reg_w(i8)
        || inst::rd(i8) != 0
        || inst::rn(i8) != mov_reg
        || inst::rm(i8) != 2
    {
        return false;
    }
    unwrap_or_zero(word(buffer, compare + 24)) == crate::arm64::constants::RET
}

/// Whether `offset` begins `mov w0, #grade; ret`.
fn returns_grade(buffer: &Buffer, offset: usize, grade: u32) -> bool {
    movz_w(unwrap_or_zero(word(buffer, offset))) == Some((0, grade))
        && unwrap_or_zero(word(buffer, offset + 4)) == crate::arm64::constants::RET
}

/// The ml_grade_binary entry in `[compare-0x100, compare)`: the unique `mrs` that is a BL target and
/// is followed by `ldr Xr, [Xr, ...]; ldr ?, [Xr, #8]`.
fn grade_entry(
    buffer: &Buffer,
    start: usize,
    compare: usize,
    bl_index: &HashMap<usize, Vec<usize>>,
) -> Option<usize> {
    let low = start.max(compare.saturating_sub(0x100));
    let mut entries: Vec<usize> = Vec::new();
    let mut addr = low;
    while addr < compare {
        let w = unwrap_or_zero(word(buffer, addr));
        if is_mrs(w) && bl_index.contains_key(&addr) {
            let reg = inst::rd(w);
            let head1 = decode_ldr(unwrap_or_zero(word(buffer, addr + 4)));
            let head2 = decode_ldr(unwrap_or_zero(word(buffer, addr + 8)));
            if let (Some(h1), Some(h2)) = (head1, head2)
                && h1.rt == reg
                && h1.rn == reg
                && h2.rn == reg
                && h2.disp == 8
            {
                entries.push(addr);
            }
        }
        addr += 4;
    }
    (entries.len() == 1).then(|| entries[0])
}

/// The exec IMGPF_NOJOP PAC gate at `w0` (`i[0]`), returning the loaded subtype register.
fn exec_pac_gate(cfw: &KernelCfwBase, buffer: &Buffer, w0: usize) -> Option<u32> {
    let i0 = decode_ldr(word(buffer, w0)?)?;
    if i0.disp != 8 {
        return None;
    }
    let load_reg = i0.rt;
    let i1 = word(buffer, w0 + 4)?;
    if !is_and_imm_w(i1)
        || inst::rd(i1) != load_reg
        || inst::rn(i1) != load_reg
        || decode_logical_imm(i1, false) != Some(0x0FFF_FFFF)
    {
        return None;
    }
    if cmp_w_imm(word(buffer, w0 + 8)?) != Some((load_reg, 2)) {
        return None;
    }
    let i3 = word(buffer, w0 + 12)?;
    if !super::is_b_cond(i3, Condition::Ne as u32) {
        return None;
    }
    let disabled = cfw.decode_branch_target(buffer, w0 + 12)?.0;
    let i4 = word(buffer, w0 + 16)?;
    if !is_and_imm_w(i4) || decode_logical_imm(i4, false) != Some(0x7FFF_FFFF) {
        return None;
    }
    let clear_rd = inst::rd(i4);
    let clear_rn = inst::rn(i4);
    let common = cfw.decode_b_branch(buffer, w0 + 20)?;
    if movz_w(word(buffer, w0 + 24)?) != Some((0, 86)) {
        return None;
    }
    let set = word(buffer, disabled)?;
    if !inst::is_orr_imm_w(set)
        || inst::rd(set) != clear_rd
        || inst::rn(set) != clear_rn
        || decode_logical_imm(set, false) != Some(0x8000_0000)
    {
        return None;
    }
    let store = decode_store(word(buffer, common)?)?;
    (store.rt == clear_rd && store.disp == 0x48).then_some(load_reg)
}

/// The authenticated shared-region PAC gate after `exec_compare`, returning (site, register).
fn shared_region_gate(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    exec_compare: usize,
) -> Option<(usize, u32)> {
    let region = exec_compare + 4;
    let limit = (region + 0x800).min(buffer.len());
    let mut hits: Vec<(usize, u32)> = Vec::new();
    let mut w0 = region;
    while w0 + 6 * 4 <= limit {
        if let Some(hit) = shared_gate_at(cfw, buffer, w0) {
            hits.push(hit);
        }
        w0 += 4;
    }
    (hits.len() == 1).then(|| hits[0])
}

fn shared_gate_at(cfw: &KernelCfwBase, buffer: &Buffer, w0: usize) -> Option<(usize, u32)> {
    let i0 = decode_ldr(word(buffer, w0)?)?;
    let load_reg = i0.rt;
    let i1 = word(buffer, w0 + 4)?;
    if !is_and_imm_w(i1)
        || inst::rd(i1) != load_reg
        || inst::rn(i1) != load_reg
        || decode_logical_imm(i1, false) != Some(0x0FFF_FFFF)
    {
        return None;
    }
    let site = w0 + 8;
    if cmp_w_imm(word(buffer, site)?) != Some((load_reg, 2)) {
        return None;
    }
    let i3 = word(buffer, w0 + 12)?;
    if !super::is_b_cond(i3, Condition::Ne as u32) {
        return None;
    }
    let reject = cfw.decode_branch_target(buffer, w0 + 12)?.0;
    let i4 = decode_ldr(word(buffer, w0 + 16)?)?;
    if i4.disp != 0x48 {
        return None;
    }
    let flags_reg = i4.rt;
    let tbnz = super::test_bit_branch(buffer, w0 + 20)?;
    if !tbnz.nonzero || tbnz.rt != flags_reg || tbnz.bit != 31 || tbnz.target != reject {
        return None;
    }
    // reject opens the failure arm (mov r,#0); reject-12 is the success arm (mov r,#2).
    let failure = movz_w(word(buffer, reject)?)?;
    if failure.1 != 0 {
        return None;
    }
    let success = movz_w(word(buffer, reject.checked_sub(12)?)?)?;
    (success.0 == failure.0 && success.1 == 2).then_some((site, load_reg))
}

// MARK: - Shared raw decoders (reused by cssc.rs)

/// Decode an `LDR`/`STR` (W/X, unsigned or unscaled imm), or `None`. Byte/half loads and other
/// widths are rejected so a decoded `ldr`/`str` matches upstream's mnemonic test.
pub(crate) fn decode_ldst(w: u32) -> Option<LoadStore> {
    let ls = ldst_unsigned(w).or_else(|| ldst_unscaled(w))?;
    (ls.width == 32 || ls.width == 64).then_some(ls)
}

/// Decode an `LDR` (a load through [`decode_ldst`]), or `None`.
pub(crate) fn decode_ldr(w: u32) -> Option<LoadStore> {
    decode_ldst(w).filter(|ls| ls.is_load)
}

/// Decode a `STR` (a store through [`decode_ldst`]), or `None`.
fn decode_store(w: u32) -> Option<LoadStore> {
    decode_ldst(w).filter(|ls| !ls.is_load)
}

/// `MRS Xt, <sysreg>`: op0 `1101_0101_0011`.
pub(crate) fn is_mrs(w: u32) -> bool {
    w >> 20 == 0xD53
}

/// `TST Wn, #imm` ≡ `ANDS WZR, Wn, #imm` (32-bit logical immediate).
fn is_tst_imm_w(w: u32) -> bool {
    w & 0xFF80_0000 == 0x7200_0000 && w & 0x1F == 31
}

/// `AND Wd, Wn, #imm` (32-bit logical immediate).
fn is_and_imm_w(w: u32) -> bool {
    w & 0xFF80_0000 == 0x1200_0000
}

/// `AND Wd, Wn, Wm{, shift #amount}` (32-bit shifted register, any shift type/amount).
fn is_and_shifted_reg_w(w: u32) -> bool {
    w & 0xFF20_0000 == 0x0A00_0000
}

/// `CSINC Wd, Wn, Wm, cond` (the `cinc` alias is `CSINC Wd, Wn, Wn`).
fn is_csinc_w(w: u32) -> bool {
    w & 0xFFE0_0C00 == 0x1A80_0400
}

fn unwrap_or_zero(word: Option<u32>) -> u32 {
    word.unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arm64::constants::BTI_C;
    use crate::arm64::{Disassembler, encoder};
    use crate::context::{Context, Version};
    use base64::Engine;
    use macho::{HeaderBuilder, MH_EXECUTE, SegmentInfo, VM_PROT_EXECUTE, VM_PROT_READ};

    const GRADE_27: &str = "iAGAUgggoHIfAAhrgQQAVIjQONUI0UD5CAlAuR8FAHEgAgBUHwkAcSABAFQfMQBxYQMAVD8EAHFMAgBUgQMAND8EAHEAAwBUFQAAFAEDADQ/BABxgAIAVD8IAHHAAgBUDwAAFCgBgFI/AABxCAGfGkkBgFI/BABxIAGIGsADX9Y/CABxgAEAVD8wAHGBAABUXwwIcqgBgFIJAAAUAACAUsADX9ZAAYBSwANf1iABgFLAA1/WXwwIcmgBgFIIFYgaAH2CCsADX9Y=";
    const EXEC_27: &str = "6TIGlCABADQIC0C5CV0AEj8xAHFgAABUPwkAcUECAFQfDQhyQAIAVMAKgFI=";

    fn fixture27(with_bti: bool, duplicate_exec: bool) -> (Buffer, usize) {
        let grade = base64::engine::general_purpose::STANDARD
            .decode(GRADE_27)
            .unwrap();
        let exec = base64::engine::general_purpose::STANDARD
            .decode(EXEC_27)
            .unwrap();

        let mut block = Vec::new();
        if with_bti {
            block.extend_from_slice(&BTI_C.to_le_bytes());
        }
        let grade_rel = block.len();
        block.extend_from_slice(&grade);
        block.extend_from_slice(&[0xD4; 32]);
        let exec_rel = block.len();
        block.extend_from_slice(&exec);
        if duplicate_exec {
            block.extend_from_slice(&[0xD4; 32]);
            block.extend_from_slice(&exec);
        }

        const PAGE: u64 = 0x4000;
        const BASE: u64 = 0xFFFF_FE00_0700_0000;
        let mut header = HeaderBuilder::new(0x0100_000C, 2, MH_EXECUTE);
        header.add_command(
            SegmentInfo {
                name: "__TEXT".into(),
                vm_address: BASE,
                vm_size: PAGE,
                file_offset: 0,
                file_size: PAGE,
                max_protection: VM_PROT_READ,
                init_protection: VM_PROT_READ,
                flags: 0,
                sections: Vec::new(),
            }
            .to_bytes()
            .unwrap(),
        );
        header.add_command(
            SegmentInfo {
                name: "__TEXT_EXEC".into(),
                vm_address: BASE + PAGE,
                vm_size: PAGE,
                file_offset: PAGE,
                file_size: PAGE,
                max_protection: VM_PROT_READ | VM_PROT_EXECUTE,
                init_protection: VM_PROT_READ | VM_PROT_EXECUTE,
                flags: 0,
                sections: Vec::new(),
            }
            .to_bytes()
            .unwrap(),
        );
        let header_bytes = header.build().unwrap();
        let mut image = vec![0u8; (PAGE * 2) as usize];
        image[..header_bytes.len()].copy_from_slice(&header_bytes);
        let base_offset = PAGE as usize;
        image[base_offset..base_offset + block.len()].copy_from_slice(&block);

        let grade_offset = base_offset + grade_rel;
        let bl_target = if with_bti { base_offset } else { grade_offset };
        let exec_offset = base_offset + exec_rel;
        let bl_bytes = encoder::bl(exec_offset as i64, bl_target as i64).unwrap();
        image[exec_offset..exec_offset + 4].copy_from_slice(&bl_bytes);
        if duplicate_exec {
            let other = exec_offset + exec.len() + 32;
            let other_bl = encoder::bl(other as i64, bl_target as i64).unwrap();
            image[other..other + 4].copy_from_slice(&other_bl);
        }
        (Buffer::new(image), grade_offset)
    }

    #[test]
    fn routes_27_kernel_subtype_2_ml_grade_binary_to_subtype_12() {
        let mut context = Context::unrestricted();
        context.ios_base = Some(Version::new(27, 2, 0));
        context.cloud_os = Some(Version::new(27, 2, 0));

        for with_bti in [false, true] {
            let (mut buffer, grade_offset) = fixture27(with_bti, false);
            let cfw = KernelCfwBase::parse(&buffer).unwrap();
            let mut records = Records::new("kernelcache", &context);
            arm64e_x1(&cfw, &mut buffer, &mut records).unwrap();
            let written = records.finish();
            assert_eq!(written.len(), 1);
            assert_eq!(
                written[0].patch_id,
                "kernel-boot-arm64e_x1.host_subtype_grade"
            );
            assert_eq!(written[0].file_offset, grade_offset + 0x28);

            let disasm = Disassembler::new().unwrap();
            let insn = disasm
                .disassemble_one(
                    &buffer.data[grade_offset + 0x28..],
                    (grade_offset + 0x28) as u64,
                )
                .unwrap();
            assert_eq!(insn.mnemonic, "b.eq");
            assert_eq!(
                insn.detail.unwrap().operands.last().unwrap().imm,
                (grade_offset + 0x34) as i64
            );

            // Idempotent when re-run on already-patched bytes.
            let mut second = Buffer::new(buffer.data.clone());
            let second_cfw = KernelCfwBase::parse(&second).unwrap();
            let mut second_records = Records::new("kernelcache", &context);
            arm64e_x1(&second_cfw, &mut second, &mut second_records).unwrap();
            assert!(second_records.finish().is_empty());
        }

        let (mut ambiguous, _) = fixture27(false, true);
        let cfw = KernelCfwBase::parse(&ambiguous).unwrap();
        let mut records = Records::new("kernelcache", &context);
        arm64e_x1(&cfw, &mut ambiguous, &mut records).unwrap();
        assert!(records.finish().is_empty());
    }
}
