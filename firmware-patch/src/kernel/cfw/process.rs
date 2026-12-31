// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Process/*.swift.
//
// The kernel CFW process patches: the task/pid gate bypasses (task_conversion_eval, proc_pidinfo,
// spawn_validate_persona, task_for_pid, thid_should_crash), the kcall10 syscall cave and the
// per-process syscall-mask cave, plus the iOS-27 ARM64E_X1 admission and the CSSC emulation.
//
// Upstream decides every site with Capstone operands; this port decodes the raw instruction words
// instead (`arm64::inst` and the local decoders below), because the port's `Instruction::Register`
// carries only Capstone's opaque id and so cannot be compared to a named register. The site
// selection — and therefore the emitted bytes the oracle checks — is identical.

use macho::MachO;

use crate::arm64::{self, inst};
use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;
use crate::kernel::base::KernelCfwBase;

pub(crate) const COMPONENT: &str = "kernelcache";

mod arm64e_x1;
mod cssc;
mod kcall10;
mod syscallmask;

#[cfg(test)]
mod oracle_tests;

pub use arm64e_x1::arm64e_x1;
pub use cssc::cssc;
pub use kcall10::kcall10;
pub use syscallmask::syscallmask;

/// Run the process subsystem's custom-firmware patches, in the order the aggregator calls them.
/// A missing site for an implemented patch emits nothing (upstream's discardable `false`); only an
/// un-ported path or an enabled-but-unsatisfiable required patch returns an error.
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let cfw = KernelCfwBase::parse(buffer)?;
    let mut records = Records::new(COMPONENT, context);
    // Non-cave gate bypasses first (order immaterial), then the cave patches in upstream's
    // findAll order (Group A iOS-27 admission/CSSC, then Group C kcall10/syscallmask), so the
    // code-cave allocation sequence matches vphone-cli's.
    let steps: [Step; 9] = [
        task_conversion_eval,
        proc_pidinfo,
        spawn_validate_persona,
        task_for_pid,
        thid_should_crash,
        arm64e_x1,
        cssc,
        kcall10,
        syscallmask,
    ];
    run_steps(&cfw, buffer, &mut records, &steps)?;
    Ok(records.finish())
}

/// One CFW patch: locate its sites and emit them through `records`.
pub(crate) type Step = fn(&KernelCfwBase, &mut Buffer, &mut Records) -> Result<(), PatchError>;

/// Run each patch step, keeping a still-unported patch (a per-patch `NotPorted`) from discarding the
/// records of its implemented siblings — the aggregator skips a NotPorted subsystem the same way.
pub(crate) fn run_steps(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
    steps: &[Step],
) -> Result<(), PatchError> {
    for step in steps {
        match step(cfw, buffer, records) {
            Ok(()) => {}
            Err(PatchError::NotPorted { .. }) => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

// MARK: - Shared Mach-O segment ranges (base exposes no segment-by-name accessor)

/// A segment's name and file-offset range `[start, end)`.
#[derive(Debug, Clone)]
pub(crate) struct SegRange {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

/// The file-offset ranges of every segment of the (unwrapped) kernelcache, read from the untouched
/// image. The base struct keeps its segment table private, so the CFW patches that need
/// segment-by-name ranges (the sysent scan, the thid OID validation) parse the header here.
pub(crate) fn segments(buffer: &Buffer) -> Vec<SegRange> {
    let macho = match MachO::parse(&buffer.original) {
        Ok(macho) => macho,
        Err(_) => return Vec::new(),
    };
    let slice = match macho.slices().first() {
        Some(slice) => slice,
        None => return Vec::new(),
    };
    let parsed = match slice.segments() {
        Ok(parsed) => parsed,
        Err(_) => return Vec::new(),
    };
    parsed
        .iter()
        .map(|segment| SegRange {
            name: segment.name.clone(),
            start: segment.file_offset as usize,
            end: (segment.file_offset + segment.file_size) as usize,
        })
        .collect()
}

// MARK: - Shared raw decoders (reused by the sibling subsystem modules)

/// The little-endian instruction word at `offset` of the working image, or `None` past the end.
pub(crate) fn word(buffer: &Buffer, offset: usize) -> Option<u32> {
    buffer.u32_at(offset)
}

/// A decoded load/store (immediate) — register-free fields a scanner matches on.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LoadStore {
    pub rt: u32,
    pub rn: u32,
    pub disp: i64,
    /// Transfer width in bits (8/16/32/64).
    pub width: u32,
    pub is_load: bool,
}

/// Decode an unsigned-offset load/store (`LDR`/`STR` scaled imm12), or `None`.
pub(crate) fn ldst_unsigned(w: u32) -> Option<LoadStore> {
    // size(31:30) 111_0_01_L_0 imm12 Rn Rt.
    if w & 0x3B00_0000 != 0x3900_0000 {
        return None;
    }
    let size = w >> 30;
    let is_load = (w >> 22) & 1 == 1;
    let scale = 1u32 << size;
    let imm12 = (w >> 10) & 0xFFF;
    Some(LoadStore {
        rt: w & 0x1F,
        rn: (w >> 5) & 0x1F,
        disp: i64::from(imm12 * scale),
        width: 8 << size,
        is_load,
    })
}

/// Decode an unscaled load/store (`LDUR`/`STUR`/`LDURH`…, signed imm9), or `None`.
pub(crate) fn ldst_unscaled(w: u32) -> Option<LoadStore> {
    // size 111_0_00_opc_0 imm9 00 Rn Rt.
    if w & 0x3B20_0C00 != 0x3800_0000 {
        return None;
    }
    let size = w >> 30;
    let opc = (w >> 22) & 0x3;
    let is_load = opc != 0;
    let imm9 = (w >> 12) & 0x1FF;
    let disp = ((imm9 << 23) as i32 >> 23) as i64;
    Some(LoadStore {
        rt: w & 0x1F,
        rn: (w >> 5) & 0x1F,
        disp,
        width: 8 << size,
        is_load,
    })
}

/// A decoded test-bit branch (`TBZ`/`TBNZ`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct TestBitBranch {
    pub rt: u32,
    pub bit: u32,
    pub nonzero: bool,
    pub target: usize,
}

/// Decode a `TBZ`/`TBNZ` at `offset`, resolving the branch target as a file offset.
pub(crate) fn test_bit_branch(buffer: &Buffer, offset: usize) -> Option<TestBitBranch> {
    let w = word(buffer, offset)?;
    // sf 0110110/0110111 b40 imm14 Rt; bit24 = op (0 TBZ, 1 TBNZ).
    if w & 0x7E00_0000 != 0x3600_0000 {
        return None;
    }
    let b5 = (w >> 31) & 1;
    let b40 = (w >> 19) & 0x1F;
    let imm14 = (w >> 5) & 0x3FFF;
    let signed = ((imm14 << 18) as i32 >> 18) as i64;
    let target = offset as i64 + signed * 4;
    if target < 0 || target as usize + 4 > buffer.len() {
        return None;
    }
    Some(TestBitBranch {
        rt: w & 0x1F,
        bit: (b5 << 5) | b40,
        nonzero: (w >> 24) & 1 == 1,
        target: target as usize,
    })
}

/// `MOVZ Wd, #imm16` (no shift): the `(rd, imm16)`, or `None`.
pub(crate) fn movz_w(w: u32) -> Option<(u32, u32)> {
    inst::is_movz_w(w).then(|| (inst::rd(w), inst::mov_imm16(w)))
}

/// `CMP Wn, #imm12` ≡ `SUBS WZR, Wn, #imm12` (no shift); the `(rn, imm12)`, or `None`.
pub(crate) fn cmp_w_imm(w: u32) -> Option<(u32, u32)> {
    (w & 0xFFC0_001F == 0x7100_001F).then_some(((w >> 5) & 0x1F, (w >> 10) & 0xFFF))
}

/// Whether the word is a `B.cond` with condition `cond` (0 = EQ, 1 = NE…).
pub(crate) fn is_b_cond(w: u32, cond: u32) -> bool {
    w & 0xFF00_0010 == 0x5400_0000 && (w & 0xF) == cond
}

/// Whether the word is any `B.cond`.
pub(crate) fn is_b_cond_any(w: u32) -> bool {
    w & 0xFF00_0010 == 0x5400_0000
}

/// Whether the word is a `CMP` (`SUBS` with `Rd == 31`), register or immediate, either width.
pub(crate) fn is_cmp(w: u32) -> bool {
    w & 0x1F == 31
        && (w & 0x7F00_0000 == 0x7100_0000 // SUBS (immediate)
            || w & 0x7F20_0000 == 0x6B00_0000) // SUBS (shifted register)
}

/// `CMP Wn/Xn, Wm/Xm` (register): the `(rn, rm)`, or `None`.
pub(crate) fn cmp_reg(w: u32) -> Option<(u32, u32)> {
    (w & 0x1F == 31 && w & 0x7F20_0000 == 0x6B00_0000)
        .then_some(((w >> 5) & 0x1F, (w >> 16) & 0x1F))
}

/// Decode an ARM64 logical-immediate (the `N:immr:imms` of an `AND`/`ORR`/… immediate) into its
/// 64/32-bit value, mirroring `DecodeBitMasks`. `None` for a reserved encoding.
pub(crate) fn decode_logical_imm(w: u32, is64: bool) -> Option<u64> {
    let n = (w >> 22) & 1;
    let immr = (w >> 16) & 0x3F;
    let imms = (w >> 10) & 0x3F;
    if !is64 && n == 1 {
        return None;
    }
    // len = index of the top set bit of (N : ~imms<5:0>).
    let combined = (n << 6) | ((!imms) & 0x3F);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    if len == 0 {
        return None;
    }
    let esize = 1u32 << len;
    let levels = esize - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let welem: u64 = if s + 1 >= 64 {
        u64::MAX
    } else {
        (1u64 << (s + 1)) - 1
    };
    let esize_mask: u64 = if esize >= 64 {
        u64::MAX
    } else {
        (1u64 << esize) - 1
    };
    let base = welem & esize_mask;
    // Rotate right by r within esize bits.
    let r = r % esize;
    let rotated = if r == 0 {
        base
    } else {
        ((base >> r) | (base << (esize - r))) & esize_mask
    };
    let m = if is64 { 64u32 } else { 32 };
    let mut result = 0u64;
    let mut i = 0;
    while i < m {
        result |= rotated << i;
        i += esize;
    }
    if m < 64 {
        result &= (1u64 << m) - 1;
    }
    Some(result)
}

// MARK: - task_conversion_eval

/// Force the caller==kernel_task compare in `task_conversion_eval_internal` to always hold.
pub fn task_conversion_eval(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let id = "kernel-boot-task_conversion_eval";
    if !records.allows(id) {
        return Ok(());
    }
    let (ks, ke) = match cfw
        .kern_text_range()
        .or_else(|| cfw.base().code_ranges().first().copied())
    {
        Some(range) => range,
        None => return Ok(()),
    };

    let mut candidates: Vec<usize> = Vec::new();
    let mut off = ks + 8;
    while off + 32 <= ke {
        if let Some(site) = task_conversion_candidate(cfw, buffer, off) {
            candidates.push(site);
        }
        off += 4;
    }
    if candidates.len() != 1 {
        return Ok(());
    }
    let site = candidates[0];
    let va = cfw.base().file_offset_to_va(site);
    records.emit(
        buffer,
        site,
        &arm64::encode_u32(arm64::CMP_XZR_XZR),
        va,
        id,
        "cmp xzr,xzr [_task_conversion_eval_internal]",
    )?;
    Ok(())
}

fn task_conversion_candidate(cfw: &KernelCfwBase, buffer: &Buffer, off: usize) -> Option<usize> {
    const MOV_X19_X0: u32 = 0xAA00_03F3;
    const MOV_X0_X1: u32 = 0xAA01_03E0;

    let compares = |cmp: u32, reg: u32, k: u32| {
        (inst::rn(cmp) == reg && inst::rm(cmp) == k) || (inst::rn(cmp) == k && inst::rm(cmp) == reg)
    };

    let adrp = word(buffer, off - 8)?;
    let ldr = word(buffer, off - 4)?;
    if !inst::is_adrp(adrp) || !inst::is_ldr_imm64(ldr) {
        return None;
    }
    let k = inst::rd(ldr);
    if inst::rn(ldr) != k || inst::rd(adrp) != k {
        return None;
    }
    let c0 = word(buffer, off)?;
    if !inst::is_cmp_reg64(c0) || !compares(c0, 0, k) {
        return None;
    }
    if !inst::is_beq(word(buffer, off + 4)?) {
        return None;
    }
    let c1 = word(buffer, off + 8)?;
    if !inst::is_cmp_reg64(c1) || !compares(c1, 1, k) {
        return None;
    }
    if !inst::is_beq(word(buffer, off + 12)?) {
        return None;
    }
    if word(buffer, off + 16)? != MOV_X19_X0 || word(buffer, off + 20)? != MOV_X0_X1 {
        return None;
    }
    if !inst::is_bl(word(buffer, off + 24)?) {
        return None;
    }
    let cb = word(buffer, off + 28)?;
    if !inst::is_cbz_or_cbnz_w(cb) || inst::rd(cb) != 0 {
        return None;
    }
    let (t0, _) = cfw.decode_branch_target(buffer, off + 4)?;
    let (t1, _) = cfw.decode_branch_target(buffer, off + 12)?;
    if t0 > off && t1 > off && t0 - off <= 0x200 && t1 - off <= 0x200 {
        Some(off)
    } else {
        None
    }
}

// MARK: - proc_pidinfo

/// NOP the two early pid-0 guards ahead of the inlined `proc_pidinfo` flavor switch.
pub fn proc_pidinfo(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let ids = [
        "kernel-cfw-proc_pidinfo.nop_guard_a",
        "kernel-cfw-proc_pidinfo.nop_guard_b",
    ];
    if !records.allows(ids[0]) && !records.allows(ids[1]) {
        return Ok(());
    }
    let (ks, ke) = match cfw.kern_text_range() {
        Some(range) => range,
        None => return Ok(()),
    };
    let mut matches = proc_pidinfo_guards(buffer, ks, ke, false);
    if matches.is_empty() {
        matches = proc_pidinfo_guards(buffer, ks, ke, true);
    }
    if matches.len() != 1 {
        return Ok(());
    }
    let guard_a = matches[0] + 4;
    let guard_b = matches[0] + 12;
    records.emit(
        buffer,
        guard_a,
        &arm64::encode_u32(arm64::NOP),
        cfw.base().file_offset_to_va(guard_a),
        ids[0],
        "NOP [_proc_pidinfo pid-0 guard A]",
    )?;
    records.emit(
        buffer,
        guard_b,
        &arm64::encode_u32(arm64::NOP),
        cfw.base().file_offset_to_va(guard_b),
        ids[1],
        "NOP [_proc_pidinfo pid-0 guard B]",
    )?;
    Ok(())
}

fn proc_pidinfo_guards(buffer: &Buffer, ks: usize, ke: usize, spill: bool) -> Vec<usize> {
    let tail = if spill { 4 } else { 0 };
    let mut matches = Vec::new();
    let mut off = ks;
    while off + 24 + tail <= ke {
        if let Some(site) = proc_pidinfo_guard_at(buffer, off, tail, spill) {
            matches.push(site);
        }
        off += 4;
    }
    matches
}

fn proc_pidinfo_guard_at(buffer: &Buffer, off: usize, tail: usize, spill: bool) -> Option<usize> {
    // i4 == movz w0, #0x16 (EINVAL default) — cheap prefilter.
    let i4 = word(buffer, off + 16 + tail)?;
    let (rd4, imm4) = movz_w(i4)?;
    if rd4 != 0 || imm4 != 0x16 {
        return None;
    }
    // i0: ldr Xd, [Xn, #imm] (64-bit).
    let i0 = word(buffer, off)?;
    if !inst::is_ldr_imm64(i0) {
        return None;
    }
    let ldr_rt = inst::rd(i0);
    // i1: cbz Xd, deny.
    let i1 = word(buffer, off + 4)?;
    if !inst::is_cbz_x(i1) || inst::rd(i1) != ldr_rt {
        return None;
    }
    // i2: bl helper.
    if !inst::is_bl(word(buffer, off + 8)?) {
        return None;
    }
    // i3: cbz/cbnz wN, deny.
    if !inst::is_cbz_or_cbnz_w(word(buffer, off + 12)?) {
        return None;
    }
    // i5: sub wM, wK, #1.
    let i5 = word(buffer, off + 20 + tail)?;
    if !inst::is_sub_imm32(i5) || inst::add_sub_imm12(i5) != 1 {
        return None;
    }
    if spill {
        // A store of a register into the frame ([sp]/[x29]).
        let store = word(buffer, off + 16)?;
        let ls = ldst_unsigned(store).or_else(|| ldst_unscaled(store))?;
        if ls.is_load || (ls.rn != 31 && ls.rn != 29) {
            return None;
        }
    }
    Some(off)
}

// MARK: - spawn_validate_persona

/// NOP the dual-CBZ reject in the persona helper reached from the spawn policy function.
pub fn spawn_validate_persona(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let ids = [
        "kernel-boot-spawn_validate_persona.cbz1",
        "kernel-boot-spawn_validate_persona.cbz2",
    ];
    if !records.allows(ids[0]) && !records.allows(ids[1]) {
        return Ok(());
    }
    let anchor = "com.apple.private.spawn-panic-crash-behavior";
    let str_off = match buffer.find_string(anchor, 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let refs = cfw.base().find_string_refs(buffer, str_off);
    let anchor_func = match refs.first().and_then(|r| {
        cfw.base()
            .find_function_start(buffer, r.adrp_offset, 0x4000)
    }) {
        Some(func) => func,
        None => return Ok(()),
    };
    let anchor_end = cfw.find_func_end(buffer, anchor_func, 0x4000);

    let sites = match persona_cbz_sites(cfw, buffer, anchor_func, anchor_end) {
        Some(sites) => sites,
        None => return Ok(()),
    };
    records.emit(
        buffer,
        sites.0,
        &arm64::encode_u32(arm64::NOP),
        cfw.base().file_offset_to_va(sites.0),
        ids[0],
        "NOP [_spawn_validate_persona pid-slot guard]",
    )?;
    records.emit(
        buffer,
        sites.1,
        &arm64::encode_u32(arm64::NOP),
        cfw.base().file_offset_to_va(sites.1),
        ids[1],
        "NOP [_spawn_validate_persona persona-slot guard]",
    )?;
    Ok(())
}

fn persona_cbz_sites(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    anchor_start: usize,
    anchor_end: usize,
) -> Option<(usize, usize)> {
    let mut matches: Vec<(usize, usize)> = Vec::new();
    let mut seen: Vec<usize> = Vec::new();
    let mut off = anchor_start;
    while off < anchor_end {
        if let Some(target) = cfw.base().decode_bl(buffer, off)
            && !seen.contains(&target)
            && cfw.is_in_code_range(target)
        {
            seen.push(target);
            let callee_end = cfw.find_func_end(buffer, target, 0x400);
            if let Some(sites) = match_persona_helper(cfw, buffer, target, callee_end) {
                matches.push(sites);
            }
        }
        off += 4;
    }
    (matches.len() == 1).then(|| matches[0])
}

/// A W-register load (`ldr w?, [base, #disp]`): the `(rt, base)`, or `None`.
fn ldr_w_base(w: u32, disp: i64) -> Option<(u32, u32)> {
    let ls = ldst_unsigned(w)?;
    (ls.is_load && ls.width == 32 && ls.disp == disp).then_some((ls.rt, ls.rn))
}

fn match_persona_helper(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    start: usize,
    end: usize,
) -> Option<(usize, usize)> {
    let mut hits: Vec<(usize, usize)> = Vec::new();
    let mut off = start + 8;
    while off + 0x10 <= end {
        if let Some(site) = persona_helper_at(cfw, buffer, off) {
            hits.push(site);
        }
        off += 4;
    }
    (hits.len() == 1).then(|| hits[0])
}

fn persona_helper_at(cfw: &KernelCfwBase, buffer: &Buffer, off: usize) -> Option<(usize, usize)> {
    // ldr wA, [base, #8] ; cbz wA, deny.
    let (loaded0, base) = ldr_w_base(word(buffer, off)?, 8)?;
    let i1 = word(buffer, off + 4)?;
    if !inst::is_cbz_w(i1) || inst::rd(i1) != loaded0 {
        return None;
    }
    // ldr wB, [base, #0xc] ; cbz wB, deny (same base).
    let (loaded2, base2) = ldr_w_base(word(buffer, off + 8)?, 0xC)?;
    if base2 != base {
        return None;
    }
    let i3 = word(buffer, off + 12)?;
    if !inst::is_cbz_w(i3) || inst::rd(i3) != loaded2 {
        return None;
    }
    // Both CBZ to the same deny target.
    let (t1, _) = cfw.decode_branch_target(buffer, off + 4)?;
    let (t3, _) = cfw.decode_branch_target(buffer, off + 12)?;
    if t1 != t3 {
        return None;
    }
    // Deny block opens with mov w?, #1.
    let deny = word(buffer, t1)?;
    let (_, deny_imm) = movz_w(deny)?;
    if deny_imm != 1 {
        return None;
    }
    // Preceding sibling guard: ldr w?, [r, #0x18] ; cbz w?, continue.
    if off < 8 {
        return None;
    }
    ldr_w_base(word(buffer, off - 8)?, 0x18)?;
    if !inst::is_cbz_w(word(buffer, off - 4)?) {
        return None;
    }
    Some((off + 4, off + 12))
}

// MARK: - task_for_pid

/// NOP the early `pid == 0` reject gate in `task_for_pid`.
pub fn task_for_pid(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let id = "kernel-cfw-task_for_pid";
    if !records.allows(id) {
        return Ok(());
    }
    let str_off = match buffer.find_string("proc_ro_ref_task", 0) {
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
    let search_end = buffer.len().min(func_start + 0x800);

    let mut hits: Vec<usize> = Vec::new();
    let mut off = func_start;
    while off + 0x18 < search_end {
        if let Some(word0) = word(buffer, off)
            && inst::is_cbz_w(word0)
            && task_for_pid_gate(cfw, buffer, off, func_start).is_some()
        {
            hits.push(off);
        }
        off += 4;
    }
    if hits.len() != 1 {
        return Ok(());
    }
    let site = hits[0];
    records.emit(
        buffer,
        site,
        &arm64::encode_u32(arm64::NOP),
        cfw.base().file_offset_to_va(site),
        id,
        "NOP [_task_for_pid pid==0 gate]",
    )?;
    Ok(())
}

/// `MOV Wd/Xd, #0` written as `MOVZ` (both widths), the destination register, or `None`.
fn movz_zero(w: u32) -> Option<u32> {
    (w & 0x7FE0_0000 == 0x5280_0000 && (w >> 5) & 0xFFFF == 0).then_some(w & 0x1F)
}

fn task_for_pid_gate(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    off: usize,
    func_start: usize,
) -> Option<usize> {
    // cbz wPid, fail.
    let cbz_pid = word(buffer, off)?;
    if !inst::is_cbz_w(cbz_pid) {
        return None;
    }
    let pid_reg = inst::rd(cbz_pid);
    let (fail, _) = cfw.decode_branch_target(buffer, off)?;
    // mov w1/w2/w3,#0 ; mov x4,#0.
    if movz_zero(word(buffer, off + 4)?) != Some(1)
        || movz_zero(word(buffer, off + 8)?) != Some(2)
        || movz_zero(word(buffer, off + 12)?) != Some(3)
        || movz_zero(word(buffer, off + 16)?) != Some(4)
    {
        return None;
    }
    // bl helper.
    if !inst::is_bl(word(buffer, off + 20)?) {
        return None;
    }
    // cbz x0, fail (same target).
    let cbz_ret = word(buffer, off + 24)?;
    if !inst::is_cbz_x(cbz_ret) || inst::rd(cbz_ret) != 0 {
        return None;
    }
    let (fail2, _) = cfw.decode_branch_target(buffer, off + 24)?;
    if fail2 != fail {
        return None;
    }
    // Back-scan for ldr wPid,[x?,#8] and ldr xTaskPtr,[x?,#0x10].
    let scan_start = func_start.max(off.saturating_sub(0x18));
    let mut pid_load = false;
    let mut taskptr_load = false;
    let mut prev = scan_start;
    while prev < off {
        if let Some(w) = word(buffer, prev)
            && let Some(ls) = ldst_unsigned(w)
        {
            if ls.is_load && ls.width == 32 && ls.disp == 8 && ls.rt == pid_reg {
                pid_load = true;
            }
            if ls.is_load && ls.width == 64 && ls.disp == 0x10 {
                taskptr_load = true;
            }
        }
        prev += 4;
    }
    (pid_load && taskptr_load).then_some(off)
}

// MARK: - thid_should_crash

/// Zero `_thid_should_crash` through its sysctl OID, found from the name string.
pub fn thid_should_crash(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let id = "kernel-boot-thid_should_crash";
    if !records.allows(id) {
        return Ok(());
    }
    let str_off = match buffer.find_string("thid_should_crash", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let segs = segments(buffer);
    let in_data_const = |fo: usize| {
        segs.iter()
            .any(|s| s.name == "__DATA_CONST" && fo >= s.start && fo < s.end)
    };
    let in_data = |fo: usize| {
        in_data_const(fo)
            || segs
                .iter()
                .any(|s| s.name.contains("DATA") && fo >= s.start && fo < s.end)
    };

    let mut delta = 0usize;
    while delta <= 128 {
        let check = str_off + delta;
        if check + 8 > buffer.len() {
            break;
        }
        if let Some(val) = buffer.u64_at(check)
            && val != 0
        {
            let low32 = (val & 0xFFFF_FFFF) as usize;
            if low32 > 0
                && low32 < buffer.len()
                && let Some(target_val) = buffer.u32_at(low32)
                && (1..=255).contains(&target_val)
                && in_data(low32)
            {
                let va = cfw.base().file_offset_to_va(low32);
                records.emit(
                    buffer,
                    low32,
                    &[0, 0, 0, 0],
                    va,
                    id,
                    "zero [_thid_should_crash]",
                )?;
                return Ok(());
            }
        }
        delta += 8;
    }
    Ok(())
}
