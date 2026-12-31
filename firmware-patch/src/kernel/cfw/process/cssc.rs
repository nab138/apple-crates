// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Process/KernelCustomFirmwarePatchCSSC.swift.
//
// The iOS-27 CSSC emulation: a user-mode exception handler that emulates scalar CSSC instructions on
// a host without native CSSC. `reveal` validates the kernel's undefined-instruction handler and its
// signed-state ABI from the untouched image; `cssc_payload` builds the persistent __TEXT_EXEC cave
// (handler prologue in this file, the baseline-A64 emulator in `hypervisor.rs`). Upstream decides
// every site with Capstone operands; this port decodes the raw instruction words instead.

use super::arm64e_x1::{decode_ldr, decode_ldst};
use super::{decode_logical_imm, is_b_cond, is_cmp, ldst_unscaled, movz_w, word};
use crate::arm64::constants::{PACIBSP, RETAB};
use crate::arm64::encoder::{
    self, Condition, add_imm12, add_sub_x_shifted, b, bitfield_extract, cmp_w_imm as enc_cmp_w_imm,
    conditional_select, cset_w, ldr_w_unsigned, ldr_x_unsigned, mov_x, movz_w as enc_movz_w,
    read_status, select_stack_pointer, str_x_unsigned, sub_imm12, write_status,
};
use crate::arm64::inst;
use crate::binary::{Buffer, FormatError};
use crate::component::{PatchError, Records};
use crate::kernel::base::KernelCfwBase;
use crate::kernel::cfw::hypervisor::{Builder, emulator};

/// The validated anchors of the kernel's undefined-instruction CSSC path, from which the emulator
/// cave is built.
struct Handler {
    hook: usize,
    epilogue: usize,
    context: u32,
    word: u32,
    displaced_register: u32,
    displaced_immediate: u16,
    pc: u32,
    check: usize,
    sign: usize,
    disable_interrupts: usize,
    restore_interrupts: usize,
}

/// Install the CSSC user-mode emulation handler (iOS 27 only).
pub fn cssc(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let id = "kernel-boot-cssc_emulation";
    if !records.allows(id) {
        return Ok(());
    }
    // iOS-27-only applicability: scalar CSSC is emulated only for a 27 userland, so on a 26.x base the
    // patch is a no-op even though the preset lists it (the gate is preset on/off; version gating is
    // ours, like the other iOS-27 patches). The standard 26.6.2 oracle carries no cssc records.
    if !super::super::support::apply_ios27(records.context()) {
        return Ok(());
    }
    let handler = reveal(cfw, buffer).ok_or_else(|| {
        format_err("cannot validate kernel CSSC exception and signed-state paths")
    })?;

    // One fixed payload in persistent __TEXT_EXEC, never boot-only code. Size it, place it, rebuild
    // it at the cave, and refuse if the size moved.
    let sample = cssc_payload(&handler, handler.hook)?;
    let cave = cfw
        .find_code_cave(buffer, sample.len(), 4)
        .filter(|&cave| in_persistent_text_exec(buffer, cave, sample.len()))
        .ok_or_else(|| format_err("no persistent executable space for kernel CSSC handler"))?;
    let entry =
        b(handler.hook as i64, cave as i64).ok_or_else(|| format_err("CSSC entry out of range"))?;
    let payload = cssc_payload(&handler, cave)?;
    if payload.len() != sample.len() {
        return Err(format_err("kernel CSSC payload size changed"));
    }

    records.emit(
        buffer,
        cave,
        &payload,
        cfw.base().file_offset_to_va(cave),
        &format!("{id}.handler"),
        "EL0 scalar CSSC emulator with signed-state recovery",
    )?;
    records.emit(
        buffer,
        handler.hook,
        &entry,
        cfw.base().file_offset_to_va(handler.hook),
        &format!("{id}.entry"),
        "try CSSC before undefined-instruction triage",
    )?;
    Ok(())
}

/// Whether `[cave, cave+len)` lies inside a `__TEXT_EXEC` segment.
fn in_persistent_text_exec(buffer: &Buffer, cave: usize, len: usize) -> bool {
    super::segments(buffer)
        .iter()
        .any(|s| s.name == "__TEXT_EXEC" && cave >= s.start && cave + len <= s.end)
}

/// Reveal the handler anchors from the actual kernel's undefined-instruction handler. Every helper
/// must resolve before any write.
fn reveal(cfw: &KernelCfwBase, buffer: &Buffer) -> Option<Handler> {
    let (ks, ke) = cfw.kern_text_range()?;
    let anchor = buffer.find_string("Undefined kernel instruction: pc=%p instr=%x", 0)?;
    let refs = cfw
        .base()
        .find_string_refs_in_range(buffer, anchor, (ks, ke));
    let mut starts: Vec<usize> = Vec::new();
    for reference in refs {
        let low = ks.max(reference.adrp_offset.saturating_sub(0x800));
        let mut start = None;
        let mut off = low;
        while off < reference.adrp_offset {
            if buffer.original_u32(off) == Some(PACIBSP) {
                start = Some(off);
            }
            off += 4;
        }
        if let Some(start) = start
            && !starts.contains(&start)
        {
            starts.push(start);
        }
    }
    if starts.len() != 1 {
        return None;
    }
    let start = starts[0];
    // The function body is [start, next PACIBSP) within a 0x800-byte window.
    let window_end = (start + 0x800).min(ke);
    let mut end = window_end;
    let mut off = start + 4;
    while off + 4 <= window_end {
        if buffer.original_u32(off) == Some(PACIBSP) {
            end = off;
            break;
        }
        off += 4;
    }
    let count = (end - start) / 4;
    if count <= 30 {
        return None;
    }
    let at = |n: usize| word(buffer, start + n * 4).unwrap_or(0);

    // COPYIN(user PC, &instruction, 4), followed by the user/kernel gate.
    let mut copies: Vec<(usize, u32, u32, u32)> = Vec::new();
    for n in 3..count.saturating_sub(4) {
        if !inst::is_bl(at(n)) {
            continue;
        }
        let source = match decode_ldr(at(n - 3)) {
            Some(source) => source,
            None => continue,
        };
        if source.rt != 0 || source.width != 64 || source.rn >= 29 {
            continue;
        }
        if source.disp < 256 || source.disp % 8 != 0 {
            continue;
        }
        if movz_w(at(n - 1)) != Some((2, 4)) {
            continue;
        }
        let add = at(n - 2);
        if !is_add_imm64(add) || inst::rd(add) != 1 || inst::rn(add) != 31 {
            continue;
        }
        let dest_imm = inst::add_sub_imm12(add);
        let loaded = match decode_ldr(at(n + 2)) {
            Some(loaded) => loaded,
            None => continue,
        };
        if loaded.width != 32 || loaded.rn != 31 || loaded.disp != i64::from(dest_imm) {
            continue;
        }
        let after = match decode_ldr(at(n + 1)) {
            Some(after) => after,
            None => continue,
        };
        if after.rn != source.rn {
            continue;
        }
        copies.push((n, source.rn, loaded.rt, source.disp as u32));
    }
    if copies.len() != 1 {
        return None;
    }
    let (copy, context, instr_word, pc) = copies[0];
    // Restrict the ABI to the verified arm_saved_state64 layout: these are structure fields.
    if pc != 8 + 32 * 8 {
        return None;
    }

    // The user/kernel gate: tst #0xc, b.eq to a `mov scratch,#0xdefe; movk; cmp` block.
    let mut gates: Vec<(usize, u32, u16)> = Vec::new();
    for n in (copy + 3)..(copy + 16).min(count.saturating_sub(1)) {
        let tst = at(n);
        if !is_tst_imm_w(tst) || decode_logical_imm(tst, false) != Some(0xc) {
            continue;
        }
        let destination = match target_cond(cfw, buffer, start + (n + 1) * 4, Condition::Eq) {
            Some(destination) => destination,
            None => continue,
        };
        if destination < start || !(destination - start).is_multiple_of(4) {
            continue;
        }
        let entry = (destination - start) / 4;
        if entry + 2 >= count {
            continue;
        }
        let scratch = match movz_w(at(entry)) {
            Some((rd, 0xdefe)) => rd,
            _ => continue,
        };
        if !is_movk_w(at(entry + 1)) || !is_cmp(at(entry + 2)) {
            continue;
        }
        if range_clobbers_x0(buffer, start, copy + 1, n) {
            continue;
        }
        gates.push((destination, scratch, 0xdefe));
    }
    if gates.len() != 1 {
        return None;
    }

    // The signed-state ABI: SPSel=1 window with the arm_saved_state loads, the PAC-safe interrupt
    // helpers and the signed-state check/sign calls.
    let mut support: Vec<(usize, usize, usize, usize)> = Vec::new();
    for n in 4..count.saturating_sub(12) {
        if !is_spsel(at(n), true) {
            continue;
        }
        let ldp = match decode_ldp(at(n + 1)) {
            Some(ldp) => ldp,
            None => continue,
        };
        if ldp.rt1 != 4 || ldp.rt2 != 5 || ldp.rn != 0 || ldp.disp != i64::from(pc) - 16 * 8 {
            continue;
        }
        if !loads(at(n + 2), 7, 0, i64::from(pc), 64)
            || !loads(at(n + 3), 8, 0, i64::from(pc) + 8, 32)
            || !loads(at(n + 4), 3, 0, i64::from(pc) - 16, 64)
        {
            continue;
        }
        let check = match target_bl(cfw, buffer, start + (n + 7) * 4) {
            Some(check) => check,
            None => continue,
        };
        let disable = match target_bl(cfw, buffer, start + (n - 4) * 4) {
            Some(disable) => disable,
            None => continue,
        };
        let exit = ((n + 8)..count.saturating_sub(3)).find(|&m| is_spsel(at(m), false));
        let exit = match exit {
            Some(exit) => exit,
            None => continue,
        };
        let sign = match target_bl(cfw, buffer, start + (exit - 1) * 4) {
            Some(sign) => sign,
            None => continue,
        };
        let restore = match target_bl(cfw, buffer, start + (exit + 3) * 4) {
            Some(restore) => restore,
            None => continue,
        };
        if !region_has(buffer, check, 40, is_pacga)
            || !region_has(buffer, sign, 20, is_pacga)
            || !region_has(buffer, restore, 3, is_msr_daif)
        {
            continue;
        }
        support.push((check, sign, disable, restore));
    }
    if support.len() != 1 {
        return None;
    }

    // The epilogue: the signed-state frame restore ahead of the `retab`.
    let mut returns: Vec<usize> = Vec::new();
    for n in 10..count {
        if at(n) != RETAB {
            continue;
        }
        let ldp = match decode_ldp(at(n - 4)) {
            Some(ldp) => ldp,
            None => continue,
        };
        if ldp.rt1 != 29 || !is_ldp(at(n - 3)) || !is_ldp(at(n - 2)) || !is_add_any(at(n - 1)) {
            continue;
        }
        let ldur = match ldst_unscaled(at(n - 10)) {
            Some(ldur) => ldur,
            None => continue,
        };
        if !ldur.is_load || ldur.rn != 29 {
            continue;
        }
        if !is_b_cond(at(n - 5), Condition::Ne as u32) || !is_cmp(at(n - 6)) {
            continue;
        }
        returns.push(n);
    }
    if returns.len() != 1 {
        return None;
    }

    let (check, sign, disable, restore) = support[0];
    let (hook, scratch, displaced) = gates[0];
    Some(Handler {
        hook,
        epilogue: start + (returns[0] - 10) * 4,
        context,
        word: instr_word,
        displaced_register: scratch,
        displaced_immediate: displaced,
        pc,
        check,
        sign,
        disable_interrupts: disable,
        restore_interrupts: restore,
    })
}

/// Build the CSSC cave payload for a cave placed at `base`: the handler prologue, then the shared
/// emulator. Position-dependent calls (`check`/`sign`/interrupt helpers) and the two absolute
/// labels (`return`, `original`) resolve against `base`.
fn cssc_payload(h: &Handler, base: usize) -> Result<Vec<u8>, PatchError> {
    let frame: u32 = 192;
    let register_offset = |r: u32| -> u32 { if r == 30 { 152 } else { r * 8 } };
    let mut c = Builder::new();

    let load_context = |c: &mut Builder| {
        if h.context < 19 {
            c.emit(ldr_x_unsigned(0, 31, register_offset(h.context)));
        } else {
            c.emit(Some(mov_x(0, h.context)));
        }
    };
    let call = |c: &mut Builder, target: usize| {
        let from = (base + c.data.len()) as i64;
        c.emit(encoder::bl(from, target as i64));
    };

    c.emit(sub_imm12(31, 31, frame));
    for r in 0..19u32 {
        c.emit(str_x_unsigned(r, 31, r * 8));
    }
    c.emit(str_x_unsigned(30, 31, 152));
    c.emit(read_status(16));
    c.emit(str_x_unsigned(16, 31, 160));
    // copyin return value remains in x0 on this validated user path.
    c.branch("unknown", Some(0), None, true);
    load_context(&mut c);
    c.emit(ldr_w_unsigned(3, 0, 0));
    c.emit(enc_cmp_w_imm(3, 21)); // ARM_SAVED_STATE64
    c.emit(cset_w(3, Condition::Ne));
    c.branch("unknown", Some(3), None, true);
    c.emit(ldr_x_unsigned(3, 0, h.pc + 24));
    c.emit(bitfield_extract(3, 3, 26, 6, false));
    c.branch("unknown", Some(3), None, true); // EC_UNCATEGORIZED only
    c.emit(add_imm12(1, 0, h.pc - 32 * 8));
    c.emit(ldr_w_unsigned(0, 31, register_offset(h.word)));
    c.emit(add_imm12(2, 31, 168));
    let emulator_call = c.data.len();
    c.emit_word(crate::arm64::constants::NOP);
    c.branch("unknown", Some(0), None, false);

    call(&mut c, h.disable_interrupts);
    c.emit(str_x_unsigned(0, 31, 176));
    c.emit(ldr_x_unsigned(10, 31, 168));
    c.emit(ldr_w_unsigned(11, 31, register_offset(h.word)));
    c.emit(bitfield_extract(11, 11, 0, 5, false));
    load_context(&mut c);
    c.emit(add_imm12(12, 0, h.pc - 32 * 8));
    c.emit(add_sub_x_shifted(false, 12, 12, 11, 3));
    // Same protected sequence as MANIPULATE_SIGNED_THREAD_STATE: no stack accesses between SPSel=1
    // and SPSel=0.
    c.emit(Some(select_stack_pointer(true)));
    for (r, offset) in [
        (4u32, h.pc - 128),
        (5, h.pc - 120),
        (7, h.pc),
        (3, h.pc - 16),
    ] {
        c.emit(ldr_x_unsigned(r, 0, offset));
    }
    c.emit(ldr_w_unsigned(8, 0, h.pc + 8));
    c.emit(Some(mov_x(1, 7)));
    c.emit(Some(mov_x(2, 8)));
    call(&mut c, h.check);
    c.emit(add_imm12(1, 7, 4));
    c.emit(Some(mov_x(2, 8)));
    for (destination, signature_register) in [(30u32, 3u32), (16, 4), (17, 5)] {
        c.emit(enc_cmp_w_imm(11, destination));
        c.emit(conditional_select(
            signature_register,
            10,
            signature_register,
            Condition::Eq,
        ));
    }
    c.emit(enc_cmp_w_imm(11, 31));
    c.equal("zeroDestination");
    c.emit(str_x_unsigned(10, 12, 0));
    c.label("zeroDestination");
    c.emit(str_x_unsigned(1, 0, h.pc));
    call(&mut c, h.sign);
    c.emit(Some(select_stack_pointer(false)));
    c.emit(ldr_x_unsigned(0, 31, 176));
    call(&mut c, h.restore_interrupts);
    restore(&mut c, frame);
    c.set_label("return", h.epilogue as i64 - base as i64);
    c.branch("return", None, None, false);
    c.label("unknown");
    restore(&mut c, frame);
    c.emit(enc_movz_w(h.displaced_register, h.displaced_immediate, 0));
    c.set_label("original", (h.hook + 4) as i64 - base as i64);
    c.branch("original", None, None, false);

    let mut code = c.finish()?;
    let call_bytes = encoder::bl(emulator_call as i64, code.len() as i64)
        .ok_or_else(|| format_err("CSSC emulator call out of range"))?;
    code[emulator_call..emulator_call + 4].copy_from_slice(&call_bytes);
    code.extend_from_slice(&emulator()?);
    Ok(code)
}

/// The signed-state frame restore shared by the success and fall-through paths.
fn restore(c: &mut Builder, frame: u32) {
    for r in 0..19u32 {
        if r != 16 {
            c.emit(ldr_x_unsigned(r, 31, r * 8));
        }
    }
    c.emit(ldr_x_unsigned(30, 31, 152));
    c.emit(ldr_x_unsigned(16, 31, 160));
    c.emit(write_status(16));
    c.emit(ldr_x_unsigned(16, 31, 128));
    c.emit(add_imm12(31, 31, frame));
}

// MARK: - Raw decoders for the handler discovery

/// A decoded 64-bit `LDP`/`STP` (offset form), with its two transfer registers and base/displacement.
struct Ldp {
    rt1: u32,
    rt2: u32,
    rn: u32,
    disp: i64,
}

/// Decode a 64-bit `LDP`/`STP` (signed offset form), or `None`.
fn decode_ldp(w: u32) -> Option<Ldp> {
    if w & 0xFFC0_0000 != 0xA940_0000 {
        return None;
    }
    let imm7 = ((w >> 15) & 0x7F) as i32;
    let disp = i64::from((imm7 << 25) >> 25) * 8;
    Some(Ldp {
        rt1: w & 0x1F,
        rt2: (w >> 10) & 0x1F,
        rn: (w >> 5) & 0x1F,
        disp,
    })
}

/// Whether the word is a 64-bit `LDP` (post-index, offset or pre-index).
fn is_ldp(w: u32) -> bool {
    matches!(w & 0xFFC0_0000, 0xA8C0_0000 | 0xA940_0000 | 0xA9C0_0000)
}

/// Whether `w` loads `rt` from `[xrn, #disp]` at the given width (through [`decode_ldst`]).
fn loads(w: u32, rt: u32, rn: u32, disp: i64, width: u32) -> bool {
    decode_ldst(w).is_some_and(|ls| {
        ls.is_load && ls.rt == rt && ls.rn == rn && ls.disp == disp && ls.width == width
    })
}

/// `ADD Xd, Xn, #imm12` (64-bit, no shift).
fn is_add_imm64(w: u32) -> bool {
    w & 0xFF80_0000 == 0x9100_0000
}

/// `ADD` (immediate or shifted register, either width).
fn is_add_any(w: u32) -> bool {
    w & 0x7F80_0000 == 0x1100_0000 || w & 0x7F20_0000 == 0x0B00_0000
}

/// `TST Wn, #imm` ≡ `ANDS WZR, Wn, #imm` (32-bit logical immediate).
fn is_tst_imm_w(w: u32) -> bool {
    w & 0xFF80_0000 == 0x7200_0000 && w & 0x1F == 31
}

/// `MOVK Wd, #imm16, LSL #shift`.
fn is_movk_w(w: u32) -> bool {
    w & 0xFF80_0000 == 0x7280_0000
}

/// `MSR SPSel, #{0,1}` — the interrupt (1) or thread (0) stack pointer select.
fn is_spsel(w: u32, interrupt_stack: bool) -> bool {
    w == u32::from_le_bytes(select_stack_pointer(interrupt_stack))
}

/// `PACGA Xd, Xn, Xm`.
fn is_pacga(w: u32) -> bool {
    w & 0xFFE0_FC00 == 0x9AC0_3000
}

/// `MSR DAIF, Xt` (the register write, not `DAIFSet`/`DAIFClr`).
fn is_msr_daif(w: u32) -> bool {
    w & 0xFFFF_FFE0 == 0xD51B_4220
}

/// Whether any of `count` words from `offset` satisfies `predicate`.
fn region_has(buffer: &Buffer, offset: usize, count: usize, predicate: fn(u32) -> bool) -> bool {
    (0..count).any(|i| word(buffer, offset + i * 4).is_some_and(predicate))
}

/// Whether the instructions in `[from, to]` (indices from `start`) contain a call or write x0/w0,
/// which would clobber the copyin result (upstream's `isCall || op0 == x0/w0`).
fn range_clobbers_x0(buffer: &Buffer, start: usize, from: usize, to: usize) -> bool {
    (from..=to).any(|k| {
        let w = word(buffer, start + k * 4).unwrap_or(0);
        is_call(w) || w & 0x1F == 0
    })
}

/// Whether the word is a call (`BL`, `BLR`, `BLRAA`/`BLRAB`).
fn is_call(w: u32) -> bool {
    inst::is_bl(w)
        || w & 0xFFFF_FC1F == 0xD63F_0000
        || w & 0xFFFF_FC00 == 0xD73F_0800
        || w & 0xFFFF_FC00 == 0xD73F_0C00
}

/// The target of a conditional branch of condition `cond` at `offset`, or `None`.
fn target_cond(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    offset: usize,
    cond: Condition,
) -> Option<usize> {
    let w = word(buffer, offset)?;
    if !is_b_cond(w, cond as u32) {
        return None;
    }
    cfw.decode_branch_target(buffer, offset)
        .map(|(target, _)| target)
}

/// The target of a `BL` at `offset`, or `None`.
fn target_bl(cfw: &KernelCfwBase, buffer: &Buffer, offset: usize) -> Option<usize> {
    cfw.base().decode_bl(buffer, offset)
}

fn format_err(message: &str) -> PatchError {
    PatchError::Format {
        component: "kernelcache",
        source: FormatError::new(message),
    }
}

#[cfg(test)]
mod oracle {
    // The iOS-27 process patches own the two patches gated on `--target-os 27.2`: `arm64e_x1` and
    // `cssc_emulation`. Both allocate their code caves first in the Group-A findAll sequence, so on
    // the pristine kernelcache they land exactly where vphone-cli put them, independent of the
    // still-replayed later caves. This asserts all eight records match vphone-cli byte-for-byte.
    use crate::binary::Buffer;
    use crate::context::{Context, Gate, Version};
    use crate::im4p::IM4P;
    use crate::kernel::cfw::process;
    use crate::oracle::{self, OracleDiff, load_records};
    use crate::record::PatchRecord;

    #[test]
    fn matches_vphone_cli_on_ios27_process_patches() {
        let dir = match oracle::oracle_directory() {
            Some(dir) => dir,
            None => {
                eprintln!("FIRMWARE_PATCH_ORACLE unset; skipping iOS-27 process oracle");
                return;
            }
        };
        let expected: Vec<PatchRecord> = load_records(&dir.join("records-kernel-cfw-27.2.json"))
            .unwrap()
            .into_iter()
            .filter(|record| record.component == "kernelcache")
            .collect();

        let bytes = std::fs::read(dir.join("pristine/kernelcache.research.vphone600")).unwrap();
        let payload = IM4P::parse(bytes).unwrap().payload().unwrap();
        let mut buffer = Buffer::new(payload);

        let mut context = Context::unrestricted();
        context.ios_base = Some(Version::new(27, 2, 0));
        context.cloud_os = Some(Version::new(26, 4, 0));
        context.gate = Gate::Unrestricted;

        let ours = process::patch(&mut buffer, &context).expect("process patch");
        let diff = OracleDiff::compare(&expected, &ours);
        for id in ["kernel-boot-arm64e_x1", "kernel-boot-cssc_emulation"] {
            let sub = diff.for_patch(id);
            let (matched, differs, missing, extra) = sub.counts();
            eprintln!("{id}: {matched} match, {differs} differ, {missing} missing, {extra} extra");
            assert!(
                differs == 0 && missing == 0 && extra == 0,
                "{id}\n{}",
                sub.report()
            );
        }
    }
}
