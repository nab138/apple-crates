// Ports FirmwarePatcher/TXM/TXMDevPatcher.swift.
//
// The dev-variant TXM patches, which the standard preset uses on top of the trust-cache bypass:
// the selector-24 force-pass, the get-task-allow and debugger entitlement force-true, the
// selector-42|29 shellcode hook, the developer-mode bypass and (opt-in) the pre-check force-admit.
// TXM is a thin Mach-O scanned flat, so every address here is a file offset; string references are
// found with a full ADRP+ADD (or relaxed ADR) scan, exactly as upstream's Python-derived search.
//
// Upstream matches sites with capstone operand *text* in several places; the oracle does not
// compare disassembly text and capstone's register spelling is version-dependent, so this matches
// the same instruction shapes through typed operands, as PORTING.md requires.

use crate::arm64::constants::{
    MOV_W0_0X90, MOV_W0_0XA1, MOV_W0_1, MOV_W8_0XA, MOV_X0_1, MOV_X0_X20, NOP, STRB_W0_X20_20,
    STRB_W0_X20_30, STRB_W8_X19,
};
use crate::arm64::{Disassembler, Instruction, OperandType, Register, encode_u32, encoder};
use crate::binary::Buffer;
use crate::component::Records;

use super::base::{SP, find_function_start, is_immediate, is_register, operands, w, x};

/// `(string_offset, adrp_offset, add_offset)` for one string reference.
struct StringRef {
    add_offset: usize,
}

/// Every ADRP+ADD pair in the flat image that resolves to `target`, with the relaxed ADR fallback.
fn find_refs_to_offset(image: &[u8], target: usize) -> Vec<(usize, usize)> {
    let mut refs = Vec::new();
    let mut offset = 0usize;
    while offset + 8 <= image.len() {
        let (raw_a, raw_b) = match (
            crate::binary::u32_le(image, offset),
            crate::binary::u32_le(image, offset + 4),
        ) {
            (Some(a), Some(b)) => (a, b),
            _ => break,
        };
        // ADRP: bit[31]=1, bits[28:24]=10000; ADD immediate (64-bit): bits[31:24]=0x91.
        if !crate::arm64::inst::is_adrp(raw_a) || raw_b & 0xFF80_0000 != 0x9100_0000 {
            offset += 4;
            continue;
        }
        let adrp_rd = raw_a & 0x1F;
        let immlo = (raw_a >> 29) & 0x3;
        let immhi = (raw_a >> 5) & 0x7FFFF;
        let imm21 = (immhi << 2) | immlo;
        let signed_imm21 = i64::from((imm21 << 11) as i32 >> 11);
        let pc_page = (offset as u64) & !0xFFF;
        let adrp_page = (pc_page as i64 + (signed_imm21 << 12)) as u64;
        let add_rn = (raw_b >> 5) & 0x1F;
        let add_imm12 = (raw_b >> 10) & 0xFFF;
        if adrp_rd == add_rn && adrp_page as usize + add_imm12 as usize == target {
            refs.push((offset, offset + 4));
        }
        offset += 4;
    }
    if !refs.is_empty() {
        return refs;
    }

    // Relaxed `adr` (+ `nop`) reference: the add and adrp offsets are both the `adr`.
    let mut offset = 0usize;
    while offset + 4 <= image.len() {
        if let Some(raw) = crate::binary::u32_le(image, offset)
            && raw & 0x9F00_0000 == 0x1000_0000
        {
            let imm21 = (((raw >> 5) & 0x7FFFF) << 2) | ((raw >> 29) & 0x3);
            let signed_imm21 = ((imm21 << 11) as i32 >> 11) as isize;
            if offset as isize + signed_imm21 == target as isize {
                refs.push((offset, offset));
            }
        }
        offset += 4;
    }
    refs
}

/// Every ADRP+ADD reference to any occurrence of `needle`.
fn find_string_refs(image: &[u8], needle: &[u8]) -> Vec<StringRef> {
    let mut results = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut search = 0usize;
    while let Some(offset) = crate::binary::find(image, needle, search..image.len()) {
        search = offset + 1;
        for (adrp_offset, add_offset) in find_refs_to_offset(image, offset) {
            if seen.insert(adrp_offset) {
                results.push(StringRef { add_offset });
            }
        }
    }
    results
}

/// A zero-filled cave of at least `min_insns * 4` bytes, preferring a run just after a branch.
fn find_udf_cave(
    disasm: &Disassembler,
    image: &[u8],
    min_insns: usize,
    near: usize,
    max_distance: usize,
) -> Option<usize> {
    let need = min_insns * 4;
    let size = image.len();
    let search_start = near.saturating_sub(0x1000);
    let search_end = (near + max_distance).min(size);
    let branch_mnemonics = [
        "b", "b.eq", "b.ne", "b.lo", "b.hs", "cbz", "cbnz", "tbz", "tbnz",
    ];

    let mut best: Option<usize> = None;
    let mut best_distance = usize::MAX;
    let mut offset = search_start;
    while offset < search_end {
        let mut run = offset;
        while run < search_end && crate::binary::u32_le(image, run) == Some(0) {
            run += 4;
        }
        if run - offset >= need {
            if offset >= 4
                && let Some(prev) = one(disasm, image, offset - 4)
                && branch_mnemonics.contains(&prev.mnemonic.as_str())
            {
                let padded = offset + 8;
                return Some(if padded + need <= run { padded } else { offset });
            }
            let distance = offset.abs_diff(near);
            if distance < best_distance {
                best = Some(offset);
                best_distance = distance;
            }
        }
        offset = if run > offset { run + 4 } else { offset + 4 };
    }
    best
}

/// The one debugger-gate function start: where the `com.apple.private.cs.debugger` entitlement
/// check is called after two zeroed arguments and tested with `tbnz w0, #0`.
fn find_debugger_gate_func_start(disasm: &Disassembler, image: &[u8]) -> Option<usize> {
    let refs = find_string_refs(image, b"com.apple.private.cs.debugger");
    let mut starts = std::collections::HashSet::new();
    for reference in refs {
        let scan_end = (reference.add_offset + 0x20).min(image.len().saturating_sub(8));
        let mut scan = reference.add_offset;
        while scan < scan_end {
            if scan >= 8
                && let (Some(i), Some(n), Some(p1), Some(p2)) = (
                    one(disasm, image, scan),
                    one(disasm, image, scan + 4),
                    one(disasm, image, scan - 4),
                    one(disasm, image, scan - 8),
                )
                && i.mnemonic == "bl"
                && is_tbnz_w0_0(&n)
                && is_mov_reg_imm(&p1, x(2), 0)
                && is_mov_reg_imm(&p2, x(0), 0)
                && let Some(start) = find_function_start(image, scan, 0x1000)
            {
                starts.insert(start);
            }
            scan += 4;
        }
    }
    (starts.len() == 1).then(|| starts.into_iter().next().unwrap())
}

/// The `strb w0, [x20, #flag]` the shellcode writes, for the flag byte the debugger gate tests.
fn debugger_gate_flag_store(
    disasm: &Disassembler,
    image: &[u8],
    function: usize,
) -> Option<[u8; 4]> {
    let mut flags = std::collections::HashSet::new();
    let mut scan = function;
    let end = (function + 0x400).min(image.len().saturating_sub(8));
    while scan < end {
        if scan > function
            && crate::binary::u32_le(image, scan) == Some(crate::arm64::constants::PACIBSP)
        {
            break;
        }
        if let (Some(add), Some(load)) = (one(disasm, image, scan), one(disasm, image, scan + 4)) {
            let add_ops = operands(&add);
            let load_ops = operands(&load);
            if add.mnemonic == "add"
                && add_ops.len() == 3
                && add_ops[0].op_type == OperandType::Register
                && add_ops[1].op_type == OperandType::Register
                && add_ops[2].op_type == OperandType::Immediate
                && load.mnemonic == "ldarb"
                && load_ops.len() == 2
                && load_ops[1].op_type == OperandType::Memory
                && load_ops[1].mem.base == add_ops[0].reg
            {
                flags.insert(add_ops[2].imm);
            }
        }
        scan += 4;
    }
    if flags.len() != 1 {
        return None;
    }
    match flags.into_iter().next().unwrap() {
        0x30 => Some(encode_u32(STRB_W0_X20_30)),
        0x20 => Some(encode_u32(STRB_W0_X20_20)),
        _ => None,
    }
}

/// Force the selector-24 handler to return 0xA1 (PASS) right after its prologue.
pub(crate) fn patch_selector24_force_pass(
    records: &mut Records,
    buffer: &mut Buffer,
    disasm: &Disassembler,
) {
    let image = buffer.original.clone();
    let size = image.len();
    let mut offset = 0usize;
    while offset + 4 <= size {
        let Some(instruction) = one(disasm, &image, offset) else {
            offset += 4;
            continue;
        };
        if !is_mov_reg_imm(&instruction, w(0), 0xA1) {
            offset += 4;
            continue;
        }
        let Some(function_start) = find_function_start(&image, offset, 0x1000) else {
            offset += 4;
            continue;
        };

        // Verify selector24: ldr x1,[Xn,#0x38] / add x2,.. / bl / ldp in [funcStart, off).
        let mut pattern_found = false;
        let mut scan = function_start;
        while scan + 12 < offset {
            if let (Some(i0), Some(i1), Some(i2), Some(i3)) = (
                one(disasm, &image, scan),
                one(disasm, &image, scan + 4),
                one(disasm, &image, scan + 8),
                one(disasm, &image, scan + 12),
            ) {
                let i0ops = operands(&i0);
                let ldr_ok = i0.mnemonic == "ldr"
                    && i0ops.len() >= 2
                    && is_register(&i0ops[0], x(1))
                    && i0ops[1].op_type == OperandType::Memory
                    && i0ops[1].mem.disp == 0x38;
                let add_ok = i1.mnemonic == "add"
                    && operands(&i1)
                        .first()
                        .is_some_and(|op| is_register(op, x(2)));
                if ldr_ok && add_ok && i2.mnemonic == "bl" && i3.mnemonic == "ldp" {
                    pattern_found = true;
                    break;
                }
            }
            scan += 4;
        }
        if !pattern_found {
            offset += 4;
            continue;
        }

        // Prologue end: `add x29, sp, #imm`.
        let mut body = None;
        let mut p = function_start + 4;
        while p < function_start + 0x30 {
            if let Some(pi) = one(disasm, &image, p)
                && pi.mnemonic == "add"
                && operands(&pi)
                    .first()
                    .is_some_and(|op| is_register(op, x(29)))
                && operands(&pi).get(1).is_some_and(|op| is_register(op, SP))
            {
                body = Some(p + 4);
                break;
            }
            p += 4;
        }
        let Some(body) = body else {
            log::debug!("TXM: selector24 prologue end not found");
            return;
        };

        let Some(epilogue) = find_epilogue(
            disasm,
            &image,
            offset,
            function_start,
            &["retab", "ret"],
            0x20,
        ) else {
            log::debug!("TXM: selector24 epilogue not found");
            return;
        };

        let _ = records.emit(
            buffer,
            body,
            &encode_u32(MOV_W0_0XA1),
            None,
            "txm-boot-selector24_bypass.mov",
            "selector24 bypass: mov w0, #0xa1 (PASS)",
        );
        let Some(branch) = encoder::b((body + 4) as i64, epilogue as i64) else {
            log::debug!("TXM: selector24 branch encoding failed");
            return;
        };
        let _ = records.emit(
            buffer,
            body + 4,
            &branch,
            None,
            "txm-boot-selector24_bypass.b",
            "selector24 bypass: b epilogue",
        );
        return;
    }
    log::debug!("TXM: selector24 handler not found");
}

/// Force the get-task-allow entitlement check to return true (bl -> mov x0, #1).
pub(crate) fn patch_get_task_allow(
    records: &mut Records,
    buffer: &mut Buffer,
    disasm: &Disassembler,
) {
    let image = buffer.original.clone();
    let candidates = entitlement_bl_sites(disasm, &image, b"get-task-allow", false);
    if candidates.len() != 1 {
        log::debug!(
            "TXM: expected 1 get-task-allow BL site, found {}",
            candidates.len()
        );
        return;
    }
    let _ = records.emit(
        buffer,
        candidates[0],
        &encode_u32(MOV_X0_1),
        None,
        "txm-cfw-get_task_allow",
        "get-task-allow: bl -> mov x0,#1",
    );
}

/// Force the debugger entitlement check to return true (bl -> mov w0, #1).
pub(crate) fn patch_debugger_entitlement(
    records: &mut Records,
    buffer: &mut Buffer,
    disasm: &Disassembler,
) {
    let image = buffer.original.clone();
    let candidates = entitlement_bl_sites(disasm, &image, b"com.apple.private.cs.debugger", true);
    if candidates.len() != 1 {
        log::debug!(
            "TXM: expected 1 debugger BL site, found {}",
            candidates.len()
        );
        return;
    }
    let _ = records.emit(
        buffer,
        candidates[0],
        &encode_u32(MOV_W0_1),
        None,
        "txm-cfw-debugger_entitlement",
        "debugger entitlement: bl -> mov w0,#1",
    );
}

/// The `bl` sites after a string reference whose next instruction is `tbnz w0, #0`; the debugger
/// form also requires the two zeroed arguments `mov x0, #0` / `mov x2, #0` before the `bl`.
fn entitlement_bl_sites(
    disasm: &Disassembler,
    image: &[u8],
    needle: &[u8],
    require_zero_args: bool,
) -> Vec<usize> {
    let mut candidates = Vec::new();
    for reference in find_string_refs(image, needle) {
        let scan_end = (reference.add_offset + 0x20).min(image.len().saturating_sub(4));
        let mut scan = reference.add_offset;
        while scan < scan_end {
            let zero_args_ok = !require_zero_args
                || (scan >= 8
                    && one(disasm, image, scan - 4).is_some_and(|p1| is_mov_reg_imm(&p1, x(2), 0))
                    && one(disasm, image, scan - 8).is_some_and(|p2| is_mov_reg_imm(&p2, x(0), 0)));
            if let (Some(i), Some(n)) = (one(disasm, image, scan), one(disasm, image, scan + 4))
                && i.mnemonic == "bl"
                && is_tbnz_w0_0(&n)
                && zero_args_ok
            {
                candidates.push(scan);
            }
            scan += 4;
        }
    }
    candidates
}

/// Selector 42|29 patch: a shellcode cave raises the debugger-gate flag, reached by a branch from
/// the stub that calls the gate twice.
pub(crate) fn patch_selector42_29(
    records: &mut Records,
    buffer: &mut Buffer,
    disasm: &Disassembler,
) {
    let image = buffer.original.clone();
    let Some(function) = find_debugger_gate_func_start(disasm, &image) else {
        log::debug!("TXM: debugger-gate function not found (selector42|29)");
        return;
    };

    // The stub: bti j; mov x0,x20; bl <fn>; mov x1,x21; mov x2,x22; bl <fn>; b ...
    let mut stubs = Vec::new();
    let size = image.len();
    let mut offset = 4usize;
    while offset + 24 <= size {
        let decoded: Vec<Option<Instruction>> = (0..6)
            .map(|k| one(disasm, &image, offset + k * 4))
            .collect();
        let prev = one(disasm, &image, offset - 4);
        if let (Some(p), [Some(i0), Some(i1), Some(i2), Some(i3), Some(i4), Some(i5)]) =
            (prev, decoded.as_slice())
            && is_bti_j(&p)
            && is_mov_reg_reg(i0, x(0), x(20))
            && i1.mnemonic == "bl"
            && is_mov_reg_reg(i2, x(1), x(21))
            && is_mov_reg_reg(i3, x(2), x(22))
            && i4.mnemonic == "bl"
            && i5.mnemonic == "b"
        {
            let i4_word = crate::binary::u32_le(&image, offset + 16).unwrap_or(0);
            if encoder::decode_branch_target(i4_word, (offset + 16) as u64) == Some(function as u64)
            {
                stubs.push(offset);
            }
        }
        offset += 4;
    }
    if stubs.len() != 1 {
        log::debug!("TXM: selector42|29 stub expected 1, found {}", stubs.len());
        return;
    }
    let stub = stubs[0];

    let Some(flag_store) = debugger_gate_flag_store(disasm, &image, function) else {
        log::debug!("TXM: selector42|29 flag offset not recognised in the debugger gate");
        return;
    };
    let Some(cave) = find_udf_cave(disasm, &image, 6, stub, 0x80000) else {
        log::debug!("TXM: no UDF cave found for selector42|29 shellcode");
        return;
    };

    let Some(branch_to_shellcode) = encoder::b(stub as i64, cave as i64) else {
        log::debug!("TXM: selector42|29 branch-to-cave encoding failed");
        return;
    };
    let _ = records.emit(
        buffer,
        stub,
        &branch_to_shellcode,
        None,
        "txm-boot-sel42_29.branch",
        "selector42|29: branch to shellcode",
    );
    let _ = records.emit(
        buffer,
        cave,
        &encode_u32(NOP),
        None,
        "txm-boot-sel42_29.shell_nop",
        "selector42|29 shellcode pad: udf -> nop",
    );
    let _ = records.emit(
        buffer,
        cave + 4,
        &encode_u32(MOV_X0_1),
        None,
        "txm-boot-sel42_29.shell_mov1",
        "selector42|29 shellcode: mov x0,#1",
    );
    let _ = records.emit(
        buffer,
        cave + 8,
        &flag_store,
        None,
        "txm-boot-sel42_29.shell_strb",
        "selector42|29 shellcode: strb w0,[x20]",
    );
    let _ = records.emit(
        buffer,
        cave + 12,
        &encode_u32(MOV_X0_X20),
        None,
        "txm-boot-sel42_29.shell_mov20",
        "selector42|29 shellcode: mov x0,x20",
    );
    let Some(branch_back) = encoder::b((cave + 16) as i64, (stub + 4) as i64) else {
        log::debug!("TXM: selector42|29 branch-back encoding failed");
        return;
    };
    let _ = records.emit(
        buffer,
        cave + 16,
        &branch_back,
        None,
        "txm-boot-sel42_29.shell_ret",
        "selector42|29 shellcode: branch back",
    );
}

/// Developer-mode bypass: NOP the `tbz/tbnz/cbz/cbnz w9, #0` guard before the deny-log string, or,
/// on iOS 18, make the single `cbz/tbz w9` jump into the system-policy enable unconditional.
pub(crate) fn patch_developer_mode_bypass(
    records: &mut Records,
    buffer: &mut Buffer,
    disasm: &Disassembler,
) {
    let image = buffer.original.clone();
    let needle = b"developer mode enabled due to system policy configuration";
    let refs = find_string_refs(&image, needle);
    if refs.is_empty() {
        log::debug!("TXM: developer-mode string ref not found");
        return;
    }
    let guard_mnemonics = ["tbz", "tbnz", "cbz", "cbnz"];
    let mut candidates = Vec::new();
    for reference in &refs {
        let mut back = reference.add_offset.wrapping_sub(4);
        let limit = reference.add_offset.saturating_sub(0x20);
        while back > limit {
            if let Some(instruction) = one(disasm, &image, back)
                && guard_mnemonics.contains(&instruction.mnemonic.as_str())
                && is_w9_0(&instruction)
            {
                candidates.push(back);
            }
            if back < 4 {
                break;
            }
            back -= 4;
        }
    }

    if candidates.len() == 1 {
        let _ = records.emit(
            buffer,
            candidates[0],
            &encode_u32(NOP),
            None,
            "txm-boot-developer_mode_bypass",
            "developer mode bypass",
        );
        return;
    }

    if candidates.is_empty()
        && let Some(reference) = refs.first()
        && let Some(function) = find_function_start(&image, reference.add_offset, 0x1000)
    {
        let mut jumps = Vec::new();
        let mut scan = function;
        while scan < reference.add_offset {
            if let Some(instruction) = one(disasm, &image, scan)
                && (instruction.mnemonic == "cbz" || instruction.mnemonic == "tbz")
                && operands(&instruction)
                    .first()
                    .is_some_and(|op| is_register(op, w(9)))
                && let Some(last) = operands(&instruction).last()
                && last.op_type == OperandType::Immediate
            {
                let target = last.imm as usize;
                if target + 8 >= reference.add_offset && target <= reference.add_offset {
                    jumps.push((scan, target));
                }
            }
            scan += 4;
        }
        if jumps.len() == 1
            && let Some(branch) = encoder::b(jumps[0].0 as i64, jumps[0].1 as i64)
        {
            let _ = records.emit(
                buffer,
                jumps[0].0,
                &branch,
                None,
                "txm-boot-developer_mode_bypass",
                "developer mode bypass: always take the system-policy enable",
            );
            return;
        }
    }

    log::debug!(
        "TXM: expected 1 developer mode guard, found {}",
        candidates.len()
    );
}

/// Legacy force-admit of the selector-24 pre-check walk (opt-in `txm-exp-precheck_admission`).
pub(crate) fn patch_precheck_force_pass(
    records: &mut Records,
    buffer: &mut Buffer,
    disasm: &Disassembler,
) {
    let image = buffer.original.clone();
    let size = image.len();
    let mut offset = 0usize;
    while offset + 8 <= size {
        let selector = one(disasm, &image, offset);
        let call = one(disasm, &image, offset + 4);
        let is_selector = selector
            .as_ref()
            .is_some_and(|s| is_mov_reg_imm(s, x(17), 0x7E51));
        let is_call = call.as_ref().is_some_and(|c| c.mnemonic == "blraa");
        if !is_selector || !is_call {
            offset += 4;
            continue;
        }
        let Some(function_start) = find_function_start(&image, offset, 0x1000) else {
            offset += 4;
            continue;
        };

        // The walk dereferences its policy table with a writeback `ldr x22, [x20], #0x40`.
        let mut saw_table_walk = false;
        let mut scan = function_start;
        while scan + 4 <= offset {
            if let Some(i) = one(disasm, &image, scan)
                && i.mnemonic == "ldr"
                && is_post_index_x22_x20_0x40(&i)
            {
                saw_table_walk = true;
                break;
            }
            scan += 4;
        }
        if !saw_table_walk {
            offset += 4;
            continue;
        }

        // Body starts after the two argument moves `mov x19, x1 ; mov x20, x0`.
        let mut body = None;
        let mut p = function_start;
        while p + 8 <= offset {
            if let (Some(a), Some(b)) = (one(disasm, &image, p), one(disasm, &image, p + 4))
                && is_mov_reg_reg(&a, x(19), x(1))
                && is_mov_reg_reg(&b, x(20), x(0))
            {
                body = Some(p + 8);
                break;
            }
            p += 4;
        }
        let Some(body) = body else {
            log::debug!("TXM: pre-check walk body start not found");
            return;
        };

        // Epilogue: the walk's retab, back to its `ldp x29, x30` frame restore.
        let Some(epilogue) =
            find_epilogue(disasm, &image, offset, function_start, &["retab"], 0x40)
        else {
            log::debug!("TXM: pre-check walk epilogue not found");
            return;
        };

        let _ = records.emit(
            buffer,
            body,
            &encode_u32(MOV_W8_0XA),
            None,
            "txm-exp-precheck_admission.mark_type",
            "pre-check admission: mov w8, #0xa (tolerated type)",
        );
        let _ = records.emit(
            buffer,
            body + 4,
            &encode_u32(STRB_W8_X19),
            None,
            "txm-exp-precheck_admission.store_type",
            "pre-check admission: strb w8, [x19]",
        );
        let _ = records.emit(
            buffer,
            body + 8,
            &encode_u32(MOV_W0_0X90),
            None,
            "txm-exp-precheck_admission.pass",
            "pre-check admission: mov w0, #0x90 (PASS)",
        );
        let Some(branch) = encoder::b((body + 12) as i64, epilogue as i64) else {
            log::debug!("TXM: pre-check admission branch encoding failed");
            return;
        };
        let _ = records.emit(
            buffer,
            body + 12,
            &branch,
            None,
            "txm-exp-precheck_admission.branch",
            "pre-check admission: b epilogue",
        );
        return;
    }
    log::debug!("TXM: pre-check walk (selector 0x7e51 policy callbacks) not found");
}

/// Scan forward from `off` for a return, then back for the `ldp x29, x30` frame restore.
fn find_epilogue(
    disasm: &Disassembler,
    image: &[u8],
    off: usize,
    function_start: usize,
    returns: &[&str],
    back: usize,
) -> Option<usize> {
    let size = image.len();
    let mut r = off;
    while r < (off + 0x200).min(size) {
        if let Some(ri) = one(disasm, image, r)
            && returns.contains(&ri.mnemonic.as_str())
        {
            let mut e = r.wrapping_sub(4);
            let limit = r.saturating_sub(back).max(function_start);
            while e > limit {
                if let Some(ei) = one(disasm, image, e)
                    && ei.mnemonic == "ldp"
                    && operands(&ei)
                        .first()
                        .is_some_and(|op| is_register(op, x(29)))
                    && operands(&ei)
                        .get(1)
                        .is_some_and(|op| is_register(op, x(30)))
                {
                    return Some(e);
                }
                if e < 4 {
                    break;
                }
                e -= 4;
            }
            return None;
        }
        r += 4;
    }
    None
}

// MARK: - Small typed predicates

/// Disassemble one 4-byte word at `offset`, address = `offset` (file offset), skipping the words
/// the crate's disassembler aborts on.
fn one(disasm: &Disassembler, image: &[u8], offset: usize) -> Option<Instruction> {
    super::base::decode_word(disasm, image, offset, 0)
}

fn is_mov_reg_imm(instruction: &Instruction, dest: Register, imm: i64) -> bool {
    let ops = operands(instruction);
    instruction.mnemonic == "mov"
        && ops.len() == 2
        && is_register(&ops[0], dest)
        && is_immediate(&ops[1], imm)
}

fn is_mov_reg_reg(instruction: &Instruction, dest: Register, source: Register) -> bool {
    let ops = operands(instruction);
    instruction.mnemonic == "mov"
        && ops.len() == 2
        && is_register(&ops[0], dest)
        && is_register(&ops[1], source)
}

fn is_tbnz_w0_0(instruction: &Instruction) -> bool {
    let ops = operands(instruction);
    instruction.mnemonic == "tbnz"
        && ops.len() == 3
        && is_register(&ops[0], w(0))
        && is_immediate(&ops[1], 0)
}

/// `w9` followed by a `#0` field, matching upstream's `operandString.hasPrefix("w9, #0,")`.
fn is_w9_0(instruction: &Instruction) -> bool {
    let ops = operands(instruction);
    ops.first().is_some_and(|op| is_register(op, w(9)))
        && ops.get(1).is_some_and(|op| is_immediate(op, 0))
}

fn is_bti_j(instruction: &Instruction) -> bool {
    instruction.mnemonic == "bti" && instruction.operand_string == "j"
}

/// `ldr x22, [x20], #0x40`: a post-indexed load with x22 and base x20, immediate 0x40.
fn is_post_index_x22_x20_0x40(instruction: &Instruction) -> bool {
    let ops = operands(instruction);
    ops.len() == 2
        && is_register(&ops[0], x(22))
        && ops[1].op_type == OperandType::Memory
        && ops[1].mem.base == x(20)
        && instruction
            .detail
            .as_ref()
            .is_some_and(|detail| detail.writeback)
        && (ops[1].mem.disp == 0x40 || instruction.operand_string.contains("#0x40"))
}
