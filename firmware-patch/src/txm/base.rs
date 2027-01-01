// Ports FirmwarePatcher/TXM/TXMPatcher.swift base patches (the trust-cache bypass).
//
// The TXM base patcher's one job is the trust-cache bypass, in both of its forms: the
// fabricated-hit form (`patch_trustcache_bypass(.., false)`, the default when no executable-remap
// runs) and the preserving form the native executable-remap uses, which keeps the real cache
// queries and bypasses only the selector-24 hash-flags consistency gate. TXM is a thin Mach-O
// scanned as a flat image, so every address a patch works with is a file offset.
//
// This file also holds the register constants and the word-disassembly helper the whole TXM port
// shares: capstone numbers its AArch64 registers, and upstream builds `ARM64Register.x(..)` from
// the same ids, so the TXM matchers compare `Operand.reg` against these.

use crate::arm64::constants::{MOV_X0_0, PACIBSP};
use crate::arm64::{Disassembler, Instruction, Operand, OperandType, Register, encode_u32};
use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;

/// The component name every TXM record carries.
pub(crate) const COMPONENT: &str = "txm";

/// The 64-bit general register `x<number>`; x29 and x30 are FP and LR, as capstone reports them.
pub(crate) fn x(number: u32) -> Register {
    match number {
        29 => Register::new(2), // ARM64_REG_FP
        30 => Register::new(3), // ARM64_REG_LR
        other => Register::new(218 + other),
    }
}

/// The 32-bit general register `w<number>`.
pub(crate) fn w(number: u32) -> Register {
    Register::new(187 + number)
}

/// The stack pointer.
pub(crate) const SP: Register = Register { raw: 5 };

/// A reusable disassembler, or a typed failure if capstone will not open.
pub(crate) fn disassembler() -> Result<Disassembler, PatchError> {
    Disassembler::new().map_err(|error| PatchError::Message {
        component: COMPONENT,
        message: error.to_string(),
    })
}

/// A patch-site-not-found error, the way upstream raises `PatcherError.patchSiteNotFound`.
pub(crate) fn site_not_found(message: impl Into<String>) -> PatchError {
    PatchError::Message {
        component: COMPONENT,
        message: message.into(),
    }
}

/// The operands of a decoded instruction, or an empty slice.
pub(crate) fn operands(instruction: &Instruction) -> &[Operand] {
    instruction
        .detail
        .as_ref()
        .map(|detail| detail.operands.as_slice())
        .unwrap_or(&[])
}

/// Whether `operand` is the register `register`.
pub(crate) fn is_register(operand: &Operand, register: Register) -> bool {
    operand.op_type == OperandType::Register && operand.reg == register
}

/// Whether `operand` is the immediate `value`.
pub(crate) fn is_immediate(operand: &Operand, value: i64) -> bool {
    operand.op_type == OperandType::Immediate && operand.imm == value
}

/// Disassemble every 4-byte word of `data`, one `Instruction` per word, the first at `base`.
///
/// Upstream disassembles whole images and segments with capstone's SKIPDATA on, so a word it
/// cannot decode becomes one data pseudo-instruction and the stream keeps its one-entry-per-word
/// alignment. This decodes each word independently (AArch64 is fixed width, so a word decodes the
/// same in isolation as in a stream), which reproduces the same indices and the same file-offset
/// addresses the TXM matchers rely on, and lets `decode_word` sidestep the words the crate's
/// disassembler would abort on.
pub(crate) fn disassemble_words(disasm: &Disassembler, data: &[u8], base: u64) -> Vec<Instruction> {
    let word_count = data.len() / 4;
    (0..word_count)
        .map(|index| {
            decode_word(disasm, data, index * 4, base).unwrap_or_else(|| {
                placeholder(&data[index * 4..index * 4 + 4], base + (index * 4) as u64)
            })
        })
        .collect()
}

/// Decode one 4-byte word at `offset` of `data`, as if the byte at `offset` sits at virtual (here,
/// file) address `base + offset`, so branch operands come out as absolute addresses. `None` only
/// when the word is out of bounds; a word the crate cannot represent safely is a non-decoded
/// placeholder.
///
/// The crate's disassembler aborts (a non-unwinding, uncatchable panic) when capstone reports a
/// system-register, PSTATE, SYS or prefetch operand whose value is outside the bound enum — which
/// data words misdecode into constantly during a whole-image scan. None of the TXM/SEP matchers
/// match those instructions, so this placeholders them before they reach the crate. The one
/// exception is `mrs Xt, MIDR_EL1`, which the SPTM patcher needs, so it is decoded by hand.
pub(crate) fn decode_word(
    disasm: &Disassembler,
    data: &[u8],
    offset: usize,
    base: u64,
) -> Option<Instruction> {
    let word = crate::binary::u32_le(data, offset)?;
    let address = base + offset as u64;
    if word & 0xFFFF_FFE0 == 0xD538_0000 {
        return Some(midr_read(word, data, offset, address));
    }
    if is_abort_prone(word) {
        return Some(placeholder(&data[offset..offset + 4], address));
    }
    Some(
        disasm
            .disassemble_one(&data[offset..offset + 4], address)
            .unwrap_or_else(|| placeholder(&data[offset..offset + 4], address)),
    )
}

/// Whether capstone would give this word a sysreg/PSTATE/SYS/prefetch operand, which the crate's
/// operand conversion aborts on for values outside its enums.
fn is_abort_prone(word: u32) -> bool {
    // System group, minus the hint space (CRn == 2): MRS/MSR-register, MSR-immediate, SYS/SYSL,
    // barriers. Hints (nop, pacibsp, bti) stay, since the matchers rely on them.
    if word & 0xFFC0_0000 == 0xD500_0000 && (word >> 12) & 0xF != 2 {
        return true;
    }
    // PRFM in its three forms carries a prefetch operand.
    word & 0xFFC0_0000 == 0xF980_0000
        || word & 0xFF00_0000 == 0xD800_0000
        || word & 0xFFE0_0C00 == 0xF8A0_0800
}

/// A hand-decoded `mrs Xt, MIDR_EL1`, the only system-register read the SPTM patcher inspects.
fn midr_read(word: u32, data: &[u8], offset: usize, address: u64) -> Instruction {
    let rt = word & 0x1F;
    let register = if rt == 31 { Register { raw: 9 } } else { x(rt) };
    Instruction {
        is_decoded: true,
        address,
        size: 4,
        bytes: data[offset..offset + 4].to_vec(),
        mnemonic: "mrs".to_string(),
        operand_string: format!("x{rt}, midr_el1"),
        detail: Some(crate::arm64::InstructionDetail {
            condition_code: None,
            updates_flags: false,
            post_index: false,
            writeback: false,
            operands: vec![crate::arm64::Operand {
                op_type: OperandType::Register,
                reg: register,
                imm: 0,
                mem: crate::arm64::MemoryOperand {
                    base: Register::INVALID,
                    index: Register::INVALID,
                    disp: 0,
                },
                shift: crate::arm64::OperandShift {
                    shift_type: crate::arm64::ShiftType::None,
                    amount: 0,
                },
                writes_register: true,
            }],
        }),
        is_jump: false,
        is_call: false,
        is_return: false,
    }
}

fn placeholder(word: &[u8], address: u64) -> Instruction {
    Instruction {
        is_decoded: false,
        address,
        size: 4,
        bytes: word.to_vec(),
        mnemonic: String::new(),
        operand_string: String::new(),
        detail: None,
        is_jump: false,
        is_call: false,
        is_return: false,
    }
}

/// Scan backward from `offset` (word-aligned) for a PACIBSP, up to `back` bytes, as upstream's
/// `findFunctionStart`/`findFuncStart` do.
pub(crate) fn find_function_start(image: &[u8], offset: usize, back: usize) -> Option<usize> {
    let limit = offset.saturating_sub(back);
    let mut scan = offset & !3;
    loop {
        if crate::binary::u32_le(image, scan) == Some(PACIBSP) {
            return Some(scan);
        }
        if scan <= limit || scan < 4 {
            return None;
        }
        scan -= 4;
    }
}

/// The trust-cache bypass, in both forms.
///
/// With `preserving_cache_queries` the native classification keeps real cache membership, so the
/// legacy fabricated-hit site must not be used: the function only confirms the original cdhash
/// comparison is present (pristine firmware) and bypasses the selector-24 hash-flags gate. Without
/// it, the legacy binary-search call is turned into `mov x0, #0` when present, else the selector-24
/// hash-flags call is.
pub(crate) fn patch_trustcache_bypass(
    records: &mut Records,
    buffer: &mut Buffer,
    disasm: &Disassembler,
    preserving_cache_queries: bool,
) -> Result<(), PatchError> {
    let image = buffer.original.clone();
    let legacy = find_legacy_trustcache_bypass_call(disasm, &image);
    if preserving_cache_queries {
        let present = legacy.is_some_and(|offset| {
            decode_word(disasm, &image, offset, 0)
                .is_some_and(|instruction| instruction.mnemonic == "bl")
        });
        if !present {
            return Err(site_not_found(
                "TXM native classification requires the original cdhash comparison; use pristine firmware",
            ));
        }
    }

    if !preserving_cache_queries && let Some(offset) = legacy {
        records.emit(
            buffer,
            offset,
            &encode_u32(MOV_X0_0),
            None,
            "txm-boot-trustcache_bypass",
            "trustcache bypass: legacy binary-search call -> mov x0, #0",
        )?;
        return Ok(());
    }

    if let Some(offset) = find_selector24_hash_flags_call(disasm, &image) {
        records.emit(
            buffer,
            offset,
            &encode_u32(MOV_X0_0),
            None,
            "txm-boot-trustcache_bypass",
            "trustcache bypass: selector24 hash-flags call -> mov x0, #0",
        )?;
        return Ok(());
    }

    Err(site_not_found(
        "selector24 hash-flags call / legacy binary-search trustcache site not found",
    ))
}

/// The selector-24 hash-flags call site: the one `bl` in the ldr/add/bl/ldp/add/bl shape.
fn find_selector24_hash_flags_call(disasm: &Disassembler, image: &[u8]) -> Option<usize> {
    let code = disassemble_words(disasm, image, 0);
    let mut matches = Vec::new();
    for window in code.windows(6) {
        let [i0, i1, i2, i3, i4, i5] = window else {
            continue;
        };
        if is_ldr_reg_from_base_imm(i0, x(1), x(20), 0x38)
            && is_add_immediate(i1, x(2), SP, 4)
            && is_bl_or_patched_mov_x0_zero(i2, image)
            && is_ldp_x0_x1_from_x20_0x30(i3)
            && is_add_immediate(i4, x(2), SP, 8)
            && i5.mnemonic == "bl"
        {
            matches.push(i2.address as usize);
        }
    }
    (matches.len() == 1).then(|| matches[0])
}

/// The legacy trust-cache bypass call: the `bl` after `mov w2, #0x14`, in the function that loads
/// the unique `mov w19, #0x2446` marker.
fn find_legacy_trustcache_bypass_call(disasm: &Disassembler, image: &[u8]) -> Option<usize> {
    let marker = encode_u32(0x5284_88D3);
    let locations = crate::binary::find_all(image, &marker, None);
    if locations.len() != 1 {
        return None;
    }
    let function_start = find_function_start(image, locations[0], 0x200)?;
    let function_end = (function_start + 0x2000).min(image.len());
    let code = disassemble_words(
        disasm,
        &image[function_start..function_end],
        function_start as u64,
    );
    for window in code.windows(4) {
        let [i0, i1, i2, i3] = window else { continue };
        if is_mov_imm(i0, w(2), 0x14)
            && is_bl_or_patched_mov_x0_zero(i1, image)
            && is_cbz_w0(i2)
            && is_tbz_family_bit31(i3)
        {
            return Some(i1.address as usize);
        }
    }
    None
}

fn is_mov_imm(instruction: &Instruction, dest: Register, imm: i64) -> bool {
    let ops = operands(instruction);
    instruction.mnemonic == "mov"
        && ops.len() == 2
        && is_register(&ops[0], dest)
        && is_immediate(&ops[1], imm)
}

fn is_add_immediate(instruction: &Instruction, dest: Register, base: Register, imm: i64) -> bool {
    let ops = operands(instruction);
    instruction.mnemonic == "add"
        && ops.len() == 3
        && is_register(&ops[0], dest)
        && is_register(&ops[1], base)
        && is_immediate(&ops[2], imm)
}

fn is_ldr_reg_from_base_imm(
    instruction: &Instruction,
    dest: Register,
    base: Register,
    disp: i32,
) -> bool {
    let ops = operands(instruction);
    instruction.mnemonic == "ldr"
        && ops.len() >= 2
        && is_register(&ops[0], dest)
        && ops[1].op_type == OperandType::Memory
        && ops[1].mem.base == base
        && ops[1].mem.disp == disp
}

fn is_ldp_x0_x1_from_x20_0x30(instruction: &Instruction) -> bool {
    let ops = operands(instruction);
    instruction.mnemonic == "ldp"
        && ops.len() >= 3
        && is_register(&ops[0], x(0))
        && is_register(&ops[1], x(1))
        && ops[2].op_type == OperandType::Memory
        && ops[2].mem.base == x(20)
        && ops[2].mem.disp == 0x30
}

/// A `bl`, or a word already rewritten to `mov x0, #0` (a TXM patched before).
fn is_bl_or_patched_mov_x0_zero(instruction: &Instruction, image: &[u8]) -> bool {
    instruction.mnemonic == "bl"
        || crate::binary::u32_le(image, instruction.address as usize) == Some(MOV_X0_0)
}

fn is_cbz_w0(instruction: &Instruction) -> bool {
    let ops = operands(instruction);
    instruction.mnemonic == "cbz" && ops.len() == 2 && is_register(&ops[0], w(0))
}

fn is_tbz_family_bit31(instruction: &Instruction) -> bool {
    let ops = operands(instruction);
    (instruction.mnemonic == "tbnz" || instruction.mnemonic == "tbz")
        && ops.len() == 3
        && is_immediate(&ops[1], 0x1F)
}

/// The base TXM patcher: only the trust-cache bypass, in its fabricated-hit form. The dev patcher
/// (`txm::patch`) is what the pipeline uses for the standard preset; this is the plain variant.
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let disasm = disassembler()?;
    let mut records = Records::new(COMPONENT, context);
    patch_trustcache_bypass(&mut records, buffer, &disasm, false)?;
    Ok(records.finish())
}
