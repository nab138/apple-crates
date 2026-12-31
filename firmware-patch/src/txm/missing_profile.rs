// Ports FirmwarePatcher/TXM/TXMMissingProfile.swift.
//
// Research compatibility for AMFI's fabricated cache hits, which skip profile association even when
// native TXM CMS classification yields type 4. This waives profile authorization only when the
// profile pointer is null, keeping the type, all earlier validation, and every non-null check. It
// only locates the site; the executable-remap patch emits it once every compatibility site is
// found. The error constants are semantic anchors, never virtual addresses.

use crate::arm64::constants::NOP;
use crate::arm64::{Instruction, OperandType, Register, ShiftType, encode_u32, encoder};
use crate::component::PatchError;

use super::base::{SP, is_immediate, is_register, operands, site_not_found, w, x};

/// The type-4 null-profile error exit, and the `movz w0, #0xa6 ; nop` that turns it into success.
pub(crate) fn remap_missing_profile_compatibility(
    code: &[Instruction],
    category_offset: i64,
) -> Result<(usize, Vec<u8>), PatchError> {
    let mut sites = Vec::new();
    for i in 4..code.len().saturating_sub(5) {
        // Unique error 1 / error 0x12 / component A6, then the shared epilogue.
        if !(profile_immediate(&code[i], "mov", w(0), 0x12a6)
            && profile_immediate(&code[i + 1], "movk", w(0), 1)
            && shift_lsl16(&code[i + 1])
            && profile_registers(&code[i + 2], "ldp", &[x(29), x(30)])
            && profile_registers(&code[i + 3], "ldp", &[x(20), x(19)])
            && profile_registers(&code[i + 4], "add", &[SP, SP])
            && code[i + 5].mnemonic == "retab")
        {
            continue;
        }
        let Some(start) = code[..i]
            .iter()
            .rposition(|insn| insn.mnemonic == "pacibsp")
        else {
            continue;
        };

        let error = code[i].address as usize;
        let epilogue = code[i + 2].address as usize;

        // Non-null validation converges on the A6 success and branches around the error block.
        if !(profile_immediate(&code[i - 4], "tst", w(0), 0xff00)
            && profile_immediate(&code[i - 3], "mov", w(8), 0xa6)
            && profile_registers(&code[i - 2], "csel", &[w(0), w(8), w(0)])
            && code[i - 2].detail.as_ref().and_then(|d| d.condition_code)
                == Some(crate::arm64::Condition::Eq)
            && profile_branch(&code[i - 1], "b") == Some(epilogue))
        {
            continue;
        }

        // The one null-profile guard: `ldr x8, [x0, #categoryOffset+7] ; cbz x8, error`.
        let guards: Vec<usize> = (start..i + 5)
            .filter(|&j| {
                j + 1 < code.len()
                    && profile_memory(&code[j], "ldr", x(8), x(0), category_offset + 7)
                    && profile_registers(&code[j + 1], "cbz", &[x(8)])
                    && profile_target(&code[j + 1]) == Some(error)
            })
            .collect();
        let [null_guard] = guards.as_slice() else {
            continue;
        };
        let null_guard = *null_guard;

        let to_error: Vec<usize> = (0..code.len())
            .filter(|&n| profile_target(&code[n]) == Some(error))
            .collect();
        if to_error != [null_guard + 1]
            || code
                .iter()
                .any(|insn| profile_target(insn) == Some(error + 4))
            || code[start..i]
                .iter()
                .filter(|insn| profile_branch(insn, "b.ne") == Some(epilogue))
                .count()
                != 2
        {
            continue;
        }

        // Prove the only caller is the native finalizer's type-4 arm.
        let calls: Vec<usize> = (0..code.len())
            .filter(|&n| profile_target(&code[n]) == Some(code[start].address as usize))
            .collect();
        let [call] = calls.as_slice() else { continue };
        let call = *call;
        if !(call >= 2
            && call + 5 < code.len()
            && code[call].mnemonic == "bl"
            && profile_registers(&code[call - 1], "mov", &[x(0), x(19)])
            && profile_immediate(&code[call + 1], "tst", w(0), 0xff00)
            && profile_branch(&code[call + 2], "b.ne") == Some(code[call + 5].address as usize)
            && profile_memory(&code[call + 3], "strb", w(20), x(19), category_offset + 1)
            && profile_immediate(&code[call + 4], "mov", w(0), 3)
            && profile_branch(&code[call - 2], "b") == Some(code[call + 1].address as usize))
        {
            continue;
        }
        let Some(finalizer) = code[..call]
            .iter()
            .rposition(|insn| insn.mnemonic == "pacibsp")
        else {
            continue;
        };

        let dispatch: Vec<usize> = (finalizer..call - 1)
            .filter(|&j| {
                profile_immediate(&code[j], "cmp", w(20), 4)
                    && profile_branch(&code[j + 1], "b.eq") == Some(code[call - 1].address as usize)
            })
            .collect();
        let [type4] = dispatch.as_slice() else {
            continue;
        };
        let type4 = *type4;
        let reads_category = code[finalizer..type4]
            .iter()
            .any(|insn| profile_memory(insn, "ldrb", w(20), x(0), category_offset));
        let to_type4_arm: Vec<usize> = (0..code.len())
            .filter(|&n| profile_target(&code[n]) == Some(code[call - 1].address as usize))
            .collect();
        if reads_category && to_type4_arm == [type4 + 1] {
            sites.push(error);
        }
    }

    let [site] = sites.as_slice() else {
        return Err(site_not_found(
            "TXM missing-profile compatibility: expected one type-4 null-profile error exit",
        ));
    };
    let success = encoder::movz_w(0, 0xa6, 0)
        .ok_or_else(|| site_not_found("TXM missing-profile compatibility: encoding failed"))?;
    let mut bytes = success.to_vec();
    bytes.extend_from_slice(&encode_u32(NOP));
    Ok((*site, bytes))
}

fn profile_immediate(
    instruction: &Instruction,
    mnemonic: &str,
    register: Register,
    value: i64,
) -> bool {
    let ops = operands(instruction);
    instruction.mnemonic == mnemonic
        && ops.len() == 2
        && is_register(&ops[0], register)
        && is_immediate(&ops[1], value)
}

fn profile_registers(instruction: &Instruction, mnemonic: &str, registers: &[Register]) -> bool {
    let ops = operands(instruction);
    instruction.mnemonic == mnemonic
        && ops.len() >= registers.len()
        && ops
            .iter()
            .zip(registers)
            .all(|(op, reg)| is_register(op, *reg))
}

fn profile_memory(
    instruction: &Instruction,
    mnemonic: &str,
    register: Register,
    base: Register,
    offset: i64,
) -> bool {
    let ops = operands(instruction);
    profile_registers(instruction, mnemonic, &[register])
        && ops.len() == 2
        && ops[1].op_type == OperandType::Memory
        && ops[1].mem.base == base
        && ops[1].mem.index == Register::INVALID
        && i64::from(ops[1].mem.disp) == offset
        && instruction.detail.as_ref().is_some_and(|d| !d.writeback)
}

fn profile_target(instruction: &Instruction) -> Option<usize> {
    if !(instruction.is_jump || instruction.is_call) {
        return None;
    }
    operands(instruction)
        .last()
        .filter(|op| op.op_type == OperandType::Immediate && op.imm >= 0)
        .map(|op| op.imm as usize)
}

fn profile_branch(instruction: &Instruction, mnemonic: &str) -> Option<usize> {
    (instruction.mnemonic == mnemonic)
        .then(|| profile_target(instruction))
        .flatten()
}

fn shift_lsl16(instruction: &Instruction) -> bool {
    operands(instruction)
        .last()
        .is_some_and(|op| op.shift.shift_type == ShiftType::Lsl && op.shift.amount == 16)
}
