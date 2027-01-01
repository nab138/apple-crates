// Ports VPhonePatchKit/ARM64/ARM64Disassembler.swift: Capstone-backed AArch64 disassembly.
//
// Capstone is an implementation detail; no Capstone type reaches this module's interface, so patch
// sets see only `Instruction`. The disassembler fills `beforeDisasm`/`afterDisasm`, which the
// oracle does not compare, so this never has to be byte-exact — only `encoder` and `inst` do.
//
// Capstone 0.14 is Capstone 5, which numbers condition codes from 1 (`ARM64_CC_EQ == 1`); upstream
// built against Capstone 6, which numbers them from 0. `condition` shifts Capstone 5's value down
// by one so a decoded `condition_code` matches `encoder::Condition` and upstream's reading of it.

use super::encoder::Condition;
use super::instruction::{
    Instruction, InstructionDetail, MemoryOperand, Operand, OperandShift, OperandType, Register,
    ShiftType,
};
use capstone::InsnGroupType;
use capstone::arch::BuildsCapstone;
use capstone::arch::arm64::{Arm64CC, Arm64OpMem, Arm64Operand, Arm64OperandType, Arm64Shift};
use capstone::prelude::*;

#[derive(Debug, thiserror::Error)]
pub enum DisassemblerError {
    #[error("Capstone could not open an AArch64 handle: {0}")]
    Open(String),
}

/// A reusable AArch64 disassembler. Opening a Capstone handle is not free, so a patcher keeps one.
pub struct Disassembler {
    capstone: Capstone,
}

impl Disassembler {
    pub fn new() -> Result<Disassembler, DisassemblerError> {
        let capstone = Capstone::new()
            .arm64()
            .mode(capstone::arch::arm64::ArchMode::Arm)
            .detail(true)
            .build()
            .map_err(|error| DisassemblerError::Open(error.to_string()))?;
        Ok(Disassembler { capstone })
    }

    /// Disassemble up to `count` instructions (0 = all) from `data`, the first byte at `address`.
    pub fn disassemble(&self, data: &[u8], address: u64, count: usize) -> Vec<Instruction> {
        let decoded = if count == 0 {
            self.capstone.disasm_all(data, address)
        } else {
            self.capstone.disasm_count(data, address, count)
        };
        // A disassembly failure is not fatal: the caller gets no instructions, as upstream's
        // `cs_disasm` returning 0 does.
        match decoded {
            Ok(decoded) => decoded
                .iter()
                .map(|insn| self.to_instruction(insn))
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Disassemble the single instruction at `address`.
    pub fn disassemble_one(&self, data: &[u8], address: u64) -> Option<Instruction> {
        self.disassemble(data, address, 1).into_iter().next()
    }

    fn to_instruction(&self, insn: &capstone::Insn<'_>) -> Instruction {
        let detail = self.capstone.insn_detail(insn).ok();
        let (groups, arch) = match &detail {
            Some(detail) => (
                detail.groups().to_vec(),
                detail.arch_detail().arm64().map(detail_from_capstone),
            ),
            None => (Vec::new(), None),
        };
        let is_group = |kind: InsnGroupType::Type| groups.iter().any(|g| u32::from(g.0) == kind);
        Instruction {
            is_decoded: insn.id().0 != 0,
            address: insn.address(),
            size: insn.bytes().len() as u16,
            bytes: insn.bytes().to_vec(),
            mnemonic: insn.mnemonic().unwrap_or_default().to_string(),
            operand_string: insn.op_str().unwrap_or_default().to_string(),
            detail: arch,
            is_jump: is_group(InsnGroupType::CS_GRP_JUMP),
            is_call: is_group(InsnGroupType::CS_GRP_CALL),
            is_return: is_group(InsnGroupType::CS_GRP_RET),
        }
    }
}

fn detail_from_capstone(detail: &capstone::arch::arm64::Arm64InsnDetail<'_>) -> InstructionDetail {
    InstructionDetail {
        condition_code: condition(detail.cc()),
        updates_flags: detail.update_flags(),
        post_index: false,
        writeback: detail.writeback(),
        operands: detail.operands().map(operand_from_capstone).collect(),
    }
}

/// Capstone 5's condition shifted to upstream's 0-based numbering, or `None` for AL/NV/invalid.
fn condition(cc: Arm64CC) -> Option<Condition> {
    let raw = cc as u32;
    (raw >= 1).then(|| Condition::from_raw(raw - 1)).flatten()
}

fn operand_from_capstone(operand: Arm64Operand) -> Operand {
    let (op_type, reg, imm, mem) = match operand.op_type {
        Arm64OperandType::Reg(id) => (
            OperandType::Register,
            Register::new(u32::from(id.0)),
            0,
            empty_mem(),
        ),
        Arm64OperandType::Imm(value) => (
            OperandType::Immediate,
            Register::INVALID,
            value,
            empty_mem(),
        ),
        Arm64OperandType::Mem(mem) => (OperandType::Memory, Register::INVALID, 0, memory(&mem)),
        _ => (OperandType::Other, Register::INVALID, 0, empty_mem()),
    };
    Operand {
        op_type,
        reg,
        imm,
        mem,
        shift: shift(operand.shift),
        writes_register: operand
            .access
            .map(|access| access.is_writable())
            .unwrap_or(false),
    }
}

fn memory(mem: &Arm64OpMem) -> MemoryOperand {
    MemoryOperand {
        base: Register::new(u32::from(mem.base().0)),
        index: Register::new(u32::from(mem.index().0)),
        disp: mem.disp(),
    }
}

fn empty_mem() -> MemoryOperand {
    MemoryOperand {
        base: Register::INVALID,
        index: Register::INVALID,
        disp: 0,
    }
}

fn shift(shift: Arm64Shift) -> OperandShift {
    let (shift_type, amount) = match shift {
        Arm64Shift::Invalid => (ShiftType::None, 0),
        Arm64Shift::Lsl(amount) => (ShiftType::Lsl, amount),
        Arm64Shift::Msl(amount) => (ShiftType::Msl, amount),
        Arm64Shift::Lsr(amount) => (ShiftType::Lsr, amount),
        Arm64Shift::Asr(amount) => (ShiftType::Asr, amount),
        Arm64Shift::Ror(amount) => (ShiftType::Ror, amount),
    };
    OperandShift { shift_type, amount }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disassembles_a_nop_and_a_conditional_branch() {
        let disasm = Disassembler::new().unwrap();
        let nop = disasm
            .disassemble_one(&0xD503_201Fu32.to_le_bytes(), 0)
            .unwrap();
        assert_eq!(nop.mnemonic, "nop");
        assert_eq!(nop.disasm_string(), "nop ");
        // b.eq #0x8 at address 0: a conditional branch, condition eq == 0 after the shift.
        let beq = disasm
            .disassemble_one(&0x5400_0040u32.to_le_bytes(), 0)
            .unwrap();
        assert!(beq.is_jump);
        assert_eq!(
            beq.detail.and_then(|detail| detail.condition_code),
            Some(Condition::Eq)
        );
    }
}
