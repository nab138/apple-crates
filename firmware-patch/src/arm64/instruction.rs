// Ports VPhonePatchKit/ARM64/ARM64Instruction.swift: PatchKit's decoded-instruction model.
//
// Patches match on these types, never on a disassembler's own. `disasm::Disassembler` fills them
// from Capstone. The fields are the ones the patchers read: mnemonic and operand text for logs and
// anchors, and typed operands for every semantic check.

use super::encoder::Condition;

/// A decoded instruction, or the bytes a disassembler skipped as data (`is_decoded == false`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub is_decoded: bool,
    pub address: u64,
    pub size: u16,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operand_string: String,
    /// Operand detail; `None` only when the disassembler produced none.
    pub detail: Option<InstructionDetail>,
    pub is_jump: bool,
    pub is_call: bool,
    pub is_return: bool,
}

impl Instruction {
    /// `"mnemonic operandString"` with a trailing space when there are no operands, which is the
    /// exact shape upstream writes into `beforeDisasm`/`afterDisasm` (e.g. `"nop "`).
    pub fn disasm_string(&self) -> String {
        format!("{} {}", self.mnemonic, self.operand_string)
    }

    /// The first operand's register, when it is one — the write target of the moves/loads/branches
    /// the patchers match.
    pub fn first_register(&self) -> Option<Register> {
        match self.detail.as_ref()?.operands.first() {
            Some(op) if op.op_type == OperandType::Register => Some(op.reg),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstructionDetail {
    /// The condition a conditional instruction tests; `None` when it tests none. Numbered from 0
    /// (`eq`), matching `encoder::Condition`, after the shift the disassembler applies.
    pub condition_code: Option<Condition>,
    pub updates_flags: bool,
    pub post_index: bool,
    pub writeback: bool,
    pub operands: Vec<Operand>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperandType {
    Register,
    Immediate,
    Memory,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Operand {
    pub op_type: OperandType,
    /// Meaningful when `op_type` is `Register`.
    pub reg: Register,
    /// Meaningful when `op_type` is `Immediate`.
    pub imm: i64,
    /// Meaningful when `op_type` is `Memory`.
    pub mem: MemoryOperand,
    pub shift: OperandShift,
    pub writes_register: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShiftType {
    None,
    Lsl,
    Msl,
    Lsr,
    Asr,
    Ror,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperandShift {
    pub shift_type: ShiftType,
    pub amount: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MemoryOperand {
    pub base: Register,
    /// `Register::INVALID` when the address has no index register.
    pub index: Register,
    pub disp: i32,
}

/// A register as the disassembler identifies it. The raw value is Capstone's opaque register id,
/// stable within one build: compare, hash and name them, but do not assume a numbering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Register {
    pub raw: u32,
}

impl Register {
    pub const INVALID: Register = Register { raw: 0 };

    pub fn new(raw: u32) -> Register {
        Register { raw }
    }
}
