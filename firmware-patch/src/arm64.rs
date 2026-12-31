// Ports VPhonePatchKit/ARM64/*: the AArch64 encoding, raw decoding and disassembly the
// patchers build and read. The oracle compares bytes, so `encoder` and `inst` must be exact;
// `disasm` only produces the human `beforeDisasm`/`afterDisasm` strings.

pub mod constants;
pub mod disasm;
pub mod encoder;
pub mod inst;
pub mod instruction;

pub use constants::*;
pub use disasm::Disassembler;
pub use encoder::Condition;
pub use instruction::{
    Instruction, InstructionDetail, MemoryOperand, Operand, OperandShift, OperandType, Register,
    ShiftType,
};

/// A 4-byte little-endian instruction word, the shape every encoder returns (`ARM64.encodeU32`).
pub fn encode_u32(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}
