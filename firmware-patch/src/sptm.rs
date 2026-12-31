// Ports FirmwarePatcher/SPTM/SPTMSecondaryCPUPatcher.swift.
//
// cloudOS 18's SPTM applies a core throttle tunable when a secondary CPU comes out of reset: it
// reads MIDR_EL1, and for part number 0 loads a register base no Virtualization.framework vCPU has
// and rewrites a word at offset 0x218 of it, which faults before VBAR_EL1 is set and stops the VM.
// The patch turns the guarding `b.eq` into a nop, so every CPU skips the tunable. cloudOS 26's SPTM
// has no such block, so there is usually nothing to patch; addresses here are virtual addresses.

use crate::arm64::constants::NOP;
use crate::arm64::{
    Condition, Disassembler, Instruction, MemoryOperand, OperandType, Register, encode_u32,
};
use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;

const COMPONENT: &str = "sptm";
const PATCH_ID: &str = "sptm-boot-secondary_cpu_throttle_tunable";

/// Patch an SPTM image: skip the secondary-CPU throttle tunable, when the construct is present.
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let image = buffer.original.clone();
    let macho = macho::MachO::parse(&image).map_err(|error| message(error.to_string()))?;
    let slice = macho
        .slices()
        .first()
        .ok_or_else(|| format_error("SPTM: no Mach-O slice"))?;
    let sections = slice
        .sections()
        .map_err(|error| message(error.to_string()))?;
    let text = sections
        .iter()
        .find(|section| section.segment_name == "__TEXT_EXEC" && section.name == "__text")
        .ok_or_else(|| format_error("SPTM: no __TEXT_EXEC,__text"))?;

    let start = text.offset as usize;
    let end = start + text.size as usize;
    let code_bytes = image
        .get(start..end)
        .ok_or_else(|| format_error("SPTM: __TEXT_EXEC,__text lies outside the image"))?;

    let disasm = Disassembler::new().map_err(|error| message(error.to_string()))?;
    let instructions = crate::txm::base::disassemble_words(&disasm, code_bytes, text.address);
    let sites = tunable_branches(&instructions);
    if sites.len() > 1 {
        return Err(format_error(
            "SPTM: more than one secondary CPU tunable branch",
        ));
    }
    let mut records = Records::new(COMPONENT, context);
    let Some(site) = sites.first().copied() else {
        // An SPTM without the tunable, or one patched before.
        return Ok(records.finish());
    };
    let offset = start + (site - text.address) as usize;
    records.emit(
        buffer,
        offset,
        &encode_u32(NOP),
        Some(site),
        PATCH_ID,
        "secondary CPU reset: skip the core throttle tunable no vCPU has",
    )?;
    Ok(records.finish())
}

/// The addresses of every `b.eq` that guards the tunable: the branch a CPU whose MIDR_EL1 part
/// number is 0 takes into a block that loads and stores a word through the same base+index.
fn tunable_branches(instructions: &[Instruction]) -> Vec<u64> {
    let mut sites = Vec::new();
    if instructions.len() < 6 {
        return sites;
    }
    for index in 0..instructions.len() - 5 {
        let read = &instructions[index];
        // A system register has no register identity to compare; match it by text.
        if read.mnemonic != "mrs" || !read.operand_string.to_lowercase().ends_with("midr_el1") {
            continue;
        }
        let Some(identity) = operands(read)
            .first()
            .filter(|op| op.op_type == OperandType::Register)
        else {
            continue;
        };

        let mask = &instructions[index + 1];
        let mask_ops = operands(mask);
        if !(mask.mnemonic == "and"
            && mask_ops.len() == 3
            && mask_ops[0].op_type == OperandType::Register
            && mask_ops[1].op_type == OperandType::Register
            && mask_ops[1].reg == identity.reg
            && mask_ops[2].op_type == OperandType::Immediate
            && mask_ops[2].imm == 0xFFF0)
        {
            continue;
        }

        let compare = &instructions[index + 2];
        let compare_ops = operands(compare);
        if !(compare.mnemonic == "cmp"
            && compare_ops.len() == 2
            && compare_ops[0].op_type == OperandType::Register
            && compare_ops[0].reg == mask_ops[0].reg
            && compare_ops[1].op_type == OperandType::Immediate
            && compare_ops[1].imm == 0)
        {
            continue;
        }

        let taken = &instructions[index + 3];
        let skip = &instructions[index + 4];
        let (Some(apply_target), Some(skip_target)) = (branch_target(taken), branch_target(skip))
        else {
            continue;
        };
        if !(taken.mnemonic == "b.eq"
            && taken.detail.as_ref().and_then(|d| d.condition_code) == Some(Condition::Eq)
            && apply_target == skip.address + 4
            && skip.mnemonic == "b"
            && skip_target > apply_target)
        {
            continue;
        }

        // The block between the two targets reads a word and writes it back through the same
        // base and index registers.
        let block: Vec<&Instruction> = instructions[index + 5..]
            .iter()
            .take_while(|insn| insn.address < skip_target)
            .collect();
        let loads: Vec<MemoryOperand> = block
            .iter()
            .filter(|insn| insn.mnemonic == "ldr")
            .filter_map(|insn| indexed_memory(insn))
            .collect();
        let stores: Vec<MemoryOperand> = block
            .iter()
            .filter(|insn| insn.mnemonic == "str")
            .filter_map(|insn| indexed_memory(insn))
            .collect();
        if loads.iter().any(|load| stores.contains(load)) {
            sites.push(taken.address);
        }
    }
    sites
}

fn branch_target(instruction: &Instruction) -> Option<u64> {
    operands(instruction)
        .first()
        .filter(|op| op.op_type == OperandType::Immediate)
        .map(|op| op.imm as u64)
}

/// The memory operand of a load or store addressed by base plus index register.
fn indexed_memory(instruction: &Instruction) -> Option<MemoryOperand> {
    operands(instruction)
        .last()
        .filter(|op| {
            op.op_type == OperandType::Memory
                && op.mem.base != Register::INVALID
                && op.mem.index != Register::INVALID
        })
        .map(|op| op.mem)
}

fn operands(instruction: &Instruction) -> &[crate::arm64::Operand] {
    instruction
        .detail
        .as_ref()
        .map(|detail| detail.operands.as_slice())
        .unwrap_or(&[])
}

fn message(message: String) -> PatchError {
    PatchError::Message {
        component: COMPONENT,
        message,
    }
}

fn format_error(text: &str) -> PatchError {
    PatchError::Message {
        component: COMPONENT,
        message: text.to_string(),
    }
}
