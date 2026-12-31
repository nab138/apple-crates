// Ports FirmwarePatcher/Pipeline/FirmwarePipelineRestoreTXM.swift and
// RestoreTXMNativePrecheck.swift from vphone-linux (MIT, Copyright (c) 2026 Yahia).
//
// Validates the restore TXM's original native policy pre-check walk and applies the
// native-classification executable-remap admission + selector-24 bypass.

use crate::arm64::encoder::Condition;
use crate::arm64::{Disassembler, Instruction, OperandType, Register, ShiftType};
use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;
use std::collections::{BTreeSet, HashMap};

use super::base::{SP, disassembler, site_not_found, w, x};
use super::dev;
use super::executable_remap::{self, text_exec_code};

const XZR: Register = Register { raw: 9 };
const LDR_X22_X20_POST_0X40: u32 = 0xF844_0696;

/// Embedded `TrustedExecutionMonitor` build label, or `"unknown build"` when absent or malformed.
pub fn build_label(data: &[u8]) -> String {
    const MARKER: &[u8] = b"TrustedExecutionMonitor";
    let Some(start) = crate::binary::find(data, MARKER, 0..data.len()) else {
        return "unknown build".into();
    };
    let end = (start + 160).min(data.len());
    let bytes: Vec<u8> = data[start..end]
        .iter()
        .copied()
        .take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        .collect();
    if bytes.len() > MARKER.len() && bytes.len() < 160 && bytes.contains(&b'-') {
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        "unknown build".into()
    }
}

/// Validate that `data` carries the pristine native policy pre-check walk before applying
/// restore-only admission.
pub fn validate_native_precheck(data: &[u8], disasm: &Disassembler) -> Result<(), PatchError> {
    let (code, _) = text_exec_code(disasm, data)?;
    let mut candidates = 0usize;
    for callback in 0..code.len().saturating_sub(3) {
        if matches_imm(&code[callback], "mov", &[x(17)], Some(0x7e51), 0)
            && matches_regs(&code[callback + 1], "blraa", &[x(8), x(17)])
            && matches_imm(&code[callback + 2], "tst", &[w(0)], Some(0xff00), 0)
            && code[callback + 3].mnemonic == "b.ne"
            && let Some(start) = code[..callback]
                .iter()
                .rposition(|insn| insn.mnemonic == "pacibsp")
            && let Some(rel_end) = code[callback..]
                .iter()
                .position(|insn| insn.mnemonic == "retab")
        {
            let end = callback + rel_end;
            let function = &code[start..=end];
            if is_native(function, callback - start, &code, data) {
                candidates += 1;
            }
        }
    }
    if candidates == 1 {
        Ok(())
    } else {
        Err(site_not_found(
            "restore TXM requires the original native policy pre-check",
        ))
    }
}

/// Admit the SSH ramdisk's signatures through native classification and selector-24 bypass.
/// Leaves `buffer` unchanged on failure.
pub fn patch_restore_precheck(buffer: &mut Buffer, context: &Context) -> Patches {
    let build = build_label(&buffer.original);
    let result = (|| -> Patches {
        let disasm = disassembler()?;
        let mut working = Buffer::new(buffer.original.clone());
        validate_native_precheck(&working.original, &disasm)?;
        let mut records = Records::new(super::base::COMPONENT, context);
        executable_remap::patch_executable_remap(&mut records, &mut working, &disasm, context)?;
        dev::patch_selector24_force_pass(&mut records, &mut working, &disasm);
        let records = records.finish();

        let mut required: BTreeSet<&str> = BTreeSet::from([
            "txm-boot-trustcache_bypass",
            "txm-cfw-executable_remap.cms",
            "txm-cfw-executable_remap.adhoc",
            "txm-cfw-executable_remap.ldid",
            "txm-cfw-executable_remap.library",
            "txm-boot-selector24_bypass.mov",
            "txm-boot-selector24_bypass.b",
        ]);
        if context.is_enabled("kernel-boot-amfi_trustcache") {
            required.insert("txm-cfw-executable_remap.missing_profile");
        }
        let emitted: BTreeSet<&str> = records
            .iter()
            .map(|record| record.patch_id.as_str())
            .collect();
        if records.len() != required.len() || emitted != required {
            return Err(site_not_found(
                "restore TXM requires complete native-classification and selector-24 patches",
            ));
        }
        *buffer = working;
        Ok(records)
    })();
    result.map_err(|error| site_not_found(format!("restore TXM {build} is unsupported: {error}")))
}

fn is_native(f: &[Instruction], c: usize, code: &[Instruction], data: &[u8]) -> bool {
    if f.len() < 24
        || c < 18
        || c + 4 >= f.len()
        || !f.iter().all(|insn| insn.is_decoded && insn.size == 4)
        || !f
            .windows(2)
            .all(|pair| pair[1].address == pair[0].address + 4)
    {
        return false;
    }
    let Some(detail1) = f[1].detail.as_ref() else {
        return false;
    };
    if detail1.operands.len() != 3 || detail1.operands[2].op_type != OperandType::Immediate {
        return false;
    }
    let frame = detail1.operands[2].imm;
    if !(112..=4096).contains(&frame)
        || frame % 16 != 0
        || !matches_imm(&f[1], "sub", &[SP, SP], Some(frame), 0)
        || !matches_imm(&f[7], "add", &[x(29), SP], Some(frame - 16), 0)
        || !matches_regs(&f[8], "mov", &[x(19), x(1)])
        || !matches_regs(&f[9], "mov", &[x(20), x(0)])
    {
        return false;
    }

    let saved = [
        [x(26), x(25)],
        [x(24), x(23)],
        [x(22), x(21)],
        [x(20), x(19)],
        [x(29), x(30)],
    ];
    let epilogue = f.len() - 7;
    for (n, regs) in saved.iter().enumerate() {
        let disp = (frame - (5 - n as i64) * 16) as i32;
        if !memory(&f[n + 2], "stp", regs, SP, disp) {
            return false;
        }
    }
    for (n, regs) in saved.iter().rev().enumerate() {
        let disp = (frame - (n as i64 + 1) * 16) as i32;
        if !memory(&f[epilogue + n], "ldp", regs, SP, disp) {
            return false;
        }
    }
    if !matches_imm(&f[epilogue + 5], "add", &[SP, SP], Some(frame), 0) {
        return false;
    }
    let Some(scratch_op) = f[10].detail.as_ref().and_then(|d| d.operands.last()) else {
        return false;
    };
    if scratch_op.op_type != OperandType::Memory {
        return false;
    }
    let scratch_disp = scratch_op.mem.disp;
    if i64::from(scratch_disp) < 8
        || i64::from(scratch_disp) + 16 > frame - 80
        || !memory(&f[10], "stp", &[XZR, XZR], SP, scratch_disp)
        // Capstone 5 encodes post-indexed loads with 3 operands and `disasm.rs` sets
        // `post_index: false`, so match `ldr x22, [x20], #0x40` by its exact A64 word.
        || crate::binary::u32_le(&f[11].bytes, 0) != Some(LDR_X22_X20_POST_0X40)
        || !memory(&f[12], "str", &[XZR], SP, scratch_disp - 8)
        || !memory(&f[13], "ldr", &[x(8)], x(22), 0x20)
        || !matches_imm(&f[14], "cbnz", &[x(8)], Some(f[17].address as i64), 0)
        || !memory(&f[15], "ldr", &[x(8)], x(22), 0x18)
        || !memory(&f[17], "ldrb", &[w(23)], x(22), 0x30)
        || !matches_imm(&f[18], "tst", &[w(23)], Some(1), 0)
        || !memory(&f[c - 3], "ldurb", &[w(0)], x(24), -1)
        || !matches_regs(&f[c - 2], "mov", &[x(1), x(20)])
        || !matches_regs(&f[c - 1], "mov", &[x(2), x(21)])
    {
        return false;
    }

    let by_address: HashMap<u64, usize> = f
        .iter()
        .enumerate()
        .map(|(index, insn)| (insn.address, index))
        .collect();
    let Some(retry) = branch_index(&f[c + 3], "b.ne", &by_address) else {
        return false;
    };
    if retry != c + 10
        || retry + 12 != epilogue
        || !matches_imm(&f[retry], "add", &[x(24), x(24)], Some(2), 0)
        || !matches_imm(&f[retry + 1], "subs", &[x(25), x(25)], Some(1), 0)
    {
        return false;
    }
    let Some(loop_idx) = branch_index(&f[retry + 2], "b.ne", &by_address) else {
        return false;
    };
    if loop_idx != 24
        || c != loop_idx + 6
        || !matches_imm(&f[loop_idx - 1], "mov", &[w(25)], Some(3), 0)
        || !memory(&f[loop_idx], "ldr", &[x(8)], x(22), 0x20)
        || !matches_imm(&f[retry + 3], "mov", &[w(0)], Some(0x2990), 0)
        || !matches_imm(&f[retry + 4], "movk", &[w(0)], Some(2), 16)
        || !matches_imm(&f[retry + 5], "b", &[], Some(f[epilogue].address as i64), 0)
    {
        return false;
    }

    if !matches_imm(&f[19], "add", &[x(8), SP], Some(i64::from(scratch_disp)), 0)
        || !matches_regs(&f[20], "csel", &[x(21), x(8), XZR])
        || f[20]
            .detail
            .as_ref()
            .and_then(|detail| detail.condition_code)
            != Some(Condition::Ne)
    {
        return false;
    }
    let Some(page_ops) = f[21].detail.as_ref().map(|d| d.operands.as_slice()) else {
        return false;
    };
    if f[21].mnemonic != "adrp"
        || page_ops.len() != 2
        || page_ops[0].op_type != OperandType::Register
        || page_ops[0].reg != x(24)
        || page_ops[1].op_type != OperandType::Immediate
        || page_ops[1].imm < 0
        || page_ops[1].imm > data.len() as i64
        || page_ops[1].imm % 4096 != 0
    {
        return false;
    }
    let Some(offset_op) = f[22].detail.as_ref().and_then(|d| d.operands.last()) else {
        return false;
    };
    if offset_op.op_type != OperandType::Immediate
        || !(0..4096).contains(&offset_op.imm)
        || !matches_imm(&f[22], "add", &[x(24), x(24)], Some(offset_op.imm), 0)
        || !matches_imm(
            &f[loop_idx + 1],
            "cbnz",
            &[x(8)],
            Some(f[loop_idx + 3].address as i64),
            0,
        )
        || !memory(&f[loop_idx + 2], "ldr", &[x(8)], x(22), 0x18)
        || !matches_imm(
            &f[c + 5],
            "add",
            &[x(0), SP],
            Some(i64::from(scratch_disp)),
            0,
        )
        || !matches_imm(
            &f[c + 6],
            "add",
            &[x(1), SP],
            Some(i64::from(scratch_disp - 8)),
            0,
        )
        || !memory(&f[c + 8], "ldrb", &[w(8)], SP, scratch_disp - 8)
    {
        return false;
    }
    let table = page_ops[1].imm + offset_op.imm;
    if table <= 0
        || table + 5 > data.len() as i64
        || data.get((table as usize - 1)..(table as usize + 5)) != Some(&[1, 9, 2, 8, 3, 7])
    {
        return false;
    }
    let Some(call_ops) = f[c + 7].detail.as_ref().map(|d| d.operands.as_slice()) else {
        return false;
    };
    if f[c + 7].mnemonic != "bl"
        || call_ops.len() != 1
        || call_ops[0].op_type != OperandType::Immediate
        || call_ops[0].imm < 0
    {
        return false;
    }
    let Some(reader) = code
        .iter()
        .position(|insn| insn.address == call_ops[0].imm as u64)
    else {
        return false;
    };
    if reader + 2 >= code.len()
        || code[reader].mnemonic != "bti"
        || code[reader + 1].address != code[reader].address + 4
        || code[reader + 2].address != code[reader].address + 8
        || !memory(&code[reader + 1], "ldr", &[x(8)], x(0), 0)
        || !memory(&code[reader + 2], "ldp", &[x(9), x(8)], x(8), 0x10)
    {
        return false;
    }

    let success = retry + 6;
    memory(&f[success], "ldrb", &[w(8)], x(24), 0)
        && memory(&f[success + 1], "strb", &[w(8)], x(19), 0)
        && matches_imm(&f[success + 2], "mov", &[w(0)], Some(0x90), 0)
        && matches_imm(
            &f[success + 3],
            "b",
            &[],
            Some(f[epilogue].address as i64),
            0,
        )
        && matches_imm(
            &f[16],
            "cbz",
            &[x(8)],
            Some(f[success + 4].address as i64),
            0,
        )
        && matches_imm(&f[success + 4], "mov", &[w(0)], Some(0x2890), 0)
        && matches_imm(&f[success + 5], "movk", &[w(0)], Some(1), 16)
        && bit_branch(&f[c + 4], w(23), 0, f[success].address)
        && bit_branch(&f[c + 9], w(8), 1, f[success].address)
}

fn matches_regs(insn: &Instruction, mnemonic: &str, regs: &[Register]) -> bool {
    matches_imm(insn, mnemonic, regs, None, 0)
}

fn matches_imm(
    insn: &Instruction,
    mnemonic: &str,
    regs: &[Register],
    immediate: Option<i64>,
    shift: u32,
) -> bool {
    if insn.mnemonic != mnemonic {
        return false;
    }
    let Some(detail) = insn.detail.as_ref() else {
        return false;
    };
    let expected = regs.len() + usize::from(immediate.is_some());
    if detail.operands.len() != expected {
        return false;
    }
    if !detail
        .operands
        .iter()
        .zip(regs.iter())
        .all(|(op, &reg)| op.op_type == OperandType::Register && op.reg == reg)
    {
        return false;
    }
    let Some(immediate) = immediate else {
        return true;
    };
    let op = &detail.operands[regs.len()];
    op.op_type == OperandType::Immediate
        && op.imm == immediate
        && op.shift.amount == shift
        && (shift == 0 || op.shift.shift_type == ShiftType::Lsl)
}

fn memory(
    insn: &Instruction,
    mnemonic: &str,
    regs: &[Register],
    base: Register,
    disp: i32,
) -> bool {
    if insn.mnemonic != mnemonic {
        return false;
    }
    let Some(detail) = insn.detail.as_ref() else {
        return false;
    };
    if detail.post_index
        || detail.writeback
        || detail.operands.len() != regs.len() + 1
        || !detail
            .operands
            .iter()
            .zip(regs.iter())
            .all(|(op, &reg)| op.op_type == OperandType::Register && op.reg == reg)
    {
        return false;
    }
    let mem = &detail.operands[regs.len()];
    mem.op_type == OperandType::Memory
        && mem.mem.base == base
        && mem.mem.index == Register::INVALID
        && mem.mem.disp == disp
}

fn branch_index(
    insn: &Instruction,
    mnemonic: &str,
    by_address: &HashMap<u64, usize>,
) -> Option<usize> {
    if insn.mnemonic != mnemonic {
        return None;
    }
    let ops = &insn.detail.as_ref()?.operands;
    if ops.len() != 1 || ops[0].op_type != OperandType::Immediate || ops[0].imm < 0 {
        return None;
    }
    by_address.get(&(ops[0].imm as u64)).copied()
}

fn bit_branch(insn: &Instruction, reg: Register, bit: i64, target: u64) -> bool {
    if insn.mnemonic != "tbz" {
        return false;
    }
    let Some(ops) = insn.detail.as_ref().map(|d| d.operands.as_slice()) else {
        return false;
    };
    ops.len() == 3
        && ops[0].op_type == OperandType::Register
        && ops[0].reg == reg
        && ops[1].op_type == OperandType::Immediate
        && ops[1].imm == bit
        && ops[2].op_type == OperandType::Immediate
        && ops[2].imm == target as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arm64::constants::{MOV_W0_0X90, MOV_W8_0XA, PACIBSP, RETAB, STRB_W8_X19};
    use crate::arm64::encoder;
    use crate::txm::base::decode_word;

    #[test]
    fn build_label_extracts_bounded_txm_version() {
        assert_eq!(build_label(b"no marker here"), "unknown build");
        assert_eq!(
            build_label(b"TrustedExecutionMonitorWithoutDash"),
            "unknown build"
        );
        assert_eq!(
            build_label(b"prefix TrustedExecutionMonitor_Guarded-187.100.3\0suffix"),
            "TrustedExecutionMonitor_Guarded-187.100.3"
        );
        let too_long = format!("TrustedExecutionMonitor-{}", "a".repeat(200));
        assert_eq!(build_label(too_long.as_bytes()), "unknown build");
    }

    #[test]
    fn capstone_matches_native_precheck_instructions() {
        let disasm = disassembler().unwrap();
        let decode = |word: u32, addr: u64| {
            let bytes = word.to_le_bytes();
            decode_word(&disasm, &bytes, 0, addr).unwrap()
        };
        assert!(matches_imm(
            &decode(0xD101_C3FF, 0),
            "sub",
            &[SP, SP],
            Some(0x70),
            0
        ));
        assert!(matches_imm(
            &decode(0x9101_83FD, 0),
            "add",
            &[x(29), SP],
            Some(0x60),
            0
        ));
        assert!(memory(
            &decode(0xA901_7FFF, 0),
            "stp",
            &[XZR, XZR],
            SP,
            0x10
        ));
        assert!(matches_regs(
            &decode(0x9A9F_1115, 0),
            "csel",
            &[x(21), x(8), XZR]
        ));
        assert_eq!(
            decode(0x9A9F_1115, 0).detail.unwrap().condition_code,
            Some(Condition::Ne)
        );
        assert!(matches_imm(
            &decode(0xF100_0739, 0),
            "subs",
            &[x(25), x(25)],
            Some(1),
            0
        ));
        assert!(matches_imm(
            &decode(0x72A0_0040, 0),
            "movk",
            &[w(0)],
            Some(2),
            16
        ));
        assert!(memory(&decode(0x385F_F300, 0), "ldurb", &[w(0)], x(24), -1));
        assert_eq!(decode(0xD503_245F, 0).mnemonic, "bti");
        assert!(bit_branch(&decode(0x3600_0097, 0x100), w(23), 0, 0x110));
    }

    fn build_macho_text_exec(code_bytes: &[u8], trailer: &[u8]) -> Vec<u8> {
        // Minimal 64-bit ARM64 thin Mach-O with one __TEXT_EXEC segment at file_offset = 0x1000.
        let mut out = vec![0u8; 0x1000];
        // mach_header_64: magic, cputype=ARM64, cpusubtype=0, filetype=EXECUTE(2), ncmds=1, sizeofcmds=72
        out[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        out[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
        out[12..16].copy_from_slice(&2u32.to_le_bytes());
        out[16..20].copy_from_slice(&1u32.to_le_bytes());
        out[20..24].copy_from_slice(&72u32.to_le_bytes());
        // LC_SEGMENT_64 (0x19), cmdsize=72
        let cmd = &mut out[32..104];
        cmd[0..4].copy_from_slice(&0x19u32.to_le_bytes());
        cmd[4..8].copy_from_slice(&72u32.to_le_bytes());
        cmd[8..19].copy_from_slice(b"__TEXT_EXEC");
        cmd[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // vmaddr
        cmd[32..40].copy_from_slice(&(code_bytes.len() as u64).to_le_bytes()); // vmsize
        cmd[40..48].copy_from_slice(&0x1000u64.to_le_bytes()); // fileoff
        cmd[48..56].copy_from_slice(&(code_bytes.len() as u64).to_le_bytes()); // filesize
        out.extend_from_slice(code_bytes);
        out.extend_from_slice(trailer);
        out
    }

    fn encode_b_cond(cond: u32, pc: usize, target: usize) -> u32 {
        let imm19 = ((target as isize - pc as isize) >> 2) as u32 & 0x7_FFFF;
        0x5400_0000 | (imm19 << 5) | cond
    }

    fn encode_cbz_64(nz: bool, rt: u32, pc: usize, target: usize) -> u32 {
        let imm19 = ((target as isize - pc as isize) >> 2) as u32 & 0x7_FFFF;
        0xB400_0000 | (u32::from(nz) << 24) | (imm19 << 5) | rt
    }

    fn encode_tbz(rt: u32, bit: u32, pc: usize, target: usize) -> u32 {
        let imm14 = ((target as isize - pc as isize) >> 2) as u32 & 0x3FFF;
        0x3600_0000 | (bit << 19) | (imm14 << 5) | rt
    }

    fn encode_b_word(pc: usize, target: usize) -> u32 {
        let bytes = encoder::b(pc as i64, target as i64).unwrap();
        u32::from_le_bytes(bytes)
    }

    fn encode_bl_word(pc: usize, target: usize) -> u32 {
        let imm26 = ((target as isize - pc as isize) >> 2) as u32 & 0x03FF_FFFF;
        0x9400_0000 | imm26
    }

    fn synthetic_native_precheck_image() -> (Vec<u8>, usize) {
        // Place the precheck function at file offset 0x1000 (index 0..59), reader at index 60..63,
        // and the [1, 9, 2, 8, 3, 7] table at page 0x2000 + 1 (so table - 1 == 0x2000).
        let base = 0x1000usize;
        let reader_off = base + 60 * 4;
        let mut words = vec![0u32; 64];
        let at = |idx: usize| base + idx * 4;
        words[0] = PACIBSP;
        words[1] = 0xD101_C3FF; // sub sp, sp, #0x70 (112)
        words[2] = 0xA901_67FA; // stp x26, x25, [sp, #0x10] (frame - 80 = 0x20? wait: 0x70-0x50=0x20!)
        // Wait: frame = 128 (0x80): frame - 80 = 0x30. Then scratch_disp = 0x18 (0x18 + 16 = 0x28 <= 0x30).
        let frame = 128i32;
        words[1] = 0xD102_03FF; // sub sp, sp, #0x80
        words[2] = 0xA903_67FA; // stp x26, x25, [sp, #0x30]
        words[3] = 0xA904_5FF8; // stp x24, x23, [sp, #0x40]
        words[4] = 0xA905_57F6; // stp x22, x21, [sp, #0x50]
        words[5] = 0xA906_4FF4; // stp x20, x19, [sp, #0x60]
        words[6] = 0xA907_7BFD; // stp x29, x30, [sp, #0x70]
        words[7] = 0x9101_C3FD; // add x29, sp, #0x70 (frame - 16)
        words[8] = 0xAA01_03F3; // mov x19, x1
        words[9] = 0xAA00_03F4; // mov x20, x0
        words[10] = 0xA901_FFFF; // stp xzr, xzr, [sp, #0x18] (0x18 / 8 = 3 -> 0xA901_FFFF? 0x18/8=3: 0xA901_BFFF? wait!)
        // Let's encode stp xzr, xzr, [sp, #0x10] (disp=0x10, scaled=2) and use frame=128 so 0x10 >= 8 and 0x10 + 16 <= 0x30.
        // Wait: scratch_disp - 8 = 8: str xzr, [sp, #8] -> imm12 = 1 -> 0xF900_07FF!
        // Let's verify stp xzr, xzr, [sp, #0x10]: 0xA901_7FFF (rt=31, rt2=31, rn=31, imm7=2 -> (2<<15)|(31<<10)|(31<<5)|31 = 0xA901_7FFF).
        words[10] = 0xA901_7FFF; // stp xzr, xzr, [sp, #0x10]
        words[11] = LDR_X22_X20_POST_0X40; // ldr x22, [x20], #0x40
        words[12] = 0xF900_07FF; // str xzr, [sp, #0x8]
        words[13] = 0xF940_12C8; // ldr x8, [x22, #0x20]
        words[14] = encode_cbz_64(true, 8, at(14), at(17)); // cbnz x8, f[17]
        words[15] = 0xF940_0EC8; // ldr x8, [x22, #0x18]
        words[16] = encode_cbz_64(false, 8, at(16), at(50)); // cbz x8, f[success+4=50]
        words[17] = 0x3940_C2D7; // ldrb w23, [x22, #0x30]
        words[18] = 0x7200_02FF; // tst w23, #1
        words[19] = 0x9100_43E8; // add x8, sp, #0x10
        words[20] = 0x9A9F_1115; // csel x21, x8, xzr, ne
        // adrp x24, 0x2000 from at(21) (page 0x1000) -> delta = +1 page -> imm = 1 -> immlo=1 (bit29), immhi=0 -> 0xB000_0018
        words[21] = 0xB000_0018; // adrp x24, 0x2000
        words[22] = 0x9100_0718; // add x24, x24, #1 -> table = 0x2001
        words[23] = 0x5280_0079; // mov w25, #3
        // loop = 24
        words[24] = 0xF940_12C8; // ldr x8, [x22, #0x20]
        words[25] = encode_cbz_64(true, 8, at(25), at(27)); // cbnz x8, f[27]
        words[26] = 0xF940_0EC8; // ldr x8, [x22, #0x18]
        // c = 30 -> c - 3 = 27
        words[27] = 0x385F_F300; // ldurb w0, [x24, #-1]
        words[28] = 0xAA14_03E1; // mov x1, x20
        words[29] = 0xAA15_03E2; // mov x2, x21
        // c = 30
        words[30] = 0xD28F_CA31; // mov x17, #0x7e51
        words[31] = 0xD73F_0911; // blraa x8, x17
        words[32] = 0x7218_1C1F; // tst w0, #0xff00
        words[33] = encode_b_cond(1, at(33), at(40)); // b.ne retry (40)
        words[34] = encode_tbz(23, 0, at(34), at(46)); // tbz w23, #0, success (46)
        words[35] = 0x9100_43E0; // add x0, sp, #0x10
        words[36] = 0x9100_23E1; // add x1, sp, #0x8
        words[37] = encode_bl_word(at(37), reader_off); // bl reader
        words[38] = 0x3940_23E8; // ldrb w8, [sp, #0x8]
        words[39] = encode_tbz(8, 1, at(39), at(46)); // tbz w8, #1, success (46)
        // retry = 40
        words[40] = 0x9100_0B18; // add x24, x24, #2
        words[41] = 0xF100_0739; // subs x25, x25, #1
        words[42] = encode_b_cond(1, at(42), at(24)); // b.ne loop (24)
        words[43] = 0x5285_3200; // mov w0, #0x2990
        words[44] = 0x72A0_0040; // movk w0, #2, lsl #16
        words[45] = encode_b_word(at(45), at(52)); // b epilogue (52)
        // success = 46
        words[46] = 0x3940_0308; // ldrb w8, [x24]
        words[47] = 0x3900_0268; // strb w8, [x19]
        words[48] = MOV_W0_0X90; // mov w0, #0x90
        words[49] = encode_b_word(at(49), at(52)); // b epilogue (52)
        words[50] = 0x5285_1200; // mov w0, #0x2890
        words[51] = 0x72A0_0020; // movk w0, #1, lsl #16
        // epilogue = 52 (len = 59 -> 59 - 7 = 52)
        words[52] = 0xA8C1_7BFD; // ldp? No, signed offset:
        words[52] = 0xA947_7BFD; // ldp x29, x30, [sp, #0x70]
        words[53] = 0xA946_4FF4; // ldp x20, x19, [sp, #0x60]
        words[54] = 0xA945_57F6; // ldp x22, x21, [sp, #0x50]
        words[55] = 0xA944_5FF8; // ldp x24, x23, [sp, #0x40]
        words[56] = 0xA943_67FA; // ldp x26, x25, [sp, #0x30]
        words[57] = 0x9102_03FF; // add sp, sp, #0x80
        words[58] = RETAB;
        // reader at 60..63
        words[60] = 0xD503_245F; // bti c
        words[61] = 0xF940_0008; // ldr x8, [x0]
        words[62] = 0xA941_2109; // ldp x9, x8, [x8, #0x10]
        words[63] = RETAB;
        let _ = frame;

        let mut code_bytes = Vec::with_capacity(words.len() * 4);
        for word in &words {
            code_bytes.extend_from_slice(&word.to_le_bytes());
        }
        // Pad up to 0x2000 so table sits at file offset 0x2001 (table - 1 == 0x2000).
        let mut trailer = vec![0u8; 0x1000 - code_bytes.len()];
        trailer.extend_from_slice(&[1, 9, 2, 8, 3, 7, 0, 0]);
        (build_macho_text_exec(&code_bytes, &trailer), base + 10 * 4)
    }

    #[test]
    fn validate_native_precheck_accepts_pristine_and_rejects_legacy_patched() {
        let disasm = disassembler().unwrap();
        let (mut image, body_off) = synthetic_native_precheck_image();
        validate_native_precheck(&image, &disasm).unwrap();

        // Simulate the legacy `patchPrecheckForcePass` overwrite at f[10..14]:
        image[body_off..body_off + 4].copy_from_slice(&MOV_W8_0XA.to_le_bytes());
        image[body_off + 4..body_off + 8].copy_from_slice(&STRB_W8_X19.to_le_bytes());
        image[body_off + 8..body_off + 12].copy_from_slice(&MOV_W0_0X90.to_le_bytes());
        assert!(validate_native_precheck(&image, &disasm).is_err());
    }
}
