// Ports FirmwarePatcher/AVPBooter/AVPBooterPatcher.swift.
//
// AVPBooter is the virtual-machine boot ROM. The DGST bypass finds the routine that validates a
// digest, locates the instruction that sets its x0 return value, and forces that value to zero so
// the resealed boot images are accepted. The routine is found by the "DGST" marker constant
// (0x44475354) one of its MOVZ/MOVK loads carries, then the nearest RET epilogue, then the last
// x0/w0 writer before it. There is no oracle record for this patch — a machine booting OpenAVB has
// no Apple ROM to patch — so a synthetic test pins the shape instead.

use crate::arm64::{self, Disassembler, constants};
use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;

const COMPONENT: &str = "avpbooter";
const PATCH_ID: &str = "avpbooter-boot-dgst_bypass";

/// The hex fragment Capstone emits for an instruction encoding `0x4447`, the lower half of the
/// "DGST" marker `0x44475354` (little-endian).
const DGST_SEARCH: &str = "0x4447";

/// The DGST validation bypass: force the digest routine's x0 return value to zero.
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let disasm =
        Disassembler::new().map_err(|error| message(format!("no disassembler: {error}")))?;

    // Disassemble the whole ROM (raw AArch64, base address 0, so VA == file offset).
    let insns = disasm.disassemble(&buffer.data, 0, 0);
    if insns.is_empty() {
        return Err(message("AVPBooter: disassembly produced no instructions"));
    }

    // Step 1 — the first MOVZ/MOVK/MOV that loads the DGST constant. Only immediate-loading
    // mnemonics match, so a branch target whose address merely contains "4447" is not mistaken
    // for it.
    let hit = insns
        .iter()
        .position(|insn| {
            matches!(insn.mnemonic.as_str(), "movz" | "movk" | "mov")
                && insn.operand_string.contains(DGST_SEARCH)
        })
        .ok_or_else(|| message("AVPBooter DGST: constant 0x4447 not found in binary"))?;

    // Step 2 — forward up to 512 instructions for a RET epilogue.
    let scan_end = (hit + 512).min(insns.len());
    let ret = (hit..scan_end)
        .find(|&index| matches!(insns[index].mnemonic.as_str(), "ret" | "retaa" | "retab"))
        .ok_or_else(|| message("AVPBooter DGST: epilogue RET not found within 512 instructions"))?;

    // Step 3 — backward from RET (up to 32 instructions) for the x0/w0 setter, stopping at a
    // function boundary or unconditional branch.
    let back_start = ret.saturating_sub(32);
    let mut found = None;
    let mut index = ret;
    while index > back_start {
        index -= 1;
        let insn = &insns[index];
        let writes_x0 =
            insn.operand_string.starts_with("x0,") || insn.operand_string.starts_with("w0,");
        if insn.mnemonic == "mov" && writes_x0 {
            found = Some(index);
            break;
        }
        if matches!(insn.mnemonic.as_str(), "cset" | "csinc" | "csinv" | "csneg") && writes_x0 {
            found = Some(index);
            break;
        }
        if matches!(
            insn.mnemonic.as_str(),
            "ret" | "retaa" | "retab" | "b" | "bl" | "br" | "blr"
        ) {
            break;
        }
    }
    let target = found.ok_or_else(|| message("AVPBooter DGST: x0 setter not found before RET"))?;

    let file_offset = insns[target].address as usize;
    let mut records = Records::new(COMPONENT, context);
    records.emit(
        buffer,
        file_offset,
        &arm64::encode_u32(constants::MOV_X0_0),
        None,
        PATCH_ID,
        "DGST validation bypass: force x0=0 return value",
    )?;
    Ok(records.finish())
}

fn message(text: impl Into<String>) -> PatchError {
    PatchError::Message {
        component: COMPONENT,
        message: text.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arm64::encoder;

    /// A synthetic routine: load the DGST constant, set x0 to a non-zero value, return. The patch
    /// must rewrite the x0 setter to `mov x0, #0`, and leave the constant load and RET alone.
    #[test]
    fn forces_the_digest_routine_to_return_zero() {
        let dgst_load = encoder::movz_w(9, 0x4447, 16).expect("movz w9, #0x4447, lsl #16");
        let x0_setter = arm64::encode_u32(constants::MOV_X0_1); // mov x0, #1
        let ret = arm64::encode_u32(constants::RET);
        let mut image = Vec::new();
        image.extend_from_slice(&arm64::encode_u32(constants::NOP));
        image.extend_from_slice(&dgst_load);
        image.extend_from_slice(&x0_setter);
        image.extend_from_slice(&ret);

        let mut buffer = Buffer::new(image);
        let records = patch(&mut buffer, &Context::unrestricted()).unwrap();
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.patch_id, PATCH_ID);
        assert_eq!(record.file_offset, 8);
        assert_eq!(record.original_bytes, x0_setter);
        assert_eq!(record.patched_bytes, arm64::encode_u32(constants::MOV_X0_0));
        // The x0 setter was rewritten; the DGST load and RET were left alone.
        assert_eq!(buffer.u32_at(8), Some(constants::MOV_X0_0));
        assert_eq!(buffer.u32_at(4), Some(u32::from_le_bytes(dgst_load)));
        assert_eq!(buffer.u32_at(12), Some(constants::RET));
    }

    #[test]
    fn reports_when_the_constant_is_absent() {
        let mut buffer = Buffer::new(arm64::encode_u32(constants::RET).to_vec());
        assert!(patch(&mut buffer, &Context::unrestricted()).is_err());
    }
}
