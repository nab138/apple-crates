// Ports FirmwarePatcher/IBoot/IBootCustomFirmwarePatcher.swift.
//
// The iBoot custom-firmware patch: skip the boot-nonce generation on iBSS, so a personalised image
// stays valid across boots. It locates the ADRP+ADD references to the "boot-nonce" property, then
// the `tbz w0, #0, <target> ; mov w0, #0 ; bl …` precondition near each, and turns the `tbz` into
// an unconditional branch to its target. Runs on the already-base-patched image, matching the
// pipeline's patcher chaining.

use crate::arm64::{Disassembler, Instruction, constants, encoder, inst};
use crate::binary::{self, Buffer, BufferError};
use crate::component::Records;

const PATCH_ID: &str = "ibss-boot-skip_generate_nonce";

/// Skip the iBSS boot-nonce generation. Emits nothing when the refs or the branch shape are absent
/// (upstream prints and returns).
pub(crate) fn patch_skip_generate_nonce(
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), BufferError> {
    let disasm = match Disassembler::new().ok() {
        Some(disasm) => disasm,
        None => return Ok(()),
    };

    let string_offsets = binary::find_all(&buffer.data, b"boot-nonce", None);
    if string_offsets.is_empty() {
        return Ok(());
    }

    // Every ADRP+ADD site referencing any "boot-nonce" occurrence, allowing a small negative delta
    // so a reference to the containing property header (a few bytes before the string) counts too.
    let mut add_offsets = Vec::new();
    for string_offset in string_offsets {
        for (_, add_off) in find_refs_near(&disasm, buffer, string_offset, 16) {
            add_offsets.push(add_off);
        }
    }
    if add_offsets.is_empty() {
        return Ok(());
    }

    for add_off in add_offsets {
        let scan_limit = (add_off + 0x100).min(buffer.len().saturating_sub(12));
        let mut scan = add_off;
        while scan <= scan_limit {
            let i0 = decode_one(&disasm, &buffer.data, scan);
            let i2 = decode_one(&disasm, &buffer.data, scan + 8);
            let (i0, i2) = match (i0, i2) {
                (Some(i0), Some(i2)) => (i0, i2),
                _ => {
                    scan += 4;
                    continue;
                }
            };

            // i0 must be tbz/tbnz w0, #0, <target>.
            if i0.mnemonic != "tbz" && i0.mnemonic != "tbnz" {
                scan += 4;
                continue;
            }
            let tbz_ok = match buffer.u32_at(scan) {
                Some(word) => {
                    word & 0xFFF8_001F == 0x3600_0000 || word & 0xFFF8_001F == 0x3700_0000
                }
                None => false,
            };
            // i1 must be mov w0, #0; i2 must be bl.
            if !tbz_ok
                || buffer.u32_at(scan + 4) != Some(constants::MOV_W0_0)
                || i2.mnemonic != "bl"
            {
                scan += 4;
                continue;
            }

            let target = match i0.detail.as_ref().and_then(|d| d.operands.get(2)) {
                Some(operand) => operand.imm as usize,
                None => {
                    scan += 4;
                    continue;
                }
            };
            let branch = match encoder::b(scan as i64, target as i64) {
                Some(bytes) => bytes,
                None => {
                    scan += 4;
                    continue;
                }
            };
            records.emit(
                buffer,
                scan,
                &branch,
                None,
                PATCH_ID,
                "CFW: skip generate_nonce",
            )?;
            return Ok(());
        }
    }
    Ok(())
}

/// ADRP+ADD pairs whose computed target is within `tolerance` bytes before `target_off` (raw
/// image, base address 0).
fn find_refs_near(
    disasm: &Disassembler,
    buffer: &Buffer,
    target_off: usize,
    tolerance: usize,
) -> Vec<(usize, usize)> {
    let data = &buffer.data;
    let mut refs = Vec::new();
    let mut off = 0;
    while off + 8 <= data.len() {
        let a = decode_one(disasm, data, off);
        let b = decode_one(disasm, data, off + 4);
        if let (Some(a), Some(b)) = (a, b)
            && a.mnemonic == "adrp"
            && b.mnemonic == "add"
        {
            let adrp_word = buffer.u32_at(off);
            let add_word = buffer.u32_at(off + 4);
            let page = a
                .detail
                .as_ref()
                .and_then(|d| d.operands.get(1))
                .map(|op| op.imm);
            let add_imm = b
                .detail
                .as_ref()
                .and_then(|d| d.operands.get(2))
                .map(|op| op.imm);
            if let (Some(adrp_word), Some(add_word), Some(page), Some(add_imm)) =
                (adrp_word, add_word, page, add_imm)
                && inst::rd(adrp_word) == inst::rn(add_word)
            {
                let computed = page + add_imm;
                let delta = target_off as i64 - computed;
                if delta >= 0 && delta <= tolerance as i64 {
                    refs.push((off, off + 4));
                }
            }
        }
        off += 4;
    }
    refs
}

fn decode_one(disasm: &Disassembler, data: &[u8], offset: usize) -> Option<Instruction> {
    let window = data.get(offset..offset.checked_add(4)?)?;
    disasm.disassemble_one(window, offset as u64)
}
