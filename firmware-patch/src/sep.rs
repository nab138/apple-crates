// Ports FirmwarePatcher/SEP/SEPResearchBoardPatcher.swift.
//
// A cloudOS without vphone600 components restores the research board's SEP firmware, whose SEPD
// gives operation 0x31 a handler of its own that the guest cannot use. The patch points 0x31's
// switch-table entry at the handler operation 0x12 shares, as on vphone600. Each app is stored as
// two parts (text, then data) located by the root argument object after the "Built by legion2P"
// banner. From cloudOS 26.4 on SEPD carries a FIPS self-test HMAC-SHA256 of `__text` with an
// all-zero key in `__TEXT,__fipspost_hmac`, so the HMAC is recomputed after the write.

use crate::arm64::{Condition, Disassembler, Instruction, OperandType, Register, ShiftType};
use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;

const COMPONENT: &str = "sep";
const SEP_DISPATCH: &str = "sep-boot-vresearch101_sepd_dispatch";
/// The operation redirected, and the one whose handler it takes.
const REDIRECTED_OPERATION: usize = 0x31;
const SHARED_OPERATION: usize = 0x12;
/// The zero register, as capstone numbers it.
const XZR: Register = Register { raw: 9 };

/// Patch a research-board SEP image: redirect SEPD operation 0x31 to 0x12's handler.
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let image = buffer.original.clone();
    let app = application("SEPD", &image)?;
    // Both parts rebased, so offsets into the app start at 0.
    let mut sepd = Vec::with_capacity(app.part1.len() + app.part2.len());
    sepd.extend_from_slice(&image[app.part1.clone()]);
    sepd.extend_from_slice(&image[app.part2.clone()]);

    let (text_offset, text_size, text_address) = section(&sepd, "__TEXT", "__text")?
        .ok_or_else(|| format_error("SEP: SEPD has no __TEXT,__text"))?;

    let disasm = Disassembler::new().map_err(|error| message(error.to_string()))?;
    let table = dispatch_table(&disasm, &sepd, text_offset, text_size, text_address)?;
    if table.count <= REDIRECTED_OPERATION {
        return Err(format_error(&format!(
            "SEP: SEPD dispatches {} operations, fewer than {}",
            table.count,
            REDIRECTED_OPERATION + 1
        )));
    }

    let mut records = Records::new(COMPONENT, context);
    let site = table.offset + REDIRECTED_OPERATION * 4;
    let shared = table.offset + SHARED_OPERATION * 4;
    let original = sepd[site..site + 4].to_vec();
    let replacement = sepd[shared..shared + 4].to_vec();
    // vphone600's SEPD, or one patched before, needs no change.
    if original == replacement || !context.is_enabled(SEP_DISPATCH) {
        return Ok(records.finish());
    }
    sepd[site..site + 4].copy_from_slice(&replacement);

    let table_virtual = text_address + (site - text_offset) as u64;
    records.emit(
        buffer,
        app.image_offset(site),
        &replacement,
        Some(table_virtual),
        "sep-boot-vresearch101_sepd_dispatch.table",
        "SEPD operation 0x31 takes the handler of 0x12, as on vphone600",
    )?;

    if let Some((hmac_offset, hmac_size, hmac_address)) =
        section(&sepd, "__TEXT", "__fipspost_hmac")?
    {
        if hmac_size != 32 {
            return Err(format_error(&format!(
                "SEP: SEPD's __fipspost_hmac is {hmac_size} bytes, not an HMAC-SHA256"
            )));
        }
        let text_bytes = &sepd[text_offset..text_offset + text_size];
        let code = hmac_sha256(&[0u8; 32], text_bytes);
        records.emit(
            buffer,
            app.image_offset(hmac_offset),
            &code,
            Some(hmac_address),
            "sep-boot-vresearch101_sepd_dispatch.fips_hmac",
            "SEPD FIPS HMAC of the patched __text",
        )?;
    }

    Ok(records.finish())
}

/// Where an app's two parts lie in the image.
struct Application {
    part1: std::ops::Range<usize>,
    part2: std::ops::Range<usize>,
}

impl Application {
    /// Where a byte of the app, counted from the start of part 1, lies in the firmware image.
    fn image_offset(&self, offset: usize) -> usize {
        if offset < self.part1.len() {
            self.part1.start + offset
        } else {
            self.part2.start + offset - self.part1.len()
        }
    }
}

/// How far before an app's name its part offsets lie: before cloudOS 27, then from 27 on.
const ENTRY_DISTANCES: [usize; 2] = [0x78, 0x80];
const MACHO_MAGIC_64: u32 = 0xFEED_FACF;

fn application(name: &str, image: &[u8]) -> Result<Application, PatchError> {
    let banner = crate::binary::find(image, b"Built by legion2P", 0..image.len())
        .ok_or_else(|| format_error(&format!("SEP: no {name} in the root argument object")))?;
    let window_end = (banner + 0x1000).min(image.len());
    let field = crate::binary::find(image, name.as_bytes(), banner..window_end)
        .ok_or_else(|| format_error(&format!("SEP: no {name} in the root argument object")))?;
    for distance in ENTRY_DISTANCES {
        let Some(entry) = field.checked_sub(distance) else {
            continue;
        };
        let value = |slot: usize| -> Option<usize> {
            crate::binary::u32_le(image, entry + slot * 8).map(|v| v as usize)
        };
        let (Some(p1), Some(s1), Some(p2), Some(s2)) = (value(0), value(1), value(2), value(3))
        else {
            continue;
        };
        let (Some(p1_end), Some(p2_end)) = (p1.checked_add(s1), p2.checked_add(s2)) else {
            continue;
        };
        if s1 >= 4
            && p1_end <= image.len()
            && p2_end <= image.len()
            && crate::binary::u32_le(image, p1) == Some(MACHO_MAGIC_64)
        {
            return Ok(Application {
                part1: p1..p1_end,
                part2: p2..p2_end,
            });
        }
    }
    Err(format_error(&format!(
        "SEP: {name}'s entry has no parts starting with a Mach-O header"
    )))
}

/// The `(file_offset, size, address)` of a named section, or `None` when absent.
fn section(
    app: &[u8],
    segment: &str,
    name: &str,
) -> Result<Option<(usize, usize, u64)>, PatchError> {
    let macho = macho::MachO::parse(app).map_err(|error| message(error.to_string()))?;
    let slice = macho
        .slices()
        .first()
        .ok_or_else(|| format_error("SEP: no Mach-O slice in SEPD"))?;
    let sections = slice
        .sections()
        .map_err(|error| message(error.to_string()))?;
    Ok(sections
        .iter()
        .find(|section| section.segment_name == segment && section.name == name)
        .map(|section| {
            (
                section.offset as usize,
                section.size as usize,
                section.address,
            )
        }))
}

struct Table {
    offset: usize,
    count: usize,
}

/// The one bounds-checked switch in `__text` covering the redirected operation.
fn dispatch_table(
    disasm: &Disassembler,
    app: &[u8],
    text_offset: usize,
    text_size: usize,
    text_address: u64,
) -> Result<Table, PatchError> {
    let instructions = crate::txm::base::disassemble_words(
        disasm,
        &app[text_offset..text_offset + text_size],
        text_address,
    );
    let mut found = Vec::new();
    for end in 7..instructions.len() {
        if instructions[end].mnemonic != "br" {
            continue;
        }
        let window = &instructions[end - 7..=end];
        let c: Vec<&[crate::arm64::Operand]> = window.iter().map(operands).collect();
        if !(c[7].len() == 1
            && window[6].mnemonic == "add"
            && c[6].len() == 3
            && reg(c[6], 0) == reg(c[7], 0)
            && window[5].mnemonic == "adr"
            && c[5].len() == 2
            && reg(c[5], 0) == reg(c[6], 1)
            && window[4].mnemonic == "ldrsw"
            && c[4].len() == 2
            && reg(c[4], 0) == reg(c[6], 2)
            && c[4][1].op_type == OperandType::Memory
            && c[4][1].shift.shift_type == ShiftType::Lsl
            && c[4][1].shift.amount == 2
            && window[1].mnemonic == "csel"
            && window[1].detail.as_ref().and_then(|d| d.condition_code) == Some(Condition::Ls)
            && c[1].len() == 3
            && reg(c[1], 0) == Some(c[4][1].mem.index)
            && reg(c[1], 1) == reg(c[1], 0)
            && reg(c[1], 2) == Some(XZR)
            && window[0].mnemonic == "cmp"
            && c[0].len() == 2
            && reg(c[0], 0) == reg(c[1], 0)
            && c[0][1].op_type == OperandType::Immediate
            && c[0][1].imm >= REDIRECTED_OPERATION as i64
            && c[0][1].imm < 0x100)
        {
            continue;
        }
        let Some(table) = table_address(&window[2], &window[3], c[4][1].mem.base) else {
            continue;
        };
        let offset = (table - text_address) as usize + text_offset;
        let count = c[0][1].imm as usize + 1;
        if offset >= text_offset && offset + count * 4 <= text_offset + text_size {
            found.push(Table { offset, count });
        }
    }
    match found.len() {
        1 => Ok(found.into_iter().next().unwrap()),
        n => Err(format_error(&format!(
            "SEP: {n} SEPD dispatch tables cover operation 0x{REDIRECTED_OPERATION:x}, expected one"
        ))),
    }
}

/// The table address `first`/`second` put into `base`: `adrp` + `add`, or a relaxed `adr` + `nop`.
fn table_address(first: &Instruction, second: &Instruction, base: Register) -> Option<u64> {
    let a = operands(first);
    let b = operands(second);
    if first.mnemonic == "adrp"
        && a.len() == 2
        && reg(a, 0) == Some(base)
        && a[1].op_type == OperandType::Immediate
        && second.mnemonic == "add"
        && b.len() == 3
        && reg(b, 0) == Some(base)
        && reg(b, 1) == Some(base)
        && b[2].op_type == OperandType::Immediate
        && b[2].shift.amount == 0
    {
        return Some((a[1].imm.wrapping_add(b[2].imm)) as u64);
    }
    if first.mnemonic == "adr"
        && a.len() == 2
        && reg(a, 0) == Some(base)
        && a[1].op_type == OperandType::Immediate
        && second.mnemonic == "nop"
    {
        return Some(a[1].imm as u64);
    }
    None
}

fn operands(instruction: &Instruction) -> &[crate::arm64::Operand] {
    instruction
        .detail
        .as_ref()
        .map(|detail| detail.operands.as_slice())
        .unwrap_or(&[])
}

/// The register of operand `index`, when it is one.
fn reg(ops: &[crate::arm64::Operand], index: usize) -> Option<Register> {
    ops.get(index)
        .filter(|op| op.op_type == OperandType::Register)
        .map(|op| op.reg)
}

/// HMAC-SHA256, enough for SEPD's all-zero-key FIPS self test.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = Sha256::digest(key);
        block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for index in 0..BLOCK {
        ipad[index] ^= block[index];
        opad[index] ^= block[index];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    outer.finalize().into()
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

#[cfg(test)]
mod tests {
    use super::*;

    fn root_object(distance: usize) -> Vec<u8> {
        let mut image = vec![0u8; 0x3000];
        image[0x100..0x111].copy_from_slice(b"Built by legion2P");
        let name = 0x400usize;
        image[name..name + 4].copy_from_slice(b"SEPD");
        for (slot, value) in [0x1000u64, 0x800, 0x2000, 0x400].into_iter().enumerate() {
            let at = name - distance + slot * 8;
            image[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        image[0x1000..0x1004].copy_from_slice(&MACHO_MAGIC_64.to_le_bytes());
        image
    }

    #[test]
    fn finds_application_parts_before_and_from_cloudos_27() {
        for distance in ENTRY_DISTANCES {
            let app = application("SEPD", &root_object(distance)).unwrap();
            assert_eq!(app.part1, 0x1000..0x1800);
            assert_eq!(app.part2, 0x2000..0x2400);
        }
    }

    #[test]
    fn refuses_entry_without_macho() {
        assert!(application("SEPD", &root_object(0x70)).is_err());
    }
}
