// Find the 4-byte hash-type field inside apfs_sealvolume's const options template, the byte-exact way
// vphone-cli's RestoreRamDiskSealPatcher does it (MIT): anchor on the unique getopt options string,
// find its single ADRP+ADD reference in __text, then scan a short window backward for the
// template-copy pattern (ADRP+ADD of a __DATA_CONST,__const address into x8, then three LDP x8 / STP
// x20 pairs). The field is at +24 inside that 96-byte template. Every step demands uniqueness, so a
// shifted or differently built binary is refused rather than mis-patched.

use crate::arm64::{add_imm, adrp, pair_mem};
use crate::error::{Result, SealError};
use crate::macho::{self, Section, unique_cstring};
use crate::raw::u32_le;

const OPTIONS: &str = "cynfhvds:o:pH:F:t:TM:R:V:I:D:PU:u:SfrE:XxLam";
const TEMPLATE_SIZE: u64 = 96;
pub(crate) const SHA256_TYPE: u32 = 1;
pub(crate) const SHA3_256_4K_TYPE: u32 = 0x106;

/// File offset of the 4-byte hash-type field.
pub(crate) fn hash_type_field(data: &[u8]) -> Result<usize> {
    let sections = macho::sections(data)?;

    // Both algorithm names must be present and unique; their absence means this is not the binary we
    // think it is.
    unique_cstring(data, &sections.cstring, "sha256")?;
    unique_cstring(data, &sections.cstring, "sha3_256_4k")?;

    let options_offset = unique_cstring(data, &sections.cstring, OPTIONS)?;
    let options_vma = sections.cstring.addr + (options_offset - sections.cstring.offset) as u64;

    let references = adrp_add_references(data, &sections.text, options_vma)?;
    let options_ref = match references.as_slice() {
        [single] => *single,
        other => return Err(SealError::Ambiguous { found: other.len() }),
    };

    let floor = options_ref.saturating_sub(0x180).max(sections.text.offset);
    let mut offset = floor - (floor % 4);
    let mut candidates: Vec<usize> = Vec::new();
    while offset + 32 <= options_ref {
        if let Some(target) = template_target(data, &sections.text, offset)?
            && let Some(field) = template_field(data, &sections.constants, target)?
        {
            candidates.push(field);
        }
        offset += 4;
    }
    candidates.sort_unstable();
    candidates.dedup();
    match candidates.as_slice() {
        [single] => Ok(*single),
        other => Err(SealError::Ambiguous { found: other.len() }),
    }
}

// If the template at `target` is in __const and its +24 field holds a known hash type, return that
// field's file offset.
fn template_field(data: &[u8], constants: &Section, target: u64) -> Result<Option<usize>> {
    let fits = target
        .checked_add(TEMPLATE_SIZE)
        .is_some_and(|end| end <= constants.addr + constants.size as u64);
    if !fits {
        return Ok(None);
    }
    match constants
        .file_offset(target)
        .and_then(|base| base.checked_add(24))
    {
        Some(field) => {
            let value = u32_le(data, field)?;
            Ok((value == SHA256_TYPE || value == SHA3_256_4K_TYPE).then_some(field))
        }
        None => Ok(None),
    }
}

// The 8-instruction template copy starting at file offset `start`: ADRP x8 / ADD x8,x8 of a const
// address, then three LDP [x8] / STP [x20] pairs. Returns the copied template's virtual address.
fn template_target(data: &[u8], text: &Section, start: usize) -> Result<Option<u64>> {
    let word = |index: usize| u32_le(data, start + index * 4);
    let base_address = text.addr + (start - text.offset) as u64;

    let page = match adrp(word(0)?, base_address) {
        Some(instruction) if instruction.rd == 8 => instruction.page,
        _ => return Ok(None),
    };
    let add = match add_imm(word(1)?) {
        Some(instruction) if instruction.rd == 8 && instruction.rn == 8 => instruction,
        _ => return Ok(None),
    };
    for pair in 0..3 {
        let load = pair_mem(word(2 + pair * 2)?);
        let store = pair_mem(word(3 + pair * 2)?);
        let matches = matches!(load, Some(ref load) if load.is_load && load.base == 8)
            && matches!(store, Some(ref store) if !store.is_load && store.base == 20);
        if !matches {
            return Ok(None);
        }
    }
    Ok(Some(page.wrapping_add(add.imm)))
}

// File offsets of every ADRP+ADD pair in __text that forms `target`. The ADD must reuse the ADRP's
// register within eight instructions.
fn adrp_add_references(data: &[u8], text: &Section, target: u64) -> Result<Vec<usize>> {
    let mut pending: [Option<(usize, u64)>; 32] = [None; 32];
    let mut references = Vec::new();
    for index in 0..text.size / 4 {
        let word = u32_le(data, text.offset + index * 4)?;
        if let Some(instruction) = adrp(word, text.addr + (index * 4) as u64) {
            pending[instruction.rd as usize] = Some((index, instruction.page));
        } else if let Some(instruction) = add_imm(word)
            && instruction.rd == instruction.rn
            && let Some((base_index, page)) = pending[instruction.rn as usize]
            && index - base_index <= 8
            && page.wrapping_add(instruction.imm) == target
        {
            references.push(text.offset + base_index * 4);
        }
    }
    Ok(references)
}
