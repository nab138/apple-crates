// Mach-O code-signature page-hash re-attestation, ported from vphone-cli's
// CustomFirmwareMachOCodeSignature.swift (MIT). After a byte inside an executable page changes, the
// CodeDirectory slot hash covering that page must be recomputed, or the kernel/TXM rejects the page
// on first use; recomputing the slot also changes the cdhash, which the trust cache then has to
// carry. Only SHA-256 code directories are updated. The header and load commands are little-endian;
// everything inside the CS_SuperBlob is big-endian.

use sha2::{Digest, Sha256};

use crate::error::{Result, SealError};
use crate::raw::{bytes, u8_at, u32_be};

const SUPERBLOB_MAGIC: u32 = 0xFADE_0CC0;
const CODEDIRECTORY_MAGIC: u32 = 0xFADE_0C02;
const HASH_TYPE_SHA256: u8 = 2;
const MAX_SUPERBLOB_ENTRIES: usize = 256;
const CD_HEADER_SIZE: usize = 44;

pub(crate) struct CodeDirectory {
    pub slot_type: u32,
    pub offset: usize,
    pub length: usize,
    hash_offset: usize,
    hash_size: usize,
    pub hash_type: u8,
    page_size: usize,
    code_slot_count: usize,
    code_limit: usize,
}

impl CodeDirectory {
    fn slot_hash_offset(&self, index: usize) -> usize {
        self.offset + self.hash_offset + index * self.hash_size
    }
}

fn super_blob_entries(data: &[u8], at: usize) -> Result<Vec<(u32, usize)>> {
    if u32_be(data, at)? != SUPERBLOB_MAGIC {
        return Ok(Vec::new());
    }
    let count = u32_be(data, at + 8)? as usize;
    if count > MAX_SUPERBLOB_ENTRIES {
        return Err(SealError::Format(
            "a CS_SuperBlob declares too many entries",
        ));
    }
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let entry = at + 12 + index * 8;
        let slot_type = u32_be(data, entry)?;
        let blob = at + u32_be(data, entry + 4)? as usize;
        entries.push((slot_type, blob));
    }
    Ok(entries)
}

fn parse_code_directory(data: &[u8], at: usize, slot_type: u32) -> Result<Option<CodeDirectory>> {
    if u32_be(data, at)? != CODEDIRECTORY_MAGIC {
        return Ok(None);
    }
    let length = u32_be(data, at + 4)? as usize;
    let hash_offset = u32_be(data, at + 16)? as usize;
    let code_slot_count = u32_be(data, at + 28)? as usize;
    let code_limit = u32_be(data, at + 32)? as usize;
    let hash_size = u8_at(data, at + 36)? as usize;
    let hash_type = u8_at(data, at + 37)?;
    let page_size_log2 = u8_at(data, at + 39)?;
    if page_size_log2 == 0 || page_size_log2 >= 24 {
        return Ok(None);
    }
    if length < CD_HEADER_SIZE {
        return Err(SealError::Format(
            "a CodeDirectory is shorter than its header",
        ));
    }
    // Make sure the blob and its slot array are inside the file.
    bytes(data, at, length)?;
    bytes(
        data,
        at + hash_offset,
        code_slot_count.saturating_mul(hash_size),
    )?;
    Ok(Some(CodeDirectory {
        slot_type,
        offset: at,
        length,
        hash_offset,
        hash_size,
        hash_type,
        page_size: 1usize << page_size_log2,
        code_slot_count,
        code_limit,
    }))
}

pub(crate) fn code_directories(data: &[u8]) -> Result<Vec<CodeDirectory>> {
    let signature = match macho::Header::parse(data)?.code_signature_range(data)? {
        Some(signature) => signature,
        None => return Ok(Vec::new()),
    };
    let mut directories = Vec::new();
    for (slot_type, blob) in super_blob_entries(data, signature.start)? {
        if let Some(directory) = parse_code_directory(data, blob, slot_type)? {
            directories.push(directory);
        }
    }
    Ok(directories)
}

// (page index, start, end) of the slot covering `file_offset`, clamped to codeLimit so the tail slot
// is short — hashing a full page there would produce a binary rejected on first page-in.
fn page_bounds(
    file_offset: usize,
    page_size: usize,
    code_limit: usize,
) -> Option<(usize, usize, usize)> {
    if file_offset >= code_limit || page_size == 0 {
        return None;
    }
    let index = file_offset / page_size;
    let start = index * page_size;
    Some((index, start, (start + page_size).min(code_limit)))
}

/// Recompute the slot hash of every SHA-256 CodeDirectory page touched by `modified_offsets`,
/// writing the new hashes into `data`. Returns each `(file offset, new 32-byte hash)` that changed.
pub(crate) fn reattest(
    data: &mut [u8],
    modified_offsets: &[usize],
) -> Result<Vec<(usize, Vec<u8>)>> {
    if modified_offsets.is_empty() {
        return Ok(Vec::new());
    }
    let directories = code_directories(data)?;
    if directories.is_empty() {
        return Err(SealError::NoCodeDirectory);
    }

    // (directory index, page index) -> byte range, deduplicated and processed in order.
    let mut work: Vec<(usize, usize, usize, usize)> = Vec::new(); // dir, page, start, end
    for (dir_index, directory) in directories.iter().enumerate() {
        if directory.hash_type != HASH_TYPE_SHA256 {
            continue;
        }
        if directory.hash_size != 32 {
            return Err(SealError::Format(
                "a SHA-256 CodeDirectory has a non-32-byte slot",
            ));
        }
        for &offset in modified_offsets {
            if let Some((page, start, end)) =
                page_bounds(offset, directory.page_size, directory.code_limit)
                && page < directory.code_slot_count
                && !work.iter().any(|w| w.0 == dir_index && w.1 == page)
            {
                work.push((dir_index, page, start, end));
            }
        }
    }
    work.sort_unstable();

    let mut changed = Vec::new();
    for (dir_index, page, start, end) in work {
        let directory = &directories[dir_index];
        let slot = directory.slot_hash_offset(page);
        let new_hash = Sha256::digest(bytes(data, start, end - start)?).to_vec();
        let old_hash = bytes(data, slot, 32)?;
        if old_hash != new_hash.as_slice() {
            data[slot..slot + 32].copy_from_slice(&new_hash);
            changed.push((slot, new_hash));
        }
    }
    Ok(changed)
}

/// The 20-byte cdhash of the primary SHA-256 CodeDirectory (SHA-256 of the whole CD blob, truncated).
pub(crate) fn primary_cdhash(data: &[u8]) -> Result<[u8; 20]> {
    let directory = code_directories(data)?
        .into_iter()
        .find(|directory| directory.slot_type == 0 && directory.hash_type == HASH_TYPE_SHA256)
        .ok_or(SealError::NoCodeDirectory)?;
    let blob = bytes(data, directory.offset, directory.length)?;
    let digest = Sha256::digest(blob);
    let mut cdhash = [0u8; 20];
    cdhash.copy_from_slice(&digest[..20]);
    Ok(cdhash)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE_LIMIT: usize = 5000;
    const PAGE: usize = 4096;
    const SIGNATURE_AT: usize = 8192;
    // superblob header(12) + one entry(8) + CD header(44) ... slot 0 then slot 1.
    const SLOT0: usize = SIGNATURE_AT + 20 + 44;
    const SLOT1: usize = SLOT0 + 32;
    const BLOB_LEN: u32 = 128; // 12 + 8 + 108

    // A minimal but genuine arm64 Mach-O with an embedded SHA-256 CodeDirectory covering two pages.
    fn signed_macho() -> Vec<u8> {
        let mut data = vec![0u8; SIGNATURE_AT + BLOB_LEN as usize];
        // mach_header_64 with one load command.
        data[0..4].copy_from_slice(&macho::MH_MAGIC_64.to_le_bytes());
        data[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds
        data[20..24].copy_from_slice(&16u32.to_le_bytes()); // sizeofcmds
        // LC_CODE_SIGNATURE at 32.
        data[32..36].copy_from_slice(&macho::LC_CODE_SIGNATURE.to_le_bytes());
        data[36..40].copy_from_slice(&16u32.to_le_bytes()); // cmdsize
        data[40..44].copy_from_slice(&(SIGNATURE_AT as u32).to_le_bytes()); // dataoff
        data[44..48].copy_from_slice(&BLOB_LEN.to_le_bytes()); // datasize
        // Fill the code region with something non-trivial.
        for (i, byte) in data.iter_mut().enumerate().take(CODE_LIMIT).skip(48) {
            *byte = (i * 31 + 7) as u8;
        }

        let slot0 = Sha256::digest(&data[0..PAGE]);
        let slot1 = Sha256::digest(&data[PAGE..CODE_LIMIT]);

        // CS_SuperBlob.
        let sb = SIGNATURE_AT;
        data[sb..sb + 4].copy_from_slice(&SUPERBLOB_MAGIC.to_be_bytes());
        data[sb + 4..sb + 8].copy_from_slice(&BLOB_LEN.to_be_bytes()); // length
        data[sb + 8..sb + 12].copy_from_slice(&1u32.to_be_bytes()); // count
        data[sb + 12..sb + 16].copy_from_slice(&0u32.to_be_bytes()); // slot type 0 (code directory)
        data[sb + 16..sb + 20].copy_from_slice(&20u32.to_be_bytes()); // blob offset within superblob
        // CS_CodeDirectory at sb + 20, after the one blob index entry.
        let cd = sb + 20;
        data[cd..cd + 4].copy_from_slice(&CODEDIRECTORY_MAGIC.to_be_bytes());
        data[cd + 4..cd + 8].copy_from_slice(&108u32.to_be_bytes()); // length
        data[cd + 8..cd + 12].copy_from_slice(&0x0002_0400u32.to_be_bytes()); // version
        data[cd + 16..cd + 20].copy_from_slice(&44u32.to_be_bytes()); // hashOffset
        data[cd + 28..cd + 32].copy_from_slice(&2u32.to_be_bytes()); // nCodeSlots
        data[cd + 32..cd + 36].copy_from_slice(&(CODE_LIMIT as u32).to_be_bytes()); // codeLimit
        data[cd + 36] = 32; // hashSize
        data[cd + 37] = HASH_TYPE_SHA256; // hashType
        data[cd + 39] = 12; // pageSize log2
        data[cd + 44..cd + 76].copy_from_slice(&slot0);
        data[cd + 76..cd + 108].copy_from_slice(&slot1);
        data
    }

    #[test]
    fn slot_offsets_are_what_we_expect() {
        let data = signed_macho();
        let directories = code_directories(&data).unwrap();
        assert_eq!(directories.len(), 1);
        let cd = &directories[0];
        assert_eq!(cd.slot_hash_offset(0), SLOT0);
        assert_eq!(cd.slot_hash_offset(1), SLOT1);
        assert_eq!(cd.hash_type, HASH_TYPE_SHA256);
    }

    #[test]
    fn reattest_updates_only_the_touched_page() {
        let mut data = signed_macho();
        let before = primary_cdhash(&data).unwrap();

        // Change a byte on page 1, then re-attest that offset.
        data[PAGE + 4] ^= 0xFF;
        let expected = Sha256::digest(&data[PAGE..CODE_LIMIT]).to_vec();
        let changes = reattest(&mut data, &[PAGE + 4]).unwrap();

        assert_eq!(changes.len(), 1, "only page 1's slot should change");
        assert_eq!(changes[0].0, SLOT1);
        assert_eq!(changes[0].1, expected);
        assert_eq!(&data[SLOT1..SLOT1 + 32], expected.as_slice());
        // Slot 0 (the untouched page) is unchanged.
        assert_eq!(
            &data[SLOT0..SLOT0 + 32],
            Sha256::digest(&data[0..PAGE]).as_slice()
        );
        // The cdhash moved.
        assert_ne!(primary_cdhash(&data).unwrap(), before);
    }

    #[test]
    fn reattest_of_the_tail_page_hashes_a_short_slot() {
        // Page 1 covers [4096, 5000): 904 bytes, not a full page.
        let mut data = signed_macho();
        data[4999] ^= 0x01;
        let changes = reattest(&mut data, &[4999]).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].1,
            Sha256::digest(&data[PAGE..CODE_LIMIT]).to_vec()
        );
    }

    #[test]
    fn an_offset_past_code_limit_changes_nothing() {
        let mut data = signed_macho();
        let changes = reattest(&mut data, &[CODE_LIMIT + 10]).unwrap();
        assert!(changes.is_empty());
    }
}
