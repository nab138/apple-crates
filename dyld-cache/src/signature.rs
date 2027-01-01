use crate::cache::{FileRange, SharedCache};
use crate::error::{Error, Result};
use crate::files::{CacheFiles, read_exact};
use byteorder::{BigEndian, ByteOrder};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const SUPER_BLOB_MAGIC: u32 = 0xfade_0cc0;
const CODE_DIRECTORY_MAGIC: u32 = 0xfade_0c02;
const CODE_DIRECTORY_SLOT: u32 = 0;
const HASH_TYPE_SHA256: u8 = 2;
const SHA256_LEN: usize = 32;
const SUPER_BLOB_HEAD_LEN: usize = 12;
const BLOB_INDEX_LEN: usize = 8;
const CODE_DIRECTORY_HEAD_LEN: usize = 44;
const MAX_BLOBS: usize = 256;
// Pages hashed per read.
const PAGES_PER_READ: u64 = 64;

/// The part of a file's code directory that locates its page hashes. Each file of a cache signs
/// itself: a SuperBlob at the header's `codeSignatureOffset` with one SHA-256 code directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeDirectory {
    /// Where the code directory is in the file.
    pub blob_offset: u64,
    /// Where the hashes are in the code directory.
    pub hash_offset: u64,
    pub code_slots: u64,
    /// How many bytes from the start of the file the slots cover.
    pub code_limit: u64,
    pub page_size: u64,
}

impl CodeDirectory {
    /// `blob` is the whole code signature of the file, which starts at `signature_offset`.
    pub fn parse(name: &str, blob: &[u8], signature_offset: u64) -> Result<CodeDirectory> {
        let missing = |reason: &str| Error::NoCodeDirectory {
            name: name.to_string(),
            reason: reason.to_string(),
        };
        if blob.len() < SUPER_BLOB_HEAD_LEN || BigEndian::read_u32(blob) != SUPER_BLOB_MAGIC {
            return Err(missing("it is not a SuperBlob"));
        }
        let count = BigEndian::read_u32(&blob[8..]) as usize;
        if count > MAX_BLOBS || blob.len() < SUPER_BLOB_HEAD_LEN + count * BLOB_INDEX_LEN {
            return Err(missing("the SuperBlob index is cut short"));
        }
        let directory_offset = (0..count)
            .map(|index| &blob[SUPER_BLOB_HEAD_LEN + index * BLOB_INDEX_LEN..])
            .find(|entry| BigEndian::read_u32(entry) == CODE_DIRECTORY_SLOT)
            .map(|entry| BigEndian::read_u32(&entry[4..]) as usize)
            .ok_or_else(|| missing("it has no code directory"))?;
        let directory = blob
            .get(directory_offset..directory_offset + CODE_DIRECTORY_HEAD_LEN)
            .filter(|directory| BigEndian::read_u32(directory) == CODE_DIRECTORY_MAGIC)
            .ok_or_else(|| missing("its code directory is cut short"))?;

        let hash_offset = u64::from(BigEndian::read_u32(&directory[16..]));
        let code_slots = u64::from(BigEndian::read_u32(&directory[28..]));
        let code_limit = u64::from(BigEndian::read_u32(&directory[32..]));
        let page_size_log2 = directory[39];
        // Only SHA-256 slots are recomputed: a digest of another size would not fit its slot.
        if directory[37] != HASH_TYPE_SHA256 || usize::from(directory[36]) != SHA256_LEN {
            Err(missing("its code directory does not hash with SHA-256"))
        } else if page_size_log2 == 0 || page_size_log2 > 20 {
            Err(missing("its code directory does not hash by page"))
        } else if directory_offset as u64 + hash_offset + code_slots * SHA256_LEN as u64
            > blob.len() as u64
        {
            Err(missing("its hashes are not in the signature"))
        } else {
            Ok(CodeDirectory {
                blob_offset: signature_offset + directory_offset as u64,
                hash_offset,
                code_slots,
                code_limit,
                page_size: 1 << page_size_log2,
            })
        }
    }

    /// Where the hash of page `page` is in the file.
    pub fn slot_offset(&self, page: u64) -> u64 {
        self.blob_offset + self.hash_offset + page * SHA256_LEN as u64
    }

    fn page_len(&self, page: u64) -> u64 {
        self.page_size.min(self.code_limit - page * self.page_size)
    }
}

/// A page hash that no longer matches its page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotUpdate {
    pub file: usize,
    pub page: u64,
    /// Where the hash is in the file.
    pub slot_offset: u64,
    pub old: [u8; 32],
    pub new: [u8; 32],
}

impl SharedCache {
    /// The code directory of file `file`.
    pub async fn code_directory<F: CacheFiles>(
        &self,
        files: &mut F,
        file: usize,
    ) -> Result<CodeDirectory> {
        let cache_file = &self.files[file];
        let (offset, size) = (
            cache_file.header.code_signature_offset,
            cache_file.header.code_signature_size,
        );
        if offset == 0 || size == 0 {
            Err(Error::NoCodeDirectory {
                name: cache_file.name.clone(),
                reason: "its header has no code signature".to_string(),
            })
        } else {
            let blob = files
                .read_range(&cache_file.name, offset, size as usize)
                .await?;
            CodeDirectory::parse(&cache_file.name, &blob, offset)
        }
    }

    /// The page hashes that `dirty` made stale, without writing them. Every page a range touches is
    /// hashed, not only the first: a write across a page boundary dirties two. A range in a file
    /// that cannot vouch for it is an error, never skipped: a stale hash kills the process that
    /// pages the code in, with nothing pointing back at the patch.
    pub async fn stale_slots<F: CacheFiles>(
        &self,
        files: &mut F,
        dirty: &[FileRange],
    ) -> Result<Vec<SlotUpdate>> {
        let mut directories: BTreeMap<usize, CodeDirectory> = BTreeMap::new();
        let mut pages: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
        for range in dirty.iter().filter(|range| range.length != 0) {
            let directory = match directories.get(&range.file) {
                Some(directory) => *directory,
                None => {
                    let directory = self.code_directory(files, range.file).await?;
                    directories.insert(range.file, directory);
                    directory
                }
            };
            let name = &self.files[range.file].name;
            let (first, last) = (
                range.offset / directory.page_size,
                (range.end() - 1) / directory.page_size,
            );
            for page in first..=last {
                if page >= directory.code_slots {
                    return Err(Error::BeyondCodeSlots {
                        name: name.clone(),
                        page,
                        code_slots: directory.code_slots,
                    });
                } else if page * directory.page_size >= directory.code_limit {
                    return Err(Error::BeyondCodeLimit {
                        name: name.clone(),
                        page,
                        code_limit: directory.code_limit,
                    });
                }
                pages.entry(range.file).or_default().insert(page);
            }
        }

        let mut updates = Vec::new();
        for (file, file_pages) in pages {
            let directory = directories[&file];
            let name = &self.files[file].name;
            let pages: Vec<u64> = file_pages.into_iter().collect();
            for run in runs(&pages, PAGES_PER_READ) {
                let (first, count) = (run[0], run.len() as u64);
                let length: u64 = run.iter().map(|page| directory.page_len(*page)).sum();
                let data =
                    read_exact(files, name, first * directory.page_size, length as usize).await?;
                let slots = read_exact(
                    files,
                    name,
                    directory.slot_offset(first),
                    count as usize * SHA256_LEN,
                )
                .await?;
                let mut cursor = 0;
                for (index, page) in run.iter().enumerate() {
                    let end = cursor + directory.page_len(*page) as usize;
                    let mut new = [0; SHA256_LEN];
                    new.copy_from_slice(&Sha256::digest(&data[cursor..end]));
                    let mut old = [0; SHA256_LEN];
                    old.copy_from_slice(&slots[index * SHA256_LEN..(index + 1) * SHA256_LEN]);
                    if old != new {
                        updates.push(SlotUpdate {
                            file,
                            page: *page,
                            slot_offset: directory.slot_offset(*page),
                            old,
                            new,
                        });
                    }
                    cursor = end;
                }
            }
        }
        Ok(updates)
    }

    /// Rewrite the page hashes that `dirty` made stale, and say which. Call it once after all the
    /// patches rather than after each, so a page is hashed once.
    pub async fn reattest<F: CacheFiles>(
        &self,
        files: &mut F,
        dirty: &[FileRange],
    ) -> Result<Vec<SlotUpdate>> {
        let updates = self.stale_slots(files, dirty).await?;
        // Slots of neighbouring pages are neighbours in the file: one write for each run.
        let mut start = 0;
        while start < updates.len() {
            let mut end = start + 1;
            while end < updates.len()
                && updates[end].file == updates[start].file
                && updates[end].slot_offset == updates[end - 1].slot_offset + SHA256_LEN as u64
            {
                end += 1;
            }
            let hashes: Vec<u8> = updates[start..end]
                .iter()
                .flat_map(|update| update.new)
                .collect();
            let name = &self.files[updates[start].file].name;
            files
                .write_range(name, updates[start].slot_offset, &hashes)
                .await?;
            start = end;
        }
        Ok(updates)
    }
}

/// `pages`, sorted, in runs of consecutive pages of at most `limit`.
fn runs(pages: &[u64], limit: u64) -> Vec<&[u64]> {
    let mut runs = Vec::new();
    let mut start = 0;
    for index in 1..=pages.len() {
        let breaks = index == pages.len()
            || pages[index] != pages[index - 1] + 1
            || (index - start) as u64 >= limit;
        if breaks && index > start {
            runs.push(&pages[start..index]);
            start = index;
        }
    }
    runs
}
