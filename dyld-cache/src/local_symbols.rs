use crate::error::{Error, Result};
use crate::files::{CacheFiles, FileError, read_exact};
use crate::header::LOCAL_SYMBOLS_OFFSET;
use crate::image::c_string;
use byteorder::{ByteOrder, LittleEndian};
use std::collections::BTreeMap;

const NLIST_LEN: usize = 16;
const ENTRY_LEN: usize = 16;
const INFO_LEN: usize = 24;
const MAX_ENTRIES: u32 = 1 << 20;
// Names of one image are close together in the pool: they are read in windows of about this size.
const NAME_WINDOW: u64 = 1 << 20;
// Room after the last name of a window for the name itself.
const NAME_TAIL: u64 = 4096;
const MAX_NAME_LEN: u64 = 1 << 20;

/// A symbol: a name and an address in the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub address: u64,
}

/// One image's symbols in the table: a run of nlists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalSymbolsEntry {
    /// The image's address minus the start of the shared region.
    pub dylib_offset: u64,
    pub nlist_start: u32,
    pub nlist_count: u32,
}

/// The local symbols the cache build stripped out of its images, kept in `<main>.symbols`. The
/// file is over a gigabyte: only the entries are read when it is opened, then an image's nlists and
/// the names they point to on demand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSymbols {
    /// The name of the file.
    pub file: String,
    pub entries: Vec<LocalSymbolsEntry>,
    nlist_offset: u64,
    nlist_count: u64,
    strings_offset: u64,
    strings_size: u64,
}

impl LocalSymbols {
    pub async fn open<F: CacheFiles>(files: &mut F, file: &str) -> Result<LocalSymbols> {
        let malformed = |reason: &str| Error::LocalSymbols {
            reason: reason.to_string(),
        };
        let head = read_exact(files, file, 0, 0x50).await?;
        if !head.starts_with(b"dyld_v1") {
            return Err(Error::NotACache {
                name: file.to_string(),
            });
        }
        let info_offset = LittleEndian::read_u64(&head[LOCAL_SYMBOLS_OFFSET as usize..]);
        if info_offset == 0 {
            return Err(malformed("the header has no local symbols"));
        }
        let info = read_exact(files, file, info_offset, INFO_LEN).await?;
        let field = |index: usize| u64::from(LittleEndian::read_u32(&info[index * 4..]));
        let entries_count = field(5);
        if entries_count > u64::from(MAX_ENTRIES) {
            return Err(malformed("there are too many entries"));
        }
        let table = read_exact(
            files,
            file,
            info_offset + field(4),
            entries_count as usize * ENTRY_LEN,
        )
        .await?;
        let entries = table
            .as_chunks::<ENTRY_LEN>()
            .0
            .iter()
            .map(|entry| LocalSymbolsEntry {
                dylib_offset: LittleEndian::read_u64(entry),
                nlist_start: LittleEndian::read_u32(&entry[8..]),
                nlist_count: LittleEndian::read_u32(&entry[12..]),
            })
            .collect();
        Ok(LocalSymbols {
            file: file.to_string(),
            entries,
            nlist_offset: info_offset + field(0),
            nlist_count: field(1),
            strings_offset: info_offset + field(2),
            strings_size: field(3),
        })
    }

    /// The entry of the image at `address`, given where the shared region starts.
    pub fn entry(&self, address: u64, shared_region_start: u64) -> Option<&LocalSymbolsEntry> {
        let dylib_offset = address.checked_sub(shared_region_start)?;
        self.entries
            .iter()
            .find(|entry| entry.dylib_offset == dylib_offset)
    }

    /// The symbols of one image that have an address, in the order of the table.
    pub async fn symbols<F: CacheFiles>(
        &self,
        files: &mut F,
        entry: &LocalSymbolsEntry,
    ) -> Result<Vec<Symbol>> {
        let end = u64::from(entry.nlist_start) + u64::from(entry.nlist_count);
        if end > self.nlist_count {
            return Err(Error::LocalSymbols {
                reason: "an image's nlists are past the end of the table".to_string(),
            });
        }
        let nlists = read_exact(
            files,
            &self.file,
            self.nlist_offset + u64::from(entry.nlist_start) * NLIST_LEN as u64,
            entry.nlist_count as usize * NLIST_LEN,
        )
        .await?;
        let symbols: Vec<(u32, u64)> = nlists
            .as_chunks::<NLIST_LEN>()
            .0
            .iter()
            .map(|nlist| {
                (
                    LittleEndian::read_u32(nlist),
                    LittleEndian::read_u64(&nlist[8..]),
                )
            })
            .filter(|(name, address)| *address != 0 && u64::from(*name) < self.strings_size)
            .collect();
        let indices: Vec<u32> = symbols.iter().map(|(name, _)| *name).collect();
        let names = self.names(files, indices).await?;
        Ok(symbols
            .into_iter()
            .map(|(name, address)| Symbol {
                name: names[&name].clone(),
                address,
            })
            .filter(|symbol| !symbol.name.is_empty())
            .collect())
    }

    /// The names at these offsets of the string pool, in as few reads as their spread allows.
    async fn names<F: CacheFiles>(
        &self,
        files: &mut F,
        mut indices: Vec<u32>,
    ) -> Result<BTreeMap<u32, String>> {
        indices.sort_unstable();
        indices.dedup();
        let mut names = BTreeMap::new();
        let mut first = 0;
        while first < indices.len() {
            let start = u64::from(indices[first]);
            let mut next = first + 1;
            while next < indices.len() && u64::from(indices[next]) - start < NAME_WINDOW {
                next += 1;
            }
            let last = u64::from(indices[next - 1]);
            let length = (last - start + NAME_TAIL).min(self.strings_size - start);
            let window = files
                .read_range(&self.file, self.strings_offset + start, length as usize)
                .await?;
            for index in &indices[first..next] {
                let at = (u64::from(*index) - start) as usize;
                let name = match window.get(at..) {
                    Some(rest) if rest.contains(&0) => c_string(rest),
                    // The name runs past the window, which only the pool's end can excuse.
                    _ => self.long_name(files, u64::from(*index)).await?,
                };
                names.insert(*index, name);
            }
            first = next;
        }
        Ok(names)
    }

    async fn long_name<F: CacheFiles>(&self, files: &mut F, index: u64) -> Result<String> {
        let mut name = Vec::new();
        let mut at = index;
        while at < self.strings_size && (name.len() as u64) < MAX_NAME_LEN {
            let chunk = files
                .read_range(
                    &self.file,
                    self.strings_offset + at,
                    NAME_TAIL.min(self.strings_size - at) as usize,
                )
                .await?;
            if chunk.is_empty() {
                return Err(Error::Files(FileError::NotFound {
                    name: self.file.clone(),
                }));
            }
            at += chunk.len() as u64;
            match chunk.iter().position(|byte| *byte == 0) {
                Some(end) => {
                    name.extend_from_slice(&chunk[..end]);
                    return Ok(String::from_utf8_lossy(&name).into_owned());
                }
                None => name.extend_from_slice(&chunk),
            }
        }
        Ok(String::from_utf8_lossy(&name).into_owned())
    }
}
