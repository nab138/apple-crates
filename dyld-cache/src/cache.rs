use crate::error::{Error, Result};
use crate::files::{CacheFiles, read_exact};
use crate::header::{
    self, Header, MAPPING_LEN, MAX_SLIDE_OFFSET, Mapping, SUB_CACHE_ENTRY_LEN, SubCacheEntry,
};
use std::ops::Range;

// The first read of every file: its header and a margin, so one read tells where the rest is.
const HEADER_PROBE_LEN: usize = 0x1000;
// Needed in the header for sub-cache entries to carry their file suffix (`cacheSubType`).
const SUB_CACHE_SUFFIX_FIELD_END: u64 = 0x1d0;

/// One file of the cache: the main file, a sub-cache, which has its own header and mapping table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheFile {
    pub name: String,
    pub header: Header,
    pub mappings: Vec<Mapping>,
}

/// A byte of a cache file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location {
    /// An index in `SharedCache::files`.
    pub file: usize,
    pub offset: u64,
}

/// A run of bytes of one cache file. A write returns the ranges it dirtied, which
/// `SharedCache::reattest` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileRange {
    pub file: usize,
    pub offset: u64,
    pub length: u64,
}

impl FileRange {
    pub fn end(&self) -> u64 {
        self.offset + self.length
    }
}

#[derive(Debug, Clone, Copy)]
struct Region {
    address: u64,
    size: u64,
    file: usize,
    file_offset: u64,
}

impl Region {
    fn end(&self) -> u64 {
        self.address + self.size
    }
}

/// The files of a cache as one address space. It holds the headers and mapping tables, not the
/// bytes: every read and write goes through the `CacheFiles` the caller passes.
#[derive(Debug, Clone)]
pub struct SharedCache {
    /// The main file first, then the sub-caches in the order of its table.
    pub files: Vec<CacheFile>,
    pub sub_caches: Vec<SubCacheEntry>,
    // Sorted by address, disjoint, with neighbours that continue each other in the same file merged.
    regions: Vec<Region>,
}

impl SharedCache {
    /// Read the headers of the main file (`dyld_shared_cache_arm64e`) and of the sub-caches its
    /// table names (`.01`, `.25.dylddata`, ...). The `.symbols` file is not part of the address
    /// space and is not opened.
    pub async fn open<F: CacheFiles>(files: &mut F, main_name: &str) -> Result<SharedCache> {
        let main = read_file(files, main_name).await?;
        let sub_caches = if main.header.sub_cache_array_count == 0 {
            Vec::new()
        } else if !main.header.has_field(0, SUB_CACHE_SUFFIX_FIELD_END) {
            return Err(Error::Header {
                name: main_name.to_string(),
                reason: "its sub-cache table has no file suffixes".to_string(),
            });
        } else {
            let length = main.header.sub_cache_array_count as usize * SUB_CACHE_ENTRY_LEN;
            let table = read_exact(
                files,
                main_name,
                u64::from(main.header.sub_cache_array_offset),
                length,
            )
            .await?;
            header::parse_sub_cache_entries(&table)
        };

        let mut cache_files = vec![main];
        for entry in &sub_caches {
            let name = format!("{main_name}{}", entry.file_suffix);
            cache_files.push(read_file(files, &name).await?);
        }
        let regions = build_regions(&cache_files)?;
        Ok(SharedCache {
            files: cache_files,
            sub_caches,
            regions,
        })
    }

    pub fn main(&self) -> &CacheFile {
        &self.files[0]
    }

    pub fn file_index(&self, name: &str) -> Option<usize> {
        self.files.iter().position(|file| file.name == name)
    }

    /// The name of the `.symbols` file the main header announces, which may not be there.
    pub fn symbols_file_name(&self) -> Option<String> {
        self.main()
            .header
            .has_symbols_file()
            .then(|| format!("{}.symbols", self.main().name))
    }

    /// The lowest address a file maps and the end of the highest.
    pub fn address_range(&self) -> Range<u64> {
        let start = self.regions.first().map_or(0, |region| region.address);
        let end = self.regions.last().map_or(0, Region::end);
        start..end
    }

    /// Where `address` is in the files, or None when nothing maps it.
    pub fn locate(&self, address: u64) -> Option<Location> {
        self.region_at(address).map(|region| Location {
            file: region.file,
            offset: region.file_offset + (address - region.address),
        })
    }

    /// The address of byte `offset` of file `file`, or None when no mapping covers it (the file's
    /// header, its slide info, its code signature).
    pub fn address_of(&self, file: usize, offset: u64) -> Option<u64> {
        self.regions
            .iter()
            .find(|region| {
                region.file == file
                    && offset >= region.file_offset
                    && offset - region.file_offset < region.size
            })
            .map(|region| region.address + (offset - region.file_offset))
    }

    /// The bytes of `length` bytes from `address`, as the runs of files they are in. The whole span
    /// has to be mapped: a gap is an error, never a short run.
    pub fn file_ranges(&self, address: u64, length: u64) -> Result<Vec<FileRange>> {
        let mut ranges = Vec::new();
        let mut cursor = address;
        let end = address
            .checked_add(length)
            .ok_or(Error::Unmapped { address })?;
        while cursor < end {
            match self.region_at(cursor) {
                Some(region) => {
                    let run = (region.end().min(end)) - cursor;
                    ranges.push(FileRange {
                        file: region.file,
                        offset: region.file_offset + (cursor - region.address),
                        length: run,
                    });
                    cursor += run;
                }
                None if cursor == address => return Err(Error::Unmapped { address }),
                None => {
                    return Err(Error::SpanUnmapped {
                        address,
                        length,
                        gap: cursor,
                    });
                }
            }
        }
        Ok(ranges)
    }

    /// `length` bytes from `address`, across files where the mappings are contiguous.
    pub async fn read<F: CacheFiles>(
        &self,
        files: &mut F,
        address: u64,
        length: usize,
    ) -> Result<Vec<u8>> {
        let ranges = self.file_ranges(address, length as u64)?;
        let mut bytes = Vec::with_capacity(length);
        for range in ranges {
            let name = &self.files[range.file].name;
            bytes.extend(read_exact(files, name, range.offset, range.length as usize).await?);
        }
        Ok(bytes)
    }

    /// Write `bytes` at `address`, in place. Nothing is written unless the whole span is mapped.
    /// The ranges returned are dirty: `reattest` them once the patches are done.
    pub async fn write<F: CacheFiles>(
        &self,
        files: &mut F,
        address: u64,
        bytes: &[u8],
    ) -> Result<Vec<FileRange>> {
        let ranges = self.file_ranges(address, bytes.len() as u64)?;
        let mut written = 0;
        for range in &ranges {
            let end = written + range.length as usize;
            let name = &self.files[range.file].name;
            files
                .write_range(name, range.offset, &bytes[written..end])
                .await?;
            written = end;
        }
        Ok(ranges)
    }

    /// Overwrite bytes of a file's header (a scalar such as `maxSlide`), which must lie inside it,
    /// and read the header again.
    pub async fn write_header<F: CacheFiles>(
        &mut self,
        files: &mut F,
        file: usize,
        offset: u64,
        bytes: &[u8],
    ) -> Result<FileRange> {
        let cache_file = &self.files[file];
        if cache_file.header.has_field(offset, bytes.len() as u64) {
            files.write_range(&cache_file.name, offset, bytes).await?;
            let name = cache_file.name.clone();
            self.files[file].header = read_file(files, &name).await?.header;
            Ok(FileRange {
                file,
                offset,
                length: bytes.len() as u64,
            })
        } else {
            Err(Error::NoHeaderField {
                name: cache_file.name.clone(),
                offset,
                size: u64::from(cache_file.header.mapping_offset),
            })
        }
    }

    /// Set `maxSlide` of the main header. dyld maps the cache `maxSlide` bytes higher at the most,
    /// so zero keeps it where it is built.
    pub async fn set_max_slide<F: CacheFiles>(
        &mut self,
        files: &mut F,
        value: u64,
    ) -> Result<FileRange> {
        self.write_header(files, 0, MAX_SLIDE_OFFSET, &value.to_le_bytes())
            .await
    }

    fn region_at(&self, address: u64) -> Option<&Region> {
        let after = self
            .regions
            .partition_point(|region| region.address <= address);
        after
            .checked_sub(1)
            .map(|index| &self.regions[index])
            .filter(|region| address < region.end())
    }
}

async fn read_file<F: CacheFiles>(files: &mut F, name: &str) -> Result<CacheFile> {
    let start = files.read_range(name, 0, HEADER_PROBE_LEN).await?;
    let header_len = header::header_len(name, &start)?;
    let header = if start.len() >= header_len {
        Header::parse(name, &start[..header_len])?
    } else {
        return Err(Error::Header {
            name: name.to_string(),
            reason: "the header is cut short".to_string(),
        });
    };
    let table = read_exact(
        files,
        name,
        u64::from(header.mapping_offset),
        header.mapping_count as usize * MAPPING_LEN,
    )
    .await?;
    Ok(CacheFile {
        name: name.to_string(),
        header,
        mappings: header::parse_mappings(&table),
    })
}

fn build_regions(files: &[CacheFile]) -> Result<Vec<Region>> {
    let mut regions: Vec<Region> = files
        .iter()
        .enumerate()
        .flat_map(|(file, cache_file)| {
            cache_file
                .mappings
                .iter()
                .filter(|mapping| mapping.size != 0)
                .map(move |mapping| Region {
                    address: mapping.address,
                    size: mapping.size,
                    file,
                    file_offset: mapping.file_offset,
                })
        })
        .collect();
    if regions.is_empty() {
        return Err(Error::NoMappings {
            name: files[0].name.clone(),
        });
    }
    regions.sort_by_key(|region| region.address);

    let mut merged: Vec<Region> = Vec::with_capacity(regions.len());
    for region in regions {
        match merged.last_mut() {
            Some(last) if last.end() > region.address => {
                return Err(Error::OverlappingMappings {
                    first: files[last.file].name.clone(),
                    second: files[region.file].name.clone(),
                    address: region.address,
                });
            }
            // Mappings that continue each other in address and in file are one run, so an access
            // across their seam reads the right bytes.
            Some(last)
                if last.file == region.file
                    && last.end() == region.address
                    && last.file_offset + last.size == region.file_offset =>
            {
                last.size += region.size;
            }
            _ => merged.push(region),
        }
    }
    Ok(merged)
}
