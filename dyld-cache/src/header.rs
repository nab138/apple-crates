use crate::error::{Error, Result};
use byteorder::{ByteOrder, LittleEndian};

/// The size of a `dyld_cache_mapping_info`.
pub const MAPPING_LEN: usize = 32;
/// The size of a `dyld_subcache_entry`, which holds the file suffix.
pub const SUB_CACHE_ENTRY_LEN: usize = 56;
/// The size of a `dyld_cache_image_info`.
pub const IMAGE_INFO_LEN: usize = 32;

pub const CODE_SIGNATURE_OFFSET: u64 = 0x28;
pub const LOCAL_SYMBOLS_OFFSET: u64 = 0x48;
pub const SHARED_REGION_START_OFFSET: u64 = 0xe0;
pub const SHARED_REGION_SIZE_OFFSET: u64 = 0xe8;
pub const MAX_SLIDE_OFFSET: u64 = 0xf0;

const MAGIC_PREFIX: &[u8] = b"dyld_v1";
// Enough for every header there is, and a guard against reading a huge `mappingOffset`.
const MAX_HEADER_LEN: usize = 0x1000;
const MAX_MAPPINGS: u32 = 256;

/// One `dyld_cache_mapping_info`: `size` bytes at `address` come from `file_offset` of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    pub address: u64,
    pub size: u64,
    pub file_offset: u64,
    pub max_protection: u32,
    pub init_protection: u32,
}

/// One entry of the main file's sub-cache table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubCacheEntry {
    pub uuid: [u8; 16],
    pub cache_vm_offset: u64,
    /// `.01`, `.25.dylddata`: what follows the main file's name.
    pub file_suffix: String,
}

/// One `dyld_cache_image_info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageInfo {
    /// Where the image's Mach-O header is.
    pub address: u64,
    pub mod_time: u64,
    pub inode: u64,
    /// The offset in the main file of the image's NUL-terminated install name.
    pub path_file_offset: u32,
}

/// The fields of a `dyld_cache_header` the library uses. A field past the end of an older header
/// (`mapping_offset` is the header's size) reads as zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The header's size, which the mapping table follows.
    pub mapping_offset: u32,
    pub mapping_count: u32,
    pub code_signature_offset: u64,
    pub code_signature_size: u64,
    pub local_symbols_offset: u64,
    pub local_symbols_size: u64,
    pub uuid: [u8; 16],
    pub shared_region_start: u64,
    pub shared_region_size: u64,
    pub max_slide: u64,
    pub sub_cache_array_offset: u32,
    pub sub_cache_array_count: u32,
    /// All zero when the cache has no `.symbols` file.
    pub symbol_file_uuid: [u8; 16],
    pub images_offset: u32,
    pub images_count: u32,
}

impl Header {
    /// `bytes` start at the beginning of a cache file and hold at least `mapping_offset` bytes.
    pub fn parse(name: &str, bytes: &[u8]) -> Result<Header> {
        let malformed = |reason: &str| Error::Header {
            name: name.to_string(),
            reason: reason.to_string(),
        };
        if bytes.len() < 0x18 || !bytes.starts_with(MAGIC_PREFIX) {
            Err(Error::NotACache {
                name: name.to_string(),
            })
        } else if (LittleEndian::read_u32(&bytes[0x10..]) as usize) > bytes.len() {
            Err(malformed("the header is cut short"))
        } else {
            let header_len = LittleEndian::read_u32(&bytes[0x10..]) as usize;
            let bytes = &bytes[..header_len];
            let u32_at = |offset: usize| field(bytes, offset, 4) as u32;
            let u64_at = |offset: usize| field(bytes, offset, 8);
            let uuid_at = |offset: usize| -> [u8; 16] {
                let mut uuid = [0; 16];
                if offset + 16 <= bytes.len() {
                    uuid.copy_from_slice(&bytes[offset..offset + 16]);
                }
                uuid
            };
            // Caches before the sub-cache era list their images at 0x18.
            let (images_offset, images_count) = match u32_at(0x1c4) {
                0 => (u32_at(0x18), u32_at(0x1c)),
                count => (u32_at(0x1c0), count),
            };
            let header = Header {
                mapping_offset: header_len as u32,
                mapping_count: u32_at(0x14),
                code_signature_offset: u64_at(0x28),
                code_signature_size: u64_at(0x30),
                local_symbols_offset: u64_at(0x48),
                local_symbols_size: u64_at(0x50),
                uuid: uuid_at(0x58),
                shared_region_start: u64_at(0xe0),
                shared_region_size: u64_at(0xe8),
                max_slide: u64_at(0xf0),
                sub_cache_array_offset: u32_at(0x188),
                sub_cache_array_count: u32_at(0x18c),
                symbol_file_uuid: uuid_at(0x190),
                images_offset,
                images_count,
            };
            if header.mapping_count > MAX_MAPPINGS {
                Err(malformed("there are too many mappings"))
            } else {
                Ok(header)
            }
        }
    }

    /// Whether the header is long enough to hold the field at `offset`.
    pub fn has_field(&self, offset: u64, length: u64) -> bool {
        offset + length <= u64::from(self.mapping_offset)
    }

    pub fn has_symbols_file(&self) -> bool {
        self.symbol_file_uuid != [0; 16]
    }
}

// An absent field is zero, as dyld treats a field the header was too short to carry.
fn field(bytes: &[u8], offset: usize, length: usize) -> u64 {
    match (bytes.get(offset..offset + length), length) {
        (Some(field), 4) => u64::from(LittleEndian::read_u32(field)),
        (Some(field), _) => LittleEndian::read_u64(field),
        (None, _) => 0,
    }
}

/// How many bytes of the start of a file hold its whole header: `mapping_offset`, read from the
/// first bytes.
pub fn header_len(name: &str, start: &[u8]) -> Result<usize> {
    if start.len() < 0x18 || !start.starts_with(MAGIC_PREFIX) {
        Err(Error::NotACache {
            name: name.to_string(),
        })
    } else {
        let len = LittleEndian::read_u32(&start[0x10..]) as usize;
        if !(0x18..=MAX_HEADER_LEN).contains(&len) {
            Err(Error::Header {
                name: name.to_string(),
                reason: format!("the mapping table is at {len:#x}"),
            })
        } else {
            Ok(len)
        }
    }
}

pub fn parse_mappings(bytes: &[u8]) -> Vec<Mapping> {
    bytes
        .as_chunks::<MAPPING_LEN>()
        .0
        .iter()
        .map(|mapping| Mapping {
            address: LittleEndian::read_u64(&mapping[0..]),
            size: LittleEndian::read_u64(&mapping[8..]),
            file_offset: LittleEndian::read_u64(&mapping[16..]),
            max_protection: LittleEndian::read_u32(&mapping[24..]),
            init_protection: LittleEndian::read_u32(&mapping[28..]),
        })
        .collect()
}

pub fn parse_sub_cache_entries(bytes: &[u8]) -> Vec<SubCacheEntry> {
    bytes
        .as_chunks::<SUB_CACHE_ENTRY_LEN>()
        .0
        .iter()
        .map(|entry| {
            let mut uuid = [0; 16];
            uuid.copy_from_slice(&entry[..16]);
            let suffix = &entry[24..56];
            let end = suffix.iter().position(|byte| *byte == 0).unwrap_or(32);
            SubCacheEntry {
                uuid,
                cache_vm_offset: LittleEndian::read_u64(&entry[16..]),
                file_suffix: String::from_utf8_lossy(&suffix[..end]).into_owned(),
            }
        })
        .collect()
}

pub fn parse_images(bytes: &[u8]) -> Vec<ImageInfo> {
    bytes
        .as_chunks::<IMAGE_INFO_LEN>()
        .0
        .iter()
        .map(|image| ImageInfo {
            address: LittleEndian::read_u64(&image[0..]),
            mod_time: LittleEndian::read_u64(&image[8..]),
            inode: LittleEndian::read_u64(&image[16..]),
            path_file_offset: LittleEndian::read_u32(&image[24..]),
        })
        .collect()
}
