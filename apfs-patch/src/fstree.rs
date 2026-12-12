use std::collections::{HashMap, HashSet};

use crate::bytes::{sub, u16_at, u32_at, u64_at};
use crate::error::{ApfsError, Result};

// j_key record types (top 4 bits of obj_id_and_type).
const TYPE_INODE: u64 = 3;
const TYPE_XATTR: u64 = 4;
pub(crate) const TYPE_FILE_EXTENT: u64 = 8;
const TYPE_DIR_REC: u64 = 9;

// The root directory's inode number, where a path walk starts.
const ROOT_DIR_INO: u64 = 2;
// bsd_flags: the file's data is decmpfs-compressed.
const UF_COMPRESSED: u32 = 0x0000_0020;
// The fixed part of j_inode_val, before the extended fields.
const INODE_FIXED: usize = 92;
// INO_EXT_TYPE_DSTREAM: the extended field carrying j_dstream (its first u64 is the logical size).
const INO_EXT_TYPE_DSTREAM: u8 = 8;

pub(crate) struct Inode {
    pub private_id: u64,
    pub bsd_flags: u32,
    pub size: Option<u64>,
}

pub(crate) struct Catalog {
    drecs: HashMap<(u64, String), u64>,
    inodes: HashMap<u64, Inode>,
    decmpfs: HashSet<u64>,
}

/// `(object id, record type)` from a j_key.
pub(crate) fn key_id_and_type(key: &[u8]) -> Result<(u64, u64)> {
    let value = u64_at(key, 0)?;
    Ok((value & 0x0FFF_FFFF_FFFF_FFFF, value >> 60))
}

/// `(logical_addr, physical_block, length)` of a FILE_EXTENT record.
pub(crate) fn parse_file_extent(key: &[u8], value: &[u8]) -> Result<(u64, u64, u64)> {
    let logical = u64_at(key, 8)?;
    let length = u64_at(value, 0)? & 0x00FF_FFFF_FFFF_FFFF;
    let physical = u64_at(value, 8)?;
    Ok((logical, physical, length))
}

fn name_from(bytes: &[u8]) -> String {
    let trimmed = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    String::from_utf8_lossy(trimmed).into_owned()
}

// A directory record's key is either hashed (u32 name_len_and_hash) or plain (u16 name_len). The
// volume flag that distinguishes them is not needed: the stored key length matches exactly one
// layout, so try both and take the one that fits.
fn parse_drec_key(key: &[u8]) -> Result<(u64, String)> {
    let (parent, _) = key_id_and_type(key)?;
    let length = key.len();
    if length >= 12 {
        let name_len = (u32_at(key, 8)? & 0x3FF) as usize;
        if name_len >= 1 && 12 + name_len == length {
            return Ok((parent, name_from(sub(key, 12, name_len)?)));
        }
    }
    if length >= 10 {
        let name_len = u16_at(key, 8)? as usize;
        if name_len >= 1 && 10 + name_len == length {
            return Ok((parent, name_from(sub(key, 10, name_len)?)));
        }
    }
    Err(ApfsError::Btree(
        "a directory record key has no readable name",
    ))
}

fn parse_xattr_name(key: &[u8]) -> Result<(u64, String)> {
    let (oid, _) = key_id_and_type(key)?;
    let name_len = u16_at(key, 8)? as usize;
    Ok((oid, name_from(sub(key, 10, name_len)?)))
}

fn parse_inode(value: &[u8]) -> Result<Inode> {
    Ok(Inode {
        private_id: u64_at(value, 8)?,
        bsd_flags: u32_at(value, 68)?,
        size: dstream_size(value)?,
    })
}

// The logical size lives in the DSTREAM extended field, if present.
fn dstream_size(value: &[u8]) -> Result<Option<u64>> {
    if value.len() <= INODE_FIXED {
        return Ok(None);
    }
    let count = u16_at(value, INODE_FIXED)? as usize;
    let mut data_offset = INODE_FIXED
        .checked_add(4 + count * 4)
        .ok_or(ApfsError::OutOfBounds {
            what: "an inode xfield header",
            size: value.len(),
        })?;
    for index in 0..count {
        let field = INODE_FIXED + 4 + index * 4;
        let field_type = *sub(value, field, 1)?.first().unwrap_or(&0);
        let field_size = u16_at(value, field + 2)? as usize;
        if field_type == INO_EXT_TYPE_DSTREAM {
            return Ok(Some(u64_at(value, data_offset)?));
        }
        let padded = field_size
            .checked_add(7)
            .map(|v| v & !7)
            .ok_or(ApfsError::OutOfBounds {
                what: "an inode xfield",
                size: value.len(),
            })?;
        data_offset = data_offset
            .checked_add(padded)
            .ok_or(ApfsError::OutOfBounds {
                what: "an inode xfield",
                size: value.len(),
            })?;
    }
    Ok(None)
}

impl Catalog {
    pub fn new() -> Catalog {
        Catalog {
            drecs: HashMap::new(),
            inodes: HashMap::new(),
            decmpfs: HashSet::new(),
        }
    }

    /// Classify and store one leaf record. Everything but inodes, directory records and decmpfs
    /// extended attributes is ignored — extents are gathered in a second, targeted pass.
    pub fn insert(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let (oid, kind) = key_id_and_type(key)?;
        match kind {
            TYPE_INODE => {
                self.inodes.insert(oid, parse_inode(value)?);
            }
            TYPE_DIR_REC => {
                let (parent, name) = parse_drec_key(key)?;
                let file_id = u64_at(value, 0)?; // j_drec_val.file_id
                self.drecs.insert((parent, name), file_id);
            }
            TYPE_XATTR => {
                let (owner, name) = parse_xattr_name(key)?;
                if name == "com.apple.decmpfs" {
                    self.decmpfs.insert(owner);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Walk a `/`-separated path from the root directory to its inode.
    pub fn resolve(&self, path: &str) -> Result<(u64, &Inode)> {
        let mut current = ROOT_DIR_INO;
        for component in path.split('/').filter(|part| !part.is_empty()) {
            current = *self
                .drecs
                .get(&(current, component.to_string()))
                .ok_or_else(|| ApfsError::NotFound(path.to_string()))?;
        }
        let inode = self
            .inodes
            .get(&current)
            .ok_or_else(|| ApfsError::NotFound(path.to_string()))?;
        Ok((current, inode))
    }

    /// Whether the file at `oid` with `inode` is decmpfs-compressed and must not be edited raw.
    pub fn compressed(&self, oid: u64, inode: &Inode) -> bool {
        inode.bsd_flags & UF_COMPRESSED != 0 || self.decmpfs.contains(&oid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashed_and_plain_drec_keys_both_parse() {
        // Hashed: j_key(8) + name_len_and_hash(4) + "ab\0"
        let mut hashed = Vec::new();
        hashed.extend_from_slice(&((9u64 << 60) | 2).to_le_bytes());
        let name_len = 3u32; // "ab\0"
        hashed.extend_from_slice(&(name_len | (0xABCD << 10)).to_le_bytes());
        hashed.extend_from_slice(b"ab\0");
        assert_eq!(parse_drec_key(&hashed).unwrap(), (2, "ab".to_string()));

        // Plain: j_key(8) + name_len(2) + "ab\0"
        let mut plain = Vec::new();
        plain.extend_from_slice(&((9u64 << 60) | 2).to_le_bytes());
        plain.extend_from_slice(&3u16.to_le_bytes());
        plain.extend_from_slice(b"ab\0");
        assert_eq!(parse_drec_key(&plain).unwrap(), (2, "ab".to_string()));
    }

    #[test]
    fn inode_dstream_size_is_read() {
        let mut value = vec![0u8; INODE_FIXED];
        value[8..16].copy_from_slice(&42u64.to_le_bytes()); // private_id
        value[68..72].copy_from_slice(&0u32.to_le_bytes()); // bsd_flags
        // One xfield: DSTREAM, size 40, data = j_dstream with size 0x1234.
        value.extend_from_slice(&1u16.to_le_bytes()); // xf_num_exts
        value.extend_from_slice(&40u16.to_le_bytes()); // xf_used_data
        value.push(INO_EXT_TYPE_DSTREAM);
        value.push(0); // x_flags
        value.extend_from_slice(&40u16.to_le_bytes()); // x_size
        let mut dstream = vec![0u8; 40];
        dstream[0..8].copy_from_slice(&0x1234u64.to_le_bytes());
        value.extend_from_slice(&dstream);
        let inode = parse_inode(&value).unwrap();
        assert_eq!(inode.private_id, 42);
        assert_eq!(inode.size, Some(0x1234));
    }

    #[test]
    fn missing_name_is_an_error_not_a_panic() {
        let short = ((9u64 << 60) | 2).to_le_bytes();
        assert!(parse_drec_key(&short).is_err());
    }
}
