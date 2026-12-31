use std::collections::{BTreeMap, HashMap};

use crate::bytes::{sub, u16_at, u32_at, u64_at};
use crate::error::{ApfsError, Result};

// j_key record types (top 4 bits of obj_id_and_type).
const TYPE_INODE: u64 = 3;
const TYPE_XATTR: u64 = 4;
pub(crate) const TYPE_FILE_EXTENT: u64 = 8;
const TYPE_DIR_REC: u64 = 9;

// The root directory's inode number, where a path walk starts.
pub(crate) const ROOT_DIR_INO: u64 = 2;
// bsd_flags: the file's data is decmpfs-compressed.
const UF_COMPRESSED: u32 = 0x0000_0020;
// The fixed part of j_inode_val, before the extended fields.
const INODE_FIXED: usize = 92;
// INO_EXT_TYPE_DSTREAM: the extended field carrying j_dstream (its first u64 is the logical size).
const INO_EXT_TYPE_DSTREAM: u8 = 8;

// The xattr that holds a symlink's target, and the flag saying the value sits inside the record.
const SYMLINK_XATTR: &str = "com.apple.fs.symlink";
const XATTR_DATA_EMBEDDED: u16 = 0x0002;
// The flag saying the value is a data stream: its id and a j_dstream follow.
const XATTR_DATA_STREAM: u16 = 0x0001;
const DECMPFS_XATTR: &str = "com.apple.decmpfs";
const FORK_XATTR: &str = "com.apple.ResourceFork";

/// Where an extended attribute's value is: in its record, or in a data stream of its own whose
/// extents are recorded under `id`.
pub(crate) enum Xattr {
    Embedded(Vec<u8>),
    Stream { id: u64, size: u64 },
}

fn parse_xattr_value(value: &[u8]) -> Result<Option<Xattr>> {
    let flags = u16_at(value, 0)?;
    let data = sub(value, 4, u16_at(value, 2)? as usize)?;
    if flags & XATTR_DATA_EMBEDDED != 0 {
        Ok(Some(Xattr::Embedded(data.to_vec())))
    } else if flags & XATTR_DATA_STREAM != 0 {
        // xattr_obj_id, then a j_dstream whose first field is the size.
        Ok(Some(Xattr::Stream {
            id: u64_at(data, 0)?,
            size: u64_at(data, 8)?,
        }))
    } else {
        Ok(None)
    }
}

pub(crate) struct Inode {
    pub private_id: u64,
    pub bsd_flags: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub size: Option<u64>,
    /// `uncompressed_size`, meaningful only for decmpfs-compressed files.
    pub uncompressed_size: u64,
}

/// One run of a file's data: `(logical byte, physical block, byte length)`.
pub(crate) type Run = (u64, u64, u64);

pub(crate) struct Catalog {
    drecs: BTreeMap<(u64, String), u64>,
    inodes: HashMap<u64, Inode>,
    decmpfs: HashMap<u64, Xattr>,
    forks: HashMap<u64, Xattr>,
    symlinks: HashMap<u64, Vec<u8>>,
    extents: HashMap<u64, Vec<Run>>,
}

/// `(object id, record type)` from a j_key.
pub(crate) fn key_id_and_type(key: &[u8]) -> Result<(u64, u64)> {
    let value = u64_at(key, 0)?;
    Ok((value & 0x0FFF_FFFF_FFFF_FFFF, value >> 60))
}

/// `(logical_addr, physical_block, length)` of a FILE_EXTENT record. A sealed volume's file-extent
/// tree uses the same two 16-byte layouts, keyed on the plain private id.
pub(crate) fn parse_file_extent(key: &[u8], value: &[u8]) -> Result<Run> {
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
        nlink: u32_at(value, 56)?,
        uid: u32_at(value, 72)?,
        gid: u32_at(value, 76)?,
        mode: u16_at(value, 80)?,
        size: dstream_size(value)?,
        uncompressed_size: u64_at(value, 84).unwrap_or(0),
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
            drecs: BTreeMap::new(),
            inodes: HashMap::new(),
            decmpfs: HashMap::new(),
            forks: HashMap::new(),
            symlinks: HashMap::new(),
            extents: HashMap::new(),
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
                if name == DECMPFS_XATTR {
                    // A value with neither flag is one this reader cannot place; the file still
                    // counts as compressed, and reading it fails.
                    match parse_xattr_value(value)? {
                        Some(xattr) => self.decmpfs.insert(owner, xattr),
                        None => self.decmpfs.insert(owner, Xattr::Embedded(Vec::new())),
                    };
                }
                if name == FORK_XATTR
                    && let Some(xattr) = parse_xattr_value(value)?
                {
                    self.forks.insert(owner, xattr);
                }
                if name == SYMLINK_XATTR {
                    // j_xattr_val: flags(2), data_len(2), then the data when it is embedded. A
                    // symlink target in a separate stream would be unusual; it stays unread.
                    if u16_at(value, 0)? & XATTR_DATA_EMBEDDED != 0 {
                        let length = u16_at(value, 2)? as usize;
                        let target = sub(value, 4, length)?;
                        let target = target.strip_suffix(&[0]).unwrap_or(target);
                        self.symlinks.insert(owner, target.to_vec());
                    }
                }
            }
            TYPE_FILE_EXTENT => self.insert_extent(oid, key, value)?,
            _ => {}
        }
        Ok(())
    }

    /// Record one file-extent record of the file with private id `private_id`. The file-system tree
    /// carries them on an ordinary volume, the file-extent tree on a sealed one.
    pub fn insert_extent(&mut self, private_id: u64, key: &[u8], value: &[u8]) -> Result<()> {
        let run = parse_file_extent(key, value)?;
        self.extents.entry(private_id).or_default().push(run);
        Ok(())
    }

    pub fn inode(&self, oid: u64) -> Option<&Inode> {
        self.inodes.get(&oid)
    }

    /// The inode a directory entry `name` of directory `parent` names.
    pub fn child(&self, parent: u64, name: &str) -> Option<u64> {
        self.drecs.get(&(parent, name.to_string())).copied()
    }

    /// The entries of directory `parent`, sorted by name, as `(name, inode number)`.
    pub fn children(&self, parent: u64) -> Vec<(&str, u64)> {
        let from = (parent, String::new());
        self.drecs
            .range(from..)
            .take_while(|((owner, _), _)| *owner == parent)
            .map(|((_, name), oid)| (name.as_str(), *oid))
            .collect()
    }

    /// The `com.apple.decmpfs` attribute of `oid`.
    pub fn decmpfs(&self, oid: u64) -> Option<&Xattr> {
        self.decmpfs.get(&oid)
    }

    /// The decmpfs type of `oid`, when its attribute is in the record and long enough to say.
    pub fn decmpfs_kind(&self, oid: u64) -> Option<u32> {
        match self.decmpfs.get(&oid) {
            Some(Xattr::Embedded(bytes)) => u32_at(bytes, 4).ok(),
            _ => None,
        }
    }

    /// The `com.apple.ResourceFork` attribute of `oid`.
    pub fn fork(&self, oid: u64) -> Option<&Xattr> {
        self.forks.get(&oid)
    }

    pub fn symlink_target(&self, oid: u64) -> Option<&[u8]> {
        self.symlinks.get(&oid).map(Vec::as_slice)
    }

    /// The runs recorded for a file's data stream, in the order the tree held them.
    pub fn runs(&self, private_id: u64) -> Vec<Run> {
        self.extents.get(&private_id).cloned().unwrap_or_default()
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
        inode.bsd_flags & UF_COMPRESSED != 0 || self.decmpfs.contains_key(&oid)
    }
}

#[cfg(test)]
impl Catalog {
    /// Add a bare inode, and a directory entry for it under `parent` when `entry` names one.
    pub(crate) fn add_for_test(
        &mut self,
        oid: u64,
        mode: u16,
        entry: Option<(u64, &str)>,
        link: Option<&str>,
    ) {
        self.inodes.insert(
            oid,
            Inode {
                private_id: oid,
                bsd_flags: 0,
                nlink: 1,
                uid: 0,
                gid: 0,
                mode,
                size: None,
                uncompressed_size: 0,
            },
        );
        if let Some((parent, name)) = entry {
            self.drecs.insert((parent, name.to_string()), oid);
        }
        if let Some(target) = link {
            self.symlinks.insert(oid, target.as_bytes().to_vec());
        }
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
