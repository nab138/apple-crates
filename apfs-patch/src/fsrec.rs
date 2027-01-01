//! The records of a volume's file-system tree: how their keys are ordered and how new ones are
//! built.
//!
//! Every key starts with a `j_key`: the object id in the low 60 bits of a word and the record type
//! in the top four. Records order by id, then type, then by what follows: a directory record by its
//! name hash and name, an extended attribute by its name, a file extent by its logical address.

use std::cmp::Ordering;

use unicode_normalization::UnicodeNormalization;

use crate::bytes::{sub, u16_at, u32_at, u64_at};
use crate::error::Result;

pub(crate) const TYPE_INODE: u64 = 3;
pub(crate) const TYPE_XATTR: u64 = 4;
pub(crate) const TYPE_FILE_EXTENT: u64 = 8;
pub(crate) const TYPE_DIR_REC: u64 = 9;

const ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;

// Directory record flags: the entry's `DT_*` type.
pub(crate) const DT_DIR: u16 = 4;
pub(crate) const DT_REG: u16 = 8;
pub(crate) const DT_LNK: u16 = 10;
pub(crate) const TYPE_PHYS_EXTENT: u64 = 2;
pub(crate) const TYPE_SIBLING_LINK: u64 = 5;
pub(crate) const TYPE_SIBLING_MAP: u64 = 12;

// Where j_inode_val's xfields start, and the xfield types used.
const INODE_FIXED: usize = 92;
const INO_EXT_TYPE_NAME: u8 = 4;
const INO_EXT_TYPE_DSTREAM: u8 = 8;
const DSTREAM_SIZE: usize = 40;
const XF_DO_NOT_COPY: u8 = 0x02;
const XF_SYSTEM_FIELD: u8 = 0x20;
pub(crate) const TYPE_DSTREAM_ID: u64 = 6;

const XATTR_DATA_EMBEDDED: u16 = 0x0002;

/// A record key's first word.
pub(crate) fn key_head(id: u64, kind: u64) -> [u8; 8] {
    ((id & ID_MASK) | kind << 60).to_le_bytes()
}

// The name part of a directory record key: `Some((hash, name bytes))`, the hash read from a hashed
// key and None for a plain one. A key is hashed when its length matches the hashed layout.
fn drec_name(key: &[u8]) -> Option<(Option<u32>, &[u8])> {
    if let Ok(packed) = u32_at(key, 8) {
        let length = (packed & 0x3FF) as usize;
        if length >= 1 && 12 + length == key.len() {
            return Some((Some(packed >> 10), &key[12..]));
        }
    }
    if let Ok(length) = u16_at(key, 8) {
        let length = length as usize;
        if length >= 1 && 10 + length == key.len() {
            return Some((None, &key[10..]));
        }
    }
    None
}

/// The order of the file-system tree: `compare(stored, wanted)`.
pub(crate) fn fs_key_cmp(stored: &[u8], wanted: &[u8]) -> Ordering {
    let (Ok(a), Ok(b)) = (u64_at(stored, 0), u64_at(wanted, 0)) else {
        return stored.cmp(wanted);
    };
    // The id first, then the type.
    (a & ID_MASK)
        .cmp(&(b & ID_MASK))
        .then((a >> 60).cmp(&(b >> 60)))
        .then_with(|| match a >> 60 {
            TYPE_DIR_REC => match (drec_name(stored), drec_name(wanted)) {
                (Some((hash_a, name_a)), Some((hash_b, name_b))) => {
                    hash_a.cmp(&hash_b).then(name_a.cmp(name_b))
                }
                _ => stored.cmp(wanted),
            },
            TYPE_XATTR => match (u16_at(stored, 8), u16_at(wanted, 8)) {
                (Ok(_), Ok(_)) => stored[10..].cmp(&wanted[10..]),
                _ => stored.cmp(wanted),
            },
            TYPE_FILE_EXTENT => u64_at(stored, 8)
                .unwrap_or(0)
                .cmp(&u64_at(wanted, 8).unwrap_or(0)),
            _ => Ordering::Equal,
        })
}

fn crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for (index, slot) in table.iter_mut().enumerate() {
        let mut value = index as u32;
        for _ in 0..8 {
            value = if value & 1 != 0 {
                (value >> 1) ^ 0x82F6_3B78
            } else {
                value >> 1
            };
        }
        *slot = value;
    }
    table
}

/// The 22-bit hash a hashed directory record key holds: the name decomposed (and case-folded on
/// a case-insensitive volume), as UTF-32, run through CRC-32C from an all-ones seed with no final
/// inversion. Checked against real volumes only through the ignored image tests.
pub(crate) fn drec_hash(name: &str, case_insensitive: bool) -> u32 {
    let table = crc32c_table();
    let mut crc = 0xFFFF_FFFFu32;
    let folded: String = if case_insensitive {
        name.nfd().flat_map(char::to_lowercase).collect()
    } else {
        name.nfd().collect()
    };
    for character in folded.chars() {
        for byte in u32::from(character).to_le_bytes() {
            crc = table[((crc ^ u32::from(byte)) & 0xFF) as usize] ^ (crc >> 8);
        }
    }
    crc & 0x003F_FFFF
}

/// The key of the directory record `name` in directory `parent`. `hashed` picks the layout the
/// volume uses.
pub(crate) fn drec_key(parent: u64, name: &str, hashed: bool, case_insensitive: bool) -> Vec<u8> {
    let mut bytes = name.as_bytes().to_vec();
    bytes.push(0);
    let mut key = key_head(parent, TYPE_DIR_REC).to_vec();
    if hashed {
        let packed = drec_hash(name, case_insensitive) << 10 | (bytes.len() as u32 & 0x3FF);
        key.extend(packed.to_le_bytes());
    } else {
        key.extend((bytes.len() as u16).to_le_bytes());
    }
    key.extend(bytes);
    key
}

/// A directory record's value: the entry's inode, when it was added, and its `DT_*` type.
pub(crate) fn drec_value(file_id: u64, date_added: u64, kind: u16) -> Vec<u8> {
    let mut value = file_id.to_le_bytes().to_vec();
    value.extend(date_added.to_le_bytes());
    value.extend(kind.to_le_bytes());
    value
}

pub(crate) fn inode_key(id: u64) -> Vec<u8> {
    key_head(id, TYPE_INODE).to_vec()
}

/// What a new inode needs.
pub(crate) struct NewInode<'a> {
    pub parent_id: u64,
    pub private_id: u64,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    /// A directory's child count, a file's link count.
    pub nlink: u32,
    /// Creation, modification, change and access time, in nanoseconds since 1970.
    pub time: u64,
    /// The name, which an inode with a parent carries as an extended field.
    pub name: &'a str,
    /// The data stream's size, for a file with contents.
    pub size: Option<u64>,
    /// The blocks the data stream occupies, in bytes.
    pub allocated: u64,
}

pub(crate) fn inode_value(spec: &NewInode<'_>) -> Vec<u8> {
    let mut value = vec![0u8; INODE_FIXED];
    value[0..8].copy_from_slice(&spec.parent_id.to_le_bytes());
    value[8..16].copy_from_slice(&spec.private_id.to_le_bytes());
    for slot in 0..4 {
        value[16 + slot * 8..24 + slot * 8].copy_from_slice(&spec.time.to_le_bytes());
    }
    // A regular file has no resource fork (INODE_NO_RSRC_FORK), as the kernel marks the files it
    // creates.
    let internal_flags: u64 = if spec.size.is_some() { 0x8000 } else { 0 };
    value[48..56].copy_from_slice(&internal_flags.to_le_bytes());
    value[56..60].copy_from_slice(&spec.nlink.to_le_bytes());
    if spec.size.is_some() {
        // The write generation counter the kernel leaves on a file it has written.
        value[64..68].copy_from_slice(&2u32.to_le_bytes());
    }
    value[72..76].copy_from_slice(&spec.uid.to_le_bytes());
    value[76..80].copy_from_slice(&spec.gid.to_le_bytes());
    value[80..82].copy_from_slice(&spec.mode.to_le_bytes());
    let mut name = spec.name.as_bytes().to_vec();
    name.push(0);
    // The kernel's flags: the name is not copied with the file, the data stream is a system field.
    let mut fields = vec![XField {
        kind: INO_EXT_TYPE_NAME,
        flags: XF_DO_NOT_COPY,
        data: name,
    }];
    if let Some(size) = spec.size {
        fields.push(dstream_field(size, spec.allocated));
    }
    build_inode(&value, fields)
}

/// One extended field of an inode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XField {
    pub kind: u8,
    pub flags: u8,
    pub data: Vec<u8>,
}

pub(crate) fn dstream_field(size: u64, allocated: u64) -> XField {
    let mut stream = vec![0u8; DSTREAM_SIZE];
    stream[0..8].copy_from_slice(&size.to_le_bytes());
    stream[8..16].copy_from_slice(&allocated.to_le_bytes());
    stream[24..32].copy_from_slice(&size.to_le_bytes()); // total bytes written
    XField {
        kind: INO_EXT_TYPE_DSTREAM,
        flags: XF_SYSTEM_FIELD,
        data: stream,
    }
}

pub(crate) fn name_field(name: &str) -> XField {
    let mut data = name.as_bytes().to_vec();
    data.push(0);
    XField {
        kind: INO_EXT_TYPE_NAME,
        flags: XF_DO_NOT_COPY,
        data,
    }
}

/// Split an inode value into its fixed part and its extended fields.
pub(crate) fn parse_inode(value: &[u8]) -> Result<(Vec<u8>, Vec<XField>)> {
    let fixed = sub(value, 0, INODE_FIXED)?.to_vec();
    let mut fields = Vec::new();
    if value.len() > INODE_FIXED {
        let count = u16_at(value, INODE_FIXED)? as usize;
        let mut data_at = INODE_FIXED + 4 + count * 4;
        for index in 0..count {
            let head = INODE_FIXED + 4 + index * 4;
            let size = u16_at(value, head + 2)? as usize;
            fields.push(XField {
                kind: sub(value, head, 1)?[0],
                flags: sub(value, head + 1, 1)?[0],
                data: sub(value, data_at, size)?.to_vec(),
            });
            data_at += size.div_ceil(8) * 8;
        }
    }
    Ok((fixed, fields))
}

/// Assemble an inode value: the fixed part, then the fields in ascending type order, each field's
/// data starting on an 8-byte boundary of the data area.
pub(crate) fn build_inode(fixed: &[u8], mut fields: Vec<XField>) -> Vec<u8> {
    fields.sort_by_key(|field| field.kind);
    let mut data = Vec::new();
    for field in &fields {
        data.extend(&field.data);
        data.resize(data.len().div_ceil(8) * 8, 0);
    }
    let mut value = fixed.to_vec();
    value.extend((fields.len() as u16).to_le_bytes());
    // xf_used_data counts the padded field data only, not the field headers: the kernel refuses an
    // inode whose figure includes them.
    value.extend((data.len() as u16).to_le_bytes());
    for field in &fields {
        value.extend([field.kind, field.flags]);
        value.extend((field.data.len() as u16).to_le_bytes());
    }
    value.extend(data);
    value
}

/// `value` with the field of `field.kind` replaced or added.
pub(crate) fn with_field(value: &[u8], field: XField) -> Result<Vec<u8>> {
    let (fixed, mut fields) = parse_inode(value)?;
    fields.retain(|existing| existing.kind != field.kind);
    fields.push(field);
    Ok(build_inode(&fixed, fields))
}

/// A sibling link: the sealed volume's record of a file's directory entry, under the file's id and
/// a sibling id.
pub(crate) fn sibling_link_key(id: u64, sibling: u64) -> Vec<u8> {
    let mut key = key_head(id, TYPE_SIBLING_LINK).to_vec();
    key.extend(sibling.to_le_bytes());
    key
}

pub(crate) fn sibling_link_value(parent: u64, name: &str) -> Vec<u8> {
    let mut bytes = name.as_bytes().to_vec();
    bytes.push(0);
    let mut value = parent.to_le_bytes().to_vec();
    value.extend((bytes.len() as u16).to_le_bytes());
    value.extend(bytes);
    value
}

/// A sibling map: the file a sibling id belongs to.
pub(crate) fn sibling_map_key(sibling: u64) -> Vec<u8> {
    key_head(sibling, TYPE_SIBLING_MAP).to_vec()
}

pub(crate) fn xattr_key(id: u64, name: &str) -> Vec<u8> {
    let mut bytes = name.as_bytes().to_vec();
    bytes.push(0);
    let mut key = key_head(id, TYPE_XATTR).to_vec();
    key.extend((bytes.len() as u16).to_le_bytes());
    key.extend(bytes);
    key
}

/// An extended attribute whose data sits in its record.
pub(crate) fn xattr_value(data: &[u8]) -> Vec<u8> {
    let mut value = XATTR_DATA_EMBEDDED.to_le_bytes().to_vec();
    value.extend((data.len() as u16).to_le_bytes());
    value.extend(data);
    value
}

pub(crate) fn file_extent_key(private_id: u64, logical: u64) -> Vec<u8> {
    let mut key = key_head(private_id, TYPE_FILE_EXTENT).to_vec();
    key.extend(logical.to_le_bytes());
    key
}

pub(crate) fn file_extent_value(length: u64, physical_block: u64) -> Vec<u8> {
    let mut value = (length & 0x00FF_FFFF_FFFF_FFFF).to_le_bytes().to_vec();
    value.extend(physical_block.to_le_bytes());
    value.extend(0u64.to_le_bytes());
    value
}

#[cfg(test)]
mod tests {
    // The padded data of the fields, which is what xf_used_data must say.
    fn used_data(value: &[u8]) -> (u16, usize) {
        let count = u16_at(value, INODE_FIXED).unwrap();
        let padded: usize = (0..count as usize)
            .map(|index| {
                let size = u16_at(value, INODE_FIXED + 4 + index * 4 + 2).unwrap() as usize;
                size.div_ceil(8) * 8
            })
            .sum();
        assert_eq!(
            value.len(),
            INODE_FIXED + 4 + count as usize * 4 + padded,
            "the value is the fixed part, the headers and the padded data"
        );
        (u16_at(value, INODE_FIXED + 2).unwrap(), padded)
    }

    #[test]
    fn xf_used_data_is_the_padded_field_data_without_the_headers() {
        let file = inode_value(&NewInode {
            parent_id: 2,
            private_id: 20,
            mode: 0o100755,
            uid: 0,
            gid: 0,
            nlink: 1,
            time: 1,
            name: "launchd",
            size: Some(620_432),
            allocated: 622_592,
        });
        // A name of 8 bytes and a data stream of 40: 48, where the headers would make it 56.
        assert_eq!(used_data(&file), (48, 48));
        let directory = inode_value(&NewInode {
            parent_id: 2,
            private_id: 21,
            mode: 0o040755,
            uid: 0,
            gid: 0,
            nlink: 0,
            time: 1,
            name: "a-longer-name",
            size: None,
            allocated: 0,
        });
        assert_eq!(used_data(&directory), (16, 16));
        // Rewriting through `with_field` keeps the figure right, and parsing does not read it.
        let rewritten = with_field(&file, name_field("a-new-name-here")).unwrap();
        let (used, padded) = used_data(&rewritten);
        assert_eq!((used as usize, padded), (56, 56));
        let mut wrong = rewritten.clone();
        wrong[INODE_FIXED + 2..INODE_FIXED + 4].copy_from_slice(&999u16.to_le_bytes());
        assert_eq!(
            parse_inode(&wrong).unwrap(),
            parse_inode(&rewritten).unwrap()
        );
    }

    use super::*;
    use crate::fstree::Catalog;

    #[test]
    fn keys_order_by_id_then_type_then_name() {
        let inode = |id| inode_key(id);
        assert_eq!(fs_key_cmp(&inode(2), &inode(3)), Ordering::Less);
        // Same id: the inode (type 3) sorts before its xattrs (4) and its directory records (9).
        assert_eq!(fs_key_cmp(&inode(5), &xattr_key(5, "a")), Ordering::Less);
        assert_eq!(
            fs_key_cmp(&xattr_key(5, "b"), &xattr_key(5, "a")),
            Ordering::Greater
        );
        assert_eq!(
            fs_key_cmp(&file_extent_key(5, 4096), &file_extent_key(5, 0)),
            Ordering::Greater
        );
        // A directory sorts by hash first, then name.
        let a = drec_key(2, "a", true, false);
        let b = drec_key(2, "b", true, false);
        let expected = drec_hash("a", false).cmp(&drec_hash("b", false));
        assert_eq!(fs_key_cmp(&a, &b), expected);
        assert_eq!(fs_key_cmp(&a, &a), Ordering::Equal);
    }

    #[test]
    fn the_hash_is_22_bits_and_ignores_composition() {
        assert!(drec_hash("hello", false) < 1 << 22);
        // "é" composed and decomposed hash alike, and case folds only when asked.
        assert_eq!(drec_hash("\u{e9}", false), drec_hash("e\u{301}", false));
        assert_eq!(drec_hash("ABC", true), drec_hash("abc", true));
        assert_ne!(drec_hash("ABC", false), drec_hash("abc", false));
    }

    #[test]
    fn crc32c_matches_the_standard_check_value() {
        // CRC-32C of "123456789" is 0xE3069283 with the usual final inversion.
        let table = crc32c_table();
        let mut crc = 0xFFFF_FFFFu32;
        for byte in b"123456789" {
            crc = table[((crc ^ u32::from(*byte)) & 0xFF) as usize] ^ (crc >> 8);
        }
        assert_eq!(!crc, 0xE306_9283);
    }

    #[test]
    fn built_records_read_back_through_the_catalog() {
        for hashed in [true, false] {
            let mut catalog = Catalog::new();
            let directory = NewInode {
                parent_id: 2,
                private_id: 20,
                mode: 0o040755,
                uid: 0,
                gid: 0,
                nlink: 0,
                time: 1,
                name: "dir",
                size: None,
                allocated: 0,
            };
            let file = NewInode {
                parent_id: 20,
                private_id: 21,
                mode: 0o100644,
                uid: 0,
                gid: 0,
                nlink: 1,
                time: 1,
                name: "file.txt",
                size: Some(5000),
                allocated: 8192,
            };
            let root = NewInode {
                parent_id: 1,
                private_id: 2,
                mode: 0o040755,
                uid: 0,
                gid: 0,
                nlink: 1,
                time: 1,
                name: "root",
                size: None,
                allocated: 0,
            };
            for inode in [&root, &directory, &file] {
                catalog
                    .insert(&inode_key(inode.private_id), &inode_value(inode))
                    .unwrap();
            }
            catalog
                .insert(
                    &drec_key(2, "dir", hashed, false),
                    &drec_value(20, 1, DT_DIR),
                )
                .unwrap();
            catalog
                .insert(
                    &drec_key(20, "file.txt", hashed, false),
                    &drec_value(21, 1, DT_REG),
                )
                .unwrap();
            catalog
                .insert(&file_extent_key(21, 0), &file_extent_value(8192, 1000))
                .unwrap();
            let (oid, inode) = catalog.resolve("dir/file.txt").unwrap();
            assert_eq!(oid, 21);
            assert_eq!(inode.size, Some(5000));
            assert_eq!(inode.mode, 0o100644);
            assert_eq!(catalog.runs(21), [(0, 1000, 8192)]);
        }
    }

    #[test]
    fn a_symlink_target_reads_back() {
        let mut catalog = Catalog::new();
        catalog
            .insert(
                &xattr_key(30, "com.apple.fs.symlink"),
                &xattr_value(b"../target\0"),
            )
            .unwrap();
        assert_eq!(catalog.symlink_target(30), Some(&b"../target"[..]));
    }
}
