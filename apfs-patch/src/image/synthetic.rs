// A tiny APFS container built in memory, read through a `Vec<u8>` source and through a file.
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::checksum::seal_object;
use crate::image::*;

pub(super) const BLOCK: usize = 4096;
const VOLUME_OID: u64 = 1026;
const ROOT_TREE_OID: u64 = 1027;
const DIR: u16 = 0o040755;
const FILE: u16 = 0o100644;
const LINK: u16 = 0o120755;

pub(super) struct Memory {
    bytes: Vec<u8>,
    reads: AtomicUsize,
}

impl Memory {
    pub(super) fn new(bytes: Vec<u8>) -> Memory {
        Memory {
            bytes,
            reads: AtomicUsize::new(0),
        }
    }
}

impl ReadAt for Memory {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let from = (offset as usize).min(self.bytes.len());
        let to = (from + buf.len()).min(self.bytes.len());
        buf[..to - from].copy_from_slice(&self.bytes[from..to]);
        Ok(to - from)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.bytes.len() as u64)
    }
}

pub(super) fn put(block: &mut [u8], offset: usize, bytes: &[u8]) {
    block[offset..offset + bytes.len()].copy_from_slice(bytes);
}

pub(super) fn header(block: &mut [u8], kind: u32) {
    put(block, 16, &1u64.to_le_bytes());
    put(block, 24, &kind.to_le_bytes());
}

// A root leaf node. Fixed layout has 16-byte keys and values; variable layout lists each length.
fn leaf(fixed: bool, records: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut block = vec![0u8; BLOCK];
    header(&mut block, 2);
    let flags: u16 = 0x0001 | 0x0002 | if fixed { 0x0004 } else { 0 };
    put(&mut block, 32, &flags.to_le_bytes());
    put(&mut block, 36, &(records.len() as u32).to_le_bytes());
    let entry_size = if fixed { 4 } else { 8 };
    let toc_len = records.len() * entry_size;
    put(&mut block, 42, &(toc_len as u16).to_le_bytes());
    let toc = 56;
    let keys = toc + toc_len;
    let end = BLOCK - 40;
    let (mut key_at, mut value_back) = (0, 0);
    for (index, (key, value)) in records.iter().enumerate() {
        value_back += value.len();
        put(&mut block, keys + key_at, key);
        put(&mut block, end - value_back, value);
        let at = toc + index * entry_size;
        put(&mut block, at, &(key_at as u16).to_le_bytes());
        if fixed {
            put(&mut block, at + 2, &(value_back as u16).to_le_bytes());
        } else {
            put(&mut block, at + 2, &(key.len() as u16).to_le_bytes());
            put(&mut block, at + 4, &(value_back as u16).to_le_bytes());
            put(&mut block, at + 6, &(value.len() as u16).to_le_bytes());
        }
        key_at += key.len();
    }
    block
}

fn omap_record(oid: u64, paddr: u64) -> (Vec<u8>, Vec<u8>) {
    let key = [oid.to_le_bytes(), 1u64.to_le_bytes()].concat();
    let value = [0u64.to_le_bytes(), paddr.to_le_bytes()].concat();
    (key, value)
}

fn omap_block(tree_root: u64) -> Vec<u8> {
    let mut block = vec![0u8; BLOCK];
    header(&mut block, 0x0b);
    put(&mut block, 48, &tree_root.to_le_bytes());
    block
}

pub(super) fn key(id: u64, kind: u64, rest: &[u8]) -> Vec<u8> {
    [(id | kind << 60).to_le_bytes().to_vec(), rest.to_vec()].concat()
}

// A name key: u16 length, then the name with its NUL.
pub(super) fn name_key(id: u64, kind: u64, name: &str) -> Vec<u8> {
    let name = [name.as_bytes(), &[0]].concat();
    key(
        id,
        kind,
        &[(name.len() as u16).to_le_bytes().to_vec(), name].concat(),
    )
}

fn inode(mode: u16, private_id: u64, size: Option<u64>) -> Vec<u8> {
    let mut value = vec![0u8; 92];
    put(&mut value, 8, &private_id.to_le_bytes());
    put(&mut value, 56, &1u32.to_le_bytes());
    put(&mut value, 72, &501u32.to_le_bytes());
    put(&mut value, 80, &mode.to_le_bytes());
    if let Some(size) = size {
        // One xfield: INO_EXT_TYPE_DSTREAM, whose first u64 is the size.
        value.extend([1, 0, 48, 0, 8, 0, 40, 0]);
        value.extend(size.to_le_bytes());
        value.extend([0u8; 32]);
    }
    value
}

// A decmpfs-compressed regular file: UF_COMPRESSED, and the uncompressed size field.
fn compressed_inode(private_id: u64, size: u64) -> Vec<u8> {
    let mut value = inode(FILE, private_id, None);
    put(&mut value, 68, &0x20u32.to_le_bytes());
    put(&mut value, 84, &size.to_le_bytes());
    value
}

fn embedded(data: &[u8]) -> Vec<u8> {
    [
        2u16.to_le_bytes().to_vec(),
        (data.len() as u16).to_le_bytes().to_vec(),
        data.to_vec(),
    ]
    .concat()
}

fn drec(parent: u64, name: &str, target: u64) -> (Vec<u8>, Vec<u8>) {
    (name_key(parent, 9, name), target.to_le_bytes().to_vec())
}

/// The container: block 0 superblock, 1 and 2 container omap, 3 volume, 4 and 5 volume omap, 6
/// file-system tree, 7 the data of `/hello`, 8 the resource fork of `/forked`.
pub(super) fn container() -> Vec<u8> {
    let mut blocks = vec![vec![0u8; BLOCK]; 9];
    header(&mut blocks[0], 1);
    put(&mut blocks[0], 32, &0x4253_584Eu32.to_le_bytes());
    put(&mut blocks[0], 36, &(BLOCK as u32).to_le_bytes());
    put(&mut blocks[0], 160, &1u64.to_le_bytes());
    put(&mut blocks[0], 184, &VOLUME_OID.to_le_bytes());
    blocks[1] = omap_block(2);
    blocks[2] = leaf(true, &[omap_record(VOLUME_OID, 3)]);
    header(&mut blocks[3], 0x0d);
    put(&mut blocks[3], 32, &0x4253_5041u32.to_le_bytes());
    put(&mut blocks[3], 128, &4u64.to_le_bytes());
    put(&mut blocks[3], 136, &ROOT_TREE_OID.to_le_bytes());
    put(&mut blocks[3], 264, &1u64.to_le_bytes());
    put(&mut blocks[3], 704, b"Synthetic");
    put(&mut blocks[3], 964, &1u16.to_le_bytes());
    blocks[4] = omap_block(5);
    blocks[5] = leaf(true, &[omap_record(ROOT_TREE_OID, 6)]);
    let target = [b"hello".as_slice(), &[0]].concat();
    let symlink = [
        2u16.to_le_bytes().to_vec(),
        (target.len() as u16).to_le_bytes().to_vec(),
        target,
    ]
    .concat();
    let extent = [(5u64).to_le_bytes(), 7u64.to_le_bytes()].concat();
    // /packed: decmpfs type 3 with the data stored behind 0xff. /forked: type 8 (LZVN) whose chunk
    // table and one stored chunk are in a resource fork stream, xattr object 100, in block 8.
    let packed = [
        b"fpmc".as_slice(),
        &3u32.to_le_bytes(),
        &5u64.to_le_bytes(),
        &[0xff],
        b"world",
    ]
    .concat();
    let forked = [b"fpmc".as_slice(), &8u32.to_le_bytes(), &5u64.to_le_bytes()].concat();
    let fork = [
        8u32.to_le_bytes().to_vec(),
        14u32.to_le_bytes().to_vec(),
        vec![0x06],
        b"forks".to_vec(),
    ]
    .concat();
    let fork_value = [
        1u16.to_le_bytes().to_vec(),
        48u16.to_le_bytes().to_vec(),
        100u64.to_le_bytes().to_vec(),
        (fork.len() as u64).to_le_bytes().to_vec(),
        vec![0u8; 32],
    ]
    .concat();
    let fork_extent = [(fork.len() as u64).to_le_bytes(), 8u64.to_le_bytes()].concat();
    blocks[6] = leaf(
        false,
        &[
            (key(5, 3, &[]), compressed_inode(5, 5)),
            (key(6, 3, &[]), compressed_inode(6, 5)),
            (key(7, 3, &[]), inode(FILE, 7, None)),
            drec(2, "packed", 5),
            drec(2, "forked", 6),
            drec(2, "empty", 7),
            (name_key(5, 4, "com.apple.decmpfs"), embedded(&packed)),
            (name_key(6, 4, "com.apple.decmpfs"), embedded(&forked)),
            (name_key(6, 4, "com.apple.ResourceFork"), fork_value),
            (
                key(100, 8, &0u64.to_le_bytes()),
                [fork_extent, vec![0; 8]].concat(),
            ),
            (key(2, 3, &[]), inode(DIR, 2, None)),
            (key(3, 3, &[]), inode(FILE, 3, Some(5))),
            (key(4, 3, &[]), inode(LINK, 4, None)),
            drec(2, "hello", 3),
            drec(2, "link", 4),
            (name_key(4, 4, "com.apple.fs.symlink"), symlink),
            (
                key(3, 8, &0u64.to_le_bytes()),
                [extent, vec![0; 8]].concat(),
            ),
        ],
    );
    header(&mut blocks[6], 2);
    put(&mut blocks[7], 0, b"hello");
    put(&mut blocks[8], 0, &fork);
    for index in [0, 1, 2, 3, 4, 5, 6] {
        seal_object(&mut blocks[index]);
    }
    blocks.concat()
}

fn read_everything<S: ReadAt>(image: &mut ApfsImage<S>) {
    let names: Vec<String> = image
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(names, ["empty", "forked", "hello", "link", "packed"]);
    let stat = image.stat("hello").unwrap();
    assert_eq!((stat.kind, stat.size, stat.uid), (FileKind::File, 5, 501));
    assert_eq!(image.read_file("hello").unwrap(), b"hello");
    assert_eq!(image.read_file_range("hello", 1, 3).unwrap(), b"ell");
    // Compressed files read as their logical content, and still report it through `stat`.
    let stat = image.stat("packed").unwrap();
    assert_eq!((stat.compressed, stat.size), (true, 5));
    assert_eq!(image.read_file("packed").unwrap(), b"world");
    assert_eq!(image.read_file_range("packed", 1, 3).unwrap(), b"orl");
    assert_eq!(image.read_file("forked").unwrap(), b"forks");
    assert_eq!(image.read_file_range("forked", 4, 1).unwrap(), b"s");
    assert!(image.read_file_range("forked", 4, 2).is_err());
    assert!(matches!(
        image.file_map("forked"),
        Err(ApfsError::Unsupported { .. })
    ));
    // An inode without a data stream is an empty file.
    assert!(image.read_file("empty").unwrap().is_empty());
    assert_eq!(image.stat("empty").unwrap().size, 0);
    assert_eq!(image.read_link("link").unwrap(), "hello");
    image.follow_symlinks = true;
    assert_eq!(image.read_file("link").unwrap(), b"hello");
}

#[test]
fn a_memory_source_reads_like_a_file() {
    let volumes = ApfsImage::volumes_with(Memory::new(container())).unwrap();
    assert_eq!(volumes.len(), 1);
    assert_eq!(volumes[0].name, "Synthetic");
    assert_eq!(volumes[0].role, VolumeRole::System);
    let mut image = ApfsImage::open_volume_read_only_with(Memory::new(container()), 0).unwrap();
    read_everything(&mut image);

    let path = std::env::temp_dir().join(format!("apfs-patch-synthetic-{}", std::process::id()));
    std::fs::write(&path, container()).unwrap();
    let mut from_file = ApfsImage::open_volume_read_only(&path, 0).unwrap();
    read_everything(&mut from_file);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn a_container_can_begin_inside_the_source() {
    let mut bytes = vec![0xEE; 8192];
    bytes.extend(container());
    assert_eq!(
        ApfsImage::volumes_with_at(Memory::new(bytes.clone()), 8192)
            .unwrap()
            .len(),
        1
    );
    let mut image = ApfsImage::open_volume_read_only_with_at(Memory::new(bytes), 8192, 0).unwrap();
    read_everything(&mut image);
}

#[test]
fn borrowed_and_shared_sources_work() {
    let memory = Memory::new(container());
    let mut image = ApfsImage::open_volume_read_only_with(&memory, 0).unwrap();
    read_everything(&mut image);
    let shared = std::sync::Arc::new(Memory::new(container()));
    let mut image = ApfsImage::open_volume_read_only_with(shared, 0).unwrap();
    read_everything(&mut image);
    let boxed: Box<dyn ReadAt> = Box::new(Memory::new(container()));
    let mut image = ApfsImage::open_volume_read_only_with(boxed, 0).unwrap();
    read_everything(&mut image);
}

#[test]
fn metadata_comes_from_few_reads() {
    let memory = Memory::new(container());
    let mut image = ApfsImage::open_volume_read_only_with(&memory, 0).unwrap();
    image.read_dir("/").unwrap();
    // The 4 KiB probe and block 0, then one window for every other block: not one read each.
    assert!(
        memory.reads.load(Ordering::Relaxed) <= 4,
        "{} reads",
        memory.reads.load(Ordering::Relaxed)
    );
}

#[test]
fn a_source_cut_short_is_refused_before_reading_data() {
    let mut bytes = container();
    bytes.truncate(7 * BLOCK);
    let mut image = ApfsImage::open_volume_read_only_with(Memory::new(bytes), 0).unwrap();
    assert!(matches!(
        image.read_file("hello"),
        Err(ApfsError::PastImage(_))
    ));
    assert!(ApfsImage::volumes_with(Memory::new(vec![0; 100])).is_err());
}
