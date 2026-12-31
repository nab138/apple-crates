// A small APFS container built in memory for the writer's tests: 256 blocks of 4096 bytes, one
// volume with a root directory, room to grow.
use std::sync::Mutex;

use crate::checksum::seal_object;
use crate::fsrec::{NewInode, inode_key, inode_value};
use crate::node::{BTNODE_FIXED_KV_SIZE, BTNODE_LEAF, BTNODE_ROOT, BtreeInfo, FixedSizes, Node};
use crate::source::{ReadAt, WriteAt};

pub(super) const BLOCK: usize = 4096;
pub(super) const BLOCKS: usize = 256;
const VOLUME_OID: u64 = 1026;
const FS_ROOT_OID: u64 = 1027;
const SPACEMAN_OID: u64 = 1024;
const XID: u64 = 5;
// The transaction the sealed volume's records and integrity metadata were written in.
pub(super) const SEALED_XID: u64 = 3;

pub(super) struct Memory(pub Mutex<Vec<u8>>);

impl Memory {
    pub fn bytes(&self) -> Vec<u8> {
        self.0.lock().unwrap().clone()
    }
}

impl ReadAt for Memory {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let bytes = self.0.lock().unwrap();
        let from = (offset as usize).min(bytes.len());
        let to = (from + buf.len()).min(bytes.len());
        buf[..to - from].copy_from_slice(&bytes[from..to]);
        Ok(to - from)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.0.lock().unwrap().len() as u64)
    }
}

impl WriteAt for Memory {
    fn write_all_at(&self, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
        let mut data = self.0.lock().unwrap();
        data[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    fn flush(&self) -> std::io::Result<()> {
        Ok(())
    }

    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.0.lock().unwrap().resize(len as usize, 0);
        Ok(())
    }
}

fn put(block: &mut [u8], at: usize, bytes: &[u8]) {
    block[at..at + bytes.len()].copy_from_slice(bytes);
}

fn header(oid: u64, kind: u32) -> [u8; 32] {
    let mut header = [0u8; 32];
    header[8..16].copy_from_slice(&oid.to_le_bytes());
    header[16..24].copy_from_slice(&XID.to_le_bytes());
    header[24..28].copy_from_slice(&kind.to_le_bytes());
    header
}

fn object(block: &mut [u8], oid: u64, kind: u32) {
    put(block, 0, &header(oid, kind));
}

// A root leaf of a tree. `fixed` gives the record sizes of an object map or similar.
fn tree_root(
    oid: u64,
    kind: u32,
    fixed: Option<FixedSizes>,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let mut flags = BTNODE_ROOT | BTNODE_LEAF;
    if fixed.is_some() {
        flags |= BTNODE_FIXED_KV_SIZE;
    }
    let mut node = Node::empty(header(oid, kind), flags, 0, BLOCK, fixed);
    node.info = Some(BtreeInfo {
        flags: 0,
        node_size: BLOCK as u32,
        key_size: fixed.map_or(0, |sizes| sizes.key as u32),
        val_size: fixed.map_or(0, |sizes| sizes.value as u32),
        longest_key: 0,
        longest_val: 0,
        key_count: entries.len() as u64,
        node_count: 1,
    });
    for (index, (key, value)) in entries.into_iter().enumerate() {
        node.insert(index, key, value);
    }
    node.encode().unwrap()
}

fn omap_record(oid: u64, paddr: u64) -> (Vec<u8>, Vec<u8>) {
    (
        [oid.to_le_bytes(), XID.to_le_bytes()].concat(),
        [0u64.to_le_bytes(), paddr.to_le_bytes()].concat(),
    )
}

// Blocks: 0 superblock, 1 its checkpoint copy, 2 checkpoint map, 3 empty descriptor slot,
// 4 container omap, 5 its root, 6 volume, 7 volume omap, 8 its root, 9 file-system root,
// 10 space manager, 11 chunk-info block, 12 bitmap, 13 extent-reference tree root.
pub(super) const USED: usize = 14;

pub(super) fn container() -> Vec<u8> {
    build(false)
}

/// The same container with a sealed System volume: a hashed, headerless file-system tree, a
/// file-extent tree and integrity metadata (block 15, object id 20, root hash all 0xAA).
pub(super) fn sealed_container() -> Vec<u8> {
    build(true)
}

pub(super) const SEALED_USED: usize = 16;

fn build(sealed: bool) -> Vec<u8> {
    let used = if sealed { SEALED_USED } else { USED };
    let mut blocks = vec![vec![0u8; BLOCK]; BLOCKS];

    let mut superblock = vec![0u8; BLOCK];
    object(&mut superblock, 1, 1);
    put(&mut superblock, 32, &0x4253_584Eu32.to_le_bytes());
    put(&mut superblock, 36, &(BLOCK as u32).to_le_bytes());
    put(&mut superblock, 40, &(BLOCKS as u64).to_le_bytes());
    put(&mut superblock, 88, &2000u64.to_le_bytes());
    put(&mut superblock, 96, &(XID + 1).to_le_bytes());
    put(&mut superblock, 104, &3u32.to_le_bytes());
    put(&mut superblock, 112, &1u64.to_le_bytes());
    put(&mut superblock, 152, &SPACEMAN_OID.to_le_bytes());
    put(&mut superblock, 160, &4u64.to_le_bytes());
    put(&mut superblock, 184, &VOLUME_OID.to_le_bytes());
    seal_object(&mut superblock);
    blocks[0] = superblock.clone();
    blocks[1] = superblock;

    let mut map = vec![0u8; BLOCK];
    put(&mut map, 0, &header(2, 0x000c));
    put(&mut map, 36, &1u32.to_le_bytes());
    put(&mut map, 40, &5u32.to_le_bytes());
    put(&mut map, 48, &(BLOCK as u32).to_le_bytes());
    put(&mut map, 64, &SPACEMAN_OID.to_le_bytes());
    put(&mut map, 72, &10u64.to_le_bytes());
    seal_object(&mut map);
    blocks[2] = map;

    let mut omap = vec![0u8; BLOCK];
    object(&mut omap, 4, 0x0b);
    put(&mut omap, 48, &5u64.to_le_bytes());
    seal_object(&mut omap);
    blocks[4] = omap;
    let sizes = Some(FixedSizes { key: 16, value: 16 });
    blocks[5] = tree_root(5, 0x4000_0002, sizes, vec![omap_record(VOLUME_OID, 6)]);

    let mut volume = vec![0u8; BLOCK];
    object(&mut volume, VOLUME_OID, 0x0d);
    put(&mut volume, 32, &0x4253_5041u32.to_le_bytes());
    put(
        &mut volume,
        56,
        &(if sealed { 0x28u64 } else { 0x8 }).to_le_bytes(),
    );
    if sealed {
        put(&mut volume, 1024, &20u64.to_le_bytes());
        put(&mut volume, 1032, &14u64.to_le_bytes());
        put(&mut volume, 1040, &0x4000_0002u32.to_le_bytes());
    }
    put(&mut volume, 120, &0x4000_0002u32.to_le_bytes());
    put(&mut volume, 128, &7u64.to_le_bytes());
    put(&mut volume, 136, &FS_ROOT_OID.to_le_bytes());
    put(&mut volume, 144, &13u64.to_le_bytes());
    put(&mut volume, 176, &16u64.to_le_bytes());
    put(&mut volume, 192, &1u64.to_le_bytes());
    put(&mut volume, 264, &1u64.to_le_bytes());
    put(&mut volume, 704, b"Synthetic");
    put(&mut volume, 964, &1u16.to_le_bytes());
    seal_object(&mut volume);
    blocks[6] = volume;

    let mut volume_omap = vec![0u8; BLOCK];
    object(&mut volume_omap, 7, 0x0b);
    put(&mut volume_omap, 48, &8u64.to_le_bytes());
    seal_object(&mut volume_omap);
    blocks[7] = volume_omap;
    let mut volume_records = vec![omap_record(FS_ROOT_OID, 9)];
    if sealed {
        volume_records.push(omap_record(20, 15));
        volume_records[0].1[0] = 8; // OMAP_VAL_NOHEADER
        // The volume was sealed before the container's last transaction.
        for record in &mut volume_records {
            record.0[8..16].copy_from_slice(&SEALED_XID.to_le_bytes());
        }
    }
    volume_records.sort_by_key(|record| u64::from_le_bytes(record.0[..8].try_into().unwrap()));
    blocks[8] = tree_root(8, 0x4000_0002, sizes, volume_records);

    let root = NewInode {
        parent_id: 1,
        private_id: 2,
        mode: 0o040755,
        uid: 0,
        gid: 0,
        nlink: 0,
        time: 1,
        name: "root",
        size: None,
        allocated: 0,
    };
    blocks[9] = tree_root(
        FS_ROOT_OID,
        0x0000_0002,
        None,
        vec![(inode_key(2), inode_value(&root))],
    );
    if sealed {
        // Hashed and headerless: the flags say so and the 32 header bytes are zero.
        let mut node = Node::parse(&blocks[9], None).unwrap();
        node.flags |= 0x0008 | 0x0010;
        let mut rebuilt = Node::empty([0u8; 32], node.flags, 0, BLOCK, None);
        rebuilt.entries = node.entries;
        rebuilt.info = node.info;
        blocks[9] = rebuilt.encode().unwrap();
    }

    let mut spaceman = vec![0u8; BLOCK];
    object(&mut spaceman, SPACEMAN_OID, 0x8000_0005);
    put(&mut spaceman, 32, &(BLOCK as u32).to_le_bytes());
    put(&mut spaceman, 36, &(BLOCKS as u32).to_le_bytes());
    put(&mut spaceman, 40, &126u32.to_le_bytes());
    put(&mut spaceman, 48, &(BLOCKS as u64).to_le_bytes());
    put(&mut spaceman, 56, &1u64.to_le_bytes());
    put(&mut spaceman, 64, &1u32.to_le_bytes());
    put(&mut spaceman, 72, &((BLOCKS - used) as u64).to_le_bytes());
    put(&mut spaceman, 80, &200u32.to_le_bytes());
    put(&mut spaceman, 200, &11u64.to_le_bytes());
    seal_object(&mut spaceman);
    blocks[10] = spaceman;

    let mut cib = vec![0u8; BLOCK];
    object(&mut cib, 11, 0x0007);
    put(&mut cib, 36, &1u32.to_le_bytes());
    put(&mut cib, 40 + 16, &(BLOCKS as u32).to_le_bytes());
    put(&mut cib, 40 + 20, &((BLOCKS - used) as u32).to_le_bytes());
    put(&mut cib, 40 + 24, &12u64.to_le_bytes());
    seal_object(&mut cib);
    blocks[11] = cib;

    let mut bitmap = vec![0u8; BLOCK];
    for bit in 0..used {
        bitmap[bit / 8] |= 1 << (bit % 8);
    }
    blocks[12] = bitmap;
    blocks[13] = tree_root(13, 0x4000_0002, None, Vec::new());
    if sealed {
        blocks[14] = tree_root(14, 0x4000_0002, sizes, Vec::new());
        let mut meta = vec![0u8; BLOCK];
        put(&mut meta, 0, &header(20, 0x1e));
        put(&mut meta, 16, &SEALED_XID.to_le_bytes());
        put(&mut meta, 32, &2u32.to_le_bytes()); // version
        put(&mut meta, 40, &1u32.to_le_bytes()); // SHA-256
        put(&mut meta, 44, &128u32.to_le_bytes());
        put(&mut meta, 128, &[0xAA; 32]);
        seal_object(&mut meta);
        blocks[15] = meta;
    }
    blocks.concat()
}
