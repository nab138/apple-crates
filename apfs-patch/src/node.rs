//! A B-tree node as a list of records that can be edited and written back.
//!
//! The read path walks nodes in place. Writing is simpler as decode, edit, encode: a node is read
//! into its records, records are inserted, replaced or removed in key order, and the node is laid
//! out again from scratch, so no free-list bookkeeping is carried over. A node that no longer
//! fits is split into two.

use std::cmp::Ordering;

use crate::bytes::{sub, u16_at, u32_at, u64_at};
use crate::checksum::seal_object;
use crate::error::{ApfsError, Result};

/// Where a node's table of contents starts: after `btree_node_phys`'s fixed fields.
pub(crate) const NODE_DATA: usize = 56;
pub(crate) const BTREE_INFO_SIZE: usize = 40;

pub(crate) const BTNODE_ROOT: u16 = 0x0001;
pub(crate) const BTNODE_LEAF: u16 = 0x0002;
pub(crate) const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;
pub(crate) const BTNODE_HASHED: u16 = 0x0008;
pub(crate) const BTNODE_NOHEADER: u16 = 0x0010;

// The "no list" offset of a free list.
const NO_LOC: u16 = 0xFFFF;
// Index values of a node that is not hashed: the child's object id.
const INDEX_VALUE: usize = 8;

/// The `btree_info` at the end of a root node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BtreeInfo {
    pub flags: u32,
    pub node_size: u32,
    pub key_size: u32,
    pub val_size: u32,
    pub longest_key: u32,
    pub longest_val: u32,
    pub key_count: u64,
    pub node_count: u64,
}

impl BtreeInfo {
    fn parse(bytes: &[u8]) -> Result<BtreeInfo> {
        Ok(BtreeInfo {
            flags: u32_at(bytes, 0)?,
            node_size: u32_at(bytes, 4)?,
            key_size: u32_at(bytes, 8)?,
            val_size: u32_at(bytes, 12)?,
            longest_key: u32_at(bytes, 16)?,
            longest_val: u32_at(bytes, 20)?,
            key_count: u64_at(bytes, 24)?,
            node_count: u64_at(bytes, 32)?,
        })
    }

    fn write(&self, out: &mut [u8]) {
        out[0..4].copy_from_slice(&self.flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.node_size.to_le_bytes());
        out[8..12].copy_from_slice(&self.key_size.to_le_bytes());
        out[12..16].copy_from_slice(&self.val_size.to_le_bytes());
        out[16..20].copy_from_slice(&self.longest_key.to_le_bytes());
        out[20..24].copy_from_slice(&self.longest_val.to_le_bytes());
        out[24..32].copy_from_slice(&self.key_count.to_le_bytes());
        out[32..40].copy_from_slice(&self.node_count.to_le_bytes());
    }
}

/// The record sizes of a fixed-layout tree (the object map, the file-extent tree), which its nodes
/// do not carry themselves except in the root's `btree_info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FixedSizes {
    pub key: usize,
    pub value: usize,
}

/// One B-tree node, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Node {
    /// The 32-byte object header. Re-checksummed on encode, unless the node has none.
    header: [u8; 32],
    pub flags: u16,
    pub level: u16,
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
    pub info: Option<BtreeInfo>,
    block_size: usize,
    fixed: Option<FixedSizes>,
}

impl Node {
    /// Decode `block`. `fixed` gives the record sizes when the node is fixed-layout (leaf values
    /// of an index node are always the 8-byte child id).
    pub fn parse(block: &[u8], fixed: Option<FixedSizes>) -> Result<Node> {
        let flags = u16_at(block, 32)?;
        let level = u16_at(block, 34)?;
        let nkeys = u32_at(block, 36)? as usize;
        let toc_off = u16_at(block, 40)? as usize;
        let toc_len = u16_at(block, 42)? as usize;
        let root = flags & BTNODE_ROOT != 0;
        let leaf = flags & BTNODE_LEAF != 0;
        let is_fixed = flags & BTNODE_FIXED_KV_SIZE != 0;
        let info = if root {
            let at = block
                .len()
                .checked_sub(BTREE_INFO_SIZE)
                .ok_or(ApfsError::Btree(
                    "a root node is shorter than its btree_info",
                ))?;
            Some(BtreeInfo::parse(sub(block, at, BTREE_INFO_SIZE)?)?)
        } else {
            None
        };
        let val_end = block.len() - if root { BTREE_INFO_SIZE } else { 0 };
        let toc_base = NODE_DATA + toc_off;
        let key_base = toc_base + toc_len;
        if key_base > val_end {
            return Err(ApfsError::Btree("the key area overruns the value area"));
        }
        let sizes = match (is_fixed, fixed, &info) {
            (false, _, _) => None,
            (true, Some(sizes), _) => Some(sizes),
            (true, None, Some(info)) => Some(FixedSizes {
                key: info.key_size as usize,
                value: info.val_size as usize,
            }),
            (true, None, None) => {
                return Err(ApfsError::Btree(
                    "a fixed-layout node needs the record sizes of its tree",
                ));
            }
        };
        let mut entries = Vec::with_capacity(nkeys);
        for index in 0..nkeys {
            if let Some(sizes) = sizes {
                let base = toc_base + index * 4;
                let key_off = u16_at(block, base)? as usize;
                let val_off = u16_at(block, base + 2)? as usize;
                let value_len = if leaf { sizes.value } else { INDEX_VALUE };
                let key = sub(block, key_base + key_off, sizes.key)?;
                let value_at = val_end
                    .checked_sub(val_off)
                    .ok_or(ApfsError::Btree("a value offset points before the node"))?;
                entries.push((key.to_vec(), sub(block, value_at, value_len)?.to_vec()));
            } else {
                let base = toc_base + index * 8;
                let key_off = u16_at(block, base)? as usize;
                let key_len = u16_at(block, base + 2)? as usize;
                let val_off = u16_at(block, base + 4)? as usize;
                let val_len = u16_at(block, base + 6)? as usize;
                let value_at = val_end
                    .checked_sub(val_off)
                    .ok_or(ApfsError::Btree("a value offset points before the node"))?;
                entries.push((
                    sub(block, key_base + key_off, key_len)?.to_vec(),
                    sub(block, value_at, val_len)?.to_vec(),
                ));
            }
        }
        let mut header = [0u8; 32];
        header.copy_from_slice(sub(block, 0, 32)?);
        Ok(Node {
            header,
            flags,
            level,
            entries,
            info,
            block_size: block.len(),
            fixed: sizes,
        })
    }

    /// An empty node of the given kind, as a new tree's root or a split's new half. `header`
    /// carries the object id, transaction id and type; the checksum is filled in on encode.
    pub fn empty(
        header: [u8; 32],
        flags: u16,
        level: u16,
        block_size: usize,
        fixed: Option<FixedSizes>,
    ) -> Node {
        Node {
            header,
            flags,
            level,
            entries: Vec::new(),
            info: None,
            block_size,
            fixed,
        }
    }

    pub fn header(&self) -> [u8; 32] {
        self.header
    }

    /// An empty node of this node's kind and level, without the root flag: the half a split or a
    /// root's growth puts records in.
    pub fn sibling(&self, header: [u8; 32]) -> Node {
        Node::empty(
            header,
            self.flags & !BTNODE_ROOT,
            self.level,
            self.block_size,
            self.fixed,
        )
    }

    pub fn is_leaf(&self) -> bool {
        self.flags & BTNODE_LEAF != 0
    }

    pub fn is_root(&self) -> bool {
        self.flags & BTNODE_ROOT != 0
    }

    pub fn is_hashed(&self) -> bool {
        self.flags & BTNODE_HASHED != 0
    }

    fn has_object_header(&self) -> bool {
        self.flags & BTNODE_NOHEADER == 0
    }

    /// The position of `key` among the records under `compare`, as `Ok(index)` when a record has it
    /// and `Err(index)` where it would go. `compare(record_key, wanted)` orders a stored key
    /// against the wanted one.
    pub fn search(
        &self,
        key: &[u8],
        compare: &dyn Fn(&[u8], &[u8]) -> Ordering,
    ) -> std::result::Result<usize, usize> {
        self.entries
            .binary_search_by(|(stored, _)| compare(stored, key))
    }

    /// The index of the child that covers `key` in an index node: the last entry whose key is at
    /// most `key`, or the first when `key` sorts before them all.
    pub fn child_index(&self, key: &[u8], compare: &dyn Fn(&[u8], &[u8]) -> Ordering) -> usize {
        match self.search(key, compare) {
            Ok(index) => index,
            Err(0) => 0,
            Err(index) => index - 1,
        }
    }

    pub fn insert(&mut self, index: usize, key: Vec<u8>, value: Vec<u8>) {
        self.entries.insert(index, (key, value));
    }

    pub fn remove(&mut self, index: usize) -> (Vec<u8>, Vec<u8>) {
        self.entries.remove(index)
    }

    fn entry_size(&self) -> usize {
        if self.fixed.is_some() { 4 } else { 8 }
    }

    /// The bytes the node would take once laid out.
    pub fn size_needed(&self) -> usize {
        let records: usize = self
            .entries
            .iter()
            .map(|(key, value)| key.len() + value.len())
            .sum();
        NODE_DATA
            + self.entries.len() * self.entry_size()
            + records
            + if self.is_root() { BTREE_INFO_SIZE } else { 0 }
    }

    pub fn fits(&self) -> bool {
        self.size_needed() <= self.block_size
    }

    /// Lay the node out as a block, its checksum sealed. A node with too many records is refused
    /// with [`ApfsError::NodeFull`]: the caller splits it first.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let need = self.size_needed();
        if need > self.block_size {
            return Err(ApfsError::NodeFull {
                need,
                have: self.block_size,
            });
        }
        let mut block = vec![0u8; self.block_size];
        block[0..32].copy_from_slice(&self.header);
        block[32..34].copy_from_slice(&self.flags.to_le_bytes());
        block[34..36].copy_from_slice(&self.level.to_le_bytes());
        block[36..40].copy_from_slice(&(self.entries.len() as u32).to_le_bytes());
        let toc_len = self.entries.len() * self.entry_size();
        block[40..42].copy_from_slice(&0u16.to_le_bytes());
        block[42..44].copy_from_slice(&(toc_len as u16).to_le_bytes());

        let toc_base = NODE_DATA;
        let key_base = toc_base + toc_len;
        let val_end = self.block_size - if self.is_root() { BTREE_INFO_SIZE } else { 0 };
        let (mut key_at, mut value_back) = (0usize, 0usize);
        for (index, (key, value)) in self.entries.iter().enumerate() {
            value_back += value.len();
            block[key_base + key_at..key_base + key_at + key.len()].copy_from_slice(key);
            block[val_end - value_back..val_end - value_back + value.len()].copy_from_slice(value);
            let at = toc_base + index * self.entry_size();
            block[at..at + 2].copy_from_slice(&(key_at as u16).to_le_bytes());
            if self.fixed.is_some() {
                block[at + 2..at + 4].copy_from_slice(&(value_back as u16).to_le_bytes());
            } else {
                block[at + 2..at + 4].copy_from_slice(&(key.len() as u16).to_le_bytes());
                block[at + 4..at + 6].copy_from_slice(&(value_back as u16).to_le_bytes());
                block[at + 6..at + 8].copy_from_slice(&(value.len() as u16).to_le_bytes());
            }
            key_at += key.len();
        }
        // Free space is the gap between the keys and the values; both free lists are empty.
        let gap = val_end - value_back - (key_base + key_at);
        block[44..46].copy_from_slice(&(key_at as u16).to_le_bytes());
        block[46..48].copy_from_slice(&(gap as u16).to_le_bytes());
        block[48..50].copy_from_slice(&NO_LOC.to_le_bytes());
        block[50..52].copy_from_slice(&0u16.to_le_bytes());
        block[52..54].copy_from_slice(&NO_LOC.to_le_bytes());
        block[54..56].copy_from_slice(&0u16.to_le_bytes());
        if let Some(info) = &self.info {
            let mut info = info.clone();
            if let Some(longest) = self.entries.iter().map(|(key, _)| key.len()).max() {
                info.longest_key = info.longest_key.max(longest as u32);
            }
            if let Some(longest) = self.entries.iter().map(|(_, value)| value.len()).max() {
                info.longest_val = info.longest_val.max(longest as u32);
            }
            info.write(&mut block[self.block_size - BTREE_INFO_SIZE..]);
        }
        if self.has_object_header() {
            seal_object(&mut block);
        }
        Ok(block)
    }

    /// Move the upper half of the records, by size, into a new node of the same kind and return
    /// it. The new node has no root flag and no `btree_info`; its header is `header`.
    pub fn split(&mut self, header: [u8; 32]) -> Result<Node> {
        if self.entries.len() < 2 {
            return Err(ApfsError::NodeFull {
                need: self.size_needed(),
                have: self.block_size,
            });
        }
        let total: usize = self
            .entries
            .iter()
            .map(|(key, value)| key.len() + value.len() + self.entry_size())
            .sum();
        let mut running = 0usize;
        let mut at = self.entries.len() - 1;
        for (index, (key, value)) in self.entries.iter().enumerate() {
            running += key.len() + value.len() + self.entry_size();
            if running * 2 >= total {
                at = (index + 1).min(self.entries.len() - 1);
                break;
            }
        }
        let upper = self.entries.split_off(at);
        let mut right = Node::empty(
            header,
            self.flags & !BTNODE_ROOT,
            self.level,
            self.block_size,
            self.fixed,
        );
        right.entries = upper;
        Ok(right)
    }

    /// The first key, which an index entry above the node repeats.
    pub fn first_key(&self) -> Option<&[u8]> {
        self.entries.first().map(|(key, _)| key.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btree::{variable_node, walk};
    use crate::checksum::verify_object;

    const BLOCK: usize = 4096;

    fn header() -> [u8; 32] {
        let mut header = [0u8; 32];
        header[8..16].copy_from_slice(&0x400u64.to_le_bytes());
        header[16..24].copy_from_slice(&7u64.to_le_bytes());
        header[24..28].copy_from_slice(&0x4000_0002u32.to_le_bytes());
        header
    }

    fn compare(stored: &[u8], wanted: &[u8]) -> Ordering {
        stored.cmp(wanted)
    }

    fn record(n: u32) -> (Vec<u8>, Vec<u8>) {
        (
            n.to_be_bytes().to_vec(),
            vec![n as u8; (n % 7 + 1) as usize],
        )
    }

    fn leaf(count: u32) -> Node {
        let mut node = Node::empty(header(), BTNODE_LEAF, 0, BLOCK, None);
        for n in 0..count {
            let (key, value) = record(n);
            node.insert(n as usize, key, value);
        }
        node
    }

    #[test]
    fn encode_then_parse_gives_the_same_records() {
        let node = leaf(40);
        let block = node.encode().unwrap();
        assert!(verify_object(&block));
        let parsed = Node::parse(&block, None).unwrap();
        assert_eq!(parsed.entries, node.entries);
        assert_eq!(parsed.flags, BTNODE_LEAF);
    }

    #[test]
    fn the_read_path_reads_an_encoded_node() {
        let block = leaf(25).encode().unwrap();
        let view = variable_node(&block).unwrap();
        assert_eq!(view.entries.len(), 25);
        let mut keys = Vec::new();
        let mut read = |_p: u64| Ok(block.clone());
        walk(&mut read, 0, 0, &mut |_v, _h| Ok(0), &mut |key, value| {
            keys.push((key.to_vec(), value.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(keys, leaf(25).entries);
    }

    #[test]
    fn search_insert_and_remove_keep_key_order() {
        let mut node = leaf(0);
        for n in [5u32, 1, 9, 3, 7] {
            let (key, value) = record(n);
            let at = node.search(&key, &compare).unwrap_err();
            node.insert(at, key, value);
        }
        let keys: Vec<u32> = node
            .entries
            .iter()
            .map(|(key, _)| u32::from_be_bytes(key[..4].try_into().unwrap()))
            .collect();
        assert_eq!(keys, [1, 3, 5, 7, 9]);
        let found = node.search(&record(7).0, &compare).unwrap();
        assert_eq!(node.remove(found).0, record(7).0);
        assert!(node.search(&record(7).0, &compare).is_err());
    }

    #[test]
    fn child_index_picks_the_covering_child() {
        let mut node = Node::empty(header(), 0, 1, BLOCK, None);
        for n in [10u32, 20, 30] {
            node.insert(
                node.entries.len(),
                n.to_be_bytes().to_vec(),
                u64::from(n).to_le_bytes().to_vec(),
            );
        }
        let at = |n: u32| node.child_index(&n.to_be_bytes(), &compare);
        assert_eq!((at(5), at(10), at(15), at(30), at(99)), (0, 0, 0, 2, 2));
    }

    #[test]
    fn a_node_that_does_not_fit_is_refused_and_splits_into_two_that_do() {
        let mut node = Node::empty(header(), BTNODE_LEAF, 0, BLOCK, None);
        for n in 0..200u32 {
            let (key, value) = (n.to_be_bytes().to_vec(), vec![n as u8; 24]);
            node.insert(n as usize, key, value);
        }
        assert!(!node.fits());
        assert!(matches!(node.encode(), Err(ApfsError::NodeFull { .. })));
        let all = node.entries.clone();
        let right = node.split(header()).unwrap();
        assert!(node.fits() && right.fits());
        assert!(node.entries.len() > 50 && right.entries.len() > 50);
        let joined: Vec<_> = node.entries.iter().chain(&right.entries).cloned().collect();
        assert_eq!(joined, all);
        assert!(node.encode().is_ok() && right.encode().is_ok());
    }

    #[test]
    fn a_root_keeps_its_btree_info_and_widens_the_longest_record() {
        let mut node = leaf(3);
        node.flags |= BTNODE_ROOT;
        node.info = Some(BtreeInfo {
            flags: 0,
            node_size: BLOCK as u32,
            key_size: 0,
            val_size: 0,
            longest_key: 4,
            longest_val: 2,
            key_count: 3,
            node_count: 1,
        });
        node.insert(3, vec![9; 40], vec![1; 90]);
        let block = node.encode().unwrap();
        let parsed = Node::parse(&block, None).unwrap();
        let info = parsed.info.unwrap();
        assert_eq!((info.longest_key, info.longest_val), (40, 90));
        assert_eq!(info.key_count, 3);
        assert_eq!(parsed.entries.len(), 4);
    }

    #[test]
    fn a_fixed_layout_node_round_trips_and_reads_back() {
        let sizes = FixedSizes { key: 16, value: 16 };
        let mut node = Node::empty(
            header(),
            BTNODE_LEAF | BTNODE_FIXED_KV_SIZE,
            0,
            BLOCK,
            Some(sizes),
        );
        for n in 0..10u64 {
            node.insert(
                n as usize,
                [n.to_le_bytes(), 1u64.to_le_bytes()].concat(),
                [0u64.to_le_bytes(), (n + 100).to_le_bytes()].concat(),
            );
        }
        let block = node.encode().unwrap();
        let parsed = Node::parse(&block, Some(sizes)).unwrap();
        assert_eq!(parsed.entries, node.entries);
        let mut seen = 0;
        let mut read = |_p: u64| Ok(block.clone());
        walk(&mut read, 0, 16, &mut |_v, _h| Ok(0), &mut |_k, _v| {
            seen += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, 10);
    }

    #[test]
    fn a_headerless_node_keeps_its_zero_header() {
        let mut node = Node::empty([0u8; 32], BTNODE_LEAF | BTNODE_NOHEADER, 0, BLOCK, None);
        node.insert(0, vec![1], vec![2]);
        let block = node.encode().unwrap();
        assert!(block[..32].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn a_short_or_overrunning_block_is_an_error_not_a_panic() {
        assert!(Node::parse(&[0u8; 16], None).is_err());
        let mut block = leaf(2).encode().unwrap();
        block[42..44].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(Node::parse(&block, None).is_err());
    }
}
