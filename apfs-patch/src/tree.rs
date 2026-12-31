//! Inserting, replacing and removing records in a B-tree, in place.
//!
//! The tree is edited where it is: a node that changes is rewritten at its own address, a node
//! that no longer fits is split in two with the new half in a block the store hands out, and the
//! root stays at its address when the tree grows a level. There is no copy-on-write and no new
//! transaction, which is right for an image nobody has mounted and wrong for a live volume.
//!
//! Hashed (sealed) nodes are refused: their index values carry hashes this does not maintain.

use std::cmp::Ordering;

use crate::error::{ApfsError, Result};
use crate::node::{
    BTNODE_FIXED_KV_SIZE, BTNODE_HASHED, BTNODE_LEAF, BTNODE_NOHEADER, BTNODE_ROOT, FixedSizes,
    Node,
};

const MAX_DEPTH: usize = 32;
// The low half of an object's type word: a tree's root is a B-tree, its other nodes B-tree nodes.
const OBJECT_TYPE_BTREE_NODE: u32 = 0x0003;

/// Receives one record during a scan; false stops the scan.
pub(crate) type Visit<'a> = dyn FnMut(&[u8], &[u8]) -> Result<bool> + 'a;

pub(crate) type Compare<'a> = dyn Fn(&[u8], &[u8]) -> Ordering + 'a;

/// A block handed out for a new node: where it lives, and the id an index entry names it by (the
/// block address itself in a physical tree, a virtual object id in one that goes through an
/// object map).
pub(crate) struct NewNode {
    pub paddr: u64,
    pub oid: u64,
}

/// Where a tree's nodes are read and written, and where new ones come from.
pub(crate) trait TreeStore {
    fn read_block(&mut self, paddr: u64) -> Result<Vec<u8>>;
    fn write_block(&mut self, paddr: u64, block: Vec<u8>) -> Result<()>;
    /// A free block for a node, already mapped if the tree needs it to be.
    fn new_node(&mut self) -> Result<NewNode>;
    /// The block an index entry's value names.
    fn child_paddr(&mut self, value: &[u8]) -> Result<u64>;

    /// The value of an index entry that names the node `oid`.
    fn index_value(&mut self, oid: u64) -> Vec<u8> {
        oid.to_le_bytes().to_vec()
    }

    /// Whether hashed (sealed) nodes may be edited. Their hashes are not maintained: the kernel
    /// leaves them stale or zero once the seal is broken, and so does this.
    fn allows_hashed(&self) -> bool {
        false
    }
}

/// What an insert did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Inserted {
    /// The key was new.
    New,
    /// The key was there, and its value is replaced.
    Replaced,
}

/// One tree: its root's address, its record layout and its key order.
pub(crate) struct Tree<'a> {
    pub root: u64,
    pub fixed: Option<FixedSizes>,
    pub compare: &'a Compare<'a>,
}

// A node on the way down, with the index of the child taken from it.
struct Step {
    paddr: u64,
    node: Node,
    taken: usize,
}

impl Tree<'_> {
    fn descend<S: TreeStore>(&self, store: &mut S, key: &[u8]) -> Result<Vec<Step>> {
        let mut path = Vec::new();
        let mut paddr = self.root;
        loop {
            if path.len() > MAX_DEPTH {
                return Err(ApfsError::Btree("tree deeper than any real APFS tree"));
            }
            let node = Node::parse(&store.read_block(paddr)?, self.fixed)?;
            if node.is_hashed() && !store.allows_hashed() {
                return Err(ApfsError::WriteRefused(
                    "a hashed (sealed) node is not edited in place",
                ));
            }
            if node.is_leaf() {
                path.push(Step {
                    paddr,
                    node,
                    taken: 0,
                });
                return Ok(path);
            }
            if node.entries.is_empty() {
                return Err(ApfsError::Btree("an index node has no entries"));
            }
            let taken = node.child_index(key, self.compare);
            let child = store.child_paddr(&node.entries[taken].1)?;
            path.push(Step { paddr, node, taken });
            paddr = child;
        }
    }

    /// The value stored under `key`.
    pub fn get<S: TreeStore>(&self, store: &mut S, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut path = self.descend(store, key)?;
        let leaf = path.pop().map(|step| step.node);
        Ok(leaf.and_then(|leaf| {
            leaf.search(key, self.compare)
                .ok()
                .map(|index| leaf.entries[index].1.clone())
        }))
    }

    /// The record with the greatest key that is at most `key`.
    pub fn floor<S: TreeStore>(
        &self,
        store: &mut S,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let mut path = self.descend(store, key)?;
        let Some(leaf) = path.pop().map(|step| step.node) else {
            return Ok(None);
        };
        let at = match leaf.search(key, self.compare) {
            Ok(index) => Some(index),
            Err(index) => index.checked_sub(1),
        };
        Ok(at.map(|index| leaf.entries[index].clone()))
    }

    /// Hand the records from `start` on, in key order, to `visit` until it says stop.
    pub fn scan<S: TreeStore>(
        &self,
        store: &mut S,
        start: &[u8],
        visit: &mut Visit<'_>,
    ) -> Result<()> {
        let mut path = self.descend(store, start)?;
        let Some(leaf) = path.pop() else {
            return Ok(());
        };
        let mut index = match leaf.node.search(start, self.compare) {
            Ok(index) | Err(index) => index,
        };
        let mut node = leaf.node;
        loop {
            while index < node.entries.len() {
                let (key, value) = &node.entries[index];
                if !visit(key, value)? {
                    return Ok(());
                }
                index += 1;
            }
            // The next leaf: up to the first ancestor with a later child, then down its left edge.
            let mut paddr;
            loop {
                let Some(mut step) = path.pop() else {
                    return Ok(());
                };
                if step.taken + 1 < step.node.entries.len() {
                    step.taken += 1;
                    paddr = store.child_paddr(&step.node.entries[step.taken].1)?;
                    path.push(step);
                    break;
                }
            }
            loop {
                let next = Node::parse(&store.read_block(paddr)?, self.fixed)?;
                if next.is_leaf() {
                    node = next;
                    index = 0;
                    break;
                }
                let child = store.child_paddr(
                    &next
                        .entries
                        .first()
                        .ok_or(ApfsError::Btree("an index node has no entries"))?
                        .1,
                )?;
                path.push(Step {
                    paddr,
                    node: next,
                    taken: 0,
                });
                paddr = child;
                if path.len() > MAX_DEPTH {
                    return Err(ApfsError::Btree("tree deeper than any real APFS tree"));
                }
            }
        }
    }

    /// Store `value` under `key`, replacing a record that has the key.
    pub fn insert<S: TreeStore>(
        &self,
        store: &mut S,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<Inserted> {
        let mut path = self.descend(store, &key)?;
        let Step {
            paddr, mut node, ..
        } = path
            .pop()
            .ok_or(ApfsError::Btree("a descent found no leaf"))?;
        let outcome = match node.search(&key, self.compare) {
            Ok(index) => {
                node.entries[index].1 = value;
                Inserted::Replaced
            }
            Err(index) => {
                node.insert(index, key, value);
                Inserted::New
            }
        };
        let added_nodes = self.settle(store, path, paddr, node)?;
        if outcome == Inserted::New || added_nodes > 0 {
            self.adjust_counts(
                store,
                i64::from(outcome == Inserted::New),
                i64::from(added_nodes),
            )?;
        }
        Ok(outcome)
    }

    /// Remove the record under `key`, if there is one. A leaf that would be left empty is dropped
    /// from its parent; nodes are never merged.
    pub fn remove<S: TreeStore>(&self, store: &mut S, key: &[u8]) -> Result<bool> {
        let mut path = self.descend(store, key)?;
        let Step {
            paddr, mut node, ..
        } = path
            .pop()
            .ok_or(ApfsError::Btree("a descent found no leaf"))?;
        let Ok(index) = node.search(key, self.compare) else {
            return Ok(false);
        };
        if node.entries.len() == 1 && !node.is_root() {
            // The leaf would be empty: take it out of its parent instead, and the parent out of
            // its own if that empties it. The dropped blocks stay allocated.
            let mut dropped = 1;
            loop {
                let Step {
                    paddr: parent_paddr,
                    node: mut parent,
                    taken,
                } = path.pop().ok_or(ApfsError::Btree("a leaf has no parent"))?;
                parent.remove(taken);
                if parent.entries.is_empty() {
                    if parent.is_root() {
                        parent.flags |= BTNODE_LEAF;
                        parent.level = 0;
                    } else {
                        dropped += 1;
                        continue;
                    }
                }
                self.settle(store, path, parent_paddr, parent)?;
                break;
            }
            self.adjust_counts(store, -1, -dropped)?;
            return Ok(true);
        }
        node.remove(index);
        self.settle(store, path, paddr, node)?;
        self.adjust_counts(store, -1, 0)?;
        Ok(true)
    }

    // Write the changed node, splitting it and the nodes above as far as they overflow, and fix
    // the separator keys of the index nodes above when the node's first key changed. Returns how
    // many nodes the tree gained.
    fn settle<S: TreeStore>(
        &self,
        store: &mut S,
        mut path: Vec<Step>,
        mut paddr: u64,
        mut node: Node,
    ) -> Result<u32> {
        let mut gained = 0;
        loop {
            if !node.fits() {
                if node.is_root() {
                    self.grow_root(store, paddr, node)?;
                    return Ok(gained + 2);
                }
                let fresh = store.new_node()?;
                let right = node.split(child_header(&node, fresh.oid))?;
                let separator = right
                    .first_key()
                    .ok_or(ApfsError::Btree("a split left an empty half"))?
                    .to_vec();
                store.write_block(fresh.paddr, right.encode()?)?;
                store.write_block(paddr, node.encode()?)?;
                gained += 1;
                let Step {
                    paddr: parent_paddr,
                    node: mut parent,
                    taken,
                } = path
                    .pop()
                    .ok_or(ApfsError::Btree("a split node has no parent"))?;
                let value = store.index_value(fresh.oid);
                parent.insert(taken + 1, separator, value);
                (paddr, node) = (parent_paddr, parent);
                continue;
            }
            store.write_block(paddr, node.encode()?)?;
            let Some(Step {
                paddr: parent_paddr,
                node: mut parent,
                taken,
            }) = path.pop()
            else {
                return Ok(gained);
            };
            match node.first_key() {
                Some(first) if parent.entries[taken].0 != first => {
                    parent.entries[taken].0 = first.to_vec();
                    (paddr, node) = (parent_paddr, parent);
                }
                _ => return Ok(gained),
            }
        }
    }

    // The root is full: its records move into two new nodes and it becomes their index, one level
    // up, at the same address.
    fn grow_root<S: TreeStore>(&self, store: &mut S, paddr: u64, mut root: Node) -> Result<()> {
        let left_new = store.new_node()?;
        let right_new = store.new_node()?;
        let mut left = root.sibling(child_header(&root, left_new.oid));
        left.entries = std::mem::take(&mut root.entries);
        let right = left.split(child_header(&root, right_new.oid))?;
        let first = |node: &Node| {
            node.first_key()
                .map(<[u8]>::to_vec)
                .ok_or(ApfsError::Btree("a split left an empty half"))
        };
        root.entries = vec![
            (first(&left)?, store.index_value(left_new.oid)),
            (first(&right)?, store.index_value(right_new.oid)),
        ];
        // The root stays a root of the same kind: hashed and headerless where the tree is.
        let kept = BTNODE_FIXED_KV_SIZE | BTNODE_HASHED | BTNODE_NOHEADER;
        root.flags = BTNODE_ROOT | (root.flags & kept);
        root.level += 1;
        store.write_block(left_new.paddr, left.encode()?)?;
        store.write_block(right_new.paddr, right.encode()?)?;
        store.write_block(paddr, root.encode()?)?;
        Ok(())
    }

    // Update the record and node counts in the root's `btree_info`.
    fn adjust_counts<S: TreeStore>(&self, store: &mut S, keys: i64, nodes: i64) -> Result<()> {
        let mut root = Node::parse(&store.read_block(self.root)?, self.fixed)?;
        if let Some(info) = root.info.as_mut() {
            info.key_count = info.key_count.saturating_add_signed(keys);
            info.node_count = info.node_count.saturating_add_signed(nodes);
        }
        store.write_block(self.root, root.encode()?)
    }
}

// The header of a node split off `node`: its type word without the root bit, the new id, and the
// transaction id of the node it came from.
fn child_header(node: &Node, oid: u64) -> [u8; 32] {
    // A headerless node has no object header: the bytes stay zero.
    if node.flags & BTNODE_NOHEADER != 0 {
        return [0u8; 32];
    }
    let mut header = node.header();
    header[8..16].copy_from_slice(&oid.to_le_bytes());
    let kind = u32::from_le_bytes([header[24], header[25], header[26], header[27]]);
    let kind = (kind & 0xFFFF_0000) | OBJECT_TYPE_BTREE_NODE;
    header[24..28].copy_from_slice(&kind.to_le_bytes());
    header
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};

    use super::*;
    use crate::btree::walk;
    use crate::checksum::verify_object;
    use crate::node::{BTNODE_LEAF, BtreeInfo};

    const BLOCK: usize = 4096;

    // A store in memory: a physical tree, whose node ids are their addresses.
    struct Memory {
        blocks: HashMap<u64, Vec<u8>>,
        next: u64,
        writes: usize,
    }

    impl TreeStore for Memory {
        fn read_block(&mut self, paddr: u64) -> Result<Vec<u8>> {
            self.blocks
                .get(&paddr)
                .cloned()
                .ok_or(ApfsError::Btree("no such block"))
        }

        fn write_block(&mut self, paddr: u64, block: Vec<u8>) -> Result<()> {
            self.writes += 1;
            self.blocks.insert(paddr, block);
            Ok(())
        }

        fn new_node(&mut self) -> Result<NewNode> {
            self.next += 1;
            Ok(NewNode {
                paddr: self.next,
                oid: self.next,
            })
        }

        fn child_paddr(&mut self, value: &[u8]) -> Result<u64> {
            Ok(u64::from_le_bytes(value.try_into().map_err(|_| {
                ApfsError::Btree("an index value is not 8 bytes")
            })?))
        }
    }

    fn compare(stored: &[u8], wanted: &[u8]) -> Ordering {
        stored.cmp(wanted)
    }

    fn tree(fixed: Option<FixedSizes>) -> (Memory, Tree<'static>) {
        let mut header = [0u8; 32];
        header[8..16].copy_from_slice(&1u64.to_le_bytes());
        header[16..24].copy_from_slice(&9u64.to_le_bytes());
        header[24..28].copy_from_slice(&0x4000_0002u32.to_le_bytes());
        let mut flags = BTNODE_ROOT | BTNODE_LEAF;
        if fixed.is_some() {
            flags |= BTNODE_FIXED_KV_SIZE;
        }
        let mut root = Node::empty(header, flags, 0, BLOCK, fixed);
        root.info = Some(BtreeInfo {
            flags: 0,
            node_size: BLOCK as u32,
            key_size: fixed.map_or(0, |sizes| sizes.key as u32),
            val_size: fixed.map_or(0, |sizes| sizes.value as u32),
            longest_key: 0,
            longest_val: 0,
            key_count: 0,
            node_count: 1,
        });
        let mut blocks = HashMap::new();
        blocks.insert(1, root.encode().unwrap());
        (
            Memory {
                blocks,
                next: 1,
                writes: 0,
            },
            Tree {
                root: 1,
                fixed,
                compare: &compare,
            },
        )
    }

    // The records of a tree, read with the read path.
    fn contents(store: &Memory, fixed_leaf: usize) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut read = |paddr: u64| {
            store
                .blocks
                .get(&paddr)
                .cloned()
                .ok_or(ApfsError::Btree("no such block"))
        };
        walk(
            &mut read,
            1,
            fixed_leaf,
            &mut |value, _| Ok(u64::from_le_bytes(value[..8].try_into().unwrap())),
            &mut |key, value| {
                out.insert(key.to_vec(), value.to_vec());
                Ok(())
            },
        )
        .unwrap();
        out
    }

    // A scrambled order that still visits every number below `count` once.
    fn shuffled(count: u32) -> Vec<u32> {
        let step = 7919 % count;
        (0..count).map(|n| (n * step.max(1)) % count).collect()
    }

    fn key(n: u32) -> Vec<u8> {
        n.to_be_bytes().to_vec()
    }

    #[test]
    fn many_inserts_split_leaves_and_grow_the_root_and_stay_readable() {
        let (mut store, tree) = tree(None);
        let count = 3000u32;
        for n in shuffled(count) {
            let outcome = tree.insert(&mut store, key(n), vec![n as u8; 30]).unwrap();
            assert_eq!(outcome, Inserted::New);
        }
        let all = contents(&store, 0);
        assert_eq!(all.len(), count as usize);
        assert!(
            all.keys()
                .eq((0..count).map(key).collect::<Vec<_>>().iter())
        );
        assert!(all[&key(77)].iter().all(|byte| *byte == 77));
        // Every node is a valid object, and the tree is deeper than the root alone.
        assert!(store.blocks.values().all(|block| verify_object(block)));
        let root = Node::parse(&store.blocks[&1], None).unwrap();
        assert!(!root.is_leaf() && root.level >= 1);
        let info = root.info.unwrap();
        assert_eq!(info.key_count, u64::from(count));
        assert_eq!(info.node_count, store.blocks.len() as u64);
        assert!(info.longest_val >= 30);
    }

    #[test]
    fn a_deeper_tree_still_finds_and_replaces_every_key() {
        let (mut store, tree) = tree(None);
        // Large values force many splits, so the tree reaches three levels.
        for n in shuffled(1500) {
            tree.insert(&mut store, key(n), vec![1; 1000]).unwrap();
        }
        let root = Node::parse(&store.blocks[&1], None).unwrap();
        assert!(root.level >= 2, "level {}", root.level);
        for n in [0u32, 1, 749, 1499] {
            assert_eq!(tree.get(&mut store, &key(n)).unwrap().unwrap().len(), 1000);
        }
        assert_eq!(tree.get(&mut store, &key(5000)).unwrap(), None);
        let outcome = tree.insert(&mut store, key(749), vec![9; 5]).unwrap();
        assert_eq!(outcome, Inserted::Replaced);
        assert_eq!(tree.get(&mut store, &key(749)).unwrap(), Some(vec![9; 5]));
        let info = Node::parse(&store.blocks[&1], None).unwrap().info.unwrap();
        assert_eq!(info.key_count, 1500);
    }

    #[test]
    fn a_key_before_all_others_updates_the_separators() {
        let (mut store, tree) = tree(None);
        for n in 100..1100u32 {
            tree.insert(&mut store, key(n), vec![0; 60]).unwrap();
        }
        tree.insert(&mut store, key(3), vec![7; 60]).unwrap();
        tree.insert(&mut store, key(1), vec![8; 60]).unwrap();
        assert_eq!(tree.get(&mut store, &key(1)).unwrap(), Some(vec![8; 60]));
        let root = Node::parse(&store.blocks[&1], None).unwrap();
        assert_eq!(root.entries[0].0, key(1));
        let all = contents(&store, 0);
        assert_eq!(all.keys().next(), Some(&key(1)));
        assert_eq!(all.len(), 1002);
    }

    #[test]
    fn remove_takes_one_record() {
        let (mut store, tree) = tree(None);
        for n in 0..600u32 {
            tree.insert(&mut store, key(n), vec![n as u8; 40]).unwrap();
        }
        assert!(tree.remove(&mut store, &key(300)).unwrap());
        assert!(!tree.remove(&mut store, &key(300)).unwrap());
        assert_eq!(tree.get(&mut store, &key(300)).unwrap(), None);
        assert_eq!(contents(&store, 0).len(), 599);
        let info = Node::parse(&store.blocks[&1], None).unwrap().info.unwrap();
        assert_eq!(info.key_count, 599);
        // Removing the first record moves the separator along.
        assert!(tree.remove(&mut store, &key(0)).unwrap());
        assert_eq!(tree.get(&mut store, &key(0)).unwrap(), None);
        assert_eq!(contents(&store, 0).keys().next(), Some(&key(1)));
    }

    #[test]
    fn a_fixed_layout_tree_splits_too() {
        let sizes = FixedSizes { key: 16, value: 16 };
        let (mut store, tree) = tree(Some(sizes));
        let fixed_key = |n: u64| [n.to_be_bytes(), 1u64.to_be_bytes()].concat();
        for n in 0..500u64 {
            let value = [n.to_le_bytes(), (n + 1).to_le_bytes()].concat();
            tree.insert(&mut store, fixed_key(n), value).unwrap();
        }
        let all = contents(&store, 16);
        assert_eq!(all.len(), 500);
        assert_eq!(all[&fixed_key(42)][8..], 43u64.to_le_bytes());
        let root = Node::parse(&store.blocks[&1], None).unwrap();
        assert!(!root.is_leaf());
        assert_eq!(root.info.unwrap().key_count, 500);
    }

    #[test]
    fn a_hashed_node_is_refused_untouched() {
        let (mut store, tree) = tree(None);
        let mut block = store.blocks[&1].clone();
        let flags = u16::from_le_bytes([block[32], block[33]]) | crate::node::BTNODE_HASHED;
        block[32..34].copy_from_slice(&flags.to_le_bytes());
        store.blocks.insert(1, block.clone());
        let result = tree.insert(&mut store, key(1), vec![1]);
        assert!(matches!(result, Err(ApfsError::WriteRefused(_))));
        assert_eq!(store.blocks[&1], block);
        assert_eq!(store.writes, 0);
    }

    #[test]
    fn scan_visits_records_in_order_across_leaves_and_stops_on_request() {
        let (mut store, tree) = tree(None);
        for n in shuffled(1200) {
            tree.insert(&mut store, key(n), vec![3; 300]).unwrap();
        }
        let mut seen = Vec::new();
        tree.scan(&mut store, &key(100), &mut |k, _| {
            seen.push(u32::from_be_bytes(k.try_into().unwrap()));
            Ok(seen.len() < 500)
        })
        .unwrap();
        assert_eq!(seen, (100..600).collect::<Vec<_>>());
        let mut count = 0;
        tree.scan(&mut store, &[], &mut |_, _| {
            count += 1;
            Ok(true)
        })
        .unwrap();
        assert_eq!(count, 1200);
    }

    #[test]
    fn floor_finds_the_greatest_key_not_above() {
        let (mut store, tree) = tree(None);
        for n in (0..2000u32).step_by(10) {
            tree.insert(&mut store, key(n), vec![1; 100]).unwrap();
        }
        let floor = |store: &mut Memory, n: u32| tree.floor(store, &key(n)).unwrap().map(|r| r.0);
        assert_eq!(floor(&mut store, 15), Some(key(10)));
        assert_eq!(floor(&mut store, 20), Some(key(20)));
        assert_eq!(floor(&mut store, 5000), Some(key(1990)));
    }

    #[test]
    fn emptying_leaves_drops_them_and_the_tree_stays_readable() {
        let (mut store, tree) = tree(None);
        for n in 0..800u32 {
            tree.insert(&mut store, key(n), vec![n as u8; 500]).unwrap();
        }
        // Remove all but every 50th record, which empties many leaves.
        for n in (0..800u32).filter(|n| n % 50 != 0) {
            assert!(tree.remove(&mut store, &key(n)).unwrap());
        }
        let all = contents(&store, 0);
        assert_eq!(all.len(), 16);
        let info = Node::parse(&store.blocks[&1], None).unwrap().info.unwrap();
        assert_eq!(info.key_count, 16);
        // Remove the rest: an empty tree, which takes inserts again.
        for n in (0..800u32).step_by(50) {
            tree.remove(&mut store, &key(n)).unwrap();
        }
        assert!(contents(&store, 0).is_empty());
        tree.insert(&mut store, key(7), vec![1]).unwrap();
        assert_eq!(contents(&store, 0).len(), 1);
    }

    // A store that allows hashed nodes and writes 40-byte index values with a zero hash.
    struct Hashed(Memory);

    impl TreeStore for Hashed {
        fn read_block(&mut self, paddr: u64) -> Result<Vec<u8>> {
            self.0.read_block(paddr)
        }

        fn write_block(&mut self, paddr: u64, block: Vec<u8>) -> Result<()> {
            self.0.write_block(paddr, block)
        }

        fn new_node(&mut self) -> Result<NewNode> {
            self.0.new_node()
        }

        fn child_paddr(&mut self, value: &[u8]) -> Result<u64> {
            self.0.child_paddr(&value[..8])
        }

        fn index_value(&mut self, oid: u64) -> Vec<u8> {
            [oid.to_le_bytes().to_vec(), vec![0u8; 32]].concat()
        }

        fn allows_hashed(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_hashed_tree_grows_and_stays_hashed_and_headerless() {
        let (memory, tree) = tree(None);
        let flags = BTNODE_ROOT | BTNODE_LEAF | BTNODE_HASHED | BTNODE_NOHEADER;
        let mut root = Node::empty([0u8; 32], flags, 0, BLOCK, None);
        root.info = Node::parse(&memory.blocks[&1], None).unwrap().info;
        let mut store = Hashed(memory);
        store.0.blocks.insert(1, root.encode().unwrap());
        for n in shuffled(900) {
            tree.insert(&mut store, key(n), vec![5; 400]).unwrap();
        }
        let root = Node::parse(&store.0.blocks[&1], None).unwrap();
        assert_eq!(
            root.flags & (BTNODE_ROOT | BTNODE_HASHED | BTNODE_NOHEADER),
            BTNODE_ROOT | BTNODE_HASHED | BTNODE_NOHEADER
        );
        assert!(!root.is_leaf());
        assert!(root.entries.iter().all(|(_, value)| value.len() == 40));
        for (paddr, block) in &store.0.blocks {
            let node = Node::parse(block, None).unwrap();
            assert!(node.is_hashed(), "node {paddr}");
            assert!(
                block[..32].iter().all(|byte| *byte == 0),
                "node {paddr} has a header"
            );
        }
        assert_eq!(tree.get(&mut store, &key(450)).unwrap(), Some(vec![5; 400]));
        assert_eq!(contents(&store.0, 0).len(), 900);
    }
}
