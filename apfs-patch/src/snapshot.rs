use std::collections::{BTreeMap, HashSet};

use crate::btree::{ChildPaddr, EntryRanges, MAX_DEPTH, NODE_BUDGET, ReadBlock, variable_node};
use crate::bytes::{sub, u16_at, u64_at};
use crate::checksum::seal_object;
use crate::error::{ApfsError, Result};

/// The prefix of the name of a volume's sealed root snapshot, followed by 64 hex digits.
pub const ROOT_SNAPSHOT_PREFIX: &str = "com.apple.os.update-";
/// What the prefix is rewritten to. A kernel that cannot find the named snapshot roots the live
/// volume instead.
pub const DISABLED_PREFIX: &str = "orig-fs.disabled.rn-";
// Same length, so no record changes size and no node needs reshuffling.
const _: () = assert!(ROOT_SNAPSHOT_PREFIX.len() == DISABLED_PREFIX.len());

const HASH_LEN: usize = 64;

// The kind is the top four bits of a record key's first word, the id the rest.
const ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
const KIND_SNAP_METADATA: u64 = 1;
const KIND_SNAP_NAME: u64 = 11;
// j_snap_name_key is { hdr, u16 name_len, name } and j_snap_name_val is { snap_xid }.
const NAME_KEY_NAME: usize = 10;
// j_snap_metadata_val is { extentref_tree_oid, sblock_oid, create_time, change_time, inum,
// extentref_tree_type, flags, u16 name_len, name }.
const METADATA_NAME_LEN: usize = 48;
const METADATA_NAME: usize = 50;

/// One snapshot of a volume, from its snapshot metadata record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub xid: u64,
    pub name: String,
}

/// What [`crate::rename_root_snapshot`] changed, or in a dry run would have changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renamed {
    /// The full old names of the snapshots renamed, lowest transaction id first. Empty when no
    /// snapshot has the old prefix, for instance because it was renamed already.
    pub snapshots: Vec<String>,
    /// The physical block numbers rewritten, ascending.
    pub blocks: Vec<u64>,
}

// A snapshot name found in a node: where its bytes start in the block, without the NUL.
struct Name {
    block: u64,
    at: usize,
    bytes: Vec<u8>,
}

struct Metadata {
    xid: u64,
    name: Name,
}

/// One node of the tree, for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeShape {
    pub block: u64,
    pub depth: usize,
    pub leaf: bool,
    pub entries: usize,
}

/// Every node of a volume's snapshot metadata tree, read and checked, and the records in them.
pub(crate) struct SnapshotTree {
    blocks: BTreeMap<u64, Vec<u8>>,
    shape: Vec<NodeShape>,
    metadata: Vec<Metadata>,
    // Leaf records in tree order, with the transaction id each one points at.
    leaf_names: Vec<(Name, u64)>,
    // Name keys copied into index nodes.
    index_names: Vec<Name>,
}

/// The blocks to write, each already sealed, and the old names they rename.
pub(crate) struct Plan {
    pub snapshots: Vec<String>,
    pub blocks: BTreeMap<u64, Vec<u8>>,
}

impl SnapshotTree {
    /// Read the tree rooted at `root`, in key order. `child` turns an index entry's value into the
    /// physical address of its child.
    pub fn read(
        read_block: &mut ReadBlock<'_>,
        root: u64,
        child: &mut ChildPaddr<'_>,
    ) -> Result<SnapshotTree> {
        let mut tree = SnapshotTree {
            blocks: BTreeMap::new(),
            shape: Vec::new(),
            metadata: Vec::new(),
            leaf_names: Vec::new(),
            index_names: Vec::new(),
        };
        let mut visited: HashSet<u64> = HashSet::new();
        let mut budget = NODE_BUDGET;
        let mut stack: Vec<(u64, usize)> = vec![(root, 0)];
        while let Some((paddr, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                return Err(ApfsError::Btree("tree deeper than any real APFS tree"));
            }
            if !visited.insert(paddr) {
                return Err(ApfsError::Btree("a snapshot tree node is reached twice"));
            }
            budget = budget
                .checked_sub(1)
                .ok_or(ApfsError::BtreeBudget(NODE_BUDGET))?;
            let block = read_block(paddr)?;
            let node = variable_node(&block)?;
            if node.root != (depth == 0) {
                return Err(ApfsError::Btree(
                    "the root flag of a snapshot tree node is in the wrong place",
                ));
            }
            let mut children = Vec::new();
            for entry in &node.entries {
                if node.leaf {
                    tree.leaf_record(paddr, &block, entry)?;
                } else {
                    tree.index_record(paddr, &block, entry)?;
                    let value = sub(&block, entry.value.start, entry.value.len())?;
                    children.push(child(value, false)?);
                }
            }
            // The stack pops the last push first, so push the children backwards.
            stack.extend(children.into_iter().rev().map(|child| (child, depth + 1)));
            tree.shape.push(NodeShape {
                block: paddr,
                depth,
                leaf: node.leaf,
                entries: node.entries.len(),
            });
            tree.blocks.insert(paddr, block);
        }
        Ok(tree)
    }

    pub fn shape(&self) -> &[NodeShape] {
        &self.shape
    }

    /// The snapshots by transaction id.
    pub fn snapshots(&self) -> Vec<Snapshot> {
        let mut snapshots: Vec<Snapshot> = self
            .metadata
            .iter()
            .map(|record| Snapshot {
                xid: record.xid,
                name: String::from_utf8_lossy(&record.name.bytes).into_owned(),
            })
            .collect();
        snapshots.sort_by_key(|snapshot| snapshot.xid);
        snapshots
    }

    fn leaf_record(&mut self, block: u64, bytes: &[u8], entry: &EntryRanges) -> Result<()> {
        let key = sub(bytes, entry.key.start, entry.key.len())?;
        let value = sub(bytes, entry.value.start, entry.value.len())?;
        let header = u64_at(key, 0)?;
        match header >> 60 {
            KIND_SNAP_METADATA => {
                let name_len = usize::from(u16_at(value, METADATA_NAME_LEN)?);
                let name = terminated(sub(value, METADATA_NAME, name_len)?)?;
                self.metadata.push(Metadata {
                    xid: header & ID_MASK,
                    name: Name {
                        block,
                        at: entry.value.start + METADATA_NAME,
                        bytes: name,
                    },
                });
            }
            KIND_SNAP_NAME => {
                let name = name_key(block, bytes, entry)?;
                self.leaf_names.push((name, u64_at(value, 0)?));
            }
            _ => {}
        }
        Ok(())
    }

    fn index_record(&mut self, block: u64, bytes: &[u8], entry: &EntryRanges) -> Result<()> {
        let header = u64_at(sub(bytes, entry.key.start, entry.key.len())?, 0)?;
        if header >> 60 == KIND_SNAP_NAME {
            self.index_names.push(name_key(block, bytes, entry)?);
        }
        Ok(())
    }

    /// Work out the rename of every root snapshot, writing nothing. Refuses when a snapshot's two
    /// records disagree, when a new name is taken, or when a new name would sort out of place among
    /// the name records.
    pub fn plan_rename(&self) -> Result<Plan> {
        let mut old_names: Vec<Vec<u8>> = Vec::new();
        for record in &self.metadata {
            if root_suffix(&record.name.bytes).is_some() {
                old_names.push(record.name.bytes.clone());
            }
        }
        for (name, _) in &self.leaf_names {
            if root_suffix(&name.bytes).is_some() && !old_names.contains(&name.bytes) {
                old_names.push(name.bytes.clone());
            }
        }
        old_names.sort();

        let new_name = |old: &[u8]| {
            [
                DISABLED_PREFIX.as_bytes(),
                &old[ROOT_SNAPSHOT_PREFIX.len()..],
            ]
            .concat()
        };
        for old in &old_names {
            let metadata: Vec<&Metadata> = self
                .metadata
                .iter()
                .filter(|record| &record.name.bytes == old)
                .collect();
            let names: Vec<u64> = self
                .leaf_names
                .iter()
                .filter(|(name, _)| &name.bytes == old)
                .map(|(_, xid)| *xid)
                .collect();
            match (metadata.as_slice(), names.as_slice()) {
                ([metadata], [xid]) if metadata.xid == *xid => {}
                _ => return Err(ApfsError::SnapshotRecords(lossy(old))),
            }
            let new = new_name(old);
            let taken = self.metadata.iter().any(|record| record.name.bytes == new)
                || self.leaf_names.iter().any(|(name, _)| name.bytes == new);
            if taken {
                return Err(ApfsError::SnapshotExists(lossy(&new)));
            }
        }

        // The name records sort by name. The tree must be in order as it is, and stay in order.
        let before: Vec<&[u8]> = self
            .leaf_names
            .iter()
            .map(|(name, _)| name.bytes.as_slice())
            .collect();
        if !before
            .windows(2)
            .all(|pair| terminated_order(pair[0], pair[1]))
        {
            return Err(ApfsError::Btree(
                "the snapshot name records are not in key order",
            ));
        }
        let after: Vec<Vec<u8>> = before
            .iter()
            .map(|name| {
                if old_names.iter().any(|old| old == name) {
                    new_name(name)
                } else {
                    name.to_vec()
                }
            })
            .collect();
        if let Some(at) = (1..after.len()).find(|at| !terminated_order(&after[at - 1], &after[*at]))
        {
            // One of the two was renamed, or the tree would have been refused above.
            let renamed = if after[at - 1] != before[at - 1] {
                at - 1
            } else {
                at
            };
            return Err(ApfsError::SnapshotOrder {
                old: lossy(before[renamed]),
                new: lossy(&after[renamed]),
            });
        }

        let mut blocks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let names = self
            .metadata
            .iter()
            .map(|record| &record.name)
            .chain(self.leaf_names.iter().map(|(name, _)| name))
            .chain(&self.index_names);
        for name in names {
            if old_names.contains(&name.bytes) {
                let source = self
                    .blocks
                    .get(&name.block)
                    .ok_or(ApfsError::Btree("a snapshot record's node was not kept"))?;
                let block = blocks.entry(name.block).or_insert_with(|| source.clone());
                let end = name.at + DISABLED_PREFIX.len();
                block
                    .get_mut(name.at..end)
                    .ok_or(ApfsError::OutOfBounds {
                        what: "a snapshot name",
                        size: 0,
                    })?
                    .copy_from_slice(DISABLED_PREFIX.as_bytes());
            }
        }
        for block in blocks.values_mut() {
            seal_object(block);
        }
        Ok(Plan {
            snapshots: old_names.iter().map(|name| lossy(name)).collect(),
            blocks,
        })
    }
}

// A j_snap_name_key: the header, a length that counts the NUL, then the name.
fn name_key(block: u64, bytes: &[u8], entry: &EntryRanges) -> Result<Name> {
    let key = sub(bytes, entry.key.start, entry.key.len())?;
    let name_len = usize::from(u16_at(key, 8)?);
    if key.len() != NAME_KEY_NAME + name_len {
        return Err(ApfsError::Btree("a snapshot name key has the wrong length"));
    }
    Ok(Name {
        block,
        at: entry.key.start + NAME_KEY_NAME,
        bytes: terminated(sub(key, NAME_KEY_NAME, name_len)?)?,
    })
}

// A stored name ends with a NUL that its length counts. Returns the name without it.
fn terminated(stored: &[u8]) -> Result<Vec<u8>> {
    match stored.split_last() {
        Some((0, name)) => Ok(name.to_vec()),
        _ => Err(ApfsError::Btree("a snapshot name is not NUL-terminated")),
    }
}

// The 64 hex digits after the root snapshot prefix, when `name` is exactly that.
fn root_suffix(name: &[u8]) -> Option<&[u8]> {
    name.strip_prefix(ROOT_SNAPSHOT_PREFIX.as_bytes())
        .filter(|suffix| suffix.len() == HASH_LEN && suffix.iter().all(u8::is_ascii_hexdigit))
}

// Whether `left` sorts strictly before `right` as the tree compares names: byte by byte with the
// NUL, which is what strcmp sees.
fn terminated_order(left: &[u8], right: &[u8]) -> bool {
    [left, &[0]].concat() < [right, &[0]].concat()
}

fn lossy(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}
