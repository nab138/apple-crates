use std::collections::HashSet;
use std::ops::Range;

use crate::bytes::{sub, u16_at, u32_at};
use crate::error::{ApfsError, Result};

// A B-tree node is an object: its 32-byte obj_phys, then btree_node_phys. The data area (table of
// contents, keys, values) starts at byte 56. A root node ends with a 40-byte btree_info.
const NODE_DATA: usize = 56;
const BTREE_INFO_SIZE: usize = 40;

const BTNODE_ROOT: u16 = 0x0001;
const BTNODE_LEAF: u16 = 0x0002;
const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;
const BTNODE_HASHED: u16 = 0x0008;

// A corrupt tree must not hang or overflow the stack: traversal visits each physical block once and
// stops at these bounds. Both are far above anything a restore ramdisk's trees reach.
pub(crate) const NODE_BUDGET: u32 = 1_000_000;
pub(crate) const MAX_DEPTH: usize = 64;

/// Reads a physical block by its address.
pub(crate) type ReadBlock<'a> = dyn FnMut(u64) -> Result<Vec<u8>> + 'a;
/// Turns an internal entry's value bytes into the physical address of the child node. The flag says
/// the node is hashed (sealed), whose child ids count from the root's id instead of being absolute.
pub(crate) type ChildPaddr<'a> = dyn FnMut(&[u8], bool) -> Result<u64> + 'a;
/// Receives one leaf record's key and value.
pub(crate) type OnLeaf<'a> = dyn FnMut(&[u8], &[u8]) -> Result<()> + 'a;

pub(crate) struct NodeHeader {
    flags: u16,
    nkeys: u32,
    toc_off: u16,
    toc_len: u16,
}

impl NodeHeader {
    fn parse(block: &[u8]) -> Result<NodeHeader> {
        Ok(NodeHeader {
            flags: u16_at(block, 32)?,
            nkeys: u32_at(block, 36)?,
            toc_off: u16_at(block, 40)?,
            toc_len: u16_at(block, 42)?,
        })
    }

    fn is_leaf(&self) -> bool {
        self.flags & BTNODE_LEAF != 0
    }

    fn is_hashed(&self) -> bool {
        self.flags & BTNODE_HASHED != 0
    }

    fn is_root(&self) -> bool {
        self.flags & BTNODE_ROOT != 0
    }

    fn fixed(&self) -> bool {
        self.flags & BTNODE_FIXED_KV_SIZE != 0
    }
}

// Where keys and values live within a node.
struct Areas {
    toc_base: usize,
    key_base: usize,
    val_end: usize,
}

impl Areas {
    fn of(block: &[u8], header: &NodeHeader) -> Result<Areas> {
        let toc_base = NODE_DATA + header.toc_off as usize;
        let key_base = toc_base + header.toc_len as usize;
        let val_end = block
            .len()
            .checked_sub(if header.is_root() { BTREE_INFO_SIZE } else { 0 })
            .ok_or(ApfsError::Btree("a node is shorter than its btree_info"))?;
        if key_base > val_end {
            return Err(ApfsError::Btree("the key area overruns the value area"));
        }
        Ok(Areas {
            toc_base,
            key_base,
            val_end,
        })
    }
}

/// The key and value byte slices of one entry.
struct Entry<'b> {
    key: &'b [u8],
    value: &'b [u8],
}

// Read entry `index`, resolving its key/value slices. For fixed-layout trees the value length is
// `fixed_val_len`; for variable-layout trees it comes from the table-of-contents location.
fn entry<'b>(
    block: &'b [u8],
    header: &NodeHeader,
    areas: &Areas,
    index: u32,
    fixed_val_len: usize,
) -> Result<Entry<'b>> {
    let i = index as usize;
    if header.fixed() {
        let base = areas.toc_base + i * 4;
        let key_off = u16_at(block, base)? as usize;
        let val_off = u16_at(block, base + 2)? as usize;
        let key = sub(block, areas.key_base + key_off, 16)?; // every fixed tree here keys on 16 bytes
        let value_start = areas.val_end.checked_sub(val_off).ok_or(ApfsError::Btree(
            "a fixed value offset points before the node",
        ))?;
        let value = sub(block, value_start, fixed_val_len)?;
        Ok(Entry { key, value })
    } else {
        let (key, value) = variable_ranges(block, areas, i)?;
        Ok(Entry {
            key: sub(block, key.start, key.len())?,
            value: sub(block, value.start, value.len())?,
        })
    }
}

// The byte ranges of entry `i` of a variable-layout node, from its table of contents.
fn variable_ranges(block: &[u8], areas: &Areas, i: usize) -> Result<(Range<usize>, Range<usize>)> {
    let base = areas.toc_base + i * 8;
    let key_off = u16_at(block, base)? as usize;
    let key_len = u16_at(block, base + 2)? as usize;
    let val_off = u16_at(block, base + 4)? as usize;
    let val_len = u16_at(block, base + 6)? as usize;
    let key_start = areas.key_base + key_off;
    let value_start = areas
        .val_end
        .checked_sub(val_off)
        .ok_or(ApfsError::Btree("a value offset points before the node"))?;
    Ok((
        key_start..key_start + key_len,
        value_start..value_start + val_len,
    ))
}

/// Where one entry's key and value sit within its node block.
pub(crate) struct EntryRanges {
    pub key: Range<usize>,
    pub value: Range<usize>,
}

/// One variable-layout node, as byte ranges into its block.
pub(crate) struct VariableNode {
    pub leaf: bool,
    pub root: bool,
    pub entries: Vec<EntryRanges>,
}

/// Locate every entry of a variable-layout node, every range checked to lie inside the block. A
/// fixed-layout node is refused.
pub(crate) fn variable_node(block: &[u8]) -> Result<VariableNode> {
    let header = NodeHeader::parse(block)?;
    if header.fixed() {
        return Err(ApfsError::Btree("a variable-layout node was expected"));
    }
    let areas = Areas::of(block, &header)?;
    let mut entries = Vec::new();
    for index in 0..header.nkeys as usize {
        let (key, value) = variable_ranges(block, &areas, index)?;
        sub(block, key.start, key.len())?;
        sub(block, value.start, value.len())?;
        entries.push(EntryRanges { key, value });
    }
    Ok(VariableNode {
        leaf: header.is_leaf(),
        root: header.is_root(),
        entries,
    })
}

/// Walk a B-tree and hand every leaf record to `on_leaf`.
///
/// `read_block` fetches a physical block by its address. `fixed_leaf_val_len` is the value length of
/// a fixed-layout leaf (16 for the object map); it is ignored for variable-layout trees. For an
/// internal node, `child_paddr` turns an entry's value bytes into the physical address of the child
/// node — identity for the object map (child values are physical), an object-map lookup for the
/// file-system tree (child values are virtual object ids).
pub(crate) fn walk(
    read_block: &mut ReadBlock<'_>,
    root_paddr: u64,
    fixed_leaf_val_len: usize,
    child_paddr: &mut ChildPaddr<'_>,
    on_leaf: &mut OnLeaf<'_>,
) -> Result<()> {
    let mut visited: HashSet<u64> = HashSet::new();
    let mut budget = NODE_BUDGET;
    let mut stack: Vec<(u64, usize)> = vec![(root_paddr, 0)];
    while let Some((paddr, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            return Err(ApfsError::Btree("tree deeper than any real APFS tree"));
        }
        if !visited.insert(paddr) {
            continue; // already walked this block: a cycle, or a shared child
        }
        budget = budget
            .checked_sub(1)
            .ok_or(ApfsError::BtreeBudget(NODE_BUDGET))?;

        let block = read_block(paddr)?;
        let header = NodeHeader::parse(&block)?;
        let areas = Areas::of(&block, &header)?;
        let leaf = header.is_leaf();
        let value_len = if leaf { fixed_leaf_val_len } else { 8 };
        for index in 0..header.nkeys {
            let entry = entry(&block, &header, &areas, index, value_len)?;
            if leaf {
                on_leaf(entry.key, entry.value)?;
            } else {
                let child = child_paddr(entry.value, header.is_hashed())?;
                stack.push((child, depth + 1));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Build a single fixed-layout leaf node with 16-byte keys and `val_len`-byte values, so the
    // parser can be exercised without a real image. Layout matches btree_node_phys.
    fn fixed_leaf(entries: &[([u8; 16], Vec<u8>)], val_len: usize) -> Vec<u8> {
        let block_size = 4096;
        let mut block = vec![0u8; block_size];
        // obj_phys left zero; btree_node_phys at 32.
        let flags = BTNODE_LEAF | BTNODE_FIXED_KV_SIZE;
        block[32..34].copy_from_slice(&flags.to_le_bytes());
        block[36..40].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        let toc_off: u16 = 0;
        let toc_len: u16 = (entries.len() * 4) as u16;
        block[40..42].copy_from_slice(&toc_off.to_le_bytes());
        block[42..44].copy_from_slice(&toc_len.to_le_bytes());
        let toc_base = NODE_DATA + toc_off as usize;
        let key_base = toc_base + toc_len as usize;
        let val_end = block_size; // leaf, not a root, so no btree_info
        for (i, (key, value)) in entries.iter().enumerate() {
            let key_off = (i * 16) as u16;
            let val_off = ((i + 1) * val_len) as u16;
            block[toc_base + i * 4..toc_base + i * 4 + 2].copy_from_slice(&key_off.to_le_bytes());
            block[toc_base + i * 4 + 2..toc_base + i * 4 + 4]
                .copy_from_slice(&val_off.to_le_bytes());
            let ks = key_base + key_off as usize;
            block[ks..ks + 16].copy_from_slice(key);
            let vs = val_end - val_off as usize;
            block[vs..vs + val_len].copy_from_slice(value);
        }
        block
    }

    #[test]
    fn reads_every_fixed_leaf_entry() {
        let entries = vec![
            ([1u8; 16], vec![0xAA; 16]),
            ([2u8; 16], vec![0xBB; 16]),
            ([3u8; 16], vec![0xCC; 16]),
        ];
        let block = fixed_leaf(&entries, 16);
        let mut read = |_p: u64| Ok(block.clone());
        let mut got: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        walk(&mut read, 0, 16, &mut |_v, _h| Ok(0), &mut |k, v| {
            got.push((k.to_vec(), v.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!(got[1].0, [2u8; 16]);
        assert_eq!(got[2].1, vec![0xCC; 16]);
    }

    #[test]
    fn a_cycle_is_broken_not_looped() {
        // An internal node whose only child points back at itself.
        let block_size = 4096;
        let mut block = vec![0u8; block_size];
        let flags = BTNODE_ROOT | BTNODE_FIXED_KV_SIZE; // internal (no LEAF)
        block[32..34].copy_from_slice(&flags.to_le_bytes());
        block[36..40].copy_from_slice(&1u32.to_le_bytes());
        block[40..42].copy_from_slice(&0u16.to_le_bytes());
        block[42..44].copy_from_slice(&4u16.to_le_bytes());
        let toc_base = NODE_DATA;
        let key_base = toc_base + 4;
        let val_end = block_size - BTREE_INFO_SIZE;
        block[toc_base..toc_base + 2].copy_from_slice(&0u16.to_le_bytes()); // key off
        block[toc_base + 2..toc_base + 4].copy_from_slice(&8u16.to_le_bytes()); // val off
        block[key_base..key_base + 16].copy_from_slice(&[0u8; 16]);
        block[val_end - 8..val_end].copy_from_slice(&0u64.to_le_bytes()); // child paddr 0 == self
        let mut read = |_p: u64| Ok(block.clone());
        let result = walk(
            &mut read,
            0,
            16,
            &mut |v, _h| Ok(u64::from_le_bytes(v.try_into().unwrap())),
            &mut |_k, _v| Ok(()),
        );
        assert!(result.is_ok(), "a self-cycle must terminate cleanly");
    }

    #[test]
    fn a_short_node_errors_without_panicking() {
        let block = vec![0u8; 16]; // far too small for a node header
        let mut read = |_p: u64| Ok(block.clone());
        let result = walk(&mut read, 0, 16, &mut |_v, _h| Ok(0), &mut |_k, _v| Ok(()));
        assert!(result.is_err());
    }
}
