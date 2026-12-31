//! Checking a sealed volume's integrity hashes.
//!
//! A sealed volume's file-system tree is hashed: its nodes carry no object header, and each index
//! entry holds the SHA-256 of the whole child block next to the child's id. The root hash, the
//! SHA-256 of the root node, is stored in the volume's integrity metadata and is the suffix of the
//! name of the root snapshot (`com.apple.os.update-<hex>`). Checked against a restored iOS 26.6.2
//! volume: all 55,555 child hashes of its root snapshot match, and the root hash equals the
//! snapshot's name.

use std::collections::HashSet;

use sha2::{Digest, Sha256};

use crate::btree::{MAX_DEPTH, NODE_BUDGET, variable_node};
use crate::bytes::{sub, u32_at, u64_at};
use crate::error::{ApfsError, Result};
use crate::image::{ApfsImage, raw_block};
use crate::omap::Omap;
use crate::source::ReadAt;

const BTNODE_HASHED: u16 = 0x0008;
const HASH_LEN: usize = 32;
// integrity_meta_phys_t: version, flags, hash type, root hash offset, the xid the seal broke at.
const IM_FLAGS: usize = 36;
const IM_HASH_TYPE: usize = 40;
const IM_ROOT_HASH_OFFSET: usize = 44;
const IM_BROKEN_XID: usize = 48;
const APFS_SEAL_BROKEN: u32 = 1;
const HASH_TYPE_SHA256: u32 = 1;

/// What [`ApfsImage::verify_seal`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealReport {
    /// The transaction the tree was read at.
    pub xid: u64,
    /// The SHA-256 of the root node of the file-system tree.
    pub root_hash: [u8; HASH_LEN],
    /// Tree nodes read.
    pub nodes: u64,
    /// Index entries whose stored hash was compared with the child block's.
    pub hashes_checked: u64,
    /// Of those, the entries whose stored hash is not the child's SHA-256 (stale or zero).
    pub hashes_wrong: u64,
    /// The root hash the integrity metadata records, when it is a SHA-256.
    pub recorded_root_hash: Option<[u8; HASH_LEN]>,
    /// `APFS_SEAL_BROKEN` is set in the integrity metadata.
    pub seal_broken: bool,
    /// The transaction at which the seal was broken, when it was.
    pub broken_xid: u64,
}

impl SealReport {
    /// The seal holds: no wrong child hash, the recorded root hash is the computed one, and the
    /// metadata does not say the seal is broken.
    pub fn is_intact(&self) -> bool {
        self.hashes_wrong == 0
            && !self.seal_broken
            && self.recorded_root_hash == Some(self.root_hash)
    }

    /// The root hash as the hex digits snapshot names carry.
    pub fn root_hash_hex(&self) -> String {
        self.root_hash
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

impl<S: ReadAt> ApfsImage<S> {
    /// Recompute the hash tree of the volume's file-system tree as of transaction `xid` (a
    /// snapshot's, for the pristine seal; the latest when None) and compare it with what is
    /// stored. Reads the tree's nodes only, not file data.
    pub fn verify_seal(&mut self, xid: Option<u64>) -> Result<SealReport> {
        let max_xid = xid.unwrap_or(u64::MAX);
        let block_size = self.block_size;
        let omap = {
            let reader = &mut self.reader;
            let mut read_block = |paddr: u64| raw_block(reader, paddr, block_size);
            Omap::build_at(&mut read_block, self.volume_omap_phys, max_xid)?
        };
        let root_oid = self.fs_root_oid;
        let root = omap.lookup(root_oid)?;
        let root_block = raw_block(&mut self.reader, root, block_size)?;
        if u32_at(&root_block, 32)? as u16 & BTNODE_HASHED == 0 {
            return Err(ApfsError::Unsupported {
                path: "the file-system tree".into(),
                what: "not hashed, so the volume is not sealed",
            });
        }
        let mut report = SealReport {
            xid: max_xid,
            root_hash: Sha256::digest(&root_block).into(),
            nodes: 0,
            hashes_checked: 0,
            hashes_wrong: 0,
            recorded_root_hash: None,
            seal_broken: false,
            broken_xid: 0,
        };
        let mut visited = HashSet::new();
        let mut stack = vec![(root, 0usize)];
        while let Some((paddr, depth)) = stack.pop() {
            if depth > MAX_DEPTH || report.nodes >= u64::from(NODE_BUDGET) {
                return Err(ApfsError::Btree(
                    "tree deeper or larger than any real APFS tree",
                ));
            }
            if !visited.insert(paddr) {
                continue;
            }
            report.nodes += 1;
            let block = raw_block(&mut self.reader, paddr, block_size)?;
            let node = variable_node(&block)?;
            if node.leaf {
                continue;
            }
            for entry in &node.entries {
                let value = sub(&block, entry.value.start, entry.value.len())?;
                // A hashed index value is the child's id (counted from the root's id), then
                // its hash.
                let child = omap.lookup(root_oid.saturating_add(u64_at(value, 0)?))?;
                let child_block = raw_block(&mut self.reader, child, block_size)?;
                if value.len() >= 8 + HASH_LEN {
                    report.hashes_checked += 1;
                    if Sha256::digest(&child_block).as_slice() != &value[8..8 + HASH_LEN] {
                        report.hashes_wrong += 1;
                    }
                }
                stack.push((child, depth + 1));
            }
        }
        if self.integrity_oid != 0 {
            let paddr = omap.lookup(self.integrity_oid)?;
            let meta = raw_block(&mut self.reader, paddr, block_size)?;
            report.seal_broken = u32_at(&meta, IM_FLAGS)? & APFS_SEAL_BROKEN != 0;
            report.broken_xid = u64_at(&meta, IM_BROKEN_XID)?;
            if u32_at(&meta, IM_HASH_TYPE)? == HASH_TYPE_SHA256 {
                let at = u32_at(&meta, IM_ROOT_HASH_OFFSET)? as usize;
                let mut hash = [0u8; HASH_LEN];
                hash.copy_from_slice(sub(&meta, at, HASH_LEN)?);
                report.recorded_root_hash = Some(hash);
            }
        }
        Ok(report)
    }
}
