use std::collections::HashMap;

use crate::btree::walk;
use crate::bytes::u64_at;
use crate::error::{ApfsError, Result};

// The object map turns a (virtual object id, transaction id) into a physical block address. We read
// every leaf once and keep, per object id, the mapping with the highest transaction id — the live
// one. Selecting by transaction id is what keeps a stale pre-checkpoint mapping from being used.
pub(crate) struct Omap {
    latest: HashMap<u64, (u64, u64)>, // oid -> (xid, paddr)
}

impl Omap {
    /// Build an object map from its `omap_phys` object (found at `omap_paddr`).
    pub fn build(
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
        omap_paddr: u64,
    ) -> Result<Omap> {
        Omap::build_at(read_block, omap_paddr, u64::MAX)
    }

    /// The object map as it was at transaction `max_xid`: mappings made later are ignored.
    pub fn build_at(
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
        omap_paddr: u64,
        max_xid: u64,
    ) -> Result<Omap> {
        let header = read_block(omap_paddr)?;
        // omap_phys: om_tree_oid (the b-tree root, a physical address) sits at offset 48.
        let tree_root = u64_at(&header, 48)?;

        let mut latest: HashMap<u64, (u64, u64)> = HashMap::new();
        walk(
            read_block,
            tree_root,
            16,                                     // omap_val is 16 bytes
            &mut |value, _hashed| u64_at(value, 0), // an internal child pointer is already a physical address
            &mut |key, value| {
                // omap_key { ok_oid, ok_xid }; omap_val { ov_flags, ov_size, ov_paddr }.
                let oid = u64_at(key, 0)?;
                let xid = u64_at(key, 8)?;
                let paddr = u64_at(value, 8)?;
                if xid > max_xid {
                    return Ok(());
                }
                latest
                    .entry(oid)
                    .and_modify(|slot| {
                        if xid >= slot.0 {
                            *slot = (xid, paddr);
                        }
                    })
                    .or_insert((xid, paddr));
                Ok(())
            },
        )?;
        Ok(Omap { latest })
    }

    pub fn lookup(&self, oid: u64) -> Result<u64> {
        self.latest
            .get(&oid)
            .map(|slot| slot.1)
            .ok_or(ApfsError::OmapMiss(oid))
    }
}
