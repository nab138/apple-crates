use std::fs::File;
use std::path::Path;

use crate::btree::ReadBlock;
use crate::bytes::u64_at;
use crate::error::{ApfsError, Result};
use crate::image::{ApfsImage, checked_block, write_at};
use crate::snapshot::{NodeShape, Renamed, Snapshot, SnapshotTree};
use crate::source::ReadAt;

impl<S: ReadAt> ApfsImage<S> {
    /// The snapshots of the volume, lowest transaction id first. Empty for a volume with none.
    /// Reads the snapshot metadata tree, which a sealed volume has too.
    pub fn snapshots(&mut self) -> Result<Vec<Snapshot>> {
        Ok(self
            .read_snapshot_tree()?
            .map(|tree| tree.snapshots())
            .unwrap_or_default())
    }

    /// The nodes of the snapshot metadata tree, root first, or none for a volume without one.
    pub fn snapshot_tree_nodes(&mut self) -> Result<Vec<NodeShape>> {
        Ok(self
            .read_snapshot_tree()?
            .map(|tree| tree.shape().to_vec())
            .unwrap_or_default())
    }

    // Every node is verified against its checksum as it is read.
    fn read_snapshot_tree(&mut self) -> Result<Option<SnapshotTree>> {
        if self.snap_meta_oid == 0 {
            return Ok(None);
        }
        let block_size = self.block_size;
        let volume_omap = &self.volume_omap;
        let physical = self.snap_meta_physical;
        let root = if physical {
            self.snap_meta_oid
        } else {
            volume_omap.lookup(self.snap_meta_oid)?
        };
        let reader = &mut self.reader;
        let mut read_block = |paddr: u64| checked_block(reader, paddr, block_size);
        let read_block: &mut ReadBlock<'_> = &mut read_block;
        let tree = SnapshotTree::read(read_block, root, &mut |value, _hashed| {
            let child = u64_at(value, 0)?;
            if physical {
                Ok(child)
            } else {
                volume_omap.lookup(child)
            }
        })?;
        Ok(Some(tree))
    }
}

/// Rename volume `volume`'s root snapshot (`com.apple.os.update-` and 64 hex digits) in the
/// container that begins `base` bytes into `path`, replacing the prefix with [`DISABLED_PREFIX`],
/// so a kernel that looks the snapshot up by name roots the live volume. Both records that hold the
/// name are rewritten in place, and the checksum of each node touched is recomputed.
///
/// Everything is checked before anything is written, and the file is opened read-only for a
/// `dry_run`. The container must not be in use: nothing here coordinates with a running guest.
///
/// [`DISABLED_PREFIX`]: crate::DISABLED_PREFIX
pub fn rename_root_snapshot(
    path: &Path,
    base: u64,
    volume: usize,
    dry_run: bool,
) -> Result<Renamed> {
    let mut image = ApfsImage::open_with(path, base, volume, !dry_run)?;
    let plan = match image.read_snapshot_tree()? {
        Some(tree) => tree.plan_rename()?,
        None => {
            return Ok(Renamed {
                snapshots: Vec::new(),
                blocks: Vec::new(),
            });
        }
    };
    let blocks: Vec<u64> = plan.blocks.keys().copied().collect();
    if !dry_run {
        image.write_blocks(&plan.blocks)?;
    }
    Ok(Renamed {
        snapshots: plan.snapshots,
        blocks,
    })
}

impl ApfsImage<File> {
    // Write whole blocks, then read each back through the checksum check.
    fn write_blocks(&mut self, blocks: &std::collections::BTreeMap<u64, Vec<u8>>) -> Result<()> {
        if !self.writable {
            return Err(ApfsError::ReadOnly(self.reader.path.clone()));
        }
        let block_size = u64::from(self.block_size);
        for (paddr, block) in blocks {
            let at = paddr
                .checked_mul(block_size)
                .and_then(|within| within.checked_add(self.reader.base))
                .ok_or(ApfsError::Btree("a block address overflows the image"))?;
            write_at(&mut self.reader.source, &self.reader.path, at, block)?;
        }
        self.reader
            .source
            .sync_all()
            .map_err(|source| self.reader.io(source))?;
        self.reader.forget();
        for paddr in blocks.keys() {
            checked_block(&mut self.reader, *paddr, self.block_size)?;
        }
        Ok(())
    }
}
