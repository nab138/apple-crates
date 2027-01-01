//! Writing into an APFS container image that nobody has mounted.
//!
//! [`ApfsWriter`] opens one volume of a container and edits it in place: new files, directories
//! and symbolic links, replaced and removed entries, renames. Everything it changes is held back
//! until [`ApfsWriter::commit`], and file data is written to blocks no record names yet, so an
//! image is never left half-edited by a failure before the commit. After an operation fails, drop
//! the writer without committing; its in-memory state no longer matches the image.
//!
//! It is the offline, in-place editor described by [`crate::tree`]: no new transaction, no
//! copy-on-write, and nothing is ever freed (a replaced file's blocks stay allocated). Sealed and
//! encrypted volumes are refused.

#[cfg(test)]
mod fixture;
mod ops;
#[cfg(test)]
mod tests;

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::Path;

use crate::bytes::{u32_at, u64_at};
use crate::checksum::{seal_object, verify_object};
use crate::container;
use crate::error::{ApfsError, Result};
use crate::fsrec::fs_key_cmp;
use crate::node::FixedSizes;
use crate::source::{ReadAt, WriteAt};
use crate::spaceman::{Spaceman, find_spaceman};
use crate::stage::Stage;
use crate::tree::{NewNode, Tree, TreeStore};

const NX_BLOCK_COUNT: usize = 40;
const NX_NEXT_OID: usize = 88;
const NX_MAGIC: u32 = 0x4253_584E;
const APSB_MAGIC: u32 = 0x4253_5041;

// apfs_superblock_t fields the writer reads or keeps up to date.
const APFS_INCOMPAT: usize = 56;
const APFS_FS_ALLOC_COUNT: usize = 88;
const APFS_EXTENTREF_TREE_TYPE: usize = 120;
const APFS_OMAP_OID: usize = 128;
const APFS_ROOT_TREE_OID: usize = 136;
const APFS_EXTENTREF_TREE_OID: usize = 144;
const APFS_NEXT_OBJ_ID: usize = 176;
pub(crate) const APFS_NUM_FILES: usize = 184;
pub(crate) const APFS_NUM_DIRECTORIES: usize = 192;
pub(crate) const APFS_NUM_SYMLINKS: usize = 200;
const APFS_INTEGRITY_META_OID: usize = 1024;
const APFS_FEXT_TREE_OID: usize = 1032;
const APFS_FEXT_TREE_TYPE: usize = 1040;
const APFS_TOTAL_BLOCKS_ALLOCED: usize = 224;
const APFS_FS_FLAGS: usize = 264;

const INCOMPAT_CASE_INSENSITIVE: u64 = 0x1;
const INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x8;
const INCOMPAT_SEALED_VOLUME: u64 = 0x20;
const FS_UNENCRYPTED: u64 = 0x1;
const OBJ_STORAGE_MASK: u32 = 0xC000_0000;
const OBJ_PHYSICAL: u32 = 0x4000_0000;
const IM_FLAGS: usize = 36;
const IM_BROKEN_XID: usize = 48;
const APFS_SEAL_BROKEN: u32 = 1;
const OMAP_VAL_NOHEADER: u32 = 0x8;

/// The object map's record sizes: `(oid, xid)` keys, `(flags, size, paddr)` values.
const OMAP_SIZES: FixedSizes = FixedSizes { key: 16, value: 16 };

fn omap_key(oid: u64, xid: u64) -> Vec<u8> {
    [oid.to_le_bytes(), xid.to_le_bytes()].concat()
}

fn omap_cmp(stored: &[u8], wanted: &[u8]) -> Ordering {
    let pair = |bytes: &[u8]| (u64_at(bytes, 0).unwrap_or(0), u64_at(bytes, 8).unwrap_or(0));
    pair(stored).cmp(&pair(wanted))
}

fn omap_tree(root: u64) -> Tree<'static> {
    Tree {
        root,
        fixed: Some(OMAP_SIZES),
        compare: &omap_cmp,
    }
}

/// The block the latest mapping of `oid` in the object map at `root` points to.
fn omap_lookup<S: TreeStore>(store: &mut S, root: u64, oid: u64) -> Result<u64> {
    match omap_tree(root).floor(store, &omap_key(oid, u64::MAX))? {
        Some((key, value)) if u64_at(&key, 0)? == oid => u64_at(&value, 8),
        _ => Err(ApfsError::OmapMiss(oid)),
    }
}

// Reading through the stage: a store that cannot make new nodes.
impl<S: ReadAt + WriteAt> TreeStore for Stage<S> {
    fn read_block(&mut self, paddr: u64) -> Result<Vec<u8>> {
        self.read(paddr)
    }

    fn write_block(&mut self, paddr: u64, block: Vec<u8>) -> Result<()> {
        self.write(paddr, block)
    }

    fn new_node(&mut self) -> Result<NewNode> {
        Err(ApfsError::WriteRefused("this tree was opened to read"))
    }

    fn child_paddr(&mut self, value: &[u8]) -> Result<u64> {
        u64_at(value, 0)
    }
}

/// A tree whose nodes are addressed by block (the object map, the extent-reference tree): new
/// nodes come from the space manager.
pub(crate) struct PhysicalStore<'a, S: ReadAt + WriteAt> {
    pub stage: &'a mut Stage<S>,
    pub spaceman: &'a mut Spaceman,
}

impl<S: ReadAt + WriteAt> TreeStore for PhysicalStore<'_, S> {
    fn read_block(&mut self, paddr: u64) -> Result<Vec<u8>> {
        self.stage.read(paddr)
    }

    fn write_block(&mut self, paddr: u64, block: Vec<u8>) -> Result<()> {
        self.stage.write(paddr, block)
    }

    fn new_node(&mut self) -> Result<NewNode> {
        let stage = &*self.stage;
        let (paddr, _) = self.spaceman.allocate(&mut |block| stage.read(block), 1)?;
        Ok(NewNode { paddr, oid: paddr })
    }

    fn child_paddr(&mut self, value: &[u8]) -> Result<u64> {
        u64_at(value, 0)
    }
}

/// The file-system tree: its nodes have virtual ids, which the volume's object map resolves, and
/// a new node is given the next object id and an object-map record.
pub(crate) struct FsStore<'a, S: ReadAt + WriteAt> {
    pub stage: &'a mut Stage<S>,
    pub spaceman: &'a mut Spaceman,
    pub omap_root: u64,
    pub next_oid: &'a mut u64,
    pub xid: u64,
    pub block_size: u32,
    /// The id of the tree's root when the tree is hashed (a sealed volume's): its nodes' ids
    /// are then counted from it.
    pub hashed_root: Option<u64>,
    /// The id of each hashed node met so far, by block, and the transaction of the volume's
    /// integrity metadata: a node edited in place is given an object-map record at `xid` (see
    /// `FsStore::promote`) when it is not newer than that.
    pub node_oids: &'a mut BTreeMap<u64, u64>,
    pub integrity_xid: u64,
}

impl<S: ReadAt + WriteAt> FsStore<'_, S> {
    /// Before a hashed node is edited in place: make the object map resolve it at this
    /// transaction. The kernel checks a hashed node against the recorded hash only when its
    /// transaction is not newer than the integrity metadata's; one written after the seal broke
    /// is not checked. So the node keeps its block and gets a second record, `(oid, xid)`, with
    /// the first one's flags, size and address. A node made by this writer already has one.
    fn promote(&mut self, paddr: u64) -> Result<()> {
        if self.hashed_root.is_none() {
            return Ok(());
        }
        let Some(&oid) = self.node_oids.get(&paddr) else {
            return Ok(());
        };
        let mut physical = PhysicalStore {
            stage: &mut *self.stage,
            spaceman: &mut *self.spaceman,
        };
        let tree = omap_tree(self.omap_root);
        match tree.floor(&mut physical, &omap_key(oid, u64::MAX))? {
            Some((key, value)) if u64_at(&key, 0)? == oid => {
                if u64_at(&key, 8)? > self.integrity_xid {
                    return Ok(());
                }
                if self.xid <= self.integrity_xid {
                    return Err(ApfsError::WriteRefused(
                        "the container's transaction is not newer than the volume's integrity metadata",
                    ));
                }
                tree.insert(&mut physical, omap_key(oid, self.xid), value)?;
                Ok(())
            }
            _ => Err(ApfsError::OmapMiss(oid)),
        }
    }
}

impl<S: ReadAt + WriteAt> TreeStore for FsStore<'_, S> {
    fn read_block(&mut self, paddr: u64) -> Result<Vec<u8>> {
        self.stage.read(paddr)
    }

    fn write_block(&mut self, paddr: u64, block: Vec<u8>) -> Result<()> {
        self.promote(paddr)?;
        self.stage.write(paddr, block)
    }

    fn new_node(&mut self) -> Result<NewNode> {
        let mut physical = PhysicalStore {
            stage: &mut *self.stage,
            spaceman: &mut *self.spaceman,
        };
        let fresh = physical.new_node()?;
        let oid = *self.next_oid;
        *self.next_oid += 1;
        // A hashed node has no object header, which its object-map record says.
        let flags = if self.hashed_root.is_some() {
            OMAP_VAL_NOHEADER
        } else {
            0
        };
        let value = [
            flags.to_le_bytes().to_vec(),
            self.block_size.to_le_bytes().to_vec(),
            fresh.paddr.to_le_bytes().to_vec(),
        ]
        .concat();
        omap_tree(self.omap_root).insert(&mut physical, omap_key(oid, self.xid), value)?;
        Ok(NewNode {
            paddr: fresh.paddr,
            oid,
        })
    }

    fn child_paddr(&mut self, value: &[u8]) -> Result<u64> {
        let oid = u64_at(value, 0)?.wrapping_add(self.hashed_root.unwrap_or(0));
        let paddr = omap_lookup(&mut *self.stage, self.omap_root, oid)?;
        if self.hashed_root.is_some() {
            self.node_oids.insert(paddr, oid);
        }
        Ok(paddr)
    }

    fn index_value(&mut self, oid: u64) -> Vec<u8> {
        match self.hashed_root {
            // The child's id from the root's, then its hash: zero, as the kernel writes for a
            // child it has just made once the seal is broken.
            Some(root) => [oid.wrapping_sub(root).to_le_bytes().to_vec(), vec![0u8; 32]].concat(),
            None => oid.to_le_bytes().to_vec(),
        }
    }

    fn allows_hashed(&self) -> bool {
        self.hashed_root.is_some()
    }
}

// The file-system tree's store, borrowing the writer's parts one by one so that the tree (a copy
// of a few numbers) and the store can be used together.
macro_rules! fs_store {
    ($writer:ident) => {
        FsStore {
            stage: &mut $writer.stage,
            spaceman: &mut $writer.spaceman,
            omap_root: $writer.volume_omap_root,
            next_oid: &mut $writer.next_oid,
            xid: $writer.xid,
            block_size: $writer.block_size as u32,
            hashed_root: $writer.hashed_root,
            node_oids: &mut $writer.node_oids,
            integrity_xid: $writer.integrity_xid,
        }
    };
}

/// One volume of a container, open for writing.
pub struct ApfsWriter<S: ReadAt + WriteAt = File> {
    stage: Stage<S>,
    block_size: usize,
    /// The blocks holding a copy of the latest container superblock.
    superblocks: Vec<u64>,
    next_oid: u64,
    xid: u64,
    spaceman: Spaceman,
    volume_paddr: u64,
    volume: Vec<u8>,
    volume_omap_root: u64,
    fs_root: u64,
    extentref_root: Option<u64>,
    /// The file-extent tree, where a sealed volume keeps its files' extents.
    fext_root: Option<u64>,
    sealed: bool,
    /// The id of the file-system tree's root, when the tree is hashed.
    hashed_root: Option<u64>,
    integrity_oid: u64,
    /// The transaction of the integrity metadata, and the hashed nodes' ids by block.
    integrity_xid: u64,
    node_oids: BTreeMap<u64, u64>,
    /// Something was changed since open or the last commit.
    modified: bool,
    hashed_names: bool,
    case_insensitive: bool,
    /// Blocks taken since open, and how many the volume counters already include.
    taken_before: u64,
    accounted: u64,
    /// The container's block count, once grown, for the superblock copies.
    grown_to: Option<u64>,
    /// Where the container begins in the source.
    base: u64,
    /// The time stamped on what is created or touched, in nanoseconds since 1970.
    pub now: u64,
}

impl ApfsWriter<File> {
    /// Open volume `index` of the container that begins `base` bytes into the file at `path`.
    pub fn open(path: &Path, base: u64, index: usize) -> Result<ApfsWriter<File>> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|source| ApfsError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        ApfsWriter::open_with(file, base, index)
    }
}

impl<S: ReadAt + WriteAt> ApfsWriter<S> {
    /// Open volume `index` of the container held by `source`, which begins `base` bytes into it.
    pub fn open_with(source: S, base: u64, index: usize) -> Result<ApfsWriter<S>> {
        let io = |source| ApfsError::Io {
            path: "the image source".into(),
            source,
        };
        let mut first = vec![0u8; 4096];
        source.read_exact_at(base, &mut first).map_err(io)?;
        let block_size = container::block_size(&first)? as usize;
        let mut stage = Stage::new(source, base, block_size);

        let block_zero = stage.read(0)?;
        if !verify_object(&block_zero) {
            return Err(ApfsError::Checksum {
                what: "container superblock",
                block: 0,
            });
        }
        let superblock = {
            let mut raw = |paddr: u64| stage.read(paddr);
            container::latest(&block_zero, &mut raw)?
        };
        // Every block that holds the latest superblock: the copies must all change together.
        let mut superblocks = Vec::new();
        let mut next_oid = 0;
        let mut candidates = vec![0u64];
        candidates.extend((0..u64::from(superblock.desc_blocks)).map(|i| superblock.desc_base + i));
        for paddr in candidates {
            let block = stage.read(paddr)?;
            if verify_object(&block)
                && u32_at(&block, 32)? == NX_MAGIC
                && u64_at(&block, 16)? == superblock.xid
            {
                next_oid = next_oid.max(u64_at(&block, NX_NEXT_OID)?);
                superblocks.push(paddr);
            }
        }

        let spaceman = {
            let mut raw = |paddr: u64| stage.read(paddr);
            let (paddr, size) = find_spaceman(&superblock, &mut raw)?;
            Spaceman::load(&mut raw, paddr, size)?
        };

        let container_omap_root = u64_at(&stage.read(superblock.omap_phys)?, 48)?;
        let volume_oid = *superblock
            .fs_oids
            .get(index)
            .ok_or(ApfsError::NoVolume(index))?;
        let volume_paddr = omap_lookup(&mut stage, container_omap_root, volume_oid)?;
        let volume = stage.read(volume_paddr)?;
        if !verify_object(&volume) {
            return Err(ApfsError::Checksum {
                what: "volume superblock",
                block: volume_paddr,
            });
        }
        let magic = u32_at(&volume, 32)?;
        if magic != APSB_MAGIC {
            return Err(ApfsError::NotAVolume(magic));
        }
        let incompat = u64_at(&volume, APFS_INCOMPAT)?;
        let sealed = incompat & INCOMPAT_SEALED_VOLUME != 0;
        if u64_at(&volume, APFS_FS_FLAGS)? & FS_UNENCRYPTED == 0 {
            return Err(ApfsError::Encrypted(index));
        }
        let volume_omap_root = u64_at(&stage.read(u64_at(&volume, APFS_OMAP_OID)?)?, 48)?;
        let fs_root = omap_lookup(
            &mut stage,
            volume_omap_root,
            u64_at(&volume, APFS_ROOT_TREE_OID)?,
        )?;
        let extentref_oid = u64_at(&volume, APFS_EXTENTREF_TREE_OID)?;
        let extentref_root = if extentref_oid == 0 {
            None
        } else if u32_at(&volume, APFS_EXTENTREF_TREE_TYPE)? & OBJ_STORAGE_MASK == OBJ_PHYSICAL {
            Some(extentref_oid)
        } else {
            Some(omap_lookup(&mut stage, volume_omap_root, extentref_oid)?)
        };
        let fext_oid = u64_at(&volume, APFS_FEXT_TREE_OID)?;
        let fext_root = if fext_oid == 0 {
            None
        } else if u32_at(&volume, APFS_FEXT_TREE_TYPE)? & OBJ_STORAGE_MASK == OBJ_PHYSICAL {
            Some(fext_oid)
        } else {
            Some(omap_lookup(&mut stage, volume_omap_root, fext_oid)?)
        };
        let integrity_oid = u64_at(&volume, APFS_INTEGRITY_META_OID)?;
        let hashed_root = if sealed {
            Some(u64_at(&volume, APFS_ROOT_TREE_OID)?)
        } else {
            None
        };
        let integrity_xid = if sealed && integrity_oid != 0 {
            let paddr = omap_lookup(&mut stage, volume_omap_root, integrity_oid)?;
            u64_at(&stage.read(paddr)?, 16)?
        } else {
            0
        };
        let mut node_oids = BTreeMap::new();
        if let Some(root) = hashed_root {
            node_oids.insert(fs_root, root);
        }
        let free = spaceman.free_blocks()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos() as u64);
        Ok(ApfsWriter {
            stage,
            block_size,
            superblocks,
            next_oid,
            xid: superblock.xid,
            spaceman,
            volume_paddr,
            volume,
            volume_omap_root,
            fs_root,
            extentref_root,
            fext_root,
            sealed,
            hashed_root,
            integrity_oid,
            integrity_xid,
            node_oids,
            modified: false,
            hashed_names: incompat
                & (INCOMPAT_CASE_INSENSITIVE | INCOMPAT_NORMALIZATION_INSENSITIVE)
                != 0,
            case_insensitive: incompat & INCOMPAT_CASE_INSENSITIVE != 0,
            taken_before: free,
            accounted: 0,
            grown_to: None,
            base,
            now,
        })
    }

    /// The source, for reading the image back.
    pub fn source(&self) -> &S {
        self.stage.source()
    }

    pub fn into_source(self) -> S {
        self.stage.into_source()
    }

    fn fs_tree(&self) -> Tree<'static> {
        Tree {
            root: self.fs_root,
            fixed: None,
            compare: &fs_key_cmp,
        }
    }

    fn fs_get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let tree = self.fs_tree();
        let mut store = fs_store!(self);
        tree.get(&mut store, key)
    }

    fn fs_put(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        self.modified = true;
        let tree = self.fs_tree();
        let mut store = fs_store!(self);
        tree.insert(&mut store, key, value).map(|_| ())
    }

    fn fs_del(&mut self, key: &[u8]) -> Result<bool> {
        self.modified = true;
        let tree = self.fs_tree();
        let mut store = fs_store!(self);
        tree.remove(&mut store, key)
    }

    /// Every record from `start` on for which `keep` says so, until it says stop.
    fn fs_collect(
        &mut self,
        start: &[u8],
        keep: &mut dyn FnMut(&[u8]) -> Option<bool>,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let tree = self.fs_tree();
        let mut store = fs_store!(self);
        let mut out = Vec::new();
        tree.scan(&mut store, start, &mut |key, value| {
            match keep(key) {
                None => return Ok(false),
                Some(true) => out.push((key.to_vec(), value.to_vec())),
                Some(false) => {}
            }
            Ok(true)
        })?;
        Ok(out)
    }

    fn extentref_put(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        self.modified = true;
        let Some(root) = self.extentref_root else {
            return Ok(());
        };
        let mut store = PhysicalStore {
            stage: &mut self.stage,
            spaceman: &mut self.spaceman,
        };
        Tree {
            root,
            fixed: None,
            compare: &fs_key_cmp,
        }
        .insert(&mut store, key, value)
        .map(|_| ())
    }

    fn extentref_del(&mut self, key: &[u8]) -> Result<()> {
        self.modified = true;
        let Some(root) = self.extentref_root else {
            return Ok(());
        };
        let mut store = PhysicalStore {
            stage: &mut self.stage,
            spaceman: &mut self.spaceman,
        };
        Tree {
            root,
            fixed: None,
            compare: &fs_key_cmp,
        }
        .remove(&mut store, key)
        .map(|_| ())
    }

    fn fext_tree(&self) -> Option<Tree<'static>> {
        self.fext_root.map(|root| Tree {
            root,
            fixed: Some(OMAP_SIZES),
            compare: &omap_cmp,
        })
    }

    fn fext_put(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        self.modified = true;
        let tree = self.fext_tree().ok_or(ApfsError::WriteRefused(
            "the volume has no file-extent tree",
        ))?;
        let mut store = PhysicalStore {
            stage: &mut self.stage,
            spaceman: &mut self.spaceman,
        };
        tree.insert(&mut store, key, value).map(|_| ())
    }

    fn fext_del(&mut self, key: &[u8]) -> Result<()> {
        self.modified = true;
        let Some(tree) = self.fext_tree() else {
            return Ok(());
        };
        let mut store = PhysicalStore {
            stage: &mut self.stage,
            spaceman: &mut self.spaceman,
        };
        tree.remove(&mut store, key).map(|_| ())
    }

    /// The file-extent records of `id`: `(logical, length, physical block)`.
    fn fext_runs(&mut self, id: u64) -> Result<Vec<(u64, u64, u64)>> {
        let Some(tree) = self.fext_tree() else {
            return Ok(Vec::new());
        };
        let mut store = PhysicalStore {
            stage: &mut self.stage,
            spaceman: &mut self.spaceman,
        };
        let mut runs = Vec::new();
        tree.scan(&mut store, &omap_key(id, 0), &mut |key, value| {
            if u64_at(key, 0)? != id {
                return Ok(false);
            }
            runs.push((
                u64_at(key, 8)?,
                u64_at(value, 0)? & 0x00FF_FFFF_FFFF_FFFF,
                u64_at(value, 8)?,
            ));
            Ok(true)
        })?;
        Ok(runs)
    }

    /// Say in the integrity metadata that the seal is broken, as the kernel does at its first
    /// write: `APFS_SEAL_BROKEN` and the transaction it broke at. The recorded root hash stays
    /// the pristine one, and the checksum of the object is made good again.
    fn break_seal(&mut self) -> Result<()> {
        if !self.sealed || self.integrity_oid == 0 {
            return Ok(());
        }
        let paddr = omap_lookup(&mut self.stage, self.volume_omap_root, self.integrity_oid)?;
        let mut block = self.stage.read(paddr)?;
        let flags = u32_at(&block, IM_FLAGS)?;
        if flags & APFS_SEAL_BROKEN != 0 {
            return Ok(());
        }
        block[IM_FLAGS..IM_FLAGS + 4].copy_from_slice(&(flags | APFS_SEAL_BROKEN).to_le_bytes());
        block[IM_BROKEN_XID..IM_BROKEN_XID + 8].copy_from_slice(&self.xid.to_le_bytes());
        seal_object(&mut block);
        self.stage.write(paddr, block)
    }

    /// Make the container `blocks` blocks larger, all of them free (less the few the new
    /// space-manager metadata takes). The new block count reaches the superblock copies and the
    /// image is extended at [`ApfsWriter::commit`]. Refused when the image has other data after
    /// the container, and for what [`Spaceman::grow`] refuses; nothing is changed then.
    pub fn grow(&mut self, blocks: u64) -> Result<()> {
        let old_total = self.spaceman.block_count()?;
        let superblock =
            self.stage
                .read(*self.superblocks.first().ok_or(ApfsError::WriteRefused(
                    "the container has no superblock to update",
                ))?)?;
        if self.grown_to.is_none() && u64_at(&superblock, NX_BLOCK_COUNT)? != old_total {
            return Err(ApfsError::WriteRefused(
                "the container's block count differs from the space manager's",
            ));
        }
        let block_size = self.block_size as u64;
        let old_end = self.base + old_total * block_size;
        let image_len = self.stage.source().len().map_err(|source| ApfsError::Io {
            path: "the image source".into(),
            source,
        })?;
        if image_len > old_end && self.grown_to.is_none() {
            return Err(ApfsError::WriteRefused(
                "the image has other data after the container, which growing would overwrite",
            ));
        }
        let free_before = self.spaceman.free_blocks()?;
        let stage = &self.stage;
        let new_total = self.spaceman.grow(&mut |block| stage.read(block), blocks)?;
        // The volume counts what its own files take, not the space manager's metadata.
        self.taken_before += self.spaceman.free_blocks()? - free_before;
        // Extended now, since file data goes to the new blocks before the commit; nothing
        // names them until then.
        let length = self.base + new_total * block_size;
        self.stage
            .source()
            .set_len(length)
            .map_err(|source| ApfsError::Io {
                path: "the image source".into(),
                source,
            })?;
        self.grown_to = Some(new_total);
        Ok(())
    }

    /// Take `blocks` blocks as a list of runs `(first block, length)`.
    fn allocate_runs(&mut self, blocks: u64) -> Result<Vec<(u64, u64)>> {
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut remaining = blocks;
        while remaining > 0 {
            let stage = &self.stage;
            let (start, length) = self
                .spaceman
                .allocate(&mut |block| stage.read(block), remaining)?;
            remaining -= length;
            match runs.last_mut() {
                Some((first, run)) if *first + *run == start => *run += length,
                _ => runs.push((start, length)),
            }
        }
        Ok(runs)
    }

    fn volume_add(&mut self, offset: usize, delta: i64) -> Result<()> {
        let value = u64_at(&self.volume, offset)?.saturating_add_signed(delta);
        self.volume[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        Ok(())
    }

    fn take_object_id(&mut self) -> Result<u64> {
        let id = u64_at(&self.volume, APFS_NEXT_OBJ_ID)?;
        self.volume[APFS_NEXT_OBJ_ID..APFS_NEXT_OBJ_ID + 8]
            .copy_from_slice(&(id + 1).to_le_bytes());
        Ok(id)
    }

    /// Write everything changed to the image: the allocation bitmaps and space manager, the
    /// volume's counters, the container's next object id, then flush.
    pub fn commit(&mut self) -> Result<()> {
        if self.modified {
            self.break_seal()?;
            self.modified = false;
        }
        for (paddr, block) in self.spaceman.dirty_blocks() {
            self.stage.write(paddr, block)?;
        }
        self.spaceman.clear_dirty();
        let taken = self
            .taken_before
            .saturating_sub(self.spaceman.free_blocks()?);
        if taken != self.accounted {
            let delta = (taken - self.accounted) as i64;
            self.volume_add(APFS_FS_ALLOC_COUNT, delta)?;
            self.volume_add(APFS_TOTAL_BLOCKS_ALLOCED, delta)?;
            self.accounted = taken;
        }
        let mut volume = self.volume.clone();
        seal_object(&mut volume);
        self.stage.write(self.volume_paddr, volume)?;
        for paddr in self.superblocks.clone() {
            let mut block = self.stage.read(paddr)?;
            if let Some(total) = self.grown_to {
                block[NX_BLOCK_COUNT..NX_BLOCK_COUNT + 8].copy_from_slice(&total.to_le_bytes());
            }
            block[NX_NEXT_OID..NX_NEXT_OID + 8].copy_from_slice(&self.next_oid.to_le_bytes());
            seal_object(&mut block);
            self.stage.write(paddr, block)?;
        }
        self.stage.commit()
    }
}
