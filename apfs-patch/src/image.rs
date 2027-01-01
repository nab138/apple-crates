use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::btree::{OnLeaf, walk};
use crate::bytes::u64_at;
use crate::checksum::verify_object;
use crate::container;
use crate::error::{ApfsError, Result};
use crate::fstree::{Catalog, Run};
use crate::omap::Omap;
use crate::source::{ReadAt, Reader};
use crate::volume;

/// One contiguous run of a file's data on disk.
pub struct Extent {
    /// Byte offset of this run within the file.
    pub logical: u64,
    /// Byte offset of this run within the raw image.
    pub physical_byte: u64,
    pub length: u64,
}

/// A file resolved to where its data physically lives. Produced by [`ApfsImage::resolve`] and used to
/// read or overwrite the file without touching any other part of the image.
pub struct FileMap {
    pub path: String,
    pub size: u64,
    extents: Vec<Extent>,
}

impl FileMap {
    pub fn extents(&self) -> &[Extent] {
        &self.extents
    }
}

mod reader;
mod seal;
mod snapshots;
#[cfg(test)]
mod synthetic;
#[cfg(test)]
mod synthetic_snapshots;
mod volumes;
#[cfg(test)]
mod w0;

pub use reader::{DirEntry, FileKind, Stat};
pub use seal::SealReport;
pub use snapshots::rename_root_snapshot;
pub use volumes::{VolumeInfo, VolumeRole};

// What errors call a source that is not a path.
const SOURCE_NAME: &str = "the image source";

/// A raw APFS container image, opened read-write for patching or read-only for reading.
///
/// `S` is where the bytes come from. It is a [`File`] for the path constructors, which are the
/// only ones that can write; the `_with` constructors take any [`ReadAt`] and read only.
pub struct ApfsImage<S: ReadAt = File> {
    reader: Reader<S>,
    /// False for the read-only constructors, whose file handle has no write access either.
    writable: bool,
    /// Whether the read calls follow symbolic links named by a path, default off. When on, a link
    /// anywhere in a path, the last component included, is replaced by its target, which is looked
    /// up from the volume root (so an absolute target means the volume's own `/`) with a budget of
    /// 40 links. When off, a link in the middle of a path is an error and a link at the end is
    /// returned as a link.
    pub follow_symlinks: bool,
    catalog: Option<Catalog>,
    fext_root: Option<u64>,
    fext_physical: bool,
    fext_oid: u64,
    snap_meta_oid: u64,
    snap_meta_physical: bool,
    block_size: u32,
    volume_omap: Omap,
    volume_omap_phys: u64,
    integrity_oid: u64,
    fs_root: u64,
    fs_root_oid: u64,
    sealed: bool,
    encrypted: bool,
}

impl ApfsImage<File> {
    /// Open the first volume of the container at `path`.
    pub fn open(path: &Path) -> Result<ApfsImage> {
        ApfsImage::open_volume_at(path, 0, 0)
    }

    /// Open the first volume of a container that begins `base` bytes into `path`.
    pub fn open_at(path: &Path, base: u64) -> Result<ApfsImage> {
        ApfsImage::open_volume_at(path, base, 0)
    }

    /// Open volume `index` of the container at `path`.
    pub fn open_volume(path: &Path, index: usize) -> Result<ApfsImage> {
        ApfsImage::open_volume_at(path, 0, index)
    }

    /// Open volume `index` of a container that begins `base` bytes into `path`.
    pub fn open_volume_at(path: &Path, base: u64, index: usize) -> Result<ApfsImage> {
        ApfsImage::open_with(path, base, index, true)
    }

    /// Open volume `index` of the container at `path` for reading only: the file is opened without
    /// write access and [`ApfsImage::write_range`] refuses. A sealed volume is accepted, an
    /// encrypted one is refused. [`ApfsImage::volumes`] lists the indexes.
    pub fn open_volume_read_only(path: &Path, index: usize) -> Result<ApfsImage> {
        ApfsImage::open_volume_read_only_at(path, 0, index)
    }

    /// Read-only counterpart of [`ApfsImage::open_volume_at`].
    pub fn open_volume_read_only_at(path: &Path, base: u64, index: usize) -> Result<ApfsImage> {
        ApfsImage::open_with(path, base, index, false)
    }

    fn open_with(path: &Path, base: u64, index: usize, writable: bool) -> Result<ApfsImage> {
        let file = open_file(path, writable)?;
        ApfsImage::from_reader(Reader::new(file, path.to_path_buf(), base), index, writable)
    }

    /// Overwrite `bytes.len()` bytes of the file starting at `offset`, in place. The file's length
    /// never changes: the range must lie within the file.
    pub fn write_range(&mut self, map: &FileMap, offset: u64, bytes: &[u8]) -> Result<()> {
        if !self.writable {
            return Err(ApfsError::ReadOnly(self.reader.path.clone()));
        }
        let plan = plan_io(&map.extents, offset, bytes.len() as u64, &map.path)?;
        for (file_offset, start, end) in plan {
            write_at(
                &mut self.reader.source,
                &self.reader.path,
                self.reader.base + file_offset,
                &bytes[start..end],
            )?;
        }
        self.reader
            .source
            .flush()
            .map_err(|source| self.reader.io(source))?;
        // The read-ahead window may hold what was just overwritten.
        self.reader.forget();
        Ok(())
    }
}

impl<S: ReadAt> ApfsImage<S> {
    /// Open volume `index` of the container held by `source`, for reading only. This is the
    /// constructor for anything that is not a file, such as an image decrypted on demand; the
    /// path constructors are the same thing over a [`File`].
    pub fn open_volume_read_only_with(source: S, index: usize) -> Result<ApfsImage<S>> {
        ApfsImage::open_volume_read_only_with_at(source, 0, index)
    }

    /// Like [`ApfsImage::open_volume_read_only_with`], for a container that begins `base` bytes
    /// into `source`.
    pub fn open_volume_read_only_with_at(
        source: S,
        base: u64,
        index: usize,
    ) -> Result<ApfsImage<S>> {
        let reader = Reader::new(source, PathBuf::from(SOURCE_NAME), base);
        ApfsImage::from_reader(reader, index, false)
    }

    fn from_reader(mut reader: Reader<S>, index: usize, writable: bool) -> Result<ApfsImage<S>> {
        let (block_size, superblock, container_omap) = load_container(&mut reader)?;

        let volume;
        let volume_omap;
        let fext_root;
        {
            let mut read_block = |paddr: u64| checked_block(&mut reader, paddr, block_size);
            let volume_oid = *superblock
                .fs_oids
                .get(index)
                .ok_or(ApfsError::NoVolume(index))?;
            let volume_paddr = container_omap.lookup(volume_oid)?;
            let volume_block = read_block(volume_paddr)?;
            volume = volume::parse(&volume_block)?;
            volume_omap = Omap::build(&mut read_block, volume.omap_phys)?;
            fext_root = if volume.fext_tree_oid == 0 {
                None
            } else if volume.fext_tree_physical {
                Some(volume.fext_tree_oid)
            } else {
                Some(volume_omap.lookup(volume.fext_tree_oid)?)
            };
        }
        if !writable && volume.encrypted {
            return Err(ApfsError::Encrypted(index));
        }
        let fs_root = volume_omap.lookup(volume.root_tree_oid)?;

        Ok(ApfsImage {
            reader,
            writable,
            follow_symlinks: false,
            catalog: None,
            fext_root,
            fext_physical: volume.fext_tree_physical,
            fext_oid: volume.fext_tree_oid,
            snap_meta_oid: volume.snap_meta_tree_oid,
            snap_meta_physical: volume.snap_meta_tree_physical,
            block_size,
            volume_omap,
            volume_omap_phys: volume.omap_phys,
            integrity_oid: volume.integrity_oid,
            fs_root,
            fs_root_oid: volume.root_tree_oid,
            sealed: volume.sealed,
            encrypted: volume.encrypted,
        })
    }

    /// Resolve `path` (relative to the volume root) to its physical extents, refusing anything this
    /// patcher cannot safely overwrite in place.
    pub fn resolve(&mut self, path: &str) -> Result<FileMap> {
        let refuse = |what| ApfsError::Unsupported {
            path: path.to_string(),
            what,
        };
        if self.sealed {
            return Err(refuse("on a sealed volume"));
        }
        if self.encrypted {
            return Err(refuse("on an encrypted volume"));
        }

        let mut catalog = Catalog::new();
        self.walk_fs(&mut |key, value| catalog.insert(key, value))?;
        let (oid, inode) = catalog.resolve(path)?;
        if catalog.compressed(oid, inode) {
            return Err(refuse("decmpfs-compressed"));
        }
        let size = inode
            .size
            .ok_or_else(|| refuse("stored without a data stream"))?;
        let private_id = inode.private_id;

        let runs = catalog.runs(private_id);
        let extents = map_extents(runs, size, self.block_size, path)?;

        Ok(FileMap {
            path: path.to_string(),
            size,
            extents,
        })
    }

    /// Read the whole file.
    pub fn read_all(&mut self, map: &FileMap) -> Result<Vec<u8>> {
        self.read_range(map, 0, map.size)
    }

    /// Read `len` bytes of the file starting at `offset`.
    pub fn read_range(&mut self, map: &FileMap, offset: u64, len: u64) -> Result<Vec<u8>> {
        let plan = plan_io(&map.extents, offset, len, &map.path)?;
        // Every step must lie inside the image before the output buffer is allocated, so a corrupt
        // extent cannot ask for memory the image does not hold.
        let image_len = self.reader.source_len()?;
        for (file_offset, start, end) in &plan {
            let reaches = self
                .reader
                .base
                .checked_add(*file_offset)
                .and_then(|from| from.checked_add((end - start) as u64));
            if reaches.is_none_or(|reaches| reaches > image_len) {
                return Err(ApfsError::PastImage(map.path.clone()));
            }
        }
        let mut out = vec![0u8; len as usize];
        for (file_offset, start, end) in plan {
            // I read file data without the metadata window: extents are long, so they already
            // cost few reads.
            let chunk = self
                .reader
                .read(self.reader.base + file_offset, end - start)?;
            out[start..end].copy_from_slice(&chunk);
        }
        Ok(out)
    }

    // The whole catalog, read once per image: inodes, directory entries, symlink targets and every
    // file's extents (from the file-extent tree on a sealed volume).
    fn catalog(&mut self) -> Result<&Catalog> {
        if self.catalog.is_none() {
            let mut catalog = Catalog::new();
            self.walk_fs(&mut |key, value| catalog.insert(key, value))?;
            self.walk_fext(&mut catalog)?;
            self.catalog = Some(catalog);
        }
        self.catalog
            .as_ref()
            .ok_or(ApfsError::Btree("the catalog was not built"))
    }

    fn walk_fext(&mut self, catalog: &mut Catalog) -> Result<()> {
        let block_size = self.block_size;
        let volume_omap = &self.volume_omap;
        let physical = self.fext_physical;
        let root_oid = self.fext_oid;
        let reader = &mut self.reader;
        let mut read_block = |paddr: u64| checked_block(reader, paddr, block_size);
        match self.fext_root {
            None => Ok(()),
            Some(root) => walk(
                &mut read_block,
                root,
                16, // fext_tree_val is 16 bytes
                &mut |value, hashed| {
                    let child = u64_at(value, 0)?;
                    match (physical, hashed) {
                        (true, _) => Ok(child),
                        (false, true) => volume_omap.lookup(root_oid.saturating_add(child)),
                        (false, false) => volume_omap.lookup(child),
                    }
                },
                // fext_tree_key is { private_id, logical_addr }
                &mut |key, value| catalog.insert_extent(u64_at(key, 0)?, key, value),
            ),
        }
    }

    // Walk the file-system tree, handing every leaf record to `on_leaf`. Child pointers are virtual
    // object ids resolved through the volume object map.
    pub(crate) fn walk_fs(&mut self, on_leaf: &mut OnLeaf<'_>) -> Result<()> {
        let block_size = self.block_size;
        let volume_omap = &self.volume_omap;
        let root_oid = self.fs_root_oid;
        let reader = &mut self.reader;
        let mut read_block = |paddr: u64| checked_block(reader, paddr, block_size);
        walk(
            &mut read_block,
            self.fs_root,
            0, // fs-tree nodes are variable-layout, so the fixed length is unused
            &mut |value, hashed| {
                let child = u64_at(value, 0)?;
                // I found that a hashed node numbers its children from the tree's root id.
                volume_omap.lookup(if hashed {
                    root_oid.saturating_add(child)
                } else {
                    child
                })
            },
            on_leaf,
        )
    }
}

// Turn a file's runs into extents that cover it from byte 0 with no holes.
fn map_extents(mut runs: Vec<Run>, size: u64, block_size: u32, path: &str) -> Result<Vec<Extent>> {
    let refuse = |what| ApfsError::Unsupported {
        path: path.to_string(),
        what,
    };
    runs.sort_by_key(|run| run.0);
    let block_size = u64::from(block_size);
    let mut extents = Vec::with_capacity(runs.len());
    let mut covered: u64 = 0;
    for (logical, physical_block, length) in runs {
        if logical != covered {
            return Err(refuse("sparse, or has overlapping extents"));
        }
        if physical_block == 0 {
            return Err(refuse("sparse (a hole with no backing blocks)"));
        }
        let physical_byte = physical_block
            .checked_mul(block_size)
            .ok_or_else(|| refuse("mapped past the end of a 64-bit image"))?;
        covered = covered
            .checked_add(length)
            .ok_or_else(|| refuse("mapped past the end of a 64-bit image"))?;
        extents.push(Extent {
            logical,
            physical_byte,
            length,
        });
    }
    if covered < size {
        return Err(refuse(
            "stored inline or truncated (extents do not cover the file)",
        ));
    }
    Ok(extents)
}

fn open_file(path: &Path, writable: bool) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(writable)
        .open(path)
        .map_err(|source| ApfsError::Io {
            path: path.to_path_buf(),
            source,
        })
}

// Read the container superblock and object map: the block size, the latest checkpoint and the
// container's object map, which finds the volume superblocks.
fn load_container<S: ReadAt>(reader: &mut Reader<S>) -> Result<(u32, container::Superblock, Omap)> {
    let base = reader.base;
    let first = reader.read(base, 4096)?;
    let block_size = container::block_size(&first)?;
    let block_zero = reader.read(base, block_size as usize)?;
    if !verify_object(&block_zero) {
        return Err(ApfsError::Checksum {
            what: "container superblock",
            block: 0,
        });
    }
    // The checkpoint descriptor area has unwritten (zeroed) slots; `latest` checks each block
    // itself and skips the invalid ones, so it reads them unchecked — a checked read would raise
    // a checksum error on a hole instead of letting `latest` pass over it.
    let superblock = {
        let mut raw = |paddr: u64| raw_block(reader, paddr, block_size);
        container::latest(&block_zero, &mut raw)?
    };
    let mut read_block = |paddr: u64| checked_block(reader, paddr, block_size);
    let container_omap = Omap::build(&mut read_block, superblock.omap_phys)?;
    Ok((block_size, superblock, container_omap))
}

// One scattered access: (image offset, start, end), where start/end index the caller's buffer.
type IoStep = (u64, usize, usize);

// Turn a file range into a list of reads/writes against the extents. Pure arithmetic, so it is
// unit-tested directly.
fn plan_io(extents: &[Extent], offset: u64, len: u64, path: &str) -> Result<Vec<IoStep>> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| ApfsError::WriteRange {
            path: path.to_string(),
            offset,
            len: len as usize,
        })?;
    let mut plan = Vec::new();
    let mut reached: u64 = 0;
    for extent in extents {
        let extent_end =
            extent
                .logical
                .checked_add(extent.length)
                .ok_or_else(|| ApfsError::WriteRange {
                    path: path.to_string(),
                    offset,
                    len: len as usize,
                })?;
        let from = offset.max(extent.logical);
        let to = end.min(extent_end);
        if from < to {
            let file_offset = extent
                .physical_byte
                .checked_add(from - extent.logical)
                .ok_or_else(|| ApfsError::WriteRange {
                    path: path.to_string(),
                    offset,
                    len: len as usize,
                })?;
            plan.push((
                file_offset,
                (from - offset) as usize,
                (to - offset) as usize,
            ));
            reached += to - from;
        }
    }
    if reached != len {
        return Err(ApfsError::WriteRange {
            path: path.to_string(),
            offset,
            len: len as usize,
        });
    }
    Ok(plan)
}

/// Read block `paddr` without verifying its checksum. The caller checks what it must: metadata
/// nodes through [`checked_block`], checkpoint descriptors (which include zeroed holes) directly.
pub(crate) fn raw_block<S: ReadAt>(
    reader: &mut Reader<S>,
    paddr: u64,
    block_size: u32,
) -> Result<Vec<u8>> {
    let offset = paddr
        .checked_mul(u64::from(block_size))
        .and_then(|within| within.checked_add(reader.base))
        .ok_or(ApfsError::Btree("a block address overflows the image"))?;
    reader.read_cached(offset, block_size as usize)
}

fn checked_block<S: ReadAt>(
    reader: &mut Reader<S>,
    paddr: u64,
    block_size: u32,
) -> Result<Vec<u8>> {
    let block = raw_block(reader, paddr, block_size)?;
    if !headerless_node(&block) && !verify_object(&block) {
        return Err(ApfsError::Checksum {
            what: "a metadata node",
            block: paddr,
        });
    }
    Ok(block)
}

// A sealed volume's tree nodes carry no object header (BTNODE_NOHEADER): the 32 bytes where the
// checksum would be are zero, because the seal hashes the node from its parent instead. I do not
// check those hashes, so such a node is read without a checksum.
fn headerless_node(block: &[u8]) -> bool {
    const BTNODE_NOHEADER: u16 = 0x0010;
    let flags = block
        .get(32..34)
        .map_or(0, |flags| u16::from_le_bytes([flags[0], flags[1]]));
    flags & BTNODE_NOHEADER != 0 && block.iter().take(32).all(|byte| *byte == 0)
}

fn write_at(file: &mut File, path: &Path, offset: u64, bytes: &[u8]) -> Result<()> {
    let io = |source| ApfsError::Io {
        path: path.to_path_buf(),
        source,
    };
    file.seek(SeekFrom::Start(offset)).map_err(io)?;
    file.write_all(bytes).map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extent(logical: u64, physical_byte: u64, length: u64) -> Extent {
        Extent {
            logical,
            physical_byte,
            length,
        }
    }

    #[test]
    fn plan_spans_two_extents() {
        // File bytes 0..100 at image 1000, 100..250 at image 5000.
        let extents = [extent(0, 1000, 100), extent(100, 5000, 150)];
        // Read 80..160 (crosses the boundary at 100).
        let plan = plan_io(&extents, 80, 80, "f").unwrap();
        assert_eq!(plan, vec![(1080, 0, 20), (5000, 20, 80)]);
    }

    #[test]
    fn plan_within_one_extent() {
        let extents = [extent(0, 4096, 743_056)];
        let plan = plan_io(&extents, 0x1000, 4, "f").unwrap();
        assert_eq!(plan, vec![(4096 + 0x1000, 0, 4)]);
    }

    #[test]
    fn plan_past_the_end_errors() {
        let extents = [extent(0, 4096, 100)];
        assert!(plan_io(&extents, 50, 100, "f").is_err());
    }
}
