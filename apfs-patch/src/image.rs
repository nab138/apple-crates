use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::btree::{OnLeaf, walk};
use crate::bytes::u64_at;
use crate::checksum::verify_object;
use crate::container;
use crate::error::{ApfsError, Result};
use crate::fstree::{self, Catalog};
use crate::omap::Omap;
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

/// A raw APFS container image opened read-write.
pub struct ApfsImage {
    file: File,
    path: PathBuf,
    /// Byte offset of the container within `file`. Nonzero when the container is embedded — for
    /// example an APFS image inside an IM4P payload, patched in place without being unwrapped.
    base: u64,
    block_size: u32,
    volume_omap: Omap,
    fs_root: u64,
    sealed: bool,
    encrypted: bool,
}

impl ApfsImage {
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
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|source| ApfsError::Io {
                path: path.to_path_buf(),
                source,
            })?;

        let first = read_at(&mut file, path, base, 4096)?;
        let block_size = container::block_size(&first)?;
        let block_zero = read_at(&mut file, path, base, block_size as usize)?;
        if !verify_object(&block_zero) {
            return Err(ApfsError::Checksum {
                what: "container superblock",
                block: 0,
            });
        }

        // All metadata reads below go through this checksum-verifying block reader.
        let superblock;
        let container_omap;
        let volume;
        let volume_omap;
        {
            let mut read_block =
                |paddr: u64| checked_block(&mut file, path, base, paddr, block_size);
            superblock = container::latest(&block_zero, &mut read_block)?;
            container_omap = Omap::build(&mut read_block, superblock.omap_phys)?;
            let volume_oid = *superblock
                .fs_oids
                .get(index)
                .ok_or(ApfsError::NoVolume(index))?;
            let volume_paddr = container_omap.lookup(volume_oid)?;
            let volume_block = read_block(volume_paddr)?;
            volume = volume::parse(&volume_block)?;
            volume_omap = Omap::build(&mut read_block, volume.omap_phys)?;
        }
        let fs_root = volume_omap.lookup(volume.root_tree_oid)?;

        Ok(ApfsImage {
            file,
            path: path.to_path_buf(),
            base,
            block_size,
            volume_omap,
            fs_root,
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

        let mut runs: Vec<(u64, u64, u64)> = Vec::new(); // (logical, physical_block, length)
        self.walk_fs(&mut |key, value| {
            let (id, kind) = fstree::key_id_and_type(key)?;
            if kind == fstree::TYPE_FILE_EXTENT && id == private_id {
                runs.push(fstree::parse_file_extent(key, value)?);
            }
            Ok(())
        })?;
        runs.sort_by_key(|run| run.0);

        let block_size = u64::from(self.block_size);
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
        let mut out = vec![0u8; len as usize];
        for (file_offset, start, end) in plan {
            let chunk = read_at(
                &mut self.file,
                &self.path,
                self.base + file_offset,
                end - start,
            )?;
            out[start..end].copy_from_slice(&chunk);
        }
        Ok(out)
    }

    /// Overwrite `bytes.len()` bytes of the file starting at `offset`, in place. The file's length
    /// never changes: the range must lie within the file.
    pub fn write_range(&mut self, map: &FileMap, offset: u64, bytes: &[u8]) -> Result<()> {
        let plan = plan_io(&map.extents, offset, bytes.len() as u64, &map.path)?;
        for (file_offset, start, end) in plan {
            write_at(
                &mut self.file,
                &self.path,
                self.base + file_offset,
                &bytes[start..end],
            )?;
        }
        self.file.flush().map_err(|source| ApfsError::Io {
            path: self.path.clone(),
            source,
        })
    }

    // Walk the file-system tree, handing every leaf record to `on_leaf`. Child pointers are virtual
    // object ids resolved through the volume object map.
    fn walk_fs(&mut self, on_leaf: &mut OnLeaf<'_>) -> Result<()> {
        let block_size = self.block_size;
        let base = self.base;
        let path = &self.path;
        let volume_omap = &self.volume_omap;
        let file = &mut self.file;
        let mut read_block = |paddr: u64| checked_block(file, path, base, paddr, block_size);
        walk(
            &mut read_block,
            self.fs_root,
            0, // fs-tree nodes are variable-layout, so the fixed length is unused
            &mut |value| volume_omap.lookup(u64_at(value, 0)?),
            on_leaf,
        )
    }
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
            let file_offset = extent.physical_byte + (from - extent.logical);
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

fn checked_block(
    file: &mut File,
    path: &Path,
    base: u64,
    paddr: u64,
    block_size: u32,
) -> Result<Vec<u8>> {
    let offset = paddr
        .checked_mul(u64::from(block_size))
        .and_then(|within| within.checked_add(base))
        .ok_or(ApfsError::Btree("a block address overflows the image"))?;
    let block = read_at(file, path, offset, block_size as usize)?;
    if !verify_object(&block) {
        return Err(ApfsError::Checksum {
            what: "a metadata node",
            block: paddr,
        });
    }
    Ok(block)
}

fn read_at(file: &mut File, path: &Path, offset: u64, len: usize) -> Result<Vec<u8>> {
    let io = |source| ApfsError::Io {
        path: path.to_path_buf(),
        source,
    };
    file.seek(SeekFrom::Start(offset)).map_err(io)?;
    let mut buffer = vec![0u8; len];
    file.read_exact(&mut buffer).map_err(io)?;
    Ok(buffer)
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
