//! Creating, replacing, removing and renaming entries.

use super::{APFS_NUM_DIRECTORIES, APFS_NUM_FILES, APFS_NUM_SYMLINKS, ApfsWriter};
use crate::bytes::{u16_at, u32_at, u64_at};
use crate::error::{ApfsError, Result};
use crate::fsrec::{
    DT_DIR, DT_LNK, DT_REG, NewInode, TYPE_DSTREAM_ID, TYPE_FILE_EXTENT, TYPE_PHYS_EXTENT,
    TYPE_SIBLING_LINK, drec_key, drec_value, file_extent_key, file_extent_value, inode_key,
    inode_value, key_head, name_field, sibling_link_key, sibling_link_value, sibling_map_key,
    with_field, xattr_key, xattr_value,
};
use crate::source::{ReadAt, WriteAt};

const ROOT_DIR: u64 = 2;
const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;
const SYMLINK_XATTR: &str = "com.apple.fs.symlink";
const NAME_MAX: usize = 255;
// A j_phys_ext_val kind: a newly allocated extent.
const KIND_NEW: u64 = 1;
const TYPE_FILE_INFO: u64 = 13;
const ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;

// Inode value fields: the parent, the times, the child or link count, the mode.
const INODE_PARENT: usize = 0;
const INODE_MTIME: usize = 24;
const INODE_CTIME: usize = 32;
const INODE_NLINK: usize = 56;
const INODE_MODE: usize = 80;

fn components(path: &str) -> Result<Vec<&str>> {
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    if parts
        .iter()
        .any(|part| matches!(*part, "." | "..") || part.contains('\0'))
    {
        return Err(ApfsError::WriteRefused(
            "a path may not hold `.`, `..` or a NUL",
        ));
    }
    Ok(parts)
}

fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(ApfsError::WriteRefused("a name must be 1 to 255 bytes"));
    }
    Ok(())
}

/// An entry found by name.
pub(super) struct Entry {
    pub(super) id: u64,
    kind: u16,
    record: Vec<u8>,
    inode: Vec<u8>,
}

impl Entry {
    fn mode(&self) -> Result<u16> {
        u16_at(&self.inode, INODE_MODE)
    }

    fn is_dir(&self) -> Result<bool> {
        Ok(self.mode()? & S_IFMT == S_IFDIR)
    }
}

impl<S: ReadAt + WriteAt> ApfsWriter<S> {
    pub(super) fn child(&mut self, parent: u64, name: &str) -> Result<Option<Entry>> {
        let key = drec_key(parent, name, self.hashed_names, self.case_insensitive);
        let Some(record) = self.fs_get(&key)? else {
            return Ok(None);
        };
        let id = u64_at(&record, 0)?;
        let kind = u16_at(&record, 16)? & 0xF;
        let inode = self
            .fs_get(&inode_key(id))?
            .ok_or_else(|| ApfsError::NotFound(name.to_string()))?;
        Ok(Some(Entry {
            id,
            kind,
            record,
            inode,
        }))
    }

    // The directory a path's parent is, and the last name.
    fn parent_of<'p>(&mut self, path: &'p str) -> Result<(u64, &'p str)> {
        let mut parts = components(path)?;
        let name = parts
            .pop()
            .ok_or(ApfsError::WriteRefused("the volume root has no parent"))?;
        check_name(name)?;
        let mut directory = ROOT_DIR;
        for part in parts {
            let entry = self
                .child(directory, part)?
                .ok_or_else(|| ApfsError::NotFound(path.to_string()))?;
            if !entry.is_dir()? {
                return Err(ApfsError::WrongKind {
                    path: path.to_string(),
                    found: "not a directory",
                    expected: "a directory",
                });
            }
            directory = entry.id;
        }
        Ok((directory, name))
    }

    // Add `delta` to a directory's child count and stamp its times.
    fn touch_directory(&mut self, id: u64, delta: i32) -> Result<()> {
        let mut inode = self
            .fs_get(&inode_key(id))?
            .ok_or(ApfsError::Btree("a directory has no inode"))?;
        let count = u32_at(&inode, INODE_NLINK)?.wrapping_add_signed(delta);
        inode[INODE_NLINK..INODE_NLINK + 4].copy_from_slice(&count.to_le_bytes());
        for at in [INODE_MTIME, INODE_CTIME] {
            inode[at..at + 8].copy_from_slice(&self.now.to_le_bytes());
        }
        self.fs_put(inode_key(id), inode)
    }

    fn add_entry(
        &mut self,
        parent: u64,
        name: &str,
        spec: NewInode<'_>,
        kind: u16,
        counter: usize,
    ) -> Result<()> {
        let id = spec.private_id;
        self.fs_put(inode_key(id), inode_value(&spec))?;
        let key = drec_key(parent, name, self.hashed_names, self.case_insensitive);
        self.fs_put(key, drec_value(id, self.now, kind))?;
        self.touch_directory(parent, 1)?;
        self.volume_add(counter, 1)
    }

    fn spec<'a>(
        &mut self,
        parent: u64,
        name: &'a str,
        mode: u16,
        size: Option<u64>,
        allocated: u64,
    ) -> Result<NewInode<'a>> {
        Ok(NewInode {
            parent_id: parent,
            private_id: self.take_object_id()?,
            mode,
            uid: 0,
            gid: 0,
            nlink: u32::from(mode & S_IFMT != S_IFDIR),
            time: self.now,
            name,
            size,
            allocated,
        })
    }

    /// Make a directory at `path`, whose parent exists.
    pub fn create_directory(&mut self, path: &str, mode: u32) -> Result<()> {
        let (parent, name) = self.parent_of(path)?;
        if self.child(parent, name)?.is_some() {
            return Err(ApfsError::WriteRefused("the name is taken"));
        }
        let spec = self.spec(parent, name, S_IFDIR | (mode & 0o7777) as u16, None, 0)?;
        self.add_entry(parent, name, spec, DT_DIR, APFS_NUM_DIRECTORIES)
    }

    /// Make a symbolic link at `path` to `target`; replaces a file or link already there.
    pub fn symlink(&mut self, path: &str, target: &str) -> Result<()> {
        let (parent, name) = self.parent_of(path)?;
        self.drop_existing(parent, name)?;
        let spec = self.spec(parent, name, S_IFLNK | 0o755, None, 0)?;
        let id = spec.private_id;
        self.add_entry(parent, name, spec, DT_LNK, APFS_NUM_SYMLINKS)?;
        let mut data = target.as_bytes().to_vec();
        data.push(0);
        self.fs_put(xattr_key(id, SYMLINK_XATTR), xattr_value(&data))
    }

    /// Make the file `path` with `contents`, replacing a file or link there. The data goes to
    /// newly allocated blocks; what it replaces stays allocated.
    pub fn create_file(&mut self, path: &str, contents: &[u8], mode: u32) -> Result<()> {
        let (parent, name) = self.parent_of(path)?;
        self.drop_existing(parent, name)?;
        let block = self.block_size as u64;
        let blocks = (contents.len() as u64).div_ceil(block);
        let runs = if blocks == 0 {
            Vec::new()
        } else {
            self.allocate_runs(blocks)?
        };
        let spec = self.spec(
            parent,
            name,
            S_IFREG | (mode & 0o7777) as u16,
            Some(contents.len() as u64),
            blocks * block,
        )?;
        let id = spec.private_id;
        let mut logical = 0u64;
        for (start, length) in runs {
            let bytes = length * block;
            let from = (logical as usize).min(contents.len());
            let to = ((logical + bytes) as usize).min(contents.len());
            let mut data = contents[from..to].to_vec();
            data.resize(bytes as usize, 0);
            self.stage.write_through(start, &data)?;
            if self.sealed {
                // A sealed volume keeps extents in the file-extent tree, not the file-system tree.
                let value = [bytes.to_le_bytes(), start.to_le_bytes()].concat();
                self.fext_put(super::omap_key(id, logical), value)?;
            } else {
                self.fs_put(
                    file_extent_key(id, logical),
                    file_extent_value(bytes, start),
                )?;
            }
            self.extentref_put(
                key_head(start, TYPE_PHYS_EXTENT).to_vec(),
                phys_extent_value(length, id),
            )?;
            logical += bytes;
        }
        // The data stream's reference count, which the kernel keeps for every file with data.
        self.fs_put(
            key_head(id, TYPE_DSTREAM_ID).to_vec(),
            1u32.to_le_bytes().to_vec(),
        )?;
        self.add_entry(parent, name, spec, DT_REG, APFS_NUM_FILES)?;
        if self.sealed {
            // The kernel gives every file it creates on a sealed volume a sibling link and map.
            let sibling = self.take_object_id()?;
            self.fs_put(
                sibling_link_key(id, sibling),
                sibling_link_value(parent, name),
            )?;
            self.fs_put(sibling_map_key(sibling), id.to_le_bytes().to_vec())?;
        }
        Ok(())
    }

    // Remove what is at `parent/name` before a create takes its place. Directories are refused.
    fn drop_existing(&mut self, parent: u64, name: &str) -> Result<()> {
        match self.child(parent, name)? {
            None => Ok(()),
            Some(entry) if entry.is_dir()? => {
                Err(ApfsError::WriteRefused("a directory is in the way"))
            }
            Some(entry) => self.remove_entry(parent, name, entry),
        }
    }

    /// Forget the data hashes of the file at `path` (its file-info records), after its bytes were
    /// overwritten in place: a sealed volume's hashes of them would no longer match. The kernel
    /// deletes them the same way when it writes a file. False when there was no such record.
    pub fn drop_data_hashes(&mut self, path: &str) -> Result<bool> {
        let (parent, name) = self.parent_of(path)?;
        let entry = self
            .child(parent, name)?
            .ok_or_else(|| ApfsError::NotFound(path.to_string()))?;
        let id = entry.id;
        let records = self.fs_collect(&key_head(id, 0), &mut |key| {
            let head = u64_at(key, 0).ok()?;
            (head & ID_MASK == id).then_some(head >> 60 == TYPE_FILE_INFO)
        })?;
        for (key, _) in &records {
            self.fs_del(key)?;
        }
        Ok(!records.is_empty())
    }

    /// Remove the file, link or empty directory at `path`. False when there is nothing there.
    pub fn remove(&mut self, path: &str) -> Result<bool> {
        let (parent, name) = self.parent_of(path)?;
        match self.child(parent, name)? {
            None => Ok(false),
            Some(entry) => self.remove_entry(parent, name, entry).map(|()| true),
        }
    }

    fn remove_entry(&mut self, parent: u64, name: &str, entry: Entry) -> Result<()> {
        let directory = entry.is_dir()?;
        if directory && u32_at(&entry.inode, INODE_NLINK)? != 0 {
            return Err(ApfsError::WriteRefused("the directory is not empty"));
        }
        if !directory && u32_at(&entry.inode, INODE_NLINK)? > 1 {
            return Err(ApfsError::WriteRefused(
                "a file with several hard links is not removed",
            ));
        }
        let id = entry.id;
        let key = drec_key(parent, name, self.hashed_names, self.case_insensitive);
        self.fs_del(&key)?;
        // Every record the object owns: its inode, extended attributes and extents.
        let records = self.fs_collect(&key_head(id, 0), &mut |key| {
            (u64_at(key, 0).ok()? & ID_MASK == id).then_some(true)
        })?;
        for (key, value) in records {
            if u64_at(&key, 0)? >> 60 == TYPE_SIBLING_LINK {
                self.fs_del(&sibling_map_key(u64_at(&key, 8)?))?;
            }
            if u64_at(&key, 0)? >> 60 == TYPE_FILE_EXTENT {
                let physical = u64_at(&value, 8)?;
                self.extentref_del(&key_head(physical, TYPE_PHYS_EXTENT))?;
            }
            self.fs_del(&key)?;
        }
        for (logical, _, physical) in self.fext_runs(id)? {
            self.extentref_del(&key_head(physical, TYPE_PHYS_EXTENT))?;
            self.fext_del(&super::omap_key(id, logical))?;
        }
        self.touch_directory(parent, -1)?;
        let counter = match entry.kind {
            DT_DIR => APFS_NUM_DIRECTORIES,
            DT_LNK => APFS_NUM_SYMLINKS,
            _ => APFS_NUM_FILES,
        };
        self.volume_add(counter, -1)
    }

    /// Move `from` to `to`, replacing a file or link there. A directory can be moved, not
    /// replaced, and not into itself.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let (from_parent, from_name) = self.parent_of(from)?;
        let (to_parent, to_name) = self.parent_of(to)?;
        let entry = self
            .child(from_parent, from_name)?
            .ok_or_else(|| ApfsError::NotFound(from.to_string()))?;
        let (source, target) = (components(from)?.join("/"), components(to)?.join("/"));
        if source == target {
            return Ok(());
        }
        if target.starts_with(&format!("{source}/")) {
            return Err(ApfsError::WriteRefused(
                "a directory cannot move into itself",
            ));
        }
        self.drop_existing(to_parent, to_name)?;
        let old_key = drec_key(
            from_parent,
            from_name,
            self.hashed_names,
            self.case_insensitive,
        );
        self.fs_del(&old_key)?;
        let new_key = drec_key(to_parent, to_name, self.hashed_names, self.case_insensitive);
        self.fs_put(new_key, entry.record.clone())?;

        let mut inode = with_field(&entry.inode, name_field(to_name))?;
        inode[INODE_PARENT..INODE_PARENT + 8].copy_from_slice(&to_parent.to_le_bytes());
        for at in [INODE_MTIME, INODE_CTIME] {
            inode[at..at + 8].copy_from_slice(&self.now.to_le_bytes());
        }
        self.fs_put(inode_key(entry.id), inode)?;
        // A sealed volume's sibling link names the parent and the name too.
        let id = entry.id;
        let links = self.fs_collect(&key_head(id, 0), &mut |key| {
            let head = u64_at(key, 0).ok()?;
            (head & ID_MASK == id).then_some(head >> 60 == TYPE_SIBLING_LINK)
        })?;
        for (key, _) in links {
            self.fs_put(key, sibling_link_value(to_parent, to_name))?;
        }
        if from_parent != to_parent {
            self.touch_directory(from_parent, -1)?;
            self.touch_directory(to_parent, 1)?;
        }
        Ok(())
    }
}

// j_phys_ext_val: the length in blocks with its kind above, the owning object, a reference count.
fn phys_extent_value(blocks: u64, owner: u64) -> Vec<u8> {
    let mut value = (blocks | KIND_NEW << 60).to_le_bytes().to_vec();
    value.extend(owner.to_le_bytes());
    value.extend(1i32.to_le_bytes());
    value
}
