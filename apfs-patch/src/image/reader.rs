use crate::decmpfs::{self, Header};
use crate::error::{ApfsError, Result};
use crate::fstree::{Catalog, Inode, ROOT_DIR_INO, Xattr};
use crate::image::{ApfsImage, FileMap, map_extents};
use crate::source::ReadAt;

// A path may pass through this many symbolic links before it counts as a loop.
const SYMLINK_LIMIT: usize = 40;
// The most one read call returns, so a corrupt size cannot ask for an absurd buffer.
const READ_LIMIT: u64 = 1 << 32;

// st_mode type bits.
const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

/// What an inode is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    File,
    Directory,
    Symlink,
    /// A device, FIFO or socket.
    Other,
}

impl FileKind {
    fn from_mode(mode: u16) -> FileKind {
        match mode & S_IFMT {
            S_IFREG => FileKind::File,
            S_IFDIR => FileKind::Directory,
            S_IFLNK => FileKind::Symlink,
            _ => FileKind::Other,
        }
    }

    fn describe(self) -> &'static str {
        match self {
            FileKind::File => "a regular file",
            FileKind::Directory => "a directory",
            FileKind::Symlink => "a symbolic link",
            FileKind::Other => "a special file",
        }
    }
}

/// What [`ApfsImage::stat`] knows about a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    pub kind: FileKind,
    /// The data size; for a symbolic link, the length of its target.
    pub size: u64,
    /// The whole `st_mode`, file type bits included.
    pub mode: u16,
    /// The link count of a file; for a directory, the number of entries in it.
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    /// The data is decmpfs-compressed, so `size` is the uncompressed size; reading returns the
    /// decompressed content.
    pub compressed: bool,
    /// The decmpfs type number of a compressed file (3 and 4 zlib, 7 and 8 LZVN, 11 and 12 LZFSE),
    /// when its attribute says.
    pub decmpfs_type: Option<u32>,
}

/// One entry of a directory, as [`ApfsImage::read_dir`] lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub kind: FileKind,
}

fn kind_of(inode: &Inode) -> FileKind {
    FileKind::from_mode(inode.mode)
}

// Walk `path` from the root. `.` is skipped and `..` goes up. A link in the middle of the path is
// followed when `follow` is set and is an error otherwise; the last component is followed only
// when `follow_last` is set.
fn lookup(catalog: &Catalog, path: &str, follow: bool, follow_last: bool) -> Result<u64> {
    let mut pending: Vec<String> = path
        .split('/')
        .filter(|part| !part.is_empty())
        .map(String::from)
        .rev()
        .collect();
    let mut current = ROOT_DIR_INO;
    let mut parents: Vec<u64> = Vec::new();
    let mut links = 0;
    while let Some(component) = pending.pop() {
        if component == "." {
            continue;
        }
        if component == ".." {
            current = parents.pop().unwrap_or(ROOT_DIR_INO);
            continue;
        }
        let directory = catalog
            .inode(current)
            .ok_or_else(|| ApfsError::NotFound(path.to_string()))?;
        if kind_of(directory) != FileKind::Directory {
            return Err(ApfsError::WrongKind {
                path: path.to_string(),
                found: kind_of(directory).describe(),
                expected: "a directory",
            });
        }
        let child = catalog
            .child(current, &component)
            .ok_or_else(|| ApfsError::NotFound(path.to_string()))?;
        let node = catalog
            .inode(child)
            .ok_or_else(|| ApfsError::NotFound(path.to_string()))?;
        let last = pending.is_empty();
        if kind_of(node) == FileKind::Symlink && (if last { follow_last } else { true }) {
            if !follow && !last {
                return Err(ApfsError::WrongKind {
                    path: path.to_string(),
                    found: "a symbolic link",
                    expected: "a directory (symbolic links are not followed)",
                });
            }
            links += 1;
            if links > SYMLINK_LIMIT {
                return Err(ApfsError::SymlinkLoop {
                    path: path.to_string(),
                    limit: SYMLINK_LIMIT,
                });
            }
            let target = catalog
                .symlink_target(child)
                .ok_or_else(|| ApfsError::SymlinkTarget(path.to_string()))?;
            let target = String::from_utf8_lossy(target).into_owned();
            if target.starts_with('/') {
                current = ROOT_DIR_INO;
                parents.clear();
            }
            pending.extend(
                target
                    .split('/')
                    .filter(|part| !part.is_empty())
                    .map(String::from)
                    .rev(),
            );
        } else {
            parents.push(current);
            current = child;
        }
    }
    Ok(current)
}

impl<S: ReadAt> ApfsImage<S> {
    fn node(&mut self, path: &str, follow_last: bool) -> Result<u64> {
        let follow = self.follow_symlinks;
        lookup(self.catalog()?, path, follow, follow_last && follow)
    }

    /// Describe `path`. With [`ApfsImage::follow_symlinks`] off a final symbolic link is described
    /// itself, like `lstat`.
    pub fn stat(&mut self, path: &str) -> Result<Stat> {
        let oid = self.node(path, true)?;
        let catalog = self.catalog()?;
        let inode = catalog
            .inode(oid)
            .ok_or_else(|| ApfsError::NotFound(path.to_string()))?;
        let kind = kind_of(inode);
        let compressed = catalog.compressed(oid, inode);
        let size = match (kind, compressed) {
            (FileKind::Symlink, _) => catalog.symlink_target(oid).map_or(0, |t| t.len() as u64),
            (_, true) => inode.uncompressed_size,
            (_, false) => inode.size.unwrap_or(0),
        };
        Ok(Stat {
            kind,
            size,
            mode: inode.mode,
            nlink: inode.nlink,
            uid: inode.uid,
            gid: inode.gid,
            compressed,
            decmpfs_type: catalog.decmpfs_kind(oid),
        })
    }

    /// List the directory at `path`, sorted by name. `.` and `..` are not stored by APFS and are
    /// not listed.
    pub fn read_dir(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        let oid = self.node(path, true)?;
        let catalog = self.catalog()?;
        let inode = catalog
            .inode(oid)
            .ok_or_else(|| ApfsError::NotFound(path.to_string()))?;
        if kind_of(inode) != FileKind::Directory {
            return Err(ApfsError::WrongKind {
                path: path.to_string(),
                found: kind_of(inode).describe(),
                expected: "a directory",
            });
        }
        Ok(catalog
            .children(oid)
            .into_iter()
            .map(|(name, child)| DirEntry {
                name: name.to_string(),
                kind: catalog.inode(child).map_or(FileKind::Other, kind_of),
            })
            .collect())
    }

    /// The target of the symbolic link at `path`, as stored. The link itself is never followed,
    /// whatever [`ApfsImage::follow_symlinks`] says.
    pub fn read_link(&mut self, path: &str) -> Result<String> {
        let oid = self.node(path, false)?;
        let catalog = self.catalog()?;
        let inode = catalog
            .inode(oid)
            .ok_or_else(|| ApfsError::NotFound(path.to_string()))?;
        if kind_of(inode) != FileKind::Symlink {
            return Err(ApfsError::WrongKind {
                path: path.to_string(),
                found: kind_of(inode).describe(),
                expected: "a symbolic link",
            });
        }
        catalog
            .symlink_target(oid)
            .map(|target| String::from_utf8_lossy(target).into_owned())
            .ok_or_else(|| ApfsError::SymlinkTarget(path.to_string()))
    }

    /// Read a whole regular file. A decmpfs-compressed file is decompressed, so the bytes are its
    /// logical content (the length [`ApfsImage::stat`] reports); one with a type this crate does
    /// not decode fails with [`ApfsError::UnsupportedCompression`]. A sparse file is refused with an
    /// [`ApfsError::Unsupported`].
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>> {
        match self.content(path)? {
            Content::Plain(map) => self.read_range(&map, 0, map.size),
            Content::Compressed { attr, fork } => self.decompress(path, attr, fork),
        }
    }

    /// Read `len` bytes of the regular file at `path` starting at `offset`; the range must lie
    /// inside the file. A compressed file is decompressed whole, then sliced.
    pub fn read_file_range(&mut self, path: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
        match self.content(path)? {
            Content::Plain(map) => self.read_range(&map, offset, len),
            Content::Compressed { attr, fork } => {
                let whole = self.decompress(path, attr, fork)?;
                let outside = || ApfsError::WriteRange {
                    path: path.to_string(),
                    offset,
                    len: len as usize,
                };
                let end = offset.checked_add(len).ok_or_else(outside)?;
                usize::try_from(offset)
                    .ok()
                    .zip(usize::try_from(end).ok())
                    .and_then(|(from, to)| whole.get(from..to))
                    .map(<[u8]>::to_vec)
                    .ok_or_else(outside)
            }
        }
    }

    /// Resolve an uncompressed regular file to its extents for reading, on any volume that was
    /// opened. A compressed file has no extents of its own and is refused.
    pub fn file_map(&mut self, path: &str) -> Result<FileMap> {
        match self.content(path)? {
            Content::Plain(map) => Ok(map),
            Content::Compressed { .. } => Err(ApfsError::Unsupported {
                path: path.to_string(),
                what: "decmpfs-compressed (it has no extents of its own; use read_file)",
            }),
        }
    }

    // Where a regular file's bytes are, without reading them.
    fn content(&mut self, path: &str) -> Result<Content> {
        let oid = self.node(path, true)?;
        let block_size = self.block_size;
        let catalog = self.catalog()?;
        let refuse = |what| ApfsError::Unsupported {
            path: path.to_string(),
            what,
        };
        let inode = catalog
            .inode(oid)
            .ok_or_else(|| ApfsError::NotFound(path.to_string()))?;
        if kind_of(inode) != FileKind::File {
            return Err(ApfsError::WrongKind {
                path: path.to_string(),
                found: kind_of(inode).describe(),
                expected: "a regular file",
            });
        }
        if catalog.compressed(oid, inode) {
            let stored = |xattr: &Xattr| match xattr {
                Xattr::Embedded(bytes) => Ok(Stored::Inline(bytes.clone())),
                Xattr::Stream { id, size } => {
                    stream_map(catalog, *id, *size, block_size, path).map(Stored::Stream)
                }
            };
            let attr = catalog
                .decmpfs(oid)
                .ok_or_else(|| refuse("flagged compressed without a decmpfs attribute"))
                .and_then(stored)?;
            let fork = catalog.fork(oid).map(stored).transpose()?;
            return Ok(Content::Compressed { attr, fork });
        }
        let runs = catalog.runs(inode.private_id);
        // An inode with no data stream at all is an empty file, as long as nothing is mapped.
        let size = match (inode.size, runs.is_empty()) {
            (Some(size), _) => size,
            (None, true) => 0,
            (None, false) => return Err(refuse("stored without a data stream")),
        };
        if size > READ_LIMIT {
            return Err(refuse("larger than the 4 GiB one read returns"));
        }
        let extents = map_extents(runs, size, block_size, path)?;
        Ok(Content::Plain(FileMap {
            path: path.to_string(),
            size,
            extents,
        }))
    }

    fn stored(&mut self, stored: Stored) -> Result<Vec<u8>> {
        match stored {
            Stored::Inline(bytes) => Ok(bytes),
            Stored::Stream(map) => self.read_range(&map, 0, map.size),
        }
    }

    fn decompress(&mut self, path: &str, attr: Stored, fork: Option<Stored>) -> Result<Vec<u8>> {
        let attr = self.stored(attr)?;
        let header = Header::parse(path, &attr)?;
        let fork = match (header.in_fork, fork) {
            (true, Some(fork)) => Some(self.stored(fork)?),
            _ => None,
        };
        decmpfs::decode(path, &attr, fork.as_deref())
    }
}

// Where an extended attribute's bytes are once the catalog has been consulted.
enum Stored {
    Inline(Vec<u8>),
    Stream(FileMap),
}

enum Content {
    Plain(FileMap),
    Compressed { attr: Stored, fork: Option<Stored> },
}

// The data stream of an extended attribute, as a file map.
fn stream_map(
    catalog: &Catalog,
    id: u64,
    size: u64,
    block_size: u32,
    path: &str,
) -> Result<FileMap> {
    if size > READ_LIMIT {
        return Err(ApfsError::Unsupported {
            path: path.to_string(),
            what: "an extended attribute larger than 4 GiB",
        });
    }
    Ok(FileMap {
        path: path.to_string(),
        size,
        extents: map_extents(catalog.runs(id), size, block_size, path)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: u16 = 0o040755;
    const FILE: u16 = 0o100644;
    const LINK: u16 = 0o120755;

    // /a (dir 3) holds /a/f (file 4) and /a/up -> ../b (link 5); /b (dir 6) holds /b/g (file 7);
    // /abs -> /b (link 8); /loop -> /loop (link 9).
    fn catalog() -> Catalog {
        let mut catalog = Catalog::new();
        catalog.add_for_test(ROOT_DIR_INO, DIR, None, None);
        catalog.add_for_test(3, DIR, Some((ROOT_DIR_INO, "a")), None);
        catalog.add_for_test(4, FILE, Some((3, "f")), None);
        catalog.add_for_test(5, LINK, Some((3, "up")), Some("../b"));
        catalog.add_for_test(6, DIR, Some((ROOT_DIR_INO, "b")), None);
        catalog.add_for_test(7, FILE, Some((6, "g")), None);
        catalog.add_for_test(8, LINK, Some((ROOT_DIR_INO, "abs")), Some("/b"));
        catalog.add_for_test(9, LINK, Some((ROOT_DIR_INO, "loop")), Some("/loop"));
        catalog
    }

    #[test]
    fn plain_paths_resolve_without_following_anything() {
        let catalog = catalog();
        assert_eq!(lookup(&catalog, "/a/f", false, false).unwrap(), 4);
        assert_eq!(lookup(&catalog, "a/./f", false, false).unwrap(), 4);
        assert_eq!(lookup(&catalog, "a/../b/g", false, false).unwrap(), 7);
        // A link at the end is the link itself.
        assert_eq!(lookup(&catalog, "a/up", false, false).unwrap(), 5);
        assert!(matches!(
            lookup(&catalog, "a/missing", false, false),
            Err(ApfsError::NotFound(_))
        ));
        assert!(matches!(
            lookup(&catalog, "a/f/x", false, false),
            Err(ApfsError::WrongKind { .. })
        ));
    }

    #[test]
    fn a_link_in_the_middle_is_an_error_unless_following() {
        let catalog = catalog();
        assert!(matches!(
            lookup(&catalog, "abs/g", false, false),
            Err(ApfsError::WrongKind { .. })
        ));
        assert_eq!(lookup(&catalog, "abs/g", true, false).unwrap(), 7);
        assert_eq!(lookup(&catalog, "a/up/g", true, false).unwrap(), 7);
        assert_eq!(lookup(&catalog, "abs", true, true).unwrap(), 6);
        assert_eq!(lookup(&catalog, "abs", true, false).unwrap(), 8);
    }

    #[test]
    fn a_link_loop_ends_with_an_error() {
        let catalog = catalog();
        assert!(matches!(
            lookup(&catalog, "loop", true, true),
            Err(ApfsError::SymlinkLoop { .. })
        ));
    }

    #[test]
    fn directories_list_in_name_order() {
        let catalog = catalog();
        let names: Vec<&str> = catalog
            .children(3)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(names, ["f", "up"]);
    }

    #[test]
    fn modes_map_to_kinds() {
        assert_eq!(FileKind::from_mode(0o100755), FileKind::File);
        assert_eq!(FileKind::from_mode(0o040755), FileKind::Directory);
        assert_eq!(FileKind::from_mode(0o120755), FileKind::Symlink);
        assert_eq!(FileKind::from_mode(0o020644), FileKind::Other);
    }
}
