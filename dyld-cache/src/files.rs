use std::collections::BTreeMap;
use std::future::Future;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FileError {
    #[error("The cache file {name} does not exist")]
    NotFound { name: String },
    #[error("The write of {length} bytes at {offset:#x} of {name} is past the end of the file")]
    PastEnd {
        name: String,
        offset: u64,
        length: usize,
    },

    // vvv Internal errors vvv
    #[error("Cache file access failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("Cache file access failed: {0}")]
    Other(Box<dyn std::error::Error + Send + Sync>),
}

/// The files of a cache by name (`dyld_shared_cache_arm64e.01`, no directory), reached through
/// ranged reads and in-place writes. This is all the library asks of a disk: implement it over a
/// guest volume (a few lines over `GuestDisk::read_range` and `write_range`), a directory or memory.
pub trait CacheFiles {
    /// `length` bytes from `offset`, fewer only at the end of the file.
    fn read_range(
        &mut self,
        name: &str,
        offset: u64,
        length: usize,
    ) -> impl Future<Output = Result<Vec<u8>, FileError>> + Send;

    /// Overwrite bytes of an existing file where they are: the file keeps its length.
    fn write_range(
        &mut self,
        name: &str,
        offset: u64,
        bytes: &[u8],
    ) -> impl Future<Output = Result<(), FileError>> + Send;
}

/// The cache files in a directory, read with the blocking file API.
pub struct DirectoryFiles {
    pub directory: PathBuf,
}

impl DirectoryFiles {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        DirectoryFiles {
            directory: directory.into(),
        }
    }

    fn open(&self, name: &str, write: bool) -> Result<std::fs::File, FileError> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(write)
            .open(self.directory.join(name))
            .map_err(|error| match error.kind() {
                ErrorKind::NotFound => FileError::NotFound {
                    name: name.to_string(),
                },
                _ => FileError::Io(error),
            })
    }
}

impl CacheFiles for DirectoryFiles {
    async fn read_range(
        &mut self,
        name: &str,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, FileError> {
        let mut file = self.open(name, false)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = Vec::new();
        file.take(length as u64).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    async fn write_range(
        &mut self,
        name: &str,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), FileError> {
        let mut file = self.open(name, true)?;
        let size = file.metadata()?.len();
        if offset.saturating_add(bytes.len() as u64) > size {
            Err(FileError::PastEnd {
                name: name.to_string(),
                offset,
                length: bytes.len(),
            })
        } else {
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(bytes)?;
            Ok(())
        }
    }
}

/// Cache files held in memory, for tests and for patching a few files out of a disk.
#[derive(Debug, Default, Clone)]
pub struct MemoryFiles {
    pub files: BTreeMap<String, Vec<u8>>,
}

impl CacheFiles for MemoryFiles {
    async fn read_range(
        &mut self,
        name: &str,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, FileError> {
        let file = self.files.get(name).ok_or_else(|| FileError::NotFound {
            name: name.to_string(),
        })?;
        let start = usize::try_from(offset).map_or(file.len(), |start| start.min(file.len()));
        let end = start.saturating_add(length).min(file.len());
        Ok(file[start..end].to_vec())
    }

    async fn write_range(
        &mut self,
        name: &str,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), FileError> {
        let file = self
            .files
            .get_mut(name)
            .ok_or_else(|| FileError::NotFound {
                name: name.to_string(),
            })?;
        let end = usize::try_from(offset)
            .ok()
            .and_then(|start| start.checked_add(bytes.len()).map(|end| (start, end)))
            .filter(|(_, end)| *end <= file.len());
        match end {
            Some((start, end)) => {
                file[start..end].copy_from_slice(bytes);
                Ok(())
            }
            None => Err(FileError::PastEnd {
                name: name.to_string(),
                offset,
                length: bytes.len(),
            }),
        }
    }
}

/// Read exactly `length` bytes, or say which read came up short.
pub(crate) async fn read_exact<F: CacheFiles>(
    files: &mut F,
    name: &str,
    offset: u64,
    length: usize,
) -> crate::Result<Vec<u8>> {
    let bytes = files.read_range(name, offset, length).await?;
    if bytes.len() == length {
        Ok(bytes)
    } else {
        Err(crate::Error::ShortRead {
            name: name.to_string(),
            offset,
            wanted: length,
            got: bytes.len(),
        })
    }
}
