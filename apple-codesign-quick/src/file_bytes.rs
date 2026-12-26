use crate::error::{CodeSignError, Result};
/* The whole point of isideload_vfs is to abstract away the difference
between the virtual file system and the real one, but in this case,
the Mmap crate only works with real files, so we have to use std::fs here. */
#[cfg(target_arch = "wasm32")]
use isideload_vfs::fs;
#[cfg(not(target_arch = "wasm32"))]
use memmap2::{Mmap, MmapOptions};
#[cfg(not(target_arch = "wasm32"))]
use std::fs;
use std::path::Path;

pub(crate) enum FileBytes {
    #[cfg(not(target_arch = "wasm32"))]
    Mapped(Mmap),
    Owned(Vec<u8>),
}

impl FileBytes {
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            #[cfg(not(target_arch = "wasm32"))]
            FileBytes::Mapped(map) => map,
            FileBytes::Owned(bytes) => bytes,
        }
    }
}

/// Map a file read-only, or read it if it can't be mapped (empty files can't).
pub(crate) fn read_file_bytes(path: &Path) -> Result<FileBytes> {
    let file = fs::File::open(path).map_err(CodeSignError::io(path))?;
    let len = file.metadata().map_err(CodeSignError::io(path))?.len();
    if len == 0 {
        return Ok(FileBytes::Owned(Vec::new()));
    }

    // Mappings are dropped before we rewrite a file, but someone else changing the bundle while we
    // sign it would break us, as it would break the D version of this.
    #[cfg(not(target_arch = "wasm32"))]
    {
        let map = unsafe { MmapOptions::new().map(&file) };
        match map {
            Ok(map) => Ok(FileBytes::Mapped(map)),
            Err(_) => fs::read(path)
                .map(FileBytes::Owned)
                .map_err(CodeSignError::io(path)),
        }
    }

    #[cfg(target_arch = "wasm32")]
    {
        fs::read(path)
            .map(FileBytes::Owned)
            .map_err(|source| CodeSignError::io(path, source))
    }
}
