use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;

use crate::error::{ApfsError, Result};

/// Where an image is read from: anything that can read bytes at an offset, like `FileExt::read_at`.
pub trait ReadAt {
    /// Read up to `buf.len()` bytes at `offset`. A short read is allowed; zero means the end.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize>;

    /// The size of the source in bytes.
    fn len(&self) -> std::io::Result<u64>;

    fn is_empty(&self) -> std::io::Result<bool> {
        self.len().map(|len| len == 0)
    }

    /// Fill `buf` from `offset`, failing with `UnexpectedEof` when the source ends first.
    fn read_exact_at(&self, mut offset: u64, mut buf: &mut [u8]) -> std::io::Result<()> {
        while !buf.is_empty() {
            match self.read_at(offset, buf) {
                Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                Ok(read) => {
                    buf = &mut buf[read..];
                    offset += read as u64;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

/// Where an image is written: anything that can write bytes at an offset, like `FileExt::write_at`.
pub trait WriteAt {
    /// Write all of `bytes` at `offset`.
    fn write_all_at(&self, offset: u64, bytes: &[u8]) -> std::io::Result<()>;

    fn flush(&self) -> std::io::Result<()>;

    /// Make the image `len` bytes long, zero-filled past its old end. Only a container writer
    /// that grows the container asks for it, and a destination that cannot be resized says so.
    fn set_len(&self, _len: u64) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

impl WriteAt for File {
    #[cfg(unix)]
    fn write_all_at(&self, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
        std::os::unix::fs::FileExt::write_all_at(self, bytes, offset)
    }

    #[cfg(windows)]
    fn write_all_at(&self, mut offset: u64, mut bytes: &[u8]) -> std::io::Result<()> {
        while !bytes.is_empty() {
            let written = std::os::windows::fs::FileExt::seek_write(self, bytes, offset)?;
            bytes = &bytes[written..];
            offset += written as u64;
        }
        Ok(())
    }

    fn flush(&self) -> std::io::Result<()> {
        self.sync_data()
    }

    fn set_len(&self, len: u64) -> std::io::Result<()> {
        File::set_len(self, len)
    }
}

impl ReadAt for File {
    #[cfg(unix)]
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        std::os::unix::fs::FileExt::read_at(self, buf, offset)
    }

    #[cfg(windows)]
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        std::os::windows::fs::FileExt::seek_read(self, buf, offset)
    }

    fn len(&self) -> std::io::Result<u64> {
        self.metadata().map(|metadata| metadata.len())
    }
}

impl<T: ReadAt + ?Sized> ReadAt for &T {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        (**self).read_at(offset, buf)
    }

    fn len(&self) -> std::io::Result<u64> {
        (**self).len()
    }
}

impl<T: ReadAt + ?Sized> ReadAt for Box<T> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        (**self).read_at(offset, buf)
    }

    fn len(&self) -> std::io::Result<u64> {
        (**self).len()
    }
}

impl<T: ReadAt + ?Sized> ReadAt for Arc<T> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        (**self).read_at(offset, buf)
    }

    fn len(&self) -> std::io::Result<u64> {
        (**self).len()
    }
}

// Metadata is read a block at a time, mostly in tree order, so a miss reads this much around it
// and the next blocks come from memory. A source that is expensive to read (a decryptor) is
// called a few times instead of once per block.
const WINDOW: u64 = 128 * 1024;

/// A source with the name its errors carry, the container's offset in it, and the read-ahead
/// window.
pub(crate) struct Reader<S: ReadAt> {
    pub source: S,
    pub path: PathBuf,
    pub base: u64,
    window_start: u64,
    window: Vec<u8>,
}

impl<S: ReadAt> Reader<S> {
    pub fn new(source: S, path: PathBuf, base: u64) -> Reader<S> {
        Reader {
            source,
            path,
            base,
            window_start: 0,
            window: Vec::new(),
        }
    }

    /// Drop the window, after the source was written.
    pub fn forget(&mut self) {
        self.window.clear();
    }

    pub fn io(&self, source: std::io::Error) -> ApfsError {
        ApfsError::Io {
            path: self.path.clone(),
            source,
        }
    }

    pub fn source_len(&self) -> Result<u64> {
        self.source.len().map_err(|source| self.io(source))
    }

    /// Read `len` bytes at the image offset `offset`, which already includes `base`. The range is
    /// checked against the source's length before the buffer is allocated.
    pub fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let source_len = self.source_len()?;
        let reaches = offset.checked_add(len as u64);
        if reaches.is_none_or(|reaches| reaches > source_len) {
            return Err(self.io(std::io::ErrorKind::UnexpectedEof.into()));
        }
        let mut buffer = vec![0u8; len];
        self.source
            .read_exact_at(offset, &mut buffer)
            .map_err(|source| self.io(source))?;
        Ok(buffer)
    }

    /// Like [`Reader::read`], for metadata: served from the read-ahead window when it holds the
    /// range, refilled around it when it does not. Holes in a sparse source are read, not skipped.
    pub fn read_cached(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let end = offset.saturating_add(len as u64);
        let held =
            offset >= self.window_start && end <= self.window_start + self.window.len() as u64;
        if !held && (len as u64) <= WINDOW {
            let start = offset - offset % WINDOW;
            let fill = WINDOW.min(self.source_len()?.saturating_sub(start));
            // A range the window cannot cover (the source ends inside it) is read directly, so
            // the error is the plain short-source one.
            if start + fill >= end {
                self.window = self.read(start, fill as usize)?;
                self.window_start = start;
            } else {
                return self.read(offset, len);
            }
        }
        match offset.checked_sub(self.window_start) {
            Some(from) if len as u64 <= WINDOW => {
                let from = from as usize;
                Ok(self.window[from..from + len].to_vec())
            }
            _ => self.read(offset, len),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    // A source in memory that counts its reads and hands out at most `chunk` bytes at once.
    struct Memory {
        bytes: Vec<u8>,
        chunk: usize,
        reads: AtomicUsize,
    }

    impl Memory {
        fn new(len: usize, chunk: usize) -> Memory {
            Memory {
                bytes: (0..len).map(|i| (i % 251) as u8).collect(),
                chunk,
                reads: AtomicUsize::new(0),
            }
        }
    }

    impl ReadAt for Memory {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let from = (offset as usize).min(self.bytes.len());
            let to = (from + buf.len().min(self.chunk)).min(self.bytes.len());
            buf[..to - from].copy_from_slice(&self.bytes[from..to]);
            Ok(to - from)
        }

        fn len(&self) -> std::io::Result<u64> {
            Ok(self.bytes.len() as u64)
        }
    }

    #[test]
    fn read_exact_at_loops_over_short_reads() {
        let memory = Memory::new(100, 7);
        let mut buf = [0u8; 30];
        memory.read_exact_at(10, &mut buf).unwrap();
        assert_eq!(&buf[..], &memory.bytes[10..40]);
        let mut past = [0u8; 20];
        let error = memory.read_exact_at(90, &mut past).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn references_boxes_and_arcs_read_through() {
        let memory = Memory::new(64, 64);
        let mut buf = [0u8; 4];
        memory.read_exact_at(8, &mut buf).unwrap();
        assert_eq!(&buf[..], &memory.bytes[8..12]);
        let boxed: Box<dyn ReadAt> = Box::new(Memory::new(64, 64));
        assert_eq!(boxed.len().unwrap(), 64);
        let shared = Arc::new(Memory::new(64, 64));
        assert_eq!(shared.len().unwrap(), 64);
        shared.read_exact_at(0, &mut buf).unwrap();
    }

    #[test]
    fn reads_are_bounds_checked_before_allocating() {
        let reader = Reader::new(Memory::new(1000, 1000), PathBuf::from("m"), 0);
        assert!(reader.read(900, 200).is_err());
        assert!(reader.read(u64::MAX, 8).is_err());
        assert!(reader.read(0, usize::MAX).is_err());
        assert_eq!(reader.read(990, 10).unwrap().len(), 10);
    }

    #[test]
    fn neighbouring_blocks_share_one_source_read() {
        let size = WINDOW as usize * 2 + 1000;
        let mut reader = Reader::new(Memory::new(size, usize::MAX), PathBuf::from("m"), 0);
        for block in 0..8u64 {
            let got = reader.read_cached(block * 4096 + 4096, 4096).unwrap();
            let from = (block * 4096 + 4096) as usize;
            assert_eq!(got, reader.source.bytes[from..from + 4096]);
        }
        // Eight blocks inside the first window cost the one fill.
        assert_eq!(reader.source.reads.load(Ordering::Relaxed), 1);
        // The short last window and a range across a window edge are still right.
        let tail = reader.read_cached(WINDOW * 2 + 8, 900).unwrap();
        assert_eq!(tail, reader.source.bytes[size - 992..size - 92]);
        let across = reader.read_cached(WINDOW - 16, 32).unwrap();
        let from = WINDOW as usize - 16;
        assert_eq!(across, reader.source.bytes[from..from + 32]);
        assert!(reader.read_cached(size as u64 - 10, 20).is_err());
    }
}
