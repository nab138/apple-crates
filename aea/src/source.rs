use std::fs::File;
use std::io;
use std::sync::Arc;

/// Positioned reads, which take `&self` so that one source can serve concurrent readers.
pub trait ReadAt {
    /// Reads at `offset` like `read`: fewer bytes than `buf` only at the end of the input.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;
}

impl ReadAt for File {
    #[cfg(unix)]
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        std::os::unix::fs::FileExt::read_at(self, buf, offset)
    }

    #[cfg(windows)]
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        std::os::windows::fs::FileExt::seek_read(self, buf, offset)
    }
}

impl ReadAt for [u8] {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.len());
        let count = buf.len().min(self.len() - start);
        buf[..count].copy_from_slice(&self[start..start + count]);
        Ok(count)
    }
}

impl ReadAt for Vec<u8> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.as_slice().read_at(offset, buf)
    }
}

impl<T: ReadAt + ?Sized> ReadAt for &T {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        (**self).read_at(offset, buf)
    }
}

impl<T: ReadAt + ?Sized> ReadAt for Arc<T> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        (**self).read_at(offset, buf)
    }
}

pub(crate) fn read_exact_at<S: ReadAt + ?Sized>(
    source: &S,
    mut offset: u64,
    mut buf: &mut [u8],
) -> Result<(), crate::Error> {
    while !buf.is_empty() {
        let count = match source.read_at(offset, buf) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(crate::Error::Read(error)),
            Ok(0) => return Err(crate::Error::Truncated),
            Ok(count) => count,
        };
        offset += count as u64;
        buf = &mut buf[count..];
    }
    Ok(())
}
