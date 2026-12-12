// Derived from vphone-cli's KDKMachO.swift and KDKRecovery.swift (MIT, Lakr233), which port
// blacktop's go-macho and ipsw (MIT).
use crate::error::{Error, Result, malformed};
use macho::{read_sleb128, read_uleb128};

/// Little-endian reads with bounds checks, over a whole collection.
#[derive(Clone, Copy)]
pub(crate) struct Bytes<'lt> {
    pub data: &'lt [u8],
}

impl<'lt> Bytes<'lt> {
    pub fn check(&self, offset: usize, count: usize) -> Result<()> {
        if offset <= self.data.len() && count <= self.data.len() - offset {
            Ok(())
        } else {
            Err(malformed(format!(
                "a read of {count} bytes at {offset:#x} is out of bounds"
            )))
        }
    }

    pub fn slice(&self, offset: usize, count: usize) -> Result<&'lt [u8]> {
        self.check(offset, count)?;
        Ok(&self.data[offset..offset + count])
    }

    pub fn u16(&self, offset: usize) -> Result<u16> {
        self.slice(offset, 2).map(|bytes| get_u16(bytes, 0))
    }

    pub fn u32(&self, offset: usize) -> Result<u32> {
        self.slice(offset, 4).map(|bytes| get_u32(bytes, 0))
    }

    pub fn u64(&self, offset: usize) -> Result<u64> {
        self.slice(offset, 8).map(|bytes| get_u64(bytes, 0))
    }
}

// The getters and setters below index without checks: callers have validated the length.

pub(crate) fn get_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

pub(crate) fn get_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

pub(crate) fn get_u64(bytes: &[u8], offset: usize) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(word)
}

pub(crate) fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// Zero bytes up to a multiple of `alignment`.
pub(crate) fn pad_to_multiple(out: &mut Vec<u8>, alignment: usize) {
    out.resize(out.len().next_multiple_of(alignment), 0);
}

/// Zero bytes up to `end`, if the vector is shorter.
pub(crate) fn pad_to_length(out: &mut Vec<u8>, end: usize) {
    if out.len() < end {
        out.resize(end, 0);
    }
}

/// A bounded reader for metadata, which fails instead of panicking.
pub(crate) struct Cursor<'lt> {
    pub bytes: &'lt [u8],
    pub position: usize,
}

impl<'lt> Cursor<'lt> {
    pub fn new(bytes: &'lt [u8]) -> Self {
        Cursor { bytes, position: 0 }
    }

    fn take(&mut self, size: usize) -> Result<&'lt [u8]> {
        let bytes = self
            .position
            .checked_add(size)
            .and_then(|end| self.bytes.get(self.position..end))
            .ok_or_else(|| malformed(format!("metadata is truncated at {}", self.position)))?;
        self.position += size;
        Ok(bytes)
    }

    pub fn u8(&mut self) -> Result<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        self.take(2).map(|bytes| get_u16(bytes, 0))
    }

    pub fn u32(&mut self) -> Result<u32> {
        self.take(4).map(|bytes| get_u32(bytes, 0))
    }

    pub fn u64(&mut self) -> Result<u64> {
        self.take(8).map(|bytes| get_u64(bytes, 0))
    }

    pub fn uleb(&mut self) -> Result<u64> {
        read_uleb128(self.bytes, &mut self.position).map_err(Error::from)
    }

    pub fn sleb(&mut self) -> Result<i64> {
        read_sleb128(self.bytes, &mut self.position).map_err(Error::from)
    }

    pub fn string(&mut self) -> Result<String> {
        let start = self.position;
        while self.u8()? != 0 {}
        Ok(String::from_utf8_lossy(&self.bytes[start..self.position - 1]).into_owned())
    }
}

/// The index after the last element that is at most `address`, in a sorted slice.
pub(crate) fn upper_bound(sorted: &[u64], address: u64) -> usize {
    sorted.partition_point(|value| *value <= address)
}
