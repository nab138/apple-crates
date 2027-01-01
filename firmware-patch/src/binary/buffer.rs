// Ports VPhonePatchKit/Binary/BinaryBuffer.swift.

use memchr::memmem;
use std::ops::Range;

#[derive(Debug, thiserror::Error)]
pub enum BufferError {
    #[error("Could not access {length} bytes at {offset:#x} of a {size}-byte image")]
    OutOfBounds {
        offset: usize,
        length: usize,
        size: usize,
    },
}

/// The image being patched, and the untouched copy every search that must not see earlier
/// patches reads (`buffer.original` upstream).
#[derive(Debug, Clone)]
pub struct Buffer {
    pub data: Vec<u8>,
    pub original: Vec<u8>,
}

impl Buffer {
    pub fn new(data: Vec<u8>) -> Buffer {
        Buffer {
            original: data.clone(),
            data,
        }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// The little-endian word at `offset` of the working image.
    pub fn u32_at(&self, offset: usize) -> Option<u32> {
        u32_le(&self.data, offset)
    }

    pub fn u64_at(&self, offset: usize) -> Option<u64> {
        u64_le(&self.data, offset)
    }

    /// The little-endian word at `offset` of the original image.
    pub fn original_u32(&self, offset: usize) -> Option<u32> {
        u32_le(&self.original, offset)
    }

    pub fn original_u64(&self, offset: usize) -> Option<u64> {
        u64_le(&self.original, offset)
    }

    pub fn bytes(&self, offset: usize, count: usize) -> Result<&[u8], BufferError> {
        slice(&self.data, offset, count)
    }

    pub fn write_u32(&mut self, offset: usize, value: u32) -> Result<(), BufferError> {
        self.write_bytes(offset, &value.to_le_bytes())
    }

    pub fn write_bytes(&mut self, offset: usize, bytes: &[u8]) -> Result<(), BufferError> {
        let size = self.data.len();
        let target = offset
            .checked_add(bytes.len())
            .filter(|end| *end <= size)
            .map(|end| &mut self.data[offset..end]);
        match target {
            Some(target) => {
                target.copy_from_slice(bytes);
                Ok(())
            }
            None => Err(BufferError::OutOfBounds {
                offset,
                length: bytes.len(),
                size,
            }),
        }
    }

    /// Every offset of `pattern` in the working image, overlapping matches included (`findAll`).
    pub fn find_all(&self, pattern: &[u8], range: Option<Range<usize>>) -> Vec<usize> {
        find_all(&self.data, pattern, range)
    }

    /// The start of the C string containing `string`, searching from `from` (`findString`).
    pub fn find_string(&self, string: &str, from: usize) -> Option<usize> {
        find_string(&self.data, string, from)
    }
}

pub fn u16_le(data: &[u8], offset: usize) -> Option<u16> {
    data.get(offset..offset.checked_add(2)?)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
}

pub fn u32_le(data: &[u8], offset: usize) -> Option<u32> {
    data.get(offset..offset.checked_add(4)?)
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

pub fn u64_le(data: &[u8], offset: usize) -> Option<u64> {
    data.get(offset..offset.checked_add(8)?).map(|bytes| {
        let mut word = [0u8; 8];
        word.copy_from_slice(bytes);
        u64::from_le_bytes(word)
    })
}

pub fn slice(data: &[u8], offset: usize, count: usize) -> Result<&[u8], BufferError> {
    offset
        .checked_add(count)
        .and_then(|end| data.get(offset..end))
        .ok_or(BufferError::OutOfBounds {
            offset,
            length: count,
            size: data.len(),
        })
}

/// The first `pattern` at or after `range.start` that ends before `range.end`.
pub fn find(data: &[u8], pattern: &[u8], range: Range<usize>) -> Option<usize> {
    let end = range.end.min(data.len());
    data.get(range.start..end)
        .and_then(|window| memmem::find(window, pattern))
        .map(|found| range.start + found)
}

/// The last `pattern` in `range` (`range(of:options:.backwards)`).
pub fn rfind(data: &[u8], pattern: &[u8], range: Range<usize>) -> Option<usize> {
    let end = range.end.min(data.len());
    data.get(range.start..end)
        .and_then(|window| memmem::rfind(window, pattern))
        .map(|found| range.start + found)
}

pub fn find_all(data: &[u8], pattern: &[u8], range: Option<Range<usize>>) -> Vec<usize> {
    let range = range.unwrap_or(0..data.len());
    let end = range.end.min(data.len());
    match (pattern.is_empty(), data.get(range.start..end)) {
        (false, Some(window)) => {
            // memmem skips past each match; upstream restarts one byte later, so overlapping
            // matches count too.
            let finder = memmem::Finder::new(pattern);
            let mut results = Vec::new();
            let mut start = 0;
            while let Some(found) = finder.find(&window[start..]) {
                results.push(range.start + start + found);
                start += found + 1;
            }
            results
        }
        _ => Vec::new(),
    }
}

/// Upstream's `findString`: the NUL-terminated match first, then a bare substring, and in both
/// cases the offset is walked back to the start of the C string that contains it.
pub fn find_string(data: &[u8], string: &str, from: usize) -> Option<usize> {
    let encoded = string.as_bytes();
    let mut terminated = encoded.to_vec();
    terminated.push(0);
    find(data, &terminated, from..data.len())
        .or_else(|| find(data, encoded, from..data.len()))
        .map(|found| c_string_start(data, found))
}

/// Walks back from `offset` to the byte after the previous NUL.
pub fn c_string_start(data: &[u8], offset: usize) -> usize {
    let mut start = offset;
    while start > 0 && data[start - 1] != 0 {
        start -= 1;
    }
    start
}

/// The NUL-terminated string at `offset`, without its terminator, or `None` past the end.
pub fn c_string_at(data: &[u8], offset: usize) -> Option<&[u8]> {
    data.get(offset..).map(|rest| {
        let end = rest
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(rest.len());
        &rest[..end]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_overlapping_matches() {
        assert_eq!(find_all(b"aaaa", b"aa", None), vec![0, 1, 2]);
        assert_eq!(find_all(b"xaay", b"aa", Some(2..4)), Vec::<usize>::new());
    }

    #[test]
    fn find_string_returns_the_c_string_start() {
        let data = b"\0hello world\0world\0";
        assert_eq!(find_string(data, "world", 0), Some(1));
        assert_eq!(find_string(data, "hello", 0), Some(1));
        assert_eq!(find_string(data, "nothing", 0), None);
    }

    #[test]
    fn writes_refuse_to_run_off_the_end() {
        let mut buffer = Buffer::new(vec![0; 8]);
        assert!(buffer.write_u32(4, 0xd503201f).is_ok());
        assert_eq!(buffer.u32_at(4), Some(0xd503201f));
        assert_eq!(buffer.original_u32(4), Some(0));
        assert!(buffer.write_u32(6, 1).is_err());
    }
}
