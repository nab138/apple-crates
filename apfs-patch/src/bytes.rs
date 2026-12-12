use crate::error::{ApfsError, Result};

// Every integer field in these structures is little-endian on disk. These helpers never index
// directly, so a short or malformed buffer is an error, not a panic.

pub(crate) fn sub(buf: &[u8], offset: usize, len: usize) -> Result<&[u8]> {
    let end = offset.checked_add(len).ok_or(ApfsError::OutOfBounds {
        what: "a slice",
        size: buf.len(),
    })?;
    buf.get(offset..end).ok_or(ApfsError::OutOfBounds {
        what: "a slice",
        size: buf.len(),
    })
}

pub(crate) fn u16_at(buf: &[u8], offset: usize) -> Result<u16> {
    let b = sub(buf, offset, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

pub(crate) fn u32_at(buf: &[u8], offset: usize) -> Result<u32> {
    let b = sub(buf, offset, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn u64_at(buf: &[u8], offset: usize) -> Result<u64> {
    let b = sub(buf, offset, 8)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_little_endian() {
        let buf = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(u16_at(&buf, 0).unwrap(), 0x0201);
        assert_eq!(u32_at(&buf, 0).unwrap(), 0x04030201);
        assert_eq!(u64_at(&buf, 0).unwrap(), 0x0807060504030201);
    }

    #[test]
    fn refuses_past_the_end() {
        let buf = [0u8; 4];
        assert!(u64_at(&buf, 0).is_err());
        assert!(u32_at(&buf, 1).is_err());
        assert!(sub(&buf, usize::MAX, 8).is_err());
    }
}
