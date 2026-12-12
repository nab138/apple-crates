use crate::error::{Result, SealError};

// Bounds-checked little- and big-endian reads. Mach-O headers and load commands are little-endian;
// everything inside the embedded code signature is big-endian. Nothing here panics on a short or
// malformed buffer.

fn slice(buf: &[u8], offset: usize, len: usize) -> Result<&[u8]> {
    offset
        .checked_add(len)
        .and_then(|end| buf.get(offset..end))
        .ok_or(SealError::Format("a field runs past the end of the binary"))
}

pub(crate) fn u8_at(buf: &[u8], offset: usize) -> Result<u8> {
    slice(buf, offset, 1).map(|b| b[0])
}

pub(crate) fn u32_le(buf: &[u8], offset: usize) -> Result<u32> {
    let b = slice(buf, offset, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn u32_be(buf: &[u8], offset: usize) -> Result<u32> {
    let b = slice(buf, offset, 4)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn bytes(buf: &[u8], offset: usize, len: usize) -> Result<&[u8]> {
    slice(buf, offset, len)
}
