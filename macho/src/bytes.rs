use crate::error::{Error, Result};
use byteorder::{ByteOrder, LittleEndian};

pub(crate) fn bytes_at<'d>(
    data: &'d [u8],
    offset: usize,
    len: usize,
    what: &str,
) -> Result<&'d [u8]> {
    offset
        .checked_add(len)
        .and_then(|end| data.get(offset..end))
        .ok_or_else(|| Error::malformed(format!("{what} is out of bounds")))
}

pub(crate) fn u16_at(data: &[u8], offset: usize, what: &str) -> Result<u16> {
    bytes_at(data, offset, 2, what).map(LittleEndian::read_u16)
}

pub(crate) fn u32_at(data: &[u8], offset: usize, what: &str) -> Result<u32> {
    bytes_at(data, offset, 4, what).map(LittleEndian::read_u32)
}

pub(crate) fn u64_at(data: &[u8], offset: usize, what: &str) -> Result<u64> {
    bytes_at(data, offset, 8, what).map(LittleEndian::read_u64)
}

/// A NUL-terminated UTF-8 string starting at `offset`.
pub(crate) fn string_at<'d>(data: &'d [u8], offset: usize, what: &str) -> Result<&'d str> {
    let bytes = data
        .get(offset..)
        .ok_or_else(|| Error::malformed(format!("{what} is out of bounds")))?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| Error::malformed(format!("{what} is not terminated")))?;
    std::str::from_utf8(&bytes[..end]).map_err(|_| Error::malformed(format!("{what} is not UTF-8")))
}

/// A 16-byte segment or section name, which is only NUL-terminated when shorter than 16.
pub fn fixed_name(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

pub(crate) fn encode_fixed_name(name: &str) -> Result<[u8; 16]> {
    let mut bytes = [0; 16];
    if name.len() > 16 {
        Err(Error::unencodable(format!(
            "the name {name} is longer than 16 bytes"
        )))
    } else {
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Ok(bytes)
    }
}

/// A ULEB128 value at `*position`, which moves past it.
pub fn read_uleb128(data: &[u8], position: &mut usize) -> Result<u64> {
    let mut value: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = *data
            .get(*position)
            .ok_or_else(|| Error::malformed("a ULEB128 value is truncated"))?;
        *position += 1;
        if shift >= 64 || (shift == 63 && byte > 1) {
            return Err(Error::malformed("a ULEB128 value overflows 64 bits"));
        }
        value |= u64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
}

/// An SLEB128 value at `*position`, which moves past it.
pub fn read_sleb128(data: &[u8], position: &mut usize) -> Result<i64> {
    let mut value: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = *data
            .get(*position)
            .ok_or_else(|| Error::malformed("an SLEB128 value is truncated"))?;
        *position += 1;
        if shift >= 64 {
            return Err(Error::malformed("an SLEB128 value overflows 64 bits"));
        }
        value |= u64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                value |= !0u64 << shift;
            }
            return Ok(value as i64);
        }
    }
}

/// `value` as ULEB128 bytes appended to `out`.
pub fn write_uleb128(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        } else {
            out.push(byte | 0x80);
        }
    }
}

pub(crate) fn pad_to(out: &mut Vec<u8>, alignment: usize) {
    out.resize(out.len().next_multiple_of(alignment), 0);
}

/// A load command's string, laid out after `fixed_len` bytes of fields.
pub(crate) fn append_lc_string(command: &mut Vec<u8>, string: &str) {
    command.extend_from_slice(string.as_bytes());
    command.push(0);
    pad_to(command, 8);
    let command_len = command.len() as u32;
    LittleEndian::write_u32(&mut command[4..], command_len);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uleb128_round_trips_and_refuses_overflow() {
        for value in [0, 1, 0x7f, 0x80, u64::MAX] {
            let mut out = Vec::new();
            write_uleb128(&mut out, value);
            let mut position = 0;
            assert_eq!(read_uleb128(&out, &mut position).unwrap(), value);
            assert_eq!(position, out.len());
        }
        let mut overflow = vec![0xff; 9];
        overflow.push(0x02);
        assert!(read_uleb128(&overflow, &mut 0).is_err());
        assert!(read_uleb128(&[0x80], &mut 0).is_err());
    }

    #[test]
    fn sleb128_extends_the_sign() {
        assert_eq!(read_sleb128(&[0x7f], &mut 0).unwrap(), -1);
        assert_eq!(read_sleb128(&[0x80, 0x7f], &mut 0).unwrap(), -128);
        assert_eq!(read_sleb128(&[0x3f], &mut 0).unwrap(), 63);
        assert!(read_sleb128(&[0x80], &mut 0).is_err());
    }
}
