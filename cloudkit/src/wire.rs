//! CloudKit request/response transport framing.
//!
//! A CloudKit HTTP body is a stream of length-delimited protobuf messages: each
//! message is prefixed with its length as a base-128 varint (LEB128). Requests
//! are a sequence of `RequestOperation`s; responses a sequence of
//! `ResponseOperation`s. (Response bodies may be gzipped; `reqwest`'s `gzip`
//! feature transparently decompresses them before we see the bytes.)
//!
//! This module is schema-independent — it only frames/deframes opaque message
//! byte blobs; the message bodies themselves are encoded in [`super::proto`].

use thiserror::Error;

#[derive(Debug, Error)]
pub enum WireError {
    #[error("truncated varint length prefix")]
    TruncatedVarint,
    #[error("varint length prefix exceeds 64 bits")]
    VarintOverflow,
    #[error("message length {len} exceeds the {remaining} bytes remaining")]
    TruncatedMessage { len: u64, remaining: usize },
}

/// Append `value` to `out` as an unsigned LEB128 varint.
pub fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

/// Read an unsigned LEB128 varint from `input`, returning the value and the
/// number of bytes consumed.
pub fn read_varint(input: &[u8]) -> Result<(u64, usize), WireError> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    for (i, &byte) in input.iter().enumerate() {
        if shift >= 64 {
            return Err(WireError::VarintOverflow);
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
        shift += 7;
    }
    Err(WireError::TruncatedVarint)
}

/// Frame a sequence of encoded messages into a CloudKit body: each message is
/// written as `varint(len) ++ bytes`.
pub fn frame(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for message in messages {
        write_varint(&mut out, message.len() as u64);
        out.extend_from_slice(message);
    }
    out
}

/// Split a CloudKit body back into its length-delimited message slices.
pub fn deframe(mut body: &[u8]) -> Result<Vec<&[u8]>, WireError> {
    let mut messages = Vec::new();
    while !body.is_empty() {
        let (len, consumed) = read_varint(body)?;
        body = &body[consumed..];
        let len = len as usize;
        if len > body.len() {
            return Err(WireError::TruncatedMessage {
                len: len as u64,
                remaining: body.len(),
            });
        }
        messages.push(&body[..len]);
        body = &body[len..];
    }
    Ok(messages)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for v in [0u64, 1, 127, 128, 300, 16_384, u32::MAX as u64, u64::MAX] {
            let mut buf = Vec::new();
            write_varint(&mut buf, v);
            let (got, used) = read_varint(&buf).unwrap();
            assert_eq!(got, v);
            assert_eq!(used, buf.len());
        }
    }

    #[test]
    fn varint_known_encodings() {
        let mut buf = Vec::new();
        write_varint(&mut buf, 300);
        assert_eq!(buf, [0xac, 0x02]); // canonical protobuf example
    }

    #[test]
    fn frame_deframe_roundtrip() {
        let msgs = vec![vec![1u8, 2, 3], Vec::new(), vec![9u8; 200]];
        let body = frame(&msgs);
        let back = deframe(&body).unwrap();
        assert_eq!(back.len(), 3);
        assert_eq!(back[0], &[1, 2, 3]);
        assert_eq!(back[1], &[] as &[u8]);
        assert_eq!(back[2].len(), 200);
    }

    #[test]
    fn deframe_detects_truncation() {
        // length prefix says 5 bytes but only 2 follow
        let body = [0x05u8, 0xaa, 0xbb];
        assert!(matches!(
            deframe(&body),
            Err(WireError::TruncatedMessage {
                len: 5,
                remaining: 2
            })
        ));
    }

    #[test]
    fn truncated_varint_errors() {
        assert!(matches!(
            read_varint(&[0x80]),
            Err(WireError::TruncatedVarint)
        ));
    }
}
