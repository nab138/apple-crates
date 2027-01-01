use std::io::Read;

use flate2::read::DeflateDecoder;
use lzfse_rust::LzfseRingDecoder;

use crate::bytes::{sub, u32_at, u64_at};
use crate::error::{ApfsError, Result};
use crate::{lzbitmap, lzvn};

// decmpfs-compressed data is stored in 64 KiB chunks of output.
const BLOCK: u64 = 0x10000;
// The most a decompressed file may be, the same bound as one read call.
pub(crate) const SIZE_LIMIT: u64 = 1 << 32;
// The header of the com.apple.decmpfs xattr: the bytes "fpmc" (the field 'cmpf' little-endian),
// the type and the uncompressed size.
const HEADER: usize = 16;
const MAGIC: &[u8; 4] = b"fpmc";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    Plain,
    Zlib,
    Lzvn,
    Lzfse,
    Lzbitmap,
}

/// The decmpfs header of a file: how its data is compressed and how large it is when it is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    kind: u32,
    codec: Codec,
    /// Whether the chunks sit in the resource fork rather than after the header.
    pub in_fork: bool,
    pub size: u64,
}

fn to_usize(path: &str, value: u64) -> Result<usize> {
    usize::try_from(value).map_err(|_| malformed(path, "an offset does not fit in memory"))
}

fn malformed(path: &str, what: impl ToString) -> ApfsError {
    ApfsError::Decmpfs {
        path: path.to_string(),
        what: what.to_string(),
    }
}

impl Header {
    pub fn parse(path: &str, xattr: &[u8]) -> Result<Header> {
        if sub(xattr, 0, 4)? != MAGIC {
            return Err(malformed(path, "the decmpfs attribute has the wrong magic"));
        }
        let kind = u32_at(xattr, 4)?;
        let size = u64_at(xattr, 8)?;
        let (codec, in_fork) = match kind {
            3 => (Codec::Zlib, false),
            4 => (Codec::Zlib, true),
            7 => (Codec::Lzvn, false),
            8 => (Codec::Lzvn, true),
            9 => (Codec::Plain, false),
            10 => (Codec::Plain, true),
            11 => (Codec::Lzfse, false),
            12 => (Codec::Lzfse, true),
            13 => (Codec::Lzbitmap, false),
            14 => (Codec::Lzbitmap, true),
            _ => {
                return Err(ApfsError::UnsupportedCompression {
                    path: path.to_string(),
                    kind,
                });
            }
        };
        if size > SIZE_LIMIT {
            return Err(malformed(
                path,
                format!("it decompresses to {size} bytes, past the 4 GiB limit"),
            ));
        }
        Ok(Header {
            kind,
            codec,
            in_fork,
            size,
        })
    }
}

// Read at most `expected` bytes from `reader`, and one more to see whether it holds more.
fn read_bounded(path: &str, reader: impl Read, expected: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected.min(1 << 20));
    reader
        .take(expected as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|error| malformed(path, error))?;
    Ok(out)
}

// One chunk of output: a compressed stream, or the data after a "stored" marker byte.
fn chunk(path: &str, codec: Codec, data: &[u8], expected: usize) -> Result<Vec<u8>> {
    // Plain data is behind a marker byte, or bare; the length says which.
    if codec == Codec::Plain {
        return match data.len().checked_sub(expected) {
            Some(0) => Ok(data.to_vec()),
            Some(1) => Ok(data[1..].to_vec()),
            _ => Err(malformed(
                path,
                "a plain chunk is not the size the header says",
            )),
        };
    }
    let first = *data
        .first()
        .ok_or_else(|| malformed(path, "a chunk is empty"))?;
    let out = match (codec, first) {
        // A zlib stream: I skip its two header bytes and inflate the raw deflate data.
        (Codec::Zlib, 0x78) => read_bounded(
            path,
            DeflateDecoder::new(&data[2.min(data.len())..]),
            expected,
        )?,
        (Codec::Zlib, first) if first & 0x0f == 0x0f => data[1..].to_vec(),
        (Codec::Lzvn, 0x06) => data[1..].to_vec(),
        (Codec::Lzvn, _) => lzvn::decode(data, expected).map_err(|error| malformed(path, error))?,
        (Codec::Lzfse, 0x62) => read_bounded(
            path,
            LzfseRingDecoder::default().reader_bytes(data),
            expected,
        )?,
        // Apple stores an incompressible chunk behind 0xff, and the inline form behind 0x06.
        (Codec::Lzfse, 0xff | 0x06) => data[1..].to_vec(),
        // LZBITMAP chunks start with the "ZBM" magic; the stored form is behind 0xff.
        (Codec::Lzbitmap, 0x5a) => {
            lzbitmap::decode(data, expected).map_err(|error| malformed(path, error))?
        }
        (Codec::Lzbitmap, first) if first & 0x0f == 0x0f => data[1..].to_vec(),
        (_, first) => {
            return Err(malformed(
                path,
                format!("a chunk starts with the unknown byte {first:#04x}"),
            ));
        }
    };
    if out.len() == expected {
        Ok(out)
    } else {
        Err(malformed(
            path,
            format!("a chunk decodes to {} bytes, not {expected}", out.len()),
        ))
    }
}

// The slice `fork[from..to]`, where both come from the file.
fn span<'lt>(path: &str, fork: &'lt [u8], from: u64, to: u64) -> Result<&'lt [u8]> {
    usize::try_from(from)
        .ok()
        .zip(usize::try_from(to).ok())
        .and_then(|(from, to)| fork.get(from..to))
        .ok_or_else(|| malformed(path, "a chunk lies outside the resource fork"))
}

// Where each chunk of the resource fork is, as (start, end) offsets into the fork.
fn fork_chunks(path: &str, header: &Header, fork: &[u8], count: usize) -> Result<Vec<(u64, u64)>> {
    let mut spans = Vec::with_capacity(count);
    if matches!(header.kind, 4 | 10) {
        // The classic resource-fork wrapper: a big-endian header whose first field is where the
        // data starts; there, a big-endian length, then little-endian chunk count and a table of
        // (offset, size) pairs, offsets counted from after the length.
        let data =
            u64::from(u32::from_be_bytes(sub(fork, 0, 4)?.try_into().map_err(
                |_| malformed(path, "the resource fork header is short"),
            )?));
        let table = data + 4;
        let listed = u64::from(u32_at(fork, to_usize(path, table)?)?);
        if listed < count as u64 {
            return Err(malformed(
                path,
                format!("the resource fork lists {listed} chunks, the size needs {count}"),
            ));
        }
        for index in 0..count as u64 {
            let at = to_usize(path, table + 4 + index * 8)?;
            let start = table + u64::from(u32_at(fork, at)?);
            spans.push((start, start + u64::from(u32_at(fork, at + 4)?)));
        }
    } else {
        // A table of count + 1 little-endian offsets from the start of the fork.
        for index in 0..count {
            spans.push((
                u64::from(u32_at(fork, index * 4)?),
                u64::from(u32_at(fork, index * 4 + 4)?),
            ));
        }
    }
    Ok(spans)
}

/// The logical content of a compressed file, given its decmpfs attribute and, for the types that
/// keep their chunks there, its resource fork.
pub(crate) fn decode(path: &str, xattr: &[u8], fork: Option<&[u8]>) -> Result<Vec<u8>> {
    let header = Header::parse(path, xattr)?;
    let size = to_usize(path, header.size)?;
    if header.in_fork {
        let fork = fork.ok_or_else(|| malformed(path, "its resource fork is missing"))?;
        let count = to_usize(path, header.size.div_ceil(BLOCK))?;
        let mut out = Vec::with_capacity(size.min(1 << 28));
        for (index, (from, to)) in fork_chunks(path, &header, fork, count)?
            .into_iter()
            .enumerate()
        {
            let expected = to_usize(path, BLOCK.min(header.size - index as u64 * BLOCK))?;
            out.extend(chunk(
                path,
                header.codec,
                span(path, fork, from, to)?,
                expected,
            )?);
        }
        Ok(out)
    } else if size == 0 {
        Ok(Vec::new())
    } else {
        chunk(
            path,
            header.codec,
            sub(xattr, HEADER, xattr.len().saturating_sub(HEADER))?,
            size,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use lzfse_rust::LzfseEncoder;

    use super::*;

    fn attr(kind: u32, size: u64, payload: &[u8]) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend(kind.to_le_bytes());
        bytes.extend(size.to_le_bytes());
        bytes.extend(payload);
        bytes
    }

    // A recognisable, compressible file of `len` bytes.
    fn sample(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| match index % 97 {
                0..=40 => b'a' + (index % 7) as u8,
                _ => (index / 97) as u8,
            })
            .collect()
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn lzfse(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        LzfseEncoder::default()
            .encode_bytes(data, &mut out)
            .unwrap();
        out
    }

    fn packed(codec: Codec, data: &[u8]) -> Vec<u8> {
        match codec {
            Codec::Zlib => zlib(data),
            Codec::Lzvn => lzvn::encode_for_test(data),
            Codec::Lzfse => lzfse(data),
            Codec::Lzbitmap => lzbitmap::encode_for_test(data),
            Codec::Plain => data.to_vec(),
        }
    }

    // The same chunk stored behind its marker byte.
    fn stored(codec: Codec, data: &[u8]) -> Vec<u8> {
        let mut out = vec![if codec == Codec::Lzvn { 0x06 } else { 0xff }];
        // Plain data has no compressed form to fall back from; the marker is all it has.
        out.extend(data);
        out
    }

    fn le(values: &[u32]) -> Vec<u8> {
        values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect()
    }

    // A resource fork in the layout of types 8 and 12: n + 1 offsets, then the chunks.
    fn offset_fork(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut at = (chunks.len() as u32 + 1) * 4;
        let mut offsets = vec![at];
        for chunk in chunks {
            at += chunk.len() as u32;
            offsets.push(at);
        }
        [le(&offsets), chunks.concat()].concat()
    }

    // A resource fork in the layout of type 4: the big-endian wrapper header, the data at 256.
    fn classic_fork(chunks: &[Vec<u8>]) -> Vec<u8> {
        let table = 4 + chunks.len() * 8;
        let mut entries = Vec::new();
        let mut at = table as u32;
        for chunk in chunks {
            entries.extend(le(&[at, chunk.len() as u32]));
            at += chunk.len() as u32;
        }
        let data = [le(&[chunks.len() as u32]), entries, chunks.concat()].concat();
        let mut fork = Vec::new();
        for field in [
            256u32,
            256 + data.len() as u32 + 4,
            data.len() as u32 + 4,
            50,
        ] {
            fork.extend(field.to_be_bytes());
        }
        fork.resize(256, 0);
        fork.extend((data.len() as u32).to_be_bytes());
        fork.extend(data);
        fork.extend([0u8; 50]);
        fork
    }

    fn inline_round_trip(kind: u32, codec: Codec) {
        let data = sample(3000);
        let xattr = attr(kind, 3000, &packed(codec, &data));
        assert_eq!(decode("f", &xattr, None).unwrap(), data);
        let xattr = attr(kind, 3000, &stored(codec, &data));
        assert_eq!(decode("f", &xattr, None).unwrap(), data);
    }

    fn fork_round_trip(kind: u32, codec: Codec) {
        // Two chunks, the second one short, then a stored chunk in the middle of three.
        let data = sample(BLOCK as usize + 5000);
        let chunks = [
            packed(codec, &data[..BLOCK as usize]),
            packed(codec, &data[BLOCK as usize..]),
        ];
        let build = |chunks: &[Vec<u8>]| match kind {
            4 | 10 => classic_fork(chunks),
            _ => offset_fork(chunks),
        };
        let xattr = attr(kind, data.len() as u64, &[]);
        assert_eq!(decode("f", &xattr, Some(&build(&chunks))).unwrap(), data);
        let mixed = [
            stored(codec, &data[..BLOCK as usize]),
            packed(codec, &data[BLOCK as usize..]),
        ];
        assert_eq!(decode("f", &xattr, Some(&build(&mixed))).unwrap(), data);
        // The fork is required.
        assert!(matches!(
            decode("f", &xattr, None),
            Err(ApfsError::Decmpfs { .. })
        ));
    }

    #[test]
    fn zlib_inline_type_3() {
        inline_round_trip(3, Codec::Zlib);
    }

    #[test]
    fn zlib_fork_type_4() {
        fork_round_trip(4, Codec::Zlib);
    }

    #[test]
    fn lzvn_inline_type_7() {
        inline_round_trip(7, Codec::Lzvn);
    }

    #[test]
    fn lzvn_fork_type_8() {
        fork_round_trip(8, Codec::Lzvn);
    }

    #[test]
    fn lzfse_inline_type_11() {
        inline_round_trip(11, Codec::Lzfse);
    }

    #[test]
    fn lzfse_fork_type_12() {
        fork_round_trip(12, Codec::Lzfse);
    }

    #[test]
    fn plain_inline_type_9() {
        inline_round_trip(9, Codec::Plain);
        // Bare data, without the marker byte.
        let data = sample(100);
        assert_eq!(decode("f", &attr(9, 100, &data), None).unwrap(), data);
    }

    #[test]
    fn plain_fork_type_10() {
        fork_round_trip(10, Codec::Plain);
    }

    #[test]
    fn lzbitmap_inline_type_13() {
        inline_round_trip(13, Codec::Lzbitmap);
    }

    #[test]
    fn lzbitmap_fork_type_14() {
        fork_round_trip(14, Codec::Lzbitmap);
    }

    #[test]
    fn an_empty_file_has_no_chunks() {
        assert!(decode("f", &attr(3, 0, &[]), None).unwrap().is_empty());
    }

    #[test]
    fn other_types_are_refused_by_number() {
        for kind in [1, 2, 5, 6, 15, 99] {
            let error = decode("f", &attr(kind, 4, &[0xff, 1, 2, 3, 4]), None).unwrap_err();
            assert!(
                matches!(error, ApfsError::UnsupportedCompression { kind: found, .. } if found == kind),
                "{error}"
            );
            assert!(error.to_string().contains(&format!("type {kind}")));
        }
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        // Wrong magic, short header, absurd size.
        assert!(decode("f", b"nope0000000000000", None).is_err());
        assert!(decode("f", b"fpmc", None).is_err());
        assert!(matches!(
            decode("f", &attr(3, u64::MAX, &[0xff]), None),
            Err(ApfsError::Decmpfs { .. })
        ));
        // A chunk of the wrong length, a bad marker, a bad stream.
        assert!(decode("f", &attr(3, 5, &[0xff, 1, 2]), None).is_err());
        assert!(decode("f", &attr(3, 2, &[0x00, 1, 2]), None).is_err());
        assert!(decode("f", &attr(3, 2, &[0x78, 0x9c, 0xde, 0xad]), None).is_err());
        assert!(decode("f", &attr(11, 2, &[0x62, 0x76, 0x78]), None).is_err());
        assert!(decode("f", &attr(7, 100, &[0xe1, 1]), None).is_err());
        // A chunk table that runs past the fork, or points outside it.
        let xattr = attr(8, 10, &[]);
        assert!(decode("f", &xattr, Some(&[])).is_err());
        assert!(decode("f", &xattr, Some(&le(&[8, 9999]))).is_err());
        assert!(decode("f", &xattr, Some(&le(&[8, 4]))).is_err());
        let xattr = attr(4, 10, &[]);
        assert!(decode("f", &xattr, Some(&[0xff; 8])).is_err());
        assert!(decode("f", &xattr, Some(&[0u8; 64])).is_err());
        // A chunk count in the classic fork that is too small for the size.
        let mut fork = classic_fork(&[stored(Codec::Zlib, &[1; 10])]);
        fork[256 + 4..256 + 8].copy_from_slice(&0u32.to_le_bytes());
        assert!(decode("f", &xattr, Some(&fork)).is_err());
    }

    #[test]
    fn a_stream_cannot_expand_past_its_chunk() {
        // 64 KiB of zeros deflates to a few bytes; claiming 100 bytes must fail, not allocate.
        let bomb = zlib(&vec![0u8; BLOCK as usize]);
        assert!(decode("f", &attr(3, 100, &bomb), None).is_err());
    }
}
