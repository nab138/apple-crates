// LZBITMAP ("ZBM"), the codec behind decmpfs types 13 and 14. This is a port of the decompressor
// in libzbitmap (https://github.com/eafer/libzbitmap, Ernesto A. Fernandez, Corellium LLC; the
// Linux apfs driver carries it as GPL-2.0+ OR MIT, and I took the MIT terms). Output is built in
// chunks of at most 32 KiB: each holds a table of twelve bitmaps, a data area of literal bytes and
// three metadata areas that say which bitmap to apply, for how long, and at what repeat period.

const MAGIC: &[u8; 4] = b"ZBM\x09";
const CHUNK_MAX: usize = 0x8000;
// The chunk header (length and decompressed length) and the full header of a compressed chunk.
const CHUNK_HEADER: usize = 6;
const COMPRESSED_HEADER: usize = 15;
// Bitmap numbers 3 to 14 index the table; 0 to 2 take the next bitmap from the second metadata
// area (and say how many bytes of the new period to read); 15 introduces a repetition count.
const BITMAP_BASE: u8 = 3;
const BITMAP_COUNT: usize = 12;
const BITMAP_BYTES: usize = 17;
const MAX_PERIOD_BYTES: u8 = 2;

#[derive(Debug, thiserror::Error)]
pub enum LZBitmapError {
    #[error("the stream does not start with the ZBM magic")]
    Magic,
    #[error("a chunk is malformed: {0}")]
    Chunk(&'static str),
    #[error("the stream decodes to {produced} bytes, not {expected}")]
    Size { produced: usize, expected: usize },
}

fn u24(bytes: &[u8], at: usize) -> Result<usize, LZBitmapError> {
    bytes
        .get(at..at + 3)
        .map(|b| usize::from(b[0]) | usize::from(b[1]) << 8 | usize::from(b[2]) << 16)
        .ok_or(LZBitmapError::Chunk("a header is cut short"))
}

#[derive(Clone, Copy, Default)]
struct Bitmap {
    bits: u8,
    period_bytes: u8,
}

struct Chunk<'lt> {
    bytes: &'lt [u8],
    data: usize,
    meta_1: usize,
    meta_2: usize,
    // The third metadata area is read in nibbles, low first: this counts them from `meta_3`.
    meta_3: usize,
    nibble: usize,
    period: usize,
    bitmaps: [Bitmap; BITMAP_COUNT],
}

impl Chunk<'_> {
    fn byte(&self, at: usize) -> Result<u8, LZBitmapError> {
        self.bytes
            .get(at)
            .copied()
            .ok_or(LZBitmapError::Chunk("an area runs past the chunk"))
    }

    fn read_nibble(&mut self) -> Result<u8, LZBitmapError> {
        let byte = self.byte(self.meta_3 + self.nibble / 2)?;
        let nibble = if self.nibble.is_multiple_of(2) {
            byte & 15
        } else {
            byte >> 4
        };
        self.nibble += 1;
        Ok(nibble)
    }

    fn read_bitmaps(&mut self) -> Result<(), LZBitmapError> {
        let start = self
            .bytes
            .len()
            .checked_sub(BITMAP_BYTES)
            .ok_or(LZBitmapError::Chunk("there is no room for the bitmaps"))?;
        let mut bit = 0;
        let mut take = |count: usize| -> Result<u8, LZBitmapError> {
            let mut value = 0;
            for index in 0..count {
                let byte = self
                    .bytes
                    .get(start + bit / 8)
                    .ok_or(LZBitmapError::Chunk("the bitmaps run past the chunk"))?;
                value |= (byte >> (bit % 8) & 1) << index;
                bit += 1;
            }
            Ok(value)
        };
        for index in 0..BITMAP_COUNT {
            let bits = take(8)?;
            let period_bytes = take(2)?;
            if period_bytes > MAX_PERIOD_BYTES {
                return Err(LZBitmapError::Chunk("a bitmap reads too long a period"));
            }
            self.bitmaps[index] = Bitmap { bits, period_bytes };
        }
        Ok(())
    }

    // Write up to eight bytes: a literal from the data area for a set bit, otherwise a copy from
    // `period` bytes back.
    fn apply(
        &mut self,
        bitmap: Bitmap,
        out: &mut Vec<u8>,
        end: usize,
    ) -> Result<(), LZBitmapError> {
        if bitmap.period_bytes > 0 {
            self.period = 0;
            for index in 0..bitmap.period_bytes {
                self.period |= usize::from(self.byte(self.meta_1)?) << (index * 8);
                self.meta_1 += 1;
            }
        }
        if self.period == 0 {
            return Err(LZBitmapError::Chunk("the repeat period is zero"));
        }
        for index in 0..8 {
            if out.len() == end {
                break;
            }
            if bitmap.bits >> index & 1 == 1 {
                out.push(self.byte(self.data)?);
                self.data += 1;
            } else {
                let from = out
                    .len()
                    .checked_sub(self.period)
                    .ok_or(LZBitmapError::Chunk("a copy reaches before the output"))?;
                out.push(out[from]);
            }
        }
        Ok(())
    }

    fn apply_number(
        &mut self,
        number: u8,
        out: &mut Vec<u8>,
        end: usize,
    ) -> Result<(), LZBitmapError> {
        if number == 15 {
            return Err(LZBitmapError::Chunk("a repetition count has no bitmap"));
        }
        let bitmap = if number >= BITMAP_BASE {
            self.bitmaps[usize::from(number - BITMAP_BASE)]
        } else {
            let bits = self.byte(self.meta_2)?;
            self.meta_2 += 1;
            Bitmap {
                bits,
                period_bytes: number,
            }
        };
        self.apply(bitmap, out, end)
    }

    fn repetitions(&mut self, left: usize) -> Result<u16, LZBitmapError> {
        // The last eight bytes are not followed by a count.
        if left <= 8 {
            return Ok(1);
        }
        let mut nibble = self.read_nibble()?;
        if nibble != 15 {
            self.nibble -= 1;
            return Ok(1);
        }
        let mut total: u16 = 4;
        while nibble == 15 {
            nibble = self.read_nibble()?;
            total = total
                .checked_add(u16::from(nibble))
                .ok_or(LZBitmapError::Chunk("a repetition count overflows"))?;
        }
        Ok(total)
    }
}

// Decode one compressed chunk of `size` bytes, appending to `out`.
fn compressed(bytes: &[u8], size: usize, out: &mut Vec<u8>) -> Result<(), LZBitmapError> {
    let offset = |at| {
        u24(bytes, at).and_then(|offset| {
            if offset < bytes.len() {
                Ok(offset)
            } else {
                Err(LZBitmapError::Chunk(
                    "a metadata offset is outside the chunk",
                ))
            }
        })
    };
    let mut chunk = Chunk {
        bytes,
        data: COMPRESSED_HEADER,
        meta_1: offset(CHUNK_HEADER)?,
        meta_2: offset(CHUNK_HEADER + 3)?,
        meta_3: offset(CHUNK_HEADER + 6)?,
        nibble: 0,
        period: 8,
        bitmaps: [Bitmap::default(); BITMAP_COUNT],
    };
    chunk.read_bitmaps()?;
    let end = out.len() + size;
    while out.len() < end {
        let number = chunk.read_nibble()?;
        for _ in 0..chunk.repetitions(end - out.len())? {
            chunk.apply_number(number, out, end)?;
        }
    }
    Ok(())
}

/// Decode `src` into exactly `expected` bytes.
pub fn decode(src: &[u8], expected: usize) -> Result<Vec<u8>, LZBitmapError> {
    if src.get(..4) != Some(MAGIC) {
        return Err(LZBitmapError::Magic);
    }
    let mut out: Vec<u8> = Vec::with_capacity(expected);
    let mut at = 4;
    // The last chunk decompresses to nothing.
    loop {
        let header = src
            .get(at..)
            .ok_or(LZBitmapError::Chunk("a header is cut short"))?;
        let length = u24(header, 0)?;
        let size = u24(header, 3)?;
        let bytes = header
            .get(..length)
            .ok_or(LZBitmapError::Chunk("a chunk runs past the stream"))?;
        if size > CHUNK_MAX || size > expected - out.len().min(expected) {
            return Err(LZBitmapError::Chunk("a chunk decompresses to too much"));
        }
        if length == size + CHUNK_HEADER {
            out.extend_from_slice(&bytes[CHUNK_HEADER..]);
        } else if length < COMPRESSED_HEADER {
            return Err(LZBitmapError::Chunk("a chunk is too short for its header"));
        } else {
            compressed(bytes, size, &mut out)?;
        }
        at += length;
        if size == 0 {
            break;
        }
    }
    if out.len() == expected {
        Ok(out)
    } else {
        Err(LZBitmapError::Size {
            produced: out.len(),
            expected,
        })
    }
}

// A stream of uncompressed chunks of at most 32 KiB, which the format allows.
#[cfg(test)]
pub(crate) fn encode_for_test(data: &[u8]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    for piece in data.chunks(CHUNK_MAX).chain([&[][..]]) {
        out.extend(plain_chunk(piece));
    }
    out
}

// A chunk header and the bytes after it, for an uncompressed chunk.
#[cfg(test)]
fn plain_chunk(data: &[u8]) -> Vec<u8> {
    [
        u24_bytes(data.len() + CHUNK_HEADER).as_slice(),
        &u24_bytes(data.len()),
        data,
    ]
    .concat()
}

#[cfg(test)]
fn u24_bytes(value: usize) -> [u8; 3] {
    [value as u8, (value >> 8) as u8, (value >> 16) as u8]
}

#[cfg(test)]
mod tests {
    use super::*;

    // The bitmap table of a compressed chunk: number 3 copies eight literals, number 4 copies eight
    // bytes from `period` back. Ten bits each, low bit first.
    fn bitmap_table() -> Vec<u8> {
        let mut bits = Vec::new();
        for (map, period) in [(0xffu8, 0u8), (0x00, 0)].into_iter().chain([(0, 0); 10]) {
            bits.extend((0..8).map(|index| map >> index & 1));
            bits.extend((0..2).map(|index| period >> index & 1));
        }
        let mut bytes = vec![0u8; BITMAP_BYTES];
        for (index, bit) in bits.iter().enumerate() {
            bytes[index / 8] |= bit << (index % 8);
        }
        bytes
    }

    // A compressed chunk made of: eight literals, four repeats of the copy bitmap (a repetition
    // count of nibbles f, 0 means four), eight more literals.
    fn compressed_chunk(literals: &[u8; 16]) -> (Vec<u8>, Vec<u8>) {
        let nibbles = [3u8, 4, 15, 0, 3];
        let meta_3: Vec<u8> = nibbles
            .chunks(2)
            .map(|pair| pair[0] | pair.get(1).copied().unwrap_or(0) << 4)
            .collect();
        let body = [
            vec![0u8; COMPRESSED_HEADER - CHUNK_HEADER - 9],
            literals.to_vec(),
        ]
        .concat();
        let meta_at = CHUNK_HEADER + 9 + body.len();
        let length = meta_at + meta_3.len() + BITMAP_BYTES;
        let size = 8 + 32 + 8;
        let chunk = [
            u24_bytes(length).as_slice(),
            &u24_bytes(size),
            &u24_bytes(meta_at),
            &u24_bytes(meta_at),
            &u24_bytes(meta_at),
            &body,
            &meta_3,
            &bitmap_table(),
        ]
        .concat();
        let mut want = literals[..8].to_vec();
        for _ in 0..4 {
            want.extend_from_within(want.len() - 8..);
        }
        want.extend(&literals[8..]);
        (chunk, want)
    }

    #[test]
    fn uncompressed_chunks_copy_through() {
        let stream = [
            MAGIC.as_slice(),
            &plain_chunk(b"hello"),
            &plain_chunk(b" world"),
            &plain_chunk(b""),
        ]
        .concat();
        assert_eq!(decode(&stream, 11).unwrap(), b"hello world");
    }

    #[test]
    fn a_bitmap_chunk_decodes() {
        let literals = *b"ABCDEFGHstuvwxyz";
        let (chunk, want) = compressed_chunk(&literals);
        assert_eq!(want.len(), 48);
        let stream = [MAGIC.as_slice(), &chunk, &plain_chunk(b"")].concat();
        assert_eq!(decode(&stream, 48).unwrap(), want);
        // Following a plain chunk, the copies may reach into it.
        let stream = [
            MAGIC.as_slice(),
            &plain_chunk(b"12345678"),
            &chunk,
            &plain_chunk(b""),
        ]
        .concat();
        assert_eq!(&decode(&stream, 56).unwrap()[8..], &want[..]);
    }

    #[test]
    fn malformed_streams_are_errors() {
        assert!(matches!(decode(b"ZBX\x09", 0), Err(LZBitmapError::Magic)));
        assert!(decode(MAGIC, 0).is_err());
        // The wrong expected size, a chunk longer than the stream, a chunk larger than allowed.
        let stream = [MAGIC.as_slice(), &plain_chunk(b"hello"), &plain_chunk(b"")].concat();
        assert!(decode(&stream, 6).is_err());
        assert!(decode(&stream, 4).is_err());
        assert!(decode(&stream[..8], 5).is_err());
        let (chunk, _) = compressed_chunk(b"ABCDEFGHstuvwxyz");
        // Every truncation and every corrupted byte is an error or a different output, never a panic.
        let stream = [MAGIC.as_slice(), &chunk, &plain_chunk(b"")].concat();
        for cut in 0..stream.len() {
            let _ = decode(&stream[..cut], 48);
        }
        for index in 4..stream.len() {
            let mut bad = stream.clone();
            bad[index] ^= 0xff;
            let _ = decode(&bad, 48);
        }
    }
}
