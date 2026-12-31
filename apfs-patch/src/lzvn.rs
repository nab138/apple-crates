// Apple's LZVN, the codec behind decmpfs types 7 and 8 (and the inner block of a small LZFSE
// stream). Raw LZVN has no public decoder in lzfse_rust, so this follows Apple's lzvn_decode: a
// stream of opcodes, each with a literal, a match, or both, ended by an end-of-stream opcode.

#[derive(Debug, thiserror::Error)]
pub enum LZVNError {
    #[error("the stream ends inside an instruction")]
    Truncated,
    #[error("the stream uses the undefined opcode {0:#04x}")]
    Undefined(u8),
    #[error("a match reaches {distance} bytes back with only {produced} bytes produced")]
    Distance { distance: usize, produced: usize },
    #[error("the stream ends after {produced} of {expected} bytes")]
    Short { produced: usize, expected: usize },
}

enum Opcode {
    // LLMMMDDD DDDDDDDD: literal 0-3, match 3-10, distance 0-2047.
    SmallDistance,
    // 101LLMMM DDDDDDMM DDDDDDDD: literal 0-3, match 3-34, distance 0-16383.
    MediumDistance,
    // LLMMM111 DDDDDDDD DDDDDDDD: literal 0-3, match 3-10, distance 0-65535.
    LargeDistance,
    // LLMMM110: like SmallDistance, with the previous distance.
    PreviousDistance,
    // 1111MMMM: a match of 1-15 at the previous distance.
    SmallMatch,
    // 11110000 MMMMMMMM: a match of 16-271 at the previous distance.
    LargeMatch,
    // 1110LLLL: a literal of 0-15.
    SmallLiteral,
    // 11100000 LLLLLLLL: a literal of 16-271.
    LargeLiteral,
    Nop,
    EndOfStream,
    Undefined,
}

fn opcode(byte: u8) -> Opcode {
    match byte {
        0x06 => Opcode::EndOfStream,
        0x0e | 0x16 => Opcode::Nop,
        0x1e | 0x26 | 0x2e | 0x36 | 0x3e | 0x70..=0x7f | 0xd0..=0xdf => Opcode::Undefined,
        0xe0 => Opcode::LargeLiteral,
        0xe1..=0xef => Opcode::SmallLiteral,
        0xf0 => Opcode::LargeMatch,
        0xf1..=0xff => Opcode::SmallMatch,
        0xa0..=0xbf => Opcode::MediumDistance,
        _ => match byte & 7 {
            7 => Opcode::LargeDistance,
            6 => Opcode::PreviousDistance,
            _ => Opcode::SmallDistance,
        },
    }
}

fn byte_at(src: &[u8], at: usize) -> Result<usize, LZVNError> {
    src.get(at)
        .map(|byte| usize::from(*byte))
        .ok_or(LZVNError::Truncated)
}

fn pair_at(src: &[u8], at: usize) -> Result<usize, LZVNError> {
    Ok(byte_at(src, at)? | byte_at(src, at + 1)? << 8)
}

/// Decode `src` into exactly `expected` bytes.
pub fn decode(src: &[u8], expected: usize) -> Result<Vec<u8>, LZVNError> {
    let mut out: Vec<u8> = Vec::with_capacity(expected);
    let mut at = 0;
    let mut distance = 0;
    while out.len() < expected {
        let first = *src.get(at).ok_or(LZVNError::Truncated)?;
        let op = usize::from(first);
        // (header length, literal length, match length)
        let (header, literal, matched) = match opcode(first) {
            Opcode::EndOfStream => break,
            Opcode::Undefined => return Err(LZVNError::Undefined(first)),
            Opcode::Nop => {
                at += 1;
                continue;
            }
            Opcode::SmallDistance => {
                distance = (op & 7) << 8 | byte_at(src, at + 1)?;
                (2, op >> 6, (op >> 3 & 7) + 3)
            }
            Opcode::MediumDistance => {
                let rest = pair_at(src, at + 1)?;
                distance = rest >> 2;
                (3, op >> 3 & 3, ((op & 7) << 2 | rest & 3) + 3)
            }
            Opcode::LargeDistance => {
                distance = pair_at(src, at + 1)?;
                (3, op >> 6, (op >> 3 & 7) + 3)
            }
            Opcode::PreviousDistance => (1, op >> 6, (op >> 3 & 7) + 3),
            Opcode::SmallMatch => (1, 0, op & 15),
            Opcode::LargeMatch => (2, 0, byte_at(src, at + 1)? + 16),
            Opcode::SmallLiteral => (1, op & 15, 0),
            Opcode::LargeLiteral => (2, byte_at(src, at + 1)? + 16, 0),
        };
        at += header;
        let literal_end = at.checked_add(literal).ok_or(LZVNError::Truncated)?;
        let bytes = src.get(at..literal_end).ok_or(LZVNError::Truncated)?;
        let room = expected - out.len();
        out.extend_from_slice(&bytes[..literal.min(room)]);
        at = literal_end;
        if matched > 0 && out.len() < expected {
            if distance == 0 || distance > out.len() {
                return Err(LZVNError::Distance {
                    distance,
                    produced: out.len(),
                });
            }
            // The copy may overlap itself (distance 1 splats a byte), so it goes one by one.
            for _ in 0..matched.min(expected - out.len()) {
                out.push(out[out.len() - distance]);
            }
        }
    }
    if out.len() == expected {
        Ok(out)
    } else {
        Err(LZVNError::Short {
            produced: out.len(),
            expected,
        })
    }
}

// A greedy LZVN encoder for tests: runs of literals, and matches found through a hash of three
// bytes, written as large-distance, large-match and small-match opcodes.
#[cfg(test)]
pub(crate) fn encode_for_test(input: &[u8]) -> Vec<u8> {
    fn literals(out: &mut Vec<u8>, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let take = bytes.len().min(271);
            if take < 16 {
                out.push(0xe0 | take as u8);
            } else {
                out.extend([0xe0, (take - 16) as u8]);
            }
            out.extend(&bytes[..take]);
            bytes = &bytes[take..];
        }
    }

    let mut out = Vec::new();
    let mut table = std::collections::HashMap::new();
    let (mut at, mut pending) = (0, 0);
    while at < input.len() {
        let found = input
            .get(at..at + 3)
            .and_then(|key| table.insert(key, at))
            .filter(|before| at - before < 65536);
        match found {
            Some(before) => {
                let length = (0..input.len() - at)
                    .take_while(|index| input[before + index] == input[at + index])
                    .count();
                literals(&mut out, &input[pending..at]);
                let distance = (at - before) as u16;
                let first = length.min(10);
                out.push((first as u8 - 3) << 3 | 7);
                out.extend(distance.to_le_bytes());
                let mut rest = length - first;
                while rest > 0 {
                    let step = rest.min(271);
                    if step >= 16 {
                        out.extend([0xf0, (step - 16) as u8]);
                    } else {
                        out.push(0xf0 | step as u8);
                    }
                    rest -= step;
                }
                at += length;
                pending = at;
            }
            None => at += 1,
        }
    }
    literals(&mut out, &input[pending..]);
    out.extend([0x06, 0, 0, 0, 0, 0, 0, 0]);
    out
}

#[cfg(test)]
mod tests {
    use lzfse_rust::LzfseEncoder;

    use super::*;

    // A small input makes lzfse_rust write one LZVN block ("bvxn"): magic, raw size, payload size,
    // the payload, the end marker. The payload is a stream from Apple's own encoder.
    fn reference(input: &[u8]) -> Vec<u8> {
        let mut stream = Vec::new();
        LzfseEncoder::default()
            .encode_bytes(input, &mut stream)
            .unwrap();
        assert_eq!(&stream[..4], b"bvxn");
        let payload = u32::from_le_bytes([stream[8], stream[9], stream[10], stream[11]]) as usize;
        stream[12..12 + payload].to_vec()
    }

    #[test]
    fn hand_built_opcodes_decode() {
        #[rustfmt::skip]
        let stream = [
            0xe3, b'a', b'b', b'c',     // small literal "abc"
            0b00_010_111, 3, 0,         // large distance: M5 at D3 -> "abcabcab"
            0b01_001_110, b'z',         // previous distance: literal "z", M4 at D3 -> "abza"
            0xf2,                       // small match: M2 at D3 -> "bz"
            0xa0, 0x04, 0, // medium distance: M3 at D1 splats the last byte
            0x06, 0, 0, 0, 0, 0, 0, 0,  // end of stream
        ];
        assert_eq!(decode(&stream, 18).unwrap(), b"abcabcabzabzabzzzz");
    }

    #[test]
    fn small_distance_with_literal() {
        // L2 M3 D=2: "xy" then copy "xyx"
        let stream = [0b10_000_000, 2, b'x', b'y', 0x06, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(decode(&stream, 5).unwrap(), b"xyxyx");
    }

    #[test]
    fn round_trips_through_the_reference_encoder() {
        let mut input = Vec::new();
        for index in 0..900u32 {
            input.extend_from_slice(b"decmpfs chunk ");
            input.extend_from_slice(&index.to_le_bytes()[..1]);
        }
        input.truncate(3000);
        assert_eq!(decode(&reference(&input), input.len()).unwrap(), input);
        let flat = vec![7u8; 2500];
        assert_eq!(decode(&reference(&flat), flat.len()).unwrap(), flat);
        let short = b"hello hello hello hello hello".to_vec();
        assert_eq!(decode(&reference(&short), short.len()).unwrap(), short);
    }

    #[test]
    fn round_trips_through_the_test_encoder() {
        let mut input: Vec<u8> = (0..70_000u64).map(|n| (n * n / 7 % 251) as u8).collect();
        input.extend(vec![9u8; 1000]);
        input.extend(b"the end, the end, the end");
        assert_eq!(
            decode(&encode_for_test(&input), input.len()).unwrap(),
            input
        );
        assert_eq!(decode(&encode_for_test(b""), 0).unwrap(), b"");
    }

    #[test]
    fn malformed_streams_are_errors() {
        assert!(matches!(decode(&[], 4), Err(LZVNError::Truncated)));
        assert!(matches!(
            decode(&[0x1e], 4),
            Err(LZVNError::Undefined(0x1e))
        ));
        // A match with nothing produced yet.
        assert!(matches!(
            decode(&[0b00_000_000, 5, 0x06], 4),
            Err(LZVNError::Distance { .. })
        ));
        // A literal that runs off the stream.
        assert!(matches!(
            decode(&[0xef, 1, 2], 15),
            Err(LZVNError::Truncated)
        ));
        // The stream ends before the expected size.
        assert!(matches!(
            decode(&[0xe1, b'a', 0x06, 0, 0, 0, 0, 0, 0, 0], 4),
            Err(LZVNError::Short { .. })
        ));
        // Random bytes never panic.
        let mut state = 0x1234_5678u32;
        for _ in 0..200 {
            let junk: Vec<u8> = (0..64)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (state >> 24) as u8
                })
                .collect();
            let _ = decode(&junk, 100);
        }
    }
}
