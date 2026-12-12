use crate::bytes::read_uleb128;
use crate::error::{Error, Result};
use crate::metadata::LC_SEGMENT_SPLIT_INFO;
use crate::thin::Slice;

// The v2 format and its kinds are documented in dyld's mach_o/SplitSeg.h.
pub const DYLD_CACHE_ADJ_V2_FORMAT: u8 = 0x7f;
pub const DYLD_CACHE_ADJ_V2_POINTER_32: u8 = 0x01;
pub const DYLD_CACHE_ADJ_V2_POINTER_64: u8 = 0x02;
pub const DYLD_CACHE_ADJ_V2_DELTA_32: u8 = 0x03;
pub const DYLD_CACHE_ADJ_V2_DELTA_64: u8 = 0x04;
pub const DYLD_CACHE_ADJ_V2_ARM64_ADRP: u8 = 0x05;
pub const DYLD_CACHE_ADJ_V2_ARM64_OFF12: u8 = 0x06;
pub const DYLD_CACHE_ADJ_V2_ARM64_BR26: u8 = 0x07;
pub const DYLD_CACHE_ADJ_V2_ARM_MOVW_MOVT: u8 = 0x08;
pub const DYLD_CACHE_ADJ_V2_ARM_BR24: u8 = 0x09;
pub const DYLD_CACHE_ADJ_V2_THUMB_MOVW_MOVT: u8 = 0x0a;
pub const DYLD_CACHE_ADJ_V2_THUMB_BR22: u8 = 0x0b;
pub const DYLD_CACHE_ADJ_V2_IMAGE_OFF_32: u8 = 0x0c;
pub const DYLD_CACHE_ADJ_V2_THREADED_POINTER_64: u8 = 0x0d;

/// One place in a section that refers to another section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitReference {
    /// One of the `DYLD_CACHE_ADJ_V2_*` kinds.
    pub kind: u8,
    /// A section ordinal, where 0 is the Mach-O header and `n` is `Slice::sections()[n - 1]`.
    pub from_section: u64,
    pub from_offset: u64,
    pub to_section: u64,
    pub to_offset: u64,
}

/// Parse the payload of `LC_SEGMENT_SPLIT_INFO` in its version 2 format: the ULEB128 stream
/// `<count> (<from> <to> <count> (<to delta> <count> (<kind> <count> <from delta>*)*)*)*`.
pub fn parse_split_info(data: &[u8]) -> Result<Vec<SplitReference>> {
    if data.first() != Some(&DYLD_CACHE_ADJ_V2_FORMAT) {
        Err(Error::unsupported(
            "segment split info is not in the version 2 format",
        ))
    } else {
        let mut position = 1;
        let mut references = Vec::new();
        let pair_count = read_uleb128(data, &mut position)?;
        for _ in 0..pair_count {
            let from_section = read_uleb128(data, &mut position)?;
            let to_section = read_uleb128(data, &mut position)?;
            let to_count = read_uleb128(data, &mut position)?;
            let mut to_offset: u64 = 0;
            for _ in 0..to_count {
                to_offset = to_offset
                    .checked_add(read_uleb128(data, &mut position)?)
                    .ok_or_else(|| Error::malformed("a split info offset overflows"))?;
                let kind_count = read_uleb128(data, &mut position)?;
                for _ in 0..kind_count {
                    let kind = u8::try_from(read_uleb128(data, &mut position)?)
                        .ok()
                        .filter(|kind| (1..=DYLD_CACHE_ADJ_V2_THREADED_POINTER_64).contains(kind))
                        .ok_or_else(|| Error::malformed("a split info kind is unknown"))?;
                    let from_count = read_uleb128(data, &mut position)?;
                    let mut from_offset: u64 = 0;
                    for _ in 0..from_count {
                        from_offset = from_offset
                            .checked_add(read_uleb128(data, &mut position)?)
                            .ok_or_else(|| Error::malformed("a split info offset overflows"))?;
                        references.push(SplitReference {
                            kind,
                            from_section,
                            from_offset,
                            to_section,
                            to_offset,
                        });
                    }
                }
            }
        }
        Ok(references)
    }
}

impl Slice {
    /// The references `LC_SEGMENT_SPLIT_INFO` lists, if the command is there.
    pub fn split_info(&self) -> Result<Option<Vec<SplitReference>>> {
        self.linkedit_data_bytes(LC_SEGMENT_SPLIT_INFO)?
            .map(parse_split_info)
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::write_uleb128;
    use crate::{HeaderBuilder, LinkeditData};

    type ToOffset = (u64, Vec<(u64, Vec<u64>)>);

    /// Pairs of `(from, to)` sections, each with `(to delta, [(kind, [from deltas])])`.
    fn stream(pairs: &[(u64, u64, Vec<ToOffset>)]) -> Vec<u8> {
        let mut out = vec![DYLD_CACHE_ADJ_V2_FORMAT];
        write_uleb128(&mut out, pairs.len() as u64);
        for (from, to, to_offsets) in pairs {
            write_uleb128(&mut out, *from);
            write_uleb128(&mut out, *to);
            write_uleb128(&mut out, to_offsets.len() as u64);
            for (delta, kinds) in to_offsets {
                write_uleb128(&mut out, *delta);
                write_uleb128(&mut out, kinds.len() as u64);
                for (kind, from_deltas) in kinds {
                    write_uleb128(&mut out, *kind);
                    write_uleb128(&mut out, from_deltas.len() as u64);
                    from_deltas
                        .iter()
                        .for_each(|delta| write_uleb128(&mut out, *delta));
                }
            }
        }
        out
    }

    #[test]
    fn references_are_flattened_with_absolute_offsets() {
        let data = stream(&[
            (
                1,
                2,
                vec![
                    (0x10, vec![(5, vec![0x100, 0x8])]),
                    (0x200, vec![(7, vec![0x4]), (2, vec![0x90])]),
                ],
            ),
            (3, 1, vec![(0, vec![(13, vec![0x1000000])])]),
        ]);
        let references = parse_split_info(&data).unwrap();
        let summary: Vec<(u8, u64, u64, u64, u64)> = references
            .iter()
            .map(|r| {
                (
                    r.kind,
                    r.from_section,
                    r.from_offset,
                    r.to_section,
                    r.to_offset,
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (5, 1, 0x100, 2, 0x10),
                (5, 1, 0x108, 2, 0x10),
                (7, 1, 0x4, 2, 0x210),
                (2, 1, 0x90, 2, 0x210),
                (13, 3, 0x1000000, 1, 0),
            ]
        );
    }

    #[test]
    fn the_command_is_found_in_a_file() {
        let data = stream(&[(1, 1, vec![(0, vec![(2, vec![0x20])])])]);
        let mut builder = HeaderBuilder::new(0x0100_000c, 2, crate::MH_FILESET);
        builder.add_command(
            LinkeditData {
                command: LC_SEGMENT_SPLIT_INFO,
                offset: 0x40,
                size: data.len() as u32,
            }
            .to_bytes(),
        );
        let mut file = builder.build().unwrap();
        file.resize(0x40, 0);
        file.extend_from_slice(&data);
        let slice = Slice::parse(file).unwrap();
        assert_eq!(slice.split_info().unwrap().unwrap().len(), 1);
    }

    #[test]
    fn other_versions_and_bad_streams_are_refused() {
        assert!(matches!(
            parse_split_info(&[0x7e, 0]),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(parse_split_info(&[]), Err(Error::Unsupported(_))));
        // Truncated in the middle of a pair.
        assert!(matches!(
            parse_split_info(&[0x7f, 1, 1]),
            Err(Error::Malformed(_))
        ));
        // Kind 14 does not exist.
        let bad_kind = stream(&[(1, 1, vec![(0, vec![(14, vec![0])])])]);
        assert!(matches!(
            parse_split_info(&bad_kind),
            Err(Error::Malformed(_))
        ));
        // A ULEB128 value longer than 64 bits.
        let mut overlong = vec![0x7f];
        overlong.extend_from_slice(&[0xff; 11]);
        assert!(matches!(
            parse_split_info(&overlong),
            Err(Error::Malformed(_))
        ));
    }
}
