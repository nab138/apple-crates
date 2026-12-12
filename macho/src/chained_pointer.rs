use crate::bytes::{bytes_at, u64_at};
use crate::error::{Error, Result};

// Pointer formats and their bit layouts are documented in dyld's <mach-o/fixup-chains.h>.
pub const DYLD_CHAINED_PTR_ARM64E: u16 = 1;
pub const DYLD_CHAINED_PTR_64: u16 = 2;
pub const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
pub const DYLD_CHAINED_PTR_ARM64E_KERNEL: u16 = 7;
pub const DYLD_CHAINED_PTR_64_KERNEL_CACHE: u16 = 8;
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND: u16 = 9;
pub const DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE: u16 = 11;
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND24: u16 = 12;

/// `page_start` value for a page without fixups.
pub const DYLD_CHAINED_PTR_START_NONE: u16 = 0xffff;
/// `page_start` flag: the low bits index `chain_starts`.
pub const DYLD_CHAINED_PTR_START_MULTI: u16 = 0x8000;
/// `chain_starts` flag on the last start of a page.
pub const DYLD_CHAINED_PTR_START_LAST: u16 = 0x8000;

/// How an authenticated pointer is signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerAuth {
    pub diversity: u16,
    /// `addrDiv`: the pointer's own address is mixed into the discriminator.
    pub address_diversified: bool,
    /// 0 to 3: IA, IB, DA, DB.
    pub key: u8,
}

impl PointerAuth {
    /// The authentication fields of an arm64e pointer word: diversity in bits 32 to 47, `addrDiv`
    /// in bit 48 and the key in bits 49 and 50.
    pub fn from_pointer_bits(raw: u64) -> PointerAuth {
        decode_auth(raw)
    }
}

/// One slot of a fixup chain, without its link to the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fixup {
    /// `target` is a vm address or a vm offset depending on the format; for the
    /// kernel cache format it is `basePointers[cache_level] + target`.
    Rebase {
        target: u64,
        high8: u8,
        cache_level: u8,
        auth: Option<PointerAuth>,
    },
    Bind {
        ordinal: u32,
        addend: i64,
        auth: Option<PointerAuth>,
    },
}

/// The distance in bytes that one unit of a pointer's `next` field covers.
pub fn pointer_stride(format: u16) -> Result<usize> {
    match format {
        DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE => Ok(1),
        DYLD_CHAINED_PTR_ARM64E
        | DYLD_CHAINED_PTR_ARM64E_USERLAND
        | DYLD_CHAINED_PTR_ARM64E_USERLAND24 => Ok(8),
        DYLD_CHAINED_PTR_64
        | DYLD_CHAINED_PTR_64_OFFSET
        | DYLD_CHAINED_PTR_ARM64E_KERNEL
        | DYLD_CHAINED_PTR_64_KERNEL_CACHE => Ok(4),
        format => Err(Error::unsupported(format!(
            "chained pointer format {format} is not supported"
        ))),
    }
}

fn field(raw: u64, shift: u32, width: u32) -> u64 {
    (raw >> shift) & ((1 << width) - 1)
}

fn sign_extend(value: u64, width: u32) -> i64 {
    let unused = 64 - width;
    ((value << unused) as i64) >> unused
}

/// `value` placed at `shift`, if it fits in `width` bits.
fn place(value: u64, shift: u32, width: u32, what: &str) -> Result<u64> {
    if value >> width == 0 {
        Ok(value << shift)
    } else {
        Err(Error::unencodable(format!(
            "{what} {value:#x} does not fit in {width} bits"
        )))
    }
}

fn place_signed(value: i64, shift: u32, width: u32, what: &str) -> Result<u64> {
    if sign_extend(value as u64 & ((1 << width) - 1), width) == value {
        Ok((value as u64 & ((1 << width) - 1)) << shift)
    } else {
        Err(Error::unencodable(format!(
            "{what} {value} does not fit in {width} signed bits"
        )))
    }
}

fn decode_auth(raw: u64) -> PointerAuth {
    PointerAuth {
        diversity: field(raw, 32, 16) as u16,
        address_diversified: field(raw, 48, 1) != 0,
        key: field(raw, 49, 2) as u8,
    }
}

fn encode_auth(auth: &PointerAuth) -> Result<u64> {
    Ok(u64::from(auth.diversity) << 32
        | u64::from(auth.address_diversified) << 48
        | place(u64::from(auth.key), 49, 2, "the pointer key")?)
}

/// A 64-bit pointer read from a chain: the fixup and the distance to the next
/// pointer in units of `pointer_stride` (0 ends the chain).
pub fn decode_pointer(format: u16, raw: u64) -> Result<(Fixup, u32)> {
    match format {
        DYLD_CHAINED_PTR_64_KERNEL_CACHE | DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE => Ok((
            Fixup::Rebase {
                target: field(raw, 0, 30),
                cache_level: field(raw, 30, 2) as u8,
                high8: 0,
                auth: if field(raw, 63, 1) != 0 {
                    Some(decode_auth(raw))
                } else {
                    None
                },
            },
            field(raw, 51, 12) as u32,
        )),
        DYLD_CHAINED_PTR_ARM64E
        | DYLD_CHAINED_PTR_ARM64E_KERNEL
        | DYLD_CHAINED_PTR_ARM64E_USERLAND
        | DYLD_CHAINED_PTR_ARM64E_USERLAND24 => {
            let bind = field(raw, 62, 1) != 0;
            let auth = field(raw, 63, 1) != 0;
            let ordinal_width = if format == DYLD_CHAINED_PTR_ARM64E_USERLAND24 {
                24
            } else {
                16
            };
            let next = field(raw, 51, 11) as u32;
            let fixup = match (bind, auth) {
                (false, false) => Fixup::Rebase {
                    target: field(raw, 0, 43),
                    high8: field(raw, 43, 8) as u8,
                    cache_level: 0,
                    auth: None,
                },
                (false, true) => Fixup::Rebase {
                    target: field(raw, 0, 32),
                    high8: 0,
                    cache_level: 0,
                    auth: Some(decode_auth(raw)),
                },
                (true, false) => Fixup::Bind {
                    ordinal: field(raw, 0, ordinal_width) as u32,
                    addend: sign_extend(field(raw, 32, 19), 19),
                    auth: None,
                },
                (true, true) => Fixup::Bind {
                    ordinal: field(raw, 0, ordinal_width) as u32,
                    addend: 0,
                    auth: Some(decode_auth(raw)),
                },
            };
            Ok((fixup, next))
        }
        DYLD_CHAINED_PTR_64 | DYLD_CHAINED_PTR_64_OFFSET => {
            let fixup = if field(raw, 63, 1) != 0 {
                Fixup::Bind {
                    ordinal: field(raw, 0, 24) as u32,
                    addend: field(raw, 24, 8) as i64,
                    auth: None,
                }
            } else {
                Fixup::Rebase {
                    target: field(raw, 0, 36),
                    high8: field(raw, 36, 8) as u8,
                    cache_level: 0,
                    auth: None,
                }
            };
            Ok((fixup, field(raw, 51, 12) as u32))
        }
        format => Err(Error::unsupported(format!(
            "chained pointer format {format} is not supported"
        ))),
    }
}

/// The 64-bit pointer for `fixup` linking to the next one `next` strides later.
pub fn encode_pointer(format: u16, fixup: &Fixup, next: u32) -> Result<u64> {
    let unsupported = || {
        Error::unencodable(format!(
            "chained pointer format {format} cannot hold this kind of fixup"
        ))
    };
    match (format, fixup) {
        (
            DYLD_CHAINED_PTR_64_KERNEL_CACHE | DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE,
            Fixup::Rebase {
                target,
                cache_level,
                auth,
                ..
            },
        ) => Ok(place(*target, 0, 30, "the rebase target")?
            | place(u64::from(*cache_level), 30, 2, "the cache level")?
            | place(u64::from(next), 51, 12, "the next offset")?
            | auth
                .as_ref()
                .map_or(Ok(0), |auth| encode_auth(auth).map(|auth| auth | 1 << 63))?),
        (
            DYLD_CHAINED_PTR_ARM64E
            | DYLD_CHAINED_PTR_ARM64E_KERNEL
            | DYLD_CHAINED_PTR_ARM64E_USERLAND
            | DYLD_CHAINED_PTR_ARM64E_USERLAND24,
            fixup,
        ) => {
            let ordinal_width = if format == DYLD_CHAINED_PTR_ARM64E_USERLAND24 {
                24
            } else {
                16
            };
            let next = place(u64::from(next), 51, 11, "the next offset")?;
            match fixup {
                Fixup::Rebase {
                    target,
                    high8,
                    auth: None,
                    ..
                } => Ok(place(*target, 0, 43, "the rebase target")?
                    | u64::from(*high8) << 43
                    | next),
                Fixup::Rebase {
                    target,
                    auth: Some(auth),
                    ..
                } => Ok(place(*target, 0, 32, "the rebase target")?
                    | encode_auth(auth)?
                    | next
                    | 1 << 63),
                Fixup::Bind {
                    ordinal,
                    addend,
                    auth: None,
                } => Ok(
                    place(u64::from(*ordinal), 0, ordinal_width, "the bind ordinal")?
                        | place_signed(*addend, 32, 19, "the bind addend")?
                        | next
                        | 1 << 62,
                ),
                Fixup::Bind {
                    ordinal,
                    addend: 0,
                    auth: Some(auth),
                } => Ok(
                    place(u64::from(*ordinal), 0, ordinal_width, "the bind ordinal")?
                        | encode_auth(auth)?
                        | next
                        | 3 << 62,
                ),
                Fixup::Bind { .. } => Err(unsupported()),
            }
        }
        (
            DYLD_CHAINED_PTR_64 | DYLD_CHAINED_PTR_64_OFFSET,
            Fixup::Rebase {
                target,
                high8,
                auth: None,
                ..
            },
        ) => Ok(place(*target, 0, 36, "the rebase target")?
            | u64::from(*high8) << 36
            | place(u64::from(next), 51, 12, "the next offset")?),
        (
            DYLD_CHAINED_PTR_64 | DYLD_CHAINED_PTR_64_OFFSET,
            Fixup::Bind {
                ordinal,
                addend,
                auth: None,
            },
        ) => Ok(place(u64::from(*ordinal), 0, 24, "the bind ordinal")?
            | place(
                u64::try_from(*addend).map_err(|_| unsupported())?,
                24,
                8,
                "the bind addend",
            )?
            | place(u64::from(next), 51, 12, "the next offset")?
            | 1 << 63),
        _ => pointer_stride(format).and_then(|_| Err(unsupported())),
    }
}

/// Every fixup of the chain starting at `start` in `segment`, as `(offset, fixup)` pairs.
pub fn read_chain(segment: &[u8], start: usize, format: u16) -> Result<Vec<(usize, Fixup)>> {
    let stride = pointer_stride(format)?;
    let mut fixups = Vec::new();
    let mut offset = start;
    loop {
        let (fixup, next) = decode_pointer(format, u64_at(segment, offset, "a chained pointer")?)?;
        fixups.push((offset, fixup));
        if next == 0 {
            break Ok(fixups);
        } else {
            offset = offset
                .checked_add(next as usize * stride)
                .ok_or_else(|| Error::malformed("a fixup chain overflows"))?;
        }
    }
}

/// Write `fixups` into `segment` as one chain per page and return the `page_start` array.
/// The fixups are `(offset in the segment, fixup)` pairs.
pub fn write_chains(
    segment: &mut [u8],
    format: u16,
    page_size: u16,
    fixups: &[(usize, Fixup)],
) -> Result<Vec<u16>> {
    let stride = pointer_stride(format)?;
    let page_size = usize::from(page_size);
    if page_size == 0 {
        Err(Error::unencodable("the page size is zero"))
    } else {
        let mut sorted: Vec<(usize, Fixup)> = fixups.to_vec();
        sorted.sort_by_key(|(offset, _)| *offset);
        let mut page_starts = vec![DYLD_CHAINED_PTR_START_NONE; segment.len().div_ceil(page_size)];
        for (index, (offset, fixup)) in sorted.iter().enumerate() {
            bytes_at(segment, *offset, 8, "a fixup location").map_err(|_| {
                Error::unencodable(format!("the fixup at {offset:#x} is outside the segment"))
            })?;
            let page = offset / page_size;
            let next = match sorted.get(index + 1) {
                Some((next_offset, _)) if next_offset == offset => {
                    Err(Error::unencodable(format!("two fixups are at {offset:#x}")))
                }
                Some((next_offset, _)) if next_offset / page_size == page => {
                    let distance = next_offset - offset;
                    if distance % stride != 0 || distance < 8 {
                        Err(Error::unencodable(format!(
                            "the fixups at {offset:#x} and {next_offset:#x} cannot be chained"
                        )))
                    } else {
                        Ok((distance / stride) as u32)
                    }
                }
                _ => Ok(0),
            }?;
            if page_starts[page] == DYLD_CHAINED_PTR_START_NONE {
                page_starts[page] = (offset % page_size) as u16;
            }
            let pointer = encode_pointer(format, fixup, next)?;
            segment[*offset..offset + 8].copy_from_slice(&pointer.to_le_bytes());
        }
        Ok(page_starts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTH: PointerAuth = PointerAuth {
        diversity: 0xbeef,
        address_diversified: true,
        key: 2,
    };

    #[test]
    fn kernel_cache_pointers_round_trip() {
        let fixups = [
            Fixup::Rebase {
                target: 0x3fff_ffff,
                high8: 0,
                cache_level: 3,
                auth: None,
            },
            Fixup::Rebase {
                target: 0x1234,
                high8: 0,
                cache_level: 1,
                auth: Some(AUTH),
            },
        ];
        for fixup in fixups {
            let raw = encode_pointer(DYLD_CHAINED_PTR_64_KERNEL_CACHE, &fixup, 0x123).unwrap();
            assert_eq!(
                decode_pointer(DYLD_CHAINED_PTR_64_KERNEL_CACHE, raw).unwrap(),
                (fixup, 0x123)
            );
        }
        // isAuth is bit 63, key bits 49-50, addrDiv bit 48, diversity bits 32-47.
        let raw = encode_pointer(DYLD_CHAINED_PTR_64_KERNEL_CACHE, &fixups[1], 0).unwrap();
        assert_eq!(
            raw,
            1 << 63 | 2 << 49 | 1 << 48 | 0xbeef << 32 | 1 << 30 | 0x1234
        );
    }

    #[test]
    fn arm64e_pointers_round_trip() {
        let fixups = [
            Fixup::Rebase {
                target: 0x7ff_ffff_ffff,
                high8: 0xab,
                cache_level: 0,
                auth: None,
            },
            Fixup::Rebase {
                target: 0xffff_ffff,
                high8: 0,
                cache_level: 0,
                auth: Some(AUTH),
            },
            Fixup::Bind {
                ordinal: 0xffff,
                addend: -5,
                auth: None,
            },
            Fixup::Bind {
                ordinal: 7,
                addend: 0,
                auth: Some(AUTH),
            },
        ];
        for fixup in fixups {
            let raw = encode_pointer(DYLD_CHAINED_PTR_ARM64E_KERNEL, &fixup, 0x7ff).unwrap();
            assert_eq!(
                decode_pointer(DYLD_CHAINED_PTR_ARM64E_KERNEL, raw).unwrap(),
                (fixup, 0x7ff)
            );
        }
        let bind24 = Fixup::Bind {
            ordinal: 0xff_ffff,
            addend: 100,
            auth: None,
        };
        let raw = encode_pointer(DYLD_CHAINED_PTR_ARM64E_USERLAND24, &bind24, 1).unwrap();
        assert_eq!(
            decode_pointer(DYLD_CHAINED_PTR_ARM64E_USERLAND24, raw).unwrap(),
            (bind24, 1)
        );
    }

    #[test]
    fn plain_64_pointers_round_trip() {
        let fixups = [
            Fixup::Rebase {
                target: 0xf_ffff_ffff,
                high8: 0x80,
                cache_level: 0,
                auth: None,
            },
            Fixup::Bind {
                ordinal: 0xff_ffff,
                addend: 255,
                auth: None,
            },
        ];
        for fixup in fixups {
            let raw = encode_pointer(DYLD_CHAINED_PTR_64, &fixup, 0xfff).unwrap();
            assert_eq!(
                decode_pointer(DYLD_CHAINED_PTR_64, raw).unwrap(),
                (fixup, 0xfff)
            );
        }
    }

    #[test]
    fn values_that_do_not_fit_are_refused() {
        let too_far = Fixup::Rebase {
            target: 1 << 30,
            high8: 0,
            cache_level: 0,
            auth: None,
        };
        assert!(matches!(
            encode_pointer(DYLD_CHAINED_PTR_64_KERNEL_CACHE, &too_far, 0),
            Err(Error::Unencodable(_))
        ));
        let bind = Fixup::Bind {
            ordinal: 0,
            addend: 0,
            auth: None,
        };
        assert!(matches!(
            encode_pointer(DYLD_CHAINED_PTR_64_KERNEL_CACHE, &bind, 0),
            Err(Error::Unencodable(_))
        ));
        assert!(matches!(decode_pointer(99, 0), Err(Error::Unsupported(_))));
    }

    #[test]
    fn chains_are_written_per_page_and_read_back() {
        let rebase = |target| Fixup::Rebase {
            target,
            high8: 0,
            cache_level: 0,
            auth: None,
        };
        let mut segment = vec![0; 0x8000];
        let fixups = [
            (0x4010, rebase(3)),
            (0x10, rebase(1)),
            (
                0x18,
                Fixup::Rebase {
                    target: 2,
                    high8: 0,
                    cache_level: 0,
                    auth: Some(AUTH),
                },
            ),
            (0x4020, rebase(4)),
        ];
        let page_starts = write_chains(
            &mut segment,
            DYLD_CHAINED_PTR_64_KERNEL_CACHE,
            0x4000,
            &fixups,
        )
        .unwrap();
        assert_eq!(page_starts, vec![0x10, 0x10]);
        let first = read_chain(&segment, 0x10, DYLD_CHAINED_PTR_64_KERNEL_CACHE).unwrap();
        assert_eq!(
            first.iter().map(|(offset, _)| *offset).collect::<Vec<_>>(),
            vec![0x10, 0x18]
        );
        let second = read_chain(&segment, 0x4010, DYLD_CHAINED_PTR_64_KERNEL_CACHE).unwrap();
        assert_eq!(second[1], (0x4020, rebase(4)));
    }

    #[test]
    fn pages_without_fixups_are_marked_none() {
        let mut segment = vec![0; 0xc000];
        let fixup = Fixup::Rebase {
            target: 1,
            high8: 0,
            cache_level: 0,
            auth: None,
        };
        let page_starts = write_chains(
            &mut segment,
            DYLD_CHAINED_PTR_64_KERNEL_CACHE,
            0x4000,
            &[(0x8000, fixup)],
        )
        .unwrap();
        assert_eq!(page_starts, vec![0xffff, 0xffff, 0]);
    }

    #[test]
    fn unchainable_fixups_are_refused() {
        let fixup = Fixup::Rebase {
            target: 1,
            high8: 0,
            cache_level: 0,
            auth: None,
        };
        let mut segment = vec![0; 0x100];
        assert!(
            write_chains(
                &mut segment,
                DYLD_CHAINED_PTR_64_KERNEL_CACHE,
                0x4000,
                &[(0, fixup), (0, fixup)]
            )
            .is_err()
        );
        assert!(
            write_chains(
                &mut segment,
                DYLD_CHAINED_PTR_64_KERNEL_CACHE,
                0x4000,
                &[(0xf8, fixup), (0x100, fixup)]
            )
            .is_err()
        );
        assert!(
            write_chains(
                &mut segment,
                DYLD_CHAINED_PTR_64_KERNEL_CACHE,
                0x4000,
                &[(0, fixup), (0x6, fixup)]
            )
            .is_err()
        );
    }

    #[test]
    fn looping_or_truncated_chains_are_malformed() {
        // A chain whose next pointer leaves the segment.
        let fixup = Fixup::Rebase {
            target: 1,
            high8: 0,
            cache_level: 0,
            auth: None,
        };
        let raw = encode_pointer(DYLD_CHAINED_PTR_64_KERNEL_CACHE, &fixup, 100).unwrap();
        let segment = raw.to_le_bytes().to_vec();
        assert!(matches!(
            read_chain(&segment, 0, DYLD_CHAINED_PTR_64_KERNEL_CACHE),
            Err(Error::Malformed(_))
        ));
    }
}
