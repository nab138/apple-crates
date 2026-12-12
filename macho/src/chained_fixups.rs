use crate::bytes::{bytes_at, pad_to, string_at, u16_at, u32_at, u64_at};
use crate::chained_pointer::{
    DYLD_CHAINED_PTR_START_LAST, DYLD_CHAINED_PTR_START_MULTI, DYLD_CHAINED_PTR_START_NONE, Fixup,
    pointer_stride, read_chain,
};
use crate::error::{Error, Result};
use std::collections::HashMap;

// dyld_chained_fixups_header, dyld_chained_starts_in_image and dyld_chained_starts_in_segment
// are documented in dyld's <mach-o/fixup-chains.h>.
const HEADER_LEN: usize = 28;
const SEGMENT_STARTS_LEN: usize = 22;
const SEGMENT_ALIGNMENT: usize = 8;

/// `dyld_chained_fixups_header.imports_format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportsFormat {
    /// `DYLD_CHAINED_IMPORT`
    Plain = 1,
    /// `DYLD_CHAINED_IMPORT_ADDEND`
    Addend = 2,
    /// `DYLD_CHAINED_IMPORT_ADDEND64`
    Addend64 = 3,
}

impl ImportsFormat {
    fn from_raw(raw: u32) -> Result<Self> {
        match raw {
            1 => Ok(ImportsFormat::Plain),
            2 => Ok(ImportsFormat::Addend),
            3 => Ok(ImportsFormat::Addend64),
            raw => Err(Error::unsupported(format!("chained imports format {raw}"))),
        }
    }

    fn entry_len(self) -> usize {
        match self {
            ImportsFormat::Plain => 4,
            ImportsFormat::Addend => 8,
            ImportsFormat::Addend64 => 16,
        }
    }
}

/// One symbol a chain binds to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainedImport {
    /// A dylib ordinal, or one of the negative special values (-1 main executable,
    /// -2 flat lookup, -3 weak lookup).
    pub library_ordinal: i32,
    pub weak: bool,
    pub name: String,
    /// Stored only by the addend formats.
    pub addend: i64,
}

/// `dyld_chained_starts_in_segment`: where the chains start in each page of a segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainedStarts {
    pub page_size: u16,
    pub pointer_format: u16,
    /// Offset of the segment from the start of the image in memory.
    pub segment_offset: u64,
    pub max_valid_pointer: u32,
    /// Per page: the offset of the first fixup, `DYLD_CHAINED_PTR_START_NONE`,
    /// or `DYLD_CHAINED_PTR_START_MULTI` with an index into `overflow_starts`.
    pub page_starts: Vec<u16>,
    /// `chain_starts`: lists of starts that 32-bit formats need, each ending with `DYLD_CHAINED_PTR_START_LAST`.
    pub overflow_starts: Vec<u16>,
}

impl ChainedStarts {
    /// Every fixup of the segment, given its bytes with page 0 first, as `(offset, fixup)` pairs.
    pub fn fixups(&self, segment: &[u8]) -> Result<Vec<(usize, Fixup)>> {
        let page_size = usize::from(self.page_size);
        let mut fixups = Vec::new();
        for (page, start) in self.page_starts.iter().enumerate() {
            let starts: Vec<u16> = if *start == DYLD_CHAINED_PTR_START_NONE {
                Ok(Vec::new())
            } else if start & DYLD_CHAINED_PTR_START_MULTI != 0 {
                self.overflow_starts
                    .get(usize::from(start & !DYLD_CHAINED_PTR_START_MULTI)..)
                    .ok_or_else(|| Error::malformed("a page's chain starts are out of bounds"))
                    .and_then(|list| {
                        let end = list
                            .iter()
                            .position(|entry| entry & DYLD_CHAINED_PTR_START_LAST != 0)
                            .ok_or_else(|| {
                                Error::malformed("a page's chain starts are not terminated")
                            })?;
                        Ok(list[..=end]
                            .iter()
                            .map(|entry| entry & !DYLD_CHAINED_PTR_START_LAST)
                            .collect())
                    })
            } else {
                Ok(vec![*start])
            }?;
            for start in starts {
                let chain = read_chain(
                    segment,
                    page * page_size + usize::from(start),
                    self.pointer_format,
                )?;
                fixups.extend(chain);
            }
        }
        Ok(fixups)
    }
}

/// The payload of `LC_DYLD_CHAINED_FIXUPS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainedFixups {
    /// In segment order, `None` for segments without fixups.
    pub segments: Vec<Option<ChainedStarts>>,
    pub imports_format: ImportsFormat,
    pub imports: Vec<ChainedImport>,
}

fn parse_starts(data: &[u8], offset: usize) -> Result<ChainedStarts> {
    let what = "dyld_chained_starts_in_segment";
    let size = u32_at(data, offset, what)? as usize;
    let page_count = usize::from(u16_at(data, offset + 20, what)?);
    let starts_end = SEGMENT_STARTS_LEN + page_count * 2;
    let segment = bytes_at(data, offset, size.max(starts_end), what)?;
    let page_starts: Result<Vec<u16>> = (0..page_count)
        .map(|page| u16_at(segment, SEGMENT_STARTS_LEN + page * 2, what))
        .collect();
    let page_starts = page_starts?;
    // Only pages that say so have lists of starts. Other trailing bytes are padding.
    let overflow_starts: Result<Vec<u16>> = if page_starts.iter().any(|start| {
        *start != DYLD_CHAINED_PTR_START_NONE && start & DYLD_CHAINED_PTR_START_MULTI != 0
    }) {
        (starts_end..segment.len() & !1)
            .step_by(2)
            .map(|at| u16_at(segment, at, what))
            .collect()
    } else {
        Ok(Vec::new())
    };
    Ok(ChainedStarts {
        page_size: u16_at(segment, 4, what)?,
        pointer_format: u16_at(segment, 6, what)?,
        segment_offset: u64_at(segment, 8, what)?,
        max_valid_pointer: u32_at(segment, 16, what)?,
        page_starts,
        overflow_starts: overflow_starts?,
    })
}

fn parse_import(
    data: &[u8],
    offset: usize,
    format: ImportsFormat,
    symbols: &[u8],
) -> Result<ChainedImport> {
    let what = "a chained import";
    let (library_ordinal, weak, name_offset, addend) = match format {
        ImportsFormat::Plain | ImportsFormat::Addend => {
            let raw = u32_at(data, offset, what)?;
            let addend = if format == ImportsFormat::Addend {
                i64::from(u32_at(data, offset + 4, what)? as i32)
            } else {
                0
            };
            // Ordinals above 0xf0 are the negative special ones.
            let ordinal = (raw & 0xff) as u8;
            let library_ordinal = if ordinal > 0xf0 {
                i32::from(ordinal as i8)
            } else {
                i32::from(ordinal)
            };
            (
                library_ordinal,
                raw >> 8 & 1 != 0,
                (raw >> 9) as usize,
                addend,
            )
        }
        ImportsFormat::Addend64 => {
            let raw = u64_at(data, offset, what)?;
            let ordinal = (raw & 0xffff) as u16;
            let library_ordinal = if ordinal > 0xfff0 {
                i32::from(ordinal as i16)
            } else {
                i32::from(ordinal)
            };
            (
                library_ordinal,
                raw >> 16 & 1 != 0,
                (raw >> 32) as usize,
                u64_at(data, offset + 8, what)? as i64,
            )
        }
    };
    Ok(ChainedImport {
        library_ordinal,
        weak,
        name: string_at(symbols, name_offset, "a chained import name")?.to_string(),
        addend,
    })
}

impl ChainedFixups {
    /// Parse the payload of `LC_DYLD_CHAINED_FIXUPS`. Zlib-compressed symbol names are not supported.
    pub fn parse(data: &[u8]) -> Result<ChainedFixups> {
        let what = "the chained fixups header";
        let field = |index: usize| u32_at(data, index * 4, what);
        if field(0)? != 0 {
            Err(Error::unsupported(format!(
                "chained fixups version {}",
                field(0)?
            )))
        } else if field(6)? != 0 {
            Err(Error::unsupported("compressed chained fixup symbol names"))
        } else {
            let starts_offset = field(1)? as usize;
            let imports_offset = field(2)? as usize;
            let symbols = data
                .get(field(3)? as usize..)
                .ok_or_else(|| Error::malformed("the chained fixup symbols are out of bounds"))?;
            let imports_format = ImportsFormat::from_raw(field(5)?)?;

            let segment_count =
                u32_at(data, starts_offset, "dyld_chained_starts_in_image")? as usize;
            let segments: Result<Vec<Option<ChainedStarts>>> = (0..segment_count)
                .map(|index| {
                    let relative = u32_at(
                        data,
                        starts_offset + 4 + index * 4,
                        "dyld_chained_starts_in_image",
                    )?;
                    if relative == 0 {
                        Ok(None)
                    } else {
                        parse_starts(data, starts_offset + relative as usize).map(Some)
                    }
                })
                .collect();

            let imports: Result<Vec<ChainedImport>> = (0..field(4)? as usize)
                .map(|index| {
                    parse_import(
                        data,
                        imports_offset + index * imports_format.entry_len(),
                        imports_format,
                        symbols,
                    )
                })
                .collect();
            Ok(ChainedFixups {
                segments: segments?,
                imports_format,
                imports: imports?,
            })
        }
    }

    /// The payload for `LC_DYLD_CHAINED_FIXUPS`, padded to 8 bytes. Segment records are
    /// 8-byte aligned and sized to what they hold.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = vec![0; HEADER_LEN];
        pad_to(&mut out, SEGMENT_ALIGNMENT);
        let starts_offset = out.len();

        let image_len = 4 + 4 * self.segments.len();
        let mut records = Vec::new();
        let mut record_offsets = Vec::with_capacity(self.segments.len());
        let mut pool_offset = image_len.next_multiple_of(SEGMENT_ALIGNMENT);
        for starts in &self.segments {
            match starts {
                Some(starts) => {
                    record_offsets.push(pool_offset as u32);
                    let record = encode_starts(starts)?;
                    pool_offset += record.len();
                    records.push(record);
                }
                None => record_offsets.push(0),
            }
        }
        out.extend_from_slice(&(self.segments.len() as u32).to_le_bytes());
        record_offsets
            .iter()
            .for_each(|offset| out.extend_from_slice(&offset.to_le_bytes()));
        pad_to(&mut out, SEGMENT_ALIGNMENT);
        records
            .iter()
            .for_each(|record| out.extend_from_slice(record));

        let imports_offset = out.len();
        let mut symbols = vec![0];
        let mut name_offsets: HashMap<&str, usize> = HashMap::new();
        for import in &self.imports {
            let name_offset = match name_offsets.get(import.name.as_str()) {
                Some(offset) => *offset,
                None => {
                    let offset = symbols.len();
                    name_offsets.insert(&import.name, offset);
                    symbols.extend_from_slice(import.name.as_bytes());
                    symbols.push(0);
                    offset
                }
            };
            encode_import(&mut out, self.imports_format, import, name_offset)?;
        }
        let symbols_offset = out.len();
        out.extend_from_slice(&symbols);
        pad_to(&mut out, SEGMENT_ALIGNMENT);

        let header: [u32; 7] = [
            0,
            starts_offset as u32,
            imports_offset as u32,
            symbols_offset as u32,
            self.imports.len() as u32,
            self.imports_format as u32,
            0,
        ];
        header.iter().enumerate().for_each(|(index, value)| {
            out[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes())
        });
        Ok(out)
    }
}

fn encode_starts(starts: &ChainedStarts) -> Result<Vec<u8>> {
    pointer_stride(starts.pointer_format)?;
    let page_count = u16::try_from(starts.page_starts.len())
        .map_err(|_| Error::unencodable("a segment has more than 65535 pages"))?;
    let len = SEGMENT_STARTS_LEN + 2 * (starts.page_starts.len() + starts.overflow_starts.len());
    let mut record = Vec::with_capacity(len.next_multiple_of(SEGMENT_ALIGNMENT));
    record.extend_from_slice(&(len as u32).to_le_bytes());
    record.extend_from_slice(&starts.page_size.to_le_bytes());
    record.extend_from_slice(&starts.pointer_format.to_le_bytes());
    record.extend_from_slice(&starts.segment_offset.to_le_bytes());
    record.extend_from_slice(&starts.max_valid_pointer.to_le_bytes());
    record.extend_from_slice(&page_count.to_le_bytes());
    starts
        .page_starts
        .iter()
        .chain(&starts.overflow_starts)
        .for_each(|start| record.extend_from_slice(&start.to_le_bytes()));
    pad_to(&mut record, SEGMENT_ALIGNMENT);
    Ok(record)
}

fn encode_import(
    out: &mut Vec<u8>,
    format: ImportsFormat,
    import: &ChainedImport,
    name_offset: usize,
) -> Result<()> {
    let too_big = || {
        Error::unencodable(format!(
            "the import {} does not fit its table format",
            import.name
        ))
    };
    match format {
        ImportsFormat::Plain | ImportsFormat::Addend => {
            let ordinal = u8::try_from(import.library_ordinal).or_else(|_| {
                i8::try_from(import.library_ordinal)
                    .ok()
                    .filter(|ordinal| *ordinal < 0 && *ordinal as u8 > 0xf0)
                    .map(|ordinal| ordinal as u8)
                    .ok_or_else(too_big)
            })?;
            if (ordinal > 0xf0 && import.library_ordinal >= 0) || name_offset >= 1 << 23 {
                Err(too_big())
            } else {
                let raw =
                    u32::from(ordinal) | u32::from(import.weak) << 8 | (name_offset as u32) << 9;
                out.extend_from_slice(&raw.to_le_bytes());
                if format == ImportsFormat::Addend {
                    let addend = i32::try_from(import.addend).map_err(|_| too_big())?;
                    out.extend_from_slice(&addend.to_le_bytes());
                    Ok(())
                } else if import.addend != 0 {
                    Err(too_big())
                } else {
                    Ok(())
                }
            }
        }
        ImportsFormat::Addend64 => {
            let ordinal = u16::try_from(import.library_ordinal).or_else(|_| {
                i16::try_from(import.library_ordinal)
                    .ok()
                    .filter(|ordinal| *ordinal < 0 && *ordinal as u16 > 0xfff0)
                    .map(|ordinal| ordinal as u16)
                    .ok_or_else(too_big)
            })?;
            let raw =
                u64::from(ordinal) | u64::from(import.weak) << 16 | (name_offset as u64) << 32;
            out.extend_from_slice(&raw.to_le_bytes());
            out.extend_from_slice(&(import.addend as u64).to_le_bytes());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chained_pointer::{DYLD_CHAINED_PTR_64_KERNEL_CACHE, write_chains};
    use crate::{HeaderBuilder, LC_DYLD_CHAINED_FIXUPS, LinkeditData, PointerAuth, Slice};

    fn imports() -> Vec<ChainedImport> {
        vec![
            ChainedImport {
                library_ordinal: 1,
                weak: false,
                name: "_a".to_string(),
                addend: 0,
            },
            ChainedImport {
                library_ordinal: -2,
                weak: true,
                name: "_b".to_string(),
                addend: 0,
            },
            ChainedImport {
                library_ordinal: 240,
                weak: false,
                name: "_a".to_string(),
                addend: 0,
            },
        ]
    }

    fn starts() -> ChainedStarts {
        ChainedStarts {
            page_size: 0x4000,
            pointer_format: DYLD_CHAINED_PTR_64_KERNEL_CACHE,
            segment_offset: 0x8000,
            max_valid_pointer: 0,
            page_starts: vec![0x10, DYLD_CHAINED_PTR_START_NONE],
            overflow_starts: Vec::new(),
        }
    }

    #[test]
    fn fixups_round_trip_in_every_imports_format() {
        for format in [
            ImportsFormat::Plain,
            ImportsFormat::Addend,
            ImportsFormat::Addend64,
        ] {
            let mut imports = imports();
            if format != ImportsFormat::Plain {
                imports[0].addend = -8;
            }
            let fixups = ChainedFixups {
                segments: vec![None, Some(starts()), None],
                imports_format: format,
                imports,
            };
            let bytes = fixups.to_bytes().unwrap();
            assert_eq!(bytes.len() % 8, 0);
            assert_eq!(ChainedFixups::parse(&bytes).unwrap(), fixups);
        }
    }

    #[test]
    fn multiple_starts_are_kept() {
        let mut multi = starts();
        multi.page_starts = vec![DYLD_CHAINED_PTR_START_MULTI];
        multi.overflow_starts = vec![0x10, 0x20 | DYLD_CHAINED_PTR_START_LAST];
        let fixups = ChainedFixups {
            segments: vec![Some(multi)],
            imports_format: ImportsFormat::Plain,
            imports: Vec::new(),
        };
        assert_eq!(
            ChainedFixups::parse(&fixups.to_bytes().unwrap()).unwrap(),
            fixups
        );
    }

    #[test]
    fn fixups_are_found_through_a_linkedit_data_command() {
        let rebase = |target| Fixup::Rebase {
            target,
            high8: 0,
            cache_level: 0,
            auth: None,
        };
        let auth = Fixup::Rebase {
            target: 9,
            high8: 0,
            cache_level: 0,
            auth: Some(PointerAuth {
                diversity: 1,
                address_diversified: false,
                key: 0,
            }),
        };
        let mut segment = vec![0; 0x8000];
        let placed = [(0x10, rebase(1)), (0x20, auth), (0x4000, rebase(2))];
        let page_starts = write_chains(
            &mut segment,
            DYLD_CHAINED_PTR_64_KERNEL_CACHE,
            0x4000,
            &placed,
        )
        .unwrap();
        let mut page_starts_record = starts();
        page_starts_record.page_starts = page_starts;
        let fixups = ChainedFixups {
            segments: vec![Some(page_starts_record)],
            imports_format: ImportsFormat::Plain,
            imports: Vec::new(),
        };
        let payload = fixups.to_bytes().unwrap();

        let mut builder = HeaderBuilder::new(0x0100_000c, 2, crate::MH_FILESET);
        builder.add_command(
            LinkeditData {
                command: LC_DYLD_CHAINED_FIXUPS,
                offset: 0x80,
                size: payload.len() as u32,
            }
            .to_bytes(),
        );
        let mut data = builder.build().unwrap();
        data.resize(0x80, 0);
        data.extend_from_slice(&payload);
        let slice = Slice::parse(data).unwrap();

        let parsed = ChainedFixups::parse(
            slice
                .linkedit_data_bytes(LC_DYLD_CHAINED_FIXUPS)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let found = parsed.segments[0]
            .as_ref()
            .unwrap()
            .fixups(&segment)
            .unwrap();
        assert_eq!(found, placed.to_vec());
    }

    #[test]
    fn unsupported_and_malformed_payloads_are_refused() {
        let mut bytes = ChainedFixups {
            segments: Vec::new(),
            imports_format: ImportsFormat::Plain,
            imports: imports(),
        }
        .to_bytes()
        .unwrap();
        assert!(matches!(
            ChainedFixups::parse(&bytes[..20]),
            Err(Error::Malformed(_))
        ));
        bytes[24] = 1;
        assert!(matches!(
            ChainedFixups::parse(&bytes),
            Err(Error::Unsupported(_))
        ));
        bytes[24] = 0;
        bytes[20] = 9;
        assert!(matches!(
            ChainedFixups::parse(&bytes),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn imports_that_do_not_fit_are_refused() {
        let fixups = ChainedFixups {
            segments: Vec::new(),
            imports_format: ImportsFormat::Plain,
            imports: vec![ChainedImport {
                library_ordinal: 300,
                weak: false,
                name: "_x".to_string(),
                addend: 0,
            }],
        };
        assert!(matches!(fixups.to_bytes(), Err(Error::Unencodable(_))));
    }
}
