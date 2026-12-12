// Derived from vphone-cli's KDKMachO.swift (MIT, Lakr233), which ports blacktop's go-macho (MIT).
use crate::bytes::{Bytes, get_u16, get_u32, get_u64};
use crate::error::{Error, Result, malformed, unsupported};
pub(crate) use macho::{
    CPU_TYPE_ARM64, INDIRECT_SYMBOL_ABS, INDIRECT_SYMBOL_LOCAL, LC_CODE_SIGNATURE, LC_DATA_IN_CODE,
    LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY,
    LC_DYLIB_CODE_SIGN_DRS, LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64, LC_FUNCTION_STARTS,
    LC_FUNCTION_VARIANT_FIXUPS, LC_FUNCTION_VARIANTS, LC_LINKER_OPTIMIZATION_HINT, LC_MAIN,
    LC_SEGMENT_SPLIT_INFO, LC_UNIXTHREAD, LC_UUID, MH_DYLIB_IN_CACHE,
};
use macho::{
    FilesetEntry, LC_DYSYMTAB, LC_FILESET_ENTRY, LC_SEGMENT_64, LC_SYMTAB, MH_FILESET, MH_MAGIC_64,
    SectionInfo, SegmentInfo, fixed_name,
};
use std::ops::Range;

pub(crate) const HEADER_SIZE: usize = 32;
pub(crate) const SEGMENT_COMMAND_SIZE: usize = 72;
pub(crate) const SECTION_SIZE: usize = 80;
/// go-macho's page size for arm64 (16 KB).
pub(crate) const PAGE_SIZE: u64 = 0x4000;
pub(crate) const ARM_THREAD_STATE64: u32 = 6;

pub(crate) fn align_up(value: u64, alignment: u64) -> u64 {
    value.div_ceil(alignment) * alignment
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Header {
    pub magic: u32,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub file_type: u32,
    pub command_count: u32,
    pub commands_size: u32,
    pub flags: u32,
    pub reserved: u32,
}

impl Header {
    pub fn to_bytes(self) -> Vec<u8> {
        [
            self.magic,
            self.cpu_type,
            self.cpu_subtype,
            self.file_type,
            self.command_count,
            self.commands_size,
            self.flags,
            self.reserved,
        ]
        .iter()
        .flat_map(|field| field.to_le_bytes())
        .collect()
    }
}

/// One load command as it appears in the image. Segments are parsed; every other command is
/// kept as its bytes, which the export patches in place.
#[derive(Debug, Clone)]
pub(crate) struct LoadCommand {
    pub command: u32,
    pub bytes: Vec<u8>,
    pub segment: Option<SegmentInfo>,
}

impl LoadCommand {
    pub fn size(&self) -> usize {
        self.segment.as_ref().map_or(self.bytes.len(), |segment| {
            SEGMENT_COMMAND_SIZE + segment.sections.len() * SECTION_SIZE
        })
    }

    pub fn append_to(&self, out: &mut Vec<u8>) -> Result<()> {
        match &self.segment {
            Some(segment) => out.extend_from_slice(&segment.to_bytes()?),
            None => out.extend_from_slice(&self.bytes),
        }
        Ok(())
    }
}

/// The header and load commands at `offset` in `bytes`, with segments and sections parsed.
pub(crate) fn load_commands(bytes: Bytes, offset: usize) -> Result<(Header, Vec<LoadCommand>)> {
    bytes.check(offset, HEADER_SIZE)?;
    let field = |index: usize| bytes.u32(offset + index * 4);
    let header = Header {
        magic: field(0)?,
        cpu_type: field(1)?,
        cpu_subtype: field(2)?,
        file_type: field(3)?,
        command_count: field(4)?,
        commands_size: field(5)?,
        flags: field(6)?,
        reserved: field(7)?,
    };
    if header.magic != MH_MAGIC_64 {
        Err(malformed(format!(
            "the Mach-O at {offset:#x} is not 64-bit little-endian"
        )))
    } else if u64::from(header.command_count) * 8 > u64::from(header.commands_size) {
        Err(malformed("the load command count exceeds sizeofcmds"))
    } else {
        bytes.check(offset + HEADER_SIZE, header.commands_size as usize)?;
        let commands_end = offset + HEADER_SIZE + header.commands_size as usize;
        let mut commands = Vec::with_capacity(header.command_count as usize);
        let mut cursor = offset + HEADER_SIZE;
        for _ in 0..header.command_count {
            if cursor + 8 > commands_end {
                return Err(malformed("a load command header exceeds sizeofcmds"));
            }
            let command = bytes.u32(cursor)?;
            let size = bytes.u32(cursor + 4)? as usize;
            if size < 8 {
                return Err(malformed(format!(
                    "the load command {command:#x} has size {size}"
                )));
            } else if size > commands_end - cursor {
                return Err(malformed("a load command exceeds sizeofcmds"));
            }
            let minimum = match command {
                LC_SEGMENT_64 => SEGMENT_COMMAND_SIZE,
                LC_SYMTAB => 24,
                LC_DYSYMTAB => 80,
                LC_DYLD_INFO | LC_DYLD_INFO_ONLY => 48,
                LC_FILESET_ENTRY => 32,
                LC_UNIXTHREAD => 16,
                LC_UUID => 24,
                LC_CODE_SIGNATURE
                | LC_SEGMENT_SPLIT_INFO
                | LC_ENCRYPTION_INFO
                | LC_DYLD_CHAINED_FIXUPS
                | LC_FUNCTION_STARTS
                | LC_DATA_IN_CODE
                | LC_FUNCTION_VARIANTS
                | LC_FUNCTION_VARIANT_FIXUPS
                | LC_DYLIB_CODE_SIGN_DRS
                | LC_ENCRYPTION_INFO_64
                | LC_LINKER_OPTIMIZATION_HINT
                | LC_DYLD_EXPORTS_TRIE => 16,
                _ => 8,
            };
            if size < minimum {
                return Err(malformed(format!("the load command {command:#x} is short")));
            }
            let raw = bytes.slice(cursor, size)?.to_vec();
            let segment = if command == LC_SEGMENT_64 {
                Some(parse_segment(&raw)?)
            } else {
                None
            };
            commands.push(LoadCommand {
                command,
                bytes: raw,
                segment,
            });
            cursor += size;
        }
        Ok((header, commands))
    }
}

fn parse_segment(raw: &[u8]) -> Result<SegmentInfo> {
    let count = get_u32(raw, 64) as usize;
    if raw.len() < SEGMENT_COMMAND_SIZE + count * SECTION_SIZE {
        return Err(malformed(format!(
            "the segment {} is too short for {count} sections",
            fixed_name(&raw[8..24])
        )));
    }
    let segment = SegmentInfo::parse(raw)?;
    let overflows = segment.vm_address.checked_add(segment.vm_size).is_none()
        || segment.file_offset.checked_add(segment.file_size).is_none()
        || segment.vm_size > i64::MAX as u64 - PAGE_SIZE
        || segment.file_size > i64::MAX as u64 - PAGE_SIZE
        || segment
            .sections
            .iter()
            .any(|section| section.address.checked_add(section.size).is_none());
    if overflows {
        Err(malformed("a segment or section address or size overflows"))
    } else {
        Ok(segment)
    }
}

/// A symbol table entry, or a symbol the extraction adds to an image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Symbol {
    pub name: String,
    pub indirect_name: String,
    pub kind: u8,
    pub section: u8,
    pub description: u16,
    pub value: u64,
    /// For a pointer bound to `name + bind_addend` (set by the export only).
    pub bind_addend: i64,
}

impl Symbol {
    pub fn new(name: String, kind: u8, section: u8, value: u64) -> Self {
        Symbol {
            name,
            indirect_name: String::new(),
            kind,
            section,
            description: 0,
            value,
            bind_addend: 0,
        }
    }

    pub fn is_external(&self) -> bool {
        self.kind & 0x01 != 0
    }

    pub fn is_undefined(&self) -> bool {
        self.kind & 0x0e == 0
    }

    pub fn is_defined_in_section(&self) -> bool {
        self.kind & 0x0e == 0x0e
    }

    pub fn is_indirect(&self) -> bool {
        self.kind & 0x0e == 0x0a
    }

    pub fn is_weak_reference(&self) -> bool {
        self.description & 0x40 != 0
    }

    pub fn is_weak_definition(&self) -> bool {
        self.description & 0x80 != 0
    }
}

/// The symbols of an LC_SYMTAB, named from its string table as go-macho does: a name offset
/// past the table gives an empty name.
fn read_symbols(symtab: &[u8], bytes: Bytes) -> Result<Vec<Symbol>> {
    let symbol_offset = get_u32(symtab, 8) as usize;
    let count = get_u32(symtab, 12) as usize;
    let string_offset = get_u32(symtab, 16) as usize;
    let string_size = get_u32(symtab, 20) as usize;
    let strings = bytes.slice(string_offset, string_size)?;
    let table = bytes.slice(symbol_offset, count.saturating_mul(16))?;
    let string = |offset: u64| {
        if offset < string_size as u64 {
            fixed_name(&strings[offset as usize..])
        } else {
            String::new()
        }
    };
    Ok(table
        .chunks_exact(16)
        .map(|nlist| {
            let value = get_u64(nlist, 8);
            let mut symbol = Symbol::new(
                string(u64::from(get_u32(nlist, 0))),
                nlist[4],
                nlist[5],
                value,
            );
            symbol.description = get_u16(nlist, 6);
            if symbol.is_indirect() {
                symbol.indirect_name = string(value);
            }
            symbol
        })
        .collect())
}

fn read_indirect_symbols(dysymtab: &[u8], bytes: Bytes) -> Result<Vec<u32>> {
    let offset = get_u32(dysymtab, 56) as usize;
    let count = get_u32(dysymtab, 60) as usize;
    let table = bytes.slice(offset, count.saturating_mul(4))?;
    Ok(table.chunks_exact(4).map(|word| get_u32(word, 0)).collect())
}

/// A fileset entry: its header and load commands as the collection holds them, with every
/// offset in them relative to the collection.
#[derive(Debug, Clone)]
pub(crate) struct Image {
    pub identifier: String,
    pub header: Header,
    pub commands: Vec<LoadCommand>,
    pub symbols: Vec<Symbol>,
    pub indirect_symbols: Vec<u32>,
}

impl Image {
    fn load(entry: &Entry, bytes: Bytes) -> Result<Image> {
        let offset = usize::try_from(entry.file_offset)
            .map_err(|_| malformed("a fileset entry is beyond the host's address space"))?;
        let (header, commands) = load_commands(bytes, offset)?;
        let symbols = commands
            .iter()
            .find(|command| command.command == LC_SYMTAB)
            .map_or(Ok(Vec::new()), |symtab| read_symbols(&symtab.bytes, bytes))?;
        let indirect_symbols = commands
            .iter()
            .find(|command| command.command == LC_DYSYMTAB)
            .map_or(Ok(Vec::new()), |dysymtab| {
                read_indirect_symbols(&dysymtab.bytes, bytes)
            })?;
        Ok(Image {
            identifier: entry.identifier.clone(),
            header,
            commands,
            symbols,
            indirect_symbols,
        })
    }

    pub fn segments(&self) -> impl Iterator<Item = &SegmentInfo> {
        self.commands
            .iter()
            .filter_map(|command| command.segment.as_ref())
    }

    pub fn sections(&self) -> impl Iterator<Item = &SectionInfo> {
        self.segments().flat_map(|segment| segment.sections.iter())
    }

    /// Sections whose bytes recovery scans for references.
    pub fn code_sections(&self) -> impl Iterator<Item = &SectionInfo> {
        self.sections().filter(|section| {
            section.size > 0 && !section.name.contains("stubs") && section.is_code()
        })
    }

    pub fn command(&self, command: u32) -> Option<&LoadCommand> {
        self.commands
            .iter()
            .find(|candidate| candidate.command == command)
    }

    pub fn is_in_cache(&self) -> bool {
        self.header.flags & MH_DYLIB_IN_CACHE != 0
    }

    /// The image's preferred load address, its __TEXT.
    pub fn base_address(&self) -> u64 {
        self.segments()
            .find(|segment| segment.name == "__TEXT")
            .map_or(0, |segment| segment.vm_address)
    }
}

/// A member of the collection: a bundle's executable, or the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The bundle identifier, such as `com.apple.kernel`.
    pub identifier: String,
    /// Where the member's header is in memory.
    pub address: u64,
    /// Where the member's header is in the collection file.
    pub file_offset: u64,
    /// The collection bytes the member's segments occupy, header included. Its `__LINKEDIT` is
    /// not counted, since a collection shares one.
    pub range: Range<usize>,
}

/// An MH_FILESET kernelcache: its segments, which resolve every address of every entry, and its
/// fileset entries.
pub struct KernelCollection<'lt> {
    pub(crate) bytes: Bytes<'lt>,
    pub(crate) commands: Vec<LoadCommand>,
    pub(crate) images: Vec<Image>,
    entries: Vec<Entry>,
}

impl<'lt> KernelCollection<'lt> {
    /// Parse the collection's header, its fileset entries and each entry's load commands and
    /// symbols. `data` is the unwrapped kernelcache, see [`crate::unwrap_im4p`].
    pub fn parse(data: &'lt [u8]) -> Result<KernelCollection<'lt>> {
        let bytes = Bytes { data };
        let (header, commands) = load_commands(bytes, 0)?;
        if header.file_type != MH_FILESET {
            Err(unsupported(
                "the kernelcache is not an MH_FILESET collection",
            ))
        } else {
            let mut images = Vec::new();
            let mut entries = Vec::new();
            for command in commands
                .iter()
                .filter(|command| command.command == LC_FILESET_ENTRY)
            {
                let parsed = FilesetEntry::parse(&command.bytes)?;
                let name_offset = get_u32(&command.bytes, 24);
                if name_offset < 32 {
                    return Err(malformed("an LC_FILESET_ENTRY names no entry"));
                } else if parsed.file_offset > (data.len() - HEADER_SIZE.min(data.len())) as u64 {
                    return Err(malformed(
                        "a fileset entry header is outside the collection",
                    ));
                }
                let mut entry = Entry {
                    identifier: parsed.entry_id,
                    address: parsed.vm_address,
                    file_offset: parsed.file_offset,
                    range: 0..0,
                };
                let image = Image::load(&entry, bytes)?;
                let start = image
                    .segments()
                    .filter(|segment| segment.file_size > 0 && segment.name != "__LINKEDIT")
                    .map(|segment| segment.file_offset)
                    .min()
                    .unwrap_or(entry.file_offset);
                let end = image
                    .segments()
                    .filter(|segment| segment.file_size > 0 && segment.name != "__LINKEDIT")
                    .map(|segment| segment.file_offset + segment.file_size)
                    .max()
                    .unwrap_or(entry.file_offset);
                // The entry's header is inside its first segment, so both ends are file offsets.
                entry.range = start.min(entry.file_offset) as usize
                    ..(end.max(entry.file_offset).min(data.len() as u64)) as usize;
                images.push(image);
                entries.push(entry);
            }
            Ok(KernelCollection {
                bytes,
                commands,
                images,
                entries,
            })
        }
    }

    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter()
    }

    pub(crate) fn segments(&self) -> impl Iterator<Item = &SegmentInfo> {
        self.commands
            .iter()
            .filter_map(|command| command.segment.as_ref())
    }

    /// The collection's preferred load address, its __TEXT.
    pub(crate) fn base_address(&self) -> u64 {
        self.segments()
            .find(|segment| segment.name == "__TEXT")
            .map_or(0, |segment| segment.vm_address)
    }

    /// The file offset of `address`, through the collection's segments.
    pub(crate) fn offset_of(&self, address: u64) -> Result<u64> {
        self.segments()
            .find(|segment| segment.contains(address))
            .map(|segment| segment.file_offset + (address - segment.vm_address))
            .ok_or_else(|| {
                malformed(format!(
                    "the address {address:#x} is not in the kernelcache"
                ))
            })
    }

    /// `count` bytes at `address`, read from the file as go-macho's address reader does: from
    /// the address's file offset onwards.
    pub(crate) fn read(&self, count: u64, address: u64) -> Result<&'lt [u8]> {
        let offset = usize::try_from(self.offset_of(address)?)
            .map_err(|_| malformed("a kernelcache file offset exceeds the host's integer range"))?;
        let count = usize::try_from(count)
            .map_err(|_| malformed("a kernelcache read exceeds the host's integer range"))?;
        self.bytes.slice(offset, count)
    }

    /// The collection header's own LC_UNIXTHREAD.
    pub(crate) fn unix_thread(&self) -> Option<&LoadCommand> {
        let mut threads = self
            .commands
            .iter()
            .filter(|command| command.command == LC_UNIXTHREAD);
        match (threads.next(), threads.next()) {
            (Some(thread), None) => Some(thread),
            _ => None,
        }
    }

    pub(crate) fn image(&self, identifier: &str) -> Result<&Image> {
        self.images
            .iter()
            .find(|image| image.identifier == identifier)
            .ok_or_else(|| Error::NoEntry(identifier.to_string()))
    }
}
