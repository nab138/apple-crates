// Derived from vphone-cli's KDKImageExport.swift (MIT, Lakr233), a port of blacktop/go-macho#94,
// export.go a8b76580904cdec5a634a9bbc9e8e976d80ddf06 (MIT). It rebuilds a fileset entry of an
// MH_FILESET kernelcache as the standalone Mach-O ld64 would have written. References and extra
// symbols come from the caller; this layer recovers and names nothing.
use crate::bytes::{get_u32, get_u64, pad_to_length, put_u32, put_u64};
use crate::error::{Error, Result, malformed};
use crate::image::{
    ARM_THREAD_STATE64, CPU_TYPE_ARM64, HEADER_SIZE, Header, Image, KernelCollection,
    LC_CODE_SIGNATURE, LC_DATA_IN_CODE, LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO,
    LC_DYLD_INFO_ONLY, LC_DYLIB_CODE_SIGN_DRS, LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64,
    LC_FUNCTION_STARTS, LC_FUNCTION_VARIANT_FIXUPS, LC_FUNCTION_VARIANTS,
    LC_LINKER_OPTIMIZATION_HINT, LC_MAIN, LC_SEGMENT_SPLIT_INFO, LC_UNIXTHREAD, LoadCommand,
    MH_DYLIB_IN_CACHE, PAGE_SIZE, Symbol, align_up,
};
use crate::instruction;
use crate::recovery::Reference;
use hmac::{Hmac, KeyInit, Mac};
use macho::{LC_DYSYMTAB, LC_FILESET_ENTRY, LC_SYMTAB, PointerAuth, SectionInfo, SegmentInfo};
use sha2::Sha256;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub(crate) struct Mapping {
    pub original: SegmentInfo,
    pub file_start: u64,
    pub file_end: u64,
    pub start: u64,
    pub end: u64,
}

/// One export owns all mutable state; the collection and the input image are never changed.
/// The supported input is a stripped, little-endian ARM64 collection with address-only
/// synthetic binds.
pub(crate) struct ImageExport<'lt> {
    pub collection: &'lt KernelCollection<'lt>,
    pub source: &'lt Image,
    pub symbols: Vec<Symbol>,
    pub references: &'lt [Reference],
    pub header: Header,
    pub commands: Vec<LoadCommand>,
    pub mappings: Vec<Mapping>,
    pub data: Vec<u8>,
    pub binds: BTreeMap<u64, Symbol>,
    pub rebases: BTreeMap<u64, u64>,
    pub others: BTreeMap<u64, u64>,
    /// Original PAC fields, bits 32...50; no next, bind or auth bits.
    pub auths: BTreeMap<u64, PointerAuth>,
    pub base_address: u64,
}

impl<'lt> ImageExport<'lt> {
    pub fn new(
        collection: &'lt KernelCollection<'lt>,
        source: &'lt Image,
        base_address: u64,
        symbols: Vec<Symbol>,
        references: &'lt [Reference],
    ) -> Result<Self> {
        if source.header.cpu_type != CPU_TYPE_ARM64 as u32 {
            Err(crate::error::unsupported(
                "the export requires an ARM64 image",
            ))
        } else {
            Ok(ImageExport {
                collection,
                source,
                symbols,
                references,
                header: source.header,
                commands: Vec::new(),
                mappings: Vec::new(),
                data: Vec::new(),
                binds: BTreeMap::new(),
                rebases: BTreeMap::new(),
                others: BTreeMap::new(),
                auths: BTreeMap::new(),
                base_address,
            })
        }
    }

    /// Nonempty references select contiguous segment packing. Without references the writer
    /// preserves the cache's addresses while packing file offsets.
    pub fn packed(&self) -> bool {
        !self.references.is_empty()
    }

    pub fn invalid(&self, message: impl std::fmt::Display) -> Error {
        malformed(format!(
            "The export of {} failed: {message}",
            self.source.identifier
        ))
    }

    pub fn segments(&self) -> impl Iterator<Item = &SegmentInfo> {
        self.commands
            .iter()
            .filter_map(|command| command.segment.as_ref())
    }

    pub fn sections(&self) -> impl Iterator<Item = &SectionInfo> {
        self.segments().flat_map(|segment| segment.sections.iter())
    }

    pub fn section(&self, segment: &str, name: &str) -> Option<&SectionInfo> {
        self.sections()
            .find(|section| section.segment_name == segment && section.name == name)
    }

    pub fn export(&mut self) -> Result<Vec<u8>> {
        self.header = self.source.header;
        self.mappings.clear();
        self.commands.clear();
        self.binds.clear();
        self.rebases.clear();
        self.others.clear();
        self.auths.clear();
        self.layout()?;
        self.data = self.header.to_bytes();
        self.write_commands_to_data()?;
        let loads_end = self.data.len();
        for index in 0..self.mappings.len() {
            let mapping = self.mappings[index].clone();
            if mapping.original.file_size > 0 {
                pad_to_length(&mut self.data, mapping.file_start as usize);
                let count = mapping
                    .original
                    .file_size
                    .min(mapping.file_end - mapping.file_start);
                let content = self.collection.read(count, mapping.original.vm_address)?;
                if mapping.original.name == "__TEXT" {
                    if loads_end > content.len() {
                        return Err(self.invalid("the load commands exceed __TEXT"));
                    }
                    self.data.extend_from_slice(&content[loads_end..]);
                } else {
                    self.data.extend_from_slice(content);
                }
                pad_to_length(&mut self.data, mapping.file_end as usize);
            }
        }
        if self.source.is_in_cache() {
            if self.packed() {
                self.write_auth_stubs()?;
                self.adjust_references()?;
                self.restore_cache_fields()?;
            }
            self.rebuild_linkedit()?;
        }
        Ok(std::mem::take(&mut self.data))
    }

    pub fn align(value: u64) -> u64 {
        align_up(value, PAGE_SIZE)
    }

    /// Where an address, or a file offset, moves to. A containing segment wins over another
    /// segment's end.
    pub fn remap(&self, value: u64, file: bool, linkedit: bool) -> Result<u64> {
        if linkedit
            && let Some(mapping) = self
                .mappings
                .iter()
                .find(|mapping| mapping.original.name == "__LINKEDIT")
            && value >= mapping.original.file_offset
            && value - mapping.original.file_offset <= mapping.original.file_size
        {
            return Ok(mapping.file_start + (value - mapping.original.file_offset));
        }
        for allow_end in [false, true] {
            for mapping in &self.mappings {
                let (start, size) = if file {
                    (mapping.original.file_offset, mapping.original.file_size)
                } else {
                    (mapping.original.vm_address, mapping.original.vm_size)
                };
                if value >= start && (value - start < size || (allow_end && value - start == size))
                {
                    let moved = if file {
                        mapping.file_start
                    } else {
                        mapping.start
                    };
                    return Ok(moved + (value - start));
                }
            }
        }
        Err(self.invalid(format!(
            "cannot remap the {} {value:#x}",
            if file { "offset" } else { "address" }
        )))
    }

    pub fn remap_address(&self, address: u64) -> Result<u64> {
        self.remap(address, false, false)
    }

    /// The file offset of `address` in the exported segments.
    pub fn offset(&self, address: u64) -> Result<usize> {
        self.segments()
            .find(|segment| segment.contains(address))
            .and_then(|segment| {
                usize::try_from(segment.file_offset + (address - segment.vm_address)).ok()
            })
            .ok_or_else(|| {
                self.invalid(format!(
                    "the address {address:#x} is outside the exported segments"
                ))
            })
    }

    pub fn check(&self, offset: usize, count: usize) -> Result<()> {
        if offset <= self.data.len() && count <= self.data.len() - offset {
            Ok(())
        } else {
            Err(self.invalid(format!(
                "a write or read at {offset} of {count} bytes is outside the export"
            )))
        }
    }

    pub fn write_word(&mut self, word: Option<u32>, offset: usize) -> Result<()> {
        let word =
            word.ok_or_else(|| self.invalid("an instruction cannot encode its relocated target"))?;
        self.check(offset, 4)?;
        put_u32(&mut self.data, offset, word);
        Ok(())
    }

    pub fn word_at(&self, offset: usize) -> u32 {
        get_u32(&self.data, offset)
    }

    fn write_commands_to_data(&mut self) -> Result<()> {
        let mut out = std::mem::take(&mut self.data);
        for command in &self.commands {
            command.append_to(&mut out)?;
        }
        self.data = out;
        Ok(())
    }

    /// Rewrite the load commands in place after a change of their bytes.
    pub fn rewrite_commands(&mut self) -> Result<()> {
        let mut bytes = Vec::new();
        for command in &self.commands {
            command.append_to(&mut bytes)?;
        }
        self.check(HEADER_SIZE, bytes.len())?;
        self.data[HEADER_SIZE..HEADER_SIZE + bytes.len()].copy_from_slice(&bytes);
        Ok(())
    }

    fn layout(&mut self) -> Result<()> {
        let packed = self.packed();
        let mut file = 0;
        let mut address = self.base_address;
        for segment in self.source.segments() {
            let size = Self::align(segment.file_size);
            let memory = Self::align(segment.vm_size);
            let start = if packed { address } else { segment.vm_address };
            self.mappings.push(Mapping {
                original: segment.clone(),
                file_start: file,
                file_end: file + size,
                start,
                end: start + memory,
            });
            file += size;
            address += memory;
        }
        let mut source_commands = self.source.commands.clone();
        let got = self
            .source
            .sections()
            .find(|section| section.segment_name == "__DATA_CONST" && section.name == "__auth_got")
            .cloned();
        if packed
            && let Some(got) = got
            && let Some(index) = source_commands.iter().position(|command| {
                command
                    .segment
                    .as_ref()
                    .is_some_and(|segment| segment.name == "__TEXT_EXEC")
            })
            && let Some(map) = self
                .mappings
                .iter()
                .position(|mapping| mapping.original.name == "__TEXT_EXEC")
            && let Some(segment) = source_commands[index].segment.as_mut()
            && let Some(stub) = segment
                .sections
                .iter()
                .position(|section| section.name == "__auth_stubs")
        {
            let size = got.size / 8 * 16;
            segment.sections[stub].size = size;
            let mapping = &mut self.mappings[map];
            mapping.file_end = mapping.file_start + Self::align(segment.file_size + size);
            mapping.end =
                mapping.start + Self::align(segment.vm_size.max(segment.file_size + size));
            let mut last = 0;
            for mapping in &mut self.mappings {
                if mapping.file_start < last {
                    let shift = last - mapping.file_start;
                    mapping.file_start += shift;
                    mapping.file_end += shift;
                    mapping.start += shift;
                    mapping.end += shift;
                }
                last = mapping.file_end;
            }
        }
        for mut load in source_commands {
            let mapping = load.segment.as_ref().and_then(|segment| {
                self.mappings
                    .iter()
                    .find(|mapping| mapping.original.name == segment.name)
                    .cloned()
            });
            if let (Some(segment), Some(mapping)) = (load.segment.as_mut(), mapping) {
                segment.file_offset = mapping.file_start;
                segment.file_size = mapping.file_end - mapping.file_start;
                segment.vm_address = mapping.start;
                segment.vm_size = mapping.end - mapping.start;
                let original = &mapping.original;
                for section in &mut segment.sections {
                    if section.offset != 0 {
                        let offset = u64::from(section.offset);
                        let moved = if offset >= original.file_offset
                            && offset - original.file_offset <= original.file_size
                        {
                            mapping.file_start + (offset - original.file_offset)
                        } else {
                            self.remap(offset, true, false)?
                        };
                        section.offset = u32::try_from(moved)
                            .map_err(|_| self.invalid("a section offset overflows"))?;
                    }
                    section.address = if section.address >= original.vm_address
                        && section.address - original.vm_address <= original.vm_size
                    {
                        mapping.start + (section.address - original.vm_address)
                    } else {
                        self.remap(section.address, false, false)?
                    };
                    if section.offset == 0 && section.size != 0 && !section.is_zerofill() {
                        section.offset =
                            u32::try_from(mapping.file_start + (section.address - mapping.start))
                                .map_err(|_| self.invalid("a section offset overflows"))?;
                    }
                }
            } else {
                if load.command == LC_SEGMENT_SPLIT_INFO || load.command == LC_MAIN {
                    continue;
                }
                self.relocate_command(&mut load)?;
            }
            self.commands.push(load);
        }
        self.header.flags &= !MH_DYLIB_IN_CACHE;
        if packed {
            self.add_linkedit_command(LC_DYLD_CHAINED_FIXUPS);
            self.add_linkedit_command(LC_SEGMENT_SPLIT_INFO);
            let chained = self.take_command(LC_DYLD_CHAINED_FIXUPS);
            let split = self.take_command(LC_SEGMENT_SPLIT_INFO);
            let after = self
                .commands
                .iter()
                .rposition(|command| command.segment.is_some());
            match after {
                Some(last) => self.commands.insert(last + 1, chained),
                None => self.commands.push(chained),
            }
            let before = self
                .commands
                .iter()
                .position(|command| command.command == LC_FUNCTION_STARTS)
                .unwrap_or(self.commands.len());
            self.commands.insert(before, split);
        } else if self.source.is_in_cache()
            && let Some(index) = self
                .commands
                .iter()
                .position(|command| command.command == LC_DYLD_CHAINED_FIXUPS)
        {
            self.header.command_count = self.header.command_count.wrapping_sub(1);
            self.header.commands_size = self
                .header
                .commands_size
                .wrapping_sub(self.commands[index].size() as u32);
            self.commands.remove(index);
        }
        // I deliberately keep the source header's counts, with only the explicit additions and
        // removals above, as the reference File.Export does.
        Ok(())
    }

    fn take_command(&mut self, command: u32) -> LoadCommand {
        let index = self
            .commands
            .iter()
            .position(|candidate| candidate.command == command)
            .expect("add_linkedit_command put the command there");
        self.commands.remove(index)
    }

    /// Move the file offsets a command holds, as ld64 would write them for the new layout.
    fn relocate_command(&self, load: &mut LoadCommand) -> Result<()> {
        let mut fields: &[usize] = &[];
        let mut skip_zero = false;
        match load.command {
            LC_SYMTAB => fields = &[8, 16],
            LC_DYSYMTAB => {
                fields = &[32, 40, 48, 56, 64, 72];
                skip_zero = true;
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                fields = &[8, 16, 24, 32, 40];
                skip_zero = true;
            }
            LC_DYLD_CHAINED_FIXUPS | LC_FUNCTION_VARIANTS if !self.source.is_in_cache() => {
                fields = &[8];
            }
            LC_CODE_SIGNATURE
            | LC_ENCRYPTION_INFO
            | LC_ENCRYPTION_INFO_64
            | LC_FUNCTION_STARTS
            | LC_DATA_IN_CODE
            | LC_FUNCTION_VARIANT_FIXUPS
            | LC_DYLIB_CODE_SIGN_DRS
            | LC_LINKER_OPTIMIZATION_HINT
            | LC_DYLD_EXPORTS_TRIE => fields = &[8],
            LC_FILESET_ENTRY => {
                let moved = self.remap(get_u64(&load.bytes, 16), true, false)?;
                put_u64(&mut load.bytes, 16, moved);
            }
            LC_UNIXTHREAD => {
                // An iOS 27 collection's thread also carries x16, the start of the kernel's
                // `__TEXT_EXEC` (written by macOS 27's kmutil). A standalone kernel has none,
                // so clear it along with remapping pc.
                let text_exec = self
                    .mappings
                    .iter()
                    .find(|mapping| mapping.original.name == "__TEXT_EXEC")
                    .map(|mapping| mapping.original.vm_address);
                let mut position = 8;
                while position < load.bytes.len() {
                    if position + 8 > load.bytes.len()
                        || get_u32(&load.bytes, position) != ARM_THREAD_STATE64
                        || get_u32(&load.bytes, position + 4) != 68
                        || position + 8 + 272 > load.bytes.len()
                    {
                        return Err(self.invalid("an ARM thread state is unexpected"));
                    }
                    let registers = position + 8;
                    let x16 = registers + 16 * 8;
                    let x16_value = get_u64(&load.bytes, x16);
                    if load.bytes[registers..x16].iter().all(|byte| *byte == 0)
                        && load.bytes[x16 + 8..registers + 256]
                            .iter()
                            .all(|byte| *byte == 0)
                        && load.bytes[registers + 264..registers + 272]
                            .iter()
                            .all(|byte| *byte == 0)
                        && (x16_value == 0 || Some(x16_value) == text_exec)
                        && let Ok(pc) = self.remap_address(get_u64(&load.bytes, registers + 256))
                    {
                        put_u64(&mut load.bytes, registers + 256, pc);
                        put_u64(&mut load.bytes, x16, 0);
                    }
                    position += 280;
                }
            }
            _ => {}
        }
        for field in fields {
            if field + 4 > load.bytes.len() {
                return Err(self.invalid("a load command is short"));
            }
            let old = get_u32(&load.bytes, *field);
            if !skip_zero || old != 0 {
                let moved = self.remap(u64::from(old), true, true)?;
                let moved =
                    u32::try_from(moved).map_err(|_| self.invalid("a file offset overflows"))?;
                put_u32(&mut load.bytes, *field, moved);
            }
        }
        Ok(())
    }

    pub fn add_linkedit_command(&mut self, command: u32) {
        if let Some(index) = self
            .commands
            .iter()
            .position(|candidate| candidate.command == command)
        {
            self.header.command_count = self.header.command_count.wrapping_sub(1);
            self.header.commands_size = self
                .header
                .commands_size
                .wrapping_sub(self.commands[index].size() as u32);
            self.commands.remove(index);
        }
        let mut raw = Vec::new();
        for word in [command, 16, 0, 0] {
            raw.extend_from_slice(&word.to_le_bytes());
        }
        self.commands.push(LoadCommand {
            command,
            bytes: raw,
            segment: None,
        });
        self.header.command_count += 1;
        self.header.commands_size += 16;
    }

    fn write_auth_stubs(&mut self) -> Result<()> {
        let got = self.section("__DATA_CONST", "__auth_got").cloned();
        let stubs = self.section("__TEXT_EXEC", "__auth_stubs").cloned();
        if let (Some(got), Some(stubs)) = (got, stubs)
            && got.size > 0
            && stubs.size > 0
        {
            for index in 0..got.size / 8 {
                let pc = stubs.address + index * 16;
                let target = got.address + index * 8;
                let offset = self.offset(pc)?;
                self.write_word(instruction::encode_adrp(17, pc, target), offset)?;
                self.write_word(
                    instruction::encode_add_immediate(17, 17, (target & 0xfff) as u32),
                    offset + 4,
                )?;
                self.write_word(instruction::encode_ldr_x(16, 17, 0), offset + 8)?;
                self.write_word(instruction::encode_braa(16, 17), offset + 12)?;
            }
        }
        Ok(())
    }

    /// Put back what the cache builder cleared: `_kmod_info`'s link fields and the FIPS seal.
    fn restore_cache_fields(&mut self) -> Result<()> {
        let kmod_info = self
            .source
            .symbols
            .iter()
            .chain(self.symbols.iter())
            .find(|symbol| symbol.name == "_kmod_info" && symbol.is_defined_in_section())
            .map(|symbol| symbol.value);
        if let Some(value) = kmod_info {
            let start = self.offset(self.remap_address(value)?)? + 0x9c;
            self.check(start, 16)?;
            self.data[start..start + 16].fill(0);
        }
        if let Some(seal) = self.section("__TEXT", "__fips_hmacs").cloned() {
            let text = self
                .section("__TEXT", "__text")
                .or_else(|| self.section("__TEXT_EXEC", "__text"))
                .cloned();
            let text = match text {
                Some(text) if seal.size >= 32 => text,
                _ => return Err(self.invalid("the FIPS HMAC cannot be restored")),
            };
            let (offset, count) = (text.offset as usize, text.size as usize);
            self.check(offset, count)?;
            self.check(seal.offset as usize, 32)?;
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&[0])
                .map_err(|_| self.invalid("the HMAC key is refused"))?;
            mac.update(&self.data[offset..offset + count]);
            let code = mac.finalize().into_bytes();
            self.data[seal.offset as usize..seal.offset as usize + 32].copy_from_slice(&code);
        }
        Ok(())
    }
}
