use crate::bytes::{encode_fixed_name, fixed_name, u32_at, u64_at};
use crate::error::{Error, Result};
use crate::thin::{LC_SEGMENT_64, Slice};
use std::ops::Range;

pub const VM_PROT_READ: i32 = 0x1;
pub const VM_PROT_WRITE: i32 = 0x2;
pub const VM_PROT_EXECUTE: i32 = 0x4;

pub const SECTION_TYPE_MASK: u32 = 0xff;
pub const S_REGULAR: u32 = 0x0;
pub const S_ZEROFILL: u32 = 0x1;
pub const S_NON_LAZY_SYMBOL_POINTERS: u32 = 0x6;
pub const S_LAZY_SYMBOL_POINTERS: u32 = 0x7;
pub const S_SYMBOL_STUBS: u32 = 0x8;
pub const S_GB_ZEROFILL: u32 = 0xc;
pub const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
pub const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
pub const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;

// segment_command_64 and section_64, as documented in <mach-o/loader.h>.
const SEGMENT_COMMAND_LEN: usize = 72;
const SECTION_LEN: usize = 80;

/// A `section_64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionInfo {
    pub name: String,
    pub segment_name: String,
    pub address: u64,
    pub size: u64,
    /// File offset, 0 for zero-fill sections.
    pub offset: u32,
    /// Power of two.
    pub alignment: u32,
    pub relocations_offset: u32,
    pub relocation_count: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
    pub reserved3: u32,
}

impl SectionInfo {
    /// Whether the virtual address is inside the section.
    pub fn contains(&self, address: u64) -> bool {
        self.address <= address && address < self.address.wrapping_add(self.size)
    }

    /// The section type, the low byte of its flags.
    pub fn section_type(&self) -> u32 {
        self.flags & SECTION_TYPE_MASK
    }

    pub fn is_symbol_pointers(&self) -> bool {
        matches!(
            self.section_type(),
            S_NON_LAZY_SYMBOL_POINTERS | S_LAZY_SYMBOL_POINTERS
        )
    }

    /// `S_ZEROFILL`, `S_GB_ZEROFILL` or `S_THREAD_LOCAL_ZEROFILL`.
    pub fn is_zerofill(&self) -> bool {
        matches!(
            self.section_type(),
            S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
        )
    }

    /// Whether the section is flagged as holding instructions.
    pub fn is_code(&self) -> bool {
        self.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0
    }

    pub fn vm_range(&self) -> Range<u64> {
        self.address..self.address.saturating_add(self.size)
    }

    /// The bytes in the file, `None` for zero-fill sections that have none.
    pub fn file_range(&self) -> Option<Range<u64>> {
        if self.offset == 0 {
            None
        } else {
            Some(u64::from(self.offset)..u64::from(self.offset).saturating_add(self.size))
        }
    }
}

/// An `LC_SEGMENT_64` with its sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentInfo {
    pub name: String,
    pub vm_address: u64,
    pub vm_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub max_protection: i32,
    pub init_protection: i32,
    pub flags: u32,
    pub sections: Vec<SectionInfo>,
}

impl SegmentInfo {
    /// Whether the virtual address is in `[vm_address, vm_address + vm_size)`.
    pub fn contains(&self, address: u64) -> bool {
        address >= self.vm_address && address - self.vm_address < self.vm_size
    }

    pub fn vm_range(&self) -> Range<u64> {
        self.vm_address..self.vm_address.saturating_add(self.vm_size)
    }

    pub fn file_range(&self) -> Range<u64> {
        self.file_offset..self.file_offset.saturating_add(self.file_size)
    }

    /// The load command, which `HeaderBuilder::add_command` takes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let command_len = SEGMENT_COMMAND_LEN + SECTION_LEN * self.sections.len();
        let section_count = u32::try_from(self.sections.len())
            .map_err(|_| Error::unencodable("a segment has too many sections"))?;
        let mut command = Vec::with_capacity(command_len);
        command.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        command.extend_from_slice(&(command_len as u32).to_le_bytes());
        command.extend_from_slice(&encode_fixed_name(&self.name)?);
        command.extend_from_slice(&self.vm_address.to_le_bytes());
        command.extend_from_slice(&self.vm_size.to_le_bytes());
        command.extend_from_slice(&self.file_offset.to_le_bytes());
        command.extend_from_slice(&self.file_size.to_le_bytes());
        command.extend_from_slice(&self.max_protection.to_le_bytes());
        command.extend_from_slice(&self.init_protection.to_le_bytes());
        command.extend_from_slice(&section_count.to_le_bytes());
        command.extend_from_slice(&self.flags.to_le_bytes());
        for section in &self.sections {
            command.extend_from_slice(&encode_fixed_name(&section.name)?);
            command.extend_from_slice(&encode_fixed_name(&section.segment_name)?);
            command.extend_from_slice(&section.address.to_le_bytes());
            command.extend_from_slice(&section.size.to_le_bytes());
            command.extend_from_slice(&section.offset.to_le_bytes());
            command.extend_from_slice(&section.alignment.to_le_bytes());
            command.extend_from_slice(&section.relocations_offset.to_le_bytes());
            command.extend_from_slice(&section.relocation_count.to_le_bytes());
            command.extend_from_slice(&section.flags.to_le_bytes());
            command.extend_from_slice(&section.reserved1.to_le_bytes());
            command.extend_from_slice(&section.reserved2.to_le_bytes());
            command.extend_from_slice(&section.reserved3.to_le_bytes());
        }
        Ok(command)
    }

    pub fn parse(command: &[u8]) -> Result<SegmentInfo> {
        let what = "a segment command";
        let section_count = u32_at(command, 64, what)? as usize;
        let sections_len = section_count
            .checked_mul(SECTION_LEN)
            .and_then(|len| len.checked_add(SEGMENT_COMMAND_LEN))
            .filter(|len| *len <= command.len())
            .ok_or_else(|| Error::malformed("sections overflow their segment command"))?;
        let sections: Result<Vec<SectionInfo>> = command[SEGMENT_COMMAND_LEN..sections_len]
            .chunks_exact(SECTION_LEN)
            .map(parse_section)
            .collect();
        Ok(SegmentInfo {
            name: fixed_name(&command[8..24]),
            vm_address: u64_at(command, 24, what)?,
            vm_size: u64_at(command, 32, what)?,
            file_offset: u64_at(command, 40, what)?,
            file_size: u64_at(command, 48, what)?,
            max_protection: u32_at(command, 56, what)? as i32,
            init_protection: u32_at(command, 60, what)? as i32,
            flags: u32_at(command, 68, what)?,
            sections: sections?,
        })
    }
}

fn parse_section(section: &[u8]) -> Result<SectionInfo> {
    let what = "a section";
    Ok(SectionInfo {
        name: fixed_name(&section[0..16]),
        segment_name: fixed_name(&section[16..32]),
        address: u64_at(section, 32, what)?,
        size: u64_at(section, 40, what)?,
        offset: u32_at(section, 48, what)?,
        alignment: u32_at(section, 52, what)?,
        relocations_offset: u32_at(section, 56, what)?,
        relocation_count: u32_at(section, 60, what)?,
        flags: u32_at(section, 64, what)?,
        reserved1: u32_at(section, 68, what)?,
        reserved2: u32_at(section, 72, what)?,
        reserved3: u32_at(section, 76, what)?,
    })
}

impl Slice {
    /// The `LC_SEGMENT_64` commands in order. 32-bit segments are not read.
    pub fn segments(&self) -> Result<Vec<SegmentInfo>> {
        self.load_commands()
            .into_iter()
            .filter(|command| command.command == LC_SEGMENT_64)
            .map(|command| {
                if command.data.len() < SEGMENT_COMMAND_LEN {
                    Err(Error::malformed("a segment command is too small"))
                } else {
                    SegmentInfo::parse(command.data)
                }
            })
            .collect()
    }

    /// Every section of every segment, in load command order. A split-info section
    /// index `n` is `sections[n - 1]`: index 0 is the Mach-O header.
    pub fn sections(&self) -> Result<Vec<SectionInfo>> {
        self.segments().map(|segments| {
            segments
                .into_iter()
                .flat_map(|segment| segment.sections)
                .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HeaderBuilder;

    pub(crate) fn text_segment() -> SegmentInfo {
        SegmentInfo {
            name: "__TEXT".to_string(),
            vm_address: 0xffff_fe00_0700_4000,
            vm_size: 0x8000,
            file_offset: 0x4000,
            file_size: 0x8000,
            max_protection: VM_PROT_READ | VM_PROT_EXECUTE,
            init_protection: VM_PROT_READ | VM_PROT_EXECUTE,
            flags: 0,
            sections: vec![
                SectionInfo {
                    name: "__text".to_string(),
                    segment_name: "__TEXT".to_string(),
                    address: 0xffff_fe00_0700_4100,
                    size: 0x100,
                    offset: 0x4100,
                    alignment: 2,
                    relocations_offset: 0,
                    relocation_count: 0,
                    flags: 0x8000_0400,
                    reserved1: 0,
                    reserved2: 0,
                    reserved3: 0,
                },
                SectionInfo {
                    name: "__bss".to_string(),
                    segment_name: "__TEXT".to_string(),
                    address: 0xffff_fe00_0700_5000,
                    size: 0x10,
                    offset: 0,
                    alignment: 3,
                    relocations_offset: 0,
                    relocation_count: 0,
                    flags: 0x1,
                    reserved1: 0,
                    reserved2: 0,
                    reserved3: 0,
                },
            ],
        }
    }

    #[test]
    fn segments_round_trip_through_a_header() {
        let segment = text_segment();
        let mut builder = HeaderBuilder::new(0x0100_000c, 2, crate::MH_FILESET);
        builder.add_command(segment.to_bytes().unwrap());
        let slice = Slice::parse(builder.build().unwrap()).unwrap();
        assert_eq!(slice.segments().unwrap(), vec![segment.clone()]);
        assert_eq!(slice.sections().unwrap(), segment.sections);
        assert_eq!(segment.file_range(), 0x4000..0xc000);
        assert_eq!(segment.sections[0].file_range(), Some(0x4100..0x4200));
        assert_eq!(segment.sections[1].file_range(), None);
    }

    #[test]
    fn sections_beyond_the_command_are_malformed() {
        let mut command = text_segment().to_bytes().unwrap();
        command.truncate(command.len() - 80);
        assert!(matches!(
            SegmentInfo::parse(&command),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn long_names_cannot_be_encoded() {
        let mut segment = text_segment();
        segment.name = "x".repeat(17);
        assert!(matches!(segment.to_bytes(), Err(Error::Unencodable(_))));
    }
}
