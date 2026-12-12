use crate::error::{Error, Result};
use crate::segments::{S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL, SECTION_TYPE_MASK};
use crate::{align_to, checked_add, ensure_len};
use byteorder::{ByteOrder, LittleEndian};
use std::ops::Range;

pub const MH_MAGIC: u32 = 0xfeed_face;
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const MH_EXECUTE: u32 = 0x2;
pub const MH_KEXT_BUNDLE: u32 = 0xb;
pub const MH_FILESET: u32 = 0xc;
/// Set on dylibs that are part of a dyld cache or kernel collection.
pub const MH_DYLIB_IN_CACHE: u32 = 0x8000_0000;

pub const CPU_SUBTYPE_ARM64E: i32 = 2;
// The high byte holds capability bits, such as arm64e's pointer authentication ABI version.
const CPU_SUBTYPE_MASK: i32 = 0xff00_0000u32 as i32;

pub const LC_SEGMENT: u32 = 0x1;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_UNIXTHREAD: u32 = 0x5;
pub const LC_LOAD_DYLINKER: u32 = 0xe;
pub const LC_ROUTINES_64: u32 = 0x1a;
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
pub const LC_DYLIB_CODE_SIGN_DRS: u32 = 0x2b;
pub const LC_LINKER_OPTIMIZATION_HINT: u32 = 0x2e;
pub const LC_MAIN: u32 = 0x8000_0028;
pub const LC_FUNCTION_VARIANTS: u32 = 0x37;
pub const LC_FUNCTION_VARIANT_FIXUPS: u32 = 0x38;
pub const LINKEDIT_DATA_COMMAND_LEN: usize = 16;

// __LINKEDIT's vmsize stays a multiple of arm64's 16K pages.
pub const SEGMENT_PAGE_SIZE: u64 = 16 * 1024;
pub const CODE_SIGNATURE_ALIGNMENT: usize = 16;

/// Field offsets of segment_command or segment_command_64, and of their sections.
#[derive(Debug)]
struct SegmentLayout {
    command_len: usize,
    word_len: usize,
    vmsize: usize,
    fileoff: usize,
    filesize: usize,
    nsects: usize,
    section_len: usize,
    section_size: usize,
    section_offset: usize,
    section_flags: usize,
}

const SEGMENT_LAYOUT: SegmentLayout = SegmentLayout {
    command_len: 56,
    word_len: 4,
    vmsize: 28,
    fileoff: 32,
    filesize: 36,
    nsects: 48,
    section_len: 68,
    section_size: 36,
    section_offset: 40,
    section_flags: 56,
};

const SEGMENT_64_LAYOUT: SegmentLayout = SegmentLayout {
    command_len: 72,
    word_len: 8,
    vmsize: 32,
    fileoff: 40,
    filesize: 48,
    nsects: 64,
    section_len: 80,
    section_size: 40,
    section_offset: 48,
    section_flags: 64,
};

impl SegmentLayout {
    fn read_word(&self, data: &[u8], offset: usize) -> u64 {
        if self.word_len == 8 {
            LittleEndian::read_u64(&data[offset..])
        } else {
            LittleEndian::read_u32(&data[offset..]).into()
        }
    }

    fn write_word(&self, data: &mut [u8], offset: usize, value: u64) -> Result<()> {
        if self.word_len == 8 {
            LittleEndian::write_u64(&mut data[offset..], value);
        } else {
            let value = u32::try_from(value)
                .map_err(|_| Error::malformed("a 32-bit segment outgrew 4 GiB"))?;
            LittleEndian::write_u32(&mut data[offset..], value);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct Segment {
    command: usize,
    layout: &'static SegmentLayout,
}

impl Segment {
    fn file_range(&self, data: &[u8]) -> (u64, u64) {
        (
            self.layout
                .read_word(data, self.command + self.layout.fileoff),
            self.layout
                .read_word(data, self.command + self.layout.filesize),
        )
    }
}

/// What signing needs from a thin Mach-O's header and load commands.
#[derive(Debug)]
pub struct Header {
    /// 28 or 32 bytes, for 32-bit and 64-bit Mach-Os.
    pub(crate) header_len: usize,
    pub(crate) command_count: u32,
    cpu_type: i32,
    cpu_subtype: i32,
    file_type: u32,
    pub(crate) commands_end: usize,
    code_signature_command: Option<usize>,
    linkedit_segment: Option<Segment>,
    /// __TEXT's file offset and size, which codesign writes as execSegBase and execSegLimit.
    text_segment: (u64, u64),
    /// Where the furthest segment ends in the file.
    segments_end: u64,
    /// The first file offset holding section contents, which is where header padding ends.
    first_content_offset: Option<u64>,
}

impl Header {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let header_len = match data.get(..4).map_or(0, LittleEndian::read_u32) {
            MH_MAGIC => 28,
            MH_MAGIC_64 => 32,
            magic => {
                return Err(Error::malformed(format!(
                    "unsupported Mach-O magic {magic:#010x}"
                )));
            }
        };
        ensure_len(data, header_len, "Mach-O header")?;

        let command_count = LittleEndian::read_u32(&data[16..]);
        let commands_len = LittleEndian::read_u32(&data[20..]) as usize;
        let commands_end = checked_add(header_len, commands_len, "load commands")?;
        ensure_len(data, commands_end, "load commands")?;

        let mut header = Header {
            header_len,
            command_count,
            cpu_type: LittleEndian::read_i32(&data[4..]),
            cpu_subtype: LittleEndian::read_i32(&data[8..]),
            file_type: LittleEndian::read_u32(&data[12..]),
            commands_end,
            code_signature_command: None,
            linkedit_segment: None,
            text_segment: (0, 0),
            segments_end: 0,
            first_content_offset: None,
        };

        let mut offset = header_len;
        for _ in 0..command_count {
            ensure_len(&data[..commands_end], offset + 8, "load command")?;
            let command = LittleEndian::read_u32(&data[offset..]);
            let command_len = LittleEndian::read_u32(&data[offset + 4..]) as usize;
            let command_end = checked_add(offset, command_len, "load command")?;
            if command_len < 8 || command_end > commands_end {
                return Err(Error::malformed("a load command overflows sizeofcmds"));
            }

            match command {
                LC_SEGMENT => header.parse_segment(data, offset, command_len, &SEGMENT_LAYOUT)?,
                LC_SEGMENT_64 => {
                    header.parse_segment(data, offset, command_len, &SEGMENT_64_LAYOUT)?
                }
                LC_CODE_SIGNATURE if command_len < LINKEDIT_DATA_COMMAND_LEN => {
                    return Err(Error::malformed("LC_CODE_SIGNATURE is too small"));
                }
                LC_CODE_SIGNATURE if header.code_signature_command.is_some() => {
                    return Err(Error::malformed("there are two LC_CODE_SIGNATURE commands"));
                }
                LC_CODE_SIGNATURE => header.code_signature_command = Some(offset),
                _ => {}
            }

            offset = command_end;
        }

        Ok(header)
    }

    fn parse_segment(
        &mut self,
        data: &[u8],
        offset: usize,
        command_len: usize,
        layout: &'static SegmentLayout,
    ) -> Result<()> {
        if command_len < layout.command_len {
            return Err(Error::malformed("a segment command is too small"));
        }

        let segment = Segment {
            command: offset,
            layout,
        };
        let (fileoff, filesize) = segment.file_range(data);
        let segment_end = fileoff
            .checked_add(filesize)
            .ok_or_else(|| Error::malformed("a segment ends beyond 2^64"))?;
        // Segments without file contents (__PAGEZERO and the like) don't count, nothing of theirs is lost.
        if filesize != 0 {
            self.segments_end = self.segments_end.max(segment_end);
        }
        match segment_name(&data[offset + 8..offset + 24]) {
            b"__TEXT" => self.text_segment = (fileoff, filesize),
            b"__LINKEDIT" => self.linkedit_segment = Some(segment),
            _ => {}
        }

        let section_count = LittleEndian::read_u32(&data[offset + layout.nsects..]) as usize;
        let sections = offset + layout.command_len;
        let sections_end = section_count
            .checked_mul(layout.section_len)
            .and_then(|sections_len| sections.checked_add(sections_len));
        if sections_end.is_none_or(|sections_end| sections_end > offset + command_len) {
            return Err(Error::malformed("sections overflow their segment command"));
        }

        if section_count == 0 && fileoff != 0 && filesize != 0 {
            self.record_content(fileoff);
        }
        for index in 0..section_count {
            let section = sections + index * layout.section_len;
            let size = layout.read_word(data, section + layout.section_size);
            let file_offset = LittleEndian::read_u32(&data[section + layout.section_offset..]);
            let section_type =
                LittleEndian::read_u32(&data[section + layout.section_flags..]) & SECTION_TYPE_MASK;
            if size != 0 && !matches!(section_type, S_ZEROFILL | S_THREAD_LOCAL_ZEROFILL) {
                self.record_content(file_offset.into());
            }
        }

        Ok(())
    }

    fn record_content(&mut self, file_offset: u64) {
        if file_offset != 0 {
            self.first_content_offset = Some(
                self.first_content_offset
                    .map_or(file_offset, |first| first.min(file_offset)),
            );
        }
    }

    /// `MH_FILESET` for a kernel collection.
    pub fn is_fileset(&self) -> bool {
        self.file_type == MH_FILESET
    }

    pub fn file_type(&self) -> u32 {
        self.file_type
    }

    pub fn is_executable(&self) -> bool {
        self.file_type == MH_EXECUTE
    }

    /// The CPU type, such as `CPU_TYPE_ARM64`.
    pub fn cpu_type(&self) -> i32 {
        self.cpu_type
    }

    /// The CPU subtype without its capability bits: `CPU_SUBTYPE_ARM64E` (2) needs an arm64e process.
    pub fn cpu_subtype(&self) -> i32 {
        self.cpu_subtype & !CPU_SUBTYPE_MASK
    }

    /// __TEXT's file offset and size, which codesign writes as execSegBase and execSegLimit.
    pub fn text_segment(&self) -> (u64, u64) {
        self.text_segment
    }

    /// The file range of the existing code signature, if there is one.
    pub fn code_signature_range(&self, data: &[u8]) -> Result<Option<Range<usize>>> {
        match self
            .code_signature_command
            .map(|command| code_signature_location(data, command))
        {
            Some((offset, size)) if size != 0 => {
                let end = checked_add(offset, size, "code signature")?;
                if end <= data.len() {
                    Ok(Some(offset..end))
                } else {
                    Err(Error::malformed("the code signature is out of bounds"))
                }
            }
            _ => Ok(None),
        }
    }

    /// The bytes of the existing code signature, if there is one.
    pub fn code_signature<'d>(&self, data: &'d [u8]) -> Result<Option<&'d [u8]>> {
        self.code_signature_range(data)
            .map(|range| range.map(|range| &data[range]))
    }
}

fn code_signature_location(data: &[u8], command: usize) -> (usize, usize) {
    (
        LittleEndian::read_u32(&data[command + 8..]) as usize,
        LittleEndian::read_u32(&data[command + 12..]) as usize,
    )
}

fn segment_name(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    &bytes[..end]
}

/// A thin Mach-O, or one architecture of a fat one.
pub struct Slice {
    pub(crate) data: Vec<u8>,
    pub(crate) header: Header,
}

impl Slice {
    pub fn parse(data: Vec<u8>) -> Result<Self> {
        let header = Header::parse(&data)?;
        Ok(Slice { data, header })
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn into_data(self) -> Vec<u8> {
        self.data
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Where the signature goes, and so where the signed code ends: over the old one, or after __LINKEDIT.
    pub fn code_signature_offset(&self) -> Result<usize> {
        match self.code_signature_location() {
            Some((offset, size)) if size != 0 => Ok(offset),
            _ => Ok(align_to(self.linkedit_end()?, CODE_SIGNATURE_ALIGNMENT)),
        }
    }

    /// Make room for a `len` bytes signature at `code_signature_offset`, growing __LINKEDIT if needed.
    pub fn reserve_code_signature(&mut self, len: usize) -> Result<usize> {
        let command = match self.header.code_signature_command {
            Some(command) => command,
            None => self.install_code_signature_command(len)?,
        };
        let (offset, size) = code_signature_location(&self.data, command);
        let old_end = checked_add(offset, size, "code signature")?;

        if size != 0 && len <= size {
            // The old signature's space is big enough, and write_code_signature overwrites all of it.
            ensure_len(&self.data, old_end, "code signature")?;
            Ok(offset)
        } else {
            let (start, old_end) = match size {
                0 => {
                    let linkedit_end = self.linkedit_end()?;
                    (
                        align_to(linkedit_end, CODE_SIGNATURE_ALIGNMENT),
                        linkedit_end,
                    )
                }
                // A signature that starts past the end of the file would make us zero-fill up to it.
                _ if old_end >= self.data.len() && offset <= self.data.len() => (offset, old_end),
                _ => {
                    return Err(Error::malformed(
                        "cannot grow a code signature that is not at the end of the Mach-O",
                    ));
                }
            };
            let kept_len = start.min(old_end);
            if kept_len < self.header.commands_end {
                return Err(Error::malformed(
                    "the code signature would overwrite the load commands",
                ));
            }

            self.grow_linkedit(start + len - old_end)?;
            self.data.truncate(kept_len);
            self.data.resize(start + len, 0);
            for (field, value) in [(8, start), (12, len)] {
                let value = u32::try_from(value)
                    .map_err(|_| Error::malformed("the code signature ends beyond 4 GiB"))?;
                LittleEndian::write_u32(&mut self.data[command + field..], value);
            }
            Ok(start)
        }
    }

    pub fn write_code_signature(&mut self, signature: &[u8]) -> Result<()> {
        let (offset, size) = self
            .code_signature_location()
            .ok_or_else(|| Error::malformed("missing LC_CODE_SIGNATURE"))?;
        if signature.len() > size {
            return Err(Error::malformed(
                "the encoded signature outgrew its reservation",
            ));
        }

        let end = checked_add(offset, size, "code signature")?;
        ensure_len(&self.data, end, "code signature")?;
        let (signature_space, padding) = self.data[offset..end].split_at_mut(signature.len());
        signature_space.copy_from_slice(signature);
        padding.fill(0);
        Ok(())
    }

    fn code_signature_location(&self) -> Option<(usize, usize)> {
        self.header
            .code_signature_command
            .map(|command| code_signature_location(&self.data, command))
    }

    /// Only header padding can take a new load command, and it has to be zeroes.
    fn install_code_signature_command(&mut self, signature_len: usize) -> Result<usize> {
        let command = self.header.commands_end;
        let command_end = command + LINKEDIT_DATA_COMMAND_LEN;
        if command_end > self.padding_end()
            || self.data[command..command_end]
                .iter()
                .any(|byte| *byte != 0)
        {
            return Err(Error::NoHeaderPadding { signature_len });
        }

        let command_count = LittleEndian::read_u32(&self.data[16..]) + 1;
        let commands_len = LittleEndian::read_u32(&self.data[20..])
            .checked_add(LINKEDIT_DATA_COMMAND_LEN as u32)
            .ok_or_else(|| Error::malformed("sizeofcmds overflows"))?;
        for (offset, value) in [
            (16, command_count),
            (20, commands_len),
            (command, LC_CODE_SIGNATURE),
            (command + 4, LINKEDIT_DATA_COMMAND_LEN as u32),
            (command + 8, 0),
            (command + 12, 0),
        ] {
            LittleEndian::write_u32(&mut self.data[offset..], value);
        }

        self.header.commands_end = command_end;
        self.header.code_signature_command = Some(command);
        Ok(command)
    }

    /// Where header padding ends: load commands can grow up to here, and no further.
    pub(crate) fn padding_end(&self) -> usize {
        self.header
            .first_content_offset
            .map_or(self.data.len() as u64, |offset| {
                offset.min(self.data.len() as u64)
            }) as usize
    }

    fn linkedit_segment(&self) -> Result<Segment> {
        self.header
            .linkedit_segment
            .ok_or_else(|| Error::malformed("missing __LINKEDIT segment for the code signature"))
    }

    /// The end of __LINKEDIT, where a new code signature goes; anything after it would be lost.
    fn linkedit_end(&self) -> Result<usize> {
        let (fileoff, filesize) = self.linkedit_segment()?.file_range(&self.data);
        let end = fileoff
            .checked_add(filesize)
            .filter(|end| *end <= self.data.len() as u64)
            .ok_or_else(|| Error::malformed("__LINKEDIT extends beyond the Mach-O"))?;
        if end < self.header.segments_end {
            return Err(Error::malformed(
                "__LINKEDIT is not the last segment of the Mach-O",
            ));
        }
        Ok(end as usize)
    }

    fn grow_linkedit(&mut self, growth: usize) -> Result<()> {
        let Segment { command, layout } = self.linkedit_segment()?;
        let too_big = || Error::malformed("__LINKEDIT outgrew 2^64");

        let filesize = layout
            .read_word(&self.data, command + layout.filesize)
            .checked_add(growth as u64)
            .ok_or_else(too_big)?;
        let vmsize = layout.read_word(&self.data, command + layout.vmsize).max(
            filesize
                .checked_next_multiple_of(SEGMENT_PAGE_SIZE)
                .ok_or_else(too_big)?,
        );

        layout.write_word(&mut self.data, command + layout.filesize, filesize)?;
        layout.write_word(&mut self.data, command + layout.vmsize, vmsize)
    }
}
