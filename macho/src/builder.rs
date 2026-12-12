use crate::error::{Error, Result};
use crate::thin::MH_MAGIC_64;
use byteorder::{ByteOrder, LittleEndian};

const HEADER_64_LEN: usize = 32;

/// A 64-bit Mach-O header followed by load commands. The commands come from
/// `SegmentInfo::to_bytes`, `FilesetEntry::to_bytes`, `SymtabCommand::to_bytes` and the like.
#[derive(Debug, Clone)]
pub struct HeaderBuilder {
    pub cpu_type: i32,
    pub cpu_subtype: i32,
    pub file_type: u32,
    pub flags: u32,
    commands: Vec<Vec<u8>>,
}

impl HeaderBuilder {
    pub fn new(cpu_type: i32, cpu_subtype: i32, file_type: u32) -> Self {
        HeaderBuilder {
            cpu_type,
            cpu_subtype,
            file_type,
            flags: 0,
            commands: Vec::new(),
        }
    }

    /// `command` is a whole load command, its cmd and cmdsize included.
    pub fn add_command(&mut self, command: Vec<u8>) {
        self.commands.push(command);
    }

    /// The number of bytes `build` returns.
    pub fn len(&self) -> usize {
        HEADER_64_LEN + self.commands.iter().map(Vec::len).sum::<usize>()
    }

    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }

    pub fn build(&self) -> Result<Vec<u8>> {
        let commands_len = self.len() - HEADER_64_LEN;
        let mut header = vec![0; HEADER_64_LEN];
        LittleEndian::write_u32(&mut header[0..], MH_MAGIC_64);
        LittleEndian::write_i32(&mut header[4..], self.cpu_type);
        LittleEndian::write_i32(&mut header[8..], self.cpu_subtype);
        LittleEndian::write_u32(&mut header[12..], self.file_type);
        LittleEndian::write_u32(&mut header[16..], self.commands.len() as u32);
        LittleEndian::write_u32(&mut header[20..], commands_len as u32);
        LittleEndian::write_u32(&mut header[24..], self.flags);
        self.commands.iter().try_for_each(|command| {
            // Every command is 8-aligned in a 64-bit file and says how long it is.
            if command.len() < 8
                || command.len() % 8 != 0
                || LittleEndian::read_u32(&command[4..]) as usize != command.len()
            {
                Err(Error::unencodable(
                    "a load command is not 8-byte aligned or its cmdsize is wrong",
                ))
            } else {
                header.extend_from_slice(command);
                Ok(())
            }
        })?;
        Ok(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Slice;

    #[test]
    fn built_headers_parse() {
        let mut builder = HeaderBuilder::new(0x0100_000c, 2, crate::MH_FILESET);
        builder.flags = 0x1;
        let mut uuid = vec![0; 24];
        LittleEndian::write_u32(&mut uuid[0..], 0x1b);
        LittleEndian::write_u32(&mut uuid[4..], 24);
        builder.add_command(uuid);
        let data = builder.build().unwrap();
        assert_eq!(data.len(), builder.len());
        let slice = Slice::parse(data).unwrap();
        assert!(slice.header().is_fileset());
        assert_eq!(slice.load_commands().len(), 1);
    }

    #[test]
    fn misaligned_commands_are_refused() {
        let mut builder = HeaderBuilder::new(0x0100_000c, 2, crate::MH_FILESET);
        let mut command = vec![0; 12];
        LittleEndian::write_u32(&mut command[4..], 12);
        builder.add_command(command);
        assert!(matches!(builder.build(), Err(Error::Unencodable(_))));
    }
}
