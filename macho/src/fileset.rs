use crate::bytes::{append_lc_string, string_at, u32_at, u64_at};
use crate::error::{Error, Result};
use crate::thin::Slice;

pub const LC_FILESET_ENTRY: u32 = 0x8000_0035;

// fileset_entry_command: cmd, cmdsize, vmaddr, fileoff, entry_id offset, reserved.
const FILESET_ENTRY_COMMAND_LEN: usize = 32;

/// An `LC_FILESET_ENTRY`: a member of an `MH_FILESET`, such as the kernel or one kext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesetEntry {
    /// The bundle identifier, such as `com.apple.kernel`.
    pub entry_id: String,
    pub vm_address: u64,
    /// Where the member's own Mach-O header is in the file.
    pub file_offset: u64,
}

impl FilesetEntry {
    pub fn parse(command: &[u8]) -> Result<FilesetEntry> {
        let what = "LC_FILESET_ENTRY";
        if command.len() < FILESET_ENTRY_COMMAND_LEN {
            Err(Error::malformed("LC_FILESET_ENTRY is too small"))
        } else {
            Ok(FilesetEntry {
                vm_address: u64_at(command, 8, what)?,
                file_offset: u64_at(command, 16, what)?,
                entry_id: string_at(command, u32_at(command, 24, what)? as usize, what)?
                    .to_string(),
            })
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut command = Vec::with_capacity(FILESET_ENTRY_COMMAND_LEN + self.entry_id.len() + 8);
        command.extend_from_slice(&LC_FILESET_ENTRY.to_le_bytes());
        command.extend_from_slice(&0u32.to_le_bytes());
        command.extend_from_slice(&self.vm_address.to_le_bytes());
        command.extend_from_slice(&self.file_offset.to_le_bytes());
        command.extend_from_slice(&(FILESET_ENTRY_COMMAND_LEN as u32).to_le_bytes());
        command.extend_from_slice(&0u32.to_le_bytes());
        append_lc_string(&mut command, &self.entry_id);
        command
    }
}

impl Slice {
    pub fn fileset_entries(&self) -> Result<Vec<FilesetEntry>> {
        self.load_commands()
            .into_iter()
            .filter(|command| command.command == LC_FILESET_ENTRY)
            .map(|command| FilesetEntry::parse(command.data))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HeaderBuilder;

    #[test]
    fn entries_round_trip() {
        let entries = vec![
            FilesetEntry {
                entry_id: "com.apple.kernel".to_string(),
                vm_address: 0xffff_fe00_0700_4000,
                file_offset: 0x4000,
            },
            FilesetEntry {
                entry_id: "com.apple.driver.AppleARMPlatform".to_string(),
                vm_address: 0xffff_fe00_0710_0000,
                file_offset: 0x10_0000,
            },
        ];
        let mut builder = HeaderBuilder::new(0x0100_000c, 2, crate::MH_FILESET);
        entries
            .iter()
            .for_each(|entry| builder.add_command(entry.to_bytes()));
        let slice = Slice::parse(builder.build().unwrap()).unwrap();
        assert_eq!(slice.fileset_entries().unwrap(), entries);
    }

    #[test]
    fn unterminated_ids_are_malformed() {
        let mut command = FilesetEntry {
            entry_id: "a".to_string(),
            vm_address: 0,
            file_offset: 0,
        }
        .to_bytes();
        // The id and its padding fill the rest of the command; remove every NUL.
        command[32] = b'a';
        command[33..].fill(b'b');
        assert!(matches!(
            FilesetEntry::parse(&command),
            Err(Error::Malformed(_))
        ));
    }
}
