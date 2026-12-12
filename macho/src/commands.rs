use crate::error::{Error, Result};
use crate::thin::{Header, LC_CODE_SIGNATURE, LINKEDIT_DATA_COMMAND_LEN, Slice};
use byteorder::{ByteOrder, LittleEndian};
use std::collections::{BTreeMap, BTreeSet};

pub const LC_LOAD_DYLIB: u32 = 0xc;
pub const LC_ID_DYLIB: u32 = 0xd;
pub const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
pub const LC_ENCRYPTION_INFO: u32 = 0x21;
pub const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
pub const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
pub const LC_RPATH: u32 = 0x8000_001c;
pub const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
pub const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;

// dylib_command: cmd, cmdsize, name offset, timestamp, current and compatibility versions.
const DYLIB_COMMAND_LEN: usize = 24;
// rpath_command: cmd, cmdsize, path offset.
const RPATH_COMMAND_LEN: usize = 12;
// insert_dylib and optool write 2; dyld ignores it.
const DYLIB_TIMESTAMP: u32 = 2;

/// One load command, its 8-byte header included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadCommand<'d> {
    pub command: u32,
    pub data: &'d [u8],
}

/// How a dependency is loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DependencyKind {
    /// `LC_LOAD_DYLIB`: launching fails without it.
    Load,
    /// `LC_LOAD_WEAK_DYLIB`: skipped when it is missing.
    Weak,
    /// `LC_REEXPORT_DYLIB`.
    Reexport,
    /// `LC_LAZY_LOAD_DYLIB`.
    Lazy,
    /// `LC_LOAD_UPWARD_DYLIB`.
    Upward,
}

impl DependencyKind {
    fn command(self) -> u32 {
        match self {
            DependencyKind::Load => LC_LOAD_DYLIB,
            DependencyKind::Weak => LC_LOAD_WEAK_DYLIB,
            DependencyKind::Reexport => LC_REEXPORT_DYLIB,
            DependencyKind::Lazy => LC_LAZY_LOAD_DYLIB,
            DependencyKind::Upward => LC_LOAD_UPWARD_DYLIB,
        }
    }

    fn from_command(command: u32) -> Option<Self> {
        match command {
            LC_LOAD_DYLIB => Some(DependencyKind::Load),
            LC_LOAD_WEAK_DYLIB => Some(DependencyKind::Weak),
            LC_REEXPORT_DYLIB => Some(DependencyKind::Reexport),
            LC_LAZY_LOAD_DYLIB => Some(DependencyKind::Lazy),
            LC_LOAD_UPWARD_DYLIB => Some(DependencyKind::Upward),
            _ => None,
        }
    }
}

/// A library this one links, by install name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    pub kind: DependencyKind,
    pub path: String,
}

/// `LC_ENCRYPTION_INFO(_64)`: the FairPlay-encrypted range of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Encryption {
    pub offset: u32,
    pub size: u32,
    /// `cryptid`: 0 once decrypted.
    pub id: u32,
}

impl Encryption {
    pub fn is_encrypted(&self) -> bool {
        self.id != 0
    }
}

/// Load-command changes, laid out together by `Slice::edit_load_commands`.
#[derive(Debug, Clone, Default)]
pub struct LoadCommandEdits {
    /// Added after the existing load commands. Ones already linked are skipped.
    pub dependencies: Vec<Dependency>,
    /// Added after the existing load commands. Ones already present are skipped.
    pub rpaths: Vec<String>,
    /// Dependency install names to rewrite, from the old one to the new one.
    pub changed_dependencies: BTreeMap<String, String>,
    /// Dependencies to load differently, by their install name before any rewrite.
    pub changed_kinds: BTreeMap<String, DependencyKind>,
    /// Dependencies to drop, by their install name before any rewrite.
    pub removed_dependencies: BTreeSet<String>,
}

impl Slice {
    /// The load commands, in order. Parsing checked that they fit `sizeofcmds`.
    pub fn load_commands(&self) -> Vec<LoadCommand<'_>> {
        let mut offset = self.header.header_len;
        (0..self.header.command_count)
            .map(|_| {
                let command = LittleEndian::read_u32(&self.data[offset..]);
                let command_len = LittleEndian::read_u32(&self.data[offset + 4..]) as usize;
                let data = &self.data[offset..offset + command_len];
                offset += command_len;
                LoadCommand { command, data }
            })
            .collect()
    }

    pub fn dependencies(&self) -> Result<Vec<Dependency>> {
        self.load_commands()
            .into_iter()
            .filter_map(|command| {
                DependencyKind::from_command(command.command).map(|kind| {
                    read_string(command.data, DYLIB_COMMAND_LEN).map(|path| Dependency {
                        kind,
                        path: path.to_string(),
                    })
                })
            })
            .collect()
    }

    /// `LC_ID_DYLIB`: the install name a library was built with, if it is one.
    pub fn install_name(&self) -> Result<Option<String>> {
        self.load_commands()
            .into_iter()
            .find(|command| command.command == LC_ID_DYLIB)
            .map(|command| read_string(command.data, DYLIB_COMMAND_LEN).map(String::from))
            .transpose()
    }

    pub fn rpaths(&self) -> Result<Vec<String>> {
        self.load_commands()
            .into_iter()
            .filter(|command| command.command == LC_RPATH)
            .map(|command| read_string(command.data, RPATH_COMMAND_LEN).map(String::from))
            .collect()
    }

    pub fn encryption(&self) -> Result<Option<Encryption>> {
        self.load_commands()
            .into_iter()
            .find(|command| matches!(command.command, LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64))
            .map(|command| match command.data.get(8..20) {
                Some(fields) => Ok(Encryption {
                    offset: LittleEndian::read_u32(fields),
                    size: LittleEndian::read_u32(&fields[4..]),
                    id: LittleEndian::read_u32(&fields[8..]),
                }),
                None => Err(Error::malformed("LC_ENCRYPTION_INFO is too small")),
            })
            .transpose()
    }

    /// Apply `edits` in one rebuild of the load commands. New commands go before `LC_CODE_SIGNATURE`, which
    /// stays last, and the space a missing one needs stays free so signing can add it.
    pub fn edit_load_commands(&mut self, edits: &LoadCommandEdits) -> Result<()> {
        let alignment = match self.header.header_len {
            32 => 8,
            _ => 4,
        };
        let mut commands: Vec<Vec<u8>> = Vec::new();
        let mut code_signature: Option<Vec<u8>> = None;
        let mut linked: BTreeSet<String> = BTreeSet::new();
        for command in self.load_commands() {
            let kind = DependencyKind::from_command(command.command);
            match (command.command, kind) {
                (LC_CODE_SIGNATURE, _) => code_signature = Some(command.data.to_vec()),
                (_, Some(_)) => {
                    let path = read_string(command.data, DYLIB_COMMAND_LEN)?;
                    if edits.removed_dependencies.contains(path) {
                        continue;
                    }
                    // Unchanged commands are kept byte for byte.
                    let mut rebuilt = match edits.changed_dependencies.get(path) {
                        Some(new_path) => {
                            linked.insert(new_path.clone());
                            command_with_string(
                                &command.data[..DYLIB_COMMAND_LEN],
                                new_path,
                                alignment,
                            )
                        }
                        None => {
                            linked.insert(path.to_string());
                            command.data.to_vec()
                        }
                    };
                    if let Some(kind) = edits.changed_kinds.get(path) {
                        LittleEndian::write_u32(&mut rebuilt, kind.command());
                    }
                    commands.push(rebuilt);
                }
                (_, None) => commands.push(command.data.to_vec()),
            }
        }
        for dependency in &edits.dependencies {
            if linked.insert(dependency.path.clone()) {
                let mut fields = [0; DYLIB_COMMAND_LEN];
                LittleEndian::write_u32(&mut fields, dependency.kind.command());
                LittleEndian::write_u32(&mut fields[12..], DYLIB_TIMESTAMP);
                commands.push(command_with_string(&fields, &dependency.path, alignment));
            }
        }
        let mut rpaths: BTreeSet<String> = self.rpaths()?.into_iter().collect();
        for rpath in &edits.rpaths {
            if rpaths.insert(rpath.clone()) {
                let mut fields = [0; RPATH_COMMAND_LEN];
                LittleEndian::write_u32(&mut fields, LC_RPATH);
                commands.push(command_with_string(&fields, rpath, alignment));
            }
        }
        let reserved = match code_signature {
            Some(_) => 0,
            None => LINKEDIT_DATA_COMMAND_LEN,
        };
        commands.extend(code_signature);

        let header_len = self.header.header_len;
        let commands_len: usize = commands.iter().map(Vec::len).sum();
        let commands_end = header_len + commands_len;
        let available = self.padding_end();
        if commands_end + reserved > available {
            return Err(Error::HeaderFull {
                needed: commands_end + reserved,
                available,
            });
        }
        let old_end = self.header.commands_end;
        if commands_end > old_end
            && self.data[old_end..commands_end]
                .iter()
                .any(|byte| *byte != 0)
        {
            return Err(Error::malformed("the header padding is not empty"));
        }

        let cleared_end = old_end.max(commands_end);
        self.data[header_len..cleared_end].fill(0);
        let mut offset = header_len;
        for command in &commands {
            self.data[offset..offset + command.len()].copy_from_slice(command);
            offset += command.len();
        }
        let too_many = || Error::malformed("the load commands outgrew 32 bits");
        let command_count = u32::try_from(commands.len()).map_err(|_| too_many())?;
        let commands_len = u32::try_from(commands_len).map_err(|_| too_many())?;
        LittleEndian::write_u32(&mut self.data[16..], command_count);
        LittleEndian::write_u32(&mut self.data[20..], commands_len);
        self.header = Header::parse(&self.data)?;
        Ok(())
    }
}

/// The NUL-terminated string the `lc_str` after a command's 8-byte header points to, within the command.
/// `fixed_len` is the command's size without its string.
fn read_string(command: &[u8], fixed_len: usize) -> Result<&str> {
    let malformed = || Error::malformed("a load command's string is out of bounds");
    if command.len() < fixed_len {
        return Err(Error::malformed("a load command is too small"));
    }
    let offset = LittleEndian::read_u32(&command[8..]) as usize;
    let bytes = command.get(offset..).ok_or_else(malformed)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(malformed)?;
    std::str::from_utf8(&bytes[..end])
        .map_err(|_| Error::malformed("a load command's string is not UTF-8"))
}

/// `fields` followed by `string`, NUL-padded to `alignment`, with cmdsize and the string's offset set.
fn command_with_string(fields: &[u8], string: &str, alignment: usize) -> Vec<u8> {
    let mut command = fields.to_vec();
    command.extend_from_slice(string.as_bytes());
    command.push(0);
    command.resize(command.len().next_multiple_of(alignment), 0);
    let command_len = command.len() as u32;
    LittleEndian::write_u32(&mut command[4..], command_len);
    LittleEndian::write_u32(&mut command[8..], fields.len() as u32);
    command
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::thin::{LC_SEGMENT_64, MH_EXECUTE, MH_MAGIC_64};

    const CONTENT_OFFSET: usize = 1024;

    /// An arm64 executable linking UIKit, with one section at `content_offset`.
    fn executable(content_offset: usize) -> Slice {
        let mut data = vec![0; content_offset + 16];
        let mut commands: Vec<u8> = Vec::new();

        let mut segment = vec![0; 72 + 80];
        LittleEndian::write_u32(&mut segment, LC_SEGMENT_64);
        LittleEndian::write_u32(&mut segment[4..], (72 + 80) as u32);
        segment[8..14].copy_from_slice(b"__TEXT");
        LittleEndian::write_u64(&mut segment[48..], data.len() as u64); // filesize
        LittleEndian::write_u32(&mut segment[64..], 1); // nsects
        LittleEndian::write_u64(&mut segment[72 + 40..], 16); // section size
        LittleEndian::write_u32(&mut segment[72 + 48..], content_offset as u32);
        commands.extend(segment);

        let mut fields = [0; DYLIB_COMMAND_LEN];
        LittleEndian::write_u32(&mut fields, LC_LOAD_DYLIB);
        commands.extend(command_with_string(
            &fields,
            "/System/Library/Frameworks/UIKit.framework/UIKit",
            8,
        ));

        LittleEndian::write_u32(&mut data[0..], MH_MAGIC_64);
        LittleEndian::write_u32(&mut data[4..], 0x0100_000c);
        LittleEndian::write_u32(&mut data[12..], MH_EXECUTE);
        LittleEndian::write_u32(&mut data[16..], 2);
        LittleEndian::write_u32(&mut data[20..], commands.len() as u32);
        data[32..32 + commands.len()].copy_from_slice(&commands);
        Slice::parse(data).unwrap()
    }

    fn tweak() -> LoadCommandEdits {
        LoadCommandEdits {
            dependencies: vec![Dependency {
                kind: DependencyKind::Load,
                path: String::from("@rpath/Tweak.dylib"),
            }],
            rpaths: vec![String::from("@executable_path/Frameworks")],
            ..LoadCommandEdits::default()
        }
    }

    #[test]
    fn dependencies_and_rpaths_are_added_once() {
        let mut slice = executable(CONTENT_OFFSET);
        slice.edit_load_commands(&tweak()).unwrap();
        let edited = slice.data().to_vec();
        assert_eq!(
            slice.dependencies().unwrap(),
            [
                Dependency {
                    kind: DependencyKind::Load,
                    path: String::from("/System/Library/Frameworks/UIKit.framework/UIKit"),
                },
                Dependency {
                    kind: DependencyKind::Load,
                    path: String::from("@rpath/Tweak.dylib"),
                },
            ]
        );
        assert_eq!(slice.rpaths().unwrap(), ["@executable_path/Frameworks"]);

        slice.edit_load_commands(&tweak()).unwrap();
        assert_eq!(slice.data(), edited);
    }

    #[test]
    fn dependencies_are_renamed_in_place() {
        let mut slice = executable(CONTENT_OFFSET);
        let edits = LoadCommandEdits {
            changed_dependencies: BTreeMap::from([(
                String::from("/System/Library/Frameworks/UIKit.framework/UIKit"),
                String::from("@rpath/CydiaSubstrate.framework/CydiaSubstrate"),
            )]),
            ..LoadCommandEdits::default()
        };
        slice.edit_load_commands(&edits).unwrap();
        assert_eq!(
            slice.dependencies().unwrap()[0].path,
            "@rpath/CydiaSubstrate.framework/CydiaSubstrate"
        );
        assert_eq!(slice.load_commands().len(), 2);
    }

    #[test]
    fn dependencies_are_removed_and_made_weak() {
        let mut slice = executable(CONTENT_OFFSET);
        slice.edit_load_commands(&tweak()).unwrap();
        let uikit = String::from("/System/Library/Frameworks/UIKit.framework/UIKit");
        slice
            .edit_load_commands(&LoadCommandEdits {
                changed_kinds: BTreeMap::from([(uikit.clone(), DependencyKind::Weak)]),
                removed_dependencies: BTreeSet::from([String::from("@rpath/Tweak.dylib")]),
                ..LoadCommandEdits::default()
            })
            .unwrap();
        assert_eq!(
            slice.dependencies().unwrap(),
            [Dependency {
                kind: DependencyKind::Weak,
                path: uikit,
            }]
        );
        assert_eq!(slice.install_name().unwrap(), None);
    }

    #[test]
    fn edits_keep_room_for_the_code_signature_command() {
        let slice = executable(CONTENT_OFFSET);
        // Exactly the tweak's commands fit, but not with LC_CODE_SIGNATURE's 16 bytes as well.
        let tweak_len = 24 + "@rpath/Tweak.dylib".len() + 1;
        let rpath_len = 12 + "@executable_path/Frameworks".len() + 1;
        let fitting = slice.header.commands_end
            + tweak_len.next_multiple_of(8)
            + rpath_len.next_multiple_of(8);
        let mut too_small = executable(fitting);
        assert!(matches!(
            too_small.edit_load_commands(&tweak()),
            Err(Error::HeaderFull { .. })
        ));
        let mut just_enough = executable(fitting + LINKEDIT_DATA_COMMAND_LEN);
        just_enough.edit_load_commands(&tweak()).unwrap();
    }

    #[test]
    fn encryption_is_read() {
        let mut slice = executable(CONTENT_OFFSET);
        assert_eq!(slice.encryption().unwrap(), None);

        let end = slice.header.commands_end;
        let mut command = [0; 24];
        LittleEndian::write_u32(&mut command, LC_ENCRYPTION_INFO_64);
        LittleEndian::write_u32(&mut command[4..], 24);
        LittleEndian::write_u32(&mut command[8..], 0x4000);
        LittleEndian::write_u32(&mut command[12..], 0x8000);
        LittleEndian::write_u32(&mut command[16..], 1);
        slice.data[end..end + 24].copy_from_slice(&command);
        LittleEndian::write_u32(&mut slice.data[16..], 3);
        let commands_len = (end + 24 - 32) as u32;
        LittleEndian::write_u32(&mut slice.data[20..], commands_len);
        let slice = Slice::parse(slice.into_data()).unwrap();
        let encryption = slice.encryption().unwrap().unwrap();
        assert!(encryption.is_encrypted());
        assert_eq!((encryption.offset, encryption.size), (0x4000, 0x8000));
    }
}
