use crate::bytes::{bytes_at, u32_at};
use crate::error::{Error, Result};
use crate::thin::Slice;

pub const LC_UUID: u32 = 0x1b;
pub const LC_FUNCTION_STARTS: u32 = 0x26;
pub const LC_DATA_IN_CODE: u32 = 0x29;
pub const LC_SEGMENT_SPLIT_INFO: u32 = 0x1e;
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
pub const LC_BUILD_VERSION: u32 = 0x32;

pub const PLATFORM_IOS: u32 = 2;
pub const PLATFORM_MACOS: u32 = 1;

const UUID_COMMAND_LEN: usize = 24;
const BUILD_VERSION_COMMAND_LEN: usize = 24;

/// A `linkedit_data_command`: a blob in __LINKEDIT, such as the chained fixups
/// (`LC_DYLD_CHAINED_FIXUPS`), the split info (`LC_SEGMENT_SPLIT_INFO`) or
/// the function starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkeditData {
    pub command: u32,
    pub offset: u32,
    pub size: u32,
}

impl LinkeditData {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut command = Vec::with_capacity(16);
        command.extend_from_slice(&self.command.to_le_bytes());
        command.extend_from_slice(&16u32.to_le_bytes());
        command.extend_from_slice(&self.offset.to_le_bytes());
        command.extend_from_slice(&self.size.to_le_bytes());
        command
    }
}

/// An `LC_BUILD_VERSION`. Versions are `xxxx.yy.zz` packed as `x << 16 | y << 8 | z`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildVersion {
    pub platform: u32,
    pub minimum_os: u32,
    pub sdk: u32,
    /// `(tool, version)` pairs.
    pub tools: Vec<(u32, u32)>,
}

impl BuildVersion {
    pub fn to_bytes(&self) -> Vec<u8> {
        let command_len = BUILD_VERSION_COMMAND_LEN + 8 * self.tools.len();
        let mut command = Vec::with_capacity(command_len);
        command.extend_from_slice(&LC_BUILD_VERSION.to_le_bytes());
        command.extend_from_slice(&(command_len as u32).to_le_bytes());
        command.extend_from_slice(&self.platform.to_le_bytes());
        command.extend_from_slice(&self.minimum_os.to_le_bytes());
        command.extend_from_slice(&self.sdk.to_le_bytes());
        command.extend_from_slice(&(self.tools.len() as u32).to_le_bytes());
        for (tool, version) in &self.tools {
            command.extend_from_slice(&tool.to_le_bytes());
            command.extend_from_slice(&version.to_le_bytes());
        }
        command
    }
}

/// An `LC_UUID` command.
pub fn uuid_command(uuid: [u8; 16]) -> Vec<u8> {
    let mut command = Vec::with_capacity(UUID_COMMAND_LEN);
    command.extend_from_slice(&LC_UUID.to_le_bytes());
    command.extend_from_slice(&(UUID_COMMAND_LEN as u32).to_le_bytes());
    command.extend_from_slice(&uuid);
    command
}

impl Slice {
    pub fn uuid(&self) -> Result<Option<[u8; 16]>> {
        self.load_commands()
            .into_iter()
            .find(|command| command.command == LC_UUID)
            .map(|command| {
                bytes_at(command.data, 8, 16, "LC_UUID").map(|bytes| {
                    let mut uuid = [0; 16];
                    uuid.copy_from_slice(bytes);
                    uuid
                })
            })
            .transpose()
    }

    /// The first `LC_BUILD_VERSION`.
    pub fn build_version(&self) -> Result<Option<BuildVersion>> {
        self.load_commands()
            .into_iter()
            .find(|command| command.command == LC_BUILD_VERSION)
            .map(|command| {
                let data = command.data;
                let tool_count = u32_at(data, 20, "LC_BUILD_VERSION")? as usize;
                let tools: Result<Vec<(u32, u32)>> = (0..tool_count)
                    .map(|index| {
                        let offset = BUILD_VERSION_COMMAND_LEN + index * 8;
                        Ok((
                            u32_at(data, offset, "a build tool")?,
                            u32_at(data, offset + 4, "a build tool")?,
                        ))
                    })
                    .collect();
                Ok(BuildVersion {
                    platform: u32_at(data, 8, "LC_BUILD_VERSION")?,
                    minimum_os: u32_at(data, 12, "LC_BUILD_VERSION")?,
                    sdk: u32_at(data, 16, "LC_BUILD_VERSION")?,
                    tools: tools?,
                })
            })
            .transpose()
    }

    /// The first `linkedit_data_command` with this `command`.
    pub fn linkedit_data(&self, command: u32) -> Result<Option<LinkeditData>> {
        self.load_commands()
            .into_iter()
            .find(|candidate| candidate.command == command)
            .map(|candidate| {
                if candidate.data.len() < 16 {
                    Err(Error::malformed("a linkedit data command is too small"))
                } else {
                    Ok(LinkeditData {
                        command,
                        offset: u32_at(candidate.data, 8, "a linkedit data command")?,
                        size: u32_at(candidate.data, 12, "a linkedit data command")?,
                    })
                }
            })
            .transpose()
    }

    /// The bytes a `linkedit_data_command` points to.
    pub fn linkedit_data_bytes(&self, command: u32) -> Result<Option<&[u8]>> {
        self.linkedit_data(command).and_then(|data| {
            data.map(|data| {
                bytes_at(
                    &self.data,
                    data.offset as usize,
                    data.size as usize,
                    "linkedit data",
                )
            })
            .transpose()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HeaderBuilder;

    #[test]
    fn metadata_commands_round_trip() {
        let build_version = BuildVersion {
            platform: PLATFORM_IOS,
            minimum_os: 0x001a_0000,
            sdk: 0x001a_0100,
            tools: vec![(3, 0x0400_0000)],
        };
        let link = LinkeditData {
            command: LC_DYLD_CHAINED_FIXUPS,
            offset: 0x70,
            size: 8,
        };
        let mut builder = HeaderBuilder::new(0x0100_000c, 2, crate::MH_FILESET);
        builder.add_command(uuid_command([7; 16]));
        builder.add_command(build_version.to_bytes());
        builder.add_command(link.to_bytes());
        let mut data = builder.build().unwrap();
        data.resize(0x80, 0);
        data[0x70..0x78].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let slice = Slice::parse(data).unwrap();
        assert_eq!(slice.uuid().unwrap(), Some([7; 16]));
        assert_eq!(slice.build_version().unwrap(), Some(build_version));
        assert_eq!(
            slice.linkedit_data(LC_DYLD_CHAINED_FIXUPS).unwrap(),
            Some(link)
        );
        assert_eq!(
            slice.linkedit_data_bytes(LC_DYLD_CHAINED_FIXUPS).unwrap(),
            Some(&[1, 2, 3, 4, 5, 6, 7, 8][..])
        );
        assert_eq!(slice.linkedit_data(LC_FUNCTION_STARTS).unwrap(), None);
    }

    #[test]
    fn linkedit_data_out_of_bounds_is_malformed() {
        let link = LinkeditData {
            command: LC_SEGMENT_SPLIT_INFO,
            offset: 0x1000,
            size: 8,
        };
        let mut builder = HeaderBuilder::new(0x0100_000c, 2, crate::MH_FILESET);
        builder.add_command(link.to_bytes());
        let slice = Slice::parse(builder.build().unwrap()).unwrap();
        assert!(matches!(
            slice.linkedit_data_bytes(LC_SEGMENT_SPLIT_INFO),
            Err(Error::Malformed(_))
        ));
    }
}
