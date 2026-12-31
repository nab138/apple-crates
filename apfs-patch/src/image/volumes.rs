use std::path::{Path, PathBuf};

use crate::error::Result;
use crate::image::{ApfsImage, SOURCE_NAME, checked_block, load_container, open_file};
use crate::source::{ReadAt, Reader};
use crate::volume;

// The role field of apfs_superblock. The low six bits are single flags, the bits above are a
// number shifted left by six.
const ROLE_ENUM_SHIFT: u16 = 6;

/// What a volume is for, from the role field of its superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VolumeRole {
    None,
    System,
    User,
    Recovery,
    VM,
    Preboot,
    Installer,
    Data,
    Baseband,
    Update,
    XART,
    Hardware,
    Backup,
    Enterprise,
    Prelogin,
    /// A role value this reader does not name, as stored.
    Other(u16),
}

impl VolumeRole {
    fn from_field(field: u16) -> VolumeRole {
        match field {
            0x0000 => VolumeRole::None,
            0x0001 => VolumeRole::System,
            0x0002 => VolumeRole::User,
            0x0004 => VolumeRole::Recovery,
            0x0008 => VolumeRole::VM,
            0x0010 => VolumeRole::Preboot,
            0x0020 => VolumeRole::Installer,
            field if field == 1 << ROLE_ENUM_SHIFT => VolumeRole::Data,
            field if field == 2 << ROLE_ENUM_SHIFT => VolumeRole::Baseband,
            field if field == 3 << ROLE_ENUM_SHIFT => VolumeRole::Update,
            field if field == 4 << ROLE_ENUM_SHIFT => VolumeRole::XART,
            field if field == 5 << ROLE_ENUM_SHIFT => VolumeRole::Hardware,
            field if field == 6 << ROLE_ENUM_SHIFT => VolumeRole::Backup,
            field if field == 9 << ROLE_ENUM_SHIFT => VolumeRole::Enterprise,
            field if field == 11 << ROLE_ENUM_SHIFT => VolumeRole::Prelogin,
            field => VolumeRole::Other(field),
        }
    }
}

/// One volume of a container, as [`ApfsImage::volumes`] lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeInfo {
    /// The index to give to the `open_volume*` constructors.
    pub index: usize,
    pub name: String,
    pub role: VolumeRole,
    pub sealed: bool,
    pub encrypted: bool,
}

impl ApfsImage {
    /// List the volumes of the container at `path`, opening the file read-only.
    pub fn volumes(path: &Path) -> Result<Vec<VolumeInfo>> {
        ApfsImage::volumes_at(path, 0)
    }

    /// List the volumes of a container that begins `base` bytes into `path`.
    pub fn volumes_at(path: &Path, base: u64) -> Result<Vec<VolumeInfo>> {
        let file = open_file(path, false)?;
        volumes_of(&mut Reader::new(file, path.to_path_buf(), base))
    }
}

impl<S: ReadAt> ApfsImage<S> {
    /// List the volumes of the container held by `source`.
    pub fn volumes_with(source: S) -> Result<Vec<VolumeInfo>> {
        ApfsImage::volumes_with_at(source, 0)
    }

    /// List the volumes of a container that begins `base` bytes into `source`.
    pub fn volumes_with_at(source: S, base: u64) -> Result<Vec<VolumeInfo>> {
        volumes_of(&mut Reader::new(source, PathBuf::from(SOURCE_NAME), base))
    }
}

fn volumes_of<S: ReadAt>(reader: &mut Reader<S>) -> Result<Vec<VolumeInfo>> {
    let (block_size, superblock, container_omap) = load_container(reader)?;
    let mut volumes = Vec::new();
    for (index, volume_oid) in superblock.fs_oids.iter().enumerate() {
        let volume_paddr = container_omap.lookup(*volume_oid)?;
        let block = checked_block(reader, volume_paddr, block_size)?;
        let volume = volume::parse(&block)?;
        volumes.push(VolumeInfo {
            index,
            name: volume.name,
            role: VolumeRole::from_field(volume.role),
            sealed: volume.sealed,
            encrypted: volume.encrypted,
        });
    }
    Ok(volumes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_decode_flags_and_enumerated_values() {
        assert_eq!(VolumeRole::from_field(0x0001), VolumeRole::System);
        assert_eq!(VolumeRole::from_field(0x0010), VolumeRole::Preboot);
        assert_eq!(VolumeRole::from_field(0x0040), VolumeRole::Data);
        assert_eq!(VolumeRole::from_field(0x0100), VolumeRole::XART);
        assert_eq!(VolumeRole::from_field(0x0140), VolumeRole::Hardware);
        assert_eq!(VolumeRole::from_field(0x7777), VolumeRole::Other(0x7777));
    }
}
