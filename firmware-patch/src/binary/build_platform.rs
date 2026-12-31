// Ports FirmwarePatcher/Binary/MachOBuildPlatform.swift: read and rewrite the platform a Mach-O
// names. dyld refuses to load a library into a process of another platform, so an iOS-built
// library a TV/watch/Vision guest loads (the paravirtual GPU driver) is remarked before install.
// Its code signature no longer matches afterwards: the caller signs.

use crate::binary::buffer::u32_le;

pub const IOS: u32 = 2;
pub const TVOS: u32 = 3;
pub const WATCHOS: u32 = 4;
pub const VISIONOS: u32 = 11;

const MAGIC64: u32 = 0xFEED_FACF;
const LC_BUILD_VERSION: u32 = 0x32;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BuildPlatformError {
    #[error("not a thin 64-bit Mach-O")]
    NotThin64BitMachO,
    #[error("the Mach-O has no LC_BUILD_VERSION")]
    NoBuildVersion,
}

/// The platform of the first `LC_BUILD_VERSION`, or `None` when there is none.
pub fn read(data: &[u8]) -> Result<Option<u32>, BuildPlatformError> {
    Ok(build_version_offsets(data)?
        .first()
        .and_then(|offset| u32_le(data, offset + 8)))
}

/// Rewrite the platform of every `LC_BUILD_VERSION` in a thin 64-bit Mach-O.
pub fn set(platform: u32, data: &mut [u8]) -> Result<(), BuildPlatformError> {
    let offsets = build_version_offsets(data)?;
    if offsets.is_empty() {
        return Err(BuildPlatformError::NoBuildVersion);
    }
    for offset in offsets {
        data[offset + 8..offset + 12].copy_from_slice(&platform.to_le_bytes());
    }
    Ok(())
}

fn build_version_offsets(data: &[u8]) -> Result<Vec<usize>, BuildPlatformError> {
    if data.len() < 32 || u32_le(data, 0) != Some(MAGIC64) {
        return Err(BuildPlatformError::NotThin64BitMachO);
    }
    let commands = u32_le(data, 16).unwrap_or(0) as usize;
    let end = data.len().min(32 + u32_le(data, 20).unwrap_or(0) as usize);
    let mut offsets = Vec::new();
    let mut offset = 32;
    for _ in 0..commands {
        if offset + 8 > end {
            break;
        }
        let size = u32_le(data, offset + 4).unwrap_or(0) as usize;
        if size < 8 || offset + size > end {
            break;
        }
        if u32_le(data, offset) == Some(LC_BUILD_VERSION) && size >= 12 {
            offsets.push(offset);
        }
        offset += size;
    }
    Ok(offsets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_rewrites_the_first_platform() {
        // A thin 64-bit header with one LC_BUILD_VERSION (iOS).
        let mut data = vec![0u8; 32];
        data[0..4].copy_from_slice(&MAGIC64.to_le_bytes());
        data[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds
        data[20..24].copy_from_slice(&24u32.to_le_bytes()); // sizeofcmds
        // LC_BUILD_VERSION: cmd, cmdsize=24, platform, minos, sdk, ntools
        data.extend_from_slice(&LC_BUILD_VERSION.to_le_bytes());
        data.extend_from_slice(&24u32.to_le_bytes());
        data.extend_from_slice(&IOS.to_le_bytes());
        data.extend_from_slice(&[0u8; 12]);
        assert_eq!(read(&data), Ok(Some(IOS)));
        set(TVOS, &mut data).unwrap();
        assert_eq!(read(&data), Ok(Some(TVOS)));
        assert_eq!(read(b"short"), Err(BuildPlatformError::NotThin64BitMachO));
    }
}
