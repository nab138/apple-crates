// Ports FirmwarePatcher/Binary/MachOFatSlice.swift: take one architecture out of a universal
// Mach-O. watchOS ships its binaries for arm64_32 and arm64e in one file; the VM's kernel runs the
// arm64e slice, the one the patchers understand, so a watch binary is thinned to it before it is
// patched and signed.

use crate::binary::FormatError;

const FAT_MAGIC: u32 = 0xCAFE_BABE;

/// arm64e: CPU type and the subtype with its capability bits masked off.
pub const ARM64E: (u32, u32) = (0x0100_000C, 2);

/// Whether `data` is a universal (32-bit fat header) Mach-O.
pub fn is_fat(data: &[u8]) -> bool {
    data.len() >= 8 && u32_be(data, 0) == Some(FAT_MAGIC)
}

/// The slice for `cpu_type`/`cpu_subtype` (capability bits ignored) of a universal Mach-O.
pub fn slice(data: &[u8], cpu_type: u32, cpu_subtype: u32) -> Result<Vec<u8>, FormatError> {
    if !is_fat(data) {
        return Err(FormatError::new("not a universal Mach-O"));
    }
    let count = u32_be(data, 4).ok_or_else(|| FormatError::new("truncated fat header"))? as usize;
    if 8 + count.saturating_mul(20) > data.len() {
        return Err(FormatError::new(format!(
            "fat header declares {count} architectures it does not have"
        )));
    }
    for index in 0..count {
        let entry = 8 + index * 20;
        match (u32_be(data, entry), u32_be(data, entry + 4)) {
            (Some(entry_type), Some(entry_subtype))
                if entry_type == cpu_type && entry_subtype & 0x00FF_FFFF == cpu_subtype => {}
            _ => continue,
        }
        let offset = u32_be(data, entry + 8).unwrap_or(0) as usize;
        let size = u32_be(data, entry + 12).unwrap_or(0) as usize;
        let end = offset
            .checked_add(size)
            .filter(|end| *end <= data.len())
            .ok_or_else(|| FormatError::new(format!("fat slice {index} is out of bounds")))?;
        return Ok(data[offset..end].to_vec());
    }
    Err(FormatError::new(format!(
        "no slice for CPU type {cpu_type:#x} subtype {cpu_subtype}"
    )))
}

/// The arm64e slice, the default a watch binary is thinned to.
pub fn arm64e_slice(data: &[u8]) -> Result<Vec<u8>, FormatError> {
    slice(data, ARM64E.0, ARM64E.1)
}

/// The big-endian word at `offset` (fat headers are big endian).
pub(crate) fn u32_be(data: &[u8], offset: usize) -> Option<u32> {
    data.get(offset..offset.checked_add(4)?)
        .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_the_requested_slice() {
        // A fat file of two 4-byte slices: arm64_32 (subtype 1) then arm64e (subtype 2).
        let mut data = Vec::new();
        data.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        data.extend_from_slice(&2u32.to_be_bytes());
        // arch 0: arm64 type, subtype 1, at offset 48, size 4
        data.extend_from_slice(&0x0100_000Cu32.to_be_bytes());
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&48u32.to_be_bytes());
        data.extend_from_slice(&4u32.to_be_bytes());
        data.extend_from_slice(&0u32.to_be_bytes()); // align
        // arch 1: arm64e type, subtype 2 (with a capability bit set), at offset 52, size 4
        data.extend_from_slice(&0x0100_000Cu32.to_be_bytes());
        data.extend_from_slice(&0x8000_0002u32.to_be_bytes());
        data.extend_from_slice(&52u32.to_be_bytes());
        data.extend_from_slice(&4u32.to_be_bytes());
        data.extend_from_slice(&0u32.to_be_bytes()); // align
        data.extend_from_slice(b"ARM1"); // offset 48
        data.extend_from_slice(b"ARME"); // offset 52
        assert!(is_fat(&data));
        assert_eq!(arm64e_slice(&data).unwrap(), b"ARME");
        assert_eq!(slice(&data, 0x0100_000C, 1).unwrap(), b"ARM1");
        assert!(slice(&data, 0x0100_000C, 9).is_err());
        assert!(arm64e_slice(b"not fat").is_err());
    }
}
