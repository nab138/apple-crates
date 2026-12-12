use crate::error::{Error, Result};
use crate::{align_to, checked_add, ensure_len};
use byteorder::{BigEndian, ByteOrder};
use std::ops::Range;

pub const FAT_MAGIC: u32 = 0xcafe_babe;
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
const FAT_HEADER_LEN: usize = 8;

pub const CPU_TYPE_ARM64: i32 = 0x0100_000c;

// lipo's MAXSECTALIGN; real slices are aligned on 2^14.
const MAX_ARCH_ALIGN: u32 = 15;
// Real fat binaries have a handful of slices. A hostile one could point thousands of
// architectures at one big slice, and parsing copies each of them.
pub const MAX_FAT_ARCH_COUNT: usize = 16;

/// The two fat header layouts, which differ in the width of slice offsets and sizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatKind {
    /// `fat_arch`, with 32-bit offsets and sizes.
    Fat32,
    /// `fat_arch_64`, with 64-bit offsets and sizes.
    Fat64,
}

impl FatKind {
    pub(crate) fn magic(self) -> u32 {
        match self {
            FatKind::Fat32 => FAT_MAGIC,
            FatKind::Fat64 => FAT_MAGIC_64,
        }
    }

    pub(crate) fn arch_len(self) -> usize {
        match self {
            FatKind::Fat32 => 20,
            // fat_arch_64 ends with a reserved word.
            FatKind::Fat64 => 32,
        }
    }
}

/// The architecture table of a fat Mach-O.
#[derive(Clone, Debug)]
pub struct Fat {
    pub kind: FatKind,
    pub arches: Vec<FatArch>,
}

#[derive(Clone, Copy, Debug)]
pub struct FatArch {
    pub cpu_type: i32,
    cpu_subtype: i32,
    offset: usize,
    size: usize,
    align: u32,
}

impl FatArch {
    /// Where the slice starts in the fat file.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Where the slice is in the fat file. `parse_fat` checked that it is in bounds.
    pub fn range(&self) -> Range<usize> {
        self.offset..self.offset + self.size
    }

    pub fn is_arm64(&self) -> bool {
        self.cpu_type == CPU_TYPE_ARM64
    }

    /// The CPU subtype without its capability bits.
    pub fn cpu_subtype(&self) -> i32 {
        self.cpu_subtype & 0x00ff_ffff
    }
}

/// The architectures of a fat Mach-O, or None if it is a thin one.
pub fn parse_fat(data: &[u8]) -> Result<Option<Fat>> {
    match data.get(..4).map(BigEndian::read_u32) {
        Some(FAT_MAGIC) => parse_fat_table(data, FatKind::Fat32, true).map(Some),
        Some(FAT_MAGIC_64) => parse_fat_table(data, FatKind::Fat64, true).map(Some),
        Some(_) => Ok(None),
        None => Err(Error::malformed("the file is too small")),
    }
}

/// Like `parse_fat`, for the start of a file: the slices may lie past the end of `data`.
pub fn parse_fat_header(data: &[u8]) -> Result<Option<Fat>> {
    match data.get(..4).map(BigEndian::read_u32) {
        Some(FAT_MAGIC) => parse_fat_table(data, FatKind::Fat32, false).map(Some),
        Some(FAT_MAGIC_64) => parse_fat_table(data, FatKind::Fat64, false).map(Some),
        Some(_) => Ok(None),
        None => Err(Error::malformed("the file is too small")),
    }
}

fn parse_fat_table(data: &[u8], kind: FatKind, check_slices: bool) -> Result<Fat> {
    ensure_len(data, FAT_HEADER_LEN, "fat header")?;
    let arch_count = BigEndian::read_u32(&data[4..]) as usize;
    match arch_count {
        0 => return Err(Error::malformed("the fat Mach-O has no architecture")),
        count if count > MAX_FAT_ARCH_COUNT => {
            return Err(Error::malformed(format!(
                "the fat Mach-O has {count} architectures, more than {MAX_FAT_ARCH_COUNT}"
            )));
        }
        _ => {}
    }
    let table_end = FAT_HEADER_LEN + arch_count * kind.arch_len();
    ensure_len(data, table_end, "fat architecture table")?;

    let arches: Result<Vec<FatArch>> = data[FAT_HEADER_LEN..table_end]
        .chunks(kind.arch_len())
        .map(|record| {
            let (offset, size, align) = match kind {
                FatKind::Fat32 => (
                    BigEndian::read_u32(&record[8..]).into(),
                    BigEndian::read_u32(&record[12..]).into(),
                    BigEndian::read_u32(&record[16..]),
                ),
                FatKind::Fat64 => (
                    BigEndian::read_u64(&record[8..]),
                    BigEndian::read_u64(&record[16..]),
                    BigEndian::read_u32(&record[24..]),
                ),
            };
            let too_far = || Error::malformed("a fat architecture slice is out of bounds");
            let arch = FatArch {
                cpu_type: BigEndian::read_i32(record),
                cpu_subtype: BigEndian::read_i32(&record[4..]),
                offset: usize::try_from(offset).map_err(|_| too_far())?,
                size: usize::try_from(size).map_err(|_| too_far())?,
                align,
            };
            let end = checked_add(arch.offset, arch.size, "fat architecture slice")?;
            if check_slices {
                ensure_len(data, end, "fat architecture slice")?;
            }

            if arch.align <= MAX_ARCH_ALIGN {
                Ok(arch)
            } else {
                Err(Error::malformed(format!(
                    "invalid fat architecture alignment 2^{}",
                    arch.align
                )))
            }
        })
        .collect();
    Ok(Fat {
        kind,
        arches: arches?,
    })
}

/// Lay the slices out again in `fat`'s layout, each one at its architecture's alignment.
pub(crate) fn build_fat(fat: &Fat, slices: &[Vec<u8>]) -> Result<Vec<u8>> {
    let table_end = FAT_HEADER_LEN + fat.arches.len() * fat.kind.arch_len();
    let mut table = Vec::with_capacity(table_end);
    table.extend_from_slice(&fat.kind.magic().to_be_bytes());
    table.extend_from_slice(&(fat.arches.len() as u32).to_be_bytes());

    let mut offsets = Vec::with_capacity(fat.arches.len());
    let mut end = table_end;
    for (arch, slice) in fat.arches.iter().zip(slices) {
        let offset = align_to(end, 1 << arch.align);
        end = offset + slice.len();
        table.extend_from_slice(&(arch.cpu_type as u32).to_be_bytes());
        table.extend_from_slice(&(arch.cpu_subtype as u32).to_be_bytes());
        match fat.kind {
            FatKind::Fat32 => {
                let too_big = || Error::malformed("the fat Mach-O outgrew 32-bit offsets");
                u32::try_from(end).map_err(|_| too_big())?;
                table.extend_from_slice(&(offset as u32).to_be_bytes());
                table.extend_from_slice(&(slice.len() as u32).to_be_bytes());
                table.extend_from_slice(&arch.align.to_be_bytes());
            }
            FatKind::Fat64 => {
                table.extend_from_slice(&(offset as u64).to_be_bytes());
                table.extend_from_slice(&(slice.len() as u64).to_be_bytes());
                table.extend_from_slice(&arch.align.to_be_bytes());
                table.extend_from_slice(&0u32.to_be_bytes());
            }
        }
        offsets.push(offset);
    }

    let mut out = Vec::with_capacity(end);
    out.extend_from_slice(&table);
    for (offset, slice) in offsets.into_iter().zip(slices) {
        out.resize(offset, 0);
        out.extend_from_slice(slice);
    }
    Ok(out)
}
