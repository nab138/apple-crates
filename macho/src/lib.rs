mod builder;
mod bytes;
mod chained_fixups;
mod chained_pointer;
mod commands;
mod dyld_info;
mod error;
mod export_trie;
mod fat;
mod fileset;
mod function_starts;
mod metadata;
mod relocation;
mod segments;
mod split_info;
mod symbols;
mod thin;

pub use builder::*;
pub use bytes::{fixed_name, read_sleb128, read_uleb128, write_uleb128};
pub use chained_fixups::*;
pub use chained_pointer::*;
pub use commands::*;
pub use dyld_info::*;
pub use error::*;
pub use export_trie::*;
pub use fat::*;
pub use fileset::*;
pub use function_starts::*;
pub use metadata::*;
pub use relocation::*;
pub use segments::*;
pub use split_info::*;
pub use symbols::*;
pub use thin::*;

/// A thin Mach-O, or every architecture of a fat one, parsed once.
pub struct MachO {
    layout: Layout,
}

enum Layout {
    Thin(Slice),
    /// Each slice with the fat architecture record it came from, in the same order.
    Fat {
        fat: Fat,
        slices: Vec<Slice>,
    },
}

impl MachO {
    pub fn parse(data: &[u8]) -> Result<MachO> {
        let layout = match parse_fat(data)? {
            Some(fat) => {
                let slices: Result<Vec<Slice>> = fat
                    .arches
                    .iter()
                    .map(|arch| Slice::parse(data[arch.range()].to_vec()))
                    .collect();
                Layout::Fat {
                    fat,
                    slices: slices?,
                }
            }
            None => Layout::Thin(Slice::parse(data.to_vec())?),
        };
        Ok(MachO { layout })
    }

    pub fn slices(&self) -> &[Slice] {
        match &self.layout {
            Layout::Thin(slice) => std::slice::from_ref(slice),
            Layout::Fat { slices, .. } => slices,
        }
    }

    /// The slices can be edited, but not added or removed.
    pub fn slices_mut(&mut self) -> &mut [Slice] {
        match &mut self.layout {
            Layout::Thin(slice) => std::slice::from_mut(slice),
            Layout::Fat { slices, .. } => slices,
        }
    }

    /// Apply `edits` to every slice, as `Slice::edit_load_commands` does.
    pub fn edit_load_commands(&mut self, edits: &LoadCommandEdits) -> Result<()> {
        self.slices_mut()
            .iter_mut()
            .try_for_each(|slice| slice.edit_load_commands(edits))
    }

    /// The file again, each fat slice at its architecture's alignment.
    pub fn into_bytes(self) -> Result<Vec<u8>> {
        match self.layout {
            Layout::Thin(slice) => Ok(slice.into_data()),
            Layout::Fat { fat, slices } => {
                let slices: Vec<Vec<u8>> = slices.into_iter().map(Slice::into_data).collect();
                build_fat(&fat, &slices)
            }
        }
    }
}

fn ensure_len(data: &[u8], required: usize, what: &str) -> Result<()> {
    if data.len() < required {
        Err(Error::malformed(format!(
            "{what} requires {required} bytes, there are only {}",
            data.len()
        )))
    } else {
        Ok(())
    }
}

fn checked_add(left: usize, right: usize, what: &str) -> Result<usize> {
    left.checked_add(right)
        .ok_or_else(|| Error::malformed(format!("{what} offset overflow")))
}

pub(crate) fn align_to(value: usize, alignment: usize) -> usize {
    debug_assert!(alignment.is_power_of_two());
    (value + alignment - 1) & !(alignment - 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use byteorder::{BigEndian, ByteOrder, LittleEndian};

    /// An arm64 executable header with no load commands.
    fn thin() -> Vec<u8> {
        let mut data = vec![0; 64];
        LittleEndian::write_u32(&mut data[0..], MH_MAGIC_64);
        LittleEndian::write_u32(&mut data[4..], 0x0100_000c);
        LittleEndian::write_u32(&mut data[12..], MH_EXECUTE);
        data
    }

    /// `count` copies of `slice` in a fat file, each aligned on 2^14 as lipo does.
    fn fat(kind: FatKind, slice: &[u8], count: usize) -> Vec<u8> {
        let stride = slice.len().next_multiple_of(1 << 14);
        let mut data = vec![0; 1 << 14];
        BigEndian::write_u32(&mut data[0..], kind.magic());
        BigEndian::write_u32(&mut data[4..], count as u32);
        for index in 0..count {
            let record = 8 + index * kind.arch_len();
            let offset = (1 << 14) + index * stride;
            BigEndian::write_i32(&mut data[record..], CPU_TYPE_ARM64);
            match kind {
                FatKind::Fat32 => {
                    BigEndian::write_u32(&mut data[record + 8..], offset as u32);
                    BigEndian::write_u32(&mut data[record + 12..], slice.len() as u32);
                    BigEndian::write_u32(&mut data[record + 16..], 14);
                }
                FatKind::Fat64 => {
                    BigEndian::write_u64(&mut data[record + 8..], offset as u64);
                    BigEndian::write_u64(&mut data[record + 16..], slice.len() as u64);
                    BigEndian::write_u32(&mut data[record + 24..], 14);
                }
            }
            data.resize(offset, 0);
            data.extend_from_slice(slice);
        }
        data
    }

    #[test]
    fn thin_files_round_trip() {
        let macho = MachO::parse(&thin()).unwrap();
        assert_eq!(macho.slices().len(), 1);
        assert!(macho.slices()[0].header().is_executable());
        assert_eq!(macho.into_bytes().unwrap(), thin());
    }

    #[test]
    fn fat_files_round_trip() {
        for kind in [FatKind::Fat32, FatKind::Fat64] {
            let data = fat(kind, &thin(), 2);
            let macho = MachO::parse(&data).unwrap();
            assert_eq!(macho.slices().len(), 2);
            assert_eq!(macho.slices()[1].data(), thin());
            assert_eq!(macho.into_bytes().unwrap(), data);
        }
    }

    #[test]
    fn too_many_fat_architectures_are_refused() {
        assert!(MachO::parse(&fat(FatKind::Fat32, &thin(), MAX_FAT_ARCH_COUNT)).is_ok());
        assert!(matches!(
            MachO::parse(&fat(FatKind::Fat32, &thin(), MAX_FAT_ARCH_COUNT + 1)),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn truncated_headers_are_malformed() {
        assert!(matches!(
            MachO::parse(&thin()[..20]),
            Err(Error::Malformed(_))
        ));
    }
}
