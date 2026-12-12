use crate::bytes::bytes_at;
use crate::error::Result;
use crate::symbols::DysymtabCommand;
use crate::thin::Slice;
use byteorder::{ByteOrder, LittleEndian};

pub const RELOCATION_INFO_LEN: usize = 8;

/// A `relocation_info`: where, and what to put there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocation {
    pub address: i32,
    pub symbol_number: u32,
    pub pc_relative: bool,
    /// 0 to 3: the pointer is 1, 2, 4 or 8 bytes.
    pub length: u8,
    pub external: bool,
    pub kind: u8,
}

impl Relocation {
    pub fn parse(bytes: &[u8]) -> Relocation {
        let word = LittleEndian::read_u32(&bytes[4..]);
        Relocation {
            address: LittleEndian::read_i32(bytes),
            symbol_number: word & 0x00ff_ffff,
            pc_relative: word >> 24 & 1 != 0,
            length: (word >> 25 & 3) as u8,
            external: word >> 27 & 1 != 0,
            kind: (word >> 28) as u8,
        }
    }

    pub fn to_bytes(&self) -> [u8; RELOCATION_INFO_LEN] {
        let word = self.symbol_number & 0x00ff_ffff
            | u32::from(self.pc_relative) << 24
            | u32::from(self.length & 3) << 25
            | u32::from(self.external) << 27
            | u32::from(self.kind & 0xf) << 28;
        let mut bytes = [0; RELOCATION_INFO_LEN];
        LittleEndian::write_i32(&mut bytes, self.address);
        LittleEndian::write_u32(&mut bytes[4..], word);
        bytes
    }
}

impl Slice {
    fn relocations(&self, offset: u32, count: u32) -> Result<Vec<Relocation>> {
        bytes_at(
            &self.data,
            offset as usize,
            count as usize * RELOCATION_INFO_LEN,
            "relocations",
        )
        .map(|bytes| {
            bytes
                .chunks_exact(RELOCATION_INFO_LEN)
                .map(Relocation::parse)
                .collect()
        })
    }

    /// The external relocations of `LC_DYSYMTAB`.
    pub fn external_relocations(&self, dysymtab: &DysymtabCommand) -> Result<Vec<Relocation>> {
        self.relocations(
            dysymtab.external_relocation_offset,
            dysymtab.external_relocation_count,
        )
    }

    /// The local relocations of `LC_DYSYMTAB`, which are the classic rebases of a kernel.
    pub fn local_relocations(&self, dysymtab: &DysymtabCommand) -> Result<Vec<Relocation>> {
        self.relocations(
            dysymtab.local_relocation_offset,
            dysymtab.local_relocation_count,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relocations_round_trip() {
        let relocation = Relocation {
            address: 0x1234,
            symbol_number: 0x00ab_cdef,
            pc_relative: true,
            length: 3,
            external: true,
            kind: 5,
        };
        assert_eq!(Relocation::parse(&relocation.to_bytes()), relocation);
    }
}
