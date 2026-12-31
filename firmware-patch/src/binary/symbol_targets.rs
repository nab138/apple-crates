// Ports FirmwarePatcher/Binary/MachOSymbolTargets.swift: resolve a Mach-O symbol to a file offset.
//
// The kernel base patchers anchor on named functions (`_bsd_init`, `_apfs_...`), so they need a
// symbol's file offset. This reads the symbol table and fileset entries through the `macho` crate
// rather than hand-rolling load-command parsing.
//
// Scope note (memory): a kernelcache is a MH_FILESET of gigabytes. This resolves names against the
// image's own symbol table and translates addresses through its segments, which covers every thin,
// statically-linked image in this crate's component list (iBoot, SEP, SPTM, TXM and a standalone
// kernelcache). Resolving a symbol that lives only in a fileset *member*'s local symbol table is a
// NotPorted gap: `member` exposes each member's id, address and header offset so a later porter can
// open one member deliberately, without this type copying every member's body into memory.

use macho::{MachO, Symbol};

#[derive(Debug, thiserror::Error)]
pub enum SymbolTargetsError {
    #[error("the image is not a Mach-O: {0}")]
    NotMachO(String),
    #[error("resolving the symbol {name} needs its fileset member {member}, which is not ported")]
    MemberLocal { name: String, member: String },
}

/// One fileset member: its bundle id, virtual address and the offset of its own Mach-O header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub entry_id: String,
    pub vm_address: u64,
    pub file_offset: u64,
}

/// A segment's virtual range and where it begins in the file, for address translation.
#[derive(Debug, Clone, Copy)]
struct Segment {
    vm_address: u64,
    vm_size: u64,
    file_offset: u64,
    file_size: u64,
}

/// Named symbols and the segment map of one Mach-O image (its first slice).
pub struct SymbolTargets {
    symbols: Vec<Symbol>,
    segments: Vec<Segment>,
    members: Vec<Member>,
}

impl SymbolTargets {
    pub fn parse(data: &[u8]) -> Result<SymbolTargets, SymbolTargetsError> {
        let macho =
            MachO::parse(data).map_err(|error| SymbolTargetsError::NotMachO(error.to_string()))?;
        let slice = macho
            .slices()
            .first()
            .ok_or_else(|| SymbolTargetsError::NotMachO("no slices".to_string()))?;
        let symbols = slice
            .symbols()
            .map_err(|error| SymbolTargetsError::NotMachO(error.to_string()))?;
        let segments = slice
            .segments()
            .map_err(|error| SymbolTargetsError::NotMachO(error.to_string()))?
            .into_iter()
            .map(|segment| Segment {
                vm_address: segment.vm_address,
                vm_size: segment.vm_size,
                file_offset: segment.file_offset,
                file_size: segment.file_size,
            })
            .collect();
        let members = slice
            .fileset_entries()
            .map_err(|error| SymbolTargetsError::NotMachO(error.to_string()))?
            .into_iter()
            .map(|entry| Member {
                entry_id: entry.entry_id,
                vm_address: entry.vm_address,
                file_offset: entry.file_offset,
            })
            .collect();
        Ok(SymbolTargets {
            symbols,
            segments,
            members,
        })
    }

    /// The fileset members of the image, in file order; empty for a thin executable.
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// The virtual address of a defined symbol named exactly `name`, from the image's own symbol
    /// table. `None` when no such symbol is defined here (it may live in a fileset member).
    pub fn address_of(&self, name: &str) -> Option<u64> {
        self.symbols
            .iter()
            .find(|symbol| {
                symbol.name == name
                    && !symbol.is_undefined()
                    && !symbol.is_debug()
                    && symbol.value != 0
            })
            .map(|symbol| symbol.value)
    }

    /// The file offset of a defined symbol named `name`: its address, translated through the
    /// image's segments. `None` when it is undefined or lands in no mapped segment.
    pub fn file_offset_of(&self, name: &str) -> Option<u64> {
        self.file_offset_for_address(self.address_of(name)?)
    }

    /// The file offset a virtual address maps to, through the segment that contains it.
    pub fn file_offset_for_address(&self, address: u64) -> Option<u64> {
        self.segments
            .iter()
            .find(|segment| {
                address >= segment.vm_address
                    && address < segment.vm_address + segment.vm_size
                    && address - segment.vm_address < segment.file_size
            })
            .map(|segment| segment.file_offset + (address - segment.vm_address))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_non_macho() {
        assert!(matches!(
            SymbolTargets::parse(b"not a mach-o at all"),
            Err(SymbolTargetsError::NotMachO(_))
        ));
    }
}
