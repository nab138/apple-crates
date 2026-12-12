use crate::bytes::{bytes_at, string_at, u16_at, u32_at, u64_at};
use crate::error::{Error, Result};
use crate::thin::Slice;
use byteorder::{ByteOrder, LittleEndian};
use std::collections::HashMap;

pub const LC_SYMTAB: u32 = 0x2;
pub const LC_DYSYMTAB: u32 = 0xb;

/// Special values of the indirect symbol table.
pub const INDIRECT_SYMBOL_LOCAL: u32 = 0x8000_0000;
pub const INDIRECT_SYMBOL_ABS: u32 = 0x4000_0000;

// nlist.h
pub const N_STAB: u8 = 0xe0;
pub const N_TYPE: u8 = 0x0e;
pub const N_EXT: u8 = 0x01;
pub const N_UNDF: u8 = 0x0;
pub const N_ABS: u8 = 0x2;
pub const N_SECT: u8 = 0xe;
pub const NO_SECT: u8 = 0;

const SYMTAB_COMMAND_LEN: usize = 24;
const DYSYMTAB_COMMAND_LEN: usize = 80;
const NLIST_64_LEN: usize = 16;

/// An `nlist_64` with its name looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    /// `n_type`: `N_EXT`, `N_TYPE` and `N_STAB` bits.
    pub kind: u8,
    /// `n_sect`: 1-based section ordinal, or `NO_SECT`.
    pub section: u8,
    pub description: u16,
    pub value: u64,
}

impl Symbol {
    pub fn is_external(&self) -> bool {
        self.kind & N_EXT != 0
    }

    pub fn is_debug(&self) -> bool {
        self.kind & N_STAB != 0
    }

    /// Declared elsewhere: `N_UNDF` without a stab bit.
    pub fn is_undefined(&self) -> bool {
        !self.is_debug() && self.kind & N_TYPE == N_UNDF
    }
}

/// An `LC_SYMTAB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymtabCommand {
    pub symbol_offset: u32,
    pub symbol_count: u32,
    pub string_offset: u32,
    pub string_size: u32,
}

impl SymtabCommand {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut command = Vec::with_capacity(SYMTAB_COMMAND_LEN);
        command.extend_from_slice(&LC_SYMTAB.to_le_bytes());
        command.extend_from_slice(&(SYMTAB_COMMAND_LEN as u32).to_le_bytes());
        command.extend_from_slice(&self.symbol_offset.to_le_bytes());
        command.extend_from_slice(&self.symbol_count.to_le_bytes());
        command.extend_from_slice(&self.string_offset.to_le_bytes());
        command.extend_from_slice(&self.string_size.to_le_bytes());
        command
    }
}

/// An `LC_DYSYMTAB`: which symbols are local, exported and imported, and the indirect symbol table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DysymtabCommand {
    pub local_index: u32,
    pub local_count: u32,
    pub external_index: u32,
    pub external_count: u32,
    pub undefined_index: u32,
    pub undefined_count: u32,
    pub toc_offset: u32,
    pub toc_count: u32,
    pub module_table_offset: u32,
    pub module_table_count: u32,
    pub external_reference_offset: u32,
    pub external_reference_count: u32,
    pub indirect_symbol_offset: u32,
    pub indirect_symbol_count: u32,
    pub external_relocation_offset: u32,
    pub external_relocation_count: u32,
    pub local_relocation_offset: u32,
    pub local_relocation_count: u32,
}

impl DysymtabCommand {
    fn fields(&self) -> [u32; 18] {
        [
            self.local_index,
            self.local_count,
            self.external_index,
            self.external_count,
            self.undefined_index,
            self.undefined_count,
            self.toc_offset,
            self.toc_count,
            self.module_table_offset,
            self.module_table_count,
            self.external_reference_offset,
            self.external_reference_count,
            self.indirect_symbol_offset,
            self.indirect_symbol_count,
            self.external_relocation_offset,
            self.external_relocation_count,
            self.local_relocation_offset,
            self.local_relocation_count,
        ]
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut command = Vec::with_capacity(DYSYMTAB_COMMAND_LEN);
        command.extend_from_slice(&LC_DYSYMTAB.to_le_bytes());
        command.extend_from_slice(&(DYSYMTAB_COMMAND_LEN as u32).to_le_bytes());
        self.fields()
            .iter()
            .for_each(|field| command.extend_from_slice(&field.to_le_bytes()));
        command
    }

    fn parse(command: &[u8]) -> Result<DysymtabCommand> {
        let field = |index: usize| u32_at(command, 8 + index * 4, "LC_DYSYMTAB");
        if command.len() < DYSYMTAB_COMMAND_LEN {
            Err(Error::malformed("LC_DYSYMTAB is too small"))
        } else {
            Ok(DysymtabCommand {
                local_index: field(0)?,
                local_count: field(1)?,
                external_index: field(2)?,
                external_count: field(3)?,
                undefined_index: field(4)?,
                undefined_count: field(5)?,
                toc_offset: field(6)?,
                toc_count: field(7)?,
                module_table_offset: field(8)?,
                module_table_count: field(9)?,
                external_reference_offset: field(10)?,
                external_reference_count: field(11)?,
                indirect_symbol_offset: field(12)?,
                indirect_symbol_count: field(13)?,
                external_relocation_offset: field(14)?,
                external_relocation_count: field(15)?,
                local_relocation_offset: field(16)?,
                local_relocation_count: field(17)?,
            })
        }
    }
}

/// `nlist_64` entries and the string table they name, ready to go in __LINKEDIT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedSymbols {
    pub nlist: Vec<u8>,
    pub strings: Vec<u8>,
}

/// The symbols in the order given, which `LC_DYSYMTAB` expects as locals, then
/// exports, then imports. The string table starts with an empty string and shares
/// repeated names.
pub fn encode_symbols(symbols: &[Symbol]) -> Result<EncodedSymbols> {
    let mut nlist = Vec::with_capacity(symbols.len() * NLIST_64_LEN);
    let mut strings = vec![0];
    let mut offsets: HashMap<&str, u32> = HashMap::new();
    for symbol in symbols {
        let name_offset = if symbol.name.is_empty() {
            Ok(0)
        } else if let Some(offset) = offsets.get(symbol.name.as_str()) {
            Ok(*offset)
        } else {
            u32::try_from(strings.len())
                .map_err(|_| Error::unencodable("the string table outgrew 4 GiB"))
                .inspect(|offset| {
                    offsets.insert(&symbol.name, *offset);
                    strings.extend_from_slice(symbol.name.as_bytes());
                    strings.push(0);
                })
        }?;
        nlist.extend_from_slice(&name_offset.to_le_bytes());
        nlist.push(symbol.kind);
        nlist.push(symbol.section);
        nlist.extend_from_slice(&symbol.description.to_le_bytes());
        nlist.extend_from_slice(&symbol.value.to_le_bytes());
    }
    Ok(EncodedSymbols { nlist, strings })
}

/// Read `symtab`'s symbols out of `file`, which both of its offsets index.
pub fn read_symbols(file: &[u8], symtab: &SymtabCommand) -> Result<Vec<Symbol>> {
    let nlists = (symtab.symbol_count as usize)
        .checked_mul(NLIST_64_LEN)
        .ok_or_else(|| Error::malformed("the symbol table overflows"))
        .and_then(|len| bytes_at(file, symtab.symbol_offset as usize, len, "the symbol table"))?;
    let strings = bytes_at(
        file,
        symtab.string_offset as usize,
        symtab.string_size as usize,
        "the string table",
    )?;
    nlists
        .chunks_exact(NLIST_64_LEN)
        .map(|nlist| {
            Ok(Symbol {
                name: string_at(
                    strings,
                    u32_at(nlist, 0, "a symbol")? as usize,
                    "a symbol name",
                )?
                .to_string(),
                kind: nlist[4],
                section: nlist[5],
                description: u16_at(nlist, 6, "a symbol")?,
                value: u64_at(nlist, 8, "a symbol")?,
            })
        })
        .collect()
}

impl Slice {
    pub fn symtab(&self) -> Result<Option<SymtabCommand>> {
        self.load_commands()
            .into_iter()
            .find(|command| command.command == LC_SYMTAB)
            .map(|command| {
                if command.data.len() < SYMTAB_COMMAND_LEN {
                    Err(Error::malformed("LC_SYMTAB is too small"))
                } else {
                    Ok(SymtabCommand {
                        symbol_offset: u32_at(command.data, 8, "LC_SYMTAB")?,
                        symbol_count: u32_at(command.data, 12, "LC_SYMTAB")?,
                        string_offset: u32_at(command.data, 16, "LC_SYMTAB")?,
                        string_size: u32_at(command.data, 20, "LC_SYMTAB")?,
                    })
                }
            })
            .transpose()
    }

    pub fn dysymtab(&self) -> Result<Option<DysymtabCommand>> {
        self.load_commands()
            .into_iter()
            .find(|command| command.command == LC_DYSYMTAB)
            .map(|command| DysymtabCommand::parse(command.data))
            .transpose()
    }

    pub fn symbols(&self) -> Result<Vec<Symbol>> {
        self.symtab()?
            .map_or(Ok(Vec::new()), |symtab| read_symbols(&self.data, &symtab))
    }

    /// The indirect symbol table: symbol indexes, with `INDIRECT_SYMBOL_LOCAL` (0x80000000)
    /// and `INDIRECT_SYMBOL_ABS` (0x40000000) as special values.
    pub fn indirect_symbols(&self) -> Result<Vec<u32>> {
        self.dysymtab()?.map_or(Ok(Vec::new()), |dysymtab| {
            let table = (dysymtab.indirect_symbol_count as usize)
                .checked_mul(4)
                .ok_or_else(|| Error::malformed("the indirect symbol table overflows"))
                .and_then(|len| {
                    bytes_at(
                        &self.data,
                        dysymtab.indirect_symbol_offset as usize,
                        len,
                        "the indirect symbol table",
                    )
                })?;
            Ok(table.chunks_exact(4).map(LittleEndian::read_u32).collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HeaderBuilder;

    fn symbols() -> Vec<Symbol> {
        vec![
            Symbol {
                name: "_local".to_string(),
                kind: N_SECT,
                section: 1,
                description: 0,
                value: 0x4100,
            },
            Symbol {
                name: "_exported".to_string(),
                kind: N_SECT | N_EXT,
                section: 1,
                description: 0x10,
                value: 0x4108,
            },
            Symbol {
                name: "_imported".to_string(),
                kind: N_UNDF | N_EXT,
                section: NO_SECT,
                description: 0x200,
                value: 0,
            },
            Symbol {
                name: "_exported".to_string(),
                kind: N_ABS,
                section: NO_SECT,
                description: 0,
                value: 5,
            },
        ]
    }

    #[test]
    fn symbols_round_trip_through_a_file() {
        let symbols = symbols();
        let encoded = encode_symbols(&symbols).unwrap();
        // The repeated name shares its string: 1 + "_local" + "_exported" + "_imported".
        assert_eq!(encoded.strings.len(), 1 + 7 + 10 + 10);

        let symtab = SymtabCommand {
            symbol_offset: 0x100,
            symbol_count: symbols.len() as u32,
            string_offset: 0x100 + encoded.nlist.len() as u32,
            string_size: encoded.strings.len() as u32,
        };
        let dysymtab = DysymtabCommand {
            local_count: 1,
            external_index: 1,
            external_count: 1,
            undefined_index: 2,
            undefined_count: 1,
            indirect_symbol_offset: 0x200,
            indirect_symbol_count: 2,
            ..DysymtabCommand::default()
        };
        let mut builder = HeaderBuilder::new(0x0100_000c, 2, crate::MH_FILESET);
        builder.add_command(symtab.to_bytes());
        builder.add_command(dysymtab.to_bytes());
        let mut data = builder.build().unwrap();
        data.resize(0x300, 0);
        data[0x100..0x100 + encoded.nlist.len()].copy_from_slice(&encoded.nlist);
        let strings_at = symtab.string_offset as usize;
        data[strings_at..strings_at + encoded.strings.len()].copy_from_slice(&encoded.strings);
        data[0x200..0x208].copy_from_slice(&[2, 0, 0, 0, 0, 0, 0, 0x80]);

        let slice = Slice::parse(data).unwrap();
        assert_eq!(slice.symtab().unwrap(), Some(symtab));
        assert_eq!(slice.dysymtab().unwrap(), Some(dysymtab));
        assert_eq!(slice.symbols().unwrap(), symbols);
        assert_eq!(slice.indirect_symbols().unwrap(), vec![2, 0x8000_0000]);
        assert!(symbols[2].is_undefined() && symbols[2].is_external());
        assert!(!symbols[0].is_undefined());
    }

    #[test]
    fn symbol_tables_out_of_bounds_are_malformed() {
        let symtab = SymtabCommand {
            symbol_offset: 0,
            symbol_count: u32::MAX,
            string_offset: 0,
            string_size: 0,
        };
        assert!(matches!(
            read_symbols(&[0; 64], &symtab),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn names_that_leave_the_string_table_are_malformed() {
        let mut nlist = vec![0; 16];
        nlist[0] = 9;
        let mut file = nlist;
        file.extend_from_slice(b"\0ab");
        let symtab = SymtabCommand {
            symbol_offset: 0,
            symbol_count: 1,
            string_offset: 16,
            string_size: 3,
        };
        assert!(matches!(
            read_symbols(&file, &symtab),
            Err(Error::Malformed(_))
        ));
    }
}
