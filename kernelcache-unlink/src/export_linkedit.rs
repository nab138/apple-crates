// Derived from vphone-cli's KDKExportLinkedit.swift (MIT, Lakr233), a port of blacktop's
// go-macho#94 (MIT): LINKEDIT reconstruction in File.Export order, with its symbol and string
// ordering and the indirect-symbol fallback for stripped collections.
use crate::bytes::{get_u32, pad_to_length, pad_to_multiple, put_u32};
use crate::error::Result;
use crate::export::ImageExport;
use crate::image::{
    INDIRECT_SYMBOL_ABS, INDIRECT_SYMBOL_LOCAL, LC_CODE_SIGNATURE, LC_DATA_IN_CODE,
    LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY,
    LC_DYLIB_CODE_SIGN_DRS, LC_FUNCTION_STARTS, LC_FUNCTION_VARIANT_FIXUPS, LC_FUNCTION_VARIANTS,
    LC_LINKER_OPTIMIZATION_HINT, LC_SEGMENT_SPLIT_INFO, LoadCommand, Symbol,
};
use macho::{LC_DYSYMTAB, LC_SYMTAB};
use std::collections::{HashMap, HashSet};

struct SymbolTable {
    entries: Vec<Symbol>,
    locals: u32,
    external: u32,
    undefined: u32,
    bytes: Vec<u8>,
    strings: Vec<u8>,
    /// For each symbol of the source table, its index in this one.
    index_map: Vec<Option<usize>>,
}

struct Entry {
    symbol: Symbol,
    original: Option<usize>,
    name_offset: u32,
    indirect_offset: u64,
}

impl ImageExport<'_> {
    fn symbol_table(&self) -> Result<SymbolTable> {
        let imports: HashSet<&str> = self
            .source
            .symbols
            .iter()
            .filter(|symbol| symbol.is_undefined())
            .map(|symbol| symbol.name.as_str())
            .collect();
        let mut groups: [Vec<Entry>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut add = |original: &Symbol, index: Option<usize>| -> Result<()> {
            let mut symbol = original.clone();
            if symbol.is_defined_in_section() && symbol.value != 0 {
                symbol.value = self.remap_address(symbol.value)?;
            }
            if index.is_none() && symbol.is_undefined() {
                symbol.value = 0;
            }
            let group = if !symbol.is_external() {
                0
            } else if symbol.is_undefined() {
                2
            } else {
                1
            };
            groups[group].push(Entry {
                symbol,
                original: index,
                name_offset: 0,
                indirect_offset: 0,
            });
            Ok(())
        };
        for symbol in &self.symbols {
            if !(symbol.is_external() && imports.contains(symbol.name.as_str())) {
                add(symbol, None)?;
            }
        }
        for (index, symbol) in self.source.symbols.iter().enumerate() {
            if symbol.name != "<redacted>" {
                add(symbol, Some(index))?;
            }
        }
        let mut strings = vec![0u8; 4];
        for group in [1, 2, 0] {
            for entry in &mut groups[group] {
                if !entry.symbol.name.is_empty() {
                    entry.name_offset = strings.len() as u32;
                    strings.extend_from_slice(entry.symbol.name.as_bytes());
                    strings.push(0);
                }
                if entry.symbol.is_indirect() && !entry.symbol.indirect_name.is_empty() {
                    entry.indirect_offset = strings.len() as u64;
                    strings.extend_from_slice(entry.symbol.indirect_name.as_bytes());
                    strings.push(0);
                }
            }
        }
        pad_to_multiple(&mut strings, 8);
        let (locals, external, undefined) = (groups[0].len(), groups[1].len(), groups[2].len());
        let mut bytes = Vec::new();
        let mut index_map = vec![None; self.source.symbols.len()];
        let entries: Vec<Entry> = groups.into_iter().flatten().collect();
        for (index, entry) in entries.iter().enumerate() {
            let symbol = &entry.symbol;
            bytes.extend_from_slice(&entry.name_offset.to_le_bytes());
            bytes.push(symbol.kind);
            bytes.push(symbol.section);
            bytes.extend_from_slice(&symbol.description.to_le_bytes());
            let value = if symbol.is_indirect() {
                entry.indirect_offset
            } else {
                symbol.value
            };
            bytes.extend_from_slice(&value.to_le_bytes());
            if let Some(original) = entry.original {
                index_map[original] = Some(index);
            }
        }
        Ok(SymbolTable {
            entries: entries.into_iter().map(|entry| entry.symbol).collect(),
            locals: locals as u32,
            external: external as u32,
            undefined: undefined as u32,
            bytes,
            strings,
            index_map,
        })
    }

    fn indirect_table(&self, table: &SymbolTable) -> Vec<u8> {
        let mut undefined: HashMap<&str, u32> = HashMap::new();
        for (index, symbol) in table.entries.iter().enumerate() {
            if symbol.is_undefined() {
                undefined.insert(&symbol.name, index as u32);
            }
        }
        let got = self.section("__DATA_CONST", "__auth_got");
        let fallback = |entry: usize| -> Option<u32> {
            for section in self.sections() {
                let start = u64::from(section.reserved1);
                let index = entry as u64;
                let slot = if section.is_symbol_pointers() {
                    if index < start || index - start >= section.size / 8 {
                        continue;
                    }
                    section.address + (index - start) * 8
                } else if section.name == "__auth_stubs"
                    && let Some(got) = got
                {
                    if index < start || index - start >= section.size / 16 {
                        continue;
                    }
                    got.address + (index - start) * 8
                } else {
                    continue;
                };
                return self
                    .binds
                    .get(&slot)
                    .and_then(|symbol| undefined.get(symbol.name.as_str()).copied());
            }
            None
        };
        let mut out = Vec::new();
        for (entry, index) in self.source.indirect_symbols.iter().enumerate() {
            let value = if index & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS) != 0 {
                *index
            } else if let Some(Some(moved)) = table.index_map.get(*index as usize) {
                *moved as u32
            } else {
                fallback(entry).unwrap_or(INDIRECT_SYMBOL_LOCAL)
            };
            out.extend_from_slice(&value.to_le_bytes());
        }
        out
    }

    fn function_starts(&self) -> Result<Option<Vec<u8>>> {
        match self.source.command(LC_FUNCTION_STARTS) {
            Some(command) => self.encode_function_starts(command).map(Some),
            None => Ok(None),
        }
    }

    fn encode_function_starts(&self, command: &LoadCommand) -> Result<Vec<u8>> {
        let bytes = self.collection.bytes.slice(
            get_u32(&command.bytes, 8) as usize,
            get_u32(&command.bytes, 12) as usize,
        )?;
        let mut starts = macho::read_function_starts(bytes, self.source.base_address())?
            .into_iter()
            .map(|address| self.remap_address(address))
            .collect::<Result<Vec<u64>>>()?;
        starts.sort_unstable();
        starts.dedup();
        let base = self
            .segments()
            .find(|segment| segment.name == "__TEXT")
            .map_or(0, |segment| segment.vm_address);
        let out = macho::write_function_starts(&starts, base, 8);
        Ok(out)
    }

    /// Rebuild LINKEDIT in File.Export order and rewrite the load commands that point into it.
    pub fn rebuild_linkedit(&mut self) -> Result<()> {
        let linkedit_index = self.commands.iter().position(|command| {
            command
                .segment
                .as_ref()
                .is_some_and(|segment| segment.name == "__LINKEDIT")
        });
        let symtab_index = self
            .commands
            .iter()
            .position(|command| command.command == LC_SYMTAB);
        let dysymtab_index = self
            .commands
            .iter()
            .position(|command| command.command == LC_DYSYMTAB);
        let (linkedit_index, symtab_index, dysymtab_index) =
            match (linkedit_index, symtab_index, dysymtab_index) {
                (Some(linkedit), Some(symtab), Some(dysymtab)) => (linkedit, symtab, dysymtab),
                _ => return Err(self.invalid("the export requires LINKEDIT, SYMTAB and DYSYMTAB")),
            };
        let linkedit_offset = self.commands[linkedit_index]
            .segment
            .as_ref()
            .map_or(0, |segment| segment.file_offset);
        // These are shared cache features, not the stripped kernelcache contract. I refuse them
        // before discarding any original LINKEDIT data.
        for command in &self.commands {
            if [
                LC_DYLD_EXPORTS_TRIE,
                LC_CODE_SIGNATURE,
                LC_DYLIB_CODE_SIGN_DRS,
                LC_LINKER_OPTIMIZATION_HINT,
            ]
            .contains(&command.command)
                && get_u32(&command.bytes, 12) != 0
            {
                return Err(self.invalid(format!(
                    "the load command {:#x} is not empty, which is unsupported",
                    command.command
                )));
            }
        }
        let mut link: Vec<u8> = Vec::new();
        let offset_of = |link: &Vec<u8>| (linkedit_offset as u32).wrapping_add(link.len() as u32);
        macro_rules! store {
            ($bytes:expr, $command:expr) => {
                if let Some(index) = self
                    .commands
                    .iter()
                    .position(|command| command.command == $command)
                {
                    let bytes: Vec<u8> = $bytes;
                    put_u32(&mut self.commands[index].bytes, 8, offset_of(&link));
                    put_u32(&mut self.commands[index].bytes, 12, bytes.len() as u32);
                    link.extend_from_slice(&bytes);
                    pad_to_multiple(&mut link, 8);
                }
            };
        }
        if self.packed() {
            let fixups = self.chained_fixups()?;
            store!(fixups, LC_DYLD_CHAINED_FIXUPS);
        }
        for command in [LC_DYLD_EXPORTS_TRIE, LC_DATA_IN_CODE] {
            if let Some(load) = self.commands.iter().find(|load| load.command == command) {
                let (offset, size) = (
                    get_u32(&load.bytes, 8) as usize,
                    get_u32(&load.bytes, 12) as usize,
                );
                self.check(offset, size)?;
                let bytes = self.data[offset..offset + size].to_vec();
                store!(bytes, command);
            }
        }
        if self.packed() {
            let split = self.split_info()?;
            store!(split, LC_SEGMENT_SPLIT_INFO);
        }
        if let Some(starts) = self.function_starts()? {
            store!(starts, LC_FUNCTION_STARTS);
        }
        for command in [LC_FUNCTION_VARIANTS, LC_FUNCTION_VARIANT_FIXUPS] {
            if let Some(load) = self.commands.iter().find(|load| load.command == command) {
                let (offset, size) = (
                    get_u32(&load.bytes, 8) as usize,
                    get_u32(&load.bytes, 12) as usize,
                );
                self.check(offset, size)?;
                let bytes = self.data[offset..offset + size].to_vec();
                store!(bytes, command);
            }
        }
        if let Some(index) = self.commands.iter().position(|command| {
            command.command == LC_DYLD_INFO || command.command == LC_DYLD_INFO_ONLY
        }) {
            let mut payload: Vec<u8> = Vec::new();
            for field in (8..=40).step_by(8) {
                let offset = get_u32(&self.commands[index].bytes, field) as usize;
                let size = get_u32(&self.commands[index].bytes, field + 4) as usize;
                if size > 0 {
                    self.check(offset, size)?;
                    let moved = offset_of(&link).wrapping_add(payload.len() as u32);
                    put_u32(&mut self.commands[index].bytes, field, moved);
                    payload.extend_from_slice(&self.data[offset..offset + size]);
                }
            }
            link.extend_from_slice(&payload);
            pad_to_multiple(&mut link, 8);
        }
        let table = self.symbol_table()?;
        let symbol_offset = offset_of(&link);
        link.extend_from_slice(&table.bytes);
        pad_to_multiple(&mut link, 8);
        let indirect_offset = offset_of(&link);
        link.extend_from_slice(&self.indirect_table(&table));
        pad_to_multiple(&mut link, 8);
        let string_offset = offset_of(&link);
        link.extend_from_slice(&table.strings);
        pad_to_multiple(&mut link, 8);
        for (offset, value) in [
            (8, symbol_offset),
            (12, table.entries.len() as u32),
            (16, string_offset),
            (20, table.strings.len() as u32),
        ] {
            put_u32(&mut self.commands[symtab_index].bytes, offset, value);
        }
        for (offset, value) in [
            (8, 0),
            (12, table.locals),
            (16, table.locals),
            (20, table.external),
            (24, table.locals + table.external),
            (28, table.undefined),
            (56, indirect_offset),
            (60, self.source.indirect_symbols.len() as u32),
            (64, 0),
            (68, 0),
            (72, 0),
            (76, 0),
        ] {
            put_u32(&mut self.commands[dysymtab_index].bytes, offset, value);
        }
        // File.Export updates the in-memory empty DATA_IN_CODE offset after writing its command;
        // the serialized value stays at the earlier blob.
        if let Some(segment) = self.commands[linkedit_index].segment.as_mut() {
            segment.file_size = link.len() as u64;
            segment.vm_size = Self::align(link.len() as u64);
        }
        let start = linkedit_offset as usize;
        pad_to_length(&mut self.data, start);
        self.data.truncate(start);
        self.data.extend_from_slice(&link);
        self.rewrite_commands()
    }
}
