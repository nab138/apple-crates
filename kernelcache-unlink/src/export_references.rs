// Derived from vphone-cli's KDKExportReferences.swift (MIT, Lakr233), a port of blacktop's
// go-macho#94 (MIT): reference relocation for the export. Kinds are dyld split-seg v2's.
use crate::bytes::pad_to_multiple;
use crate::bytes::{get_u32, get_u64, put_u32, put_u64};
use crate::error::Result;
use crate::export::ImageExport;
use crate::image::{INDIRECT_SYMBOL_LOCAL, Symbol};
use crate::instruction;
use crate::recovery::Reference;
use macho::{PointerAuth, write_uleb128};
use std::collections::{BTreeMap, HashMap, HashSet};

impl ImageExport<'_> {
    /// The symbol an indirect symbol pointer slot at `address` binds.
    fn indirect_symbol(&self, address: u64) -> Option<Symbol> {
        let section = self.sections().find(|section| section.contains(address))?;
        if section.is_symbol_pointers() {
            let entry = u64::from(section.reserved1) + (address - section.address) / 8;
            let index = *self
                .source
                .indirect_symbols
                .get(usize::try_from(entry).ok()?)?;
            if index & INDIRECT_SYMBOL_LOCAL == 0 {
                self.source.symbols.get(index as usize).cloned()
            } else {
                None
            }
        } else {
            None
        }
    }

    pub fn adjust_references(&mut self) -> Result<()> {
        let mut exact_adrp: HashMap<u64, Reference> = HashMap::new();
        let mut pointer_symbols: HashMap<u64, Symbol> = HashMap::new();
        let mut ambiguous: HashSet<u64> = HashSet::new();
        let mut by_address: HashMap<u64, Symbol> = HashMap::new();
        let mut branches: BTreeMap<u64, Symbol> = BTreeMap::new();
        for symbol in &self.symbols {
            by_address
                .entry(symbol.value)
                .or_insert_with(|| symbol.clone());
        }
        let references = self.references;
        for reference in references {
            if reference.kind == 6
                && reference.extra != 0
                && exact_adrp
                    .get(&reference.extra)
                    .is_none_or(|chosen| reference.source < chosen.source)
            {
                exact_adrp.insert(reference.extra, *reference);
            }
            if reference.kind == 2
                && !ambiguous.contains(&reference.target)
                && let Ok(address) = self.remap_address(reference.source)
                && let Some(symbol) = self.indirect_symbol(address)
            {
                if pointer_symbols
                    .get(&reference.target)
                    .is_some_and(|old| old.name != symbol.name)
                {
                    pointer_symbols.remove(&reference.target);
                    ambiguous.insert(reference.target);
                } else {
                    pointer_symbols.insert(reference.target, symbol);
                }
            }
        }
        let text_address = self
            .segments()
            .find(|segment| segment.name == "__TEXT")
            .map(|segment| segment.vm_address);
        for reference in references {
            let address = self.remap_address(reference.source)?;
            let off = self.offset(address)?;
            self.check(
                off,
                if reference.kind == 2 || reference.kind == 4 {
                    8
                } else {
                    4
                },
            )?;
            if reference.kind == 2 {
                let raw = get_u64(&self.data, off);
                if raw >> 63 != 0 {
                    self.auths
                        .insert(address, PointerAuth::from_pointer_bits(raw));
                }
            }
            let target = if reference.kind == 5 {
                exact_adrp
                    .get(&reference.source)
                    .map_or(reference.target, |chosen| chosen.target)
            } else {
                reference.target
            };
            let mut mapped = self.remap_address(target).ok();
            if mapped.is_none() && reference.kind == 5 {
                let page = target & !0xfff;
                mapped = self
                    .mappings
                    .iter()
                    .find(|mapping| {
                        page <= mapping.original.vm_address + mapping.original.vm_size
                            && page + 0xfff >= mapping.original.vm_address
                    })
                    .map(|mapping| mapping.start & !0xfff);
            }
            match mapped {
                Some(mapped) => {
                    if reference.kind == 7
                        && let Some(symbol) = pointer_symbols.get(&target)
                        && symbol.is_weak_definition()
                    {
                        branches.insert(address, symbol.clone());
                        continue;
                    }
                    // The reference asks its VM reader for both offsets, pointer targets
                    // included. I keep that validation and the BR26 behavior.
                    let target_off = self.offset(mapped)?;
                    let adjustment = mapped
                        .wrapping_sub(target)
                        .wrapping_sub(address.wrapping_sub(reference.source));
                    match reference.kind {
                        2 => match self.indirect_symbol(address) {
                            Some(symbol) if symbol.is_weak_definition() => {
                                self.binds.insert(address, symbol);
                            }
                            _ => {
                                self.rebases.insert(address, mapped);
                            }
                        },
                        3 => {
                            self.others.insert(address, mapped);
                            let word = get_u32(&self.data, off).wrapping_add(adjustment as u32);
                            put_u32(&mut self.data, off, word);
                        }
                        4 => {
                            self.others.insert(address, mapped);
                            let word = get_u64(&self.data, off).wrapping_add(adjustment);
                            put_u64(&mut self.data, off, word);
                        }
                        12 => {
                            self.others.insert(address, mapped);
                            let base = text_address
                                .ok_or_else(|| self.invalid("the image has no __TEXT"))?;
                            put_u32(&mut self.data, off, mapped.wrapping_sub(base) as u32);
                        }
                        7 => {
                            self.others.insert(address, mapped);
                            self.write_branch(off, target_off as i64 - off as i64)?;
                        }
                        5 => {
                            self.others.insert(address, mapped);
                            let word = self.word_at(off);
                            if word & 0x9f00_0000 != 0x9000_0000 {
                                return Err(
                                    self.invalid("an ADRP reference does not address an ADRP")
                                );
                            }
                            self.write_word(
                                instruction::encode_adrp(word & 31, address, mapped),
                                off,
                            )?;
                        }
                        6 => {
                            self.others.insert(address, mapped);
                            if reference.extra != 0
                                && let Some(chosen) = exact_adrp.get(&reference.extra)
                                && let Ok(page) = self.remap_address(chosen.target)
                                && page & !0xfff != mapped & !0xfff
                            {
                                continue;
                            }
                            let word = self.word_at(off);
                            // Unknown OFF12 instruction forms stay intact, as the reference
                            // writer leaves them, but are still recorded in the split info.
                            if let Some(encoded) =
                                instruction::retarget_page_offset(word, (mapped & 0xfff) as u32)
                            {
                                self.write_word(Some(encoded), off)?;
                            }
                        }
                        kind => {
                            return Err(
                                self.invalid(format!("the reference kind {kind} is unsupported"))
                            );
                        }
                    }
                }
                None => {
                    let mut symbol = self
                        .indirect_symbol(address)
                        .or_else(|| by_address.get(&target).cloned())
                        .or_else(|| pointer_symbols.get(&target).cloned());
                    if symbol.is_none() && !self.auths.contains_key(&address) && reference.kind == 2
                    {
                        let mut best: u64 = 256;
                        for candidate in &self.symbols {
                            if candidate.value != 0 && candidate.value <= target {
                                let delta = target - candidate.value;
                                if delta < best {
                                    let mut closest = candidate.clone();
                                    closest.bind_addend = delta as i64;
                                    symbol = Some(closest);
                                    best = delta;
                                }
                            }
                        }
                    }
                    match symbol {
                        None => {
                            self.others.insert(address, target);
                        }
                        Some(symbol) => match reference.kind {
                            2 => {
                                self.binds.insert(address, symbol);
                            }
                            7 => {
                                branches.insert(address, symbol);
                            }
                            _ => {
                                self.others.insert(address, target);
                            }
                        },
                    }
                }
            }
        }
        let got = self.section("__DATA_CONST", "__auth_got").cloned();
        let stubs = self.section("__TEXT_EXEC", "__auth_stubs").cloned();
        if let (Some(got), Some(stubs)) = (got, stubs) {
            let mut slots: HashMap<&str, u64> = HashMap::new();
            for (address, symbol) in &self.binds {
                if got.contains(*address) {
                    let slot = slots.entry(&symbol.name).or_insert(*address);
                    *slot = (*slot).min(*address);
                }
            }
            let rewired: Vec<(u64, u64)> = branches
                .iter()
                .filter_map(|(address, symbol)| {
                    slots
                        .get(symbol.name.as_str())
                        .map(|slot| (*address, stubs.address + (slot - got.address) / 8 * 16))
                })
                .collect();
            for (address, target) in rewired {
                let off = self.offset(address)?;
                self.write_branch(off, target.wrapping_sub(address) as i64)?;
                self.others.insert(address, target);
            }
        }
        Ok(())
    }

    fn write_branch(&mut self, off: usize, delta: i64) -> Result<()> {
        self.check(off, 4)?;
        let word = self.word_at(off);
        if word & 0x7c00_0000 != 0x1400_0000 {
            Err(self.invalid("a BR26 reference does not address a B or BL"))
        } else {
            let encoded = if word & 0x8000_0000 == 0 {
                instruction::encode_b(delta)
            } else {
                instruction::encode_bl(delta)
            };
            self.write_word(encoded, off)
        }
    }

    /// The references the standalone image still holds: pointers and instructions whose targets
    /// are inside it.
    fn final_references(&self) -> Result<Vec<Reference>> {
        let in_image = |address: u64| {
            self.segments().any(|segment| {
                segment.name != "__LINKEDIT"
                    && address >= segment.vm_address
                    && address - segment.vm_address <= segment.vm_size
            })
        };
        let mut seen: HashSet<(u64, u8)> = HashSet::new();
        let mut result = Vec::new();
        let mut add = |kind: u8, source: u64, target: u64| {
            if seen.insert((source, kind)) {
                result.push(Reference::new(kind, source, target));
            }
        };
        for reference in self.references {
            let address = self.remap_address(reference.source)?;
            match reference.kind {
                2 | 13 => {
                    if !self.binds.contains_key(&address)
                        && let Some(target) = self.rebases.get(&address)
                        && in_image(*target)
                    {
                        add(
                            if self.auths.contains_key(&address) {
                                13
                            } else {
                                2
                            },
                            address,
                            *target,
                        );
                    }
                }
                6 => {
                    if let Some(mut target) = self.others.get(&address).copied()
                        && in_image(target)
                    {
                        let off = self.offset(address)?;
                        self.check(off, 4)?;
                        let mut keep = true;
                        if let Some(encoded) = instruction::decode_page_offset(self.word_at(off)) {
                            let mut page = target & !0xfff;
                            if reference.extra != 0
                                && let Ok(adrp) = self.remap_address(reference.extra)
                                && let Some(moved) = self.others.get(&adrp)
                                && in_image(*moved)
                            {
                                page = moved & !0xfff;
                            }
                            target = page | u64::from(encoded);
                            keep = in_image(target);
                        }
                        if keep {
                            add(reference.kind, address, target);
                        }
                    }
                }
                kind => {
                    if let Some(target) = self.others.get(&address)
                        && in_image(*target)
                    {
                        add(kind, address, *target);
                    }
                }
            }
        }
        let got = self.section("__DATA_CONST", "__auth_got");
        let stubs = self.section("__TEXT_EXEC", "__auth_stubs");
        if let (Some(got), Some(stubs)) = (got, stubs)
            && got.size > 0
            && stubs.size > 0
        {
            for index in 0..got.size / 8 {
                if index * 16 + 8 <= stubs.size {
                    add(5, stubs.address + index * 16, got.address + index * 8);
                    add(6, stubs.address + index * 16 + 4, got.address + index * 8);
                }
            }
        }
        Ok(result)
    }

    /// The section ordinal and offset of `address`; ordinal 0 is the `__TEXT` header.
    fn split_location(&self, address: u64, allow_end: bool) -> Option<(usize, u64)> {
        let sections: Vec<_> = self.sections().collect();
        if let Some(index) = sections
            .iter()
            .position(|section| section.contains(address))
        {
            return Some((index + 1, address - sections[index].address));
        }
        if allow_end {
            if let Some(index) = sections
                .iter()
                .position(|section| section.size == 0 && address == section.address)
            {
                return Some((index + 1, 0));
            }
            if let Some(index) = sections
                .iter()
                .position(|section| section.size > 0 && address == section.address + section.size)
            {
                return Some((index + 1, sections[index].size));
            }
        }
        self.segments()
            .find(|segment| segment.contains(address))
            .filter(|segment| segment.name == "__TEXT")
            .map(|segment| (0, address - segment.vm_address))
    }

    /// The segment split info (version 2) of the standalone image.
    pub fn split_info(&self) -> Result<Vec<u8>> {
        let mut groups: BTreeMap<usize, BTreeMap<u64, BTreeMap<u8, Vec<u64>>>> = BTreeMap::new();
        for reference in self.final_references()? {
            match (
                self.split_location(reference.source, false),
                self.split_location(reference.target, true),
            ) {
                (Some((from, from_offset)), Some((to, to_offset))) => groups
                    .entry(from << 16 | to)
                    .or_default()
                    .entry(to_offset)
                    .or_default()
                    .entry(reference.kind)
                    .or_default()
                    .push(from_offset),
                _ => {
                    return Err(self.invalid(format!(
                        "the split-info reference {reference:?} is outside the sections"
                    )));
                }
            }
        }
        let mut out = vec![0x7f];
        write_uleb128(&mut out, groups.len() as u64);
        for (combination, targets) in &groups {
            write_uleb128(&mut out, (*combination >> 16) as u64);
            write_uleb128(&mut out, (*combination & 0xffff) as u64);
            write_uleb128(&mut out, targets.len() as u64);
            let mut last_target = 0;
            for (target, kinds) in targets {
                write_uleb128(&mut out, target - last_target);
                write_uleb128(&mut out, kinds.len() as u64);
                last_target = *target;
                for (kind, offsets) in kinds {
                    let mut offsets = offsets.clone();
                    offsets.sort_unstable();
                    write_uleb128(&mut out, u64::from(*kind));
                    write_uleb128(&mut out, offsets.len() as u64);
                    let mut previous = 0;
                    for offset in offsets {
                        write_uleb128(&mut out, offset - previous);
                        previous = offset;
                    }
                }
            }
        }
        out.push(0);
        pad_to_multiple(&mut out, 8);
        Ok(out)
    }
}
