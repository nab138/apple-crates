// Derived from vphone-cli's KDKExportFixups.swift (MIT, Lakr233), a port of blacktop's
// go-macho#94 (MIT): ARM64E_KERNEL chained fixups with 4 KiB chain pages and a 4-byte stride.
use crate::bytes::{pad_to_length, pad_to_multiple, put_u32, put_u64};
use crate::error::Result;
use crate::export::ImageExport;
use macho::{DYLD_CHAINED_PTR_ARM64E_KERNEL, Fixup, PointerAuth};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Encode dyld's ARM64e kernel pointer layouts. Plain rebases keep their low 43 bits and high
/// byte, authenticated ones their low 32 bits, and binds carry signed 19-bit addends.
fn encode_pointer(
    target: u64,
    ordinal: Option<u16>,
    addend: i64,
    auth: Option<PointerAuth>,
    next: u64,
) -> Option<u64> {
    let fixup = match (ordinal, auth) {
        (Some(ordinal), auth) => Fixup::Bind {
            ordinal: u32::from(ordinal),
            // Authenticated binds have no room for an addend.
            addend: auth.map_or(addend, |_| 0),
            auth,
        },
        (None, Some(auth)) => Fixup::Rebase {
            target: target & 0xffff_ffff,
            high8: 0,
            cache_level: 0,
            auth: Some(auth),
        },
        (None, None) => Fixup::Rebase {
            target: target & 0x7ff_ffff_ffff,
            high8: (target >> 56) as u8,
            cache_level: 0,
            auth: None,
        },
    };
    u32::try_from(next)
        .ok()
        .and_then(|next| macho::encode_pointer(DYLD_CHAINED_PTR_ARM64E_KERNEL, &fixup, next).ok())
}

impl ImageExport<'_> {
    /// The order imports are numbered in: by section, then atom, as ld64 would meet them.
    fn import_order(&self, fixups: &[u64]) -> Vec<u64> {
        let sections: Vec<_> = self.sections().collect();
        let section_index = |address: u64| {
            sections
                .iter()
                .position(|section| section.contains(address))
        };
        let mut atoms: HashMap<usize, Vec<u64>> = HashMap::new();
        let mut vtables: HashMap<usize, Vec<u64>> = HashMap::new();
        for symbol in &self.source.symbols {
            if symbol.is_defined_in_section()
                && symbol.value != 0
                && let Ok(mapped) = self.remap_address(symbol.value)
                && let Some(section) = section_index(mapped)
            {
                atoms.entry(section).or_default().push(mapped);
                if symbol.name.starts_with("__ZTV") {
                    vtables.entry(section).or_default().push(mapped);
                }
            }
        }
        for pair in fixups.windows(2) {
            let (first, second) = (pair[0], pair[1]);
            let section = match section_index(first) {
                Some(section) if Some(section) == section_index(second) => section,
                _ => continue,
            };
            if self.rebases.contains_key(&first)
                && self.rebases.contains_key(&second)
                && first + 8 == second
                && let (Some(a), Some(b)) = (self.auths.get(&first), self.auths.get(&second))
                && a.diversity == 0x3771
                && b.diversity == 0x56b7
            {
                atoms.entry(section).or_default().push(first);
            }
            if second > first + 8
                && self.binds.contains_key(&first)
                && self.auths.contains_key(&first)
                && self.binds.contains_key(&second)
                && !self.auths.contains_key(&second)
            {
                let mut starts = vtables.get(&section).cloned().unwrap_or_default();
                starts.sort_unstable();
                if starts.iter().any(|start| *start <= first)
                    && !starts
                        .iter()
                        .any(|start| *start > first && *start <= second)
                {
                    atoms.entry(section).or_default().push(second);
                }
            }
        }
        for list in atoms.values_mut() {
            list.sort_unstable();
        }
        struct Order {
            address: u64,
            section: u64,
            atom: u64,
            indirect: bool,
        }
        let mut orders: Vec<Order> = fixups
            .iter()
            .map(|address| match section_index(*address) {
                None => Order {
                    address: *address,
                    section: 0,
                    atom: 0,
                    indirect: false,
                },
                Some(index) => {
                    let section = sections[index];
                    Order {
                        address: *address,
                        section: section.address,
                        atom: atoms
                            .get(&index)
                            .and_then(|list| list.iter().rev().find(|atom| **atom <= *address))
                            .copied()
                            .unwrap_or(section.address),
                        indirect: section.is_symbol_pointers(),
                    }
                }
            })
            .collect();
        orders.sort_by(|a, b| {
            a.section
                .cmp(&b.section)
                .then(b.indirect.cmp(&a.indirect))
                .then_with(|| {
                    if a.indirect {
                        a.address.cmp(&b.address)
                    } else {
                        a.atom.cmp(&b.atom).then(b.address.cmp(&a.address))
                    }
                })
        });
        orders.into_iter().map(|order| order.address).collect()
    }

    /// The `LC_DYLD_CHAINED_FIXUPS` blob; it also writes the chained pointers into the image.
    pub fn chained_fixups(&mut self) -> Result<Vec<u8>> {
        let mut fixups: Vec<u64> = self
            .binds
            .keys()
            .chain(self.rebases.keys())
            .copied()
            .collect::<HashSet<u64>>()
            .into_iter()
            .collect();
        fixups.sort_unstable();
        let weak: HashSet<&str> = self
            .source
            .symbols
            .iter()
            .filter(|symbol| symbol.is_undefined() && symbol.is_weak_reference())
            .map(|symbol| symbol.name.as_str())
            .collect();
        let weak_definitions: HashSet<&str> = self
            .binds
            .values()
            .filter(|symbol| symbol.is_weak_definition())
            .map(|symbol| symbol.name.as_str())
            .collect();
        let mut ordinals: HashMap<String, u16> = HashMap::new();
        let mut strings: Vec<u8> = vec![0];
        let mut imports: Vec<u8> = Vec::new();
        for address in self.import_order(&fixups) {
            if let Some(symbol) = self.binds.get(&address)
                && !ordinals.contains_key(&symbol.name)
            {
                let ordinal = u16::try_from(ordinals.len())
                    .ok()
                    .filter(|_| strings.len() < 1 << 23)
                    .ok_or_else(|| self.invalid("there are too many chained imports"))?;
                ordinals.insert(symbol.name.clone(), ordinal);
                let flags: u32 = (if weak_definitions.contains(symbol.name.as_str()) {
                    0xfd
                } else {
                    0xfe
                }) | (if weak.contains(symbol.name.as_str()) {
                    0x100
                } else {
                    0
                });
                imports.extend_from_slice(&(flags | (strings.len() as u32) << 9).to_le_bytes());
                strings.extend_from_slice(symbol.name.as_bytes());
                strings.push(0);
            }
        }
        let segments: Vec<_> = self.segments().cloned().collect();
        let text_address = segments
            .iter()
            .find(|segment| segment.name == "__TEXT")
            .map_or(0, |segment| segment.vm_address);
        let mut pages: BTreeMap<(usize, usize), Vec<u64>> = BTreeMap::new();
        for address in &fixups {
            let index = segments
                .iter()
                .position(|segment| segment.contains(*address))
                .ok_or_else(|| self.invalid("a fixup is outside the segments"))?;
            pages
                .entry((
                    index,
                    ((address - segments[index].vm_address) / 0x1000) as usize,
                ))
                .or_default()
                .push(*address);
        }
        let mut starts = vec![0u8; 4 + segments.len() * 4];
        put_u32(&mut starts, 0, segments.len() as u32);
        for (index, segment) in segments.iter().enumerate() {
            let last = match pages
                .keys()
                .filter(|key| key.0 == index)
                .map(|key| key.1)
                .max()
            {
                Some(last) => last,
                None => continue,
            };
            if last >= usize::from(u16::MAX) {
                return Err(self.invalid("there are too many fixup pages"));
            }
            let mut page_starts: Vec<u16> = Vec::new();
            let mut overflow: Vec<u16> = Vec::new();
            for page in 0..=last {
                let addresses = pages.get(&(index, page)).cloned().unwrap_or_default();
                if addresses.is_empty() {
                    page_starts.push(0xffff);
                    continue;
                }
                let mut chains: Vec<u16> = Vec::new();
                for (position, address) in addresses.iter().enumerate() {
                    if position == 0 {
                        chains.push((address - segment.vm_address - page as u64 * 0x1000) as u16);
                    } else {
                        let gap = address - addresses[position - 1];
                        if gap % 4 != 0 || gap / 4 > 0x7ff {
                            chains
                                .push((address - segment.vm_address - page as u64 * 0x1000) as u16);
                        }
                    }
                    let mut next = 0;
                    if let Some(following) = addresses.get(position + 1) {
                        let delta = following - address;
                        if delta % 4 == 0 && delta / 4 <= 0x7ff {
                            next = delta / 4;
                        }
                    }
                    let symbol = self.binds.get(address);
                    let target = self
                        .rebases
                        .get(address)
                        .copied()
                        .unwrap_or(self.base_address)
                        .wrapping_sub(text_address);
                    let word = encode_pointer(
                        target,
                        symbol.and_then(|symbol| ordinals.get(&symbol.name).copied()),
                        symbol.map_or(0, |symbol| symbol.bind_addend),
                        self.auths.get(address).copied(),
                        next,
                    )
                    .ok_or_else(|| self.invalid("an ARM64e chained pointer field overflows"))?;
                    let offset = self.offset(*address)?;
                    self.check(offset, 8)?;
                    put_u64(&mut self.data, offset, word);
                }
                if chains.len() == 1 {
                    page_starts.push(chains[0]);
                } else {
                    if overflow.len() >= 0x8000 {
                        return Err(self.invalid("there are too many chain starts"));
                    }
                    page_starts.push(0x8000 | overflow.len() as u16);
                    if let Some(last_chain) = chains.last_mut() {
                        *last_chain |= 0x8000;
                    }
                    overflow.extend(chains);
                }
            }
            pad_to_multiple(&mut starts, 8);
            let record = starts.len() as u32;
            put_u32(&mut starts, 4 + index * 4, record);
            starts.extend_from_slice(
                &((22 + 2 * (page_starts.len() + overflow.len())) as u32).to_le_bytes(),
            );
            starts.extend_from_slice(&0x1000u16.to_le_bytes());
            // DYLD_CHAINED_PTR_ARM64E_KERNEL
            starts.extend_from_slice(&7u16.to_le_bytes());
            starts.extend_from_slice(&segment.vm_address.wrapping_sub(text_address).to_le_bytes());
            starts.extend_from_slice(&0u32.to_le_bytes());
            starts.extend_from_slice(&(page_starts.len() as u16).to_le_bytes());
            for start in page_starts.iter().chain(overflow.iter()) {
                starts.extend_from_slice(&start.to_le_bytes());
            }
        }
        let imports_offset = (32 + starts.len() + 3) & !3;
        let strings_offset = imports_offset + imports.len();
        let mut out: Vec<u8> = Vec::new();
        for word in [
            0,
            32,
            imports_offset as u32,
            strings_offset as u32,
            ordinals.len() as u32,
            1,
            0,
        ] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        pad_to_length(&mut out, 32);
        out.extend_from_slice(&starts);
        pad_to_length(&mut out, imports_offset);
        out.extend_from_slice(&imports);
        out.extend_from_slice(&strings);
        pad_to_multiple(&mut out, 8);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_rebases_keep_low_43_bits_and_the_high_byte() {
        let word = encode_pointer(0xab00_0123_4567_89ab, None, 0, None, 3).unwrap();
        assert_eq!(word & 0x7ff_ffff_ffff, 0x123_4567_89ab);
        assert_eq!((word >> 43) & 0xff, 0xab);
        assert_eq!((word >> 51) & 0x7ff, 3);
        assert_eq!(word >> 62, 0);
    }

    #[test]
    fn authenticated_rebases_keep_the_pac_fields() {
        let auth = PointerAuth::from_pointer_bits(0x3771u64 << 32);
        let word = encode_pointer(0x1_2345_6789, None, 0, Some(auth), 0).unwrap();
        assert_eq!(word >> 63, 1);
        assert_eq!(word & 0xffff_ffff, 0x2345_6789);
        assert_eq!((word >> 32) & 0xffff, 0x3771);
    }

    #[test]
    fn binds_carry_ordinals_and_signed_addends() {
        let word = encode_pointer(0, Some(5), -8, None, 0).unwrap();
        assert_eq!(word >> 62 & 1, 1);
        assert_eq!(word & 0xffff, 5);
        assert_eq!((word >> 32) & 0x7ffff, 0x7fff8);
        assert!(encode_pointer(0, Some(5), 1 << 18, None, 0).is_none());
        assert!(encode_pointer(0, None, 0, None, 0x800).is_none());
    }

    #[test]
    fn pointers_decode_as_macho_decodes_them() {
        use macho::decode_pointer;
        let auth = PointerAuth::from_pointer_bits((0x3771u64 << 32) | (1 << 48) | (2 << 49));
        let rebase = encode_pointer(0x1_2345_6789, None, 0, Some(auth), 5).unwrap();
        assert_eq!(
            decode_pointer(DYLD_CHAINED_PTR_ARM64E_KERNEL, rebase).unwrap(),
            (
                Fixup::Rebase {
                    target: 0x1_2345_6789 & 0xffff_ffff,
                    high8: 0,
                    cache_level: 0,
                    auth: Some(PointerAuth {
                        diversity: 0x3771,
                        address_diversified: true,
                        key: 2
                    })
                },
                5
            )
        );
        let bind = encode_pointer(0, Some(7), -16, None, 0).unwrap();
        assert_eq!(
            decode_pointer(DYLD_CHAINED_PTR_ARM64E_KERNEL, bind).unwrap(),
            (
                Fixup::Bind {
                    ordinal: 7,
                    addend: -16,
                    auth: None
                },
                0
            )
        );
        let plain = encode_pointer(0x123_4567_89ab, None, 0, None, 1).unwrap();
        assert!(matches!(
            decode_pointer(DYLD_CHAINED_PTR_ARM64E_KERNEL, plain).unwrap(),
            (
                Fixup::Rebase {
                    target: 0x123_4567_89ab,
                    auth: None,
                    ..
                },
                1
            )
        ));
    }
}
