// Derived from dyld-1378, kernel-collection-builder/KernelAdjustDylibSegments.cpp (Adjustor),
// the split seg info v2 half of it. Licensed under the Apple Public Source License 2.0.

use crate::buffer::Buffer;
use crate::error::{BuildError, Result};
use crate::image::Image;
use crate::tracker::Tracker;
use macho::{
    DYLD_CACHE_ADJ_V2_ARM_BR24, DYLD_CACHE_ADJ_V2_ARM64_ADRP, DYLD_CACHE_ADJ_V2_ARM64_BR26,
    DYLD_CACHE_ADJ_V2_ARM64_OFF12, DYLD_CACHE_ADJ_V2_DELTA_32, DYLD_CACHE_ADJ_V2_DELTA_64,
    DYLD_CACHE_ADJ_V2_IMAGE_OFF_32, DYLD_CACHE_ADJ_V2_POINTER_64,
    DYLD_CACHE_ADJ_V2_THREADED_POINTER_64, DYLD_CACHE_ADJ_V2_THUMB_BR22, DYLD_CHAINED_PTR_ARM64E,
    DYLD_CHAINED_PTR_ARM64E_KERNEL, DYLD_CHAINED_PTR_ARM64E_USERLAND,
    DYLD_CHAINED_PTR_ARM64E_USERLAND24, LC_CODE_SIGNATURE, LC_DATA_IN_CODE, LC_DYLIB_CODE_SIGN_DRS,
    LC_FUNCTION_STARTS, LC_ID_DYLIB, LC_ROUTINES_64, LC_RPATH, LC_SEGMENT_64, LC_UNIXTHREAD,
    MH_DYLIB_IN_CACHE, N_EXT, N_SECT, N_STAB, N_TYPE, PointerAuth, read_uleb128,
    write_function_starts,
};
use std::collections::BTreeMap;

const B_128_MEG_LIMIT: i64 = 0x07ff_ffff;

/// What the images' `__LINKEDIT` still has to offer once the code moved.
#[derive(Debug, Default, Clone)]
pub struct AdjustedSymbols {
    pub globals: BTreeMap<String, u64>,
    pub locals: BTreeMap<String, u64>,
    /// Function starts as `LC_FUNCTION_STARTS` points to them, adjusted and padded.
    pub function_starts: Option<Vec<u8>>,
    pub data_in_code: Option<Vec<u8>>,
    pub indirect_symbols: Vec<u32>,
}

struct Adjustor<'a> {
    image: &'a Image,
    base_address: u64,
    segment_slides: Vec<u64>,
}

fn arm64e_next(raw: u64) -> u64 {
    raw >> 51 & 0x7ff
}

impl Adjustor<'_> {
    fn slide_for(&self, address: u64) -> Result<u64> {
        self.image
            .segments
            .iter()
            .zip(&self.segment_slides)
            .find(|(segment, _)| {
                segment.info.vm_address <= address
                    && address < segment.info.vm_address + segment.info.vm_size
            })
            .map(|(_, slide)| *slide)
            .map_or_else(
                || {
                    // On arm64, the high nibble of pointers can have extra bits.
                    if address & 0xf000_0000_0000_0000 != 0 {
                        self.slide_for(address & 0x0fff_ffff_ffff_ffff)
                    } else {
                        Err(BuildError::Fixup {
                            image: self.image.id.clone(),
                            reason: format!("the slide is not known for the address {address:#x}"),
                        })
                    }
                },
                Ok,
            )
    }

    fn error(&self, reason: String) -> BuildError {
        BuildError::Fixup {
            image: self.image.id.clone(),
            reason,
        }
    }

    /// `convertArm64eRebaseToIntermediate`: a rebase of an ARM64E family chain moves to its
    /// new target; whatever does not fit in the pointer goes to the tracker.
    fn convert_arm64e_rebase(
        &self,
        buffer: &mut Buffer,
        tracker: &mut Tracker,
        offset: usize,
        target_slide: u64,
    ) -> Result<()> {
        let format = self.image.chained_format;
        if !matches!(
            format,
            DYLD_CHAINED_PTR_ARM64E
                | DYLD_CHAINED_PTR_ARM64E_USERLAND
                | DYLD_CHAINED_PTR_ARM64E_USERLAND24
                | DYLD_CHAINED_PTR_ARM64E_KERNEL
        ) {
            return Err(self.error(format!("the chained pointer format {format} is not arm64e")));
        }
        if format != DYLD_CHAINED_PTR_ARM64E_KERNEL && format != DYLD_CHAINED_PTR_ARM64E {
            return Err(BuildError::Unsupported(format!(
                "the userland chained pointer format {format} in a kernel collection"
            )));
        }
        let original = buffer.u64(offset);
        let next = arm64e_next(original);
        let origin = self.image.segments[0].info.vm_address;
        if original >> 63 != 0 {
            let diversity = (original >> 32 & 0xffff) as u16;
            let auth = PointerAuth {
                diversity,
                address_diversified: original >> 48 & 1 != 0,
                key: (original >> 49 & 3) as u8,
            };
            let target = (original & 0xffff_ffff)
                .wrapping_add(origin)
                .wrapping_add(target_slide);
            if target >> 56 != 0 {
                // The kernel uses the high bits of its addresses; the others cannot.
                let valid = format == DYLD_CHAINED_PTR_ARM64E_KERNEL
                    && target.wrapping_sub(self.base_address) >> 56 == 0;
                if !valid {
                    return Err(
                        self.error("a tag cannot be set on an authenticated pointer".to_string())
                    );
                }
            }
            if target & 0xffff_ffff == target {
                // Everything fits, so only the target changes.
                buffer.set_u64(offset, original & !0xffff_ffff | target);
            } else if target & 0x7ff_ffff_ffff == target {
                // It fits a plain rebase, and the authentication goes to the tracker.
                tracker.set_auth(offset, auth);
                buffer.set_u64(offset, target | next << 51);
            } else {
                tracker.set_auth(offset, auth);
                tracker.set_rebase_target(offset, target);
                buffer.set_u64(offset, next << 51);
            }
        } else {
            let mut target = (original & 0x7ff_ffff_ffff)
                .wrapping_add(origin)
                .wrapping_add(target_slide);
            let existing_high8 = (original >> 43 & 0xff) as u8;
            let high8 = (target >> 56) as u8;
            if existing_high8 != 0 {
                if high8 != 0 {
                    return Err(self.error("the high bits of a pointer are in use".to_string()));
                }
                tracker.set_high8(offset, existing_high8);
            } else if high8 != 0 {
                tracker.set_high8(offset, high8);
                target &= 0x00ff_ffff_ffff_ffff;
            }
            if target & 0x7ff_ffff_ffff == target {
                buffer.set_u64(offset, original & !0x7ff_ffff_ffff | target);
            } else {
                tracker.set_rebase_target(offset, target);
                buffer.set_u64(offset, original & !0x7ff_ffff_ffff);
            }
        }
        tracker.add(offset);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn adjust_reference(
        &self,
        buffer: &mut Buffer,
        tracker: &mut Tracker,
        kind: u8,
        offset: usize,
        from_new: u64,
        to_new: u64,
        adjust: i64,
        target_slide: u64,
        image_start: u64,
        image_end: u64,
    ) -> Result<()> {
        match kind {
            DYLD_CACHE_ADJ_V2_DELTA_32 => {
                let delta = i64::from(buffer.u32(offset) as i32) + adjust;
                if delta > 0x8000_0000 || -delta > 0x8000_0000 {
                    return Err(
                        self.error(format!("a 32-bit delta cannot be adjusted by {adjust:#x}"))
                    );
                }
                buffer.set_u32(offset, delta as i32 as u32);
            }
            DYLD_CACHE_ADJ_V2_POINTER_64 | DYLD_CACHE_ADJ_V2_THREADED_POINTER_64 => {
                if self.image.chained_fixups.is_none() {
                    return Err(BuildError::Unsupported(format!(
                        "{} without chained fixups",
                        self.image.id
                    )));
                }
                // Binds are processed later; the pointer stays a chain with its new target.
                if buffer.u64(offset) >> 62 & 1 == 0 {
                    self.convert_arm64e_rebase(buffer, tracker, offset, target_slide)?;
                }
            }
            DYLD_CACHE_ADJ_V2_DELTA_64 => {
                let value = buffer.u64(offset);
                buffer.set_u64(offset, value.wrapping_add(adjust as u64));
            }
            DYLD_CACHE_ADJ_V2_IMAGE_OFF_32 => {
                if adjust != 0 {
                    let value = to_new.wrapping_sub(image_start);
                    if value > image_end {
                        return Err(self
                            .error(format!("an image offset cannot be adjusted to {to_new:#x}")));
                    }
                    buffer.set_u32(offset, value as u32);
                }
            }
            DYLD_CACHE_ADJ_V2_ARM64_ADRP => {
                let instruction = buffer.u32(offset);
                if instruction & 0x9f00_0000 == 0x9000_0000 {
                    let distance = (to_new & !0xfff) as i64 - (from_new & !0xfff) as i64;
                    let page = distance >> 12;
                    if !(-2_097_151..=2_097_151).contains(&page) {
                        return Err(self.error("an ADRP cannot be adjusted that far".to_string()));
                    }
                    let page = page as u64;
                    buffer.set_u32(
                        offset,
                        instruction & 0x9f00_001f
                            | ((page << 29) & 0x6000_0000) as u32
                            | ((page << 3) & 0x00ff_ffe0) as u32,
                    );
                }
                // ADRPs are sometimes optimized to other instructions after the split info.
            }
            DYLD_CACHE_ADJ_V2_ARM64_OFF12 => {
                self.adjust_off12(buffer, offset, from_new, to_new)?;
            }
            DYLD_CACHE_ADJ_V2_ARM64_BR26 => {
                if adjust != 0 {
                    let instruction = buffer.u32(offset);
                    let delta = to_new.wrapping_sub(from_new) as i64;
                    if delta > -B_128_MEG_LIMIT && delta < B_128_MEG_LIMIT {
                        buffer.set_u32(
                            offset,
                            instruction & 0xfc00_0000 | ((delta >> 2) & 0x03ff_ffff) as u32,
                        );
                    } else {
                        return Err(self.error("a branch exceeds its maximum range".to_string()));
                    }
                }
            }
            DYLD_CACHE_ADJ_V2_THUMB_BR22 | DYLD_CACHE_ADJ_V2_ARM_BR24 => {}
            kind => {
                return Err(BuildError::Unsupported(format!(
                    "the split seg info kind {kind} in {}",
                    self.image.id
                )));
            }
        }
        Ok(())
    }

    fn adjust_off12(
        &self,
        buffer: &mut Buffer,
        offset: usize,
        from_new: u64,
        to_new: u64,
    ) -> Result<()> {
        let instruction = buffer.u32(offset);
        // This is a page offset, so it is always the target's, wherever the add/ldr slid.
        let page_offset = (to_new & 0xfff) as u32;
        if instruction & 0x3b00_0000 == 0x3900_0000 {
            // LDR/STR imm12
            let encoded = (instruction & 0x003f_fc00) >> 10;
            let scale_error = |scale: u32| {
                self.error(format!(
                    "an off12 scale={scale} instruction cannot be adjusted to {page_offset} bytes"
                ))
            };
            let (scale, shift) = match instruction & 0xc000_0000 {
                0x0000_0000 if instruction & 0x0480_0000 == 0x0480_0000 => (16, 4),
                0x0000_0000 => (1, 0),
                0x4000_0000 => (2, 1),
                0x8000_0000 => (4, 2),
                _ => (8, 3),
            };
            if page_offset & (scale - 1) != 0 {
                return Err(scale_error(scale));
            }
            if scale != 1 && encoded * scale >= 4096 {
                return Err(self.error(format!(
                    "an off12 scale={scale} instruction points outside its page"
                )));
            }
            let addend = page_offset >> shift;
            buffer.set_u32(offset, instruction & 0xffc0_03ff | addend << 10);
        } else if instruction & 0xffc0_0000 == 0x9100_0000 {
            if instruction & 0x00c0_0000 != 0 {
                return Err(self.error("an ADD off12 uses a shift".to_string()));
            }
            buffer.set_u32(offset, instruction & 0xffc0_03ff | page_offset << 10);
        } else if instruction != 0xd503_201f {
            // An imm12 instruction optimized into a NOP is fine, but nothing else is.
            return Err(self.error(format!(
                "an unknown off12 instruction {instruction:#010x} at {from_new:#x}"
            )));
        }
        Ok(())
    }
}

/// Adjust everything in the copy of `image` in `buffer` for its new place:
/// `adjustImageForNewSegmentLocations`.
pub fn adjust_image(
    image: &mut Image,
    buffer: &mut Buffer,
    tracker: &mut Tracker,
    base_address: u64,
) -> Result<()> {
    let segment_slides: Vec<u64> = image
        .segments
        .iter()
        .zip(&image.locations)
        .map(|(segment, location)| location.vm_address.wrapping_sub(segment.info.vm_address))
        .collect();
    let adjustor = Adjustor {
        image,
        base_address,
        segment_slides,
    };

    // Section 0 is the Mach-O header; the others follow in load command order.
    let mut section_slide = vec![adjustor.segment_slides[0]];
    let mut section_new = vec![image.locations[0].vm_address];
    let mut section_mapped = vec![image.locations[0].buffer_offset];
    let mut image_end = 0;
    for (index, segment) in image.segments.iter().enumerate() {
        for section in &segment.info.sections {
            let within = section.address - segment.info.vm_address;
            section_slide.push(adjustor.segment_slides[index]);
            section_new.push(image.locations[index].vm_address + within);
            section_mapped.push(image.locations[index].buffer_offset + within as usize);
            image_end = *section_new.last().expect("a section was just pushed");
        }
    }
    let image_start = section_new[0];

    for reference in &image.split_references {
        let (from, to) = (
            reference.from_section as usize,
            reference.to_section as usize,
        );
        if from >= section_new.len() || to >= section_new.len() {
            return Err(adjustor.error("a split info section is out of range".to_string()));
        }
        // References to or from sections that are gone are rewritten later.
        if image.section_is_obliterated(from) || image.section_is_obliterated(to) {
            continue;
        }
        let from_offset = section_mapped[from] + reference.from_offset as usize;
        let from_new = section_new[from] + reference.from_offset;
        let to_new = section_new[to] + reference.to_offset;
        let adjust = section_slide[to].wrapping_sub(section_slide[from]) as i64;
        adjustor.adjust_reference(
            buffer,
            tracker,
            reference.kind,
            from_offset,
            from_new,
            to_new,
            adjust,
            section_slide[to],
            image_start,
            image_end,
        )?;
    }

    let symbols = adjust_linkedit(&adjustor)?;
    rewrite_load_commands(&adjustor, buffer)?;
    image.symbols = symbols;
    Ok(())
}

/// `adjustSymbolTable`, `adjustFunctionStarts` and the pieces of `__LINKEDIT` that are kept.
fn adjust_linkedit(adjustor: &Adjustor) -> Result<AdjustedSymbols> {
    let image = adjustor.image;
    let mut adjusted = AdjustedSymbols::default();
    if let (Some(dysymtab), symbols) = (image.slice.dysymtab()?, image.slice.symbols()?) {
        let slice = |start: u32, count: u32| {
            symbols
                .iter()
                .skip(start as usize)
                .take(count as usize)
                .collect::<Vec<_>>()
        };
        for symbol in slice(dysymtab.external_index, dysymtab.external_count) {
            if symbol.kind & N_EXT != 0
                && symbol.kind & N_TYPE == N_SECT
                && symbol.kind & N_STAB == 0
            {
                let value = symbol.value.wrapping_add(adjustor.slide_for(symbol.value)?);
                adjusted.globals.insert(symbol.name.clone(), value);
            }
        }
        for symbol in slice(dysymtab.local_index, dysymtab.local_count) {
            if symbol.kind & N_EXT == 0
                && symbol.kind & N_TYPE == N_SECT
                && symbol.kind & N_STAB == 0
            {
                let value = symbol.value.wrapping_add(adjustor.slide_for(symbol.value)?);
                adjusted.locals.insert(symbol.name.clone(), value);
            }
        }
    }
    adjusted.indirect_symbols = image.slice.indirect_symbols()?;
    adjusted.data_in_code = image
        .slice
        .linkedit_data_bytes(LC_DATA_IN_CODE)?
        .map(<[u8]>::to_vec);
    adjusted.function_starts = image
        .slice
        .linkedit_data_bytes(LC_FUNCTION_STARTS)?
        .filter(|data| !data.is_empty())
        .map(|data| -> Result<Vec<u8>> {
            let origin = image.segments[0].info.vm_address;
            let mut addresses = Vec::new();
            let mut position = 0;
            let mut address = origin;
            while position < data.len() {
                let delta = read_uleb128(data, &mut position)?;
                if delta == 0 {
                    break;
                }
                address = address.wrapping_add(delta);
                addresses.push(address.wrapping_add(adjustor.slide_for(address)?));
            }
            let base = origin.wrapping_add(adjustor.segment_slides[0]);
            Ok(write_function_starts(&addresses, base, 8))
        })
        .transpose()?;
    if image
        .slice
        .dysymtab()?
        .is_some_and(|dysymtab| dysymtab.external_relocation_count != 0)
    {
        return Err(BuildError::Unsupported(format!(
            "external relocations in {}",
            image.id
        )));
    }
    Ok(adjusted)
}

/// The `(offset, command, size)` of each load command of the header at `header`.
pub fn command_offsets(buffer: &Buffer, header: usize) -> Vec<(usize, u32, u32)> {
    let count = buffer.u32(header + 16);
    let mut offset = header + 32;
    (0..count)
        .map(|_| {
            let command = buffer.u32(offset);
            let size = buffer.u32(offset + 4);
            let entry = (offset, command, size);
            offset += size as usize;
            entry
        })
        .collect()
}

/// The load commands of the copy in the collection: the half of `rebuildLinkEditAndLoadCommands`
/// that is not about `__LINKEDIT` (the optimizer rewrites that).
fn rewrite_load_commands(adjustor: &Adjustor, buffer: &mut Buffer) -> Result<()> {
    let image = adjustor.image;
    let header = image.locations[0].buffer_offset;
    let mut segment_index = 0;
    let mut section_ordinal = 0;
    for (offset, command, _) in command_offsets(buffer, header) {
        match command {
            LC_ID_DYLIB => buffer.set_u32(offset + 12, 2),
            LC_ROUTINES_64 => {
                let address = buffer.u64(offset + 8);
                buffer.set_u64(
                    offset + 8,
                    address.wrapping_add(adjustor.slide_for(address)?),
                );
            }
            LC_SEGMENT_64 => {
                let location = &image.locations[segment_index];
                let old_file_offset = buffer.u64(offset + 40);
                let file_offset_delta =
                    (location.file_offset as u32).wrapping_sub(old_file_offset as u32);
                buffer.set_u64(offset + 24, location.vm_address);
                buffer.set_u64(offset + 32, location.size);
                buffer.set_u64(offset + 40, location.file_offset);
                buffer.set_u64(offset + 48, location.file_size);
                let section_count = buffer.u32(offset + 64) as usize;
                for index in 0..section_count {
                    section_ordinal += 1;
                    let section = offset + 72 + index * 80;
                    if image.section_is_obliterated(section_ordinal) {
                        // Removed sections go to the end of the segment.
                        buffer.set_u64(section + 32, location.vm_address + location.file_size);
                        buffer.set_u32(section + 48, 0);
                        buffer.set_u64(section + 40, 0);
                    } else {
                        let address = buffer.u64(section + 32);
                        buffer.set_u64(
                            section + 32,
                            address.wrapping_add(adjustor.segment_slides[segment_index]),
                        );
                        let section_offset = buffer.u32(section + 48);
                        if section_offset != 0 {
                            buffer.set_u32(
                                section + 48,
                                section_offset.wrapping_add(file_offset_delta),
                            );
                        }
                    }
                }
                segment_index += 1;
            }
            LC_UNIXTHREAD => {
                // The register holding the entry point, which is the program counter on arm64.
                let register = offset + 16 + 8 * 32;
                let value = buffer.u64(register);
                buffer.set_u64(register, value.wrapping_add(image.locations[0].vm_address));
            }
            _ => {}
        }
    }
    remove_load_commands(
        buffer,
        header,
        &[LC_RPATH, LC_CODE_SIGNATURE, LC_DYLIB_CODE_SIGN_DRS],
    );
    let flags = buffer.u32(header + 24);
    buffer.set_u32(header + 24, flags | MH_DYLIB_IN_CACHE);
    Ok(())
}

/// Remove the load commands in `commands` from the header at `header`; the rest move up and the
/// freed bytes are zeroed.
pub fn remove_load_commands(buffer: &mut Buffer, header: usize, commands: &[u32]) {
    let entries = command_offsets(buffer, header);
    let start = header + 32;
    let total = buffer.u32(header + 20) as usize;
    let mut kept = Vec::new();
    let mut removed = 0;
    for (offset, command, size) in entries {
        if commands.contains(&command) {
            removed += size as usize;
        } else {
            kept.extend_from_slice(&buffer.bytes[offset..offset + size as usize]);
        }
    }
    if removed != 0 {
        let count = buffer.u32(header + 16);
        let removed_count = command_offsets(buffer, header)
            .iter()
            .filter(|(_, command, _)| commands.contains(command))
            .count() as u32;
        buffer.bytes[start..start + total].fill(0);
        buffer.bytes[start..start + kept.len()].copy_from_slice(&kept);
        buffer.set_u32(header + 16, count - removed_count);
        buffer.set_u32(header + 20, (total - removed) as u32);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_commands_are_removed_and_the_tail_is_zeroed() {
        let mut bytes = vec![0u8; 0x100];
        bytes[16..20].copy_from_slice(&3u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&0x30u32.to_le_bytes());
        for (index, (command, fill)) in [(0x1du32, 1u8), (0x1b, 2), (0x1d, 3)].iter().enumerate() {
            let at = 32 + index * 16;
            bytes[at..at + 4].copy_from_slice(&command.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&16u32.to_le_bytes());
            bytes[at + 8..at + 16].fill(*fill);
        }
        let mut buffer = Buffer { bytes };
        remove_load_commands(&mut buffer, 0, &[LC_CODE_SIGNATURE]);
        assert_eq!(buffer.u32(16), 1);
        assert_eq!(buffer.u32(20), 16);
        assert_eq!(buffer.u32(32), 0x1b);
        assert!(buffer.bytes[48..80].iter().all(|byte| *byte == 0));
    }
}
