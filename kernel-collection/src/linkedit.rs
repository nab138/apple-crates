// Derived from dyld-1378, kernel-collection-builder/KernelOptimizerLinkedit.cpp
// (LinkeditOptimizer, with every symbol stripped). Licensed under the Apple Public Source
// License 2.0, see ../LICENSE.

use crate::adjust::{command_offsets, remove_load_commands};
use crate::buffer::{Buffer, align};
use crate::error::{BuildError, Result};
use crate::image::Image;
use crate::layout::{REGION_ALIGNMENT, RegionKind, Regions};
use crate::options::Strip;
use macho::{
    INDIRECT_SYMBOL_ABS, INDIRECT_SYMBOL_LOCAL, LC_DATA_IN_CODE, LC_DYLD_CHAINED_FIXUPS,
    LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_DYSYMTAB, LC_FUNCTION_STARTS,
    LC_SEGMENT_64, LC_SEGMENT_SPLIT_INFO, LC_SYMTAB,
};

#[derive(Default)]
struct Placed {
    function_starts: Option<usize>,
    data_in_code: Option<usize>,
    indirect_symbols: usize,
}

/// `optimizeLinkedit`: merge the images' `__LINKEDIT` segments into one that they share.
/// Only a collection that is stripped of every symbol is supported.
pub fn optimize_linkedit(
    images: &[Image],
    buffer: &mut Buffer,
    regions: &mut Regions,
    strip: Strip,
) -> Result<()> {
    let Strip::All = strip;
    let region = regions.get(RegionKind::LinkEdit).clone();
    let unoptimized_size = (region.size_in_use - regions.non_linkedit_read_only_size) as usize;
    let mut merged = vec![0u8; unoptimized_size];
    let mut offset = 0usize;

    // The images' own tries and binds are not carried over: kexts have none, and the chained
    // fixups they replace are not valid any more.
    for image in images {
        if image
            .slice
            .dyld_info()?
            .is_some_and(|info| info.export_size != 0)
            || image
                .slice
                .linkedit_data(LC_DYLD_EXPORTS_TRIE)?
                .is_some_and(|data| data.size != 0)
        {
            return Err(BuildError::Unsupported(format!(
                "an export trie in {}",
                image.id
            )));
        }
    }

    let mut placed: Vec<Placed> = images.iter().map(|_| Placed::default()).collect();
    // No symbols are kept, so the symbol table is empty and starts here.
    let symbol_table_offset = offset;

    for (image, place) in images.iter().zip(placed.iter_mut()) {
        if let Some(starts) = &image.symbols.function_starts {
            merged[offset..offset + starts.len()].copy_from_slice(starts);
            place.function_starts = Some(offset);
            offset += starts.len();
        }
    }
    for (image, place) in images.iter().zip(placed.iter_mut()) {
        if let Some(data) = &image.symbols.data_in_code {
            merged[offset..offset + data.len()].copy_from_slice(data);
            place.data_in_code = Some(offset);
            offset += data.len();
        }
    }
    for (image, place) in images.iter().zip(placed.iter_mut()) {
        place.indirect_symbols = offset;
        for symbol in &image.symbols.indirect_symbols {
            // Every symbol is gone, so the ones that were there all become the first.
            let index = if *symbol == INDIRECT_SYMBOL_ABS || *symbol == INDIRECT_SYMBOL_LOCAL {
                *symbol
            } else {
                0
            };
            merged[offset..offset + 4].copy_from_slice(&index.to_le_bytes());
            offset += 4;
        }
    }
    // An odd number of indirect symbols leaves the end 4 bytes short of 8-aligned.
    if !offset.is_multiple_of(8) {
        offset += 4;
    }
    // The string pool is the empty string.
    let strings_offset = offset;
    offset += 1;
    let unaligned_size = offset;
    let aligned_size = align(offset as u64, REGION_ALIGNMENT) as usize;
    if aligned_size > unoptimized_size {
        return Err(BuildError::Overflow("the merged __LINKEDIT".to_string()));
    }

    let start = region.file_offset as usize + regions.non_linkedit_read_only_size as usize;
    let address = region.address + regions.non_linkedit_read_only_size;
    let buffer_start =
        (region.address - regions.base_address + regions.non_linkedit_read_only_size) as usize;
    buffer.bytes[buffer_start..buffer_start + aligned_size]
        .copy_from_slice(&merged[..aligned_size]);
    regions.get_mut(RegionKind::LinkEdit).size_in_use =
        regions.non_linkedit_read_only_size + aligned_size as u64;

    for (image, place) in images.iter().zip(&placed) {
        let header = image.locations[0].buffer_offset;
        remove_load_commands(
            buffer,
            header,
            &[LC_DYLD_CHAINED_FIXUPS, LC_SEGMENT_SPLIT_INFO],
        );
        for (command, id, _) in command_offsets(buffer, header) {
            match id {
                LC_SEGMENT_64 => {
                    if buffer.bytes[command + 8..command + 24] == *b"__LINKEDIT\0\0\0\0\0\0" {
                        buffer.set_u64(command + 24, address);
                        buffer.set_u64(command + 32, unaligned_size as u64);
                        buffer.set_u64(command + 40, start as u64);
                        buffer.set_u64(command + 48, unaligned_size as u64);
                    }
                }
                LC_SYMTAB => {
                    buffer.set_u32(command + 8, (start + symbol_table_offset) as u32);
                    buffer.set_u32(command + 12, 0);
                    buffer.set_u32(command + 16, (start + strings_offset) as u32);
                    buffer.set_u32(command + 20, 1);
                }
                LC_DYSYMTAB => {
                    // Fields: ilocalsym, nlocalsym, iextdefsym, nextdefsym, iundefsym, nundefsym,
                    // tocoff, ntoc, modtaboff, nmodtab, extrefsymoff, nextrefsyms.
                    (0..12).for_each(|field| buffer.set_u32(command + 8 + field * 4, 0));
                    buffer.set_u32(command + 56, (start + place.indirect_symbols) as u32);
                    // nindirectsyms is kept; the external and local relocations go.
                    (0..4).for_each(|field| buffer.set_u32(command + 64 + field * 4, 0));
                }
                LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                    (0..8).for_each(|field| buffer.set_u32(command + 8 + field * 4, 0));
                    (0..2).for_each(|field| buffer.set_u32(command + 40 + field * 4, 0));
                }
                LC_FUNCTION_STARTS => {
                    if let Some(offset) = place.function_starts {
                        buffer.set_u32(command + 8, (start + offset) as u32);
                        buffer.set_u32(
                            command + 12,
                            image.symbols.function_starts.as_ref().map_or(0, Vec::len) as u32,
                        );
                    }
                }
                LC_DATA_IN_CODE => {
                    if let Some(offset) = place.data_in_code {
                        buffer.set_u32(command + 8, (start + offset) as u32);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indirect_symbols_keep_their_special_values() {
        assert_eq!(INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS, 0xc000_0000);
    }
}
