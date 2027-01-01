// Derived from dyld-1378, kernel-collection-builder/AppCacheBuilder.cpp: the load commands of
// allocateBuffer (4559) and generateCacheHeader (4803). Licensed under the Apple Public Source
// License 2.0, see ../LICENSE.

use crate::buffer::{Buffer, align};
use crate::error::{BuildError, Result};
use crate::image::Image;
use crate::layout::{RegionKind, Regions};
use byteorder::{ByteOrder, LittleEndian};
use macho::{
    CPU_TYPE_ARM64, LC_BUILD_VERSION, LC_DYLD_CHAINED_FIXUPS, LC_FILESET_ENTRY, LC_SEGMENT_64,
    LC_UNIXTHREAD, LC_UUID, MH_FILESET, MH_MAGIC_64, S_ATTR_PURE_INSTRUCTIONS,
    S_ATTR_SOME_INSTRUCTIONS, S_REGULAR,
};

const MACH_HEADER_LEN: u64 = 32;
const UUID_COMMAND_LEN: u64 = 24;
const BUILD_VERSION_COMMAND_LEN: u64 = 24;
const LINKEDIT_DATA_COMMAND_LEN: u64 = 16;
const SEGMENT_COMMAND_LEN: u64 = 72;
const SECTION_LEN: u64 = 80;
const FILESET_ENTRY_COMMAND_LEN: u64 = 32;
/// `arm_thread_state64_t.__x[16]`, which macOS 27's builder sets to the kernel's `__TEXT_EXEC`.
const ARM64_X16_REGISTER: usize = 16;
/// `arm_thread_state64_t.__pc`, in 64-bit registers after the 16 byte command header.
const ARM64_PC_REGISTER: usize = 32;

/// Where the pieces of the header are, as buffer offsets.
#[derive(Debug, Clone)]
pub struct HeaderLayout {
    pub uuid: usize,
    pub chained_fixups: Option<usize>,
    pub segments: Vec<(RegionKind, usize)>,
    pub filesets: Vec<usize>,
    pub end: u64,
}

/// The kernel's `LC_UNIXTHREAD`, which the collection starts from.
pub fn unix_thread(kernel: &Image) -> Option<Vec<u8>> {
    kernel
        .slice
        .load_commands()
        .into_iter()
        .find(|command| command.command == LC_UNIXTHREAD)
        .map(|command| command.data.to_vec())
}

fn region_sections(kind: RegionKind) -> u64 {
    match kind {
        RegionKind::PrelinkText | RegionKind::PrelinkInfo => 1,
        _ => 0,
    }
}

/// The offsets of every load command, and the size of the header they make.
pub fn plan_header(
    images: &[Image],
    regions: &Regions,
    has_prelink_info: bool,
    thread: Option<&[u8]>,
) -> HeaderLayout {
    let mut position = MACH_HEADER_LEN;
    let uuid = position as usize;
    position += UUID_COMMAND_LEN;
    position += BUILD_VERSION_COMMAND_LEN;
    position += thread.map_or(0, |thread| thread.len() as u64);
    let chained_fixups = if regions.get(RegionKind::Fixups).buffer_size != 0 {
        let offset = position as usize;
        position += LINKEDIT_DATA_COMMAND_LEN;
        Some(offset)
    } else {
        None
    };
    let mut segments = Vec::new();
    for kind in regions.segment_order(has_prelink_info) {
        segments.push((kind, position as usize));
        position += SEGMENT_COMMAND_LEN + SECTION_LEN * region_sections(kind);
    }
    let mut filesets = Vec::new();
    for image in images {
        filesets.push(position as usize);
        position += align(FILESET_ENTRY_COMMAND_LEN + image.id.len() as u64 + 1, 3);
    }
    HeaderLayout {
        uuid,
        chained_fixups,
        segments,
        filesets,
        end: position,
    }
}

fn put_name(buffer: &mut Buffer, offset: usize, name: &str) {
    buffer.bytes[offset..offset + 16].fill(0);
    buffer.bytes[offset..offset + name.len()].copy_from_slice(name.as_bytes());
}

/// The kernel's `LC_UNIXTHREAD` command and whether `x16` records `__TEXT_EXEC`.
pub struct Thread<'lt> {
    pub data: &'lt [u8],
    pub set_x16: bool,
}

/// `generateCacheHeader`: the Mach-O header and its load commands.
pub fn write_header(
    buffer: &mut Buffer,
    images: &[Image],
    regions: &mut Regions,
    layout: &HeaderLayout,
    thread: Option<Thread<'_>>,
    cpu_subtype: i32,
    platform: u32,
) -> Result<()> {
    let command_count = 2
        + u32::from(thread.is_some())
        + u32::from(layout.chained_fixups.is_some())
        + layout.segments.len() as u32
        + layout.filesets.len() as u32;
    LittleEndian::write_u32(&mut buffer.bytes[0..], MH_MAGIC_64);
    LittleEndian::write_i32(&mut buffer.bytes[4..], CPU_TYPE_ARM64);
    LittleEndian::write_i32(&mut buffer.bytes[8..], cpu_subtype);
    LittleEndian::write_u32(&mut buffer.bytes[12..], MH_FILESET);
    LittleEndian::write_u32(&mut buffer.bytes[16..], command_count);
    LittleEndian::write_u32(
        &mut buffer.bytes[20..],
        (layout.end - MACH_HEADER_LEN) as u32,
    );
    LittleEndian::write_u32(&mut buffer.bytes[24..], 0);
    LittleEndian::write_u32(&mut buffer.bytes[28..], 0);

    buffer.set_u32(layout.uuid, LC_UUID);
    buffer.set_u32(layout.uuid + 4, UUID_COMMAND_LEN as u32);

    let build_version = layout.uuid + UUID_COMMAND_LEN as usize;
    buffer.set_u32(build_version, LC_BUILD_VERSION);
    buffer.set_u32(build_version + 4, BUILD_VERSION_COMMAND_LEN as u32);
    buffer.set_u32(build_version + 8, platform);

    if let Some(thread) = thread {
        let offset = build_version + BUILD_VERSION_COMMAND_LEN as usize;
        buffer.bytes[offset..offset + thread.data.len()].copy_from_slice(thread.data);
        // The entry point moves with the segment that holds it.
        let kernel = images
            .iter()
            .find(|image| image.is_kernel)
            .ok_or_else(|| BuildError::Layout("there is no kernel".to_string()))?;
        let pc_offset = offset + 16 + 8 * ARM64_PC_REGISTER;
        let start = buffer.u64(pc_offset);
        if let Some((segment, location)) =
            kernel
                .segments
                .iter()
                .zip(&kernel.locations)
                .find(|(segment, _)| {
                    start >= segment.info.vm_address
                        && start < segment.info.vm_address + segment.info.vm_size
                })
        {
            let slide = location.vm_address.wrapping_sub(segment.info.vm_address);
            buffer.set_u64(pc_offset, start.wrapping_add(slide));
        }
        if thread.set_x16
            && let Some(text_exec) = kernel
                .segments
                .iter()
                .zip(&kernel.locations)
                .find(|(segment, _)| segment.info.name == "__TEXT_EXEC")
                .map(|(_, location)| location.vm_address)
        {
            let x16_offset = offset + 16 + 8 * ARM64_X16_REGISTER;
            if x16_offset + 8 <= offset + thread.data.len() {
                buffer.set_u64(x16_offset, text_exec);
            }
        }
    }

    if let Some(offset) = layout.chained_fixups {
        buffer.set_u32(offset, LC_DYLD_CHAINED_FIXUPS);
        buffer.set_u32(offset + 4, LINKEDIT_DATA_COMMAND_LEN as u32);
    }

    for (index, (kind, offset)) in layout.segments.iter().enumerate() {
        regions.get_mut(*kind).index = index;
        let region = regions.get(*kind).clone();
        let sections = region_sections(*kind);
        buffer.set_u32(*offset, LC_SEGMENT_64);
        buffer.set_u32(
            *offset + 4,
            (SEGMENT_COMMAND_LEN + SECTION_LEN * sections) as u32,
        );
        put_name(buffer, *offset + 8, region.name);
        buffer.set_u64(*offset + 24, region.address);
        buffer.set_u64(*offset + 32, region.size_in_use);
        buffer.set_u64(*offset + 40, region.file_offset);
        buffer.set_u64(*offset + 48, region.size_in_use);
        buffer.set_u32(*offset + 56, region.max_protection as u32);
        buffer.set_u32(*offset + 60, region.init_protection as u32);
        buffer.set_u32(*offset + 64, sections as u32);
        buffer.set_u32(*offset + 68, 0);
        if sections != 0 {
            let section = *offset + SEGMENT_COMMAND_LEN as usize;
            let (name, flags) = if *kind == RegionKind::PrelinkText {
                (
                    "__text",
                    S_REGULAR | S_ATTR_SOME_INSTRUCTIONS | S_ATTR_PURE_INSTRUCTIONS,
                )
            } else {
                ("__info", S_REGULAR)
            };
            put_name(buffer, section, name);
            put_name(buffer, section + 16, region.name);
            buffer.set_u64(section + 32, region.address);
            buffer.set_u64(section + 40, region.size_in_use);
            buffer.set_u32(section + 48, region.file_offset as u32);
            buffer.set_u32(section + 52, 0);
            buffer.set_u32(section + 56, 0);
            buffer.set_u32(section + 60, 0);
            buffer.set_u32(section + 64, flags);
        }
    }

    for (image, offset) in images.iter().zip(&layout.filesets) {
        let size = align(FILESET_ENTRY_COMMAND_LEN + image.id.len() as u64 + 1, 3);
        buffer.set_u32(*offset, LC_FILESET_ENTRY);
        buffer.set_u32(*offset + 4, size as u32);
        buffer.set_u64(*offset + 8, image.locations[0].vm_address);
        buffer.set_u64(*offset + 16, image.locations[0].file_offset);
        buffer.set_u32(*offset + 24, FILESET_ENTRY_COMMAND_LEN as u32);
        buffer.set_u32(*offset + 28, 0);
        let id = *offset + FILESET_ENTRY_COMMAND_LEN as usize;
        buffer.bytes[id..id + image.id.len()].copy_from_slice(image.id.as_bytes());
    }
    Ok(())
}

/// The new size of `__LINKEDIT` once it has been optimized and the fixups added.
pub fn update_linkedit_segment(buffer: &mut Buffer, layout: &HeaderLayout, regions: &Regions) {
    if let Some((_, offset)) = layout
        .segments
        .iter()
        .find(|(kind, _)| *kind == RegionKind::LinkEdit)
    {
        let size = regions.get(RegionKind::LinkEdit).size_in_use;
        buffer.set_u64(*offset + 32, size);
        buffer.set_u64(*offset + 48, size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_sections_are_counted() {
        assert_eq!(region_sections(RegionKind::PrelinkText), 1);
        assert_eq!(region_sections(RegionKind::ReadWrite), 0);
    }
}
