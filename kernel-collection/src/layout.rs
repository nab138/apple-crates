// Derived from dyld-1378, kernel-collection-builder/AppCacheBuilder.cpp:
// assignSegmentRegionsAndOffsets (363), getRegionOrder (4408), allocateBuffer (4559),
// assignSegmentAddresses (1287). Licensed under the Apple Public Source License 2.0.

use crate::buffer::align;
use crate::error::{BuildError, Result};
use crate::image::{Image, Location, READ, READ_EXECUTE, READ_WRITE};
use crate::options::Layout;

pub const REGION_ALIGNMENT: u32 = 14;
/// `dyld_chained_starts_in_segment`, its first `page_start` included.
pub const STARTS_IN_SEGMENT_LEN: u64 = 24;
pub const FIXUPS_HEADER_LEN: u64 = 28;
pub const STARTS_IN_IMAGE_LEN: u64 = 8;
pub const FIXUPS_PAGE_SIZE: u64 = 16384;

/// The parts a collection is made of, in no particular order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegionKind {
    #[default]
    Header,
    PrelinkText,
    ReadExecute,
    TextBootExec,
    DataConst,
    LateConst,
    DataSptm,
    ReadWrite,
    PrelinkInfo,
    LinkEdit,
    /// The chained fixups, which live at the end of `__LINKEDIT`.
    Fixups,
}

const KINDS: [RegionKind; 11] = [
    RegionKind::Header,
    RegionKind::PrelinkText,
    RegionKind::ReadExecute,
    RegionKind::TextBootExec,
    RegionKind::DataConst,
    RegionKind::LateConst,
    RegionKind::DataSptm,
    RegionKind::ReadWrite,
    RegionKind::PrelinkInfo,
    RegionKind::LinkEdit,
    RegionKind::Fixups,
];

#[derive(Debug, Clone, Default)]
pub struct Region {
    pub name: &'static str,
    pub buffer_size: u64,
    pub size_in_use: u64,
    pub init_protection: i32,
    pub max_protection: i32,
    /// The address the region is linked at.
    pub address: u64,
    pub file_offset: u64,
    /// The segment command it becomes in the collection's header.
    pub index: usize,
}

#[derive(Debug, Clone)]
pub struct Regions {
    list: Vec<Region>,
    /// The size of what precedes `__LINKEDIT`'s symbols: the images' `__LINKINFO` segments.
    pub non_linkedit_read_only_size: u64,
    pub base_address: u64,
    pub header_size: u64,
    /// Everything that is not the header, in memory.
    pub buffer_size: u64,
}

impl Regions {
    pub fn get(&self, kind: RegionKind) -> &Region {
        &self.list[kind as usize]
    }

    pub fn get_mut(&mut self, kind: RegionKind) -> &mut Region {
        &mut self.list[kind as usize]
    }

    /// `forEachRegion`: the regions that are written to the file, in the order that hashes them.
    pub fn in_use(&self, has_prelink_info: bool) -> Vec<RegionKind> {
        let mut kinds = vec![RegionKind::Header, RegionKind::PrelinkText];
        let optional = [
            RegionKind::ReadExecute,
            RegionKind::TextBootExec,
            RegionKind::DataConst,
            RegionKind::LateConst,
            RegionKind::DataSptm,
            RegionKind::ReadWrite,
        ];
        kinds.extend(
            optional
                .iter()
                .filter(|kind| self.get(**kind).size_in_use != 0),
        );
        if has_prelink_info {
            kinds.push(RegionKind::PrelinkInfo);
        }
        kinds.push(RegionKind::LinkEdit);
        kinds
    }

    /// The order of the segment commands, which the chained fixups index.
    pub fn segment_order(&self, has_prelink_info: bool) -> Vec<RegionKind> {
        let mut kinds = vec![RegionKind::Header, RegionKind::PrelinkText];
        let optional = [
            RegionKind::DataConst,
            RegionKind::LateConst,
            RegionKind::DataSptm,
            RegionKind::ReadExecute,
            RegionKind::TextBootExec,
        ];
        kinds.extend(
            optional
                .iter()
                .filter(|kind| self.get(**kind).size_in_use != 0),
        );
        if has_prelink_info {
            kinds.push(RegionKind::PrelinkInfo);
        }
        if self.get(RegionKind::ReadWrite).size_in_use != 0 {
            kinds.push(RegionKind::ReadWrite);
        }
        kinds.push(RegionKind::LinkEdit);
        kinds
    }

    pub fn region_count(&self, has_prelink_info: bool) -> u64 {
        self.in_use(has_prelink_info).len() as u64
    }

    /// The header region's file size and everything after it.
    pub fn file_size(&self) -> u64 {
        let linkedit = self.get(RegionKind::LinkEdit);
        linkedit.file_offset + linkedit.size_in_use
    }
}

fn region(name: &'static str, init_protection: i32, max_protection: i32) -> Region {
    Region {
        name,
        init_protection,
        max_protection,
        ..Region::default()
    }
}

/// Segment names that live in `__DATA_CONST`-like regions rather than `__DATA`.
fn is_const_data(name: &str) -> bool {
    matches!(
        name,
        "__DATA_CONST" | "__PPLDATA_CONST" | "__LASTDATA_CONST" | "__LATE_CONST"
    )
}

fn minimum_alignment(image: &Image) -> u32 {
    // The kernel wants to be able to unmap its own segments, so they are page aligned.
    if image.is_kernel { 14 } else { 0 }
}

struct Packer<'a> {
    kind: RegionKind,
    /// Raise the alignment to this many bits, whatever the sections ask for.
    alignment_floor: u32,
    accepts: &'a dyn Fn(&Image, usize) -> bool,
}

/// Pack the segments `packer` accepts into a region, in the order of `order`.
fn pack(images: &mut [Image], order: &[usize], packer: &Packer) -> u64 {
    let mut offset = 0u64;
    for &image_index in order {
        let image = &mut images[image_index];
        for segment_index in 0..image.segments.len() {
            if !(packer.accepts)(image, segment_index) {
                continue;
            }
            let segment = &image.segments[segment_index];
            let minimum = minimum_alignment(image);
            let mut size_of_sections = segment.size_of_sections;
            // The auth stubs are dropped, so the segment ends after the last section left.
            if image.auth_stubs_obliterated {
                let removed = |ordinal: usize| image.section_is_obliterated(ordinal);
                let first_ordinal = image.segments[..segment_index]
                    .iter()
                    .map(|segment| segment.info.sections.len())
                    .sum::<usize>();
                let mut kept_end = None;
                let mut found_removed = false;
                for (position, section) in segment.info.sections.iter().enumerate() {
                    if removed(first_ordinal + position + 1) {
                        found_removed = true;
                    } else {
                        kept_end = Some(section.address + section.size - segment.info.vm_address);
                    }
                }
                if found_removed {
                    size_of_sections = kept_end.unwrap_or(0);
                }
            }
            let copy_size = u64::from(segment.info.file_size as u32).min(size_of_sections);
            let mut destination_size = align(size_of_sections, minimum);
            let mut copy = copy_size;
            if segment.info.name == "__CTF" && packer.kind == RegionKind::PrelinkText {
                // __CTF is not mapped in to the kernel, so it is removed from the final binary.
                copy = 0;
                destination_size = 0;
            }
            offset = align(offset, segment.max_alignment.max(packer.alignment_floor));
            offset = align(offset, minimum);
            let source_offset = segment.info.file_offset as usize;
            image.locations[segment_index] = Location {
                region: packer.kind,
                buffer_offset: offset as usize,
                vm_address: offset,
                file_offset: offset,
                size: destination_size,
                file_size: copy,
                copy_size: copy,
                source_offset,
            };
            offset += destination_size;
        }
    }
    offset
}

/// `assignSegmentRegionsAndOffsets` and the sizing half of `allocateBuffer`: where every
/// segment of every image goes, and how big the header is. Segment offsets are relative to
/// their region until `assign_addresses`.
pub fn assign_segments(
    images: &mut [Image],
    layout: Layout,
    prelink_info_size: u64,
) -> Result<Regions> {
    images.iter_mut().for_each(|image| {
        image.locations = vec![Location::default(); image.segments.len()];
    });
    let kernel_index = images
        .iter()
        .position(|image| image.is_kernel)
        .ok_or_else(|| BuildError::Layout("there is no kernel to link".to_string()))?;
    let base_address = images[kernel_index].preferred_load_address();
    if images.iter().any(|image| {
        image
            .segments
            .iter()
            .any(|segment| segment.info.name == "__HIB")
    }) {
        return Err(BuildError::Unsupported("a __HIB segment".to_string()));
    }

    let mut list: Vec<Region> = KINDS.iter().map(|_| Region::default()).collect();
    list[RegionKind::Header as usize] = region("__TEXT", READ, READ);
    list[RegionKind::PrelinkText as usize] = region("__PRELINK_TEXT", READ, READ);
    list[RegionKind::ReadExecute as usize] = region("__TEXT_EXEC", READ_EXECUTE, READ_EXECUTE);
    list[RegionKind::TextBootExec as usize] =
        region("__TEXT_BOOT_EXEC", READ_EXECUTE, READ_EXECUTE);
    list[RegionKind::DataConst as usize] = region("__DATA_CONST", READ, READ);
    list[RegionKind::LateConst as usize] = region("__LATE_CONST", READ, READ);
    list[RegionKind::DataSptm as usize] = region("__DATA_SPTM", READ, READ);
    list[RegionKind::ReadWrite as usize] = region("__DATA", READ_WRITE, READ_WRITE);
    list[RegionKind::PrelinkInfo as usize] = region("__PRELINK_INFO", READ_WRITE, READ_WRITE);
    list[RegionKind::LinkEdit as usize] = region("__LINKEDIT", READ, READ);
    list[RegionKind::Fixups as usize] = region("__FIXUPS", READ, READ);

    let all: Vec<usize> = (0..images.len()).collect();

    // __TEXT segments with r/o permissions
    let size = pack(
        images,
        &all,
        &Packer {
            kind: RegionKind::PrelinkText,
            alignment_floor: 4,
            accepts: &|image, index| {
                let segment = &image.segments[index].info;
                segment.init_protection == READ
                    && !is_const_data(&segment.name)
                    && segment.name != "__LINKEDIT"
                    && segment.name != "__LINKINFO"
            },
        },
    );
    list[RegionKind::PrelinkText as usize].buffer_size = align(size, REGION_ALIGNMENT);

    // __TEXT_EXEC: keep xnu's code at the end, close to __TEXT_BOOT_EXEC, in a kernel-last layout.
    let mut text_order = all.clone();
    if layout == Layout::KernelLast {
        // A stable partition: the kexts first, then the kernel.
        let (kexts, kernel): (Vec<usize>, Vec<usize>) = text_order
            .iter()
            .partition(|index| images[**index].is_kext());
        text_order = kexts.into_iter().chain(kernel).collect();
    }
    let size = pack(
        images,
        &text_order,
        &Packer {
            kind: RegionKind::ReadExecute,
            alignment_floor: 4,
            accepts: &|image, index| {
                let segment = &image.segments[index].info;
                segment.init_protection == READ_EXECUTE
                    && !(segment.name == "__TEXT_BOOT_EXEC" && image.is_kernel)
            },
        },
    );
    list[RegionKind::ReadExecute as usize].buffer_size = align(size, REGION_ALIGNMENT);

    // __TEXT_BOOT_EXEC, xnu only
    let size = pack(
        images,
        &all,
        &Packer {
            kind: RegionKind::TextBootExec,
            alignment_floor: 4,
            accepts: &|image, index| {
                let segment = &image.segments[index].info;
                image.is_kernel
                    && segment.name == "__TEXT_BOOT_EXEC"
                    && segment.init_protection == READ_EXECUTE
            },
        },
    );
    list[RegionKind::TextBootExec as usize].buffer_size = align(size, REGION_ALIGNMENT);

    let size = pack(
        images,
        &all,
        &Packer {
            kind: RegionKind::DataConst,
            alignment_floor: 0,
            accepts: &|image, index| {
                let segment = &image.segments[index].info;
                segment.init_protection & READ_EXECUTE & !READ == 0
                    && matches!(
                        segment.name.as_str(),
                        "__DATA_CONST" | "__PPLDATA_CONST" | "__LASTDATA_CONST"
                    )
            },
        },
    );
    list[RegionKind::DataConst as usize].buffer_size = align(size, REGION_ALIGNMENT);

    let size = pack(
        images,
        &all,
        &Packer {
            kind: RegionKind::LateConst,
            alignment_floor: 0,
            accepts: &|image, index| {
                let segment = &image.segments[index].info;
                segment.init_protection & (READ_EXECUTE & !READ) == 0
                    && segment.name == "__LATE_CONST"
            },
        },
    );
    list[RegionKind::LateConst as usize].buffer_size = align(size, REGION_ALIGNMENT);

    let size = pack(
        images,
        &all,
        &Packer {
            kind: RegionKind::DataSptm,
            alignment_floor: 0,
            accepts: &|image, index| {
                let segment = &image.segments[index].info;
                segment.init_protection & (READ_EXECUTE & !READ) == 0
                    && segment.name == "__DATA_SPTM"
            },
        },
    );
    list[RegionKind::DataSptm as usize].buffer_size = align(size, REGION_ALIGNMENT);

    // __DATA* segments. __DATA_SPTM is writable in the kernel, so this one takes it from
    // the region above, which keeps the space it reserved: that is how Apple's builder behaves.
    let size = pack(
        images,
        &all,
        &Packer {
            kind: RegionKind::ReadWrite,
            alignment_floor: 0,
            accepts: &|image, index| {
                let segment = &image.segments[index].info;
                segment.init_protection == READ_WRITE && !is_const_data(&segment.name)
            },
        },
    );
    list[RegionKind::ReadWrite as usize].buffer_size = align(size, REGION_ALIGNMENT);

    for region_kind in [
        RegionKind::PrelinkText,
        RegionKind::ReadExecute,
        RegionKind::TextBootExec,
        RegionKind::DataConst,
        RegionKind::LateConst,
        RegionKind::DataSptm,
        RegionKind::ReadWrite,
    ] {
        let entry = &mut list[region_kind as usize];
        entry.size_in_use = entry.buffer_size;
    }

    // __PRELINK_INFO
    if prelink_info_size != 0 {
        let entry = &mut list[RegionKind::PrelinkInfo as usize];
        entry.buffer_size = align(prelink_info_size, REGION_ALIGNMENT);
        entry.size_in_use = entry.buffer_size;
    }

    // __LINKINFO regardless of the split info, then __LINKEDIT
    let mut offset = 0u64;
    for image in images.iter_mut() {
        for segment_index in 0..image.segments.len() {
            let segment = &image.segments[segment_index];
            if segment.info.init_protection != READ || segment.info.name != "__LINKINFO" {
                continue;
            }
            offset = align(offset, segment.max_alignment.max(12));
            let copy = u64::from(segment.info.file_size as u32).min(segment.size_of_sections);
            let source_offset = segment.info.file_offset as usize;
            image.locations[segment_index] = Location {
                region: RegionKind::LinkEdit,
                buffer_offset: offset as usize,
                vm_address: offset,
                file_offset: offset,
                size: align(segment.size_of_sections, 12),
                file_size: copy,
                copy_size: copy,
                source_offset,
            };
            offset += image.locations[segment_index].size;
        }
    }
    offset = align(offset, REGION_ALIGNMENT);
    let non_linkedit_read_only_size = offset;
    for image in images.iter_mut() {
        for segment_index in 0..image.segments.len() {
            let segment = &image.segments[segment_index];
            if segment.info.init_protection != READ || segment.info.name != "__LINKEDIT" {
                continue;
            }
            offset = align(offset, segment.max_alignment.max(12));
            let copy = u64::from(segment.info.file_size as u32);
            // The function starts may grow when the code moves out of __TEXT.
            let extra_linkedit_space = 16;
            let source_offset = segment.info.file_offset as usize;
            image.locations[segment_index] = Location {
                region: RegionKind::LinkEdit,
                buffer_offset: offset as usize,
                vm_address: offset,
                file_offset: offset,
                size: align(copy + extra_linkedit_space, 12),
                file_size: copy + extra_linkedit_space,
                copy_size: copy,
                source_offset,
            };
            offset += image.locations[segment_index].size;
        }
    }
    let linkedit = &mut list[RegionKind::LinkEdit as usize];
    linkedit.buffer_size = align(offset, REGION_ALIGNMENT);
    linkedit.size_in_use = linkedit.buffer_size;

    if let Some(unplaced) = images.iter().find_map(|image| {
        image
            .segments
            .iter()
            .zip(&image.locations)
            .find(|(_, location)| location.region == RegionKind::Header)
            .map(|(segment, _)| format!("{} of {}", segment.info.name, image.id))
    }) {
        return Err(BuildError::Layout(format!("no region takes {unplaced}")));
    }

    let mut regions = Regions {
        list,
        non_linkedit_read_only_size,
        base_address,
        header_size: 0,
        buffer_size: 0,
    };

    // The space for the chained fixups and, in the end, the classic relocations
    let has_prelink_info = prelink_info_size != 0;
    let mut page_starts_bytes = 0;
    for kind in [
        RegionKind::DataConst,
        RegionKind::LateConst,
        RegionKind::DataSptm,
        RegionKind::ReadWrite,
    ] {
        let entry = regions.get(kind);
        if entry.size_in_use != 0 {
            page_starts_bytes += STARTS_IN_SEGMENT_LEN + 2 * (entry.buffer_size / FIXUPS_PAGE_SIZE);
        }
    }
    if page_starts_bytes != 0 {
        let chained = page_starts_bytes
            + FIXUPS_HEADER_LEN
            + STARTS_IN_IMAGE_LEN
            + 4 * regions.region_count(has_prelink_info);
        let fixups = regions.get_mut(RegionKind::Fixups);
        fixups.buffer_size = align(align(chained, 3), REGION_ALIGNMENT);
        fixups.size_in_use = fixups.buffer_size;
    }

    Ok(regions)
}

/// `allocateBuffer`: the addresses of the regions, in memory and in the file.
pub fn assign_addresses(
    regions: &mut Regions,
    header_size: u64,
    has_prelink_info: bool,
) -> Result<()> {
    regions.header_size = align(header_size, REGION_ALIGNMENT);
    {
        let header_size = regions.header_size;
        let header = regions.get_mut(RegionKind::Header);
        header.buffer_size = header_size;
        header.size_in_use = header_size;
        header.file_offset = 0;
    }
    // VM order and file order only differ when __HIB or the auxiliary collections are involved.
    let mut order = vec![
        RegionKind::Header,
        RegionKind::PrelinkText,
        RegionKind::DataConst,
        RegionKind::LateConst,
        RegionKind::DataSptm,
        RegionKind::ReadExecute,
        RegionKind::TextBootExec,
    ];
    if has_prelink_info {
        order.push(RegionKind::PrelinkInfo);
    }
    order.push(RegionKind::ReadWrite);
    order.push(RegionKind::LinkEdit);
    order.push(RegionKind::Fixups);

    let mut address = regions.base_address;
    let mut file_offset = 0u64;
    for kind in order {
        let entry = regions.get_mut(kind);
        let skip = matches!(
            kind,
            RegionKind::DataConst
                | RegionKind::LateConst
                | RegionKind::DataSptm
                | RegionKind::ReadExecute
                | RegionKind::TextBootExec
                | RegionKind::ReadWrite
                | RegionKind::Fixups
        ) && entry.size_in_use == 0;
        if skip {
            continue;
        }
        address = align(address, REGION_ALIGNMENT);
        file_offset = align(file_offset, REGION_ALIGNMENT);
        entry.address = address;
        entry.file_offset = file_offset;
        address += entry.buffer_size;
        file_offset += entry.buffer_size;
        address = align(address, REGION_ALIGNMENT);
        file_offset = align(file_offset, REGION_ALIGNMENT);
    }
    regions.buffer_size = address - regions.base_address;
    let limit = 1u64 << 30;
    if regions.header_size + regions.buffer_size >= limit {
        return Err(BuildError::Layout(format!(
            "the collection is {} bytes, past the 1 GiB the fixup format can address",
            regions.header_size + regions.buffer_size
        )));
    }
    Ok(())
}

/// `assignSegmentAddresses`: turn the offsets in regions into addresses and buffer offsets.
pub fn assign_segment_addresses(images: &mut [Image], regions: &Regions) {
    for image in images.iter_mut() {
        for location in image.locations.iter_mut() {
            let region = regions.get(location.region);
            location.buffer_offset += (region.address - regions.base_address) as usize;
            location.vm_address += region.address;
            location.file_offset += region.file_offset;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_are_listed_in_order() {
        let mut list: Vec<Region> = KINDS.iter().map(|_| Region::default()).collect();
        list[RegionKind::DataConst as usize].size_in_use = 0x4000;
        let regions = Regions {
            list,
            non_linkedit_read_only_size: 0,
            base_address: 0,
            header_size: 0,
            buffer_size: 0,
        };
        assert_eq!(
            regions.in_use(true),
            vec![
                RegionKind::Header,
                RegionKind::PrelinkText,
                RegionKind::DataConst,
                RegionKind::PrelinkInfo,
                RegionKind::LinkEdit
            ]
        );
        assert_eq!(regions.region_count(false), 4);
    }
}
