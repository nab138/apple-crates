// Derived from dyld-1378, kernel-collection-builder/AppCacheBuilder.cpp: writeFixups (3989) and
// generateUUID (5807). Licensed under the Apple Public Source License 2.0, see ../LICENSE.

use crate::buffer::{Buffer, align};
use crate::error::{BuildError, Result};
use crate::layout::{
    FIXUPS_HEADER_LEN, FIXUPS_PAGE_SIZE, REGION_ALIGNMENT, RegionKind, Regions,
    STARTS_IN_IMAGE_LEN, STARTS_IN_SEGMENT_LEN,
};
use crate::tracker::Tracker;
use byteorder::{ByteOrder, LittleEndian};
use macho::{
    DYLD_CHAINED_PTR_64_KERNEL_CACHE, DYLD_CHAINED_PTR_START_NONE, Fixup, PointerAuth,
    encode_pointer,
};
use sha2::{Digest, Sha256};

const DYLD_CHAINED_IMPORT: u32 = 1;
const STRIDE: u64 = 4;

struct SegmentFixups {
    kind: RegionKind,
    index: usize,
    address: u64,
    size_in_use: u64,
    pages_to_fix: u64,
}

/// `writeFixups` for a collection of one level: the chained fixups of the writable regions, put
/// at the end of `__LINKEDIT`. Returns the chained fixups' file offset and size.
pub fn write_fixups(
    buffer: &mut Buffer,
    regions: &mut Regions,
    tracker: &Tracker,
    has_prelink_info: bool,
) -> Result<Option<(u32, u32)>> {
    if regions.get(RegionKind::Fixups).size_in_use == 0 {
        return Ok(None);
    }
    let base = regions.base_address;
    let segment_count = regions.region_count(has_prelink_info);
    let mut segments = Vec::new();
    for kind in [
        RegionKind::DataConst,
        RegionKind::LateConst,
        RegionKind::DataSptm,
        RegionKind::ReadWrite,
    ] {
        let region = regions.get(kind);
        if region.size_in_use != 0 {
            segments.push(SegmentFixups {
                kind,
                index: region.index,
                address: region.address,
                size_in_use: region.size_in_use,
                pages_to_fix: region.buffer_size / FIXUPS_PAGE_SIZE,
            });
        }
    }

    let starts_in_image_len = STARTS_IN_IMAGE_LEN + 4 * segment_count;
    let mut out = vec![0u8; (FIXUPS_HEADER_LEN + starts_in_image_len) as usize];
    let starts_in_image = FIXUPS_HEADER_LEN as usize;
    LittleEndian::write_u32(&mut out[starts_in_image..], segment_count as u32);
    let mut covered = Vec::new();
    for segment in &segments {
        let starts_at = out.len();
        let starts_len = STARTS_IN_SEGMENT_LEN + 2 * segment.pages_to_fix;
        out.resize(out.len() + starts_len as usize, 0);
        // seg_info_offset[segment index] is relative to the dyld_chained_starts_in_image.
        LittleEndian::write_u32(
            &mut out[starts_in_image + 4 + 4 * segment.index..],
            (starts_at - starts_in_image) as u32,
        );
        let page_count = segment.size_in_use.div_ceil(FIXUPS_PAGE_SIZE);
        LittleEndian::write_u32(&mut out[starts_at..], starts_len as u32);
        LittleEndian::write_u16(&mut out[starts_at + 4..], FIXUPS_PAGE_SIZE as u16);
        LittleEndian::write_u16(&mut out[starts_at + 6..], DYLD_CHAINED_PTR_64_KERNEL_CACHE);
        LittleEndian::write_u64(&mut out[starts_at + 8..], segment.address - base);
        LittleEndian::write_u32(&mut out[starts_at + 16..], 0);
        LittleEndian::write_u16(&mut out[starts_at + 20..], page_count as u16);

        let segment_offset = (segment.address - base) as usize;
        covered.push((
            segment_offset,
            segment_offset + (segment.pages_to_fix * FIXUPS_PAGE_SIZE) as usize,
        ));
        for page in 0..page_count {
            let page_start = segment_offset + (page * FIXUPS_PAGE_SIZE) as usize;
            let mut page_start_field = DYLD_CHAINED_PTR_START_NONE;
            let mut last: Option<usize> = None;
            for &location in tracker
                .locations
                .range(page_start..page_start + FIXUPS_PAGE_SIZE as usize)
            {
                if !((location - page_start) as u64).is_multiple_of(STRIDE) {
                    return Err(BuildError::Fixup {
                        image: "the collection".to_string(),
                        reason: format!("the pointer at {location:#x} is not 4-byte aligned"),
                    });
                }
                match last {
                    Some(previous) => {
                        // The previous pointer was written with next = 0; link it to this one.
                        let next = ((location - previous) as u64 / STRIDE) as u32;
                        let raw = buffer.u64(previous);
                        buffer.set_u64(previous, raw | u64::from(next) << 51);
                        if next >= 1 << 12 {
                            return Err(BuildError::Overflow("a fixup chain link".to_string()));
                        }
                    }
                    None => page_start_field = (location - page_start) as u16,
                }
                last = Some(location);
                let mut target = buffer.u64(location);
                if let Some(high8) = tracker.high8.get(&location) {
                    target |= u64::from(*high8) << 56;
                }
                let offset = target.wrapping_sub(base);
                let auth: Option<PointerAuth> = tracker.auth.get(&location).copied();
                let fixup = Fixup::Rebase {
                    target: offset,
                    high8: 0,
                    cache_level: 0,
                    auth,
                };
                let raw = encode_pointer(DYLD_CHAINED_PTR_64_KERNEL_CACHE, &fixup, 0)?;
                buffer.set_u64(location, raw);
            }
            LittleEndian::write_u16(
                &mut out[starts_at + 22 + 2 * page as usize..],
                page_start_field,
            );
        }
        let _ = segment.kind;
    }
    if let Some(stray) = tracker.locations.iter().find(|location| {
        !covered
            .iter()
            .any(|(start, end)| **location >= *start && **location < *end)
    }) {
        return Err(BuildError::Fixup {
            image: "the collection".to_string(),
            reason: format!("the pointer at {stray:#x} is in no segment with fixups"),
        });
    }
    let imports_offset = out.len() as u32;
    LittleEndian::write_u32(&mut out[0..], 0);
    LittleEndian::write_u32(&mut out[4..], FIXUPS_HEADER_LEN as u32);
    LittleEndian::write_u32(&mut out[8..], imports_offset);
    LittleEndian::write_u32(&mut out[12..], imports_offset);
    LittleEndian::write_u32(&mut out[16..], 0);
    LittleEndian::write_u32(&mut out[20..], DYLD_CHAINED_IMPORT);
    LittleEndian::write_u32(&mut out[24..], 0);

    // The fixups go at the end of the optimized __LINKEDIT.
    let linkedit = regions.get(RegionKind::LinkEdit).clone();
    let end = (linkedit.address - base + linkedit.size_in_use) as usize;
    buffer.bytes[end..end + out.len()].copy_from_slice(&out);
    let file_offset = (linkedit.file_offset + linkedit.size_in_use) as u32;
    let size = out.len() as u32;
    let linkedit = regions.get_mut(RegionKind::LinkEdit);
    linkedit.size_in_use = align(
        linkedit.size_in_use + align(out.len() as u64, 3),
        REGION_ALIGNMENT,
    );
    linkedit.buffer_size = linkedit.size_in_use;
    // Zero the gap, in case there was unoptimized __LINKEDIT in it.
    let gap_start = end + out.len();
    let gap_end = (linkedit.address - base + linkedit.size_in_use) as usize;
    buffer.bytes[gap_start..gap_end].fill(0);
    Ok(Some((file_offset, size)))
}

/// `generateUUID`: the first 16 bytes of the SHA-256 of the regions in use.
pub fn collection_uuid(buffer: &Buffer, regions: &Regions, has_prelink_info: bool) -> [u8; 16] {
    let mut digest = Sha256::new();
    for kind in regions.in_use(has_prelink_info) {
        let region = regions.get(kind);
        let start = (region.address - regions.base_address) as usize;
        digest.update(&buffer.bytes[start..start + region.size_in_use as usize]);
    }
    let hash = digest.finalize();
    let mut uuid = [0; 16];
    uuid.copy_from_slice(&hash[..16]);
    uuid
}
