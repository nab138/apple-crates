// Derived from dyld-1378, kernel-collection-builder/AppCacheBuilder.cpp: removeStubs (311),
// parseStubs (327), getAuthStubTargets and rewriteRemovedStubs (5572-5758), fipsSign (5760).
// Licensed under the Apple Public Source License 2.0, see ../LICENSE.

use crate::buffer::Buffer;
use crate::error::{BuildError, Result};
use crate::image::Image;
use hmac::{Hmac, KeyInit, Mac};
use macho::{DYLD_CACHE_ADJ_V2_ARM64_BR26, S_SYMBOL_STUBS};
use sha2::Sha256;
use std::collections::BTreeMap;

const B_128_MEG_LIMIT: i64 = 0x07ff_ffff;

/// `parseStubs`: find the kexts whose `__auth_stubs` can go, because it ends `__TEXT_EXEC`
/// and holds 16 byte stubs. Nothing is removed if a kext uses the sanitizer coverage gate.
pub fn parse_stubs(images: &mut [Image]) {
    let has_sancov_gate = images.iter().any(|image| {
        image
            .sections
            .iter()
            .any(|section| section.segment_name == "__DATA" && section.name == "__sancov_gate")
    });
    if has_sancov_gate {
        return;
    }
    for image in images.iter_mut() {
        let mut last_was_auth_stubs = false;
        for section in image
            .sections
            .iter()
            .filter(|section| section.segment_name == "__TEXT_EXEC")
        {
            last_was_auth_stubs = section.name == "__auth_stubs"
                && section.section_type() == S_SYMBOL_STUBS
                && section.reserved2 == 16;
        }
        image.auth_stubs_obliterated = last_was_auth_stubs;
    }
}

/// Where each section of the copy of `image` in the collection is: its address and its
/// offset in the buffer, indexed by section ordinal (0 is the header).
fn section_layout(image: &Image, buffer: &Buffer) -> (Vec<u64>, Vec<usize>) {
    let header = image.locations[0].buffer_offset;
    let mut addresses = vec![image.locations[0].vm_address];
    let mut offsets = vec![header];
    let mut command = header + 32;
    let mut segment_index = 0;
    for _ in 0..buffer.u32(header + 16) {
        if buffer.u32(command) == macho::LC_SEGMENT_64 {
            let segment_address = buffer.u64(command + 24);
            for index in 0..buffer.u32(command + 64) as usize {
                let section = command + 72 + index * 80;
                let address = buffer.u64(section + 32);
                addresses.push(address);
                offsets.push(
                    image.locations[segment_index].buffer_offset
                        + (address - segment_address) as usize,
                );
            }
            segment_index += 1;
        }
        command += buffer.u32(command + 4) as usize;
    }
    (addresses, offsets)
}

/// `rewriteRemovedStubs`: calls through the removed stubs branch to what the stubs jumped to.
pub fn rewrite_removed_stubs(images: &[Image], buffer: &mut Buffer) -> Result<()> {
    for image in images.iter().filter(|image| image.auth_stubs_obliterated) {
        let stub_section = match image.auth_stubs_section {
            Some(section) => section,
            None => continue,
        };
        let (addresses, offsets) = section_layout(image, buffer);
        let fail = |reason: String| BuildError::Fixup {
            image: image.id.clone(),
            reason,
        };
        // The target of a stub is in the auth_got slot the stub loads from.
        let mut targets: BTreeMap<u64, u64> = BTreeMap::new();
        for reference in image
            .split_references
            .iter()
            .filter(|reference| reference.from_section as usize == stub_section)
        {
            let stub_address = addresses[stub_section] + (reference.from_offset & !0xf);
            let slot = offsets[reference.to_section as usize] + reference.to_offset as usize;
            targets.insert(stub_address, buffer.u64(slot));
        }
        for reference in image
            .split_references
            .iter()
            .filter(|reference| reference.to_section as usize == stub_section)
        {
            let from = reference.from_section as usize;
            let instruction_offset = offsets[from] + reference.from_offset as usize;
            let instruction_address = addresses[from] + reference.from_offset;
            let stub_address = addresses[stub_section] + reference.to_offset;
            let target = *targets.get(&stub_address).ok_or_else(|| {
                fail(format!(
                    "no stub at {stub_address:#x} for the branch at {instruction_address:#x}"
                ))
            })?;
            if reference.kind != DYLD_CACHE_ADJ_V2_ARM64_BR26 {
                return Err(fail(format!(
                    "a reference of kind {} to a stub",
                    reference.kind
                )));
            }
            let instruction = buffer.u32(instruction_offset);
            if instruction & 0x7c00_0000 != 0x1400_0000 {
                return Err(fail(format!("{instruction:#x} is not a branch to a stub")));
            }
            let delta = target.wrapping_sub(instruction_address) as i64;
            if delta > -B_128_MEG_LIMIT && delta < B_128_MEG_LIMIT {
                buffer.set_u32(
                    instruction_offset,
                    instruction & 0xfc00_0000 | ((delta >> 2) & 0x03ff_ffff) as u32,
                );
            } else {
                return Err(fail(format!("a branch to {target:#x} is out of reach")));
            }
        }
    }
    Ok(())
}

/// `fipsSign`: corecrypto seals its code with an HMAC-SHA256 keyed by a zero byte.
pub fn fips_sign(images: &[Image], buffer: &mut Buffer) -> Result<bool> {
    let image = match images
        .iter()
        .find(|image| image.id == "com.apple.kec.corecrypto")
    {
        Some(image) => image,
        None => return Ok(false),
    };
    let (_, offsets) = section_layout(image, buffer);
    let find = |segment: &str, name: &str| {
        image
            .sections
            .iter()
            .position(|section| section.segment_name == segment && section.name == name)
            .map(|index| (offsets[index + 1], image.sections[index].size as usize))
    };
    let store = match find("__TEXT", "__fips_hmacs") {
        Some((offset, size)) if size >= 32 => offset,
        _ => return Ok(false),
    };
    let (text, size) = match find("__TEXT", "__text").or_else(|| find("__TEXT_EXEC", "__text")) {
        Some(text) => text,
        None => return Ok(false),
    };
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&[0])
        .map_err(|_| BuildError::Overflow("the FIPS key".to_string()))?;
    mac.update(&buffer.bytes[text..text + size]);
    let digest = mac.finalize().into_bytes();
    buffer.bytes[store..store + 32].copy_from_slice(&digest);
    Ok(true)
}
