// Derived from vphone-cli's KDKRecoveryMetadata.swift (MIT, Lakr233), a port of ipsw#1372 at
// 7d81acd4b97e67c0a25b5ddc514ce2ad02e7d474 (MIT, blacktop): the references that sections of
// metadata hold.
use crate::bytes::{Bytes, Cursor, get_u32, get_u64};
use crate::error::{Result, malformed, unsupported};
use crate::image::Image;
use crate::recovery::{Recovery, Reference};
use std::collections::HashMap;

impl Recovery<'_> {
    pub(crate) fn metadata_references(&self, image: &Image) -> Result<Vec<Reference>> {
        let mut result = Vec::new();
        for section in image.sections() {
            match (section.segment_name.as_str(), section.name.as_str()) {
                ("__BOOTDATA", "__static_if") => {
                    let bytes = self.collection.read(section.size, section.address)?;
                    for offset in (0..bytes.len().saturating_sub(3)).step_by(16) {
                        let source = section.address + offset as u64;
                        let delta = i64::from(get_u32(bytes, offset) as i32);
                        result.push(Reference::new(3, source, source.wrapping_add(delta as u64)));
                    }
                }
                ("__TEXT", "__copyio_vectors") => {
                    let bytes = self.collection.read(section.size, section.address)?;
                    for offset in (0..bytes.len().saturating_sub(7)).step_by(8) {
                        result.push(Reference::new(
                            4,
                            section.address + offset as u64,
                            section.address.wrapping_add(get_u64(bytes, offset)),
                        ));
                    }
                }
                ("__TEXT", "__unwind_info") => {
                    let data = self.collection.read(section.size, section.address)?;
                    let bytes = Bytes { data };
                    bytes.check(0, 28)?;
                    let base = image.base_address();
                    let personality = bytes.u32(12)? as usize;
                    let personality_count = bytes.u32(16)? as usize;
                    for index in 0..personality_count {
                        let offset = personality + index * 4;
                        result.push(Reference::new(
                            12,
                            section.address + offset as u64,
                            base + u64::from(bytes.u32(offset)?),
                        ));
                    }
                    let index_offset = bytes.u32(20)? as usize;
                    let count = bytes.u32(24)? as usize;
                    let mut first_lsda = 0;
                    let mut last_lsda = 0;
                    for index in 0..count {
                        let offset = index_offset + index * 12;
                        let target =
                            base + u64::from(bytes.u32(offset)?) + u64::from(index == count - 1);
                        result.push(Reference::new(12, section.address + offset as u64, target));
                        last_lsda = bytes.u32(offset + 8)? as usize;
                        if index == 0 {
                            first_lsda = last_lsda;
                        }
                    }
                    for offset in (first_lsda..last_lsda).step_by(4) {
                        result.push(Reference::new(
                            12,
                            section.address + offset as u64,
                            base + u64::from(bytes.u32(offset)?),
                        ));
                    }
                }
                ("__TEXT", "__eh_frame") => {
                    let bytes = self.collection.read(section.size, section.address)?;
                    result.extend(eh_frame_references(bytes, section.address)?);
                }
                _ => {}
            }
        }
        Ok(result)
    }
}

/// Only CIE encodings and FDE initial locations are needed, not CFI execution. I respect the
/// CIE's pointer encoding instead of assuming sdata8.
fn eh_frame_references(bytes: &[u8], address: u64) -> Result<Vec<Reference>> {
    let mut cursor = Cursor::new(bytes);
    let mut encodings: HashMap<usize, u8> = HashMap::new();
    let mut result = Vec::new();
    while cursor.position < bytes.len() {
        let start = cursor.position;
        let length = cursor.u32()?;
        if length == 0 {
            break;
        } else if length == u32::MAX {
            return Err(unsupported("a 64-bit DWARF EH frame"));
        }
        let end = cursor.position + length as usize;
        if end > bytes.len() {
            return Err(malformed("an EH frame is truncated"));
        }
        let id_offset = cursor.position;
        let id = cursor.u32()?;
        if id == 0 {
            let version = cursor.u8()?;
            let augmentation = cursor.string()?;
            if version >= 4 && (cursor.u8()? != 8 || cursor.u8()? != 0) {
                return Err(unsupported("an EH address size"));
            }
            cursor.uleb()?;
            cursor.sleb()?;
            if version == 1 {
                cursor.u8()?;
            } else {
                cursor.uleb()?;
            }
            let mut encoding = 0;
            if !augmentation.is_empty() {
                if !augmentation.starts_with('z') {
                    return Err(unsupported("an EH augmentation"));
                }
                let size = cursor.uleb()? as usize;
                let augmentation_end = cursor.position + size;
                if augmentation_end > end {
                    return Err(malformed("an EH augmentation is truncated"));
                }
                for character in augmentation.chars().skip(1) {
                    match character {
                        'L' => {
                            cursor.u8()?;
                        }
                        'P' => {
                            let personality = cursor.u8()?;
                            encoded_pointer(&mut cursor, personality, address)?;
                        }
                        'R' => encoding = cursor.u8()?,
                        'S' | 'B' | 'G' => {}
                        other => return Err(unsupported(format!("the EH augmentation {other}"))),
                    }
                }
                if cursor.position != augmentation_end {
                    return Err(malformed("an EH augmentation size is wrong"));
                }
            }
            encodings.insert(start, encoding);
        } else {
            let cie = id_offset
                .checked_sub(id as usize)
                .ok_or_else(|| malformed("an FDE points before the section"))?;
            let encoding = *encodings
                .get(&cie)
                .ok_or_else(|| malformed("an FDE has no CIE"))?;
            let initial = encoded_pointer(&mut cursor, encoding, address)?;
            result.push(Reference::new(
                3,
                address + start as u64 + 4,
                address + cie as u64,
            ));
            // I keep the reference writer's ld64 split-info kind. Source locations are 64-bit on
            // the supported arm64 corpus.
            result.push(Reference::new(4, address + start as u64 + 8, initial));
        }
        if cursor.position > end {
            return Err(malformed("EH fields exceed their entry"));
        }
        cursor.position = end;
    }
    Ok(result)
}

fn encoded_pointer(cursor: &mut Cursor, encoding: u8, address: u64) -> Result<u64> {
    let field = address + cursor.position as u64;
    let value = match encoding & 0xf {
        0 | 4 | 12 => cursor.u64()?,
        1 => cursor.uleb()?,
        2 => u64::from(cursor.u16()?),
        3 => u64::from(cursor.u32()?),
        9 => cursor.sleb()? as u64,
        10 => i64::from(cursor.u16()? as i16) as u64,
        11 => i64::from(cursor.u32()? as i32) as u64,
        _ => return Err(unsupported(format!("the EH pointer encoding {encoding}"))),
    };
    match encoding & 0x70 {
        0 => Ok(value),
        0x10 => Ok(field.wrapping_add(value)),
        _ => Err(unsupported(format!(
            "the EH relative pointer encoding {encoding}"
        ))),
    }
}
