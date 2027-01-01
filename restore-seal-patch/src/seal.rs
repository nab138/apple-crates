use std::path::Path;

use apfs_patch::{ApfsImage, ApfsWriter};

use crate::codedir;
use crate::error::{Result, SealError};
use crate::locate::{self, SHA3_256_4K_TYPE, SHA256_TYPE};
use crate::raw::u32_le;

/// Where apfs_sealvolume lives inside the restore ramdisk volume.
pub const SEALVOLUME_PATH: &str = "System/Library/Filesystems/apfs.fs/apfs_sealvolume";

/// The same-size byte edits that turn an apfs_sealvolume into its iOS 27 form, plus the cdhash change
/// the restore trust cache must follow.
pub struct SealPlan {
    /// `(file offset within apfs_sealvolume, replacement bytes)`. Every edit keeps the file's length.
    pub edits: Vec<(u64, Vec<u8>)>,
    pub old_cdhash: [u8; 20],
    pub new_cdhash: [u8; 20],
}

/// Result of patching the ramdisk copy of apfs_sealvolume.
pub struct SealOutcome {
    pub old_cdhash: [u8; 20],
    pub new_cdhash: [u8; 20],
}

/// Work out, from the apfs_sealvolume bytes alone, how to retype its root-hash algorithm to
/// sha3_256_4k and re-attest its code signature. Pure: it touches no image and keeps the file length.
pub fn plan_sealvolume_patch(sealvolume: &[u8]) -> Result<SealPlan> {
    let field = locate::hash_type_field(sealvolume)?;
    let current = u32_le(sealvolume, field)?;
    if current != SHA256_TYPE {
        return Err(SealError::AlreadyPatched {
            offset: field,
            value: current,
        });
    }

    let old_cdhash = codedir::primary_cdhash(sealvolume)?;
    let mut working = sealvolume.to_vec();
    let replacement = SHA3_256_4K_TYPE.to_le_bytes();
    working[field..field + 4].copy_from_slice(&replacement);

    let rehashes = codedir::reattest(&mut working, &[field])?;
    if rehashes.is_empty() {
        return Err(SealError::NoReattest);
    }
    let new_cdhash = codedir::primary_cdhash(&working)?;
    if new_cdhash == old_cdhash {
        return Err(SealError::CdhashUnchanged);
    }

    let mut edits = Vec::with_capacity(1 + rehashes.len());
    edits.push((field as u64, replacement.to_vec()));
    for (offset, hash) in rehashes {
        edits.push((offset as u64, hash));
    }
    Ok(SealPlan {
        edits,
        old_cdhash,
        new_cdhash,
    })
}

/// Apply the seal patch to the apfs_sealvolume inside an opened restore-ramdisk image, in place.
///
/// The image must be the *unwrapped* APFS container (the caller unwraps the RestoreRamDisk IM4P and
/// re-wraps it afterwards). Returns the cdhash change to carry into the restore trust cache with
/// [`crate::patch_trust_cache`].
pub fn patch_image(image: &mut ApfsImage, path: &str) -> Result<SealOutcome> {
    let map = image.resolve(path)?;
    let bytes = image.read_all(&map)?;
    let plan = plan_sealvolume_patch(&bytes)?;
    for (offset, replacement) in &plan.edits {
        image.write_range(&map, *offset, replacement)?;
    }
    Ok(SealOutcome {
        old_cdhash: plan.old_cdhash,
        new_cdhash: plan.new_cdhash,
    })
}

/// Apply the seal patch to the `apfs_sealvolume` inside the APFS container starting `base` bytes
/// into `image_path`.
///
/// Uncompressed files are edited in place by physical extent via [`patch_image`], leaving APFS
/// metadata untouched. `decmpfs`-compressed files (such as on cloudOS 26.4) are decompressed,
/// patched in memory, and written back as an uncompressed file via [`ApfsWriter`] into the
/// container's free space, preserving permission bits and the container's size.
pub fn patch_image_at(image_path: &Path, base: u64, path: &str) -> Result<SealOutcome> {
    let mut image = ApfsImage::open_at(image_path, base)?;
    let stat = image.stat(path)?;
    if !stat.compressed {
        return patch_image(&mut image, path);
    }

    let mut bytes = image.read_file(path)?;
    let plan = plan_sealvolume_patch(&bytes)?;
    for (offset, replacement) in &plan.edits {
        let start = *offset as usize;
        bytes[start..start + replacement.len()].copy_from_slice(replacement);
    }
    drop(image);

    let mut writer = ApfsWriter::open(image_path, base, 0)?;
    writer.create_file(path, &bytes, u32::from(stat.mode))?;
    writer.commit()?;
    Ok(SealOutcome {
        old_cdhash: plan.old_cdhash,
        new_cdhash: plan.new_cdhash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const TEXT: usize = 0x1000;
    const CSTRING: usize = 0x2000;
    const CONST: usize = 0x3000;
    const TEMPLATE: usize = 0x3040;
    const FIELD: usize = TEMPLATE + 24; // 0x3058
    const CODE_LIMIT: usize = 0x4000;
    const SIGNATURE: usize = 0x4000;

    fn put_u32_le(data: &mut [u8], at: usize, value: u32) {
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put_u64_le(data: &mut [u8], at: usize, value: u64) {
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn put_u32_be(data: &mut [u8], at: usize, value: u32) {
        data[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    // A synthetic apfs_sealvolume: the three sections the locator needs, the const options template
    // with a sha256 (1) hash field, the ADRP+ADD template-copy pattern and getopt anchor in __text,
    // and a SHA-256 code signature covering four pages. All section VMAs equal their file offsets, so
    // the arm64 target arithmetic resolves to file offsets directly.
    fn sealvolume() -> Vec<u8> {
        let mut data = vec![0u8; SIGNATURE + 192];

        // mach_header_64: magic, ncmds and sizeofcmds.
        put_u32_le(&mut data, 0, 0xFEED_FACF);
        put_u32_le(&mut data, 16, 3);
        put_u32_le(&mut data, 20, 232 + 152 + 16);

        // LC_SEGMENT_64 __TEXT with __text and __cstring.
        let seg = 32;
        put_u32_le(&mut data, seg, 0x19);
        put_u32_le(&mut data, seg + 4, 232);
        data[seg + 8..seg + 14].copy_from_slice(b"__TEXT");
        put_u32_le(&mut data, seg + 64, 2); // nsects
        let s0 = seg + 72;
        data[s0..s0 + 6].copy_from_slice(b"__text");
        data[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
        put_u64_le(&mut data, s0 + 32, TEXT as u64);
        put_u64_le(&mut data, s0 + 40, 0x400);
        put_u64_le(&mut data, s0 + 48, TEXT as u64);
        let s1 = s0 + 80;
        data[s1..s1 + 9].copy_from_slice(b"__cstring");
        data[s1 + 16..s1 + 22].copy_from_slice(b"__TEXT");
        put_u64_le(&mut data, s1 + 32, CSTRING as u64);
        put_u64_le(&mut data, s1 + 40, 0x200);
        put_u64_le(&mut data, s1 + 48, CSTRING as u64);

        // LC_SEGMENT_64 __DATA_CONST with __const.
        let seg2 = seg + 232;
        put_u32_le(&mut data, seg2, 0x19);
        put_u32_le(&mut data, seg2 + 4, 152);
        data[seg2 + 8..seg2 + 20].copy_from_slice(b"__DATA_CONST");
        put_u32_le(&mut data, seg2 + 64, 1);
        let s2 = seg2 + 72;
        data[s2..s2 + 7].copy_from_slice(b"__const");
        data[s2 + 16..s2 + 28].copy_from_slice(b"__DATA_CONST");
        put_u64_le(&mut data, s2 + 32, CONST as u64);
        put_u64_le(&mut data, s2 + 40, 0x200);
        put_u64_le(&mut data, s2 + 48, CONST as u64);

        // LC_CODE_SIGNATURE.
        let lc = seg2 + 152;
        put_u32_le(&mut data, lc, 0x1D);
        put_u32_le(&mut data, lc + 4, 16);
        put_u32_le(&mut data, lc + 8, SIGNATURE as u32);
        put_u32_le(&mut data, lc + 12, 192);

        // __text: the 8-instruction template copy at 0x1000, then the getopt ADRP+ADD at 0x1100.
        let template_copy: [u32; 8] = [
            0xD000_0008, // adrp x8, +0x2000  (page 0x3000 at pc 0x1000)
            0x9101_0108, // add  x8, x8, #0x40  -> 0x3040
            0xA940_0100, // ldp  .., [x8]
            0xA900_0280, // stp  .., [x20]
            0xA940_0100, // ldp  .., [x8]
            0xA900_0280, // stp  .., [x20]
            0xA940_0100, // ldp  .., [x8]
            0xA900_0280, // stp  .., [x20]
        ];
        for (index, word) in template_copy.iter().enumerate() {
            put_u32_le(&mut data, TEXT + index * 4, *word);
        }
        put_u32_le(&mut data, 0x1100, 0xB000_0000); // adrp x0, +0x1000 (page 0x2000 at pc 0x1100)
        put_u32_le(&mut data, 0x1104, 0x9100_8000); // add x0, x0, #0x20 -> 0x2020

        // __cstring: the two algorithm names and the getopt options string at 0x2020.
        data[CSTRING..CSTRING + 7].copy_from_slice(b"sha256\0");
        data[CSTRING + 0x10..CSTRING + 0x10 + 12].copy_from_slice(b"sha3_256_4k\0");
        let options = b"cynfhvds:o:pH:F:t:TM:R:V:I:D:PU:u:SfrE:XxLam\0";
        data[0x2020..0x2020 + options.len()].copy_from_slice(options);

        // __const: the 96-byte template with the sha256 (1) hash field at +24.
        put_u32_le(&mut data, FIELD, 1);

        // Four code slots over [0, 0x4000).
        let sb = SIGNATURE;
        put_u32_be(&mut data, sb, 0xFADE_0CC0);
        put_u32_be(&mut data, sb + 4, 192);
        put_u32_be(&mut data, sb + 8, 1);
        put_u32_be(&mut data, sb + 12, 0); // slot type 0
        put_u32_be(&mut data, sb + 16, 20); // CD at superblob + 20
        let cd = sb + 20;
        put_u32_be(&mut data, cd, 0xFADE_0C02);
        put_u32_be(&mut data, cd + 4, 172);
        put_u32_be(&mut data, cd + 8, 0x0002_0400);
        put_u32_be(&mut data, cd + 16, 44); // hashOffset
        put_u32_be(&mut data, cd + 28, 4); // nCodeSlots
        put_u32_be(&mut data, cd + 32, CODE_LIMIT as u32);
        data[cd + 36] = 32;
        data[cd + 37] = 2; // SHA-256
        data[cd + 39] = 12; // page log2
        for page in 0..4 {
            let slot = Sha256::digest(&data[page * 4096..(page + 1) * 4096]);
            data[cd + 44 + page * 32..cd + 44 + page * 32 + 32].copy_from_slice(&slot);
        }
        data
    }

    #[test]
    fn locates_flips_and_reattests() {
        let data = sealvolume();
        let plan = plan_sealvolume_patch(&data).unwrap();

        // Two edits: the hash-type field and the one re-attested code slot (page 3, holding __const).
        assert_eq!(plan.edits.len(), 2);
        assert_eq!(plan.edits[0], (FIELD as u64, vec![0x06, 0x01, 0x00, 0x00]));
        let slot3 = SIGNATURE + 20 + 44 + 3 * 32;
        assert_eq!(plan.edits[1].0, slot3 as u64);
        assert_eq!(plan.edits[1].1.len(), 32);
        assert_ne!(plan.old_cdhash, plan.new_cdhash);

        // Applying the edits yields exactly the fully re-attested binary.
        let mut patched = data.clone();
        for (offset, bytes) in &plan.edits {
            patched[*offset as usize..*offset as usize + bytes.len()].copy_from_slice(bytes);
        }
        let expected_slot3 = Sha256::digest(&patched[3 * 4096..4 * 4096]);
        assert_eq!(&patched[slot3..slot3 + 32], expected_slot3.as_slice());
    }

    #[test]
    fn refuses_an_already_patched_binary() {
        let mut data = sealvolume();
        put_u32_le(&mut data, FIELD, 0x106); // already sha3_256_4k
        // The slot for page 3 is now stale, but the locator still finds the field and we refuse.
        assert!(matches!(
            plan_sealvolume_patch(&data),
            Err(SealError::AlreadyPatched { .. })
        ));
    }
}
