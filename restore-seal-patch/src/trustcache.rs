// Point the restore trust cache at the re-attested apfs_sealvolume. A v1 trust cache is a 24-byte
// header (version 1, a uuid, and the entry count) followed by 22-byte entries (a 20-byte cdhash and
// two trailing bytes), kept sorted. We swap the one entry that carries the old cdhash and re-sort.
// Ported from vphone-cli's RestoreTrustCacheSealPatcher (MIT). The trust cache lives outside APFS, so
// the caller feeds us its raw bytes and re-wraps the result (an IM4P) itself.

use crate::error::{Result, SealError};
use crate::raw::u32_le;

const HEADER_SIZE: usize = 24;
const ENTRY_SIZE: usize = 22;

/// Replace `old` with `new` in the trust cache and return the rebuilt, re-sorted bytes.
pub fn patch_trust_cache(data: &[u8], old: [u8; 20], new: [u8; 20]) -> Result<Vec<u8>> {
    if old == new {
        return Err(SealError::CdhashUnchanged);
    }
    if data.len() < HEADER_SIZE || u32_le(data, 0)? != 1 {
        return Err(SealError::NotATrustCache);
    }
    let count = u32_le(data, 20)? as usize;
    if HEADER_SIZE + count * ENTRY_SIZE != data.len() {
        return Err(SealError::NotATrustCache);
    }

    let mut entries: Vec<[u8; ENTRY_SIZE]> = Vec::with_capacity(count);
    let mut matches = 0;
    for index in 0..count {
        let start = HEADER_SIZE + index * ENTRY_SIZE;
        let mut entry = [0u8; ENTRY_SIZE];
        entry.copy_from_slice(&data[start..start + ENTRY_SIZE]);
        if entry[..20] == old {
            matches += 1;
            entry[..20].copy_from_slice(&new);
        }
        entries.push(entry);
    }
    if matches != 1 {
        return Err(SealError::TrustCacheMatches { found: matches });
    }
    entries.sort_unstable();

    let mut rebuilt = Vec::with_capacity(data.len());
    rebuilt.extend_from_slice(&data[..HEADER_SIZE]);
    for entry in &entries {
        rebuilt.extend_from_slice(entry);
    }
    Ok(rebuilt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trust_cache(cdhashes: &[[u8; 20]]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&1u32.to_le_bytes()); // version
        data.extend_from_slice(&[0u8; 16]); // uuid
        data.extend_from_slice(&(cdhashes.len() as u32).to_le_bytes());
        for cdhash in cdhashes {
            data.extend_from_slice(cdhash);
            data.extend_from_slice(&[0x01, 0x02]); // hash type / flags
        }
        data
    }

    #[test]
    fn replaces_one_and_resorts() {
        let old = [0x80u8; 20];
        let new = [0x10u8; 20]; // sorts before the others
        let a = [0x20u8; 20];
        let b = [0x90u8; 20];
        let cache = trust_cache(&[a, old, b]);
        let patched = patch_trust_cache(&cache, old, new).unwrap();

        // Same size, still three entries, header preserved.
        assert_eq!(patched.len(), cache.len());
        assert_eq!(&patched[..HEADER_SIZE], &cache[..HEADER_SIZE]);
        // Entries sorted ascending by cdhash: new(0x10), a(0x20), b(0x90).
        assert_eq!(patched[HEADER_SIZE..HEADER_SIZE + 20], new);
        assert_eq!(
            patched[HEADER_SIZE + ENTRY_SIZE..HEADER_SIZE + ENTRY_SIZE + 20],
            a
        );
        assert_eq!(
            patched[HEADER_SIZE + 2 * ENTRY_SIZE..HEADER_SIZE + 2 * ENTRY_SIZE + 20],
            b
        );
        // The trailing two bytes travel with the entry.
        assert_eq!(&patched[HEADER_SIZE + 20..HEADER_SIZE + 22], &[0x01, 0x02]);
    }

    #[test]
    fn a_missing_cdhash_is_an_error() {
        let cache = trust_cache(&[[0x20u8; 20], [0x90u8; 20]]);
        assert!(matches!(
            patch_trust_cache(&cache, [0x80u8; 20], [0x10u8; 20]),
            Err(SealError::TrustCacheMatches { found: 0 })
        ));
    }

    #[test]
    fn a_duplicate_cdhash_is_an_error() {
        let old = [0x80u8; 20];
        let cache = trust_cache(&[old, old]);
        assert!(matches!(
            patch_trust_cache(&cache, old, [0x10u8; 20]),
            Err(SealError::TrustCacheMatches { found: 2 })
        ));
    }

    #[test]
    fn a_non_v1_cache_is_rejected() {
        let mut cache = trust_cache(&[[0x20u8; 20]]);
        cache[0] = 2; // version 2
        assert!(matches!(
            patch_trust_cache(&cache, [0x20u8; 20], [0x10u8; 20]),
            Err(SealError::NotATrustCache)
        ));
    }
}
