// Ports FirmwarePatcher/Binary/TrustCache.swift: the payload of a static trust cache, versions 1
// and 2. Both start with a version, a UUID and an entry count (little endian) and list their
// entries sorted by CDHash:
//
//   version 1: cdhash[20] hash_type flags                              (22 bytes)
//   version 2: cdhash[20] hash_type flags constraint_category reserved (24 bytes)
//
// Apple's iOS trust caches (the OS and the System/App OS cryptexes) are version 2;
// `cryptexctl generate-trust-cache` writes version 1, which has no constraint category.
//
// NotPorted: `cdHashes(ofMachO:)`, which hashes each CodeDirectory of a Mach-O, is left for the
// code-signature porter — it needs the `CustomFirmwareMachOCodeSignature` parser that is not in
// this crate yet.

use crate::binary::buffer::u32_le;
use std::collections::{BTreeMap, BTreeSet};

pub const HEADER_SIZE: usize = 24;
pub const CDHASH_SIZE: usize = 20;

/// Flags that let an entry run before (`0x40`) and after (`0x80`) Restricted Execution Mode.
pub const RESTRICTED_EXECUTION_BOTH_PHASES: u8 = 0xC0;

#[derive(Debug, thiserror::Error)]
pub enum TrustCacheError {
    #[error("trust cache is {0} bytes, shorter than its header")]
    TooShort(usize),
    #[error("trust cache version {0} is neither 1 nor 2")]
    UnknownVersion(u32),
    #[error("trust cache size {size} does not match its {count} version {version} entries")]
    SizeMismatch {
        size: usize,
        count: usize,
        version: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub cd_hash: [u8; CDHASH_SIZE],
    pub hash_type: u8,
    pub flags: u8,
    /// The launch-constraint category; 0 is none, and the only value version 1 has.
    pub constraint_category: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustCache {
    pub version: u32,
    pub uuid: [u8; 16],
    pub entries: Vec<Entry>,
}

/// The bytes per entry of a trust cache version, or `None` for an unknown version.
pub fn entry_size(version: u32) -> Option<usize> {
    match version {
        1 => Some(22),
        2 => Some(24),
        _ => None,
    }
}

impl TrustCache {
    /// Parse a static trust-cache payload.
    pub fn parse(data: &[u8]) -> Result<TrustCache, TrustCacheError> {
        if data.len() < HEADER_SIZE {
            return Err(TrustCacheError::TooShort(data.len()));
        }
        let version = u32_le(data, 0).unwrap_or(0);
        let entry_size = entry_size(version).ok_or(TrustCacheError::UnknownVersion(version))?;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&data[4..20]);
        let count = u32_le(data, 20).unwrap_or(0) as usize;
        if HEADER_SIZE + count.saturating_mul(entry_size) != data.len() {
            return Err(TrustCacheError::SizeMismatch {
                size: data.len(),
                count,
                version,
            });
        }
        let entries = (0..count)
            .map(|index| {
                let offset = HEADER_SIZE + index * entry_size;
                let mut cd_hash = [0u8; CDHASH_SIZE];
                cd_hash.copy_from_slice(&data[offset..offset + CDHASH_SIZE]);
                Entry {
                    cd_hash,
                    hash_type: data[offset + 20],
                    flags: data[offset + 21],
                    constraint_category: if entry_size == 24 {
                        data[offset + 22]
                    } else {
                        0
                    },
                }
            })
            .collect();
        Ok(TrustCache {
            version,
            uuid,
            entries,
        })
    }

    /// The payload bytes, entries written in their current order.
    pub fn payload(&self) -> Vec<u8> {
        let entry_size = entry_size(self.version).unwrap_or(24);
        let mut data = Vec::with_capacity(HEADER_SIZE + self.entries.len() * entry_size);
        data.extend_from_slice(&self.version.to_le_bytes());
        data.extend_from_slice(&self.uuid);
        data.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for entry in &self.entries {
            data.extend_from_slice(&entry.cd_hash);
            data.push(entry.hash_type);
            data.push(entry.flags);
            if self.version == 2 {
                data.push(entry.constraint_category);
                data.push(0);
            }
        }
        data
    }

    /// Insert an entry, keeping the entries sorted by CDHash (then hash type) as Apple's caches
    /// are. A CDHash/hash-type pair already present is replaced, so inserting is idempotent.
    pub fn insert(&mut self, entry: Entry) {
        let key = |candidate: &Entry| (candidate.cd_hash, candidate.hash_type);
        match self
            .entries
            .binary_search_by(|candidate| key(candidate).cmp(&key(&entry)))
        {
            Ok(index) => self.entries[index] = entry,
            Err(index) => self.entries.insert(index, entry),
        }
    }

    /// This cache as version 2, every entry given the constraint category Apple's own caches give
    /// its CDHash: from `originals` directly, else inherited from an entry's pre-patch CDHashes in
    /// `inherited` when they all agree, else 0. Order, flags and UUID stay.
    pub fn with_constraint_categories(
        &self,
        originals: &[TrustCache],
        inherited: &BTreeMap<[u8; CDHASH_SIZE], Vec<[u8; CDHASH_SIZE]>>,
    ) -> TrustCache {
        let mut categories: BTreeMap<[u8; CDHASH_SIZE], u8> = BTreeMap::new();
        for original in originals {
            for entry in &original.entries {
                categories
                    .entry(entry.cd_hash)
                    .or_insert(entry.constraint_category);
            }
        }
        let category = |cd_hash: &[u8; CDHASH_SIZE]| -> u8 {
            if let Some(category) = categories.get(cd_hash) {
                return *category;
            }
            let previous: BTreeSet<u8> = inherited
                .get(cd_hash)
                .into_iter()
                .flatten()
                .filter_map(|hash| categories.get(hash).copied())
                .collect();
            if previous.len() == 1 {
                *previous.iter().next().expect("one element")
            } else {
                0
            }
        };
        TrustCache {
            version: 2,
            uuid: self.uuid,
            entries: self
                .entries
                .iter()
                .map(|entry| Entry {
                    constraint_category: category(&entry.cd_hash),
                    ..entry.clone()
                })
                .collect(),
        }
    }

    /// Every entry allowed in both Restricted Execution Mode phases, each (CDHash, hash type)
    /// once. A trusted darwinOS guest kills launchd if its entry has neither bit.
    pub fn allowing_both_restricted_execution_phases(&self) -> TrustCache {
        let mut seen: BTreeSet<([u8; CDHASH_SIZE], u8)> = BTreeSet::new();
        let entries = self
            .entries
            .iter()
            .filter(|entry| seen.insert((entry.cd_hash, entry.hash_type)))
            .map(|entry| Entry {
                flags: entry.flags | RESTRICTED_EXECUTION_BOTH_PHASES,
                ..entry.clone()
            })
            .collect();
        TrustCache {
            version: self.version,
            uuid: self.uuid,
            entries,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(byte: u8, category: u8) -> Entry {
        Entry {
            cd_hash: [byte; CDHASH_SIZE],
            hash_type: 2,
            flags: 0,
            constraint_category: category,
        }
    }

    #[test]
    fn round_trips_a_version_2_cache_and_inserts_sorted() {
        let cache = TrustCache {
            version: 2,
            uuid: [0xAB; 16],
            entries: vec![entry(0x10, 1), entry(0x30, 0)],
        };
        let parsed = TrustCache::parse(&cache.payload()).unwrap();
        assert_eq!(parsed, cache);

        let mut cache = parsed;
        cache.insert(entry(0x20, 0));
        assert_eq!(
            cache
                .entries
                .iter()
                .map(|e| e.cd_hash[0])
                .collect::<Vec<_>>(),
            [0x10, 0x20, 0x30]
        );
        // Re-inserting the same pair replaces, not duplicates.
        cache.insert(entry(0x20, 5));
        assert_eq!(cache.entries.len(), 3);

        let allowed = cache.allowing_both_restricted_execution_phases();
        assert!(allowed.entries.iter().all(|e| e.flags & 0xC0 == 0xC0));
    }

    #[test]
    fn rejects_a_bad_version_and_size() {
        assert!(matches!(
            TrustCache::parse(&[0u8; 24]),
            Err(TrustCacheError::UnknownVersion(0))
        ));
        assert!(matches!(
            TrustCache::parse(&[0u8; 8]),
            Err(TrustCacheError::TooShort(8))
        ));
    }
}
