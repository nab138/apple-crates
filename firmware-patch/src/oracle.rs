// Compares our records with vphone-cli's (`--records-out`), the test oracle of the port.

use crate::record::{PatchRecord, records_from_json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The environment variable naming the oracle directory (`records-*.json`, `pristine/`, `catalog.json`).
pub const ORACLE_VARIABLE: &str = "FIRMWARE_PATCH_ORACLE";

#[derive(Debug, thiserror::Error)]
pub enum OracleError {
    #[error("Could not read the oracle file {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("Could not parse the oracle file {path}: {source}")]
    Parse {
        path: PathBuf,
        source: serde_json::Error,
    },
}

/// The oracle directory, when `FIRMWARE_PATCH_ORACLE` names one. Tests skip without it: the
/// inputs are Apple firmware, which no repository may carry.
pub fn oracle_directory() -> Option<PathBuf> {
    std::env::var_os(ORACLE_VARIABLE).map(PathBuf::from)
}

/// Reads a records JSON file.
pub fn load_records(path: &Path) -> Result<Vec<PatchRecord>, OracleError> {
    let json: Vec<u8> = std::fs::read(path).map_err(|source| OracleError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    records_from_json(&json).map_err(|source| OracleError::Parse {
        path: path.to_path_buf(),
        source,
    })
}

/// How one `(patchID, fileOffset)` site compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteComparison {
    /// Same original and patched bytes.
    Match,
    /// Both wrote the site, with different bytes.
    Differs {
        expected: PatchRecord,
        actual: PatchRecord,
    },
    /// The oracle wrote it, we did not.
    Missing(PatchRecord),
    /// We wrote it, the oracle did not.
    Extra(PatchRecord),
}

/// A record-by-record comparison, keyed by `(patchID, fileOffset)`.
#[derive(Debug, Clone, Default)]
pub struct OracleDiff {
    pub sites: BTreeMap<(String, usize), SiteComparison>,
}

impl OracleDiff {
    /// Compares `actual` (ours) against `expected` (vphone-cli's). Only the bytes are compared:
    /// the disassembly strings come from different Capstone releases.
    pub fn compare(expected: &[PatchRecord], actual: &[PatchRecord]) -> OracleDiff {
        let expected: BTreeMap<(String, usize), &PatchRecord> = keyed(expected);
        let actual: BTreeMap<(String, usize), &PatchRecord> = keyed(actual);
        let keys: BTreeSet<&(String, usize)> = expected.keys().chain(actual.keys()).collect();
        let sites = keys
            .into_iter()
            .map(|key| {
                let comparison = match (expected.get(key), actual.get(key)) {
                    (Some(want), Some(have))
                        if want.original_bytes == have.original_bytes
                            && want.patched_bytes == have.patched_bytes =>
                    {
                        SiteComparison::Match
                    }
                    (Some(want), Some(have)) => SiteComparison::Differs {
                        expected: (*want).clone(),
                        actual: (*have).clone(),
                    },
                    (Some(want), None) => SiteComparison::Missing((*want).clone()),
                    (None, Some(have)) => SiteComparison::Extra((*have).clone()),
                    (None, None) => unreachable!("a key comes from one of the two maps"),
                };
                (key.clone(), comparison)
            })
            .collect();
        OracleDiff { sites }
    }

    /// Only the sites whose patch ID is `id` or one of its `<id>.<sub>` records.
    pub fn for_patch(&self, id: &str) -> OracleDiff {
        OracleDiff {
            sites: self
                .sites
                .iter()
                .filter(|((patch_id, _), _)| covers(id, patch_id))
                .map(|(key, comparison)| (key.clone(), comparison.clone()))
                .collect(),
        }
    }

    pub fn is_match(&self) -> bool {
        self.sites
            .values()
            .all(|comparison| *comparison == SiteComparison::Match)
    }

    /// Counts of match, differs, missing and extra.
    pub fn counts(&self) -> (usize, usize, usize, usize) {
        self.sites.values().fold(
            (0, 0, 0, 0),
            |(matched, differs, missing, extra), site| match site {
                SiteComparison::Match => (matched + 1, differs, missing, extra),
                SiteComparison::Differs { .. } => (matched, differs + 1, missing, extra),
                SiteComparison::Missing(_) => (matched, differs, missing + 1, extra),
                SiteComparison::Extra(_) => (matched, differs, missing, extra + 1),
            },
        )
    }

    /// One line per site that is not a match, then the totals, for a test failure message.
    pub fn report(&self) -> String {
        let mut lines: Vec<String> = self
            .sites
            .iter()
            .filter_map(|((id, offset), comparison)| match comparison {
                SiteComparison::Match => None,
                SiteComparison::Differs { expected, actual } => Some(format!(
                    "differs {id} @ {offset:#x}: expected {} -> {}, got {} -> {}",
                    crate::record::hex(&expected.original_bytes),
                    crate::record::hex(&expected.patched_bytes),
                    crate::record::hex(&actual.original_bytes),
                    crate::record::hex(&actual.patched_bytes),
                )),
                SiteComparison::Missing(_) => Some(format!("missing {id} @ {offset:#x}")),
                SiteComparison::Extra(_) => Some(format!("extra   {id} @ {offset:#x}")),
            })
            .collect();
        let (matched, differs, missing, extra) = self.counts();
        lines.push(format!(
            "{matched} match, {differs} differ, {missing} missing, {extra} extra"
        ));
        lines.join("\n")
    }
}

/// Whether record `record` belongs to declaration `id`, as `VPhonePatchGate` decides it.
pub fn covers(id: &str, record: &str) -> bool {
    record == id
        || record
            .strip_prefix(id)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn keyed(records: &[PatchRecord]) -> BTreeMap<(String, usize), &PatchRecord> {
    // The same site is written once per patch ID; a second write of the same key would be an
    // upstream bug we would want to see, so the last one wins and the counts show it.
    records
        .iter()
        .map(|record| ((record.patch_id.clone(), record.file_offset), record))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, offset: usize, patched: &[u8]) -> PatchRecord {
        PatchRecord {
            after_disasm: String::new(),
            before_disasm: String::new(),
            component: "ibss".to_string(),
            file_offset: offset,
            original_bytes: vec![0; patched.len()],
            patch_description: String::new(),
            patch_id: id.to_string(),
            patched_bytes: patched.to_vec(),
            virtual_address: None,
        }
    }

    #[test]
    fn sorts_sites_into_the_four_outcomes() {
        let expected = [
            record("a", 0, b"x"),
            record("a.sub", 4, b"y"),
            record("b", 8, b"z"),
        ];
        let actual = [
            record("a", 0, b"x"),
            record("a.sub", 4, b"q"),
            record("c", 12, b"w"),
        ];
        let diff = OracleDiff::compare(&expected, &actual);
        assert_eq!(diff.counts(), (1, 1, 1, 1));
        assert!(!diff.is_match());
        assert_eq!(diff.for_patch("a").counts(), (1, 1, 0, 0));
        assert!(
            diff.for_patch("c")
                .sites
                .values()
                .all(|site| matches!(site, SiteComparison::Extra(_)))
        );
    }

    #[test]
    fn a_declaration_covers_only_its_own_records() {
        assert!(covers("kernel-boot-kcall10", "kernel-boot-kcall10"));
        assert!(covers("kernel-boot-kcall10", "kernel-boot-kcall10.sy_call"));
        assert!(!covers("kernel-boot-kcall10", "kernel-boot-kcall100"));
    }
}
