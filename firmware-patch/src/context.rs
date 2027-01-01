// Ports VPhonePatchKit/PatchSet/VPhoneVersion.swift and VPhonePatchGate.swift: what a patcher
// knows about the plan it runs under.

use std::collections::BTreeSet;
use std::fmt;

/// A `major.minor.patch` release, as `VPhoneVersion` parses `ProductVersion`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Version {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Version {
        Version {
            major,
            minor,
            patch,
        }
    }

    /// Parses "27", "26.4" or "18.6.2"; a missing component reads as 0, anything else is `None`.
    pub fn parse(text: &str) -> Option<Version> {
        let fields: Vec<&str> = text.split('.').collect();
        match fields.as_slice() {
            [] | [""] => None,
            fields if fields.len() <= 3 => {
                let parsed: Option<Vec<u32>> = fields
                    .iter()
                    .map(|field| field.parse::<u32>().ok())
                    .collect();
                parsed.map(|numbers| Version {
                    major: numbers[0],
                    minor: numbers.get(1).copied().unwrap_or(0),
                    patch: numbers.get(2).copied().unwrap_or(0),
                })
            }
            _ => None,
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.patch == 0 {
            write!(formatter, "{}.{}", self.major, self.minor)
        } else {
            write!(formatter, "{}.{}.{}", self.major, self.minor, self.patch)
        }
    }
}

/// Which patch records a patcher may write: `VPhonePatchGate`.
///
/// It answers about record identifiers (`kernel-boot-kcall10.sy_call`), which are finer than
/// declarations (`kernel-boot-kcall10`). A record no declaration covers applies, with a warning:
/// upstream fails open so that a gap in a manifest never changes the firmware silently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate {
    /// Every patch applies, as for a patcher built directly (upstream's tests and
    /// `patch-component`).
    Unrestricted,
    /// Only the enabled declarations apply.
    Plan {
        /// Declared identifiers, longest first, so a longer declaration wins over a prefix.
        declared: Vec<String>,
        enabled: BTreeSet<String>,
    },
}

impl Gate {
    /// A gate over these declarations, with these of them on.
    pub fn plan(
        declared: impl IntoIterator<Item = String>,
        enabled: impl IntoIterator<Item = String>,
    ) -> Gate {
        let mut declared: Vec<String> = declared.into_iter().collect();
        declared.sort_by(|left, right| right.len().cmp(&left.len()).then(left.cmp(right)));
        declared.dedup();
        Gate::Plan {
            declared,
            enabled: enabled.into_iter().collect(),
        }
    }

    /// Whether the patch declaring `identifier` is on (`isEnabled`).
    pub fn is_enabled(&self, identifier: &str) -> bool {
        match self {
            Gate::Unrestricted => true,
            Gate::Plan { enabled, .. } => enabled.contains(identifier),
        }
    }

    /// Whether a site emitting `record` should be written (`allows(record:)`).
    pub fn allows(&self, record: &str) -> bool {
        match self {
            Gate::Unrestricted => true,
            Gate::Plan { declared, enabled } => match declaration_covering(declared, record) {
                Some(owner) => enabled.contains(owner),
                None => true,
            },
        }
    }

    /// True when `record` applies only because no declaration covers it.
    pub fn is_undeclared(&self, record: &str) -> bool {
        match self {
            Gate::Unrestricted => false,
            Gate::Plan { declared, .. } => declaration_covering(declared, record).is_none(),
        }
    }

    /// `allowsReporting`: `allows`, logging an undeclared record as upstream prints it.
    pub fn allows_reporting(&self, record: &str, component: &str) -> bool {
        if self.is_undeclared(record) {
            log::warn!("{component}: {record} is declared by no patch set; applying it anyway");
        }
        let allowed = self.allows(record);
        if !allowed {
            log::debug!("{record}: off in this preset");
        }
        allowed
    }
}

fn declaration_covering<'lt>(declared: &'lt [String], record: &str) -> Option<&'lt str> {
    declared
        .iter()
        .find(|identifier| crate::oracle::covers(identifier, record))
        .map(String::as_str)
}

/// Everything a component patcher is told about the machine it patches for.
///
/// The pipeline fills it from the restore tree and the plan (`PatchPlan.plist`); a component
/// reads it and never the file system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    pub gate: Gate,
    /// The iPhone base whose userland is restored into the guest (`IOSBaseVersion`).
    pub ios_base: Option<Version>,
    /// The cloudOS whose kernel and boot chain run it (`CloudOSVersion`).
    pub cloud_os: Option<Version>,
    /// The guest's product type, such as `iPhone17,3`.
    pub product_type: Option<String>,
    /// The guest's board, such as `vphone600ap`; the restore's own board is `vresearch101ap`.
    pub board: Option<String>,
}

impl Context {
    /// What a patcher built directly gets: every patch on, no versions known.
    pub fn unrestricted() -> Context {
        Context {
            gate: Gate::Unrestricted,
            ios_base: None,
            cloud_os: None,
            product_type: None,
            board: None,
        }
    }

    /// Whether the patch declaring `identifier` is on.
    pub fn is_enabled(&self, identifier: &str) -> bool {
        self.gate.is_enabled(identifier)
    }

    /// Whether any record of these declarations could be written. A patch method that cannot
    /// write anything skips itself, which is what upstream's gate makes of it too.
    pub fn any_enabled(&self, identifiers: &[&str]) -> bool {
        identifiers
            .iter()
            .any(|identifier| self.gate.is_enabled(identifier))
    }

    pub fn ios_major(&self) -> Option<u32> {
        self.ios_base.map(|version| version.major)
    }

    pub fn cloud_os_major(&self) -> Option<u32> {
        self.cloud_os.map(|version| version.major)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versions_like_vphone() {
        assert_eq!(Version::parse("27"), Some(Version::new(27, 0, 0)));
        assert_eq!(Version::parse("26.4"), Some(Version::new(26, 4, 0)));
        assert_eq!(Version::parse("18.6.2"), Some(Version::new(18, 6, 2)));
        assert_eq!(Version::parse(""), None);
        assert_eq!(Version::parse("26.x"), None);
        assert_eq!(Version::parse("1.2.3.4"), None);
        assert_eq!(Version::new(26, 6, 2).to_string(), "26.6.2");
        assert_eq!(Version::new(27, 0, 0).to_string(), "27.0");
    }

    #[test]
    fn gate_fails_open_for_undeclared_records() {
        let gate = Gate::plan(
            [
                "kernel-boot-sandbox_mount_check".to_string(),
                "kernel-boot-sandbox_mount_check_mount".to_string(),
            ],
            ["kernel-boot-sandbox_mount_check".to_string()],
        );
        assert!(gate.allows("kernel-boot-sandbox_mount_check.ret"));
        // The longer declaration owns this record, and it is off.
        assert!(!gate.allows("kernel-boot-sandbox_mount_check_mount.ret"));
        assert!(gate.allows("kernel-boot-unknown"));
        assert!(gate.is_undeclared("kernel-boot-unknown"));
        assert!(Gate::Unrestricted.allows("anything"));
    }
}
