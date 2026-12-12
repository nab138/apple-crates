use crate::App;
use binary::Binary;
use macho::Dependency;
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use thiserror::Error;

mod binary;
mod deb;
mod inject;
mod read;
mod resolve;
#[cfg(test)]
mod tests;

pub use inject::*;
pub use read::{is_tweak, read};
pub use resolve::*;

// A tweak is a few megabytes; this is only there to stop a crafted package from filling memory.
const MAX_TWEAK_SIZE: u64 = 256 * 1024 * 1024;
const MAX_ENTRIES: usize = 20_000;
// Links in a package can point at links; past this many, I take it for a loop.
const MAX_LINK_DEPTH: usize = 8;
const FRAMEWORKS: &str = "Frameworks";

/// How tweaks reach the libraries they are injected next to.
const FRAMEWORKS_RPATH: &str = "@executable_path/Frameworks";
/// Where tweaks expect the Substrate API, and where it goes when a tweak provides it.
const SUBSTRATE_NAMES: [&str; 2] = ["CydiaSubstrate", "libsubstrate.dylib"];
const SUBSTRATE_PROVIDERS: [&str; 3] = ["CydiaSubstrate", "libsubstrate.dylib", "libellekit.dylib"];
const SUBSTRATE_INSTALL_NAME: &str = "@rpath/CydiaSubstrate.framework/CydiaSubstrate";
// Libraries in /usr/lib that iOS itself has. Anything else there comes from a jailbreak.
const SYSTEM_LIBRARY_PREFIXES: [&str; 22] = [
    "libSystem",
    "libobjc",
    "libc++",
    "libz.",
    "libsqlite3",
    "libxml2",
    "libiconv",
    "libbz2",
    "libcompression",
    "libMobileGestalt",
    "libnetwork",
    "libicucore",
    "libresolv",
    "libarchive",
    "liblzma",
    "libcharset",
    "libncurses",
    "libedit",
    "libbsm",
    "libpcap",
    "libboringssl",
    "libapple_nghttp2",
];
// A filter on one of these means any app.
const UNIVERSAL_FILTERS: [&str; 3] = [
    "com.apple.UIKit",
    "com.apple.Foundation",
    "com.apple.CoreFoundation",
];

#[derive(Debug, Error)]
pub enum Error {
    #[error("Cannot {action} {}: {source}", path.display())]
    IO {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("{} is not a .deb package, a .dylib or a .framework", .0.display())]
    Kind(PathBuf),
    #[error("Cannot read {} as a Debian package: {message}", path.display())]
    Package { path: PathBuf, message: String },
    #[error("{} is not a library that can be injected: {source}", path.display())]
    NotMachO { path: PathBuf, source: macho::Error },
    #[error("{} has no {executable}", path.display())]
    NoExecutable { path: PathBuf, executable: String },
    #[error("{} holds more than {} MB, which is more than a tweak needs", .0.display(), MAX_TWEAK_SIZE / 1_000_000)]
    TooLarge(PathBuf),
}

fn io_error(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> Error {
    let path = path.to_path_buf();
    move |source| Error::IO {
        action,
        path,
        source,
    }
}

/// A tweak already in the IPA: a library the executable loads from Frameworks, built to be installed
/// where jailbreaks keep tweaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncludedTweak {
    /// Relative to the Frameworks folder, such as `TwitchAdBlock.dylib`.
    pub file: String,
    /// How the executable loads it.
    pub load: Dependency,
    /// Where it was built to be installed, such as `/Library/MobileSubstrate/DynamicLibraries/X.dylib`.
    pub install_name: String,
}

impl IncludedTweak {
    pub fn name(&self) -> &str {
        let name = self.file.rsplit('/').next().unwrap_or(&self.file);
        name.strip_suffix(".dylib").unwrap_or(name)
    }
}

/// What signing does with a tweak the IPA already has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncludedChange {
    pub tweak: IncludedTweak,
    /// Removed by the user, or replaced by an added tweak with the same file.
    pub removed: bool,
    pub weak: bool,
}

/// The included tweaks with the user's changes, and with those an added tweak replaces removed.
pub fn included_changes(
    app: &App,
    overrides: &super::Overrides,
    added: &[Tweak],
) -> Vec<IncludedChange> {
    app.included_tweaks
        .iter()
        .map(|tweak| {
            let (removed, weak) = overrides.included_tweak(tweak);
            IncludedChange {
                tweak: tweak.clone(),
                removed: removed || replacement(tweak, added).is_some(),
                weak,
            }
        })
        .collect()
}

/// The added tweak that puts the same file in the app as `included`, if one does.
pub fn replacement<'t>(included: &IncludedTweak, added: &'t [Tweak]) -> Option<&'t Tweak> {
    added.iter().find(|tweak| {
        tweak
            .files
            .iter()
            .any(|file| file.destination == Path::new(&included.file))
    })
}

/// Where an executable's dependency is in the app's Frameworks folder, if it is there at all.
pub fn frameworks_file(dependency: &str) -> Option<&str> {
    [
        "@executable_path/Frameworks/",
        "@rpath/",
        "@loader_path/Frameworks/",
    ]
    .iter()
    .find_map(|prefix| dependency.strip_prefix(prefix))
}

/// Whether a library loaded from Frameworks is a tweak, by where it was built to be installed. The
/// Substrate API is a dependency of tweaks, not one itself.
pub fn is_tweak_install_name(install_name: &str) -> bool {
    let name = install_name.rsplit('/').next().unwrap_or_default();
    !SUBSTRATE_PROVIDERS.contains(&name)
        && [
            "/Library/MobileSubstrate/",
            "/var/jb/",
            "/usr/lib/TweakInject/",
            "/Library/Frameworks/",
        ]
        .iter()
        .any(|prefix| install_name.starts_with(prefix))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TweakKind {
    Library,
    Framework,
    Package,
}

impl TweakKind {
    pub fn label(self) -> &'static str {
        match self {
            TweakKind::Library => "Library",
            TweakKind::Framework => "Framework",
            TweakKind::Package => "Package",
        }
    }
}

/// A tweak read from disk, ready to inject.
#[derive(Clone)]
pub struct Tweak {
    pub kind: TweakKind,
    pub name: String,
    pub version: Option<String>,
    pub files: Vec<TweakFile>,
    /// What a package holds that isn't put in the app.
    pub left_out: Vec<String>,
}

impl Tweak {
    pub fn injected(&self) -> impl Iterator<Item = &TweakFile> {
        self.files.iter().filter(|file| file.injected)
    }
}

/// A file a tweak puts in the app's Frameworks folder.
#[derive(Clone)]
pub struct TweakFile {
    /// Relative to the Frameworks folder: `Tweak.dylib`, or `Kit.framework/Kit`.
    pub destination: PathBuf,
    pub contents: Vec<u8>,
    /// Loaded at launch, rather than only linked by another tweak.
    pub injected: bool,
    binary: Option<Binary>,
    filter: Option<Filter>,
}

impl TweakFile {
    fn install_name(&self) -> String {
        format!("@rpath/{}", self.destination.display())
    }

    /// Part of a copy of the Substrate API, which an app needs only once.
    fn is_substrate(&self) -> bool {
        SUBSTRATE_PROVIDERS.contains(&self.name())
            || self.destination.starts_with("CydiaSubstrate.framework")
    }

    fn name(&self) -> &str {
        self.destination
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
    }
}

/// A Substrate filter: the processes a tweak is meant for.
#[derive(Debug, Clone, Default)]
struct Filter {
    bundles: Vec<String>,
    executables: Vec<String>,
}
