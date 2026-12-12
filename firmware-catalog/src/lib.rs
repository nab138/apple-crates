//! What can be installed on a virtual device, and what is the default: the restore images Apple
//! offers for a device (its version catalog), the cloudOS images Apple publishes in the Private
//! Cloud Compute transparency log, and the licence each one is under.
//!
//! The libraries here build no HTTP client: callers pass theirs, and add
//! [`APPLE_ROOT_CA`] to it, which the transparency log's endpoints chain to. Everything comes from
//! Apple except the functions of [`appledb`], which ask AppleDB, an unofficial site, and are only
//! to be called when the user asks for it.

mod apple;
pub mod appledb;
mod cloud_os;
mod licence;
mod manifest;
mod select;

pub use apple::ios_images;
pub use cloud_os::{cloud_os_candidates, fetch_cloud_os_candidates, inspect_cloud_os};
pub use licence::{Licence, cloud_os_licence, ipsw_file_version, os_licence};
pub use manifest::{CloudOSInfo, ManifestError, cloud_os_info};
pub use select::{Selection, SelectionError, default_selection};
pub use transparency_log::pcc::ReleasesError;

/// What an image installs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    IOS,
    CloudOS,
}

/// Who says the image exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Apple,
    /// An unofficial list, asked only at the user's request.
    AppleDB,
    /// A file or address the user gave.
    Manual,
}

/// The checksum of an image, in hexadecimal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Digest {
    SHA1(String),
    SHA256(String),
}

/// The log's identity of a cloudOS image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PCCRelease {
    pub index: u64,
    /// For example `6C317.7`: the Private Cloud Compute build, not the cloudOS's own.
    pub build: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Image {
    pub kind: Kind,
    pub source: Source,
    /// For example `26.6.2`; for a cloudOS image, empty until its manifest is read.
    pub version: String,
    /// For example `23G90`.
    pub build: String,
    pub url: String,
    pub digest: Option<Digest>,
    pub size: Option<u64>,
    pub licence: Option<Licence>,
    /// Read from the image's own manifest.
    pub cloud_os: Option<CloudOSInfo>,
    pub pcc: Option<PCCRelease>,
}
