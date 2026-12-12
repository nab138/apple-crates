// Acronyms stay upper-case, as in adi, grandslam and xcode.
#![allow(clippy::upper_case_acronyms)]

mod archive;
pub mod entitlements;
mod error;
mod executable;
mod icon;
mod info;
mod mode;
mod model;
mod read;
mod signing;
pub mod tweak;

pub use error::*;
pub use icon::IconError;
pub use info::{info_xml, parse_plist, read_info_plist};
pub use model::*;
pub use read::{is_ipa, read};
pub use signing::*;

pub(crate) const APP_GROUPS_ENTITLEMENT: &str = "com.apple.security.application-groups";

// Plists and icons are small; anything larger in an IPA is not what it claims to be.
pub(crate) const MAX_METADATA_SIZE: u64 = 16 * 1024 * 1024;
pub(crate) const MAX_EXECUTABLE_SIZE: u64 = 256 * 1024 * 1024;
// Real Info.plists and entitlements are a few levels deep, but plist recurses once
// per level and would overflow the stack on a crafted one.
pub(crate) const MAX_PLIST_DEPTH: usize = 32;

#[cfg(test)]
mod tests;
