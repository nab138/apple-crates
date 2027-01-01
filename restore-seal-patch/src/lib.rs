//! Offline iOS 27 APFS seal patch for a restore ramdisk, with no mount and no root.
//!
//! The restore ramdisk carries `System/Library/Filesystems/apfs.fs/apfs_sealvolume`, the Mach-O that
//! seals the System volume during a restore. On iOS 27 one 4-byte field in its const options
//! template must change from the sha256 root-hash algorithm (1) to sha3_256_4k (0x106); that edits a
//! page inside an executable mapping, so the CodeDirectory slot hashes covering it are re-attested,
//! which changes the Mach-O's cdhash, which the restore trust cache (a separate component, outside
//! APFS) must then point at.
//!
//! The restore ramdisk volume is not sealed, so editing a file's data needs no APFS integrity
//! update: uncompressed files are overwritten in place where their extents physically sit, while
//! `decmpfs`-compressed files are decompressed, patched, and written back as uncompressed files
//! into the container's free space via [`patch_image_at`]. This crate finds and rewrites those
//! bytes ([`plan_sealvolume_patch`] / [`patch_image`] / [`patch_image_at`]) and rewrites the trust
//! cache ([`patch_trust_cache`]). Wrapping and unwrapping the RestoreRamDisk / RestoreTrustCache
//! IM4P containers is the caller's job.
//!
//! Ported in part from vphone-cli's `RestoreRamDiskSealPatcher`, `CustomFirmwareMachOCodeSignature`
//! and `RestoreTrustCacheSealPatcher` (MIT).

mod arm64;
mod codedir;
mod error;
mod locate;
mod macho;
mod raw;
mod seal;
mod trustcache;

pub use error::{Result, SealError};
pub use seal::{
    SEALVOLUME_PATH, SealOutcome, SealPlan, patch_image, patch_image_at, plan_sealvolume_patch,
};
pub use trustcache::patch_trust_cache;
