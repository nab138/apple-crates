// Licensed under the Apple Public Source License 2.0, see ../LICENSE. A port of the kernel
// collection builder of dyld-1378 (kernel-collection-builder/).

mod adjust;
mod buffer;
mod build;
mod detect;
mod error;
mod fixups;
mod header;
mod im4p;
mod image;
mod kmutil;
mod layout;
mod linkedit;
mod options;
mod plist_xml;
mod prelink;
mod stubs;
#[cfg(test)]
mod testing;
mod tracker;
mod write_fixups;

pub use build::build;
pub use detect::{build_root_len, detect_layout};
pub use error::{BuildError, Result};
pub use im4p::{Im4pOptions, wrap_im4p};
pub use kmutil::{kmutil_info_plist, numeric_version};
pub use options::{BuildOptions, Kext, Layout, Strip};
pub use prelink::read_prelink_info;

/// This crate's version, for cache keys of what it linked.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
