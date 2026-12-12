//! Split an arm64e kernel collection (an `MH_FILESET` boot kernelcache) into the standalone
//! Mach-Os of the kernel and each kext, with their Info.plists: the "unlinker" half of a
//! kernel-collection toolchain.
mod bytes;
mod error;
mod export;
mod export_fixups;
mod export_linkedit;
mod export_references;
mod extract;
mod flow;
mod image;
mod instruction;
mod kdk;
mod link_symbols;
mod metadata;
mod prelink;
mod recovery;
#[cfg(test)]
mod synthetic;
mod unwrap;

pub use error::*;
pub use extract::*;
pub use image::{Entry, KernelCollection};
pub use kdk::{Bundle, Kdk, Volume};
pub use prelink::{KnownSymbols, KnownSymbolsError, parse_known_symbols};
pub use recovery::Reference;
pub use unwrap::*;

/// A path below `root` that cannot leave it, see [`extract`].
pub(crate) fn extract_child(root: &str, relative: &str) -> Result<String> {
    extract::child_path(root, relative)
}

/// This crate's version, for cache keys of what it unlinked.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
