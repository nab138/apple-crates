// Binary primitives the patchers read and write: the bounded `Buffer`, Mach-O helpers and the
// static trust cache. Each submodule names the upstream file it ports.

pub mod buffer;
pub mod build_platform;
pub mod fat_slice;
pub mod in_place_rewrite;
pub mod symbol_targets;
pub mod trust_cache;

pub use buffer::*;

/// The error upstream raises as `PatcherError.invalidFormat`: an input that is not the shape a
/// helper requires. Carried as a sentence, the way `CODE_STYLE.md` asks.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct FormatError(String);

impl FormatError {
    pub fn new(message: impl Into<String>) -> FormatError {
        FormatError(message.into())
    }
}
