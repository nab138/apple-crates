// Derived from dyld-1378, kernel-collection-builder/AppCacheBuilder.cpp (diagnostics).
// Licensed under the Apple Public Source License 2.0, see ../LICENSE.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum BuildError {
    #[error("{0}")]
    Macho(macho::Error),
    #[error("{image} cannot be placed in a kernel collection: {reason}")]
    Input { image: String, reason: String },
    #[error("the kernel collection cannot be laid out: {0}")]
    Layout(String),
    #[error("failed to bind {symbol} in {image} as no kext it depends on exports it")]
    UnresolvedSymbol { image: String, symbol: String },
    #[error("{image} depends on {dependency}, which is not part of the collection")]
    MissingDependency { image: String, dependency: String },
    #[error("the fixups of {image} cannot be linked: {reason}")]
    Fixup { image: String, reason: String },
    #[error("{0} is not supported by this linker")]
    Unsupported(String),
    #[error("the prelink info cannot be written: {0}")]
    Prelink(String),
    #[error("the IM4P cannot be written: {0}")]
    Image4(String),
    // vvv Internal errors vvv
    #[error("the kernel collection has no room for {0}")]
    Overflow(String),
}

pub type Result<T> = std::result::Result<T, BuildError>;

impl From<macho::Error> for BuildError {
    fn from(error: macho::Error) -> Self {
        BuildError::Macho(error)
    }
}
