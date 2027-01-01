use crate::files::FileError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{name} is not a dyld shared cache file")]
    NotACache { name: String },
    #[error("The header of {name} is malformed: {reason}")]
    Header { name: String, reason: String },
    #[error("{name} maps no memory")]
    NoMappings { name: String },
    #[error("The mappings of {first} and {second} overlap at {address:#x}")]
    OverlappingMappings {
        first: String,
        second: String,
        address: u64,
    },
    #[error("Address {address:#x} is not mapped by any file of the cache")]
    Unmapped { address: u64 },
    #[error("The {length} bytes from {address:#x} are not all mapped (the gap starts at {gap:#x})")]
    SpanUnmapped { address: u64, length: u64, gap: u64 },
    #[error("The header of {name} has no field at {offset:#x}, it ends at {size:#x}")]
    NoHeaderField {
        name: String,
        offset: u64,
        size: u64,
    },
    #[error("{name} has no code signature with a SHA-256 code directory: {reason}")]
    NoCodeDirectory { name: String, reason: String },
    #[error("Page {page} of {name} is outside the {code_slots} code slots of its code directory")]
    BeyondCodeSlots {
        name: String,
        page: u64,
        code_slots: u64,
    },
    #[error("Page {page} of {name} overruns the code limit {code_limit:#x}")]
    BeyondCodeLimit {
        name: String,
        page: u64,
        code_limit: u64,
    },
    #[error("Read {got} of the {wanted} bytes at {offset:#x} of {name}")]
    ShortRead {
        name: String,
        offset: u64,
        wanted: usize,
        got: usize,
    },
    #[error("The image {path} is not in the shared cache")]
    ImageNotFound { path: String },
    #[error("The image at {address:#x} is not a Mach-O: {reason}")]
    BadImage { address: u64, reason: String },
    #[error("The symbol {symbol} is not in {image}")]
    SymbolNotFound { symbol: String, image: String },
    #[error("The local symbols table is malformed: {reason}")]
    LocalSymbols { reason: String },
    #[error("The cache has no local symbols file, which {symbol} in {image} needs")]
    LocalSymbolsMissing { symbol: String, image: String },

    // vvv Internal errors vvv
    #[error("Cache file access failed: {0}")]
    Files(#[from] FileError),
    #[error("Mach-O parsing failed: {0}")]
    MachO(#[from] macho::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
