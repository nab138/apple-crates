use std::path::PathBuf;

pub type Result<T> = std::result::Result<T, ApfsError>;

#[derive(Debug, thiserror::Error)]
pub enum ApfsError {
    #[error("{path} could not be read: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    // vvv Internal errors vvv
    #[error("a {what} field runs past the end of a {size}-byte buffer")]
    OutOfBounds { what: &'static str, size: usize },
    #[error("the container superblock is not an NXSB: magic {0:#010x}")]
    NotAContainer(u32),
    #[error("the container block size {0} is not a power of two between 512 and 65536")]
    BlockSize(u32),
    #[error("no checkpoint superblock in the descriptor area passed its checksum")]
    NoCheckpoint,
    #[error("a {what} object at block {block} failed its Fletcher-64 checksum")]
    Checksum { what: &'static str, block: u64 },
    #[error("the object at block {block} is type {found:#06x}, expected {expected:#06x}")]
    WrongObject {
        block: u64,
        found: u16,
        expected: u16,
    },
    #[error("the volume superblock is not an APSB: magic {0:#010x}")]
    NotAVolume(u32),
    #[error("the container has no volume at index {0}")]
    NoVolume(usize),
    #[error("object-map has no entry for id {0:#x}")]
    OmapMiss(u64),
    #[error("a B-tree node is malformed: {0}")]
    Btree(&'static str),
    #[error("B-tree traversal exceeded its {0}-node budget (corrupt or cyclic tree)")]
    BtreeBudget(u32),
    #[error("the snapshot {0} is not stored as one metadata record and one name record that agree")]
    SnapshotRecords(String),
    #[error("a snapshot named {0} already exists, so the rename would collide with it")]
    SnapshotExists(String),
    #[error("renaming the snapshot {old} to {new} would break the key order of the snapshot tree")]
    SnapshotOrder { old: String, new: String },
    #[error("{0} is not inside the volume")]
    NotFound(String),
    #[error("{0} maps data past the end of the image")]
    PastImage(String),
    #[error("{0} was opened read-only and cannot be written")]
    ReadOnly(PathBuf),
    #[error("volume {0} is encrypted, which this reader does not open")]
    Encrypted(usize),
    #[error("{path} is {found}, not {expected}")]
    WrongKind {
        path: String,
        found: &'static str,
        expected: &'static str,
    },
    #[error("{path} passes through more than {limit} symbolic links")]
    SymlinkLoop { path: String, limit: usize },
    #[error("the symbolic link {0} has a target that is not stored in its inode")]
    SymlinkTarget(String),
    #[error("{path} is {what}, which this patcher will not edit in place")]
    Unsupported { path: String, what: &'static str },
    #[error("{path} is compressed with decmpfs type {kind}, which this reader does not decode")]
    UnsupportedCompression { path: String, kind: u32 },
    #[error("{path} has decmpfs data that cannot be decoded: {what}")]
    Decmpfs { path: String, what: String },
    #[error("the write to {path} at offset {offset} for {len} bytes is not inside the file")]
    WriteRange {
        path: String,
        offset: u64,
        len: usize,
    },
    #[error(
        "the replacement for {path} at offset {offset} is {given} bytes, the original is {found}"
    )]
    WriteSize {
        path: String,
        offset: u64,
        given: usize,
        found: usize,
    },
    #[error("a B-tree node cannot hold the record: it would need {need} bytes of its {have}")]
    NodeFull { need: usize, have: usize },
    #[error("the container has no room for {0} more blocks")]
    NoSpace(u64),
    #[error("a write was refused: {0}")]
    WriteRefused(&'static str),
}
