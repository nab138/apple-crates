#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("The kernel collection is malformed: {0}")]
    Malformed(String),
    #[error("The kernel collection is not supported: {0}")]
    Unsupported(String),
    #[error("The kernel collection has no entry {0}")]
    NoEntry(String),
    #[error("{count} imports of the kernel collection have no name, such as {examples}")]
    Unresolved { count: usize, examples: String },
    #[error("Cannot write the output: {0}")]
    Writing(#[from] std::io::Error),
    // vvv Internal errors vvv
    #[error("The kernel collection's metadata is not a property list: {0}")]
    Plist(#[from] plist::Error),
    #[error("A Mach-O load command is unreadable: {0}")]
    Macho(#[from] macho::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn malformed(message: impl Into<String>) -> Error {
    Error::Malformed(message.into())
}

pub(crate) fn unsupported(message: impl Into<String>) -> Error {
    Error::Unsupported(message.into())
}
