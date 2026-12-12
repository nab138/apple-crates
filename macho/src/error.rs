use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    Malformed(String),
    #[error(
        "there is no header padding left for LC_CODE_SIGNATURE ({signature_len} byte signature)"
    )]
    NoHeaderPadding { signature_len: usize },
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    Unencodable(String),
    #[error("the load commands need {needed} bytes of header, there are only {available}")]
    HeaderFull { needed: usize, available: usize },
}

impl Error {
    pub(crate) fn malformed(message: impl Into<String>) -> Self {
        Error::Malformed(message.into())
    }

    pub(crate) fn unsupported(message: impl Into<String>) -> Self {
        Error::Unsupported(message.into())
    }

    pub(crate) fn unencodable(message: impl Into<String>) -> Self {
        Error::Unencodable(message.into())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
