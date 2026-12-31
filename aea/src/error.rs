use std::io;
use thiserror::Error;

/// A failure reading an archive.
#[derive(Debug, Error)]
pub enum Error {
    #[error("The input is not an AEA1 archive")]
    NotAEA,
    #[error("The archive is truncated")]
    Truncated,
    #[error("AEA profile {0} is not supported, only profile 1 (symmetric key, unsigned) is")]
    UnsupportedProfile(u32),
    #[error("Segment compression {0:#04x} is not supported")]
    UnsupportedCompression(u8),
    #[error("Segment checksum type {0} is not supported")]
    UnsupportedChecksum(u8),
    #[error("The archive is malformed: {0}")]
    Malformed(&'static str),
    #[error("{0} failed authentication, the key is wrong or the archive is damaged")]
    Authentication(String),
    #[error("Segment {0} did not decompress")]
    Decompression(usize),
    #[error("Segment {0} does not match its checksum")]
    Checksum(usize),

    // vvv Internal errors vvv
    #[error("Reading the archive failed: {0}")]
    Read(#[from] io::Error),
}

impl From<Error> for io::Error {
    fn from(error: Error) -> io::Error {
        match error {
            Error::Read(error) => error,
            Error::Truncated => io::Error::new(io::ErrorKind::UnexpectedEof, error),
            error => io::Error::new(io::ErrorKind::InvalidData, error),
        }
    }
}

/// A failure turning the archive's key material into its symmetric key.
#[derive(Debug, Error)]
pub enum KeyError {
    #[error("The archive has no {0} field")]
    MissingField(&'static str),
    #[error("The key service response is not valid: {0}")]
    Response(#[from] serde_json::Error),
    #[error("The key service response has invalid base64: {0}")]
    Encoding(#[from] base64::DecodeError),
    #[error("The private key is not a P-256 PEM key")]
    PrivateKey,
    #[error("The encapsulated key is not a P-256 point")]
    EncapsulatedKey,
    #[error("The wrapped key did not open with this private key")]
    Unwrap,
    #[error("The symmetric key must be 32 bytes, as hex or base64")]
    Length,
}
