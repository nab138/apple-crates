use std::fmt::Display;
use std::io;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CodeSignError {
    #[error("I/O error on {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("Invalid property list: {0}")]
    Plist(#[from] plist::Error),
    #[error("The bundle has no Info.plist: {0}")]
    MissingInfoPlist(PathBuf),
    #[error("Info.plist has no {0} string")]
    MissingInfoString(&'static str),
    #[error("Invalid path in the bundle: {0}")]
    InvalidBundlePath(PathBuf),
    #[error("Invalid argument: {0}")]
    Argument(String),
    #[error("Invalid Mach-O {path}: {message}")]
    MachO { path: PathBuf, message: String },
    #[error(
        "Cannot add a code signature to {path}: there is no header padding left for LC_CODE_SIGNATURE ({signature_len} byte signature)"
    )]
    NeedsCodeSignatureAllocation { path: PathBuf, signature_len: usize },
    #[error("Unsupported entitlement value: {0}")]
    UnsupportedEntitlement(String),
    #[error("CMS signing failed: {0}")]
    Cms(String),
    #[error("Invalid provisioning profile: {0}")]
    ProvisioningProfile(String),
    #[error("The CMS signature is {actual} bytes, exceeding the {reserved} byte reservation")]
    SignatureTooLarge { actual: usize, reserved: usize },
    #[error("The signing certificate names no team")]
    MissingTeamID,
    #[error("Cannot embed a provisioning profile in an ad-hoc signature: {0}")]
    ProfileWithAdHocSignature(PathBuf),
    #[error(
        "There are signing inputs for a path that is not a bundle in the one being signed: {0}"
    )]
    UnknownBundle(PathBuf),
}

impl CodeSignError {
    /// For `map_err`: an I/O error on `path`.
    pub(crate) fn io(path: &Path) -> impl FnOnce(io::Error) -> CodeSignError + '_ {
        move |source| CodeSignError::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    /// For `map_err`: a Mach-O error in `path`.
    pub(crate) fn from_macho(path: &Path) -> impl FnOnce(macho::Error) -> CodeSignError + '_ {
        move |error| match error {
            macho::Error::Malformed(message) => CodeSignError::macho(path, message),
            macho::Error::NoHeaderPadding { signature_len } => {
                CodeSignError::NeedsCodeSignatureAllocation {
                    path: path.to_path_buf(),
                    signature_len,
                }
            }
            error @ (macho::Error::HeaderFull { .. }
            | macho::Error::Unsupported(_)
            | macho::Error::Unencodable(_)) => CodeSignError::macho(path, error.to_string()),
        }
    }

    pub(crate) fn macho(path: &Path, message: impl Into<String>) -> Self {
        CodeSignError::MachO {
            path: path.to_path_buf(),
            message: message.into(),
        }
    }

    pub(crate) fn cms(error: impl Display) -> Self {
        CodeSignError::Cms(error.to_string())
    }

    pub(crate) fn provisioning_profile(error: impl Display) -> Self {
        CodeSignError::ProvisioningProfile(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, CodeSignError>;
