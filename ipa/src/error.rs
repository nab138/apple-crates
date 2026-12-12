use crate::icon::IconError;
use crate::tweak;
use apple_codesign_quick::CodeSignError;
use std::io;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Cannot {action} {}: {source}", path.display())]
    IO {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("Cannot read {entry} from the IPA: {source}")]
    Zip {
        entry: String,
        source: async_zip::error::ZipError,
    },
    #[error("Cannot read {label}: {source}")]
    Plist { label: String, source: plist::Error },
    #[error("{0} is nested too deeply to be read")]
    PlistDepth(String),
    #[error("{0} is too large to be read")]
    TooLarge(String),
    #[error("This is a folder. Choose an IPA file instead")]
    Folder,
    #[error("The IPA has no app in its Payload folder")]
    NoApp,
    #[error("The IPA holds {0} apps instead of one")]
    ManyApps(usize),
    #[error("{label} has no {key}")]
    MissingKey { label: String, key: &'static str },
    #[error("The IPA contains an unsafe path, {0:?}")]
    UnsafePath(String),
    #[error("Symbolic links are not supported ({0})")]
    SymbolicLink(String),
    #[error("The app's {0} cannot be empty")]
    EmptyField(String),
    #[error("The executable name {0:?} must be a file name, not a path")]
    ExecutablePath(String),
    #[error("Cannot rename the executable to {0}: that file already exists")]
    ExecutableExists(String),
    #[error("The app icon must be a PNG image")]
    IconNotPNG,
    #[error(transparent)]
    Icon(#[from] IconError),
    #[error("No provisioning profile was downloaded for {0}")]
    MissingProfile(String),
    #[error("The provisioning profile for {bundle_id} is invalid: {source}")]
    Profile {
        bundle_id: String,
        source: CodeSignError,
    },
    #[error("The signing certificate belongs to team {team}, not {expected}")]
    CertificateTeam { team: String, expected: String },
    #[error("The profile for {bundle_id} belongs to team {team}, not {expected}")]
    ProfileTeam {
        bundle_id: String,
        team: String,
        expected: String,
    },
    #[error("The profile for {0} does not include the selected certificate")]
    ProfileCertificate(String),
    #[error("The profile for {0} has no application identifier")]
    ProfileIdentifier(String),
    #[error("The profile {identifier} does not match {bundle_id}")]
    ProfileMismatch {
        identifier: String,
        bundle_id: String,
    },
    #[error("Cannot sign the app: {0}")]
    CodeSign(#[from] CodeSignError),
    #[error(
        "The app is still encrypted by the App Store, so it would not launch once signed again. Sign a decrypted copy"
    )]
    Encrypted,
    #[error("Cannot read the tweak: {0}")]
    Tweak(#[from] tweak::Error),
    #[error("Cannot inject the tweaks: {0}")]
    Inject(#[from] tweak::InjectError),
    // vvv Internal errors vvv
    #[error("Cannot walk the app bundle: {0}")]
    Walk(#[from] walkdir::Error),
    #[error("A background task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

pub(crate) fn io_error(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> Error {
    let path = path.to_path_buf();
    move |source| Error::IO {
        action,
        path,
        source,
    }
}

pub(crate) fn zip_error(entry: &str) -> impl FnOnce(async_zip::error::ZipError) -> Error {
    let entry = entry.to_string();
    move |source| Error::Zip { entry, source }
}
