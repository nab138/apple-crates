use thiserror::Error;
use xcode::XcodeError;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Cannot {action}: {source}")]
    DeveloperPortal {
        action: &'static str,
        source: XcodeError,
    },
    #[error("Cannot {0}: Apple did not respond in time")]
    Timeout(&'static str),
    #[error("Cannot {action}: Apple returned an unexpected response ({source})")]
    Parsing {
        action: &'static str,
        source: plist::Error,
    },
    #[error("Cannot {action}: Apple returned an unexpected response ({source})")]
    JSON {
        action: &'static str,
        source: serde_json::Error,
    },
    #[error("Apple returned no developer teams for this account")]
    NoTeams,
    #[error("Apple has not listed the new App ID {0} yet. Try again in a moment")]
    AppIDPending(String),
    #[error("Apple has not listed the app group {0}. Try again in a moment")]
    AppGroupPending(String),
    #[error("The provisioning profile for {bundle_id} lacks the app groups {}. Try again in a moment", groups.join(", "))]
    ProfileAppGroups {
        bundle_id: String,
        groups: Vec<String>,
    },
    #[error("Apple accepted the certificate request, but has not listed the certificate yet")]
    CertificatePending,
}
