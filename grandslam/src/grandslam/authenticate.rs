use super::{
    AccountIdentifier, AuthError, AuthOutcome, LoginCredential, LoginPurpose, ProvisioningError,
    ServerProvidedData, SyncError, URLSwitchingError, login, provision, sync_machine, url_switch,
};
use crate::http_session::AnisetteHTTPSession;
use adi::proxy::{ADIError, GRANDSLAM_DS_ID};
use thiserror::Error;

/// How many times `authenticate` lets the server send it repairing the session before giving up.
const MAX_ATTEMPTS: usize = 4;

/// What a login ended with, once the session repairs the server asked for are done.
pub enum Authentication {
    Success(ServerProvidedData),
    SecondaryActionRequired {
        data: Option<ServerProvidedData>,
        /// The `au` of the status: a URL bag key, for `URLBag::url`.
        action: String,
    },
    /// A secondary action without a web page: the client drives it itself, like iCloud for
    /// Windows does with piggybacking. See `ServerProvidedData::piggyback_offer`.
    NativeSecondaryActionRequired(ServerProvidedData),
}

#[derive(Debug, Error)]
pub enum AuthenticateError {
    #[error("Cannot log in: {0}")]
    Login(#[from] AuthError),
    #[error("Cannot provision the device: {0}")]
    Provisioning(#[from] ProvisioningError),
    #[error("Cannot synchronize the device: {0}")]
    Synchronization(#[from] SyncError),
    #[error("Cannot switch the URL bag: {0}")]
    URLSwitching(#[from] URLSwitchingError),
    #[error("Cannot generate device authentication data: {0}")]
    Anisette(#[from] ADIError),
    // vvv Internal errors vvv
    #[error("The server kept asking to repair the session")]
    TooManyAttempts,
}

/// What to do after a login attempt.
enum Next {
    Finished(Authentication),
    Reprovision,
    Synchronize(Vec<u8>),
    SwitchURL(String),
}

fn next_step(outcome: AuthOutcome) -> Next {
    match outcome {
        AuthOutcome::Success(data) => Next::Finished(Authentication::Success(data)),
        AuthOutcome::SecondaryActionRequired { data, action } => {
            Next::Finished(Authentication::SecondaryActionRequired { data, action })
        }
        AuthOutcome::NativeSecondaryActionRequired(data) => {
            Next::Finished(Authentication::NativeSecondaryActionRequired(data))
        }
        AuthOutcome::AnisetteReprovisionRequired => Next::Reprovision,
        AuthOutcome::AnisetteResyncRequired(sim) => Next::Synchronize(sim),
        AuthOutcome::URLSwitchingRequired(idata) => Next::SwitchURL(idata),
    }
}

/// Log in until GrandSlam succeeds or asks for a secondary action. The device is provisioned
/// first if it isn't, and the server's requests to reprovision it, synchronize it or switch
/// URL bag are followed, at most a few times. `bag_lookup_url` is where `session`'s URL bag
/// came from, for the switch; the session's bag is replaced when that happens, so keep
/// `session.http_session` afterwards. No interactive fallback.
pub async fn authenticate(
    session: &mut AnisetteHTTPSession<'_>,
    bag_lookup_url: &str,
    account: &AccountIdentifier,
    credential: LoginCredential<'_>,
    purpose: LoginPurpose<'_>,
) -> Result<Authentication, AuthenticateError> {
    for attempt in 0..MAX_ATTEMPTS {
        if !session.adi_proxy.is_machine_provisioned(GRANDSLAM_DS_ID)? {
            provision(session).await?;
        }

        match next_step(login(session, account, credential, purpose).await?) {
            Next::Finished(authentication) => return Ok(authentication),
            _ if attempt + 1 == MAX_ATTEMPTS => return Err(AuthenticateError::TooManyAttempts),
            Next::Reprovision => {
                session.adi_proxy.erase_provisioning(GRANDSLAM_DS_ID)?;
                provision(session).await?;
            }
            Next::Synchronize(sim) => sync_machine(session, &sim).await?,
            Next::SwitchURL(idata) => {
                url_switch(&mut session.http_session, bag_lookup_url, &idata).await?
            }
        }
    }

    Err(AuthenticateError::TooManyAttempts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::Dictionary;

    fn data() -> ServerProvidedData {
        ServerProvidedData(Dictionary::new())
    }

    #[test]
    fn the_final_outcomes_end_the_loop_unchanged() {
        assert!(matches!(
            next_step(AuthOutcome::Success(data())),
            Next::Finished(Authentication::Success(_))
        ));
        assert!(matches!(
            next_step(AuthOutcome::SecondaryActionRequired {
                data: None,
                action: "trustedDeviceSecondaryAuth".to_string(),
            }),
            Next::Finished(Authentication::SecondaryActionRequired { data: None, action })
                if action == "trustedDeviceSecondaryAuth"
        ));
        assert!(matches!(
            next_step(AuthOutcome::NativeSecondaryActionRequired(data())),
            Next::Finished(Authentication::NativeSecondaryActionRequired(_))
        ));
    }

    #[test]
    fn the_repair_outcomes_each_have_their_own_step() {
        assert!(matches!(
            next_step(AuthOutcome::AnisetteReprovisionRequired),
            Next::Reprovision
        ));
        assert!(matches!(
            next_step(AuthOutcome::AnisetteResyncRequired(vec![1, 2])),
            Next::Synchronize(sim) if sim == [1, 2]
        ));
        assert!(matches!(
            next_step(AuthOutcome::URLSwitchingRequired("idata".to_string())),
            Next::SwitchURL(idata) if idata == "idata"
        ));
    }
}
