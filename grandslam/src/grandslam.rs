mod account;
mod anisette;
mod app;
mod authenticate;
mod heartbeat;
mod identity;
mod piggyback;
mod session;
pub mod tokens;
mod url_switch;

use crate::http_session::{AnisetteHTTPSession, AppleError, parse_status};
use crate::plist_request::dict_to_body;
use crate::url_bag::URLBagError;
pub use account::*;
use adi::proxy::{ADIError, ADIResult, GRANDSLAM_DS_ID};
use aes::cipher::block_padding;
use aes::cipher::block_padding::Pkcs7;
pub use anisette::*;
pub use app::*;
pub use authenticate::*;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use chrono::{Local, SecondsFormat};
pub use heartbeat::*;
use hmac::{Hmac, KeyInit, Mac};
pub use identity::*;
pub use piggyback::*;
use plist::{Dictionary, Value};
use plist_macros::{array, dict};
use reqwest::Method;
pub use session::*;
use sha2::{Digest, Sha256};
use srp::ClientVerifier;
use srp::groups::G2048;
use thiserror::Error;
pub use url_switch::*;
use zeroize::Zeroizing;

pub enum AuthOutcome {
    Success(ServerProvidedData),
    SecondaryActionRequired {
        data: Option<ServerProvidedData>,
        /// The `au` of the status: a URL bag key, for `URLBag::url`.
        action: String,
    },
    /// A secondary action without a web page (no `au`): the client drives it itself,
    /// like iCloud for Windows does with piggybacking. See `ServerProvidedData::piggyback_offer`.
    NativeSecondaryActionRequired(ServerProvidedData),
    AnisetteResyncRequired(Vec<u8>),
    AnisetteReprovisionRequired,
    /// Opaque `idata` to pass to `url_switch` with the original bag lookup URL.
    URLSwitchingRequired(String),
}

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("Could not log-in to Apple servers: {0}")]
    Apple(#[from] AppleError),
    #[error("Cannot generate device authentication data: {0}")]
    Anisette(#[from] ADIError),
    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error(transparent)]
    ServiceUnavailable(#[from] crate::http_session::ServiceUnavailable),
    #[error("Invalid URL bag: {0}")]
    URLBag(#[from] URLBagError),
    // vvv Internal errors vvv
    #[error("Cannot parse server response from step {auth_step}: {error}")]
    Parsing { auth_step: u8, error: plist::Error },
    #[error("Invalid server response structure (censor private data before reporting): {0:?}")]
    Structure(Dictionary),
    #[error("Authentication protocol failure: {0}")]
    SRP(#[from] srp::AuthError),
    #[error("Unknown server protocol: {0}")]
    UnknownProtocol(String),
    #[error("Decryption error: {0}")]
    Decryption(#[from] block_padding::Error),
}

pub type AuthResult = Result<AuthOutcome, AuthError>;

/// The data every request to GrandSlam carries about this device: Anisette's one-time password
/// and machine ID, the routing info, and the device's identifier.
fn device_data(http_session: &AnisetteHTTPSession<'_>) -> ADIResult<Dictionary> {
    let adi_proxy = http_session.adi_proxy;
    let device = http_session.device();

    let routing_info = adi_proxy.get_idms_routing(GRANDSLAM_DS_ID)?;

    let (mid, otp) = {
        let (mid_b, otp_b) = adi_proxy.request_otp(GRANDSLAM_DS_ID)?;

        let mid = BASE64_STANDARD.encode(mid_b);
        let otp = BASE64_STANDARD.encode(otp_b);

        (mid, otp)
    };

    Ok(dict! {
        "X-Apple-I-MD": otp,
        "X-Apple-I-MD-M": mid,
        "X-Apple-I-MD-RINFO": routing_info.to_string(),

        "X-Mme-Device-Id": device.uuid.clone(),
    })
}

/// The `cpd` of a first sign-in: what the client says about itself, its device and its locale.
pub fn build_client_provided_data(http_session: &AnisetteHTTPSession<'_>) -> ADIResult<Dictionary> {
    let device = http_session.device();
    let application_information = http_session.application_information();

    let client_time = Local::now()
        .to_utc()
        .to_rfc3339_opts(SecondsFormat::Secs, true);

    let mut client_provided_data = device_data(http_session)?;
    for (key, value) in dict! {
        "X-Apple-I-Client-Time": client_time,
        "X-Apple-I-TimeZone": device.locale.time_zone.clone(),
        "X-Apple-Locale": device.locale.language.clone(),

        "capp": application_information.bundle_name,
        "icscrec": true,
        "loc": device.locale.language.clone(),
        "pbe": false,
        "prkgen": true,
        "svct": "iCloud",
    } {
        client_provided_data.insert(key, value);
    }

    Ok(client_provided_data)
}

/// The `cpd` of a re-authentication, as iCloud for Windows sends it when the user types the
/// password of an account that is already signed in: the device data, the locale and the
/// `X-Apple-I-ReAuth` mark, and nothing about signing in. No second factor is asked for, so none
/// is offered.
pub fn build_reauthentication_data(
    http_session: &AnisetteHTTPSession<'_>,
) -> ADIResult<Dictionary> {
    let mut client_provided_data = device_data(http_session)?;
    client_provided_data.insert(
        "loc".into(),
        http_session.device().locale.language.clone().into(),
    );
    client_provided_data.insert("X-Apple-I-ReAuth".into(), true.into());

    Ok(client_provided_data)
}

/// Like `build_client_provided_data`, with the piggyback keys iCloud for Windows sends.
pub fn build_client_provided_data_with_piggyback(
    http_session: &AnisetteHTTPSession<'_>,
    piggyback: &Piggyback,
) -> ADIResult<Dictionary> {
    let mut client_provided_data = build_client_provided_data(http_session)?;
    apply_piggyback(&mut client_provided_data, piggyback, http_session.device());

    Ok(client_provided_data)
}

enum StatusCode {
    Success,
    SecondaryActionRequired,
}

impl TryFrom<u64> for StatusCode {
    type Error = ();

    fn try_from(status_code: u64) -> Result<Self, Self::Error> {
        match status_code {
            200 => Ok(StatusCode::Success),
            409 => Ok(StatusCode::SecondaryActionRequired),
            _ => Err(()),
        }
    }
}

fn parse_login_status(status: &Dictionary) -> Result<Option<AuthOutcome>, AuthError> {
    let hsc = status.get("hsc").and_then(Value::as_unsigned_integer);
    // I observed this pair on a CK completion: it asks for ADI sync, not new credentials.
    match (hsc, status.get("ec").and_then(Value::as_signed_integer)) {
        (Some(434), Some(-22421)) => {}
        _ => parse_status(status)?,
    }

    match hsc {
        Some(433) => Ok(Some(AuthOutcome::AnisetteReprovisionRequired)),
        Some(434) => {
            let sim = status
                .get("X-Apple-I-MD-DATA")
                .and_then(Value::as_string)
                .and_then(|sim| BASE64_STANDARD.decode(sim).ok())
                .filter(|sim| !sim.is_empty())
                .ok_or_else(|| AuthError::Structure(status.clone()))?;
            Ok(Some(AuthOutcome::AnisetteResyncRequired(sim)))
        }
        Some(435) => {
            let idata = status
                .get("X-Apple-I-Data")
                .and_then(Value::as_string)
                .filter(|idata| !idata.is_empty())
                .ok_or_else(|| AuthError::Structure(status.clone()))?;
            Ok(Some(AuthOutcome::URLSwitchingRequired(idata.to_string())))
        }
        _ => Ok(None),
    }
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct ContinuationToken(String);

impl ContinuationToken {
    /// Read the continuation token independently of other response headers.
    ///
    /// Apple's `akd` hands `X-Apple-I-CK` to `idmsTokenWithBase64String:`: the
    /// header is `base64(token)` or `base64(token:number)`, and the token is the
    /// decoded text. A continuation token from the first login reply (`ck`) is
    /// already plain text and needs no decoding.
    pub fn from_response_headers(
        headers: &reqwest::header::HeaderMap,
    ) -> Result<Option<ContinuationToken>, ResponseTokenError> {
        const NAME: &str = "x-apple-i-ck";
        let Some(text) = account::header_text(headers, NAME)? else {
            return Ok(None);
        };
        let decoded = BASE64_STANDARD
            .decode(text.as_bytes())
            .map_err(|_| ResponseTokenError::InvalidHeader(NAME))?;
        let decoded =
            String::from_utf8(decoded).map_err(|_| ResponseTokenError::InvalidHeader(NAME))?;
        let token = decoded
            .split(':')
            .next()
            .filter(|token| !token.is_empty())
            .ok_or(ResponseTokenError::InvalidHeader(NAME))?;
        Ok(Some(ContinuationToken(token.to_string())))
    }
}

/// The account a login names, sent as GSA's `u`.
#[derive(Clone, PartialEq, Eq)]
pub enum AccountIdentifier {
    AppleID(String),
    /// akd renews accounts with a continuation token under their altDSID, so GSA takes it
    /// there. I have not verified that it accepts one with a password.
    AltDSID(AltDSID),
}

impl AccountIdentifier {
    fn as_str(&self) -> &str {
        match self {
            AccountIdentifier::AppleID(apple_id) => apple_id,
            AccountIdentifier::AltDSID(alt_dsid) => alt_dsid.as_ref(),
        }
    }
}

#[derive(Clone, Copy)]
pub enum LoginCredential<'lt> {
    Password(&'lt str),
    /// A previously issued token instead of a password, with when it was received (`ckcts`,
    /// epoch milliseconds) as macOS sends it. Use the account and device it was issued to.
    /// The server can still require a secondary action or reject a revoked token; callers
    /// decide whether to fall back to the password. Read the token from the returned data
    /// again after success to pick up a replacement.
    ContinuationToken {
        token: &'lt ContinuationToken,
        created_millis: Option<u64>,
    },
}

/// What a login is for. It decides what the client tells the server about itself, which is not
/// the same for signing in and for proving the password again.
#[derive(Clone, Copy)]
pub enum LoginPurpose<'lt> {
    /// A first sign-in on this device. With a `piggyback`, the server may offer a piggyback
    /// (PBCK) second factor as iCloud for Windows gets it, answered by
    /// `AuthOutcome::NativeSecondaryActionRequired`.
    SignIn { piggyback: Option<&'lt Piggyback> },
    /// The account is already signed in on this device and only its password is checked again
    /// (`X-Apple-I-ReAuth`), as iCloud for Windows does when the user re-enters it. The server
    /// asks for no second factor; if it does anyway, the outcome says so as for a sign-in.
    ReAuth,
}

impl LoginPurpose<'_> {
    /// A plain sign-in, which offers no piggyback.
    pub const SIGN_IN: LoginPurpose<'static> = LoginPurpose::SignIn { piggyback: None };
}

/// The `cpd` for `credential` used for `purpose`.
fn login_data(
    http_session: &AnisetteHTTPSession<'_>,
    credential: &LoginCredential<'_>,
    purpose: LoginPurpose<'_>,
) -> ADIResult<Dictionary> {
    let mut cpd = match purpose {
        LoginPurpose::SignIn {
            piggyback: Some(piggyback),
        } => build_client_provided_data_with_piggyback(http_session, piggyback)?,
        LoginPurpose::SignIn { piggyback: None } => build_client_provided_data(http_session)?,
        LoginPurpose::ReAuth => build_reauthentication_data(http_session)?,
    };
    match credential {
        LoginCredential::ContinuationToken { created_millis, .. } => {
            cpd.insert("ckauth".into(), true.into());
            if let Some(created_millis) = created_millis {
                cpd.insert("ckcts".into(), (*created_millis).into());
            }
        }
        LoginCredential::Password(_) => {
            cpd.insert("bootstrap".into(), true.into());
            cpd.insert("ckgen".into(), true.into());
        }
    }
    Ok(cpd)
}

async fn send_srp_request(
    mut request: reqwest::RequestBuilder,
    auth_step: u8,
) -> Result<Vec<u8>, AuthError> {
    for attempt in 0..2 {
        let response = request
            .try_clone()
            .expect("SRP requests contain a buffered plist body")
            .send()
            .await?;
        if let Some(error) = crate::http_session::ServiceUnavailable::from_response(&response) {
            return Err(error.into());
        }
        if attempt == 0 && response.status().as_u16() == 436 {
            let bytes = response.bytes().await?;
            let plist: Dictionary = plist::from_bytes(&bytes)
                .map_err(|error| AuthError::Parsing { auth_step, error })?;
            let txid = plist
                .get("Response")
                .and_then(Value::as_dictionary)
                .and_then(|value| value.get("txid"))
                .and_then(Value::as_string)
                .filter(|txid| !txid.is_empty())
                .ok_or_else(|| AuthError::Structure(plist.clone()))?;
            request = request.header("X-Apple-I-Previous-PTXID", txid);
        } else {
            return Ok(response.error_for_status()?.bytes().await?.to_vec());
        }
    }
    unreachable!("A second response always returns");
}

/// Authenticate `account` with a password or a continuation token, for `purpose`. Requests to
/// repair the session come back as outcomes; `authenticate` handles them. The HTTP client is
/// rebuilt for completion; later requests use that rebuilt client too.
pub async fn login(
    http_session: &mut AnisetteHTTPSession<'_>,
    account: &AccountIdentifier,
    credential: LoginCredential<'_>,
    purpose: LoginPurpose<'_>,
) -> AuthResult {
    let user = account.as_str();
    let gs_service_url = http_session.url_bag().url("gsService")?;

    let cpd = login_data(http_session, &credential, purpose)?;
    // Apple's SRP context supplies one Anisette snapshot to both the body and headers.
    let request = http_session
        .http_request_builder(Method::POST, gs_service_url)
        .header("Content-Type", "text/x-xml-plist")
        .header(
            "X-Apple-I-MD",
            cpd["X-Apple-I-MD"]
                .as_string()
                .expect("CPD contains a base64 OTP"),
        )
        .header(
            "X-Apple-I-MD-M",
            cpd["X-Apple-I-MD-M"]
                .as_string()
                .expect("CPD contains a base64 machine ID"),
        )
        .header(
            "X-Apple-I-MD-RINFO",
            cpd["X-Apple-I-MD-RINFO"]
                .as_string()
                .expect("CPD contains routing information"),
        );
    let request = if http_session
        .adi_proxy
        .is_machine_provisioned(adi::proxy::AMD_DS_ID)?
    {
        let (mid, otp) = http_session.adi_proxy.request_otp(adi::proxy::AMD_DS_ID)?;
        request
            .header("X-Apple-I-AMD", BASE64_STANDARD.encode(otp))
            .header("X-Apple-I-AMD-M", BASE64_STANDARD.encode(mid))
    } else {
        request
    };

    // TODO: implement s4k, if some day someone needs that.
    let srp_client = srp::Client::<G2048, Sha256>::new_with_options(false);
    let a: Zeroizing<[u8; 256]> = Zeroizing::new(rand::random());
    let a_pub = srp_client.compute_public_ephemeral(&a[..]);

    let request_plist = dict! {
        "Header": dict!{
            "Version": "1.0.1",
            // "GSClientIdentifier": "AppleIDAuthSupport",
        },
        "Request": dict!{
            "A2k": Value::Data(a_pub),
            "cpd": cpd.clone(),
            "o": "init",
            "ps": array![
                "s2k",
                "s2k_fo" // most Apple servers seem to not even implement that protocol anymore.
            ],
            "u": user
        }
    };

    let response = send_srp_request(
        request
            .try_clone()
            .expect("The SRP request has no body yet")
            .body(dict_to_body(request_plist)),
        0,
    )
    .await?;

    let response_plist: Dictionary =
        plist::from_bytes(&response).map_err(|error| AuthError::Parsing {
            auth_step: 0,
            error,
        })?;

    let response_dict = response_plist
        .get("Response")
        .and_then(Value::as_dictionary)
        .ok_or_else(|| AuthError::Structure(response_plist.clone()))?;

    let status = response_dict
        .get("Status")
        .and_then(Value::as_dictionary)
        .ok_or_else(|| AuthError::Structure(response_plist.clone()))?;

    if let Some(outcome) = parse_login_status(status)? {
        return Ok(outcome);
    }

    let iteration_count = response_dict
        .get("i")
        .and_then(Value::as_unsigned_integer)
        .ok_or_else(|| AuthError::Structure(response_plist.clone()))?;

    let salt = response_dict
        .get("s")
        .and_then(Value::as_data)
        .ok_or_else(|| AuthError::Structure(response_plist.clone()))?;

    let selected_protocol = response_dict
        .get("sp")
        .and_then(Value::as_string)
        .ok_or_else(|| AuthError::Structure(response_plist.clone()))?;

    let cookie = response_dict
        .get("c")
        .and_then(Value::as_string)
        .ok_or_else(|| AuthError::Structure(response_plist.clone()))?;

    let b = response_dict
        .get("B")
        .and_then(Value::as_data)
        .ok_or_else(|| AuthError::Structure(response_plist.clone()))?;

    let secret = match credential {
        LoginCredential::Password(password) => password,
        LoginCredential::ContinuationToken { token, .. } => token.0.as_str(),
    }
    .as_bytes();

    let hashed_password: Zeroizing<Vec<u8>> = Zeroizing::new(match selected_protocol {
        // SRP with a 2048/4096-bit long A.
        "s2k" | "s4k" => Sha256::digest(secret).to_vec(),
        // SRP with a 2048-bit long A + fo?
        "s2k_fo" => hex::encode(Sha256::digest(secret)).into_bytes(),
        protocol => return Err(AuthError::UnknownProtocol(protocol.to_string())),
    });

    let processed_password = {
        let mut buf = Zeroizing::new([0u8; 32]);
        pbkdf2::pbkdf2::<Hmac<Sha256>>(&hashed_password, salt, iteration_count as u32, &mut *buf)
            .expect("the length is wrong??");
        buf
    };

    let verifier =
        srp_client.process_reply(&a[..], user.as_bytes(), &processed_password[..], salt, b)?;

    let request_plist = dict! {
        "Header": dict!{
            "Version": "1.0.1"
        },
        "Request": dict!{
            "M1": Value::Data(verifier.proof().to_vec()),
            "c": cookie,
            "cpd": cpd,
            "o": "complete",
            "u": user
        }
    };

    // I observed 503s when completion reused init's connection. Keep its SRP data and headers.
    http_session
        .http_session
        .basic_http_session
        .rebuild_client()?;
    let (_, completion_request) = request
        .header("Connection", "close")
        .body(dict_to_body(request_plist))
        .build_split();
    let request =
        reqwest::RequestBuilder::from_parts(http_session.client().clone(), completion_request?);
    let response = send_srp_request(request, 1).await?;

    let response_plist: Dictionary =
        plist::from_bytes(&response).map_err(|error| AuthError::Parsing {
            auth_step: 1,
            error,
        })?;

    // trace!("Received: {:#?}", response_plist);

    let response_dict = response_plist
        .get("Response")
        .and_then(Value::as_dictionary)
        .ok_or_else(|| AuthError::Structure(response_plist.clone()))?;

    let status = response_dict
        .get("Status")
        .and_then(Value::as_dictionary)
        .ok_or_else(|| AuthError::Structure(response_plist.clone()))?;

    if let Some(outcome) = parse_login_status(status)? {
        return Ok(outcome);
    }

    let status_code: StatusCode = status
        .get("hsc")
        .and_then(Value::as_unsigned_integer)
        .unwrap_or(0)
        .try_into()
        .map_err(|_| AuthError::Structure(response_plist.clone()))?;

    let server_provided_data: Option<ServerProvidedData> = response_dict
        .get("spd")
        .and_then(Value::as_data)
        .map(|server_provided_data| {
            let server_proof = response_dict
                .get("M2")
                .and_then(Value::as_data)
                .ok_or_else(|| AuthError::Structure(response_plist.clone()))?;

            decrypt_server_provided_data(&verifier, server_proof, server_provided_data)
        })
        .transpose()?;

    match status_code {
        StatusCode::Success => server_provided_data
            .map(AuthOutcome::Success)
            .ok_or_else(|| AuthError::Structure(response_plist)),
        // `au` is in the status, not in the server provided data. Without it, the client has to
        // drive the secondary action itself.
        StatusCode::SecondaryActionRequired => match (
            status.get("au").and_then(Value::as_string),
            server_provided_data,
        ) {
            (Some(action), data) => Ok(AuthOutcome::SecondaryActionRequired {
                data,
                action: action.to_string(),
            }),
            (None, Some(server_provided_data)) => Ok(AuthOutcome::NativeSecondaryActionRequired(
                server_provided_data,
            )),
            (None, None) => Err(AuthError::Structure(response_plist)),
        },
    }
}

/// Check the server's proof, then decrypt its data with the session key.
fn decrypt_server_provided_data(
    verifier: &ClientVerifier<Sha256>,
    server_proof: &[u8],
    server_provided_data: &[u8],
) -> Result<ServerProvidedData, AuthError> {
    verifier.verify_server(server_proof)?;

    // The session is now verified, let's grab those tokens!
    let session_key = verifier.key();

    // The session key here is of a known length, we know those can't fail.
    let extra_data_key = Hmac::<Sha256>::new_from_slice(session_key)
        .expect("the length is wrong??")
        .chain_update("extra data key:")
        .finalize()
        .into_bytes();

    let extra_data_iv = Hmac::<Sha256>::new_from_slice(session_key)
        .expect("the length is wrong??")
        .chain_update("extra data iv:")
        .finalize()
        .into_bytes();

    let server_provided_data =
        cbc::Decryptor::<aes::Aes256>::new_from_slices(&extra_data_key, &extra_data_iv[..16])
            .expect("the lengths are wrong??")
            .decrypt_padded_vec::<Pkcs7>(server_provided_data)?;

    let server_provided_data: Dictionary =
        plist::from_bytes(&server_provided_data).map_err(|error| AuthError::Parsing {
            auth_step: 3,
            error,
        })?;

    Ok(ServerProvidedData(server_provided_data))
}

#[cfg(test)]
mod continuation_token_tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue};

    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-apple-i-ck", HeaderValue::from_str(value).unwrap());
        headers
    }

    fn token(headers: &HeaderMap) -> Option<String> {
        ContinuationToken::from_response_headers(headers)
            .unwrap()
            .map(|token| token.0)
    }

    #[test]
    fn the_header_is_the_base64_of_the_token() {
        let encoded = BASE64_STANDARD.encode("abc123def456");
        assert_eq!(token(&headers(&encoded)).as_deref(), Some("abc123def456"));
    }

    #[test]
    fn a_trailing_number_is_not_part_of_the_token() {
        let encoded = BASE64_STANDARD.encode("abc123:2592000");
        assert_eq!(token(&headers(&encoded)).as_deref(), Some("abc123"));
    }

    #[test]
    fn a_missing_header_is_no_token_and_a_malformed_one_is_an_error() {
        assert_eq!(token(&HeaderMap::new()), None);
        for bad in ["not base64!", ""] {
            let mut headers = HeaderMap::new();
            headers.insert("x-apple-i-ck", HeaderValue::from_str(bad).unwrap());
            assert!(ContinuationToken::from_response_headers(&headers).is_err());
        }
        // Decodes, but to nothing.
        assert!(
            ContinuationToken::from_response_headers(&headers(&BASE64_STANDARD.encode(":5")))
                .is_err()
        );
    }
}

#[cfg(test)]
mod client_provided_data_tests {
    use super::*;
    use crate::bundle_information::AKD_BUNDLE_INFORMATION;
    use crate::device::{Device, Locale};
    use crate::http_session::{BasicHTTPSession, HTTPSession};
    use crate::url_bag::URLBagV1;
    use adi::proxy::{ADIAccount, ADIProvisioningSession, ADIProxy};

    struct FixedADI;

    impl ADIProxy for FixedADI {
        fn is_machine_provisioned(&self, _: i64) -> ADIResult<bool> {
            Ok(true)
        }
        fn get_all_provisioned_accounts(&self) -> ADIResult<Vec<ADIAccount>> {
            Err(ADIError::InvalidParameters)
        }
        fn start_provisioning(
            &self,
            _: i64,
            _: &[u8],
        ) -> ADIResult<(Vec<u8>, ADIProvisioningSession<'_>)> {
            Err(ADIError::InvalidParameters)
        }
        fn end_provisioning(&self, _: ADIProvisioningSession, _: &[u8], _: &[u8]) -> ADIResult<()> {
            Err(ADIError::InvalidParameters)
        }
        fn destroy_provisioning_session(&self, _: ADIProvisioningSession) -> ADIResult<()> {
            Err(ADIError::InvalidParameters)
        }
        fn set_idms_routing(&self, _: i64, _: u64) -> ADIResult<()> {
            Err(ADIError::InvalidParameters)
        }
        fn get_idms_routing(&self, _: i64) -> ADIResult<u64> {
            Ok(7)
        }
        fn synchronize(&self, _: i64, _: &[u8]) -> ADIResult<(Vec<u8>, Vec<u8>)> {
            Err(ADIError::InvalidParameters)
        }
        fn erase_provisioning(&self, _: i64) -> ADIResult<()> {
            Err(ADIError::InvalidParameters)
        }
        fn request_otp(&self, _: i64) -> ADIResult<(Vec<u8>, Vec<u8>)> {
            Ok((vec![1], vec![2]))
        }
    }

    #[test]
    fn the_cpd_uses_the_locale_of_the_device() {
        let device = Device {
            uuid: "UUID-1".to_string(),
            locale: Locale {
                language: "fr_FR".to_string(),
                time_zone: "Europe/Paris".to_string(),
            },
            ..Default::default()
        };
        let basic_http_session =
            BasicHTTPSession::new(reqwest::Client::builder, device, AKD_BUNDLE_INFORMATION)
                .unwrap();
        let session = AnisetteHTTPSession::new(
            HTTPSession::new(basic_http_session, URLBagV1::default().into()),
            &FixedADI,
        );

        let cpd = build_client_provided_data(&session).unwrap();

        let text = |key: &str| cpd.get(key).and_then(Value::as_string);
        assert_eq!(text("X-Apple-Locale"), Some("fr_FR"));
        assert_eq!(text("loc"), Some("fr_FR"));
        assert_eq!(text("X-Apple-I-TimeZone"), Some("Europe/Paris"));
        assert_eq!(text("X-Mme-Device-Id"), Some("UUID-1"));
        assert_eq!(text("capp"), Some("akd"));
    }

    fn session() -> AnisetteHTTPSession<'static> {
        let device = Device {
            uuid: "UUID-1".to_string(),
            locale: Locale {
                language: "fr_FR".to_string(),
                time_zone: "Europe/Paris".to_string(),
            },
            ..Default::default()
        };
        let basic_http_session =
            BasicHTTPSession::new(reqwest::Client::builder, device, AKD_BUNDLE_INFORMATION)
                .unwrap();
        AnisetteHTTPSession::new(
            HTTPSession::new(basic_http_session, URLBagV1::default().into()),
            &FixedADI,
        )
    }

    #[test]
    fn a_reauthentication_says_it_is_one_and_leaves_out_what_a_sign_in_says() {
        let session = session();
        let password = LoginCredential::Password("secret");

        let sign_in = login_data(&session, &password, LoginPurpose::SIGN_IN).unwrap();
        let reauth = login_data(&session, &password, LoginPurpose::ReAuth).unwrap();

        // The re-authentication is marked, and a sign-in is not.
        assert_eq!(reauth.get("X-Apple-I-ReAuth"), Some(&Value::Boolean(true)));
        assert!(sign_in.get("X-Apple-I-ReAuth").is_none());
        // It leaves out the sign-in's own data.
        for key in [
            "pbe",
            "icscrec",
            "svct",
            "capp",
            "prkgen",
            "X-Apple-I-Client-Time",
        ] {
            assert!(reauth.get(key).is_none(), "{key}");
            assert!(sign_in.get(key).is_some(), "{key}");
        }
        // Both name the device and ask for the password flow's keys.
        for cpd in [&sign_in, &reauth] {
            assert_eq!(
                cpd.get("X-Mme-Device-Id").and_then(Value::as_string),
                Some("UUID-1")
            );
            assert_eq!(
                cpd.get("X-Apple-I-MD-RINFO").and_then(Value::as_string),
                Some("7")
            );
            assert_eq!(cpd.get("bootstrap"), Some(&Value::Boolean(true)));
            assert_eq!(cpd.get("ckgen"), Some(&Value::Boolean(true)));
        }
    }

    #[test]
    fn only_a_sign_in_can_offer_the_piggyback() {
        let session = session();
        let password = LoginCredential::Password("secret");
        let piggyback = Piggyback {
            push_token_b: vec![9; 32],
        };

        let offered = login_data(
            &session,
            &password,
            LoginPurpose::SignIn {
                piggyback: Some(&piggyback),
            },
        )
        .unwrap();
        let reauth = login_data(&session, &password, LoginPurpose::ReAuth).unwrap();

        assert_eq!(offered.get("pbe"), Some(&Value::Boolean(true)));
        assert!(offered.get("ptkn").is_some());
        assert!(reauth.get("ptkn").is_none() && reauth.get("pbe").is_none());
    }

    #[test]
    fn a_continuation_token_marks_the_request_whatever_the_purpose() {
        let session = session();
        let token = ContinuationToken("token".to_string());
        let credential = LoginCredential::ContinuationToken {
            token: &token,
            created_millis: Some(1234),
        };

        let cpd = login_data(&session, &credential, LoginPurpose::SIGN_IN).unwrap();

        assert_eq!(cpd.get("ckauth"), Some(&Value::Boolean(true)));
        assert_eq!(
            cpd.get("ckcts").and_then(Value::as_unsigned_integer),
            Some(1234)
        );
        assert!(cpd.get("bootstrap").is_none());
    }
}

#[cfg(test)]
mod login_status_tests {
    use super::*;

    fn status(ec: i64, hsc: u64) -> Dictionary {
        dict! { "ec": ec, "hsc": hsc, "X-Apple-I-MD-DATA": "c2lt" }
    }

    #[test]
    fn the_observed_resync_pair_is_a_protocol_outcome() {
        for ec in [-22421, 0] {
            assert!(
                matches!(parse_login_status(&status(ec, 434)), Ok(Some(AuthOutcome::AnisetteResyncRequired(sim))) if sim == b"sim")
            );
        }
    }

    #[test]
    fn resync_requires_nonempty_base64_data() {
        for value in [
            None,
            Some(Value::String(String::new())),
            Some(Value::String("bad base64!".into())),
            Some(Value::Data(vec![1])),
        ] {
            let mut status = status(-22421, 434);
            status.remove("X-Apple-I-MD-DATA");
            if let Some(value) = value {
                status.insert("X-Apple-I-MD-DATA".into(), value);
            }
            assert!(matches!(
                parse_login_status(&status),
                Err(AuthError::Structure(_))
            ));
        }
    }

    #[test]
    fn credential_errors_and_unrecognized_error_pairs_remain_errors() {
        for (ec, hsc) in [
            (-22406, 200),
            (-22407, 434),
            (-22421, 200),
            (-22421, 409),
            (-99999, 434),
        ] {
            assert!(
                matches!(parse_login_status(&status(ec,hsc)), Err(AuthError::Apple(error)) if error.code == ec)
            );
        }
    }

    #[test]
    fn other_session_repairs_and_normal_statuses_keep_their_meaning() {
        assert!(matches!(
            parse_login_status(&status(0, 433)),
            Ok(Some(AuthOutcome::AnisetteReprovisionRequired))
        ));
        let mut switching = status(0, 435);
        assert!(matches!(
            parse_login_status(&switching),
            Err(AuthError::Structure(_))
        ));
        switching.insert("X-Apple-I-Data".into(), "opaque".into());
        assert!(
            matches!(parse_login_status(&switching), Ok(Some(AuthOutcome::URLSwitchingRequired(idata))) if idata == "opaque")
        );
        for hsc in [200, 409] {
            assert!(matches!(parse_login_status(&status(0, hsc)), Ok(None)));
        }
    }
}
