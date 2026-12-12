//! The IDS `authenticateDS` step: exchange the account's `com.apple.private.ids`
//! delegate auth token for an IDS identity certificate. No device validation
//! data (NAC) is involved — this is the account-authenticated half of IDS
//! enrolment, and the first step toward registering for a service.

use crate::identity::{IdentityError, IdsIdentity, realm_user_common_name};
use aps::certificate_signing_request;
use flate2::Compression;
use flate2::write::GzEncoder;
use grandslam::http_session::AnisetteHTTPSession;
use plist::{Dictionary, Value};
use plist_macros::dict;
use reqwest::Method;
use rsa::RsaPrivateKey;
use rsa::rand_core::OsRng;
use std::io::Write;
use thiserror::Error;

/// The pinned `authenticateDS` endpoint — what the `id-authenticate-ds-id` bag
/// key resolves to. Resolve it through the IDS bag once registration needs the
/// other endpoints; for authenticate alone the pinned URL is enough.
const AUTHENTICATE_DS_URL: &str =
    "https://profile.ess.apple.com/WebObjects/VCProfileService.woa/wa/authenticateDS";
const PROTOCOL_VERSION: &str = "1640";

#[derive(Debug, Error)]
pub enum AuthenticateError {
    #[error("Cannot generate device authentication data: {0}")]
    Anisette(#[from] adi::proxy::ADIError),
    #[error("IDS authenticate request failed: {0}")]
    Network(#[from] reqwest::Error),
    #[error("Cannot build the IDS identity: {0}")]
    Identity(#[from] IdentityError),
    #[error("Cannot encode the authenticate request: {0}")]
    Plist(#[from] plist::Error),
    #[error("Cannot compress the authenticate request: {0}")]
    Gzip(#[from] std::io::Error),
    #[error("RSA key generation failed: {0}")]
    Rsa(#[from] rsa::Error),
    #[error("IDS authenticateDS returned no status")]
    NoStatus,
    #[error("IDS authenticateDS returned status {0}")]
    Status(i64),
    #[error("IDS authenticateDS returned no certificate")]
    NoCertificate,
}

/// Exchange the delegate `auth-token` + `profile-id` (realm user id) for an IDS
/// identity certificate. Generates a fresh RSA key, builds a CSR named by the
/// realm user id, and posts them to `authenticateDS`. Carries no validation
/// data, so it is the NAC-free half of IDS enrolment.
pub async fn authenticate_ds(
    session: &AnisetteHTTPSession<'_>,
    auth_token: &str,
    profile_id: &str,
) -> Result<IdsIdentity, AuthenticateError> {
    let private_key = RsaPrivateKey::new(&mut OsRng, 2048)?;
    let csr = certificate_signing_request(&private_key, &realm_user_common_name(profile_id))?;

    let body = dict! {
        "authentication-data": dict! { "auth-token": auth_token },
        "csr": Value::Data(csr),
        "realm-user-id": profile_id,
    };
    let mut body_xml = Vec::new();
    plist::to_writer_xml(&mut body_xml, &body)?;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&body_xml)?;
    let gzipped = encoder.finish()?;

    let response = session
        .anisette_request_builder(Method::POST, AUTHENTICATE_DS_URL)?
        .header("x-protocol-version", PROTOCOL_VERSION)
        .header("content-type", "application/x-apple-plist")
        .header("content-encoding", "gzip")
        .header("accept-encoding", "gzip")
        .body(gzipped)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    let response: Dictionary = plist::from_bytes(&response)?;
    match response.get("status").and_then(Value::as_signed_integer) {
        Some(0) => {}
        Some(status) => return Err(AuthenticateError::Status(status)),
        None => return Err(AuthenticateError::NoStatus),
    }
    let certificate = response
        .get("cert")
        .and_then(Value::as_data)
        .ok_or(AuthenticateError::NoCertificate)?
        .to_vec();
    Ok(IdsIdentity::new(certificate, private_key)?)
}
