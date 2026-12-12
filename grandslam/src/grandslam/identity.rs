use super::account::{AccountHTTPSession, IDMSToken};
use super::piggyback::{PiggybackHeaders, piggyback_envelope, validate_request};
use crate::bundle_information::BundleInformation;
use crate::device::Device;
use crate::http_session::{AppleError, parse_status};
use crate::plist_request::dict_to_body;
use crate::url_bag::{URLBag, URLBagError};
use adi::proxy::{ADIError, ADIResult};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use plist::{Dictionary, Value};
use reqwest::{Method, RequestBuilder};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ValidateCodeError {
    #[error("The provided code is not valid")]
    InvalidCode,
    #[error("Could not validate the code: {0}")]
    Apple(#[from] AppleError),
    #[error("Cannot generate device authentication data: {0}")]
    Anisette(#[from] ADIError),
    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("Invalid URL bag: {0}")]
    URLBag(#[from] URLBagError),
    #[error("Unexpected validation HTTP status: {0}")]
    UnexpectedStatus(reqwest::StatusCode),
    #[error("Cannot parse server response: {0}")]
    Parsing(#[from] plist::Error),
    #[error("Invalid validation response: {0:?}")]
    InvalidResponse(Dictionary),
}

/// An account session with an IDMS credential for secondary authentication actions.
#[derive(Clone)]
pub struct IdentityHTTPSession<'adi> {
    pub account_http_session: AccountHTTPSession<'adi>,
    pub idms_token: IDMSToken,
}

impl<'adi> IdentityHTTPSession<'adi> {
    pub fn new(account_http_session: AccountHTTPSession<'adi>, idms_token: IDMSToken) -> Self {
        Self {
            account_http_session,
            idms_token,
        }
    }

    pub fn device(&self) -> &Device {
        self.account_http_session.device()
    }

    pub fn application_information(&self) -> &BundleInformation {
        self.account_http_session.application_information()
    }

    pub fn url_bag(&self) -> &URLBag {
        self.account_http_session.url_bag()
    }

    pub fn http_request_builder(&self, method: Method, url: &str) -> RequestBuilder {
        self.account_http_session.http_request_builder(method, url)
    }

    pub fn anisette_request_builder(&self, method: Method, url: &str) -> ADIResult<RequestBuilder> {
        self.account_http_session
            .anisette_request_builder(method, url)
    }

    pub fn account_request_builder(&self, method: Method, url: &str) -> ADIResult<RequestBuilder> {
        self.account_http_session
            .account_request_builder(method, url)
    }

    /// Adds Anisette and `X-Apple-Identity-Token` for secondary authentication actions.
    /// The identity header encodes this account's alternate DSID and its IDMS token.
    pub fn identity_request_builder(&self, method: Method, url: &str) -> ADIResult<RequestBuilder> {
        Ok(self.anisette_request_builder(method, url)?.header(
            "X-Apple-Identity-Token",
            BASE64_STANDARD.encode(format!(
                "{}:{}",
                self.account_http_session.alt_dsid.0, self.idms_token.0
            )),
        ))
    }

    pub async fn validate_code(&self, validation_code: &str) -> Result<(), ValidateCodeError> {
        let validate_code_url = self.url_bag().url("validateCode")?;

        // AuthKitWin uses POST only when attaching a piggyback verification body.
        let response = self
            .identity_request_builder(Method::GET, validate_code_url)?
            .header("security-code", validation_code)
            .send()
            .await?
            .error_for_status()?;
        let status = response.status();
        let body = response.bytes().await?;

        if status != reqwest::StatusCode::OK {
            return Err(ValidateCodeError::UnexpectedStatus(status));
        }

        check_validate_code_response(&body)
    }

    /// Like `validate_code`, for a login that piggybacked: iCloud for Windows POSTs the `idmsdata`
    /// of the circle's final push, and still sends the code in the `security-code` header.
    /// Unlike the GET path, a successful piggyback validation carries the account credentials (the service-token
    /// bag, the master token's parts and the session keys) in its response headers, so the
    /// caller builds the signed-in account from them rather than from the pre-2FA data.
    pub async fn validate_code_with_piggyback(
        &self,
        validation_code: &str,
        idms_data: &str,
        headers: &PiggybackHeaders,
    ) -> Result<reqwest::header::HeaderMap, ValidateCodeError> {
        let validate_code_url = self.url_bag().url("validateCode")?;

        // HACK: AKValidateLoginCode sets no Content-Type on its POST, and CFNetwork then sends
        // a form one. The server clearly doesn't parse the body as a form, so I copy that.
        let response = self
            .circle_request_builder(Method::POST, validate_code_url, headers)?
            .header("security-code", validation_code)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(dict_to_body(piggyback_envelope(validate_request(
                idms_data,
            ))))
            .send()
            .await?;
        let status = response.status();
        let response_headers = response.headers().clone();
        let body = response.bytes().await?;

        if status != reqwest::StatusCode::OK {
            return Err(ValidateCodeError::UnexpectedStatus(status));
        }

        check_validate_code_response(&body)?;
        Ok(response_headers)
    }
}

/// Windows handles the answers to GET and POST alike: 0 is valid, -21669 is a wrong code.
fn check_validate_code_response(body: &[u8]) -> Result<(), ValidateCodeError> {
    let response_plist: Dictionary = plist::from_bytes(body)?;

    match response_plist.get("ec").and_then(Value::as_signed_integer) {
        None => Err(ValidateCodeError::InvalidResponse(response_plist)),
        Some(-21669) => Err(ValidateCodeError::InvalidCode),
        Some(_) => parse_status(&response_plist).map_err(ValidateCodeError::Apple),
    }
}
