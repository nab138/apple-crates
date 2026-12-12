use super::account::{
    AccountHTTPSession, ResponseTokenError, compact_header_token, header_token, pe_header_token,
};
use crate::bundle_information::BundleInformation;
use crate::device::Device;
use crate::url_bag::URLBag;
use adi::proxy::ADIResult;
use plist::Dictionary;
use plist_macros::dict;
use reqwest::header::HeaderMap;
use reqwest::{Method, RequestBuilder};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct Token<T: AppToken> {
    pub duration: u64,
    // #[serde(rename = "cts")]
    // pub start_epoch_millis: u64,
    #[serde(rename = "expiry")]
    pub expiry_epoch_millis: u64,
    pub token: T,
}

/// An app token for a service identifier supplied at runtime.
#[derive(Clone, Serialize, Deserialize)]
pub struct RawToken {
    pub duration: u64,
    #[serde(rename = "expiry")]
    pub expiry_epoch_millis: u64,
    pub token: String,
}

impl<T: AppToken> From<RawToken> for Token<T> {
    fn from(token: RawToken) -> Self {
        Self {
            duration: token.duration,
            expiry_epoch_millis: token.expiry_epoch_millis,
            token: T::from(token.token),
        }
    }
}

pub trait AppToken: From<String> + AsRef<str> {
    const APP_TOKEN_IDENTIFIER: &'static str;
}

#[derive(Clone)]
pub struct TokenBag(pub(super) Dictionary);

impl TokenBag {
    /// Extract app, heartbeat and password-equivalent tokens. Missing headers produce
    /// an empty bag.
    pub fn from_response_headers(headers: &HeaderMap) -> Result<Self, ResponseTokenError> {
        let mut tokens = Dictionary::new();
        for value in headers.get_all("x-apple-pe-token") {
            let (service, token) = pe_header_token(value, "x-apple-pe-token")?;
            let value = dict! {
                "token": token.token,
                "duration": token.duration,
                "expiry": token.expiry_epoch_millis,
            };
            if tokens.insert(service, value.into()).is_some() {
                return Err(ResponseTokenError::DuplicateService);
            }
        }
        for name in ["x-apple-gs-token", "x-apple-hb-token"] {
            for value in headers.get_all(name) {
                let (service, token) = header_token(value, name)?;
                let value = dict! {
                    "token": token.token,
                    "duration": token.duration,
                    "expiry": token.expiry_epoch_millis,
                };
                if tokens.insert(service, value.into()).is_some() {
                    return Err(ResponseTokenError::DuplicateService);
                }
            }
        }
        Ok(Self(tokens))
    }

    /// Extract the service, heartbeat and password-equivalent tokens from a piggyback
    /// validate-code response, whose tokens use the compact `service:token[:duration]` form.
    /// The `com.apple.gs.idms.auth` identity token is the master credential, not a bag entry.
    pub fn from_piggyback_headers(headers: &HeaderMap) -> Result<Self, ResponseTokenError> {
        let mut tokens = Dictionary::new();
        for name in ["x-apple-gs-token", "x-apple-hb-token", "x-apple-pe-token"] {
            for value in headers.get_all(name) {
                let (service, token) = compact_header_token(value, name)?;
                let value = dict! {
                    "token": token.token,
                    "duration": token.duration,
                    "expiry": token.expiry_epoch_millis,
                };
                if tokens.insert(service, value.into()).is_some() {
                    return Err(ResponseTokenError::DuplicateService);
                }
            }
        }
        Ok(Self(tokens))
    }

    pub fn entries(&self) -> Result<std::collections::BTreeMap<String, RawToken>, plist::Error> {
        self.0
            .iter()
            .map(|(service, value)| Ok((service.clone(), plist::from_value(value)?)))
            .collect()
    }

    pub fn get<T: AppToken>(&self) -> Option<Token<T>> {
        let token: RawToken = plist::from_value(self.0.get(T::APP_TOKEN_IDENTIFIER)?).ok()?;
        Some(token.into())
    }
}

#[derive(Clone)]
pub struct AppHTTPSession<'adi, T: AppToken> {
    pub account_http_session: AccountHTTPSession<'adi>,
    pub token: Token<T>,
}

impl<'adi, T: AppToken> AppHTTPSession<'adi, T> {
    pub fn new(account_http_session: AccountHTTPSession<'adi>, token: Token<T>) -> Self {
        Self {
            account_http_session,
            token,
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

    pub fn app_request_builder(&self, method: Method, url: &str) -> ADIResult<RequestBuilder> {
        self.app_request_builder_with_content_type(method, url, "text/x-xml-plist")
    }

    /// The app request for a service that speaks another media type, which it is sent and asked in.
    pub fn app_request_builder_with_content_type(
        &self,
        method: Method,
        url: &str,
        content_type: &str,
    ) -> ADIResult<RequestBuilder> {
        Ok(self
            .account_request_builder(method, url)?
            .header("Content-Type", content_type)
            .header("Accept", content_type)
            .header("X-Apple-App-Info", T::APP_TOKEN_IDENTIFIER)
            .header("X-Apple-GS-Token", self.token.token.as_ref()))
    }
}
