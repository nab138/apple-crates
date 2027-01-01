use crate::bundle_information::{AUTH_KIT_BUNDLE_INFORMATION, BundleInformation};
use crate::device::Device;
use crate::url_bag::{URLBag, URLBagError};
use adi::proxy::{ADIProxy, ADIResult, AMD_DS_ID, GRANDSLAM_DS_ID};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use chrono::{Local, SecondsFormat};
use plist::{Dictionary, Value};
use reqwest::header::{HeaderMap, InvalidHeaderValue};
use reqwest::{Client, ClientBuilder, Method, RequestBuilder};
use std::sync::Arc;
use thiserror::Error;

const SIMULATED_AUTHENTICATION_FRAMEWORK_INFORMATION: BundleInformation =
    AUTH_KIT_BUNDLE_INFORMATION;

/// Error returned by Apple servers' endpoints
#[derive(Debug, Error)]
#[error("{message} ({code})")]
pub struct AppleError {
    // description: String,
    pub code: i64,
    pub subcode: Option<i64>,
    pub message: String,
}

/// Retry information returned with HTTP 503, without retaining the request or credentials.
#[derive(Debug, thiserror::Error)]
#[error("The Apple service is temporarily unavailable (HTTP 503)")]
pub struct ServiceUnavailable {
    pub retry_after: Option<std::time::Duration>,
}

impl ServiceUnavailable {
    pub(crate) fn from_response(response: &reqwest::Response) -> Option<Self> {
        if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| match value.trim().parse::<u64>() {
                    Ok(seconds) => Some(std::time::Duration::from_secs(seconds)),
                    Err(_) => chrono::DateTime::parse_from_rfc2822(value)
                        .ok()
                        .map(|date| {
                            (date.with_timezone(&chrono::Utc) - chrono::Utc::now())
                                .to_std()
                                .unwrap_or_default()
                        }),
                });
            Some(ServiceUnavailable { retry_after })
        } else {
            None
        }
    }
}

/// Parse the Status field of an Apple server Response.
/// Returns the AppleError if there is one reported.
pub fn parse_status(status_dict: &Dictionary) -> Result<(), AppleError> {
    // Some responses have no status code at all, and errors don't always come with a message.
    match status_dict.get("ec").and_then(Value::as_signed_integer) {
        None | Some(0) => Ok(()),
        Some(code) => Err(AppleError {
            code,
            subcode: status_dict.get("sec").and_then(Value::as_signed_integer),
            message: status_dict
                .get("em")
                .and_then(Value::as_string)
                .unwrap_or("Unknown error")
                .to_string(),
        }),
    }
}

/// Abstracts a session with Apple servers.
#[derive(Clone)]
pub struct BasicHTTPSession {
    // Its headers are baked into the client, so none of these can change on their own.
    client: Client,
    client_builder: Arc<dyn Fn() -> ClientBuilder + Send + Sync>,
    client_headers: HeaderMap,
    device: Device,
    application_information: BundleInformation,
}

#[derive(Clone)]
pub struct HTTPSession {
    pub basic_http_session: BasicHTTPSession,
    pub url_bag: URLBag,
}

#[derive(Debug, Error)]
pub enum HTTPSessionCreationError {
    #[error("Cannot build the client identification headers: {0}")]
    InvalidHeader(#[from] InvalidHeaderValue),
    #[error("Network error: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("Cannot read the URL bag: {0}")]
    URLBag(#[from] URLBagError),
}

fn client_default_headers(
    device: &Device,
    application_information: &BundleInformation,
) -> Result<HeaderMap, InvalidHeaderValue> {
    let mut headers = HeaderMap::new();
    headers.insert(
        "User-Agent",
        format!(
            "{}/{}",
            application_information.bundle_name, application_information.bundle_version
        )
        .parse()?,
    );
    headers.insert(
        "X-MMe-Client-Info",
        device
            .server_friendly_description(
                &SIMULATED_AUTHENTICATION_FRAMEWORK_INFORMATION,
                application_information,
            )
            .parse()?,
    );
    headers.insert("X-Mme-Device-Id", device.uuid.parse()?);
    headers.insert(
        "X-Apple-Client-App-Name",
        application_information.bundle_name.parse()?,
    );
    Ok(headers)
}

fn build_client(
    client_builder: ClientBuilder,
    headers: &HeaderMap,
) -> Result<Client, reqwest::Error> {
    client_builder
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(headers.clone())
        .connection_verbose(false)
        .build()
}

impl BasicHTTPSession {
    /// Calls `client_builder` initially and when rebuilding the client, preserving caller
    /// settings (root certificates, proxy, timeouts…). This disables redirection and sets
    /// the default device/application headers. Send other headers per request.
    pub fn new(
        client_builder: impl Fn() -> ClientBuilder + Send + Sync + 'static,
        device: Device,
        application_information: BundleInformation,
    ) -> Result<Self, HTTPSessionCreationError> {
        let client_headers = client_default_headers(&device, &application_information)?;
        let client = build_client(client_builder(), &client_headers)?;

        Ok(BasicHTTPSession {
            client,
            client_builder: Arc::new(client_builder),
            client_headers,
            device,
            application_information,
        })
    }

    /// Replace this session's client with a fresh connection pool and the same configuration.
    pub fn rebuild_client(&mut self) -> Result<(), reqwest::Error> {
        self.client = build_client((self.client_builder)(), &self.client_headers)?;
        Ok(())
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn device(&self) -> &Device {
        &self.device
    }

    pub fn application_information(&self) -> &BundleInformation {
        &self.application_information
    }

    pub fn basic_request_builder(&self, method: Method, url: &str) -> RequestBuilder {
        let client_time = Local::now()
            .to_utc()
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        self.client
            .request(method, url)
            .header("X-Apple-I-Client-Time", client_time)
    }
}

impl HTTPSession {
    pub fn new(basic_http_session: BasicHTTPSession, url_bag: URLBag) -> Self {
        Self {
            basic_http_session,
            url_bag,
        }
    }

    pub fn replace_url_bag(&mut self, url_bag: URLBag) {
        self.url_bag = url_bag;
    }

    pub fn client(&self) -> &Client {
        self.basic_http_session.client()
    }

    pub fn device(&self) -> &Device {
        self.basic_http_session.device()
    }

    pub fn application_information(&self) -> &BundleInformation {
        self.basic_http_session.application_information()
    }

    pub fn http_request_builder(&self, method: Method, url: &str) -> RequestBuilder {
        self.basic_http_session.basic_request_builder(method, url)
    }
}

#[derive(Clone)]
pub struct AnisetteHTTPSession<'adi> {
    pub http_session: HTTPSession,
    pub adi_proxy: &'adi dyn ADIProxy,
}

impl<'adi> AnisetteHTTPSession<'adi> {
    pub fn new(http_session: HTTPSession, adi_proxy: &'adi dyn ADIProxy) -> Self {
        Self {
            http_session,
            adi_proxy,
        }
    }

    pub fn client(&self) -> &Client {
        self.http_session.client()
    }

    pub fn device(&self) -> &Device {
        self.http_session.device()
    }

    pub fn application_information(&self) -> &BundleInformation {
        self.http_session.application_information()
    }

    pub fn url_bag(&self) -> &URLBag {
        &self.http_session.url_bag
    }

    pub fn http_request_builder(&self, method: Method, url: &str) -> RequestBuilder {
        self.http_session.http_request_builder(method, url)
    }

    pub fn anisette_request_builder(&self, method: Method, url: &str) -> ADIResult<RequestBuilder> {
        let mut request_builder = self.http_request_builder(method, url);

        if self.adi_proxy.is_machine_provisioned(GRANDSLAM_DS_ID)? {
            let (mid_b, otp_b) = self.adi_proxy.request_otp(GRANDSLAM_DS_ID)?;

            let mid = BASE64_STANDARD.encode(mid_b);
            let otp = BASE64_STANDARD.encode(otp_b);

            let rinfo = self.adi_proxy.get_idms_routing(GRANDSLAM_DS_ID)?;

            request_builder = request_builder
                .header("X-Apple-I-MD", otp)
                .header("X-Apple-I-MD-M", mid)
                .header("X-Apple-I-MD-RINFO", rinfo);
        }

        if self.adi_proxy.is_machine_provisioned(AMD_DS_ID)? {
            let (mid_b, otp_b) = self.adi_proxy.request_otp(AMD_DS_ID)?;

            let mid = BASE64_STANDARD.encode(mid_b);
            let otp = BASE64_STANDARD.encode(otp_b);

            request_builder = request_builder
                .header("X-Apple-I-AMD", otp)
                .header("X-Apple-I-AMD-M", mid);
        }

        Ok(request_builder)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist_macros::dict;

    #[test]
    fn status_codes_report_apple_errors() {
        assert!(parse_status(&Dictionary::new()).is_ok());
        assert!(parse_status(&dict! { "ec": 0, "em": "" }).is_ok());

        let error =
            parse_status(&dict! { "ec": -22406, "em": "Wrong password", "sec": 2 }).unwrap_err();
        assert_eq!(
            (error.code, error.subcode, error.message.as_str()),
            (-22406, Some(2), "Wrong password")
        );

        // Errors without a message are still errors.
        let error = parse_status(&dict! { "ec": -1 }).unwrap_err();
        assert_eq!(error.message, "Unknown error");
    }
}
