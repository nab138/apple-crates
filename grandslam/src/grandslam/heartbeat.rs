use super::account::AccountHTTPSession;
use super::app::{AppToken, Token};
use crate::http_session::{AppleError, parse_status};
use crate::plist_request::dict_to_body;
use adi::proxy::{ADIError, ADIResult};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use chrono::{Local, SecondsFormat};
use plist::{Dictionary, Value};
use plist_macros::dict;
use reqwest::{Method, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HeartbeatToken(String);

impl From<String> for HeartbeatToken {
    fn from(token: String) -> Self {
        Self(token)
    }
}

impl AsRef<str> for HeartbeatToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AppToken for HeartbeatToken {
    const APP_TOKEN_IDENTIFIER: &'static str = "com.apple.gs.idms.hb";
}

#[derive(Debug, Error)]
pub enum AuthenticatedRequestError {
    #[error("Server returned: {0}")]
    Apple(#[from] AppleError),
    #[error("Cannot generate Anisette headers: {0}")]
    Anisette(#[from] ADIError),
    #[error("Invalid URL bag")]
    InvalidURLBag,
    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("Invalid server response: {0}")]
    InvalidResponse(plist::Error),
    #[error("Invalid device list: {0}")]
    InvalidDeviceList(serde_json::Error),
}

pub type AuthenticatedRequestResult<T> = Result<T, AuthenticatedRequestError>;

#[derive(Debug, Error)]
pub enum PostDataError {
    #[error("Cannot serialize the device data: {0}")]
    Serialization(#[from] plist::Error),
    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("Cannot generate device authentication data: {0}")]
    Anisette(#[from] ADIError),
    #[error("Apple rejected the check-in: {0}")]
    Apple(#[from] AppleError),
    #[error("Check-in returned HTTP {0}")]
    HttpStatus(StatusCode),
    #[error("Invalid URL bag")]
    InvalidURLBag,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    ICloud,
    ITunesStore,
    IMessage,
    FaceTime,
    GameCenter,
    Piggybacking,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckInEvent {
    Liveness,
    UpdateDeviceState,
    SignOutAll,
    SignOutService(Service),
}

impl Serialize for CheckInEvent {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            CheckInEvent::Liveness => "liveness",
            CheckInEvent::UpdateDeviceState => "update-device-state",
            CheckInEvent::SignOutAll => "signout-all",
            CheckInEvent::SignOutService(service) => match service {
                Service::ICloud => "signout-icloud",
                Service::ITunesStore => "signout-itunesstore",
                Service::IMessage => "signout-imessage",
                Service::FaceTime => "signout-facetime",
                Service::GameCenter => "signout-gamecenter",
                Service::Piggybacking => "signout-piggybacking",
            },
        })
    }
}

#[derive(Deserialize)]
struct TrustedDeviceList {
    #[serde(default)]
    devices: Vec<TrustedDevice>,
}

/// A device in the Apple Account's list. The wire names are `AATrustedDevice`'s.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedDevice {
    pub id: Option<String>,
    pub name: Option<String>,
    pub model_name: Option<String>,
    pub os_version: Option<String>,
    pub current_device: Option<bool>,
    pub list_image_location: Option<String>,
    pub list_image_location2x: Option<String>,
    pub list_image_location3x: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct DeviceData {
    #[serde(rename = "circleStatus")]
    pub circle_status: Option<bool>,
    #[serde(rename = "dc")]
    pub device_color: Option<String>,
    #[serde(rename = "dn")]
    pub device_name: Option<String>,
    pub event: Option<CheckInEvent>,
    pub imei: Option<String>,
    #[serde(rename = "loc")]
    pub locale: Option<String>,
    #[serde(rename = "pn")]
    pub phone_number: Option<String>,
    #[serde(rename = "ptkn")]
    pub push_token: Option<String>,
    pub services: Option<Vec<String>>,
    #[serde(rename = "sn")]
    pub serial_number: Option<String>,
}

#[derive(Clone)]
pub struct HeartbeatHTTPSession<'lt, 'adi> {
    pub http_session: AccountHTTPSession<'lt, 'adi>,
    pub token: Token<HeartbeatToken>,
}

impl<'lt, 'adi> HeartbeatHTTPSession<'lt, 'adi> {
    pub fn new(http_session: AccountHTTPSession<'lt, 'adi>, token: Token<HeartbeatToken>) -> Self {
        Self {
            http_session,
            token,
        }
    }

    pub fn simple_request_builder(&self, method: Method, url: &str) -> RequestBuilder {
        self.http_session.simple_request_builder(method, url)
    }

    pub fn anisette_request_builder(&self, method: Method, url: &str) -> ADIResult<RequestBuilder> {
        self.http_session.anisette_request_builder(method, url)
    }

    pub fn account_request_builder(&self, method: Method, url: &str) -> ADIResult<RequestBuilder> {
        self.http_session.account_request_builder(method, url)
    }

    pub fn heartbeat_request_builder(
        &self,
        method: Method,
        url: &str,
    ) -> ADIResult<RequestBuilder> {
        self.account_request_builder(method, url).map(|builder| {
            let client_time = Local::now()
                .to_utc()
                .to_rfc3339_opts(SecondsFormat::Secs, true);

            let timezone = iana_time_zone::get_timezone().unwrap_or_else(|_| "UTC".to_string());
            let locale = sys_locale::get_locale().unwrap_or_else(|| String::from("en-US"));
            let apple_locale = locale.replace('-', "_");

            builder
                .header("Accept-Language", locale)
                .header(
                    "X-Apple-HB-Token",
                    BASE64_STANDARD.encode(format!(
                        "{}:{}",
                        self.http_session.alt_dsid.0, self.token.token.0
                    )),
                )
                .header("X-Apple-Locale", apple_locale)
                .header("X-Apple-I-Client-Time", client_time)
                .header("X-Apple-I-TimeZone", timezone)
        })
    }

    pub async fn fetch_user_info(&self) -> AuthenticatedRequestResult<Dictionary> {
        let url = self
            .http_session
            .http_session
            .url_bag()
            .get("fetchUserInfo")
            .and_then(Value::as_string)
            .ok_or(AuthenticatedRequestError::InvalidURLBag)?;

        let response = self
            .heartbeat_request_builder(Method::GET, url)?
            .send()
            .await?
            .bytes()
            .await?;

        let dict =
            plist::from_bytes(&response).map_err(AuthenticatedRequestError::InvalidResponse)?;

        parse_status(&dict)?;

        Ok(dict)
    }

    /// The devices the Apple Account trusts, as AppleAccount's `AADeviceList` requests them.
    pub async fn fetch_trusted_devices(&self) -> AuthenticatedRequestResult<Vec<TrustedDevice>> {
        let url_bag = self.http_session.http_session.url_bag();
        let url = ["trustedDevices", "deviceListUrl"]
            .into_iter()
            .find_map(|key| url_bag.get(key).and_then(Value::as_string))
            .ok_or(AuthenticatedRequestError::InvalidURLBag);
        if url.is_err() {
            log::debug!(
                "No device list URL in the URL bag; keys: {}",
                url_bag.keys().cloned().collect::<Vec<_>>().join(", ")
            );
        }
        let url = url?;

        let response = self
            .heartbeat_request_builder(Method::GET, url)?
            .header("Accept", "application/json")
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;

        // The request asks for JSON; the other GrandSlam services answer in property lists.
        let list: TrustedDeviceList = if response.trim_ascii_start().starts_with(b"{") {
            serde_json::from_slice(&response)
                .map_err(AuthenticatedRequestError::InvalidDeviceList)?
        } else {
            plist::from_bytes(&response).map_err(AuthenticatedRequestError::InvalidResponse)?
        };

        Ok(list.devices)
    }

    /// Check-in succeeds on HTTP 200; AuthKitWin does not interpret its response body.
    pub async fn post_data(&self, device_data: DeviceData) -> Result<(), PostDataError> {
        let post_data = plist::to_value(&device_data).map_err(PostDataError::Serialization)?;
        let post_data_url = self
            .http_session
            .http_session
            .url_bag()
            .get("postData")
            .and_then(Value::as_string)
            .ok_or(PostDataError::InvalidURLBag)?;

        let request = dict! {
            "Request": post_data,
            "Header": Dictionary::new(),
        };

        let response = self
            .heartbeat_request_builder(Method::POST, post_data_url)?
            .header("Content-Type", "text/x-xml-plist")
            .body(dict_to_body(request))
            .send()
            .await?;

        let status = response.status();
        if status == StatusCode::OK {
            // macOS reads `livenessNonce`, `attestationNonce`, `sendAttestationOSVersion`
            // and `actionNeeded` here. A development diagnostic: the reply, verbatim.
            if let Ok(body) = response.bytes().await
                && let Ok(reply) = plist::from_bytes::<Dictionary>(&body)
            {
                log::debug!("Check-in response: {reply:?}");
            }
            return Ok(());
        }
        // A rejected check-in may explain itself in a GrandSlam status dictionary.
        let body = response.bytes().await?;
        if let Ok(response) = plist::from_bytes::<Dictionary>(&body) {
            let status_dict = response
                .get("Response")
                .and_then(Value::as_dictionary)
                .unwrap_or(&response);
            parse_status(
                status_dict
                    .get("Status")
                    .and_then(Value::as_dictionary)
                    .unwrap_or(status_dict),
            )?;
        }
        Err(PostDataError::HttpStatus(status))
    }
}

#[cfg(test)]
mod trusted_device_tests {
    use super::*;

    #[test]
    fn reads_the_displayed_device_fields_and_ignores_the_rest() {
        let list: TrustedDeviceList = serde_json::from_str(
            r#"{"status":0,"manageDevices":true,"devices":[
                {"id":"A1","name":"Ada's Mac","modelName":"MacBook Pro 14\"","osVersion":"macOS 15",
                 "currentDevice":true,"pushToken":"secret"},
                {"name":"Phone"}]}"#,
        )
        .unwrap();
        assert_eq!(list.devices.len(), 2);
        assert_eq!(list.devices[0].name.as_deref(), Some("Ada's Mac"));
        assert_eq!(list.devices[0].current_device, Some(true));
        assert!(list.devices[1].id.is_none());
    }
}
