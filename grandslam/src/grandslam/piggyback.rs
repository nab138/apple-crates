use super::account::ServerProvidedData;
use super::identity::IdentityHTTPSession;
use crate::device::{Device, Locale};
use crate::plist_request::dict_to_body;
use crate::url_bag::URLBagError;
use adi::proxy::{ADIError, ADIResult};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use plist::{Dictionary, Value};
use plist_macros::dict;
use reqwest::header::HeaderMap;
use reqwest::{Method, RequestBuilder, StatusCode};
use thiserror::Error;

/// `hsc` is 409 for every secondary action, and iCloud for Windows only piggybacks on this one.
const SECONDARY_ACTION_STATUS_CODE: i64 = 409;

/// Asks the server to offer a piggyback (PBCK) second factor during the SRP exchange.
#[derive(Clone, PartialEq, Eq)]
pub struct Piggyback {
    /// The APNs push token of this device. The server pushes the circle messages to it.
    pub push_token_b: Vec<u8>,
}

/// What the server answered to a piggyback request, read from the decrypted server provided data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiggybackOffer {
    pub atxid: Option<String>,
    pub pbp: Option<i64>,
    /// iCloud for Windows reads this from the SPD itself, not from the `Status` dictionary.
    pub status_code: Option<i64>,
}

impl PiggybackOffer {
    /// Same condition as iCloud for Windows' `IsPbckingAllowed`.
    pub fn is_allowed(&self) -> bool {
        self.status_code == Some(SECONDARY_ACTION_STATUS_CODE)
    }
}

impl ServerProvidedData {
    /// The `apb` flag is the string "true" in the SPD, `pbp` is only read when it is set.
    pub fn piggyback_offer(&self) -> Option<PiggybackOffer> {
        let offer_enabled = self
            .0
            .get("apb")
            .and_then(Value::as_string)
            .is_some_and(|apb| apb.eq_ignore_ascii_case("true"));

        offer_enabled.then(|| PiggybackOffer {
            atxid: self.atxid().map(String::from),
            pbp: self.0.get("pbp").and_then(Value::as_signed_integer),
            status_code: self.0.get("status-code").and_then(Value::as_signed_integer),
        })
    }

    /// The transaction identifier every circle message must carry.
    pub fn atxid(&self) -> Option<&str> {
        self.0.get("atxid").and_then(Value::as_string)
    }

    /// `DsPrsId`, the numeric account identifier.
    pub fn ds_id(&self) -> Option<u64> {
        match self.0.get("DsPrsId") {
            Some(Value::String(text)) => text.parse().ok(),
            ds_id => ds_id.and_then(Value::as_unsigned_integer),
        }
    }
}

/// Add what iCloud for Windows puts in the SRP `cpd` when it piggybacks.
pub(crate) fn apply_piggyback(cpd: &mut Dictionary, piggyback: &Piggyback, device: &Device) {
    cpd.insert("pbe".into(), true.into());
    cpd.insert("wpbe".into(), true.into());
    // It is copied from the client parameters, where it is always set together with `pbe`.
    cpd.insert("wpba".into(), true.into());
    cpd.insert("ptkn".into(), hex::encode(&piggyback.push_token_b).into());
    // Windows only adds these two when `pbe` is set.
    cpd.insert("X-Apple-I-Device-Configuration-Mode".into(), "0".into());
    cpd.insert("AppleIDClientIdentifier".into(), device.uuid.clone().into());
}

/// One message of the circle (PAKE) exchange, sent to the `circle` URL.
#[derive(Clone, PartialEq, Eq)]
pub struct CircleMessage {
    pub atxid: String,
    /// 0 for the first message, then the step of the push this message answers.
    pub circle_step: i16,
    pub pake_data_b: Vec<u8>,
    /// The `idmsdata` of the push being answered. Absent from the first message.
    pub idms_data: Option<String>,
    pub push_token_b: Vec<u8>,
}

impl From<&CircleMessage> for Dictionary {
    fn from(message: &CircleMessage) -> Self {
        let mut request = dict! {
            "atxid": message.atxid.clone(),
            "circlestep": i64::from(message.circle_step),
            "pakedata": BASE64_STANDARD.encode(&message.pake_data_b),
            "ptkn": hex::encode(&message.push_token_b),
        };

        if let Some(idms_data) = &message.idms_data {
            request.insert("idmsdata".into(), idms_data.clone().into());
        }

        request
    }
}

/// The `Request` of the validate code POST.
pub fn validate_request(idms_data: &str) -> Dictionary {
    dict! { "idmsdata": idms_data }
}

/// Wrap a request in the `{Header: {}, Request: {..}}` envelope of the piggyback endpoints.
pub fn piggyback_envelope(request: Dictionary) -> Dictionary {
    dict! {
        "Header": Dictionary::new(),
        "Request": request,
    }
}

/// Device headers iCloud for Windows adds to its piggyback requests on top of Anisette.
/// Windows omits the first two when it cannot read them.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PiggybackHeaders {
    /// `X-Mme-Legacy-Device-Id`: lowercase hexadecimal of the legacy device identifier.
    pub legacy_device_id: Option<String>,
    /// `X-Apple-I-MD-LU`: the local user UUID.
    pub local_user_id: Option<String>,
    /// `Accept-Language`, like `en-US`. Defaults to the device's locale.
    pub language: Option<String>,
    /// `X-Mme-Country`, like `US`. Defaults to the device locale's region, then `US`.
    pub country: Option<String>,
}

impl PiggybackHeaders {
    fn apply(&self, request_builder: RequestBuilder, locale: &Locale) -> RequestBuilder {
        let language = self
            .language
            .clone()
            .unwrap_or_else(|| locale.language.replace('_', "-"));

        let country = self
            .country
            .clone()
            .or_else(|| {
                locale
                    .language
                    .split_once('_')
                    .map(|(_, region)| region.to_uppercase())
                    .filter(|region| region.len() == 2)
            })
            .unwrap_or_else(|| String::from("US"));

        let request_builder = request_builder
            .header("Accept-Language", language)
            .header("X-Mme-Country", country);
        let request_builder = match &self.legacy_device_id {
            Some(legacy_device_id) => {
                request_builder.header("X-Mme-Legacy-Device-Id", legacy_device_id)
            }
            None => request_builder,
        };

        match &self.local_user_id {
            Some(local_user_id) => request_builder.header("X-Apple-I-MD-LU", local_user_id),
            None => request_builder,
        }
    }
}

#[derive(Debug, Error)]
pub enum CircleError {
    #[error("Cannot generate device authentication data: {0}")]
    Anisette(#[from] ADIError),
    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),
    // vvv Internal errors vvv
    #[error("Invalid URL bag: {0}")]
    URLBag(#[from] URLBagError),
    #[error("Cannot parse server response: {0}")]
    Parsing(#[from] plist::Error),
}

/// Whatever the circle endpoint answered, whichever the HTTP status.
pub struct CircleResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Dictionary,
}

impl CircleResponse {
    /// The Bluetooth service identifier of the circle, in the answer to the first message.
    pub fn service_id(&self) -> Option<&str> {
        self.body.get("sid").and_then(Value::as_string)
    }
}

impl<'adi> IdentityHTTPSession<'adi> {
    /// Identity request with the extra headers iCloud for Windows sends with piggyback requests.
    pub fn circle_request_builder(
        &self,
        method: Method,
        url: &str,
        headers: &PiggybackHeaders,
    ) -> ADIResult<RequestBuilder> {
        Ok(headers.apply(
            self.identity_request_builder(method, url)?,
            &self.device().locale,
        ))
    }

    /// POST a message to the `circle` URL. `request` is what goes under `Request`.
    pub async fn send_circle_message(
        &self,
        request: Dictionary,
        headers: &PiggybackHeaders,
    ) -> Result<CircleResponse, CircleError> {
        let circle_url = self.url_bag().url("circle")?;

        // The circle answers its errors with a plist too, so I don't fail on the HTTP status.
        let response = self
            .circle_request_builder(Method::POST, circle_url, headers)?
            .header("Content-Type", "text/x-xml-plist")
            .body(dict_to_body(piggyback_envelope(request)))
            .send()
            .await?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.bytes().await?;

        Ok(CircleResponse {
            status,
            headers,
            body: plist::from_bytes(&body)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::account::{AccountHTTPSession, AltDSID, IDMSToken};
    use super::*;
    use crate::bundle_information::AUTH_KIT_BUNDLE_INFORMATION;
    use crate::device::OperatingSystemInfo;
    use crate::http_session::{AnisetteHTTPSession, BasicHTTPSession, HTTPSession};
    use crate::url_bag::URLBagV1;
    use adi::proxy::{ADIAccount, ADIProvisioningSession, ADIProxy};

    struct UnprovisionedADI;

    impl ADIProxy for UnprovisionedADI {
        fn is_machine_provisioned(&self, _: i64) -> ADIResult<bool> {
            Ok(false)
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
            Err(ADIError::InvalidParameters)
        }
        fn synchronize(&self, _: i64, _: &[u8]) -> ADIResult<(Vec<u8>, Vec<u8>)> {
            Err(ADIError::InvalidParameters)
        }
        fn erase_provisioning(&self, _: i64) -> ADIResult<()> {
            Err(ADIError::InvalidParameters)
        }
        fn request_otp(&self, _: i64) -> ADIResult<(Vec<u8>, Vec<u8>)> {
            Err(ADIError::InvalidParameters)
        }
    }

    fn device() -> Device {
        Device {
            model: "PC".to_string(),
            operating_system: OperatingSystemInfo::new("11", "26100"),
            uuid: "UUID-1".to_string(),
            ..Default::default()
        }
    }

    fn message(circle_step: i16, idms_data: Option<&str>) -> CircleMessage {
        CircleMessage {
            atxid: "tx".to_string(),
            circle_step,
            pake_data_b: vec![0xfb, 0xff],
            idms_data: idms_data.map(String::from),
            push_token_b: vec![0x0a, 0xff, 0x10],
        }
    }

    #[test]
    fn the_first_circle_message_has_no_idms_data() {
        let request = Dictionary::from(&message(0, None));

        assert_eq!(request.len(), 4);
        assert_eq!(request.get("atxid").and_then(Value::as_string), Some("tx"));
        assert_eq!(
            request.get("circlestep").and_then(Value::as_signed_integer),
            Some(0)
        );
        assert_eq!(
            request.get("pakedata").and_then(Value::as_string),
            Some("+/8=")
        );
        assert_eq!(
            request.get("ptkn").and_then(Value::as_string),
            Some("0aff10")
        );
    }

    #[test]
    fn a_circle_reply_carries_the_idms_data_of_the_push() {
        let request = Dictionary::from(&message(2, Some("opaque")));

        assert_eq!(request.len(), 5);
        assert_eq!(
            request.get("circlestep").and_then(Value::as_signed_integer),
            Some(2)
        );
        assert_eq!(
            request.get("idmsdata").and_then(Value::as_string),
            Some("opaque")
        );
    }

    #[test]
    fn requests_are_wrapped_in_an_envelope_with_an_empty_header() {
        let envelope = piggyback_envelope(validate_request("opaque"));

        assert_eq!(envelope.len(), 2);
        assert_eq!(
            envelope.get("Header").and_then(Value::as_dictionary),
            Some(&Dictionary::new())
        );
        let request = envelope.get("Request").and_then(Value::as_dictionary);
        assert_eq!(
            request.and_then(|request| request.get("idmsdata")?.as_string()),
            Some("opaque")
        );
        assert_eq!(request.map(Dictionary::len), Some(1));
    }

    #[test]
    fn the_piggyback_cpd_matches_windows() {
        let mut cpd = dict! { "pbe": false, "svct": "iCloud" };
        let piggyback = Piggyback {
            push_token_b: vec![0xab, 0xcd],
        };
        apply_piggyback(&mut cpd, &piggyback, &device());

        for flag in ["pbe", "wpbe", "wpba"] {
            assert_eq!(cpd.get(flag).and_then(Value::as_boolean), Some(true));
        }
        assert_eq!(cpd.get("ptkn").and_then(Value::as_string), Some("abcd"));
        assert_eq!(
            cpd.get("AppleIDClientIdentifier")
                .and_then(Value::as_string),
            Some("UUID-1")
        );
        assert_eq!(cpd.get("svct").and_then(Value::as_string), Some("iCloud"));
    }

    fn server_provided_data(apb: Option<&str>) -> ServerProvidedData {
        let mut spd = dict! {
            "adsid": "alt",
            "atxid": "tx",
            "DsPrsId": 42,
            "pbp": 1,
            "status-code": 409,
        };
        if let Some(apb) = apb {
            spd.insert("apb".into(), apb.into());
        }
        ServerProvidedData(spd)
    }

    #[test]
    fn the_piggyback_offer_comes_from_the_server_provided_data() {
        let offer = server_provided_data(Some("True")).piggyback_offer();
        assert_eq!(
            offer,
            Some(PiggybackOffer {
                atxid: Some("tx".to_string()),
                pbp: Some(1),
                status_code: Some(409),
            })
        );
        assert!(offer.is_some_and(|offer| offer.is_allowed()));

        assert_eq!(server_provided_data(Some("false")).piggyback_offer(), None);
        assert_eq!(server_provided_data(None).piggyback_offer(), None);

        let spd = server_provided_data(None);
        assert_eq!((spd.atxid(), spd.ds_id()), (Some("tx"), Some(42)));
    }

    fn identity_session(adi_proxy: &UnprovisionedADI) -> IdentityHTTPSession<'_> {
        let basic_http_session = BasicHTTPSession::new(
            reqwest::Client::builder(),
            device(),
            AUTH_KIT_BUNDLE_INFORMATION,
        )
        .unwrap();
        let anisette_http_session = AnisetteHTTPSession::new(
            HTTPSession::new(basic_http_session, URLBagV1::default().into()),
            adi_proxy,
        );
        IdentityHTTPSession::new(
            AccountHTTPSession::new(anisette_http_session, AltDSID::from("alt".to_string())),
            IDMSToken("token".to_string()),
        )
    }

    #[test]
    fn circle_requests_default_to_the_device_locale() {
        let adi_proxy = UnprovisionedADI;
        let mut session = identity_session(&adi_proxy);
        session
            .account_http_session
            .anisette_http_session
            .http_session
            .basic_http_session = BasicHTTPSession::new(
            reqwest::Client::builder(),
            Device {
                locale: Locale {
                    language: "fr_CA".to_string(),
                    time_zone: "America/Toronto".to_string(),
                },
                ..device()
            },
            AUTH_KIT_BUNDLE_INFORMATION,
        )
        .unwrap();

        let request = session
            .circle_request_builder(
                Method::POST,
                "https://example.test/circle",
                &PiggybackHeaders::default(),
            )
            .unwrap()
            .build()
            .unwrap();

        let header = |name: &str| request.headers().get(name).and_then(|v| v.to_str().ok());
        assert_eq!(header("Accept-Language"), Some("fr-CA"));
        assert_eq!(header("X-Mme-Country"), Some("CA"));
    }

    #[test]
    fn circle_requests_carry_the_identity_and_windows_headers() {
        let adi_proxy = UnprovisionedADI;
        let session = identity_session(&adi_proxy);

        let headers = PiggybackHeaders {
            legacy_device_id: Some("00ff".to_string()),
            local_user_id: Some("USER".to_string()),
            language: Some("fr-FR".to_string()),
            country: Some("FR".to_string()),
        };
        let request = session
            .circle_request_builder(Method::POST, "https://example.test/circle", &headers)
            .unwrap()
            .build()
            .unwrap();

        let header = |name: &str| request.headers().get(name).and_then(|v| v.to_str().ok());
        assert_eq!(
            header("X-Apple-Identity-Token"),
            Some(BASE64_STANDARD.encode("alt:token").as_str())
        );
        assert_eq!(header("X-Mme-Legacy-Device-Id"), Some("00ff"));
        assert_eq!(header("X-Apple-I-MD-LU"), Some("USER"));
        assert_eq!(header("Accept-Language"), Some("fr-FR"));
        assert_eq!(header("X-Mme-Country"), Some("FR"));
    }
}
