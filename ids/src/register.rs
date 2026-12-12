//! The IDS `register` step: enrol this device for an IDS service using the
//! authenticateDS identity certificate and the APS push identity. This is the
//! step that, for iMessage, demands a device validation-data (NAC) blob; we
//! deliberately OMIT it — on an account/service that does not require it the
//! register succeeds, otherwise Apple answers `6004` (retry with a new absinthe
//! context) without any account penalty.

use crate::identity::IdsIdentity;
use crate::message_identity::{
    MessageIdentity, MessageIdentityError, PUBLIC_MESSAGE_IDENTITY_VERSION,
};
use aps::{NonceError, NonceKind, PushIdentity, signed_nonce};
use base64::prelude::*;
use flate2::Compression;
use flate2::write::GzEncoder;
use grandslam::http_session::AnisetteHTTPSession;
use plist::{Dictionary, Value};
use plist_macros::dict;
use reqwest::Method;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use uuid::Uuid;

/// The pinned `register` endpoint — what the `id-register` bag key resolves to.
const REGISTER_URL: &str =
    "https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/register";
const REGISTER_BAG_KEY: &str = "id-register";
const PROTOCOL_VERSION: &str = "1640";
const KEYCHAINSYNC_SERVICE: &str = "com.apple.private.alloy.keychainsync";
/// Seconds between the Unix epoch and Apple's 2001-01-01 reference date.
const APPLE_EPOCH: u64 = 978_307_200;

/// What a device advertises about itself in the register body.
pub struct RegisterDevice<'lt> {
    pub device_name: &'lt str,
    pub hardware_version: &'lt str,
    pub os_version: &'lt str,
    pub software_version: &'lt str,
    pub os_build: &'lt str,
}

/// The result of a register attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterOutcome {
    /// The first user registered, and Apple issued its identity certificate.
    Registered { certificate: Vec<u8> },
    /// Apple answered `6004`: it wants a device validation-data (NAC) blob. Nothing
    /// was registered and the account is not penalised, so the register can be
    /// retried with validation data.
    ValidationDataRequired,
    /// Apple refused the register. `status` is the top-level status, or the first
    /// user's when the top level succeeded.
    Rejected {
        status: i64,
        message: Option<String>,
    },
}

/// The top-level status asking for device validation data.
const VALIDATION_DATA_REQUIRED: i64 = 6004;

#[derive(Debug, Error)]
pub enum RegisterError {
    #[error("Cannot generate device authentication data: {0}")]
    Anisette(#[from] adi::proxy::ADIError),
    #[error("IDS register request failed: {0}")]
    Network(#[from] reqwest::Error),
    #[error("Cannot encode the register request: {0}")]
    Plist(#[from] plist::Error),
    #[error("Cannot compress the register request: {0}")]
    Gzip(#[from] std::io::Error),
    #[error("Cannot sign the register request: {0}")]
    Signature(#[from] NonceError),
    #[error("Cannot build the message identity: {0}")]
    MessageIdentity(#[from] MessageIdentityError),
    #[error("IDS register returned no status")]
    NoStatus,
    #[error("IDS register succeeded but returned no certificate")]
    NoCertificate,
}

/// Register this device for the keychain-sync IDS service. `ids_identity` is the
/// authenticateDS certificate for `user_id` (the realm user id / profile-id);
/// `push_identity`/`push_token` come from a live APS connection that must stay
/// open across this call. `message_identity` is the device's message keys, whose
/// public halves are registered: the caller generates it and must keep it, since
/// messages for this registration can only be handled with its private keys.
/// Sends NO validation data.
pub async fn register(
    session: &AnisetteHTTPSession<'_>,
    ids_identity: &IdsIdentity,
    push_identity: &PushIdentity,
    push_token: &[u8; 32],
    user_id: &str,
    message_identity: &MessageIdentity,
    device: &RegisterDevice<'_>,
) -> Result<RegisterOutcome, RegisterError> {
    let body = register_body(user_id, device, message_identity)?;
    let mut body_xml = Vec::new();
    plist::to_writer_xml(&mut body_xml, &body)?;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&body_xml)?;
    let gzipped = encoder.finish()?;

    // Both signatures bind the bag key, an empty field, the body and the push token.
    let fields: [&[u8]; 4] = [REGISTER_BAG_KEY.as_bytes(), b"", &gzipped, push_token];
    let (push_nonce, push_sig) = signed_nonce(
        push_identity.private_key(),
        NonceKind::HTTPSRequest,
        &fields,
    )?;
    let (auth_nonce, auth_sig) =
        signed_nonce(ids_identity.private_key(), NonceKind::HTTPSRequest, &fields)?;

    let user_agent = format!(
        "com.apple.invitation-registration [{},{},{},{}]",
        "macOS", device.os_version, device.os_build, device.hardware_version
    );

    let response = session
        .anisette_request_builder(Method::POST, REGISTER_URL)?
        .header("x-protocol-version", PROTOCOL_VERSION)
        .header("user-agent", user_agent)
        .header("content-type", "application/x-apple-plist")
        .header("content-encoding", "gzip")
        .header("accept-encoding", "gzip")
        .header("x-push-nonce", BASE64_STANDARD.encode(&push_nonce))
        .header(
            "x-push-cert",
            BASE64_STANDARD.encode(push_identity.certificate()),
        )
        .header("x-push-sig", BASE64_STANDARD.encode(&push_sig))
        .header("x-push-token", BASE64_STANDARD.encode(push_token))
        .header("x-auth-user-id-0", user_id)
        .header("x-auth-nonce-0", BASE64_STANDARD.encode(&auth_nonce))
        .header(
            "x-auth-cert-0",
            BASE64_STANDARD.encode(ids_identity.certificate()),
        )
        .header("x-auth-sig-0", BASE64_STANDARD.encode(&auth_sig))
        .body(gzipped)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    parse_register_response(&response)
}

/// The register body — the top-level keys, with `validation-data` left out.
/// `private-device-data` and a single keychain-sync service entry carrying the
/// device message identity.
fn register_body(
    user_id: &str,
    device: &RegisterDevice<'_>,
    identity: &MessageIdentity,
) -> Result<Dictionary, RegisterError> {
    let service = keychainsync_service(user_id, identity)?;
    Ok(dict! {
        "device-name": device.device_name,
        "hardware-version": device.hardware_version,
        "language": "en-US",
        "os-version": device.os_version,
        "software-version": device.software_version,
        "private-device-data": private_device_data(device),
        "services": Value::Array(vec![Value::Dictionary(service)]),
    })
}

fn private_device_data(device: &RegisterDevice<'_>) -> Dictionary {
    let apple_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|now| now.as_secs().saturating_sub(APPLE_EPOCH))
        .unwrap_or(0)
        .to_string();
    dict! {
        "ap": "0",
        "d": apple_time,
        "dt": Value::Integer(1.into()),
        "gt": "0",
        "h": "1",
        "m": "0",
        "p": "0",
        "pb": device.os_build,
        "pn": "macOS",
        "pv": device.os_version,
        "s": "0",
        "t": "0",
        "u": Uuid::new_v4().to_string().to_uppercase(),
        "v": "1",
    }
}

fn keychainsync_service(
    user_id: &str,
    identity: &MessageIdentity,
) -> Result<Dictionary, RegisterError> {
    // The Alloy capability record keychain-sync advertises (flags 1, named by the
    // `com.apple.private.alloy` protocol family).
    let capability = dict! {
        "flags": Value::Integer(1.into()),
        "name": "com.apple.private.alloy",
        "version": Value::Integer(1.into()),
    };
    // The per-user client-data carries the device message identity, which binds
    // the service to the identity — an empty client-data is rejected (6001).
    let client_data = dict! {
        "public-message-identity-key": Value::Data(identity.public_message_identity_key()?),
        "public-message-identity-version": Value::Integer(PUBLIC_MESSAGE_IDENTITY_VERSION.into()),
    };
    Ok(dict! {
        "service": KEYCHAINSYNC_SERVICE,
        "capabilities": Value::Array(vec![Value::Dictionary(capability)]),
        "sub-services": Value::Array(Vec::new()),
        "users": Value::Array(vec![Value::Dictionary(dict! {
            "client-data": client_data,
            "user-id": user_id,
        })]),
    })
}

fn parse_register_response(response: &[u8]) -> Result<RegisterOutcome, RegisterError> {
    let response: Dictionary = plist::from_bytes(response)?;
    let status = response
        .get("status")
        .and_then(Value::as_signed_integer)
        .ok_or(RegisterError::NoStatus)?;
    let message = response
        .get("message")
        .and_then(Value::as_string)
        .map(String::from);

    let first_user = response
        .get("services")
        .and_then(Value::as_array)
        .and_then(|services| services.first())
        .and_then(Value::as_dictionary)
        .and_then(|service| service.get("users"))
        .and_then(Value::as_array)
        .and_then(|users| users.first())
        .and_then(Value::as_dictionary);
    let user_status = first_user
        .and_then(|user| user.get("status"))
        .and_then(Value::as_signed_integer);
    let certificate = first_user
        .and_then(|user| user.get("cert"))
        .and_then(Value::as_data)
        .map(<[u8]>::to_vec);

    match (status, user_status, certificate) {
        (VALIDATION_DATA_REQUIRED, _, _) => Ok(RegisterOutcome::ValidationDataRequired),
        (0, None | Some(0), Some(certificate)) => Ok(RegisterOutcome::Registered { certificate }),
        (0, None | Some(0), None) => Err(RegisterError::NoCertificate),
        (0, Some(status), _) | (status, _, _) => Ok(RegisterOutcome::Rejected { status, message }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: i64, user: Option<(i64, Option<&[u8]>)>) -> Vec<u8> {
        let mut top = dict! { "status": Value::Integer(status.into()), "message": "why" };
        if let Some((user_status, certificate)) = user {
            let mut user = dict! { "status": Value::Integer(user_status.into()) };
            if let Some(certificate) = certificate {
                user.insert("cert".into(), Value::Data(certificate.to_vec()));
            }
            top.insert(
                "services".into(),
                Value::Array(vec![Value::Dictionary(dict! {
                    "users": Value::Array(vec![Value::Dictionary(user)]),
                })]),
            );
        }
        let mut out = Vec::new();
        plist::to_writer_xml(&mut out, &top).unwrap();
        out
    }

    #[test]
    fn a_registered_user_returns_its_certificate() {
        assert_eq!(
            parse_register_response(&response(0, Some((0, Some(&[1, 2]))))).unwrap(),
            RegisterOutcome::Registered {
                certificate: vec![1, 2]
            }
        );
    }

    #[test]
    fn status_6004_asks_for_validation_data() {
        assert_eq!(
            parse_register_response(&response(6004, None)).unwrap(),
            RegisterOutcome::ValidationDataRequired
        );
    }

    #[test]
    fn refusals_name_the_status_that_refused() {
        let message = Some(String::from("why"));
        assert_eq!(
            parse_register_response(&response(6001, None)).unwrap(),
            RegisterOutcome::Rejected {
                status: 6001,
                message: message.clone()
            }
        );
        // The top level succeeded but the user was refused: the user's status is reported.
        assert_eq!(
            parse_register_response(&response(0, Some((6005, None)))).unwrap(),
            RegisterOutcome::Rejected {
                status: 6005,
                message
            }
        );
    }

    #[test]
    fn success_without_a_certificate_is_an_error() {
        assert!(matches!(
            parse_register_response(&response(0, Some((0, None)))),
            Err(RegisterError::NoCertificate)
        ));
        assert!(matches!(
            parse_register_response(b"<plist><dict/></plist>"),
            Err(RegisterError::NoStatus)
        ));
    }
}
