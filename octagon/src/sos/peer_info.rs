//! Build a signed **SOSPeerInfo application** — the blob a device sends as the
//! applicant `kPeerInfo` to request joining the SOS circle (the HSA2 piggyback
//! join). Byte-exact against Apple's open-source Security
//! (`keychain/SecureObjectSync/SOSPeerInfo.m`, `SOSPeerInfoDER.m`,
//! `SOSPeerInfoV2.m`, `SOSFullPeerInfo.m`; corecrypto `der_plist`/`der_date`).
//!
//! Structure (all DER via the canonical `der_encode_plist`, [`super::Plist`]):
//! ```text
//! SOSPeerInfo = SEQUENCE { der_plist(description), OCTET STRING signature }
//! description = SET {                              // CFDictionary
//!   "ConflictVersion"  : INTEGER   = 3            // PEERINFO_CURRENT_VERSION
//!   "PublicSigningKey" : OCTET     = X9.63 (04‖X‖Y) device signing pubkey
//!   "DeviceGestalt"    : SET { ComputerName, ModelName, OSVersion }
//!   "V2DictionaryData" : OCTET wrapping der_plist({ Views[default], SerialNumber })
//!   "ApplicationDate"  : OCTET = der_date(now)  (GENERALIZEDTIME)
//!   "ApplicationUsig"  : OCTET = user-key signature
//! }
//! ```
//! Signatures are ECDSA-P256 over a SHA-256 digest, X9.62-DER (`SecKeyRawSign`,
//! `kSecPaddingNone`): the **self-signature** is the device key over
//! `SHA256(der_plist(description))`; **ApplicationUsig** is the account **user
//! key** over `SHA256(ApplicationDate_DER ‖ PublicSigningKey_X963)`.

use super::der_plist::{Plist, sequence};
use super::{PeerSigningKey, SosError};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use der::Encode;
use der::asn1::GeneralizedTime;
use p256::SecretKey;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// `PEERINFO_CURRENT_VERSION` (`SOSPeerInfo.h`). ≥2 means the peer carries V2 data.
const PEERINFO_CURRENT_VERSION: i64 = 3;

/// The default SOS view labels: `ViewList.list` rows with `SYSTEM=SOS` and the
/// `DEFAULT` flag set (the `DEFSTRING` column). Includes `PCS-iCloudDrive` and
/// `PCS-Photos`, the views whose keys decrypt Drive and Photos.
const DEFAULT_SOS_VIEWS: &[&str] = &[
    "iCloudIdentity",
    "BackupBagV0",
    "ContinuityUnlock",
    "AppleTV",
    "HomeKit",
    "AccessoryPairing",
    "PCS-CloudKit",
    "PCS-Escrow",
    "PCS-FDE",
    "PCS-Feldspar",
    "PCS-Maildrop",
    "PCS-MasterKey",
    "PCS-Notes",
    "PCS-Photos",
    "PCS-Sharing",
    "PCS-Backup",
    "PCS-iCloudDrive",
    "PCS-iMessage",
    "NanoRegistry",
    "WatchMigration",
];

/// The device description that goes in `DeviceGestalt`.
pub struct DeviceGestalt {
    /// `ComputerName` — the user-visible device name.
    pub computer_name: String,
    /// `ModelName` — the hardware model identifier.
    pub model_name: String,
    /// `OSVersion` — the OS build string.
    pub os_version: String,
}

/// A signed SOSPeerInfo application, ready to send as the applicant `kPeerInfo`.
pub struct SosApplication {
    /// The outer SOSPeerInfo DER (`SEQUENCE { description, signature }`).
    pub der: Vec<u8>,
    /// This peer's ID, `"SHA256:" + base64(SHA256(signing pubkey X9.63))`.
    pub peer_id: String,
}

/// Build and sign an SOSPeerInfo application for this device.
///
/// `device` is this device's fresh peer signing key; `user_key` is the SOS
/// account key (from [`super::derive_user_key`] with the circle's published
/// salt/iterations); `serial_number` is any stable device serial; `unix_seconds`
/// is the application timestamp (seconds since the Unix epoch, UTC).
pub fn build_application(
    device: &PeerSigningKey,
    user_key: &SecretKey,
    gestalt: &DeviceGestalt,
    serial_number: &str,
    unix_seconds: u64,
) -> Result<SosApplication, SosError> {
    build_parts(device, Some(user_key), gestalt, serial_number, unix_seconds)
        .map(|parts| parts.application)
}

/// Build a self-signed `SOSPeerInfo` **without** the user-key application
/// (`ApplicationDate`/`ApplicationUsig`). This is the payload for the HSA2
/// piggyback join: admission is authorized by HSA2 (the 2FA login) checking the
/// peer's public key against the account's pre-approved set, or by a manual
/// approve on a trusted device — neither needs the account password / user key,
/// so no circle key parameters are required.
pub fn build_peer_info(
    device: &PeerSigningKey,
    gestalt: &DeviceGestalt,
    serial_number: &str,
) -> Result<SosApplication, SosError> {
    build_parts(device, None, gestalt, serial_number, 0).map(|parts| parts.application)
}

/// All the intermediate byte strings, kept so tests can verify both signatures.
#[cfg_attr(not(test), allow(dead_code))]
struct Parts {
    application: SosApplication,
    description_der: Vec<u8>,
    signature: Vec<u8>,
    application_date_der: Vec<u8>,
    application_usig: Vec<u8>,
    public_key: Vec<u8>,
}

fn build_parts(
    device: &PeerSigningKey,
    user_key: Option<&SecretKey>,
    gestalt: &DeviceGestalt,
    serial_number: &str,
    unix_seconds: u64,
) -> Result<Parts, SosError> {
    let public_key = device.public_key_uncompressed(); // X9.63 04‖X‖Y

    // V2 dictionary: the default views plus the serial number.
    let views = Plist::Array(
        DEFAULT_SOS_VIEWS
            .iter()
            .map(|view| Plist::String((*view).to_owned()))
            .collect(),
    );
    let v2_dictionary = Plist::Dict(vec![
        Plist::entry("Views", views),
        Plist::entry("SerialNumber", Plist::String(serial_number.to_owned())),
    ])
    .encode();

    let mut entries = vec![
        Plist::entry("ConflictVersion", Plist::Int(PEERINFO_CURRENT_VERSION)),
        Plist::entry("PublicSigningKey", Plist::Data(public_key.clone())),
        Plist::entry(
            "DeviceGestalt",
            Plist::Dict(vec![
                Plist::entry("ComputerName", Plist::String(gestalt.computer_name.clone())),
                Plist::entry("ModelName", Plist::String(gestalt.model_name.clone())),
                Plist::entry("OSVersion", Plist::String(gestalt.os_version.clone())),
            ]),
        ),
        Plist::entry("V2DictionaryData", Plist::Data(v2_dictionary)),
    ];

    // Optional application: the user key signs SHA256(ApplicationDate ‖ pubkey).
    let (application_date_der, application_usig) = if let Some(user_key) = user_key {
        let application_date_der = der_generalizedtime(unix_seconds)?;
        let mut usig_message = application_date_der.clone();
        usig_message.extend_from_slice(&public_key);
        let application_usig = ecdsa_sign_der(user_key, &usig_message);
        entries.push(Plist::entry(
            "ApplicationDate",
            Plist::Data(application_date_der.clone()),
        ));
        entries.push(Plist::entry(
            "ApplicationUsig",
            Plist::Data(application_usig.clone()),
        ));
        (application_date_der, application_usig)
    } else {
        (Vec::new(), Vec::new())
    };

    let description_der = Plist::Dict(entries).encode();

    // Self-signature: the device key over the description's DER.
    let signature = device.sign_der(&description_der);

    // Outer SEQUENCE { description, OCTET STRING signature }.
    let mut body = description_der.clone();
    body.extend(Plist::Data(signature.clone()).encode());
    let der = sequence(&body);

    let peer_id = peer_id_for(&public_key);

    Ok(Parts {
        application: SosApplication { der, peer_id },
        description_der,
        signature,
        application_date_der,
        application_usig,
        public_key,
    })
}

/// `"SHA256:" + base64(SHA256(signing pubkey X9.63))` (`SOSCopyIDOfKey`).
fn peer_id_for(public_key_x963: &[u8]) -> String {
    let digest = Sha256::digest(public_key_x963);
    format!("SHA256:{}", BASE64.encode(digest))
}

/// ECDSA-P256-SHA256 signature over `message`, X9.62-DER, signed with `secret`.
/// Matches SOS's `SecKeyRawSign(kSecPaddingNone, SHA256(message))`.
fn ecdsa_sign_der(secret: &SecretKey, message: &[u8]) -> Vec<u8> {
    let signing = SigningKey::from(secret.clone());
    let signature: Signature = signing.sign(message);
    signature.to_der().as_bytes().to_vec()
}

/// DER `GENERALIZEDTIME` for a whole-second UTC time: tag `0x18`, body
/// `YYYYMMDDhhmmssZ` (`der_encode_generalizedtime`; no fractional seconds since
/// the input is whole seconds).
fn der_generalizedtime(unix_seconds: u64) -> Result<Vec<u8>, SosError> {
    let time = GeneralizedTime::from_unix_duration(Duration::from_secs(unix_seconds))?;
    Ok(time.to_der()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;

    fn gestalt() -> DeviceGestalt {
        DeviceGestalt {
            computer_name: "Antarctic".into(),
            model_name: "iMac21,1".into(),
            os_version: "Linux".into(),
        }
    }

    #[test]
    fn application_signatures_verify() {
        let device = PeerSigningKey::generate();
        let user_key = SecretKey::random(&mut rand_core::OsRng);
        let parts = build_parts(
            &device,
            Some(&user_key),
            &gestalt(),
            "C02ABC123",
            1_700_000_000,
        )
        .unwrap();

        // Self-signature: device key over SHA256(description DER).
        assert!(
            device
                .verify_der(&parts.description_der, &parts.signature)
                .is_ok()
        );

        // ApplicationUsig: user key over SHA256(ApplicationDate_DER ‖ pubkey).
        let mut usig_message = parts.application_date_der.clone();
        usig_message.extend_from_slice(&parts.public_key);
        let signing = SigningKey::from(user_key.clone());
        let usig = Signature::from_der(&parts.application_usig).unwrap();
        assert!(signing.verifying_key().verify(&usig_message, &usig).is_ok());
    }

    #[test]
    fn outer_der_is_a_sequence_of_description_then_signature() {
        let device = PeerSigningKey::generate();
        let user_key = SecretKey::random(&mut rand_core::OsRng);
        let parts = build_parts(
            &device,
            Some(&user_key),
            &gestalt(),
            "serial",
            1_700_000_000,
        )
        .unwrap();

        // Outer tag is SEQUENCE, and its body is exactly description ‖ OCTET(sig).
        assert_eq!(parts.application.der[0], 0x30);
        let mut expected_body = parts.description_der.clone();
        expected_body.extend(Plist::Data(parts.signature.clone()).encode());
        let outer = sequence(&expected_body);
        assert_eq!(parts.application.der, outer);
    }

    #[test]
    fn peer_id_has_the_sha256_base64_form() {
        let device = PeerSigningKey::generate();
        let user_key = SecretKey::random(&mut rand_core::OsRng);
        let app = build_application(&device, &user_key, &gestalt(), "s", 1_700_000_000).unwrap();
        assert!(app.peer_id.starts_with("SHA256:"));
        // base64 of a 32-byte SHA-256 is 44 chars (one '=' pad).
        assert_eq!(app.peer_id.len(), "SHA256:".len() + 44);
    }

    #[test]
    fn self_signed_peer_info_has_no_application_and_verifies() {
        let device = PeerSigningKey::generate();
        let parts = build_parts(&device, None, &gestalt(), "serial", 0).unwrap();
        // No application fields were produced.
        assert!(parts.application_date_der.is_empty());
        assert!(parts.application_usig.is_empty());
        // The self-signature still verifies over the (shorter) description.
        assert!(
            device
                .verify_der(&parts.description_der, &parts.signature)
                .is_ok()
        );
        assert!(parts.application.peer_id.starts_with("SHA256:"));
    }

    #[test]
    fn generalizedtime_is_well_formed() {
        // 1_700_000_000 = 2023-11-14 22:13:20 UTC.
        let der = der_generalizedtime(1_700_000_000).unwrap();
        assert_eq!(der[0], 0x18);
        let body = std::str::from_utf8(&der[2..]).unwrap();
        assert_eq!(body, "20231114221320Z");
        // The epoch and a leap-day date, the cases a hand-rolled calendar gets wrong.
        assert_eq!(&der_generalizedtime(0).unwrap()[2..], b"19700101000000Z");
        assert_eq!(
            &der_generalizedtime(951_782_400).unwrap()[2..],
            b"20000229000000Z"
        );
    }
}
