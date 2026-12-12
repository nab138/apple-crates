//! Apple's escrow proxy. `get_records` lists the escrowed records (read-only);
//! `recover` runs the SRP exchange that returns a decrypted record, authenticated
//! by the account's recovery PET (sent as basic-auth). This is how a client
//! without a device passcode recovers the PCS "Stingray" record.
//!
//! SRP uses Apple's `clubh` framing: a length-prefixed header plus offset-indexed
//! sections. `recover` spends one of a small number of escrow attempts, so it is
//! split from `srp_init` (which does not) and never retried on a wrong secret.

use aes::cipher::block_padding::Pkcs7;
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::prelude::*;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use grandslam::AccountHTTPSession;
use hmac::Hmac;
use plist::{Dictionary, Value};
use plist_macros::dict;
use reqwest::Method;
use sha2::{Digest, Sha256};
use srp::ClientVerifier;
use srp::groups::G2048;
use thiserror::Error;
use zeroize::Zeroizing;

pub const STINGRAY_LABEL: &str = "com.apple.protectedcloudstorage.record";

// PBKDF2 iterations/keysize PCS.dll uses for the escrow SRP credential (RE: the
// params log at 0x100bcb04 pushes 0xc350 iterations, 0x100-bit = 32-byte key).
const ESCROW_PBKDF2_ITERATIONS: u32 = 50000;

/// Preprocess the escrow secret the way PCS.dll's `clubh` SRP does: s2k/s2k_fo
/// (SHA-256 of the secret, raw or hex) then PBKDF2-HMAC-SHA256 over the salt.
fn escrow_pbkdf2(secret: &[u8], salt: &[u8], s2k_fo: bool) -> [u8; 32] {
    let digest = Sha256::digest(secret);
    let hashed = if s2k_fo {
        hex::encode(digest).into_bytes()
    } else {
        digest.to_vec()
    };
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2::<Hmac<Sha256>>(&hashed, salt, ESCROW_PBKDF2_ITERATIONS, &mut key)
        .expect("PBKDF2 output length is fixed");
    key
}
pub const BACKUP_LABEL: &str = "com.apple.securebackup.record";

#[derive(Debug, Error)]
pub enum EscrowError {
    #[error("Cannot generate device authentication data: {0}")]
    Anisette(#[from] adi::proxy::ADIError),
    #[error("Escrow request failed: {0}")]
    Network(#[from] reqwest::Error),
    #[error("Cannot parse the escrow response: {0}")]
    Parsing(#[from] plist::Error),
    #[error("The escrow response is malformed")]
    Malformed,
    #[error("SRP exchange failed: {0}")]
    Srp(#[from] srp::AuthError),
    #[error("The recovered record could not be decrypted")]
    Decrypt,
    // Server failures carry the proxy's own code and message.
    #[error("Escrow service error {code}: {message}")]
    Server { code: i64, message: String },
    #[cfg(feature = "pcs")]
    #[error("PCS key material: {0}")]
    Pcs(#[from] pcs::PcsError),
}

/// An SMS recovery target (`GET_SMS_TARGETS`): the masked phone number the proxy
/// shows and the opaque token identifying it in a challenge request.
pub struct SmsTarget {
    pub phone_number: String,
    pub phone_number_token: String,
}

/// One escrowed record as `get_records` reports it.
pub struct EscrowRecord {
    pub label: String,
    pub metadata: Dictionary,
    pub remaining_attempts: Option<i64>,
    pub silent_attempt_allowed: bool,
    pub record_status: Option<String>,
}

/// The escrow proxy, over an authenticated iCloud session plus the recovery PET.
pub struct EscrowSession<'adi> {
    pub account_http_session: AccountHTTPSession<'adi>,
    login: String,
    pet: String,
    host: String,
    client_info: String,
    /// When set, authenticate with `Authorization: X-MobileMe-AuthToken <value>`
    /// (the value is base64 of `dsid:mmeToken`) instead of the PET as basic-auth.
    /// This is the scheme the real iCloud clients use for the escrow proxy; the
    /// captured iCloud-for-Windows flow authenticates every op this way and is not
    /// soft-limited (-6012), unlike PET basic-auth.
    mme_auth: Option<String>,
    /// When true, always send the `X-MobileMe-Recovery-PET` header (in addition
    /// to whatever `Authorization` is set). Some records — e.g. the iCDP bottles —
    /// reject `srp_init`/`recover` with `-3001` under mme-auth alone and need the
    /// recovery PET to authorise the recovery, even though `get_records` does not.
    force_recovery_pet: bool,
}

/// The SRP state between `srp_init` and `recover`. Holds the client's secret `a`.
pub struct SrpState {
    verifier_input: (Zeroizing<Vec<u8>>, Vec<u8>, Vec<u8>), // (a, salt, b)
    dsid: String,
    club_type: Option<i64>,
    header: Vec<u8>,
    section_id: Vec<u8>,
}

impl SrpState {
    /// The DSID the proxy returned, also the SRP username. On the recovery-PET
    /// path PCS.dll defaults the SRP credential to this DSID when no passphrase
    /// is set, so callers pass it as the secret there.
    pub fn dsid(&self) -> &str {
        &self.dsid
    }
}

type Cbc256 = cbc::Decryptor<aes::Aes256>;
type Cbc128 = cbc::Decryptor<aes::Aes128>;

/// The escrow cert versions a recovery request advertises on `srp_init`/`recover`
/// (`baseRootCertVersions`/`trustedRootCertVersions`), matching the stock client
/// and FindMy.py. The proxy pins the club-certificate roots it trusts to these.
fn cert_versions() -> Value {
    Value::Array(
        [101i64, 102, 103, 500]
            .into_iter()
            .map(|version| Value::Integer(version.into()))
            .collect(),
    )
}

impl<'adi> EscrowSession<'adi> {
    pub fn new(
        account_http_session: AccountHTTPSession<'adi>,
        login: String,
        pet: String,
        host: String,
        client_info: String,
    ) -> Self {
        EscrowSession {
            account_http_session,
            login,
            pet,
            host,
            client_info,
            mme_auth: None,
            force_recovery_pet: false,
        }
    }

    /// Authenticate with `X-MobileMe-AuthToken` (base64 of `dsid:mmeToken`) rather
    /// than PET basic-auth — the scheme the stock iCloud clients use, which the
    /// escrow proxy does not soft-limit.
    pub fn set_mme_auth(&mut self, dsid: &str, mme_token: &str) {
        self.mme_auth = Some(BASE64_STANDARD.encode(format!("{dsid}:{mme_token}")));
    }

    /// Always send the `X-MobileMe-Recovery-PET` header, for records that require
    /// it to authorise `srp_init`/`recover` (see [`force_recovery_pet`] field).
    pub fn set_force_recovery_pet(&mut self, on: bool) {
        self.force_recovery_pet = on;
    }

    /// Recover the "Stingray" PCS escrow record and derive one zone's symmetric
    /// key from it, end to end — the iCloud-for-Windows route to Drive/Photos keys
    /// that needs no trust-circle membership. SPENDS ONE RECOVERY ATTEMPT on
    /// `com.apple.protectedcloudstorage.record` (DSID-silent: mme-auth, the DSID as
    /// the SRP secret, no passcode, no SMS).
    ///
    /// The recovered record is the "PCS PRIVATE IDENTITY COLLECTION"; after this
    /// clubh/SRP layer the per-service P-256 private scalars sit in plaintext inside
    /// it (RE of PCS.dll: the escrowed keys are imported with no further
    /// decryption). `zone_protection_info` is the zone's `protectionInfo` DER (from
    /// [`cloudkit::CloudKitSession::zone_retrieve`]); its recipient public X selects
    /// which escrowed identity decrypts the zone. Returns the symmetric zone key for
    /// [`pcs::decrypt_field`] / [`crate::DriveEntry::decrypt_name`].
    ///
    /// The `protectionInfo` is parsed before the attempt is spent, so a malformed
    /// one fails without costing a recovery.
    #[cfg(feature = "pcs")]
    pub async fn recover_pcs_zone_key(
        &self,
        zone_protection_info: &[u8],
    ) -> Result<Vec<u8>, EscrowError> {
        let protection = pcs::PCSShareProtection::from_der(zone_protection_info)?;
        let recipient = protection
            .recipient_key()
            .ok_or(pcs::PcsError::NoServiceKey)?
            .to_vec();
        let state = self.srp_init(STINGRAY_LABEL).await?;
        let secret = state.dsid().as_bytes().to_vec();
        let record = self
            .recover(STINGRAY_LABEL, state, &secret, true, false, false, false)
            .await?;
        let candidates = pcs::escrow_record_candidates(&record);
        let refs: Vec<&[u8]> = candidates.iter().map(Vec::as_slice).collect();
        let service_key = pcs::find_pcs_service_key(&refs, &recipient)?;
        Ok(protection.unwrap_zone_key(&service_key)?)
    }

    async fn invoke(
        &self,
        command: &str,
        path: &str,
        extra: Dictionary,
        recovery_pet: bool,
    ) -> Result<Dictionary, EscrowError> {
        // Match the captured iCloud-for-Windows request exactly: the real client
        // sends only `command`, `version`, and the per-command fields — NOT
        // `transactionUUID`/`userActionLabel` (absent from get_records, srp_init
        // and recover in the capture). CLUBH may treat a non-matching recovery
        // request as a failed attempt, so we send nothing extra.
        let mut request = dict! {
            "command": command,
            "version": 1i64,
        };
        request.extend(extra);
        let mut body = Vec::new();
        Value::Dictionary(request).to_writer_xml(&mut body)?;
        let url = format!("{}/escrowproxy/api/{path}", self.host);
        let mut builder = self
            .account_http_session
            .anisette_request_builder(Method::POST, &url)?
            .header("X-MMe-Client-Info", &self.client_info)
            .header("User-Agent", "com.apple.sbd/1.0")
            .header("Content-Type", "application/x-apple-plist")
            .header("Accept", "*/*");
        builder = match &self.mme_auth {
            Some(token) => builder.header("Authorization", format!("X-MobileMe-AuthToken {token}")),
            None => builder.basic_auth(&self.login, Some(&self.pet)),
        };
        // The passcode-less recover authorizes through the recovery PET header
        // (set iff useRecoveryPET, per PCS.dll); without it the proxy rejects it.
        // Under X-MobileMe-AuthToken auth the captured stock client sends no
        // recovery-PET header (the mme token already proves device presence).
        if (recovery_pet && self.mme_auth.is_none()) || self.force_recovery_pet {
            builder = builder.header("X-MobileMe-Recovery-PET", &self.pet);
        }
        let response = builder.body(body).send().await?.bytes().await?;
        let response: Dictionary = plist::from_bytes(&response)?;
        // Failures come in two shapes: a string `status` ("0" = ok) with a
        // `message`, or a boolean `success`=false with an integer `errorCode` and
        // `errorMessage`. Surface either so the real error isn't masked.
        if let Some(status) = response.get("status").and_then(Value::as_string) {
            if status != "0" {
                return Err(EscrowError::Server {
                    code: status.parse().unwrap_or(0),
                    message: response
                        .get("message")
                        .and_then(Value::as_string)
                        .unwrap_or("unknown")
                        .to_owned(),
                });
            }
        }
        if response.get("success").and_then(Value::as_boolean) == Some(false) {
            return Err(EscrowError::Server {
                code: response.get("errorCode").and_then(parse_int).unwrap_or(0),
                message: response
                    .get("errorMessage")
                    .and_then(Value::as_string)
                    .unwrap_or("unknown")
                    .to_owned(),
            });
        }
        Ok(response)
    }

    /// List the escrowed records. Read-only; spends no recovery attempts.
    pub async fn get_records(&self) -> Result<Vec<EscrowRecord>, EscrowError> {
        let response = self
            .invoke(
                "GETRECORDS",
                "get_records",
                dict! { "label": BACKUP_LABEL },
                false,
            )
            .await?;
        let list = response
            .get("metadataList")
            .and_then(Value::as_array)
            .ok_or(EscrowError::Malformed)?;
        list.iter()
            .filter_map(Value::as_dictionary)
            .map(|entry| {
                let label = entry
                    .get("label")
                    .and_then(Value::as_string)
                    .ok_or(EscrowError::Malformed)?
                    .to_owned();
                let metadata = entry
                    .get("metadata")
                    .and_then(Value::as_string)
                    .and_then(|m| BASE64_STANDARD.decode(m).ok())
                    .and_then(|m| plist::from_bytes::<Value>(&m).ok())
                    .and_then(Value::into_dictionary)
                    .unwrap_or_default();
                Ok(EscrowRecord {
                    label,
                    metadata,
                    remaining_attempts: entry.get("remainingAttempts").and_then(parse_int),
                    silent_attempt_allowed: entry
                        .get("silentAttemptAllowed")
                        .and_then(Value::as_boolean)
                        .unwrap_or(false),
                    record_status: entry
                        .get("recordStatus")
                        .and_then(Value::as_string)
                        .map(str::to_owned),
                })
            })
            .collect()
    }

    /// List the account's SMS recovery targets (`GET_SMS_TARGETS`). Read-only:
    /// sends no SMS and spends no attempt. A record with `silent_attempt_allowed
    /// = false` (the Stingray PCS record) can only be recovered through an SMS
    /// challenge to one of these targets, so this is the first step of the
    /// interactive recovery.
    pub async fn sms_targets(&self) -> Result<Vec<SmsTarget>, EscrowError> {
        let response = self
            .invoke(
                "GET_SMS_TARGETS",
                "get_sms_targets",
                Dictionary::new(),
                false,
            )
            .await?;
        // The proxy returns the targets under one of a few shapes; accept the
        // common ones and pull the masked number plus its opaque token.
        let list = response
            .get("smsTargetsInfo")
            .or_else(|| response.get("smsTargets"))
            .or_else(|| response.get("metadataList"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(list
            .iter()
            .filter_map(Value::as_dictionary)
            .map(|entry| SmsTarget {
                phone_number: entry
                    .get("phoneNumber")
                    .and_then(Value::as_string)
                    .unwrap_or_default()
                    .to_owned(),
                phone_number_token: entry
                    .get("phoneNumberToken")
                    .and_then(Value::as_string)
                    .unwrap_or_default()
                    .to_owned(),
            })
            .collect())
    }

    /// Send an SMS challenge to `phone_number_token` (`GENERATE_SMS_CHALLENGE`).
    /// This texts a verification code to the user's phone — an outward,
    /// user-visible action — and returns the server's challenge handle (`tag`)
    /// to pass back to [`recover`]. Spends no recovery attempt.
    pub async fn generate_sms_challenge(
        &self,
        phone_number_token: &str,
        country_code: &str,
    ) -> Result<String, EscrowError> {
        let response = self
            .invoke(
                "GENERATE_SMS_CHALLENGE",
                "generate_sms_challenge",
                dict! {
                    "phoneNumberToken": phone_number_token,
                    "countryCode": country_code,
                },
                false,
            )
            .await?;
        response
            .get("tag")
            .and_then(Value::as_string)
            .map(str::to_owned)
            .ok_or(EscrowError::Malformed)
    }

    /// Begin SRP for `label`. Does not spend a recovery attempt: safe to validate
    /// framing before committing to a `recover`.
    pub async fn srp_init(&self, label: &str) -> Result<SrpState, EscrowError> {
        let client = srp::Client::<G2048, Sha256>::new_with_options(false);
        let a: Zeroizing<[u8; 32]> = Zeroizing::new(rand::random());
        let a_pub = client.compute_public_ephemeral(&a[..]);

        let response = self
            .invoke(
                "SRP_INIT",
                "srp_init",
                {
                    let mut body = dict! { "label": label, "blob": BASE64_STANDARD.encode(&a_pub) };
                    body.insert("baseRootCertVersions".into(), cert_versions());
                    body.insert("trustedRootCertVersions".into(), cert_versions());
                    body
                },
                false,
            )
            .await?;
        let resp_blob = decode_blob(&response)?;
        let dsid = response
            .get("dsid")
            .and_then(Value::as_string)
            .ok_or(EscrowError::Malformed)?
            .to_owned();
        let club_type = response.get("clubTypeID").and_then(parse_int);

        let (header, sections) = unframe(&resp_blob, 24, 3).ok_or(EscrowError::Malformed)?;
        let [section_id, salt, b] =
            <[Vec<u8>; 3]>::try_from(sections).map_err(|_| EscrowError::Malformed)?;
        Ok(SrpState {
            verifier_input: (Zeroizing::new(a.to_vec()), salt, b),
            dsid,
            club_type,
            header,
            section_id,
        })
    }

    /// Finish SRP with the recovery secret and return the decrypted record.
    /// Spends one recovery attempt. Call once; do not retry on failure.
    ///
    /// RE of PCS.dll's `clubh` SRP core proved every parameter of this exchange
    /// (see `icloud-pcs-integration-decision` memory for addresses):
    /// - x = SHA-256 `H(salt | H([username] ":" password))`, NO PBKDF2 (the
    ///   50000-iter PBKDF2 belongs to enroll/master-key, not this credential);
    /// - M1 is RFC5054 (FUN_101339c0 folds in `H(N) XOR H(g)`), not legacy H(A|B|K);
    /// - the escrow math object (FUN_10101f60, memset-zeroed, param_4=0) leaves the
    ///   username-in-x flag bit clear, so the username IS hashed into x.
    ///
    /// Hence the proven settings are `username_in_x=true, pbkdf2=false,
    /// legacy_m1=false`, identity and password both the DSID. The remaining
    /// parameters stay switchable for experiments; leave them at the proven values.
    pub async fn recover(
        &self,
        label: &str,
        state: SrpState,
        secret: &[u8],
        username_in_x: bool,
        pbkdf2: bool,
        s2k_fo: bool,
        legacy_m1: bool,
    ) -> Result<Vec<u8>, EscrowError> {
        let client = srp::Client::<G2048, Sha256>::new_with_options(username_in_x);
        let (a, salt, b) = &state.verifier_input;
        let pbkdf2_key;
        let processed: &[u8] = if pbkdf2 {
            pbkdf2_key = escrow_pbkdf2(secret, salt, s2k_fo);
            &pbkdf2_key
        } else {
            secret
        };
        // RFC5054 M1 hashes the username in; the legacy M1 is H(A|B|K) only.
        // The two verifier types share no trait, so pull out proof/key/M2 now.
        let (proof, key, server_m2): (Vec<u8>, Vec<u8>, Vec<u8>) = if legacy_m1 {
            // The legacy M1 (H(A|B|K), no username or salts) is a different proof from
            // `process_reply`'s RFC 5054 one, so there is no non-deprecated equivalent; this
            // experiment switch keeps the old verifier on purpose.
            #[allow(deprecated)]
            let v = client.process_reply_legacy(a, state.dsid.as_bytes(), processed, salt, b)?;
            (v.proof().to_vec(), v.key().to_vec(), Vec::new())
        } else {
            let v: ClientVerifier<Sha256> =
                client.process_reply(a, state.dsid.as_bytes(), processed, salt, b)?;
            (v.proof().to_vec(), v.key().to_vec(), Vec::new())
        };
        let _ = server_m2;

        // Rebuild the init header for the recover request: op 165, version by club type.
        let mut header = state.header.clone();
        if header.len() < 8 {
            return Err(EscrowError::Malformed);
        }
        header[0..4].copy_from_slice(&165u32.to_be_bytes());
        let version: u32 = if state.club_type == Some(1) { 2 } else { 0 };
        header[4..8].copy_from_slice(&version.to_be_bytes());

        let mut message = KeyVaultMessage::new(header);
        message.section_sized(&state.section_id, 20);
        message.section(&proof);
        let payload = message.into_payload();

        let response = self
            .invoke(
                "RECOVER",
                "recover",
                {
                    let mut body =
                        dict! { "label": label, "blob": BASE64_STANDARD.encode(&payload) };
                    body.insert("baseRootCertVersions".into(), cert_versions());
                    body.insert("trustedRootCertVersions".into(), cert_versions());
                    body
                },
                true,
            )
            .await?;
        let resp_blob = decode_blob(&response)?;

        let header_len = if state.club_type == Some(1) { 40 } else { 24 };
        let (h, payloads) = unframe(&resp_blob, header_len, 3).ok_or(EscrowError::Malformed)?;
        // The server's M2 (payloads[0]) could be checked here; skip it — a wrong
        // session key fails the decrypt below anyway, and errors surface as status.

        let record_version = u32::from_be_bytes(
            h.get(4..8)
                .ok_or(EscrowError::Malformed)?
                .try_into()
                .unwrap(),
        );
        // The record is AES-256-CBC'd under SHA-256 of the SRP session key (the
        // srp crate's `key()` returns the raw 2048-bit session value, so it must
        // be hashed to a 32-byte AES-256 key). Confirmed live: this key decrypts
        // the record deterministically across sessions; the raw value does not.
        // Outer layer: the response body is AES-256-CBC'd under SHA-256 of the SRP
        // session key (the srp crate's `key()` returns the raw 2048-bit session
        // value, so it must be hashed to a 32-byte AES-256 key). Confirmed live:
        // this key decrypts the record deterministically across sessions.
        let session_digest = Sha256::digest(&key);
        let key = session_digest.as_slice();
        let iv = &payloads[1];
        let ciphertext = &payloads[2];
        let frame = match record_version {
            0 => Cbc256::new_from_slices(key, iv)
                .map_err(|_| EscrowError::Decrypt)?
                .decrypt_padded_vec::<Pkcs7>(ciphertext)
                .map_err(|_| EscrowError::Decrypt)?,
            2 => {
                let nonce = Nonce::try_from(iv.as_slice()).map_err(|_| EscrowError::Decrypt)?;
                Aes256Gcm::new_from_slice(key)
                    .map_err(|_| EscrowError::Decrypt)?
                    .decrypt(&nonce, ciphertext.as_slice())
                    .map_err(|_| EscrowError::Decrypt)?
            }
            _ => return Err(EscrowError::Decrypt),
        };
        // Inner "clubh KeyVault" layer (PCS.dll `FUN_10108430`), confirmed live.
        // The inner PBKDF2 passphrase is the recovery credential the record was
        // enrolled with — the same `secret` used for SRP: the DSID on the silent
        // path, the device passcode / iCloud Security Code on the interactive one.
        decrypt_keyvault(&frame, secret)
    }
}

/// Decrypt the inner clubh "KeyVault" record frame into the property-list record.
///
/// The outer-decrypted frame is a sequence of 4-byte-aligned, big-endian
/// length-prefixed fields starting at byte 48, with the PBKDF2 iteration count at
/// header word 3. Field 0 is the identity (the DSID), field 1 the PBKDF2 salt (and
/// its first 16 bytes the AES IV), field 3 the AES-128-CBC ciphertext:
///
/// ```text
/// key   = PBKDF2-HMAC-SHA256(passphrase, field1, iters, 16)
/// plist = AES-128-CBC(key, field1[0..16]).decrypt_pkcs7(field3)
/// ```
///
/// For the passcode-less recovery-PET/silent path the passphrase is the DSID.
/// Confirmed live against a real recovered record (`bplist00` property list).
fn decrypt_keyvault(frame: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, EscrowError> {
    let word = |i: usize| -> Option<usize> {
        frame
            .get(i..i + 4)
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize)
    };
    let iterations = word(12).ok_or(EscrowError::Malformed)? as u32;
    // Walk the 4-byte-aligned length-prefixed fields from byte 48.
    let mut fields: Vec<&[u8]> = Vec::new();
    let mut at = 48;
    while at + 4 <= frame.len() {
        let len = word(at).unwrap();
        if len == 0 || at + 4 + len > frame.len() {
            break;
        }
        fields.push(&frame[at + 4..at + 4 + len]);
        at = (at + 4 + len + 3) & !3;
    }
    let salt = *fields.get(1).ok_or(EscrowError::Malformed)?;
    let body = *fields.get(3).ok_or(EscrowError::Malformed)?;
    if salt.len() < 16 {
        return Err(EscrowError::Malformed);
    }
    let mut key = [0u8; 16];
    pbkdf2::pbkdf2::<Hmac<Sha256>>(passphrase, salt, iterations, &mut key)
        .map_err(|_| EscrowError::Decrypt)?;
    Cbc128::new_from_slices(&key, &salt[..16])
        .map_err(|_| EscrowError::Decrypt)?
        .decrypt_padded_vec::<Pkcs7>(body)
        .map_err(|_| EscrowError::Decrypt)
}

fn parse_int(value: &Value) -> Option<i64> {
    value
        .as_signed_integer()
        .or_else(|| value.as_string().and_then(|s| s.parse().ok()))
}

fn decode_blob(response: &Dictionary) -> Result<Vec<u8>, EscrowError> {
    response
        .get("respBlob")
        .and_then(Value::as_string)
        .and_then(|b| BASE64_STANDARD.decode(b).ok())
        .ok_or(EscrowError::Malformed)
}

/// Parse Apple's `clubh` framing: a 4-byte total length, a fixed header, then
/// `section_count` big-endian offsets (plus a trailing EOF offset) into
/// length-prefixed sections.
fn unframe(bin: &[u8], header_len: usize, section_count: usize) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let header = bin.get(4..4 + header_len)?.to_vec();
    let total_header = header_len + 4 + (section_count + 1) * 4;
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let at = 4 + header_len + index * 4;
        let offset = u32::from_be_bytes(bin.get(at..at + 4)?.try_into().ok()?) as usize;
        let start = total_header + offset;
        let size = u32::from_be_bytes(bin.get(start..start + 4)?.try_into().ok()?) as usize;
        sections.push(bin.get(start + 4..start + 4 + size)?.to_vec());
    }
    Some((header, sections))
}

/// Builds the `clubh` payload sent to the escrow proxy.
struct KeyVaultMessage {
    header: Vec<u8>,
    sections: Vec<Vec<u8>>,
}

impl KeyVaultMessage {
    fn new(header: Vec<u8>) -> Self {
        KeyVaultMessage {
            header,
            sections: vec![],
        }
    }

    fn section(&mut self, data: &[u8]) {
        let mut section = (data.len() as u32).to_be_bytes().to_vec();
        section.extend_from_slice(data);
        self.sections.push(section);
    }

    fn section_sized(&mut self, data: &[u8], size: usize) {
        let mut section = (data.len() as u32).to_be_bytes().to_vec();
        section.extend_from_slice(data);
        section.resize(size, 0);
        self.sections.push(section);
    }

    fn into_payload(self) -> Vec<u8> {
        let mut body = vec![];
        let mut offsets = vec![];
        for section in &self.sections {
            offsets.push(body.len() as u32);
            body.extend_from_slice(section);
        }
        offsets.push(body.len() as u32);

        let mut result = vec![0u8; 4];
        result.extend_from_slice(&self.header);
        result.extend(offsets.into_iter().flat_map(u32::to_be_bytes));
        result.extend(body);
        let length = result.len() as u32;
        result[..4].copy_from_slice(&length.to_be_bytes());
        result
    }
}

#[cfg(test)]
mod srp_formula_tests {
    //! Guards that the `srp` crate still implements the clubh SRP x that RE of
    //! PCS.dll proved: x = SHA-256( salt || SHA-256( username ":" password ) ),
    //! with the username present (escrow sets `username_in_x`). If a crate bump
    //! changes this, `recover` would silently compute the wrong proof.
    use sha2::{Digest, Sha256};
    use srp::Client;
    use srp::groups::G2048;

    #[test]
    fn compute_x_matches_rfc5054_with_username() {
        let username = b"12252033733"; // a DSID-shaped identity
        let password = b"12252033733";
        let salt = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10";

        // Independent reference: H(salt || H(user ":" pass)) as a big-endian int.
        let inner = Sha256::new()
            .chain_update(username)
            .chain_update(b":")
            .chain_update(password)
            .finalize();
        let reference = Sha256::new()
            .chain_update(salt)
            .chain_update(inner)
            .finalize();

        // The srp crate's own path, username included (username_in_x = true).
        let id_hash = Client::<G2048, Sha256>::compute_identity_hash(username, password);
        let x = Client::<G2048, Sha256>::compute_x(id_hash.as_slice(), salt);

        // compute_x returns the hash as an integer; compare big-endian bytes.
        let x_be = x.to_be_bytes();
        let x_trimmed: &[u8] = {
            let start = x_be.len().saturating_sub(32);
            &x_be[start..]
        };
        // Left-pad the reference the same way (both are 32-byte SHA-256 outputs).
        assert_eq!(
            x_trimmed,
            reference.as_slice(),
            "srp compute_x diverged from the RE-proven formula"
        );
    }
}
