use crate::error::KeyError;
use crate::header::Header;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::DecodePrivateKey;
use p256::{PublicKey, SecretKey};
use serde::Deserialize;
use sha2::Sha256;
use std::str::FromStr;

/// An archive's 32-byte symmetric key. Never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Key([u8; 32]);

impl From<[u8; 32]> for Key {
    fn from(bytes: [u8; 32]) -> Key {
        Key(bytes)
    }
}

impl AsRef<[u8]> for Key {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl FromStr for Key {
    type Err = KeyError;

    /// Accepts `hex:…` and `base64:…` (the spellings `aea` takes), or bare hex or base64.
    fn from_str(text: &str) -> Result<Key, KeyError> {
        let text = text.trim();
        let bytes: Vec<u8> = match text.split_once(':') {
            Some(("hex", digits)) => decode_hex(digits)?,
            Some(("base64", digits)) => STANDARD.decode(digits)?,
            _ if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
                decode_hex(text)?
            }
            _ => STANDARD.decode(text)?,
        };
        <[u8; 32]>::try_from(bytes)
            .map(Key)
            .map_err(|_| KeyError::Length)
    }
}

fn decode_hex(digits: &str) -> Result<Vec<u8>, KeyError> {
    if !digits.len().is_multiple_of(2) || !digits.is_ascii() {
        return Err(KeyError::Length);
    }
    (0..digits.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&digits[index..index + 2], 16).map_err(|_| KeyError::Length)
        })
        .collect()
}

/// `com.apple.wkms.fcs-response`: the HPKE encapsulated key and the wrapped symmetric key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FCSResponse {
    pub enc_request: Vec<u8>,
    pub wrapped_key: Vec<u8>,
}

#[derive(Deserialize)]
struct FCSResponseWire {
    #[serde(rename = "enc-request")]
    enc_request: String,
    #[serde(rename = "wrapped-key")]
    wrapped_key: String,
}

impl FCSResponse {
    /// Reads the response out of the archive's authentication data.
    pub fn from_header(header: &Header) -> Result<FCSResponse, KeyError> {
        let bytes: &[u8] = header
            .get("com.apple.wkms.fcs-response")
            .ok_or(KeyError::MissingField("com.apple.wkms.fcs-response"))?;
        let wire: FCSResponseWire = serde_json::from_slice(bytes)?;
        Ok(FCSResponse {
            enc_request: STANDARD.decode(wire.enc_request)?,
            wrapped_key: STANDARD.decode(wire.wrapped_key)?,
        })
    }
}

/// Opens the wrapped key with the one-time private key the key service serves as a PEM.
///
/// The exchange is plain RFC 9180 HPKE in base mode: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
/// AES-256-GCM, with empty `info` and `aad`. It is written out here because it is a page of code
/// and this crate otherwise has no use for an HPKE library.
pub fn unwrap_key(private_key_pem: &str, response: &FCSResponse) -> Result<Key, KeyError> {
    let secret: SecretKey = SecretKey::from_sec1_pem(private_key_pem)
        .or_else(|_| SecretKey::from_pkcs8_pem(private_key_pem))
        .map_err(|_| KeyError::PrivateKey)?;
    let ephemeral =
        PublicKey::from_sec1_bytes(&response.enc_request).map_err(|_| KeyError::EncapsulatedKey)?;
    let shared_point =
        p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), ephemeral.as_affine());

    let kem_suite: Vec<u8> = [b"KEM".as_slice(), &0x0010u16.to_be_bytes()].concat();
    let suite: Vec<u8> = [
        b"HPKE".as_slice(),
        &0x0010u16.to_be_bytes(),
        &0x0001u16.to_be_bytes(),
        &0x0002u16.to_be_bytes(),
    ]
    .concat();

    let recipient = secret.public_key().to_encoded_point(false);
    let kem_context: Vec<u8> = [response.enc_request.as_slice(), recipient.as_bytes()].concat();
    let eae_prk = labeled_extract(&kem_suite, &[], b"eae_prk", shared_point.raw_secret_bytes());
    let shared_secret = labeled_expand(&kem_suite, &eae_prk, b"shared_secret", &kem_context, 32)?;

    let psk_id_hash = labeled_extract(&suite, &[], b"psk_id_hash", &[]);
    let info_hash = labeled_extract(&suite, &[], b"info_hash", &[]);
    let context: Vec<u8> = [&[0u8][..], &psk_id_hash, &info_hash].concat();
    let secret_prk = labeled_extract(&suite, &shared_secret, b"secret", &[]);
    let aead_key = labeled_expand(&suite, &secret_prk, b"key", &context, 32)?;
    let nonce = labeled_expand(&suite, &secret_prk, b"base_nonce", &context, 12)?;

    let nonce: [u8; 12] = <[u8; 12]>::try_from(nonce).map_err(|_| KeyError::Unwrap)?;
    let cipher = Aes256Gcm::new_from_slice(&aead_key).map_err(|_| KeyError::Unwrap)?;
    let opened = cipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: &response.wrapped_key,
                aad: &[],
            },
        )
        .map_err(|_| KeyError::Unwrap)?;
    <[u8; 32]>::try_from(opened)
        .map(Key)
        .map_err(|_| KeyError::Length)
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
    let labeled: Vec<u8> = [b"HPKE-v1".as_slice(), suite, label, ikm].concat();
    let salt = if salt.is_empty() { None } else { Some(salt) };
    Hkdf::<Sha256>::extract(salt, &labeled).0.to_vec()
}

fn labeled_expand(
    suite: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    length: u16,
) -> Result<Vec<u8>, KeyError> {
    let labeled: Vec<u8> = [&length.to_be_bytes()[..], b"HPKE-v1", suite, label, info].concat();
    let mut out = vec![0u8; usize::from(length)];
    Hkdf::<Sha256>::from_prk(prk)
        .map_err(|_| KeyError::Unwrap)?
        .expand(&labeled, &mut out)
        .map_err(|_| KeyError::Unwrap)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_key_spellings() {
        let bytes = [7u8; 32];
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let base64 = STANDARD.encode(bytes);
        for text in [
            hex.clone(),
            format!("hex:{hex}"),
            base64.clone(),
            format!("base64:{base64}"),
        ] {
            assert!(text.parse::<Key>().expect("a valid key") == Key(bytes));
        }
        assert!(matches!("hex:00".parse::<Key>(), Err(KeyError::Length)));
    }
}
