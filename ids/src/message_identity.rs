//! The device's IDS message identity — a P-256 signing key and an RSA-1280
//! encryption key — and its `public-message-identity-key` registration blob.
//!
//! This is the device-level identity every IDS service (iMessage and the "Alloy"
//! services like keychain-sync) registers under; the blob format is Apple's, as
//! reproduced from rustpush's `IDSUserIdentity`.

use der::{Encode, Sequence};
use p256::SecretKey as EcSecretKey;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rsa::RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::rand_core::OsRng;
use thiserror::Error;

/// The `public-message-identity-version` value: 2 (the modern encoding).
pub const PUBLIC_MESSAGE_IDENTITY_VERSION: i64 = 2;

#[derive(Debug, Error)]
pub enum MessageIdentityError {
    #[error("RSA key generation failed: {0}")]
    Rsa(#[from] rsa::Error),
    #[error("Cannot encode the RSA public key: {0}")]
    Pkcs1(#[from] rsa::pkcs1::Error),
    #[error("Cannot encode the message identity blob: {0}")]
    Der(#[from] der::Error),
}

/// `SEQUENCE { [1] OCTET STRING, [2] OCTET STRING }`, both tags implicit.
#[derive(Sequence)]
struct PublicMessageIdentityKey<'lt> {
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", type = "OCTET STRING")]
    signing: &'lt [u8],
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", type = "OCTET STRING")]
    encryption: &'lt [u8],
}

/// A device IDS message identity. The P-256 key signs message payloads and the
/// RSA key receives encrypted messages; registration advertises their public
/// halves as `public-message-identity-key`.
pub struct MessageIdentity {
    pub signing: EcSecretKey,
    pub encryption: RsaPrivateKey,
}

impl MessageIdentity {
    /// Generate a fresh identity: a random P-256 signing key and an RSA-1280
    /// (e = 65537) encryption key, matching Apple's classic pair identity.
    pub fn generate() -> Result<Self, MessageIdentityError> {
        let signing = EcSecretKey::random(&mut OsRng);
        let encryption = RsaPrivateKey::new(&mut OsRng, 1280)?;
        Ok(MessageIdentity {
            signing,
            encryption,
        })
    }

    /// The `public-message-identity-key` blob: a DER `SEQUENCE { [1] OCTET
    /// STRING, [2] OCTET STRING }` where `[1]` is `u16(len) ‖ X9.63 uncompressed
    /// P-256 point` and `[2]` is `u16(len) ‖ PKCS#1 RSAPublicKey DER` (signing
    /// first, encryption second).
    pub fn public_message_identity_key(&self) -> Result<Vec<u8>, MessageIdentityError> {
        let point = self.signing.public_key().to_encoded_point(false);
        let signing_inner = length_prefixed(point.as_bytes());

        let rsa_der = self.encryption.to_public_key().to_pkcs1_der()?;
        let encryption_inner = length_prefixed(rsa_der.as_bytes());

        Ok(PublicMessageIdentityKey {
            signing: &signing_inner,
            encryption: &encryption_inner,
        }
        .to_der()?)
    }
}

/// `u16` big-endian length followed by `bytes` — the inner framing each key gets
/// inside its OCTET STRING.
fn length_prefixed(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // The blob the earlier hand-written writer produced for fixed inputs: tags 0x81 and 0x82
    // with short- and long-form lengths.
    #[test]
    fn the_blob_keeps_its_wire_bytes() {
        let short = [1u8, 2, 3];
        let long = [7u8; 200];
        let blob = PublicMessageIdentityKey {
            signing: &short,
            encryption: &long,
        }
        .to_der()
        .unwrap();
        assert_eq!(&blob[..8], &[0x30, 0x81, 0xd0, 0x81, 0x03, 1, 2, 3]);
        assert_eq!(&blob[8..11], &[0x82, 0x81, 0xc8]);
        assert_eq!(blob.len(), 3 + 0xd0);
    }
}
