use crate::asn1::{self, CapsuleBody};
use aes_gcm::aead::AeadInOut;
use aes_gcm::aead::consts::{U12, U16};
use aes_gcm::aes::Aes128;
use aes_gcm::{AesGcm, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Error)]
pub enum DuplexError {
    #[error("The encrypted capsule is malformed")]
    Capsule,
    #[error("The encrypted capsule has an unsupported IV length of {0} bytes")]
    IVLength(usize),
    #[error("The encrypted capsule failed authentication")]
    Authentication,
}

/// kccadp's AES-GCM duplex channel: each direction's 16-byte key is the first half of
/// HKDF-SHA256(empty salt, session key, label). Capsules are
/// `SEQUENCE { OCTET iv, OCTET ciphertext, OCTET tag(16) }` with no AAD.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Duplex {
    send: [u8; 16],
    receive: [u8; 16],
}

fn direction_key(session_key: &[u8], label: &[u8]) -> [u8; 16] {
    let mut output = [0u8; 32];
    // UNWRAP safety: 32 bytes is far below HKDF-SHA256's output limit.
    Hkdf::<Sha256>::new(None, session_key)
        .expand(label, &mut output)
        .expect("32 bytes is a valid HKDF output length");
    let mut key = [0u8; 16];
    key.copy_from_slice(&output[..16]);
    key
}

impl Duplex {
    /// The applicant's channel: it sends on `send->recv` and the trusted device on `recv->send`.
    pub(crate) fn applicant(session_key: &[u8]) -> Self {
        Duplex {
            send: direction_key(session_key, b"send->recv"),
            receive: direction_key(session_key, b"recv->send"),
        }
    }

    /// The trusted device's mirror of the applicant's channel.
    #[cfg(test)]
    pub(crate) fn sponsor(session_key: &[u8]) -> Self {
        let applicant = Duplex::applicant(session_key);
        Duplex {
            send: applicant.receive,
            receive: applicant.send,
        }
    }

    /// Encrypt with a fresh random 12-byte IV.
    pub(crate) fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut iv = [0u8; 12];
        rand::rng().fill_bytes(&mut iv);
        let mut buffer = plaintext.to_vec();
        // UNWRAP safety: detached AES-GCM encryption of an in-memory buffer cannot fail.
        let tag = AesGcm::<Aes128, U12>::new((&self.send).into())
            .encrypt_inout_detached(&Nonce::<U12>::from(iv), b"", buffer.as_mut_slice().into())
            .expect("AES-128-GCM encryption succeeds for a valid key and nonce");
        asn1::encode(&CapsuleBody {
            iv: &iv,
            ciphertext: &buffer,
            tag: tag.as_slice(),
        })
    }

    pub(crate) fn decrypt(&self, capsule: &[u8]) -> Result<Vec<u8>, DuplexError> {
        let CapsuleBody {
            iv,
            ciphertext,
            tag,
        } = asn1::decode(capsule).map_err(|_| DuplexError::Capsule)?;
        let tag = Tag::<U16>::try_from(tag).map_err(|_| DuplexError::Capsule)?;
        let mut buffer = ciphertext.to_vec();
        match iv.len() {
            12 => AesGcm::<Aes128, U12>::new((&self.receive).into()).decrypt_inout_detached(
                &Nonce::<U12>::try_from(iv).map_err(|_| DuplexError::Capsule)?,
                b"",
                buffer.as_mut_slice().into(),
                &tag,
            ),
            16 => AesGcm::<Aes128, U16>::new((&self.receive).into()).decrypt_inout_detached(
                &Nonce::<U16>::try_from(iv).map_err(|_| DuplexError::Capsule)?,
                b"",
                buffer.as_mut_slice().into(),
                &tag,
            ),
            length => return Err(DuplexError::IVLength(length)),
        }
        .map_err(|_| DuplexError::Authentication)?;
        Ok(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applicant_and_sponsor_read_each_other() {
        let session_key = [0x5au8; 32];
        let (applicant, sponsor) = (
            Duplex::applicant(&session_key),
            Duplex::sponsor(&session_key),
        );
        assert_eq!(
            sponsor
                .decrypt(&applicant.encrypt(b"kPeerInfo payload"))
                .unwrap(),
            b"kPeerInfo payload"
        );
        assert_eq!(
            applicant
                .decrypt(&sponsor.encrypt(b"kCircleBlob payload"))
                .unwrap(),
            b"kCircleBlob payload"
        );
        // The directions use different keys, so a capsule is not readable by its own sender.
        assert!(matches!(
            applicant.decrypt(&applicant.encrypt(b"x")),
            Err(DuplexError::Authentication)
        ));
    }

    #[test]
    fn tampered_and_malformed_capsules_are_rejected() {
        let session_key = [0x11u8; 32];
        let (applicant, sponsor) = (
            Duplex::applicant(&session_key),
            Duplex::sponsor(&session_key),
        );
        let mut capsule = sponsor.encrypt(b"secret");
        let last = capsule.len() - 1;
        capsule[last] ^= 1;
        assert!(matches!(
            applicant.decrypt(&capsule),
            Err(DuplexError::Authentication)
        ));
        assert!(matches!(
            applicant.decrypt(&[0x30, 0x00]),
            Err(DuplexError::Capsule)
        ));
    }

    #[test]
    fn sixteen_byte_ivs_are_accepted() {
        let session_key = [0x22u8; 32];
        let applicant = Duplex::applicant(&session_key);
        let sponsor = Duplex::sponsor(&session_key);
        let iv = [9u8; 16];
        let mut buffer = b"legacy iv".to_vec();
        let tag = AesGcm::<Aes128, U16>::new((&sponsor.send).into())
            .encrypt_inout_detached(&Nonce::<U16>::from(iv), b"", buffer.as_mut_slice().into())
            .unwrap();
        let capsule = asn1::encode(&CapsuleBody {
            iv: &iv,
            ciphertext: &buffer,
            tag: tag.as_slice(),
        });
        assert_eq!(applicant.decrypt(&capsule).unwrap(), b"legacy iv");
    }
}
