//! Deriving the account's Octagon recovery-key peer from the recovery-key
//! string. When a user sets up an iCloud recovery key, Octagon enrols a peer
//! whose P-384 key pairs are derived deterministically from that string, and the
//! circle stores the public halves as `recoverySigningPublicKey` /
//! `recoveryEncryptionPublicKey`. Given the string again (and the account's
//! altDSID), we reproduce those exact key pairs, which lets our new peer
//! self-voucher: the recovery key is already trusted, so a voucher it signs
//! admits us.
//!
//! The derivation is reverse-engineered from the open-source
//! `keychain/TrustedPeersHelper/RecoveryKey/RecoverKeySet.swift`
//! (`generateRecoveryKey`):
//! - `cchkdf(ccsha384_di(), secret, salt, info, 56)` — HKDF-SHA384 with the
//!   recovery-key string's UTF-8 bytes as IKM, the altDSID's UTF-8 bytes as salt,
//!   a per-key label as info, and a 56-byte output
//!   (`OT_RECOVERY_{SIGNING,ENCRYPTION}_HKDF_SIZE`).
//! - `ccec_generate_key_deterministic(ccec_cp_384(), …, CCEC_GENKEY_DETERMINISTIC_FIPS)`
//!   over those 56 bytes. 56 bytes = 448 bits = P-384's order length (384) plus
//!   64 extra bits, which is exactly FIPS 186-4 B.4.1 "key pair generation using
//!   extra random bits": `d = (c mod (n-1)) + 1`, then the public key is `d·G`.
//!   The encryption key is derived first, the signing key second (same IKM and
//!   salt, different info) — the order `RecoverKeySet` uses.
//!
//! This derivation is checkable against live data: the derived signing public
//! point must equal the circle's `recoverySigningPublicKey`.

use crate::peer::PeerKeys;
use hkdf::Hkdf;
use num_bigint::BigUint;
use p384::SecretKey;
use p384::elliptic_curve::Curve;
use p384::elliptic_curve::bigint::Encoding;
use p384::elliptic_curve::sec1::ToEncodedPoint;
use sha2::Sha384;
use thiserror::Error;

/// Info label for the signing key (`RecoverKeySet`'s `"Recovery Signing Private Key"`).
pub(crate) const SIGNING_INFO: &[u8] = b"Recovery Signing Private Key";
/// Info label for the encryption key (`"Recovery Encryption Private Key"`).
pub(crate) const ENCRYPTION_INFO: &[u8] = b"Recovery Encryption Private Key";
/// HKDF output length — 448 bits, P-384's 384-bit order plus 64 extra bits.
const HKDF_LEN: usize = 56;

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("HKDF expand failed")]
    Hkdf,
    #[error("derived P-384 private key is invalid: {0}")]
    Key(p384::elliptic_curve::Error),
}

/// The account recovery key, derived into its P-384 peer key pairs.
pub struct RecoveryKey {
    pub keys: PeerKeys,
}

impl RecoveryKey {
    /// Derive the recovery peer key pairs from `recovery_key` (the string as the
    /// user holds it — normalisation, if any, is the caller's) and `alt_dsid`
    /// (the HKDF salt, the account's altDSID), using the FIPS 186-4 B.4.1
    /// reduction.
    pub fn derive(recovery_key: &str, alt_dsid: &str) -> Result<Self, RecoveryError> {
        let encryption = derive_key(
            recovery_key.as_bytes(),
            alt_dsid.as_bytes(),
            ENCRYPTION_INFO,
        )?;
        let signing = derive_key(recovery_key.as_bytes(), alt_dsid.as_bytes(), SIGNING_INFO)?;
        Ok(RecoveryKey {
            keys: PeerKeys {
                signing,
                encryption,
            },
        })
    }

    /// The signing public key as an uncompressed X9.63 point (97 bytes) — the
    /// form the circle stores as `recoverySigningPublicKey`, for validating the
    /// derivation against live data.
    pub fn signing_public_point(&self) -> Vec<u8> {
        self.keys
            .signing
            .public_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    /// The encryption public key as an uncompressed X9.63 point (97 bytes).
    pub fn encryption_public_point(&self) -> Vec<u8> {
        self.keys
            .encryption
            .public_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }
}

pub(crate) fn derive_key(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<SecretKey, RecoveryError> {
    let hkdf = Hkdf::<Sha384>::new(Some(salt), ikm);
    let mut okm = [0u8; HKDF_LEN];
    hkdf.expand(info, &mut okm)
        .map_err(|_| RecoveryError::Hkdf)?;
    scalar_from_bytes(&okm)
}

/// Read `bytes` (N+64 bits) as a big-endian integer `c` and reduce it to a P-384
/// private key: FIPS 186-4 B.4.1 `d = (c mod (n-1)) + 1`.
fn scalar_from_bytes(bytes: &[u8]) -> Result<SecretKey, RecoveryError> {
    let order = BigUint::from_bytes_be(&p384::NistP384::ORDER.to_be_bytes());
    let c = BigUint::from_bytes_be(bytes);
    let d = (c % (&order - 1u32)) + 1u32;
    let mut be = [0u8; 48];
    let d_bytes = d.to_bytes_be();
    be[48 - d_bytes.len()..].copy_from_slice(&d_bytes);
    SecretKey::from_slice(&be).map_err(RecoveryError::Key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_is_deterministic_and_on_curve() {
        let a = RecoveryKey::derive("ABCD-1234", "altdsid-salt").unwrap();
        let b = RecoveryKey::derive("ABCD-1234", "altdsid-salt").unwrap();
        // Same inputs → same keys; signing and encryption differ.
        assert_eq!(a.signing_public_point(), b.signing_public_point());
        assert_eq!(a.encryption_public_point(), b.encryption_public_point());
        assert_ne!(a.signing_public_point(), a.encryption_public_point());
        // Uncompressed P-384 point: 0x04 ‖ X(48) ‖ Y(48).
        assert_eq!(a.signing_public_point().len(), 97);
        assert_eq!(a.signing_public_point()[0], 0x04);
    }

    #[test]
    fn salt_and_key_change_the_output() {
        let base = RecoveryKey::derive("secret", "salt-a").unwrap();
        let other_salt = RecoveryKey::derive("secret", "salt-b").unwrap();
        let other_key = RecoveryKey::derive("secret2", "salt-a").unwrap();
        assert_ne!(
            base.signing_public_point(),
            other_salt.signing_public_point()
        );
        assert_ne!(
            base.signing_public_point(),
            other_key.signing_public_point()
        );
    }
}
