//! SecureObjectSync (SOS) — the legacy keychain-syncing "circle" trust system.
//!
//! Joining the SOS circle is how a non-Apple client (iCloud for Windows, and this
//! crate) becomes a trusted device: native CloudKit serves an in-circle device, and
//! the circle is reachable over the legacy KVS HTTP service independent of the
//! device-trust-gated CloudKit database. See `research/device-trust-findings.md`.
//!
//! This module builds the circle-join primitives from the ground up:
//!   - the **user key**, derived from the account password and the circle's stored
//!     key parameters (here: the PBKDF2 seed; the EC derivation lands with the
//!     key-parameters parser);
//!   - a device **peer signing key** (a fresh P-256 key identifying this device).
//!
//! The circle/peer DER structures and the KVS transport build on these once the
//! exact Apple SOS formats are pinned (Security `keychain/SecureObjectSync`).

mod der_plist;
mod peer_info;
mod piggyback;
pub use der_plist::Plist;
pub use peer_info::{DeviceGestalt, SosApplication, build_application, build_peer_info};
pub use piggyback::{InitialSync, JoiningBlob, Tlk, decode_joining_blob};

use der::asn1::OctetStringRef;
use der::{Decode, Reader, SliceReader};
use hmac::Hmac;
use p256::SecretKey;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::Sha256;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SosError {
    #[error("invalid EC key material")]
    BadKey,
    #[error("SOS signature verification failed")]
    BadSignature,
    #[error("cannot parse SOS DER: {0}")]
    Der(#[from] der::Error),
}

/// PBKDF2 round count PCS.dll uses for the SOS user key (RE: same `0xc350` the
/// escrow credential uses — see `escrow::ESCROW_PBKDF2_ITERATIONS`). The live
/// value is read from the circle's stored key parameters; this is the fallback
/// and the value the Windows client derives with.
pub const SOS_DEFAULT_PBKDF2_ITERATIONS: u32 = 50_000;

/// Length of the PBKDF2 output SOS derives (`SOSUserKeygen.m`: `drbg_output_size`).
/// This block of material seeds the deterministic DRBG that generates the user's
/// P-256 key pair — it is not the key itself.
pub const SOS_USER_KEY_SEED_LEN: usize = 128;

/// Derive the 128-byte **user-key seed** from the account password and the circle's
/// key parameters: `PBKDF2-HMAC-SHA256(password, salt, iterations)`.
///
/// `salt` (16 bytes) and `iterations` come from the circle's stored
/// `SOSUserKeyGenerateParameters`; for a brand-new circle they are freshly chosen.
/// The 128-byte seed then feeds the deterministic P-256 user-key generation
/// (`ccec_generate_key_deterministic`, added next). The password is the account
/// password and is never retained here — the caller passes it from the auth layer.
///
/// Note (`SOSUserKeygen.m`): the hash is fixed to SHA-256 in code even though the
/// stored key-parameters DER carries a SHA-1 PRF OID — the OID is not authoritative.
pub fn derive_user_key_seed(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> [u8; SOS_USER_KEY_SEED_LEN] {
    let mut seed = [0u8; SOS_USER_KEY_SEED_LEN];
    pbkdf2::pbkdf2::<Hmac<Sha256>>(password, salt, iterations, &mut seed)
        .expect("PBKDF2 output length is fixed");
    seed
}

/// NIST P-256 group order `n`, big-endian. The user-key scalar is reduced modulo it.
const P256_ORDER_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// Derive the SOS **user key pair** from the account password and the circle's key
/// parameters. The private key is the deterministic P-256 scalar that corecrypto's
/// `ccec_generate_key_deterministic(CCEC_GENKEY_DETERMINISTIC_LEGACY)` produces, so
/// every trusted device re-derives the identical key from the same password, salt
/// and iteration count.
///
/// The password is the account password, passed through from the auth layer and not
/// retained here.
pub fn derive_user_key(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<SecretKey, SosError> {
    let seed = derive_user_key_seed(password, salt, iterations);
    user_key_from_seed(&seed)
}

/// The legacy deterministic scalar (`ccec_generate_scalar_legacy`): the first 32
/// bytes of the seed as a **little-endian** 256-bit integer, reduced once modulo the
/// P-256 order. Legacy mode uses only the first 32 bytes; the rest are unused. All
/// Apple targets are little-endian, so this matches every real device's key.
fn user_key_from_seed(seed: &[u8]) -> Result<SecretKey, SosError> {
    if seed.len() < 32 {
        return Err(SosError::BadKey);
    }
    // corecrypto copies the entropy into a little-endian limb array, i.e. the scalar
    // integer is the little-endian reading of the first 32 bytes; reverse to the
    // big-endian form p256 wants.
    let mut scalar = [0u8; 32];
    for (i, byte) in scalar.iter_mut().enumerate() {
        *byte = seed[31 - i];
    }
    // 0 <= scalar < 2^256 < 2n, so a single conditional subtraction == scalar mod n.
    if be_ge(&scalar, &P256_ORDER_BE) {
        be_sub_assign(&mut scalar, &P256_ORDER_BE);
    }
    SecretKey::from_slice(&scalar).map_err(|_| SosError::BadKey)
}

/// `a >= b` for 32-byte big-endian integers.
fn be_ge(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in 0..32 {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

/// `a -= b` for 32-byte big-endian integers (assumes `a >= b`).
fn be_sub_assign(a: &mut [u8; 32], b: &[u8; 32]) {
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = a[i] as i16 - b[i] as i16 - borrow;
        if diff < 0 {
            a[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            a[i] = diff as u8;
            borrow = 0;
        }
    }
}

/// A device's SOS peer signing key: a P-256 key pair that identifies this device as
/// a circle peer. A fresh one is generated when this device first requests to join;
/// its public key goes into the published `SOSPeerInfo`, and it signs the peer info
/// (and, once in-circle, concordance signatures over the circle).
pub struct PeerSigningKey {
    signing: SigningKey,
}

impl PeerSigningKey {
    /// Generate a fresh random peer signing key for this device.
    pub fn generate() -> Self {
        PeerSigningKey {
            signing: SigningKey::random(&mut rand_core::OsRng),
        }
    }

    /// Reconstruct from a stored 32-byte private scalar.
    pub fn from_bytes(scalar: &[u8]) -> Result<Self, SosError> {
        let signing = SigningKey::from_slice(scalar).map_err(|_| SosError::BadKey)?;
        Ok(PeerSigningKey { signing })
    }

    /// The private scalar, for persisting this device's peer identity.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes().into()
    }

    /// The uncompressed SEC1 public key (`0x04 ‖ x ‖ y`, 65 bytes).
    pub fn public_key_uncompressed(&self) -> Vec<u8> {
        self.verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    /// The compressed SEC1 public key (`0x02|0x03 ‖ x`, 33 bytes).
    pub fn public_key_compressed(&self) -> Vec<u8> {
        self.verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec()
    }

    /// This peer's verifying (public) key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        self.signing.verifying_key()
    }

    /// ECDSA-P256-SHA256 signature over `message`, DER-encoded (X9.62).
    pub fn sign_der(&self, message: &[u8]) -> Vec<u8> {
        let signature: Signature = self.signing.sign(message);
        signature.to_der().as_bytes().to_vec()
    }

    /// Verify a DER-encoded ECDSA signature against this peer's public key.
    pub fn verify_der(&self, message: &[u8], signature_der: &[u8]) -> Result<(), SosError> {
        let signature = Signature::from_der(signature_der).map_err(|_| SosError::BadSignature)?;
        self.verifying_key()
            .verify(message, &signature)
            .map_err(|_| SosError::BadSignature)
    }
}

/// Parse a SOS user-key **parameters** blob (`SOSUserKeyGenerateParameters`, the
/// `kSOSKVSKeyParametersKey` value published in the circle's KVS) into the PBKDF2
/// `(salt, iterations)` that [`derive_user_key`] needs. DER (`SOSUserKeygen.m`
/// `der_decode_pbkdf2_params`): `SEQUENCE { salt OCTET STRING, iterationCount
/// INTEGER, keyLength INTEGER, prf OID }`. The legacy user key uses only PBKDF2
/// block 1, so `keyLength` and `prf` are not needed here.
pub fn parse_key_parameters(parameters: &[u8]) -> Result<(Vec<u8>, u32), SosError> {
    let mut reader = SliceReader::new(parameters)?;
    // The sequence is read leniently: the key length and PRF after the iteration count are not
    // needed, so whatever follows is skipped.
    let (salt, iterations) = reader.sequence(|body| {
        let salt = OctetStringRef::decode(body)?;
        let iterations = u32::decode(body)?;
        body.read_slice(body.remaining_len())?;
        Ok((salt.as_bytes().to_vec(), iterations))
    })?;
    Ok((salt, iterations))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Standard PBKDF2-HMAC-SHA256 test vectors (password "password", salt "salt"),
    // widely published, so this pins the primitive independently of Apple. PBKDF2
    // generates output block by block, so the first 32 bytes of the 128-byte seed
    // equal the standard 32-byte-dkLen vector.
    #[test]
    fn pbkdf2_hmac_sha256_known_vectors() {
        let one = derive_user_key_seed(b"password", b"salt", 1);
        assert_eq!(one.len(), SOS_USER_KEY_SEED_LEN);
        assert_eq!(
            hex::encode(&one[..32]),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        let two = derive_user_key_seed(b"password", b"salt", 2);
        assert_eq!(
            hex::encode(&two[..32]),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    // Salt and iteration count both change the derived seed (the circle's stored
    // parameters therefore uniquely determine the user key).
    #[test]
    fn user_key_seed_depends_on_salt_and_iterations() {
        let base = derive_user_key_seed(b"pw", &[0u8; 16], SOS_DEFAULT_PBKDF2_ITERATIONS);
        assert_ne!(
            base,
            derive_user_key_seed(b"pw", &[1u8; 16], SOS_DEFAULT_PBKDF2_ITERATIONS)
        );
        assert_ne!(
            base,
            derive_user_key_seed(b"pw", &[0u8; 16], SOS_DEFAULT_PBKDF2_ITERATIONS + 1)
        );
    }

    // Build a 128-byte seed whose first 32 bytes are `first32` (rest zero).
    fn seed_with(first32: [u8; 32]) -> [u8; SOS_USER_KEY_SEED_LEN] {
        let mut seed = [0u8; SOS_USER_KEY_SEED_LEN];
        seed[..32].copy_from_slice(&first32);
        seed
    }

    // A seed whose first-32-bytes little-endian value is `scalar_be` (given big-endian).
    fn seed_for_scalar(scalar_be: [u8; 32]) -> [u8; SOS_USER_KEY_SEED_LEN] {
        let mut le = [0u8; 32];
        for i in 0..32 {
            le[i] = scalar_be[31 - i];
        }
        seed_with(le)
    }

    // Legacy scalar = little-endian reading of the first 32 bytes. first byte 5,
    // rest zero → scalar 5 → P-256 secret 0x00..05.
    #[test]
    fn user_key_legacy_is_little_endian() {
        let key = user_key_from_seed(&seed_with({
            let mut f = [0u8; 32];
            f[0] = 5;
            f
        }))
        .expect("valid scalar");
        let mut want = [0u8; 32];
        want[31] = 5;
        assert_eq!(key.to_bytes().as_slice(), &want);
    }

    // Legacy mode uses ONLY the first 32 bytes; the other 96 are irrelevant.
    #[test]
    fn user_key_ignores_bytes_past_32() {
        let a = seed_with([7u8; 32]);
        let mut b = a;
        for byte in b[32..].iter_mut() {
            *byte = 0xAB;
        }
        assert_ne!(a, b);
        assert_eq!(
            user_key_from_seed(&a).unwrap().to_bytes(),
            user_key_from_seed(&b).unwrap().to_bytes()
        );
    }

    // Scalar >= order is reduced by one subtraction: (n + 7) mod n == 7. This also
    // confirms P256_ORDER_BE is the real curve order (reduction lands exactly on 7).
    #[test]
    fn user_key_reduces_modulo_order() {
        let mut n_plus_7 = P256_ORDER_BE;
        n_plus_7[31] += 7; // 0x51 -> 0x58, no carry
        let key = user_key_from_seed(&seed_for_scalar(n_plus_7)).expect("reduces to 7");
        let mut want = [0u8; 32];
        want[31] = 7;
        assert_eq!(key.to_bytes().as_slice(), &want);
    }

    // n-1 is a valid scalar (p256 accepts it) — cross-checks the order constant
    // against p256's own curve; n itself reduces to 0 and is rejected.
    #[test]
    fn user_key_order_constant_matches_p256() {
        let mut n_minus_1 = P256_ORDER_BE;
        n_minus_1[31] -= 1; // 0x51 -> 0x50
        let key = user_key_from_seed(&seed_for_scalar(n_minus_1)).expect("n-1 valid");
        assert_eq!(key.to_bytes().as_slice(), &n_minus_1);
        // scalar == n → reduces to 0 → rejected.
        assert!(user_key_from_seed(&seed_for_scalar(P256_ORDER_BE)).is_err());
    }

    // Full path is deterministic: same password/salt/iters → same key.
    #[test]
    fn derive_user_key_is_deterministic() {
        let a = derive_user_key(b"hunter2", &[9u8; 16], SOS_DEFAULT_PBKDF2_ITERATIONS).unwrap();
        let b = derive_user_key(b"hunter2", &[9u8; 16], SOS_DEFAULT_PBKDF2_ITERATIONS).unwrap();
        assert_eq!(a.to_bytes(), b.to_bytes());
        let c = derive_user_key(b"hunter2", &[8u8; 16], SOS_DEFAULT_PBKDF2_ITERATIONS).unwrap();
        assert_ne!(a.to_bytes(), c.to_bytes());
    }

    #[test]
    fn peer_key_sign_verify_roundtrip() {
        let peer = PeerSigningKey::generate();
        let msg = b"SOSPeerInfo to-be-signed";
        let sig = peer.sign_der(msg);
        assert!(peer.verify_der(msg, &sig).is_ok());
        assert!(peer.verify_der(b"tampered", &sig).is_err());
    }

    #[test]
    fn peer_key_roundtrips_through_bytes() {
        let peer = PeerSigningKey::generate();
        let restored = PeerSigningKey::from_bytes(&peer.to_bytes()).expect("valid scalar");
        assert_eq!(peer.to_bytes(), restored.to_bytes());
        assert_eq!(
            peer.public_key_uncompressed(),
            restored.public_key_uncompressed()
        );
        // A signature from the restored key verifies under the original's public key.
        let sig = restored.sign_der(b"msg");
        assert!(peer.verify_der(b"msg", &sig).is_ok());
    }

    #[test]
    fn public_key_encodings_have_expected_lengths() {
        let peer = PeerSigningKey::generate();
        assert_eq!(peer.public_key_uncompressed().len(), 65);
        assert_eq!(peer.public_key_compressed().len(), 33);
    }

    #[test]
    fn parses_pbkdf2_key_parameters() {
        // SEQUENCE { OCTET(16-byte salt), INTEGER 50000, INTEGER 256, OID }.
        let salt = [0xA5u8; 16];
        let mut body = Vec::new();
        body.extend_from_slice(&[0x04, 0x10]);
        body.extend_from_slice(&salt);
        body.extend_from_slice(&[0x02, 0x03, 0x00, 0xC3, 0x50]); // 50000
        body.extend_from_slice(&[0x02, 0x02, 0x01, 0x00]); // keyLength 256
        body.extend_from_slice(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07]); // prf OID
        let mut params = vec![0x30, body.len() as u8];
        params.extend_from_slice(&body);

        let (parsed_salt, iterations) = parse_key_parameters(&params).unwrap();
        assert_eq!(parsed_salt, salt);
        assert_eq!(iterations, 50_000);
    }
}
