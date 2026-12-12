//! A `CKKSTLKShare`: one view's Top-Level Key, wrapped to our peer's encryption
//! key by a trusting peer. Recovering a share is the payoff of joining — the
//! TLK it yields decrypts the view's keychain items, and for the Protected Cloud
//! Storage view that means the service keys that open iCloud Drive and Photos.
//!
//! Two independent checks, both reverse-engineered from `CKKSTLKShare.m`:
//! - the signature, ECDSA-P384 over **SHA-256** (hardcoded, unlike peer infos'
//!   SHA-384) of [`TlkShare::data_for_signing`], by the sender peer — proving a
//!   peer we trust made the share;
//! - the unwrap, SecurityFoundation `SFIESOperation` (ECIES over P-384) with our
//!   encryption private key, yielding the TLK protobuf.

use aes_gcm::aead::AeadInOut;
use aes_gcm::aead::consts::U16;
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, KeyInit, Nonce, Tag as GcmTag};
use p384::ecdh::diffie_hellman;
use p384::ecdsa::signature::hazmat::PrehashVerifier;
use p384::ecdsa::{Signature, VerifyingKey};
use p384::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// AES-256-GCM with a 16-byte IV and 16-byte tag — SFIES's corecrypto ECIES-GCM
/// (`ccecies_decrypt_gcm`, `key_nbytes=0x20`, `mac_nbytes=0x10`): the IV is the
/// 16 bytes the X9.63 KDF derives after the key (a non-96-bit IV GHASHes to J0),
/// not a 12-byte zero nonce.
type Aes256Gcm = AesGcm<Aes256, U16, U16>;

// The `_SFIESCiphertext` NSKeyedArchiver field keys, read verbatim from
// SecurityFoundation (`SFEncryptionOperation.m`). Apple's own string carries the
// "Externa" typo; it is the literal archive key.
const KEY_CIPHERTEXT: &str = "SFCiphertext";
const KEY_EPHEMERAL: &str = "SFEphemeralSenderPublicKeyExternaRepresentation";
const KEY_AUTH_CODE: &str = "SFIESAuthenticationCode";

#[derive(Debug, Error)]
pub enum TlkShareError {
    #[error("The TLKShare signature is malformed")]
    BadSignature,
    #[error("The TLKShare signature does not verify against the sender")]
    Untrusted,
    #[error("The wrapped TLK is not a valid SFIESCiphertext archive")]
    BadArchive,
    #[error("The SFIESCiphertext ephemeral public key is not a valid P-384 point")]
    BadEphemeralKey,
    #[error("The TLKShare ECIES open failed (wrong key, or SFIES params differ)")]
    Decrypt,
}

/// A TLKShare as carried in a Cuttlefish CKRecord. `receiver_spki` and the peer
/// ids identify the share; `wrapped_tlk` is the ECIES ciphertext; `signature` is
/// the sender's attestation over [`data_for_signing`](TlkShare::data_for_signing).
pub struct TlkShare {
    /// `SFEllipticCurve` discriminant — P-384 for every share we can process.
    pub curve: u64,
    /// `SecCKKSTLKShareVersion`; version 1 is Secure-Element-only and unusable.
    pub version: u64,
    pub tlk_uuid: String,
    pub receiver_peer_id: String,
    pub receiver_spki: Vec<u8>,
    pub sender_peer_id: String,
    pub epoch: u64,
    pub poisoned: u64,
    pub wrapped_tlk: Vec<u8>,
    pub signature: Vec<u8>,
}

impl TlkShare {
    /// The bytes the sender signed, concatenated exactly as `-[CKKSTLKShare
    /// dataForSigning:]` builds them: `version` then the two peer ids, the
    /// wrapped key, and `curve`/`epoch`/`poisoned`, with each integer a
    /// little-endian u64. The receiver public key and the TLK UUID are
    /// deliberately **not** signed. (Extra, non-standard CKRecord fields would be
    /// appended in sorted key order; a share Cuttlefish makes for us carries none.)
    pub fn data_for_signing(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(self.receiver_peer_id.as_bytes());
        out.extend_from_slice(self.sender_peer_id.as_bytes());
        out.extend_from_slice(&self.wrapped_tlk);
        out.extend_from_slice(&self.curve.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.poisoned.to_le_bytes());
        out
    }

    /// Verify the share was signed by `sender` (the signing public key of the
    /// peer named in `sender_peer_id`, which the caller must have already
    /// established as trusted). ECDSA-P384 over a **SHA-256** digest.
    pub fn verify(&self, sender: &VerifyingKey) -> Result<(), TlkShareError> {
        let signature =
            Signature::from_der(&self.signature).map_err(|_| TlkShareError::BadSignature)?;
        let digest = Sha256::digest(self.data_for_signing());
        sender
            .verify_prehash(&digest, &signature)
            .map_err(|_| TlkShareError::Untrusted)
    }

    /// Unwrap the TLK with our peer encryption key. `wrapped_tlk` is the CKKS
    /// `wrappedkey` field: an `NSKeyedArchiver` archive of an `SFIESCiphertext`
    /// (`-[CKKSTLKShare unwrapUsing:]` → `-[SFIESOperation decrypt:withKey:]`).
    /// Returns the plaintext, which for a TLKShare is a `CKKSKeychainBackedKey`
    /// protobuf.
    ///
    /// The SFIES open, reverse-engineered from SecurityFoundation
    /// (`SFEncryptionOperation.m`, 2026-11-11):
    /// 1. parse the archive into (ciphertext, ephemeral sender public key as a
    ///    97-byte P-384 external representation, 16-byte GCM tag);
    /// 2. ECDH P-384 `encryption_key × ephemeral` → the 48-byte shared X;
    /// 3. X9.63-KDF-SHA256 (shared info = the ephemeral public key external
    ///    representation) → 48 bytes = a 32-byte AES-256 key then a 16-byte IV;
    /// 4. AES-256-GCM open with that 16-byte IV, no AAD, detached tag.
    ///
    /// Every parameter is pinned from corecrypto's `ccecies_decrypt_gcm`
    /// (`key_nbytes=0x20`, `mac_nbytes=0x10`, X9.63 KDF, KDF-derived 16-byte IV)
    /// and confirmed against a live CKKS share.
    pub fn unwrap(&self, encryption_key: &SecretKey) -> Result<Vec<u8>, TlkShareError> {
        let archive = SfiesCiphertext::from_archive(&self.wrapped_tlk)?;
        archive.open(encryption_key)
    }
}

/// The three fields of a decoded `_SFIESCiphertext`.
struct SfiesCiphertext {
    ciphertext: Vec<u8>,
    /// The ephemeral sender public key, X9.63 external representation (`0x04‖X‖Y`).
    ephemeral_ext: Vec<u8>,
    /// The 16-byte AES-GCM tag.
    auth_code: Vec<u8>,
}

impl SfiesCiphertext {
    /// Decode the `NSKeyedArchiver` archive CKKS stores in the `wrappedkey`
    /// field. The root object is a dictionary whose three keys each point at an
    /// `NSData` in `$objects`.
    fn from_archive(archive: &[u8]) -> Result<Self, TlkShareError> {
        let value = plist::Value::from_reader(std::io::Cursor::new(archive))
            .map_err(|_| TlkShareError::BadArchive)?;
        let root = value.as_dictionary().ok_or(TlkShareError::BadArchive)?;
        let objects = root
            .get("$objects")
            .and_then(plist::Value::as_array)
            .ok_or(TlkShareError::BadArchive)?;
        let top = root
            .get("$top")
            .and_then(plist::Value::as_dictionary)
            .ok_or(TlkShareError::BadArchive)?;
        // The SFIESCiphertext fields are either nested under `$top.root` (the
        // NSKeyedArchiver default) or carried directly in `$top` — the latter is how
        // CKKS writes a tlkshare's `wrappedkey` (confirmed against a live share).
        let fields = match top.get("root").and_then(plist::Value::as_uid) {
            Some(root_uid) => objects
                .get(root_uid.get() as usize)
                .and_then(plist::Value::as_dictionary)
                .ok_or(TlkShareError::BadArchive)?,
            None => top,
        };

        let data = |key: &str| -> Result<Vec<u8>, TlkShareError> {
            let index = fields
                .get(key)
                .and_then(plist::Value::as_uid)
                .ok_or(TlkShareError::BadArchive)?
                .get() as usize;
            ns_data(objects.get(index).ok_or(TlkShareError::BadArchive)?)
                .ok_or(TlkShareError::BadArchive)
        };

        Ok(SfiesCiphertext {
            ciphertext: data(KEY_CIPHERTEXT)?,
            ephemeral_ext: data(KEY_EPHEMERAL)?,
            auth_code: data(KEY_AUTH_CODE)?,
        })
    }

    /// Run the SFIES open with our peer encryption private key: corecrypto
    /// ECIES-GCM. The X9.63 KDF (SHA-256) over the ECDH secret, with the ephemeral
    /// public key external rep as the shared info, yields 48 bytes — a 32-byte
    /// AES-256 key then a 16-byte IV; AES-256-GCM opens the ciphertext with no AAD.
    fn open(&self, encryption_key: &SecretKey) -> Result<Vec<u8>, TlkShareError> {
        let ephemeral = PublicKey::from_sec1_bytes(&self.ephemeral_ext)
            .map_err(|_| TlkShareError::BadEphemeralKey)?;
        let shared = diffie_hellman(encryption_key.to_nonzero_scalar(), ephemeral.as_affine());
        let key_iv = x963_kdf(shared.raw_secret_bytes(), &self.ephemeral_ext);

        let cipher = <Aes256Gcm as KeyInit>::new_from_slice(&key_iv[..32])
            .map_err(|_| TlkShareError::Decrypt)?;
        let tag = GcmTag::<U16>::try_from(self.auth_code.as_slice())
            .map_err(|_| TlkShareError::Decrypt)?;
        // The SFCiphertext field is a buffer sized to the whole ECIES blob
        // (ephemeral ‖ ciphertext ‖ tag), with only the ciphertext filled and the
        // rest zero-padded; the real ciphertext is the leading `len − eph − tag`.
        let ciphertext_len = self
            .ciphertext
            .len()
            .checked_sub(self.ephemeral_ext.len() + self.auth_code.len())
            .ok_or(TlkShareError::Decrypt)?;
        let mut plaintext = self
            .ciphertext
            .get(..ciphertext_len)
            .ok_or(TlkShareError::Decrypt)?
            .to_vec();
        let nonce = Nonce::<U16>::try_from(&key_iv[32..48]).map_err(|_| TlkShareError::Decrypt)?;
        cipher
            .decrypt_inout_detached(&nonce, &[], plaintext.as_mut_slice().into(), &tag)
            .map_err(|_| TlkShareError::Decrypt)?;
        Ok(plaintext)
    }
}

/// ANSI X9.63 KDF with SHA-256 (corecrypto `ccansikdf_x963`): concatenate
/// `SHA256(Z ‖ be32(counter) ‖ shared_info)` for counter = 1, 2, … and take the
/// first 48 bytes — a 32-byte AES-256 key then a 16-byte GCM IV. `Z` is the ECDH
/// X coordinate; `shared_info` is the ephemeral public key external representation.
fn x963_kdf(z: &[u8], shared_info: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    let mut filled = 0;
    let mut counter = 1u32;
    while filled < out.len() {
        let mut hasher = Sha256::new();
        hasher.update(z);
        hasher.update(counter.to_be_bytes());
        hasher.update(shared_info);
        let block = hasher.finalize();
        let take = (out.len() - filled).min(block.len());
        out[filled..filled + take].copy_from_slice(&block[..take]);
        filled += take;
        counter += 1;
    }
    out
}

/// The bytes of an `NSData` as an `NSKeyedArchiver` stores it: either a bare
/// data value, or an `{ "$class": …, "NS.data": <data> }` dictionary.
fn ns_data(object: &plist::Value) -> Option<Vec<u8>> {
    match object {
        plist::Value::Data(data) => Some(data.clone()),
        plist::Value::Dictionary(dict) => dict
            .get("NS.data")
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::AeadInOut;
    use p384::ecdsa::SigningKey;
    use p384::ecdsa::signature::hazmat::PrehashSigner;
    use p384::elliptic_curve::sec1::ToEncodedPoint;

    #[test]
    fn signed_data_layout_is_little_endian_and_ordered() {
        let share = TlkShare {
            curve: 2,
            version: 0,
            tlk_uuid: "UUID".into(),
            receiver_peer_id: "r".into(),
            receiver_spki: vec![],
            sender_peer_id: "s".into(),
            epoch: 1,
            poisoned: 0,
            wrapped_tlk: vec![0xAA, 0xBB],
            signature: vec![],
        };
        let data = share.data_for_signing();
        // version(8 LE) + "r" + "s" + wrapped(2) + curve(8) + epoch(8) + poisoned(8).
        assert_eq!(data.len(), 8 + 1 + 1 + 2 + 8 + 8 + 8);
        assert_eq!(&data[..8], &0u64.to_le_bytes());
        assert_eq!(&data[8..10], b"rs");
    }

    #[test]
    fn verify_accepts_sender_signature_and_rejects_others() {
        let sender = SecretKey::random(&mut rand_core::OsRng);
        let signing = SigningKey::from(&sender);
        let share_unsigned = TlkShare {
            curve: 2,
            version: 0,
            tlk_uuid: "U".into(),
            receiver_peer_id: "recv".into(),
            receiver_spki: vec![],
            sender_peer_id: "send".into(),
            epoch: 3,
            poisoned: 0,
            wrapped_tlk: vec![1, 2, 3, 4],
            signature: vec![],
        };
        let digest = Sha256::digest(share_unsigned.data_for_signing());
        let signature: Signature = signing.sign_prehash(&digest).unwrap();
        let share = TlkShare {
            signature: signature.to_der().as_bytes().to_vec(),
            ..share_unsigned
        };
        let good = VerifyingKey::from(sender.public_key());
        assert!(share.verify(&good).is_ok());
        let other = VerifyingKey::from(SecretKey::random(&mut rand_core::OsRng).public_key());
        assert!(matches!(
            share.verify(&other),
            Err(TlkShareError::Untrusted)
        ));
    }

    /// Seal a payload with the exact SFIES scheme `open` parses — ECDH P-384 →
    /// HKDF-SHA256 (info = ephemeral ext rep) → AES-256-GCM, zero nonce, no AAD
    /// — archived as CKKS stores it, and read it back through `unwrap`. Validates
    /// the archive parse and the ECDH/HKDF/GCM wiring end to end; the parameters
    /// are those read from SecurityFoundation. A live CKKS share can only be
    /// checked once we are an Octagon peer with real TLKShares addressed to us.
    fn sfies_seal(receiver_public: &PublicKey, plaintext: &[u8]) -> Vec<u8> {
        let ephemeral = SecretKey::random(&mut rand_core::OsRng);
        let ephemeral_ext = ephemeral
            .public_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let shared = diffie_hellman(ephemeral.to_nonzero_scalar(), receiver_public.as_affine());
        let key_iv = x963_kdf(shared.raw_secret_bytes(), &ephemeral_ext);

        let cipher = <Aes256Gcm as KeyInit>::new_from_slice(&key_iv[..32]).unwrap();
        let mut ciphertext = plaintext.to_vec();
        let nonce = Nonce::<U16>::try_from(&key_iv[32..48]).unwrap();
        let tag = cipher
            .encrypt_inout_detached(&nonce, &[], ciphertext.as_mut_slice().into())
            .unwrap();
        // The SFCiphertext field is sized to the whole blob (ephemeral ‖ ct ‖ tag)
        // and zero-padded after the ciphertext — mirror that so `open` slices it back.
        ciphertext.resize(ephemeral_ext.len() + plaintext.len() + tag.len(), 0);

        // The NSKeyedArchiver archive CKKS stores: root dict → three NSData.
        let mut fields = plist::Dictionary::new();
        fields.insert(KEY_CIPHERTEXT.into(), plist::Value::Uid(plist::Uid::new(2)));
        fields.insert(KEY_EPHEMERAL.into(), plist::Value::Uid(plist::Uid::new(3)));
        fields.insert(KEY_AUTH_CODE.into(), plist::Value::Uid(plist::Uid::new(4)));
        let objects = vec![
            plist::Value::String("$null".into()),
            plist::Value::Dictionary(fields),
            plist::Value::Data(ciphertext),
            plist::Value::Data(ephemeral_ext),
            plist::Value::Data(tag.to_vec()),
        ];
        let mut top = plist::Dictionary::new();
        top.insert("root".into(), plist::Value::Uid(plist::Uid::new(1)));
        let mut archive = plist::Dictionary::new();
        archive.insert("$version".into(), plist::Value::Integer(100_000.into()));
        archive.insert(
            "$archiver".into(),
            plist::Value::String("NSKeyedArchiver".into()),
        );
        archive.insert("$objects".into(), plist::Value::Array(objects));
        archive.insert("$top".into(), plist::Value::Dictionary(top));

        let mut buf = Vec::new();
        plist::Value::Dictionary(archive)
            .to_writer_binary(&mut buf)
            .unwrap();
        buf
    }

    fn share_with_wrapped(wrapped: Vec<u8>) -> TlkShare {
        TlkShare {
            curve: 2,
            version: 0,
            tlk_uuid: "U".into(),
            receiver_peer_id: "recv".into(),
            receiver_spki: vec![],
            sender_peer_id: "send".into(),
            epoch: 0,
            poisoned: 0,
            wrapped_tlk: wrapped,
            signature: vec![],
        }
    }

    #[test]
    fn unwrap_round_trips_through_the_archive() {
        let receiver = SecretKey::random(&mut rand_core::OsRng);
        let tlk = b"a CKKSKeychainBackedKey protobuf would be here";
        let wrapped = sfies_seal(&receiver.public_key(), tlk);

        let opened = share_with_wrapped(wrapped.clone())
            .unwrap(&receiver)
            .unwrap();
        assert_eq!(opened, tlk);

        // The wrong peer key fails the GCM tag, not a panic.
        let other = SecretKey::random(&mut rand_core::OsRng);
        assert!(matches!(
            share_with_wrapped(wrapped).unwrap(&other),
            Err(TlkShareError::Decrypt)
        ));
    }

    #[test]
    fn a_non_archive_wrapped_key_is_a_clean_error() {
        let receiver = SecretKey::random(&mut rand_core::OsRng);
        assert!(matches!(
            share_with_wrapped(vec![0u8; 8]).unwrap(&receiver),
            Err(TlkShareError::BadArchive)
        ));
    }
}
