//! Octagon escrow-bottle recovery — the crypto half of `vouchWithBottle`.
//!
//! A fresh Mac joins Octagon standalone by recovering an existing device's
//! **bottle**: `fetchViableBottles` (Cuttlefish) yields an `OTBottle`, and the
//! bottle's **entropy** is recovered from escrow (SecureBackup). This module turns
//! `(OTBottle, entropy, altDSID)` into the sponsor peer's [`PeerKeys`], which then
//! sign a `.restore` [`crate::Voucher`] for our new peer.
//!
//! Reverse-engineered from TrustedPeersHelper (`BottledPeer`/`EscrowKeys.swift`)
//! and cross-checked against the `einyx/iCloud-Keychain-for-Linux` reference:
//! - the AES-256 symmetric key is `HKDF-SHA384(entropy, salt = altDSID,
//!   info = "Escrow Symmetric Key")` — **salt is the GUID altDSID, not the numeric
//!   DSID**, or the GCM tag check fails;
//! - the bottle `contents` open with **AES-256-GCM** under a 32-byte IV, no AAD;
//! - the plaintext is an `OTInternalBottle { 3: signing, 4: encryption }`, each an
//!   `OTPrivateKey { 1: keyType, 2: keyData }` whose keyData is the X9.63 EC private
//!   `0x04 ‖ X ‖ Y ‖ D` (the recovered peer's P-384 key, D = the trailing 48 bytes).

use crate::peer::PeerKeys;
use crate::proto;
use crate::wire;
use aes_gcm::aead::Aead;
use aes_gcm::aead::consts::U32;
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, KeyInit, Nonce};
use hkdf::Hkdf;
use p384::SecretKey;
use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{Signature, VerifyingKey};
use p384::pkcs8::EncodePublicKey;
use sha2::Sha384;
use thiserror::Error;

/// AES-256-GCM with the 32-byte IV the escrow bottle stores.
type BottleGcm = AesGcm<Aes256, U32>;

/// The HKDF info string for the bottle's symmetric key (`EscrowKeys.swift`).
const INFO_SYMMETRIC: &[u8] = b"Escrow Symmetric Key";

#[derive(Debug, Error)]
pub enum BottleError {
    #[error("Cannot parse the bottle protobuf: {0}")]
    Protobuf(#[from] quick_protobuf::Error),
    #[error("The OTBottle carries no cipher payload")]
    NoCipher,
    #[error("AES-256-GCM open of the bottle failed (wrong entropy or altDSID salt)")]
    Decrypt,
    #[error("The opened bottle has no {0} key")]
    NoKey(&'static str),
    #[error("A recovered bottle key is not a valid P-384 private key")]
    BadKey,
    #[error("The bottle's escrowed {0} key does not match the key the entropy derives")]
    EscrowKeyMismatch(&'static str),
    #[error("The bottle's {0} signature does not verify")]
    BadSignature(&'static str),
}

/// The detached signatures of the Cuttlefish `Bottle` that wraps an `OTBottle`:
/// the escrowed key's over the bottle bytes, and the creating peer's.
pub struct BottleSignatures {
    pub escrowed_key_signature: Vec<u8>,
    pub peer_key_signature: Vec<u8>,
}

/// A viable bottle from `fetchViableBottles`, parsed from its `OTBottle` protobuf
/// (`f1=peerID, f2=bottleID, f12=cipher { 1: ciphertext, 2: authCode, 3: iv }`).
pub struct Bottle {
    pub peer_id: String,
    pub bottle_id: String,
    ciphertext: Vec<u8>,
    auth_code: Vec<u8>,
    iv: Vec<u8>,
    raw: Vec<u8>,
    escrowed_signing_spki: Vec<u8>,
    escrowed_encryption_spki: Vec<u8>,
}

impl Bottle {
    /// Parse an `OTBottle` message.
    pub fn parse(otbottle: &[u8]) -> Result<Self, BottleError> {
        let bottle: proto::OTBottle = wire::decode(otbottle)?;
        let cipher = bottle.contents.ok_or(BottleError::NoCipher)?;
        Ok(Bottle {
            peer_id: bottle.peer_id.unwrap_or_default(),
            bottle_id: bottle.bottle_id.unwrap_or_default(),
            ciphertext: cipher.ciphertext.ok_or(BottleError::NoCipher)?,
            auth_code: cipher.auth_code.ok_or(BottleError::NoCipher)?,
            iv: cipher.iv.ok_or(BottleError::NoCipher)?,
            raw: otbottle.to_vec(),
            escrowed_signing_spki: bottle.escrowed_signing_spki.unwrap_or_default(),
            escrowed_encryption_spki: bottle.escrowed_encryption_spki.unwrap_or_default(),
        })
    }

    /// Check the bottle is the one the entropy escrows and that its creator made
    /// it: the escrowed signing and encryption keys must equal the ones the entropy
    /// derives (SPKI DER), the escrowed key must have signed the bottle, and the
    /// creating peer (`peer_signing_key`, taken from a verified circle peer) must
    /// have signed it too. All signatures are ECDSA-P384/SHA-384, DER.
    pub fn verify(
        &self,
        entropy: &[u8],
        alt_dsid: &str,
        signatures: &BottleSignatures,
        peer_signing_key: &VerifyingKey,
    ) -> Result<(), BottleError> {
        let derive = |info: &[u8]| {
            crate::recovery::derive_key(entropy, alt_dsid.as_bytes(), info)
                .map_err(|_| BottleError::BadKey)
        };
        let signing = derive(b"Escrow Signing Private Key")?;
        let encryption = derive(b"Escrow Encryption Private Key")?;
        let spki = |key: &SecretKey| key.public_key().to_public_key_der().map(|d| d.to_vec());
        if spki(&signing).ok().as_deref() != Some(self.escrowed_signing_spki.as_slice()) {
            return Err(BottleError::EscrowKeyMismatch("signing"));
        }
        if spki(&encryption).ok().as_deref() != Some(self.escrowed_encryption_spki.as_slice()) {
            return Err(BottleError::EscrowKeyMismatch("encryption"));
        }
        let check = |key: &VerifyingKey, signature: &[u8], what: &'static str| {
            let signature =
                Signature::from_der(signature).map_err(|_| BottleError::BadSignature(what))?;
            key.verify(&self.raw, &signature)
                .map_err(|_| BottleError::BadSignature(what))
        };
        check(
            &VerifyingKey::from(signing.public_key()),
            &signatures.escrowed_key_signature,
            "escrowed key",
        )?;
        check(peer_signing_key, &signatures.peer_key_signature, "peer key")
    }

    /// Open the bottle with the recovered escrow `entropy` and the account's GUID
    /// `alt_dsid` (the HKDF salt), returning the sponsor peer's P-384 keys — whose
    /// signing key signs our `.restore` voucher and whose encryption key unwraps
    /// the sponsor-addressed TLKShares for the user-controllable views.
    pub fn open(&self, entropy: &[u8], alt_dsid: &str) -> Result<PeerKeys, BottleError> {
        let key = symmetric_key(entropy, alt_dsid);
        let cipher =
            <BottleGcm as KeyInit>::new_from_slice(&key).map_err(|_| BottleError::Decrypt)?;
        let nonce = Nonce::<U32>::try_from(self.iv.as_slice()).map_err(|_| BottleError::Decrypt)?;
        // AES-GCM wants the tag appended to the ciphertext; the bottle stores them apart.
        let mut sealed = self.ciphertext.clone();
        sealed.extend_from_slice(&self.auth_code);
        let plaintext = cipher
            .decrypt(&nonce, sealed.as_slice())
            .map_err(|_| BottleError::Decrypt)?;

        // OTInternalBottle { 3: signing, 4: encryption }, each OTPrivateKey{1:type,2:keyData}.
        let internal: proto::OTInternalBottle = wire::decode(&plaintext)?;
        let key_data = |key: Option<proto::OTPrivateKey>, name: &'static str| {
            key.and_then(|key| key.key_data)
                .ok_or(BottleError::NoKey(name))
        };
        let signing = key_data(internal.signing, "signing")?;
        let encryption = key_data(internal.encryption, "encryption")?;
        Ok(PeerKeys {
            signing: x963_private(&signing).ok_or(BottleError::BadKey)?,
            encryption: x963_private(&encryption).ok_or(BottleError::BadKey)?,
        })
    }
}

/// `HKDF-SHA384(entropy, salt = alt_dsid, info = "Escrow Symmetric Key")` → the
/// 32-byte AES-256 bottle key.
fn symmetric_key(entropy: &[u8], alt_dsid: &str) -> [u8; 32] {
    let hkdf = Hkdf::<Sha384>::new(Some(alt_dsid.as_bytes()), entropy);
    let mut key = [0u8; 32];
    hkdf.expand(INFO_SYMMETRIC, &mut key)
        .expect("32 bytes is a valid HKDF-SHA384 output length");
    key
}

/// A P-384 private key from its X9.63 blob `0x04 ‖ X ‖ Y ‖ D`: D is the trailing 48 bytes.
fn x963_private(x963: &[u8]) -> Option<SecretKey> {
    let scalar = x963.get(x963.len().checked_sub(48)?..)?;
    SecretKey::from_slice(scalar).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::elliptic_curve::sec1::ToEncodedPoint;
    use rand_core::OsRng;

    fn x963(key: &SecretKey) -> Vec<u8> {
        // 0x04 ‖ X ‖ Y ‖ D
        let mut out = key.public_key().to_encoded_point(false).as_bytes().to_vec();
        out.extend_from_slice(&key.to_bytes());
        out
    }

    fn private_key(key: &SecretKey) -> proto::OTPrivateKey {
        proto::OTPrivateKey {
            key_type: None,
            key_data: Some(x963(key)),
        }
    }

    /// Seal a bottle exactly as `open` parses it, then recover it and confirm the
    /// two P-384 key pairs come back intact.
    #[test]
    fn bottle_round_trips_to_the_sponsor_keys() {
        let entropy = [0x5au8; 72];
        let alt_dsid = "ABCDEF01-2345-6789-ABCD-EF0123456789";
        let signing = SecretKey::random(&mut OsRng);
        let encryption = SecretKey::random(&mut OsRng);

        let internal = wire::encode(&proto::OTInternalBottle {
            signing: Some(private_key(&signing)),
            encryption: Some(private_key(&encryption)),
        });

        // Seal with the real scheme: AES-256-GCM, 32-byte IV, key = HKDF-SHA384.
        let key = symmetric_key(&entropy, alt_dsid);
        let iv = [7u8; 32];
        let cipher = <BottleGcm as KeyInit>::new_from_slice(&key).unwrap();
        let sealed = cipher
            .encrypt(&Nonce::<U32>::from(iv), internal.as_slice())
            .unwrap();
        let (ct, tag) = sealed.split_at(sealed.len() - 16);

        let otbottle = wire::encode(&proto::OTBottle {
            peer_id: Some("SHA256:sponsorpeer".into()),
            bottle_id: Some("BOTTLE-UUID".into()),
            contents: Some(proto::BottleCipher {
                ciphertext: Some(ct.to_vec()),
                auth_code: Some(tag.to_vec()),
                iv: Some(iv.to_vec()),
            }),
            ..Default::default()
        });

        let bottle = Bottle::parse(&otbottle).unwrap();
        assert_eq!(bottle.peer_id, "SHA256:sponsorpeer");
        assert_eq!(bottle.bottle_id, "BOTTLE-UUID");
        let keys = bottle.open(&entropy, alt_dsid).unwrap();
        assert_eq!(keys.signing.to_bytes(), signing.to_bytes());
        assert_eq!(keys.encryption.to_bytes(), encryption.to_bytes());

        // The wrong altDSID salt fails the GCM tag, not a panic.
        assert!(matches!(
            bottle.open(&entropy, "wrong-salt"),
            Err(BottleError::Decrypt)
        ));
    }

    #[test]
    fn verify_checks_escrow_keys_and_both_signatures() {
        use p384::ecdsa::SigningKey;
        use p384::ecdsa::signature::Signer;
        let entropy = [0x33u8; 72];
        let alt_dsid = "ABCDEF01-2345-6789-ABCD-EF0123456789";
        let derive =
            |info: &[u8]| crate::recovery::derive_key(&entropy, alt_dsid.as_bytes(), info).unwrap();
        let signing = derive(b"Escrow Signing Private Key");
        let encryption = derive(b"Escrow Encryption Private Key");
        let peer = SecretKey::random(&mut OsRng);

        let spki = |key: &SecretKey| key.public_key().to_public_key_der().unwrap().to_vec();
        let otbottle = wire::encode(&proto::OTBottle {
            escrowed_signing_spki: Some(spki(&signing)),
            escrowed_encryption_spki: Some(spki(&encryption)),
            contents: Some(proto::BottleCipher {
                ciphertext: Some(b"ct".to_vec()),
                auth_code: Some(b"tag".to_vec()),
                iv: Some(b"iv".to_vec()),
            }),
            ..Default::default()
        });
        let sign = |key: &SecretKey| -> Vec<u8> {
            let signature: Signature = SigningKey::from(key).sign(&otbottle);
            signature.to_der().as_bytes().to_vec()
        };
        let signatures = BottleSignatures {
            escrowed_key_signature: sign(&signing),
            peer_key_signature: sign(&peer),
        };
        let bottle = Bottle::parse(&otbottle).unwrap();
        let peer_key = VerifyingKey::from(peer.public_key());
        bottle
            .verify(&entropy, alt_dsid, &signatures, &peer_key)
            .unwrap();

        assert!(matches!(
            bottle.verify(&[0x44u8; 72], alt_dsid, &signatures, &peer_key),
            Err(BottleError::EscrowKeyMismatch(_))
        ));
        let other = VerifyingKey::from(SecretKey::random(&mut OsRng).public_key());
        assert!(matches!(
            bottle.verify(&entropy, alt_dsid, &signatures, &other),
            Err(BottleError::BadSignature("peer key"))
        ));
    }

    fn unhex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Cross-check against the einyx/iCloud-Keychain-for-Linux Python reference: a
    /// bottle IT sealed (fixed inputs, `scratchpad/bottle_crosscheck.py`) opens in
    /// our Rust to the same symmetric key and the same P-384 scalars — proving the
    /// two implementations are interoperable, so the live escrow attempt is not
    /// risked on a crypto mismatch.
    #[test]
    fn opens_a_bottle_sealed_by_the_python_reference() {
        let otbottle = unhex(
            "0a125348413235363a73706f6e736f727065657212054249442d3142004a0062e5020aae02\
             d3c84fd8c0e19918fdd653bd52199cc7a1d3c71744a70f412d925ef8bcfc660a3bffac6143\
             d3655417958e24876771409731e1f87ab1d1e54ce95621e97749676a24081fae842f2e57db\
             6289c15288c5e9dc8c86b3f7819df3180087f51b886b1bcbdf20c9fb3ccb84bd6ea2c86ccf\
             6ce9c37b4234688c3099f3aae556e7c505cd8d7c4b466e4b4b5ef565a8a237690cde3fee33\
             6020c6cb39e7a98c6d963d496dcd9d822623632ae9e8f904e423bbf94700342341f548b123\
             21b50df00254395d4eb85dd746c25fdb92e0604811564aec20152f1c9c873a31296a3dfafa\
             9c8b7598a53a851c8af409def95cce8ce58e760e278fe80fe69ad1c4c0318429f09f72dae8\
             880af14d4c4b2fe44d1c1e922342ed1e5e24b297bfae31b86705f8e75c6d05f698033b386d\
             704d963f93f21210747f07f79004fdc321c66f153907aca91a2007070707070707070707\
             07070707070707070707070707070707070707070707",
        );
        let entropy = unhex(
            "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff\
             060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4",
        );
        let alt_dsid = "ABCDEF01-2345-6789-ABCD-EF0123456789";

        assert_eq!(
            symmetric_key(&entropy, alt_dsid).to_vec(),
            unhex("7ce231d2659a03a97bdcc2e854d3730d526c516acec135d6171b41ed00709235"),
            "HKDF-SHA384 symmetric key must match the reference"
        );

        let bottle = Bottle::parse(&otbottle).unwrap();
        assert_eq!(bottle.peer_id, "SHA256:sponsorpeer");
        assert_eq!(bottle.bottle_id, "BID-1");
        let keys = bottle.open(&entropy, alt_dsid).unwrap();
        assert_eq!(keys.signing.to_bytes().to_vec(), vec![0x11u8; 48]);
        assert_eq!(keys.encryption.to_bytes().to_vec(), vec![0x22u8; 48]);
    }
}
