//! Our Octagon peer identity. A peer is two P-384 key pairs — one signs the
//! peer's protobuf "infos", one receives wrapped view keys — plus the
//! `TPPBPeerPermanentInfo` that pins the identity and the `TPPBPeerStableInfo`
//! that carries its mutable policy. Cuttlefish keys a peer by its peerID, which
//! is `"SHA256:" + base64(SHA-256(permanentInfo ‖ permanentInfoSig))`.
//!
//! Field numbers are read from `TrustedPeers.framework`'s generated
//! `-[TPPB… writeTo:]`; the signatures are ECDSA-P384 over SHA-384 (the digest
//! every `digestUsingSha384:` peer signature uses), DER-encoded, and taken over
//! the info *prefixed with its TPPB type string* (e.g. `"TPPB.PeerPermanentInfo"`)
//! so a signature can't be replayed as a different message kind. Both the peerID
//! formula and the type-prefixed signing are verified against live circle peers:
//! every circle peer's signature checks out under
//! `type ‖ info`, and its peerID reproduces as `SHA-256(info ‖ sig)`.

use crate::proto;
use crate::wire;
use base64::prelude::*;
use p384::ecdsa::signature::Signer;
use p384::ecdsa::{Signature, SigningKey};
use p384::pkcs8::EncodePublicKey;
use p384::{PublicKey, SecretKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PeerError {
    #[error("Cannot encode a public key as SPKI: {0}")]
    KeyEncoding(#[from] p384::pkcs8::spki::Error),
}

/// The TPPB type string prepended to each info before signing. Octagon signs
/// `type ‖ serialized-info`, never the bare info (verified against live peers).
pub const PERMANENT_INFO_TYPE: &[u8] = b"TPPB.PeerPermanentInfo";
pub const STABLE_INFO_TYPE: &[u8] = b"TPPB.PeerStableInfo";
pub const DYNAMIC_INFO_TYPE: &[u8] = b"TPPB.PeerDynamicInfo";

/// A peer's private key material: the signing key proves authorship of the
/// peer's infos and vouchers, the encryption key receives wrapped TLKs. Both are
/// NIST P-384. Not `Debug` — these are long-lived account secrets.
pub struct PeerKeys {
    pub signing: SecretKey,
    pub encryption: SecretKey,
}

impl PeerKeys {
    /// Fresh random key pairs for a brand-new peer (what `prepare` does when the
    /// device has no SOS keys to reuse).
    pub fn generate() -> Self {
        PeerKeys {
            signing: SecretKey::random(&mut OsRng),
            encryption: SecretKey::random(&mut OsRng),
        }
    }

    /// SPKI DER of the signing public key — how `TPPBPeerPermanentInfo` carries
    /// `signingPubKey` (`_SFECPublicKey.keyData`).
    fn signing_spki(&self) -> Result<Vec<u8>, PeerError> {
        spki(&self.signing.public_key())
    }

    fn encryption_spki(&self) -> Result<Vec<u8>, PeerError> {
        spki(&self.encryption.public_key())
    }

    /// Sign `message` with the peer signing key: ECDSA-P384 over SHA-384, DER.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signing_key: SigningKey = SigningKey::from(&self.signing);
        let signature: Signature = signing_key.sign(message);
        signature.to_der().as_bytes().to_vec()
    }
}

fn spki(key: &PublicKey) -> Result<Vec<u8>, PeerError> {
    Ok(key.to_public_key_der()?.into_vec())
}

/// `TPPBPeerPermanentInfo` — the immutable half of a peer. Once serialized and
/// signed it never changes; its SHA-256 is the peerID.
pub struct PermanentInfo {
    pub epoch: u64,
    pub machine_id: String,
    pub model_id: String,
    pub creation_time: u64,
    signing_pub_key: Vec<u8>,
    encryption_pub_key: Vec<u8>,
}

impl PermanentInfo {
    /// Build the permanent info for `keys`. `machine_id` is this device's IDMS
    /// machine id (it must be on the account's trusted device list), `model_id`
    /// its model string (e.g. `iMac21,1`), `creation_time` milliseconds since the
    /// epoch, `epoch` the Octagon trust epoch (0 for a first join).
    pub fn new(
        keys: &PeerKeys,
        machine_id: String,
        model_id: String,
        epoch: u64,
        creation_time: u64,
    ) -> Result<Self, PeerError> {
        Ok(PermanentInfo {
            epoch,
            machine_id,
            model_id,
            creation_time,
            signing_pub_key: keys.signing_spki()?,
            encryption_pub_key: keys.encryption_spki()?,
        })
    }

    /// The protobuf bytes, exactly as `-[TPPBPeerPermanentInfo writeTo:]` lays
    /// them out: epoch(1), signingPubKey(2), encryptionPubKey(3), machineID(4),
    /// modelID(5), creationTime(6). `sdid`(7), `lduid`(8) and
    /// `idMSTrustTimestamp`(9) are left off — they are absent on a fresh peer.
    pub fn encode(&self) -> Vec<u8> {
        wire::encode(&proto::PeerPermanentInfo {
            epoch: Some(self.epoch),
            signing_pub_key: Some(self.signing_pub_key.clone()),
            encryption_pub_key: Some(self.encryption_pub_key.clone()),
            machine_id: Some(self.machine_id.clone()),
            model_id: Some(self.model_id.clone()),
            // creationTime(6) is optional; a fresh joining peer omits it (the real
            // client sends no field 6), so skip it when zero.
            creation_time: Some(self.creation_time).filter(|time| *time != 0),
        })
    }
}

/// Parse a circle peer's signed `TPPBPeerPermanentInfo` bytes.
pub fn decode_permanent_info(
    bytes: &[u8],
) -> Result<proto::PeerPermanentInfo, quick_protobuf::Error> {
    wire::decode(bytes)
}

/// Parse a circle peer's signed `TPPBPeerStableInfo` bytes.
pub fn decode_stable_info(bytes: &[u8]) -> Result<proto::PeerStableInfo, quick_protobuf::Error> {
    wire::decode(bytes)
}

/// `TPPBPeerStableInfo` — the mutable half: trust-policy versions and device
/// description, re-signed whenever it changes. Only the fields a fresh joining
/// peer needs are modelled; the policy versions come from Cuttlefish's current
/// policy (see the join flow).
pub struct StableInfo {
    pub clock: u64,
    pub frozen_policy_version: u64,
    pub frozen_policy_hash: String,
    pub flexible_policy_version: u64,
    pub flexible_policy_hash: String,
    pub device_name: String,
    pub serial_number: String,
    pub os_version: String,
    /// `userControllableViewStatus` — 0 FOLLOWING, 1 ENABLED, 2 DISABLED.
    pub user_controllable_view_status: u32,
}

impl StableInfo {
    /// Protobuf bytes per `-[TPPBPeerStableInfo writeTo:]`: clock(1),
    /// frozenPolicyVersion(2), frozenPolicyHash(3), osVersion(5), deviceName(6),
    /// serialNumber(9), flexiblePolicyVersion(10), flexiblePolicyHash(11),
    /// userControllableViewStatus(12).
    pub fn encode(&self) -> Vec<u8> {
        wire::encode(&proto::PeerStableInfo {
            clock: Some(self.clock),
            frozen_policy_version: Some(self.frozen_policy_version),
            frozen_policy_hash: Some(self.frozen_policy_hash.clone()),
            os_version: Some(self.os_version.clone()),
            device_name: Some(self.device_name.clone()),
            serial_number: Some(self.serial_number.clone()),
            flexible_policy_version: Some(self.flexible_policy_version),
            flexible_policy_hash: Some(self.flexible_policy_hash.clone()),
            user_controllable_view_status: Some(self.user_controllable_view_status as i32),
        })
    }
}

/// `TPPBPeerDynamicInfo` — a peer's view of the trust graph: who it includes,
/// excludes and pre-approves. Re-signed on every trust change. For a first
/// `establish` the peer includes only itself; for a `join` it also includes the
/// sponsor and the peers already in the circle.
pub struct DynamicInfo {
    pub clock: u64,
    /// peerIDs this peer trusts (includes itself).
    pub included: Vec<String>,
    /// peerIDs this peer distrusts.
    pub excluded: Vec<String>,
    /// SPKI of signing keys this peer pre-approves (for SOS-preapproved joins).
    pub preapprovals: Vec<Vec<u8>>,
}

impl DynamicInfo {
    /// Protobuf bytes per `-[TPPBPeerDynamicInfo writeTo:]`: clock(1),
    /// includeds(2), excludeds(3), preapprovals(5). `included`/`excluded` are the
    /// peerID strings; the `dispositions`(4)/`positivelyExcludeds`(6) sets are
    /// left empty for a joining peer.
    ///
    /// `included`/`excluded` are plain repeated peerID strings — confirmed against
    /// live circle peers (a real dynamicInfo lists its includeds at field 2 and
    /// excludeds at field 3 as bare `SHA256:…` strings, not wrapped sub-messages).
    pub fn encode(&self) -> Vec<u8> {
        wire::encode(&proto::PeerDynamicInfo {
            clock: Some(self.clock),
            included: self.included.clone(),
            excluded: self.excluded.clone(),
            preapprovals: self.preapprovals.clone(),
        })
    }

    /// Parse a `TPPBPeerDynamicInfo`, as a circle peer's signed `dynamicInfo` carries it.
    pub fn decode(bytes: &[u8]) -> Result<Self, quick_protobuf::Error> {
        let info: proto::PeerDynamicInfo = wire::decode(bytes)?;
        Ok(DynamicInfo {
            clock: info.clock.unwrap_or_default(),
            included: info.included,
            excluded: info.excluded,
            preapprovals: info.preapprovals,
        })
    }
}

/// A signed info: the protobuf bytes plus the peer's ECDSA signature over them.
/// This is the `(data, sig)` pair every Cuttlefish peer message carries
/// (`permanentInfo`/`permanentInfoSig`, `stableInfo`/`stableInfoSig`).
pub struct Signed {
    pub data: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Signed {
    /// Sign `data` as a `info_type`-tagged info: ECDSA-P384/SHA-384 over
    /// `info_type ‖ data`. `info_type` is the TPPB type string for the message
    /// (one of [`PERMANENT_INFO_TYPE`], [`STABLE_INFO_TYPE`], [`DYNAMIC_INFO_TYPE`]).
    pub fn new(keys: &PeerKeys, info_type: &[u8], data: Vec<u8>) -> Self {
        Signed {
            signature: keys.sign(&[info_type, &data].concat()),
            data,
        }
    }

    /// The peerID derived from a signed permanent info:
    /// `"SHA256:" + base64(SHA-256(data ‖ signature))`. This is how Cuttlefish and
    /// every TLKShare address the peer; only meaningful for a permanent info.
    pub fn peer_id(&self) -> String {
        let digest = Sha256::digest([self.data.as_slice(), &self.signature].concat());
        format!("SHA256:{}", BASE64_STANDARD.encode(digest))
    }
}

/// Our fully-formed Octagon peer: the key material plus the signed infos and the
/// peerID Cuttlefish will know us by. Produced by [`Peer::prepare`], the local
/// half of `TrustedPeersHelper`'s `prepare`.
pub struct Peer {
    pub keys: PeerKeys,
    pub peer_id: String,
    pub permanent_info: Signed,
    pub stable_info: Signed,
}

impl Peer {
    /// Mint a fresh peer: generate keys, build and sign the permanent and stable
    /// infos, and derive the peerID. Mirrors `prepare` with no SOS self keys. The
    /// peerID comes from the *signed* permanent info, so it is derived after
    /// signing.
    pub fn prepare(permanent: &PermanentInfo, stable: &StableInfo, keys: PeerKeys) -> Self {
        let permanent_info = Signed::new(&keys, PERMANENT_INFO_TYPE, permanent.encode());
        let stable_info = Signed::new(&keys, STABLE_INFO_TYPE, stable.encode());
        let peer_id = permanent_info.peer_id();
        Peer {
            keys,
            peer_id,
            permanent_info,
            stable_info,
        }
    }
}

/// Octagon's `TPPBPeerStableInfo.osVersion`, for example `macOS 27.0.1 (26A434)`: the
/// space-and-parentheses form real Mac peers carry (`macOS 27.0.0 (26A434)`), not the
/// semicolon form of GrandSlam's `X-Mme-Client-Info`.
pub fn os_version_description(version: &str, build: &str) -> String {
    format!("macOS {version} ({build})")
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::ecdsa::VerifyingKey;
    use p384::ecdsa::signature::Verifier;

    #[test]
    fn peer_id_hashes_signed_permanent_info() {
        let keys = PeerKeys::generate();
        let info = PermanentInfo::new(
            &keys,
            "MACHINE".into(),
            "iMac21,1".into(),
            0,
            1_700_000_000_000,
        )
        .unwrap();
        let signed = Signed::new(&keys, PERMANENT_INFO_TYPE, info.encode());
        let id = signed.peer_id();
        assert!(id.starts_with("SHA256:"));
        // peerID = SHA-256(data ‖ sig), exactly as live circle peers reproduce it.
        let want = format!(
            "SHA256:{}",
            BASE64_STANDARD.encode(Sha256::digest(
                [signed.data.as_slice(), &signed.signature].concat()
            ))
        );
        assert_eq!(id, want);
    }

    #[test]
    fn permanent_info_signature_covers_type_prefixed_info() {
        let keys = PeerKeys::generate();
        let verifying = VerifyingKey::from(keys.signing.public_key());
        let info = PermanentInfo::new(&keys, "M".into(), "iMac21,1".into(), 1, 42).unwrap();
        let signed = Signed::new(&keys, PERMANENT_INFO_TYPE, info.encode());
        let signature = Signature::from_der(&signed.signature).unwrap();
        // Signed over `type ‖ data` (matches every live peer); the bare data must not.
        let prefixed = [PERMANENT_INFO_TYPE, &signed.data].concat();
        verifying.verify(&prefixed, &signature).unwrap();
        assert!(verifying.verify(&signed.data, &signature).is_err());
    }

    #[test]
    fn permanent_info_field_order_and_tags() {
        let keys = PeerKeys::generate();
        let info = PermanentInfo::new(&keys, "mid".into(), "model".into(), 7, 9).unwrap();
        let bytes = info.encode();
        // field 1 (epoch) first: tag 0x08, value 7.
        assert_eq!(&bytes[..2], &[0x08, 0x07]);
        // field 2 (signingPubKey) next: tag 0x12.
        assert_eq!(bytes[2], 0x12);
    }

    #[test]
    fn the_os_version_uses_the_peer_form() {
        assert_eq!(
            os_version_description("27.0.1", "26A434"),
            "macOS 27.0.1 (26A434)"
        );
    }
}
