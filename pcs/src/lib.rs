//! Protected Cloud Storage (PCS) key material. CloudKit zones for Drive and
//! Photos wrap their keys to a PCS service key; this module decodes the
//! `protectionInfo` blobs and the service public identities. Key unwrapping
//! (ECDH) lives alongside once the private keys are recovered from escrow.
//!
//! The wire format is Apple's PCS ASN.1. `der` 0.7 can't derive the outer
//! `[APPLICATION 1]` tag (that landed in der 0.8), so `App1` peels it by hand
//! and the inner SEQUENCEs derive normally.

use aes_gcm::aead::AeadInOut;
use aes_gcm::aead::consts::U12;
use aes_gcm::aes::Aes128;
use aes_gcm::{AesGcm, KeyInit, Nonce, Tag as GcmTag};
use aes_kw::KekAes128;
use der::asn1::{AnyRef, OctetString, SetOfVec};
use der::{Decode, ErrorKind, Length, Reader, Sequence, Tag, TagNumber, Tagged, ValueOrd};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::OnceLock;
use thiserror::Error;

mod create;
pub use create::{
    NewRecordProtection, create_record_protection, encrypt_field, protection_tag, random_key,
    wrap_key, wrap_object_key,
};

/// AES-128-GCM with a 12-byte nonce and a 12-byte (96-bit) tag — the parameters
/// `PCSFPCopyDecryptedData` uses for field/metadata values.
type Pcs128Gcm = AesGcm<Aes128, U12, U12>;

/// The fixed 20-byte KDF label PCS derives a field's AES-128 key with, read
/// verbatim from PCS.dll (`0x101ae608`, the slice `PCSFPCopyDecryptedData` passes
/// to the SP800-108 KDF). It is a string-merge artifact — `"encryption key key m"`
/// — but it is literally the label the daemon feeds the KDF, so it is used as-is.
const PCS_ENCRYPTION_LABEL: &[u8; 20] = b"encryption key key m";

#[derive(Debug, Error)]
pub enum PcsError {
    #[error("Cannot parse PCS ASN.1: {0}")]
    Asn1(#[from] der::Error),
    #[error("PCS blob has no key for the requested service")]
    NoServiceKey,
    #[error("Not a valid compact P-256 public key")]
    BadKey,
    #[error("Malformed RFC 6637 wrapped key")]
    BadWrapped,
    #[error("RFC 6637 key unwrap failed")]
    Unwrap,
    #[error("The PCS protection does not authenticate under the unwrapped key ({0})")]
    KeyCheck(&'static str),
    #[error("Malformed PCS-encrypted value")]
    BadCryptotext,
    #[error("PCS value decryption failed")]
    Decrypt,
}

// P-256 (p - 1) / 2. Apple's compact point stores x only; the y chosen is the
// one with y <= (p - 1) / 2 (draft-jivsov compact representation).
const HALF_P: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// An `[APPLICATION 1] EXPLICIT` wrapper around an inner DER value. Both
/// `PCSShareProtection` and `PCSPublicKey` use the same outer tag.
struct App1<T>(T);

impl<'a, T: Decode<'a>> Decode<'a> for App1<T> {
    fn decode<R: Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        let any = AnyRef::decode(reader)?;
        let want = Tag::Application {
            constructed: true,
            number: TagNumber::N1,
        };
        if any.tag() != want {
            return Err(der::Error::new(
                ErrorKind::TagUnexpected {
                    expected: Some(want),
                    actual: any.tag(),
                },
                Length::ZERO,
            ));
        }
        Ok(App1(T::from_der(any.value())?))
    }
}

/// A recipient reference: the key type and the compressed EC public key it wraps to.
#[derive(Debug, Clone, PartialEq, Eq, Sequence, ValueOrd)]
pub struct PCSKeyRef {
    pub keytype: u32,
    pub pub_key: OctetString,
}

/// One wrapped share: the recipient and the ciphertext that unwraps to the zone key.
#[derive(Debug, Clone, PartialEq, Eq, Sequence, ValueOrd)]
pub struct PCSShareKey {
    pub decryption_key: PCSKeyRef,
    pub ciphertext: OctetString,
    pub flags: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Sequence, ValueOrd)]
pub struct PCSAttribute {
    pub key: u32,
    pub value: OctetString,
}

#[derive(Debug, Clone, Sequence)]
pub struct PCSKeySet {
    pub unk1: u32,
    pub keyset: SetOfVec<PCSShareKey>,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub attributes: Option<Vec<PCSAttribute>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Sequence, ValueOrd)]
pub struct PCSSignature {
    pub keyid: OctetString,
    pub digest: u32,
    pub signature: OctetString,
}

#[derive(Debug, Clone, Sequence)]
pub struct PCSShareProtectionSignatureData {
    pub version: u32,
    pub data: OctetString,
}

/// A CloudKit zone's `protectionInfo`: the share keyset plus encrypted metadata.
#[derive(Debug, Clone, Sequence)]
pub struct PCSShareProtectionBody {
    pub keyset: PCSKeySet,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    pub meta: OctetString,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT")]
    pub signature_data: PCSShareProtectionSignatureData,
    pub hmac: OctetString,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT")]
    pub truncated_key_id: OctetString,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    pub signature: Option<PCSSignature>,
    #[asn1(context_specific = "4", tag_mode = "EXPLICIT", optional = "true")]
    pub attributes: Option<Vec<PCSAttribute>>,
}

pub struct PCSShareProtection(pub PCSShareProtectionBody, Vec<u8>);

/// KDF label turning a share's unwrapped key into the key that protects the zone
/// (protection versions other than 5, writable shares).
const PCS_SHARE_KEY_LABEL: &[u8] = b"MsaeEooevaX fooo 012";
const PCS_KEY_ID_LABEL: &[u8] = b"master key id labell";
const PCS_KEY_ID_INPUT: &[u8] = b"M key input data 2 u";
const PCS_HMAC_LABEL: &[u8] = b"hmackey-of-masterkey";

/// The DER of the first child of the outer `[APPLICATION 1]` SEQUENCE — the keyset
/// exactly as stored, which the protection's HMAC covers.
fn keyset_der(der: &[u8]) -> Result<Vec<u8>, PcsError> {
    let outer = AnyRef::from_der(der)?;
    let sequence = AnyRef::from_der(outer.value())?;
    let mut reader = der::SliceReader::new(sequence.value())?;
    let keyset = AnyRef::decode(&mut reader)?;
    Ok(der::Encode::to_der(&keyset)?)
}

impl PCSShareProtection {
    pub fn from_der(der: &[u8]) -> Result<Self, PcsError> {
        let App1(body) = App1::<PCSShareProtectionBody>::from_der(der)?;
        Ok(PCSShareProtection(body, keyset_der(der)?))
    }

    /// The share keys, each a recipient public key and the ciphertext wrapping the zone key.
    pub fn share_keys(&self) -> &[PCSShareKey] {
        self.0.keyset.keyset.as_slice()
    }

    /// Unwrap the key protecting this zone with a recovered service private key
    /// and authenticate it. Tries each share key; the one wrapped to this service
    /// key unwraps, the rest fail the checksum. Writable shares of protection
    /// versions other than 5 protect the zone under a key derived from the
    /// unwrapped one (`PCS_SHARE_KEY_LABEL`). The result must reproduce the
    /// protection's truncated key id and its HMAC over keyset, meta and signature
    /// data, so a wrong derivation fails here rather than yielding a bad key.
    pub fn unwrap_zone_key(&self, service_key: &SecretKey) -> Result<Vec<u8>, PcsError> {
        let (unwrapped, flags) = self
            .share_keys()
            .iter()
            .find_map(|share| {
                rfc6637_unwrap(service_key, share.ciphertext.as_bytes())
                    .ok()
                    .map(|key| (key, share.flags.unwrap_or(0)))
            })
            .ok_or(PcsError::NoServiceKey)?;
        let readonly = flags & 1 != 0;
        let key = if self.0.signature_data.version != 5 && !readonly {
            sp800108_ctr_hmac(&unwrapped, PCS_SHARE_KEY_LABEL, &[], unwrapped.len())
        } else {
            unwrapped
        };
        let key_id = pcs_key_id(&key);
        if key_id.get(..4) != Some(self.0.truncated_key_id.as_bytes()) {
            return Err(PcsError::KeyCheck("key id"));
        }
        let hmac_key = sp800108_ctr_hmac(&key, PCS_HMAC_LABEL, &[], key.len());
        let mac = hmac_sha256(
            &hmac_key,
            &[
                &self.1,
                self.0.meta.as_bytes(),
                self.0.signature_data.data.as_bytes(),
            ],
        );
        if mac.as_slice() != self.0.hmac.as_bytes() {
            return Err(PcsError::KeyCheck("hmac"));
        }
        Ok(key)
    }

    /// The compact public key (the P-256 X coordinate) this zone wraps its key
    /// to — the PCS service key's public identity. The service *private* key that
    /// unwraps the zone key is the one whose public X equals this; see
    /// [`find_pcs_service_key`].
    pub fn recipient_key(&self) -> Option<&[u8]> {
        self.share_keys()
            .first()
            .map(|share| share.decryption_key.pub_key.as_bytes())
    }
}

/// `PCSCopyUnwrappedKey`: unwrap `wrapped` (a key wrapped with AES key wrap, RFC 3394, so
/// 8 bytes longer than the key) under the 16-byte `wrapping_key`. MMCS wraps a chunk's key
/// this way, and an asset's key is wrapped the same way by its record's key.
pub fn unwrap_key(wrapping_key: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, PcsError> {
    let wrapping_key = <&[u8; 16]>::try_from(wrapping_key).map_err(|_| PcsError::BadKey)?;
    KekAes128::new(wrapping_key.into())
        .unwrap_vec(wrapped)
        .map_err(|_| PcsError::Unwrap)
}

/// KDF label of the key-wrapping key a PCS object derives from its master key
/// (`PCSFPCopyUnwrappedKey`, PCS.dll `0x1003f170`).
const PCS_WRAP_LABEL: &[u8] = b"wrapping key wrap me";

/// `PCSFPCopyUnwrappedKey`: unwrap `wrapped` with the PCS object whose master key is
/// `master_key`. The object wraps keys under a key-wrapping key derived from its master key,
/// not under the master key itself. CloudKit wraps an asset's key this way with its record's
/// key; the asset key then wraps the keys of the asset's MMCS chunks ([`unwrap_key`]).
pub fn unwrap_object_key(master_key: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, PcsError> {
    unwrap_key(
        &sp800108_ctr_hmac(master_key, PCS_WRAP_LABEL, &[], 16),
        wrapped,
    )
}

/// A zone's protection once unwrapped with a service key: the zone's master key and the
/// identities its records' shares are wrapped to. The zone's encrypted `meta` holds
/// those identities' private keys; a record's own `protectionInfo` wraps its key to one
/// of them, so [`OpenProtection::unwrap_record`] reaches the record's key without
/// the service key again.
pub struct OpenProtection {
    master_key: Vec<u8>,
    meta: Vec<u8>,
    /// Where in `meta` a private key starts, by the compact public key it answers to. Built
    /// on the first record: one point multiplication per offset of `meta`, then every record
    /// is a lookup.
    identities: OnceLock<HashMap<Vec<u8>, usize>>,
}

impl PCSShareProtection {
    /// Unwrap this protection with `service_key` ([`Self::unwrap_zone_key`]) and open its
    /// `meta`, which is encrypted under the unwrapped key like any PCS value.
    pub fn open(&self, service_key: &SecretKey) -> Result<OpenProtection, PcsError> {
        let master_key = self.unwrap_zone_key(service_key)?;
        let meta = decrypt_field(&master_key, self.0.meta.as_bytes(), &[])?;
        Ok(OpenProtection {
            master_key,
            meta,
            identities: OnceLock::new(),
        })
    }
}

impl OpenProtection {
    /// The zone's master key, which decrypts the zone's own values.
    pub fn master_key(&self) -> &[u8] {
        &self.master_key
    }

    /// The identity key `record` is wrapped to: the one a new record in the same zone is
    /// wrapped to as well ([`create_record_protection`]), so whoever can read `record` can read it.
    pub fn identity_for(&self, record: &PCSShareProtection) -> Result<SecretKey, PcsError> {
        let identities = self.identities.get_or_init(|| index_scalars(&self.meta));
        for share in record.share_keys() {
            if let Some(&start) = identities.get(share.decryption_key.pub_key.as_bytes()) {
                return SecretKey::from_slice(&self.meta[start..start + 32])
                    .map_err(|_| PcsError::BadKey);
            }
        }
        Err(PcsError::NoServiceKey)
    }

    /// The key `record`'s `protectionInfo` protects, unwrapped with whichever of this
    /// zone's identities one of its shares is wrapped to. It decrypts the record's fields
    /// ([`decrypt_field`]). The identity is found by its public key, as for a service key
    /// ([`find_pcs_service_key`]); fails with [`PcsError::NoServiceKey`] when the zone holds
    /// none of the record's recipients.
    pub fn unwrap_record(&self, record: &PCSShareProtection) -> Result<Vec<u8>, PcsError> {
        let identities = self.identities.get_or_init(|| index_scalars(&self.meta));
        for share in record.share_keys() {
            let recipient = share.decryption_key.pub_key.as_bytes();
            let Some(&start) = identities.get(recipient) else {
                continue;
            };
            let identity = SecretKey::from_slice(&self.meta[start..start + 32])
                .expect("the offset was indexed as a valid scalar");
            return record.unwrap_zone_key(&identity);
        }
        Err(PcsError::NoServiceKey)
    }
}

/// The offset of every 32-byte window of `data` that is a valid P-256 scalar, by the compact
/// public key (X only) it gives. Only a genuine key reproduces a recipient's public point, so
/// a lookup by recipient is exact, whatever container the key sits in.
fn index_scalars(data: &[u8]) -> HashMap<Vec<u8>, usize> {
    let mut index = HashMap::new();
    if data.len() < 32 {
        return index;
    }
    for start in 0..=data.len() - 32 {
        if let Ok(secret) = SecretKey::from_slice(&data[start..start + 32])
            && let Some(x) = secret.public_key().to_encoded_point(false).x()
        {
            index.entry(x.to_vec()).or_insert(start);
        }
    }
    index
}

/// Find the PCS service **private** key among decrypted keychain-item values.
///
/// A PCS service key is a P-256 key, stored in a synced keychain item whose value
/// (`v_Data`) is a PCS-serialised container — a `PCSPrivateKeyProtoBuf` wrapping
/// the EC key (RE of PCS.dll: `exp_PCSIdentityCopyExportedPrivateKey`; the Manatee
/// variant even carries two keypairs). Rather than depend on the exact container,
/// this scans each candidate value for the 32-byte private scalar and keeps the
/// one whose public key's X coordinate equals `recipient_x` — the compact key the
/// zone's `protectionInfo` wraps to ([`PCSShareProtection::recipient_key`]). Only
/// the genuine service key reproduces that public point (discrete log), so the
/// match is exact and no container parsing is required.
///
/// `recipient_x` is the 32-byte compact public key (X only). `candidates` are the
/// decrypted `v_Data` blobs of the account's PCS keychain items (from the CKKS
/// `ProtectedCloudStorage` zone).
pub fn find_pcs_service_key(
    candidates: &[&[u8]],
    recipient_x: &[u8],
) -> Result<SecretKey, PcsError> {
    if recipient_x.len() != 32 {
        return Err(PcsError::BadKey);
    }
    let matches = |slice: &[u8]| {
        SecretKey::from_slice(slice).ok().filter(|secret| {
            secret
                .public_key()
                .to_encoded_point(false)
                .x()
                .map(|x| x.as_slice())
                == Some(recipient_x)
        })
    };
    // A scalar is almost always an OCTET STRING or a protobuf `bytes` of length 32, so try
    // the windows that follow such a header first: each test is a point multiplication, and
    // scanning every window of a large value is slow.
    for value in candidates {
        for start in 2..value.len().saturating_sub(31) {
            if matches!(value[start - 2..start], [0x04 | 0x0a, 0x20])
                && let Some(secret) = matches(&value[start..start + 32])
            {
                return Ok(secret);
            }
        }
    }
    for value in candidates {
        if value.len() < 32 {
            continue;
        }
        for start in 0..=value.len() - 32 {
            if let Some(secret) = matches(&value[start..start + 32]) {
                return Ok(secret);
            }
        }
    }
    Err(PcsError::NoServiceKey)
}

/// Candidate key-bearing buffers from a recovered PCS escrow record
/// (`com.apple.protectedcloudstorage.record` — the "Stingray" record, recovered
/// silently with the DSID by [`crate::escrow`] and already clubh-decrypted to its
/// property list).
///
/// RE of PCS.dll: the recovered record is the "PCS PRIVATE IDENTITY COLLECTION".
/// It carries the escrowed identities under the record's `kPCSMetadataEscrowedKeys`
/// data, decoded as a `PCSBackupEscrow` container and imported into the live
/// identity collection with **no further decryption** (`sub_1800925e0` →
/// `sub_18008e8a0`); the clubh/SRP layer is the only encryption. So after escrow
/// recovery the per-service P-256 private scalars sit in plaintext inside the
/// record. Rather than depend on the exact `PCSBackupEscrow` byte layout, this
/// returns the raw record plus every `Data` value in its property list
/// (recursively), to scan with [`find_pcs_service_key`] against each zone's
/// [`PCSShareProtection::recipient_key`].
pub fn escrow_record_candidates(record: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![record.to_vec()];
    if let Ok(value) = plist::from_bytes::<plist::Value>(record) {
        collect_data_values(&value, &mut out);
    }
    out
}

/// Append every `Data` payload reachable in a property-list value (depth-first).
fn collect_data_values(value: &plist::Value, out: &mut Vec<Vec<u8>>) {
    match value {
        plist::Value::Data(data) => out.push(data.clone()),
        plist::Value::Array(items) => {
            for item in items {
                collect_data_values(item, out);
            }
        }
        plist::Value::Dictionary(dict) => {
            for item in dict.values() {
                collect_data_values(item, out);
            }
        }
        _ => {}
    }
}

/// Decrypt one PCS-encrypted value given the recovered PCS service private key
/// and the value's zone `protectionInfo` DER. Composes the chain
/// [`PCSShareProtection::unwrap_zone_key`] → [`decrypt_field`]:
///
/// 1. the zone's `protectionInfo` share, unwrapped with the service key
///    (recovered via `crate::escrow`), yields the symmetric zone key;
/// 2. the zone key decrypts the value (`encryptedBasename`, file content, …).
///
/// Returns the plaintext. `extra_aad` is any record-identity associated data the
/// daemon binds a field to (empty for `encryptedBasename`).
///
/// NOTE: this assumes record field values decrypt directly under the zone key.
/// Whether CloudDocs interposes a per-record key between the zone key and the
/// field is not yet confirmed against a real recovered service key (the escrow
/// recover that yields it is implemented and validated, but the account used for
/// that validation carries no PCS record); confirm on an account with Drive data
/// before relying on the output.
pub fn decrypt_zone_value(
    service_key: &SecretKey,
    zone_protection_info: &[u8],
    cryptotext: &[u8],
    extra_aad: &[u8],
) -> Result<Vec<u8>, PcsError> {
    let protection = PCSShareProtection::from_der(zone_protection_info)?;
    let zone_key = protection.unwrap_zone_key(service_key)?;
    decrypt_field(&zone_key, cryptotext, extra_aad)
}

/// A PCS service public identity (the "service key"). Its `pub_key` is the
/// recipient a zone's `PCSShareProtection` wraps to.
#[derive(Debug, Clone, Sequence)]
pub struct PCSPublicKeyBody {
    pub pcsservice: u32,
    pub unk1: u32,
    pub pub_key: OctetString,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub attributes: Option<Vec<PCSAttribute>>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    pub signature: Option<PCSSignature>,
}

pub struct PCSPublicKey(pub PCSPublicKeyBody);

impl PCSPublicKey {
    pub fn from_der(der: &[u8]) -> Result<Self, PcsError> {
        let App1(body) = App1::<PCSPublicKeyBody>::from_der(der)?;
        Ok(PCSPublicKey(body))
    }

    /// The compressed EC public key bytes.
    pub fn public_key(&self) -> &[u8] {
        self.0.pub_key.as_bytes()
    }

    /// This identity's key id: the first 20 bytes of SHA-256 over the compressed public key.
    pub fn key_id(&self) -> [u8; 20] {
        Sha256::digest(self.public_key())[..20]
            .try_into()
            .expect("sha256 is 32 bytes")
    }

    /// The key id of the identity that signed this one (its parent, e.g. the master key).
    pub fn signed_by(&self) -> Option<&[u8]> {
        self.0
            .signature
            .as_ref()
            .map(|signature| signature.keyid.as_bytes())
    }
}

/// Decompress Apple's 32-byte compact P-256 public key: x only, with y the one
/// satisfying y <= (p - 1) / 2.
fn decompress_compact(x: &[u8; 32]) -> Result<PublicKey, PcsError> {
    for prefix in [0x02u8, 0x03] {
        let mut sec1 = [0u8; 33];
        sec1[0] = prefix;
        sec1[1..].copy_from_slice(x);
        if let Ok(key) = PublicKey::from_sec1_bytes(&sec1) {
            let point = key.to_encoded_point(false);
            let y = point.y().expect("uncompressed point carries y");
            if y.as_slice() <= &HALF_P[..] {
                return Ok(key);
            }
        }
    }
    Err(PcsError::BadKey)
}

/// RFC 6637 ECDH key unwrap: recover a key wrapped to `secret`'s public key.
/// The blob is `[public_bits: u16][ephemeral x][wrapped_len: u8][wrapped]`.
fn rfc6637_unwrap(secret: &SecretKey, blob: &[u8]) -> Result<Vec<u8>, PcsError> {
    let bits = blob.get(0..2).ok_or(PcsError::BadWrapped)?;
    let eph_len = u16::from_be_bytes([bits[0], bits[1]]) as usize / 8;
    let offset = 2 + eph_len;
    if eph_len != 32 {
        return Err(PcsError::BadWrapped);
    }
    let eph_x: [u8; 32] = blob
        .get(2..offset)
        .ok_or(PcsError::BadWrapped)?
        .try_into()
        .unwrap();
    let wrapped_len = *blob.get(offset).ok_or(PcsError::BadWrapped)? as usize;
    let wrapped = blob
        .get(offset + 1..offset + 1 + wrapped_len)
        .ok_or(PcsError::BadWrapped)?;

    let ephemeral = decompress_compact(&eph_x)?;
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), ephemeral.as_affine());
    let aes_key = rfc6637_kdf(b"fingerprint", shared.raw_secret_bytes().as_slice());

    let message = KekAes128::new(aes_key[..16].into())
        .unwrap_vec(wrapped)
        .map_err(|_| PcsError::Unwrap)?;

    // Unwrapped: [0x01][key][checksum: u16][padding bytes, each == padding count].
    let padding = *message.last().ok_or(PcsError::Unwrap)? as usize;
    let key_len = message
        .len()
        .checked_sub(padding + 3)
        .ok_or(PcsError::Unwrap)?;
    let key = &message[1..1 + key_len];
    let checksum = key
        .iter()
        .fold(0u16, |acc, byte| acc.wrapping_add(*byte as u16));
    let stored = u16::from_be_bytes(message[1 + key_len..3 + key_len].try_into().unwrap());
    if checksum != stored {
        return Err(PcsError::Unwrap);
    }
    Ok(key.to_vec())
}

/// RFC 6637 KDF: SHA-256 over the shared secret, the P-256 parameters and a fingerprint.
fn rfc6637_kdf(fingerprint: &[u8], secret: &[u8]) -> [u8; 32] {
    let mut fingerprint = fingerprint.to_vec();
    fingerprint.resize(20, 0);
    let mut hasher = Sha256::new();
    hasher.update(1u32.to_be_bytes());
    hasher.update(secret);
    hasher.update([0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]); // P-256 OID
    hasher.update([18]); // public key algorithm
    hasher.update([0x03, 0x01]);
    hasher.update([8]); // KDF hash: SHA-256
    hasher.update([7]); // symmetric cipher: AES-128
    hasher.update(b"Anonymous Sender    ");
    hasher.update(&fingerprint);
    hasher.finalize().into()
}

/// The PCS key id of a protection key: HMAC-SHA256 under a labelled derivation of
/// the key, over a fixed input.
pub fn pcs_key_id(key: &[u8]) -> [u8; 32] {
    let label_key = sp800108_ctr_hmac(key, PCS_KEY_ID_LABEL, &[], key.len());
    hmac_sha256(&label_key, &[PCS_KEY_ID_INPUT])
}

/// HMAC-SHA256, hand-rolled so this crate's `sha2` (digest 0.11) needs no
/// matching `hmac` release.
fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = block.iter().map(|byte| byte ^ 0x36).collect();
    let opad: Vec<u8> = block.iter().map(|byte| byte ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&ipad);
    for part in parts {
        inner.update(part);
    }
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// Decrypt one PCS-encrypted value (`PCSFPCopyDecryptedData`, RE: PCS.dll
/// `0x1003f880`). `master_key` is the key that protects this value — the
/// unwrapped zone or record key; the AES-128 key is derived from it by
/// [`kdf_ctr_hmac`] with [`PCS_ENCRYPTION_LABEL`]. `cryptotext` is the stored
/// value, laid out as
///
/// ```text
/// [version:1][header-ext][nonce:12][tag][ciphertext]
/// ```
///
/// where the version byte selects the header-extension and tag lengths, and the
/// version-plus-extension bytes (followed by any `extra_aad`, the daemon's
/// `param_3`) are the GCM associated data. This is the leaf operation that turns
/// a record's `encryptedBasename` / `fileContent` into plaintext once the key
/// hierarchy has yielded that record's key.
pub fn decrypt_field(
    master_key: &[u8],
    cryptotext: &[u8],
    extra_aad: &[u8],
) -> Result<Vec<u8>, PcsError> {
    let version = *cryptotext.first().ok_or(PcsError::BadCryptotext)?;
    // Header-extension length (bytes between the version byte and the nonce) and
    // tag length, per version — from the version switch in the daemon.
    let (extension, tag_len) = match version {
        1 => (0usize, 12usize),
        2 => (2, 12),
        3 => {
            let variable = *cryptotext.get(3).ok_or(PcsError::BadCryptotext)? as usize + 1;
            (2 + variable, 12)
        }
        0 => (0, 8),
        _ => return Err(PcsError::BadCryptotext),
    };
    let header_len = 1 + extension; // version + extension = the associated data
    let nonce_at = header_len;
    let tag_at = nonce_at + 12;
    let ciphertext_at = tag_at + tag_len;
    if cryptotext.len() < ciphertext_at {
        return Err(PcsError::BadCryptotext);
    }
    let header = &cryptotext[..header_len];
    let nonce = &cryptotext[nonce_at..nonce_at + 12];
    let tag = &cryptotext[tag_at..tag_at + tag_len];
    let ciphertext = &cryptotext[ciphertext_at..];

    // PCS derives the field key with NIST SP800-108 counter-mode HMAC-SHA256
    // (corecrypto `ccnistkdf_ctr_hmac`), NOT HKDF: the master key is the KDK, the
    // label is "encryption key key m", the context is empty and the output is
    // 128-bit. Pinned from the iCloud-for-Windows PCS.dll (`_CCKDFDeriveKey`).
    let key = sp800108_ctr_hmac(master_key, PCS_ENCRYPTION_LABEL, &[], 16);
    let mut associated = header.to_vec();
    associated.extend_from_slice(extra_aad);
    pcs_gcm_decrypt(&key, nonce, &associated, ciphertext, tag)
}

/// NIST SP800-108 KDF in counter mode with HMAC-SHA256 (corecrypto
/// `ccnistkdf_ctr_hmac`): output block `i` (1-based) is
/// `HMAC-SHA256(kdk, BE32(i) ‖ label ‖ 0x00 ‖ context ‖ BE32(out_len * 8))`,
/// concatenated and truncated to `out_len`. PCS derives each sub-key (field key,
/// master-key-id, AES-KW KEK) this way with an empty context.
fn sp800108_ctr_hmac(kdk: &[u8], label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
    let length = ((out_len as u32) * 8).to_be_bytes();
    let mut out = Vec::with_capacity(out_len);
    let mut counter: u32 = 1;
    while out.len() < out_len {
        let block = hmac_sha256(
            kdk,
            &[&counter.to_be_bytes(), label, &[0], context, &length],
        );
        let need = out_len - out.len();
        out.extend_from_slice(&block[..need.min(block.len())]);
        counter += 1;
    }
    out
}
/// AES-128-GCM open with a detached 12-byte tag.
fn pcs_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    associated: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, PcsError> {
    let cipher = <Pcs128Gcm as KeyInit>::new_from_slice(key).map_err(|_| PcsError::Decrypt)?;
    let nonce = Nonce::<U12>::try_from(nonce).map_err(|_| PcsError::Decrypt)?;
    let tag = GcmTag::<U12>::try_from(tag).map_err(|_| PcsError::Decrypt)?;
    let mut buffer = ciphertext.to_vec();
    cipher
        .decrypt_inout_detached(&nonce, associated, buffer.as_mut_slice().into(), &tag)
        .map_err(|_| PcsError::Decrypt)?;
    Ok(buffer)
}

#[cfg(test)]
mod crypto_tests {
    use super::*;
    use aes_gcm::aead::AeadInOut;
    use rand_core::OsRng;

    // ECDH through our compact decompress matches both ways: validates the P-256
    // port (decompress picks a y, but the shared x is sign-independent).
    #[test]
    fn compact_decompress_ecdh_symmetry() {
        let a = SecretKey::random(&mut OsRng);
        let b = SecretKey::random(&mut OsRng);
        let ax: [u8; 32] = a
            .public_key()
            .to_encoded_point(false)
            .x()
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let bx: [u8; 32] = b
            .public_key()
            .to_encoded_point(false)
            .x()
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let ab = p256::ecdh::diffie_hellman(
            a.to_nonzero_scalar(),
            decompress_compact(&bx).unwrap().as_affine(),
        );
        let ba = p256::ecdh::diffie_hellman(
            b.to_nonzero_scalar(),
            decompress_compact(&ax).unwrap().as_affine(),
        );
        assert_eq!(ab.raw_secret_bytes(), ba.raw_secret_bytes());
    }

    #[test]
    fn rfc6637_rejects_garbage() {
        let secret = SecretKey::random(&mut OsRng);
        assert!(rfc6637_unwrap(&secret, &[0u8; 4]).is_err());
    }

    #[test]
    fn find_pcs_service_key_matches_by_public_x() {
        let key = SecretKey::random(&mut OsRng);
        let recipient_x = key
            .public_key()
            .to_encoded_point(false)
            .x()
            .unwrap()
            .to_vec();
        let scalar = key.to_bytes();

        // The scalar embedded in a container (a fake protobuf-style wrapper), as a
        // real PCSPrivateKeyProtoBuf would carry it, plus a decoy item first.
        let mut wrapped = vec![0x0a, 0x20];
        wrapped.extend_from_slice(&scalar);
        wrapped.extend_from_slice(&[0x12, 0x21, 0x00, 0x04]);
        let decoy = SecretKey::random(&mut OsRng).to_bytes().to_vec();

        let found = find_pcs_service_key(&[&decoy, &wrapped], &recipient_x).unwrap();
        assert_eq!(found.to_bytes(), scalar);

        // A different recipient has no matching key here.
        let other_x = SecretKey::random(&mut OsRng)
            .public_key()
            .to_encoded_point(false)
            .x()
            .unwrap()
            .to_vec();
        assert!(matches!(
            find_pcs_service_key(&[&wrapped], &other_x),
            Err(PcsError::NoServiceKey)
        ));
    }

    #[test]
    fn escrow_record_candidates_surface_the_service_scalar() {
        // A PCS service key sitting (plaintext) inside a Data value nested in the
        // recovered Stingray record's property list, as the escrowed-keys blob
        // carries it after the clubh/SRP layer is undone.
        let key = SecretKey::random(&mut OsRng);
        let recipient_x = key
            .public_key()
            .to_encoded_point(false)
            .x()
            .unwrap()
            .to_vec();
        let scalar = key.to_bytes();

        let mut blob = vec![0xABu8; 7];
        blob.extend_from_slice(&scalar);
        blob.extend_from_slice(&[0xCDu8; 9]);

        let mut inner = plist::Dictionary::new();
        inner.insert("kPCSMetadataEscrowedKeys".into(), plist::Value::Data(blob));
        let mut record = plist::Dictionary::new();
        record.insert(
            "SecureBackupStingrayMetadata".into(),
            plist::Value::Dictionary(inner),
        );
        let mut bytes = Vec::new();
        plist::Value::Dictionary(record)
            .to_writer_binary(&mut bytes)
            .unwrap();

        let candidates = escrow_record_candidates(&bytes);
        let refs: Vec<&[u8]> = candidates.iter().map(Vec::as_slice).collect();
        let found = find_pcs_service_key(&refs, &recipient_x).unwrap();
        assert_eq!(found.to_bytes(), scalar);

        // And a different recipient still has no match in the record.
        let other_x = SecretKey::random(&mut OsRng)
            .public_key()
            .to_encoded_point(false)
            .x()
            .unwrap()
            .to_vec();
        assert!(matches!(
            find_pcs_service_key(&refs, &other_x),
            Err(PcsError::NoServiceKey)
        ));
    }

    // Encrypt with the exact scheme decrypt_field parses (version 2: 2 header
    // bytes, 12-byte nonce, 12-byte tag, header as AAD) and read it back. This
    // validates the layout parsing and the KDF+GCM wiring end to end; the label
    // and parameters are those read from PCS.dll. (A live PCS value can only be
    // checked once the escrow keys are recovered.)
    fn seal_field(master_key: &[u8], plaintext: &[u8], extra_aad: &[u8]) -> Vec<u8> {
        let key = sp800108_ctr_hmac(master_key, PCS_ENCRYPTION_LABEL, &[], 16);
        let cipher = <Pcs128Gcm as KeyInit>::new_from_slice(&key).unwrap();
        let header = [2u8, 0xAA, 0xBB]; // version 2 + 2 header bytes
        let nonce = Nonce::<U12>::from([7u8; 12]);
        let mut buffer = plaintext.to_vec();
        let mut associated = header.to_vec();
        associated.extend_from_slice(extra_aad);
        let tag = cipher
            .encrypt_inout_detached(&nonce, &associated, buffer.as_mut_slice().into())
            .unwrap();
        let mut out = header.to_vec();
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&buffer);
        out
    }

    #[test]
    fn decrypt_field_round_trips() {
        let master_key = [0x11u8; 32];
        let plaintext = b"Holiday photos.heic";
        let sealed = seal_field(&master_key, plaintext, b"");
        let opened = decrypt_field(&master_key, &sealed, b"").unwrap();
        assert_eq!(opened, plaintext);
        // A wrong key fails the tag.
        assert!(decrypt_field(&[0x22u8; 32], &sealed, b"").is_err());
        // Extra AAD must match.
        let with_aad = seal_field(&master_key, plaintext, b"recordId");
        assert_eq!(
            decrypt_field(&master_key, &with_aad, b"recordId").unwrap(),
            plaintext
        );
        assert!(decrypt_field(&master_key, &with_aad, b"").is_err());
    }
}

// Fixtures are real account-specific blobs kept out of the repo (see
// research/pcs, git-excluded). These tests only build under `--features research`.
#[cfg(all(test, feature = "research"))]
mod tests {
    use super::*;

    const DRIVE_ZONE: &[u8] = include_bytes!("../research/pcs/com.apple.CloudDocs-zone.der");
    const PHOTOS_ZONE: &[u8] = include_bytes!("../research/pcs/PrimarySync-zone.der");
    const PUBID_DRIVE: &[u8] = include_bytes!("../research/pcs/pubid-iCloudDrive.der");
    const PUBID_PHOTOS: &[u8] = include_bytes!("../research/pcs/pubid-Photos.der");
    const PUBID_MASTER: &[u8] = include_bytes!("../research/pcs/pubid-MasterKey.der");

    // The real Drive/Photos service key ids the zones wrap to.
    const DRIVE_KEY: &str = "6FA4DABF9E372B0A9E45285A1EFE8F402ACE00F1437C4E50EBC7F92355DBD82E";
    const PHOTOS_KEY: &str = "BD9711F7E284107319B18A5993B96ECCFAC2D0070E7C03B639928F5513016A98";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02X}")).collect()
    }

    #[test]
    fn decodes_drive_zone_protection() {
        let protection = PCSShareProtection::from_der(DRIVE_ZONE).expect("decode drive zone");
        let keys = protection.share_keys();
        assert_eq!(keys.len(), 1, "one recipient for a private zone");
        assert_eq!(hex(keys[0].decryption_key.pub_key.as_bytes()), DRIVE_KEY);
        assert_eq!(
            keys[0].ciphertext.as_bytes().len(),
            83,
            "wrapped share key length"
        );
    }

    #[test]
    fn decodes_photos_zone_protection() {
        let protection = PCSShareProtection::from_der(PHOTOS_ZONE).expect("decode photos zone");
        assert_eq!(
            hex(protection.share_keys()[0].decryption_key.pub_key.as_bytes()),
            PHOTOS_KEY
        );
    }

    // The escrow registry's service public key equals the zone recipient: the
    // escrowed private key for this key unwraps the zone key.
    #[test]
    fn public_identity_matches_zone_recipient() {
        let drive = PCSPublicKey::from_der(PUBID_DRIVE).expect("decode drive pubid");
        assert_eq!(hex(drive.public_key()), DRIVE_KEY);
        let photos = PCSPublicKey::from_der(PUBID_PHOTOS).expect("decode photos pubid");
        assert_eq!(hex(photos.public_key()), PHOTOS_KEY);
    }

    // The Drive/Photos service keys are signed by the master key: the signature's
    // key id is SHA-256(master public key)[..20]. Confirms the key_id derivation.
    #[test]
    fn service_keys_signed_by_master() {
        let master = PCSPublicKey::from_der(PUBID_MASTER).expect("decode master pubid");
        let master_id = master.key_id();
        for pubid in [PUBID_DRIVE, PUBID_PHOTOS] {
            let service = PCSPublicKey::from_der(pubid).expect("decode service pubid");
            assert_eq!(service.signed_by(), Some(&master_id[..]));
        }
    }
}

#[cfg(test)]
mod index_tests {
    use super::*;

    #[test]
    fn an_embedded_scalar_is_found_by_its_compact_public_key() {
        let secret = SecretKey::from_slice(&[0x42; 32]).unwrap();
        let x = secret
            .public_key()
            .to_encoded_point(false)
            .x()
            .unwrap()
            .to_vec();
        let mut data = vec![0xff; 5]; // 0xff.. is not a valid scalar: the offsets before the key are skipped
        data.extend([0x04, 0x20]);
        data.extend_from_slice(&[0x42; 32]);
        data.extend([0xff; 9]);
        let index = index_scalars(&data);
        assert_eq!(index.get(&x), Some(&7));
        assert!(index_scalars(&[1, 2, 3]).is_empty());
    }
}
