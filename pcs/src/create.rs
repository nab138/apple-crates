//! Creating PCS protection: the protection a new CloudKit record carries, and the encryption
//! of its fields. The reading side is in the parent module; this is its inverse, written from
//! the same wire format (Rustpush's `PCSShareProtection::create` is the reference for the
//! order and the constants, which this follows byte for byte, in RustCrypto).
//!
//! A new record gets a random 16-byte key. The key is wrapped to one of the zone's identities,
//! so anyone who can read the zone can read the record, and the protection is signed by that
//! identity and by a key derived from the record key.

use super::*;
use der::asn1::OctetString as Octets;
use der::{Encode, asn1::SetOfVec as Set};
use p256::ecdsa::{DerSignature, SigningKey, signature::Signer};
use p256::elliptic_curve::Curve;
use p256::elliptic_curve::bigint::{Encoding as _, U256};
use rand_core::{OsRng, RngCore};
use sha1::Sha1;

/// KDF label of the key a PCS object derives its signing key from.
const PCS_MASTER_KEY_SALT: &[u8] = b"full master key";
/// A key that has not been wrapped: the 16 bytes PCS calls a record's (or zone's) master key.
const KEY_LEN: usize = 16;

/// `[0] symm_keys`, `[1] tag1`, `[2] identities`: what a protection's `meta` holds once decrypted.
#[derive(Debug, Clone, Sequence)]
struct Identities {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    symm_keys: Option<Set<Octets>>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT")]
    tag1: IdentitiesTag,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    identities: Option<Set<IdentityData>>,
}

#[derive(Debug, Clone, Sequence)]
struct IdentitiesTag {
    unk1: u32,
    unk2: Octets,
}

#[derive(Debug, Clone, PartialEq, Eq, Sequence, ValueOrd)]
struct IdentityData {
    unk1: u32,
    keyset: Octets,
}

/// What `signature_data.data` holds: how the protection was signed.
#[derive(Debug, Clone, Sequence)]
struct ObjectSignature {
    roll_count: u32,
    outer_sign_key_type: u32,
    public: PCSKeyRef,
    signature: PCSSignature,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    symm_key_count: Option<u32>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    signature_2: Option<PCSSignature>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    ec_key_list: Option<Vec<PCSKeyRef>>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    attributes: Option<Vec<PCSAttribute>>,
}

/// A record's new protection.
pub struct NewRecordProtection {
    /// The DER the record carries as its `protectionInfo`.
    pub protection_info: Vec<u8>,
    /// Its tag: the SHA-1 of the DER in upper-case hex, which a later save of the record names.
    pub tag: String,
    /// The record's key, which encrypts its fields ([`encrypt_field`]).
    pub record_key: Vec<u8>,
}

/// Protection for a new record, readable by whoever holds `identity`, one of the zone's identity
/// keys (the one that the zone's other records are wrapped to). `identity` must be a compact
/// key, as every PCS identity is: its public point has the low y.
pub fn create_record_protection(identity: &SecretKey) -> Result<NewRecordProtection, PcsError> {
    let mut record_key = [0u8; KEY_LEN];
    OsRng.fill_bytes(&mut record_key);
    let protection = build(identity, &record_key)?;
    let der = protection.to_der()?;
    let tag = sha1_hex_upper(&der);
    Ok(NewRecordProtection {
        protection_info: der,
        tag,
        record_key: record_key.to_vec(),
    })
}

/// The compact public key (x) of `key`.
fn compact(key: &SecretKey) -> [u8; 32] {
    let point = key.public_key().to_encoded_point(false);
    point
        .x()
        .expect("a public key has an x")
        .as_slice()
        .try_into()
        .expect("x is 32 bytes")
}

/// A random key whose public point has the low y, as PCS keys do.
fn random_compact_key() -> SecretKey {
    loop {
        let key = SecretKey::random(&mut OsRng);
        let point = key.public_key().to_encoded_point(false);
        if point.y().expect("a public key has a y").as_slice() <= &HALF_P[..] {
            return key;
        }
    }
}

/// `rfc6637_unwrap`'s inverse: wrap `key` to the compact public key `recipient`.
fn rfc6637_wrap(recipient: &[u8; 32], key: &[u8]) -> Result<Vec<u8>, PcsError> {
    let recipient = decompress_compact(recipient)?;
    let ephemeral = random_compact_key();
    let shared = p256::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), recipient.as_affine());
    let aes_key = rfc6637_kdf(b"fingerprint", shared.raw_secret_bytes().as_slice());
    // [0x01][key][checksum: u16][padding, each byte the padding count], 40 bytes in all.
    let mut message = [0u8; 40];
    message[0] = 1;
    message[1..1 + key.len()].copy_from_slice(key);
    let checksum = key
        .iter()
        .fold(0u16, |sum, byte| sum.wrapping_add(*byte as u16));
    message[1 + key.len()..3 + key.len()].copy_from_slice(&checksum.to_be_bytes());
    let padding = message.len() - (key.len() + 3);
    message[key.len() + 3..].fill(padding as u8);
    let wrapped = KekAes128::new(aes_key[..16].into())
        .wrap_vec(&message)
        .map_err(|_| PcsError::Unwrap)?;
    let mut out = Vec::with_capacity(35 + wrapped.len());
    out.extend_from_slice(&(32u16 * 8).to_be_bytes());
    out.extend_from_slice(&compact(&ephemeral));
    out.push(wrapped.len() as u8);
    out.extend_from_slice(&wrapped);
    Ok(out)
}

/// The key a PCS object signs its protection with, derived from its master key.
fn master_signing_key(master_key: &[u8]) -> Result<SecretKey, PcsError> {
    // PBKDF2-HMAC-SHA256, 10 rounds, 128 bytes; read as a little-endian number, of which the low
    // 256 bits are kept, reduced once by the group order.
    let mut output = [0u8; 128];
    for (index, block) in output.chunks_mut(32).enumerate() {
        let mut u = hmac_sha256(
            master_key,
            &[PCS_MASTER_KEY_SALT, &(index as u32 + 1).to_be_bytes()],
        );
        let mut t = u;
        for _ in 1..10 {
            u = hmac_sha256(master_key, &[&u]);
            for (t, u) in t.iter_mut().zip(u) {
                *t ^= u;
            }
        }
        block.copy_from_slice(&t);
    }
    output.reverse();
    let number = U256::from_be_slice(&output[96..]);
    let order = p256::NistP256::ORDER;
    let number = if number > order {
        number.wrapping_sub(&order)
    } else {
        number
    };
    SecretKey::from_slice(&number.to_be_bytes()).map_err(|_| PcsError::BadKey)
}

/// Sign `data` (ECDSA over SHA-256, DER), as `PCSDigestData::sign`. A signature by the object
/// itself carries no key id.
fn sign(key: &SecretKey, data: &[u8], is_self: bool) -> PCSSignature {
    let signature: DerSignature = SigningKey::from(key).sign(data);
    PCSSignature {
        keyid: if is_self {
            Octets::new(Vec::new()).expect("empty")
        } else {
            Octets::new(compact(key).to_vec()).expect("32 bytes")
        },
        digest: 1,
        signature: Octets::new(signature.as_bytes().to_vec()).expect("a signature fits"),
    }
}

fn octets(bytes: &[u8]) -> Octets {
    Octets::new(bytes.to_vec()).expect("fits")
}

fn build(
    identity: &SecretKey,
    record_key: &[u8; KEY_LEN],
) -> Result<PCSShareProtectionDer, PcsError> {
    // Nothing to hand on: no identities of its own and no symmetric keys.
    let identities = Identities {
        symm_keys: None,
        tag1: IdentitiesTag {
            unk1: 0,
            unk2: octets(&[]),
        },
        identities: None,
    };
    let meta = encrypt_field(record_key, &identities.to_der()?, &[]);

    let me = compact(identity);
    let mut keyset = PCSKeySet {
        unk1: 0,
        keyset: Set::try_from(vec![PCSShareKey {
            decryption_key: PCSKeyRef {
                keytype: 3,
                pub_key: octets(&me),
            },
            ciphertext: octets(&rfc6637_wrap(&me, record_key)?),
            flags: None,
        }])?,
        attributes: None,
    };
    let _ = &mut keyset;

    let signing = master_signing_key(record_key)?;
    let public = signing.public_key().to_encoded_point(false);
    let mut signature_data = ObjectSignature {
        roll_count: 1,
        outer_sign_key_type: 3,
        public: PCSKeyRef {
            keytype: 1,
            pub_key: octets(public.as_bytes()),
        },
        signature: PCSSignature {
            keyid: octets(&[]),
            digest: 1,
            signature: octets(&[]),
        },
        symm_key_count: None,
        signature_2: None,
        ec_key_list: None,
        attributes: None,
    };

    // What both signatures cover.
    let keyset_der = keyset.to_der()?;
    let mut digest = Vec::new();
    digest.extend_from_slice(&keyset_der);
    digest.extend_from_slice(&meta);
    digest.extend_from_slice(&signature_data.outer_sign_key_type.to_be_bytes());
    digest.extend_from_slice(&signature_data.roll_count.to_be_bytes());
    digest.extend_from_slice(&signature_data.symm_key_count.unwrap_or(0).to_be_bytes());
    digest.extend_from_slice(&signature_data.public.keytype.to_be_bytes());
    digest.extend_from_slice(signature_data.public.pub_key.as_bytes());

    signature_data.signature = sign(&signing, &digest, true);
    let signature = sign(identity, &digest, false);
    let signature_der = signature_data.to_der()?;

    // The HMAC covers the keyset, the meta and the signature data as stored.
    let hmac_key = sp800108_ctr_hmac(record_key, PCS_HMAC_LABEL, &[], record_key.len());
    let hmac = hmac_sha256(&hmac_key, &[&keyset_der, &meta, &signature_der]);

    Ok(PCSShareProtectionDer {
        keyset,
        meta: octets(&meta),
        signature_data: PCSShareProtectionSignatureData {
            version: 5,
            data: octets(&signature_der),
        },
        hmac: octets(&hmac),
        truncated_key_id: octets(&pcs_key_id(record_key)[..4]),
        signature: Some(signature),
    })
}

/// The protection as the record carries it, encoded under its `[APPLICATION 1]` tag.
struct PCSShareProtectionDer {
    keyset: PCSKeySet,
    meta: Octets,
    signature_data: PCSShareProtectionSignatureData,
    hmac: Octets,
    truncated_key_id: Octets,
    signature: Option<PCSSignature>,
}

impl PCSShareProtectionDer {
    fn to_der(&self) -> Result<Vec<u8>, PcsError> {
        let body = PCSShareProtectionBody {
            keyset: self.keyset.clone(),
            meta: self.meta.clone(),
            signature_data: self.signature_data.clone(),
            hmac: self.hmac.clone(),
            truncated_key_id: self.truncated_key_id.clone(),
            signature: self.signature.clone(),
            attributes: None,
        };
        app1(&body)
    }
}

/// `body` under its `[APPLICATION 1]` tag: constructed, 0x61, around the SEQUENCE.
fn app1(body: &PCSShareProtectionBody) -> Result<Vec<u8>, PcsError> {
    let inner = body.to_der()?;
    let mut out = vec![0x61];
    encode_length(inner.len(), &mut out);
    out.extend_from_slice(&inner);
    Ok(out)
}

fn encode_length(length: usize, out: &mut Vec<u8>) {
    match length {
        0..=0x7f => out.push(length as u8),
        0x80..=0xff => out.extend_from_slice(&[0x81, length as u8]),
        _ => out.extend_from_slice(&[0x82, (length >> 8) as u8, length as u8]),
    }
}

/// `unwrap_key`'s inverse: wrap `key` (16 bytes) with AES key wrap under the 16-byte
/// `wrapping_key`. The result is 8 bytes longer than the key.
pub fn wrap_key(wrapping_key: &[u8], key: &[u8]) -> Result<Vec<u8>, PcsError> {
    let wrapping_key = <&[u8; 16]>::try_from(wrapping_key).map_err(|_| PcsError::BadKey)?;
    KekAes128::new(wrapping_key.into())
        .wrap_vec(key)
        .map_err(|_| PcsError::Unwrap)
}

/// `unwrap_object_key`'s inverse: wrap `key` for the PCS object whose master key is `master_key`.
/// CloudKit keeps an asset's key wrapped like this under its record's key.
pub fn wrap_object_key(master_key: &[u8], key: &[u8]) -> Result<Vec<u8>, PcsError> {
    wrap_key(&sp800108_ctr_hmac(master_key, PCS_WRAP_LABEL, &[], 16), key)
}

/// A random 16-byte key.
pub fn random_key() -> [u8; 16] {
    let mut key = [0u8; 16];
    OsRng.fill_bytes(&mut key);
    key
}

/// The tag a protection DER goes by: its SHA-1 in upper-case hex. A save names the tag of the
/// zone's protection (and, to change a record, of the record's).
pub fn protection_tag(der: &[u8]) -> String {
    sha1_hex_upper(der)
}

fn sha1_hex_upper(data: &[u8]) -> String {
    use sha1::Digest as _;
    Sha1::digest(data)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

/// Encrypt one value for a field (the inverse of [`decrypt_field`]): the version-3 layout
/// PCS writes, `[3][id0 id1][2][id2 id3][nonce:12][tag:12][ciphertext]`, with the first four
/// bytes of the key's id in the header. `extra_aad` is `"<zone>-<record>-<field>"`.
pub fn encrypt_field(master_key: &[u8], plaintext: &[u8], extra_aad: &[u8]) -> Vec<u8> {
    let key = sp800108_ctr_hmac(master_key, PCS_ENCRYPTION_LABEL, &[], 16);
    let key_id = pcs_key_id(master_key);
    let header = [3u8, key_id[0], key_id[1], 2, key_id[2], key_id[3]];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let cipher = <Pcs128Gcm as KeyInit>::new_from_slice(&key).expect("a 16-byte key");
    let mut buffer = plaintext.to_vec();
    let mut associated = header.to_vec();
    associated.extend_from_slice(extra_aad);
    let tag = cipher
        .encrypt_inout_detached(
            &Nonce::<U12>::from(nonce),
            &associated,
            buffer.as_mut_slice().into(),
        )
        .expect("GCM seals any message this size");
    let mut out = header.to_vec();
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&buffer);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_decrypts_under_the_key_that_sealed_it() {
        let key = [0x42u8; 16];
        let sealed = encrypt_field(&key, b"Report.pdf", b"_zone-record-encryptedBasename");
        assert_eq!(
            decrypt_field(&key, &sealed, b"_zone-record-encryptedBasename").unwrap(),
            b"Report.pdf"
        );
        // Another field name, or another key, is refused.
        assert!(decrypt_field(&key, &sealed, b"_zone-record-other").is_err());
        assert!(decrypt_field(&[0x43u8; 16], &sealed, b"_zone-record-encryptedBasename").is_err());
    }

    #[test]
    fn a_new_records_protection_opens_with_the_identity_it_names() {
        let identity = random_compact_key();
        let created = create_record_protection(&identity).unwrap();
        // It reads back with the reading side's own parser, and unwraps to the key it made
        // (the key id and the HMAC are checked on the way).
        let parsed = PCSShareProtection::from_der(&created.protection_info).unwrap();
        assert_eq!(parsed.share_keys().len(), 1);
        assert_eq!(
            parsed.share_keys()[0].decryption_key.pub_key.as_bytes(),
            compact(&identity)
        );
        let opened = parsed.unwrap_zone_key(&identity).unwrap();
        assert_eq!(opened, created.record_key);
        assert_eq!(created.tag.len(), 40);
        // Another identity cannot open it.
        assert!(parsed.unwrap_zone_key(&random_compact_key()).is_err());
    }

    // The encoder writes what Apple's protections are made of: reading a real zone's protection
    // and writing it back gives the same bytes.
    // Protections read from a real account (one hex DER per line in the file `PCS_PROTECTIONS`
    // names) are written back to the same bytes. Skipped without the variable.
    #[test]
    fn real_protections_encode_back_to_their_bytes() {
        let Ok(path) = std::env::var("PCS_PROTECTIONS") else {
            return;
        };
        let lines = std::fs::read_to_string(path).unwrap();
        assert!(!lines.trim().is_empty());
        for line in lines.lines() {
            let der: Vec<u8> = (0..line.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap())
                .collect();
            let parsed = PCSShareProtection::from_der(&der).unwrap();
            assert_eq!(app1(&parsed.0).unwrap(), der);
        }
    }

    // The signatures a real protection carries verify against the digest this module builds, so
    // the layout of what is signed is Apple's (skipped without `PCS_PROTECTIONS`).
    #[test]
    fn real_protection_signatures_verify_against_our_digest() {
        use p256::ecdsa::{VerifyingKey, signature::Verifier};
        let Ok(path) = std::env::var("PCS_PROTECTIONS") else {
            return;
        };
        let lines = std::fs::read_to_string(path).unwrap();
        for line in lines.lines() {
            let der: Vec<u8> = (0..line.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap())
                .collect();
            let parsed = PCSShareProtection::from_der(&der).unwrap();
            let body = &parsed.0;
            let object = ObjectSignature::from_der(body.signature_data.data.as_bytes()).unwrap();
            assert_eq!(
                object.to_der().unwrap(),
                body.signature_data.data.as_bytes()
            );
            let mut digest = body.keyset.to_der().unwrap();
            digest.extend_from_slice(body.meta.as_bytes());
            digest.extend_from_slice(&object.outer_sign_key_type.to_be_bytes());
            digest.extend_from_slice(&object.roll_count.to_be_bytes());
            digest.extend_from_slice(&object.symm_key_count.unwrap_or(0).to_be_bytes());
            digest.extend_from_slice(&object.public.keytype.to_be_bytes());
            digest.extend_from_slice(object.public.pub_key.as_bytes());
            if let Some(attributes) = &object.attributes {
                digest.extend_from_slice(&attributes.to_der().unwrap());
            }
            if let Some(list) = &object.ec_key_list {
                digest.extend_from_slice(&list.to_der().unwrap());
            }
            // The object's own signature, by the key it names.
            let own = VerifyingKey::from_sec1_bytes(object.public.pub_key.as_bytes()).unwrap();
            let signature =
                DerSignature::from_bytes(object.signature.signature.as_bytes()).unwrap();
            own.verify(&digest, &signature)
                .expect("the object's own signature");
            // The outer signature, by the identity whose compact key it names.
            if let Some(outer) = &body.signature {
                let x: [u8; 32] = outer.keyid.as_bytes().try_into().unwrap();
                let key = VerifyingKey::from(decompress_compact(&x).unwrap());
                let signature = DerSignature::from_bytes(outer.signature.as_bytes()).unwrap();
                key.verify(&digest, &signature)
                    .expect("the outer signature");
            }
        }
    }

    #[test]
    fn a_wrapped_asset_key_unwraps_under_the_record_key() {
        let record = random_key();
        let asset = random_key();
        let wrapped = wrap_object_key(&record, &asset).unwrap();
        assert_eq!(wrapped.len(), 24);
        assert_eq!(unwrap_object_key(&record, &wrapped).unwrap(), asset);
        let chunk = random_key();
        let wrapped = wrap_key(&asset, &chunk).unwrap();
        assert_eq!(unwrap_key(&asset, &wrapped).unwrap(), chunk);
    }

    #[test]
    fn the_signing_key_is_a_function_of_the_record_key() {
        assert_eq!(
            master_signing_key(&[1u8; 16]).unwrap().to_bytes(),
            master_signing_key(&[1u8; 16]).unwrap().to_bytes()
        );
        assert_ne!(
            master_signing_key(&[1u8; 16]).unwrap().to_bytes(),
            master_signing_key(&[2u8; 16]).unwrap().to_bytes()
        );
    }
}
