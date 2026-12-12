//! CKKS (CloudKit Keychain Sync) key hierarchy and item decryption.
//!
//! After an Octagon join, CKKS shares a view's Top-Level Key as a `tlkshare`
//! ([`crate::TlkShare`]). From the TLK the rest of the view opens:
//!
//! ```text
//! TLK ──unwrap──▶ class key (classA / classC) ──unwrap──▶ per-item key ──decrypt──▶ keychain item
//! ```
//!
//! Every key is an **AES-SIV-512** key (RFC 5297, corecrypto `ccaes_siv`):
//! 64 bytes of key, an 80-byte wrapped form (+16-byte SIV tag). Reverse-engineered
//! from the open-source Security `keychain/ckks` (`CKKSSIV.m`, `CKKSKey.m`,
//! `CKKSKeychainBackedKey.m`, `CKKSItemEncrypter.m`, `CKKSItem.m`):
//!
//! - **key wrap** (parent wraps child): AES-SIV with *no nonce and no associated
//!   data* — deterministic, output is exactly the 80-byte wrapped key.
//! - **item encrypt** (`encitem`): AES-SIV with a random 16-byte nonce prepended
//!   (`nonce ‖ SIV-output`) and an associated-data vector. In `-doSIV:` the nonce
//!   is applied first (`ccsiv_set_nonce`), then each authenticated-data **value**
//!   in ascending key order (`ccsiv_aad`), so the RFC 5297 header vector is
//!   `[nonce, value₁, value₂, …]`. The plaintext is a padded binary property list.
//!
//! The PCS service keys this ultimately yields decrypt under
//! the `pcs` crate; their value serialization is produced by the
//! closed ProtectedCloudStorage framework and is decoded elsewhere.

use crate::proto;
use crate::wire;
use aes_siv::aead::KeyInit;
use aes_siv::siv::Aes256Siv;
use std::collections::BTreeMap;
use thiserror::Error;

/// The AES-SIV-512 key length CKKS uses (`CKKSKeySize`, `512 / 8`).
pub const KEY_SIZE: usize = 64;
/// A wrapped key: the 64-byte key plus the 16-byte SIV tag (`CKKSWrappedKeySize`).
pub const WRAPPED_KEY_SIZE: usize = KEY_SIZE + 16;
/// The random nonce `CKKSSIV` prepends to an encrypted item (128 bits).
const ITEM_NONCE_LEN: usize = 16;

#[derive(Debug, Error)]
pub enum CkksError {
    #[error("Malformed CKKSSerializedKey protobuf")]
    BadKeyProtobuf,
    #[error("A CKKS key is not {KEY_SIZE} bytes")]
    BadKeyLength,
    #[error("The wrapped CKKS key is malformed")]
    BadWrappedKey,
    #[error("The encrypted item is too short to hold its nonce")]
    ShortItem,
    #[error("AES-SIV open failed (wrong key or associated data)")]
    Decrypt,
}

/// A `CKKSSerializedKey` protobuf (`keychain/ckks/proto/CKKSSerializedKey.proto`):
/// `uuid=1, zoneName=2, keyclass=3, key=4`. The `key` bytes are the AES-SIV key
/// — unwrapped (64 bytes) for a TLK recovered from a TLKShare, or the 80-byte
/// wrapped form when carried in a class/item-key CKRecord.
#[derive(Clone)]
pub struct SerializedKey {
    pub uuid: String,
    pub zone_name: String,
    pub keyclass: String,
    pub key: Vec<u8>,
}

// The key is a live TLK or class key, so it stays out of debug output.
impl std::fmt::Debug for SerializedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SerializedKey")
            .field("uuid", &self.uuid)
            .field("zone_name", &self.zone_name)
            .field("keyclass", &self.keyclass)
            .finish_non_exhaustive()
    }
}

impl SerializedKey {
    /// Parse the protobuf a TLKShare unwraps to (and that CKKS stores for class
    /// and item keys).
    pub fn from_protobuf(data: &[u8]) -> Result<Self, CkksError> {
        let message: proto::SerializedKey =
            wire::decode(data).map_err(|_| CkksError::BadKeyProtobuf)?;
        let key = message
            .key
            .filter(|key| !key.is_empty())
            .ok_or(CkksError::BadKeyProtobuf)?;
        Ok(SerializedKey {
            uuid: message.uuid.unwrap_or_default(),
            zone_name: message.zone_name.unwrap_or_default(),
            keyclass: message.keyclass.unwrap_or_default(),
            key,
        })
    }

    /// The raw 64-byte key, for a key already unwrapped (e.g. a TLK from a share).
    pub fn aes_key(&self) -> Result<[u8; KEY_SIZE], CkksError> {
        self.key
            .as_slice()
            .try_into()
            .map_err(|_| CkksError::BadKeyLength)
    }
}

/// Unwrap a child key with its 64-byte parent key: AES-SIV with no nonce and no
/// associated data, as `-[CKKSKeychainBackedKey unwrapAESKey:]` does. `wrapped`
/// is the 80-byte wrapped key from the child's CKRecord (`wrappedkey`); the
/// result is the child's 64-byte AES-SIV key.
pub fn unwrap_key(parent_key: &[u8], wrapped: &[u8]) -> Result<[u8; KEY_SIZE], CkksError> {
    if wrapped.len() != WRAPPED_KEY_SIZE {
        return Err(CkksError::BadWrappedKey);
    }
    let no_aad: Vec<&[u8]> = Vec::new();
    let plain = siv(parent_key)?
        .decrypt(no_aad, wrapped)
        .map_err(|_| CkksError::Decrypt)?;
    plain.try_into().map_err(|_| CkksError::BadKeyLength)
}

/// Wrap a child key under its parent (the inverse of [`unwrap_key`]); used by the
/// round-trip tests and by any future outgoing path.
pub fn wrap_key(parent_key: &[u8], child_key: &[u8]) -> Result<Vec<u8>, CkksError> {
    let no_aad: Vec<&[u8]> = Vec::new();
    siv(parent_key)?
        .encrypt(no_aad, child_key)
        .map_err(|_| CkksError::Decrypt)
}

/// Decrypt one keychain item's `encitem` with its per-item key. `encitem` is
/// `nonce(16) ‖ SIV-output`; `aad_values` are the authenticated-data values in
/// the order `-doSIV:` feeds them (ascending key order — see [`item_aad_v1`]).
/// Returns the padded binary-plist plaintext (padding is stripped by the caller
/// that knows `SecCKKSItemPaddingBlockSize`).
pub fn decrypt_item(
    item_key: &[u8],
    encitem: &[u8],
    aad_values: &[&[u8]],
) -> Result<Vec<u8>, CkksError> {
    if encitem.len() <= ITEM_NONCE_LEN {
        return Err(CkksError::ShortItem);
    }
    let (nonce, ciphertext) = encitem.split_at(ITEM_NONCE_LEN);
    // RFC 5297 header vector: the nonce first, then each AAD value in key order.
    let mut headers: Vec<&[u8]> = Vec::with_capacity(1 + aad_values.len());
    headers.push(nonce);
    headers.extend_from_slice(aad_values);
    siv(item_key)?
        .decrypt(headers, ciphertext)
        .map_err(|_| CkksError::Decrypt)
}

/// Encrypt a keychain item (the inverse of [`decrypt_item`]) under a random
/// nonce; used by the round-trip tests. Returns `nonce ‖ SIV-output`.
pub fn encrypt_item(
    item_key: &[u8],
    plaintext: &[u8],
    nonce: [u8; ITEM_NONCE_LEN],
    aad_values: &[&[u8]],
) -> Result<Vec<u8>, CkksError> {
    let mut headers: Vec<&[u8]> = Vec::with_capacity(1 + aad_values.len());
    headers.push(&nonce);
    headers.extend_from_slice(aad_values);
    let mut out = nonce.to_vec();
    out.extend(
        siv(item_key)?
            .encrypt(headers, plaintext)
            .map_err(|_| CkksError::Decrypt)?,
    );
    Ok(out)
}

/// The version-1 item authenticated-data values, in the order `-doSIV:` applies
/// them: the dictionary `{UUID, wrappedkey→parentKeyUUID, gen, encver}` sorted by
/// key. `gen` and `encver` are little-endian `u64` (Apple's host byte order).
///
/// Returned as owned buffers; borrow them into a slice for [`decrypt_item`].
pub fn item_aad_v1(
    uuid: &str,
    parent_key_uuid: &str,
    generation: u64,
    encver: u64,
) -> Vec<Vec<u8>> {
    let mut map: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    map.insert("UUID", uuid.as_bytes().to_vec());
    map.insert("wrappedkey", parent_key_uuid.as_bytes().to_vec());
    map.insert("gen", generation.to_le_bytes().to_vec());
    map.insert("encver", encver.to_le_bytes().to_vec());
    map.into_values().collect()
}

/// The authenticated-data values for an item of any `encver`, in `-doSIV:` order.
/// Version 1 binds only `{UUID, wrappedkey, gen, encver}`; later versions also bind
/// every other record field (`pcsservice`, `pcspublicidentity`, `pcspublickey`, and
/// any extra field a client added), each by its raw value. `extras` are those
/// `(field name, value bytes)` pairs, already encoded the way CKKS feeds them
/// (strings and bytes verbatim, integers little-endian `u64`); the caller leaves out
/// the fields that are never bound (`data`, `parentkeyref`, `uploadver`, `server_*`).
pub fn item_aad(
    uuid: &str,
    parent_key_uuid: &str,
    generation: u64,
    encver: u64,
    extras: &[(String, Vec<u8>)],
) -> Vec<Vec<u8>> {
    let mut map: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    map.insert("UUID", uuid.as_bytes().to_vec());
    map.insert("wrappedkey", parent_key_uuid.as_bytes().to_vec());
    map.insert("gen", generation.to_le_bytes().to_vec());
    map.insert("encver", encver.to_le_bytes().to_vec());
    if encver != 1 {
        for (name, value) in extras {
            map.insert(name, value.clone());
        }
    }
    map.into_values().collect()
}

fn siv(key: &[u8]) -> Result<Aes256Siv, CkksError> {
    Aes256Siv::new_from_slice(key).map_err(|_| CkksError::BadKeyLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn later_item_versions_bind_the_extra_fields_in_key_order() {
        let extras = vec![("pcsservice".to_string(), 2u64.to_le_bytes().to_vec())];
        let v1 = item_aad("U", "P", 0, 1, &extras);
        let v2 = item_aad("U", "P", 0, 2, &extras);
        assert_eq!(v1.len(), 4);
        assert_eq!(v2.len(), 5);
        // Sorted by key: UUID, encver, gen, pcsservice, wrappedkey.
        assert_eq!(v2[0], b"U");
        assert_eq!(v2[3], 2u64.to_le_bytes());
        assert_eq!(v2[4], b"P");
    }

    #[test]
    fn key_wrap_round_trips_deterministically() {
        let parent = [0x11u8; KEY_SIZE];
        let child = [0x22u8; KEY_SIZE];
        let wrapped = wrap_key(&parent, &child).unwrap();
        assert_eq!(wrapped.len(), WRAPPED_KEY_SIZE);
        // Deterministic: no nonce, no AAD.
        assert_eq!(wrapped, wrap_key(&parent, &child).unwrap());
        assert_eq!(unwrap_key(&parent, &wrapped).unwrap(), child);
        // The wrong parent fails the SIV tag.
        assert!(matches!(
            unwrap_key(&[0x33u8; KEY_SIZE], &wrapped),
            Err(CkksError::Decrypt)
        ));
    }

    #[test]
    fn item_encrypt_round_trips_with_aad() {
        let item_key = [0x44u8; KEY_SIZE];
        let plaintext = b"a padded binary plist of keychain attributes";
        let aad = item_aad_v1("ITEM-UUID", "CLASSC-UUID", 1, 2);
        let aad_refs: Vec<&[u8]> = aad.iter().map(Vec::as_slice).collect();

        let encitem = encrypt_item(&item_key, plaintext, [7u8; 16], &aad_refs).unwrap();
        assert_eq!(
            decrypt_item(&item_key, &encitem, &aad_refs).unwrap(),
            plaintext
        );

        // Wrong AAD (different parentKeyUUID) fails authentication.
        let other = item_aad_v1("ITEM-UUID", "CLASSA-UUID", 1, 2);
        let other_refs: Vec<&[u8]> = other.iter().map(Vec::as_slice).collect();
        assert!(matches!(
            decrypt_item(&item_key, &encitem, &other_refs),
            Err(CkksError::Decrypt)
        ));
    }

    #[test]
    fn aad_v1_is_sorted_uuid_encver_gen_wrappedkey() {
        let aad = item_aad_v1("U", "P", 0x0102030405060708, 2);
        // Ascending key order: UUID, encver, gen, wrappedkey.
        assert_eq!(aad[0], b"U");
        assert_eq!(aad[1], 2u64.to_le_bytes());
        assert_eq!(aad[2], 0x0102030405060708u64.to_le_bytes());
        assert_eq!(aad[3], b"P");
    }

    #[test]
    fn serialized_key_parses_the_four_fields() {
        let buf = wire::encode(&proto::SerializedKey {
            uuid: Some("THE-UUID".into()),
            zone_name: Some("ProtectedCloudStorage".into()),
            keyclass: Some("tlk".into()),
            key: Some(vec![0xAB; KEY_SIZE]),
        });
        let key = SerializedKey::from_protobuf(&buf).unwrap();
        assert_eq!(key.uuid, "THE-UUID");
        assert_eq!(key.zone_name, "ProtectedCloudStorage");
        assert_eq!(key.keyclass, "tlk");
        assert_eq!(key.aes_key().unwrap(), [0xAB; KEY_SIZE]);
    }
}
