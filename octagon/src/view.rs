use crate::ckks::{self, CkksError};
use crate::{TlkShare, TlkShareError};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use cloudkit::proto::RecordFieldValue;
use cloudkit::{CloudKitError, CloudKitSession};
use p384::SecretKey;
use std::collections::HashMap;
use thiserror::Error;

/// The record fields CKKS never binds into an item's authenticated data.
const UNBOUND_FIELDS: &[&str] = &[
    "gen",
    "UUID",
    "data",
    "parentkeyref",
    "uploadver",
    "wrappedkey",
    "encver",
];

/// How many records of a view zone one `record/sync` asks for.
const VIEW_RECORD_LIMIT: i32 = 2000;

#[derive(Debug, Error)]
pub enum ViewError {
    #[error("The view holds no tlkshare addressed to our peer")]
    NoTlkShare,
    #[error("Cannot unwrap the tlkshare: {0}")]
    TlkShare(TlkShareError),
    #[error("Cannot read the TLK: {0}")]
    TlkKey(CkksError),
    // vvv Internal errors vvv
    #[error(transparent)]
    CloudKit(#[from] CloudKitError),
}

/// One CKRecord of a CKKS view zone.
pub struct ViewRecord {
    pub kind: String,
    pub name: String,
    pub fields: Vec<(String, RecordFieldValue)>,
}

/// The decrypted contents of a CKKS view.
pub struct ViewItems {
    /// The UUID of the view's TLK, the parent of its class keys.
    pub tlk_uuid: String,
    /// How many `item` records the view holds.
    pub items: usize,
    /// The decrypted item plaintexts (padded binary plists).
    pub plaintexts: Vec<Vec<u8>>,
    /// Items that could not be opened: no class key, a field we cannot bind into
    /// the authenticated data, or a failed SIV check. Never silently dropped.
    pub undecryptable: usize,
}

impl TlkShare {
    /// Build a share from a `tlkshare` CKRecord: its name
    /// (`tlkshare-<uuid>::<receiver>::<sender>`) and raw field values. CKKS stores a
    /// share's data fields (`wrappedkey`, `signature`, `receiverPublicEncryptionKey`)
    /// as base64 in the value's string slot, not as raw bytes; the integers
    /// (`curve`, `epoch`, ...) are `signedValue`. `None` when the name does not
    /// parse or there is no wrapped key.
    pub fn from_record(
        record_name: &str,
        fields: &[(String, RecordFieldValue)],
    ) -> Option<TlkShare> {
        let mut parts = record_name.strip_prefix("tlkshare-")?.splitn(3, "::");
        let tlk_uuid = parts.next()?.to_string();
        let receiver_peer_id = parts.next()?.to_string();
        let sender_peer_id = parts.next()?.to_string();

        let decoded = |name: &str| field(fields, name).and_then(base64_value);
        let int = |name: &str| field(fields, name).map_or(0, integer);

        Some(TlkShare {
            curve: int("curve"),
            version: int("version"),
            tlk_uuid,
            receiver_peer_id,
            receiver_spki: decoded("receiverPublicEncryptionKey").unwrap_or_default(),
            sender_peer_id,
            epoch: int("epoch"),
            poisoned: int("poisoned"),
            wrapped_tlk: decoded("wrappedkey")?,
            signature: decoded("signature").unwrap_or_default(),
        })
    }
}

/// A field's value by name.
fn field<'lt>(
    fields: &'lt [(String, RecordFieldValue)],
    name: &str,
) -> Option<&'lt RecordFieldValue> {
    fields
        .iter()
        .find(|(field, _)| field == name)
        .map(|(_, value)| value)
}

/// A base64-string value decoded to bytes (wrappedkeys are stored this way).
fn base64_value(value: &RecordFieldValue) -> Option<Vec<u8>> {
    value
        .string_value
        .as_deref()
        .and_then(|text| BASE64_STANDARD.decode(text).ok())
}

fn integer(value: &RecordFieldValue) -> u64 {
    value.signed_value.unwrap_or(0) as u64
}

/// The target record name of a reference value (`parentkeyref`): a `CKReference`
/// whose record identifier carries the 36-char UUID.
fn reference_uuid(value: &RecordFieldValue) -> Option<String> {
    value
        .reference_value
        .as_ref()?
        .record
        .as_ref()?
        .name
        .as_ref()?
        .name
        .clone()
}

/// `(name, value)` for each field a version-2+ item binds, encoded as CKKS does.
/// `None` when a bound field has a type we cannot encode (dates, doubles), since
/// guessing its bytes would only produce a failed decrypt.
fn bound_fields(fields: &[(String, RecordFieldValue)]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut bound = Vec::new();
    for (name, value) in fields {
        if !UNBOUND_FIELDS.contains(&name.as_str()) && !name.starts_with("server_") {
            let bytes = match (&value.string_value, &value.bytes_value, value.signed_value) {
                (Some(text), ..) => text.clone(),
                (None, Some(raw), _) => raw.clone(),
                (None, None, Some(number)) => (number as u64).to_le_bytes().to_vec(),
                (None, None, None) => return None,
            };
            bound.push((name.clone(), bytes));
        }
    }
    Some(bound)
}

/// Open the view: `tlk_plaintext` is the `CKKSKeychainBackedKey` protobuf a
/// TLKShare unwrapped to; `records` are the zone's CKRecords. Builds every class
/// key under the TLK (classA + classC) and decrypts every item under any of them,
/// so all of the view's keychain items (PCS identities) come out.
pub fn open_view(tlk_plaintext: &[u8], records: &[ViewRecord]) -> Result<ViewItems, ViewError> {
    let tlk = ckks::SerializedKey::from_protobuf(tlk_plaintext).map_err(ViewError::TlkKey)?;
    let tlk_key = tlk.aes_key().map_err(ViewError::TlkKey)?;

    // Class keys (classA / classC): the synckeys whose parent is the TLK, each
    // unwrapped with the TLK. Keyed by their own UUID so items find their parent.
    let mut class_keys: HashMap<String, [u8; ckks::KEY_SIZE]> = HashMap::new();
    for record in records {
        let parent = field(&record.fields, "parentkeyref").and_then(reference_uuid);
        if record.kind == "synckey" && parent.as_deref() == Some(&tlk.uuid) {
            let wrapped = field(&record.fields, "wrappedkey").and_then(base64_value);
            if let Some(key) = wrapped.and_then(|wrapped| ckks::unwrap_key(&tlk_key, &wrapped).ok())
            {
                class_keys.insert(record.name.clone(), key);
            }
        }
    }

    // Every item whose parent is one of those class keys: unwrap its per-item key
    // and decrypt its `data`.
    let mut plaintexts = Vec::new();
    let mut items = 0;
    let mut undecryptable = 0;
    for record in records.iter().filter(|record| record.kind == "item") {
        items += 1;
        match open_item(&record.name, &record.fields, &class_keys) {
            Some(plaintext) => plaintexts.push(plaintext),
            None => undecryptable += 1,
        }
    }

    Ok(ViewItems {
        tlk_uuid: tlk.uuid,
        items,
        plaintexts,
        undecryptable,
    })
}

fn open_item(
    uuid: &str,
    fields: &[(String, RecordFieldValue)],
    class_keys: &HashMap<String, [u8; ckks::KEY_SIZE]>,
) -> Option<Vec<u8>> {
    let parent = field(fields, "parentkeyref").and_then(reference_uuid)?;
    let class_key = class_keys.get(&parent)?;
    let item_wrapped = field(fields, "wrappedkey").and_then(base64_value)?;
    let data = field(fields, "data")?.bytes_value.clone()?;
    let item_key = ckks::unwrap_key(class_key, &item_wrapped).ok()?;
    let generation = field(fields, "gen").map_or(0, integer);
    let encver = field(fields, "encver").map_or(0, integer);
    let extras = if encver == 1 {
        Vec::new()
    } else {
        bound_fields(fields)?
    };
    let aad = ckks::item_aad(uuid, &parent, generation, encver, &extras);
    let aad_refs: Vec<&[u8]> = aad.iter().map(Vec::as_slice).collect();
    ckks::decrypt_item(&item_key, &data, &aad_refs).ok()
}

/// Read a CKKS view zone (`ProtectedCloudStorage`, `Manatee`, ...) of the keychain
/// container over CloudKit `record/sync`, which is where the `tlkshare` records live
/// (iCloud for Windows reads them here, not through `fetchRecoverableTLKShares`).
pub async fn fetch_view_records(
    session: &CloudKitSession<'_, '_>,
    zone_name: &str,
) -> Result<Vec<ViewRecord>, ViewError> {
    let zone = session.named_zone(zone_name);
    let changes = session
        .record_changes_in_zone(zone, Some(VIEW_RECORD_LIMIT), None)
        .await?;
    Ok(changes
        .records
        .into_iter()
        .map(|record| ViewRecord {
            kind: record.record_type,
            name: record.record_name,
            fields: record.fields,
        })
        .collect())
}

/// Open CKKS view `zone_name` as the peer `peer_id`: read the zone once, unwrap the
/// tlkshare addressed to that peer with its `encryption_key`, and decrypt the view.
/// Read-only. The share's sender is not checked here; see [`verify_share_sender`].
pub async fn recover_view_items(
    session: &CloudKitSession<'_, '_>,
    zone_name: &str,
    peer_id: &str,
    encryption_key: &SecretKey,
) -> Result<ViewItems, ViewError> {
    let records = fetch_view_records(session, zone_name).await?;
    let share = records
        .iter()
        .find(|record| record.kind == "tlkshare" && record.name.contains(peer_id))
        .and_then(|record| TlkShare::from_record(&record.name, &record.fields))
        .ok_or(ViewError::NoTlkShare)?;
    let tlk_plaintext = share.unwrap(encryption_key).map_err(ViewError::TlkShare)?;
    open_view(&tlk_plaintext, &records)
}

/// Check a TLKShare was made by a verified peer of `circle` that our own peer has
/// not excluded: the sender's signature must verify against its announced key.
pub fn verify_share_sender(
    circle: &crate::Circle,
    share: &TlkShare,
    own_peer_id: &str,
) -> Result<(), String> {
    let sender = circle
        .get(&share.sender_peer_id)
        .ok_or("the share's sender is not a verified circle peer")?;
    let excluded = circle
        .get(own_peer_id)
        .and_then(|own| own.dynamic.as_ref())
        .is_some_and(|own| own.excluded.contains(&sender.peer_id));
    if excluded {
        Err("the share's sender is excluded from our circle".into())
    } else {
        share
            .verify(&sender.signing_key)
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudkit::proto::{RecordIdentifier, Reference};

    fn string(text: &str) -> RecordFieldValue {
        RecordFieldValue {
            string_value: Some(text.as_bytes().to_vec()),
            ..Default::default()
        }
    }

    fn number(value: i64) -> RecordFieldValue {
        RecordFieldValue {
            signed_value: Some(value),
            ..Default::default()
        }
    }

    fn reference(uuid: &str) -> RecordFieldValue {
        let identifier = RecordIdentifier {
            name: Some(cloudkit::proto::Identifier {
                name: Some(uuid.to_string()),
                type_pb: None,
            }),
            zone: None,
        };
        RecordFieldValue {
            reference_value: Some(Reference {
                kind: None,
                record: Some(identifier),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn a_tlkshare_record_becomes_a_share() {
        let fields = vec![
            (
                "wrappedkey".to_string(),
                string(&BASE64_STANDARD.encode([1, 2, 3])),
            ),
            (
                "signature".to_string(),
                string(&BASE64_STANDARD.encode([4, 5])),
            ),
            ("curve".to_string(), number(4)),
            ("epoch".to_string(), number(7)),
        ];
        let share = TlkShare::from_record("tlkshare-UUID::SHA256:rx::SHA256:tx", &fields).unwrap();
        assert_eq!(share.tlk_uuid, "UUID");
        assert_eq!(share.receiver_peer_id, "SHA256:rx");
        assert_eq!(share.sender_peer_id, "SHA256:tx");
        assert_eq!(share.wrapped_tlk, vec![1, 2, 3]);
        assert_eq!(share.signature, vec![4, 5]);
        assert_eq!((share.curve, share.epoch, share.poisoned), (4, 7, 0));
    }

    #[test]
    fn a_share_without_a_wrapped_key_or_a_valid_name_is_refused() {
        assert!(TlkShare::from_record("tlkshare-UUID::rx::tx", &[]).is_none());
        let fields = vec![("wrappedkey".to_string(), string("AQID"))];
        assert!(TlkShare::from_record("item-UUID", &fields).is_none());
        assert!(TlkShare::from_record("tlkshare-UUID::rx", &fields).is_none());
    }

    #[test]
    fn a_view_opens_from_its_tlk_down_to_the_items() {
        let tlk_key = [7u8; ckks::KEY_SIZE];
        let class_key = [8u8; ckks::KEY_SIZE];
        let item_key = [9u8; ckks::KEY_SIZE];
        let tlk_plaintext = crate::wire::encode(&crate::proto::SerializedKey {
            uuid: Some("TLK".into()),
            zone_name: Some("Manatee".into()),
            keyclass: Some("tlk".into()),
            key: Some(tlk_key.to_vec()),
        });

        let wrap = |parent: &[u8], child: &[u8]| {
            string(&BASE64_STANDARD.encode(ckks::wrap_key(parent, child).unwrap()))
        };
        // Version 1 binds only UUID, parent, generation and encver.
        let aad = ckks::item_aad_v1("ITEM", "CLASSC", 0, 1);
        let aad_refs: Vec<&[u8]> = aad.iter().map(Vec::as_slice).collect();
        let encrypted = ckks::encrypt_item(&item_key, b"plaintext", [3; 16], &aad_refs).unwrap();

        let records = vec![
            ViewRecord {
                kind: "synckey".into(),
                name: "CLASSC".into(),
                fields: vec![
                    ("parentkeyref".into(), reference("TLK")),
                    ("wrappedkey".into(), wrap(&tlk_key, &class_key)),
                ],
            },
            ViewRecord {
                kind: "item".into(),
                name: "ITEM".into(),
                fields: vec![
                    ("parentkeyref".into(), reference("CLASSC")),
                    ("wrappedkey".into(), wrap(&class_key, &item_key)),
                    (
                        "data".into(),
                        RecordFieldValue {
                            bytes_value: Some(encrypted),
                            ..Default::default()
                        },
                    ),
                    ("encver".into(), number(1)),
                ],
            },
            ViewRecord {
                kind: "item".into(),
                name: "ORPHAN".into(),
                fields: Vec::new(),
            },
        ];
        let view = open_view(&tlk_plaintext, &records).unwrap();
        assert_eq!(view.tlk_uuid, "TLK");
        assert_eq!(view.items, 2);
        assert_eq!(view.plaintexts, vec![b"plaintext".to_vec()]);
        assert_eq!(view.undecryptable, 1);
    }
}
