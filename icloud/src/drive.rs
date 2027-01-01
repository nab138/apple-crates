//! A filesystem-shaped view of iCloud Drive over native CloudKit.
//!
//! This is the abstraction the Linux frontends (FUSE mount, KIO worker, sync
//! daemon) build on, so each of those stays thin: they translate OS filesystem
//! calls into [`Drive`] calls and nothing more. The CloudKit wire details, PCS
//! decryption and MMCS transfers live below this layer.
//!
//! What works today: enumerating the folder tree and reading each node's
//! metadata (type, size, timestamps, parent, the content-asset handle, and the
//! PCS-encrypted name). File *content* (MMCS) and plaintext *names* (PCS) are
//! surfaced here but filled in as those capabilities land — a frontend can show
//! the tree now and gain names/content without changing shape.

#[cfg(feature = "pcs")]
use cloudkit::ChunkKey;
use cloudkit::proto::RecordIdentifier;
use cloudkit::{CloudKitError, CloudKitSession, DecodedRecord, DownloadedFile};

/// The Drive root folder's stable record name.
pub const ROOT: &str = "directory/root";

/// Whether a Drive node is a folder or a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Folder,
    File,
}

/// One iCloud Drive node, as the filesystem layer sees it.
///
/// `name` is the plaintext basename once PCS decryption is available; until then
/// `encrypted_name` carries the ciphertext and `name` is `None`, so a frontend
/// can fall back to the stable `id` for display.
#[derive(Debug, Clone)]
pub struct DriveEntry {
    /// The CloudKit record name — a stable handle (`directory/<uuid>` for
    /// folders, `documentContent/<uuid>` and similar for files). Usable as an
    /// inode key and for re-fetching the node.
    pub id: String,
    pub kind: EntryKind,
    /// Plaintext basename, once the PCS key is known; `None` while encrypted.
    pub name: Option<String>,
    /// `encryptedBasename` ciphertext — decrypts to `name` with the zone's PCS
    /// key (see [`pcs::decrypt_zone_value`]).
    pub encrypted_name: Option<Vec<u8>>,
    pub size: Option<u64>,
    pub birthtime: Option<u64>,
    pub mtime: Option<u64>,
    /// The parent folder's record name, when the record carries a `parent` ref.
    pub parent: Option<String>,
    /// True when the node has a `fileContent` asset (i.e. downloadable content).
    pub has_content: bool,
    /// The file extension, kept apart from the encrypted basename; [`DriveEntry::decrypt_name`]
    /// puts it back.
    pub extension: Option<String>,
    /// The file's `executable` flag.
    pub executable: bool,
    /// Whether the file may be changed.
    pub writable: bool,
    /// The record's `protectionInfo` DER — the per-record PCS protection that wraps
    /// the key the basename is encrypted under.
    pub protection_info: Option<Vec<u8>>,
}

impl DriveEntry {
    /// Decrypt this node's name from `encrypted_name` with the key of its record: the key
    /// its own `protection_info` wraps (`pcs` feature); the associated data is the field
    /// name, `encryptedBasename`. Returns `None` when there is no encrypted name. On success the plaintext can be stored back into
    /// [`DriveEntry::name`].
    #[cfg(feature = "pcs")]
    pub fn decrypt_name(&self, record_key: &[u8]) -> Option<Result<String, pcs::PcsError>> {
        let cryptotext = self.encrypted_name.as_ref()?;
        Some(
            pcs::decrypt_field(record_key, cryptotext, b"encryptedBasename").map(|plaintext| {
                let mut name = String::from_utf8_lossy(&plaintext).into_owned();
                if let Some(extension) = &self.extension {
                    name.push('.');
                    name.push_str(extension);
                }
                name
            }),
        )
    }

    fn from_record(record: &DecodedRecord) -> Self {
        let has_content = record
            .assets
            .iter()
            .any(|asset| asset.field_name == "fileContent");
        DriveEntry {
            id: record.record_name.clone(),
            kind: if record.is_folder() {
                EntryKind::Folder
            } else {
                EntryKind::File
            },
            name: None,
            encrypted_name: record.encrypted_basename.clone(),
            size: record.size,
            birthtime: record.birthtime,
            mtime: record.mtime,
            parent: record.parent.clone(),
            has_content,
            extension: record.extension.clone(),
            executable: record.executable,
            writable: record.writable,
            protection_info: record.protection_info.clone(),
        }
    }
}

/// A filesystem-shaped handle on one account's iCloud Drive.
///
/// Thin by design: it wraps a [`CloudKitSession`] already initialised for the
/// CloudDocs container and turns the record-oriented CloudKit API into
/// directory/metadata operations. Frontends hold one of these per mounted
/// account.
pub struct Drive<'adi, 'container> {
    session: CloudKitSession<'adi, 'container>,
}

impl<'adi, 'container> Drive<'adi, 'container> {
    /// Wrap a CloudKit session (built for [`cloudkit::CLOUD_DOCS`]).
    pub fn new(session: CloudKitSession<'adi, 'container>) -> Self {
        Drive { session }
    }

    /// The underlying CloudKit session, for operations not yet surfaced here.
    pub fn session(&self) -> &CloudKitSession<'adi, 'container> {
        &self.session
    }

    /// The root folder node (`directory/root`).
    pub async fn root(&self) -> Result<DriveEntry, CloudKitError> {
        let record = self.session.drive_root().await?;
        Ok(DriveEntry::from_record(&record))
    }

    /// Fetch one node by its record id, with its asset handles.
    pub async fn stat(&self, id: &str) -> Result<DriveEntry, CloudKitError> {
        let record = self
            .session
            .record_retrieve(RecordIdentifier::new(id, self.session.drive_zone()), true)
            .await?;
        Ok(DriveEntry::from_record(&record))
    }

    /// List the children of a folder, by its record id (`directory/root`,
    /// `directory/<uuid>`). Returns each child's metadata; names stay encrypted
    /// until PCS decryption is wired in.
    pub async fn list(&self, folder_id: &str) -> Result<Vec<DriveEntry>, CloudKitError> {
        let records = self.session.list_folder(folder_id).await?;
        Ok(records.iter().map(DriveEntry::from_record).collect())
    }

    /// Authorize the download of a file's content by its record id, or `None` when the node has
    /// none. Nothing is downloaded yet: see [`cloudkit::AuthorizedAsset::fetch`].
    pub async fn authorize(
        &self,
        file_id: &str,
    ) -> Result<Option<cloudkit::AuthorizedAsset>, CloudKitError> {
        self.session
            .authorize_file(
                RecordIdentifier::new(file_id, self.session.drive_zone()),
                "fileContent",
            )
            .await
    }

    /// Download a file's encrypted chunks by its record id (MMCS), or `None` when the node
    /// has no downloadable content. The chunk keys are wrapped by PCS keys: decrypt with
    /// [`DownloadedFile::decrypt`] and the key of the file's record.
    pub async fn download(
        &self,
        client: &reqwest::Client,
        file_id: &str,
    ) -> Result<Option<DownloadedFile>, CloudKitError> {
        self.session
            .download_file(
                client,
                RecordIdentifier::new(file_id, self.session.drive_zone()),
                "fileContent",
            )
            .await
    }
}

/// A file's content could not be decrypted.
#[cfg(feature = "pcs")]
#[derive(Debug, thiserror::Error)]
pub enum ContentError {
    #[error("the file's asset carries no key, or the record's key does not unwrap it")]
    NoAssetKey,
    #[error("the asset key does not open chunk {0}")]
    Chunk(usize),
    /// A chunk's own key is not unwrapped by the asset's key.
    #[error("the asset key does not unwrap the key of chunk {0}")]
    ChunkKey(usize),
}

/// The key of one asset, which opens each of its chunks. The asset's `protectionInfo` wraps it
/// under the key of its record ([`pcs::unwrap_object_key`]); it wraps every chunk's key
/// ([`pcs::unwrap_key`]). Unwrap it once and decrypt any chunks.
#[cfg(feature = "pcs")]
pub struct AssetKey(Vec<u8>);

#[cfg(feature = "pcs")]
impl AssetKey {
    /// `record_key` is the key of `asset`'s record (octagond's `RecordKey`).
    pub fn new(asset: &cloudkit::DecodedAsset, record_key: &[u8]) -> Result<Self, ContentError> {
        asset
            .protection_info
            .as_deref()
            .and_then(|wrapped| pcs::unwrap_object_key(record_key, wrapped).ok())
            .map(AssetKey)
            .ok_or(ContentError::NoAssetKey)
    }

    /// Decrypt one chunk. Every chunk is checked against its checksum, so a wrong key is an error
    /// rather than garbage. `ordinal` is only reported in the error.
    pub fn decrypt(
        &self,
        chunk: &cloudkit::EncryptedChunk,
        ordinal: usize,
    ) -> Result<Vec<u8>, ContentError> {
        let key = match &chunk.key {
            ChunkKey::Direct(key) => Some(*key),
            ChunkKey::Wrapped(wrapped) => pcs::unwrap_key(&self.0, wrapped)
                .ok()
                .and_then(|key| <[u8; 16]>::try_from(key).ok()),
        };
        let key = key.ok_or(ContentError::ChunkKey(ordinal))?;
        chunk
            .decrypt(&key)
            .map_err(|_| ContentError::Chunk(ordinal))
    }
}

/// The decrypted content of a downloaded file.
#[cfg(feature = "pcs")]
pub trait DecryptFile {
    /// Decrypt every chunk and join them. `record_key` is the key of `file.record`
    /// (octagond's `RecordKey`).
    fn decrypt(&self, record_key: &[u8]) -> Result<Vec<u8>, ContentError>;
}

#[cfg(feature = "pcs")]
impl DecryptFile for DownloadedFile {
    fn decrypt(&self, record_key: &[u8]) -> Result<Vec<u8>, ContentError> {
        let key = AssetKey::new(&self.asset, record_key)?;
        let mut content =
            Vec::with_capacity(self.chunks.iter().map(|chunk| chunk.data.len()).sum());
        for (ordinal, chunk) in self.chunks.iter().enumerate() {
            content.extend_from_slice(&key.decrypt(chunk, ordinal)?);
        }
        Ok(content)
    }
}

/// The `record/save` that creates a folder, as Apple's clients write it: a `structure` record
/// `directory/<uuid>` with its parent as a validating reference, the name encrypted under the
/// record's own key, the name's SHA-256 as `basehash`, and the times in seconds. Apple's own records also carry an
/// empty `countMetrics` list, which CloudKit refuses as a field type ("bad field type") when sent;
/// it is the server's to fill in.
#[cfg(feature = "pcs")]
pub fn new_folder_request(
    zone: cloudkit::proto::RecordZoneIdentifier,
    zone_tag: &str,
    parent: &str,
    name: &str,
    protection: &pcs::NewRecordProtection,
    uuid: &str,
    now: u64,
) -> cloudkit::proto::RecordSaveRequest {
    use cloudkit::proto::{
        Name, Record, RecordField, RecordFieldValue, RecordSaveRequest, Reference,
    };
    use sha2::{Digest, Sha256};
    let field = |name: &str, value: RecordFieldValue| RecordField {
        identifier: Some(Name {
            name: Some(name.to_string()),
        }),
        value: Some(value),
    };
    let integer = |value: u64| RecordFieldValue {
        type_pb: Some(7),
        signed_value: Some(value as i64),
        ..Default::default()
    };
    let id = RecordIdentifier::new(&format!("directory/{uuid}"), zone.clone());
    // The name's ciphertext is what PCS calls an encrypted-bytes value.
    let encrypted_name = pcs::encrypt_field(
        &protection.record_key,
        name.as_bytes(),
        b"encryptedBasename",
    );
    RecordSaveRequest {
        record: Some(Record {
            record_identifier: Some(id),
            type_pb: Some(Name {
                name: Some("structure".to_string()),
            }),
            record_field: vec![
                field(
                    "parent",
                    RecordFieldValue {
                        type_pb: Some(5),
                        reference_value: Some(Reference {
                            kind: Some(3),
                            record: Some(RecordIdentifier::new(parent, zone)),
                        }),
                        ..Default::default()
                    },
                ),
                field(
                    "basehash",
                    RecordFieldValue {
                        type_pb: Some(1),
                        bytes_value: Some(Sha256::digest(name.as_bytes()).to_vec()),
                        ..Default::default()
                    },
                ),
                field(
                    "encryptedBasename",
                    RecordFieldValue {
                        type_pb: Some(20),
                        bytes_value: Some(encrypted_name),
                        is_encrypted: Some(true),
                        ..Default::default()
                    },
                ),
                field("hiddenExt", integer(0)),
                field("birthtime", integer(now)),
                field("mtime", integer(now)),
            ],
            protection_info: Some(cloudkit::proto::ProtectionInfo {
                data: Some(protection.protection_info.clone()),
            }),
            ..Default::default()
        }),
        merge: Some(true),
        save_semantics: Some(2),
        zone_protection_info_tag: Some(zone_tag.to_string()),
        ..Default::default()
    }
}

/// A change to a record that exists: which of its fields change. An update names the record's own
/// protection and its tag, the zone's tag, and the first four bytes of the key id the fields are
/// encrypted with, and keeps every field it does not name.
#[cfg(feature = "pcs")]
pub struct Update<'a> {
    zone: cloudkit::proto::RecordZoneIdentifier,
    zone_tag: &'a str,
    record: &'a str,
    kind: &'a str,
    protection: &'a [u8],
    key: &'a [u8],
    fields: Vec<cloudkit::proto::RecordField>,
}

#[cfg(feature = "pcs")]
impl<'a> Update<'a> {
    /// An update of `record` (of record type `kind`: `structure` or `content`), whose
    /// `protection` and key were read with it.
    pub fn new(
        zone: cloudkit::proto::RecordZoneIdentifier,
        zone_tag: &'a str,
        record: &'a str,
        kind: &'a str,
        protection: &'a [u8],
        key: &'a [u8],
    ) -> Self {
        Update {
            zone,
            zone_tag,
            record,
            kind,
            protection,
            key,
            fields: Vec::new(),
        }
    }

    fn set(mut self, name: &str, value: cloudkit::proto::RecordFieldValue) -> Self {
        self.fields.push(cloudkit::proto::RecordField {
            identifier: Some(cloudkit::proto::Name {
                name: Some(name.to_string()),
            }),
            value: Some(value),
        });
        self
    }

    fn integer(value: u64) -> cloudkit::proto::RecordFieldValue {
        cloudkit::proto::RecordFieldValue {
            type_pb: Some(7),
            signed_value: Some(value as i64),
            ..Default::default()
        }
    }

    /// A new name: its hash and its encryption, and for a file the extension kept beside it.
    pub fn name(self, stem: &str, extension: Option<&str>) -> Self {
        use sha2::{Digest, Sha256};
        let encrypted = pcs::encrypt_field(self.key, stem.as_bytes(), b"encryptedBasename");
        let mut update = self
            .set(
                "basehash",
                cloudkit::proto::RecordFieldValue {
                    type_pb: Some(1),
                    bytes_value: Some(Sha256::digest(stem.as_bytes()).to_vec()),
                    ..Default::default()
                },
            )
            .set(
                "encryptedBasename",
                cloudkit::proto::RecordFieldValue {
                    type_pb: Some(20),
                    bytes_value: Some(encrypted),
                    is_encrypted: Some(true),
                    ..Default::default()
                },
            );
        if let Some(extension) = extension {
            update = update.set(
                "extension",
                cloudkit::proto::RecordFieldValue {
                    type_pb: Some(3),
                    string_value: Some(extension.as_bytes().to_vec()),
                    ..Default::default()
                },
            );
        }
        update
    }

    /// A new folder to be in.
    pub fn parent(self, parent: &str) -> Self {
        let reference = cloudkit::proto::RecordFieldValue {
            type_pb: Some(5),
            reference_value: Some(cloudkit::proto::Reference {
                kind: Some(3),
                record: Some(RecordIdentifier::new(parent, self.zone.clone())),
            }),
            ..Default::default()
        };
        self.set("parent", reference)
    }

    /// Put the node in the Trash folder `trash`, as Apple's clients do: only where the node is
    /// changes, plus where it came from (`restoreParent`, a reference of kind 2) and the path it
    /// had (`restorePath`, encrypted like a name), which Restore uses.
    pub fn trashed(self, trash: &str, from: &str, path: &str) -> Self {
        let origin = cloudkit::proto::RecordFieldValue {
            type_pb: Some(5),
            reference_value: Some(cloudkit::proto::Reference {
                kind: Some(2),
                record: Some(RecordIdentifier::new(from, self.zone.clone())),
            }),
            ..Default::default()
        };
        let path = cloudkit::proto::RecordFieldValue {
            type_pb: Some(20),
            bytes_value: Some(pcs::encrypt_field(
                self.key,
                path.as_bytes(),
                b"restorePath",
            )),
            is_encrypted: Some(true),
            ..Default::default()
        };
        self.parent(trash)
            .set("restoreParent", origin)
            .set("restorePath", path)
    }

    /// Take the node out of the Trash, into the folder `parent`. Only where it is changes: the
    /// server drops `restoreParent` and `restorePath` itself once the node leaves the Trash, and
    /// refuses (HTTP 503) a save that asks to delete them.
    pub fn restored(self, parent: &str) -> Self {
        self.parent(parent)
    }

    pub fn modified(self, now: u64) -> Self {
        self.set("mtime", Self::integer(now))
    }

    /// New content: the uploaded asset, with its key wrapped under this record's key, and the
    /// size.
    pub fn content(
        self,
        mut asset: cloudkit::proto::Asset,
        asset_key: &[u8],
        size: u64,
    ) -> Result<Self, pcs::PcsError> {
        asset.protection_info = Some(cloudkit::proto::ProtectionInfo {
            data: Some(pcs::wrap_object_key(self.key, asset_key)?),
        });
        Ok(self.set("size", Self::integer(size)).set(
            "fileContent",
            cloudkit::proto::RecordFieldValue {
                type_pb: Some(6),
                asset_value: Some(asset),
                ..Default::default()
            },
        ))
    }

    pub fn into_request(self) -> cloudkit::proto::RecordSaveRequest {
        cloudkit::proto::RecordSaveRequest {
            record: Some(cloudkit::proto::Record {
                record_identifier: Some(RecordIdentifier::new(self.record, self.zone)),
                type_pb: Some(cloudkit::proto::Name {
                    name: Some(self.kind.to_string()),
                }),
                record_field: self.fields,
                // CloudKit wants the record's own protection with a change, as well as its tag.
                protection_info: Some(cloudkit::proto::ProtectionInfo {
                    data: Some(self.protection.to_vec()),
                }),
                pcs_key: Some(pcs::pcs_key_id(self.key)[..4].to_vec()),
                ..Default::default()
            }),
            merge: Some(true),
            save_semantics: Some(3),
            zone_protection_info_tag: Some(self.zone_tag.to_string()),
            record_protection_info_tag: Some(pcs::protection_tag(self.protection)),
            ..Default::default()
        }
    }
}

/// What a new file is made of.
#[cfg(feature = "pcs")]
pub struct NewFile<'a> {
    pub zone: cloudkit::proto::RecordZoneIdentifier,
    pub zone_tag: &'a str,
    /// The folder's record name.
    pub parent: &'a str,
    /// The name without its extension, and the extension without its dot (empty for none).
    pub stem: &'a str,
    pub extension: &'a str,
    pub uuid: &'a str,
    pub size: u64,
    pub now: u64,
    pub structure_protection: &'a pcs::NewRecordProtection,
    pub content_protection: &'a pcs::NewRecordProtection,
    /// The content as MMCS took it ([`cloudkit::CloudKitSession::upload_asset`]), and the key
    /// its chunk keys are wrapped under.
    /// `None` for an empty file, which has no content to store.
    pub asset: Option<cloudkit::proto::Asset>,
    pub asset_key: [u8; 16],
}

/// The two `record/save`s that create a file, as Apple's clients write one: a `documentContent`
/// record that holds the data and a `documentStructure` record that places it in its folder, both
/// with the name encrypted under their own key and the name's stem hashed. Returns
/// `(content, structure)`; the content goes first so the entry is whole when it appears.
#[cfg(feature = "pcs")]
pub fn new_file_requests(
    file: &NewFile<'_>,
) -> Result<
    (
        cloudkit::proto::RecordSaveRequest,
        cloudkit::proto::RecordSaveRequest,
    ),
    pcs::PcsError,
> {
    use cloudkit::proto::{
        Name, ProtectionInfo, Record, RecordField, RecordFieldValue, RecordSaveRequest, Reference,
    };
    use sha2::{Digest, Sha256};
    let field = |name: &str, value: RecordFieldValue| RecordField {
        identifier: Some(Name {
            name: Some(name.to_string()),
        }),
        value: Some(value),
    };
    let integer = |value: u64| RecordFieldValue {
        type_pb: Some(7),
        signed_value: Some(value as i64),
        ..Default::default()
    };
    let text = |value: &str| RecordFieldValue {
        type_pb: Some(3),
        string_value: Some(value.as_bytes().to_vec()),
        ..Default::default()
    };
    let name_fields = |protection: &pcs::NewRecordProtection| {
        vec![
            field("extension", text(file.extension)),
            field(
                "basehash",
                RecordFieldValue {
                    type_pb: Some(1),
                    bytes_value: Some(Sha256::digest(file.stem.as_bytes()).to_vec()),
                    ..Default::default()
                },
            ),
            field(
                "encryptedBasename",
                RecordFieldValue {
                    type_pb: Some(20),
                    bytes_value: Some(pcs::encrypt_field(
                        &protection.record_key,
                        file.stem.as_bytes(),
                        b"encryptedBasename",
                    )),
                    is_encrypted: Some(true),
                    ..Default::default()
                },
            ),
        ]
    };
    let save = |record: String,
                kind: &str,
                fields: Vec<RecordField>,
                protection: &pcs::NewRecordProtection| RecordSaveRequest {
        record: Some(Record {
            record_identifier: Some(RecordIdentifier::new(&record, file.zone.clone())),
            type_pb: Some(Name {
                name: Some(kind.to_string()),
            }),
            record_field: fields,
            protection_info: Some(ProtectionInfo {
                data: Some(protection.protection_info.clone()),
            }),
            ..Default::default()
        }),
        merge: Some(true),
        save_semantics: Some(2),
        zone_protection_info_tag: Some(file.zone_tag.to_string()),
        ..Default::default()
    };

    let mut content_fields = name_fields(file.content_protection);
    content_fields.push(field("size", integer(file.size)));
    content_fields.push(field("mtime", integer(file.now)));
    if let Some(asset) = &file.asset {
        let mut asset = asset.clone();
        asset.protection_info = Some(ProtectionInfo {
            data: Some(pcs::wrap_object_key(
                &file.content_protection.record_key,
                &file.asset_key,
            )?),
        });
        content_fields.push(field(
            "fileContent",
            RecordFieldValue {
                type_pb: Some(6),
                asset_value: Some(asset),
                ..Default::default()
            },
        ));
    }
    let content = save(
        format!("documentContent/{}", file.uuid),
        "content",
        content_fields,
        file.content_protection,
    );

    let mut structure_fields = vec![field(
        "parent",
        RecordFieldValue {
            type_pb: Some(5),
            reference_value: Some(Reference {
                kind: Some(3),
                record: Some(RecordIdentifier::new(file.parent, file.zone.clone())),
            }),
            ..Default::default()
        },
    )];
    structure_fields.extend(name_fields(file.structure_protection));
    structure_fields.push(field("hiddenExt", integer(0)));
    structure_fields.push(field("birthtime", integer(file.now)));
    structure_fields.push(field("executable", integer(0)));
    structure_fields.push(field("writable", integer(1)));
    let structure = save(
        format!("documentStructure/{}", file.uuid),
        "structure",
        structure_fields,
        file.structure_protection,
    );
    Ok((content, structure))
}

#[cfg(all(test, feature = "pcs"))]
mod trash_tests {
    use super::*;

    #[test]
    fn a_trashed_node_names_the_trash_where_it_came_from_and_its_path() {
        let key = [7u8; 16];
        let request = Update::new(
            Default::default(),
            "zone-tag",
            "documentStructure/U1",
            "structure",
            &[1, 2, 3],
            &key,
        )
        .trashed("directory/TRASH", "directory/root", "Folder/a.txt")
        .into_request();
        let record = request.record.unwrap();
        let field = |name: &str| {
            record
                .record_field
                .iter()
                .find(|field| {
                    field.identifier.as_ref().and_then(|n| n.name.as_deref()) == Some(name)
                })
                .and_then(|field| field.value.clone())
                .unwrap_or_else(|| panic!("no {name}"))
        };
        let reference = |name: &str| {
            let reference = field(name).reference_value.unwrap();
            (
                reference.kind,
                reference.record.unwrap().name.unwrap().name.unwrap(),
            )
        };
        // Where it is now is a kind-3 reference, where it was a kind-2 one.
        assert_eq!(
            reference("parent"),
            (Some(3), "directory/TRASH".to_string())
        );
        assert_eq!(
            reference("restoreParent"),
            (Some(2), "directory/root".to_string())
        );
        let path = field("restorePath");
        assert_eq!(path.type_pb, Some(20));
        let plain = pcs::decrypt_field(&key, &path.bytes_value.unwrap(), b"restorePath").unwrap();
        assert_eq!(plain, b"Folder/a.txt");
        // Nothing else of the node changes.
        assert_eq!(record.record_field.len(), 3);
    }

    #[test]
    fn a_restored_node_changes_only_where_it_is() {
        let key = [7u8; 16];
        let request = Update::new(
            Default::default(),
            "zone-tag",
            "documentStructure/U1",
            "structure",
            &[1, 2, 3],
            &key,
        )
        .restored("directory/ORIGIN")
        .into_request();
        // The server forgets the restore fields itself; asking it to delete them is refused.
        assert!(request.fields_to_delete_if_exist_on_merge.is_empty());
        assert_eq!(request.record.unwrap().record_field.len(), 1);
    }
}
