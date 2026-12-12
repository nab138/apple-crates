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

use cloudkit::proto::RecordIdentifier;
use cloudkit::{CloudKitError, CloudKitSession, DecodedRecord};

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
    /// The record's `protectionInfo` DER — the per-record PCS protection that wraps
    /// the key the basename is encrypted under.
    pub protection_info: Option<Vec<u8>>,
}

impl DriveEntry {
    /// Decrypt this node's name from `encrypted_name` with the recovered zone
    /// key (see [`pcs::decrypt_zone_value`] for obtaining it; `pcs` feature). Returns
    /// `None` when there is no encrypted name. On success the plaintext can be
    /// stored back into [`DriveEntry::name`].
    #[cfg(feature = "pcs")]
    pub fn decrypt_name(&self, zone_key: &[u8]) -> Option<Result<String, pcs::PcsError>> {
        let cryptotext = self.encrypted_name.as_ref()?;
        Some(
            pcs::decrypt_field(zone_key, cryptotext, &[])
                .map(|plaintext| String::from_utf8_lossy(&plaintext).into_owned()),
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

    /// Download a file's raw content by its record id (MMCS). Returns the bytes —
    /// PCS-encrypted for CloudDocs, so decrypt with the record's key — or `None`
    /// when the node has no downloadable content.
    pub async fn read(
        &self,
        client: &reqwest::Client,
        file_id: &str,
    ) -> Result<Option<Vec<u8>>, CloudKitError> {
        self.session
            .download_file(
                client,
                RecordIdentifier::new(file_id, self.session.drive_zone()),
            )
            .await
    }
}
