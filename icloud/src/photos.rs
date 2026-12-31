//! A filesystem-shaped handle on one account's iCloud Photos library: the originals of the
//! `PrimarySync` zone, their (PCS-encrypted) file names and creation dates, and the
//! download of an original's content.

use cloudkit::proto::{RecordFieldValue, RecordIdentifier};
use cloudkit::{CloudKitError, CloudKitSession, DecodedRecord, DownloadedFile};
use std::collections::HashMap;

/// The zone of the main library.
pub const LIBRARY_ZONE: &str = "PrimarySync";

/// How many records one `record/sync` asks for.
const PAGE: i32 = 400;

/// One photo or video of the library: its `CPLMaster` record, which holds the original.
#[derive(Debug, Clone, Default)]
pub struct Photo {
    /// The master's record name.
    pub id: String,
    /// `filenameEnc` ciphertext (PCS). Decrypts to the original file name.
    pub encrypted_filename: Option<Vec<u8>>,
    /// When the picture was taken (`originalCreationDate`), in seconds since the epoch.
    pub created: Option<u64>,
    /// The size of the original in bytes (`resOriginalFileSize`).
    pub size: Option<u64>,
    /// The record's `protectionInfo` DER, wrapped to an identity of the zone.
    pub protection_info: Option<Vec<u8>>,
    /// When the picture was added to the library (`importDate`), in seconds since the epoch.
    pub added: Option<u64>,
    /// The original's pixel size.
    pub width: Option<u32>,
    pub height: Option<u32>,
}

fn number(record: &DecodedRecord, name: &str) -> Option<i64> {
    field(record, name)?.signed_value
}

/// Seconds between the Unix epoch and Apple's reference date, 2001-01-01.
const APPLE_EPOCH: f64 = 978_307_200.0;

/// A date field in seconds since the Unix epoch. Photos stores them as seconds since Apple's
/// reference date.
fn date(record: &DecodedRecord, name: &str) -> Option<u64> {
    let since_reference = field(record, name)?.date_value.as_ref()?.time?;
    let seconds = since_reference + APPLE_EPOCH;
    (seconds >= 0.0).then_some(seconds as u64)
}

fn field<'a>(record: &'a DecodedRecord, name: &str) -> Option<&'a RecordFieldValue> {
    record
        .fields
        .iter()
        .find(|(field, _)| field == name)
        .map(|(_, value)| value)
}

impl Photo {
    /// The photo a `CPLMaster` record describes, when it holds an original to download.
    pub fn from_record(record: &DecodedRecord) -> Option<Self> {
        if record.record_type != "CPLMaster"
            || !record
                .assets
                .iter()
                .any(|asset| asset.field_name == "resOriginalRes")
        {
            return None;
        }
        Some(Photo {
            id: record.record_name.clone(),
            encrypted_filename: field(record, "filenameEnc").and_then(|v| v.bytes_value.clone()),
            created: date(record, "originalCreationDate"),
            size: number(record, "resOriginalFileSize").and_then(|size| u64::try_from(size).ok()),
            protection_info: record.protection_info.clone(),
            added: date(record, "importDate"),
            width: number(record, "resOriginalWidth").and_then(|v| u32::try_from(v).ok()),
            height: number(record, "resOriginalHeight").and_then(|v| u32::try_from(v).ok()),
        })
    }

    /// Decrypt the original file name with the key of this photo's record (`pcs` feature).
    /// Returns `None` when there is no encrypted name.
    #[cfg(feature = "pcs")]
    pub fn decrypt_filename(&self, record_key: &[u8]) -> Option<Result<String, pcs::PcsError>> {
        let cryptotext = self.encrypted_filename.as_ref()?;
        Some(
            pcs::decrypt_field(record_key, cryptotext, b"filenameEnc")
                .map(|plaintext| String::from_utf8_lossy(&plaintext).into_owned()),
        )
    }
}

/// The Photos library of one account, over a [`CloudKitSession`] on the Photos container.
pub struct Photos<'adi, 'container> {
    session: CloudKitSession<'adi, 'container>,
}

impl<'adi, 'container> Photos<'adi, 'container> {
    pub fn new(session: CloudKitSession<'adi, 'container>) -> Self {
        Photos { session }
    }

    pub fn session(&self) -> &CloudKitSession<'adi, 'container> {
        &self.session
    }

    /// Every original of the library, read through `record/sync` page by page. `progress` is
    /// told how many records were read so far, since a large library takes many requests.
    pub async fn photos(
        &self,
        mut progress: impl FnMut(usize),
    ) -> Result<Vec<Photo>, CloudKitError> {
        let zone = self.session.named_zone(LIBRARY_ZONE);
        let mut photos: HashMap<String, Photo> = HashMap::new();
        let mut order = Vec::new();
        let (mut token, mut read) = (None, 0);
        loop {
            let changes = self
                .session
                .record_changes_in_zone(zone.clone(), Some(PAGE), token)
                .await?;
            read += changes.records.len();
            progress(read);
            for photo in changes.records.iter().filter_map(Photo::from_record) {
                if photos.insert(photo.id.clone(), photo.clone()).is_none() {
                    order.push(photo.id);
                }
            }
            token = changes.continuation_token;
            if token.is_none() || changes.records.is_empty() {
                break;
            }
        }
        Ok(order
            .into_iter()
            .filter_map(|id| photos.remove(&id))
            .collect())
    }

    /// Authorize the download of a photo's original, by its record name, or `None` when the
    /// record holds none. Nothing is downloaded yet: see [`cloudkit::AuthorizedAsset::fetch`].
    pub async fn authorize(
        &self,
        id: &str,
    ) -> Result<Option<cloudkit::AuthorizedAsset>, CloudKitError> {
        self.session
            .authorize_file(
                RecordIdentifier::new(id, self.session.named_zone(LIBRARY_ZONE)),
                "resOriginalRes",
            )
            .await
    }

    /// Download the encrypted chunks of a photo's original, by its record name, or `None`
    /// when the record holds none. Decrypt with [`DecryptFile`](crate::DecryptFile).
    pub async fn download(
        &self,
        client: &reqwest::Client,
        id: &str,
    ) -> Result<Option<DownloadedFile>, CloudKitError> {
        self.session
            .download_file(
                client,
                RecordIdentifier::new(id, self.session.named_zone(LIBRARY_ZONE)),
                "resOriginalRes",
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudkit::DecodedAsset;
    use cloudkit::proto::Date;

    fn record(created: f64, with_original: bool) -> DecodedRecord {
        let mut record = DecodedRecord {
            record_name: "master".into(),
            record_type: "CPLMaster".into(),
            fields: vec![
                (
                    "originalCreationDate".into(),
                    RecordFieldValue {
                        date_value: Some(Date {
                            time: Some(created),
                        }),
                        ..Default::default()
                    },
                ),
                (
                    "resOriginalFileSize".into(),
                    RecordFieldValue {
                        signed_value: Some(1234),
                        ..Default::default()
                    },
                ),
            ],
            ..Default::default()
        };
        if with_original {
            record.assets.push(DecodedAsset {
                field_name: "resOriginalRes".into(),
                ..Default::default()
            });
        }
        record
    }

    #[test]
    fn a_master_with_an_original_is_a_photo_dated_from_apples_reference_date() {
        // 619 490 621 s after 2001-01-01 is 2020-08-19.
        let photo = Photo::from_record(&record(619_490_621.5, true)).unwrap();
        assert_eq!(photo.id, "master");
        assert_eq!(photo.size, Some(1234));
        assert_eq!(photo.created, Some(1_597_797_821));
    }

    #[test]
    fn a_record_without_an_original_or_of_another_type_is_not_a_photo() {
        assert!(Photo::from_record(&record(1.0, false)).is_none());
        let mut asset = record(1.0, true);
        asset.record_type = "CPLAsset".into();
        assert!(Photo::from_record(&asset).is_none());
    }
}
