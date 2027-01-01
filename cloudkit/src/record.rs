use crate::message;
use crate::{CloudKitError, proto};
use quick_protobuf::BytesReader;

/// A pre-built HTTP request the server hands back inside a record response to
/// fetch one chunk of an asset's content (MMCS "approach A": the client replays
/// it verbatim). The request already carries every auth header, so no separate
/// `authorizeGet` call is needed.
#[derive(Debug, Clone)]
pub struct AssetRequest {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
}

impl AssetRequest {
    /// The full URL (`scheme://host:port/path`).
    pub fn url(&self) -> String {
        format!("{}://{}:{}{}", self.scheme, self.host, self.port, self.path)
    }

    /// The `content-byte-range` start from the path's query, for ordering chunks.
    pub fn range_start(&self) -> u64 {
        self.path
            .split("content-byte-range=")
            .nth(1)
            .and_then(|r| r.split('-').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    }
}

impl AssetRequest {
    /// An MMCS download request found by shape while scanning a response: a GET to an
    /// icloud-content host.
    pub(crate) fn from_message(message: proto::AssetDownloadRequest) -> Option<Self> {
        message
            .host
            .as_deref()
            .is_some_and(|host| host.contains("content"))
            .then(|| Self::from_container_message(message))
            .flatten()
    }

    /// The request of an MMCS container: a GET for a path on its storage host, which is not
    /// always an icloud-content one (chunks also live on S3 and Apple object storage).
    pub(crate) fn from_container_message(message: proto::AssetDownloadRequest) -> Option<Self> {
        let (host, method, path) = (message.host?, message.method?, message.path?);
        (method == "GET" && path.starts_with('/')).then(|| AssetRequest {
            scheme: message.scheme.unwrap_or_else(|| String::from("https")),
            host,
            port: message.port.map_or(443, |port| port as u16),
            method,
            path,
            headers: message
                .headers
                .into_iter()
                .filter_map(|header| {
                    Some((
                        header.name.filter(|name| !name.is_empty())?,
                        header.value.unwrap_or_default(),
                    ))
                })
                .collect(),
        })
    }
}

/// The length-delimited fields of `data`, up to the first malformed one.
fn nested_messages(data: &[u8]) -> Vec<&[u8]> {
    let mut reader = BytesReader::from_bytes(data);
    let mut out = Vec::new();
    while !reader.is_eof() {
        let field = reader.next_tag(data).and_then(|tag| match tag & 7 {
            2 => reader.read_bytes(data).map(|nested| out.push(nested)),
            _ => reader.read_unknown(data, tag),
        });
        if field.is_err() {
            break;
        }
    }
    out
}

/// Find every pre-built MMCS download request inside a response by walking its
/// protobuf tree. The requests are nested a few levels down and their position
/// varies, so this matches on shape rather than a fixed path.
pub fn find_asset_requests(response: &[u8]) -> Vec<AssetRequest> {
    let mut found = Vec::new();
    collect_asset_requests(response, &mut found, 0);
    found.sort_by_key(AssetRequest::range_start);
    found
}

fn collect_asset_requests(data: &[u8], out: &mut Vec<AssetRequest>, depth: usize) {
    if depth <= 8 {
        for nested in nested_messages(data) {
            match message::decode::<proto::AssetDownloadRequest>(nested)
                .ok()
                .and_then(AssetRequest::from_message)
            {
                Some(request) => out.push(request),
                None => collect_asset_requests(nested, out, depth + 1),
            }
        }
    }
}

/// An MMCS asset handle pulled from a record field. The field *content* is
/// fetched separately via MMCS; this is the metadata needed to do so. For
/// CloudDocs the content is PCS-encrypted (`has_protection_info`).
#[derive(Debug, Default, Clone)]
pub struct DecodedAsset {
    pub field_name: String,
    pub size: u64,
    /// MMCS content signature / item id — identifies the stored object.
    pub signature: Vec<u8>,
    /// MMCS download token — the authorization passed to `authorizeGet`.
    pub download_token: Vec<u8>,
    /// MMCS content host, e.g. `https://p154-content.icloud.com:443`.
    pub content_base_url: String,
    pub has_protection_info: bool,
    /// The asset's `protectionInfo` bytes: the asset key, wrapped by the record's key.
    pub protection_info: Option<Vec<u8>>,
    /// The signature of the file's reference object, when it has one.
    pub reference_signature: Option<Vec<u8>>,
}

impl DecodedAsset {
    /// Whether this asset carries the MMCS handles needed to download it via
    /// `authorizeGet` (Drive files), as opposed to the pre-built URLs the server
    /// returns inline for Photos / app metadata.
    pub fn is_downloadable(&self) -> bool {
        !self.signature.is_empty() && !self.content_base_url.is_empty()
    }

    fn from_message(field_name: &str, asset: proto::Asset) -> Self {
        DecodedAsset {
            field_name: field_name.to_string(),
            size: asset.size.unwrap_or_default(),
            signature: asset.signature.unwrap_or_default(),
            download_token: asset.download_token.unwrap_or_default(),
            content_base_url: asset.content_base_url.unwrap_or_default(),
            has_protection_info: asset.protection_info.is_some(),
            protection_info: asset.protection_info.and_then(|info| info.data),
            reference_signature: asset.reference_signature,
        }
    }
}

/// One decoded `CKDPRecord`. Field *values* are PCS-encrypted; this surfaces the
/// identity, type, the parent-folder reference, size/timestamps, the encrypted
/// basename (for later PCS decryption), the asset handles, and the record's
/// `protectionInfo`.
#[derive(Debug, Default, Clone)]
pub struct DecodedRecord {
    pub record_name: String,
    pub zone_name: String,
    pub record_type: String,
    /// The parent folder's record name, from the `parent` reference field.
    pub parent: Option<String>,
    /// `encryptedBasename` ciphertext (PCS). Decrypts to the file/folder name.
    pub encrypted_basename: Option<Vec<u8>>,
    pub size: Option<u64>,
    pub birthtime: Option<u64>,
    pub mtime: Option<u64>,
    pub has_protection_info: bool,
    /// The record's `protectionInfo` DER — the per-record PCS protection that
    /// wraps this record's field key.
    pub protection_info: Option<Vec<u8>>,
    /// The file extension, kept apart from the (encrypted) basename. `None` for a folder or a
    /// file without one.
    pub extension: Option<String>,
    /// The file's `executable` flag.
    pub executable: bool,
    /// Whether the file may be changed (`writable`); `true` when the record does not say.
    pub writable: bool,
    pub field_names: Vec<String>,
    /// Every field's value by name, for record types (like `tlkshare`) the
    /// Drive-specific fields above don't cover.
    pub fields: Vec<(String, proto::RecordFieldValue)>,
    pub assets: Vec<DecodedAsset>,
}

impl DecodedRecord {
    /// Whether this record is a folder (`structure`) rather than a file.
    pub fn is_folder(&self) -> bool {
        self.record_type == "structure"
    }

    /// A field's value by name.
    pub fn field(&self, name: &str) -> Option<&proto::RecordFieldValue> {
        self.fields
            .iter()
            .find(|(field_name, _)| field_name == name)
            .map(|(_, value)| value)
    }
}

impl From<proto::Record> for DecodedRecord {
    fn from(record: proto::Record) -> Self {
        let (record_name, zone_name) = record
            .record_identifier
            .map(|identifier| {
                (
                    identifier.name.and_then(|name| name.name),
                    identifier
                        .zone
                        .and_then(|zone| zone.zone)
                        .and_then(|zone| zone.name),
                )
            })
            .unwrap_or_default();
        let mut decoded = DecodedRecord {
            record_name: record_name.unwrap_or_default(),
            zone_name: zone_name.unwrap_or_default(),
            record_type: record
                .type_pb
                .and_then(|name| name.name)
                .unwrap_or_default(),
            has_protection_info: record.protection_info.is_some(),
            protection_info: record.protection_info.and_then(|info| info.data),
            writable: true,
            ..Default::default()
        };
        for field in record.record_field {
            let name = field.identifier.and_then(|identifier| identifier.name);
            if let (Some(name), Some(value)) = (name, field.value) {
                decoded.field_names.push(name.clone());
                match name.as_str() {
                    "encryptedBasename" => decoded.encrypted_basename = value.bytes_value.clone(),
                    "size" => decoded.size = value.signed_value.map(|number| number as u64),
                    "birthtime" => {
                        decoded.birthtime = value.signed_value.map(|number| number as u64)
                    }
                    "mtime" => decoded.mtime = value.signed_value.map(|number| number as u64),
                    "extension" => {
                        decoded.extension = value
                            .string_value
                            .as_deref()
                            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                            .filter(|extension| !extension.is_empty())
                    }
                    "executable" => decoded.executable = value.signed_value.unwrap_or(0) != 0,
                    "writable" => decoded.writable = value.signed_value.unwrap_or(1) != 0,
                    "parent" => {
                        decoded.parent = value
                            .reference_value
                            .clone()
                            .and_then(|reference| reference.record)
                            .and_then(|identifier| identifier.name)
                            .and_then(|name| name.name)
                    }
                    _ => (),
                }
                if let Some(asset) = value.asset_value.clone() {
                    decoded
                        .assets
                        .push(DecodedAsset::from_message(&name, asset));
                }
                decoded.fields.push((name, value));
            }
        }
        decoded
    }
}

/// A decoded iCloud Drive zone. The `protection_info` is the zone's PCS
/// `PCSShareProtection` DER — the input to the `pcs` crate for unwrapping the
/// zone key, which in turn decrypts the records' field values. It is present
/// whenever the zone is PCS-protected (CloudDocs always is).
#[derive(Debug, Default, Clone)]
pub struct DriveZone {
    pub zone_name: String,
    pub owner: String,
    pub protection_info: Option<Vec<u8>>,
}

/// Parse a `ResponseOperation` and surface an operation-level failure as an
/// error. CKDP's success code is 1; a response without a result is taken as a
/// success.
pub(crate) fn decode_response(
    response_operation: &[u8],
) -> Result<proto::ResponseOperation, CloudKitError> {
    let response: proto::ResponseOperation = message::decode(response_operation)?;
    match response.result.as_ref().and_then(|result| result.code) {
        None | Some(1) => Ok(response),
        Some(code) => Err(CloudKitError::Operation(
            response
                .result
                .and_then(|result| result.detail)
                .and_then(|detail| detail.message)
                .unwrap_or_else(|| format!("operation failed with code {code}")),
        )),
    }
}

/// Decode a `zone/retrieve` (op 201) response into [`DriveZone`]. The zone
/// carries its identifier and, in its metadata, the `ProtectionInfo` DER blob.
pub fn decode_zone_retrieve_response(
    response_operation: &[u8],
) -> Result<DriveZone, CloudKitError> {
    let zone = decode_response(response_operation)?
        .zone_retrieve_response
        .and_then(|response| response.zone)
        .ok_or(CloudKitError::EmptyResponse)?;
    let metadata = zone.metadata.unwrap_or_default();
    let identifier = metadata.zone.unwrap_or_default();
    let name_of = |identifier: Option<proto::Identifier>| {
        identifier
            .and_then(|identifier| identifier.name)
            .unwrap_or_default()
    };
    Ok(DriveZone {
        zone_name: name_of(identifier.zone),
        owner: name_of(identifier.owner),
        protection_info: metadata.protection_info.and_then(|info| info.data),
    })
}

/// Decode a `record/retrieve` (op 211) response into the record.
pub fn decode_record_retrieve_response(
    response_operation: &[u8],
) -> Result<DecodedRecord, CloudKitError> {
    decode_response(response_operation)?
        .record_retrieve_response
        .and_then(|response| response.record)
        .map(DecodedRecord::from)
        .ok_or(CloudKitError::EmptyResponse)
}

/// Decode a `record/save` (op 210) response into the record as the server now holds it.
pub fn decode_record_save_response(
    response_operation: &[u8],
) -> Result<DecodedRecord, CloudKitError> {
    decode_response(response_operation)?
        .record_save_response
        .and_then(|response| response.server_fields)
        .map(DecodedRecord::from)
        .ok_or(CloudKitError::EmptyResponse)
}

/// Decode an `asset/retrieve/token` (op 230) response.
pub fn decode_asset_upload_response(
    response_operation: &[u8],
) -> Result<proto::AssetUploadTokenRetrieveResponse, CloudKitError> {
    decode_response(response_operation)?
        .asset_upload_token_retrieve_response
        .ok_or(CloudKitError::EmptyResponse)
}

/// Decode a `ListRecordsInFolder` query (op 220) response into its child records.
pub fn decode_list_folder_response(
    response_operation: &[u8],
) -> Result<Vec<DecodedRecord>, CloudKitError> {
    Ok(decode_response(response_operation)?
        .query_retrieve_response
        .map(|response| response.results)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|result| result.record)
        .map(DecodedRecord::from)
        .collect())
}

/// The decoded result of a `record/sync` (op 213) call.
#[derive(Debug, Default, Clone)]
pub struct RecordChanges {
    pub records: Vec<DecodedRecord>,
    pub continuation_token: Option<Vec<u8>>,
}

/// Decode a `record/sync` (op 213) response into [`RecordChanges`].
pub fn decode_record_changes_response(
    response_operation: &[u8],
) -> Result<RecordChanges, CloudKitError> {
    let changes = decode_response(response_operation)?
        .record_retrieve_changes_response
        .unwrap_or_default();
    Ok(RecordChanges {
        records: changes
            .changes
            .into_iter()
            .filter_map(|change| match change.record {
                Some(record) => Some(DecodedRecord::from(record)),
                // A record deleted for good: only its name is left, and no type.
                None => change
                    .record_identifier
                    .and_then(|identifier| identifier.name)
                    .and_then(|name| name.name)
                    .map(|record_name| DecodedRecord {
                        record_name,
                        ..Default::default()
                    }),
            })
            .collect(),
        continuation_token: changes.sync_continuation_token,
    })
}

/// Pull a function's `serializedResult` out of a `code/invoke` response. An
/// operation-level error is surfaced; a response without a result is an error
/// naming what it did carry.
pub fn decode_function_invoke_response(
    response_operation: &[u8],
) -> Result<Vec<u8>, CloudKitError> {
    decode_response(response_operation)?
        .code_function_invoke_response
        .ok_or(CloudKitError::EmptyResponse)?
        .serialized_result
        .ok_or_else(|| {
            CloudKitError::Operation(String::from(
                "functionInvokeResponse had no serializedResult",
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(name: &str) -> Option<proto::Name> {
        Some(proto::Name {
            name: Some(name.to_string()),
        })
    }

    fn folder_record() -> proto::Record {
        proto::Record {
            record_identifier: Some(proto::RecordIdentifier::new(
                "directory/root",
                proto::RecordZoneIdentifier::cloud_docs("_user"),
            )),
            type_pb: name("structure"),
            record_field: vec![
                proto::RecordField {
                    identifier: name("encryptedBasename"),
                    value: Some(proto::RecordFieldValue {
                        bytes_value: Some(vec![1, 2, 3, 4]),
                        ..Default::default()
                    }),
                },
                proto::RecordField {
                    identifier: name("size"),
                    value: Some(proto::RecordFieldValue {
                        signed_value: Some(42),
                        ..Default::default()
                    }),
                },
                proto::RecordField {
                    identifier: name("parent"),
                    value: Some(proto::RecordFieldValue {
                        reference_value: Some(proto::Reference {
                            kind: Some(3),
                            record: Some(proto::RecordIdentifier::new(
                                "directory/up",
                                proto::RecordZoneIdentifier::cloud_docs("_user"),
                            )),
                        }),
                        ..Default::default()
                    }),
                },
                proto::RecordField {
                    identifier: name("content"),
                    value: Some(proto::RecordFieldValue {
                        asset_value: Some(proto::Asset {
                            signature: Some(vec![9]),
                            size: Some(7),
                            content_base_url: Some("https://p1-content.icloud.com:443".into()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                },
            ],
            protection_info: Some(proto::ProtectionInfo {
                data: Some(vec![9, 9]),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn decodes_a_folder_record() {
        let decoded = DecodedRecord::from(folder_record());
        assert_eq!(decoded.record_name, "directory/root");
        assert_eq!(decoded.zone_name, "com.apple.CloudDocs");
        assert!(decoded.is_folder());
        assert_eq!(decoded.encrypted_basename, Some(vec![1, 2, 3, 4]));
        assert_eq!(decoded.size, Some(42));
        assert_eq!(decoded.parent.as_deref(), Some("directory/up"));
        assert!(decoded.has_protection_info);
        assert_eq!(decoded.protection_info, Some(vec![9, 9]));
        assert_eq!(decoded.assets.len(), 1);
        assert!(decoded.assets[0].is_downloadable());
        assert_eq!(decoded.field("size").and_then(|v| v.signed_value), Some(42));
    }

    #[test]
    fn a_failed_operation_is_an_error_not_an_empty_response() {
        let response = message::encode(&proto::ResponseOperation {
            result: Some(proto::OperationResult {
                code: Some(3),
                detail: Some(proto::ResultDetail {
                    message: Some("Zone name not provided".into()),
                }),
            }),
            ..Default::default()
        });
        assert!(matches!(
            decode_record_retrieve_response(&response),
            Err(CloudKitError::Operation(text)) if text.contains("Zone name not provided")
        ));
    }

    #[test]
    fn decodes_a_record_retrieve_and_a_changes_response() {
        let retrieve = message::encode(&proto::ResponseOperation {
            record_retrieve_response: Some(proto::RecordRetrieveResponse {
                record: Some(folder_record()),
            }),
            ..Default::default()
        });
        assert_eq!(
            decode_record_retrieve_response(&retrieve)
                .unwrap()
                .record_name,
            "directory/root"
        );
        let changes = message::encode(&proto::ResponseOperation {
            record_retrieve_changes_response: Some(proto::RecordRetrieveChangesResponse {
                changes: vec![
                    proto::RecordChange {
                        record: Some(folder_record()),
                        ..Default::default()
                    },
                    // A deletion: the identifier and the type, no record.
                    proto::RecordChange {
                        record_identifier: Some(proto::RecordIdentifier::new(
                            "documentContent/U9",
                            proto::RecordZoneIdentifier::cloud_docs("_user"),
                        )),
                        type_pb: name("content"),
                        change_type: Some(3),
                        ..Default::default()
                    },
                ],
                sync_continuation_token: Some(vec![5]),
            }),
            ..Default::default()
        });
        let changes = decode_record_changes_response(&changes).unwrap();
        assert_eq!(changes.records.len(), 2);
        // The deletion is a record with a name and no type, which the daemon takes as a tombstone.
        assert_eq!(changes.records[1].record_name, "documentContent/U9");
        assert!(changes.records[1].record_type.is_empty());
        assert_eq!(changes.continuation_token, Some(vec![5]));
    }

    #[test]
    fn decodes_a_function_result_and_a_zone() {
        let invoke = message::encode(&proto::ResponseOperation {
            code_function_invoke_response: Some(proto::CodeFunctionInvokeResponse {
                serialized_result: Some(vec![1, 2]),
            }),
            ..Default::default()
        });
        assert_eq!(
            decode_function_invoke_response(&invoke).unwrap(),
            vec![1, 2]
        );

        let zone = message::encode(&proto::ResponseOperation {
            zone_retrieve_response: Some(proto::ZoneRetrieveResponse {
                zone: Some(proto::RecordZone {
                    metadata: Some(proto::ZoneMetadata {
                        zone: Some(proto::RecordZoneIdentifier::cloud_docs("_user")),
                        protection_info: Some(proto::ProtectionInfo {
                            data: Some(vec![7]),
                        }),
                    }),
                }),
            }),
            ..Default::default()
        });
        let zone = decode_zone_retrieve_response(&zone).unwrap();
        assert_eq!(zone.zone_name, "com.apple.CloudDocs");
        assert_eq!(zone.owner, "_user");
        assert_eq!(zone.protection_info, Some(vec![7]));
    }

    #[test]
    fn finds_a_prebuilt_download_request_nested_in_a_response() {
        let download = |range: &str| proto::AssetDownloadRequest {
            host: Some("p1-content.icloud.com".into()),
            port: Some(443),
            method: Some("GET".into()),
            path: Some(format!("/a?content-byte-range={range}")),
            scheme: Some("https".into()),
            headers: vec![proto::NamedHeader {
                name: Some("authorization".into()),
                value: Some("x".into()),
            }],
        };
        // Two chunks, nested a few levels down and out of order.
        let mut outer = Vec::new();
        for request in [download("100-199"), download("0-99")] {
            let nested = message::encode(&request);
            // Wrap each request as field 6 of a parent message, then again as field 1.
            let mut parent = vec![0x32];
            parent.push(nested.len() as u8);
            parent.extend_from_slice(&nested);
            outer.push(0x0a);
            outer.push(parent.len() as u8);
            outer.extend_from_slice(&parent);
        }
        let found = find_asset_requests(&outer);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].range_start(), 0);
        assert_eq!(found[1].range_start(), 100);
        assert_eq!(
            found[0].url(),
            "https://p1-content.icloud.com:443/a?content-byte-range=0-99"
        );
        assert_eq!(
            found[0].headers,
            [("authorization".to_string(), "x".to_string())]
        );
    }
}
