//! Uploading an asset's content to MMCS: cut it into 5 MiB chunks, sign and encrypt each, ask
//! CloudKit to authorize the put, send each target its chunks, and collect the receipt that goes
//! in the record's asset field.
//!
//! This follows the order Apple's clients use, as Rustpush's `upload_asset` and `put_mmcs` show it.
//! The content is held in memory for now.

use crate::mmcs_put::{self as mmcs, mod_AuthorizePut::mod_PutData};
use crate::{CloudKitError, CloudKitSession, proto};
use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use md5::Md5;
use quick_protobuf::{BytesReader, MessageRead, MessageWrite, Writer};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// MMCS cuts content into chunks of this size.
pub const CHUNK_SIZE: usize = 5 * 1024 * 1024;
/// Names the content signature's kind: the first byte of a file's signature (a chunk's is this
/// with the top bit set).
const SIGNATURE_PREFIX: u8 = 0x01;

/// The signature of a file's reference object: `[0x01]` and the SHA-1 of its key.
pub fn reference_signature(key: &[u8]) -> [u8; 21] {
    let mut signature = [0u8; 21];
    signature[0] = SIGNATURE_PREFIX;
    signature[1..].copy_from_slice(&Sha1::digest(key));
    signature
}

/// The asset of a file with no content. Apple's clients still save a `fileContent` (the record
/// type requires it) but ask MMCS for nothing: the asset names the empty content's signature,
/// has no chunks and so no upload receipt.
pub fn empty_asset(record: proto::RecordIdentifier, reference: [u8; 21]) -> proto::Asset {
    proto::Asset {
        signature: Some(prepare_upload(&[]).signature),
        size: Some(0),
        record_id: Some(record),
        reference_signature: Some(reference.to_vec()),
        ..Default::default()
    }
}

/// One chunk of content, signed and ready to encrypt.
pub struct PreparedChunk {
    /// `[0x81][first 20 bytes of the double SHA-256 of the plaintext]`.
    pub id: [u8; 21],
    pub range: std::ops::Range<usize>,
    /// The chunk's key. It comes from the plaintext (the two halves of its SHA-256 XORed) so equal
    /// content gets an equal key and MMCS can store it once.
    pub key: [u8; 16],
}

/// Content cut into chunks and signed.
pub struct PreparedUpload {
    /// `[0x01][SHA-1 of the salt and the content]`: what names the file to MMCS.
    pub signature: Vec<u8>,
    pub length: usize,
    pub chunks: Vec<PreparedChunk>,
}

/// Cut `content` into chunks and sign them.
pub fn prepare_upload(content: &[u8]) -> PreparedUpload {
    let mut total = Sha1::new();
    total.update(b"com.apple.XattrObjectSalt\0com.apple.DataObjectSalt\0");
    total.update(content);
    let mut signature = vec![SIGNATURE_PREFIX];
    signature.extend_from_slice(&total.finalize());
    let chunks = content
        .chunks(CHUNK_SIZE)
        .scan(0usize, |start, chunk| {
            let range = *start..*start + chunk.len();
            *start += chunk.len();
            let digest = Sha256::digest(chunk);
            let mut key = [0u8; 16];
            for (index, byte) in key.iter_mut().enumerate() {
                *byte = digest[index] ^ digest[index + 16];
            }
            let mut id = [0u8; 21];
            id[0] = SIGNATURE_PREFIX | 0x80;
            id[1..].copy_from_slice(&Sha256::digest(digest)[..20]);
            Some(PreparedChunk { id, range, key })
        })
        .collect();
    PreparedUpload {
        signature,
        length: content.len(),
        chunks,
    }
}

/// AES-128 in CFB with a 128-bit feedback block and a zero IV, encrypting: how MMCS chunks are
/// stored (the reverse of the reading side's decryption).
fn cfb128_encrypt(key: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(key.into());
    let mut previous = [0u8; 16];
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks(16) {
        let mut keystream = aes::Block::from(previous);
        cipher.encrypt_block(&mut keystream);
        let encrypted: Vec<u8> = block
            .iter()
            .zip(keystream.iter())
            .map(|(plain, key)| plain ^ key)
            .collect();
        if encrypted.len() == 16 {
            previous.copy_from_slice(&encrypted);
        }
        out.extend(encrypted);
    }
    out
}

/// The wire form of a protobuf message.
fn encode<M: MessageWrite>(message: &M) -> Vec<u8> {
    let mut out = Vec::new();
    message
        .write_message(&mut Writer::new(&mut out))
        .expect("a message encodes to memory");
    out
}

fn decode<'a, M: MessageRead<'a>>(bytes: &'a [u8]) -> Result<M, CloudKitError> {
    M::from_reader(&mut BytesReader::from_bytes(bytes), bytes)
        .map_err(|error| CloudKitError::Mmcs(format!("an MMCS reply does not decode: {error}")))
}

/// The `AuthorizePut` that CloudKit forwards to MMCS. `wrap_key` turns a chunk's key into what
/// goes in the key field (the key under the asset's key, for PCS-protected content).
pub fn authorize_body(
    upload: &PreparedUpload,
    reference: Option<[u8; 21]>,
    wrap_key: impl Fn(&[u8; 16]) -> Vec<u8>,
) -> Vec<u8> {
    encode(&mmcs::AuthorizePut {
        data: vec![mmcs::mod_AuthorizePut::PutData {
            sig: upload.signature.clone(),
            token: Some(String::new()),
            chunks: upload
                .chunks
                .iter()
                .map(|chunk| mod_PutData::Chunk {
                    sig: chunk.id.to_vec(),
                    encryption_key: Some(wrap_key(&chunk.key)),
                    size: (chunk.range.end - chunk.range.start) as u32,
                })
                .collect(),
            ford_sig: reference.map(|signature| signature.to_vec()),
            ford_desc: None,
            // As the Windows client states it: content-defined chunking.
            footer: mod_PutData::Footer {
                chunk_count: upload.chunks.len() as u32,
                f102: None,
                f103: Some(1),
                f104: None,
                profile_type: "kCKProfileTypeRabin".to_string(),
            },
        }],
        f3: 81,
    })
}

/// The headers MMCS wants on the authorization CloudKit forwards.
fn authorize_headers(client_info: &str) -> Vec<proto::NamedHeader> {
    [
        ("x-apple-mmcs-proto-version", "5.0"),
        (
            "x-apple-mmcs-plist-sha256",
            "fvj0Y/Ybu1pq0r4NxXw3eP51exujUkEAd7LllbkTdK8=",
        ),
        ("x-apple-mmcs-plist-version", "v1.0"),
        ("x-mme-client-info", client_info),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .map(|(name, value)| proto::NamedHeader {
        name: Some(name),
        value: Some(value),
    })
    .collect()
}

/// The identifiers an operation carries, which MMCS expects again on the calls that follow it:
/// a UUID for the operation and 16 hex digits for its group, as the Windows client writes them.
pub struct OperationIds {
    pub operation: String,
    pub group: String,
}

impl OperationIds {
    pub fn new() -> Self {
        let group = uuid::Uuid::new_v4().simple().to_string().to_uppercase();
        OperationIds {
            operation: uuid::Uuid::new_v4().to_string(),
            group: group[..16].to_string(),
        }
    }

    pub fn headers(&self) -> Vec<(&'static str, String)> {
        vec![
            ("X-Apple-Operation-ID", self.operation.clone()),
            ("X-Apple-Operation-Group-ID", self.group.clone()),
        ]
    }
}

impl Default for OperationIds {
    fn default() -> Self {
        Self::new()
    }
}

/// What an upload gave back: the asset field's value, without its protection (the caller wraps
/// the asset key to the record's key and sets that).
pub struct UploadedAsset {
    pub asset: proto::Asset,
}

impl<'adi, 'container> CloudKitSession<'adi, 'container> {
    /// `asset/retrieve/token` (op 230): where to send content, from the authorization.
    pub async fn asset_upload_token(
        &self,
        request: proto::AssetUploadTokenRetrieveRequest,
        operation: &OperationIds,
    ) -> Result<proto::AssetUploadTokenRetrieveResponse, CloudKitError> {
        let raw = self
            .post_operations_with(
                &self.client_base,
                "asset/retrieve/token",
                vec![crate::RequestBody::AssetUploadToken(request)],
                &operation.headers(),
            )
            .await?
            .into_iter()
            .next()
            .ok_or(CloudKitError::EmptyResponse)?;
        crate::decode_asset_upload_response(&raw)
    }

    /// Upload `content` as the asset `field` of the record `record` (of type `record_type`).
    /// `wrap_key` turns each chunk's key into what MMCS stores beside it.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_asset(
        &self,
        client: &reqwest::Client,
        record: proto::RecordIdentifier,
        record_type: &str,
        field: &str,
        content: &[u8],
        reference: Option<[u8; 21]>,
        wrap_key: impl Fn(&[u8; 16]) -> Vec<u8>,
    ) -> Result<UploadedAsset, CloudKitError> {
        let prepared = prepare_upload(content);
        // MMCS is told this device is CloudKit's daemon, as cloudd would say it.
        let client_info = self
            .account_http_session
            .device()
            .server_friendly_description(
                &grandslam::bundle_information::BundleInformation {
                    bundle_name: "CloudKitDaemon",
                    bundle_identifier: "com.apple.cloudkit.CloudKitDaemon",
                    bundle_version: "1970",
                },
                &grandslam::bundle_information::BundleInformation {
                    bundle_name: "cloudd",
                    bundle_identifier: "com.apple.cloudd",
                    bundle_version: "1970",
                },
            );
        let request = proto::AssetUploadTokenRetrieveRequest {
            asset_upload: vec![proto::AssetUpload {
                record: Some(record.clone()),
                record_type: Some(proto::Name {
                    name: Some(record_type.to_string()),
                }),
                asset: Some(proto::AssetUploadAsset {
                    name: Some(proto::AssetUploadName {
                        name: Some(field.to_string()),
                    }),
                    data: Some(proto::AssetUploadData {
                        sig: Some(prepared.signature.clone()),
                        size: Some(prepared.length as u32),
                        associated_record: Some(record.clone()),
                        ford_sig: reference.map(|signature| signature.to_vec()),
                        ..Default::default()
                    }),
                }),
            }],
            header: authorize_headers(&client_info),
            authorize_put: Some(authorize_body(&prepared, reference, &wrap_key)),
            unk1: Some(1),
        };
        let operation = OperationIds::new();
        let response = self.asset_upload_token(request, &operation).await?;
        let info = response
            .asset_info
            .into_iter()
            .next()
            .and_then(|info| info.asset)
            .ok_or_else(|| CloudKitError::Mmcs("no upload target came back".into()))?;
        let (host, container, dsid) = (
            info.host.unwrap_or_default(),
            info.container.unwrap_or_default(),
            info.dsid.unwrap_or_default(),
        );
        let authorization = response
            .upload_info
            .ok_or_else(|| CloudKitError::Mmcs("no upload authorization came back".into()))?;
        let receipts = self
            .put_chunks(
                client,
                &format!("{host}/{container}"),
                &dsid,
                &client_info,
                &authorization,
                &operation,
                record
                    .zone
                    .as_ref()
                    .and_then(|zone| zone.zone.as_ref())
                    .and_then(|identifier| identifier.name.as_deref())
                    .unwrap_or_default(),
                content,
                &prepared,
            )
            .await?;
        let receipt = receipts
            .get(&prepared.signature)
            .cloned()
            .ok_or_else(|| CloudKitError::Mmcs("MMCS gave no receipt for the upload".into()))?;
        Ok(UploadedAsset {
            asset: proto::Asset {
                signature: Some(prepared.signature),
                size: Some(prepared.length as u64),
                record_id: Some(record),
                upload_receipt: Some(receipt),
                reference_signature: reference.map(|signature| signature.to_vec()),
                ..Default::default()
            },
        })
    }

    /// Send every target its chunks and gather the receipts, by file signature.
    #[allow(clippy::too_many_arguments)]
    async fn put_chunks(
        &self,
        client: &reqwest::Client,
        url: &str,
        dsid: &str,
        client_info: &str,
        authorization: &[u8],
        operation: &OperationIds,
        zone_name: &str,
        content: &[u8],
        prepared: &PreparedUpload,
    ) -> Result<HashMap<Vec<u8>, String>, CloudKitError> {
        let response: mmcs::AuthorizePutResponse = decode(authorization)?;
        let mut receipts: HashMap<Vec<u8>, String> = HashMap::new();
        // Content MMCS already holds comes with its receipt.
        for state in &response.current_states {
            if let Some(receipt) = &state.receipt {
                receipts.insert(state.signature.clone(), receipt.clone());
            }
        }
        let by_id: HashMap<&[u8], &PreparedChunk> = prepared
            .chunks
            .iter()
            .map(|chunk| (chunk.id.as_slice(), chunk))
            .collect();
        for target in &response.targets {
            let mut body = Vec::new();
            let mut length = 0usize;
            for wanted in &target.chunks {
                let id = wanted
                    .chunk_id
                    .as_deref()
                    .ok_or_else(|| CloudKitError::Mmcs("a target names no chunk".into()))?;
                let chunk = by_id.get(id).ok_or_else(|| {
                    CloudKitError::Mmcs("a target wants a chunk that was not prepared".into())
                })?;
                length += chunk.range.len();
                body.extend(cfb128_encrypt(&chunk.key, &content[chunk.range.clone()]));
            }
            let md5 = Md5::digest(&body).to_vec();
            let request = &target.request;
            let at_edge = request.headers.iter().any(|header| {
                header.name == "x-apple-put-complete-at-edge-version" && header.value == "2"
            });
            let target_url = format!(
                "{}://{}:{}{}",
                request.scheme, request.domain, request.port, request.path
            );
            let body_len = body.len();
            let started = std::time::Instant::now();
            let mut put = client.put(&target_url).header(
                "x-apple-request-uuid",
                uuid::Uuid::new_v4().to_string().to_uppercase(),
            );
            for header in &request.headers {
                // The length is the stream's, and finishes at the edge with a footer.
                if header.name == "Host" || (header.name == "Content-Length" && at_edge) {
                    continue;
                }
                put = put.header(header.name.as_str(), header.value.as_str());
            }
            if at_edge {
                let footer = encode(&mmcs::PutFooter {
                    md5_sum: md5,
                    confirm_data: response.confirm_data.clone(),
                });
                body.extend((footer.len() as u32).to_be_bytes());
                body.extend(footer);
                let sent = put.body(body).send().await?;
                if !sent.status().is_success() {
                    return Err(CloudKitError::Mmcs(format!(
                        "MMCS refused the upload: {}",
                        sent.status()
                    )));
                }
                continue;
            }
            let sent = put.body(body).send().await?;
            let status = sent.status();
            let header = |name: &str| {
                sent.headers()
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .map(String::from)
            };
            let (etag, edge_info) = (header("ETag"), header("x-apple-edge-info"));
            let _ = sent.bytes().await?;
            let elapsed = started.elapsed().as_millis();
            if !status.is_success() {
                return Err(CloudKitError::Mmcs(format!(
                    "MMCS refused the upload: {status}"
                )));
            }
            // What the storage vendor answered, as the client reports it (the quoted ETag is how
            // MMCS matches the MD5).
            let metric = |n: &str, v: String| mmcs::mod_ConfirmResponse::mod_Request::Metric {
                n: n.to_string(),
                v,
            };
            let mut vendor_headers = Vec::new();
            if let Some(etag) = etag {
                vendor_headers.push(metric("Etag", etag));
            }
            if let Some(info) = edge_info {
                vendor_headers.push(metric("x-apple-edge-info", info));
            }
            let confirmation = encode(&mmcs::ConfirmResponse {
                inner: vec![mmcs::mod_ConfirmResponse::Request {
                    url: target_url,
                    status: status.as_u16() as u32,
                    edge_info: vendor_headers,
                    upload_md5: Some(md5),
                    metrics: vec![
                        metric("contentlength.bytes", body_len.to_string()),
                        metric("vendor.request.qos", "fg".to_string()),
                        metric("vendor.nameresolution.millis", "0".to_string()),
                        metric("vendor.roundtrip.millis", elapsed.to_string()),
                    ],
                    metrics2: vec![
                        metric("cachingServer.used", "false".to_string()),
                        metric("chunking.time.millis", "0".to_string()),
                    ],
                    token: target.cl_auth_p2.clone(),
                    f13: Some(0),
                }],
                confirm_data: response.confirm_data.clone(),
            });
            let database = match self.container.database {
                crate::Database::Private => "Private",
                crate::Database::Shared => "Shared",
                crate::Database::Public => "Public",
            };
            let complete = client
                .post(format!("{url}/putComplete"))
                .header("Accept", "application/vnd.com.apple.me.ubchunk+protobuf")
                .header(
                    "Content-Type",
                    "application/vnd.com.apple.me.ubchunk+protobuf",
                )
                .header("x-apple-mmcs-proto-version", "5.0")
                .header("x-mme-client-info", client_info)
                .header("x-apple-mmcs-dataclass", "com.apple.Dataclass.CloudKit")
                .header("x-apple-mmcs-plist-version", "v1.0")
                .header(
                    "x-apple-mmcs-plist-sha256",
                    "fvj0Y/Ybu1pq0r4NxXw3eP51exujUkEAd7LllbkTdK8=",
                )
                .header("x-apple-mme-dsid", dsid)
                .header(
                    "x-apple-mmcs-auth",
                    format!("{} {} {}", target.cl_auth_p1, length, target.cl_auth_p2),
                )
                .header("x-cloudkit-zones", zone_name)
                .header("X-CloudKit-Environment", "production")
                .header("x-cloudkit-container", self.container.identifier)
                .header("X-CloudKit-DatabaseScope", database)
                .header("X-CloudKit-App-BundleID", self.container.bundle_id)
                // The operation that authorized the upload, named again.
                .header("X-Apple-Operation-ID", &operation.operation)
                .header("X-Apple-Operation-Group-ID", &operation.group)
                .header(
                    "x-apple-request-uuid",
                    uuid::Uuid::new_v4().to_string().to_uppercase(),
                )
                .body(confirmation)
                .send()
                .await?;
            if !complete.status().is_success() {
                return Err(CloudKitError::Mmcs(format!(
                    "MMCS refused to complete the upload: {}",
                    complete.status()
                )));
            }
            let body = complete.bytes().await?;
            let done: mmcs::PutCompleteResponse = decode(&body)?;
            for finished in done.finished {
                receipts.insert(finished.signature, finished.receipt);
            }
        }
        Ok(receipts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_file_has_a_signature_and_no_receipt() {
        let record = proto::RecordIdentifier::new("documentContent/X", Default::default());
        let asset = empty_asset(record, reference_signature(&[7; 16]));
        // Captured from Apple's own client saving an empty file.
        let signature: String = asset
            .signature
            .as_deref()
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(signature, "016d9c593d8fc735a2c4c2aeb8d3131c9f02277b07");
        assert_eq!(asset.size, Some(0));
        assert!(asset.upload_receipt.is_none());
        assert_eq!(asset.reference_signature.map(|s| s.len()), Some(21));
    }

    #[test]
    fn content_is_cut_at_five_mebibytes_and_each_chunk_is_signed() {
        let content = vec![7u8; CHUNK_SIZE + 10];
        let prepared = prepare_upload(&content);
        assert_eq!(prepared.chunks.len(), 2);
        assert_eq!(prepared.chunks[0].range, 0..CHUNK_SIZE);
        assert_eq!(prepared.chunks[1].range, CHUNK_SIZE..CHUNK_SIZE + 10);
        assert_eq!(prepared.chunks[0].id[0], 0x81);
        assert_eq!(prepared.signature[0], 0x01);
        assert_eq!(prepared.signature.len(), 21);
        // Equal content, equal signature and key.
        let again = prepare_upload(&content);
        assert_eq!(prepared.signature, again.signature);
        assert_eq!(prepared.chunks[1].key, again.chunks[1].key);
    }

    #[test]
    fn a_chunk_decrypts_to_what_was_prepared_under_its_own_signature() {
        // The reading side's check: the plaintext's double SHA-256 matches the chunk id.
        let content = b"a small file for the round trip".to_vec();
        let prepared = prepare_upload(&content);
        let chunk = &prepared.chunks[0];
        let sealed = cfb128_encrypt(&chunk.key, &content[chunk.range.clone()]);
        let encrypted = crate::EncryptedChunk {
            checksum: chunk.id.to_vec(),
            key: crate::ChunkKey::Direct(chunk.key),
            data: sealed,
        };
        assert_eq!(encrypted.decrypt(&chunk.key).unwrap(), content);
    }

    #[test]
    fn the_authorization_names_every_chunk_with_its_wrapped_key() {
        let content = vec![1u8; CHUNK_SIZE + 1];
        let prepared = prepare_upload(&content);
        let body = authorize_body(&prepared, None, |key| {
            let mut wrapped = vec![2u8];
            wrapped.extend_from_slice(key);
            wrapped
        });
        let decoded: mmcs::AuthorizePut = decode(&body).unwrap();
        assert_eq!(decoded.data.len(), 1);
        assert_eq!(decoded.data[0].chunks.len(), 2);
        assert_eq!(
            decoded.data[0].chunks[0].encryption_key.as_ref().unwrap()[0],
            2
        );
        assert_eq!(decoded.data[0].footer.chunk_count, 2);
        assert_eq!(decoded.f3, 81);
    }
}
