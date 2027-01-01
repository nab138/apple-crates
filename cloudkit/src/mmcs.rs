//! The chunks of an MMCS file. A `record/retrieve` that asks for assets carries, bundled in
//! its header, the `authorizeGet` response for each asset: the containers (one pre-signed
//! HTTP request each) and, per chunk, its checksum, key, size and offset in its container.
//! A file is its chunks in the order of its reference. Every chunk is encrypted on its own;
//! its checksum is `prefix ‖ sha256(sha256(plaintext))[..20]`, which tells a right key from a
//! wrong one.

use crate::{AssetRequest, CloudKitError, message, proto};
use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use quick_protobuf::BytesReader;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// How a chunk's key is carried. Scheme 1 is the AES-128 key itself; scheme 2 is that key
/// wrapped (AES key wrap) by a PCS key, which only the caller can supply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkKey {
    Direct([u8; 16]),
    Wrapped([u8; 24]),
}

impl ChunkKey {
    fn parse(bytes: &[u8]) -> Result<Self, CloudKitError> {
        match bytes {
            [1, key @ ..] if key.len() == 16 => Ok(ChunkKey::Direct(key.try_into().unwrap())),
            [2, key @ ..] if key.len() == 24 => Ok(ChunkKey::Wrapped(key.try_into().unwrap())),
            _ => Err(CloudKitError::Mmcs(
                "a chunk key has an unknown scheme".into(),
            )),
        }
    }
}

#[derive(Debug, Error)]
pub enum ChunkError {
    #[error("the decrypted chunk does not match its checksum")]
    Checksum,
}

/// One chunk as downloaded, still encrypted.
#[derive(Clone, Debug)]
pub struct EncryptedChunk {
    pub checksum: Vec<u8>,
    pub key: ChunkKey,
    pub data: Vec<u8>,
}

impl EncryptedChunk {
    /// Decrypt the chunk with its AES-128 `key` (AES-CFB128, zero IV) and check the result
    /// against the chunk's checksum, so a wrong key is an error rather than garbage.
    pub fn decrypt(&self, key: &[u8; 16]) -> Result<Vec<u8>, ChunkError> {
        let plaintext = cfb128_decrypt(key, &self.data);
        let digest = Sha256::digest(Sha256::digest(&plaintext));
        if self.checksum.len() == 21 && self.checksum[1..] == digest[..20] {
            Ok(plaintext)
        } else {
            Err(ChunkError::Checksum)
        }
    }
}

/// AES-128 in CFB with a 128-bit feedback block and a zero IV, decrypting.
fn cfb128_decrypt(key: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(key.into());
    let mut previous = [0u8; 16];
    let mut plaintext = Vec::with_capacity(data.len());
    for block in data.chunks(16) {
        let mut keystream = aes::Block::from(previous);
        cipher.encrypt_block(&mut keystream);
        plaintext.extend(block.iter().zip(keystream.iter()).map(|(c, k)| c ^ k));
        if block.len() == 16 {
            previous.copy_from_slice(block);
        }
    }
    plaintext
}

struct ChunkInfo {
    checksum: Vec<u8>,
    key: ChunkKey,
    size: usize,
    offset: usize,
}

struct Container {
    request: AssetRequest,
    chunks: Vec<ChunkInfo>,
}

/// A downloaded file: its record, the asset holding the content, and the content's chunks in
/// order, still encrypted. The chunk keys, the asset's `protection_info` and the record's
/// `protection_info` are wrapped by PCS keys the caller holds.
pub struct DownloadedFile {
    pub record: crate::DecodedRecord,
    pub asset: crate::DecodedAsset,
    pub chunks: Vec<EncryptedChunk>,
}

/// Where one chunk of a file lies, and what opens it.
#[derive(Clone, Debug)]
pub struct ChunkRef {
    pub checksum: Vec<u8>,
    pub key: ChunkKey,
    /// The chunk's size in bytes; encryption does not change it, so it is also its plaintext size.
    pub size: usize,
    /// The container that holds it, and its offset in that container.
    pub container: usize,
    pub offset: usize,
}

/// An asset ready to download: the record, the asset, and where each chunk is. Nothing has been
/// downloaded; [`AuthorizedAsset::fetch`] gets chunks, any subset, so a read of a byte range
/// costs only the chunks it overlaps. The requests are pre-signed and expire, so keep one only
/// for a short while and authorize again when a fetch is refused.
pub struct AuthorizedAsset {
    pub record: crate::DecodedRecord,
    pub asset: crate::DecodedAsset,
    file: AuthorizedFile,
}

impl AuthorizedAsset {
    pub(crate) fn new(
        record: crate::DecodedRecord,
        asset: crate::DecodedAsset,
        file: AuthorizedFile,
    ) -> Self {
        AuthorizedAsset {
            record,
            asset,
            file,
        }
    }

    pub fn chunk_count(&self) -> usize {
        self.file.order.len()
    }

    /// Where a chunk lies, for an error message: its container's own range and its offset.
    pub fn describe(&self, ordinal: usize) -> String {
        let Some(chunk) = self.chunk(ordinal) else {
            return "no such chunk".into();
        };
        let container = &self.file.containers[chunk.container];
        let range = container
            .request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("range"))
            .map_or("none", |(_, value)| value.as_str());
        format!(
            "container {} of {} (range {range}), offset {}, size {}",
            chunk.container,
            self.file.containers.len(),
            chunk.offset,
            chunk.size
        )
    }

    /// The chunk with this ordinal in the file.
    pub fn chunk(&self, ordinal: usize) -> Option<ChunkRef> {
        let &(container, index) = self.file.order.get(ordinal)?;
        let info = &self.file.containers[container].chunks[index];
        Some(ChunkRef {
            checksum: info.checksum.clone(),
            key: info.key.clone(),
            size: info.size,
            container,
            offset: info.offset,
        })
    }

    /// The sum of the chunks' sizes.
    pub fn size(&self) -> u64 {
        (0..self.chunk_count())
            .filter_map(|ordinal| self.chunk(ordinal))
            .map(|chunk| chunk.size as u64)
            .sum()
    }

    /// Download the chunks with these ordinals (in the order given). Each container is asked for
    /// the byte range covering only the wanted chunks in it.
    pub async fn fetch(
        &self,
        client: &reqwest::Client,
        ordinals: &[usize],
    ) -> Result<Vec<EncryptedChunk>, CloudKitError> {
        let mut wanted: std::collections::BTreeMap<usize, (usize, usize)> = Default::default();
        for &ordinal in ordinals {
            let chunk = self
                .chunk(ordinal)
                .ok_or_else(|| CloudKitError::Mmcs("a chunk ordinal is out of range".into()))?;
            let span = wanted.entry(chunk.container).or_insert((usize::MAX, 0));
            span.0 = span.0.min(chunk.offset);
            span.1 = span.1.max(chunk.offset + chunk.size);
        }
        let mut bodies: std::collections::HashMap<usize, (usize, Vec<u8>)> = Default::default();
        for (&container, &(start, end)) in &wanted {
            let request = &self.file.containers[container].request;
            let body = crate::CloudKitSession::fetch_range(client, request, start, end).await?;
            bodies.insert(container, (start, body));
        }
        ordinals
            .iter()
            .map(|&ordinal| {
                let chunk = self.chunk(ordinal).expect("the ordinal was checked above");
                let (start, body) = &bodies[&chunk.container];
                let from = chunk.offset - start;
                let data = body.get(from..from + chunk.size).ok_or_else(|| {
                    CloudKitError::Mmcs("a chunk lies outside its container".into())
                })?;
                Ok(EncryptedChunk {
                    checksum: chunk.checksum,
                    key: chunk.key,
                    data: data.to_vec(),
                })
            })
            .collect()
    }
}

/// An asset's authorized download: its containers and the chunks of the file in order.
pub struct AuthorizedFile {
    containers: Vec<Container>,
    /// `(container, chunk)` per chunk of the file, in file order.
    order: Vec<(usize, usize)>,
}

enum Field<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

/// The top-level fields of a protobuf message that are numbers or byte strings.
fn fields(data: &[u8]) -> Result<Vec<(u32, Field<'_>)>, CloudKitError> {
    let mut reader = BytesReader::from_bytes(data);
    let mut out = Vec::new();
    while !reader.is_eof() {
        let tag = reader.next_tag(data)?;
        match tag & 7 {
            0 => out.push((tag >> 3, Field::Varint(reader.read_uint64(data)?))),
            2 => out.push((tag >> 3, Field::Bytes(reader.read_bytes(data)?))),
            _ => reader.read_unknown(data, tag)?,
        }
    }
    Ok(out)
}

fn bytes<'a>(fields: &[(u32, Field<'a>)], number: u32) -> Option<&'a [u8]> {
    fields.iter().find_map(|(field, value)| match value {
        Field::Bytes(bytes) if *field == number => Some(*bytes),
        _ => None,
    })
}

fn varint(fields: &[(u32, Field<'_>)], number: u32) -> u64 {
    fields
        .iter()
        .find_map(|(field, value)| match value {
            Field::Varint(value) if *field == number => Some(*value),
            _ => None,
        })
        .unwrap_or_default()
}

fn all<'a, 'b>(fields: &'b [(u32, Field<'a>)], number: u32) -> impl Iterator<Item = &'a [u8]> + 'b {
    fields.iter().filter_map(move |(field, value)| match value {
        Field::Bytes(bytes) if *field == number => Some(*bytes),
        _ => None,
    })
}

impl AuthorizedFile {
    /// The authorized download of the asset whose content signature is `signature`, from the
    /// raw `record/retrieve` response operation, or `None` when the response bundles none.
    pub fn from_response(response: &[u8], signature: &[u8]) -> Result<Option<Self>, CloudKitError> {
        let top = fields(response)?;
        // The response header (field 4) bundles one `authorizeGet` response per asset.
        let Some(header) = bytes(&top, 4) else {
            return Ok(None);
        };
        let header = fields(header)?;
        for bundled in all(&header, 1) {
            let bundled = fields(bundled)?;
            let Some(body) = bytes(&bundled, 2) else {
                continue;
            };
            if let Some(file) = Self::from_body(body, signature)? {
                return Ok(Some(file));
            }
        }
        Ok(None)
    }

    /// Read one `AuthorizeGetResponse` body, keeping the file with `signature`.
    fn from_body(body: &[u8], signature: &[u8]) -> Result<Option<Self>, CloudKitError> {
        let body = fields(body)?;
        let Some(files) = bytes(&body, 1) else {
            return Ok(None);
        };
        let files = fields(files)?;
        let mut containers = Vec::new();
        for container in all(&files, 1) {
            let container = fields(container)?;
            let request = bytes(&container, 1)
                .ok_or_else(|| CloudKitError::Mmcs("a container carries no request".into()))?;
            let request = message::decode::<proto::AssetDownloadRequest>(request)?;
            let described = format!(
                "{} {}",
                request.method.as_deref().unwrap_or("?"),
                request.host.as_deref().unwrap_or("?")
            );
            let request = AssetRequest::from_container_message(request).ok_or_else(|| {
                CloudKitError::Mmcs(format!(
                    "a container's request is not a download: {described}"
                ))
            })?;
            let mut chunks = Vec::new();
            for wrapper in all(&container, 5) {
                let wrapper = fields(wrapper)?;
                let Some(meta) = bytes(&wrapper, 1) else {
                    continue;
                };
                let meta = fields(meta)?;
                chunks.push(ChunkInfo {
                    checksum: bytes(&meta, 1).unwrap_or_default().to_vec(),
                    key: ChunkKey::parse(bytes(&meta, 2).unwrap_or_default())?,
                    size: varint(&meta, 3) as usize,
                    offset: varint(&meta, 4) as usize,
                });
            }
            containers.push(Container { request, chunks });
        }
        for reference in all(&files, 2) {
            let reference = fields(reference)?;
            if bytes(&reference, 1) != Some(signature) {
                continue;
            }
            let mut order = Vec::new();
            for chunk in all(&reference, 2) {
                let chunk = fields(chunk)?;
                let (container, index) = (varint(&chunk, 1) as usize, varint(&chunk, 2) as usize);
                if containers
                    .get(container)
                    .is_none_or(|container| index >= container.chunks.len())
                {
                    return Err(CloudKitError::Mmcs(
                        "a chunk reference is out of range".into(),
                    ));
                }
                order.push((container, index));
            }
            return Ok(Some(AuthorizedFile { containers, order }));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chunk_decrypts_only_under_the_key_its_checksum_names() {
        let key = [7u8; 16];
        let plaintext = b"the contents of a small chunk, longer than one block".to_vec();
        // Encrypt with the CFB feedback the other way round.
        let cipher = Aes128::new((&key).into());
        let mut previous = [0u8; 16];
        let mut data = Vec::new();
        for block in plaintext.chunks(16) {
            let mut keystream = aes::Block::from(previous);
            cipher.encrypt_block(&mut keystream);
            let encrypted: Vec<u8> = block
                .iter()
                .zip(keystream.iter())
                .map(|(p, k)| p ^ k)
                .collect();
            if encrypted.len() == 16 {
                previous.copy_from_slice(&encrypted);
            }
            data.extend(encrypted);
        }
        let digest = Sha256::digest(Sha256::digest(&plaintext));
        let mut checksum = vec![0x81];
        checksum.extend_from_slice(&digest[..20]);
        let chunk = EncryptedChunk {
            checksum,
            key: ChunkKey::Direct(key),
            data,
        };
        assert_eq!(chunk.decrypt(&key).unwrap(), plaintext);
        assert!(matches!(chunk.decrypt(&[8; 16]), Err(ChunkError::Checksum)));
    }

    #[test]
    fn chunk_keys_are_told_apart_by_their_scheme() {
        let mut direct = vec![1];
        direct.extend([3u8; 16]);
        assert_eq!(ChunkKey::parse(&direct).unwrap(), ChunkKey::Direct([3; 16]));
        let mut wrapped = vec![2];
        wrapped.extend([4u8; 24]);
        assert_eq!(
            ChunkKey::parse(&wrapped).unwrap(),
            ChunkKey::Wrapped([4; 24])
        );
        assert!(ChunkKey::parse(&[9, 1, 2]).is_err());
    }
}
