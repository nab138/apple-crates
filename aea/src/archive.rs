use crate::error::Error;
use crate::header::Header;
use crate::key::Key;
use crate::schedule::{HeaderKey, derive};
use crate::segment::{Checksum, Compression};
use crate::source::{ReadAt, read_exact_at};
use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

const CACHED_SEGMENTS: usize = 4;

// Where one segment's stored bytes are, and what authenticates them.
struct Segment {
    cluster: u32,
    // Position inside its cluster, which is what the segment key is derived from.
    position: u32,
    offset: u64,
    stored: u32,
    plain: u32,
    mac: [u8; 32],
    checksum: Vec<u8>,
}

/// A decrypted view of an archive that decrypts a segment at a time, when it is read.
///
/// Opening reads and authenticates the cluster headers only (a few small reads for a 2 GB
/// archive) to build the segment index; no segment data is touched until `read_at`. The last few
/// decrypted segments are kept, so sequential and nearby reads cost one decryption per segment.
pub struct Archive<S: ReadAt> {
    source: S,
    header: Header,
    main_key: [u8; 32],
    length: u64,
    segment_size: u64,
    compression: Compression,
    checksum: Checksum,
    segments: Vec<Segment>,
    cache: Mutex<VecDeque<(usize, Arc<Vec<u8>>)>>,
}

impl<S: ReadAt> Archive<S> {
    /// Opens a profile 1 archive. Fails with `Error::Authentication` on a wrong key.
    pub fn open(source: S, key: &Key) -> Result<Archive<S>, Error> {
        let header: Header = Header::read(&source)?;
        if header.profile() != 1 {
            return Err(Error::UnsupportedProfile(header.profile()));
        }

        let mut position = header.body_offset();
        let mut salt = [0u8; 32];
        read_exact_at(&source, position, &mut salt)?;
        position += 32;
        let main_key: [u8; 32] = derive(key.as_ref(), &salt, "AEA_AMK", Some(header.profile_word));

        // The root header: its HMAC, 48 encrypted bytes, then the first cluster's HMAC.
        let mut root_block = [0u8; 32 + 48 + 32];
        read_exact_at(&source, position, &mut root_block)?;
        position += root_block.len() as u64;
        let root_key = HeaderKey::new(derive(&main_key, &[], "AEA_RHEK", None));
        let mut root: [u8; 48] = [0; 48];
        root.copy_from_slice(&root_block[32..80]);
        let mut cluster_mac: [u8; 32] = [0; 32];
        cluster_mac.copy_from_slice(&root_block[80..]);
        root_key.verify(
            &[&cluster_mac, &header.auth_data_bytes],
            &root,
            &root_block[..32],
            || String::from("The root header"),
        )?;
        root_key.decrypt(&mut root)?;

        let length = u64_at(&root, 0);
        let segment_size = u64::from(u32_at(&root, 16));
        let per_cluster = u32_at(&root, 20) as usize;
        let compression = Compression::from_byte(root[24])?;
        let checksum = Checksum::from_byte(root[25])?;
        if (segment_size == 0 || per_cluster == 0) && length > 0 {
            return Err(Error::Malformed("the root header has no segment geometry"));
        }

        let mut archive = Archive {
            source,
            header,
            main_key,
            length,
            segment_size,
            compression,
            checksum,
            segments: Vec::new(),
            cache: Mutex::new(VecDeque::new()),
        };
        archive.index_clusters(position, cluster_mac, per_cluster)?;
        Ok(archive)
    }

    /// The archive's prologue, as read when opening.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The decrypted size in bytes.
    pub fn len(&self) -> u64 {
        self.length
    }

    /// Whether the decrypted archive is empty.
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Reads decrypted bytes at `offset`, like `FileExt::read_at`: short only at the end.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut done = 0usize;
        while done < buf.len() && offset + (done as u64) < self.length {
            let at = offset + done as u64;
            let index =
                usize::try_from(at / self.segment_size).map_err(|_| io::ErrorKind::InvalidInput)?;
            let plain = self.segment(index)?;
            let inside = (at - index as u64 * self.segment_size) as usize;
            let count = (buf.len() - done).min(plain.len() - inside);
            buf[done..done + count].copy_from_slice(&plain[inside..inside + count]);
            done += count;
        }
        Ok(done)
    }

    // Walks the clusters, chaining each one's HMAC to the previous one, and records every
    // segment. The headers are all that's decrypted: a cluster's data is skipped by its sizes.
    fn index_clusters(
        &mut self,
        mut position: u64,
        mut cluster_mac: [u8; 32],
        per_cluster: usize,
    ) -> Result<(), Error> {
        let header_size = 8 + self.checksum.size();
        let mut produced = 0u64;
        let mut cluster = 0u32;
        while produced < self.length {
            let cluster_key: [u8; 32] = derive(&self.main_key, &[], "AEA_CK", Some(cluster));
            let header_key = HeaderKey::new(derive(&cluster_key, &[], "AEA_CHEK", None));
            let mut block = vec![0u8; header_size * per_cluster + 32 + 32 * per_cluster];
            read_exact_at(&self.source, position, &mut block)?;
            position += block.len() as u64;
            let (headers, rest) = block.split_at_mut(header_size * per_cluster);
            let (next_mac, segment_macs) = rest.split_at(32);
            header_key.verify(&[next_mac, segment_macs], headers, &cluster_mac, || {
                format!("Cluster {cluster}'s headers")
            })?;
            header_key.decrypt(headers)?;

            for slot in 0..per_cluster {
                let at = slot * header_size;
                let plain = u32_at(headers, at);
                let stored = u32_at(headers, at + 4);
                // A zero-sized segment is padding after the last real one.
                if plain != 0 && produced < self.length {
                    let mut mac = [0u8; 32];
                    mac.copy_from_slice(&segment_macs[slot * 32..slot * 32 + 32]);
                    let last = produced + u64::from(plain) == self.length;
                    if u64::from(plain) != self.segment_size && !last {
                        return Err(Error::Malformed("a segment other than the last is short"));
                    }
                    self.segments.push(Segment {
                        cluster,
                        position: slot as u32,
                        offset: position,
                        stored,
                        plain,
                        mac,
                        checksum: headers[at + 8..at + header_size].to_vec(),
                    });
                    produced += u64::from(plain);
                }
                position += u64::from(stored);
            }
            cluster_mac.copy_from_slice(next_mac);
            cluster += 1;
        }
        Ok(())
    }

    fn segment(&self, index: usize) -> Result<Arc<Vec<u8>>, Error> {
        let cached = {
            let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            cache
                .iter()
                .find(|(cached, _)| *cached == index)
                .map(|(_, plain)| plain.clone())
        };
        match cached {
            Some(plain) => Ok(plain),
            None => {
                let plain = Arc::new(self.decode(index)?);
                let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                if cache.len() == CACHED_SEGMENTS {
                    cache.pop_front();
                }
                cache.push_back((index, plain.clone()));
                Ok(plain)
            }
        }
    }

    fn decode(&self, index: usize) -> Result<Vec<u8>, Error> {
        let segment = self
            .segments
            .get(index)
            .ok_or(Error::Malformed("the archive ends before its stated size"))?;
        let mut data = vec![0u8; segment.stored as usize];
        read_exact_at(&self.source, segment.offset, &mut data)?;
        let cluster_key: [u8; 32] = derive(&self.main_key, &[], "AEA_CK", Some(segment.cluster));
        let key = HeaderKey::new(derive(&cluster_key, &[], "AEA_SK", Some(segment.position)));
        key.verify(&[], &data, &segment.mac, || {
            format!("Cluster {} segment {}", segment.cluster, segment.position)
        })?;
        key.decrypt(&mut data)?;
        let plain = self
            .compression
            .decompress(data, segment.plain as usize, index)?;
        self.checksum.verify(&plain, &segment.checksum, index)?;
        Ok(plain)
    }
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    let mut word = [0u8; 4];
    word.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(word)
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    let mut word = [0u8; 8];
    word.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(word)
}
