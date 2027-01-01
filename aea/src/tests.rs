use crate::schedule::{HeaderKey, derive};
use crate::segment::murmur64;
use crate::{Archive, Error, Key};
use sha2::{Digest, Sha256};

const KEY: [u8; 32] = [0x42; 32];

struct Layout {
    segment_size: usize,
    per_cluster: usize,
    compressed: bool,
    checksum: u8,
}

fn pattern(length: usize) -> Vec<u8> {
    // Compressible in runs, but different in every segment.
    (0..length)
        .map(|index| ((index / 7) ^ (index / 300)) as u8)
        .collect()
}

// The encryptor mirrors the format description in the reader, with the same primitives.
fn build(plain: &[u8], layout: &Layout) -> Vec<u8> {
    let mut auth_data = Vec::new();
    auth_data.extend(((4 + 2 + 1) as u32).to_le_bytes());
    auth_data.extend(b"k\0v");
    let profile_word = 1u32;
    let mut out = b"AEA1".to_vec();
    out.extend(profile_word.to_le_bytes());
    out.extend((auth_data.len() as u32).to_le_bytes());
    out.extend(&auth_data);

    let salt = [9u8; 32];
    out.extend(salt);
    let main_key: [u8; 32] = derive(&KEY, &salt, "AEA_AMK", Some(profile_word));

    let segments: Vec<&[u8]> = plain.chunks(layout.segment_size).collect();
    let clusters: Vec<&[&[u8]]> = segments.chunks(layout.per_cluster).collect();
    let checksum_size = match layout.checksum {
        0 => 0,
        1 => 8,
        _ => 32,
    };

    // Each cluster's HMAC covers the next one's, so they're built from the last backwards.
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    let mut cluster_macs: Vec<[u8; 32]> = Vec::new();
    let mut next_mac = [0u8; 32];
    for (cluster, group) in clusters.iter().enumerate().rev() {
        let cluster_key: [u8; 32] = derive(&main_key, &[], "AEA_CK", Some(cluster as u32));
        let header_key = HeaderKey::new(derive(&cluster_key, &[], "AEA_CHEK", None));
        let mut headers = Vec::new();
        let mut macs = Vec::new();
        let mut data = Vec::new();
        for slot in 0..layout.per_cluster {
            let segment_key =
                HeaderKey::new(derive(&cluster_key, &[], "AEA_SK", Some(slot as u32)));
            match group.get(slot) {
                Some(segment) => {
                    let mut stored: Vec<u8> = if layout.compressed {
                        let mut packed = Vec::new();
                        lzfse_rust::LzfseEncoder::default()
                            .encode_bytes(segment, &mut packed)
                            .expect("encodes");
                        if packed.len() < segment.len() {
                            packed
                        } else {
                            segment.to_vec()
                        }
                    } else {
                        segment.to_vec()
                    };
                    let checksum: Vec<u8> = match layout.checksum {
                        0 => vec![],
                        1 => murmur64(segment).to_le_bytes().to_vec(),
                        _ => Sha256::digest(segment).to_vec(),
                    };
                    segment_key.decrypt(&mut stored).expect("encrypts");
                    headers.extend((segment.len() as u32).to_le_bytes());
                    headers.extend((stored.len() as u32).to_le_bytes());
                    headers.extend(checksum);
                    macs.extend(segment_key.tag(&[], &stored).expect("tags"));
                    data.extend(stored);
                }
                None => {
                    headers.extend(vec![0u8; 8 + checksum_size]);
                    macs.extend([0u8; 32]);
                }
            }
        }
        header_key.decrypt(&mut headers).expect("encrypts");
        let mac = header_key.tag(&[&next_mac, &macs], &headers).expect("tags");
        let mut body = headers;
        body.extend(next_mac);
        body.extend(macs);
        body.extend(data);
        bodies.push(body);
        cluster_macs.push(mac);
        next_mac = mac;
    }

    let root_key = HeaderKey::new(derive(&main_key, &[], "AEA_RHEK", None));
    let mut root = Vec::new();
    root.extend((plain.len() as u64).to_le_bytes());
    root.extend(0u64.to_le_bytes());
    root.extend((layout.segment_size as u32).to_le_bytes());
    root.extend((layout.per_cluster as u32).to_le_bytes());
    root.push(if layout.compressed { b'e' } else { b'-' });
    root.push(layout.checksum);
    root.resize(48, 0);
    root_key.decrypt(&mut root).expect("encrypts");
    let first = cluster_macs.last().copied().unwrap_or([0; 32]);
    out.extend(root_key.tag(&[&first, &auth_data], &root).expect("tags"));
    out.extend(root);
    out.extend(first);
    for body in bodies.iter().rev() {
        out.extend(body);
    }
    out
}

fn key() -> Key {
    Key::from(KEY)
}

fn layouts() -> Vec<Layout> {
    let mut all = Vec::new();
    for compressed in [false, true] {
        for checksum in [0, 1, 2] {
            all.push(Layout {
                segment_size: 100,
                per_cluster: 3,
                compressed,
                checksum,
            });
        }
    }
    all
}

#[test]
fn reads_everything_back() {
    // 7 segments over 3 clusters, the last short and its cluster not full.
    let plain = pattern(650);
    for layout in layouts() {
        let archive = Archive::open(build(&plain, &layout), &key()).expect("opens");
        assert_eq!(archive.len(), 650);
        let mut all = vec![0u8; 700];
        assert_eq!(archive.read_at(0, &mut all).expect("reads"), 650);
        assert_eq!(&all[..650], &plain[..]);
    }
}

#[test]
fn reads_at_random_offsets() {
    let plain = pattern(650);
    for layout in layouts() {
        let archive = Archive::open(build(&plain, &layout), &key()).expect("opens");
        // Inside a segment, across a boundary, across a cluster boundary, in the short tail.
        for (offset, length) in [
            (5, 10),
            (95, 10),
            (290, 30),
            (199, 202),
            (600, 50),
            (640, 10),
            (0, 650),
            (649, 1),
        ] {
            let mut buf = vec![0u8; length];
            assert_eq!(archive.read_at(offset, &mut buf).expect("reads"), length);
            assert_eq!(buf, plain[offset as usize..offset as usize + length]);
        }
        // Past the end: short, then empty.
        let mut buf = [0u8; 40];
        assert_eq!(archive.read_at(630, &mut buf).expect("reads"), 20);
        assert_eq!(buf[..20], plain[630..]);
        assert_eq!(archive.read_at(650, &mut buf).expect("reads"), 0);
        assert_eq!(archive.read_at(10_000, &mut buf).expect("reads"), 0);
        // Backwards, after the cache has moved on.
        let mut buf = [0u8; 20];
        archive.read_at(3, &mut buf).expect("reads");
        assert_eq!(buf[..], plain[3..23]);
    }
}

#[test]
fn handles_whole_segments_and_empty_archives() {
    let layout = Layout {
        segment_size: 64,
        per_cluster: 2,
        compressed: true,
        checksum: 2,
    };
    let plain = pattern(256);
    let archive = Archive::open(build(&plain, &layout), &key()).expect("opens");
    let mut buf = vec![0u8; 256];
    assert_eq!(archive.read_at(0, &mut buf).expect("reads"), 256);
    assert_eq!(buf, plain);
    let empty = Archive::open(build(&[], &layout), &key()).expect("opens");
    assert!(empty.is_empty());
    assert_eq!(empty.read_at(0, &mut buf).expect("reads"), 0);
}

#[test]
fn rejects_wrong_key_and_damage() {
    let plain = pattern(650);
    let layout = Layout {
        segment_size: 100,
        per_cluster: 3,
        compressed: false,
        checksum: 2,
    };
    let bytes = build(&plain, &layout);
    assert!(matches!(
        Archive::open(bytes.clone(), &Key::from([1; 32])),
        Err(Error::Authentication(_))
    ));

    let mut damaged = bytes.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    let archive = Archive::open(damaged, &key()).expect("headers are intact");
    let mut buf = [0u8; 10];
    assert!(archive.read_at(640, &mut buf).is_err());
    assert_eq!(
        archive
            .read_at(0, &mut buf)
            .expect("other segments still read"),
        10
    );

    let truncated = bytes[..bytes.len() - 30].to_vec();
    let archive = Archive::open(truncated, &key()).expect("headers are intact");
    assert!(archive.read_at(640, &mut buf).is_err());
}

#[test]
fn rejects_other_profiles() {
    let layout = Layout {
        segment_size: 100,
        per_cluster: 3,
        compressed: false,
        checksum: 0,
    };
    let mut bytes = build(&pattern(10), &layout);
    bytes[4] = 5;
    assert!(matches!(
        Archive::open(bytes, &key()),
        Err(Error::UnsupportedProfile(5))
    ));
}

// The golden test on a real archive: AEA_FILE is the .dmg.aea, AEA_KEY its key (hex or base64).
// With AEA_KEY unset and the `fetch-key` feature on, the key comes from the archive's own
// key service URL, once.
#[cfg(feature = "fetch-key")]
fn real_key(file: &std::fs::File) -> Key {
    let header = crate::Header::read(file).expect("the prologue reads");
    println!(
        "profile {}, key service {:?}",
        header.profile(),
        header.wkms_url()
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let key = runtime
        .block_on(crate::fetch_key(&reqwest::Client::new(), &header))
        .expect("the key service answers");
    println!(
        "fetched a key, first byte present: {}",
        !key.as_ref().is_empty()
    );
    key
}

#[cfg(not(feature = "fetch-key"))]
fn real_key(_: &std::fs::File) -> Key {
    panic!("set AEA_KEY, or enable the fetch-key feature to fetch it")
}

#[test]
#[ignore = "needs AEA_FILE, and AEA_KEY or the fetch-key feature"]
fn real_archive() {
    use std::time::Instant;

    let path = std::env::var("AEA_FILE").expect("AEA_FILE names the .aea file");
    let file = std::fs::File::open(path).expect("the file opens");
    let key: Key = match std::env::var("AEA_KEY") {
        Ok(text) => text.parse().expect("a valid key"),
        Err(_) => real_key(&file),
    };
    let started = Instant::now();
    let archive = Archive::open(file, &key).expect("the archive opens");
    println!(
        "opened and indexed in {:?}, {} bytes decrypted",
        started.elapsed(),
        archive.len()
    );

    let mut first = [0u8; 4096];
    archive.read_at(0, &mut first).expect("reads");
    assert_eq!(&first[32..36], b"NXSB", "a raw APFS container");

    let length = archive.len();
    let mut buf = vec![0u8; 1 << 20];
    for offset in [
        0,
        1 << 20,
        length / 3,
        length / 2 + 12345,
        length - (1 << 20),
    ] {
        assert_eq!(archive.read_at(offset, &mut buf).expect("reads"), buf.len());
    }
    assert_eq!(archive.read_at(length - 100, &mut buf).expect("reads"), 100);
    assert_eq!(archive.read_at(length, &mut buf).expect("reads"), 0);

    let started = Instant::now();
    let mut total = 0u64;
    while total < 64 << 20 {
        total += archive.read_at(total, &mut buf).expect("reads") as u64;
    }
    let elapsed = started.elapsed();
    println!(
        "first 64 MiB sequentially in {elapsed:?} ({:.1} MiB/s)",
        64.0 / elapsed.as_secs_f64()
    );
}
