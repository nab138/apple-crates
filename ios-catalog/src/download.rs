//! Downloading a restore image: resumable, and checked.
//!
//! An interrupted download carries on from where it stopped (it is kept as `<name>.part`), and
//! the file only gets its name once its size and SHA-1 are what Apple's catalog says.

use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use thiserror::Error;

/// What the finished file has to be.
#[derive(Clone, Debug, Default)]
pub struct Expected {
    pub size: Option<u64>,
    /// In hexadecimal, in either case.
    pub sha1: Option<String>,
    /// In hexadecimal, in either case.
    pub sha256: Option<String>,
}

/// How far a download is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub downloaded: u64,
    /// What the server says the file is, when it says.
    pub total: Option<u64>,
}

#[derive(Debug, Error)]
pub enum DownloadError {
    #[error("Cannot download {url}: {source}")]
    Network { url: String, source: reqwest::Error },
    #[error("{url} answered {status}")]
    Status { url: String, status: u16 },
    #[error("Cannot write {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path} is {actual} bytes, and should be {expected}")]
    Size {
        path: PathBuf,
        actual: u64,
        expected: u64,
    },
    #[error(
        "{path} is not what is expected: its {algorithm} is {actual}, and should be {expected}"
    )]
    Checksum {
        algorithm: &'static str,
        path: PathBuf,
        actual: String,
        expected: String,
    },
}

/// The size the server gives for `url`, when it gives one: what a file must be when nothing else
/// says. Give `client` a connect and a read timeout: a silent server must not stall this.
pub async fn remote_size(
    client: &reqwest::Client,
    url: &str,
) -> Result<Option<u64>, DownloadError> {
    let network = |source| DownloadError::Network {
        url: url.to_string(),
        source,
    };
    let response = client.head(url).send().await.map_err(network)?;
    if !response.status().is_success() {
        return Err(DownloadError::Status {
            url: url.to_string(),
            status: response.status().as_u16(),
        });
    }
    // A HEAD reply has no body, so reqwest's own length is not the file's.
    Ok(response
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok()?.parse().ok())
        .filter(|length| *length > 0))
}

/// Download `url` to `destination`, carrying on from an earlier attempt's `.part` file.
/// Returns without a request when `destination` is there and what it should be, and when the
/// `.part` already is. `progress` is told after each piece.
///
/// `client` should have a connect and a read timeout, so that a silent server ends the attempt.
///
/// Checking a file reads all of it, and writing is not asynchronous: call this where
/// blocking for the length of that is acceptable, as a task of its own.
pub async fn download(
    client: &reqwest::Client,
    url: &str,
    destination: &Path,
    expected: &Expected,
    mut progress: impl FnMut(Progress),
) -> Result<(), DownloadError> {
    if is_verified(destination, expected) {
        return Ok(());
    }
    if destination.is_file() && is_expected(destination, expected) {
        write_verified(destination, expected);
        return Ok(());
    }
    let part = part_path(destination);
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| DownloadError::Io { path, source }
    };
    let network = |source| DownloadError::Network {
        url: url.to_string(),
        source,
    };
    let mut have = std::fs::metadata(&part).map_or(0, |metadata| metadata.len());
    // A part that is the whole size already needs no request: it is checked and named.
    if have > 0 && expected.size == Some(have) {
        return finish(&part, destination, expected);
    }

    let (mut response, mut file, mut downloaded) = loop {
        let resume = have > 0 && expected.size.is_none_or(|size| have < size);
        let mut request = client.get(url);
        if resume {
            request = request.header("Range", format!("bytes={have}-"));
        }
        let response = request.send().await.map_err(network)?;
        match response.status().as_u16() {
            // The rest, from where the part ends: if the server says so.
            206 if resume && range_start(&response) == Some(have) => {
                let file = OpenOptions::new()
                    .append(true)
                    .open(&part)
                    .map_err(io(&part))?;
                break (response, file, have);
            }
            // Nothing past the end of a part that is not the size it should be, or a reply
            // that is not the rest: the part is no use, and the download starts again.
            206 | 416 if resume => {
                std::fs::remove_file(&part).map_err(io(&part))?;
                have = 0;
            }
            200 => {
                let file = std::fs::File::create(&part).map_err(io(&part))?;
                break (response, file, 0);
            }
            status => {
                return Err(DownloadError::Status {
                    url: url.to_string(),
                    status,
                });
            }
        }
    };
    let total = response
        .content_length()
        .map(|length| length + downloaded)
        .or(expected.size);
    progress(Progress { downloaded, total });
    while let Some(chunk) = response.chunk().await.map_err(network)? {
        file.write_all(&chunk).map_err(io(&part))?;
        downloaded += chunk.len() as u64;
        progress(Progress { downloaded, total });
    }
    file.flush().map_err(io(&part))?;
    drop(file);
    finish(&part, destination, expected)
}

/// Where a `206` answer says its bytes start.
fn range_start(response: &reqwest::Response) -> Option<u64> {
    let range = response.headers().get("content-range")?.to_str().ok()?;
    range
        .strip_prefix("bytes ")?
        .split(['-', '/'])
        .next()?
        .parse()
        .ok()
}

/// Only a file that is what it should be gets its name; a bad one is not kept, so that the next
/// attempt does not carry on from it.
fn finish(part: &Path, destination: &Path, expected: &Expected) -> Result<(), DownloadError> {
    if let Err(error) = verify(part, expected) {
        let _ = std::fs::remove_file(part);
        return Err(error);
    }
    std::fs::rename(part, destination).map_err(|source| DownloadError::Io {
        path: destination.to_path_buf(),
        source,
    })?;
    write_verified(destination, expected);
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct VerifiedRecord {
    size: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

fn verified_path(destination: &Path) -> PathBuf {
    let mut name = destination.as_os_str().to_os_string();
    name.push(".verified");
    PathBuf::from(name)
}

fn file_stamp(path: &Path) -> Option<(u64, u64, u32)> {
    let metadata = std::fs::metadata(path).ok()?;
    let modified = metadata.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some((metadata.len(), modified.as_secs(), modified.subsec_nanos()))
}

fn read_verified(path: &Path) -> Option<VerifiedRecord> {
    plist::from_file(verified_path(path)).ok()
}

fn write_verified(path: &Path, expected: &Expected) {
    let Some((size, mtime_secs, mtime_nanos)) = file_stamp(path) else {
        return;
    };
    let previous = read_verified(path).filter(|record| {
        record.size == size && record.mtime_secs == mtime_secs && record.mtime_nanos == mtime_nanos
    });
    let record = VerifiedRecord {
        size,
        mtime_secs,
        mtime_nanos,
        sha1: expected
            .sha1
            .clone()
            .or_else(|| previous.as_ref().and_then(|record| record.sha1.clone())),
        sha256: expected
            .sha256
            .clone()
            .or_else(|| previous.and_then(|record| record.sha256)),
    };
    let sidecar = verified_path(path);
    let mut temp = sidecar.as_os_str().to_os_string();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    if plist::to_file_xml(&temp, &record).is_ok() && std::fs::rename(&temp, &sidecar).is_err() {
        let _ = std::fs::remove_file(&temp);
    }
}

/// Whether `path` has a matching `.verified` sidecar for its current size, mtime, and every
/// expectation in `expected` (which must carry at least one constraint).
pub fn is_verified(path: &Path, expected: &Expected) -> bool {
    if expected.size.is_none() && expected.sha1.is_none() && expected.sha256.is_none() {
        return false;
    }
    let Some(stamp) = file_stamp(path) else {
        return false;
    };
    let Some(record) = read_verified(path) else {
        return false;
    };
    if stamp != (record.size, record.mtime_secs, record.mtime_nanos) {
        return false;
    }
    let matches_digest = |want: &Option<String>, have: &Option<String>| {
        want.as_deref()
            .is_none_or(|w| have.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(w)))
    };
    expected.size.is_none_or(|size| size == record.size)
        && matches_digest(&expected.sha1, &record.sha1)
        && matches_digest(&expected.sha256, &record.sha256)
}

fn part_path(destination: &Path) -> PathBuf {
    let mut name = destination.as_os_str().to_os_string();
    name.push(".part");
    PathBuf::from(name)
}

/// Whether the file is what is expected, without saying what is wrong.
fn is_expected(path: &Path, expected: &Expected) -> bool {
    verify(path, expected).is_ok()
}

fn verify(path: &Path, expected: &Expected) -> Result<(), DownloadError> {
    let io = |source| DownloadError::Io {
        path: path.to_path_buf(),
        source,
    };
    let actual = std::fs::metadata(path).map_err(io)?.len();
    if let Some(size) = expected.size
        && actual != size
    {
        return Err(DownloadError::Size {
            path: path.to_path_buf(),
            actual,
            expected: size,
        });
    }
    if let Some(sha1) = &expected.sha1 {
        let digest = sha1_of(path).map_err(io)?;
        if !digest.eq_ignore_ascii_case(sha1) {
            return Err(DownloadError::Checksum {
                algorithm: "SHA-1",
                path: path.to_path_buf(),
                actual: digest,
                expected: sha1.clone(),
            });
        }
    }
    if let Some(sha256) = &expected.sha256 {
        let digest = sha256_of(path).map_err(io)?;
        if !digest.eq_ignore_ascii_case(sha256) {
            return Err(DownloadError::Checksum {
                algorithm: "SHA-256",
                path: path.to_path_buf(),
                actual: digest,
                expected: sha256.clone(),
            });
        }
    }
    Ok(())
}

fn sha1_of(path: &Path) -> std::io::Result<String> {
    digest_of::<Sha1>(path)
}

fn sha256_of(path: &Path) -> std::io::Result<String> {
    digest_of::<Sha256>(path)
}

fn digest_of<Hasher: Digest>(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Hasher::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A server for one file that honours `Range`, counts requests (it closes each connection,
    /// so that a request is a connection and a pooled one is never reused after it is gone), and can drop the first
    /// response half way.
    struct Server {
        url: String,
        requests: Arc<AtomicUsize>,
        ranges: Arc<std::sync::Mutex<Vec<String>>>,
    }

    fn serve(content: Vec<u8>, drop_first: bool) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/image.ipsw", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let ranges = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (counted, seen) = (requests.clone(), ranges.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let attempt = counted.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut range = None;
                let mut head_only = false;
                let mut first = true;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if std::mem::take(&mut first) {
                        head_only = line.starts_with("HEAD ");
                    }
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                        range = value.trim().trim_end_matches('-').parse::<usize>().ok();
                        seen.lock().unwrap().push(line.trim().to_string());
                    }
                }
                let start = range.unwrap_or(0);
                let body = &content[start.min(content.len())..];
                let head = if range.is_some() && start >= content.len() {
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else if range.is_some() {
                    format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{}/{}\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n",
                        content.len() - 1,
                        content.len(),
                        body.len()
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                };
                let _ = stream.write_all(head.as_bytes());
                if head_only {
                    continue;
                }
                if drop_first && attempt == 0 {
                    // Half of it, then the connection goes away.
                    let _ = stream.write_all(&body[..body.len() / 2]);
                    continue;
                }
                let _ = stream.write_all(body);
            }
        });
        Server {
            url,
            requests,
            ranges,
        }
    }

    fn client() -> reqwest::Client {
        reqwest::Client::new()
    }

    fn sha1_hex(bytes: &[u8]) -> String {
        hex::encode(Sha1::digest(bytes))
    }

    fn content() -> Vec<u8> {
        (0..300_000u32).map(|n| (n % 251) as u8).collect()
    }

    #[tokio::test]
    async fn the_server_says_how_large_a_file_is() {
        let content = content();
        let server = serve(content.clone(), false);
        assert_eq!(
            remote_size(&client(), &server.url).await.unwrap(),
            Some(content.len() as u64)
        );
    }

    #[tokio::test]
    async fn a_file_is_downloaded_checked_and_named() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("image.ipsw");
        let content = content();
        let server = serve(content.clone(), false);
        let expected = Expected {
            size: Some(content.len() as u64),
            sha1: Some(sha1_hex(&content).to_uppercase()),
            ..Expected::default()
        };
        let mut last = None;
        download(
            &client(),
            &server.url,
            &destination,
            &expected,
            |progress| last = Some(progress),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), content);
        assert!(!part_path(&destination).exists());
        assert_eq!(
            last,
            Some(Progress {
                downloaded: content.len() as u64,
                total: Some(content.len() as u64)
            })
        );

        // A file that is already right is not asked for again.
        download(&client(), &server.url, &destination, &expected, |_| {})
            .await
            .unwrap();
        assert_eq!(server.requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_sha256_is_checked_too() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("image.ipsw");
        let content = content();
        let server = serve(content.clone(), false);
        let wrong = Expected {
            sha256: Some("0".repeat(64)),
            ..Expected::default()
        };
        assert!(matches!(
            download(&client(), &server.url, &destination, &wrong, |_| {}).await,
            Err(DownloadError::Checksum {
                algorithm: "SHA-256",
                ..
            })
        ));
        let right = Expected {
            sha256: Some(hex::encode(Sha256::digest(&content)).to_uppercase()),
            ..Expected::default()
        };
        download(&client(), &server.url, &destination, &right, |_| {})
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn an_interrupted_download_carries_on_from_its_part() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("image.ipsw");
        let content = content();
        let server = serve(content.clone(), true);
        let expected = Expected {
            size: Some(content.len() as u64),
            sha1: Some(sha1_hex(&content)),
            ..Expected::default()
        };
        // The first attempt is cut: the connection ends before the length it promised.
        assert!(
            download(&client(), &server.url, &destination, &expected, |_| {})
                .await
                .is_err()
        );
        assert!(!destination.exists());
        let kept = std::fs::metadata(part_path(&destination)).unwrap().len();
        assert!(kept > 0 && kept < content.len() as u64);

        download(&client(), &server.url, &destination, &expected, |_| {})
            .await
            .unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), content);
        // It asked for the rest, not for everything again.
        assert_eq!(
            server.ranges.lock().unwrap().as_slice(),
            [format!("range: bytes={kept}-")]
        );
    }

    #[tokio::test]
    async fn a_part_the_server_has_no_more_of_starts_again_and_is_checked() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("image.ipsw");
        let content = content();
        std::fs::write(part_path(&destination), &content).unwrap();
        let server = serve(content.clone(), false);
        let expected = Expected {
            size: Some(content.len() as u64 + 1),
            sha1: None,
            ..Expected::default()
        };
        // A part one byte short of the size: the server has nothing past its end (416), so the
        // part is dropped and fetched again; what comes does not match the size, so it is
        // refused and not kept.
        assert!(
            download(&client(), &server.url, &destination, &expected, |_| {})
                .await
                .is_err()
        );
        assert!(!destination.exists() && !part_path(&destination).exists());
        assert_eq!(server.requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_file_that_is_not_what_the_catalog_lists_is_not_kept() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("image.ipsw");
        let content = content();
        let server = serve(content.clone(), false);
        let wrong_hash = Expected {
            size: Some(content.len() as u64),
            sha1: Some("0".repeat(40)),
            ..Expected::default()
        };
        assert!(matches!(
            download(&client(), &server.url, &destination, &wrong_hash, |_| {}).await,
            Err(DownloadError::Checksum { .. })
        ));
        assert!(!destination.exists() && !part_path(&destination).exists());
        let wrong_size = Expected {
            size: Some(5),
            sha1: None,
            ..Expected::default()
        };
        assert!(matches!(
            download(&client(), &server.url, &destination, &wrong_size, |_| {}).await,
            Err(DownloadError::Size { expected: 5, .. })
        ));
        assert!(!destination.exists() && !part_path(&destination).exists());
    }

    #[tokio::test]
    async fn verified_sidecar_caches_and_invalidates_on_change() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("image.ipsw");
        let content = content();
        let digest = sha256_of(
            &tokio::task::spawn_blocking({
                let path = directory.path().join("seed");
                std::fs::write(&path, &content).unwrap();
                move || path
            })
            .await
            .unwrap(),
        )
        .unwrap();
        let server = serve(content.clone(), false);
        let expected = Expected {
            size: Some(content.len() as u64),
            sha1: None,
            sha256: Some(digest.clone()),
        };

        assert!(!is_verified(&destination, &expected));
        download(&client(), &server.url, &destination, &expected, |_| {})
            .await
            .unwrap();
        assert!(verified_path(&destination).is_file());
        assert!(is_verified(&destination, &expected));
        assert!(is_verified(
            &destination,
            &Expected {
                size: None,
                sha1: None,
                sha256: Some(digest.to_uppercase()),
            }
        ));
        // A different expected digest returns false.
        assert!(!is_verified(
            &destination,
            &Expected {
                size: None,
                sha1: None,
                sha256: Some("0".repeat(64)),
            }
        ));
        // Overwriting the file with different length invalidates the sidecar.
        std::fs::write(&destination, b"mutated").unwrap();
        assert!(!is_verified(&destination, &expected));
    }
}
