//! Files out of a ZIP archive on a web server, read with range requests: restore images are many
//! gigabytes, and the files wanted from them (`BuildManifest.plist`, a device tree) well under a
//! megabyte. Both ZIP and ZIP64 archives are read.

use async_http_range_reader::{
    AsyncHttpRangeReader, AsyncHttpRangeReaderError, CheckSupportMethod,
};
use async_zip::tokio::read::seek::ZipFileReader;
use reqwest::header::HeaderMap;
use tokio::io::{AsyncRead, AsyncSeek, BufReader};

#[derive(Debug, thiserror::Error)]
pub enum RemoteZipError {
    #[error("{0} is not a valid address")]
    Address(String),
    #[error("Cannot read ranges of the archive: {0}")]
    Range(#[from] AsyncHttpRangeReaderError),
    #[error("The archive is malformed: {0}")]
    Archive(#[from] async_zip::error::ZipError),
    #[error("The archive has no {0}")]
    Missing(String),
}

/// An archive whose index is read; files are fetched as they are asked for.
pub struct RemoteZip<Reader: AsyncRead + AsyncSeek + Unpin = AsyncHttpRangeReader> {
    zip: ZipFileReader<BufReader<Reader>>,
}

impl RemoteZip {
    /// The server has to answer `Range` requests and give a `Content-Length` to a `HEAD`.
    pub async fn open(client: &reqwest::Client, url: &str) -> Result<RemoteZip, RemoteZipError> {
        let address =
            reqwest::Url::parse(url).map_err(|_| RemoteZipError::Address(url.to_string()))?;
        let (reader, _) = AsyncHttpRangeReader::new(
            client.clone(),
            address,
            CheckSupportMethod::Head,
            HeaderMap::new(),
        )
        .await?;
        RemoteZip::from_reader(reader).await
    }
}

impl<Reader: AsyncRead + AsyncSeek + Unpin> RemoteZip<Reader> {
    /// Read the index of any seekable source.
    pub async fn from_reader(reader: Reader) -> Result<RemoteZip<Reader>, RemoteZipError> {
        Ok(RemoteZip {
            zip: ZipFileReader::with_tokio(BufReader::new(reader)).await?,
        })
    }

    /// The names of the archive's entries.
    pub fn names(&self) -> Vec<String> {
        self.zip
            .file()
            .entries()
            .iter()
            .flat_map(|entry| entry.filename().as_str().map(String::from))
            .collect()
    }

    /// The bytes of the entry called `name`, checked against its CRC.
    pub async fn file(&mut self, name: &str) -> Result<Vec<u8>, RemoteZipError> {
        let index = self
            .zip
            .file()
            .entries()
            .iter()
            .position(|entry| entry.filename().as_str().is_ok_and(|found| found == name))
            .ok_or_else(|| RemoteZipError::Missing(name.to_string()))?;
        let mut data: Vec<u8> = Vec::new();
        self.zip
            .reader_with_entry(index)
            .await?
            .read_to_end_checked(&mut data)
            .await?;
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A stored and a deflated entry, in a ZIP or a ZIP64 archive.
    async fn archive(zip64: bool) -> Vec<u8> {
        use async_zip::tokio::write::ZipFileWriter;
        use async_zip::{Compression, ZipEntryBuilder};
        let mut writer = ZipFileWriter::with_tokio(Vec::new());
        if zip64 {
            writer = writer.force_zip64();
        }
        for (name, compression, data) in [
            (
                "a/BuildManifest.plist",
                Compression::Deflate,
                vec![7u8; 5000],
            ),
            ("empty", Compression::Stored, Vec::new()),
            ("other.bin", Compression::Stored, vec![1, 2, 3]),
        ] {
            let entry = ZipEntryBuilder::new(name.to_string().into(), compression);
            writer.write_entry_whole(entry, &data).await.unwrap();
        }
        writer.close().await.unwrap().into_inner()
    }

    #[tokio::test]
    async fn reads_a_named_file_from_a_seekable_source() {
        for zip64 in [false, true] {
            read_back(archive(zip64).await).await;
        }
    }

    async fn read_back(bytes: Vec<u8>) {
        let mut zip = RemoteZip::from_reader(Cursor::new(bytes)).await.unwrap();
        assert_eq!(zip.names().len(), 3);
        assert_eq!(
            zip.file("a/BuildManifest.plist").await.unwrap(),
            vec![7u8; 5000]
        );
        assert_eq!(zip.file("other.bin").await.unwrap(), vec![1, 2, 3]);
        // An empty file asks for no bytes: the old reader subtracted from a zero length there.
        assert!(zip.file("empty").await.unwrap().is_empty());
        assert!(matches!(
            zip.file("missing").await,
            Err(RemoteZipError::Missing(_))
        ));
    }

    #[tokio::test]
    async fn refuses_what_is_no_archive() {
        let result = RemoteZip::from_reader(Cursor::new(vec![0u8; 100])).await;
        assert!(matches!(result, Err(RemoteZipError::Archive(_))));
    }

    /// A server for one file that answers `HEAD` and `Range` requests.
    fn serve(content: Vec<u8>) -> String {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/image.zip", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let content = content.clone();
                std::thread::spawn(move || {
                    let mut stream = stream.unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    loop {
                        let mut range = None;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            if line == "\r\n" {
                                break;
                            }
                            if let Some(value) =
                                line.to_ascii_lowercase().strip_prefix("range: bytes=")
                            {
                                let (start, end) = value.trim().split_once('-').unwrap();
                                let end = end.parse().unwrap_or(content.len() - 1);
                                range = Some((start.parse::<usize>().unwrap(), end));
                            }
                        }
                        let reply = match range {
                            Some((start, end)) => {
                                let body = &content[start..=end.min(content.len() - 1)];
                                let head = format!(
                                    "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{}/{}\r\nContent-Length: {}\r\n\r\n",
                                    start + body.len() - 1,
                                    content.len(),
                                    body.len()
                                );
                                [head.as_bytes(), body].concat()
                            }
                            None => format!(
                                "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\n\r\n",
                                content.len()
                            )
                            .into_bytes(),
                        };
                        if stream.write_all(&reply).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        url
    }

    #[tokio::test]
    async fn reads_a_file_over_http_ranges() {
        for zip64 in [false, true] {
            let url = serve(archive(zip64).await);
            let mut zip = RemoteZip::open(&reqwest::Client::new(), &url)
                .await
                .unwrap();
            assert_eq!(zip.file("other.bin").await.unwrap(), vec![1, 2, 3]);
            assert_eq!(
                zip.file("a/BuildManifest.plist").await.unwrap(),
                vec![7u8; 5000]
            );
        }
    }
}
