//! The iOS, iPadOS and other device releases Apple offers for restoring, from the version
//! catalog iTunes and Finder read (`s.mzstatic.com/version`).
//!
//! The catalog lists, for each model, the current restore: its version, build, URL and SHA-1.
//! Every older build it knows is a pointer to the restore a device on that build is offered, so
//! the catalog answers both "what can this model be restored to" and "what is this device's
//! update". It does not keep earlier restores, and it says nothing about which are still signed:
//! Apple's restore servers decide that.

mod download;

pub use download::{DownloadError, Expected, Progress, download, is_verified, remote_size};

use serde::Deserialize;
use std::collections::HashMap;
use std::io::Read;
use thiserror::Error;

const CATALOG: &str = "https://s.mzstatic.com/version";

/// A restore image Apple distributes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Release {
    /// For example `27.2`.
    pub version: String,
    /// For example `24B119`.
    pub build: String,
    pub url: String,
    /// In hexadecimal.
    pub sha1: String,
}

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("Cannot download Apple's version catalog: {0}")]
    Network(#[from] reqwest::Error),
    #[error("Cannot decompress Apple's version catalog: {0}")]
    Decompression(std::io::Error),
    #[error("Cannot read Apple's version catalog: {0}")]
    Parsing(#[from] plist::Error),
}

/// What the catalog lists for a model, by build.
type Builds = HashMap<String, Entry>;

#[derive(Deserialize)]
#[serde(untagged)]
enum Entry {
    /// A device on this build is offered the other build's restore.
    SameAs {
        #[serde(rename = "SameAs")]
        build: String,
    },
    Restore {
        #[serde(rename = "Restore")]
        image: Image,
    },
    /// Variants by carrier or other keys, which restores do not use.
    #[allow(dead_code)] // Matched only so that the entry is skipped.
    Other(plist::Value),
}

#[derive(Deserialize)]
struct Image {
    #[serde(rename = "ProductVersion")]
    version: String,
    #[serde(rename = "BuildVersion")]
    build: String,
    #[serde(rename = "FirmwareURL")]
    url: String,
    #[serde(rename = "FirmwareSHA1")]
    sha1: String,
}

#[derive(Deserialize)]
struct Epoch {
    #[serde(rename = "MobileDeviceSoftwareVersions", default)]
    models: HashMap<String, Builds>,
}

#[derive(Deserialize)]
struct Document {
    // Keyed by the catalog's own generation, which is not an iOS version.
    #[serde(rename = "MobileDeviceSoftwareVersionsByVersion", default)]
    epochs: HashMap<String, Epoch>,
}

pub struct Catalog {
    // Newest generation first.
    epochs: Vec<Epoch>,
}

impl Catalog {
    /// Download and read the catalog with the caller's HTTP client.
    pub async fn fetch(client: &reqwest::Client) -> Result<Catalog, CatalogError> {
        let body = client
            .get(CATALOG)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        Catalog::from_download(&body)
    }

    /// Read the catalog as downloaded: a property list, gzip-compressed unless the HTTP client
    /// has already undone the server's `Content-Encoding`.
    pub fn from_download(data: &[u8]) -> Result<Catalog, CatalogError> {
        if data.starts_with(&[0x1f, 0x8b]) {
            let mut plist_b: Vec<u8> = Vec::new();
            flate2::read::GzDecoder::new(data)
                .read_to_end(&mut plist_b)
                .map_err(CatalogError::Decompression)?;
            Catalog::from_plist(&plist_b)
        } else {
            Catalog::from_plist(data)
        }
    }

    pub fn from_plist(data: &[u8]) -> Result<Catalog, CatalogError> {
        let document: Document = plist::from_bytes(data)?;
        let mut epochs: Vec<(u32, Epoch)> = document
            .epochs
            .into_iter()
            .flat_map(|(generation, epoch)| {
                generation.parse().map(|generation| (generation, epoch))
            })
            .collect();
        epochs.sort_by_key(|(generation, _)| std::cmp::Reverse(*generation));
        Ok(Catalog {
            epochs: epochs.into_iter().map(|(_, epoch)| epoch).collect(),
        })
    }

    /// The restore for a model: the one a device on `build` is offered, or the newest the catalog
    /// has when the build is unknown or not given (a device in DFU mode has none to tell).
    /// None when the catalog does not list the model.
    pub fn release(&self, product_type: &str, build: Option<&str>) -> Option<Release> {
        self.epochs
            .iter()
            .find_map(|epoch| epoch.models.get(product_type))
            .and_then(|builds| {
                build
                    .and_then(|build| builds.get(build))
                    .and_then(|entry| match entry {
                        Entry::SameAs { build } => builds.get(build),
                        Entry::Restore { .. } | Entry::Other(_) => Some(entry),
                    })
                    .and_then(Entry::release)
                    .or_else(|| newest(builds))
            })
    }
}

impl Catalog {
    /// Every restore the catalog lists for a model, newest first. Builds that point at another
    /// build's restore, and restores listed under several builds, appear once.
    pub fn releases(&self, product_type: &str) -> Vec<Release> {
        let mut releases: Vec<Release> = Vec::new();
        for builds in self
            .epochs
            .iter()
            .filter_map(|epoch| epoch.models.get(product_type))
        {
            for release in builds.values().flat_map(Entry::release) {
                if !releases.iter().any(|known| known.url == release.url) {
                    releases.push(release);
                }
            }
        }
        releases.sort_by_key(|b| std::cmp::Reverse(version_key(&b.version)));
        releases
    }
}

impl Entry {
    fn release(&self) -> Option<Release> {
        match self {
            Entry::Restore { image } => Some(Release {
                version: image.version.clone(),
                build: image.build.clone(),
                url: image.url.clone(),
                sha1: image.sha1.clone(),
            }),
            Entry::SameAs { .. } | Entry::Other(_) => None,
        }
    }
}

fn newest(builds: &Builds) -> Option<Release> {
    builds
        .values()
        .flat_map(Entry::release)
        .max_by_key(|release| version_key(&release.version))
}

/// A version's numbers, for comparing: `27.2` is newer than `26.6.2`, and `26.10` than `26.9`.
pub fn version_key(version: &str) -> Vec<u32> {
    version
        .split('.')
        .map(|part| part.parse().unwrap_or(0))
        .collect()
}

/// Whether `candidate` is a newer version than `installed`.
pub fn is_newer(candidate: &str, installed: &str) -> bool {
    version_key(candidate) > version_key(installed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const CATALOG_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>MobileDeviceSoftwareVersionsByVersion</key>
  <dict>
    <key>16</key>
    <dict><key>MobileDeviceSoftwareVersions</key><dict>
      <key>iPhone15,2</key><dict>
        <key>21A1</key><dict>
          <key>Restore</key><dict><key>ProductVersion</key><string>17.0</string><key>BuildVersion</key><string>21A1</string>
          <key>FirmwareURL</key><string>https://example.test/old.ipsw</string>
          <key>FirmwareSHA1</key><string>aa</string>
        </dict></dict>
      </dict>
    </dict></dict>
    <key>17</key>
    <dict><key>MobileDeviceSoftwareVersions</key><dict>
      <key>iPhone17,3</key><dict>
        <key>22A1</key><dict>
          <key>Restore</key><dict><key>ProductVersion</key><string>26.2</string><key>BuildVersion</key><string>22A1</string>
          <key>FirmwareURL</key><string>https://example.test/26.2.ipsw</string>
          <key>FirmwareSHA1</key><string>bb</string>
        </dict></dict>
        <key>23G90</key><dict><key>SameAs</key><string>24B119</string></dict>
        <key>24B119</key><dict>
          <key>Restore</key><dict><key>ProductVersion</key><string>27.2</string><key>BuildVersion</key><string>24B119</string>
          <key>FirmwareURL</key><string>https://example.test/27.2.ipsw</string>
          <key>FirmwareSHA1</key><string>cc</string>
        </dict></dict>
        <key>Unknown</key><dict><key>Universal</key><dict><key>Restore</key><dict/></dict></dict>
      </dict>
    </dict></dict>
  </dict>
</dict></plist>"#;

    fn catalog() -> Catalog {
        Catalog::from_plist(CATALOG_XML.as_bytes()).unwrap()
    }

    #[test]
    fn a_build_is_offered_the_restore_it_points_at() {
        let release = catalog().release("iPhone17,3", Some("23G90")).unwrap();
        assert_eq!(release.version, "27.2");
        assert_eq!(release.build, "24B119");
        assert_eq!(release.url, "https://example.test/27.2.ipsw");
        assert_eq!(release.sha1, "cc");
    }

    #[test]
    fn a_current_build_is_offered_itself() {
        let release = catalog().release("iPhone17,3", Some("22A1")).unwrap();
        assert_eq!(release.version, "26.2");
    }

    #[test]
    fn an_unknown_or_missing_build_gets_the_newest_restore() {
        assert_eq!(
            catalog()
                .release("iPhone17,3", Some("99Z9"))
                .unwrap()
                .version,
            "27.2"
        );
        assert_eq!(
            catalog().release("iPhone17,3", None).unwrap().version,
            "27.2"
        );
    }

    #[test]
    fn every_restore_of_a_model_is_listed_newest_first() {
        let releases = catalog().releases("iPhone17,3");
        let versions: Vec<&str> = releases.iter().map(|r| r.version.as_str()).collect();
        assert_eq!(versions, ["27.2", "26.2"]);
        assert!(catalog().releases("iPhone1,1").is_empty());
    }

    #[test]
    fn the_newest_generation_that_lists_the_model_wins() {
        // iPhone15,2 is only in the older generation.
        assert_eq!(
            catalog().release("iPhone15,2", None).unwrap().version,
            "17.0"
        );
        assert!(catalog().release("iPhone1,1", None).is_none());
    }

    #[test]
    fn the_catalog_is_read_as_the_server_sends_it() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(CATALOG_XML.as_bytes()).unwrap();
        let compressed = encoder.finish().unwrap();
        let release = Catalog::from_download(&compressed)
            .unwrap()
            .release("iPhone17,3", None)
            .unwrap();
        assert_eq!(release.build, "24B119");
        // Already decompressed by the HTTP client.
        let plain = Catalog::from_download(CATALOG_XML.as_bytes()).unwrap();
        assert_eq!(plain.release("iPhone17,3", None).unwrap().build, "24B119");
        // A truncated gzip stream is a decompression failure, anything else a parsing one.
        assert!(matches!(
            Catalog::from_download(&compressed[..20]),
            Err(CatalogError::Decompression(_))
        ));
        assert!(matches!(
            Catalog::from_download(b"nothing"),
            Err(CatalogError::Parsing(_))
        ));
    }

    #[test]
    fn versions_compare_by_number() {
        assert!(is_newer("27.2", "26.6.2"));
        assert!(is_newer("26.10", "26.9"));
        assert!(!is_newer("26.6.2", "26.6.2"));
        assert!(!is_newer("26.6", "26.6.1"));
    }
}
