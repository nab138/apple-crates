use remote_zip::{RemoteZip, RemoteZipError};
use serde::Deserialize;

/// The virtual iPhone board the guest firmware comes from.
const VPHONE_BOARD: &str = "vphone600ap";
/// The virtual research board, which the newest cloudOS has instead.
const RESEARCH_BOARD: &str = "vresearch101ap";

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("Cannot read the cloudOS image: {0}")]
    Image(#[from] RemoteZipError),
    #[error("The cloudOS image's build manifest is unreadable: {0}")]
    Parsing(#[from] plist::Error),
}

/// What a cloudOS image's `BuildManifest.plist` says.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudOSInfo {
    /// For example `26.4`.
    pub version: String,
    /// For example `23E5207q`.
    pub build: String,
    /// Whether the image has the `vphone600ap` components a virtual iPhone is built from.
    pub has_vphone600: bool,
    /// Whether it has `vresearch101ap`, whose firmware a kernelcache mix turns into vphone600's.
    pub has_research_board: bool,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(rename = "ProductVersion", default)]
    version: String,
    #[serde(rename = "ProductBuildVersion", default)]
    build: String,
    #[serde(rename = "BuildIdentities", default)]
    identities: Vec<Identity>,
}

#[derive(Deserialize)]
struct Identity {
    #[serde(rename = "Info", default)]
    info: Info,
}

#[derive(Default, Deserialize)]
struct Info {
    #[serde(rename = "DeviceClass", default)]
    device_class: String,
}

/// Read the version and boards from the text of a build manifest.
pub fn cloud_os_info(manifest: &[u8]) -> Result<CloudOSInfo, plist::Error> {
    let manifest: Manifest = plist::from_bytes(manifest)?;
    let has = |board: &str| {
        manifest
            .identities
            .iter()
            .any(|identity| identity.info.device_class.eq_ignore_ascii_case(board))
    };
    Ok(CloudOSInfo {
        has_vphone600: has(VPHONE_BOARD),
        has_research_board: has(RESEARCH_BOARD),
        version: manifest.version,
        build: manifest.build,
    })
}

/// Read a cloudOS image's manifest without downloading the image.
pub(crate) async fn remote_cloud_os_info(
    client: &reqwest::Client,
    url: &str,
) -> Result<CloudOSInfo, ManifestError> {
    let mut image = RemoteZip::open(client, url).await?;
    Ok(cloud_os_info(&image.file("BuildManifest.plist").await?)?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A manifest with the boards listed, in the shape of a cloudOS image's.
    pub fn manifest(version: &str, build: &str, boards: &[&str]) -> String {
        let identities: String = boards
            .iter()
            .map(|board| {
                format!(
                    "<dict><key>Info</key><dict><key>DeviceClass</key><string>{board}</string>\
                     <key>Variant</key><string>Customer</string></dict></dict>"
                )
            })
            .collect();
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>ProductVersion</key><string>{version}</string>
<key>ProductBuildVersion</key><string>{build}</string>
<key>BuildIdentities</key><array>{identities}</array></dict></plist>"#
        )
    }

    #[test]
    fn a_manifest_with_the_virtual_iphone_board() {
        let text = manifest("26.4", "23E5207q", &["vresearch101ap", "vphone600ap"]);
        assert_eq!(
            cloud_os_info(text.as_bytes()).unwrap(),
            CloudOSInfo {
                version: "26.4".to_string(),
                build: "23E5207q".to_string(),
                has_vphone600: true,
                has_research_board: true,
            }
        );
    }

    #[test]
    fn a_manifest_with_only_the_research_board() {
        let text = manifest("26.6", "23G71", &["vresearch101ap", "VRESEARCH101AP"]);
        let info = cloud_os_info(text.as_bytes()).unwrap();
        assert!(!info.has_vphone600 && info.has_research_board);
    }

    #[test]
    fn a_manifest_without_either_board() {
        let info = cloud_os_info(manifest("1", "x", &["j1ap"]).as_bytes()).unwrap();
        assert!(!info.has_vphone600 && !info.has_research_board);
        assert!(cloud_os_info(b"not a plist").is_err());
    }
}
