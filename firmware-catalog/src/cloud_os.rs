use crate::manifest::remote_cloud_os_info;
use crate::{Digest, Image, Kind, PCCRelease, Source, cloud_os_licence};
use futures_util::{StreamExt, stream};
use transparency_log::pcc::{DigestAlgorithm, Release};

/// How many manifests are read at the same time.
const SIMULTANEOUS: usize = 8;

/// Where Apple serves cloudOS restore images. The log lists other kinds of images for the same
/// releases, such as confidential computing images on other hosts.
const CDN: &str = "https://updates.cdn-apple.com/";

/// The cloudOS images the transparency log lists, newest release first. Releases that share an
/// image give it once, and those without an operating system image on Apple's CDN are left out. Their version is
/// not known yet: the log has the Private Cloud Compute build only. See [`inspect_cloud_os`].
pub fn cloud_os_candidates(releases: &[Release]) -> Vec<Image> {
    let mut images: Vec<Image> = Vec::new();
    let mut newest_first: Vec<&Release> = releases.iter().collect();
    newest_first.sort_by_key(|release| std::cmp::Reverse(release.index));
    for release in newest_first {
        if let Some(asset) = release
            .os_asset()
            .filter(|asset| asset.url.starts_with(CDN))
            && !images.iter().any(|image| image.url == asset.url)
        {
            images.push(Image {
                kind: Kind::CloudOS,
                source: Source::Apple,
                version: String::new(),
                build: String::new(),
                url: asset.url.clone(),
                digest: (asset.digest_algorithm == DigestAlgorithm::DIGEST_ALG_SHA256)
                    .then(|| Digest::SHA256(hex::encode(&asset.digest))),
                size: None,
                licence: Some(cloud_os_licence()),
                cloud_os: None,
                pcc: Some(PCCRelease {
                    index: release.index,
                    build: release.build.clone(),
                }),
            });
        }
    }
    images
}

/// Read the transparency log and list its cloudOS images, as [`cloud_os_candidates`] does. The
/// client has to trust [`crate::APPLE_ROOT_CA`].
pub async fn fetch_cloud_os_candidates(
    client: &reqwest::Client,
) -> Result<Vec<Image>, transparency_log::pcc::ReleasesError> {
    Ok(cloud_os_candidates(
        &transparency_log::pcc::releases(client).await?,
    ))
}

/// Read the version, build and boards of the first `limit` images from their own manifests, a
/// few at a time, without downloading them. An image whose manifest cannot be read stays as it
/// is, with no `cloud_os`.
pub async fn inspect_cloud_os(
    client: &reqwest::Client,
    mut images: Vec<Image>,
    limit: usize,
) -> Vec<Image> {
    images.truncate(limit);
    stream::iter(images)
        .map(|mut image| async move {
            if let Ok(info) = remote_cloud_os_info(client, &image.url).await {
                image.version = info.version.clone();
                image.build = info.build.clone();
                image.cloud_os = Some(info);
            }
            image
        })
        .buffered(SIMULTANEOUS)
        .collect()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use transparency_log::pcc::Asset;

    pub fn release(index: u64, build: &str, url: Option<&str>) -> Release {
        Release {
            index,
            build: build.to_string(),
            created: None,
            cloud_os: None,
            assets: url
                .map(|url| Asset {
                    kind: transparency_log::pcc::AssetKind::ASSET_TYPE_OS,
                    url: url.to_string(),
                    variant: String::new(),
                    digest_algorithm: DigestAlgorithm::DIGEST_ALG_SHA256,
                    digest: vec![0xab; 32],
                })
                .into_iter()
                .collect(),
            references: Vec::new(),
            ticket: Vec::new(),
            ticket_hash: [0; 32],
            expiry_ms: 0,
            node_bytes: Vec::new(),
        }
    }

    #[test]
    fn the_log_gives_each_image_once_newest_first() {
        let releases = [
            release(10, "6B83", Some("https://updates.cdn-apple.com/a")),
            release(30, "6C317.7", Some("https://updates.cdn-apple.com/c")),
            release(20, "6B85", Some("https://updates.cdn-apple.com/a")),
            release(25, "6B90", None),
            release(
                26,
                "6B91",
                Some("https://storage.googleapis.com/x/image.tar.gz"),
            ),
        ];
        let images = cloud_os_candidates(&releases);
        let urls: Vec<&str> = images.iter().map(|image| image.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://updates.cdn-apple.com/c",
                "https://updates.cdn-apple.com/a"
            ]
        );
        // The image is the newest release's that carries it.
        assert_eq!(images[1].pcc.as_ref().unwrap().index, 20);
        assert_eq!(images[0].digest, Some(Digest::SHA256("ab".repeat(32))));
        assert!(
            images[0]
                .licence
                .as_ref()
                .unwrap()
                .title
                .contains("non-commercial")
        );
    }
}
