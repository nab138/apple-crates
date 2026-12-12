//! AppleDB, an unofficial site that keeps the restore images Apple has published, including those
//! its own catalog no longer lists. Nothing here is called by the rest of the library: ask AppleDB
//! only when the user asks to see more versions.

use crate::{Digest, Image, Kind, Source, os_licence};
use ios_catalog::version_key;
use serde::Deserialize;

const API: &str = "https://api.appledb.dev";
const SITE: &str = "https://appledb.dev";

#[derive(Debug, thiserror::Error)]
pub enum AppleDBError {
    #[error("Cannot reach AppleDB: {0}")]
    Network(#[from] reqwest::Error),
    #[error("AppleDB sent a list that cannot be read: {0}")]
    Parsing(#[from] serde_json::Error),
}

#[derive(Deserialize)]
struct Firmware {
    version: String,
    build: String,
    #[serde(default)]
    released: String,
    #[serde(default)]
    internal: bool,
    #[serde(default)]
    sources: Vec<Restore>,
}

#[derive(Deserialize)]
struct Restore {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "deviceMap", default)]
    devices: Vec<String>,
    #[serde(default)]
    links: Vec<Link>,
    #[serde(default)]
    hashes: Hashes,
    size: Option<u64>,
}

#[derive(Deserialize)]
struct Link {
    url: String,
    #[serde(default)]
    active: bool,
}

#[derive(Default, Deserialize)]
struct Hashes {
    sha1: Option<String>,
    #[serde(rename = "sha2-256")]
    sha256: Option<String>,
}

/// AppleDB's page for choosing a device, which is where `device_url` falls back to.
pub const DEVICE_SELECTION_URL: &str = "https://appledb.dev/device-selection/";

/// A device group, as `/group/main.json` lists them: the page of a device is the page of its
/// group, or of its subgroup when the group has one for it (iPhone 16 and iPhone 16 Plus).
#[derive(Deserialize)]
struct Group {
    name: String,
    #[serde(default)]
    devices: Vec<String>,
    #[serde(default)]
    subgroups: Vec<Subgroup>,
}

#[derive(Deserialize)]
struct Subgroup {
    name: String,
    #[serde(default)]
    devices: Vec<String>,
}

/// The page on AppleDB of the device with this product type (`iPhone17,3`), where the user can
/// look for a version and download its image themselves. AppleDB names its pages after device
/// groups, not after product types or marketing names, so the group list (about 250 kB) is read
/// to find the page. A device the list does not have gets AppleDB's device selection page.
pub async fn device_url(
    client: &reqwest::Client,
    product_type: &str,
) -> Result<String, AppleDBError> {
    let body = client
        .get(format!("{API}/group/main.json"))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    let groups: Vec<Group> = serde_json::from_slice(&body)?;
    Ok(page_of(&groups, product_type))
}

fn page_of(groups: &[Group], product_type: &str) -> String {
    let named = |group: &Group| {
        group
            .subgroups
            .iter()
            .find(|subgroup| subgroup.devices.iter().any(|device| device == product_type))
            .map_or(&group.name, |subgroup| &subgroup.name)
            .replace(' ', "-")
    };
    groups
        .iter()
        .find(|group| group.devices.iter().any(|device| device == product_type))
        .map_or(DEVICE_SELECTION_URL.to_string(), |group| {
            format!("{SITE}/device/{}.html", named(group))
        })
}

/// Every restore image AppleDB lists for `product_type`, newest first, marked as unofficial. Its
/// lists are large (tens of megabytes): call this only when the user asks. Images already in
/// `known` are left out.
pub async fn ios_images(
    client: &reqwest::Client,
    product_type: &str,
    known: &[Image],
) -> Result<Vec<Image>, AppleDBError> {
    let list = match product_type {
        _ if product_type.starts_with("Watch") => "watchOS",
        _ if product_type.starts_with("AppleTV") => "tvOS",
        _ => "iOS",
    };
    let body = client
        .get(format!("{API}/ios/{list}/main.json"))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    let firmwares: Vec<Firmware> = serde_json::from_slice(&body)?;
    Ok(images_of(&firmwares, product_type, known))
}

fn images_of(firmwares: &[Firmware], product_type: &str, known: &[Image]) -> Vec<Image> {
    let mut images: Vec<(String, Image)> = Vec::new();
    for firmware in firmwares.iter().filter(|firmware| !firmware.internal) {
        let restore = firmware
            .sources
            .iter()
            .filter(|source| source.kind == "ipsw")
            .find(|source| source.devices.iter().any(|device| device == product_type));
        let link = restore.and_then(|source| source.links.iter().find(|link| link.active));
        if let (Some(source), Some(link)) = (restore, link)
            && !known.iter().any(|image| image.url == link.url)
            && !images.iter().any(|(_, image)| image.url == link.url)
        {
            // The list is served over HTTP at times; the image is taken over HTTPS.
            let url = link.url.replacen("http://", "https://", 1);
            images.push((
                firmware.released.clone(),
                Image {
                    kind: Kind::IOS,
                    source: Source::AppleDB,
                    version: firmware.version.clone(),
                    build: firmware.build.clone(),
                    url,
                    digest: source
                        .hashes
                        .sha256
                        .clone()
                        .map(Digest::SHA256)
                        .or_else(|| source.hashes.sha1.clone().map(Digest::SHA1)),
                    size: source.size,
                    licence: Some(os_licence(product_type, &firmware.version)),
                    cloud_os: None,
                    pcc: None,
                },
            ));
        }
    }
    images.sort_by(|(a_date, a), (b_date, b)| {
        b_date
            .cmp(a_date)
            .then(version_key(&b.version).cmp(&version_key(&a.version)))
    });
    images.into_iter().map(|(_, image)| image).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = r#"[
      {"version":"26.6.2","build":"23G90","released":"2026-09-08","sources":[
        {"type":"ota","deviceMap":["iPhone17,3"],"links":[{"url":"https://x.test/ota.zip","active":true}]},
        {"type":"ipsw","deviceMap":["iPhone17,3"],"links":[
           {"url":"https://x.test/26.6.2.ipsw","active":true}],
         "hashes":{"sha1":"aa","sha2-256":"bb"},"size":11}]},
      {"version":"26.5","build":"23F77","released":"2026-06-01","sources":[
        {"type":"ipsw","deviceMap":["iPhone17,3","iPhone17,4"],"links":[
           {"url":"http://x.test/gone.ipsw","active":false},{"url":"http://x.test/26.5.ipsw","active":true}],
         "hashes":{"sha1":"cc"}}]},
      {"version":"26.4","build":"23E246","released":"2026-03-01","sources":[
        {"type":"ipsw","deviceMap":["iPad16,1"],"links":[{"url":"https://x.test/ipad.ipsw","active":true}]}]},
      {"version":"27.0 internal","build":"24Axx","released":"2026-10-01","internal":true,"sources":[
        {"type":"ipsw","deviceMap":["iPhone17,3"],"links":[{"url":"https://x.test/internal.ipsw","active":true}]}]},
      {"version":"25.0","build":"22A","released":"2025-01-01"}
    ]"#;

    fn listed(known: &[Image]) -> Vec<Image> {
        images_of(
            &serde_json::from_str::<Vec<Firmware>>(LIST).unwrap(),
            "iPhone17,3",
            known,
        )
    }

    #[test]
    fn the_device_has_its_active_restore_images_marked_unofficial() {
        let images = listed(&[]);
        let builds: Vec<&str> = images.iter().map(|image| image.build.as_str()).collect();
        assert_eq!(builds, ["23G90", "23F77"]);
        assert!(images.iter().all(|image| image.source == Source::AppleDB));
        assert_eq!(images[0].digest, Some(Digest::SHA256("bb".to_string())));
        assert_eq!(images[0].size, Some(11));
        assert_eq!(images[1].url, "https://x.test/26.5.ipsw");
        assert_eq!(images[1].digest, Some(Digest::SHA1("cc".to_string())));
    }

    #[test]
    fn what_apple_lists_is_not_repeated() {
        let apple = Image {
            url: "https://x.test/26.6.2.ipsw".to_string(),
            ..listed(&[])[0].clone()
        };
        let images = listed(&[apple]);
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].build, "23F77");
    }

    #[test]
    fn a_device_page_is_named_after_its_group() {
        let groups: Vec<Group> = serde_json::from_str(
            r#"[
              {"name":"Apple USB SuperDrive","devices":["Apple USB SuperDrive"]},
              {"name":"iPhone 16","devices":["iPhone17,3","iPhone17,4"],"subgroups":[
                {"name":"iPhone 16","devices":["iPhone17,3"]},
                {"name":"iPhone 16 Plus","devices":["iPhone17,4"]}]},
              {"name":"Apple Watch Series 9","devices":["Watch7,1","Watch7,2"]},
              {"name":"iPad mini (A17 Pro)","devices":["iPad16,1","iPad16,2"]}]"#,
        )
        .unwrap();
        for (product_type, page) in [
            ("iPhone17,3", "iPhone-16"),
            ("iPhone17,4", "iPhone-16-Plus"),
            ("Watch7,2", "Apple-Watch-Series-9"),
            ("iPad16,1", "iPad-mini-(A17-Pro)"),
        ] {
            assert_eq!(
                page_of(&groups, product_type),
                format!("https://appledb.dev/device/{page}.html")
            );
        }
        assert_eq!(page_of(&groups, "Watch99,1"), DEVICE_SELECTION_URL);
    }
}
