//! Apple-silicon Macs, their boards and names. Apple's restore catalog keys each
//! model identifier by its chip and board ID; the universal restore image's
//! `BuildManifest.plist` names the board and its device tree for each such pair,
//! and the device tree names the Mac.

use crate::Error;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const RESTORE_CATALOG: &str =
    "https://mesu.apple.com/assets/macos/com_apple_macOSIPSW/com_apple_macOSIPSW.xml";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Model {
    /// For example `Mac16,8`.
    pub identifier: String,
    /// The board as release catalogs list it, for example `J614sAP`, in any case.
    pub board: String,
    /// What About This Mac calls it, in English, for example `MacBook Pro
    /// (14-inch, Nov 2024)`.
    #[serde(default)]
    pub name: String,
}

#[derive(Deserialize)]
struct RestoreCatalog {
    #[serde(rename = "MobileDeviceProductTypes")]
    product_types: ProductTypes,
    #[serde(rename = "MobileDeviceSoftwareVersionsByVersion")]
    versions: HashMap<String, Versions>,
}

#[derive(Deserialize)]
struct ProductTypes {
    // Keyed by (board << 24) | chip, in decimal.
    #[serde(rename = "DFU")]
    dfu: HashMap<String, String>,
}

#[derive(Deserialize)]
struct Versions {
    #[serde(rename = "MobileDeviceSoftwareVersions")]
    models: HashMap<String, HashMap<String, Build>>,
}

#[derive(Deserialize)]
struct Build {
    #[serde(rename = "Restore")]
    restore: Option<Restore>,
}

#[derive(Deserialize)]
struct Restore {
    #[serde(rename = "FirmwareURL")]
    url: String,
    #[serde(rename = "ProductVersion")]
    version: String,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(rename = "BuildIdentities")]
    identities: Vec<Identity>,
}

#[derive(Deserialize)]
struct Identity {
    #[serde(rename = "ApChipID")]
    chip: String,
    #[serde(rename = "ApBoardID")]
    board: String,
    #[serde(rename = "Info")]
    info: IdentityInfo,
    #[serde(rename = "Manifest")]
    manifest: Components,
}

#[derive(Deserialize)]
struct IdentityInfo {
    #[serde(rename = "DeviceClass")]
    device_class: String,
}

#[derive(Deserialize)]
struct Components {
    #[serde(rename = "DeviceTree")]
    device_tree: Component,
}

#[derive(Deserialize)]
struct Component {
    #[serde(rename = "Info")]
    info: ComponentInfo,
}

#[derive(Deserialize)]
struct ComponentInfo {
    #[serde(rename = "Path")]
    path: String,
}

/// Every Apple-silicon Mac the newest restore image supports, by identifier.
pub async fn apple_silicon_models(client: &reqwest::Client) -> Result<Vec<Model>, Error> {
    let catalog = client
        .get(RESTORE_CATALOG)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    let catalog: RestoreCatalog = plist::from_bytes(&catalog).map_err(|_| Error::InvalidCatalog)?;
    // One universal image restores every Mac; the newest names the newest boards.
    let image = catalog
        .versions
        .values()
        .flat_map(|versions| versions.models.values())
        .flat_map(|builds| builds.values())
        .filter_map(|build| build.restore.as_ref())
        .max_by_key(|restore| crate::version_key(&restore.version))
        .ok_or(Error::InvalidCatalog)?;
    let url = image.url.clone();
    let mut archive = remote_zip::RemoteZip::open(client, &url).await?;
    let manifest: Manifest = plist::from_bytes(&archive.file("BuildManifest.plist").await?)
        .map_err(|_| Error::InvalidCatalog)?;

    let hex = |text: &str| u32::from_str_radix(text.trim_start_matches("0x"), 16).ok();
    let boards: HashMap<(u32, u32), (String, String)> = manifest
        .identities
        .into_iter()
        .filter_map(|identity| {
            Some((
                (hex(&identity.chip)?, hex(&identity.board)?),
                (
                    identity.info.device_class,
                    identity.manifest.device_tree.info.path,
                ),
            ))
        })
        .collect();
    // Each identifier with its board and device tree.
    let mut macs: Vec<(String, &str, &str)> = catalog
        .product_types
        .dfu
        .into_iter()
        .filter(|(_, identifier)| !identifier.starts_with("VirtualMac"))
        .filter_map(|(key, identifier)| {
            let key: u32 = key.parse().ok()?;
            let (board, tree) = boards.get(&(key & 0xFFFF, key >> 24))?;
            Some((identifier, board.as_str(), tree.as_str()))
        })
        .collect();
    macs.sort_by(|a, b| a.0.cmp(&b.0));
    macs.dedup_by(|a, b| a.0 == b.0);

    // About 60 boards, each tree well under 100 kB. A reader fetches one range at a time, so the
    // trees are split between a few readers of the same image that work side by side.
    let trees: Vec<&str> = macs.iter().map(|(_, _, tree)| *tree).collect();
    let url = &url;
    let chunks: Vec<Vec<String>> =
        futures_util::future::try_join_all(trees.chunks(trees.len().div_ceil(6).max(1)).map(
            |trees| async move {
                let mut image = remote_zip::RemoteZip::open(client, url).await?;
                let mut names: Vec<String> = Vec::new();
                for tree in trees {
                    names.push(crate::device_tree::product_description(
                        &image.file(tree).await?,
                    )?);
                }
                Ok::<_, Error>(names)
            },
        ))
        .await?;
    let names: Vec<String> = chunks.into_iter().flatten().collect();
    Ok(macs
        .into_iter()
        .zip(names)
        .map(|((identifier, board, _), name)| Model {
            identifier,
            board: board.into(),
            name,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "contacts Apple's restore catalog and reads part of a restore image"]
    async fn maps_models_to_boards() {
        let models = apple_silicon_models(&reqwest::Client::new()).await.unwrap();
        let board = |identifier: &str| {
            models
                .iter()
                .find(|model| model.identifier == identifier)
                .map(|model| model.board.to_ascii_lowercase())
        };
        assert_eq!(board("MacBookPro17,1").as_deref(), Some("j293ap"));
        assert_eq!(board("Mac16,8").as_deref(), Some("j614sap"));
        assert!(models.len() > 50);
        let name = |identifier: &str| {
            let model = models.iter().find(|model| model.identifier == identifier);
            model.map(|model| model.name.as_str())
        };
        assert_eq!(name("Mac16,8"), Some("MacBook Pro (14-inch, Nov 2024)"));
        assert!(models.iter().all(|model| !model.name.is_empty()));
    }
}
