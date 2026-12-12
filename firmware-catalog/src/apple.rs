use crate::{Digest, Image, Kind, Source, os_licence};
use ios_catalog::{Catalog, CatalogError};

/// Every restore image Apple's catalog lists for `product_type`, newest first.
pub async fn ios_images(
    client: &reqwest::Client,
    product_type: &str,
) -> Result<Vec<Image>, CatalogError> {
    Ok(images_of(&Catalog::fetch(client).await?, product_type))
}

fn images_of(catalog: &Catalog, product_type: &str) -> Vec<Image> {
    catalog
        .releases(product_type)
        .into_iter()
        .map(|release| Image {
            kind: Kind::IOS,
            source: Source::Apple,
            licence: Some(os_licence(product_type, &release.version)),
            version: release.version,
            build: release.build,
            url: release.url,
            digest: Some(Digest::SHA1(release.sha1)),
            size: None,
            cloud_os: None,
            pcc: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CATALOG: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>MobileDeviceSoftwareVersionsByVersion</key>
  <dict><key>17</key><dict><key>MobileDeviceSoftwareVersions</key><dict>
    <key>iPhone17,3</key><dict>
      <key>23G71</key><dict><key>Restore</key><dict><key>ProductVersion</key><string>26.6</string><key>BuildVersion</key><string>23G71</string>
        <key>FirmwareURL</key><string>https://example.test/26.6.ipsw</string><key>FirmwareSHA1</key><string>aa</string></dict></dict>
      <key>23G90</key><dict><key>Restore</key><dict><key>ProductVersion</key><string>26.6.2</string><key>BuildVersion</key><string>23G90</string>
        <key>FirmwareURL</key><string>https://example.test/26.6.2.ipsw</string><key>FirmwareSHA1</key><string>bb</string></dict></dict>
      <key>23G80</key><dict><key>SameAs</key><string>23G90</string></dict>
    </dict>
  </dict></dict></dict>
</dict></plist>"#;

    #[test]
    fn the_catalogs_restores_are_images_with_their_licence() {
        let catalog = Catalog::from_plist(CATALOG.as_bytes()).unwrap();
        let images = images_of(&catalog, "iPhone17,3");
        let versions: Vec<&str> = images.iter().map(|image| image.version.as_str()).collect();
        assert_eq!(versions, ["26.6.2", "26.6"]);
        assert_eq!(images[0].digest, Some(Digest::SHA1("bb".to_string())));
        assert_eq!(images[0].source, Source::Apple);
        assert!(
            images[0]
                .licence
                .as_ref()
                .unwrap()
                .url
                .ends_with("iOS26_iPadOS26.pdf")
        );
        assert!(images_of(&catalog, "iPhone1,1").is_empty());
    }
}
