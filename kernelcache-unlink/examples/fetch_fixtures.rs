use firmware_catalog::{cloud_os_candidates, inspect_cloud_os};
use remote_zip::RemoteZip;
use sha2::{Digest, Sha256};

/// Downloads only the kernelcache entries of cloudOS images into a directory:
/// `cargo run -p kernelcache-unlink --example fetch_fixtures <directory> [images to inspect]`.
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = std::env::args().skip(1);
    let directory = arguments.next().expect("a destination directory");
    let limit: usize = arguments.next().map_or(40, |limit| limit.parse().unwrap());
    let client = reqwest::Client::builder()
        .tls_certs_merge([reqwest::Certificate::from_der(
            apple_certificates::APPLE_ROOT_CA,
        )?])
        .build()?;
    let releases = transparency_log::pcc::releases(&client).await?;
    let images = inspect_cloud_os(&client, cloud_os_candidates(&releases), limit).await;
    let mut readme = String::from(
        "# Kernelcache fixtures\n\nOnly the kernelcache entries of public cloudOS images, fetched with `cargo run -p kernelcache-unlink --example fetch_fixtures`. Point `KC_FIXTURES` at this directory to run the ignored tests of `kernelcache-unlink`.\n\n",
    );
    for (wanted_build, entry_hint) in [
        ("23E244", "kernelcache.release.vresearch101"),
        ("23E5207q", "kernelcache.release.vphone600"),
        ("23E5207q", "kernelcache.release.vresearch101"),
    ] {
        let image = images
            .iter()
            .find(|image| image.build == wanted_build)
            .unwrap_or_else(|| panic!("{wanted_build} is not among the inspected images"));
        let mut zip = RemoteZip::open(&client, &image.url).await?;
        let names: Vec<String> = zip
            .names()
            .into_iter()
            .filter(|name| name.contains("kernelcache"))
            .collect();
        println!("{} {}: {names:?}", image.version, image.build);
        let name = names
            .iter()
            .find(|name| name.as_str() == entry_hint)
            .unwrap_or_else(|| panic!("no {entry_hint} kernelcache in {names:?}"));
        let path = format!("{directory}/{}.{}", image.build, name);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(_) => {
                let bytes = zip.file(name).await?;
                std::fs::write(&path, &bytes)?;
                bytes
            }
        };
        let digest = hex(&Sha256::digest(&bytes));
        readme += &format!(
            "- `{path}`\n  - cloudOS {} ({})\n  - source: {}\n  - entry: `{name}`\n  - size: {} bytes\n  - SHA-256: {digest}\n",
            image.version,
            image.build,
            image.url,
            bytes.len()
        );
    }
    std::fs::write(format!("{directory}/README.md"), readme)?;
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
