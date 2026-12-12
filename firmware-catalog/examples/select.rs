use firmware_catalog::{cloud_os_candidates, default_selection, inspect_cloud_os, ios_images};

/// Prints what can be installed on a device and the default: `cargo run -p firmware-catalog
/// --example select [product type] [images to inspect]`. Reads metadata only.
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = std::env::args().skip(1);
    let product_type = arguments.next().unwrap_or("iPhone17,3".to_string());
    let limit: usize = arguments
        .next()
        .map(|limit| limit.parse())
        .transpose()?
        .unwrap_or(12);
    let client = reqwest::Client::builder()
        .tls_certs_merge([reqwest::Certificate::from_der(
            apple_certificates::APPLE_ROOT_CA,
        )?])
        .build()?;

    let ios = ios_images(&client, &product_type).await?;
    for image in &ios {
        println!("iOS {} ({}) {}", image.version, image.build, image.url);
    }
    let releases = transparency_log::pcc::releases(&client).await?;
    let candidates = cloud_os_candidates(&releases);
    println!("{} cloudOS images in the log", candidates.len());
    let cloud_os = inspect_cloud_os(&client, candidates, limit).await;
    for image in &cloud_os {
        match &image.cloud_os {
            Some(info) => println!(
                "cloudOS {} ({}) vphone600: {} research: {}  PCC {}",
                info.version,
                info.build,
                info.has_vphone600,
                info.has_research_board,
                image.pcc.as_ref().map_or("", |pcc| pcc.build.as_str())
            ),
            None => println!("cloudOS unreadable {}", image.url),
        }
    }
    for research_board in [false, true] {
        let selection = default_selection(&ios, &cloud_os, research_board);
        println!("research board {research_board}: {selection:#?}");
    }
    Ok(())
}
