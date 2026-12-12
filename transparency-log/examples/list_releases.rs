use transparency_log::pcc;

/// Prints the newest Private Cloud Compute releases: `cargo run -p transparency-log --example list_releases [count]`.
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let count: usize = std::env::args()
        .nth(1)
        .map(|count| count.parse())
        .transpose()?
        .unwrap_or(10);

    let client = reqwest::Client::builder()
        .tls_certs_merge([reqwest::Certificate::from_der(
            apple_certificates::APPLE_ROOT_CA,
        )?])
        .build()?;
    let releases = pcc::releases(&client).await?;
    println!("{} releases in the log", releases.len());

    for release in releases.iter().rev().take(count) {
        let cloud_os = release
            .cloud_os
            .as_ref()
            .map(|cloud_os| cloud_os.build.as_str())
            .unwrap_or("-");
        let os_url = release
            .os_asset()
            .map(|asset| asset.url.as_str())
            .unwrap_or("-");

        println!(
            "{:>7}  {:<12}  {:<10}  {os_url}",
            release.index, release.build, cloud_os
        );
    }

    Ok(())
}
