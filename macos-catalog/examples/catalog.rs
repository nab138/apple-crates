//! Print the catalog as JSON, for example to refresh a bundled offline copy.

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let catalog = macos_catalog::catalog(&reqwest::Client::new()).await?;
    println!("{}", serde_json::to_string_pretty(&catalog)?);
    Ok(())
}
