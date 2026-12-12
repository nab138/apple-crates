//! Prints the restore Apple offers for a model, from the live catalog.
//!
//!     cargo run -p ios-catalog --example release -- iPhone17,3 [BUILD]

use ios_catalog::Catalog;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = std::env::args().skip(1);
    let product_type = arguments
        .next()
        .ok_or("a product type, such as iPhone17,3")?;
    let build = arguments.next();
    let catalog = Catalog::fetch(&reqwest::Client::new()).await?;
    match catalog.release(&product_type, build.as_deref()) {
        Some(release) => println!(
            "{} ({})\n{}\nSHA-1 {}",
            release.version, release.build, release.url, release.sha1
        ),
        None => println!("The catalog does not list {product_type}"),
    }
    Ok(())
}
