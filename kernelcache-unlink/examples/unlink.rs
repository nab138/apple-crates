use kernelcache_unlink::{KernelCollection, parse_known_symbols, unwrap_im4p};

/// Writes the KDK of a kernelcache: `cargo run --release -p kernelcache-unlink --example unlink
/// <kernelcache> <output directory> [symbol map JSON]`.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = std::env::args().skip(1);
    let kernelcache = std::fs::read(arguments.next().expect("a kernelcache path"))?;
    let output = arguments.next().expect("an output directory");
    let known = match arguments.next() {
        Some(path) => parse_known_symbols(&std::fs::read(path)?)?,
        None => Default::default(),
    };
    let collection_bytes = unwrap_im4p(&kernelcache)?;
    let collection = KernelCollection::parse(&collection_bytes)?;
    println!("{} entries", collection.entries().count());
    let analysis = collection.analyse(&known)?;
    let kdk = analysis.kdk()?;
    let path = kdk.write(std::path::Path::new(&output))?;
    println!("{} files in {}", kdk.files.len(), path.display());
    Ok(())
}
