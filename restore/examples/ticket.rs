//! Asks Apple's signing server for a device's AP ticket, as a restore does.
//!
//!     cargo run -p restore --example ticket -- BUILDMANIFEST "CPID:… BDID:… ECID:… NONC:…"
//!
//! The second argument is the device's DFU or recovery serial string (or the fields of it).

use idevice::services::restore::DeviceInfo;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = std::env::args().skip(1);
    let manifest = arguments.next().ok_or("a BuildManifest.plist")?;
    let serial = arguments.next().ok_or("the device's serial string")?;
    let manifest: plist::Dictionary = plist::from_file(manifest)?;
    let device = DeviceInfo::parse(&serial);
    let identities = manifest
        .get("BuildIdentities")
        .and_then(|identities| identities.as_array())
        .ok_or("no build identities")?;
    let identity = identities
        .first()
        .and_then(|identity| identity.as_dictionary())
        .ok_or("no build identity")?;
    let ticket = restore::ap_ticket(identity, &device).await?;
    println!(
        "ticket: {} bytes, starts {:02x?}",
        ticket.len(),
        &ticket[..ticket.len().min(8)]
    );
    Ok(())
}
