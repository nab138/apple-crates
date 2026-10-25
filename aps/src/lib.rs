mod activation;
mod connection;
mod protocol;
mod windows_signer;

pub use activation::*;
pub use connection::*;
pub use protocol::*;
pub use windows_signer::*;

/// DER-encoded Apple root needed by the push configuration HTTPS endpoint.
/// Add it to the HTTP client's trust store before connecting.
pub const APPLE_ROOT_CA: &[u8] = include_bytes!("../certs/AppleRootCA.der");
