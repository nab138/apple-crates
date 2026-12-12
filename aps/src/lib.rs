//! Device activation and connections to the Apple Push Service.
//!
//! Activation yields a device identity. The courier handshake then yields a
//! push token. Neither operation requires an Apple account or anisette.

mod activation;
mod certified_key;
mod connection;
mod macos_signer;
mod protocol;

pub use activation::{
    ActivationDevice, ActivationError, ActivationSignature, ActivationSigner, PushIdentity,
    activate,
};
pub use certified_key::{
    CertifiedKey, IdentityError, NonceError, NonceKind, certificate_signing_request, sign_sha1,
    signed_nonce,
};
pub use connection::{
    ConnectError, Event, Notification, PushConnection, PushToken, SendError, SendStatus,
};
pub use macos_signer::MacOsActivationSigner;
pub use protocol::CourierError;

