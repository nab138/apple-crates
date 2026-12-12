//! Apple Identity Services (IDS): the device-to-device messaging layer iCloud
//! Keychain pairing rides on. This crate covers registration — obtaining an IDS
//! identity certificate from the account's delegate auth token (no device
//! validation data) and registering the device for an IDS service — on top of
//! the `aps` push connection.

mod authenticate;
mod identity;
mod message_identity;
mod register;

pub use authenticate::{AuthenticateError, authenticate_ds};
pub use identity::{IdentityError, IdsIdentity, realm_user_common_name};
pub use message_identity::{
    MessageIdentity, MessageIdentityError, PUBLIC_MESSAGE_IDENTITY_VERSION,
};
pub use register::{RegisterDevice, RegisterError, RegisterOutcome, register};
