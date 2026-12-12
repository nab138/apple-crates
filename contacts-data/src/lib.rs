//! Address-book data as a client edits it: a lossless vCard editor and the
//! raw-card resource types a CardDAV server hands out. No session, network or
//! Apple protocol code lives here.

use thiserror::Error;

mod vcard;
pub use vcard::*;

#[derive(Debug, Error)]
pub enum ContactsError {
    #[error("A new contact must have a valid vCard and UUID.")]
    InvalidCard,
    #[error("This contact changed in iCloud. Refresh it before saving or deleting.")]
    Conflict,
    #[error("The server did not provide a strong contact version; editing is unavailable.")]
    MissingVersion,
    #[error("The server returned an unsafe contact URL.")]
    UnsafeUrl,
}

/// An address book discovered from the account's CardDAV home.
#[derive(Clone)]
pub struct AddressBook {
    pub url: String,
    pub name: String,
}

/// A raw card and the identity/version required for conditional writes.
/// Contact content is deliberately omitted from Debug output.
#[derive(Clone)]
pub struct ContactResource {
    pub url: String,
    pub etag: Option<String>,
    pub vcard: String,
}
