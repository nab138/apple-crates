//! The IDS identity: an RSA key and the certificate Apple issues for it through
//! `authenticateDS`. Modelled on `aps::PushIdentity` but kept separate — IDS
//! authenticates with its own certificate, issued from the account's delegate
//! auth token rather than from device activation.

use aps::CertifiedKey;
use rsa::RsaPrivateKey;
use sha1::{Digest, Sha1};

pub use aps::IdentityError;

/// An RSA key and the IDS certificate Apple issued for it. Both are needed to
/// authenticate IDS requests: the certificate identifies the registration and
/// the key signs each request.
#[derive(Clone)]
pub struct IdsIdentity {
    certified_key: CertifiedKey,
}

impl IdsIdentity {
    /// Pair a DER certificate with its key, checking that they match.
    pub fn new(certificate: Vec<u8>, private_key: RsaPrivateKey) -> Result<Self, IdentityError> {
        Ok(IdsIdentity {
            certified_key: CertifiedKey::new(certificate, private_key)?,
        })
    }

    pub fn certificate(&self) -> &[u8] {
        self.certified_key.certificate()
    }

    pub fn private_key(&self) -> &RsaPrivateKey {
        self.certified_key.private_key()
    }
}

/// The IDS CSR subject common name for a realm user id: the lowercase hex
/// SHA-1 of the id string. Pass it to [`aps::certificate_signing_request`].
pub fn realm_user_common_name(realm_user_id: &str) -> String {
    hex::encode(Sha1::digest(realm_user_id.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_common_name_is_the_hex_sha1_of_the_realm_user_id() {
        // SHA-1("abc"), lowercase.
        assert_eq!(
            realm_user_common_name("abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }
}
