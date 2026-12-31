use crate::error::Error;
use aes::Aes256;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// HKDF-SHA256 from `key`, with the label and an optional little-endian index as `info`.
pub(crate) fn derive<const N: usize>(
    key: &[u8],
    salt: &[u8],
    label: &str,
    index: Option<u32>,
) -> [u8; N] {
    let mut info = label.as_bytes().to_vec();
    if let Some(index) = index {
        info.extend(index.to_le_bytes());
    }
    let salt = if salt.is_empty() { None } else { Some(salt) };
    let mut out = [0u8; N];
    // N is at most 80, far below the 255 * 32 byte limit, so this can't fail.
    Hkdf::<Sha256>::new(salt, key)
        .expand(&info, &mut out)
        .expect("HKDF output length is below the limit");
    out
}

/// What an 80-byte derived header key holds: an HMAC key, an AES-256 key and the CTR counter.
pub(crate) struct HeaderKey {
    mac: [u8; 32],
    key: [u8; 32],
    iv: [u8; 16],
}

impl HeaderKey {
    pub(crate) fn new(bytes: [u8; 80]) -> HeaderKey {
        let mut mac = [0u8; 32];
        let mut key = [0u8; 32];
        let mut iv = [0u8; 16];
        mac.copy_from_slice(&bytes[..32]);
        key.copy_from_slice(&bytes[32..64]);
        iv.copy_from_slice(&bytes[64..]);
        HeaderKey { mac, key, iv }
    }

    pub(crate) fn decrypt(&self, data: &mut [u8]) -> Result<(), Error> {
        let mut cipher = Ctr128BE::<Aes256>::new_from_slices(&self.key, &self.iv)
            .map_err(|_| Error::Malformed("header key has the wrong length"))?;
        cipher.apply_keystream(data);
        Ok(())
    }

    /// Every AEA HMAC is HMAC-SHA256 of the salt, the data and the salt's length as a u64.
    fn hmac(&self, salt: &[&[u8]], data: &[u8]) -> Result<Hmac<Sha256>, Error> {
        let mut hmac = Hmac::<Sha256>::new_from_slice(&self.mac)
            .map_err(|_| Error::Malformed("header key has the wrong length"))?;
        let mut salt_length = 0u64;
        for part in salt {
            hmac.update(part);
            salt_length += part.len() as u64;
        }
        hmac.update(data);
        hmac.update(&salt_length.to_le_bytes());
        Ok(hmac)
    }

    pub(crate) fn verify(
        &self,
        salt: &[&[u8]],
        data: &[u8],
        expected: &[u8],
        what: impl FnOnce() -> String,
    ) -> Result<(), Error> {
        self.hmac(salt, data)?
            .verify_slice(expected)
            .map_err(|_| Error::Authentication(what()))
    }

    #[cfg(test)]
    pub(crate) fn tag(&self, salt: &[&[u8]], data: &[u8]) -> Result<[u8; 32], Error> {
        Ok(self.hmac(salt, data)?.finalize().into_bytes().into())
    }
}
