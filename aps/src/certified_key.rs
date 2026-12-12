use rsa::pkcs8::{DecodePublicKey, EncodePublicKey};
use rsa::rand_core::{OsRng, RngCore};
use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha1::{Digest, Sha1};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use x509_cert::Certificate;
use x509_cert::der::asn1::{Any, BitString};
use x509_cert::der::{Decode, Encode};
use x509_cert::request::{CertReq, CertReqInfo};
use x509_cert::spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("Invalid RSA private key: {0}")]
    PrivateKey(#[from] rsa::Error),
    #[error("Invalid device certificate: {0}")]
    Certificate(#[from] x509_cert::der::Error),
    #[error("Invalid certificate public key: {0}")]
    PublicKey(#[from] rsa::pkcs8::spki::Error),
    #[error("The certificate does not match the private key")]
    KeyMismatch,
}

#[derive(Debug, Error)]
pub enum NonceError {
    #[error("System clock precedes Unix epoch: {0}")]
    Clock(#[from] std::time::SystemTimeError),
    #[error("Nonce signing failed: {0}")]
    Signing(#[from] rsa::Error),
}

/// A DER certificate Apple issued and the RSA key it certifies. Both are needed to
/// authenticate: the certificate identifies the registration and the key signs each
/// request. Not `Debug`: the key is a long-lived credential.
#[derive(Clone)]
pub struct CertifiedKey {
    certificate: Vec<u8>,
    private_key: RsaPrivateKey,
}

impl CertifiedKey {
    /// Pairs a DER certificate with its key, checking that they match.
    pub fn new(certificate: Vec<u8>, private_key: RsaPrivateKey) -> Result<Self, IdentityError> {
        private_key.validate()?;

        let public_key = RsaPublicKey::from_public_key_der(
            &Certificate::from_der(&certificate)?
                .tbs_certificate
                .subject_public_key_info
                .to_der()?,
        )?;

        if public_key != private_key.to_public_key() {
            Err(IdentityError::KeyMismatch)
        } else {
            Ok(CertifiedKey {
                certificate,
                private_key,
            })
        }
    }

    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    pub fn private_key(&self) -> &RsaPrivateKey {
        &self.private_key
    }
}

/// RSA PKCS#1 v1.5 signature over SHA-1(`data`), the scheme APS and IDS both use.
/// The DigestInfo is built by hand so this is independent of which `digest` crate
/// version `rsa` pulls in.
pub fn sign_sha1(key: &RsaPrivateKey, data: &[u8]) -> Result<Vec<u8>, rsa::Error> {
    key.sign_with_rng(
        &mut OsRng,
        Pkcs1v15Sign::new_unprefixed(),
        &sha1_digest_info(data),
    )
}

/// The SHA-1 DigestInfo (OID 1.3.14.3.2.26) followed by the 20-byte hash of `data`.
fn sha1_digest_info(data: &[u8]) -> [u8; 35] {
    let mut digest_info = [0; 35];
    digest_info[..15].copy_from_slice(&[
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ]);
    digest_info[15..].copy_from_slice(&Sha1::digest(data));
    digest_info
}

/// The certificate signing request for `private_key`, signed RSA/SHA-1, with the
/// subject common name `common_name`.
pub(crate) fn certificate_request(
    private_key: &RsaPrivateKey,
    common_name: &str,
) -> Result<CertReq, IdentityError> {
    let info = CertReqInfo {
        version: Default::default(),
        subject: format!("CN={common_name}").parse()?,
        public_key: SubjectPublicKeyInfoOwned::from_der(
            private_key.to_public_key().to_public_key_der()?.as_bytes(),
        )?,
        attributes: Default::default(),
    };

    let signature = sign_sha1(private_key, &info.to_der()?)?;
    Ok(CertReq {
        info,
        algorithm: AlgorithmIdentifierOwned {
            // sha1WithRSAEncryption
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5"),
            parameters: Some(Any::null()),
        },
        signature: BitString::from_bytes(&signature)?,
    })
}

/// A DER certificate signing request for `private_key`, signed RSA/SHA-1, with the
/// subject common name `common_name`.
pub fn certificate_signing_request(
    private_key: &RsaPrivateKey,
    common_name: &str,
) -> Result<Vec<u8>, IdentityError> {
    Ok(certificate_request(private_key, common_name)?.to_der()?)
}

/// What a signed nonce authenticates; the first nonce byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceKind {
    /// The APS courier handshake.
    Push = 0,
    /// An HTTPS request to an IDS service.
    HTTPSRequest = 1,
}

/// A fresh 17-byte nonce — the kind, big-endian Unix milliseconds, then 8 random
/// bytes — and Apple's signature over it, prefixed with the version bytes `01 01`.
/// The signature covers the nonce followed by each of `fields` as `u32-be length ‖
/// bytes`; the APS handshake has no fields, an IDS request binds its bag key, body
/// and push token. Returns `(nonce, signature)`.
pub fn signed_nonce(
    key: &RsaPrivateKey,
    kind: NonceKind,
    fields: &[&[u8]],
) -> Result<(Vec<u8>, Vec<u8>), NonceError> {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    let mut nonce = Vec::with_capacity(17);
    nonce.push(kind as u8);
    nonce.extend_from_slice(&millis.to_be_bytes());
    let mut random = [0u8; 8];
    OsRng.fill_bytes(&mut random);
    nonce.extend_from_slice(&random);

    let mut payload = nonce.clone();
    for field in fields {
        payload.extend_from_slice(&(field.len() as u32).to_be_bytes());
        payload.extend_from_slice(field);
    }

    let mut signature = vec![0x01, 0x01];
    signature.extend_from_slice(&sign_sha1(key, &payload)?);
    Ok((nonce, signature))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> RsaPrivateKey {
        RsaPrivateKey::new(&mut OsRng, 1024).unwrap()
    }

    fn verifies(key: &RsaPrivateKey, data: &[u8], signature: &[u8]) -> bool {
        key.to_public_key()
            .verify(
                Pkcs1v15Sign::new_unprefixed(),
                &sha1_digest_info(data),
                signature,
            )
            .is_ok()
    }

    #[test]
    fn the_signed_nonce_binds_the_kind_and_the_fields() {
        let key = key();
        let fields: [&[u8]; 3] = [b"id-register", b"", b"body"];
        let (nonce, signature) = signed_nonce(&key, NonceKind::HTTPSRequest, &fields).unwrap();
        assert_eq!((nonce.len(), nonce[0]), (17, 1));
        assert_eq!(&signature[..2], &[1, 1]);

        // Signed over nonce ‖ Σ(u32-be length ‖ field), as a plain PKCS#1 v1.5 SHA-1 signature.
        let mut payload = nonce.clone();
        for field in fields {
            payload.extend_from_slice(&(field.len() as u32).to_be_bytes());
            payload.extend_from_slice(field);
        }
        assert!(verifies(&key, &payload, &signature[2..]));
        assert!(!verifies(&key, &nonce, &signature[2..]));
    }

    #[test]
    fn the_push_nonce_signs_the_bare_nonce() {
        let key = key();
        let (nonce, signature) = signed_nonce(&key, NonceKind::Push, &[]).unwrap();
        assert_eq!(nonce[0], 0);
        assert!(verifies(&key, &nonce, &signature[2..]));
    }

    #[test]
    fn the_request_names_its_subject_and_carries_a_verifiable_signature() {
        let key = key();
        let der = certificate_signing_request(&key, "abc123").unwrap();
        let request = CertReq::from_der(&der).unwrap();
        assert_eq!(request.info.subject.to_string(), "CN=abc123");
        assert!(verifies(
            &key,
            &request.info.to_der().unwrap(),
            request.signature.raw_bytes()
        ));
    }
}
