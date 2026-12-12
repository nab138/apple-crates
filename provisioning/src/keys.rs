use crate::pkcs12;
use ::pkcs12::pfx::Pfx;
use ::pkcs12::safe_bag::SafeContents;
use cms::content_info::ContentInfo;
use der::asn1::{ObjectIdentifier, OctetString};
use der::{Decode, Encode, EncodePem};
use rsa::RsaPrivateKey;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::{Signature, SigningKey};
use rsa::pkcs8::EncryptedPrivateKeyInfo;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::rand_core::OsRng;
use sha1::Digest as _;
use thiserror::Error;
use x509_cert::Certificate;
use x509_cert::builder::{Builder, RequestBuilder};
use x509_cert::name::Name;

const ID_PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");

#[derive(Debug, Error)]
pub enum Error {
    #[error("Cannot create the certificate signing request: {0}")]
    Request(String),
    #[error("Expected an RSA private key in PEM, DER or PKCS #12 format")]
    InvalidKey,
    #[error("This file is protected by a password")]
    PasswordRequired,
    #[error("The password is not correct")]
    WrongPassword,
    #[error(
        "This file uses an outdated encryption; export it again with AES, for example with openssl -keypbe AES-256-CBC"
    )]
    LegacyEncryption,
    #[error("This private key does not belong to the certificate")]
    KeyMismatch,
    #[error("Cannot export the certificate: {0}")]
    PKCS12(#[from] pkcs12::Error),
}

/// A new key pair and the request that asks Apple to certify it.
pub struct SigningRequest {
    pub machine_id: String,
    pub machine_name: String,
    pub csr: String,
    /// PKCS #8, to be kept before the request is sent.
    pub private_key_pem: Vec<u8>,
    /// Names the private key, like `certificate_key_fingerprint` does for its certificate.
    pub public_key_fingerprint: String,
}

impl SigningRequest {
    /// A 2048-bit RSA key and a request for it, naming `machine_name` as its subject.
    pub fn generate(machine_name: &str) -> Result<SigningRequest, Error> {
        let request_error = |error: &dyn std::fmt::Display| Error::Request(error.to_string());
        let private_key = RsaPrivateKey::new(&mut OsRng, 2048).map_err(|e| request_error(&e))?;
        let public_key = private_key
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| request_error(&e))?;
        let private_key_pem = private_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| request_error(&e))?
            .as_bytes()
            .to_vec();
        let signer = SigningKey::<sha2_010::Sha256>::new(private_key);
        let subject: Name = format!("CN={machine_name}")
            .parse()
            .map_err(|e| request_error(&e))?;
        let csr = RequestBuilder::new(subject, &signer)
            .map_err(|e| request_error(&e))?
            .build::<Signature>()
            .map_err(|e| request_error(&e))?
            .to_pem(LineEnding::LF)
            .map_err(|e| request_error(&e))?;
        Ok(SigningRequest {
            machine_id: uuid::Uuid::new_v4().to_string().to_uppercase(),
            machine_name: machine_name.into(),
            csr,
            private_key_pem,
            public_key_fingerprint: fingerprint(public_key.as_bytes()),
        })
    }
}

/// The SHA-1 fingerprint of a DER public key, in upper-case hexadecimal.
pub fn fingerprint(bytes: &[u8]) -> String {
    sha1::Sha1::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

/// The fingerprint naming the private key of a DER certificate.
pub fn certificate_key_fingerprint(certificate: &[u8]) -> Option<String> {
    let public_key = Certificate::from_der(certificate)
        .ok()?
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .ok()?;
    Some(fingerprint(&public_key))
}

pub fn is_fingerprint(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The private key of `contents` that has the fingerprint, as PKCS #8 PEM.
///
/// The file may be a PEM, DER or PKCS #12 file, holding a PKCS #8 or PKCS #1 RSA key,
/// encrypted with `password` when it is not empty.
pub fn find_private_key(
    contents: &[u8],
    expected_fingerprint: &str,
    password: &str,
) -> Result<Vec<u8>, Error> {
    let key = read_private_keys(contents, password)?
        .into_iter()
        .find(|key| {
            public_key_fingerprint(key)
                .is_ok_and(|fingerprint| fingerprint.eq_ignore_ascii_case(expected_fingerprint))
        })
        .ok_or(Error::KeyMismatch)?;
    // Re-encode, dropping preambles such as OpenSSL's "Bag Attributes" and any
    // PKCS#1 framing, so that the signer reads every stored key the same way.
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|_| Error::InvalidKey)?;
    Ok(pem.as_bytes().to_vec())
}

/// The private key in the PKCS#8 DER form the signer takes.
pub fn signing_key_der(pem: &[u8]) -> Result<Vec<u8>, Error> {
    let key = decode_private_key(pem)?;
    let der = key.to_pkcs8_der().map_err(|_| Error::InvalidKey)?;
    Ok(der.as_bytes().to_vec())
}

/// A password-protected PKCS #12 file of the certificate and its private key.
pub fn export_pkcs12(
    certificate: &[u8],
    pem: &[u8],
    name: &str,
    password: &str,
) -> Result<Vec<u8>, Error> {
    Ok(pkcs12::encode(
        certificate,
        &decode_private_key(pem)?,
        name,
        password,
    )?)
}

/// The RSA private keys of a PEM, DER or PKCS #12 file.
fn read_private_keys(contents: &[u8], password: &str) -> Result<Vec<RsaPrivateKey>, Error> {
    let keys = match std::str::from_utf8(contents) {
        Ok(text) if text.contains("-----BEGIN") => read_pem_keys(text, password)?,
        _ => vec![read_der_key(contents, password)?],
    };
    if keys.is_empty() {
        Err(Error::InvalidKey)
    } else {
        Ok(keys)
    }
}

/// Every private key block of a PEM file, which may hold other blocks and text around them.
fn read_pem_keys(text: &str, password: &str) -> Result<Vec<RsaPrivateKey>, Error> {
    let mut keys = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        rest = &rest[start..];
        let Some(end) = rest.find("-----END ") else {
            break;
        };
        let after_end = &rest[end..];
        let block_end = end + after_end.find('\n').unwrap_or(after_end.len());
        let block = &rest[..block_end];
        rest = &rest[block_end..];

        let Ok((label, der)) = pem_rfc7468::decode_vec(block.trim().as_bytes()) else {
            if block.contains("Proc-Type:") {
                return Err(Error::LegacyEncryption);
            }
            continue;
        };
        match label {
            "PRIVATE KEY" => {
                keys.push(RsaPrivateKey::from_pkcs8_der(&der).map_err(|_| Error::InvalidKey)?)
            }
            "RSA PRIVATE KEY" => {
                keys.push(RsaPrivateKey::from_pkcs1_der(&der).map_err(|_| Error::InvalidKey)?)
            }
            "ENCRYPTED PRIVATE KEY" => keys.push(decrypt_pkcs8(&der, password)?),
            _ => {}
        }
    }
    if keys.is_empty() && text.contains("Proc-Type:") {
        return Err(Error::LegacyEncryption);
    }
    Ok(keys)
}

/// A key in binary: PKCS #8, PKCS #1, encrypted PKCS #8, or a PKCS #12 archive.
fn read_der_key(der: &[u8], password: &str) -> Result<RsaPrivateKey, Error> {
    if let Ok(key) = RsaPrivateKey::from_pkcs8_der(der) {
        return Ok(key);
    }
    if let Ok(key) = RsaPrivateKey::from_pkcs1_der(der) {
        return Ok(key);
    }
    if EncryptedPrivateKeyInfo::try_from(der).is_ok() {
        return decrypt_pkcs8(der, password);
    }
    read_pkcs12_key(der, password)
}

fn decrypt_pkcs8(der: &[u8], password: &str) -> Result<RsaPrivateKey, Error> {
    if password.is_empty() {
        return Err(Error::PasswordRequired);
    }
    RsaPrivateKey::from_pkcs8_encrypted_der(der, password).map_err(|_| Error::WrongPassword)
}

/// The first RSA key of a PKCS #12 file.
fn read_pkcs12_key(der: &[u8], password: &str) -> Result<RsaPrivateKey, Error> {
    const DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
    const KEY_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.1");
    const SHROUDED_KEY_BAG: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.2");

    let pfx = Pfx::from_der(der).map_err(|_| Error::InvalidKey)?;
    let auth_safe = pfx
        .auth_safe
        .content
        .decode_as::<OctetString>()
        .and_then(|content| Vec::<ContentInfo>::from_der(content.as_bytes()))
        .map_err(|_| Error::InvalidKey)?;
    // Keys live in plain data contents; the encrypted ones hold the certificates.
    let bags = auth_safe
        .iter()
        .filter(|content| content.content_type == DATA)
        .filter_map(|content| content.content.decode_as::<OctetString>().ok())
        .filter_map(|content| SafeContents::from_der(content.as_bytes()).ok())
        .flatten();
    let mut found = None;
    for bag in bags {
        // The crate keeps the explicit [0] tag around the bag's value.
        let Ok(value) = der::AnyRef::from_der(&bag.bag_value) else {
            continue;
        };
        let value = value.value();
        let key = match bag.bag_id {
            KEY_BAG => RsaPrivateKey::from_pkcs8_der(value),
            SHROUDED_KEY_BAG => {
                let info =
                    EncryptedPrivateKeyInfo::try_from(value).map_err(|_| Error::InvalidKey)?;
                if info.encryption_algorithm.oid() != ID_PBES2 {
                    return Err(Error::LegacyEncryption);
                }
                match decrypt_pkcs8(value, password) {
                    Ok(key) => Ok(key),
                    // Another key type does not make the file unusable.
                    Err(Error::InvalidKey) => continue,
                    Err(error) => return Err(error),
                }
            }
            _ => continue,
        };
        if let Ok(key) = key {
            found = Some(key);
            break;
        }
    }
    found.ok_or(Error::InvalidKey)
}

pub(crate) fn decode_private_key(pem: &[u8]) -> Result<RsaPrivateKey, Error> {
    let pem = std::str::from_utf8(pem).map_err(|_| Error::InvalidKey)?;
    RsaPrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
        .map_err(|_| Error::InvalidKey)
}

fn public_key_fingerprint(key: &RsaPrivateKey) -> Result<String, Error> {
    let public_key = key
        .to_public_key()
        .to_public_key_der()
        .map_err(|_| Error::InvalidKey)?;
    Ok(fingerprint(public_key.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::DecodePem;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::pkcs8::DecodePublicKey;
    use rsa::signature::Verifier;
    use rsa::traits::PublicKeyParts;
    use rsa::{RsaPublicKey, pkcs1v15::VerifyingKey};
    use x509_cert::builder::{CertificateBuilder, Profile};
    use x509_cert::request::CertReq;
    use x509_cert::time::Validity;

    #[test]
    fn request_keys_and_certificate_fingerprints_agree() {
        let request = SigningRequest::generate("Test Machine").unwrap();
        let csr = CertReq::from_pem(&request.csr).unwrap();
        assert_eq!(csr.info.subject.to_string(), "CN=Test Machine");
        let spki = csr.info.public_key.to_der().unwrap();
        let public_key = RsaPublicKey::from_public_key_der(&spki).unwrap();
        assert_eq!(public_key.n().bits(), 2048);
        let verifier = VerifyingKey::<sha2_010::Sha256>::new(public_key);
        let signature = Signature::try_from(csr.signature.as_bytes().unwrap()).unwrap();
        verifier
            .verify(&csr.info.to_der().unwrap(), &signature)
            .unwrap();

        assert_eq!(fingerprint(&spki), request.public_key_fingerprint);
        assert_eq!(
            public_key_fingerprint(&decode_private_key(&request.private_key_pem).unwrap()).unwrap(),
            request.public_key_fingerprint
        );
        let key =
            RsaPrivateKey::from_pkcs8_pem(std::str::from_utf8(&request.private_key_pem).unwrap())
                .unwrap();
        let pkcs1 = key.to_pkcs1_pem(LineEnding::LF).unwrap();
        assert_eq!(
            public_key_fingerprint(&decode_private_key(pkcs1.as_bytes()).unwrap()).unwrap(),
            request.public_key_fingerprint
        );

        let signer = SigningKey::<sha2_010::Sha256>::new(key);
        let certificate = CertificateBuilder::new(
            Profile::Root,
            1u32.into(),
            Validity::from_now(std::time::Duration::from_secs(3600)).unwrap(),
            csr.info.subject,
            csr.info.public_key,
            &signer,
        )
        .unwrap()
        .build::<Signature>()
        .unwrap();
        assert_eq!(
            certificate_key_fingerprint(&certificate.to_der().unwrap()),
            Some(request.public_key_fingerprint)
        );
    }

    #[test]
    fn mismatched_and_malformed_keys_are_rejected() {
        let request = SigningRequest::generate("Test Machine").unwrap();
        assert!(matches!(
            find_private_key(&request.private_key_pem, &"0".repeat(40), ""),
            Err(Error::KeyMismatch)
        ));
        assert!(
            find_private_key(
                &request.private_key_pem,
                &request.public_key_fingerprint,
                ""
            )
            .is_ok()
        );
        assert!(matches!(
            decode_private_key(b"not a key"),
            Err(Error::InvalidKey)
        ));
        assert_eq!(certificate_key_fingerprint(b"not a certificate"), None);
    }

    #[test]
    fn keys_with_a_preamble_are_normalized() {
        let request = SigningRequest::generate("Test Machine").unwrap();
        let key = decode_private_key(&request.private_key_pem).unwrap();
        let mut exported =
            b"Bag Attributes\n    localKeyID: 01 02\nKey Attributes: <No Attributes>\n".to_vec();
        exported.extend_from_slice(&request.private_key_pem);
        let decoded = decode_private_key(&exported).unwrap();
        assert_eq!(
            public_key_fingerprint(&decoded).unwrap(),
            public_key_fingerprint(&key).unwrap()
        );
        let normalized = decoded.to_pkcs8_pem(LineEnding::LF).unwrap();
        assert!(normalized.starts_with("-----BEGIN PRIVATE KEY-----"));
    }

    #[test]
    fn keys_import_from_pem_der_and_pkcs12() {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        let request = SigningRequest::generate("Test Machine").unwrap();
        let key = decode_private_key(&request.private_key_pem).unwrap();
        let wanted = request.public_key_fingerprint.clone();
        let read = |bytes: &[u8], password: &str| {
            read_private_keys(bytes, password).map(|keys| public_key_fingerprint(&keys[0]).unwrap())
        };

        assert_eq!(read(&request.private_key_pem, "").unwrap(), wanted);
        let pkcs1 = key.to_pkcs1_pem(LineEnding::LF).unwrap();
        assert_eq!(read(pkcs1.as_bytes(), "").unwrap(), wanted);
        assert_eq!(
            read(key.to_pkcs8_der().unwrap().as_bytes(), "").unwrap(),
            wanted
        );
        assert_eq!(
            read(key.to_pkcs1_der().unwrap().as_bytes(), "").unwrap(),
            wanted
        );

        let encrypted = key.to_pkcs8_encrypted_der(OsRng, "secret").unwrap();
        assert!(matches!(
            read(encrypted.as_bytes(), ""),
            Err(Error::PasswordRequired)
        ));
        assert!(matches!(
            read(encrypted.as_bytes(), "nope"),
            Err(Error::WrongPassword)
        ));
        assert_eq!(read(encrypted.as_bytes(), "secret").unwrap(), wanted);
        let encrypted_pem = key
            .to_pkcs8_encrypted_pem(OsRng, "secret", LineEnding::LF)
            .unwrap();
        assert_eq!(read(encrypted_pem.as_bytes(), "secret").unwrap(), wanted);

        let certificate = test_certificate(&key);
        let p12 = pkcs12::encode(&certificate, &key, "Test", "secret").unwrap();
        assert!(
            matches!(read(&p12, ""), Err(Error::PasswordRequired)),
            "{:?}",
            read(&p12, "")
        );
        assert!(matches!(read(&p12, "nope"), Err(Error::WrongPassword)));
        assert_eq!(read(&p12, "secret").unwrap(), wanted);
    }

    fn test_certificate(key: &RsaPrivateKey) -> Vec<u8> {
        let signer = SigningKey::<sha2_010::Sha256>::new(key.clone());
        let spki = x509_cert::spki::SubjectPublicKeyInfoOwned::try_from(
            key.to_public_key().to_public_key_der().unwrap().as_bytes(),
        )
        .unwrap();
        CertificateBuilder::new(
            Profile::Root,
            1u32.into(),
            Validity::from_now(std::time::Duration::from_secs(3600)).unwrap(),
            "CN=Test".parse().unwrap(),
            spki,
            &signer,
        )
        .unwrap()
        .build::<Signature>()
        .unwrap()
        .to_der()
        .unwrap()
    }
}
