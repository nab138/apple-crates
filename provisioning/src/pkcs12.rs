use aes::Aes256;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockEncryptMut, KeyIvInit};
use der::asn1::{Any, BmpString, Null, ObjectIdentifier, OctetString, SetOfVec};
use der::referenced::OwnedToRef;
use der::{Decode, Encode, EncodeValue, Sequence, Tagged};
use hmac::{Hmac, Mac};
use rsa::pkcs8::EncodePrivateKey;
use rsa::rand_core::{OsRng, RngCore};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha1::Digest as _;
use sha2_010::{Digest, Sha256};
use thiserror::Error;
use x509_cert::Certificate;
use x509_cert::attr::Attribute;
use x509_cert::spki::AlgorithmIdentifierOwned;

// Same as what OpenSSL 3 picks by default.
const ITERATIONS: u32 = 2048;
const SALT_LENGTH: usize = 16;

const ID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const ID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const ID_HMAC_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.9");
const ID_AES256_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");
const ID_PBKDF2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");
const ID_PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");
const FRIENDLY_NAME_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.20");
const LOCAL_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.21");
const X509_CERTIFICATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.22.1");
const PKCS8_SHROUDED_KEY_BAG: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.2");
const CERT_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.3");

#[derive(Debug, Error)]
pub enum Error {
    #[error("The password cannot be empty")]
    EmptyPassword,
    #[error("Cannot read the certificate: {0}")]
    Certificate(der::Error),
    #[error("This private key does not belong to the certificate")]
    KeyMismatch,
    // vvv Internal errors vvv
    #[error("Cannot encode the private key: {0}")]
    PrivateKey(#[from] rsa::pkcs8::Error),
    #[error("Cannot encode the PKCS #12 file: {0}")]
    Encoding(#[from] der::Error),
}

#[derive(Sequence)]
struct PFX {
    version: u8,
    auth_safe: ContentInfo,
    mac_data: MACData,
}

// I only ever write id-data, whose content is an OCTET STRING.
#[derive(Sequence)]
struct ContentInfo {
    content_type: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    content: OctetString,
}

impl ContentInfo {
    fn data(content: Vec<u8>) -> der::Result<Self> {
        Ok(ContentInfo {
            content_type: ID_DATA,
            content: OctetString::new(content)?,
        })
    }
}

#[derive(Sequence)]
struct MACData {
    mac: DigestInfo,
    mac_salt: OctetString,
    iterations: u32,
}

#[derive(Sequence)]
struct DigestInfo {
    digest_algorithm: AlgorithmIdentifierOwned,
    digest: OctetString,
}

#[derive(Sequence)]
struct SafeBag {
    bag_id: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    bag_value: Any,
    bag_attributes: SetOfVec<Attribute>,
}

#[derive(Sequence)]
struct CertBag {
    cert_id: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    cert_value: OctetString,
}

#[derive(Sequence)]
struct EncryptedPrivateKeyInfo {
    encryption_algorithm: AlgorithmIdentifierOwned,
    encrypted_data: OctetString,
}

#[derive(Sequence)]
struct PBES2Parameters {
    key_derivation_func: AlgorithmIdentifierOwned,
    encryption_scheme: AlgorithmIdentifierOwned,
}

#[derive(Sequence)]
struct PBKDF2Parameters {
    salt: OctetString,
    iteration_count: u32,
    prf: AlgorithmIdentifierOwned,
}

/// Bundle a DER certificate and its private key in a password-protected .p12 file.
pub fn encode(
    certificate: &[u8],
    private_key: &RsaPrivateKey,
    friendly_name: &str,
    password: &str,
) -> Result<Vec<u8>, Error> {
    let public_key_info = Certificate::from_der(certificate)
        .map_err(Error::Certificate)?
        .tbs_certificate
        .subject_public_key_info;
    let belongs_to_certificate = RsaPublicKey::try_from(public_key_info.owned_to_ref())
        .is_ok_and(|public_key| public_key == private_key.to_public_key());

    match (password.is_empty(), belongs_to_certificate) {
        (true, _) => Err(Error::EmptyPassword),
        (false, false) => Err(Error::KeyMismatch),
        (false, true) => encode_pfx(certificate, private_key, friendly_name, password),
    }
}

fn encode_pfx(
    certificate: &[u8],
    private_key: &RsaPrivateKey,
    friendly_name: &str,
    password: &str,
) -> Result<Vec<u8>, Error> {
    let bag_attributes = build_bag_attributes(certificate, friendly_name)?;
    let certificate_bag = SafeBag {
        bag_id: CERT_BAG,
        bag_value: Any::encode_from(&CertBag {
            cert_id: X509_CERTIFICATE,
            cert_value: OctetString::new(certificate)?,
        })?,
        bag_attributes: bag_attributes.clone(),
    };
    let key_bag = SafeBag {
        bag_id: PKCS8_SHROUDED_KEY_BAG,
        bag_value: Any::encode_from(&encrypt_private_key(private_key, password)?)?,
        bag_attributes,
    };

    // OpenSSL 3 also encrypts the certificate by default, but it is public anyway.
    let auth_safe = vec![
        ContentInfo::data(vec![certificate_bag].to_der()?)?,
        ContentInfo::data(vec![key_bag].to_der()?)?,
    ]
    .to_der()?;

    Ok(PFX {
        version: 3,
        mac_data: compute_mac_data(&auth_safe, password)?,
        auth_safe: ContentInfo::data(auth_safe)?,
    }
    .to_der()?)
}

fn build_bag_attributes(
    certificate: &[u8],
    friendly_name: &str,
) -> der::Result<SetOfVec<Attribute>> {
    // Like OpenSSL, I identify the pair with the certificate's SHA-1.
    let local_key_id = OctetString::new(sha1::Sha1::digest(certificate).to_vec())?;
    // A BMPString cannot hold anything outside of the BMP, and OpenSSL refuses such names. The
    // name is only cosmetic though, so I would rather not fail the whole export over it. der also
    // refuses the U+FFFF noncharacter, so it goes too.
    let friendly_name: String = friendly_name
        .chars()
        .map(|character| match character {
            '\u{FFFF}'.. => char::REPLACEMENT_CHARACTER,
            _ => character,
        })
        .collect();
    let friendly_name = BmpString::from_utf8(&friendly_name)?;

    SetOfVec::try_from(vec![
        Attribute {
            oid: FRIENDLY_NAME_OID,
            values: SetOfVec::try_from(vec![Any::encode_from(&friendly_name)?])?,
        },
        Attribute {
            oid: LOCAL_KEY_ID,
            values: SetOfVec::try_from(vec![Any::encode_from(&local_key_id)?])?,
        },
    ])
}

fn encrypt_private_key(
    private_key: &RsaPrivateKey,
    password: &str,
) -> Result<EncryptedPrivateKeyInfo, Error> {
    let salt: [u8; SALT_LENGTH] = random_bytes();
    let iv: [u8; 16] = random_bytes();
    let key = pbkdf2::pbkdf2_hmac_array::<Sha256, 32>(password.as_bytes(), &salt, ITERATIONS);
    let encrypted_data = cbc::Encryptor::<Aes256>::new(&key.into(), &iv.into())
        .encrypt_padded_vec_mut::<Pkcs7>(private_key.to_pkcs8_der()?.as_bytes());

    let key_derivation_func = algorithm_identifier(
        ID_PBKDF2,
        &PBKDF2Parameters {
            salt: OctetString::new(salt)?,
            iteration_count: ITERATIONS,
            prf: algorithm_identifier(ID_HMAC_WITH_SHA256, &Null)?,
        },
    )?;
    let encryption_scheme = algorithm_identifier(ID_AES256_CBC, &OctetString::new(iv)?)?;

    Ok(EncryptedPrivateKeyInfo {
        encryption_algorithm: algorithm_identifier(
            ID_PBES2,
            &PBES2Parameters {
                key_derivation_func,
                encryption_scheme,
            },
        )?,
        encrypted_data: OctetString::new(encrypted_data)?,
    })
}

fn compute_mac_data(auth_safe: &[u8], password: &str) -> der::Result<MACData> {
    let mac_salt: [u8; SALT_LENGTH] = random_bytes();
    // Purpose 3 is for MAC keys.
    let mac_key = derive_key(3, &encode_password_bmp(password), &mac_salt, ITERATIONS, 32);
    let mac = Hmac::<Sha256>::new_from_slice(&mac_key)
        .expect("HMAC should accept keys of any length.")
        .chain_update(auth_safe)
        .finalize()
        .into_bytes();

    Ok(MACData {
        mac: DigestInfo {
            digest_algorithm: algorithm_identifier(ID_SHA256, &Null)?,
            digest: OctetString::new(mac.to_vec())?,
        },
        mac_salt: OctetString::new(mac_salt)?,
        iterations: ITERATIONS,
    })
}

// PBES2 takes the password as UTF-8, but the MAC key still comes from the old PKCS#12
// derivation, which wants a null-terminated BMPString (OpenSSL writes surrogate pairs for
// characters outside of the BMP, so I do too).
fn encode_password_bmp(password: &str) -> Vec<u8> {
    password
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_be_bytes)
        .collect()
}

/// RFC 7292 appendix B.2 with SHA-256, for a password already encoded as a BMPString.
fn derive_key(id: u8, password: &[u8], salt: &[u8], iterations: u32, length: usize) -> Vec<u8> {
    const BLOCK_SIZE: usize = 64;

    let mut input: Vec<u8> = [salt, password]
        .into_iter()
        .flat_map(|part| {
            part.iter()
                .cycle()
                .take(part.len().div_ceil(BLOCK_SIZE) * BLOCK_SIZE)
        })
        .copied()
        .collect();

    let mut key = Vec::with_capacity(length);
    while key.len() < length {
        let hash = (1..iterations).fold(
            Sha256::new()
                .chain_update([id; BLOCK_SIZE])
                .chain_update(&input)
                .finalize(),
            |hash, _| Sha256::digest(hash),
        );
        key.extend_from_slice(&hash);

        // I_j = (I_j + B + 1) mod 2^512, with B the hash repeated over a block. The hash
        // size divides the block size, so the reversed cycle lines up.
        for block in input.as_chunks_mut::<BLOCK_SIZE>().0 {
            let mut carry = 1;
            for (byte, hash_byte) in block.iter_mut().rev().zip(hash.iter().rev().cycle()) {
                let sum = u16::from(*byte) + u16::from(*hash_byte) + carry;
                *byte = sum as u8;
                carry = sum >> 8;
            }
        }
    }
    key.truncate(length);
    key
}

fn algorithm_identifier<T: Tagged + EncodeValue>(
    oid: ObjectIdentifier,
    parameters: &T,
) -> der::Result<AlgorithmIdentifierOwned> {
    Ok(AlgorithmIdentifierOwned {
        oid,
        parameters: Some(Any::encode_from(parameters)?),
    })
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::pkcs12::kdf::{Pkcs12KeyType, derive_key as reference_derive_key};
    use ::pkcs12::pfx::Pfx;
    use ::pkcs12::safe_bag::SafeContents;
    use cms::content_info::ContentInfo as CMSContentInfo;
    use der::AnyRef;
    use rsa::pkcs1v15::{Signature, SigningKey};
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::traits::PublicKeyParts;
    use std::sync::LazyLock;
    use x509_cert::builder::{Builder, CertificateBuilder, Profile};
    use x509_cert::name::Name;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;
    use x509_cert::time::Validity;

    // Not ASCII on purpose: PBES2 sees it as UTF-8 and the MAC as UTF-16, surrogates included.
    const PASSWORD: &str = "Mot de passe très secret 🔑";
    const FRIENDLY_NAME: &str = "Apple Development: Jérôme Test (ABCDE12345)";

    static IDENTITY: LazyLock<(Vec<u8>, RsaPrivateKey)> = LazyLock::new(|| {
        let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let public_key = SubjectPublicKeyInfoOwned::from_key(private_key.to_public_key()).unwrap();
        let signer = SigningKey::<Sha256>::new(private_key.clone());
        let certificate = CertificateBuilder::new(
            Profile::Root,
            1u32.into(),
            Validity::from_now(std::time::Duration::from_secs(3600)).unwrap(),
            "CN=Super Sideloader test".parse::<Name>().unwrap(),
            public_key,
            &signer,
        )
        .unwrap()
        .build::<Signature>()
        .unwrap();
        (certificate.to_der().unwrap(), private_key)
    });

    /// What a reader finds in a bag: the friendlyName and localKeyId attributes.
    struct ReadAttributes {
        friendly_name: String,
        local_key_id: Vec<u8>,
    }

    struct ReadBack {
        key: RsaPrivateKey,
        certificate: Vec<u8>,
        key_attributes: ReadAttributes,
        certificate_attributes: ReadAttributes,
    }

    /// The MAC the file should carry, from the `pkcs12` crate's own key derivation.
    fn mac_matches(pfx: &Pfx, password: &str) -> bool {
        let mac_data = pfx.mac_data.as_ref().unwrap();
        assert_eq!(mac_data.mac.algorithm.oid, ID_SHA256);
        assert_eq!(mac_data.iterations, 2048);
        let auth_safe = pfx.auth_safe.content.decode_as::<OctetString>().unwrap();
        let mac_key = reference_derive_key::<Sha256>(
            &encode_password_bmp(password),
            mac_data.mac_salt.as_bytes(),
            Pkcs12KeyType::Mac,
            mac_data.iterations,
            32,
        );
        Hmac::<Sha256>::new_from_slice(&mac_key)
            .unwrap()
            .chain_update(auth_safe.as_bytes())
            .verify_slice(mac_data.mac.digest.as_bytes())
            .is_ok()
    }

    fn read_attributes(bag: &::pkcs12::safe_bag::SafeBag) -> ReadAttributes {
        let attributes = bag.bag_attributes.as_ref().unwrap();
        let value_of = |oid| {
            let attribute = attributes.iter().find(|attribute| attribute.oid == oid);
            attribute.unwrap().values.iter().next().unwrap().clone()
        };
        let friendly_name = value_of(FRIENDLY_NAME_OID);
        assert_eq!(friendly_name.tag(), der::Tag::BmpString);
        let units: Vec<u16> = friendly_name
            .value()
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        ReadAttributes {
            friendly_name: String::from_utf16(&units).unwrap(),
            local_key_id: value_of(LOCAL_KEY_ID).value().to_vec(),
        }
    }

    /// Decode a .p12 with the `pkcs12` crate and RustCrypto's PKCS #8 decryption, not my encoder.
    fn read_back(p12: &[u8], password: &str) -> ReadBack {
        let pfx = Pfx::from_der(p12).unwrap();
        assert!(mac_matches(&pfx, password), "MAC verification failed");

        let auth_safe = pfx.auth_safe.content.decode_as::<OctetString>().unwrap();
        let contents: Vec<CMSContentInfo> = Vec::from_der(auth_safe.as_bytes()).unwrap();
        assert_eq!(contents.len(), 2);

        let mut certificate = None;
        let mut key = None;
        for content in contents {
            assert_eq!(content.content_type, ID_DATA);
            let data = content.content.decode_as::<OctetString>().unwrap();
            for bag in SafeContents::from_der(data.as_bytes()).unwrap() {
                let attributes = read_attributes(&bag);
                let value = AnyRef::from_der(&bag.bag_value).unwrap();
                match bag.bag_id {
                    CERT_BAG => {
                        let cert_bag = CertBag::from_der(value.value()).unwrap();
                        assert_eq!(cert_bag.cert_id, X509_CERTIFICATE);
                        certificate = Some((cert_bag.cert_value.into_bytes(), attributes));
                    }
                    PKCS8_SHROUDED_KEY_BAG => {
                        let info = pkcs8::EncryptedPrivateKeyInfo::try_from(value.value()).unwrap();
                        assert_eq!(info.encryption_algorithm.oid(), ID_PBES2);
                        let parameters = info.encryption_algorithm.pbes2().unwrap();
                        assert!(matches!(
                            parameters.kdf,
                            pkcs8::pkcs5::pbes2::Kdf::Pbkdf2(ref pbkdf2)
                                if pbkdf2.iteration_count == ITERATIONS
                                    && pbkdf2.prf == pkcs8::pkcs5::pbes2::Pbkdf2Prf::HmacWithSha256
                        ));
                        assert!(matches!(
                            parameters.encryption,
                            pkcs8::pkcs5::pbes2::EncryptionScheme::Aes256Cbc { .. }
                        ));
                        let private_key =
                            RsaPrivateKey::from_pkcs8_encrypted_der(value.value(), password)
                                .unwrap();
                        key = Some((private_key, attributes));
                    }
                    other => panic!("unexpected bag {other}"),
                }
            }
        }
        let (certificate, certificate_attributes) = certificate.unwrap();
        let (key, key_attributes) = key.unwrap();
        ReadBack {
            key,
            certificate,
            key_attributes,
            certificate_attributes,
        }
    }

    #[test]
    fn reads_back_the_key_certificate_and_names() {
        let (certificate, private_key) = &*IDENTITY;
        let p12 = encode(certificate, private_key, FRIENDLY_NAME, PASSWORD).unwrap();

        let read = read_back(&p12, PASSWORD);
        assert_eq!(read.key.n(), private_key.n());
        assert!(read.key == *private_key);
        assert_eq!(&read.certificate, certificate);
        let local_key_id = sha1::Sha1::digest(certificate).to_vec();
        for attributes in [&read.key_attributes, &read.certificate_attributes] {
            assert_eq!(attributes.friendly_name, FRIENDLY_NAME);
            assert_eq!(attributes.local_key_id, local_key_id);
        }
    }

    #[test]
    fn a_wrong_password_fails_the_mac() {
        let (certificate, private_key) = &*IDENTITY;
        let p12 = encode(certificate, private_key, FRIENDLY_NAME, PASSWORD).unwrap();

        let pfx = Pfx::from_der(&p12).unwrap();
        assert!(mac_matches(&pfx, PASSWORD));
        assert!(!mac_matches(&pfx, "Mot de passe très secret"));
    }

    #[test]
    fn names_outside_of_the_bmp_are_replaced() {
        let (certificate, private_key) = &*IDENTITY;
        let p12 = encode(
            certificate,
            private_key,
            "Clé 🔑 de test \u{FFFF}",
            PASSWORD,
        )
        .unwrap();

        assert_eq!(
            read_back(&p12, PASSWORD)
                .certificate_attributes
                .friendly_name,
            "Clé \u{FFFD} de test \u{FFFD}"
        );
    }

    /// A DER element, written by hand from X.690 rather than with the `der` crate.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let length = match content.len() {
            0..=127 => vec![content.len() as u8],
            128..=255 => vec![0x81, content.len() as u8],
            _ => [vec![0x82], (content.len() as u16).to_be_bytes().to_vec()].concat(),
        };
        [&[tag][..], &length, content].concat()
    }

    // The OBJECT IDENTIFIER contents of RFC 7292 and PKCS #9, written out by hand.
    const OID_CERT_BAG: &[u8] = &[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x03,
    ];
    const OID_X509_CERTIFICATE: &[u8] =
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x16, 0x01];
    const OID_FRIENDLY_NAME: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x14];
    const OID_LOCAL_KEY_ID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x15];

    /// The BMPString of a name: UTF-16BE, with no terminator.
    fn bmp_string(name: &str) -> Vec<u8> {
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_be_bytes).collect();
        tlv(0x1E, &units)
    }

    /// The SafeContents holding the certificate bag, as RFC 7292 sections 4.2.3 and 4.2.6 write it.
    fn expected_certificate_safe_contents(certificate: &[u8], friendly_name: &str) -> Vec<u8> {
        let friendly_name_attribute = tlv(
            0x30,
            &[
                tlv(0x06, OID_FRIENDLY_NAME),
                tlv(0x31, &bmp_string(friendly_name)),
            ]
            .concat(),
        );
        let local_key_id = tlv(0x04, &sha1::Sha1::digest(certificate));
        let local_key_id_attribute = tlv(
            0x30,
            &[tlv(0x06, OID_LOCAL_KEY_ID), tlv(0x31, &local_key_id)].concat(),
        );
        // DER sorts the elements of a SET OF by their encodings.
        let mut attributes = [friendly_name_attribute, local_key_id_attribute];
        attributes.sort();

        let cert_bag = tlv(
            0x30,
            &[
                tlv(0x06, OID_X509_CERTIFICATE),
                tlv(0xA0, &tlv(0x04, certificate)),
            ]
            .concat(),
        );
        let safe_bag = tlv(
            0x30,
            &[
                tlv(0x06, OID_CERT_BAG),
                tlv(0xA0, &cert_bag),
                tlv(0x31, &attributes.concat()),
            ]
            .concat(),
        );
        tlv(0x30, &safe_bag)
    }

    fn certificate_safe_contents(p12: &[u8]) -> Vec<u8> {
        let pfx = PFX::from_der(p12).unwrap();
        let auth_safe: Vec<ContentInfo> = Vec::from_der(pfx.auth_safe.content.as_bytes()).unwrap();
        auth_safe[0].content.as_bytes().to_vec()
    }

    #[test]
    fn friendly_name_is_a_utf16_big_endian_bmp_string() {
        // "é" is U+00E9, so 0x00 0xE9. LibreSSL 3.3 instead BMP-encodes its two UTF-8 bytes.
        assert_eq!(
            bmp_string("Jérôme"),
            [
                0x1E, 12, 0, 0x4A, 0, 0xE9, 0, 0x72, 0, 0xF4, 0, 0x6D, 0, 0x65
            ]
        );
    }

    #[test]
    fn certificate_bag_matches_the_specification() {
        let (certificate, private_key) = &*IDENTITY;

        // A short name sorts before localKeyId in the attribute SET OF, and a long one after.
        for friendly_name in ["A", FRIENDLY_NAME] {
            let p12 = encode(certificate, private_key, friendly_name, PASSWORD).unwrap();
            assert_eq!(
                certificate_safe_contents(&p12),
                expected_certificate_safe_contents(certificate, friendly_name)
            );
        }
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        let (certificate, private_key) = &*IDENTITY;
        let other_key = RsaPrivateKey::new(&mut OsRng, 1024).unwrap();

        assert!(matches!(
            encode(certificate, private_key, FRIENDLY_NAME, ""),
            Err(Error::EmptyPassword)
        ));
        assert!(matches!(
            encode(certificate, &other_key, FRIENDLY_NAME, PASSWORD),
            Err(Error::KeyMismatch)
        ));
        assert!(matches!(
            encode(b"not a certificate", private_key, FRIENDLY_NAME, PASSWORD),
            Err(Error::Certificate(_))
        ));
    }

    // Both vectors come from `openssl kdf -kdfopt digest:SHA256 -kdfopt hexpass:.. PKCS12KDF`.
    #[test]
    fn derive_key_matches_openssl() {
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        }

        assert_eq!(
            hex(&derive_key(
                3,
                &encode_password_bmp("Super Sideloader"),
                &[1, 2, 3, 4, 5, 6, 7, 8],
                2048,
                32
            )),
            "88f9939591621d94d7910a185251d1fea11ca4c1fd1b055337cc83602268261e"
        );
        // Longer than a hash and than a block, to go through several rounds and input blocks.
        assert_eq!(
            hex(&derive_key(
                1,
                &encode_password_bmp("correct horse battery staple, but longer!"),
                &(0..20).collect::<Vec<u8>>(),
                3,
                80
            )),
            "099ecb3d5dd0dbf5d81107ecaf3d33703f86e16594eebb40c99721ba8515ba92570ef80c335d542cba1a8cb4003ffd7dff69c4aeff5dfa65ce297af440bf46ff20169874b657072213b9789bb18c3a56"
        );
        // The `pkcs12` crate's own derivation gives the same first vector.
        assert_eq!(
            hex(&::pkcs12::kdf::derive_key::<Sha256>(
                &encode_password_bmp("Super Sideloader"),
                &[1, 2, 3, 4, 5, 6, 7, 8],
                ::pkcs12::kdf::Pkcs12KeyType::Mac,
                2048,
                32
            )),
            "88f9939591621d94d7910a185251d1fea11ca4c1fd1b055337cc83602268261e"
        );
    }
}
