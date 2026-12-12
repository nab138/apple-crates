use crate::certified_key::{CertifiedKey, IdentityError, certificate_request};
use plist::{Dictionary, Value};
use plist_macros::dict;
use reqwest::Client;
use rsa::RsaPrivateKey;
use rsa::rand_core::OsRng;
use thiserror::Error;
use uuid::Uuid;
use x509_cert::Certificate;
use x509_cert::der::pem::LineEnding;
use x509_cert::der::{DecodePem, Encode, EncodePem};

#[derive(Debug, Error)]
pub enum ActivationError<E> {
    #[error("Activation request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("Activation plist error: {0}")]
    Plist(#[from] plist::Error),
    #[error("RSA key generation or CSR signing failed: {0}")]
    Rsa(#[from] rsa::Error),
    #[error("Certificate/CSR encoding error: {0}")]
    Der(#[from] x509_cert::der::Error),
    #[error("Public key encoding error: {0}")]
    PublicKey(#[from] rsa::pkcs8::spki::Error),
    #[error("Activation signing failed: {0}")]
    Signing(#[source] E),
    #[error("Invalid activation response")]
    InvalidResponse(Vec<u8>),
    #[error("Invalid activated identity: {0}")]
    Identity(#[from] IdentityError),
}

/// Fields placed in Apple's activation-info plist, excluding the generated CSR
/// and activation nonce. `device_class` also selects the activation endpoint.
pub struct ActivationDevice<'lt> {
    pub device_class: &'lt str,
    pub product_type: &'lt str,
    pub product_version: &'lt str,
    pub build_version: &'lt str,
    pub serial_number: &'lt str,
    pub unique_device_id: &'lt str,
}

/// The matching pair sent as FairPlaySignature and FairPlayCertChain.
pub struct ActivationSignature {
    pub signature: Vec<u8>,
    /// Concatenated DER certificates, leaf first.
    pub certificate_chain: Vec<u8>,
}

/// Signs the exact serialized ActivationInfoXML bytes using an activation
/// signing identity. This is separate from the newly generated device key.
pub trait ActivationSigner {
    type Error: std::error::Error + 'static;

    fn sign(&self, activation_info_xml: &[u8]) -> Result<ActivationSignature, Self::Error>;
}

/// The device certificate issued by Apple and its matching private key.
/// Keep both when persisting an identity; a token alone cannot authenticate APS.
#[derive(Clone)]
pub struct PushIdentity {
    certified_key: CertifiedKey,
}

impl PushIdentity {
    /// Imports a DER device certificate and checks that it matches the key.
    pub fn new(certificate: Vec<u8>, private_key: RsaPrivateKey) -> Result<Self, IdentityError> {
        Ok(PushIdentity {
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

/// Generates a device key and CSR, then requests an activation certificate.
/// Use a plain HTTP client; account authentication headers are not needed here.
pub async fn activate<S: ActivationSigner>(
    client: &Client,
    device: &ActivationDevice<'_>,
    signer: &S,
) -> Result<PushIdentity, ActivationError<S::Error>> {
    let private_key = RsaPrivateKey::new(&mut OsRng, 1024)?;

    let activation_info = dict! {
        "DeviceClass": device.device_class,
        "ProductType": device.product_type,
        "ProductVersion": device.product_version,
        "BuildVersion": device.build_version,
        "SerialNumber": device.serial_number,
        "UniqueDeviceID": device.unique_device_id,
        "ActivationState": "Unactivated",
        "ActivationRandomness": Uuid::new_v4().to_string().to_uppercase(),
        "DeviceCertRequest": Value::Data(pem_certificate_request(&private_key)?.into_bytes()),
    };

    let mut activation_info_xml = Vec::new();
    plist::to_writer_xml(&mut activation_info_xml, &activation_info)?;
    let signed = signer
        .sign(&activation_info_xml)
        .map_err(ActivationError::Signing)?;

    let activation_request = dict! {
        "ActivationInfoComplete": true,
        "ActivationInfoXML": Value::Data(activation_info_xml),
        "FairPlaySignature": Value::Data(signed.signature),
        "FairPlayCertChain": Value::Data(signed.certificate_chain),
    };

    let mut activation_request_xml = Vec::new();
    plist::to_writer_xml(&mut activation_request_xml, &activation_request)?;

    let response = client
        .post("https://albert.apple.com/deviceservices/deviceActivation")
        .query(&[("device", device.device_class)])
        .form(&[(
            "activation-info",
            String::from_utf8_lossy(&activation_request_xml).as_ref(),
        )])
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    let certificate = device_certificate(&response)
        .ok_or_else(|| ActivationError::InvalidResponse(response.to_vec()))?;

    Ok(PushIdentity::new(
        Certificate::from_pem(certificate)?.to_der()?,
        private_key,
    )?)
}

/// A PEM certificate signing request for the device key, signed with RSA/SHA-1.
fn pem_certificate_request<E>(private_key: &RsaPrivateKey) -> Result<String, ActivationError<E>> {
    let request = certificate_request(private_key, "Client Push Certificate")?;
    Ok(request.to_pem(LineEnding::LF)?)
}

/// The PEM device certificate of an activation response.
fn device_certificate(response: &[u8]) -> Option<Vec<u8>> {
    // The Windows endpoint wraps the response plist in an HTML Protocol element.
    let response = String::from_utf8_lossy(response);
    let response = match response.split_once("<Protocol>") {
        Some((_, rest)) => rest.split_once("</Protocol>")?.0,
        None => &response,
    };

    let mut response: Dictionary = plist::from_bytes(response.as_bytes()).ok()?;
    response
        .remove("device-activation")?
        .into_dictionary()?
        .remove("activation-record")?
        .into_dictionary()?
        .remove("DeviceCertificate")?
        .into_data()
}
