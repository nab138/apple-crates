pub mod bundle;
pub mod error;
mod file_bytes;
pub mod macho;
pub mod provisioning;
pub mod rustcrypto_cms;
pub mod signature;
pub mod signer;

pub use bundle::{Bundle, BundleInputs, BundleSigner, CodeResourcesMaps};
#[allow(deprecated)]
pub use bundle::{BundleSigningSettings, sign_bundle};
pub use error::{CodeSignError, Result};
pub use macho::{
    DEFAULT_CMS_BLOB_RESERVATION, find_macho_entitlements_xml, parse_macho_entitlements,
    parse_macho_identifier, read_macho_entitlements,
};
#[allow(deprecated)]
pub use macho::{MachOSigningConfig, sign_macho_data, sign_macho_file};
pub use provisioning::ProvisioningProfile;
pub use rustcrypto_cms::RustCryptoCmsSigner;
pub use signature::{CmsSigner, CmsSigningRequest, EncodedCodeDirectory, HashAlgorithm};
pub use signer::{
    CertificateIdentity, Container, MachOSigner, Requirements, SigningIdentity, TeamID,
};
