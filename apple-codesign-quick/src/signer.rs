use crate::error::{CodeSignError, Result};
use crate::macho::DEFAULT_CMS_BLOB_RESERVATION;
use crate::signature::{
    CSMAGIC_REQUIREMENTS, CmsSigner, CodeDirectoryParams, EMPTY_REQUIREMENTS_BLOB,
    ExecutableSegment, SignatureBlobs, encode_embedded_signature_with_team_id,
    entitlement_exec_flags,
};
use byteorder::{BigEndian, ByteOrder};
use isideload_vfs::fs;
use macho::{MachO, Slice};
use plist::Dictionary;
use rayon::prelude::*;
use std::path::Path;

// Our CMS blob keeps its size between attempts, but a custom CmsSigner may not.
const MAX_SIGNING_ATTEMPTS: usize = 8;

/// A team identifier, such as the organisational unit of an Apple signing certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamID(String);

impl From<String> for TeamID {
    fn from(team_id: String) -> Self {
        TeamID(team_id)
    }
}

impl AsRef<str> for TeamID {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// How a binary is signed.
pub enum SigningIdentity<'lt> {
    /// Only code hashes, no certificate and no team, as with `codesign -s -`.
    AdHoc,
    /// A CMS signature over the code directories, from a certificate of a team.
    Certificate(CertificateIdentity<'lt>),
}

impl<'lt> SigningIdentity<'lt> {
    /// Sign with `cms`'s certificate, under the team it names.
    pub fn certificate(cms: &'lt dyn CmsSigner) -> Result<Self> {
        CertificateIdentity::new(cms).map(SigningIdentity::Certificate)
    }

    pub(crate) fn team_id(&self) -> Option<&str> {
        match self {
            SigningIdentity::AdHoc => None,
            SigningIdentity::Certificate(certificate) => Some(certificate.team_id.as_ref()),
        }
    }

    pub(crate) fn cms(&self) -> (Option<&'lt dyn CmsSigner>, usize) {
        match self {
            SigningIdentity::AdHoc => (None, 0),
            SigningIdentity::Certificate(certificate) => {
                (Some(certificate.cms), certificate.cms_blob_reservation)
            }
        }
    }
}

/// A certificate to sign with, and the team it comes from. The team is read from the signer, so the two
/// can't disagree.
pub struct CertificateIdentity<'lt> {
    cms: &'lt dyn CmsSigner,
    team_id: TeamID,
    /// The space set aside for the CMS blob, grown and retried when it doesn't fit.
    pub cms_blob_reservation: usize,
}

impl<'lt> CertificateIdentity<'lt> {
    pub fn new(cms: &'lt dyn CmsSigner) -> Result<Self> {
        let team_id = cms.team_id().ok_or(CodeSignError::MissingTeamID)?;
        Ok(CertificateIdentity {
            cms,
            team_id: TeamID::from(team_id.to_string()),
            cms_blob_reservation: DEFAULT_CMS_BLOB_RESERVATION,
        })
    }

    pub fn team_id(&self) -> &TeamID {
        &self.team_id
    }
}

/// A compiled code requirements blob (`CSMAGIC_REQUIREMENTS`). The default is the empty set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirements(Vec<u8>);

impl Default for Requirements {
    fn default() -> Self {
        Requirements(EMPTY_REQUIREMENTS_BLOB.to_vec())
    }
}

impl Requirements {
    /// Take a blob compiled elsewhere, as long as it is one requirements blob.
    pub fn from_blob(blob: Vec<u8>) -> Result<Self> {
        match blob.get(..8).map(|header| {
            (
                BigEndian::read_u32(header),
                BigEndian::read_u32(&header[4..]) as usize,
            )
        }) {
            Some((CSMAGIC_REQUIREMENTS, len)) if len == blob.len() => Ok(Requirements(blob)),
            _ => Err(CodeSignError::Argument(String::from(
                "the requirements are not one requirements blob",
            ))),
        }
    }

    pub fn as_blob(&self) -> &[u8] {
        &self.0
    }
}

/// What a binary's signature seals besides its code.
pub enum Container {
    /// A loose dylib or command-line binary.
    Standalone,
    /// A bundle's executable, which also seals its Info.plist and resources.
    Bundle {
        info_plist: Vec<u8>,
        code_resources: Vec<u8>,
    },
}

/// Everything needed to sign one Mach-O.
pub struct MachOSigner<'lt> {
    pub identity: SigningIdentity<'lt>,
    pub identifier: String,
    pub entitlements: Dictionary,
    pub requirements: Requirements,
    pub container: Container,
}

impl MachOSigner<'_> {
    /// Sign every slice of `macho` in place. Errors name the binary by its identifier.
    pub fn sign(&self, macho: &mut MachO) -> Result<()> {
        sign_parsed(Path::new(&self.identifier), macho, &self.inputs())
    }

    pub(crate) fn inputs(&self) -> SigningInputs<'_> {
        let (info_plist, code_resources) = match &self.container {
            Container::Standalone => (None, None),
            Container::Bundle {
                info_plist,
                code_resources,
            } => (Some(info_plist.as_slice()), Some(code_resources.as_slice())),
        };
        let (cms_signer, cms_blob_reservation) = self.identity.cms();
        SigningInputs {
            identifier: &self.identifier,
            team_id: self.identity.team_id(),
            entitlements: &self.entitlements,
            requirements: self.requirements.as_blob(),
            info_plist,
            code_resources,
            cms_signer,
            cms_blob_reservation,
        }
    }
}

/// One signature with nothing left to decide, which both signing APIs come down to.
pub(crate) struct SigningInputs<'lt> {
    pub identifier: &'lt str,
    pub team_id: Option<&'lt str>,
    pub entitlements: &'lt Dictionary,
    pub requirements: &'lt [u8],
    pub info_plist: Option<&'lt [u8]>,
    pub code_resources: Option<&'lt [u8]>,
    pub cms_signer: Option<&'lt dyn CmsSigner>,
    pub cms_blob_reservation: usize,
}

/// Sign the Mach-O at `path` and write it back.
pub(crate) fn sign_file(path: &Path, inputs: &SigningInputs<'_>) -> Result<()> {
    // The file stays mapped only until it's parsed, it can't be while we rewrite it.
    let mut macho = {
        let data = crate::file_bytes::read_file_bytes(path)?;
        MachO::parse(data.as_slice()).map_err(CodeSignError::from_macho(path))?
    };
    sign_parsed(path, &mut macho, inputs)?;
    write_macho(path, macho)
}

pub(crate) fn write_macho(path: &Path, macho: MachO) -> Result<()> {
    let data = macho
        .into_bytes()
        .map_err(CodeSignError::from_macho(path))?;
    fs::write(path, data).map_err(CodeSignError::io(path))
}

/// Sign every slice of `macho`; `path` only names it in errors.
pub(crate) fn sign_parsed(
    path: &Path,
    macho: &mut MachO,
    inputs: &SigningInputs<'_>,
) -> Result<()> {
    macho
        .slices_mut()
        .par_iter_mut()
        .try_for_each(|slice| sign_slice(path, slice, inputs))
}

fn sign_slice(path: &Path, slice: &mut Slice, inputs: &SigningInputs<'_>) -> Result<()> {
    let macho_error = CodeSignError::from_macho;
    let is_executable = slice.header().is_executable();
    let blobs = SignatureBlobs::new(inputs.entitlements, inputs.requirements, is_executable)?;
    let (text_offset, text_size) = slice.header().text_segment();
    let executable_segment = ExecutableSegment {
        base: text_offset,
        limit: text_size,
        flags: entitlement_exec_flags(inputs.entitlements, is_executable),
    };

    // The reservation is decided before signing, since the signature's size is part of the signed header.
    let mut cms_blob_reservation = inputs.cms_blob_reservation;
    for _ in 0..MAX_SIGNING_ATTEMPTS {
        let superblob_len = blobs.superblob_len(
            inputs.identifier,
            inputs.team_id,
            slice.code_signature_offset().map_err(macho_error(path))?,
            inputs.cms_signer.map(|_| cms_blob_reservation),
        );
        let code_limit = slice
            .reserve_code_signature(superblob_len)
            .map_err(macho_error(path))?;

        let params = CodeDirectoryParams {
            identifier: inputs.identifier,
            // Ignored: encode_embedded_signature_with_team_id takes the team below.
            team_id: "",
            macho_data: slice.data(),
            code_limit,
            executable_segment,
            is_executable,
            requirements_blob: &blobs.requirements,
            entitlements_blob: &blobs.entitlements,
            der_entitlements_blob: blobs.der_entitlements.as_deref(),
            info_plist: inputs.info_plist,
            code_resources: inputs.code_resources,
        };
        match encode_embedded_signature_with_team_id(
            &params,
            inputs.team_id,
            inputs.cms_signer,
            cms_blob_reservation,
        ) {
            Ok(signature) => {
                return slice
                    .write_code_signature(&signature)
                    .map_err(macho_error(path));
            }
            Err(CodeSignError::SignatureTooLarge { actual, .. }) => {
                cms_blob_reservation = next_reservation(cms_blob_reservation, actual);
            }
            Err(error) => return Err(error),
        }
    }

    Err(CodeSignError::macho(
        path,
        "the CMS signature did not fit after repeated reservation growth",
    ))
}

fn next_reservation(current: usize, actual: usize) -> usize {
    let doubled = current.saturating_mul(2).max(DEFAULT_CMS_BLOB_RESERVATION);
    doubled.max(actual).next_multiple_of(4096)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(deprecated)]
    use crate::macho::MachOSigningConfig;
    use crate::macho::tests::test_macho;
    use crate::signature::{CSSLOT_CODEDIRECTORY, CmsSigningRequest, parse_superblob};

    struct TestCmsSigner {
        team_id: Option<&'static str>,
    }

    impl CmsSigner for TestCmsSigner {
        fn sign(&self, _: CmsSigningRequest<'_>) -> Result<Vec<u8>> {
            Ok(vec![0x30, 0x00])
        }

        fn team_id(&self) -> Option<&str> {
            self.team_id
        }
    }

    fn signer(identity: SigningIdentity<'_>) -> MachOSigner<'_> {
        MachOSigner {
            identity,
            identifier: String::from("com.example.test"),
            entitlements: Dictionary::new(),
            requirements: Requirements::default(),
            container: Container::Standalone,
        }
    }

    /// The primary CodeDirectory's flags and teamOffset.
    fn code_directory_fields(macho: &MachO) -> (u32, u32) {
        let slice = &macho.slices()[0];
        let signature = slice
            .header()
            .code_signature(slice.data())
            .unwrap()
            .unwrap();
        let blobs = parse_superblob(signature).unwrap();
        let (_, code_directory) = blobs
            .into_iter()
            .find(|(slot, _)| *slot == CSSLOT_CODEDIRECTORY)
            .unwrap();
        (
            BigEndian::read_u32(&code_directory[12..]),
            BigEndian::read_u32(&code_directory[48..]),
        )
    }

    #[test]
    fn ad_hoc_signatures_name_no_team() {
        let mut macho = MachO::parse(&test_macho()).unwrap();
        signer(SigningIdentity::AdHoc).sign(&mut macho).unwrap();
        let (flags, team_offset) = code_directory_fields(&macho);
        assert_eq!(flags, 0x2); // CS_ADHOC
        assert_eq!(team_offset, 0);
    }

    #[test]
    #[allow(deprecated)]
    fn certificate_signatures_match_the_old_api() {
        let cms = TestCmsSigner {
            team_id: Some("TEAMID"),
        };
        let mut macho = MachO::parse(&test_macho()).unwrap();
        let identity = SigningIdentity::certificate(&cms).unwrap();
        signer(identity).sign(&mut macho).unwrap();
        let (flags, team_offset) = code_directory_fields(&macho);
        assert_eq!(flags, 0);
        assert_ne!(team_offset, 0);

        let entitlements = Dictionary::new();
        let config =
            MachOSigningConfig::new("com.example.test", "TEAMID", &entitlements, Some(&cms));
        let old = crate::macho::sign_macho_data(Path::new("old"), &test_macho(), &config).unwrap();
        assert_eq!(macho.into_bytes().unwrap(), old);
    }

    #[test]
    fn certificates_without_a_team_are_refused() {
        let cms = TestCmsSigner { team_id: None };
        assert!(matches!(
            SigningIdentity::certificate(&cms),
            Err(CodeSignError::MissingTeamID)
        ));
    }

    #[test]
    fn requirements_must_be_one_blob() {
        let empty = Requirements::default();
        assert_eq!(
            Requirements::from_blob(empty.as_blob().to_vec()).unwrap(),
            empty
        );
        let mut longer = empty.as_blob().to_vec();
        longer.push(0);
        assert!(Requirements::from_blob(longer).is_err());
        assert!(Requirements::from_blob(vec![0; 12]).is_err());
    }
}
