use std::marker::PhantomData;
use thiserror::Error;

/// DSID of the GrandSlam anisette headers (`X-Apple-I-MD`, `X-Apple-I-MD-M`).
pub const GRANDSLAM_DS_ID: i64 = -2;

/// DSID of the AMD anisette headers (`X-Apple-I-AMD`, `X-Apple-I-AMD-M`).
pub const AMD_DS_ID: i64 = -1;

// One table gives the variant, its native code and its message, so they cannot drift apart.
macro_rules! error_codes {
    ($($variant:ident = $code:literal, $message:literal;)*) => {
        #[derive(Debug, PartialEq, Eq, Error)]
        pub enum ADIError {
            $(#[error($message)] $variant,)*
            #[error("Unknown error ({0})")]
            UnknownError(i32),
        }

        impl ADIError {
            /// Returns the native ADI error code, preserving unknown values.
            pub const fn code(&self) -> i32 {
                match self {
                    $(ADIError::$variant => $code,)*
                    ADIError::UnknownError(code) => *code,
                }
            }
        }

        impl From<i32> for ADIError {
            fn from(value: i32) -> Self {
                match value {
                    $($code => ADIError::$variant,)*
                    _ => ADIError::UnknownError(value),
                }
            }
        }
    };
}

error_codes! {
    InvalidParameters = -45001, "Invalid parameters, have all the library fields been properly initialized? (-45001)";
    InvalidParameters2 = -45002, "Invalid parameters (-45002)";
    InvalidTK = -45003, "Trust Key is invalid (-45003)";
    // -45004 is unknown, but observed in fm23w5mn5o.
    PTMTKPairMismatch = -45006, "Valid PTM/TK pair, but not matching the inner ADI state (-45006)";
    ThreadingError = -45012, "Thread error (-45012)";
    UnreachableADID = -45016, "Mach call failed, can't contact adid (-45016)";
    MachMessageError = -45017, "Mach call cannot be sent to adid, have you got the right entitlements? (-45017)";
    InvalidEncryptionScheme = -45018, "Unknown encryption scheme given to CoreADI (-45018)";
    InvalidFunctionCode = -45019, "Unimplemented call (-45019)";
    InvalidParameterBody = -45020, "Cannot decrypt the input parameter block (-45020)";
    InvalidSession = -45025, "Unknown session number (-45025)";
    EmptySession = -45026, "Empty session number (-45026)";
    InvalidEncryptedBlockHeader = -45031, "Cryptographic block: Invalid input header (-45031)";
    InvalidEncryptedBlockLength = -45032, "Cryptographic block: Invalid input length (-45032)";
    InvalidEncryptedBlockContent = -45033, "Cryptographic block: Input has been tampered with (-45033)";
    InvalidADICall = -45034, "Invalid ADI call: input buffer is too small (-45034)";
    InvalidTime = -45036, "Invalid time (-45036)";
    InvalidHardwareIdentifiers = -45046, "Invalid hardware identifiers (-45046)";
    FilesystemError = -45054, "Filesystem error (-45054)";
    NotProvisioned = -45061, "Device has not been provisioned (-45061)";
    NoProvisioningToErase = -45062, "No provisioning data to erase (-45062)";
    PendingSession = -45063, "Another provisioning session is pending (-45063)";
    TerminatedSession = -45066, "Session has been previously ended (-45066)";
    LibraryLoadingError = -45075, "Cannot load the CoreADI executable (-45075)";
    UnsupportedCoreADI = -45076, "This CoreADI distribution has been phased out in favor of adid. Downgrade CoreADI or switch to adid (-45076)";
}

pub type ADIResult<T> = Result<T, ADIError>;

/// A provisioning session opened by `start_provisioning`, to be ended or destroyed.
#[must_use = "Must be destroyed or finished using its proxy."]
pub struct ADIProvisioningSession<'lt> {
    id: u32,
    proxy: PhantomData<&'lt dyn ADIProxy>,
}

impl ADIProvisioningSession<'_> {
    /// Wraps the session number a provider received from its ADI implementation.
    pub fn new(id: u32) -> Self {
        ADIProvisioningSession {
            id,
            proxy: PhantomData,
        }
    }

    /// The session number, for a provider to send along with its next call.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Consumes the session once the provider has sent its last call for it.
    pub fn into_id(self) -> u32 {
        // The provider ends or destroys the session even when its call fails, so dropping it
        // on that path would panic.
        let id = self.id;
        std::mem::forget(self);
        id
    }
}

impl Drop for ADIProvisioningSession<'_> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            panic!(
                "The ADIProvisioningSession {} has not been terminated properly.",
                self.id
            );
        }
    }
}

#[derive(Debug, Clone)]
pub struct ADIAccount {
    pub ds_id: i64,
    pub mid: Vec<u8>,
    pub otp: Vec<u8>,
}

pub trait ADIProxy {
    /// Returns whether ADI stores provisioning data for a given DSID.
    fn is_machine_provisioned(&self, ds_id: i64) -> ADIResult<bool>;
    /// Get a list of every provisioned DSID along with its associated MID and OTP.
    fn get_all_provisioned_accounts(&self) -> ADIResult<Vec<ADIAccount>>;
    /// Starts a provisioning session for the DSID.
    fn start_provisioning(
        &self,
        ds_id: i64,
        spim: &[u8],
    ) -> ADIResult<(Vec<u8>, ADIProvisioningSession<'_>)>;
    /// Ends a provisioning session.
    fn end_provisioning(
        &self,
        session: ADIProvisioningSession,
        ptm: &[u8],
        tk: &[u8],
    ) -> ADIResult<()>;
    /// Cancels a provisioning session.
    fn destroy_provisioning_session(&self, session: ADIProvisioningSession) -> ADIResult<()>;
    fn set_idms_routing(&self, ds_id: i64, routing_info: u64) -> ADIResult<()>;
    fn get_idms_routing(&self, ds_id: i64) -> ADIResult<u64>;
    fn synchronize(&self, ds_id: i64, sim: &[u8]) -> ADIResult<(Vec<u8>, Vec<u8>)>;
    fn erase_provisioning(&self, ds_id: i64) -> ADIResult<()>;
    fn request_otp(&self, ds_id: i64) -> ADIResult<(Vec<u8>, Vec<u8>)>;
}

/// Exclusive to Apple's ADI implementations: the 2FA code derived from the provisioned state.
pub trait ADI2FA {
    fn generate_2fa_code(&self, ds_id: i64) -> ADIResult<u32>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_error_codes_round_trip() {
        for code in -45100..=0 {
            assert_eq!(ADIError::from(code).code(), code);
        }
        assert_eq!(ADIError::UnknownError(-49876).code(), -49876);
    }

    #[test]
    fn known_codes_map_to_their_variant() {
        assert_eq!(ADIError::from(-45061), ADIError::NotProvisioned);
        assert_eq!(ADIError::NotProvisioned.code(), -45061);
    }

    #[test]
    fn session_id_survives_consumption() {
        let session = ADIProvisioningSession::new(7);
        assert_eq!(session.id(), 7);
        assert_eq!(session.into_id(), 7);
    }
}
