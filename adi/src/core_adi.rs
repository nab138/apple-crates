use crate::calls::{
    ADIMessage, ADIPayload, AllProvisionedAcctStorageDisposeMessage, CoreADIAccount,
    EncryptionType, GetAllProvisionedAccountsMessage, GetIDMSRoutingMessage, InitializeMessage,
    IsMachineProvisionedMessage, ProvisioningEndMessage, ProvisioningEraseMessage,
    ProvisioningSessionDestroyMessage, ProvisioningStartMessage, RequestOTPMessage,
    SetIDMSRoutingMessage, StorageDisposeMessage, SynchronizeMessage, TearDownLibraryMessage,
    android, apple,
};
use crate::proxy::{ADI2FA, ADIAccount, ADIError, ADIProvisioningSession, ADIProxy, ADIResult};
use bincode::config::{self, BigEndian, Configuration, Fixint};
use bincode::serde::{decode_from_slice, encode_to_vec};
use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::ptr::null;
use std::slice;

/// Name of the dispatcher every CoreADI library exports.
pub const DISPATCH_SYMBOL: &str = "vdfut768ig";

#[repr(C)]
#[derive(Debug)]
pub struct CoreADIParameters {
    pub payload: *mut u8,
    pub input_size: u32,
    pub output_size: u32,
    pub flags: u32,
}

/// The raw entry point of a CoreADI library, implemented by whatever loaded it.
pub trait CoreADIDispatch {
    /// # Safety
    /// `parameters` must point to a parameter block whose payload is readable for `input_size`
    /// bytes and writable for `output_size` bytes, since the result is written back in place.
    unsafe fn dispatch(&self, function_code: u32, parameters: *const CoreADIParameters) -> i32;
}

/// The hardware identifier an Android CoreADI derives its state from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AndroidID([u8; 16]);

impl From<[u8; 16]> for AndroidID {
    fn from(value: [u8; 16]) -> Self {
        AndroidID(value)
    }
}

/// A CoreADI library, initialized when built and finalized when dropped.
pub struct CoreADI<D: CoreADIDispatch> {
    dispatch: D,
}

fn bincode_config() -> Configuration<BigEndian, Fixint> {
    config::standard()
        .with_fixed_int_encoding()
        .with_big_endian()
}

// Returns the library's own status, which is non-negative unless the call failed.
fn dispatch_message<M: ADIMessage<ReturnType = i32>>(
    dispatch: &dyn CoreADIDispatch,
    message: M,
) -> ADIResult<i32> {
    let payload = ADIPayload {
        encryption_type: EncryptionType::Clear,
        marker: 1,
        payload: message,
    };

    // UNWRAP safety: messages are plain integers and pointers, which always encode.
    let payload = encode_to_vec(&payload, bincode_config()).expect("ADI messages always encode");
    let mut payload: Box<[u8]> = payload.into_boxed_slice();

    let return_length = size_of::<i32>();
    let parameters = CoreADIParameters {
        payload: payload.as_mut_ptr(),
        input_size: payload.len() as u32,
        output_size: return_length as u32, // HACK
        flags: 0,
    };

    let dispatch_status = unsafe { dispatch.dispatch(M::MAGIC, &parameters) };

    if dispatch_status < 0 {
        Err(ADIError::from(dispatch_status))
    } else {
        // UNWRAP safety: the payload is at least as long as the status it was sized for.
        let (status, _) = decode_from_slice(&payload[..return_length], bincode_config())
            .expect("The ADI status is a plain integer");
        Ok(status)
    }
}

fn check_status(status: i32) -> ADIResult<()> {
    if status < 0 {
        Err(ADIError::from(status))
    } else {
        Ok(())
    }
}

// CoreADI leaves the pointer of an empty buffer unset.
unsafe fn copy_buffer(ptr: *const u8, len: u32) -> Vec<u8> {
    if len == 0 {
        Vec::new()
    } else {
        unsafe { slice::from_raw_parts(ptr, len as usize) }.to_vec()
    }
}

impl<D: CoreADIDispatch> CoreADI<D> {
    /// Initializes the library; it is finalized when the returned value is dropped.
    pub fn new(dispatch: D) -> ADIResult<Self> {
        // Nothing to finalize yet if this fails, so the library isn't wrapped before.
        dispatch_message(&dispatch, InitializeMessage {}).and_then(check_status)?;
        Ok(CoreADI { dispatch })
    }

    fn send<M: ADIMessage<ReturnType = i32>>(&self, message: M) -> ADIResult<i32> {
        dispatch_message(&self.dispatch, message)
    }

    fn send_checked<M: ADIMessage<ReturnType = i32>>(&self, message: M) -> ADIResult<()> {
        self.send(message).and_then(check_status)
    }

    // Gives a buffer CoreADI allocated back to it.
    fn dispose(&self, ptr: *const u8, len: u32) -> ADIResult<()> {
        let ptr = if len == 0 { null() } else { ptr };
        self.send_checked(StorageDisposeMessage { ptr })
            .inspect_err(|error| log::warn!("Leak of buffer {ptr:p} of size {len}: {error}"))
    }

    // Copies a pair of CoreADI buffers, then gives both back, even if the first disposal fails.
    fn take_buffers(
        &self,
        first: (*const u8, u32),
        second: (*const u8, u32),
    ) -> ADIResult<(Vec<u8>, Vec<u8>)> {
        let first_copy = unsafe { copy_buffer(first.0, first.1) };
        let second_copy = unsafe { copy_buffer(second.0, second.1) };
        let first_disposal = self.dispose(first.0, first.1);
        let second_disposal = self.dispose(second.0, second.1);
        first_disposal
            .and(second_disposal)
            .map(|()| (first_copy, second_copy))
    }

    /// Android CoreADI only: sets the folder where the library keeps its provisioning data.
    ///
    /// Takes a C string because that is what the library reads, and the path is for the
    /// library's own file-system hooks rather than necessarily a host path.
    pub fn set_provisioning_path(&self, path: &CStr) -> ADIResult<()> {
        self.send_checked(android::SetProvisioningPathMessage {
            provisioning_path: path.as_ptr(),
        })
    }

    /// Android CoreADI only: sets the hardware identifier the library derives its state from.
    pub fn set_android_id(&self, id: AndroidID) -> ADIResult<()> {
        self.send_checked(android::SetAndroidIDMessage {
            android_id_ptr: id.0.as_ptr(),
            android_id_len: id.0.len() as u32,
        })
    }
}

impl<D: CoreADIDispatch> Drop for CoreADI<D> {
    fn drop(&mut self) {
        if let Err(error) = self.send_checked(TearDownLibraryMessage {}) {
            log::warn!("CoreADI could not be finalized: {error}");
        }
    }
}

impl<D: CoreADIDispatch> ADIProxy for CoreADI<D> {
    fn is_machine_provisioned(&self, ds_id: i64) -> ADIResult<bool> {
        match self.send_checked(IsMachineProvisionedMessage { ds_id }) {
            Ok(()) => Ok(true),
            Err(ADIError::NotProvisioned) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn get_all_provisioned_accounts(&self) -> ADIResult<Vec<ADIAccount>> {
        let mut accounts_ptr = MaybeUninit::uninit();
        let mut accounts_len = MaybeUninit::uninit();
        self.send_checked(GetAllProvisionedAccountsMessage {
            account_list_ptr: accounts_ptr.as_mut_ptr(),
            account_list_len: accounts_len.as_mut_ptr(),
        })?;
        let (ptr, len): (*const CoreADIAccount, u32) =
            unsafe { (accounts_ptr.assume_init(), accounts_len.assume_init()) };

        let accounts: Vec<ADIAccount> = if len == 0 {
            Vec::new()
        } else {
            unsafe { slice::from_raw_parts(ptr, len as usize) }
                .iter()
                .map(|account| ADIAccount {
                    ds_id: account.ds_id,
                    mid: account.mid().to_vec(),
                    otp: account.otp().to_vec(),
                })
                .collect()
        };

        let ptr = if len == 0 { null() } else { ptr };
        self.send_checked(AllProvisionedAcctStorageDisposeMessage { ptr, len })
            .inspect_err(|error| log::warn!("Leak of accounts {ptr:p} of size {len}: {error}"))?;
        Ok(accounts)
    }

    fn start_provisioning(
        &self,
        ds_id: i64,
        spim: &[u8],
    ) -> ADIResult<(Vec<u8>, ADIProvisioningSession<'_>)> {
        let mut cpim_ptr = MaybeUninit::uninit();
        let mut cpim_len = MaybeUninit::uninit();
        let mut session = MaybeUninit::uninit();

        self.send_checked(ProvisioningStartMessage {
            ds_id,
            spim_ptr: spim.as_ptr(),
            spim_len: spim.len() as u32,
            cpim_ptr: cpim_ptr.as_mut_ptr(),
            cpim_len: cpim_len.as_mut_ptr(),
            session: session.as_mut_ptr(),
        })?;

        // The CPIM belongs to the session, so it is copied and not disposed.
        let cpim = unsafe { copy_buffer(cpim_ptr.assume_init(), cpim_len.assume_init()) };
        Ok((
            cpim,
            ADIProvisioningSession::new(unsafe { session.assume_init() }),
        ))
    }

    fn end_provisioning(
        &self,
        session: ADIProvisioningSession,
        ptm: &[u8],
        tk: &[u8],
    ) -> ADIResult<()> {
        self.send_checked(ProvisioningEndMessage {
            session: session.into_id(),
            ptm_ptr: ptm.as_ptr(),
            ptm_length: ptm.len() as u32,
            tk_ptr: tk.as_ptr(),
            tk_length: tk.len() as u32,
        })
    }

    fn destroy_provisioning_session(&self, session: ADIProvisioningSession) -> ADIResult<()> {
        self.send_checked(ProvisioningSessionDestroyMessage {
            session: session.into_id(),
        })
    }

    fn set_idms_routing(&self, ds_id: i64, routing_info: u64) -> ADIResult<()> {
        self.send_checked(SetIDMSRoutingMessage {
            ds_id,
            idms_routing: routing_info,
        })
    }

    fn get_idms_routing(&self, ds_id: i64) -> ADIResult<u64> {
        let mut routing_info = MaybeUninit::uninit();
        self.send_checked(GetIDMSRoutingMessage {
            ds_id,
            idms_routing: routing_info.as_mut_ptr(),
        })?;
        Ok(unsafe { routing_info.assume_init() })
    }

    fn synchronize(&self, ds_id: i64, sim: &[u8]) -> ADIResult<(Vec<u8>, Vec<u8>)> {
        let mut mid_ptr = MaybeUninit::uninit();
        let mut mid_len = MaybeUninit::uninit();
        let mut srm_ptr = MaybeUninit::uninit();
        let mut srm_len = MaybeUninit::uninit();

        self.send_checked(SynchronizeMessage {
            ds_id,
            sim_ptr: sim.as_ptr(),
            sim_len: sim.len() as u32,
            mid_ptr: mid_ptr.as_mut_ptr(),
            mid_len: mid_len.as_mut_ptr(),
            srm_ptr: srm_ptr.as_mut_ptr(),
            srm_len: srm_len.as_mut_ptr(),
        })?;

        let (mid, srm) = unsafe {
            (
                (mid_ptr.assume_init(), mid_len.assume_init()),
                (srm_ptr.assume_init(), srm_len.assume_init()),
            )
        };
        self.take_buffers(mid, srm)
    }

    fn erase_provisioning(&self, ds_id: i64) -> ADIResult<()> {
        self.send_checked(ProvisioningEraseMessage { ds_id })
    }

    fn request_otp(&self, ds_id: i64) -> ADIResult<(Vec<u8>, Vec<u8>)> {
        let mut mid_ptr = MaybeUninit::uninit();
        let mut mid_len = MaybeUninit::uninit();
        let mut otp_ptr = MaybeUninit::uninit();
        let mut otp_len = MaybeUninit::uninit();

        self.send_checked(RequestOTPMessage {
            ds_id,
            mid_ptr: mid_ptr.as_mut_ptr(),
            mid_len: mid_len.as_mut_ptr(),
            otp_ptr: otp_ptr.as_mut_ptr(),
            otp_len: otp_len.as_mut_ptr(),
        })?;

        let (mid, otp) = unsafe {
            (
                (mid_ptr.assume_init(), mid_len.assume_init()),
                (otp_ptr.assume_init(), otp_len.assume_init()),
            )
        };
        self.take_buffers(mid, otp)
    }
}

impl<D: CoreADIDispatch> ADI2FA for CoreADI<D> {
    fn generate_2fa_code(&self, ds_id: i64) -> ADIResult<u32> {
        let mut code = MaybeUninit::uninit();
        self.send_checked(apple::Gen2FACodeMessage {
            ds_id,
            code: code.as_mut_ptr(),
        })?;
        Ok(unsafe { code.assume_init() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    // Records the function codes it receives and fails the ones it is told to.
    struct RecordingDispatch {
        calls: Rc<RefCell<Vec<u32>>>,
        failing: Option<(u32, i32)>,
    }

    impl CoreADIDispatch for RecordingDispatch {
        unsafe fn dispatch(&self, function_code: u32, _: *const CoreADIParameters) -> i32 {
            self.calls.borrow_mut().push(function_code);
            match self.failing {
                Some((code, status)) if code == function_code => status,
                _ => 0,
            }
        }
    }

    fn recording(failing: Option<(u32, i32)>) -> (RecordingDispatch, Rc<RefCell<Vec<u32>>>) {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let dispatch = RecordingDispatch {
            calls: calls.clone(),
            failing,
        };
        (dispatch, calls)
    }

    #[test]
    fn library_is_initialized_when_built_and_finalized_when_dropped() {
        let (dispatch, calls) = recording(None);
        let core_adi = CoreADI::new(dispatch).unwrap();
        assert_eq!(*calls.borrow(), [InitializeMessage::MAGIC]);
        drop(core_adi);
        assert_eq!(
            *calls.borrow(),
            [InitializeMessage::MAGIC, TearDownLibraryMessage::MAGIC]
        );
    }

    #[test]
    fn failed_initialization_is_not_finalized() {
        let (dispatch, calls) = recording(Some((InitializeMessage::MAGIC, -45001)));
        assert_eq!(
            CoreADI::new(dispatch).err(),
            Some(ADIError::InvalidParameters)
        );
        assert_eq!(*calls.borrow(), [InitializeMessage::MAGIC]);
    }

    #[test]
    fn unprovisioned_machine_is_not_an_error() {
        let (dispatch, _) = recording(Some((IsMachineProvisionedMessage::MAGIC, -45061)));
        let core_adi = CoreADI::new(dispatch).unwrap();
        assert_eq!(core_adi.is_machine_provisioned(-2), Ok(false));
    }
}
