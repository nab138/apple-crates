#[cfg(target_os = "linux")]
mod linux;
mod linux_libc;
#[cfg(all(target_family = "unix", not(target_os = "linux")))]
mod unix;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
use crate::linux::*;
#[cfg(all(target_family = "unix", not(target_os = "linux")))]
use crate::unix::*;
#[cfg(target_os = "windows")]
use crate::windows::*;
use adi::ADIError;
use adi::core_adi::{CoreADI, CoreADIDispatch, CoreADIParameters, DISPATCH_SYMBOL};
use elf_loader::{Library, LibraryLoadingError, Symbol, linux_cc, linux_fn};
use ouroboros::self_referencing;
use rand::Rng;
use std::collections::HashMap;
use std::ffi::{c_char, c_void};
use std::ops::Deref;
use std::sync::{Mutex, PoisonError};
use thiserror::Error;

#[linux_cc]
fn android_arc4random() -> u32 {
    rand::rng().random()
}

#[linux_cc]
unsafe fn android_system_property_get(_name: *const c_char, value: *mut c_char) -> i32 {
    // Every property reads as "0".
    unsafe { *value = b'0' as c_char };
    unsafe { *value.add(1) = 0 };
    1
}

#[linux_cc]
unsafe fn nil_fn() -> i32 {
    0
}

#[self_referencing]
struct LoadedCoreADI<T: Deref<Target = [u8]> + 'static> {
    data: T,

    #[borrows(data)]
    #[covariant]
    library: Library<'this>,

    #[borrows(library)]
    #[covariant]
    dispatch_symbol:
        Symbol<'this, 'this, linux_fn! { unsafe fn(u32, *const CoreADIParameters) -> i32 }>,
}

/// An Android CoreADI mapped in memory, to be wrapped in a [`CoreADI`].
pub struct AndroidDispatch<T: Deref<Target = [u8]> + 'static> {
    loaded: LoadedCoreADI<T>,
    // The pthread rwlock hooks do nothing, so CoreADI's own locking cannot be relied on.
    lock: Mutex<()>,
}

#[derive(Debug, Error)]
pub enum AndroidCoreADILoadingError {
    #[error("Provided data is not a valid library: {0}")]
    InvalidLibrary(LibraryLoadingError),
    #[error("Provided library is not a CoreADI library")]
    InvalidCoreADI,
    #[error("The library could not be initialized: {0}")]
    Initialization(ADIError),
}

impl<T: Deref<Target = [u8]>> AndroidDispatch<T> {
    /// The functions provided to CoreADI in place of Android's libc.
    pub fn build_hook_table() -> HashMap<&'static str, *const c_void> {
        HashMap::from([
            ("arc4random", android_arc4random as *const c_void),
            ("chmod", chmod as *const c_void),
            ("close", close as *const c_void),
            ("free", free as *const c_void),
            ("fstat", fstat as *const c_void),
            ("ftruncate", ftruncate as *const c_void),
            ("gettimeofday", gettimeofday as *const c_void),
            ("lstat", lstat as *const c_void),
            ("malloc", malloc as *const c_void),
            ("mkdir", mkdir as *const c_void),
            ("open", open as *const c_void),
            ("read", read as *const c_void),
            ("strncpy", strncpy as *const c_void),
            ("umask", umask as *const c_void),
            ("write", write as *const c_void),
            (
                "__system_property_get",
                android_system_property_get as *const c_void,
            ),
            ("__errno", errno as *const c_void),
            ("__errno_location", errno as *const c_void),
            // TODO: implement PThread functions
            ("pthread_rwlock_destroy", nil_fn as *const c_void),
            ("pthread_rwlock_init", nil_fn as *const c_void),
            ("pthread_rwlock_rdlock", nil_fn as *const c_void),
            ("pthread_rwlock_unlock", nil_fn as *const c_void),
            ("pthread_rwlock_wrlock", nil_fn as *const c_void),
        ])
    }

    /// Loads the library and initializes it.
    pub fn load_library(core_adi_data: T) -> Result<CoreADI<Self>, AndroidCoreADILoadingError> {
        Self::load_library_with_hooks(core_adi_data, Self::build_hook_table())
    }

    pub fn load_library_with_hooks(
        core_adi_data: T,
        hooks: HashMap<&'static str, *const c_void>,
    ) -> Result<CoreADI<Self>, AndroidCoreADILoadingError> {
        let loaded = LoadedCoreADITryBuilder {
            data: core_adi_data,
            library_builder: |data| {
                Library::load(data, |symbol| hooks.get(symbol).copied())
                    .map_err(AndroidCoreADILoadingError::InvalidLibrary)
            },
            // The symbol is CoreADI's dispatcher, and lives alongside the library.
            dispatch_symbol_builder: |library| {
                unsafe { library.get(DISPATCH_SYMBOL) }
                    .ok_or(AndroidCoreADILoadingError::InvalidCoreADI)
            },
        }
        .try_build()?;

        CoreADI::new(AndroidDispatch {
            loaded,
            lock: Mutex::new(()),
        })
        .map_err(AndroidCoreADILoadingError::Initialization)
    }
}

impl<T: Deref<Target = [u8]>> CoreADIDispatch for AndroidDispatch<T> {
    unsafe fn dispatch(&self, function_code: u32, parameters: *const CoreADIParameters) -> i32 {
        // A poisoned lock still serializes, and there is no state behind it to be left broken.
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        unsafe { (self.loaded.borrow_dispatch_symbol().ptr)(function_code, parameters) }
    }
}
