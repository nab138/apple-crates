#[cfg(target_os = "windows")]
pub mod windows;

use adi::ADIError;
use adi::core_adi::{CoreADI, CoreADIDispatch, CoreADIParameters, DISPATCH_SYMBOL};
use dlopen2::raw::Library;
use std::ffi::OsStr;
use thiserror::Error;

type CoreADIDispatcherFn = unsafe extern "C" fn(u32, *const CoreADIParameters) -> i32;

#[derive(Debug, Error)]
pub enum LibraryCoreADILoadingError {
    #[error("The library could not be loaded: {0}")]
    Loading(dlopen2::Error),
    #[error("The library could not be initialized: {0}")]
    Initialization(ADIError),
}

/// A CoreADI shared library, to be wrapped in a [`CoreADI`].
pub struct LibraryDispatch {
    dispatcher: CoreADIDispatcherFn,
    // The dispatcher is only valid while this stays loaded.
    _library: Library,
}

impl LibraryDispatch {
    /// Loads the library and initializes it.
    pub fn open(path: impl AsRef<OsStr>) -> Result<CoreADI<Self>, LibraryCoreADILoadingError> {
        let library = Library::open(path).map_err(LibraryCoreADILoadingError::Loading)?;
        let dispatcher: CoreADIDispatcherFn = unsafe { library.symbol(DISPATCH_SYMBOL) }
            .map_err(LibraryCoreADILoadingError::Loading)?;

        CoreADI::new(LibraryDispatch {
            dispatcher,
            _library: library,
        })
        .map_err(LibraryCoreADILoadingError::Initialization)
    }
}

impl CoreADIDispatch for LibraryDispatch {
    unsafe fn dispatch(&self, function_code: u32, parameters: *const CoreADIParameters) -> i32 {
        unsafe { (self.dispatcher)(function_code, parameters) }
    }
}
