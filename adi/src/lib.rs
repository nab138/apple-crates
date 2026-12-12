// The wire messages are for the providers that speak CoreADI's protocol, not for callers.
#[doc(hidden)]
pub mod calls;
pub mod core_adi;
pub mod proxy;

pub use proxy::*;
