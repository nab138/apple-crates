//! A kernelcache that boots the iPhone virtualisation kexts, mixed from the research board's
//! kernelcache of a cloudOS and a donor's, by vphone-cli's recipes (MPL-2.0, with the recipe
//! semantics derived from vphone-cli's `KernelCacheMixer`, MIT, Lakr233).
mod error;
mod mix;
mod recipes;
mod unlinked;

pub use error::*;
pub use mix::*;
pub use recipes::*;
