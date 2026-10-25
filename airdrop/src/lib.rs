//! AirDrop, the part that is the same on every radio.
//!
//! Adapted in part from omdrop-plugin's `omdrop-proto` (MIT, see
//! `LICENSE-omdrop-plugin`).

pub mod apple;
pub mod archive;
pub mod ber;
pub mod browse;
pub mod connect;
pub mod contacts;
pub mod http;
pub mod icon;
pub mod identity;
pub mod net;
pub mod receiver;
pub mod safeplist;
pub mod sender;
pub mod tls;

#[cfg(test)]
mod testpki;
