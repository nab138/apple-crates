//! Octagon trust-circle join for Linux: become a trusted peer of an iCloud
//! account the way a Mac does at sign-in, so CloudKit Keychain (CKKS) shares us
//! the view keys — including the Protected Cloud Storage service keys that
//! decrypt iCloud Drive and Photos — with no per-session passcode.
//!
//! The pieces mirror Apple's stack (reverse-engineered from `TrustedPeers`,
//! `TrustedPeersHelper` and `SecurityFoundation`):
//! - [`peer`] — our P-384 identity: the `TPPBPeerPermanentInfo`/`StableInfo`
//!   protobufs, the peerID, and the signatures Cuttlefish checks.
//! - [`voucher`] — the `TPVoucher` a sponsor device signs to admit us.
//! - [`recovery`] — deriving the account recovery-key peer from its string, so
//!   our new peer can self-voucher against the already-trusted recovery key.
//! - [`tlkshare`] — the ECIES unwrap that turns a shared TLK back into a key.
//! - [`ckks`] — the AES-SIV key hierarchy below a TLK: class keys, item keys,
//!   and keychain-item decryption, down to the PCS service keys.
//!
//! - [`sos`] — the legacy SecureObjectSync circle: user key, peer info and
//!   the piggyback joining blob.
//!
//! - [`join`](crate::prepare_peer) and [`view`](crate::open_view) — the Mac-shaped peer, the
//!   `joinWithVoucher` over a CloudKit session, and CKKS view opening.

mod bottle;
pub mod ckks;
mod cuttlefish;
mod join;
mod pairing;
mod peer;
pub mod proto;
mod recovery;
pub mod sos;
mod tlkshare;
mod transport;
mod trust;
mod view;
mod voucher;
mod wire;

pub use bottle::*;
pub use cuttlefish::*;
pub use join::*;
pub use pairing::*;
pub use peer::*;
pub use recovery::*;
pub use tlkshare::*;
pub use transport::*;
pub use trust::*;
pub use view::*;
pub use voucher::*;
