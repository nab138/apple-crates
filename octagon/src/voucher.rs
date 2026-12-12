//! A `TPVoucher`: the attestation a trusted sponsor device signs to admit our
//! peer into the circle. The sponsor builds it after the user approves the
//! sign-in; we carry the opaque `(info, sig)` pair into the Cuttlefish join and
//! can read back who it names.
//!
//! `TPPBVoucher` field numbers are from `-[TPPBVoucher writeTo:]`:
//! reason(1), beneficiary(2), sponsor(3). The signature is the sponsor's ECDSA
//! over `info`, verified against that sponsor peer's signing key.

use crate::peer::{PeerKeys, Signed};
use crate::proto;
use crate::wire;
use thiserror::Error;

/// The TPPB type string prepended to a voucher before signing — the voucher's
/// member of the `"TPPB.*"` family, like the peer infos.
pub const VOUCHER_TYPE: &[u8] = b"TPPB.Voucher";

#[derive(Debug, Error)]
pub enum VoucherError {
    #[error("Cannot parse the voucher protobuf: {0}")]
    Protobuf(#[from] quick_protobuf::Error),
    #[error("The voucher names no beneficiary")]
    NoBeneficiary,
}

/// Why a voucher was issued (`TPPBVoucher.reason`). Unknown values round-trip as
/// [`VoucherReason::Other`] so a newer sponsor can't trip us up.
///
/// NOTE: these names are provisional. The live circle shows `reason = 1` on the
/// ordinary device-to-device vouchers (and one `reason = 4`), so `1` is NOT the
/// recovery-key reason — the exact `TPPBVoucherReason` value an RK join uses is
/// still to be confirmed (reverse-engineered from `TrustedPeers`, or from the
/// Cuttlefish join response, since the reason is likely informational rather
/// than acceptance-gating).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoucherReason {
    Secure = 0,
    RecoveryKey = 1,
    Restore = 2,
    Other = -1,
}

impl VoucherReason {
    fn from_wire(value: i32) -> Self {
        match value {
            0 => VoucherReason::Secure,
            1 => VoucherReason::RecoveryKey,
            2 => VoucherReason::Restore,
            _ => VoucherReason::Other,
        }
    }
}

/// A decoded voucher: who it admits (`beneficiary`, our peerID) and who vouched
/// (`sponsor`, a trusted peerID). The raw `info`/`signature` are what the join
/// actually sends; the fields are for checking we got the voucher we expected.
pub struct Voucher {
    pub reason: VoucherReason,
    pub beneficiary: String,
    pub sponsor: String,
    pub info: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Voucher {
    /// Parse the `(voucherInfo, voucherInfoSig)` pair a sponsor produced. The
    /// signature is kept verbatim for the join and for verification against the
    /// sponsor peer's signing key (done once the sponsor's permanent info is in
    /// hand).
    pub fn parse(info: Vec<u8>, signature: Vec<u8>) -> Result<Self, VoucherError> {
        let message: proto::PeerVoucher = wire::decode(&info)?;
        Ok(Voucher {
            reason: message
                .reason
                .map_or(VoucherReason::Secure, VoucherReason::from_wire),
            beneficiary: message.beneficiary.ok_or(VoucherError::NoBeneficiary)?,
            sponsor: message.sponsor.unwrap_or_default(),
            info,
            signature,
        })
    }

    /// Build and sign a voucher admitting `beneficiary` (our new peerID),
    /// sponsored by `sponsor` and signed with `sponsor_keys` — ECDSA-P384/SHA-384
    /// over `"TPPB.Voucher" ‖ voucherInfo`, the same type-prefixed scheme the
    /// peer infos use. For a recovery-key self-voucher the sponsor is the
    /// recovery key's peerID and `sponsor_keys` are the derived recovery keys.
    /// Returns the `(info, signature)` pair the join carries in `Peer.vouchers`.
    pub fn create(
        reason: VoucherReason,
        beneficiary: &str,
        sponsor: &str,
        sponsor_keys: &PeerKeys,
    ) -> Signed {
        let info = Self::encode_info(reason, beneficiary, sponsor);
        let signature = sponsor_keys.sign(&[VOUCHER_TYPE, info.as_slice()].concat());
        Signed {
            data: info,
            signature,
        }
    }

    /// Encode a `TPPBVoucher` body — used by a sponsor, and in tests. Fields in
    /// writeTo order: reason(1), beneficiary(2), sponsor(3).
    pub fn encode_info(reason: VoucherReason, beneficiary: &str, sponsor: &str) -> Vec<u8> {
        wire::encode(&proto::PeerVoucher {
            reason: Some(reason as i32),
            beneficiary: Some(beneficiary.to_string()),
            sponsor: Some(sponsor.to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_voucher_is_signed_over_type_prefixed_info() {
        use crate::peer::PeerKeys;
        use p384::ecdsa::signature::Verifier;
        use p384::ecdsa::{Signature, VerifyingKey};

        let sponsor = PeerKeys::generate();
        let voucher = Voucher::create(
            VoucherReason::RecoveryKey,
            "SHA256:beneficiary",
            "RK-sponsor",
            &sponsor,
        );
        // Round-trips back to the right names/reason.
        let parsed = Voucher::parse(voucher.data.clone(), voucher.signature.clone()).unwrap();
        assert_eq!(parsed.beneficiary, "SHA256:beneficiary");
        assert_eq!(parsed.sponsor, "RK-sponsor");
        assert_eq!(parsed.reason, VoucherReason::RecoveryKey);
        // Signed over "TPPB.Voucher" ‖ info by the sponsor key, not bare info.
        let key = VerifyingKey::from(sponsor.signing.public_key());
        let signature = Signature::from_der(&voucher.signature).unwrap();
        let prefixed = [VOUCHER_TYPE, voucher.data.as_slice()].concat();
        key.verify(&prefixed, &signature).unwrap();
        assert!(key.verify(&voucher.data, &signature).is_err());
    }

    #[test]
    fn round_trips_names_and_reason() {
        let info = Voucher::encode_info(VoucherReason::Secure, "SHA256:me", "SHA256:sponsor");
        let voucher = Voucher::parse(info.clone(), vec![1, 2, 3]).unwrap();
        assert_eq!(voucher.beneficiary, "SHA256:me");
        assert_eq!(voucher.sponsor, "SHA256:sponsor");
        assert_eq!(voucher.reason, VoucherReason::Secure);
        assert_eq!(voucher.info, info);
        assert_eq!(voucher.signature, vec![1, 2, 3]);
    }
}
