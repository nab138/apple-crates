//! The Octagon pairing message an applicant sends its sponsor to be vouched into
//! the trust circle: `OT.PairingMessage` carrying the `prepare`
//! (`ApplicantToSponsorRound2M1`) and the SOS/Octagon support flags. This is the
//! plaintext that rides `kPeerInfo` in the KeychainCircle (`kcjoining`) handshake;
//! the sponsor replies with the voucher.
//!
//! Field numbers were reverse-engineered from iCloud-for-Windows `kccadp.dll`: the
//! embedded `OTPairingMessage.proto` descriptor pins every field and the
//! `SupportType` enum, and `KCCAInitialCircleMessage` → `FUN_180087dd0` shows the
//! applicant building exactly this message for `kPeerInfo` — the `prepare` filled
//! from the Octagon prepare result (peerID + permanent/stable info and sigs) and
//! both support flags set to `supported`, serialized as the whole `kPeerInfo`
//! payload with NO SOS peer-info second part (Windows pairs Octagon-only).
//!
//!   OT.PairingMessage         { epoch=1, prepare=2, voucher=3, supportsOctagon=5, supportsSOS=6 }
//!   OT.ApplicantToSponsorRound2M1 { peerID=1(string), permanentInfo=2, permanentInfoSig=3,
//!                                   stableInfo=4, stableInfoSig=5 }
//!   OT.support{Octagon,SOS}Message { supported=1 (enum SupportType) }
//!   OT.SupportType            { unknown=0, supported=1, not_supported=2 }

use crate::peer::{Peer, Signed};
use crate::proto;
use crate::wire;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PairingVoucherError {
    #[error("Cannot parse the sponsor's pairing message: {0}")]
    Protobuf(#[from] quick_protobuf::Error),
    #[error("The sponsor's pairing message carried no voucher")]
    Missing,
    #[error("The voucher is missing its {0}")]
    Incomplete(&'static str),
}

/// The applicant's `OT.PairingMessage` for `kPeerInfo`: `{ prepare(2),
/// supportsOctagon(5), supportsSOS(6) }`, both flags `supported`. `prepare` is
/// `OT.ApplicantToSponsorRound2M1`, exactly the outputs of [`Peer::prepare`]:
/// `peerID(1)`, `permanentInfo(2)` and its signature `(3)`, `stableInfo(4)` and
/// its signature `(5)`.
pub fn pairing_prepare_message(peer: &Peer) -> proto::PairingMessage {
    let supported = || proto::SupportMessage {
        supported: Some(proto::SupportType::Supported),
    };
    proto::PairingMessage {
        epoch: None,
        prepare: Some(proto::ApplicantToSponsorRound2M1 {
            peer_id: Some(peer.peer_id.clone()),
            permanent_info: Some(peer.permanent_info.data.clone()),
            permanent_info_sig: Some(peer.permanent_info.signature.clone()),
            stable_info: Some(peer.stable_info.data.clone()),
            stable_info_sig: Some(peer.stable_info.signature.clone()),
        }),
        voucher: None,
        supports_octagon: Some(supported()),
        supports_sos: Some(supported()),
    }
}

/// Encode the applicant's `OT.PairingMessage` for `kPeerInfo`, see
/// [`pairing_prepare_message`]. This is the complete `kPeerInfo` payload
/// iCloud-for-Windows sends — Octagon only, no SOS peer-info part; the
/// `kcjoining` circle session AES-GCM-wraps it.
pub fn encode_pairing_prepare(peer: &Peer) -> Vec<u8> {
    wire::encode(&pairing_prepare_message(peer))
}

/// Decode the sponsor's voucher from the `OT.PairingMessage` it returns in
/// `kCircleBlob`: `voucher(3) = SponsorToApplicantRound2M2 { voucher(1),
/// voucherSignature(2) }`. Returns the `SignedVoucher` `(data, signature)` to put
/// in the joining peer's `Peer.vouchers`.
///
/// This is exactly what iCloud-for-Windows `KCCAProcessCircleMessage` does:
/// parse the pairing message, take `voucher` + `voucherSignature`, and hand them
/// to `joinWithVoucher`.
pub fn decode_pairing_voucher(message: &[u8]) -> Result<Signed, PairingVoucherError> {
    let message: proto::PairingMessage = wire::decode(message)?;
    let round2 = message.voucher.ok_or(PairingVoucherError::Missing)?;
    Ok(Signed {
        data: round2
            .voucher
            .ok_or(PairingVoucherError::Incomplete("voucher data"))?,
        signature: round2
            .voucher_signature
            .ok_or(PairingVoucherError::Incomplete("voucher signature"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::{PeerKeys, PermanentInfo, StableInfo};

    fn sample_peer() -> Peer {
        let keys = PeerKeys::generate();
        let permanent = PermanentInfo::new(
            &keys,
            "MACHINE".into(),
            "WinPC;10.0".into(),
            1,
            1_700_000_000,
        )
        .unwrap();
        let stable = StableInfo {
            clock: 1,
            frozen_policy_version: 1,
            frozen_policy_hash: "frozen".into(),
            flexible_policy_version: 2,
            flexible_policy_hash: "flex".into(),
            device_name: "Antarctic".into(),
            serial_number: "0000".into(),
            os_version: "WinPC;10.0".into(),
            user_controllable_view_status: 2,
        };
        Peer::prepare(&permanent, &stable, keys)
    }

    #[test]
    fn pairing_message_has_the_windows_field_layout() {
        let peer = sample_peer();
        let message: proto::PairingMessage = wire::decode(&encode_pairing_prepare(&peer)).unwrap();

        // OT.PairingMessage: prepare(2), supportsOctagon(5), supportsSOS(6) only.
        assert!(message.epoch.is_none() && message.voucher.is_none());
        let prepare = message.prepare.unwrap();
        assert_eq!(prepare.peer_id.as_deref(), Some(peer.peer_id.as_str()));
        assert_eq!(prepare.permanent_info, Some(peer.permanent_info.data));
        assert_eq!(
            prepare.permanent_info_sig,
            Some(peer.permanent_info.signature)
        );
        assert_eq!(prepare.stable_info, Some(peer.stable_info.data));
        assert_eq!(prepare.stable_info_sig, Some(peer.stable_info.signature));

        // Both support flags = supported (1).
        for support in [message.supports_octagon, message.supports_sos] {
            assert_eq!(
                support.unwrap().supported,
                Some(proto::SupportType::Supported)
            );
        }
    }

    /// Guard against accidental re-use: the prepare carries the SAME peerID the
    /// join will announce, so the sponsor's voucher names the right beneficiary.
    #[test]
    fn prepare_peer_id_matches_the_permanent_info() {
        let peer = sample_peer();
        let message: proto::PairingMessage = wire::decode(&encode_pairing_prepare(&peer)).unwrap();
        let peer_id = message.prepare.unwrap().peer_id.unwrap();
        assert_eq!(peer_id, peer.permanent_info.peer_id());
    }

    /// Build a sponsor `OT.PairingMessage { voucher(3) = { voucher(1),
    /// voucherSignature(2) } }` and recover the SignedVoucher from it.
    #[test]
    fn decodes_the_sponsor_voucher_from_the_pairing_message() {
        let voucher_data = b"TPPBVoucher info bytes".to_vec();
        let voucher_sig = b"the sponsor's ECDSA signature".to_vec();
        // supportsOctagon(5) comes along to prove the other fields are skipped.
        let message = wire::encode(&proto::PairingMessage {
            voucher: Some(proto::SponsorToApplicantRound2M2 {
                voucher: Some(voucher_data.clone()),
                voucher_signature: Some(voucher_sig.clone()),
            }),
            supports_octagon: Some(proto::SupportMessage {
                supported: Some(proto::SupportType::Supported),
            }),
            ..Default::default()
        });

        let signed = decode_pairing_voucher(&message).unwrap();
        assert_eq!(signed.data, voucher_data);
        assert_eq!(signed.signature, voucher_sig);
    }

    #[test]
    fn a_pairing_message_without_a_voucher_is_rejected() {
        let message = wire::encode(&proto::PairingMessage {
            supports_sos: Some(proto::SupportMessage {
                supported: Some(proto::SupportType::Supported),
            }),
            ..Default::default()
        });
        assert!(matches!(
            decode_pairing_voucher(&message),
            Err(PairingVoucherError::Missing)
        ));
    }
}
