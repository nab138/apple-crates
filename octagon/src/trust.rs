//! The circle's trust graph as a joining peer must read it. Cuttlefish hands over
//! every peer's signed infos, but it is only a transport: a peer is believed when
//! its peerID is the hash of its permanent info, that info is signed by the key it
//! carries, and its dynamic info is signed by the same key. Trust then flows the
//! way `TrustedPeers` applies it: start from the sponsor that vouched for us, adopt
//! its `includeds`/`excludeds`, and fast-forward only through peers we already
//! trust or that a trusted sponsor vouched for, never re-admitting an exclusion.

use crate::peer::{DYNAMIC_INFO_TYPE, DynamicInfo, PERMANENT_INFO_TYPE, Signed};
use crate::proto;
use crate::voucher::{Voucher, VoucherError};
use crate::wire;
use p384::PublicKey;
use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{Signature, VerifyingKey};
use p384::pkcs8::DecodePublicKey;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TrustError {
    #[error("The voucher is not addressed to our peer")]
    WrongBeneficiary,
    #[error("The voucher's sponsor is not a verified peer of the circle")]
    UnknownSponsor,
    #[error("The voucher signature does not verify against its sponsor")]
    BadVoucher,
    #[error("The sponsor has no verifiable dynamic info to take trust from")]
    NoSponsorState,
    #[error("The sponsor does not trust itself")]
    SponsorNotIncluded,
    #[error("The circle has excluded our peer")]
    Excluded,
    #[error("Cannot parse the voucher: {0}")]
    Voucher(#[from] VoucherError),
}

/// A circle peer whose identity checked out: peerID matches its permanent info,
/// and the permanent info is signed by the signing key it announces.
pub struct CirclePeer {
    pub peer_id: String,
    pub signing_key: VerifyingKey,
    pub encryption_key: PublicKey,
    /// Trust state, present only when its signature verified.
    pub dynamic: Option<DynamicState>,
    /// The voucher that admitted the peer, unchecked until the sponsor is known.
    voucher: Option<Signed>,
}

/// A decoded, verified `TPPBPeerDynamicInfo`.
#[derive(Clone)]
pub struct DynamicState {
    pub clock: u64,
    pub included: Vec<String>,
    pub excluded: Vec<String>,
}

/// The verified peers of a circle feed, and how many entries were rejected.
pub struct Circle {
    pub peers: Vec<CirclePeer>,
    pub rejected: usize,
}

impl Circle {
    /// Read the `PeerDifference` records of a `fetchChanges` feed (`3: peer`
    /// `{1: peerID, 2: permanent, 3: stable, 4: dynamic, 5: voucher}`). Removals
    /// carry no peer and are skipped; peers that fail identity checks are dropped
    /// and counted.
    pub fn from_differences(differences: &[proto::PeerDifference]) -> Self {
        let mut peers = Vec::new();
        let mut rejected = 0;
        for difference in differences {
            let Some(message) = &difference.peer else {
                continue;
            };
            match CirclePeer::from_message(message) {
                Some(peer) => peers.push(peer),
                None => rejected += 1,
            }
        }
        Circle { peers, rejected }
    }

    pub fn get(&self, peer_id: &str) -> Option<&CirclePeer> {
        self.peers.iter().find(|peer| peer.peer_id == peer_id)
    }
}

impl CirclePeer {
    fn from_message(message: &proto::Peer) -> Option<Self> {
        let claimed_id = message.peer_id.clone()?;
        let permanent = signed(message.permanent_info.as_ref()?)?;
        if permanent.peer_id() != claimed_id {
            return None;
        }
        let info: proto::PeerPermanentInfo = wire::decode(&permanent.data).ok()?;
        let signing_key = VerifyingKey::from_public_key_der(&info.signing_pub_key?).ok()?;
        verify(&signing_key, PERMANENT_INFO_TYPE, &permanent)?;
        let encryption_key = PublicKey::from_public_key_der(&info.encryption_pub_key?).ok()?;

        let dynamic = message
            .dynamic_info
            .as_ref()
            .and_then(signed)
            .filter(|signed| verify(&signing_key, DYNAMIC_INFO_TYPE, signed).is_some())
            .and_then(|signed| DynamicInfo::decode(&signed.data).ok())
            .map(DynamicState::from);
        Some(CirclePeer {
            peer_id: claimed_id,
            signing_key,
            encryption_key,
            dynamic,
            voucher: message.vouchers.first().and_then(signed),
        })
    }
}

/// Compute the dynamic info our joining peer should assert: the trust the sponsor
/// holds, fast-forwarded the way `TrustedPeers` does, plus ourselves. `voucher` is
/// the sponsor's signed voucher for `own_id`.
pub fn join_dynamic_info(
    circle: &Circle,
    voucher: &Signed,
    own_id: &str,
) -> Result<DynamicInfo, TrustError> {
    let parsed = Voucher::parse(voucher.data.clone(), voucher.signature.clone())?;
    if parsed.beneficiary != own_id {
        return Err(TrustError::WrongBeneficiary);
    }
    let sponsor = circle
        .get(&parsed.sponsor)
        .ok_or(TrustError::UnknownSponsor)?;
    verify(&sponsor.signing_key, crate::voucher::VOUCHER_TYPE, voucher)
        .ok_or(TrustError::BadVoucher)?;
    let mut state = sponsor.dynamic.clone().ok_or(TrustError::NoSponsorState)?;
    if !state.included.contains(&sponsor.peer_id) {
        return Err(TrustError::SponsorNotIncluded);
    }
    if state.excluded.iter().any(|id| id == own_id) {
        return Err(TrustError::Excluded);
    }

    // Peers whose trust state is newer than the sponsor's, oldest first.
    let start_clock = state.clock;
    let mut forward: Vec<(&CirclePeer, &DynamicState)> = circle
        .peers
        .iter()
        .filter_map(|peer| Some((peer, peer.dynamic.as_ref()?)))
        .filter(|(_, dynamic)| dynamic.clock > start_clock)
        .collect();
    forward.sort_by_key(|(_, dynamic)| dynamic.clock);

    for (peer, dynamic) in forward {
        if !state.included.contains(&peer.peer_id) && !vouched_into(circle, &state, peer) {
            continue;
        }
        for allowed in &dynamic.included {
            if !state.included.contains(allowed) && !state.excluded.contains(allowed) {
                state.included.push(allowed.clone());
            }
        }
        for excluded in &dynamic.excluded {
            state.included.retain(|id| id != excluded);
            if !state.excluded.contains(excluded) {
                state.excluded.push(excluded.clone());
            }
        }
        state.clock = dynamic.clock;
    }

    if state.excluded.iter().any(|id| id == own_id) {
        return Err(TrustError::Excluded);
    }
    if !state.included.iter().any(|id| id == own_id) {
        state.included.push(own_id.to_string());
    }
    state.included.sort();
    Ok(DynamicInfo {
        clock: state.clock + 1,
        included: state.included,
        excluded: state.excluded,
        preapprovals: Vec::new(),
    })
}

/// Whether `peer` carries a valid voucher from a peer we already trust.
fn vouched_into(circle: &Circle, state: &DynamicState, peer: &CirclePeer) -> bool {
    let Some(signed) = &peer.voucher else {
        return false;
    };
    let Ok(voucher) = Voucher::parse(signed.data.clone(), signed.signature.clone()) else {
        return false;
    };
    let Some(sponsor) = circle.get(&voucher.sponsor) else {
        return false;
    };
    state.included.contains(&voucher.sponsor)
        && voucher.beneficiary == peer.peer_id
        && !state.excluded.contains(&voucher.beneficiary)
        && verify(&sponsor.signing_key, crate::voucher::VOUCHER_TYPE, signed).is_some()
}

/// ECDSA-P384/SHA-384 over `info_type ‖ data`, DER signature.
fn verify(key: &VerifyingKey, info_type: &[u8], signed: &Signed) -> Option<()> {
    let signature = Signature::from_der(&signed.signature).ok()?;
    key.verify(&[info_type, &signed.data].concat(), &signature)
        .ok()
}

impl From<DynamicInfo> for DynamicState {
    fn from(info: DynamicInfo) -> Self {
        DynamicState {
            clock: info.clock,
            included: info.included,
            excluded: info.excluded,
        }
    }
}

/// A `SignedInfo { 1: info, 2: signature }`, when both halves are present.
fn signed(info: &proto::SignedInfo) -> Option<Signed> {
    Some(Signed {
        data: info.data.clone()?,
        signature: info.signature.clone()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::{Peer, PeerKeys, PermanentInfo, StableInfo};
    use crate::voucher::VoucherReason;

    fn peer() -> Peer {
        let keys = PeerKeys::generate();
        let permanent = PermanentInfo::new(&keys, "M".into(), "Mac".into(), 1, 0).unwrap();
        let stable = StableInfo {
            clock: 1,
            frozen_policy_version: 5,
            frozen_policy_hash: "h".into(),
            flexible_policy_version: 1,
            flexible_policy_hash: "h".into(),
            device_name: String::new(),
            serial_number: "S".into(),
            os_version: "1".into(),
            user_controllable_view_status: 2,
        };
        Peer::prepare(&permanent, &stable, keys)
    }

    fn signed_info(signed: &Signed) -> proto::SignedInfo {
        proto::SignedInfo {
            data: Some(signed.data.clone()),
            signature: Some(signed.signature.clone()),
        }
    }

    fn message(
        peer: &Peer,
        dynamic: Option<&DynamicInfo>,
        voucher: Option<&Signed>,
    ) -> proto::Peer {
        let dynamic = dynamic.map(|info| Signed::new(&peer.keys, DYNAMIC_INFO_TYPE, info.encode()));
        proto::Peer {
            peer_id: Some(peer.peer_id.clone()),
            permanent_info: Some(signed_info(&peer.permanent_info)),
            stable_info: None,
            dynamic_info: dynamic.as_ref().map(signed_info),
            vouchers: voucher.map(signed_info).into_iter().collect(),
        }
    }

    fn difference(message: proto::Peer) -> proto::PeerDifference {
        proto::PeerDifference {
            peer: Some(message),
        }
    }

    fn dynamic(clock: u64, included: &[&Peer], excluded: &[&str]) -> DynamicInfo {
        DynamicInfo {
            clock,
            included: included.iter().map(|p| p.peer_id.clone()).collect(),
            excluded: excluded.iter().map(|s| s.to_string()).collect(),
            preapprovals: vec![],
        }
    }

    #[test]
    fn join_takes_the_sponsor_trust_and_keeps_exclusions() {
        let sponsor = peer();
        let bystander = peer();
        let bad = peer();
        let me = peer();
        let state = dynamic(4, &[&sponsor, &bystander], &[&bad.peer_id]);
        let feed = vec![
            difference(message(&sponsor, Some(&state), None)),
            difference(message(
                &bystander,
                Some(&dynamic(2, &[&bystander], &[])),
                None,
            )),
            // An excluded peer is still in the feed; it must stay out.
            difference(message(&bad, Some(&dynamic(9, &[&bad], &[])), None)),
        ];
        let circle = Circle::from_differences(&feed);
        assert_eq!(circle.peers.len(), 3);
        let voucher = Voucher::create(
            VoucherReason::Secure,
            &me.peer_id,
            &sponsor.peer_id,
            &sponsor.keys,
        );
        let joined = join_dynamic_info(&circle, &voucher, &me.peer_id).unwrap();
        assert_eq!(joined.clock, 5);
        assert!(joined.included.contains(&sponsor.peer_id));
        assert!(joined.included.contains(&bystander.peer_id));
        assert!(joined.included.contains(&me.peer_id));
        assert!(!joined.included.contains(&bad.peer_id));
        assert_eq!(joined.excluded, vec![bad.peer_id.clone()]);
    }

    #[test]
    fn forged_peers_and_vouchers_are_refused() {
        let sponsor = peer();
        let me = peer();
        let mut forged = message(&sponsor, Some(&dynamic(1, &[&sponsor], &[])), None);
        // Break the claimed peerID: the hash no longer matches the permanent info.
        forged.peer_id = Some(format!("{}x", sponsor.peer_id));
        let circle = Circle::from_differences(&[difference(forged)]);
        assert_eq!((circle.peers.len(), circle.rejected), (0, 1));

        let circle = Circle::from_differences(&[difference(message(
            &sponsor,
            Some(&dynamic(1, &[&sponsor], &[])),
            None,
        ))]);
        let stranger = peer();
        let voucher = Voucher::create(
            VoucherReason::Secure,
            &me.peer_id,
            &sponsor.peer_id,
            &stranger.keys,
        );
        assert!(matches!(
            join_dynamic_info(&circle, &voucher, &me.peer_id),
            Err(TrustError::BadVoucher)
        ));
    }
}
