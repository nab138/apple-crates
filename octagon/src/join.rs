use crate::{
    Changes, Circle, CloudKitTransport, Cuttlefish, CuttlefishError, DYNAMIC_INFO_TYPE,
    DynamicInfo, PairingVoucherError, Peer, PeerError, PeerKeys, PermanentInfo, Signed, StableInfo,
    TrustError, peer_message, proto,
};
use cloudkit::{CloudKitError, CloudKitSession};
use thiserror::Error;

/// The Octagon policy a current Mac peer advertises: the shared frozen baseline and
/// the prevailing flexible version, each with its document hash. These are a
/// property of the global policy document (account-independent), pinned from the
/// live circle. The real `TrustedPeersHelper` reads the prevailing policy from
/// Cuttlefish; TODO read it from `fetch_changes` instead of pinning, and bump these
/// together when Apple advances the policy.
const FROZEN_VERSION: u64 = 5;
const FROZEN_HASH: &str = "SHA256:O/ECQlWhvNlLmlDNh2+nal/yekUC87bXpV3k+6kznSo=";
const FLEXIBLE_VERSION: u64 = 23;
const FLEXIBLE_HASH: &str = "SHA256:kNn5rpnWY/IqKpaTaVbCeloF7++tuclFSZ9TSbZVebs=";

/// `userControllableViewStatus` = 2 (DISABLED), as a fresh Mac peer advertises.
const USER_CONTROLLABLE_VIEWS_DISABLED: u32 = 2;

/// The creation time a fresh joining peer stamps into its permanent info: 0 (field 6
/// omitted). Kept as a named constant because the join must reuse the SAME value to
/// rebuild the identical peerID. TODO take a real value once epoch/time go live.
pub const CREATION_TIME: u64 = 0;

#[derive(Debug, Error)]
pub enum JoinError {
    #[error("Cannot build the peer: {0}")]
    Peer(PeerError),
    #[error(
        "The rebuilt peerID {rebuilt} does not match the vouched peerID {vouched}, so the stored inputs diverged"
    )]
    PeerIDMismatch { rebuilt: String, vouched: String },
    #[error("Cannot decode the voucher: {0}")]
    Voucher(PairingVoucherError),
    #[error("Cannot derive the circle trust: {0}")]
    Trust(TrustError),
    // vvv Internal errors vvv
    #[error(transparent)]
    CloudKit(#[from] CloudKitError),
    #[error(transparent)]
    Cuttlefish(#[from] CuttlefishError),
}

/// The fields a joining peer carries: `model_id` in its permanentInfo; `os_version`,
/// `device_name` and `serial_number` in its stableInfo. Octagon's policy maps
/// `model_id` to a device category, so it must agree with what the account is
/// told everywhere else. Build `os_version` with [`crate::os_version_description`].
pub struct DeviceDescription {
    pub model_id: String,
    pub os_version: String,
    pub device_name: String,
    pub serial_number: String,
}

/// A prepared `joinWithVoucher`, assembled and ready to send: the peer message
/// (voucher inside `Peer.vouchers`) and the circle state it was derived from.
pub struct JoinPlan {
    pub peer_id: String,
    /// The live, verified peers of the circle this join trusts.
    pub circle_peers: usize,
    pub change_token: String,
    message: proto::Peer,
}

/// Mint a fresh Mac peer for `machine_id` (this device's base64 IDMS machine id,
/// which must be on the account's trusted-device list) presenting `device`. The
/// returned [`Peer`] carries the signed infos and the peerID Cuttlefish will know
/// us by; its `keys` must be persisted before a join announces this peerID.
pub fn prepare_peer(machine_id: String, device: &DeviceDescription) -> Result<Peer, PeerError> {
    peer_from_keys(PeerKeys::generate(), machine_id, device)
}

/// Rebuild a peer from already-generated `keys`, as the join path must to
/// reproduce the exact permanentInfo/stableInfo (and therefore peerID) the circle
/// vouched for. Shares every input with [`prepare_peer`]; ECDSA is deterministic
/// (RFC 6979), so the same keys and inputs give the same signatures and peerID.
pub fn peer_from_keys(
    keys: PeerKeys,
    machine_id: String,
    device: &DeviceDescription,
) -> Result<Peer, PeerError> {
    // epoch 1, creationTime from the shared constant: what a fresh joining peer carries.
    // TODO take the epoch from the live circle (`fetchEgoEpoch`) once we read it.
    let permanent =
        PermanentInfo::new(&keys, machine_id, device.model_id.clone(), 1, CREATION_TIME)?;
    let stable = StableInfo {
        clock: 1,
        frozen_policy_version: FROZEN_VERSION,
        frozen_policy_hash: FROZEN_HASH.into(),
        flexible_policy_version: FLEXIBLE_VERSION,
        flexible_policy_hash: FLEXIBLE_HASH.into(),
        device_name: device.device_name.clone(),
        serial_number: device.serial_number.clone(),
        os_version: device.os_version.clone(),
        user_controllable_view_status: USER_CONTROLLABLE_VIEWS_DISABLED,
    };
    Ok(Peer::prepare(&permanent, &stable, keys))
}

/// Rebuild the peer a saved recipe describes and check it still resolves to the
/// peerID the voucher was minted for: the join must not announce a different peer.
pub fn rebuild_peer(
    keys: PeerKeys,
    machine_id: String,
    device: &DeviceDescription,
    vouched_peer_id: &str,
) -> Result<Peer, JoinError> {
    let peer = peer_from_keys(keys, machine_id, device).map_err(JoinError::Peer)?;
    if peer.peer_id == vouched_peer_id {
        Ok(peer)
    } else {
        Err(JoinError::PeerIDMismatch {
            rebuilt: peer.peer_id,
            vouched: vouched_peer_id.to_string(),
        })
    }
}

/// Build the `joinWithVoucher` peer message: `peer` asserting `dynamic` (the trust
/// derived from the verified circle, see [`crate::join_dynamic_info`]) and
/// carrying the sponsor's `voucher` in `Peer.vouchers`.
pub fn assemble_join(peer: &Peer, dynamic: &DynamicInfo, voucher: Signed) -> proto::Peer {
    let dynamic_signed = Signed::new(&peer.keys, DYNAMIC_INFO_TYPE, dynamic.encode());
    peer_message(peer, &dynamic_signed, &[voucher])
}

/// The peerIDs of the live peers in a circle feed: each `PeerDifference` that still
/// carries a `CuttlefishPeer`. Tombstones (removals, no peer) are skipped.
pub fn circle_peer_ids(changes: &Changes) -> Vec<String> {
    changes
        .differences
        .iter()
        .filter_map(|difference| difference.peer.as_ref()?.peer_id.clone())
        .collect()
}

/// The whole circle feed, drained across `more`, with every peer verified
/// (peerID hash, signatures) and the rejects counted in [`Circle::rejected`].
/// Returns the circle and the change token to join against.
pub async fn fetch_verified_circle(
    session: &CloudKitSession<'_, '_>,
) -> Result<(Circle, String), JoinError> {
    let client = Cuttlefish(CloudKitTransport(session));
    let mut changes = client.fetch_changes("").await?.changes;
    let mut differences = std::mem::take(&mut changes.differences);
    while changes.more {
        changes = client.fetch_changes(&changes.change_token).await?.changes;
        differences.append(&mut changes.differences);
    }
    Ok((Circle::from_differences(&differences), changes.change_token))
}

/// The peerIDs of the live peers currently in the circle, from a fresh
/// `fetchChanges`: used to confirm our own peer appears after a join.
pub async fn fetch_circle_peer_ids(
    session: &CloudKitSession<'_, '_>,
) -> Result<Vec<String>, JoinError> {
    let client = Cuttlefish(CloudKitTransport(session));
    let changes = client.fetch_changes("").await?.changes;
    Ok(circle_peer_ids(&changes))
}

/// Assemble the `joinWithVoucher` for `peer` from the sponsor's `voucher` (the raw
/// step-6 circle blob): decode it, read the circle for the change token and the
/// peers to trust, and sign the dynamic info. Sends nothing.
pub async fn plan_join(
    session: &CloudKitSession<'_, '_>,
    peer: &Peer,
    voucher: &[u8],
) -> Result<JoinPlan, JoinError> {
    let voucher = crate::decode_pairing_voucher(voucher).map_err(JoinError::Voucher)?;
    let (circle, change_token) = fetch_verified_circle(session).await?;
    let dynamic =
        crate::join_dynamic_info(&circle, &voucher, &peer.peer_id).map_err(JoinError::Trust)?;
    Ok(JoinPlan {
        peer_id: peer.peer_id.clone(),
        circle_peers: circle.peers.len(),
        change_token,
        message: assemble_join(peer, &dynamic, voucher),
    })
}

/// Publish a planned join to Cuttlefish. This is irreversible account trust state.
pub async fn send_join(
    session: &CloudKitSession<'_, '_>,
    plan: &JoinPlan,
) -> Result<(), JoinError> {
    let client = Cuttlefish(CloudKitTransport(session));
    client
        .join_with_voucher(&plan.change_token, &plan.message, &[], &[])
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> DeviceDescription {
        DeviceDescription {
            model_id: "Mac16,8".into(),
            os_version: "macOS 27.0.1 (26A434)".into(),
            device_name: String::new(),
            serial_number: "TESTSERIAL00".into(),
        }
    }

    #[test]
    fn prepared_peer_has_a_sha256_peer_id() {
        let peer = prepare_peer("bWFjaGluZQ==".into(), &device()).unwrap();
        assert!(peer.peer_id.starts_with("SHA256:"));
    }

    #[test]
    fn rebuilding_from_the_same_keys_and_inputs_gives_the_same_peer_id() {
        // The join relies on this: re-signing the permanentInfo with the stored keys
        // must reproduce the exact peerID the voucher was minted for.
        let keys = PeerKeys::generate();
        let clone = PeerKeys {
            signing: keys.signing.clone(),
            encryption: keys.encryption.clone(),
        };
        let first = peer_from_keys(keys, "bWFjaGluZQ==".into(), &device()).unwrap();
        let again = peer_from_keys(clone, "bWFjaGluZQ==".into(), &device()).unwrap();
        assert_eq!(first.peer_id, again.peer_id);
        assert_eq!(
            first.permanent_info.signature,
            again.permanent_info.signature
        );
    }

    #[test]
    fn a_rebuilt_peer_must_match_the_vouched_peer_id() {
        let keys = PeerKeys::generate();
        let clone = PeerKeys {
            signing: keys.signing.clone(),
            encryption: keys.encryption.clone(),
        };
        let peer = peer_from_keys(keys, "bWFjaGluZQ==".into(), &device()).unwrap();
        let rebuilt = rebuild_peer(clone, "bWFjaGluZQ==".into(), &device(), &peer.peer_id);
        assert!(rebuilt.is_ok());

        let diverged = rebuild_peer(
            PeerKeys::generate(),
            "bWFjaGluZQ==".into(),
            &device(),
            &peer.peer_id,
        );
        assert!(matches!(diverged, Err(JoinError::PeerIDMismatch { .. })));
    }

    #[test]
    fn circle_peer_ids_skips_tombstones() {
        let live = proto::PeerDifference {
            peer: Some(proto::Peer {
                peer_id: Some("SHA256:live".into()),
                ..Default::default()
            }),
        };
        let changes = Changes {
            change_token: String::new(),
            differences: vec![live, proto::PeerDifference::default()],
            recovery_signing_pub_key: Vec::new(),
            recovery_encryption_pub_key: Vec::new(),
            more: false,
        };
        assert_eq!(circle_peer_ids(&changes), vec!["SHA256:live".to_string()]);
    }
}
