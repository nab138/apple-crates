//! The Cuttlefish request/response messages for joining. Cuttlefish is the
//! server behind iCloud Keychain trust; a client reaches it through CloudKit
//! "code" functions (the transport is wired separately). These are the three
//! calls a new device makes — `fetchChanges` to read the circle, then
//! `establish` (become the first peer) or `joinWithVoucher` (join an existing
//! circle) — plus the `Changes` reply that reports the trust state.
//!
//! Field numbers are from `TrustedPeersHelper`'s swift-protobuf `decodeMessage`.
//! A joining peer carries its sponsor's voucher *inside* its own `Peer` message
//! (`Peer.vouchers`), so there is no separate voucher field on the join request.

use crate::peer::{Peer, Signed};
use crate::proto;
use crate::wire;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CuttlefishError {
    #[error("Cannot parse a Cuttlefish response: {0}")]
    Protobuf(#[from] quick_protobuf::Error),
    #[error("The Cuttlefish transport failed: {0}")]
    Transport(Box<dyn std::error::Error + Send + Sync>),
}

/// A `SignedInfo { 1: payload, 2: sig }` — the shape of every `SignedPeer*Info`
/// and `SignedVoucher`.
fn signed_info(signed: &Signed) -> proto::SignedInfo {
    proto::SignedInfo {
        data: Some(signed.data.clone()),
        signature: Some(signed.signature.clone()),
    }
}

/// A `Peer` message: `{ 1: peer_id, 2: permanent, 3: stable, 4: dynamic,
/// 5: vouchers* }`. `dynamic` is the trust graph the peer asserts; `vouchers`
/// are the sponsor attestations (empty for a first `establish`, one for a join).
pub fn peer_message(peer: &Peer, dynamic: &Signed, vouchers: &[Signed]) -> proto::Peer {
    proto::Peer {
        peer_id: Some(peer.peer_id.clone()),
        permanent_info: Some(signed_info(&peer.permanent_info)),
        stable_info: Some(signed_info(&peer.stable_info)),
        dynamic_info: Some(signed_info(dynamic)),
        vouchers: vouchers.iter().map(signed_info).collect(),
    }
}

/// The wire bytes of [`peer_message`].
pub fn encode_peer(peer: &Peer, dynamic: &Signed, vouchers: &[Signed]) -> Vec<u8> {
    wire::encode(&peer_message(peer, dynamic, vouchers))
}

/// `fetchChanges` — read the circle state from a change token (empty on a cold
/// start). Encodes `FetchChangesRequest { 1: change_token }`; `metrics`(2) and
/// `accountInfo`(3) are telemetry and left off.
pub fn encode_fetch_changes(change_token: &str) -> Vec<u8> {
    wire::encode(&proto::FetchChangesRequest {
        change_token: Some(change_token.to_string()).filter(|token| !token.is_empty()),
    })
}

/// `establish` — create the circle as its first peer. Encodes `EstablishRequest
/// { 1: peer, 3: view_keys*, 4: tlk_shares* }`; `bottle`(2), `metrics`(5),
/// `accountInfo`(6) are left off for a minimal first establish.
pub fn encode_establish(
    peer: &proto::Peer,
    view_keys: &[Vec<u8>],
    tlk_shares: &[Vec<u8>],
) -> Vec<u8> {
    wire::encode(&proto::EstablishRequest {
        peer: Some(peer.clone()),
        view_keys: view_keys.to_vec(),
        tlk_shares: tlk_shares.to_vec(),
    })
}

/// `joinWithVoucher` — join an existing circle. Encodes `JoinWithVoucherRequest
/// { 1: change_token, 2: peer, 4: tlk_shares*, 5: view_keys* }`. The voucher is
/// already inside `peer` (`Peer.vouchers`); `bottle`(3),
/// `trusted_devices_version`(6), `metrics`(7), `accountInfo`(8) are left off.
pub fn encode_join_with_voucher(
    change_token: &str,
    peer: &proto::Peer,
    view_keys: &[Vec<u8>],
    tlk_shares: &[Vec<u8>],
) -> Vec<u8> {
    wire::encode(&proto::JoinWithVoucherRequest {
        change_token: Some(change_token.to_string()).filter(|token| !token.is_empty()),
        peer: Some(peer.clone()),
        tlk_shares: tlk_shares.to_vec(),
        view_keys: view_keys.to_vec(),
    })
}

/// `fetchRecoverableTLKShares` — the CKKS key-hierarchy records (including the
/// `tlkshare` CKRecords) recoverable by `peer_id`. Encodes `{ 1: peer_id }`; the
/// recipient filtering (receiver == peer_id) is done client-side on the returned
/// records, so this request is minimal. (Function name and field RE'd from the
/// TPH selector `fetchRecoverableTLKSharesWithSpecificUser:peerID:`; confirmed by
/// a live call.)
pub fn encode_fetch_recoverable_tlk_shares(peer_id: &str) -> Vec<u8> {
    wire::encode(&proto::FetchRecoverableTLKSharesRequest {
        peer_id: Some(peer_id.to_string()).filter(|id| !id.is_empty()),
    })
}

/// `fetchViableBottles` — the escrow bottles recoverable for the account, for the
/// `vouchWithBottle` join. Encodes `FetchViableBottlesRequest { 1: filterRequest=1
/// (viable only), 2: "" }` (RE'd from the reference client).
pub fn encode_fetch_viable_bottles() -> Vec<u8> {
    wire::encode(&proto::FetchViableBottlesRequest {
        filter: Some(1),
        unknown: Some(Vec::new()),
    })
}

/// A decoded `Changes` — Cuttlefish's view of the circle. `differences` are the
/// per-peer records (decoded by the trust layer into [`crate::Circle`]), `more`
/// says another `fetchChanges` is needed to drain the feed.
pub struct Changes {
    pub change_token: String,
    pub differences: Vec<proto::PeerDifference>,
    pub recovery_signing_pub_key: Vec<u8>,
    pub recovery_encryption_pub_key: Vec<u8>,
    pub more: bool,
}

impl Changes {
    /// Decode a `Changes` message: `{ 1: change_token, 2: differences*,
    /// 3: recovery_signing_pub_key, 4: recovery_encryption_pub_key, 5: more }`.
    pub fn decode(bytes: &[u8]) -> Result<Self, CuttlefishError> {
        Ok(Changes::from(wire::decode::<proto::Changes>(bytes)?))
    }
}

impl From<proto::Changes> for Changes {
    fn from(changes: proto::Changes) -> Self {
        Changes {
            change_token: changes.change_token.unwrap_or_default(),
            differences: changes.differences,
            recovery_signing_pub_key: changes.recovery_signing_pub_key.unwrap_or_default(),
            recovery_encryption_pub_key: changes.recovery_encryption_pub_key.unwrap_or_default(),
            more: changes.more.unwrap_or_default(),
        }
    }
}

/// One viable escrow bottle from `fetchViableBottles`: its id and the raw `OTBottle`
/// bytes (which [`crate::Bottle::parse`] decodes). Recovering the matching entropy
/// from escrow and opening the bottle yields a sponsor peer to vouch us in.
pub struct ViableBottle {
    pub bottle_id: String,
    pub otbottle: Vec<u8>,
    /// The wrapping `Bottle`'s detached signatures (`escrowedKeySignature`=4,
    /// `peerKeySignature`=5), for [`crate::Bottle::verify`].
    pub signatures: crate::BottleSignatures,
}

impl ViableBottle {
    /// Decode a `FetchViableBottlesResponse`: `{ 1: entry* }`, each
    /// `entry { 1: bottleID, 2: wrapper { 2: OTBottle, 4/5: signatures } }`.
    fn decode_all(bytes: &[u8]) -> Result<Vec<ViableBottle>, CuttlefishError> {
        let response: proto::FetchViableBottlesResponse = wire::decode(bytes)?;
        Ok(response
            .bottles
            .into_iter()
            .map(ViableBottle::from)
            .collect())
    }
}

impl From<proto::ViableBottleEntry> for ViableBottle {
    fn from(entry: proto::ViableBottleEntry) -> Self {
        let wrapper = entry.wrapper.unwrap_or_default();
        ViableBottle {
            bottle_id: entry.bottle_id.unwrap_or_default(),
            otbottle: wrapper.otbottle.unwrap_or_default(),
            signatures: crate::BottleSignatures {
                escrowed_key_signature: wrapper.escrowed_key_signature.unwrap_or_default(),
                peer_key_signature: wrapper.peer_key_signature.unwrap_or_default(),
            },
        }
    }
}

/// A Cuttlefish reply: the circle `Changes` plus any CKKS key-hierarchy records
/// (the CKRecords that carry our TLKShares, parsed by the CKKS layer). Every
/// establish/join/fetchChanges response leads with `changes` (field 1).
pub struct Reply {
    pub changes: Changes,
    pub key_hierarchy_records: Vec<Vec<u8>>,
}

impl Reply {
    /// Decode a response envelope: field 1 is the `Changes` sub-message, field 2
    /// is either `actionable_information` (fetchChanges) or the repeated
    /// `zone_key_hierarchy_records` (establish/join) — we keep the latter raw.
    fn decode(bytes: &[u8]) -> Result<Self, CuttlefishError> {
        let reply: proto::Reply = wire::decode(bytes)?;
        Ok(Reply {
            changes: reply
                .changes
                .map_or_else(|| Changes::from(proto::Changes::default()), Changes::from),
            key_hierarchy_records: reply.key_hierarchy_records,
        })
    }
}

/// The network under a Cuttlefish client: carries one function call. An
/// implementation wraps the request in a CloudKit `code/invoke` operation
/// (`CKDPCodeFunctionInvokeRequest { functionName, serializedParameters, serviceName }`
/// inside a `RequestOperation`, body field 1101) and returns the function's
/// `serializedResult`. Kept a trait so the CloudKit/account plumbing lives with
/// the caller and the protocol here stays testable with a stub.
// Used only generically (never as `dyn`), so the missing Send bound is fine.
#[allow(async_fn_in_trait)]
pub trait Transport {
    async fn invoke(
        &self,
        service: &str,
        function: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>;
}

/// The Cuttlefish client: the three join calls over a [`Transport`]. Encodes the
/// request, invokes `Cuttlefish/<function>`, and decodes the reply.
pub struct Cuttlefish<T>(pub T);

impl<T: Transport> Cuttlefish<T> {
    async fn call(&self, function: &str, request: Vec<u8>) -> Result<Reply, CuttlefishError> {
        let response = self
            .0
            .invoke("Cuttlefish", function, &request)
            .await
            .map_err(CuttlefishError::Transport)?;
        Reply::decode(&response)
    }

    /// Read the circle state from `change_token` (empty on a cold start).
    pub async fn fetch_changes(&self, change_token: &str) -> Result<Reply, CuttlefishError> {
        self.call("fetchChanges", encode_fetch_changes(change_token))
            .await
    }

    /// Create the circle as its first peer.
    pub async fn establish(
        &self,
        peer: &proto::Peer,
        view_keys: &[Vec<u8>],
        tlk_shares: &[Vec<u8>],
    ) -> Result<Reply, CuttlefishError> {
        self.call("establish", encode_establish(peer, view_keys, tlk_shares))
            .await
    }

    /// Fetch the CKKS key-hierarchy records (`tlkshare` CKRecords and the view
    /// keys) recoverable by `peer_id`. For a recovery-key recovery, `peer_id` is
    /// the recovery key's peerID; the returned `key_hierarchy_records` carry the
    /// TLKShares addressed to it.
    pub async fn fetch_recoverable_tlk_shares(
        &self,
        peer_id: &str,
    ) -> Result<Reply, CuttlefishError> {
        self.call(
            "fetchRecoverableTLKShares",
            encode_fetch_recoverable_tlk_shares(peer_id),
        )
        .await
    }

    /// Fetch the escrow bottles recoverable for the account (the `vouchWithBottle`
    /// input). The response is not the `Changes` envelope, so it is decoded
    /// directly into [`ViableBottle`]s.
    pub async fn fetch_viable_bottles(&self) -> Result<Vec<ViableBottle>, CuttlefishError> {
        let response = self
            .0
            .invoke(
                "Cuttlefish",
                "fetchViableBottles",
                &encode_fetch_viable_bottles(),
            )
            .await
            .map_err(CuttlefishError::Transport)?;
        ViableBottle::decode_all(&response)
    }

    /// Join an existing circle with a voucher already inside `peer`.
    pub async fn join_with_voucher(
        &self,
        change_token: &str,
        peer: &proto::Peer,
        view_keys: &[Vec<u8>],
        tlk_shares: &[Vec<u8>],
    ) -> Result<Reply, CuttlefishError> {
        let request = encode_join_with_voucher(change_token, peer, view_keys, tlk_shares);
        self.call("joinWithVoucher", request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::{PeerKeys, PermanentInfo, StableInfo};

    fn sample_peer() -> Peer {
        let keys = PeerKeys::generate();
        let permanent = PermanentInfo::new(&keys, "M".into(), "iMac21,1".into(), 0, 1).unwrap();
        let stable = StableInfo {
            clock: 1,
            frozen_policy_version: 1,
            frozen_policy_hash: "h".into(),
            flexible_policy_version: 1,
            flexible_policy_hash: "h".into(),
            device_name: "Linux".into(),
            serial_number: "S".into(),
            os_version: "1".into(),
            user_controllable_view_status: 0,
        };
        Peer::prepare(&permanent, &stable, keys)
    }

    #[test]
    fn peer_message_has_id_and_three_signed_infos() {
        let peer = sample_peer();
        let dynamic = Signed::new(&peer.keys, crate::peer::DYNAMIC_INFO_TYPE, vec![1, 2]);
        let message = encode_peer(&peer, &dynamic, &[]);
        // field 1 (peer_id) leads with tag 0x0a.
        assert_eq!(message[0], 0x0a);
        let decoded: proto::Peer = wire::decode(&message).unwrap();
        assert_eq!(decoded.peer_id.as_deref(), Some(peer.peer_id.as_str()));
        assert_eq!(decoded.dynamic_info.unwrap().data, Some(vec![1, 2]));
        assert!(decoded.permanent_info.is_some() && decoded.stable_info.is_some());
        assert!(decoded.vouchers.is_empty());
    }

    #[test]
    fn changes_round_trip() {
        let out = wire::encode(&proto::Changes {
            change_token: Some("token-7".into()),
            more: Some(true),
            ..Default::default()
        });
        let changes = Changes::decode(&out).unwrap();
        assert_eq!(changes.change_token, "token-7");
        assert!(changes.more);
    }

    #[test]
    fn a_truncated_response_is_an_error_not_an_empty_value() {
        let mut out = wire::encode(&proto::FetchViableBottlesResponse {
            bottles: vec![proto::ViableBottleEntry {
                bottle_id: Some("b".into()),
                wrapper: None,
            }],
        });
        out.pop();
        assert!(ViableBottle::decode_all(&out).is_err());
    }

    // A stub transport that records the call and replays a canned reply: a
    // `Reply { changes { change_token }, [one record] }`.
    struct StubTransport {
        reply: Vec<u8>,
    }

    impl Transport for StubTransport {
        async fn invoke(
            &self,
            service: &str,
            function: &str,
            _request: &[u8],
        ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
            assert_eq!(service, "Cuttlefish");
            assert_eq!(function, "fetchChanges");
            Ok(self.reply.clone())
        }
    }

    #[test]
    fn client_decodes_reply_changes_and_records() {
        let reply = wire::encode(&proto::Reply {
            changes: Some(proto::Changes {
                change_token: Some("tok".into()),
                ..Default::default()
            }),
            key_hierarchy_records: vec![vec![0xDE, 0xAD]],
        });

        let client = Cuttlefish(StubTransport { reply });
        let out = futures_block_on(client.fetch_changes(""));
        let reply = out.unwrap();
        assert_eq!(reply.changes.change_token, "tok");
        assert_eq!(reply.key_hierarchy_records, vec![vec![0xDE, 0xAD]]);
    }

    // Tiny executor so the async client is testable without pulling in a runtime.
    fn futures_block_on<F: std::future::Future>(mut future: F) -> F::Output {
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn noop(_: *const ()) {}
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
        let mut context = Context::from_waker(&waker);
        let mut future = unsafe { std::pin::Pin::new_unchecked(&mut future) };
        loop {
            if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
                return output;
            }
        }
    }
}
