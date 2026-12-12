//! The encoders must keep producing the exact bytes of the hand-written writers
//! they replaced: the peers sign these messages and Cuttlefish checks the
//! signatures. `fixtures/wire.txt` holds `NAME hex` lines captured from the old
//! encoder with fixed keys (RFC 6979 makes the signatures deterministic).

use octagon::proto::Peer as PeerMessage;
use octagon::*;
use p384::SecretKey;

fn fixture(name: &str) -> Vec<u8> {
    let line = include_str!("fixtures/wire.txt")
        .lines()
        .find(|line| line.split(' ').next() == Some(name))
        .expect("every fixture name is in wire.txt");
    let hex = line.split(' ').nth(1).unwrap_or_default();
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("fixtures are hex"))
        .collect()
}

fn keys() -> PeerKeys {
    PeerKeys {
        signing: SecretKey::from_slice(&[1u8; 48]).unwrap(),
        encryption: SecretKey::from_slice(&[2u8; 48]).unwrap(),
    }
}

fn permanent() -> PermanentInfo {
    PermanentInfo::new(
        &keys(),
        "MACHINE".into(),
        "iMac21,1".into(),
        3,
        1_700_000_000_000,
    )
    .unwrap()
}

fn stable() -> StableInfo {
    StableInfo {
        clock: 1,
        frozen_policy_version: 5,
        frozen_policy_hash: "fh".into(),
        flexible_policy_version: 23,
        flexible_policy_hash: "xh".into(),
        device_name: "Dev".into(),
        serial_number: "SER".into(),
        os_version: "macOS 27".into(),
        user_controllable_view_status: 2,
    }
}

fn dynamic() -> DynamicInfo {
    DynamicInfo {
        clock: 4,
        included: vec!["SHA256:a".into(), "SHA256:b".into()],
        excluded: vec!["SHA256:c".into()],
        preapprovals: vec![vec![1, 2], vec![3]],
    }
}

#[test]
fn the_peer_infos_keep_their_wire_bytes() {
    assert_eq!(permanent().encode(), fixture("PERM"));
    let fresh = PermanentInfo::new(&keys(), "MACHINE".into(), "iMac21,1".into(), 0, 0).unwrap();
    assert_eq!(fresh.encode(), fixture("PERM0"));
    assert_eq!(stable().encode(), fixture("STABLE"));
    assert_eq!(dynamic().encode(), fixture("DYN"));
    assert_eq!(
        Voucher::encode_info(VoucherReason::RecoveryKey, "SHA256:ben", "SHA256:sp"),
        fixture("VOUCHER")
    );
}

#[test]
fn the_peer_message_and_pairing_prepare_keep_their_wire_bytes() {
    let peer = Peer::prepare(&permanent(), &stable(), keys());
    let dynamic_signed = Signed::new(&peer.keys, DYNAMIC_INFO_TYPE, dynamic().encode());
    let voucher = Signed {
        data: vec![7, 7],
        signature: vec![8, 8, 8],
    };
    assert_eq!(
        encode_peer(&peer, &dynamic_signed, &[voucher]),
        fixture("PEER")
    );
    assert_eq!(encode_peer(&peer, &dynamic_signed, &[]), fixture("PEER0"));
    assert_eq!(encode_pairing_prepare(&peer), fixture("PAIR"));
}

#[test]
fn the_cuttlefish_requests_keep_their_wire_bytes() {
    assert_eq!(encode_fetch_changes(""), fixture("FC0"));
    assert_eq!(encode_fetch_changes("tok-1"), fixture("FC1"));
    assert_eq!(encode_fetch_recoverable_tlk_shares(""), fixture("FRT0"));
    assert_eq!(
        encode_fetch_recoverable_tlk_shares("SHA256:me"),
        fixture("FRT1")
    );
    assert_eq!(encode_fetch_viable_bottles(), fixture("FVB"));
}

/// `establish` and `joinWithVoucher` embed the peer message. The fixtures were
/// captured with the opaque bytes `[1, 2, 3]` there, so the expected request is
/// the captured prefix and suffix around the real peer's captured bytes.
#[test]
fn the_establish_and_join_requests_keep_their_wire_bytes() {
    let peer = Peer::prepare(&permanent(), &stable(), keys());
    let dynamic_signed = Signed::new(&peer.keys, DYNAMIC_INFO_TYPE, dynamic().encode());
    let message: PeerMessage = peer_message(&peer, &dynamic_signed, &[]);
    let peer_bytes = fixture("PEER0");
    let embedded = |tag: u8| {
        let mut out = vec![tag];
        let mut length = peer_bytes.len();
        while length >= 0x80 {
            out.push((length & 0x7f) as u8 | 0x80);
            length >>= 7;
        }
        out.push(length as u8);
        out.extend_from_slice(&peer_bytes);
        out
    };

    let want = [embedded(0x0a), fixture("EST")[5..].to_vec()].concat();
    let got = encode_establish(&message, &[vec![4], vec![5, 6]], &[vec![7]]);
    assert_eq!(got, want);

    let want = [embedded(0x12), fixture("JOIN0")[5..].to_vec()].concat();
    let got = encode_join_with_voucher("", &message, &[vec![4]], &[vec![7], vec![8]]);
    assert_eq!(got, want);

    let want = [
        fixture("JOIN1")[..4].to_vec(),
        embedded(0x12),
        fixture("JOIN1")[9..].to_vec(),
    ]
    .concat();
    let got = encode_join_with_voucher("ct", &message, &[vec![4]], &[vec![7]]);
    assert_eq!(got, want);
}
