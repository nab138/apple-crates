//! The CloudKit encoders must keep producing the exact bytes of the hand-written
//! writers they replaced. `fixtures/cloudkit_wire.txt` holds `NAME hex` lines
//! captured from the old encoder.

use cloudkit::proto::{self, RecordIdentifier, RecordZoneIdentifier};
use cloudkit::*;
use quick_protobuf::{MessageWrite, Writer};

fn fixture(name: &str) -> Vec<u8> {
    let line = include_str!("fixtures/cloudkit_wire.txt")
        .lines()
        .find(|line| line.split(' ').next() == Some(name))
        .expect("every fixture name is in cloudkit_wire.txt");
    let hex = line.split(' ').nth(1).unwrap_or_default();
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("fixtures are hex"))
        .collect()
}

fn bytes<M: MessageWrite>(message: &M) -> Vec<u8> {
    let mut out = Vec::new();
    message.write_message(&mut Writer::new(&mut out)).unwrap();
    out
}

fn decode(bytes: &[u8]) -> proto::RequestOperation {
    use quick_protobuf::{BytesReader, MessageRead};
    proto::RequestOperation::from_reader(&mut BytesReader::from_bytes(bytes), bytes).unwrap()
}

fn zone() -> RecordZoneIdentifier {
    RecordZoneIdentifier::cloud_docs("_user")
}

fn root() -> RecordIdentifier {
    RecordIdentifier::new("directory/root", zone())
}

fn header(asset_download: bool) -> RequestHeader {
    RequestHeader {
        container: "c".into(),
        bundle: "b".into(),
        version: "1".into(),
        device_identifier: "dev".into(),
        software_version: "s".into(),
        hardware_version: "h".into(),
        library_name: "antarctic".into(),
        library_version: "1.0".into(),
        device_hardware_id: "HW".into(),
        asset_download,
    }
}

#[test]
fn identifiers_keep_their_wire_bytes() {
    assert_eq!(bytes(&zone()), fixture("ZONE"));
    assert_eq!(bytes(&root()), fixture("RID"));
}

#[test]
fn request_bodies_keep_their_wire_bytes() {
    let RequestBody::ZoneRetrieve(zone_retrieve) = RequestBody::zone_retrieve(zone()) else {
        unreachable!("zone_retrieve builds a ZoneRetrieve body");
    };
    assert_eq!(bytes(&zone_retrieve), fixture("ZR"));
    assert_eq!(
        bytes(&record_retrieve_request(root(), false)),
        fixture("RR0")
    );
    assert_eq!(
        bytes(&record_retrieve_request(root(), true)),
        fixture("RR1")
    );
    assert_eq!(
        bytes(&list_folder_request("directory/root", zone())),
        fixture("LF")
    );
    assert_eq!(
        bytes(&proto::RecordRetrieveChangesRequest::default()),
        fixture("RC0")
    );
    assert_eq!(
        bytes(&record_changes_request(
            RecordZoneIdentifier::default_zone("_u"),
            Some(1000),
            Some(vec![1, 2, 3])
        )),
        // The fixture lists the token first, then the zone, then the count.
        fixture("RC1")
    );
    assert_eq!(
        bytes(&proto::TokenRegistrationBody {
            token: Some(vec![9, 8, 7]),
            bundle_identifier: Some("com.apple.x".into()),
            apns_env: Some(proto::ApnsEnv::Production),
        }),
        fixture("TR")
    );
    assert_eq!(
        bytes(&proto::CodeFunctionInvokeRequest {
            service_name: Some("Cuttlefish".into()),
            function_name: Some("fetchChanges".into()),
            serialized_parameters: Some(vec![1, 2]),
        }),
        fixture("FI")
    );
}

#[test]
fn headers_keep_their_wire_bytes() {
    assert_eq!(bytes(&header(false).message()), fixture("H0"));
    assert_eq!(bytes(&header(true).message()), fixture("H1"));
}

#[test]
fn envelopes_keep_their_wire_bytes() {
    let envelope = |body| encode_request_operation(&header(true), "UUID", body);
    assert_eq!(
        envelope(RequestBody::RecordRetrieve(record_retrieve_request(
            root(),
            true
        ))),
        fixture("OP_RR1")
    );
    assert_eq!(
        envelope(RequestBody::ListFolder(list_folder_request(
            "directory/root",
            zone()
        ))),
        fixture("OP_LF")
    );
    assert_eq!(
        envelope(RequestBody::FunctionInvoke(
            proto::CodeFunctionInvokeRequest {
                service_name: Some("S".into()),
                function_name: Some("f".into()),
                serialized_parameters: Some(vec![1]),
            }
        )),
        fixture("OP_FI")
    );
}

#[test]
fn a_save_and_a_delete_ride_in_the_fields_cloudkit_numbers_210_and_214() {
    let save = proto::RecordSaveRequest {
        record: Some(proto::Record {
            record_identifier: Some(root()),
            ..Default::default()
        }),
        save_semantics: Some(2),
        ..Default::default()
    };
    let encoded = encode_request_operation(&header(false), "U", RequestBody::RecordSave(save));
    let decoded = decode(&encoded);
    assert_eq!(decoded.operation.unwrap().type_pb, Some(210));
    let save = decoded.record_save_request.unwrap();
    assert_eq!(save.save_semantics, Some(2));
    assert_eq!(save.record.unwrap().record_identifier, Some(root()));

    let delete = proto::RecordDeleteRequest {
        record: Some(root()),
    };
    let encoded = encode_request_operation(&header(false), "U", RequestBody::RecordDelete(delete));
    let decoded = decode(&encoded);
    assert_eq!(decoded.operation.unwrap().type_pb, Some(214));
    assert_eq!(decoded.record_delete_request.unwrap().record, Some(root()));
}
