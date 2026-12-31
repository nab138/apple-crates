use crate::proto;

/// `Identifier.type`: the kind discriminant every identifier carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentifierKind {
    Record = 1,
    Device = 2,
    Zone = 6,
    User = 7,
}

impl proto::Identifier {
    pub fn new(name: &str, kind: IdentifierKind) -> Self {
        proto::Identifier {
            name: Some(name.to_string()),
            type_pb: Some(kind as i32),
        }
    }
}

impl proto::RecordZoneIdentifier {
    /// A private-database zone named `zone`, owned by the CloudKit user `owner`.
    pub fn private(zone: &str, owner: &str) -> Self {
        proto::RecordZoneIdentifier {
            zone: Some(proto::Identifier::new(zone, IdentifierKind::Zone)),
            owner: Some(proto::Identifier::new(owner, IdentifierKind::User)),
            database_type: Some(proto::DatabaseType::Private),
        }
    }

    /// The iCloud Drive zone for an account: `com.apple.CloudDocs`, owned by the
    /// container-scoped CloudKit user id.
    pub fn cloud_docs(owner: &str) -> Self {
        proto::RecordZoneIdentifier::private("com.apple.CloudDocs", owner)
    }

    /// The SOS cloud-keychain KVS zone: `_defaultZone`, owned by the CloudKit user.
    pub fn default_zone(owner: &str) -> Self {
        proto::RecordZoneIdentifier::private("_defaultZone", owner)
    }
}

impl proto::RecordIdentifier {
    /// The record `name` in `zone`.
    pub fn new(name: &str, zone: proto::RecordZoneIdentifier) -> Self {
        proto::RecordIdentifier {
            name: Some(proto::Identifier::new(name, IdentifierKind::Record)),
            zone: Some(zone),
        }
    }
}

/// `record/retrieve` (op 211). `request_assets` sets the asset-download toggle so
/// the response carries the MMCS download handles for any asset-valued fields.
pub fn record_retrieve_request(
    record: proto::RecordIdentifier,
    request_assets: bool,
) -> proto::RecordRetrieveRequest {
    proto::RecordRetrieveRequest {
        record: Some(record),
        assets_to_download: request_assets.then_some(proto::AssetsToDownload {
            all_assets: Some(true),
        }),
    }
}

/// `record/sync` (op 213): a zone's record changes from a continuation token.
pub fn record_changes_request(
    zone: proto::RecordZoneIdentifier,
    max_changes: Option<i32>,
    continuation_token: Option<Vec<u8>>,
) -> proto::RecordRetrieveChangesRequest {
    proto::RecordRetrieveChangesRequest {
        sync_continuation_token: continuation_token,
        zone: Some(zone),
        max_changes,
    }
}

/// The `ListRecordsInFolder` query (op 220): the child records of `folder` in
/// `zone`, each a full record. Modelled directly on the captured request.
pub fn list_folder_request(
    folder: &str,
    zone: proto::RecordZoneIdentifier,
) -> proto::QueryRetrieveRequest {
    let name = |name: &str| proto::Name {
        name: Some(name.to_string()),
    };
    let parameter = |parameter: &str, value: proto::RecordFieldValue| proto::QueryParameter {
        name: Some(name(parameter)),
        value: Some(value),
        // An opaque zero cursor the daemon sends.
        cursor: Some(proto::QueryCursor { value: Some(0) }),
        unknown: Some(1),
    };
    // The folderID value is a reference: `{ 1: 5, 9: {1: 3, 2: {1: record, 2: zone}} }`.
    let folder_value = proto::RecordFieldValue {
        type_pb: Some(5),
        reference_value: Some(proto::Reference {
            kind: Some(3),
            record: Some(proto::RecordIdentifier::new(folder, zone.clone())),
        }),
        ..Default::default()
    };
    // A simple flag value: `{ 1: 7, 4: 1, 13: 0 }`.
    let flag = || proto::RecordFieldValue {
        type_pb: Some(7),
        signed_value: Some(1),
        is_encrypted: Some(false),
        ..Default::default()
    };
    proto::QueryRetrieveRequest {
        query: Some(proto::Query {
            type_pb: Some(name("ListRecordsInFolder")),
            parameters: vec![
                parameter("folderID", folder_value),
                parameter("getContentRecords", flag()),
                parameter("getShareRecords", flag()),
            ],
        }),
        zone: Some(zone),
    }
}

/// The request body variants, keyed by their `RequestOperation` field number.
#[derive(Debug, Clone)]
pub enum RequestBody {
    ZoneRetrieve(proto::ZoneRetrieveRequest),
    RecordSave(proto::RecordSaveRequest),
    RecordDelete(proto::RecordDeleteRequest),
    RecordRetrieve(proto::RecordRetrieveRequest),
    RecordRetrieveChanges(proto::RecordRetrieveChangesRequest),
    ListFolder(proto::QueryRetrieveRequest),
    AssetUploadToken(proto::AssetUploadTokenRetrieveRequest),
    TokenRegistration(proto::TokenRegistrationBody),
    FunctionInvoke(proto::CodeFunctionInvokeRequest),
}

impl RequestBody {
    /// A `zone/retrieve` for `zone`. The second field is a constant zero.
    pub fn zone_retrieve(zone: proto::RecordZoneIdentifier) -> Self {
        RequestBody::ZoneRetrieve(proto::ZoneRetrieveRequest {
            zone: Some(zone),
            unknown: Some(0),
        })
    }

    /// The `RequestOperation` body field number. `Operation.type` equals it, so
    /// the operation descriptor's type derives from the body.
    pub fn field(&self) -> u32 {
        match self {
            RequestBody::ZoneRetrieve(_) => 201,
            RequestBody::RecordSave(_) => 210,
            RequestBody::RecordDelete(_) => 214,
            RequestBody::RecordRetrieve(_) => 211,
            RequestBody::RecordRetrieveChanges(_) => 213,
            RequestBody::ListFolder(_) => 220,
            RequestBody::AssetUploadToken(_) => 230,
            RequestBody::TokenRegistration(_) => 800,
            RequestBody::FunctionInvoke(_) => 1101,
        }
    }
}

/// The device/app identity the server requires in every request.
/// `device_hardware_id` is mandatory ("deviceHardwareID is required field").
#[derive(Debug, Clone, Default)]
pub struct RequestHeader {
    pub container: String,
    pub bundle: String,
    pub version: String,
    pub device_identifier: String,
    pub software_version: String,
    pub hardware_version: String,
    pub library_name: String,
    pub library_version: String,
    pub device_hardware_id: String,
    /// When true, emit `assetAuthorizeGetRequestOptions` so a `record/retrieve`
    /// whose body requests assets comes back with the pre-built MMCS download
    /// requests. Off for every non-download op.
    pub asset_download: bool,
}

impl RequestHeader {
    /// The `RequestOperationHeader` message for this identity.
    pub fn message(&self) -> proto::RequestOperationHeader {
        // The MMCS option headers the server needs to construct the download
        // requests. The plist hash is SHA-256 of the fixed MMCS request plist
        // (v1.0): constant across clients and requests, and the server won't
        // construct the download URLs without it.
        let option_headers = [
            (
                "x-apple-mmcs-plist-sha256",
                "fvj0Y/Ybu1pq0r4NxXw3eP51exujUkEAd7LllbkTdK8=",
            ),
            ("x-apple-mmcs-plist-version", "v1.0"),
            ("x-apple-mmcs-proto-version", "5.0"),
            ("x-mme-client-info", self.library_name.as_str()),
        ];
        proto::RequestOperationHeader {
            container: Some(self.container.clone()),
            bundle: Some(self.bundle.clone()),
            version: Some(self.version.clone()),
            device_identifier: Some(proto::Identifier::new(
                &self.device_identifier,
                IdentifierKind::Device,
            )),
            software_version: Some(self.software_version.clone()),
            hardware_version: Some(self.hardware_version.clone()),
            library_name: Some(self.library_name.clone()),
            library_version: Some(self.library_version.clone()),
            device_protocol_version: Some(1),
            device_hardware_id: Some(self.device_hardware_id.clone()),
            asset_authorize_get_request_options: self.asset_download.then(|| {
                proto::AssetAuthorizeGetRequestOptions {
                    headers: option_headers
                        .into_iter()
                        .map(|(name, value)| proto::NamedHeader {
                            name: Some(name.to_string()),
                            value: Some(value.to_string()),
                        })
                        .collect(),
                    unknown: Some(0),
                }
            }),
        }
    }
}

/// Assemble the top-level `RequestOperation` and serialize it.
pub fn encode_request_operation(
    header: &RequestHeader,
    operation_uuid: &str,
    body: RequestBody,
) -> Vec<u8> {
    encode_request_operation_in(Some(header), operation_uuid, body, true)
}

/// One operation of several in a request: only the first carries the header, and only the last
/// says it is the last.
pub fn encode_request_operation_in(
    header: Option<&RequestHeader>,
    operation_uuid: &str,
    body: RequestBody,
    last: bool,
) -> Vec<u8> {
    let mut request = proto::RequestOperation {
        header: header.map(RequestHeader::message),
        operation: Some(proto::Operation {
            operation_uuid: Some(operation_uuid.to_string()),
            type_pb: Some(body.field() as i32),
            last: Some(last),
        }),
        ..Default::default()
    };
    match body {
        RequestBody::ZoneRetrieve(body) => request.zone_retrieve_request = Some(body),
        RequestBody::RecordSave(body) => request.record_save_request = Some(body),
        RequestBody::RecordDelete(body) => request.record_delete_request = Some(body),
        RequestBody::RecordRetrieve(body) => request.record_retrieve_request = Some(body),
        RequestBody::RecordRetrieveChanges(body) => {
            request.record_retrieve_changes_request = Some(body)
        }
        RequestBody::ListFolder(body) => request.query_retrieve_request = Some(body),
        RequestBody::AssetUploadToken(body) => {
            request.asset_upload_token_retrieve_request = Some(body)
        }
        RequestBody::TokenRegistration(body) => request.token_registration_body = Some(body),
        RequestBody::FunctionInvoke(body) => request.code_function_invoke_request = Some(body),
    }
    crate::message::encode(&request)
}
