use adi::proxy::{ADIError, ADIResult};
use grandslam::AccountHTTPSession;
use reqwest::{Method, RequestBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

mod message;
pub mod proto;
mod record;
mod request;
mod wire;

pub use record::*;
pub use request::*;
pub use wire::WireError;

/// Numeric account ID returned by iCloud, distinct from GrandSlam's alternate ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DSID(String);

impl From<String> for DSID {
    fn from(value: String) -> Self {
        DSID(value)
    }
}

impl AsRef<str> for DSID {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MmeAuthToken(String);

impl From<String> for MmeAuthToken {
    fn from(value: String) -> Self {
        MmeAuthToken(value)
    }
}

impl AsRef<str> for MmeAuthToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CloudKitToken(String);

impl From<String> for CloudKitToken {
    fn from(value: String) -> Self {
        CloudKitToken(value)
    }
}

impl AsRef<str> for CloudKitToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Database {
    Private,
    Shared,
    Public,
}

impl Database {
    pub fn as_str(self) -> &'static str {
        match self {
            Database::Private => "private",
            Database::Shared => "shared",
            Database::Public => "public",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Container<'lt> {
    pub identifier: &'lt str,
    pub bundle_id: &'lt str,
    pub database: Database,
}

/// The native Drive container; its records still require PCS decryption. The
/// container id is lower-case `com.apple.clouddocs`; the bundle id is the
/// CamelCase `com.apple.CloudDocs` (they are not interchangeable — the server
/// rejects a swapped pair with "Invalid bundle ID for container").
pub const CLOUD_DOCS: Container<'static> = Container {
    identifier: "com.apple.clouddocs",
    bundle_id: "com.apple.CloudDocs",
    database: Database::Private,
};

/// The CloudKit Keychain container — home of Cuttlefish, the Octagon trust
/// server. Octagon `code/invoke` function calls (prepare/establish/join) route
/// here, bundle id `com.apple.security.cuttlefish`.
pub const KEYCHAIN: Container<'static> = Container {
    identifier: "com.apple.security.keychain",
    bundle_id: "com.apple.security.cuttlefish",
    database: Database::Private,
};

/// The cloud-keychain KVS container (`com.apple.security.cloudkeychainproxy3`,
/// `CKDeviceService`) — the SOS circle's key-value store. The user-key parameters
/// live in record `">KeyParameters"` in zone `_defaultZone`; other KVS keys hold
/// the circle (`"o"+name`) and sync markers. Reachable before joining the circle.
/// (Bundle id assumed equal to the identifier; the server rejects a wrong pair
/// with "Invalid bundle ID for container", so the first live call confirms it.)
pub const CLOUD_KEYCHAIN_PROXY: Container<'static> = Container {
    identifier: "com.apple.security.cloudkeychainproxy3",
    bundle_id: "com.apple.security.cloudkeychainproxy3",
    database: Database::Private,
};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct UserID(String);

impl From<String> for UserID {
    fn from(value: String) -> Self {
        UserID(value)
    }
}

impl AsRef<str> for UserID {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Error)]
pub enum ContainerInitError {
    #[error("Cannot generate device authentication data: {0}")]
    Anisette(#[from] ADIError),
    #[error("CloudKit initialization failed: {0}")]
    Network(#[from] reqwest::Error),
    #[error("Cannot parse CloudKit initialization: {0}")]
    Parsing(#[from] serde_json::Error),
    #[error("CloudKit returned an empty user identifier")]
    EmptyUserID,
}

#[derive(Deserialize)]
struct CKAppInitResponse {
    #[serde(rename = "cloudKitUserId")]
    user_id: UserID,
    /// Account-partitioned database host, e.g. `https://p24-ckdatabase.icloud.com:443`.
    #[serde(rename = "cloudKitDatabaseUrl")]
    database_url: Option<String>,
    /// Account-partitioned device-service host, e.g. `https://p24-ckdevice.icloud.com:443`.
    /// Token/push registration (`pushRegister`) is a CKDeviceService op and must go
    /// here, not to the database host.
    #[serde(rename = "cloudKitDeviceUrl")]
    device_url: Option<String>,
    /// Account-partitioned CKCodeService host, e.g.
    /// `https://p24-ckcoderouter.icloud.com:443`. Server-function (`code/invoke`)
    /// ops go here — the database host 500s them.
    #[serde(rename = "cloudKitCodeUrl")]
    code_url: Option<String>,
    /// Per-container routes; each carries the `/api/client` base for an `env`.
    #[serde(default)]
    values: Vec<CKContainerRoute>,
}

#[derive(Deserialize)]
struct CKContainerRoute {
    name: String,
    env: String,
    url: String,
}

/// The outcome of [`Container::initialize`]: the CloudKit user id plus the
/// account-partitioned `/api/client` base URL to send operations to. The
/// `ckAppInit` host is account-specific (e.g. `p24-ckdatabase`); the bare
/// `gateway.icloud.com` router returns 503, so operations must use this base.
#[derive(Debug, Clone)]
pub struct ContainerInit {
    pub user_id: UserID,
    pub client_base: String,
    /// The `/api/client` base of the CKDeviceService host, for `pushRegister`.
    pub device_base: String,
    /// The `/api/client` base of the CKCodeService host, for `code/invoke`
    /// (Octagon/Cuttlefish function calls).
    pub code_base: String,
}

impl Container<'_> {
    /// Resolve the container-scoped user ID and operation base URL using the
    /// iCloud setup credential. This does not create zones, recover keys, or
    /// register for push notifications.
    pub async fn initialize(
        &self,
        session: &AccountHTTPSession<'_>,
        ds_id: &DSID,
        token: &MmeAuthToken,
    ) -> Result<ContainerInit, ContainerInitError> {
        let request = session.anisette_request_builder(
            Method::POST,
            "https://setup.icloud.com/setup/ck/v1/ckAppInit",
        )?;

        let response = self
            .add_request_headers(request)
            .header("Accept", "application/json")
            .basic_auth(ds_id.as_ref(), Some(token.as_ref()))
            .query(&[("container", self.identifier)])
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;

        let response: CKAppInitResponse = serde_json::from_slice(&response)?;
        if response.user_id.0.is_empty() {
            return Err(ContainerInitError::EmptyUserID);
        }
        // Prefer the production route for this container; fall back to the
        // top-level database host + the fixed `/api/client` base.
        let client_base = response
            .values
            .iter()
            .find(|v| v.name == self.identifier && v.env == "production")
            .map(|v| v.url.clone())
            .or_else(|| response.database_url.map(|u| format!("{u}/api/client")))
            .ok_or(ContainerInitError::EmptyUserID)?;
        // Device-service base for pushRegister: the device host + `/api/client`.
        // Fall back to the database base only so the field is never empty.
        let device_base = response
            .device_url
            .map(|u| format!("{u}/api/client"))
            .unwrap_or_else(|| client_base.clone());
        // CKCodeService base for code/invoke (Cuttlefish); fall back to the
        // database base only so the field is never empty.
        let code_base = response
            .code_url
            .map(|u| format!("{u}/api/client"))
            .unwrap_or_else(|| client_base.clone());
        Ok(ContainerInit {
            user_id: response.user_id,
            client_base,
            device_base,
            code_base,
        })
    }

    fn add_request_headers(&self, request: RequestBuilder) -> RequestBuilder {
        request
            .header("X-CloudKit-BundleId", self.bundle_id)
            .header("X-CloudKit-ContainerId", self.identifier)
            .header("X-CloudKit-DatabaseScope", self.database.as_str())
            .header("X-CloudKit-Environment", "production")
            .header(
                "X-Apple-Request-UUID",
                uuid::Uuid::new_v4().to_string().to_uppercase(),
            )
    }
}

/// A native CloudKit request context. MMe/PET credentials are not retained here.
///
/// Operation bodies use CloudKit's delimited protobuf protocol; this is not the
/// developer-facing CloudKit JSON API. The Drive read path — zone retrieval,
/// record retrieval, folder listing and change sync — is implemented here;
/// record *field values* (names, file content) are PCS-encrypted and decrypt
/// separately via the `pcs` crate once the escrow keys are recovered.
pub struct CloudKitSession<'adi, 'container> {
    pub account_http_session: AccountHTTPSession<'adi>,
    pub container: Container<'container>,
    pub user_id: UserID,
    pub token: CloudKitToken,
    /// The account-partitioned `/api/client` base from [`Container::initialize`].
    pub client_base: String,
    /// The CKDeviceService `/api/client` base, for `pushRegister` (device ops).
    pub device_base: String,
    /// The CKCodeService `/api/client` base, for `code/invoke` (Cuttlefish).
    pub code_base: String,
    /// The per-device identifier, sent as `X-CloudKit-DeviceID` and in the
    /// protobuf operation header (field 7). Our stable device UUID.
    device_identifier: String,
    /// `deviceHardwareID` (header field 22) — a field the server rejects the
    /// request without. A stable 32-byte hex digest of the device identifier;
    /// its value is not account-bound (the server only requires it to be
    /// present), so sending it implies no device registration.
    device_hardware_id: String,
}

impl<'adi, 'container> CloudKitSession<'adi, 'container> {
    pub fn new(
        account_http_session: AccountHTTPSession<'adi>,
        container: Container<'container>,
        init: ContainerInit,
        token: CloudKitToken,
    ) -> Self {
        let device_identifier = account_http_session.device().uuid.clone();
        let device_hardware_id = hex::encode_upper(<sha2::Sha256 as sha2::Digest>::digest(
            device_identifier.as_bytes(),
        ));
        CloudKitSession {
            account_http_session,
            container,
            user_id: init.user_id,
            token,
            client_base: init.client_base,
            device_base: init.device_base,
            code_base: init.code_base,
            device_identifier,
            device_hardware_id,
        }
    }

    /// The iCloud Drive zone (`com.apple.CloudDocs`) owned by this account.
    pub fn drive_zone(&self) -> proto::RecordZoneIdentifier {
        proto::RecordZoneIdentifier::cloud_docs(self.user_id.as_ref())
    }

    /// The cloud-keychain KVS default zone (`_defaultZone`) owned by this account.
    pub fn default_zone(&self) -> proto::RecordZoneIdentifier {
        proto::RecordZoneIdentifier::default_zone(self.user_id.as_ref())
    }

    /// Probe the SOS user-key **parameters** KVS record (`">KeyParameters"` in the
    /// `_defaultZone`). Returns the record type and its field names so the value
    /// field and the container routing can be identified before wiring the join.
    /// (Built on this session's container, which must be [`CLOUD_KEYCHAIN_PROXY`].)
    pub async fn key_parameters_record(&self) -> Result<(String, Vec<String>), CloudKitError> {
        // The SOS keychain KVS records live in the account's database host.
        let raw = self
            .post_operation(
                &self.client_base,
                "record/retrieve",
                RequestBody::RecordRetrieve(record_retrieve_request(
                    proto::RecordIdentifier::new(">KeyParameters", self.default_zone()),
                    false,
                )),
            )
            .await?;
        let record = decode_record_retrieve_response(&raw)?;
        Ok((record.record_type, record.field_names))
    }

    pub fn http_request_builder(&self, method: Method, url: &str) -> RequestBuilder {
        self.account_http_session.http_request_builder(method, url)
    }

    pub fn anisette_request_builder(&self, method: Method, url: &str) -> ADIResult<RequestBuilder> {
        self.account_http_session
            .anisette_request_builder(method, url)
    }

    pub fn account_request_builder(&self, method: Method, url: &str) -> ADIResult<RequestBuilder> {
        self.account_http_session
            .account_request_builder(method, url)
    }

    pub fn cloudkit_request_builder(&self, method: Method, url: &str) -> ADIResult<RequestBuilder> {
        // cloudd's Content-Type names the protobuf descriptor. Per
        // `-[CKDURLRequest requestContentType]` the desc URL is built from the
        // request's *origin only* — `scheme://host[:port]/static/protobuf/...`
        // at the host root, NOT under `/api/client`. (RE: research/cloudkit/
        // 503-investigation.md.)
        let content_type = format!(
            "application/x-protobuf; desc=\"{}/static/protobuf/CloudDB/CloudDBClient.desc\"; \
             messageType=RequestOperation; delimited=true",
            origin(url),
        );
        // `add_request_headers` sets BundleId/ContainerId/DatabaseScope/
        // Environment/Request-UUID; the session (BasicHTTPSession) sets
        // User-Agent, X-MMe-Client-Info and X-Mme-Device-Id — we do not re-set
        // those here. The modern CloudKitDaemon has NO `X-CloudKit-ProtocolVersion`
        // header (the protocol version is the protobuf `deviceProtocolVersion`
        // field, not an HTTP header), so it is intentionally not sent.
        // `X-CloudKit-DeviceID` carries the same device identifier as the
        // protobuf operation header (field 7).
        Ok(self
            .container
            .add_request_headers(self.anisette_request_builder(method, url)?)
            .header("X-CloudKit-UserId", self.user_id.as_ref())
            .header("X-CloudKit-AuthToken", self.token.as_ref())
            .header("X-Apple-CKAppId", self.container.bundle_id)
            .header("X-CloudKit-DeviceID", self.device_identifier.clone())
            .header("Accept", "application/x-protobuf")
            .header("Content-Type", content_type))
    }

    /// POST one operation to `{base}/{path}` and return the raw first
    /// `ResponseOperation` message (post-deframe, post-gunzip). `base` is the
    /// service host's `/api/client` base — the database base for DB ops, the
    /// device base for `pushRegister`. The operation descriptor's `type` derives
    /// from the body's field number.
    async fn post_operation(
        &self,
        base: &str,
        path: &str,
        body: RequestBody,
    ) -> Result<Vec<u8>, CloudKitError> {
        // A record/retrieve that requests assets needs the MMCS options header so
        // the response carries the pre-built download requests.
        let asset_download = matches!(
            &body,
            RequestBody::RecordRetrieve(request) if request.assets_to_download.is_some()
        );
        // The CKCodeService router dispatches on the function routing hint
        // (`<service>/<function>`), not the protobuf body, so a code/invoke needs
        // it as a header or the router 503s with nothing to route to.
        let routing_hint = match &body {
            RequestBody::FunctionInvoke(request) => Some(format!(
                "{}/{}",
                request.service_name.as_deref().unwrap_or_default(),
                request.function_name.as_deref().unwrap_or_default()
            )),
            _ => None,
        };
        let header = RequestHeader {
            container: self.container.identifier.to_owned(),
            bundle: self.container.bundle_id.to_owned(),
            version: "1".to_owned(),
            device_identifier: self.device_identifier.clone(),
            software_version: "Linux; Antarctic".to_owned(),
            hardware_version: "PC".to_owned(),
            library_name: "antarctic".to_owned(),
            library_version: "1.0".to_owned(),
            device_hardware_id: self.device_hardware_id.clone(),
            asset_download,
        };
        let operation_uuid = uuid::Uuid::new_v4().to_string().to_uppercase();
        let request = encode_request_operation(&header, &operation_uuid, body);
        let framed = wire::frame(&[request]);
        // cloudd gzips the request body; the edge expects Content-Encoding: gzip.
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, &framed).map_err(CloudKitError::Gzip)?;
        let gzipped = encoder.finish().map_err(CloudKitError::Gzip)?;

        let url = format!("{base}/{path}");
        let mut builder = self
            .cloudkit_request_builder(Method::POST, &url)?
            .header("Content-Encoding", "gzip");
        if let Some(hint) = &routing_hint {
            builder = builder.header("X-CloudKit-FunctionRoutingHint", hint);
        }
        let response = builder.body(gzipped).send().await?;
        let status = response.status();
        // Capture headers before the body is consumed; for an empty-body error
        // these are the only diagnostic (who shed the request, and why).
        let headers = format_headers(response.headers());
        let body = response.bytes().await?;
        if !status.is_success() {
            let preview = String::from_utf8_lossy(&body).chars().take(400).collect();
            return Err(CloudKitError::Http {
                status: status.as_u16(),
                headers,
                body: preview,
            });
        }
        let messages = wire::deframe(&body)?;
        let first = messages.first().ok_or(CloudKitError::EmptyResponse)?;
        Ok(first.to_vec())
    }

    /// Invoke a CloudKit server function via `code/invoke`. Octagon calls
    /// Cuttlefish this way: `service` = `"Cuttlefish"`, `function` the method
    /// (`fetchChanges`/`establish`/`joinWithVoucher`), `request` its serialized
    /// protobuf. Returns the function's `serializedResult` (the method response).
    pub async fn code_function_invoke(
        &self,
        service: &str,
        function: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, CloudKitError> {
        let body = RequestBody::FunctionInvoke(proto::CodeFunctionInvokeRequest {
            service_name: Some(service.to_string()),
            function_name: Some(function.to_string()),
            serialized_parameters: Some(request.to_vec()),
        });
        let response = self
            .post_operation(&self.code_base, "code/invoke", body)
            .await?;
        decode_function_invoke_response(&response)
    }

    /// `zone/retrieve` (op 201) → the zone record, which carries the zone's PCS
    /// `protectionInfo`. The first call a Drive client makes.
    pub async fn zone_retrieve(
        &self,
        zone: proto::RecordZoneIdentifier,
    ) -> Result<DriveZone, CloudKitError> {
        let raw = self
            .post_operation(
                &self.client_base,
                "zone/retrieve",
                RequestBody::zone_retrieve(zone),
            )
            .await?;
        decode_zone_retrieve_response(&raw)
    }

    /// `record/retrieve` (op 211) → one record by id, with its asset download
    /// handles (`request_assets`). Drive folders are records named
    /// `directory/root`, `directory/<UUID>`; files carry their content assets.
    pub async fn record_retrieve(
        &self,
        record: proto::RecordIdentifier,
        request_assets: bool,
    ) -> Result<DecodedRecord, CloudKitError> {
        let raw = self
            .post_operation(
                &self.client_base,
                "record/retrieve",
                RequestBody::RecordRetrieve(record_retrieve_request(record, request_assets)),
            )
            .await?;
        decode_record_retrieve_response(&raw)
    }

    /// Download an asset's content by replaying its pre-built MMCS requests and
    /// concatenating the chunks in range order (MMCS "approach A": each request
    /// from the `CKDPAsset` is self-authorizing, so no separate authorize step is
    /// needed). The returned bytes are raw content — for CloudDocs that is
    /// PCS-encrypted and decrypts with the record's key.
    pub async fn download_asset(
        &self,
        client: &reqwest::Client,
        requests: &[AssetRequest],
    ) -> Result<Vec<u8>, CloudKitError> {
        let mut content = Vec::new();
        for request in requests {
            let mut builder = client.request(Method::GET, request.url());
            for (name, value) in &request.headers {
                // reqwest manages these from the URL/connection itself.
                if !name.eq_ignore_ascii_case("host")
                    && !name.eq_ignore_ascii_case("connection")
                    && !name.eq_ignore_ascii_case("proxy-connection")
                {
                    builder = builder.header(name, value);
                }
            }
            let response = builder.send().await?.error_for_status()?;
            content.extend_from_slice(&response.bytes().await?);
        }
        Ok(content)
    }

    /// Fetch and download a file record's content in one call: `record/retrieve`
    /// with asset download authorized, then replay the MMCS requests the server
    /// returns. Returns the raw (PCS-encrypted) bytes, or `None` when the record
    /// has no downloadable content. The pre-built requests live at the response
    /// level (alongside the record), so this reads them from the raw response.
    pub async fn download_file(
        &self,
        client: &reqwest::Client,
        record: proto::RecordIdentifier,
    ) -> Result<Option<Vec<u8>>, CloudKitError> {
        let raw = self
            .post_operation(
                &self.client_base,
                "record/retrieve",
                RequestBody::RecordRetrieve(record_retrieve_request(record, true)),
            )
            .await?;
        let requests = find_asset_requests(&raw);
        if requests.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.download_asset(client, &requests).await?))
    }

    /// `query/retrieve` with `ListRecordsInFolder` (op 220) → the child records
    /// of `folder` (a record name such as `directory/root`) in this account's
    /// Drive zone. Each child is a full record (folder or file).
    pub async fn list_folder(&self, folder: &str) -> Result<Vec<DecodedRecord>, CloudKitError> {
        let raw = self
            .post_operation(
                &self.client_base,
                "query/retrieve",
                RequestBody::ListFolder(list_folder_request(folder, self.drive_zone())),
            )
            .await?;
        decode_list_folder_response(&raw)
    }

    /// Fetch the Drive root folder record (`directory/root`).
    pub async fn drive_root(&self) -> Result<DecodedRecord, CloudKitError> {
        self.record_retrieve(
            proto::RecordIdentifier::new("directory/root", self.drive_zone()),
            true,
        )
        .await
    }

    /// `record/sync` (op 213) → changed records in this account's Drive zone,
    /// from an optional continuation token. Field values are PCS-encrypted; this
    /// returns record identities, types, parent references, sizes, timestamps,
    /// encrypted basenames and asset handles.
    pub async fn record_changes(
        &self,
        max_changes: Option<i32>,
        continuation_token: Option<Vec<u8>>,
    ) -> Result<RecordChanges, CloudKitError> {
        self.record_changes_in_zone(self.drive_zone(), max_changes, continuation_token)
            .await
    }

    /// A private-database zone of this container by name, owned by this account's
    /// CloudKit user — for CKKS view zones (`ProtectedCloudStorage`, `Manatee`, …),
    /// which hold the `tlkshare`/`currentkey` CKRecords, as opposed to Drive's
    /// `com.apple.CloudDocs`.
    pub fn named_zone(&self, name: &str) -> proto::RecordZoneIdentifier {
        proto::RecordZoneIdentifier::private(name, self.user_id.as_ref())
    }

    /// `record/sync` (op 213) on an arbitrary `zone` of this container, not just
    /// Drive's. The CKKS keychain view zones carry the `tlkshare` CKRecords a
    /// joined Octagon peer reads to recover a TLK (what iCloud-for-Windows does —
    /// NOT `fetchRecoverableTLKShares`).
    pub async fn record_changes_in_zone(
        &self,
        zone: proto::RecordZoneIdentifier,
        max_changes: Option<i32>,
        continuation_token: Option<Vec<u8>>,
    ) -> Result<RecordChanges, CloudKitError> {
        let raw = self
            .post_operation(
                &self.client_base,
                "record/sync",
                RequestBody::RecordRetrieveChanges(record_changes_request(
                    zone,
                    max_changes,
                    continuation_token,
                )),
            )
            .await?;
        decode_record_changes_response(&raw)
    }

    /// Register the device's APS push token with CloudKit (`pushRegister`, op
    /// 800, on the device-service host). Not required for the Drive read path —
    /// reads are served without it — but available for push-driven sync.
    pub async fn register_push_token(
        &self,
        aps_token: Vec<u8>,
        apns_env: proto::ApnsEnv,
    ) -> Result<(), CloudKitError> {
        self.post_operation(
            &self.device_base,
            "pushRegister",
            RequestBody::TokenRegistration(proto::TokenRegistrationBody {
                token: Some(aps_token),
                bundle_identifier: Some(self.container.bundle_id.to_owned()),
                apns_env: Some(apns_env),
            }),
        )
        .await
        .map(|_| ())
    }
}

/// The `scheme://authority` prefix of `base`, preserving an explicit port
/// (e.g. `https://p24-ckdatabase.icloud.com:443/api/client` →
/// `https://p24-ckdatabase.icloud.com:443`). String-sliced rather than parsed
/// so a written `:443` is not normalised away, matching `[url port]` in cloudd.
fn origin(base: &str) -> &str {
    match base.find("://") {
        Some(scheme_end) => {
            let authority_start = scheme_end + 3;
            match base[authority_start..].find('/') {
                Some(path_offset) => &base[..authority_start + path_offset],
                None => base,
            }
        }
        None => base,
    }
}

/// Response headers as `name: value` lines, for diagnostics.
fn format_headers(headers: &reqwest::header::HeaderMap) -> String {
    headers
        .iter()
        .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap_or("<binary>")))
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Debug, Error)]
pub enum CloudKitError {
    #[error("device authentication failed: {0}")]
    Anisette(#[from] ADIError),
    #[error("CloudKit request failed: {0}")]
    Network(#[from] reqwest::Error),
    #[error("malformed CloudKit response framing: {0}")]
    Wire(#[from] wire::WireError),
    #[error("could not decode CloudKit response: {0}")]
    Decode(#[from] quick_protobuf::Error),
    #[error("CloudKit returned an empty response")]
    EmptyResponse,
    #[error("CloudKit operation returned an error result: {0}")]
    Operation(String),
    #[error("failed to gzip the CloudKit request body: {0}")]
    Gzip(std::io::Error),
    #[error("CloudKit HTTP {status}\nheaders:\n{headers}\nbody: {body}")]
    Http {
        status: u16,
        /// Response headers, one `name: value` per line. For an empty-body
        /// error these identify the responder (`server`, `via`, `x-apple-*`,
        /// `x-responding-instance`, `retry-after`) — i.e. edge vs. app tier.
        headers: String,
        body: String,
    },
}

#[cfg(test)]
mod tests {
    use super::origin;

    #[test]
    fn origin_strips_path_and_keeps_explicit_port() {
        // The real ckAppInit base: origin must drop `/api/client` but keep :443,
        // so the Content-Type desc matches cloudd's host-root form exactly.
        assert_eq!(
            origin("https://p24-ckdatabase.icloud.com:443/api/client"),
            "https://p24-ckdatabase.icloud.com:443"
        );
        assert_eq!(
            origin("https://p24-ckdatabase.icloud.com/api/client"),
            "https://p24-ckdatabase.icloud.com"
        );
        // No path: returned unchanged.
        assert_eq!(origin("https://host:443"), "https://host:443");
    }
}
