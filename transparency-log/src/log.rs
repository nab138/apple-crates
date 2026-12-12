use std::ops::Range;

use quick_protobuf::BytesReader;

use crate::bag::Bag;
use crate::proto::auditor_api::{
    LogHeadRequest, LogHeadResponse, LogLeavesRequest, LogLeavesResponse,
};
use crate::proto::transparency::{LogHead as LogHeadMessage, NodeType, ProtocolVersion, Status};
use crate::request::{RequestError, post, request_uuid};
use crate::tree::Tree;

pub use crate::proto::at_service_api::ATLogDataType as DataType;

/// A tree head: how many leaves the log holds and the root hash over them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogHead {
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    pub revision: u64,
    pub timestamp_ms: u64,
    /// The serialised head exactly as the log signed it.
    pub signed_object: Vec<u8>,
    /// The signature over `signed_object`, as received (DER ECDSA over SHA-256).
    pub signature: Vec<u8>,
}

/// A log entry as served, not yet interpreted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf {
    pub index: u64,
    pub node_type: NodeType,
    /// The hashed node, a `ChangeLogNodeV2` for attestation logs.
    pub node_bytes: Vec<u8>,
    /// The application's unhashed payload (a release ticket for Private Cloud Compute).
    pub raw_data: Vec<u8>,
    /// The application's unhashed metadata (`ReleaseMetadata` for Private Cloud Compute).
    pub metadata: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum LogHeadError {
    #[error("Could not fetch the log head: {0}")]
    Request(#[from] RequestError),
    #[error("The transparency log refused to give its head: {0:?}")]
    Apple(Status),
    // vvv Internal errors vvv
    #[error("The log head response has no head")]
    Missing,
    #[error("The log head is unreadable: {0}")]
    Parsing(#[from] quick_protobuf::Error),
    #[error("The log head's root hash is {0} bytes long, not 32")]
    RootHashLength(usize),
}

#[derive(Debug, thiserror::Error)]
pub enum LogLeavesError {
    #[error("Could not fetch log leaves: {0}")]
    Request(#[from] RequestError),
    #[error("The transparency log refused to give its leaves: {0:?}")]
    Apple(Status),
}

/// Fetches the tree's newest signed head.
pub async fn log_head(
    client: &reqwest::Client,
    bag: &Bag,
    tree: &Tree,
) -> Result<LogHead, LogHeadError> {
    let request = LogHeadRequest {
        version: ProtocolVersion::V3,
        treeId: tree.tree_id,
        // -1 asks for the latest revision.
        revision: -1,
        requestUuid: request_uuid(),
    };
    let response: LogHeadResponse =
        post(client, &bag.log_head, &request.requestUuid, &request).await?;

    match (response.status, response.logHead) {
        (Status::OK, Some(signed)) => {
            let head: LogHeadMessage = quick_protobuf::MessageRead::from_reader(
                &mut BytesReader::from_bytes(&signed.object),
                &signed.object,
            )?;
            let root_hash: [u8; 32] = head
                .logHeadHash
                .as_slice()
                .try_into()
                .map_err(|_| LogHeadError::RootHashLength(head.logHeadHash.len()))?;

            Ok(LogHead {
                tree_size: head.logSize,
                root_hash,
                revision: head.revision,
                timestamp_ms: head.timestampMs,
                signature: signed
                    .signature
                    .map(|signature| signature.signature)
                    .unwrap_or_default(),
                signed_object: signed.object,
            })
        }
        (Status::OK, None) => Err(LogHeadError::Missing),
        (status, _) => Err(LogHeadError::Apple(status)),
    }
}

/// Fetches the leaves of one data type in `range`; the log may return fewer than asked.
pub async fn log_leaves(
    client: &reqwest::Client,
    bag: &Bag,
    tree: &Tree,
    data_type: DataType,
    range: Range<u64>,
) -> Result<Vec<Leaf>, LogLeavesError> {
    let request = LogLeavesRequest {
        version: ProtocolVersion::V3,
        treeId: tree.tree_id,
        startIndex: range.start,
        endIndex: range.end,
        requestUuid: request_uuid(),
        startMergeGroup: 0,
        endMergeGroup: tree.merge_groups as u32,
        dataType: data_type,
    };
    let response: LogLeavesResponse =
        post(client, &bag.log_leaves, &request.requestUuid, &request).await?;

    match response.status {
        Status::OK => Ok(response
            .leaves
            .into_iter()
            .map(|leaf| Leaf {
                index: leaf.index,
                node_type: leaf.nodeType,
                node_bytes: leaf.nodeBytes,
                raw_data: leaf.rawData,
                metadata: leaf.metadata,
            })
            .collect()),
        status => Err(LogLeavesError::Apple(status)),
    }
}
