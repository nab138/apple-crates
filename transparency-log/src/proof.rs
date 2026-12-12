use quick_protobuf::{BytesReader, MessageRead};

use crate::bag::Bag;
use crate::log::LogHead;
use crate::proto::at_researcher_api::{ATLogInclusionProofRequest, ATLogInclusionProofResponse};
use crate::proto::transparency::{Application, LogHead as LogHeadMessage, ProtocolVersion, Status};
use crate::request::{RequestError, post, request_uuid};

/// What the log gives to prove a leaf is in a tree: the tree's head and the sibling hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProof {
    pub tree_head: LogHead,
    /// The leaf's position in the tree.
    pub index: u64,
    /// The hashed node, a `ChangeLogNodeV2` for attestation logs.
    pub node_bytes: Vec<u8>,
    /// Sibling hashes, from the leaf up to just under the root.
    pub path: Vec<[u8; 32]>,
}

#[derive(Debug, thiserror::Error)]
pub enum InclusionProofError {
    #[error("Could not fetch inclusion proofs: {0}")]
    Request(#[from] RequestError),
    #[error("The transparency log refused to give inclusion proofs: {0:?}")]
    Apple(Status),
    // vvv Internal errors vvv
    #[error("The inclusion proof response has no tree head")]
    Missing,
    #[error("The inclusion proof is unreadable: {0}")]
    Parsing(#[from] quick_protobuf::Error),
    #[error("The inclusion proof has a hash of {0} bytes, not 32")]
    HashLength(usize),
}

fn hash(bytes: &[u8]) -> Result<[u8; 32], InclusionProofError> {
    bytes
        .try_into()
        .map_err(|_| InclusionProofError::HashLength(bytes.len()))
}

/// Asks the log for the inclusion proofs of attestation leaves, named by their `ATLeaf::hash`.
pub async fn inclusion_proofs(
    client: &reqwest::Client,
    bag: &Bag,
    application: Application,
    identifiers: &[Vec<u8>],
) -> Result<Vec<InclusionProof>, InclusionProofError> {
    let request = ATLogInclusionProofRequest {
        version: ProtocolVersion::V3,
        application,
        identifier: identifiers.to_vec(),
    };
    let response: ATLogInclusionProofResponse =
        post(client, &bag.inclusion_proof, &request_uuid(), &request).await?;

    match (response.status, response.slh) {
        (Status::OK, Some(signed)) => {
            let head: LogHeadMessage = MessageRead::from_reader(
                &mut BytesReader::from_bytes(&signed.object),
                &signed.object,
            )?;
            let tree_head = LogHead {
                tree_size: head.logSize,
                root_hash: hash(&head.logHeadHash)?,
                revision: head.revision,
                timestamp_ms: head.timestampMs,
                signature: signed
                    .signature
                    .map(|signature| signature.signature)
                    .unwrap_or_default(),
                signed_object: signed.object,
            };

            response
                .leaves
                .into_iter()
                .map(|leaf| {
                    Ok(InclusionProof {
                        tree_head: tree_head.clone(),
                        index: leaf.nodePosition,
                        node_bytes: leaf.nodeBytes,
                        path: leaf
                            .hashesOfPeersInPathToRoot
                            .iter()
                            .map(|sibling| hash(sibling))
                            .collect::<Result<Vec<[u8; 32]>, InclusionProofError>>()?,
                    })
                })
                .collect()
        }
        (Status::OK, None) => Err(InclusionProofError::Missing),
        (status, _) => Err(InclusionProofError::Apple(status)),
    }
}
