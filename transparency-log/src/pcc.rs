use quick_protobuf::{BytesReader, MessageRead};
use sha2::{Digest, Sha256};

use crate::at_leaf::{ATLeaf, ATLeafError};
use crate::bag::{Bag, BagError, fetch_bag};
use crate::log::{DataType, Leaf, LogHeadError, LogLeavesError, log_head, log_leaves};
use crate::merkle::{MerkleError, leaf_hash, verify_inclusion};
use crate::proof::{InclusionProofError, inclusion_proofs};
use crate::proto::google::{Struct, Value, mod_Value::OneOfkind};
use crate::proto::release_metadata::ReleaseMetadata;
use crate::proto::transparency::ChangeLogNodeV2;
use crate::tree::{Application, ListTreesError, LogType, Tree, list_trees};

pub use crate::proto::release_metadata::mod_ReleaseMetadata::{
    AssetType as AssetKind, DigestAlg as DigestAlgorithm,
};

/// Leaves asked for per request; the log filters by data type, so most batches are small.
const BATCH_SIZE: u64 = 10_000;
const PROOF_BATCH_SIZE: usize = 50;

/// A Private Cloud Compute software release published in the transparency log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub index: u64,
    pub build: String,
    /// Seconds since the Unix epoch.
    pub created: Option<i64>,
    pub cloud_os: Option<CloudOS>,
    pub assets: Vec<Asset>,
    /// Named links the release points to.
    pub references: Vec<Reference>,
    /// The signed release ticket (ASN.1), as logged.
    pub ticket: Vec<u8>,
    /// `SHA-256(ticket)`, which is what the log commits to.
    pub ticket_hash: [u8; 32],
    pub expiry_ms: u64,
    /// The hashed node; `verify_inclusion` over `merkle::leaf_hash(node_bytes)` proves it is in the tree.
    pub node_bytes: Vec<u8>,
}

/// The cloudOS build a release runs, from its darwin-init preferences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudOS {
    pub build: String,
    pub train: String,
    pub device: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub kind: AssetKind,
    pub url: String,
    pub variant: String,
    pub digest_algorithm: DigestAlgorithm,
    pub digest: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub name: String,
    pub url: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    #[error("The release node is unreadable: {0}")]
    Node(quick_protobuf::Error),
    #[error("The release leaf is unreadable: {0}")]
    Leaf(#[from] ATLeafError),
    #[error("The release metadata is unreadable: {0}")]
    Metadata(quick_protobuf::Error),
    #[error("The release's ticket doesn't match the hash the log committed to")]
    TicketHash,
    #[error("The release's metadata is for another ticket than the one the log committed to")]
    MetadataDigest,
    #[error("The release's leaf hash is {0} bytes long, not 32")]
    HashLength(usize),
}

#[derive(Debug, thiserror::Error)]
pub enum ReleasesError {
    #[error("Could not get the transparency log's endpoints: {0}")]
    Bag(#[from] BagError),
    #[error("Could not find the transparency log's trees: {0}")]
    Trees(#[from] ListTreesError),
    #[error("The transparency log has no Private Cloud Compute tree")]
    NoTree,
    #[error("Could not get the log head: {0}")]
    Head(#[from] LogHeadError),
    #[error("The log head is not signed by the tree's key: {0}")]
    HeadSignature(#[from] crate::signature::HeadSignatureError),
    #[error("Could not get the log leaves: {0}")]
    Leaves(#[from] LogLeavesError),
    #[error("Release {index} is invalid: {source}")]
    Release { index: u64, source: ReleaseError },
}

impl Asset {
    /// The last path segment of the URL, which for the OS image is its content digest in hex.
    pub fn url_digest(&self) -> Option<&str> {
        self.url
            .rsplit('/')
            .next()
            .filter(|segment| !segment.is_empty())
    }
}

impl Release {
    /// The operating system image, which is what gets restored onto a virtual machine.
    pub fn os_asset(&self) -> Option<&Asset> {
        self.assets
            .iter()
            .find(|asset| asset.kind == AssetKind::ASSET_TYPE_OS)
    }
}

fn string_of(value: Option<&Value>) -> Option<&str> {
    match value.map(|value| &value.kind) {
        Some(OneOfkind::string_value(string)) => Some(string),
        _ => None,
    }
}

/// Reads `com.apple.cloudos.cloudOSInfo` preferences out of the darwin-init structure.
fn cloud_os(darwin_init: &Struct) -> Option<CloudOS> {
    let preferences: &[Value] = match darwin_init
        .fields
        .get("preferences")
        .map(|value| &value.kind)
    {
        Some(OneOfkind::list_value(list)) => &list.values,
        _ => &[],
    };

    let mut cloud_os = CloudOS {
        build: String::new(),
        train: String::new(),
        device: String::new(),
    };
    for preference in preferences {
        if let OneOfkind::struct_value(fields) = &preference.kind
            && string_of(fields.fields.get("application_id"))
                == Some("com.apple.cloudos.cloudOSInfo")
        {
            let value = string_of(fields.fields.get("value"))
                .unwrap_or_default()
                .to_string();
            match string_of(fields.fields.get("key")) {
                Some("cloudOSBuildVersion") => cloud_os.build = value,
                Some("cloudOSBuildTrain") => cloud_os.train = value,
                Some("cloudOSDevice") => cloud_os.device = value,
                _ => {}
            }
        }
    }

    if cloud_os.build.is_empty() {
        None
    } else {
        Some(cloud_os)
    }
}

/// Decodes a log leaf into a release, or `None` when it isn't a release or carries no metadata.
///
/// The ticket is checked against the hash the log committed to, and the metadata against the ticket.
pub fn release(leaf: &Leaf) -> Result<Option<Release>, ReleaseError> {
    let node: ChangeLogNodeV2 = MessageRead::from_reader(
        &mut BytesReader::from_bytes(&leaf.node_bytes),
        &leaf.node_bytes,
    )
    .map_err(ReleaseError::Node)?;
    let at_leaf = ATLeaf::from_bytes(&node.mutation)?;

    if at_leaf.data_type != DataType::RELEASE as u8 || leaf.metadata.is_empty() {
        // Apple's log has release leaves without metadata; there is nothing to show for them.
        Ok(None)
    } else {
        let ticket_hash: [u8; 32] = at_leaf
            .hash
            .as_slice()
            .try_into()
            .map_err(|_| ReleaseError::HashLength(at_leaf.hash.len()))?;
        if Sha256::digest(&leaf.raw_data).as_slice() != ticket_hash {
            return Err(ReleaseError::TicketHash);
        }

        let metadata: ReleaseMetadata =
            MessageRead::from_reader(&mut BytesReader::from_bytes(&leaf.metadata), &leaf.metadata)
                .map_err(ReleaseError::Metadata)?;
        if metadata.release_digest != ticket_hash {
            return Err(ReleaseError::MetadataDigest);
        }

        Ok(Some(Release {
            index: leaf.index,
            build: metadata.build_version,
            created: metadata.release_creation.map(|timestamp| timestamp.seconds),
            cloud_os: metadata.darwin_init.as_ref().and_then(cloud_os),
            assets: metadata
                .assets
                .into_iter()
                .map(|asset| {
                    let digest = asset.digest.unwrap_or_default();
                    Asset {
                        kind: asset.type_pb,
                        url: asset.url,
                        variant: asset.variant,
                        digest_algorithm: digest.digest_alg,
                        digest: digest.value,
                    }
                })
                .collect(),
            references: metadata
                .references
                .into_iter()
                .map(|reference| Reference {
                    name: reference.name,
                    url: reference.url,
                })
                .collect(),
            ticket: leaf.raw_data.clone(),
            ticket_hash,
            expiry_ms: at_leaf.expiry_ms,
            node_bytes: leaf.node_bytes.clone(),
        }))
    }
}

/// Reads every release in the log, oldest first, after checking the head's signature.
pub async fn releases(client: &reqwest::Client) -> Result<Vec<Release>, ReleasesError> {
    let bag: Bag = fetch_bag(client).await?;
    let trees: Vec<Tree> = list_trees(client, &bag).await?;
    let tree: &Tree = Tree::find(&trees, LogType::AT_LOG, Application::PRIVATE_CLOUD_COMPUTE)
        .ok_or(ReleasesError::NoTree)?;
    let head = log_head(client, &bag, tree).await?;
    head.verify(tree)?;

    let mut releases: Vec<Release> = Vec::new();
    let mut start: u64 = 0;
    while start < head.tree_size {
        let end: u64 = head.tree_size.min(start + BATCH_SIZE);
        for leaf in log_leaves(client, &bag, tree, DataType::RELEASE, start..end).await? {
            if let Some(release) = release(&leaf).map_err(|source| ReleasesError::Release {
                index: leaf.index,
                source,
            })? {
                releases.push(release);
            }
        }
        start = end;
    }

    Ok(releases)
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyReleasesError {
    #[error("Could not fetch inclusion proofs: {0}")]
    Proofs(#[from] InclusionProofError),
    #[error("The tree head proving release {index} is not signed by the tree's key: {source}")]
    HeadSignature {
        index: u64,
        source: crate::signature::HeadSignatureError,
    },
    #[error("Release {index} is not in the log: {source}")]
    Merkle { index: u64, source: MerkleError },
}

/// Proves releases are in the log: fetches each inclusion proof, checks the signature of the head it leads to and the Merkle path.
///
/// The log has no proof at the right position for some releases (e.g. ones it doesn't know by their ticket hash); their indexes are returned, unproven.
pub async fn verify_releases(
    client: &reqwest::Client,
    bag: &Bag,
    tree: &Tree,
    releases: &[Release],
) -> Result<Vec<u64>, VerifyReleasesError> {
    let mut unproven: Vec<u64> = Vec::new();

    for chunk in releases.chunks(PROOF_BATCH_SIZE) {
        let identifiers: Vec<Vec<u8>> = chunk
            .iter()
            .map(|release| release.ticket_hash.to_vec())
            .collect();
        let proofs = inclusion_proofs(
            client,
            bag,
            Application::PRIVATE_CLOUD_COMPUTE,
            &identifiers,
        )
        .await?;

        for release in chunk {
            let index: u64 = release.index;
            match proofs
                .iter()
                .find(|proof| proof.node_bytes == release.node_bytes && proof.index == index)
            {
                None => unproven.push(index),
                Some(proof) => {
                    proof
                        .tree_head
                        .verify(tree)
                        .map_err(|source| VerifyReleasesError::HeadSignature { index, source })?;
                    verify_inclusion(
                        &leaf_hash(&release.node_bytes),
                        proof.index,
                        proof.tree_head.tree_size,
                        &proof.path,
                        &proof.tree_head.root_hash,
                    )
                    .map_err(|source| VerifyReleasesError::Merkle { index, source })?;
                }
            }
        }
    }

    Ok(unproven)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::transparency::NodeType;
    use quick_protobuf::{MessageWrite, Writer};

    fn fixture_leaf() -> Leaf {
        Leaf {
            index: 522704,
            node_type: NodeType::ATL_NODE,
            node_bytes: include_bytes!("../fixtures/release_node.bin").to_vec(),
            raw_data: include_bytes!("../fixtures/release_ticket.bin").to_vec(),
            metadata: include_bytes!("../fixtures/release_metadata.bin").to_vec(),
        }
    }

    #[test]
    fn decodes_a_release() {
        let release = release(&fixture_leaf()).unwrap().unwrap();

        assert_eq!(release.index, 522704);
        assert_eq!(release.build, "6C317.7");
        assert_eq!(
            release.cloud_os,
            Some(CloudOS {
                build: "6C317.7".to_string(),
                train: "RaveCLining".to_string(),
                device: "vresearch101ap".to_string()
            })
        );
        assert_eq!(release.ticket.len(), 9006);
        assert_eq!(release.references, []);
    }

    #[test]
    fn os_asset_digest_is_the_url_segment() {
        let release = release(&fixture_leaf()).unwrap().unwrap();
        let asset = release.os_asset().unwrap();

        assert_eq!(asset.digest_algorithm, DigestAlgorithm::DIGEST_ALG_SHA256);
        assert_eq!(
            asset.url_digest(),
            Some(hex::encode(&asset.digest).as_str())
        );
        assert!(
            asset
                .url
                .starts_with("https://updates.cdn-apple.com/private-cloud-compute/")
        );
    }

    #[test]
    fn rejects_a_swapped_ticket() {
        let mut leaf = fixture_leaf();
        leaf.raw_data[100] ^= 1;

        assert!(matches!(release(&leaf), Err(ReleaseError::TicketHash)));
    }

    #[test]
    fn rejects_metadata_of_another_release() {
        let mut leaf = fixture_leaf();
        let mut metadata: ReleaseMetadata =
            MessageRead::from_reader(&mut BytesReader::from_bytes(&leaf.metadata), &leaf.metadata)
                .unwrap();
        metadata.release_digest[0] ^= 1;
        let mut bytes: Vec<u8> = Vec::new();
        metadata
            .write_message(&mut Writer::new(&mut bytes))
            .unwrap();
        leaf.metadata = bytes;

        assert!(matches!(release(&leaf), Err(ReleaseError::MetadataDigest)));
    }

    #[test]
    fn skips_leaves_that_are_no_release() {
        let mut leaf = fixture_leaf();
        let mut mutation: Vec<u8> = vec![1, 3, 0, 0];
        mutation.extend_from_slice(&[0; 8]);
        mutation.extend_from_slice(&[0, 0]);
        let mut node: Vec<u8> = Vec::new();
        ChangeLogNodeV2 { mutation }
            .write_message(&mut Writer::new(&mut node))
            .unwrap();
        leaf.node_bytes = node;
        assert_eq!(release(&leaf).unwrap(), None);

        let mut leaf = fixture_leaf();
        leaf.metadata = Vec::new();
        assert_eq!(release(&leaf).unwrap(), None);
    }

    #[test]
    fn rejects_unreadable_nodes() {
        let mut leaf = fixture_leaf();
        leaf.node_bytes = vec![0x0a, 0x7f];

        assert!(release(&leaf).is_err());
    }
}
