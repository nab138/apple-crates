use crate::bag::Bag;
use crate::proto::auditor_api::mod_ListTreesResponse::mod_Tree::OneOfType;
use crate::proto::auditor_api::{ListTreesRequest, ListTreesResponse};
use crate::proto::transparency::{ProtocolVersion, Status};
use crate::request::{RequestError, post, request_uuid};

pub use crate::proto::transparency::{Application, LogType};

/// A Merkle tree the log serves. Logs roll over to new trees, so pick the active one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    pub tree_id: u64,
    pub log_type: LogType,
    pub application: Application,
    pub active: bool,
    pub merge_groups: u64,
    pub log_beginning_ms: u64,
    /// SPKI of the key signing this tree's heads.
    pub public_key: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum ListTreesError {
    #[error("Could not list the transparency log's trees: {0}")]
    Request(#[from] RequestError),
    #[error("The transparency log refused to list its trees: {0:?}")]
    Apple(Status),
}

impl Tree {
    /// Finds the tree of this log type and application, preferring an active one.
    pub fn find(trees: &[Tree], log_type: LogType, application: Application) -> Option<&Tree> {
        let matches = |tree: &&Tree| tree.log_type == log_type && tree.application == application;

        trees
            .iter()
            .find(|tree| tree.active && matches(tree))
            .or(trees.iter().find(matches))
    }
}

/// Lists every tree the log serves.
pub async fn list_trees(client: &reqwest::Client, bag: &Bag) -> Result<Vec<Tree>, ListTreesError> {
    let request = ListTreesRequest {
        version: ProtocolVersion::V3,
        requestUuid: request_uuid(),
    };
    let response: ListTreesResponse =
        post(client, &bag.list_trees, &request.requestUuid, &request).await?;

    match response.status {
        Status::OK => Ok(response
            .trees
            .into_iter()
            .map(|tree| Tree {
                tree_id: tree.treeId,
                log_type: match tree.Type {
                    OneOfType::logType(log_type) => log_type,
                    // Map trees aren't something this crate reads.
                    OneOfType::mapType(_) | OneOfType::None => LogType::UNKNOWN_LOG,
                },
                application: tree.application,
                active: tree.state
                    == crate::proto::auditor_api::mod_ListTreesResponse::mod_Tree::State::ACTIVE,
                merge_groups: tree.mergeGroups,
                log_beginning_ms: tree.logBeginningMs,
                public_key: tree.publicKeyBytes,
            })
            .collect()),
        status => Err(ListTreesError::Apple(status)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(tree_id: u64, log_type: LogType, active: bool) -> Tree {
        Tree {
            tree_id,
            log_type,
            application: Application::PRIVATE_CLOUD_COMPUTE,
            active,
            merge_groups: 1,
            log_beginning_ms: 0,
            public_key: Vec::new(),
        }
    }

    #[test]
    fn finds_the_active_tree_of_a_type() {
        let trees = [
            tree(1, LogType::AT_LOG, false),
            tree(2, LogType::PER_APPLICATION_TREE, true),
            tree(3, LogType::AT_LOG, true),
        ];

        assert_eq!(
            Tree::find(&trees, LogType::AT_LOG, Application::PRIVATE_CLOUD_COMPUTE)
                .map(|tree| tree.tree_id),
            Some(3)
        );
        assert_eq!(
            Tree::find(
                &trees[..2],
                LogType::AT_LOG,
                Application::PRIVATE_CLOUD_COMPUTE
            )
            .map(|tree| tree.tree_id),
            Some(1)
        );
        assert_eq!(
            Tree::find(&trees, LogType::CT_LOG, Application::PRIVATE_CLOUD_COMPUTE),
            None
        );
        assert_eq!(
            Tree::find(&trees, LogType::AT_LOG, Application::IDS_MESSAGING),
            None
        );
    }
}
