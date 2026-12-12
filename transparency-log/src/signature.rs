use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;

use crate::log::LogHead;
use crate::tree::Tree;

#[derive(Debug, thiserror::Error)]
pub enum HeadSignatureError {
    #[error("The tree's public key is unreadable: {0}")]
    PublicKey(p256::pkcs8::spki::Error),
    #[error("The head's signature is unreadable: {0}")]
    Signature(p256::ecdsa::Error),
    #[error("The head wasn't signed by the tree's key")]
    Invalid,
}

impl LogHead {
    /// Checks the head's ECDSA P-256 signature against the key `list_trees` gave for the tree.
    pub fn verify(&self, tree: &Tree) -> Result<(), HeadSignatureError> {
        let key = VerifyingKey::from_public_key_der(&tree.public_key)
            .map_err(HeadSignatureError::PublicKey)?;
        let signature =
            Signature::from_der(&self.signature).map_err(HeadSignatureError::Signature)?;

        key.verify(&self.signed_object, &signature)
            .map_err(|_| HeadSignatureError::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        let text = include_str!("../fixtures/inclusion_proof.txt");
        let line = text
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap();
        hex::decode(line.trim()).unwrap()
    }

    fn head_and_tree() -> (LogHead, Tree) {
        let head = LogHead {
            tree_size: 0,
            root_hash: [0; 32],
            revision: 0,
            timestamp_ms: 0,
            signed_object: fixture("signed_object "),
            signature: fixture("signature "),
        };
        let tree = Tree {
            tree_id: 0,
            log_type: crate::LogType::AT_LOG,
            application: crate::Application::PRIVATE_CLOUD_COMPUTE,
            active: true,
            merge_groups: 1,
            log_beginning_ms: 0,
            public_key: fixture("public_key "),
        };

        (head, tree)
    }

    #[test]
    fn accepts_the_logs_signature() {
        let (head, tree) = head_and_tree();

        head.verify(&tree).unwrap();
    }

    #[test]
    fn rejects_a_modified_head() {
        let (mut head, tree) = head_and_tree();
        head.signed_object[10] ^= 1;

        assert!(matches!(
            head.verify(&tree),
            Err(HeadSignatureError::Invalid)
        ));
    }

    #[test]
    fn rejects_garbage() {
        let (mut head, mut tree) = head_and_tree();
        head.signature = vec![1, 2, 3];
        assert!(matches!(
            head.verify(&tree),
            Err(HeadSignatureError::Signature(_))
        ));

        tree.public_key = vec![1, 2, 3];
        assert!(matches!(
            head.verify(&tree),
            Err(HeadSignatureError::PublicKey(_))
        ));
    }
}
