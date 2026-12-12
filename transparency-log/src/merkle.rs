use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum MerkleError {
    #[error("The leaf index {index} is outside a tree of {tree_size} leaves")]
    IndexOutOfRange { index: u64, tree_size: u64 },
    #[error("The tree of {first} leaves can't be a prefix of the tree of {second}")]
    SizesNotOrdered { first: u64, second: u64 },
    #[error("The proof has the wrong length for this tree")]
    ProofLength,
    #[error("The proof doesn't lead to the expected root hash")]
    RootMismatch,
}

/// The RFC 9162 hash of a leaf: `SHA-256(0x00 || entry)`.
pub fn leaf_hash(entry: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0u8])
        .chain_update(entry)
        .finalize()
        .into()
}

/// The RFC 9162 hash of an interior node: `SHA-256(0x01 || left || right)`.
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([1u8])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// Checks that the leaf with hash `leaf` is at `index` in the tree of `tree_size` leaves whose root is `root` (RFC 9162, 2.1.3.2).
pub fn verify_inclusion(
    leaf: &[u8; 32],
    index: u64,
    tree_size: u64,
    path: &[[u8; 32]],
    root: &[u8; 32],
) -> Result<(), MerkleError> {
    if index >= tree_size {
        Err(MerkleError::IndexOutOfRange { index, tree_size })
    } else {
        let mut node_index = index;
        let mut last_index = tree_size - 1;
        let mut computed = *leaf;

        for sibling in path {
            if last_index == 0 {
                return Err(MerkleError::ProofLength);
            }

            computed = if node_index & 1 == 1 || node_index == last_index {
                let combined = node_hash(sibling, &computed);
                // Skip the levels where we are the unpaired right edge.
                while node_index & 1 == 0 && node_index != 0 {
                    node_index >>= 1;
                    last_index >>= 1;
                }
                combined
            } else {
                node_hash(&computed, sibling)
            };
            node_index >>= 1;
            last_index >>= 1;
        }

        if last_index != 0 {
            Err(MerkleError::ProofLength)
        } else if computed == *root {
            Ok(())
        } else {
            Err(MerkleError::RootMismatch)
        }
    }
}

/// Checks that the tree of `second_size` leaves rooted at `second_root` extends the tree of `first_size` leaves rooted at `first_root` (RFC 9162, 2.1.4.2).
pub fn verify_consistency(
    first_size: u64,
    second_size: u64,
    first_root: &[u8; 32],
    second_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> Result<(), MerkleError> {
    if first_size > second_size || first_size == 0 {
        Err(MerkleError::SizesNotOrdered {
            first: first_size,
            second: second_size,
        })
    } else if first_size == second_size {
        if proof.is_empty() && first_root == second_root {
            Ok(())
        } else if !proof.is_empty() {
            Err(MerkleError::ProofLength)
        } else {
            Err(MerkleError::RootMismatch)
        }
    } else {
        // When the first tree is a complete subtree its root is not part of the proof.
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        if first_size.is_power_of_two() {
            hashes.push(*first_root);
        }
        hashes.extend_from_slice(proof);

        let mut first_node = first_size - 1;
        let mut second_node = second_size - 1;
        while first_node & 1 == 1 {
            first_node >>= 1;
            second_node >>= 1;
        }

        let mut remaining = hashes.iter();
        let seed = *remaining.next().ok_or(MerkleError::ProofLength)?;
        let (mut first_computed, mut second_computed) = (seed, seed);

        for hash in remaining {
            if second_node == 0 {
                return Err(MerkleError::ProofLength);
            }

            if first_node & 1 == 1 || first_node == second_node {
                first_computed = node_hash(hash, &first_computed);
                second_computed = node_hash(hash, &second_computed);
                while first_node & 1 == 0 && first_node != 0 {
                    first_node >>= 1;
                    second_node >>= 1;
                }
            } else {
                second_computed = node_hash(&second_computed, hash);
            }
            first_node >>= 1;
            second_node >>= 1;
        }

        if second_node != 0 {
            Err(MerkleError::ProofLength)
        } else if first_computed != *first_root || second_computed != *second_root {
            Err(MerkleError::RootMismatch)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The leaves of the RFC 6962 / RFC 9162 reference tree (certificate-transparency test vectors).
    const LEAVES: [&str; 8] = [
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    ];

    // Roots of the first 1 to 8 leaves.
    const ROOTS: [&str; 8] = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];

    fn hash_of(text: &str) -> [u8; 32] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    fn entries(count: usize) -> Vec<[u8; 32]> {
        (0..count)
            .map(|index| leaf_hash(&[index as u8, 7, 7]))
            .collect()
    }

    /// RFC 9162 2.1.1: the tree hash, written the recursive way the RFC does.
    fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
        match leaves.len() {
            1 => leaves[0],
            length => {
                let split = length.next_power_of_two() / 2;
                node_hash(&root(&leaves[..split]), &root(&leaves[split..]))
            }
        }
    }

    /// RFC 9162 2.1.3.1: the inclusion path of leaf `index`.
    fn path(index: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
        if leaves.len() == 1 {
            Vec::new()
        } else {
            let split = leaves.len().next_power_of_two() / 2;
            if index < split {
                let mut proof = path(index, &leaves[..split]);
                proof.push(root(&leaves[split..]));
                proof
            } else {
                let mut proof = path(index - split, &leaves[split..]);
                proof.push(root(&leaves[..split]));
                proof
            }
        }
    }

    /// RFC 9162 2.1.4.1: the consistency proof between the first `first` leaves and all of them.
    fn consistency(first: usize, leaves: &[[u8; 32]], complete: bool) -> Vec<[u8; 32]> {
        if first == leaves.len() {
            if complete {
                Vec::new()
            } else {
                vec![root(leaves)]
            }
        } else {
            let split = leaves.len().next_power_of_two() / 2;
            if first <= split {
                let mut proof = consistency(first, &leaves[..split], complete);
                proof.push(root(&leaves[split..]));
                proof
            } else {
                let mut proof = consistency(first - split, &leaves[split..], false);
                proof.push(root(&leaves[..split]));
                proof
            }
        }
    }

    #[test]
    fn matches_the_rfc_roots() {
        let hashes: Vec<[u8; 32]> = LEAVES
            .iter()
            .map(|leaf| leaf_hash(&hex::decode(leaf).unwrap()))
            .collect();

        for (count, expected) in ROOTS.iter().enumerate() {
            assert_eq!(
                root(&hashes[..=count]),
                hash_of(expected),
                "{} leaves",
                count + 1
            );
        }
    }

    #[test]
    fn verifies_every_inclusion_proof() {
        for size in 1..=20 {
            let leaves = entries(size);
            let tree_root = root(&leaves);

            for index in 0..size {
                let proof = path(index, &leaves);
                verify_inclusion(
                    &leaves[index],
                    index as u64,
                    size as u64,
                    &proof,
                    &tree_root,
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn rejects_bad_inclusion_proofs() {
        let leaves = entries(7);
        let tree_root = root(&leaves);
        let proof = path(3, &leaves);

        assert!(matches!(
            verify_inclusion(&leaves[4], 3, 7, &proof, &tree_root),
            Err(MerkleError::RootMismatch)
        ));
        assert!(matches!(
            verify_inclusion(&leaves[3], 2, 7, &proof, &tree_root),
            Err(MerkleError::RootMismatch)
        ));
        assert!(matches!(
            verify_inclusion(&leaves[3], 3, 7, &proof[1..], &tree_root),
            Err(MerkleError::ProofLength)
        ));
        assert!(matches!(
            verify_inclusion(
                &leaves[3],
                3,
                7,
                &[proof.clone(), vec![[0; 32]]].concat(),
                &tree_root
            ),
            Err(MerkleError::ProofLength)
        ));
        assert!(matches!(
            verify_inclusion(&leaves[3], 7, 7, &proof, &tree_root),
            Err(MerkleError::IndexOutOfRange { .. })
        ));
        assert!(matches!(
            verify_inclusion(&leaves[0], 0, 0, &[], &tree_root),
            Err(MerkleError::IndexOutOfRange { .. })
        ));
    }

    #[test]
    fn verifies_every_consistency_proof() {
        for second in 1..=20 {
            let leaves = entries(second);
            for first in 1..=second {
                let proof = consistency(first, &leaves, true);
                verify_consistency(
                    first as u64,
                    second as u64,
                    &root(&leaves[..first]),
                    &root(&leaves),
                    &proof,
                )
                .unwrap_or_else(|error| panic!("{first} to {second}: {error}"));
            }
        }
    }

    #[test]
    fn rejects_bad_consistency_proofs() {
        let leaves = entries(11);
        let proof = consistency(5, &leaves, true);
        let (first_root, second_root) = (root(&leaves[..5]), root(&leaves));

        assert!(matches!(
            verify_consistency(5, 11, &second_root, &first_root, &proof),
            Err(MerkleError::RootMismatch)
        ));
        assert!(matches!(
            verify_consistency(6, 11, &first_root, &second_root, &proof),
            Err(MerkleError::RootMismatch | MerkleError::ProofLength)
        ));
        assert!(matches!(
            verify_consistency(5, 11, &first_root, &second_root, &proof[1..]),
            Err(MerkleError::RootMismatch | MerkleError::ProofLength)
        ));
        assert!(matches!(
            verify_consistency(11, 5, &second_root, &first_root, &[]),
            Err(MerkleError::SizesNotOrdered { .. })
        ));
        assert!(matches!(
            verify_consistency(0, 5, &first_root, &first_root, &[]),
            Err(MerkleError::SizesNotOrdered { .. })
        ));
        assert!(matches!(
            verify_consistency(5, 5, &first_root, &second_root, &[]),
            Err(MerkleError::RootMismatch)
        ));
    }

    #[test]
    fn verifies_a_proof_from_the_live_log() {
        let text = include_str!("../fixtures/inclusion_proof.txt");
        let field = |name: &str| {
            text.lines()
                .filter_map(|line| line.strip_prefix(name))
                .map(|value| value.trim().to_string())
                .collect::<Vec<String>>()
        };
        let index: u64 = field("index ")[0].parse().unwrap();
        let size: u64 = field("size ")[0].parse().unwrap();
        let tree_root = hash_of(&field("root ")[0]);
        let proof: Vec<[u8; 32]> = field("path ").iter().map(|hash| hash_of(hash)).collect();
        let node = include_bytes!("../fixtures/release_node.bin");

        verify_inclusion(&leaf_hash(node), index, size, &proof, &tree_root).unwrap();

        let mut other = node.to_vec();
        other[5] ^= 1;
        assert!(verify_inclusion(&leaf_hash(&other), index, size, &proof, &tree_root).is_err());
    }
}
