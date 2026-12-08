//! Layer 1 Salted Merkle Tree operations (see docs/format/cddl/esper-v1.cddl).

use crate::error::CryptoError;
use sha2::{Digest, Sha256};

/// Leaf hash computation: `SHA-256(0x00 || salt || data)`.
pub fn leaf_hash(salt: &[u8; 16], data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(salt);
    hasher.update(data);
    hasher.finalize().into()
}

/// Internal node hash computation: `SHA-256(0x01 || left || right)`.
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Computes the root of a 64-leaf perfect binary tree (depth 6).
pub fn perfect_tree_64(leaves: &[[u8; 32]; 64]) -> [u8; 32] {
    let mut current = leaves.to_vec();
    while current.len() > 1 {
        let mut next = Vec::with_capacity(current.len() / 2);
        for [left, right] in current.as_chunks::<2>().0 {
            next.push(node_hash(left, right));
        }
        current = next;
    }
    current[0]
}

/// Computes the root of a perfect binary tree of any power-of-2 length.
pub fn perfect_tree_slice(leaves: &[[u8; 32]]) -> Result<[u8; 32], CryptoError> {
    if leaves.is_empty() || !leaves.len().is_power_of_two() {
        return Err(CryptoError::MerkleError(
            "Leaves count must be a non-zero power of 2 for a perfect binary tree".into(),
        ));
    }
    let mut current = leaves.to_vec();
    while current.len() > 1 {
        let mut next = Vec::with_capacity(current.len() / 2);
        for [left, right] in current.as_chunks::<2>().0 {
            next.push(node_hash(left, right));
        }
        current = next;
    }
    Ok(current[0])
}

/// Computes the Merkle Tree Hash according to RFC 6962 §2.1.
///
/// For a sequence of n leaves:
/// - If `n = 1`, `MTH(D[0]) = D[0]`
/// - If `n > 1`, let `k` be the largest power of 2 strictly less than `n`:
///   `MTH(D) = Node(MTH(D[0..k]), MTH(D[k..n]))`
pub fn rfc6962_tree_hash(leaves: &[[u8; 32]]) -> Result<[u8; 32], CryptoError> {
    if leaves.is_empty() {
        return Err(CryptoError::MerkleError(
            "Leaves slice cannot be empty".into(),
        ));
    }
    Ok(rfc6962_mth_inner(leaves))
}

fn rfc6962_mth_inner(leaves: &[[u8; 32]]) -> [u8; 32] {
    let n = leaves.len();
    if n == 1 {
        return leaves[0];
    }
    // Largest power of 2 strictly less than n
    let k = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
    let left = rfc6962_mth_inner(&leaves[..k]);
    let right = rfc6962_mth_inner(&leaves[k..]);
    node_hash(&left, &right)
}

/// Computes the root of the 20-leaf RFC 6962 tree for audio slices (Leaves 66..85).
/// Splits at k = 16 (largest power of 2 < 20).
pub fn rfc6962_tree_20(leaves: &[[u8; 32]; 20]) -> [u8; 32] {
    rfc6962_mth_inner(leaves)
}

/// Computes Branch B: `node_hash(video_root, audio_root)`.
pub fn branch_b(video_root: &[u8; 32], audio_root: &[u8; 32]) -> [u8; 32] {
    node_hash(video_root, audio_root)
}

/// Computes Branch A: `node_hash(leaf_0_hash, leaf_1_hash)`.
pub fn branch_a(leaf_0_hash: &[u8; 32], leaf_1_hash: &[u8; 32]) -> [u8; 32] {
    node_hash(leaf_0_hash, leaf_1_hash)
}

/// Computes Segment Root: `node_hash(branch_a, branch_b)`.
pub fn segment_root(branch_a: &[u8; 32], branch_b: &[u8; 32]) -> [u8; 32] {
    node_hash(branch_a, branch_b)
}

/// Computes the complete 86-leaf Segment Root from all 86 leaf hashes:
/// - Leaf 0: Context Scorecard
/// - Leaf 1: Raw Bytes
/// - Leaves 2..65: 64 Video Tiles (perfect tree)
/// - Leaves 66..85: 20 Audio Slices (RFC 6962 tree)
pub fn compute_segment_root_from_leaves(leaves: &[[u8; 32]; 86]) -> [u8; 32] {
    let b_a = branch_a(&leaves[0], &leaves[1]);
    let mut video_leaves = [[0u8; 32]; 64];
    video_leaves.copy_from_slice(&leaves[2..66]);
    let v_root = perfect_tree_64(&video_leaves);

    let mut audio_leaves = [[0u8; 32]; 20];
    audio_leaves.copy_from_slice(&leaves[66..86]);
    let a_root = rfc6962_tree_20(&audio_leaves);

    let b_b = branch_b(&v_root, &a_root);
    segment_root(&b_a, &b_b)
}

/// Recomputes Segment Root for an unredacted segment using disclosed `branch_b`
/// and leaf hashes 0 and 1.
pub fn recompute_segment_root_unredacted(
    leaf_0_hash: &[u8; 32],
    leaf_1_hash: &[u8; 32],
    branch_b_hash: &[u8; 32],
) -> [u8; 32] {
    let b_a = branch_a(leaf_0_hash, leaf_1_hash);
    segment_root(&b_a, branch_b_hash)
}

/// Recomputes Segment Root given leaf hashes for leaves 0 and 1, and either a known
/// `branch_b` or the full set of leaves 2..85.
pub fn recompute_segment_root(
    leaf_0_hash: &[u8; 32],
    leaf_1_hash: &[u8; 32],
    branch_b_opt: Option<&[u8; 32]>,
    leaves_2_to_85: Option<&[[u8; 32]; 84]>,
) -> Result<[u8; 32], CryptoError> {
    let b_a = branch_a(leaf_0_hash, leaf_1_hash);
    let b_b = if let Some(b) = branch_b_opt {
        *b
    } else if let Some(leaves) = leaves_2_to_85 {
        let mut video_leaves = [[0u8; 32]; 64];
        video_leaves.copy_from_slice(&leaves[0..64]);
        let v_root = perfect_tree_64(&video_leaves);

        let mut audio_leaves = [[0u8; 32]; 20];
        audio_leaves.copy_from_slice(&leaves[64..84]);
        let a_root = rfc6962_tree_20(&audio_leaves);

        branch_b(&v_root, &a_root)
    } else {
        return Err(CryptoError::MerkleError(
            "Neither branch_b nor leaves 2..85 were provided".into(),
        ));
    };

    Ok(segment_root(&b_a, &b_b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_leaf_and_node_hash() {
        let salt = [0x5au8; 16];
        let data = b"test payload";
        let h1 = leaf_hash(&salt, data);
        let h2 = leaf_hash(&salt, data);
        assert_eq!(h1, h2);

        // Different salt alters leaf hash
        let salt2 = [0x5bu8; 16];
        assert_ne!(h1, leaf_hash(&salt2, data));

        // Different data alters leaf hash
        assert_ne!(h1, leaf_hash(&salt, b"other payload"));

        // Domain separation between leaf and node
        let left = [0x01u8; 32];
        let right = [0x02u8; 32];
        let n = node_hash(&left, &right);
        assert_ne!(n, leaf_hash(&[0u8; 16], &[]));
    }

    #[test]
    fn test_perfect_tree_64() {
        let leaves = [[0x11u8; 32]; 64];
        let root = perfect_tree_64(&leaves);
        let slice_root = perfect_tree_slice(&leaves).unwrap();
        assert_eq!(root, slice_root);
    }

    #[test]
    fn test_rfc6962_tree_20() {
        let leaves = [[0x22u8; 32]; 20];
        let root = rfc6962_tree_20(&leaves);
        let mth = rfc6962_tree_hash(&leaves).unwrap();
        assert_eq!(root, mth);
    }

    #[test]
    fn test_segment_root_recompute() {
        let all_leaves = [[0x33u8; 32]; 86];
        let full_root = compute_segment_root_from_leaves(&all_leaves);

        let mut video_leaves = [[0u8; 32]; 64];
        video_leaves.copy_from_slice(&all_leaves[2..66]);
        let v_root = perfect_tree_64(&video_leaves);

        let mut audio_leaves = [[0u8; 32]; 20];
        audio_leaves.copy_from_slice(&all_leaves[66..86]);
        let a_root = rfc6962_tree_20(&audio_leaves);
        let b_b = branch_b(&v_root, &a_root);

        let fast_root = recompute_segment_root_unredacted(&all_leaves[0], &all_leaves[1], &b_b);
        assert_eq!(full_root, fast_root);
    }
}
