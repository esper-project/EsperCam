//! GGM 7-level Seed Tree for Salt Derivation (see docs/format/cddl/esper-v1.cddl).

use crate::error::CryptoError;
use esper_types::{PuncturedNode, TAG_SALT};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

use zeroize::{Zeroize, Zeroizing};

const TREE_DEPTH: u8 = 7;
const TOTAL_LEAVES: usize = 128; // 2^7
pub const USED_LEAVES: usize = 86; // Leaves 0..85

/// Computes RFC 2104 HMAC-SHA256 for a 16-byte key and `TAG_SALT || suffix`, truncated to 16 bytes.
fn hmac_sha256_salt_child(parent: &[u8; 16], suffix: u8) -> [u8; 16] {
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..16 {
        ipad[i] ^= parent[i];
        opad[i] ^= parent[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(TAG_SALT.as_bytes());
    inner.update([suffix]);
    let mut inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_digest);
    let mut full = outer.finalize();
    inner_digest.zeroize();

    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    full.zeroize();
    out
}

/// Expands a parent node into its left and right children using HMAC-SHA256:
/// - left child: `HMAC-SHA256(key = parent, "ESPER-SALT" || 0x00)[0..16]`
/// - right child: `HMAC-SHA256(key = parent, "ESPER-SALT" || 0x01)[0..16]`
pub fn expand_children(parent: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    let left = hmac_sha256_salt_child(parent, 0x00);
    let right = hmac_sha256_salt_child(parent, 0x01);
    (left, right)
}

/// Derives all 86 salts from a 16-byte root seed by fully expanding the 7-level GGM tree.
pub fn derive_all_salts(root_seed: &[u8; 16]) -> [[u8; 16]; USED_LEAVES] {
    let mut current_level = vec![*root_seed];

    for _ in 0..TREE_DEPTH {
        let mut next_level = Vec::with_capacity(current_level.len() * 2);
        for node in &current_level {
            let (left, right) = expand_children(node);
            next_level.push(left);
            next_level.push(right);
        }
        current_level.zeroize();
        current_level = next_level;
    }

    assert_eq!(current_level.len(), TOTAL_LEAVES);
    let mut salts = [[0u8; 16]; USED_LEAVES];
    salts.copy_from_slice(&current_level[..USED_LEAVES]);
    current_level.zeroize();
    salts
}

/// Helper function to evaluate the value of any node at `(depth, index)` given the root seed.
pub fn derive_node_value(
    root_seed: &[u8; 16],
    depth: u8,
    index: u32,
) -> Result<[u8; 16], CryptoError> {
    if depth > TREE_DEPTH {
        return Err(CryptoError::SeedTreeError(format!(
            "Depth {depth} exceeds max tree depth {TREE_DEPTH}"
        )));
    }
    let max_idx = 1u32 << depth;
    if index >= max_idx {
        return Err(CryptoError::SeedTreeError(format!(
            "Index {index} out of range for depth {depth} (max {max_idx})"
        )));
    }

    let mut current = Zeroizing::new(*root_seed);
    for d in (0..depth).rev() {
        let bit = (index >> d) & 1;
        let (mut left, mut right) = expand_children(&current);
        *current = if bit == 0 { left } else { right };
        left.zeroize();
        right.zeroize();
    }
    Ok(*current)
}

/// Computes the minimal covering node set in the 7-level GGM tree for `{0..85} \ R`,
/// where `redacted` specifies the redacted leaf indices $R$.
pub fn compute_covering_nodes(root_seed: &[u8; 16], redacted: &[u8]) -> Vec<PuncturedNode> {
    let redacted_set: HashSet<u8> = redacted.iter().copied().collect();
    let mut covering = Vec::new();
    find_covering_recursive(root_seed, 0, 0, &redacted_set, &mut covering);
    covering
}

fn find_covering_recursive(
    current_val: &[u8; 16],
    depth: u8,
    index: u32,
    redacted_set: &HashSet<u8>,
    covering: &mut Vec<PuncturedNode>,
) {
    let leaves_under = 1u32 << (TREE_DEPTH - depth);
    let start_leaf = index * leaves_under;
    let end_leaf = start_leaf + leaves_under - 1;

    // Check if any leaf in this subtree is in the redacted set
    let has_redacted = (start_leaf..=end_leaf).any(|l| l < 86 && redacted_set.contains(&(l as u8)));

    if has_redacted {
        if depth < TREE_DEPTH {
            // Split into left and right child
            let (mut left_val, mut right_val) = expand_children(current_val);
            find_covering_recursive(&left_val, depth + 1, index * 2, redacted_set, covering);
            find_covering_recursive(&right_val, depth + 1, index * 2 + 1, redacted_set, covering);
            left_val.zeroize();
            right_val.zeroize();
        }
        // If depth == TREE_DEPTH and has_redacted, this leaf is redacted; omit it.
    } else {
        // No redacted leaves in this subtree.
        // Only include if at least one leaf in this subtree is in the valid set (0..85).
        if start_leaf < 86 {
            covering.push(PuncturedNode::new(depth, index, *current_val));
        }
    }
}

/// Re-derives all disclosed salts from a set of punctured covering nodes.
///
/// Returns a map of `leaf_index -> salt_16b` for all derivable leaves in 0..85.
pub fn derive_disclosed_salts(
    covering_nodes: &[PuncturedNode],
) -> Result<HashMap<u8, [u8; 16]>, CryptoError> {
    if covering_nodes.len() > USED_LEAVES {
        return Err(CryptoError::SeedTreeError(format!(
            "Covering node count {} exceeds maximum {USED_LEAVES}",
            covering_nodes.len()
        )));
    }

    let mut disclosed = HashMap::new();

    for node in covering_nodes {
        if node.depth > TREE_DEPTH {
            return Err(CryptoError::SeedTreeError(format!(
                "Node depth {} exceeds max depth {TREE_DEPTH}",
                node.depth
            )));
        }
        let max_idx = 1u32 << node.depth;
        if node.index >= max_idx {
            return Err(CryptoError::SeedTreeError(format!(
                "Node index {} out of range for depth {}",
                node.index, node.depth
            )));
        }

        let leaves_under = 1u32 << (TREE_DEPTH - node.depth);
        let start_leaf = node.index * leaves_under;
        if start_leaf >= USED_LEAVES as u32 {
            return Err(CryptoError::SeedTreeError(format!(
                "Covering node at depth {}, index {} addresses only padding leaves (start_leaf={start_leaf})",
                node.depth, node.index
            )));
        }

        // Expand this node down to depth 7
        let mut current_level = vec![(node.depth, node.index, node.value)];
        while let Some(&(d, _, _)) = current_level.first() {
            if d == TREE_DEPTH {
                break;
            }
            let mut next_level = Vec::with_capacity(current_level.len() * 2);
            for (curr_depth, curr_idx, mut curr_val) in current_level {
                let (left, right) = expand_children(&curr_val);
                curr_val.zeroize();
                next_level.push((curr_depth + 1, curr_idx * 2, left));
                next_level.push((curr_depth + 1, curr_idx * 2 + 1, right));
            }
            current_level = next_level;
        }

        for (_, leaf_idx, mut leaf_val) in current_level {
            if leaf_idx < 86 {
                let idx_u8 = leaf_idx as u8;
                if disclosed.insert(idx_u8, leaf_val).is_some() {
                    leaf_val.zeroize();
                    return Err(CryptoError::SeedTreeError(format!(
                        "Overlapping or duplicate derivation for leaf {idx_u8}"
                    )));
                }
            } else {
                leaf_val.zeroize();
            }
        }
    }

    Ok(disclosed)
}

/// Verifies that:
/// 1. No leaf in `redacted` is in the derived salts.
/// 2. Every leaf in `{0..85} \ redacted` IS derived and matches `expected_salts`.
pub fn verify_covering_set(
    covering_nodes: &[PuncturedNode],
    redacted: &[u8],
    expected_salts: &[[u8; 16]; USED_LEAVES],
) -> Result<(), CryptoError> {
    let derived = derive_disclosed_salts(covering_nodes)?;
    let redacted_set: HashSet<u8> = redacted.iter().copied().collect();

    // 1. Assert no redacted leaf was derived
    for &r in &redacted_set {
        if derived.contains_key(&r) {
            return Err(CryptoError::SeedTreeError(format!(
                "Redacted leaf {r} was derived from covering node set!"
            )));
        }
    }

    // 2. Assert every non-redacted leaf in 0..85 was derived and matches expected salt
    for i in 0..86u8 {
        if !redacted_set.contains(&i) {
            let derived_salt = derived.get(&i).ok_or_else(|| {
                CryptoError::SeedTreeError(format!(
                    "Non-redacted leaf {i} missing from derived salts"
                ))
            })?;
            if derived_salt != &expected_salts[i as usize] {
                return Err(CryptoError::SeedTreeError(format!(
                    "Derived salt for leaf {i} does not match expected salt"
                )));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_all_salts_deterministic() {
        let seed = [0x42u8; 16];
        let salts1 = derive_all_salts(&seed);
        let salts2 = derive_all_salts(&seed);
        assert_eq!(salts1, salts2);
        assert_ne!(salts1[0], salts1[1]);
    }

    #[test]
    fn test_covering_set_single_redaction() {
        let seed = [0x12u8; 16];
        let all_salts = derive_all_salts(&seed);

        let redacted = vec![0u8];
        let cover = compute_covering_nodes(&seed, &redacted);
        assert!(cover.len() <= 7);

        // Verify that leaf 0 is not in derived salts, but 1..85 are
        verify_covering_set(&cover, &redacted, &all_salts).unwrap();
    }

    #[test]
    fn test_covering_set_multiple_redactions() {
        let seed = [0x99u8; 16];
        let all_salts = derive_all_salts(&seed);

        let redacted = vec![1, 13, 67, 85];
        let cover = compute_covering_nodes(&seed, &redacted);

        verify_covering_set(&cover, &redacted, &all_salts).unwrap();
    }

    #[test]
    fn test_expand_children_matches_hmac_crate() {
        use hmac::{Hmac, Mac};
        type HmacSha256 = Hmac<Sha256>;

        let parent = [0xA5u8; 16];
        let (left, right) = expand_children(&parent);

        let mut l_mac = HmacSha256::new_from_slice(&parent).unwrap();
        l_mac.update(TAG_SALT.as_bytes());
        l_mac.update(&[0x00]);
        assert_eq!(&left[..], &l_mac.finalize().into_bytes()[..16]);

        let mut r_mac = HmacSha256::new_from_slice(&parent).unwrap();
        r_mac.update(TAG_SALT.as_bytes());
        r_mac.update(&[0x01]);
        assert_eq!(&right[..], &r_mac.finalize().into_bytes()[..16]);
    }

    #[test]
    fn test_derive_disclosed_salts_rejects_excessive_duplicates_overlap_and_padding() {
        let seed = [0x42u8; 16];

        // 1. Excessive covering node count (> 86) must fail before expansion
        let too_many = vec![PuncturedNode::new(0, 0, seed); USED_LEAVES + 1];
        assert!(derive_disclosed_salts(&too_many).is_err());

        // 2. Duplicate identical root nodes must be rejected (DoS mitigation)
        let dup_roots = vec![
            PuncturedNode::new(0, 0, seed),
            PuncturedNode::new(0, 0, seed),
        ];
        assert!(derive_disclosed_salts(&dup_roots).is_err());

        // 3. Overlapping subtrees (depth 0 + child at depth 1) must be rejected
        let (left_child, _) = expand_children(&seed);
        let overlapping = vec![
            PuncturedNode::new(0, 0, seed),
            PuncturedNode::new(1, 0, left_child),
        ];
        assert!(derive_disclosed_salts(&overlapping).is_err());

        // 4. Padding-only subtree (leaf index 86 at depth 7) must be rejected
        let padding_node = vec![PuncturedNode::new(7, 86, [0x11u8; 16])];
        assert!(derive_disclosed_salts(&padding_node).is_err());
    }
}
