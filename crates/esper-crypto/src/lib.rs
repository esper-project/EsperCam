//! Hashing, Merkle trees, seed tree, Ed25519 ephemeral key, signature verification.
#![forbid(unsafe_code)]

pub mod ephemeral;
pub mod error;
pub mod merkle;
pub mod seed_tree;
pub mod signature;

pub use ephemeral::EphemeralSigner;
pub use error::CryptoError;
pub use merkle::{
    branch_a, branch_b, compute_segment_root_from_leaves, leaf_hash, node_hash, perfect_tree_64,
    perfect_tree_slice, recompute_segment_root, recompute_segment_root_unredacted, rfc6962_tree_20,
    rfc6962_tree_hash, segment_root,
};
pub use seed_tree::{
    compute_covering_nodes, derive_all_salts, derive_disclosed_salts, derive_node_value,
    expand_children, verify_covering_set, USED_LEAVES,
};
pub use signature::{mldsa65_pubkey_from_seed, mldsa65_sign_with_seed, verify_signature};

/// Computes the domain-separated commitment hashed into `Anchor_TBS.metadata_hash`:
/// `SHA256("ESPER-v1-META" || canonical_cbor([session_id, diagnostics / null]))`.
pub fn compute_manifest_metadata_hash(
    session_id: &[u8; 16],
    diagnostics: Option<&std::collections::BTreeMap<String, String>>,
) -> Result<[u8; 32], CryptoError> {
    use esper_types::{CanonicalCbor, ManifestMetadataTbs, TAG_META};
    use sha2::{Digest, Sha256};

    let tbs = ManifestMetadataTbs {
        session_id: *session_id,
        diagnostics: diagnostics.cloned(),
    };
    let cbor = tbs
        .to_cbor()
        .map_err(|e| CryptoError::InvalidPublicKey(format!("Metadata CBOR encode failed: {e}")))?;
    let mut hasher = Sha256::new();
    hasher.update(TAG_META.as_bytes());
    hasher.update(&cbor);
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod metadata_tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn test_compute_manifest_metadata_hash_invariants() {
        let sid_a = [0x11; 16];
        let sid_b = [0x12; 16];

        let h_none_a = compute_manifest_metadata_hash(&sid_a, None).unwrap();
        let h_none_a2 = compute_manifest_metadata_hash(&sid_a, None).unwrap();
        assert_eq!(h_none_a, h_none_a2);

        let h_none_b = compute_manifest_metadata_hash(&sid_b, None).unwrap();
        assert_ne!(h_none_a, h_none_b);

        let empty = BTreeMap::new();
        let h_empty = compute_manifest_metadata_hash(&sid_a, Some(&empty)).unwrap();
        assert_ne!(h_none_a, h_empty);

        let mut d1 = BTreeMap::new();
        d1.insert("device_model".to_string(), "iPhone15,4".to_string());
        let h_d1 = compute_manifest_metadata_hash(&sid_a, Some(&d1)).unwrap();

        let mut d2 = BTreeMap::new();
        d2.insert("device_model".to_string(), "iPhone16,2".to_string());
        let h_d2 = compute_manifest_metadata_hash(&sid_a, Some(&d2)).unwrap();
        assert_ne!(h_d1, h_d2);

        let mut d3 = d1.clone();
        d3.insert("extra".to_string(), "1".to_string());
        let h_d3 = compute_manifest_metadata_hash(&sid_a, Some(&d3)).unwrap();
        assert_ne!(h_d1, h_d3);
    }
}
