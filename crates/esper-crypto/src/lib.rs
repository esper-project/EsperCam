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
