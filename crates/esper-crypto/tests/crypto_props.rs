//! Property tests and integration tests for esper-crypto.

use esper_crypto::*;
use esper_types::*;
use proptest::prelude::*;

proptest! {
    #[test]
    fn proptest_merkle_single_bit_flip_changes_root(
        leaves in proptest::collection::vec(proptest::array::uniform32(any::<u8>()), 86..=86),
        leaf_to_flip in 0usize..86,
        byte_to_flip in 0usize..32,
        bit_to_flip in 0u8..8,
    ) {
        let mut original_leaves = [[0u8; 32]; 86];
        original_leaves.copy_from_slice(&leaves[..86]);
        let root1 = compute_segment_root_from_leaves(&original_leaves);

        let mut flipped_leaves = original_leaves;
        flipped_leaves[leaf_to_flip][byte_to_flip] ^= 1 << bit_to_flip;
        let root2 = compute_segment_root_from_leaves(&flipped_leaves);

        prop_assert_ne!(root1, root2);
    }

    #[test]
    fn proptest_seed_tree_covering_set(
        seed in proptest::array::uniform16(any::<u8>()),
        redacted_indices in proptest::collection::vec(0u8..86, 0..15),
    ) {
        let all_salts = derive_all_salts(&seed);
        let cover = compute_covering_nodes(&seed, &redacted_indices);

        // Verify covering nodes property
        verify_covering_set(&cover, &redacted_indices, &all_salts).unwrap();
    }

    #[test]
    fn proptest_ephemeral_signature_roundtrip(
        chain_i in proptest::array::uniform32(any::<u8>()),
    ) {
        let signer = EphemeralSigner::generate();
        let pubkey = signer.pubkey();
        let sig = signer.sign_segment(&chain_i);

        let mut msg = Vec::new();
        msg.extend_from_slice(TAG_SEG.as_bytes());
        msg.extend_from_slice(&chain_i);

        let res = verify_signature(SIG_FORMAT_ED25519, &pubkey, &msg, &sig);
        prop_assert!(res.is_ok());

        // Tampering with message fails
        let mut tampered_msg = msg.clone();
        tampered_msg[0] ^= 0x01;
        let tampered_res = verify_signature(SIG_FORMAT_ED25519, &pubkey, &tampered_msg, &sig);
        prop_assert!(tampered_res.is_err());
    }
}
