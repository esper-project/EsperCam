//! Dedicated Photo Segment Builder (L1-06, JPG-02; see docs/format/cddl/esper-v1.cddl).
//!
//! Produces the 86-leaf Merkle tree for still photo captures:
//! - Leaf 0: CBOR physical context scorecard
//! - Leaf 1: Exact stripped JPEG bytes (APP11 markers removed)
//! - Leaves 2..65: 64 × 32-byte quantized DCT tile digests (D_k)
//! - Leaves 66..85: 20 empty byte strings ("") for photo captures

use crate::error::SegmentBuilderError;
use crate::segment_builder::{SegmentCommitment, NUM_TILES, TOTAL_LEAVES};
use esper_crypto::{derive_all_salts, leaf_hash, node_hash, perfect_tree_64, rfc6962_tree_20};
use esper_types::{DkTable, L1ToL2Commit, SaltDisclosure, SegmentL1Disclosure, MEDIA_TYPE_JPEG};
use sha2::{Digest, Sha256};

/// Builder for constructing still photo Layer 1 commitments and disclosures.
pub struct PhotoSegmentBuilder {
    segment_index: u32,
    seed: [u8; 16],
    salts: [[u8; 16]; TOTAL_LEAVES],
    scorecard_bytes: Option<Vec<u8>>,
    leaf1_hasher: Sha256,
    tile_digests: Option<[[u8; 32]; NUM_TILES]>,
}

impl PhotoSegmentBuilder {
    /// Create a new PhotoSegmentBuilder for photo capture (defaults to segment_index = 1).
    pub fn new(seed: [u8; 16]) -> Self {
        let salts = derive_all_salts(&seed);
        let mut leaf1_hasher = Sha256::new();
        // Domain separation byte 0x00 + 16-byte salt for Leaf 1
        leaf1_hasher.update([0x00]);
        leaf1_hasher.update(salts[1]);

        Self {
            segment_index: 1,
            seed,
            salts,
            scorecard_bytes: None,
            leaf1_hasher,
            tile_digests: None,
        }
    }

    /// Set explicit segment index (defaults to 1).
    pub fn with_segment_index(mut self, segment_index: u32) -> Self {
        self.segment_index = segment_index;
        self
    }

    /// Attach deterministic CBOR scorecard bytes for Leaf 0.
    pub fn with_scorecard(mut self, scorecard_bytes: Vec<u8>) -> Self {
        self.scorecard_bytes = Some(scorecard_bytes);
        self
    }

    /// Feed stripped JPEG bytes (or streaming chunk) for Leaf 1.
    pub fn update_stripped_jpeg(&mut self, chunk: &[u8]) {
        self.leaf1_hasher.update(chunk);
    }

    /// Convenience method to provide all stripped JPEG bytes at once.
    pub fn with_stripped_jpeg(mut self, stripped_jpeg: &[u8]) -> Self {
        self.update_stripped_jpeg(stripped_jpeg);
        self
    }

    /// Attach 64 × 32-byte DCT tile digests (D_k) for Leaves 2..65.
    pub fn with_tile_digests(mut self, digests: [[u8; 32]; NUM_TILES]) -> Self {
        self.tile_digests = Some(digests);
        self
    }

    /// Assemble the 86-leaf Segment Merkle Tree and return SegmentCommitment.
    pub fn build(self) -> Result<SegmentCommitment, SegmentBuilderError> {
        let scorecard_bytes = self
            .scorecard_bytes
            .ok_or(SegmentBuilderError::MissingScorecard)?;
        let tile_digests = self
            .tile_digests
            .ok_or(SegmentBuilderError::MissingTileDigests)?;

        let mut leaves = Box::new([[0u8; 32]; TOTAL_LEAVES]);

        // Leaf 0: Scorecard
        leaves[0] = leaf_hash(&self.salts[0], &scorecard_bytes);

        // Leaf 1: Canonical Stripped JPEG bytes
        leaves[1] = self.leaf1_hasher.finalize().into();

        // Leaves 2..65: 64 x 32-byte DCT digests
        for k in 0..NUM_TILES {
            leaves[k + 2] = leaf_hash(&self.salts[k + 2], &tile_digests[k]);
        }

        // Leaves 66..85: 20 empty audio slices for photo mode
        for m in 0..20 {
            leaves[m + 66] = leaf_hash(&self.salts[m + 66], b"");
        }

        // Grid Root (perfect balanced binary tree of 64 leaves)
        let grid_leaves: [[u8; 32]; 64] = std::array::from_fn(|i| leaves[i + 2]);
        let grid_root = perfect_tree_64(&grid_leaves);

        // Audio Root (RFC 6962 tree of 20 empty leaves)
        let audio_leaves: [[u8; 32]; 20] = std::array::from_fn(|i| leaves[i + 66]);
        let audio_root = rfc6962_tree_20(&audio_leaves);

        // Branch A = Node(Leaf_0, Leaf_1)
        let branch_a = node_hash(&leaves[0], &leaves[1]);

        // Branch B = Node(Grid_Root, Audio_Root)
        let branch_b = node_hash(&grid_root, &audio_root);

        // Segment Root = Node(Branch_A, Branch_B)
        let segment_root = node_hash(&branch_a, &branch_b);

        // L1ToL2Commit (36 bytes: segment_index || segment_root)
        let commit = L1ToL2Commit::new(self.segment_index, segment_root);

        // SegmentL1Disclosure
        let dk_table = DkTable {
            media_type: MEDIA_TYPE_JPEG,
            tiles: tile_digests.iter().map(|d| d.to_vec()).collect(),
        };

        let disclosure = SegmentL1Disclosure {
            segment_index: self.segment_index as u64,
            salt_disclosure: SaltDisclosure::unredacted(self.seed),
            scorecard: scorecard_bytes,
            branch_b: Some(branch_b),
            dk_table: Some(dk_table),
        };

        Ok(SegmentCommitment {
            commit,
            disclosure,
            branch_a,
            branch_b,
            leaves,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_photo_segment_builder_merkle_tree() {
        let seed = [0x55u8; 16];
        let scorecard = vec![0xA1, 0x00, 0x01]; // minimal CBOR
        let stripped_jpeg = vec![0xFF, 0xD8, 0x11, 0x22, 0x33, 0xFF, 0xD9];
        let mut digests = [[0u8; 32]; 64];
        for (i, d) in digests.iter_mut().enumerate() {
            d[0] = (i + 1) as u8;
        }

        let commitment = PhotoSegmentBuilder::new(seed)
            .with_scorecard(scorecard.clone())
            .with_stripped_jpeg(&stripped_jpeg)
            .with_tile_digests(digests)
            .build()
            .expect("Failed to build photo segment");

        assert_eq!(commitment.commit().segment_index, 1);
        assert_ne!(commitment.segment_root(), [0u8; 32]);

        // Verify Branch_A and Branch_B composition
        let recomputed_root = node_hash(&commitment.branch_a, &commitment.branch_b);
        assert_eq!(commitment.segment_root(), recomputed_root);

        // Verify disclosure
        assert_eq!(commitment.disclosure.scorecard, scorecard);
        assert_eq!(commitment.disclosure.branch_b, Some(commitment.branch_b));
        let dk = commitment.disclosure.dk_table.as_ref().unwrap();
        assert_eq!(dk.media_type, MEDIA_TYPE_JPEG);
        assert_eq!(dk.tiles.len(), 64);
        assert_eq!(dk.tiles[0].len(), 32);
    }
}
