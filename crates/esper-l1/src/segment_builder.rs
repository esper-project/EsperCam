//! Segment commitment and disclosure builder (L1-01; see docs/format/cddl/esper-v1.cddl).
//!
//! Takes seed, scorecard bytes, segment bytes (streaming or slice), 64 tile digests,
//! and 20 audio slices. Computes all 86 leaf hashes, Grid Root, Audio Root, Branch A,
//! Branch B, Segment Root, L1ToL2Commit, and SegmentL1Disclosure.

use crate::error::SegmentBuilderError;
use esper_crypto::{
    branch_a, branch_b, derive_all_salts, leaf_hash, perfect_tree_64, rfc6962_tree_20, segment_root,
};
use esper_types::{DkTable, L1ToL2Commit, SaltDisclosure, SegmentL1Disclosure, MEDIA_TYPE_VIDEO};
use sha2::{Digest, Sha256};

/// Number of tiles in the 8x8 video grid (Leaves 2..65).
pub const NUM_TILES: usize = 64;

/// Number of 50ms audio slices per 1-second segment (Leaves 66..85).
pub const NUM_AUDIO_SLICES: usize = 20;

/// Total number of leaves in the Segment Merkle Tree.
pub const TOTAL_LEAVES: usize = 86;

/// Output of the SegmentBuilder containing the L1-to-L2 commit, L1 disclosure,
/// intermediate Merkle branches, and all 86 leaf hashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentCommitment {
    pub commit: L1ToL2Commit,
    pub disclosure: SegmentL1Disclosure,
    pub branch_a: [u8; 32],
    pub branch_b: [u8; 32],
    pub leaves: Box<[[u8; 32]; TOTAL_LEAVES]>,
}

impl SegmentCommitment {
    pub fn commit(&self) -> &L1ToL2Commit {
        &self.commit
    }

    pub fn disclosure(&self) -> &SegmentL1Disclosure {
        &self.disclosure
    }

    pub fn segment_root(&self) -> [u8; 32] {
        self.commit.segment_root
    }

    pub fn commit_bytes(&self) -> [u8; 36] {
        self.commit.commit_bytes
    }
}

/// Builder for constructing Layer 1 segment commitments and disclosures.
///
/// Supports streaming Leaf 1 bytes in chunks to avoid buffering large media segments in memory.
pub struct SegmentBuilder {
    segment_index: u32,
    seed: [u8; 16],
    salts: [[u8; 16]; TOTAL_LEAVES],
    scorecard_bytes: Option<Vec<u8>>,
    leaf1_hasher: Sha256,
    tile_digests: Option<[[u8; 24]; NUM_TILES]>,
    audio_slices: Option<[Vec<u8>; NUM_AUDIO_SLICES]>,
    media_type: u32,
}

impl SegmentBuilder {
    /// Creates a new SegmentBuilder for the given `segment_index` and 16-byte root `seed`.
    /// Immediately expands the seed tree into all 86 salts and prepares the Leaf 1 hasher.
    pub fn new(segment_index: u32, seed: [u8; 16]) -> Self {
        let salts = derive_all_salts(&seed);
        let mut leaf1_hasher = Sha256::new();
        // Domain separation: 0x00 || salt_1
        leaf1_hasher.update([0x00]);
        leaf1_hasher.update(salts[1]);

        Self {
            segment_index,
            seed,
            salts,
            scorecard_bytes: None,
            leaf1_hasher,
            tile_digests: None,
            audio_slices: None,
            media_type: MEDIA_TYPE_VIDEO,
        }
    }

    /// Sets the deterministic CBOR bytes of the Context Scorecard (Leaf 0).
    pub fn with_scorecard(mut self, scorecard_bytes: Vec<u8>) -> Self {
        self.scorecard_bytes = Some(scorecard_bytes);
        self
    }

    /// Appends a chunk of raw media segment bytes (for Leaf 1 incremental hashing).
    pub fn update_segment_bytes(&mut self, chunk: &[u8]) {
        self.leaf1_hasher.update(chunk);
    }

    /// Sets the entire raw media segment bytes (Leaf 1) at once.
    pub fn with_segment_bytes(mut self, segment_bytes: &[u8]) -> Self {
        self.update_segment_bytes(segment_bytes);
        self
    }

    /// Sets the 64 tile digests (Leaves 2..65).
    pub fn with_tile_digests(mut self, tile_digests: [[u8; 24]; NUM_TILES]) -> Self {
        self.tile_digests = Some(tile_digests);
        self
    }

    /// Sets the 20 audio slices (Leaves 66..85).
    pub fn with_audio_slices(mut self, audio_slices: [Vec<u8>; NUM_AUDIO_SLICES]) -> Self {
        self.audio_slices = Some(audio_slices);
        self
    }

    /// Sets custom media type in DkTable (defaults to `MEDIA_TYPE_VIDEO`).
    pub fn with_media_type(mut self, media_type: u32) -> Self {
        self.media_type = media_type;
        self
    }

    /// Computes all Merkle leaves, branches, root, L1ToL2Commit, and SegmentL1Disclosure.
    pub fn build(self) -> Result<SegmentCommitment, SegmentBuilderError> {
        let scorecard_bytes = self
            .scorecard_bytes
            .ok_or(SegmentBuilderError::MissingScorecard)?;

        let tile_digests = self.tile_digests.unwrap_or([[0u8; 24]; NUM_TILES]);
        let audio_slices = self.audio_slices.unwrap_or_default();

        let mut leaves = Box::new([[0u8; 32]; TOTAL_LEAVES]);

        // Leaf 0: Context Scorecard
        leaves[0] = leaf_hash(&self.salts[0], &scorecard_bytes);

        // Leaf 1: Raw segment bytes (finalized from incremental hasher)
        leaves[1] = self.leaf1_hasher.finalize().into();

        // Leaves 2..65: 64 Tile Digests
        let mut leaf_tiles = [[0u8; 32]; NUM_TILES];
        for k in 0..NUM_TILES {
            let leaf_idx = k + 2;
            let lh = leaf_hash(&self.salts[leaf_idx], &tile_digests[k]);
            leaf_tiles[k] = lh;
            leaves[leaf_idx] = lh;
        }

        // Leaves 66..85: 20 Audio Slices
        let mut leaf_audio = [[0u8; 32]; NUM_AUDIO_SLICES];
        for m in 0..NUM_AUDIO_SLICES {
            let leaf_idx = m + 66;
            let lh = leaf_hash(&self.salts[leaf_idx], &audio_slices[m]);
            leaf_audio[m] = lh;
            leaves[leaf_idx] = lh;
        }

        // Merkle tree aggregation
        let grid_root = perfect_tree_64(&leaf_tiles);
        let audio_root = rfc6962_tree_20(&leaf_audio);
        let b_b = branch_b(&grid_root, &audio_root);
        let b_a = branch_a(&leaves[0], &leaves[1]);
        let seg_root = segment_root(&b_a, &b_b);

        // Handoff commit to L2
        let commit = L1ToL2Commit::new(self.segment_index, seg_root);

        // Disclosed D_k table
        let dk_table = DkTable {
            media_type: self.media_type,
            tiles: tile_digests.iter().map(|d| d.to_vec()).collect(),
        };

        let disclosure = SegmentL1Disclosure {
            segment_index: self.segment_index as u64,
            salt_disclosure: SaltDisclosure::unredacted(self.seed),
            scorecard: scorecard_bytes,
            branch_b: Some(b_b),
            dk_table: Some(dk_table),
        };

        Ok(SegmentCommitment {
            commit,
            disclosure,
            branch_a: b_a,
            branch_b: b_b,
            leaves,
        })
    }
}

/// Convenience function to build a complete segment commitment in one call.
pub fn build_segment(
    segment_index: u32,
    seed: [u8; 16],
    scorecard_bytes: Vec<u8>,
    segment_bytes: &[u8],
    tile_digests: &[[u8; 24]; NUM_TILES],
    audio_slices: &[Vec<u8>; NUM_AUDIO_SLICES],
) -> Result<SegmentCommitment, SegmentBuilderError> {
    SegmentBuilder::new(segment_index, seed)
        .with_scorecard(scorecard_bytes)
        .with_segment_bytes(segment_bytes)
        .with_tile_digests(*tile_digests)
        .with_audio_slices(audio_slices.clone())
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use esper_crypto::{compute_segment_root_from_leaves, recompute_segment_root_unredacted};

    #[test]
    fn test_segment_builder_deterministic_and_valid() {
        let seed = [0x42u8; 16];
        let segment_index = 7u32;
        let scorecard_bytes = vec![0xa1, 0x01, 0x02]; // dummy cbor
        let segment_bytes = b"fMP4 moof + mdat segment data bytes...";
        let tile_digests = [[0x5au8; 24]; NUM_TILES];
        let mut audio_slices: [Vec<u8>; NUM_AUDIO_SLICES] = Default::default();
        for (i, slice) in audio_slices.iter_mut().enumerate() {
            slice.extend_from_slice(&(i as u32).to_be_bytes());
            slice.extend_from_slice(b"audio payload");
        }

        let res1 = build_segment(
            segment_index,
            seed,
            scorecard_bytes.clone(),
            segment_bytes,
            &tile_digests,
            &audio_slices,
        )
        .unwrap();

        let res2 = build_segment(
            segment_index,
            seed,
            scorecard_bytes.clone(),
            segment_bytes,
            &tile_digests,
            &audio_slices,
        )
        .unwrap();

        // Exact determinism
        assert_eq!(res1, res2);
        assert_eq!(res1.commit.segment_index, segment_index);
        assert_eq!(res1.commit_bytes()[0..4], segment_index.to_be_bytes());
        assert_eq!(res1.commit_bytes()[4..36], res1.segment_root());

        // Fast unredacted verification matches Segment_Root
        let fast_root = recompute_segment_root_unredacted(
            &res1.leaves[0],
            &res1.leaves[1],
            &res1.disclosure.branch_b.unwrap(),
        );
        assert_eq!(fast_root, res1.segment_root());

        // Full 86-leaf Merkle root computation matches Segment_Root
        let full_root = compute_segment_root_from_leaves(&res1.leaves);
        assert_eq!(full_root, res1.segment_root());

        // Disclosure fields
        assert_eq!(res1.disclosure.segment_index, segment_index as u64);
        assert_eq!(res1.disclosure.salt_disclosure.seed, Some(seed));
        assert!(res1.disclosure.salt_disclosure.punctured_nodes.is_none());
        assert_eq!(res1.disclosure.scorecard, scorecard_bytes);
        assert_eq!(
            res1.disclosure.dk_table.as_ref().unwrap().tiles.len(),
            NUM_TILES
        );
    }

    #[test]
    fn test_streaming_leaf1_chunks_equivalence() {
        let seed = [0x88u8; 16];
        let segment_index = 0u32;
        let scorecard_bytes = vec![0x10, 0x20];
        let tile_digests = [[0x12u8; 24]; NUM_TILES];
        let audio_slices = crate::audio_slicer::empty_audio_slices();

        let full_data = b"This is a longer media segment buffer that we can feed in multiple chunks to test incremental hashing!";

        // All at once
        let single_shot = SegmentBuilder::new(segment_index, seed)
            .with_scorecard(scorecard_bytes.clone())
            .with_segment_bytes(full_data)
            .with_tile_digests(tile_digests)
            .with_audio_slices(audio_slices.clone())
            .build()
            .unwrap();

        // Streamed in chunks
        let mut streamed_builder = SegmentBuilder::new(segment_index, seed)
            .with_scorecard(scorecard_bytes)
            .with_tile_digests(tile_digests)
            .with_audio_slices(audio_slices);

        streamed_builder.update_segment_bytes(&full_data[..20]);
        streamed_builder.update_segment_bytes(&full_data[20..50]);
        streamed_builder.update_segment_bytes(&full_data[50..]);

        let streamed = streamed_builder.build().unwrap();

        assert_eq!(single_shot.leaves[1], streamed.leaves[1]);
        assert_eq!(single_shot.branch_a, streamed.branch_a);
        assert_eq!(single_shot.segment_root(), streamed.segment_root());
        assert_eq!(single_shot.commit, streamed.commit);
    }

    #[test]
    fn test_missing_scorecard_error() {
        let builder = SegmentBuilder::new(0, [0u8; 16]);
        let err = builder.build().unwrap_err();
        assert!(matches!(err, SegmentBuilderError::MissingScorecard));
    }
}
