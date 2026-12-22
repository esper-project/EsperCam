//! Seed-tree puncturing and manifest rewriting.

use crate::error::RedactionError;
use crate::plan::TileId;
use esper_crypto::{
    compute_covering_nodes, derive_all_salts, leaf_hash, node_hash, perfect_tree_64,
    rfc6962_tree_20,
};
use esper_types::{EsperManifest, RedactedLeafEntry, SaltDisclosure};
use std::collections::HashSet;
use zeroize::{Zeroize, Zeroizing};

/// Punctures the 7-level GGM seed tree for a specified segment and rewrites the manifest.
///
/// Steps:
/// 1. Verifies the segment has an unpunctured root seed and is present in disclosures.
/// 2. Compiles the full set of redacted leaves (Leaf 1, redacted tile leaves 2..65, redacted audio leaves 66..85).
/// 3. Computes pre-redaction leaf hashes for all redacted leaves and appends them to `manifest.redacted_leaves`.
/// 4. Punctures the seed tree using `compute_covering_nodes` and sets `disclosure.salt_disclosure = SaltDisclosure::punctured(...)`.
/// 5. Strictly preserves mandatory `branch_b` and `dk_table`.
pub fn puncture_manifest_segment(
    manifest: &mut EsperManifest,
    segment_index: u64,
    orig_leaf_1: [u8; 32],
    blurred_tiles: &[TileId],
    muted_audio_slices: &[u8],
    orig_audio_slices: Option<&[Vec<u8>]>,
) -> Result<(), RedactionError> {
    let total_disclosures = manifest.segment_disclosures.len();
    let disclosure = manifest
        .segment_disclosures
        .iter_mut()
        .find(|d| d.segment_index == segment_index)
        .ok_or(RedactionError::SegmentNotFound {
            index: segment_index as u32,
            total: total_disclosures,
        })?;

    let root_seed = match disclosure.salt_disclosure.seed {
        Some(s) => Zeroizing::new(s),
        None => return Err(RedactionError::MissingSeed(segment_index as u32)),
    };

    let salts = Zeroizing::new(derive_all_salts(&root_seed));

    // 1. Build list of redacted leaf indices
    let mut redacted_indices = Vec::new();
    // Leaf 1 is strictly mandatory in redacted leaves list
    redacted_indices.push(1u8);

    let mut new_redacted_leaves = Vec::new();
    new_redacted_leaves.push(RedactedLeafEntry::new(segment_index, 1, orig_leaf_1));

    // Redacted tiles: leaf index = k + 2
    let mut redacted_tile_indices = Vec::new();
    {
        let dk_table = disclosure.dk_table.as_ref().ok_or_else(|| {
            RedactionError::InvalidParameters("Missing DkTable for redaction".into())
        })?;

        if dk_table.tiles.len() != 64 {
            return Err(RedactionError::InvalidParameters(format!(
                "DkTable must have 64 tiles, got {}",
                dk_table.tiles.len()
            )));
        }

        let mut seen_tiles = HashSet::new();
        for tile in blurred_tiles {
            if tile.row >= 8 || tile.col >= 8 {
                return Err(RedactionError::InvalidTileCoordinates {
                    row: tile.row,
                    col: tile.col,
                });
            }
            if seen_tiles.insert(tile.to_tile_number()) {
                let leaf_idx = tile.to_leaf_index();
                redacted_indices.push(leaf_idx);

                let k = tile.to_tile_index();
                let salt = salts.get(leaf_idx as usize).ok_or_else(|| {
                    RedactionError::InvalidParameters(format!(
                        "Tile leaf index {leaf_idx} out of bounds for salts"
                    ))
                })?;
                let tile_digest = dk_table.tiles.get(k).ok_or_else(|| {
                    RedactionError::InvalidParameters(format!(
                        "Tile index {k} out of bounds for DkTable"
                    ))
                })?;
                let orig_tile_leaf_hash = leaf_hash(salt, tile_digest);
                new_redacted_leaves.push(RedactedLeafEntry::new(
                    segment_index,
                    leaf_idx,
                    orig_tile_leaf_hash,
                ));
                redacted_tile_indices.push(k);
            }
        }
    }

    // Redacted audio slices: leaf index = m + 66
    let mut seen_slices = HashSet::new();
    for &slice_idx in muted_audio_slices {
        if slice_idx >= 20 {
            return Err(RedactionError::InvalidAudioSlice(slice_idx));
        }
        if seen_slices.insert(slice_idx) {
            let leaf_idx = slice_idx + 66;
            redacted_indices.push(leaf_idx);

            let slice_bytes = orig_audio_slices
                .and_then(|s| s.get(slice_idx as usize))
                .map(|b| b.as_slice())
                .unwrap_or(b"");

            let salt = salts.get(leaf_idx as usize).ok_or_else(|| {
                RedactionError::InvalidParameters(format!(
                    "Audio leaf index {leaf_idx} out of bounds for salts"
                ))
            })?;
            let orig_audio_leaf_hash = leaf_hash(salt, slice_bytes);
            new_redacted_leaves.push(RedactedLeafEntry::new(
                segment_index,
                leaf_idx,
                orig_audio_leaf_hash,
            ));
        }
    }

    // Sort redacted indices
    redacted_indices.sort_unstable();
    redacted_indices.dedup();

    // 2. Compute minimal covering nodes in the 7-level GGM tree
    let covering_nodes = compute_covering_nodes(&root_seed, &redacted_indices);

    // 3. Zeroize old root seed in place, then update salt disclosure to punctured
    if let Some(ref mut old_seed) = disclosure.salt_disclosure.seed {
        old_seed.zeroize();
    }
    disclosure.salt_disclosure = SaltDisclosure::punctured(covering_nodes);

    // 4. Ensure Branch B is present (computed using pre-redaction DkTable entries)
    if disclosure.branch_b.is_none() {
        let dk_table = disclosure.dk_table.as_ref().ok_or_else(|| {
            RedactionError::InvalidParameters("Missing DkTable for redaction".into())
        })?;
        // Recompute Branch B from DkTable and audio leaves
        let mut grid_leaves = [[0u8; 32]; 64];
        for k in 0..64 {
            grid_leaves[k] = leaf_hash(&salts[k + 2], &dk_table.tiles[k]);
        }
        let grid_root = perfect_tree_64(&grid_leaves);

        let mut audio_leaves = [[0u8; 32]; 20];
        for m in 0..20 {
            let slice_bytes = orig_audio_slices
                .and_then(|s| s.get(m))
                .map(|b| b.as_slice())
                .unwrap_or(b"");
            audio_leaves[m] = leaf_hash(&salts[m + 66], slice_bytes);
        }
        let audio_root = rfc6962_tree_20(&audio_leaves);
        disclosure.branch_b = Some(node_hash(&grid_root, &audio_root));
    }

    // 4b. Wipe plaintext DkTable digests/thumbnails for redacted tiles to prevent dictionary leakage
    if let Some(dk_table) = disclosure.dk_table.as_mut() {
        for k in redacted_tile_indices {
            if let Some(slot) = dk_table.tiles.get_mut(k) {
                slot.zeroize();
                slot.clear();
            }
        }
    }

    // 5. Append new redacted leaves to manifest
    let leaves_list = manifest.redacted_leaves.get_or_insert_with(Vec::new);
    leaves_list.extend(new_redacted_leaves);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use esper_crypto::derive_disclosed_salts;
    use esper_types::{
        DkTable, L2SegmentChainRecord, L2SessionAnchor, SegmentL1Disclosure, SPEC_VERSION_U8,
    };

    fn make_test_manifest() -> EsperManifest {
        let anchor = L2SessionAnchor {
            spec_version: SPEC_VERSION_U8,
            profile_id: 1,
            crypto_suite_id: 1,
            capture_start_unix_ms: 1_700_000_000_000,
            t_min_token_type: 1,
            t_min_time_token: vec![1, 2, 3],
            ephemeral_pubkey: [0x42; 32],
            segment_0_root: [0x55; 32],
            hardware_pubkeys: vec![0x02; 33 + 1952],
            signer_certificate_type: 0,
            signer_certificate: b"test".to_vec(),
            metadata_hash: [0x66; 32],
            anchor_hardware_sigs: Vec::new(),
        };

        let record = L2SegmentChainRecord {
            segment_index: 1,
            delta_time_ms: 1000,
            flags: 0,
            segment_root: [0x11; 32],
            ephemeral_sig: [0xaa; 64],
            checkpoint_sigs: Vec::new(),
        };

        let disclosure = SegmentL1Disclosure {
            segment_index: 1,
            salt_disclosure: SaltDisclosure::unredacted([0x88; 16]),
            scorecard: vec![0x80],
            branch_b: Some([0xbb; 32]),
            dk_table: Some(DkTable {
                media_type: 1,
                tiles: vec![vec![1, 2, 3]; 64],
            }),
        };

        EsperManifest {
            spec_version: SPEC_VERSION_U8,
            session_id: [0x11; 16],
            session_anchor: anchor,
            chain_records: vec![record],
            segment_disclosures: vec![disclosure],
            redacted_leaves: None,
            t_max_receipt: None,
            diagnostics: None,
        }
    }

    #[test]
    fn test_puncture_manifest_segment() {
        let mut manifest = make_test_manifest();
        let orig_leaf_1 = [0x55; 32];
        let tiles = vec![TileId::new(0, 0), TileId::new(1, 1)];
        let audio_slices = vec![3];

        puncture_manifest_segment(&mut manifest, 1, orig_leaf_1, &tiles, &audio_slices, None)
            .unwrap();

        let disc = &manifest.segment_disclosures[0];
        assert!(disc.salt_disclosure.seed.is_none());
        let nodes = disc.salt_disclosure.punctured_nodes.as_ref().unwrap();
        assert!(!nodes.is_empty());

        // Verify that none of the redacted leaves can be derived
        let derived = derive_disclosed_salts(nodes).unwrap();
        assert!(!derived.contains_key(&1), "Leaf 1 salt must not be leaked");
        assert!(
            !derived.contains_key(&2),
            "Tile (0,0) -> Leaf 2 must not be leaked"
        );
        assert!(
            !derived.contains_key(&11),
            "Tile (1,1) -> Leaf 11 must not be leaked"
        );
        assert!(
            !derived.contains_key(&69),
            "Audio slice 3 -> Leaf 69 must not be leaked"
        );

        // Disclosed unredacted salts (like leaf 0) must be present
        assert!(derived.contains_key(&0), "Leaf 0 salt must be disclosed");

        // Verify redacted_leaves list in manifest
        let leaves = manifest.redacted_leaves.as_ref().unwrap();
        assert_eq!(leaves.len(), 4); // Leaf 1, Tile 1, Tile 10, Audio 3
        assert!(leaves
            .iter()
            .any(|e| e.leaf_index == 1 && e.leaf_hash == orig_leaf_1));

        // Verify redacted tile digests in DkTable were cleared while unredacted ones stay intact
        let dk = disc.dk_table.as_ref().unwrap();
        assert!(dk.tiles[0].is_empty(), "Tile (0,0) digest must be wiped");
        assert!(dk.tiles[9].is_empty(), "Tile (1,1) digest must be wiped");
        assert_eq!(dk.tiles[1], vec![1, 2, 3]);
    }

    #[test]
    fn test_puncture_manifest_segment_rejects_out_of_bounds_inputs() {
        let orig_leaf_1 = [0x55; 32];

        // Out-of-bounds audio slice 20 and 255 must fail closed without panicking.
        for bad_slice in [20u8, 255u8] {
            let mut manifest = make_test_manifest();
            let err =
                puncture_manifest_segment(&mut manifest, 1, orig_leaf_1, &[], &[bad_slice], None)
                    .unwrap_err();
            assert!(
                matches!(err, RedactionError::InvalidAudioSlice(s) if s == bad_slice),
                "Expected InvalidAudioSlice({bad_slice}), got {err:?}"
            );
        }

        // Out-of-bounds tile coordinates (row >= 8 or col >= 8) must fail closed without panicking.
        for bad_tile in [TileId::new(8, 0), TileId::new(0, 8), TileId::new(255, 255)] {
            let mut manifest = make_test_manifest();
            let err =
                puncture_manifest_segment(&mut manifest, 1, orig_leaf_1, &[bad_tile], &[], None)
                    .unwrap_err();
            assert!(
                matches!(
                    err,
                    RedactionError::InvalidTileCoordinates { row, col }
                        if row == bad_tile.row && col == bad_tile.col
                ),
                "Expected InvalidTileCoordinates for {bad_tile:?}, got {err:?}"
            );
        }
    }
}
