//! Adversarial empirical tests for esper-redact engine.
//!
//! Stress-tests:
//! 1. AAC silence muting vs non-silent tampering
//! 2. Seed-tree puncturing covering sets across multi-tile and multi-audio patterns
//! 3. Guard-band 8px inset and expansion rules under adversarial geometry
//! 4. Rejecting invalid redaction plan parameters

use esper_crypto::{compute_covering_nodes, derive_all_salts, derive_disclosed_salts};
use esper_l1::AacAccessUnit;
use esper_redact::audio::{
    canonical_silent_aac, mute_aac_units, CANONICAL_SILENT_AAC_MONO, CANONICAL_SILENT_AAC_STEREO,
};
use esper_redact::plan::{
    compute_tile_insets, expand_guard_band_tiles, PixelBoundingBox, RedactionPlan,
    TileGuardBandInsets, TileId,
};

#[test]
fn test_adversarial_aac_silent_units_strict_constants() {
    let mono = canonical_silent_aac(1);
    let stereo = canonical_silent_aac(2);

    assert_eq!(mono, &CANONICAL_SILENT_AAC_MONO);
    assert_eq!(stereo, &CANONICAL_SILENT_AAC_STEREO);
    assert_eq!(mono.len(), 4);
    assert_eq!(stereo.len(), 6);

    // Verify channel element ID headers
    // Mono: Single Channel Element ID_SCE = 0 (bits 0..2 = 000)
    assert_eq!(mono[0] >> 5, 0);
    // Stereo: Channel Pair Element ID_CPE = 1 (bits 0..2 = 001)
    assert_eq!(stereo[0] >> 5, 1);
}

#[test]
fn test_adversarial_aac_muting_preserves_unmuted_slices_and_replaces_muted() {
    // Generate 40 AAC access units spanning 20 50ms slices (2 units per slice)
    let mut units = Vec::new();
    for i in 0..40 {
        let pts = i * 25; // 0, 25, 50, 75, ...
        units.push(AacAccessUnit::new(pts, vec![(i * 3 + 1) as u8; 100]));
    }

    // Mute slices 3 and 7 (PTS in [150..200) and [350..400))
    let muted_slices = vec![3, 7];
    let muted_units = mute_aac_units(&units, &muted_slices, 2);

    assert_eq!(muted_units.len(), units.len());

    for (orig, muted) in units.iter().zip(&muted_units) {
        assert_eq!(orig.pts_ms, muted.pts_ms);
        let slice_idx = (orig.pts_ms / 50) as u8;

        if muted_slices.contains(&slice_idx) {
            // Must be replaced with canonical stereo silence
            assert_eq!(
                muted.data,
                CANONICAL_SILENT_AAC_STEREO.to_vec(),
                "Muted slice {slice_idx} must have exact canonical silent AAC"
            );
        } else {
            // Must be 100% bit-identical
            assert_eq!(
                muted.data, orig.data,
                "Unmuted slice {slice_idx} must remain 100% bit-identical"
            );
        }
    }
}

#[test]
fn test_adversarial_puncturing_complex_pattern_covering_nodes() {
    let seed = [0xAA; 16];
    let all_salts = derive_all_salts(&seed);

    // Redact: Leaf 1, corners of the 8x8 grid (Tile 1, 8, 57, 64 -> Leaves 2, 9, 58, 65),
    // and audio slices 0, 19 (Leaves 66, 85).
    let redacted_leaves = vec![1, 2, 9, 58, 65, 66, 85];
    let covering_nodes = compute_covering_nodes(&seed, &redacted_leaves);

    // Covering nodes must not be empty
    assert!(!covering_nodes.is_empty());

    // Disclosed salts derived from covering nodes
    let disclosed = derive_disclosed_salts(&covering_nodes).unwrap();

    // STRICT INVARIANT: None of the redacted leaves can be derived
    for &red_idx in &redacted_leaves {
        assert!(
            !disclosed.contains_key(&red_idx),
            "Redacted leaf {red_idx} must NEVER be derived from punctured covering nodes"
        );
    }

    // STRICT INVARIANT: Leaf 0 (scorecard) must always be derivable
    assert!(
        disclosed.contains_key(&0),
        "Leaf 0 must always be disclosed"
    );
    assert_eq!(disclosed[&0], all_salts[0]);

    // All disclosed unredacted salts must exactly match ground-truth
    for (&idx, &salt) in &disclosed {
        assert_eq!(
            salt, all_salts[idx as usize],
            "Disclosed salt for leaf {idx} must match ground truth"
        );
    }
}

#[test]
fn test_adversarial_guard_band_boundary_expansion() {
    let width = 1920;
    let height = 1080;
    let tile = TileId::new(3, 4); // row 3, col 4: x in [960, 1200), y in [405, 540)
    let tiles = vec![tile];

    // Bounding box strictly on the boundary (x0 = 960) -> distance 0 < 8
    let bbox_on_edge = PixelBoundingBox {
        x0: 960.0,
        y0: 450.0,
        x1: 1100.0,
        y1: 500.0,
    };
    let expanded = expand_guard_band_tiles(&tiles, width, height, Some(&bbox_on_edge));
    assert!(
        expanded.contains(&TileId::new(3, 3)),
        "Must expand to left neighbor (3, 3)"
    );

    // Bounding box at boundary - 7.9 pixels (x0 = 967.9) -> distance 7.9 < 8.0 -> must expand!
    let bbox_within_band = PixelBoundingBox {
        x0: 967.9,
        y0: 450.0,
        x1: 1100.0,
        y1: 500.0,
    };
    let expanded2 = expand_guard_band_tiles(&tiles, width, height, Some(&bbox_within_band));
    assert!(expanded2.contains(&TileId::new(3, 3)));

    // Bounding box at boundary - 8.1 pixels (x0 = 968.1) -> distance 8.1 > 8.0 -> do NOT expand!
    let bbox_outside_band = PixelBoundingBox {
        x0: 968.1,
        y0: 450.0,
        x1: 1100.0,
        y1: 500.0,
    };
    let expanded3 = expand_guard_band_tiles(&tiles, width, height, Some(&bbox_outside_band));
    assert_eq!(expanded3, vec![tile]);
}

#[test]
fn test_adversarial_compute_tile_insets_outer_corners() {
    // Corner (0, 0): top and left are outer frame boundaries (no unredacted neighbors) -> insets 0
    // bottom and right border unredacted neighbors -> insets 8
    let t00 = TileId::new(0, 0);
    let insets = compute_tile_insets(t00, &[t00]);
    assert_eq!(
        insets,
        TileGuardBandInsets {
            top: 0,
            bottom: 8,
            left: 0,
            right: 8,
        }
    );

    // Corner (7, 7): bottom and right are outer frame boundaries -> insets 0
    // top and left border unredacted neighbors -> insets 8
    let t77 = TileId::new(7, 7);
    let insets = compute_tile_insets(t77, &[t77]);
    assert_eq!(
        insets,
        TileGuardBandInsets {
            top: 8,
            bottom: 0,
            left: 8,
            right: 0,
        }
    );
}

#[test]
fn test_adversarial_plan_validation_edges() {
    let mut plan = RedactionPlan::new(1);

    // Invalid segment index 0
    plan.target_segment_index = 0;
    assert!(plan.validate().is_err());
    plan.target_segment_index = 1;

    // Invalid audio slice 20
    plan.muted_audio_slices = vec![20];
    assert!(plan.validate().is_err());
    plan.muted_audio_slices = vec![19]; // valid
    assert!(plan.validate().is_ok());

    // Invalid tile coordinates (8, 0)
    plan.blurred_tiles = vec![TileId::new(8, 0)];
    assert!(plan.validate().is_err());
    plan.blurred_tiles = vec![TileId::new(7, 7)]; // valid
    assert!(plan.validate().is_ok());
}

#[test]
fn test_adversarial_redact_video_rejects_moov_before_ftyp() {
    struct NoopReencoder;
    impl esper_redact::video::SegmentReencoder for NoopReencoder {
        fn reencode(
            &self,
            _init: Vec<u8>,
            fragment: Vec<u8>,
            _blur_tiles: Vec<TileId>,
        ) -> Result<Vec<u8>, String> {
            Ok(fragment)
        }
    }

    // Crafted MP4 with moov(8) + free(8) + ftyp(20) + moof(8) + mdat(8)
    let mut mp4 = Vec::new();
    mp4.extend_from_slice(&8u32.to_be_bytes());
    mp4.extend_from_slice(b"moov");
    mp4.extend_from_slice(&8u32.to_be_bytes());
    mp4.extend_from_slice(b"free");
    mp4.extend_from_slice(&20u32.to_be_bytes());
    mp4.extend_from_slice(b"ftyp");
    mp4.extend_from_slice(b"isommp42\x00\x00\x00\x00");
    mp4.extend_from_slice(&8u32.to_be_bytes());
    mp4.extend_from_slice(b"moof");
    mp4.extend_from_slice(&8u32.to_be_bytes());
    mp4.extend_from_slice(b"mdat");

    let mut plan = RedactionPlan::new(1);
    plan.blurred_tiles = vec![TileId::new(0, 0)];

    let err = esper_redact::redact_video_segment(&mp4, 1, &plan, &NoopReencoder).unwrap_err();
    assert!(matches!(
        err,
        esper_redact::RedactionError::Bmff(esper_bmff::BmffError::MalformedFragment(_))
    ));
}
