//! Empirical Adversarial Challenge Test Suite for esper-redact.
//! Authored by Challenger 2 (`teamwork_preview_challenger`).
//!
//! Objectives:
//! 1. Punctured Seed Tree Secrecy: Test whether ANY redacted salt (Leaf 1, redacted tiles, redacted audio)
//!    can be derived from punctured covering nodes under exhaustive, edge, and Monte-Carlo random patterns.
//! 2. Redaction Boundary Exploits: Test invalid tile boundaries (tile 0, tile 65, tile 255),
//!    negative/zero/extreme guard bands, and malformed plans.

use esper_crypto::{compute_covering_nodes, derive_all_salts, derive_disclosed_salts};
use esper_redact::plan::{
    compute_tile_insets, expand_guard_band_tiles, PixelBoundingBox, RedactionPlan, TileId,
};
use esper_redact::puncture::puncture_manifest_segment;
use esper_types::{
    DkTable, EsperManifest, L2SegmentChainRecord, L2SessionAnchor, SaltDisclosure,
    SegmentL1Disclosure, SPEC_VERSION_U8,
};
use std::collections::HashSet;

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
        salt_disclosure: SaltDisclosure::unredacted([0x99; 16]),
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

// ==============================================================================
// 1. Punctured Seed Tree Secrecy: Exhaustive, Edge, and Monte Carlo Testing
// ==============================================================================

#[test]
fn test_adversarial_secrecy_leaf_1_only() {
    let seed = [0x5A; 16];
    let all_salts = derive_all_salts(&seed);

    // Only Leaf 1 redacted
    let redacted = vec![1u8];
    let covering = compute_covering_nodes(&seed, &redacted);
    assert!(!covering.is_empty(), "Covering nodes must not be empty");

    let disclosed = derive_disclosed_salts(&covering).expect("Derivation must succeed");

    // Leaf 1 must NEVER be derived
    assert!(
        !disclosed.contains_key(&1),
        "CRITICAL: Redacted Leaf 1 must NEVER be derivable!"
    );

    // Leaf 0 (scorecard) must be derived
    assert_eq!(disclosed.get(&0), Some(&all_salts[0]));

    // All remaining 84 leaves (2..86) must be derivable and match ground truth
    for leaf in 2..86u8 {
        assert_eq!(
            disclosed.get(&leaf),
            Some(&all_salts[leaf as usize]),
            "Leaf {leaf} must be correctly derived"
        );
    }
}

#[test]
fn test_adversarial_secrecy_exhaustive_single_tile_and_audio() {
    let seed = [0x7B; 16];
    let all_salts = derive_all_salts(&seed);

    // Test every single tile (tiles 1..=64 -> leaves 2..=65) along with Leaf 1
    for tile_num in 1..=64u8 {
        let tile_leaf = tile_num + 1; // 2..=65
        let redacted = vec![1u8, tile_leaf];
        let covering = compute_covering_nodes(&seed, &redacted);
        let disclosed = derive_disclosed_salts(&covering).expect("Derivation must succeed");

        assert!(
            !disclosed.contains_key(&1),
            "Tile {tile_num}: Leaf 1 must not be derivable"
        );
        assert!(
            !disclosed.contains_key(&tile_leaf),
            "Tile {tile_num} (leaf {tile_leaf}) must not be derivable"
        );

        // All other leaves must match
        for leaf in 0..86u8 {
            if leaf == 1 || leaf == tile_leaf {
                assert!(!disclosed.contains_key(&leaf));
            } else {
                assert_eq!(
                    disclosed.get(&leaf),
                    Some(&all_salts[leaf as usize]),
                    "Leaf {leaf} must be disclosed"
                );
            }
        }
    }

    // Test every single audio slice (0..20 -> leaves 66..=85) along with Leaf 1
    for slice_num in 0..20u8 {
        let audio_leaf = slice_num + 66; // 66..=85
        let redacted = vec![1u8, audio_leaf];
        let covering = compute_covering_nodes(&seed, &redacted);
        let disclosed = derive_disclosed_salts(&covering).expect("Derivation must succeed");

        assert!(
            !disclosed.contains_key(&1),
            "Audio {slice_num}: Leaf 1 must not be derivable"
        );
        assert!(
            !disclosed.contains_key(&audio_leaf),
            "Audio {slice_num} (leaf {audio_leaf}) must not be derivable"
        );

        for leaf in 0..86u8 {
            if leaf == 1 || leaf == audio_leaf {
                assert!(!disclosed.contains_key(&leaf));
            } else {
                assert_eq!(
                    disclosed.get(&leaf),
                    Some(&all_salts[leaf as usize]),
                    "Leaf {leaf} must be disclosed"
                );
            }
        }
    }
}

#[test]
fn test_adversarial_secrecy_all_tiles_redacted() {
    let seed = [0xC3; 16];
    let all_salts = derive_all_salts(&seed);

    // Redact Leaf 1 and ALL 64 tiles (leaves 2..=65)
    let mut redacted = vec![1u8];
    for t in 2..=65u8 {
        redacted.push(t);
    }

    let covering = compute_covering_nodes(&seed, &redacted);
    let disclosed = derive_disclosed_salts(&covering).expect("Derivation must succeed");

    assert!(!disclosed.contains_key(&1));
    for t in 2..=65u8 {
        assert!(
            !disclosed.contains_key(&t),
            "Tile leaf {t} must not be derivable"
        );
    }

    // Scorecard (0) and Audio (66..86) must be disclosed
    assert_eq!(disclosed.get(&0), Some(&all_salts[0]));
    for m in 66..86u8 {
        assert_eq!(disclosed.get(&m), Some(&all_salts[m as usize]));
    }
}

#[test]
fn test_adversarial_secrecy_all_audio_redacted() {
    let seed = [0xE4; 16];
    let all_salts = derive_all_salts(&seed);

    // Redact Leaf 1 and ALL 20 audio slices (leaves 66..=85)
    let mut redacted = vec![1u8];
    for m in 66..=85u8 {
        redacted.push(m);
    }

    let covering = compute_covering_nodes(&seed, &redacted);
    let disclosed = derive_disclosed_salts(&covering).expect("Derivation must succeed");

    assert!(!disclosed.contains_key(&1));
    for m in 66..=85u8 {
        assert!(
            !disclosed.contains_key(&m),
            "Audio leaf {m} must not be derivable"
        );
    }

    // Scorecard (0) and all tiles (2..66) must be disclosed
    assert_eq!(disclosed.get(&0), Some(&all_salts[0]));
    for t in 2..66u8 {
        assert_eq!(disclosed.get(&t), Some(&all_salts[t as usize]));
    }
}

#[test]
fn test_adversarial_secrecy_complete_redaction_except_scorecard() {
    let seed = [0x11; 16];
    let all_salts = derive_all_salts(&seed);

    // Redact EVERYTHING except Leaf 0: Leaves 1..=85
    let redacted: Vec<u8> = (1..=85u8).collect();
    let covering = compute_covering_nodes(&seed, &redacted);
    let disclosed = derive_disclosed_salts(&covering).expect("Derivation must succeed");

    // ONLY Leaf 0 may be derived
    assert_eq!(disclosed.len(), 1, "Only Leaf 0 should be disclosed");
    assert_eq!(disclosed.get(&0), Some(&all_salts[0]));

    for leaf in 1..=85u8 {
        assert!(
            !disclosed.contains_key(&leaf),
            "Leaf {leaf} must NEVER be derived under full redaction"
        );
    }
}

#[test]
fn test_adversarial_secrecy_monte_carlo_fuzzing_and_ancestor_dominance() {
    let seed = [0x33; 16];
    let all_salts = derive_all_salts(&seed);

    // Deterministic LCG pseudo-random generator
    let mut state = 0xDEADBEEFu64;
    let mut next_rand = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 32) as u32
    };

    // 200 random patterns
    for trial in 0..200 {
        let mut redacted_set = HashSet::new();
        // Leaf 1 is ALWAYS redacted in valid redaction plans
        redacted_set.insert(1u8);

        // Randomly select between 1 and 40 additional leaves from 2..86
        let count = (next_rand() % 40) + 1;
        for _ in 0..count {
            let leaf = (next_rand() % 84 + 2) as u8;
            redacted_set.insert(leaf);
        }

        let mut redacted_vec: Vec<u8> = redacted_set.iter().copied().collect();
        redacted_vec.sort_unstable();

        let covering = compute_covering_nodes(&seed, &redacted_vec);

        // ANCESTOR DOMINANCE CHECK:
        // In the 7-level binary tree, a node at (depth, index) dominates leaf L if:
        // L >> (7 - depth) == index.
        // No covering node may dominate ANY leaf in redacted_set!
        for node in &covering {
            for &red_leaf in &redacted_set {
                let shift = 7 - node.depth;
                let red_ancestor_idx = (red_leaf as u32) >> shift;
                assert_ne!(
                    node.index, red_ancestor_idx,
                    "Trial {trial}: Covering node (depth {}, index {}) dominates redacted leaf {red_leaf}!",
                    node.depth, node.index
                );
            }
        }

        // DERIVATION VERIFICATION:
        let disclosed = derive_disclosed_salts(&covering).expect("Derivation must succeed");

        for &red_leaf in &redacted_set {
            assert!(
                !disclosed.contains_key(&red_leaf),
                "Trial {trial}: Redacted leaf {red_leaf} was derived from covering nodes!"
            );
        }

        // All non-redacted leaves in 0..86 must be derived correctly
        for leaf in 0..86u8 {
            if !redacted_set.contains(&leaf) {
                assert_eq!(
                    disclosed.get(&leaf),
                    Some(&all_salts[leaf as usize]),
                    "Trial {trial}: Unredacted leaf {leaf} failed to be derived"
                );
            }
        }
    }
}

// ==============================================================================
// 2. Redaction Boundary Exploits & Parameter Validation
// ==============================================================================

#[test]
fn test_adversarial_tile_id_bounds_rejection() {
    // Tile index 0 must fail
    assert!(
        TileId::from_tile_number(0).is_err(),
        "Tile number 0 must be rejected"
    );

    // Tile index 65 must fail
    assert!(
        TileId::from_tile_number(65).is_err(),
        "Tile number 65 must be rejected"
    );

    // Tile index 255 must fail
    assert!(
        TileId::from_tile_number(255).is_err(),
        "Tile number 255 must be rejected"
    );

    // Valid range 1..=64 must succeed
    for k in 1..=64u8 {
        let t = TileId::from_tile_number(k).expect("1..=64 must be valid");
        assert_eq!(t.to_tile_number(), k);
        assert_eq!(t.to_tile_index(), (k - 1) as usize);
        assert_eq!(t.to_leaf_index(), k + 1);
    }
}

#[test]
fn test_adversarial_redaction_plan_validation() {
    // Segment index 0 is invalid (1-based segment indices)
    let plan = RedactionPlan::new(0);
    assert!(
        plan.validate().is_err(),
        "Plan with segment 0 must fail validation"
    );

    // Out-of-bounds tile coordinates
    let mut plan2 = RedactionPlan::new(1);
    plan2.blurred_tiles.push(TileId::new(8, 0));
    assert!(
        plan2.validate().is_err(),
        "Tile row >= 8 must fail validation"
    );

    let mut plan3 = RedactionPlan::new(1);
    plan3.blurred_tiles.push(TileId::new(0, 8));
    assert!(
        plan3.validate().is_err(),
        "Tile col >= 8 must fail validation"
    );

    let mut plan4 = RedactionPlan::new(1);
    plan4.blurred_tiles.push(TileId::new(255, 255));
    assert!(
        plan4.validate().is_err(),
        "Tile (255, 255) must fail validation"
    );

    // Invalid audio slice indices (>= 20)
    for invalid_slice in [20u8, 21, 50, 255] {
        let mut plan_audio = RedactionPlan::new(1);
        plan_audio.muted_audio_slices.push(invalid_slice);
        assert!(
            plan_audio.validate().is_err(),
            "Audio slice {invalid_slice} must fail validation"
        );
    }
}

#[test]
fn test_adversarial_guard_band_geometry_and_insets() {
    let width = 1920;
    let height = 1080;
    let tile = TileId::new(2, 2); // col 2: [480..720), row 2: [270..405)
    let tiles = vec![tile];

    // Exactly on the 8px threshold:
    // Left boundary: t_x0 = 480.0
    // box.x0 = 472.0 -> (472 - 480).abs() = 8.0 -> NOT < 8.0 -> no expansion
    let bbox_at_8 = PixelBoundingBox {
        x0: 480.0 - 8.0,
        y0: 300.0,
        x1: 700.0,
        y1: 350.0,
    };
    let exp_8 = expand_guard_band_tiles(&tiles, width, height, Some(&bbox_at_8));
    assert_eq!(
        exp_8, tiles,
        "Distance == 8.0 must not trigger expansion (strict < 8.0 invariant)"
    );

    // Just inside 8px threshold:
    // box.x0 = 472.01 -> (472.01 - 480).abs() = 7.99 < 8.0 -> expansion!
    let bbox_sub_8 = PixelBoundingBox {
        x0: 480.0 - 7.99,
        y0: 300.0,
        x1: 700.0,
        y1: 350.0,
    };
    let exp_sub_8 = expand_guard_band_tiles(&tiles, width, height, Some(&bbox_sub_8));
    assert_eq!(exp_sub_8.len(), 2);
    assert!(exp_sub_8.contains(&TileId::new(2, 1)));

    // Inverted bounding box (x0 > x1, y0 > y1)
    let bbox_inverted = PixelBoundingBox {
        x0: 700.0,
        y0: 350.0,
        x1: 481.0,
        y1: 271.0,
    };
    // Should not panic, gracefully handles geometry
    let _ = expand_guard_band_tiles(&tiles, width, height, Some(&bbox_inverted));

    // Negative coordinates and out-of-frame coordinates
    let bbox_negative = PixelBoundingBox {
        x0: -500.0,
        y0: -500.0,
        x1: -100.0,
        y1: -100.0,
    };
    let exp_neg = expand_guard_band_tiles(&tiles, width, height, Some(&bbox_negative));
    assert_eq!(exp_neg, tiles, "Negative coordinates must not expand");

    // Insets on corner (0, 0): top and left are outer boundaries (0 inset),
    // bottom and right border unredacted (8 inset)
    let t_corner = TileId::new(0, 0);
    let insets_corner = compute_tile_insets(t_corner, &[t_corner]);
    assert_eq!(insets_corner.top, 0);
    assert_eq!(insets_corner.left, 0);
    assert_eq!(insets_corner.bottom, 8);
    assert_eq!(insets_corner.right, 8);

    // Insets on corner (7, 7): bottom and right are outer boundaries (0 inset),
    // top and left border unredacted (8 inset)
    let t_corner_br = TileId::new(7, 7);
    let insets_br = compute_tile_insets(t_corner_br, &[t_corner_br]);
    assert_eq!(insets_br.bottom, 0);
    assert_eq!(insets_br.right, 0);
    assert_eq!(insets_br.top, 8);
    assert_eq!(insets_br.left, 8);

    // When all 64 tiles are redacted, all insets must be 0
    let all_64_tiles: Vec<TileId> = (0..8)
        .flat_map(|r| (0..8).map(move |c| TileId::new(r, c)))
        .collect();
    for t in &all_64_tiles {
        let insets = compute_tile_insets(*t, &all_64_tiles);
        assert_eq!(
            (insets.top, insets.bottom, insets.left, insets.right),
            (0, 0, 0, 0),
            "Tile {:?} surrounded by redacted tiles must have 0 insets",
            t
        );
    }
}

#[test]
fn test_adversarial_puncture_manifest_malformed_inputs() {
    let mut manifest = make_test_manifest();

    // Segment not found
    let err_not_found = puncture_manifest_segment(
        &mut manifest,
        999, // segment 999 does not exist
        [0u8; 32],
        &[],
        &[],
        None,
    );
    assert!(err_not_found.is_err(), "Non-existent segment must fail");

    // Missing DkTable
    let mut manifest_no_dk = make_test_manifest();
    manifest_no_dk.segment_disclosures[0].dk_table = None;
    let err_missing_dk =
        puncture_manifest_segment(&mut manifest_no_dk, 1, [0u8; 32], &[], &[], None);
    assert!(err_missing_dk.is_err(), "Missing DkTable must fail");

    // Corrupted DkTable (wrong tile count != 64)
    let mut manifest_bad_dk = make_test_manifest();
    manifest_bad_dk.segment_disclosures[0].dk_table = Some(DkTable {
        media_type: 1,
        tiles: vec![vec![1, 2, 3]; 63], // only 63 tiles!
    });
    let err_bad_dk = puncture_manifest_segment(&mut manifest_bad_dk, 1, [0u8; 32], &[], &[], None);
    assert!(err_bad_dk.is_err(), "DkTable with != 64 tiles must fail");

    // Valid puncturing succeeds
    let ok = puncture_manifest_segment(
        &mut manifest,
        1,
        [0xAA; 32],
        &[TileId::new(0, 0)],
        &[0],
        None,
    );
    assert!(ok.is_ok(), "Valid puncturing must succeed");

    // Second puncturing on already punctured segment must FAIL (missing root seed)
    let err_second = puncture_manifest_segment(
        &mut manifest,
        1,
        [0xBB; 32],
        &[TileId::new(0, 1)],
        &[],
        None,
    );
    assert!(
        err_second.is_err(),
        "Puncturing an already punctured segment must fail closed (MissingSeed)"
    );
}
