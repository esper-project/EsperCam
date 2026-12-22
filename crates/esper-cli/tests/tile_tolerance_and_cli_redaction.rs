//! Empirical verification tests for tile distance bounds, guard bands, and CLI redaction.
//!
//! Verifies:
//! 1. Tile distance metrics: exact boundaries (tau_Y = 3 vs 4, tau_C = 4 vs 5, tau_L1 = 36 vs 37)
//!    both directly on distance functions and end-to-end through `verify_session_with_decoder`.
//! 2. Compact export roundtrip: full and compact manifests verify correctly and tamper fail-closed.
//! 3. Guard-band calculations: 8-pixel guard-band neighbor expansion and insets.
//! 4. CLI end-to-end functionality: `esper redact` and `esper verify` with honest and adversarial runs.

use esper_bmff::replace_esper_uuid;
use esper_crypto::{compute_covering_nodes, derive_all_salts, leaf_hash, EphemeralSigner};
use esper_jpeg::{
    build_synthetic_baseline_jpeg, extract_tile_digests_from_jpeg, inject_app11_jumbf,
    strip_app11_markers,
};
use esper_jumbf::wrap_jumbf_manifest;
use esper_l1::distance::{
    check_tile_distance_default, compute_tile_distance, DEFAULT_TAU_C, DEFAULT_TAU_L1_X24,
    DEFAULT_TAU_Y,
};
use esper_l1::error::TileDistanceError;
use esper_l1::{empty_audio_slices, PhotoSegmentBuilder, SegmentBuilder};
use esper_l2::anchor::build_anchor;
use esper_l2::chain::L2SessionEngine;
use esper_l2::signer::MockHardwareSigner;
use esper_manifest::{
    deserialize_manifest, serialize_manifest, to_compact_manifest, ManifestBuilder,
};
use esper_redact::plan::{
    compute_tile_insets, expand_guard_band_tiles, PixelBoundingBox, TileGuardBandInsets, TileId,
};
use esper_types::{
    CanonicalCbor, EsperManifest, Leaf0Payload, RedactedLeafEntry, SaltDisclosure,
    CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_STANDARD, SPEC_VERSION_U8,
};
use esper_verify::{
    verify_manifest_and_media_with_decoder, verify_session_with_decoder, AuthenticityStatus,
    DecodedFrame, FrameDecoder,
};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::process::Command;

// ============================================================================
// 1. Tile Distance Metrics: Boundary Verification
// ============================================================================

#[test]
fn test_empirical_tile_distance_luma_boundary_all_cells() {
    let base = [20u8; 24];

    // For all 16 luma cells (0..15):
    for cell in 0..16 {
        // At threshold tau_Y = 3: diff = +3 and -3 MUST pass
        let mut d_pass_pos = base;
        d_pass_pos[cell] = 20 + DEFAULT_TAU_Y; // 23
        assert_eq!(
            check_tile_distance_default(&base, &d_pass_pos),
            Ok(()),
            "Cell {cell} at positive tau_Y threshold MUST pass"
        );

        let mut d_pass_neg = base;
        d_pass_neg[cell] = 20 - DEFAULT_TAU_Y; // 17
        assert_eq!(
            check_tile_distance_default(&base, &d_pass_neg),
            Ok(()),
            "Cell {cell} at negative tau_Y threshold MUST pass"
        );

        // At threshold + 1 = 4: diff = +4 and -4 MUST fail with LumaThresholdExceeded
        let mut d_fail_pos = base;
        d_fail_pos[cell] = 20 + DEFAULT_TAU_Y + 1; // 24
        assert_eq!(
            check_tile_distance_default(&base, &d_fail_pos),
            Err(TileDistanceError::LumaThresholdExceeded {
                cell_index: cell,
                diff: 4,
                max_allowed: 3,
            }),
            "Cell {cell} at diff = 4 MUST fail with LumaThresholdExceeded"
        );

        let mut d_fail_neg = base;
        d_fail_neg[cell] = 20 - (DEFAULT_TAU_Y + 1); // 16
        assert_eq!(
            check_tile_distance_default(&base, &d_fail_neg),
            Err(TileDistanceError::LumaThresholdExceeded {
                cell_index: cell,
                diff: 4,
                max_allowed: 3,
            }),
            "Cell {cell} at diff = -4 MUST fail with LumaThresholdExceeded"
        );
    }
}

#[test]
fn test_empirical_tile_distance_chroma_boundary_all_cells() {
    let base = [20u8; 24];

    // For all 8 chroma cells (16..23):
    for cell in 16..24 {
        // At threshold tau_C = 4: diff = +4 and -4 MUST pass
        let mut d_pass_pos = base;
        d_pass_pos[cell] = 20 + DEFAULT_TAU_C; // 24
        assert_eq!(
            check_tile_distance_default(&base, &d_pass_pos),
            Ok(()),
            "Chroma cell {cell} at positive tau_C threshold MUST pass"
        );

        let mut d_pass_neg = base;
        d_pass_neg[cell] = 20 - DEFAULT_TAU_C; // 16
        assert_eq!(
            check_tile_distance_default(&base, &d_pass_neg),
            Ok(()),
            "Chroma cell {cell} at negative tau_C threshold MUST pass"
        );

        // At threshold + 1 = 5: diff = +5 and -5 MUST fail with ChromaThresholdExceeded
        let mut d_fail_pos = base;
        d_fail_pos[cell] = 20 + DEFAULT_TAU_C + 1; // 25
        assert_eq!(
            check_tile_distance_default(&base, &d_fail_pos),
            Err(TileDistanceError::ChromaThresholdExceeded {
                cell_index: cell,
                diff: 5,
                max_allowed: 4,
            }),
            "Chroma cell {cell} at diff = 5 MUST fail with ChromaThresholdExceeded"
        );

        let mut d_fail_neg = base;
        d_fail_neg[cell] = 20 - (DEFAULT_TAU_C + 1); // 15
        assert_eq!(
            check_tile_distance_default(&base, &d_fail_neg),
            Err(TileDistanceError::ChromaThresholdExceeded {
                cell_index: cell,
                diff: 5,
                max_allowed: 4,
            }),
            "Chroma cell {cell} at diff = -5 MUST fail with ChromaThresholdExceeded"
        );
    }
}

#[test]
fn test_empirical_tile_distance_total_l1_boundary_36_vs_37() {
    let base = [20u8; 24];

    // Scenario A: 12 luma cells with diff = 3 (12 * 3 = 36).
    // Individual cell diffs are <= 3, and total L1 is exactly 36 (DEFAULT_TAU_L1_X24).
    let mut d_36 = base;
    for item in d_36.iter_mut().take(12) {
        *item += 3;
    }
    assert_eq!(
        check_tile_distance_default(&base, &d_36),
        Ok(()),
        "Total L1 = 36 MUST pass"
    );
    let report = compute_tile_distance(&base, &d_36);
    assert_eq!(report.total_l1, 36);
    assert_eq!(report.max_luma_diff, 3);
    assert_eq!(report.max_chroma_diff, 0);
    assert_eq!(DEFAULT_TAU_L1_X24, 36);

    // Scenario B: Add 1 diff on cell 12 -> total L1 = 37.
    // All individual cells still <= 3 (cells 0..11 are 3, cell 12 is 1).
    let mut d_37 = d_36;
    d_37[12] += 1;
    assert_eq!(
        check_tile_distance_default(&base, &d_37),
        Err(TileDistanceError::TotalL1Exceeded {
            total_l1: 37,
            max_allowed: 36,
        }),
        "Total L1 = 37 MUST fail with TotalL1Exceeded"
    );

    // Scenario C: Distributed across all 24 cells (12 cells with diff 1, 12 cells with diff 2 = 36).
    let mut d_dist_36 = base;
    for item in d_dist_36.iter_mut().take(12) {
        *item += 1;
    }
    for item in d_dist_36.iter_mut().skip(12) {
        *item += 2;
    }
    assert_eq!(
        check_tile_distance_default(&base, &d_dist_36),
        Ok(()),
        "Uniformly distributed Total L1 = 36 MUST pass"
    );

    // Scenario D: Bump one cell to reach 37
    let mut d_dist_37 = d_dist_36;
    d_dist_37[0] += 1; // cell 0 now diff 2 -> total 37
    assert_eq!(
        check_tile_distance_default(&base, &d_dist_37),
        Err(TileDistanceError::TotalL1Exceeded {
            total_l1: 37,
            max_allowed: 36,
        }),
        "Distributed Total L1 = 37 MUST fail with TotalL1Exceeded"
    );
}

// ============================================================================
// 2. Video Layer 1 Decoder Exact Boundaries
// ============================================================================

/// Frame decoder with targeted cell perturbations for Tile 2 (k = 1, row 0, col 1 in 64x64 frame).
struct PerturbedTileDecoder {
    /// (cell_idx 0..15, new_luma_pixel_val)
    luma_cell_overrides: Vec<(usize, u8)>,
    /// (cb_cell_idx 0..3, new_cb_pixel_val)
    cb_cell_overrides: Vec<(usize, u8)>,
}

impl PerturbedTileDecoder {
    fn new() -> Self {
        Self {
            luma_cell_overrides: Vec::new(),
            cb_cell_overrides: Vec::new(),
        }
    }

    fn with_luma_cells(mut self, overrides: Vec<(usize, u8)>) -> Self {
        self.luma_cell_overrides = overrides;
        self
    }

    fn with_cb_cells(mut self, overrides: Vec<(usize, u8)>) -> Self {
        self.cb_cell_overrides = overrides;
        self
    }
}

impl FrameDecoder for PerturbedTileDecoder {
    fn decode_segment(
        &self,
        _init: Vec<u8>,
        _fragment: Vec<u8>,
    ) -> Result<Vec<DecodedFrame>, String> {
        let width = 64;
        let height = 64;
        let mut y_plane = vec![32u8; 64 * 64];
        let mut cb_plane = vec![32u8; 32 * 32];
        let cr_plane = vec![32u8; 32 * 32];

        // Tile 2 (row 0, col 1):
        // X span [8, 16), Y span [0, 8).
        // 4x4 luma cells: each cell is 2x2 pixels.
        for &(cell_idx, val) in &self.luma_cell_overrides {
            let cr = cell_idx / 4;
            let cc = cell_idx % 4;
            let x0 = 8 + cc * 2;
            let y0 = cr * 2;
            for y in y0..(y0 + 2) {
                for x in x0..(x0 + 2) {
                    y_plane[y * 64 + x] = val;
                }
            }
        }

        // Tile 2 Cb chroma:
        // X span [4, 8), Y span [0, 4).
        // 2x2 Cb cells: each cell is 2x2 pixels.
        for &(cb_cell_idx, val) in &self.cb_cell_overrides {
            let cr = cb_cell_idx / 2;
            let cc = cb_cell_idx % 2;
            let x0 = 4 + cc * 2;
            let y0 = cr * 2;
            for y in y0..(y0 + 2) {
                for x in x0..(x0 + 2) {
                    cb_plane[y * 32 + x] = val;
                }
            }
        }

        Ok(vec![DecodedFrame {
            width,
            height,
            y_plane,
            cb_plane,
            cr_plane,
            y_stride: 64,
            cb_stride: 32,
            cr_stride: 32,
        }])
    }
}

#[test]
fn test_empirical_video_layer1_exact_boundaries_in_verifier() {
    let (mp4_bytes, _manifest, _digests) = generate_two_segment_session(true);

    // 1. Boundary tau_Y = 3 on single cell (cell 0 of tile 2):
    // Expected quantized value is 8 (from 32 >> 2).
    // Pixel value 44 -> quantized 11 -> diff = 3 (tau_Y = 3). Total L1 = 3 <= 36.
    let dec_tau_y_3 = PerturbedTileDecoder::new().with_luma_cells(vec![(0, 44)]);
    let report_y3 = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_tau_y_3));
    assert_eq!(
        report_y3.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "tau_Y = 3 must pass Layer 1 verification: {:?}",
        report_y3.failure_reason
    );

    // 2. Boundary tau_Y = 4 on single cell (cell 0 of tile 2):
    // Pixel value 48 -> quantized 12 -> diff = 4 (tau_Y + 1). Total L1 = 4 <= 36.
    let dec_tau_y_4 = PerturbedTileDecoder::new().with_luma_cells(vec![(0, 48)]);
    let report_y4 = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_tau_y_4));
    assert_eq!(
        report_y4.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "tau_Y = 4 must fail Layer 1 verification"
    );
    assert!(
        report_y4
            .failure_reason
            .as_ref()
            .unwrap()
            .contains("Luma cell 0 diff 4 exceeds threshold tau_y (3)"),
        "Failure reason must report exact luma threshold: {:?}",
        report_y4.failure_reason
    );

    // 3. Boundary tau_C = 4 on chroma cell 0 (cell index 16 of tile 2):
    // Pixel value 48 -> quantized 12 -> diff = 4 (tau_C = 4). Total L1 = 4 <= 36.
    let dec_tau_c_4 = PerturbedTileDecoder::new().with_cb_cells(vec![(0, 48)]);
    let report_c4 = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_tau_c_4));
    assert_eq!(
        report_c4.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "tau_C = 4 must pass Layer 1 verification: {:?}",
        report_c4.failure_reason
    );

    // 4. Boundary tau_C = 5 on chroma cell 0 (cell index 16 of tile 2):
    // Pixel value 52 -> quantized 13 -> diff = 5 (tau_C + 1). Total L1 = 5 <= 36.
    let dec_tau_c_5 = PerturbedTileDecoder::new().with_cb_cells(vec![(0, 52)]);
    let report_c5 = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_tau_c_5));
    assert_eq!(
        report_c5.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "tau_C = 5 must fail Layer 1 verification"
    );
    assert!(
        report_c5
            .failure_reason
            .as_ref()
            .unwrap()
            .contains("Chroma cell 16 diff 5 exceeds threshold tau_c (4)"),
        "Failure reason must report exact chroma threshold: {:?}",
        report_c5.failure_reason
    );

    // 5. Boundary tau_L1 = 36 across 12 cells:
    // 12 cells with diff = 3 -> sum = 36 <= 36.
    let luma_12_cells: Vec<(usize, u8)> = (0..12).map(|i| (i, 44)).collect();
    let dec_l1_36 = PerturbedTileDecoder::new().with_luma_cells(luma_12_cells);
    let report_l1_36 = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_l1_36));
    assert_eq!(
        report_l1_36.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "Total L1 = 36 must pass Layer 1 verification: {:?}",
        report_l1_36.failure_reason
    );

    // 6. Boundary tau_L1 = 37:
    // 12 cells with diff = 3 and 1 cell with diff = 1 -> sum = 37 > 36.
    let mut luma_13_cells: Vec<(usize, u8)> = (0..12).map(|i| (i, 44)).collect();
    luma_13_cells.push((12, 36)); // 36 >> 2 = 9; |9 - 8| = 1; sum = 36 + 1 = 37
    let dec_l1_37 = PerturbedTileDecoder::new().with_luma_cells(luma_13_cells);
    let report_l1_37 = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_l1_37));
    assert_eq!(
        report_l1_37.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Total L1 = 37 must fail Layer 1 verification"
    );
    assert!(
        report_l1_37
            .failure_reason
            .as_ref()
            .unwrap()
            .contains("Total L1 distance 37 across 24 cells exceeds threshold tau_l1_x24 (36)"),
        "Failure reason must report exact Total L1 threshold: {:?}",
        report_l1_37.failure_reason
    );
}

// ============================================================================
// 3. Compact Manifest Export Roundtrip & Verification
// ============================================================================

fn build_two_segment_fmp4_helper() -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut mp4 = Vec::new();

    // ftyp box
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"ftyp");
    mp4.extend_from_slice(b"isom");
    mp4.extend_from_slice(&[0u8; 4]);

    // moov box
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"moov");
    mp4.extend_from_slice(&8u32.to_be_bytes());
    mp4.extend_from_slice(b"mvhd");

    let mut ranges = Vec::new();
    for i in 1..=2 {
        let start = mp4.len();
        // moof box
        mp4.extend_from_slice(&16u32.to_be_bytes());
        mp4.extend_from_slice(b"moof");
        mp4.extend_from_slice(b"mfhd");
        mp4.extend_from_slice(&(i as u32).to_be_bytes());

        // mdat box
        mp4.extend_from_slice(&40u32.to_be_bytes());
        mp4.extend_from_slice(b"mdat");
        for byte_idx in 0..32 {
            mp4.push(((i * 37 + byte_idx * 19) % 256) as u8);
        }
        let end = mp4.len();
        ranges.push((start, end));
    }

    (mp4, ranges)
}

fn generate_two_segment_session(redact_seg_2: bool) -> (Vec<u8>, EsperManifest, [[u8; 24]; 64]) {
    let (raw_mp4, ranges) = build_two_segment_fmp4_helper();
    let mut signer = MockHardwareSigner::new_hybrid();
    let ephemeral_signer = EphemeralSigner::generate();
    let ephemeral_pubkey = ephemeral_signer.pubkey();

    let session_id = [0xAA; 16];
    let mut segment_roots = Vec::new();
    let mut disclosures = Vec::new();

    let uniform_digests: [[u8; 24]; 64] = std::array::from_fn(|_| [8u8; 24]);
    let mut seg2_orig_leaf_1 = [0u8; 32];
    let mut seg2_seed = [0u8; 16];

    for (i, &(start, end)) in ranges.iter().enumerate() {
        let seg_index = (i + 1) as u32;
        let seed_hash = Sha256::digest(format!("ESPER-EMPIRICAL-SEED-{seg_index}").as_bytes());
        let mut seed = [0u8; 16];
        seed.copy_from_slice(&seed_hash[..16]);

        let scorecard = Leaf0Payload::default();
        let scorecard_bytes = scorecard.to_cbor().unwrap();
        let fragment_bytes = &raw_mp4[start..end];

        let digests = if seg_index == 2 {
            uniform_digests
        } else {
            std::array::from_fn(|k| [((seg_index * 11 + k as u32) % 64) as u8; 24])
        };

        let mut builder = SegmentBuilder::new(seg_index, seed)
            .with_scorecard(scorecard_bytes)
            .with_tile_digests(digests)
            .with_audio_slices(empty_audio_slices());
        builder.update_segment_bytes(fragment_bytes);

        let commitment = builder.build().unwrap();
        segment_roots.push(commitment.segment_root());
        disclosures.push(commitment.disclosure.clone());

        if seg_index == 2 {
            let salts = derive_all_salts(&seed);
            seg2_orig_leaf_1 = leaf_hash(&salts[1], fragment_bytes);
            seg2_seed = seed;
        }
    }

    let init_bytes = esper_bmff::Fmp4Index::parse(&raw_mp4)
        .unwrap()
        .init_segment_bytes(&raw_mp4)
        .unwrap();
    let init_root = esper_bmff::compute_fmp4_init_root(init_bytes);
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&session_id, None).unwrap();
    let anchor = build_anchor(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        1_700_000_000_000,
        1,
        esper_attest::build_test_tsa_token_mldsa65(&[0xaa; 32], 1_700_000_000_000),
        ephemeral_pubkey,
        init_root,
        meta_hash,
        &signer,
    )
    .unwrap();

    let mut engine = L2SessionEngine::new(anchor.clone(), ephemeral_signer).unwrap();
    let mut chain_records = Vec::new();

    for (i, &root) in segment_roots.iter().enumerate() {
        let is_final = i == segment_roots.len() - 1;
        let record = engine
            .step_segment(&root, 1000, is_final, Some(&signer))
            .unwrap();
        chain_records.push(record);
    }
    engine.stop_session(Some(&mut signer)).unwrap();

    let mut manifest_builder = ManifestBuilder::new(session_id, anchor);

    if redact_seg_2 {
        let salts2 = derive_all_salts(&seg2_seed);
        let orig_tile_1_leaf_hash = leaf_hash(&salts2[2], &uniform_digests[0]);
        let orig_audio_0_leaf_hash = leaf_hash(&salts2[66], b"");

        let redacted_leaves = vec![
            RedactedLeafEntry::new(2, 1, seg2_orig_leaf_1),
            RedactedLeafEntry::new(2, 2, orig_tile_1_leaf_hash),
            RedactedLeafEntry::new(2, 66, orig_audio_0_leaf_hash),
        ];

        let covering_nodes = compute_covering_nodes(&seg2_seed, &[1, 2, 66]);
        disclosures[1].salt_disclosure = SaltDisclosure::punctured(covering_nodes);
        if let Some(dk) = disclosures[1].dk_table.as_mut() {
            dk.tiles[0].clear();
        }

        for (r, d) in chain_records.into_iter().zip(disclosures) {
            manifest_builder.add_segment(r, d);
        }
        manifest_builder.set_redacted_leaves(redacted_leaves);
    } else {
        for (r, d) in chain_records.into_iter().zip(disclosures) {
            manifest_builder.add_segment(r, d);
        }
    }

    let manifest = manifest_builder.build();
    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let final_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    (final_mp4, manifest, uniform_digests)
}

#[test]
fn test_empirical_compact_manifest_roundtrip_and_invariants() {
    let (mp4_bytes, full_manifest, _digests) = generate_two_segment_session(true);

    let decoder = PerturbedTileDecoder::new();

    // 1. Verify full manifest passes verification
    let full_report =
        verify_manifest_and_media_with_decoder(&full_manifest, &mp4_bytes, true, Some(&decoder));
    assert_eq!(
        full_report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "Full manifest must verify as VERIFIED_REDACTED_EXACT"
    );

    // 2. Export compact manifest
    let compact_manifest = to_compact_manifest(&full_manifest);

    // INVARIANT CHECK 1: Segment 1 (unredacted) MUST have DkTable stripped
    assert!(
        compact_manifest.segment_disclosures[0].dk_table.is_none(),
        "Compact manifest must strip DkTable on unredacted segment 1"
    );

    // INVARIANT CHECK 2: Segment 2 (redacted) MUST preserve DkTable
    assert!(
        compact_manifest.segment_disclosures[1].dk_table.is_some(),
        "Compact manifest MUST preserve DkTable on redacted segment 2"
    );

    // 3. Verify compact manifest directly against media
    let compact_report =
        verify_manifest_and_media_with_decoder(&compact_manifest, &mp4_bytes, true, Some(&decoder));
    assert_eq!(
        compact_report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "Compact manifest must verify as VERIFIED_REDACTED_EXACT: {:?}",
        compact_report.failure_reason
    );

    // 4. Verify compact manifest CBOR serialization roundtrip
    let cbor = serialize_manifest(&compact_manifest).expect("serialize compact manifest");
    let deserialized_compact = deserialize_manifest(&cbor).expect("deserialize compact manifest");
    let roundtrip_report = verify_manifest_and_media_with_decoder(
        &deserialized_compact,
        &mp4_bytes,
        true,
        Some(&decoder),
    );
    assert_eq!(
        roundtrip_report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "Deserialized compact manifest must verify as VERIFIED_REDACTED_EXACT"
    );

    // 5. Adversarial: Tamper DkTable in compact manifest -> MUST fail closed
    let mut tampered_compact = compact_manifest.clone();
    tampered_compact.segment_disclosures[1]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[2][0] ^= 0xEE;
    let tampered_report =
        verify_manifest_and_media_with_decoder(&tampered_compact, &mp4_bytes, true, Some(&decoder));
    assert_eq!(
        tampered_report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Tampered DkTable in compact manifest MUST produce TAMPERED_INVALID"
    );
}

// ============================================================================
// 4. Guard-Band Expansion & Inset Calculations
// ============================================================================

#[test]
fn test_empirical_guard_band_exact_boundary_expansion() {
    // 1920x1080 frame -> tile width = 240.0, tile height = 135.0
    // Test Tile (2, 2):
    // X span: [480.0, 720.0]
    // Y span: [270.0, 405.0]
    let center_tile = TileId::new(2, 2);
    let tiles = vec![center_tile];

    // Left edge boundary:
    // Distance 7.99 < 8.0 -> MUST expand to include left neighbor (2, 1)
    let bbox_left_expand = PixelBoundingBox {
        x0: 480.0 + 7.99,
        y0: 300.0,
        x1: 650.0,
        y1: 380.0,
    };
    let exp_left = expand_guard_band_tiles(&tiles, 1920, 1080, Some(&bbox_left_expand));
    assert!(
        exp_left.contains(&TileId::new(2, 1)),
        "x0 within 7.99px of left edge MUST expand to left neighbor (2, 1)"
    );

    // Distance 8.01 > 8.0 -> MUST NOT expand to left neighbor
    let bbox_left_no_expand = PixelBoundingBox {
        x0: 480.0 + 8.01,
        y0: 300.0,
        x1: 650.0,
        y1: 380.0,
    };
    let no_exp_left = expand_guard_band_tiles(&tiles, 1920, 1080, Some(&bbox_left_no_expand));
    assert!(
        !no_exp_left.contains(&TileId::new(2, 1)),
        "x0 beyond 8.01px from left edge MUST NOT expand to left neighbor"
    );

    // Right edge boundary:
    // Distance 7.99 < 8.0 -> MUST expand to right neighbor (2, 3)
    let bbox_right_expand = PixelBoundingBox {
        x0: 500.0,
        y0: 300.0,
        x1: 720.0 - 7.99,
        y1: 380.0,
    };
    let exp_right = expand_guard_band_tiles(&tiles, 1920, 1080, Some(&bbox_right_expand));
    assert!(
        exp_right.contains(&TileId::new(2, 3)),
        "x1 within 7.99px of right edge MUST expand to right neighbor (2, 3)"
    );

    // Distance 8.01 > 8.0 -> MUST NOT expand to right neighbor
    let bbox_right_no_expand = PixelBoundingBox {
        x0: 500.0,
        y0: 300.0,
        x1: 720.0 - 8.01,
        y1: 380.0,
    };
    let no_exp_right = expand_guard_band_tiles(&tiles, 1920, 1080, Some(&bbox_right_no_expand));
    assert!(
        !no_exp_right.contains(&TileId::new(2, 3)),
        "x1 beyond 8.01px from right edge MUST NOT expand to right neighbor"
    );

    // Top edge boundary:
    // Distance 7.99 < 8.0 -> MUST expand to top neighbor (1, 2)
    let bbox_top_expand = PixelBoundingBox {
        x0: 500.0,
        y0: 270.0 + 7.99,
        x1: 650.0,
        y1: 380.0,
    };
    let exp_top = expand_guard_band_tiles(&tiles, 1920, 1080, Some(&bbox_top_expand));
    assert!(
        exp_top.contains(&TileId::new(1, 2)),
        "y0 within 7.99px of top edge MUST expand to top neighbor (1, 2)"
    );

    // Distance 8.01 > 8.0 -> MUST NOT expand to top neighbor
    let bbox_top_no_expand = PixelBoundingBox {
        x0: 500.0,
        y0: 270.0 + 8.01,
        x1: 650.0,
        y1: 380.0,
    };
    let no_exp_top = expand_guard_band_tiles(&tiles, 1920, 1080, Some(&bbox_top_no_expand));
    assert!(
        !no_exp_top.contains(&TileId::new(1, 2)),
        "y0 beyond 8.01px from top edge MUST NOT expand to top neighbor"
    );

    // Bottom edge boundary:
    // Distance 7.99 < 8.0 -> MUST expand to bottom neighbor (3, 2)
    let bbox_bottom_expand = PixelBoundingBox {
        x0: 500.0,
        y0: 300.0,
        x1: 650.0,
        y1: 405.0 - 7.99,
    };
    let exp_bottom = expand_guard_band_tiles(&tiles, 1920, 1080, Some(&bbox_bottom_expand));
    assert!(
        exp_bottom.contains(&TileId::new(3, 2)),
        "y1 within 7.99px of bottom edge MUST expand to bottom neighbor (3, 2)"
    );

    // Distance 8.01 > 8.0 -> MUST NOT expand to bottom neighbor
    let bbox_bottom_no_expand = PixelBoundingBox {
        x0: 500.0,
        y0: 300.0,
        x1: 650.0,
        y1: 405.0 - 8.01,
    };
    let no_exp_bottom = expand_guard_band_tiles(&tiles, 1920, 1080, Some(&bbox_bottom_no_expand));
    assert!(
        !no_exp_bottom.contains(&TileId::new(3, 2)),
        "y1 beyond 8.01px from bottom edge MUST NOT expand to bottom neighbor"
    );
}

#[test]
fn test_empirical_guard_band_outer_bounds_safety() {
    // Corner (0, 0) tile with bbox at extreme top-left:
    // Bounding box touches (0, 0). There is no row -1 or col -1.
    let top_left = TileId::new(0, 0);
    let bbox_corner = PixelBoundingBox {
        x0: 0.0,
        y0: 0.0,
        x1: 100.0,
        y1: 100.0,
    };
    let exp_corner = expand_guard_band_tiles(&[top_left], 1920, 1080, Some(&bbox_corner));
    // Must contain top_left, must not panic or wrap around
    assert_eq!(exp_corner, vec![top_left]);

    // Corner (7, 7) tile with bbox at extreme bottom-right:
    let bottom_right = TileId::new(7, 7);
    let bbox_br = PixelBoundingBox {
        x0: 1800.0,
        y0: 1000.0,
        x1: 1920.0,
        y1: 1080.0,
    };
    let exp_br = expand_guard_band_tiles(&[bottom_right], 1920, 1080, Some(&bbox_br));
    assert_eq!(exp_br, vec![bottom_right]);
}

#[test]
fn test_empirical_guard_band_insets_topologies() {
    // Topology 1: Isolated center tile (3, 3)
    let center = TileId::new(3, 3);
    let insets_iso = compute_tile_insets(center, &[center]);
    assert_eq!(
        insets_iso,
        TileGuardBandInsets {
            top: 8,
            bottom: 8,
            left: 8,
            right: 8,
        },
        "Isolated interior tile must have 8px insets on all 4 borders"
    );

    // Topology 2: Outer corner tile (0, 0)
    let corner = TileId::new(0, 0);
    let insets_corner = compute_tile_insets(corner, &[corner]);
    assert_eq!(
        insets_corner,
        TileGuardBandInsets {
            top: 0,    // outer edge -> 0 inset
            bottom: 8, // borders unredacted neighbor (1, 0)
            left: 0,   // outer edge -> 0 inset
            right: 8,  // borders unredacted neighbor (0, 1)
        },
        "Outer corner tile must have 0px inset on outer boundaries and 8px on interior boundaries"
    );

    // Topology 3: 2x2 contiguous redacted block
    let block = vec![
        TileId::new(3, 3),
        TileId::new(3, 4),
        TileId::new(4, 3),
        TileId::new(4, 4),
    ];
    let insets_33 = compute_tile_insets(TileId::new(3, 3), &block);
    assert_eq!(
        insets_33,
        TileGuardBandInsets {
            top: 8,
            bottom: 0, // adjacent to (4, 3)
            left: 8,
            right: 0, // adjacent to (3, 4)
        }
    );

    let insets_44 = compute_tile_insets(TileId::new(4, 4), &block);
    assert_eq!(
        insets_44,
        TileGuardBandInsets {
            top: 0, // adjacent to (3, 4)
            bottom: 8,
            left: 0, // adjacent to (4, 3)
            right: 8,
        }
    );
}

// ============================================================================
// 5. CLI End-to-End Redaction and Verification Functionality
// ============================================================================

fn sign_test_photo_for_cli() -> (Vec<u8>, PathBuf) {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let stripped = strip_app11_markers(&raw_jpeg).unwrap();
    let scorecard = Leaf0Payload::default().to_cbor().unwrap();
    let tile_digests = extract_tile_digests_from_jpeg(&stripped).unwrap();

    let seed = [0x5A; 16];
    let commitment = PhotoSegmentBuilder::new(seed)
        .with_segment_index(1)
        .with_scorecard(scorecard)
        .with_stripped_jpeg(&stripped)
        .with_tile_digests(tile_digests)
        .build()
        .unwrap();

    let signer = MockHardwareSigner::new_hybrid();
    let ephemeral_signer = EphemeralSigner::generate();
    let header_root = esper_jpeg::compute_jpeg_header_root(&stripped).unwrap();
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x33; 16], None).unwrap();
    let anchor = build_anchor(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        1_700_000_000_000,
        1,
        esper_attest::build_test_tsa_token_mldsa65(&[0xaa; 32], 1_700_000_000_000),
        ephemeral_signer.pubkey(),
        header_root,
        meta_hash,
        &signer,
    )
    .unwrap();

    let mut engine = L2SessionEngine::new(anchor.clone(), ephemeral_signer).unwrap();
    let record = engine
        .step_segment(&commitment.segment_root(), 0, true, Some(&signer))
        .unwrap();

    let manifest = EsperManifest {
        spec_version: SPEC_VERSION_U8,
        session_id: [0x33; 16],
        session_anchor: anchor,
        chain_records: vec![record],
        segment_disclosures: vec![commitment.disclosure],
        redacted_leaves: None,
        t_max_receipt: None,
        diagnostics: None,
    };

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let signed_jpeg = inject_app11_jumbf(&stripped, &jumbf, 1).unwrap();

    let temp_dir = std::env::temp_dir().join(format!("esper_cli_test_{}", std::process::id()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    (signed_jpeg, temp_dir)
}

#[test]
fn test_empirical_cli_redact_and_verify_e2e() {
    let (signed_bytes, temp_dir) = sign_test_photo_for_cli();
    let input_path = temp_dir.join("input_signed.jpg");
    let output_path = temp_dir.join("output_redacted.jpg");
    std::fs::write(&input_path, &signed_bytes).unwrap();

    let bin = env!("CARGO_BIN_EXE_esper");

    // 1. Initial verify before redaction
    let status_init = Command::new(bin)
        .arg("verify")
        .arg(&input_path)
        .arg("--allow-test-roots")
        .arg("--json")
        .output()
        .expect("failed to execute esper verify");
    assert!(status_init.status.success());
    let init_json: serde_json::Value =
        serde_json::from_slice(&status_init.stdout).expect("valid json");
    assert_eq!(
        init_json["authenticity_status"], "VERIFIED_EXACT",
        "Initial verification must be VERIFIED_EXACT"
    );
    assert_eq!(
        init_json["telemetry_evaluation"]["rule_set_id"],
        "esper-l1-v1"
    );
    assert_eq!(
        init_json["telemetry_evaluation"]["overall_verdict"],
        "TELEMETRY_ABSENT"
    );
    assert_eq!(
        init_json["scorecard_summary"]["schema_ver"],
        serde_json::json!(1)
    );

    // 2. Redact tiles 1, 2, 9 via CLI
    let status_redact = Command::new(bin)
        .arg("redact")
        .arg(&input_path)
        .arg("--output")
        .arg(&output_path)
        .arg("--tiles")
        .arg("1,2,9")
        .output()
        .expect("failed to execute esper redact");
    assert!(
        status_redact.status.success(),
        "esper redact command failed: {}",
        String::from_utf8_lossy(&status_redact.stderr)
    );
    assert!(output_path.exists());

    // 3. Verify redacted output via CLI
    let status_verify_redacted = Command::new(bin)
        .arg("verify")
        .arg(&output_path)
        .arg("--allow-test-roots")
        .arg("--json")
        .output()
        .expect("failed to execute esper verify on redacted");
    assert!(status_verify_redacted.status.success());
    let red_json: serde_json::Value =
        serde_json::from_slice(&status_verify_redacted.stdout).expect("valid json");
    assert_eq!(
        red_json["authenticity_status"], "VERIFIED_REDACTED_EXACT",
        "Redacted file verification must be VERIFIED_REDACTED_EXACT"
    );
    assert_eq!(
        red_json["redaction_map"][0]["redacted_tiles"],
        serde_json::json!([1, 2, 9])
    );
    assert_eq!(
        red_json["redaction_map"][0]["raw_bytes_redacted"],
        serde_json::json!(true)
    );

    // 4. Adversarial: Tamper unredacted media byte in the redacted JPEG -> CLI verify MUST fail
    let mut tampered_bytes = std::fs::read(&output_path).unwrap();
    let len = tampered_bytes.len();
    tampered_bytes[len - 20] ^= 0xFF;
    let tampered_path = temp_dir.join("tampered_redacted.jpg");
    std::fs::write(&tampered_path, &tampered_bytes).unwrap();

    let status_verify_tampered = Command::new(bin)
        .arg("verify")
        .arg(&tampered_path)
        .arg("--allow-test-roots")
        .arg("--json")
        .output()
        .expect("failed to execute esper verify on tampered");
    assert!(
        !status_verify_tampered.status.success(),
        "CLI verification on tampered media MUST return non-zero exit code"
    );
    let tampered_json: serde_json::Value =
        serde_json::from_slice(&status_verify_tampered.stdout).expect("valid json");
    assert_eq!(
        tampered_json["authenticity_status"], "TAMPERED_INVALID",
        "Tampered redacted file must report TAMPERED_INVALID"
    );

    // 5. CLI validation rejection: Invalid tile index 65
    let status_invalid_tile = Command::new(bin)
        .arg("redact")
        .arg(&input_path)
        .arg("--output")
        .arg(temp_dir.join("bad.jpg"))
        .arg("--tiles")
        .arg("65")
        .output()
        .expect("failed to execute esper redact");
    assert!(
        !status_invalid_tile.status.success(),
        "CLI redact with tile 65 MUST fail"
    );
    let stderr = String::from_utf8_lossy(&status_invalid_tile.stderr);
    assert!(
        stderr.contains("Invalid tile index"),
        "Expected error message on invalid tile, got: {stderr}"
    );

    // 6. CLI validation rejection: Invalid segment index 0
    let status_invalid_seg = Command::new(bin)
        .arg("redact")
        .arg(&input_path)
        .arg("--output")
        .arg(temp_dir.join("bad2.jpg"))
        .arg("--segment")
        .arg("0")
        .arg("--tiles")
        .arg("1")
        .output()
        .expect("failed to execute esper redact");
    assert!(
        !status_invalid_seg.status.success(),
        "CLI redact with segment 0 MUST fail"
    );

    // Clean up
    let _ = std::fs::remove_dir_all(&temp_dir);
}
