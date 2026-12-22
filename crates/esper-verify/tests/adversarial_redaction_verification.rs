//! Adversarial stress tests for selective redaction and video Layer 1 verification.
//!
//! Empirically challenges:
//! 1. Seed-tree puncturing: mathematical salt un-derivability & rejection of leaked salts (Leaf 1, tiles, audio).
//! 2. Tampered pre-redaction Leaf 1: bit corruption & missing Leaf 1 entry fail-closed verification.
//! 3. Audio slice tampering: mutation of unmuted audio slices, mutated declared audio leaves.
//! 4. Missing/corrupted DkTable on redacted segments: fail-closed rejection.
//! 5. Missing Branch B on redacted segments: fail-closed rejection.
//! 6. Exact tolerance threshold boundary conditions (\tau_Y, \tau_C, \tau_L1).

use esper_bmff::replace_esper_uuid;
use esper_crypto::{
    compute_covering_nodes, derive_all_salts, derive_disclosed_salts, leaf_hash, EphemeralSigner,
};
use esper_jumbf::wrap_jumbf_manifest;
use esper_l1::{empty_audio_slices, SegmentBuilder};
use esper_l2::anchor::build_anchor;
use esper_l2::chain::L2SessionEngine;
use esper_l2::signer::MockHardwareSigner;
use esper_manifest::{serialize_manifest, ManifestBuilder};
use esper_types::{
    CanonicalCbor, EsperManifest, PuncturedNode, RedactedLeafEntry, SaltDisclosure,
    CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_STANDARD,
};
use esper_verify::{verify_session_with_decoder, AuthenticityStatus, DecodedFrame, FrameDecoder};
use sha2::{Digest, Sha256};

/// Builds a synthetic 2-segment fMP4 buffer.
fn build_synthetic_two_segment_fmp4() -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut mp4 = Vec::new();

    // ftyp box (16 bytes)
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"ftyp");
    mp4.extend_from_slice(b"isom");
    mp4.extend_from_slice(&[0u8; 4]);

    // moov box (16 bytes)
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"moov");
    mp4.extend_from_slice(&8u32.to_be_bytes());
    mp4.extend_from_slice(b"mvhd");

    let mut fragment_ranges = Vec::new();

    for i in 1..=2 {
        let frag_start = mp4.len();

        // moof box (16 bytes)
        mp4.extend_from_slice(&16u32.to_be_bytes());
        mp4.extend_from_slice(b"moof");
        mp4.extend_from_slice(b"mfhd");
        mp4.extend_from_slice(&(i as u32).to_be_bytes());

        // mdat box (40 bytes)
        mp4.extend_from_slice(&40u32.to_be_bytes());
        mp4.extend_from_slice(b"mdat");
        for byte_idx in 0..32 {
            mp4.push(((i * 41 + byte_idx * 17) % 256) as u8);
        }

        let frag_end = mp4.len();
        fragment_ranges.push((frag_start, frag_end));
    }

    (mp4, fragment_ranges)
}

/// Helper that generates an authenticated 2-segment session with segment 2 redacted.
fn build_redacted_test_session() -> (Vec<u8>, EsperManifest, [[u8; 24]; 64], [u8; 16]) {
    let (raw_mp4, fragment_ranges) = build_synthetic_two_segment_fmp4();
    let mut signer = MockHardwareSigner::new_hybrid();
    let ephemeral_signer = EphemeralSigner::generate();
    let ephemeral_pubkey = ephemeral_signer.pubkey();

    let session_id = [0x55; 16];
    let mut segment_roots = Vec::new();
    let mut disclosures = Vec::new();

    // Uniform tile digests: cell value 8 (32 >> 2)
    let uniform_tile_digests: [[u8; 24]; 64] = std::array::from_fn(|_| [8u8; 24]);
    let mut seg2_orig_leaf_1 = [0u8; 32];
    let mut seg2_seed = [0u8; 16];

    for (i, &(start, end)) in fragment_ranges.iter().enumerate() {
        let seg_index = (i + 1) as u32;
        let mut seed = [0u8; 16];
        let seed_hash = Sha256::digest(format!("ESPER-ADV-SEED-{seg_index}").as_bytes());
        seed.copy_from_slice(&seed_hash[..16]);

        let scorecard = esper_telemetry::telemetry_blind_leaf0(1_700_000_000_000);
        let scorecard_bytes = scorecard.to_cbor().unwrap();
        let fragment_bytes = &raw_mp4[start..end];

        let digests = if seg_index == 2 {
            uniform_tile_digests
        } else {
            std::array::from_fn(|k| [((seg_index * 7 + k as u32) % 64) as u8; 24])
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

    // Puncture segment 2:
    // Redact Leaf 1 (raw bytes), Leaf 2 (Tile 1), Leaf 66 (Audio Slice 0)
    let salts2 = derive_all_salts(&seg2_seed);
    let orig_tile_1_leaf_hash = leaf_hash(&salts2[2], &uniform_tile_digests[0]);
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

    let mut manifest_builder = ManifestBuilder::new(session_id, anchor);
    for (r, d) in chain_records.into_iter().zip(disclosures) {
        manifest_builder.add_segment(r, d);
    }
    manifest_builder.set_redacted_leaves(redacted_leaves);
    let manifest = manifest_builder.build();

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let final_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    (final_mp4, manifest, uniform_tile_digests, seg2_seed)
}

struct ParametricFrameDecoder {
    luma_val: u8,
    chroma_val: u8,
}

impl ParametricFrameDecoder {
    fn new(luma_val: u8, chroma_val: u8) -> Self {
        Self {
            luma_val,
            chroma_val,
        }
    }
}

impl FrameDecoder for ParametricFrameDecoder {
    fn decode_segment(
        &self,
        _init: Vec<u8>,
        _fragment: Vec<u8>,
    ) -> Result<Vec<DecodedFrame>, String> {
        let width = 64;
        let height = 64;
        let y_plane = vec![self.luma_val; 64 * 64];
        let cb_plane = vec![self.chroma_val; 32 * 32];
        let cr_plane = vec![self.chroma_val; 32 * 32];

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

// -----------------------------------------------------------------------------
// 1. Seed-Tree Puncturing & Salt Leakage Attacks
// -----------------------------------------------------------------------------

#[test]
fn test_adversarial_puncturing_cannot_derive_redacted_salts() {
    let (_mp4, manifest, _digests, seed) = build_redacted_test_session();
    let punctured_nodes = manifest.segment_disclosures[1]
        .salt_disclosure
        .punctured_nodes
        .as_ref()
        .expect("Segment 2 must be punctured");

    let derived_salts = derive_disclosed_salts(punctured_nodes).unwrap();

    // Verify unredacted salts ARE derivable
    assert!(
        derived_salts.contains_key(&0),
        "Leaf 0 (Scorecard) must be derivable"
    );
    assert!(
        derived_salts.contains_key(&3),
        "Leaf 3 (Tile 2) must be derivable"
    );
    assert!(
        derived_salts.contains_key(&67),
        "Leaf 67 (Audio 1) must be derivable"
    );

    // Verify redacted leaves are NOT derivable
    assert!(
        !derived_salts.contains_key(&1),
        "Leaf 1 salt must NOT be derivable"
    );
    assert!(
        !derived_salts.contains_key(&2),
        "Leaf 2 (Tile 1) salt must NOT be derivable"
    );
    assert!(
        !derived_salts.contains_key(&66),
        "Leaf 66 (Audio 0) salt must NOT be derivable"
    );

    // Double-check against actual ground-truth salts
    let all_salts = derive_all_salts(&seed);
    for (&idx, &derived_salt) in &derived_salts {
        assert_eq!(
            derived_salt, all_salts[idx as usize],
            "Derivable salt for leaf {idx} must match"
        );
    }
}

#[test]
fn test_adversarial_leaked_tile_salt_fails() {
    let (raw_mp4, mut manifest, _digests, seed) = build_redacted_test_session();
    let all_salts = derive_all_salts(&seed);

    // Leak salt for Tile 1 (Leaf 2) at depth 7
    let leaked_tile_node = PuncturedNode::new(7, 2, all_salts[2]);
    manifest.segment_disclosures[1]
        .salt_disclosure
        .punctured_nodes
        .as_mut()
        .unwrap()
        .push(leaked_tile_node);

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = ParametricFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .unwrap()
        .contains("improperly disclosed"));
}

#[test]
fn test_adversarial_leaked_audio_salt_fails() {
    let (raw_mp4, mut manifest, _digests, seed) = build_redacted_test_session();
    let all_salts = derive_all_salts(&seed);

    // Leak salt for Audio Slice 0 (Leaf 66) at depth 7
    let leaked_audio_node = PuncturedNode::new(7, 66, all_salts[66]);
    manifest.segment_disclosures[1]
        .salt_disclosure
        .punctured_nodes
        .as_mut()
        .unwrap()
        .push(leaked_audio_node);

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = ParametricFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .unwrap()
        .contains("improperly disclosed"));
}

// -----------------------------------------------------------------------------
// 2. Pre-Redaction Leaf 1 Tampering & Omission Attacks
// -----------------------------------------------------------------------------

#[test]
fn test_adversarial_missing_pre_redaction_leaf_1_fails() {
    let (raw_mp4, mut manifest, _digests, _seed) = build_redacted_test_session();

    // Remove Leaf 1 from redacted_leaves
    if let Some(leaves) = &mut manifest.redacted_leaves {
        leaves.retain(|e| !(e.segment_index == 2 && e.leaf_index == 1));
    }

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = ParametricFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .unwrap()
        .contains("Missing original leaf_1 hash"));
}

#[test]
fn test_adversarial_tampered_pre_redaction_leaf_1_fails() {
    let (raw_mp4, mut manifest, _digests, _seed) = build_redacted_test_session();

    // Corrupt 1 bit of Leaf 1 hash in redacted_leaves
    if let Some(leaves) = &mut manifest.redacted_leaves {
        for leaf in leaves.iter_mut() {
            if leaf.segment_index == 2 && leaf.leaf_index == 1 {
                leaf.leaf_hash[31] ^= 0x01;
            }
        }
    }

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = ParametricFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .unwrap()
        .contains("Redacted root mismatch"));
}

// -----------------------------------------------------------------------------
// 3. Audio Tampering Attacks
// -----------------------------------------------------------------------------

#[test]
fn test_adversarial_tamper_unredacted_segment_audio_slice_fails() {
    let (mut mp4, _manifest, _digests, _seed) = build_redacted_test_session();

    // Segment 1 is unredacted. Its mdat payload spans bytes 56..88.
    // Mutate an audio byte in Segment 1 mdat
    mp4[60] ^= 0xAA;

    let decoder = ParametricFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Mutating media bytes in unredacted segment must fail Leaf 1 verification"
    );
    assert!(report
        .failure_reason
        .unwrap()
        .contains("Leaf 1 hash mismatch"));
}

#[test]
fn test_adversarial_tamper_redacted_audio_leaf_hash_fails() {
    let (raw_mp4, mut manifest, _digests, _seed) = build_redacted_test_session();

    // Leaf 66 is the redacted audio leaf. Mutate its pre-redaction hash.
    if let Some(leaves) = &mut manifest.redacted_leaves {
        for leaf in leaves.iter_mut() {
            if leaf.segment_index == 2 && leaf.leaf_index == 66 {
                leaf.leaf_hash[0] ^= 0xFF;
            }
        }
    }

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = ParametricFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Tampering redacted audio leaf hash must cause Branch B mismatch"
    );
    assert!(report
        .failure_reason
        .unwrap()
        .contains("Branch B does not match"));
}

// -----------------------------------------------------------------------------
// 4. Missing / Corrupted DkTable on Redacted Segments
// -----------------------------------------------------------------------------

#[test]
fn test_adversarial_missing_dktable_on_redacted_segment_fails() {
    let (raw_mp4, mut manifest, _digests, _seed) = build_redacted_test_session();

    // Strip DkTable from redacted segment 2
    manifest.segment_disclosures[1].dk_table = None;

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = ParametricFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Missing DkTable on redacted segment must fail closed"
    );
    assert!(report
        .failure_reason
        .unwrap()
        .contains("Missing DkTable in redacted segment"));
}

#[test]
fn test_adversarial_corrupted_dktable_size_fails() {
    let (raw_mp4, mut manifest, _digests, _seed) = build_redacted_test_session();

    // Truncate DkTable to 63 tiles instead of 64
    if let Some(dk) = &mut manifest.segment_disclosures[1].dk_table {
        dk.tiles.pop();
    }

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = ParametricFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .unwrap()
        .contains("Invalid DkTable size"));
}

// -----------------------------------------------------------------------------
// 5. Missing Branch B on Redacted Segments
// -----------------------------------------------------------------------------

#[test]
fn test_adversarial_missing_branch_b_fails() {
    let (raw_mp4, mut manifest, _digests, _seed) = build_redacted_test_session();

    // Remove mandatory branch_b from segment 2 disclosure
    manifest.segment_disclosures[1].branch_b = None;

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = ParametricFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Missing branch_b must fail closed"
    );
    assert!(report.failure_reason.unwrap().contains("Missing branch_b"));
}

// -----------------------------------------------------------------------------
// 6. Tolerance Boundary Attacks (\tau_Y, \tau_C, \tau_L1)
// -----------------------------------------------------------------------------

#[test]
fn test_adversarial_tolerance_luma_boundary() {
    let (mp4_bytes, _manifest, _digests, _seed) = build_redacted_test_session();

    // Original quantized luma = 8 (pixel val 32).
    // \tau_Y = 3, \tau_L1 = 36.
    // Uniform shift: Pixel 40 -> 40 >> 2 = 10. Delta = 2.
    // 16 cells * 2 = 32 <= 36 (\tau_L1), max_luma = 2 <= 3. Should PASS!
    let dec_pass = ParametricFrameDecoder::new(40, 32);
    let report_pass = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_pass));
    assert_eq!(
        report_pass.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );

    // Uniform shift: Pixel 44 -> 44 >> 2 = 11. Delta = 3.
    // 16 cells * 3 = 48 > 36 (\tau_L1). Must FAIL on total L1!
    let dec_fail_l1 = ParametricFrameDecoder::new(44, 32);
    let report_fail_l1 = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_fail_l1));
    assert_eq!(
        report_fail_l1.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report_fail_l1
        .failure_reason
        .unwrap()
        .contains("exceeded tolerance thresholds"));

    // Pixel 48 -> 48 >> 2 = 12. Delta = 4 > \tau_Y (3). Must FAIL!
    let dec_fail = ParametricFrameDecoder::new(48, 32);
    let report_fail = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_fail));
    assert_eq!(
        report_fail.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report_fail
        .failure_reason
        .unwrap()
        .contains("exceeded tolerance thresholds"));
}

struct SingleCellPerturbedDecoder {
    target_tile: (u8, u8),
    cell_delta: u8,
}

impl FrameDecoder for SingleCellPerturbedDecoder {
    fn decode_segment(
        &self,
        _init: Vec<u8>,
        _fragment: Vec<u8>,
    ) -> Result<Vec<DecodedFrame>, String> {
        let width = 64u32;
        let height = 64u32;
        let mut y_plane = vec![32u8; 64 * 64];
        let cb_plane = vec![32u8; 32 * 32];
        let cr_plane = vec![32u8; 32 * 32];

        // Tile (row, col) is 8x8 pixels.
        // Cell (0, 0) inside tile is top-left 2x2 pixels.
        let tile_r = self.target_tile.0 as usize;
        let tile_c = self.target_tile.1 as usize;
        let start_y = tile_r * 8;
        let start_x = tile_c * 8;

        for dy in 0..2 {
            for dx in 0..2 {
                let pixel_idx = (start_y + dy) * 64 + (start_x + dx);
                y_plane[pixel_idx] = 32 + (self.cell_delta << 2);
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
fn test_adversarial_tolerance_single_cell_exact_tau_y_boundary() {
    let (mp4_bytes, _manifest, _digests, _seed) = build_redacted_test_session();

    // Perturb unredacted Tile (0, 1):
    // Cell delta = 3 (exact \tau_Y boundary). Total L1 = 3 <= 36. Must PASS!
    let dec_tau_y_pass = SingleCellPerturbedDecoder {
        target_tile: (0, 1),
        cell_delta: 3,
    };
    let report_pass = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_tau_y_pass));
    assert_eq!(
        report_pass.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );

    // Cell delta = 4 (exceeds \tau_Y boundary by 1 step). Total L1 = 4 <= 36. Must FAIL!
    let dec_tau_y_fail = SingleCellPerturbedDecoder {
        target_tile: (0, 1),
        cell_delta: 4,
    };
    let report_fail = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_tau_y_fail));
    assert_eq!(
        report_fail.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report_fail
        .failure_reason
        .unwrap()
        .contains("exceeded tolerance thresholds"));
}

#[test]
fn test_adversarial_tolerance_chroma_boundary() {
    let (mp4_bytes, _manifest, _digests, _seed) = build_redacted_test_session();

    // Original quantized chroma = 8 (pixel val 32).
    // \tau_C = 4.
    // Pixel 48 -> 48 >> 2 = 12. Delta = |12 - 8| = 4. Should PASS!
    let dec_pass = ParametricFrameDecoder::new(32, 48);
    let report_pass = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_pass));
    assert_eq!(
        report_pass.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );

    // Pixel 52 -> 52 >> 2 = 13. Delta = |13 - 8| = 5 > \tau_C (4). Must FAIL!
    let dec_fail = ParametricFrameDecoder::new(32, 52);
    let report_fail = verify_session_with_decoder(&mp4_bytes, true, Some(&dec_fail));
    assert_eq!(
        report_fail.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report_fail
        .failure_reason
        .unwrap()
        .contains("exceeded tolerance thresholds"));
}

#[test]
fn test_adversarial_redacted_mp4_moov_before_ftyp_fails_closed() {
    let (mp4_bytes, _manifest, _digests, _seed) = build_redacted_test_session();

    // Verify valid ordering passes first.
    let dec = ParametricFrameDecoder::new(32, 32);
    let ok_report = verify_session_with_decoder(&mp4_bytes, true, Some(&dec));
    assert_eq!(
        ok_report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );

    // Reorder the valid signed redacted MP4 so moov precedes ftyp with an intermediate free box.
    // All segment bytes and JUMBF manifest signatures remain untouched and valid!
    // Original layout from build_synthetic_two_segment_fmp4: ftyp(0..16), moov(16..32), rest(32..).
    let ftyp = &mp4_bytes[0..16];
    let moov = &mp4_bytes[16..32];
    let rest = &mp4_bytes[32..];
    assert_eq!(&ftyp[4..8], b"ftyp");
    assert_eq!(&moov[4..8], b"moov");

    let mut reordered = Vec::with_capacity(mp4_bytes.len() + 8);
    reordered.extend_from_slice(moov);
    reordered.extend_from_slice(&8u32.to_be_bytes());
    reordered.extend_from_slice(b"free");
    reordered.extend_from_slice(ftyp);
    reordered.extend_from_slice(rest);

    let fail_report = verify_session_with_decoder(&reordered, true, Some(&dec));
    assert_eq!(
        fail_report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(fail_report.failure_reason.is_some());
}

#[test]
fn test_adversarial_leaf1_only_zero_media_redaction_and_mixed_frame_dimensions_fail() {
    let (raw_mp4, fragment_ranges) = build_synthetic_two_segment_fmp4();
    let mut signer = MockHardwareSigner::new_hybrid();
    let ephemeral_signer = EphemeralSigner::generate();
    let ephemeral_pubkey = ephemeral_signer.pubkey();

    let uniform_tile_digests: [[u8; 24]; 64] = std::array::from_fn(|_| [8u8; 24]);
    let mut segment_roots = Vec::new();
    let mut disclosures = Vec::new();
    let mut seg2_leaf_1 = [0u8; 32];
    let mut seg2_seed = [0u8; 16];

    for (i, &(start, end)) in fragment_ranges.iter().enumerate() {
        let seg_index = (i + 1) as u32;
        let mut seed = [0u8; 16];
        let seed_hash = Sha256::digest(format!("ESPER-L1ONLY-SEED-{seg_index}").as_bytes());
        seed.copy_from_slice(&seed_hash[..16]);
        let scorecard_bytes = esper_telemetry::telemetry_blind_leaf0(1_700_000_000_000)
            .to_cbor()
            .unwrap();
        let fragment_bytes = &raw_mp4[start..end];
        let mut builder = SegmentBuilder::new(seg_index, seed)
            .with_scorecard(scorecard_bytes)
            .with_tile_digests(uniform_tile_digests)
            .with_audio_slices(empty_audio_slices());
        builder.update_segment_bytes(fragment_bytes);
        let commitment = builder.build().unwrap();
        segment_roots.push(commitment.segment_root());
        disclosures.push(commitment.disclosure.clone());
        if seg_index == 2 {
            let salts = derive_all_salts(&seed);
            seg2_leaf_1 = leaf_hash(&salts[1], fragment_bytes);
            seg2_seed = seed;
        }
    }

    let init_bytes = esper_bmff::Fmp4Index::parse(&raw_mp4)
        .unwrap()
        .init_segment_bytes(&raw_mp4)
        .unwrap();
    let init_root = esper_bmff::compute_fmp4_init_root(init_bytes);
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x77; 16], None).unwrap();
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
        chain_records.push(
            engine
                .step_segment(&root, 1000, is_final, Some(&signer))
                .unwrap(),
        );
    }
    engine.stop_session(Some(&mut signer)).unwrap();

    // 1. Leaf 1-only redaction (empty tile/audio redactions) must fail closed
    let covering_nodes = compute_covering_nodes(&seg2_seed, &[1]);
    disclosures[1].salt_disclosure = SaltDisclosure::punctured(covering_nodes);
    let mut builder = ManifestBuilder::new([0x77; 16], anchor);
    for (rec, disc) in chain_records.into_iter().zip(disclosures) {
        builder.add_segment(rec, disc);
    }
    let mut manifest = builder.build();
    manifest.redacted_leaves = Some(vec![RedactedLeafEntry::new(2, 1, seg2_leaf_1)]);
    let cbor = serialize_manifest(&manifest).unwrap();
    let mp4_leaf1_only = replace_esper_uuid(&raw_mp4, &wrap_jumbf_manifest(&cbor)).unwrap();

    let dec = ParametricFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&mp4_leaf1_only, true, Some(&dec));
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // 2. Mixed frame dimensions from FrameDecoder on a legitimately redacted video must fail closed
    struct MixedDimDecoder;
    impl FrameDecoder for MixedDimDecoder {
        fn decode_segment(
            &self,
            _init_bytes: Vec<u8>,
            _segment_bytes: Vec<u8>,
        ) -> Result<Vec<DecodedFrame>, String> {
            Ok(vec![
                DecodedFrame {
                    width: 64,
                    height: 64,
                    y_plane: vec![32; 64 * 64],
                    cb_plane: vec![32; 32 * 32],
                    cr_plane: vec![32; 32 * 32],
                    y_stride: 64,
                    cb_stride: 32,
                    cr_stride: 32,
                },
                DecodedFrame {
                    width: 32,
                    height: 32,
                    y_plane: vec![32; 32 * 32],
                    cb_plane: vec![32; 16 * 16],
                    cr_plane: vec![32; 16 * 16],
                    y_stride: 32,
                    cb_stride: 16,
                    cr_stride: 16,
                },
            ])
        }
    }
    let (valid_redacted_mp4, _, _, _) = build_redacted_test_session();
    let mixed_report =
        verify_session_with_decoder(&valid_redacted_mp4, true, Some(&MixedDimDecoder));
    assert_eq!(
        mixed_report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(mixed_report
        .failure_reason
        .unwrap()
        .contains("Inconsistent decoded frame dimensions"));
}
