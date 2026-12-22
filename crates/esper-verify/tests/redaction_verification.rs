//! Integration and negative tests for Video Layer 1 Redaction Verification.

use esper_bmff::replace_esper_uuid;
use esper_crypto::{compute_covering_nodes, derive_all_salts, leaf_hash, EphemeralSigner};
use esper_jumbf::wrap_jumbf_manifest;
use esper_l1::{empty_audio_slices, SegmentBuilder};
use esper_l2::anchor::build_anchor;
use esper_l2::chain::L2SessionEngine;
use esper_l2::signer::MockHardwareSigner;
use esper_manifest::{serialize_manifest, to_compact_manifest, ManifestBuilder};
use esper_types::{
    CanonicalCbor, EsperManifest, RedactedLeafEntry, SaltDisclosure, CRYPTO_SUITE_P256_SW_MLDSA,
    PROFILE_STANDARD,
};
use esper_verify::{
    verify_manifest_and_media_with_decoder, verify_session_with_decoder, AuthenticityStatus,
    CompletenessStatus, DecodedFrame, FrameDecoder,
};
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
fn build_redacted_test_session() -> (Vec<u8>, EsperManifest, [[u8; 24]; 64]) {
    let (raw_mp4, fragment_ranges) = build_synthetic_two_segment_fmp4();
    let mut signer = MockHardwareSigner::new_hybrid();
    let ephemeral_signer = EphemeralSigner::generate();
    let ephemeral_pubkey = ephemeral_signer.pubkey();

    let session_id = [0x77; 16];
    let mut segment_roots = Vec::new();
    let mut disclosures = Vec::new();

    // Prepare tile digests for segment 2: each cell has value 32 (quantized: 32 >> 2 = 8)
    let uniform_tile_digests: [[u8; 24]; 64] = std::array::from_fn(|_| [8u8; 24]);

    let mut seg2_orig_leaf_1 = [0u8; 32];
    let mut seg2_seed = [0u8; 16];

    for (i, &(start, end)) in fragment_ranges.iter().enumerate() {
        let seg_index = (i + 1) as u32;
        let mut seed = [0u8; 16];
        let seed_hash = Sha256::digest(format!("ESPER-TEST-SEED-{seg_index}").as_bytes());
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

    // Build Anchor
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

    // Now puncture segment 2 in disclosures:
    // Redact Leaf 1, Leaf 2 (Tile 1), Leaf 66 (Audio Slice 0)
    let salts2 = derive_all_salts(&seg2_seed);
    let orig_tile_1_leaf_hash = leaf_hash(&salts2[2], &uniform_tile_digests[0]);
    let orig_audio_0_leaf_hash = leaf_hash(&salts2[66], b"");

    let redacted_leaves = vec![
        RedactedLeafEntry::new(2, 1, seg2_orig_leaf_1),
        RedactedLeafEntry::new(2, 2, orig_tile_1_leaf_hash),
        RedactedLeafEntry::new(2, 66, orig_audio_0_leaf_hash),
    ];

    let covering_nodes = compute_covering_nodes(&seg2_seed, &[1, 2, 66]);

    // Update segment 2 disclosure to punctured and clear redacted tile digest in DkTable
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

    (final_mp4, manifest, uniform_tile_digests)
}

/// Mock frame decoder that produces 64x64 frames with uniform pixel values.
struct MockFrameDecoder {
    luma_val: u8,
    chroma_val: u8,
}

impl MockFrameDecoder {
    fn new(luma_val: u8, chroma_val: u8) -> Self {
        Self {
            luma_val,
            chroma_val,
        }
    }
}

impl FrameDecoder for MockFrameDecoder {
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

#[test]
fn test_redacted_video_honest_decoder_verified_redacted_exact() {
    let (mp4_bytes, _manifest, _expected_digests) = build_redacted_test_session();

    // Decoder returns frames with luma = 32 (quantized: 32 >> 2 = 8), perfectly matching DkTable
    let decoder = MockFrameDecoder::new(32, 32);

    let report = verify_session_with_decoder(&mp4_bytes, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "Honest decoder must produce VERIFIED_REDACTED_EXACT, got {:?}: {:?}",
        report.authenticity_status,
        report.failure_reason
    );
    assert_eq!(report.completeness, CompletenessStatus::CompleteSession);
    assert_eq!(report.segment_count, Some(2));
    assert_eq!(report.redaction_map.len(), 1);

    let red = &report.redaction_map[0];
    assert_eq!(red.segment_index, 2);
    assert_eq!(red.redacted_tiles, vec![1]);
    assert_eq!(red.redacted_audio_slices, vec![0]);
    assert!(red.raw_bytes_redacted);
}

#[test]
fn test_redacted_video_unredacted_tile_exceeds_tolerance_fails() {
    let (mp4_bytes, _manifest, _expected_digests) = build_redacted_test_session();

    // Decoder returns frames with luma = 64 (quantized: 64 >> 2 = 16)
    // Original tile digest had 8. Difference = |8 - 16| = 8 > tau_Y (3) -> exceeds tolerance!
    let decoder = MockFrameDecoder::new(64, 32);

    let report = verify_session_with_decoder(&mp4_bytes, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Exceeding tolerance on unredacted tiles must fail with TAMPERED_INVALID"
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("exceeded tolerance thresholds"));
}

#[test]
fn test_redacted_video_tampered_unredacted_tile_in_dktable_fails() {
    let (raw_mp4, mut manifest, _expected_digests) = build_redacted_test_session();

    // ATTACK: Attacker modifies an unredacted tile (Tile 2) in DkTable
    if let Some(dk_table) = &mut manifest.segment_disclosures[1].dk_table {
        dk_table.tiles[1][0] ^= 0xFF; // tamper tile 2 digest
    }

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    // Without decoder: fails because FrameDecoder is strictly required for redacted video
    let report_no_dec = verify_session_with_decoder(&tampered_mp4, true, None);
    assert_eq!(
        report_no_dec.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report_no_dec
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("FrameDecoder required for media tile verification"));

    // With decoder: also fails on tolerance mismatch
    let decoder = MockFrameDecoder::new(32, 32);
    let report_dec = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));
    assert_eq!(
        report_dec.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report_dec
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("exceeded tolerance thresholds"));
}

#[test]
fn test_redacted_video_leaked_punctured_salt_fails() {
    let (raw_mp4, mut manifest, _expected_digests) = build_redacted_test_session();

    // ATTACK: Attacker improperly discloses salt for Leaf 1 (or Leaf 2) in punctured covering nodes
    let seed_hash = Sha256::digest(b"ESPER-TEST-SEED-2");
    let mut seed = [0u8; 16];
    seed.copy_from_slice(&seed_hash[..16]);
    let salts = derive_all_salts(&seed);

    // Injected a node at depth 7 for Leaf 1
    let leaked_node = esper_types::PuncturedNode::new(7, 1, salts[1]);
    manifest.segment_disclosures[1]
        .salt_disclosure
        .punctured_nodes
        .as_mut()
        .unwrap()
        .push(leaked_node);

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = MockFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Improperly disclosing salt for redacted leaf must fail closed"
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("improperly disclosed"));
}

#[test]
fn test_compact_manifest_export_preserves_redacted_dktable() {
    let (mp4_bytes, manifest, _expected_digests) = build_redacted_test_session();

    // Convert to compact manifest
    let compact = to_compact_manifest(&manifest);

    // Unredacted segment 1 must have DkTable stripped
    assert!(
        compact.segment_disclosures[0].dk_table.is_none(),
        "Unredacted segment must omit DkTable in compact manifest"
    );

    // Redacted segment 2 MUST preserve DkTable
    assert!(
        compact.segment_disclosures[1].dk_table.is_some(),
        "Redacted segment MUST preserve DkTable in compact manifest"
    );

    // Verify compact manifest passes verification with honest FrameDecoder
    let decoder = MockFrameDecoder::new(32, 32);
    let report = verify_manifest_and_media_with_decoder(&compact, &mp4_bytes, true, Some(&decoder));
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "Compact manifest with preserved redacted DkTable must verify: {:?}",
        report.failure_reason
    );
}

#[test]
fn test_redacted_video_tampered_pre_redaction_leaf_1_hash_fails() {
    let (raw_mp4, mut manifest, _expected_digests) = build_redacted_test_session();

    // ATTACK: Attacker modifies the recorded Leaf 1 pre-redaction hash
    if let Some(leaves) = &mut manifest.redacted_leaves {
        for leaf in leaves.iter_mut() {
            if leaf.segment_index == 2 && leaf.leaf_index == 1 {
                leaf.leaf_hash[0] ^= 0xFF;
            }
        }
    }

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = MockFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Tampering pre-redaction Leaf 1 hash must fail with TAMPERED_INVALID"
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Redacted root mismatch"));
}

#[test]
fn test_redacted_video_missing_frame_decoder_fails_closed() {
    let (raw_mp4, _manifest, _expected_digests) = build_redacted_test_session();

    // Verifying redacted video without FrameDecoder MUST fail closed with TamperedInvalid
    let report = verify_session_with_decoder(&raw_mp4, true, None);

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Redacted video without FrameDecoder MUST fail closed with TAMPERED_INVALID"
    );
    assert!(
        report
            .failure_reason
            .as_ref()
            .unwrap()
            .contains("Cannot verify redacted video segment 2: FrameDecoder required for media tile verification"),
        "Failure reason must indicate FrameDecoder required: {:?}",
        report.failure_reason
    );
}

#[test]
fn test_verifier_structure_count_mismatch_disclosures_fails_closed() {
    let (raw_mp4, mut manifest, _expected_digests) = build_redacted_test_session();

    // Adversary truncates segment_disclosures to 1, while chain_records and MP4 have 2
    manifest.segment_disclosures.truncate(1);

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = MockFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Truncated disclosures MUST fail closed with TAMPERED_INVALID"
    );
    assert!(
        report.failure_reason.as_ref().unwrap().contains(
            "Structure count mismatch: MP4 fragments (2), chain records (2), disclosures (1)"
        ),
        "Failure reason must report structure count mismatch: {:?}",
        report.failure_reason
    );
}

#[test]
fn test_verifier_segment_index_alignment_mismatch_fails_closed() {
    let (raw_mp4, mut manifest, _expected_digests) = build_redacted_test_session();

    // Adversary tampers disclosure segment_index alignment
    manifest.segment_disclosures[0].segment_index = 99;

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = MockFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Misaligned segment index MUST fail closed with TAMPERED_INVALID"
    );
    assert!(
        report.failure_reason.as_ref().unwrap().contains(
            "Mismatched segment index at position 0: chain record has 1, disclosure has 99"
        ),
        "Failure reason must report mismatched segment index: {:?}",
        report.failure_reason
    );
}

#[test]
fn test_verifier_corrupt_scorecard_cbor_in_segment_fails_closed() {
    let (raw_mp4, mut manifest, _expected_digests) = build_redacted_test_session();

    // Adversary injects corrupt CBOR into segment 2 scorecard (while segment 1 is valid)
    manifest.segment_disclosures[1].scorecard = vec![0xFF, 0x00, 0xAA, 0x55];

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = MockFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Corrupted scorecard CBOR in segment 2 MUST fail closed with TAMPERED_INVALID"
    );
    assert!(
        report
            .failure_reason
            .as_ref()
            .unwrap()
            .contains("Invalid Leaf 0 CBOR in segment 2:"),
        "Failure reason must report invalid Leaf 0 CBOR in segment 2: {:?}",
        report.failure_reason
    );
}

#[test]
fn test_redacted_video_unpunctured_seed_fails_closed() {
    let (raw_mp4, mut manifest, _expected_digests) = build_redacted_test_session();

    let seed_hash = Sha256::digest(b"ESPER-TEST-SEED-2");
    let mut seed = [0u8; 16];
    seed.copy_from_slice(&seed_hash[..16]);

    // 1. Both seed and punctured_nodes set on redacted segment -> fail closed
    manifest.segment_disclosures[1].salt_disclosure.seed = Some(seed);
    let cbor_both = serialize_manifest(&manifest).unwrap();
    let jumbf_both = wrap_jumbf_manifest(&cbor_both);
    let mp4_both = replace_esper_uuid(&raw_mp4, &jumbf_both).unwrap();
    let decoder = MockFrameDecoder::new(32, 32);
    let rep_both = verify_session_with_decoder(&mp4_both, true, Some(&decoder));
    assert_eq!(
        rep_both.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(rep_both
        .failure_reason
        .as_deref()
        .unwrap_or("")
        .contains("Unpunctured root seed is forbidden"));

    // 2. Seed only (punctured_nodes cleared) on redacted segment -> fail closed
    manifest.segment_disclosures[1]
        .salt_disclosure
        .punctured_nodes = None;
    let cbor_seed_only = serialize_manifest(&manifest).unwrap();
    let jumbf_seed_only = wrap_jumbf_manifest(&cbor_seed_only);
    let mp4_seed_only = replace_esper_uuid(&raw_mp4, &jumbf_seed_only).unwrap();
    let rep_seed_only = verify_session_with_decoder(&mp4_seed_only, true, Some(&decoder));
    assert_eq!(
        rep_seed_only.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(rep_seed_only
        .failure_reason
        .as_deref()
        .unwrap_or("")
        .contains("Unpunctured root seed is forbidden"));
}

#[test]
fn test_redacted_video_leaked_dk_table_digest_fails_closed() {
    let (raw_mp4, mut manifest, expected_digests) = build_redacted_test_session();

    // Inject non-empty thumbnail back into redacted tile 0 (leaf 2)
    manifest.segment_disclosures[1]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0] = expected_digests[0].to_vec();

    let cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();
    let decoder = MockFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_deref()
        .unwrap_or("")
        .contains("leaked plaintext digest in DkTable"));
}

#[test]
fn test_redacted_video_rejects_duplicate_and_out_of_range_redacted_leaves() {
    let (raw_mp4, base_manifest, _expected_digests) = build_redacted_test_session();
    let decoder = MockFrameDecoder::new(32, 32);

    // 1. Duplicate (segment_index, leaf_index)
    let mut dup_manifest = base_manifest.clone();
    let first_tile = dup_manifest
        .redacted_leaves
        .as_ref()
        .unwrap()
        .iter()
        .find(|e| e.leaf_index == 2)
        .unwrap()
        .clone();
    dup_manifest
        .redacted_leaves
        .as_mut()
        .unwrap()
        .push(first_tile);
    let dup_jumbf = wrap_jumbf_manifest(&serialize_manifest(&dup_manifest).unwrap());
    let dup_mp4 = replace_esper_uuid(&raw_mp4, &dup_jumbf).unwrap();
    let rep_dup = verify_session_with_decoder(&dup_mp4, true, Some(&decoder));
    assert_eq!(
        rep_dup.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // 2. Out-of-range leaf_index (0 or 86)
    for bad_leaf in [0u8, 86u8] {
        let mut bad_manifest = base_manifest.clone();
        bad_manifest
            .redacted_leaves
            .as_mut()
            .unwrap()
            .push(RedactedLeafEntry::new(2, bad_leaf, [0x44; 32]));
        let bad_jumbf = wrap_jumbf_manifest(&serialize_manifest(&bad_manifest).unwrap());
        let bad_mp4 = replace_esper_uuid(&raw_mp4, &bad_jumbf).unwrap();
        let rep_bad = verify_session_with_decoder(&bad_mp4, true, Some(&decoder));
        assert_eq!(
            rep_bad.authenticity_status,
            AuthenticityStatus::TamperedInvalid
        );
    }

    // 3. Unknown segment_index (99)
    let mut unknown_seg_manifest = base_manifest;
    unknown_seg_manifest
        .redacted_leaves
        .as_mut()
        .unwrap()
        .push(RedactedLeafEntry::new(99, 2, [0x44; 32]));
    let unk_jumbf = wrap_jumbf_manifest(&serialize_manifest(&unknown_seg_manifest).unwrap());
    let unk_mp4 = replace_esper_uuid(&raw_mp4, &unk_jumbf).unwrap();
    let rep_unk = verify_session_with_decoder(&unk_mp4, true, Some(&decoder));
    assert_eq!(
        rep_unk.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
}
