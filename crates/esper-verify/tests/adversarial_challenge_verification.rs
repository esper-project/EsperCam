//! Adversarial verification tests for manifest integrity and redaction invariants.
//!
//! Specifically stress-tests the verifier against:
//! 1. Truncation exploits (disclosures < chain_records, disclosures > chain_records, fragment count mismatch).
//! 2. Alignment exploits (disclosures swapped, non-contiguous segment_index, off-by-one segment_index).
//! 3. Scorecard corruption (truncated CBOR, random noise, wrong CBOR types, trailing segment corruption).
//! 4. Decoder bypass exploits (decoder: None on redacted video, tampered frames, failing decoder, empty frames).

use esper_bmff::replace_esper_uuid;
use esper_crypto::{compute_covering_nodes, derive_all_salts, leaf_hash, EphemeralSigner};
use esper_jumbf::wrap_jumbf_manifest;
use esper_l1::{empty_audio_slices, SegmentBuilder};
use esper_l2::anchor::build_anchor;
use esper_l2::chain::L2SessionEngine;
use esper_l2::signer::MockHardwareSigner;
use esper_manifest::{serialize_manifest, ManifestBuilder};
use esper_types::{
    CanonicalCbor, EsperManifest, RedactedLeafEntry, SaltDisclosure, CRYPTO_SUITE_P256_SW_MLDSA,
    PROFILE_STANDARD,
};
use esper_verify::{
    verify_session, verify_session_with_decoder, AuthenticityStatus, CompletenessStatus,
    DecodedFrame, FrameDecoder,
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

    // Tile digests: cell value 8 (32 >> 2 = 8)
    let uniform_tile_digests: [[u8; 24]; 64] = std::array::from_fn(|_| [8u8; 24]);

    let mut seg2_orig_leaf_1 = [0u8; 32];
    let mut seg2_seed = [0u8; 16];

    for (i, &(start, end)) in fragment_ranges.iter().enumerate() {
        let seg_index = (i + 1) as u32;
        let mut seed = [0u8; 16];
        let seed_hash = Sha256::digest(format!("ESPER-CHALLENGE-SEED-{seg_index}").as_bytes());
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

    (final_mp4, manifest, uniform_tile_digests)
}

/// Helper that builds an unredacted valid 2-segment session.
fn build_unredacted_test_session() -> (Vec<u8>, EsperManifest) {
    let (raw_mp4, fragment_ranges) = build_synthetic_two_segment_fmp4();
    let mut signer = MockHardwareSigner::new_hybrid();
    let ephemeral_signer = EphemeralSigner::generate();
    let ephemeral_pubkey = ephemeral_signer.pubkey();

    let session_id = [0x88; 16];
    let mut segment_roots = Vec::new();
    let mut disclosures = Vec::new();

    for (i, &(start, end)) in fragment_ranges.iter().enumerate() {
        let seg_index = (i + 1) as u32;
        let mut seed = [0u8; 16];
        let seed_hash = Sha256::digest(format!("ESPER-UNRED-SEED-{seg_index}").as_bytes());
        seed.copy_from_slice(&seed_hash[..16]);

        let scorecard = esper_telemetry::telemetry_blind_leaf0(1_700_000_000_000);
        let scorecard_bytes = scorecard.to_cbor().unwrap();
        let fragment_bytes = &raw_mp4[start..end];
        let digests = std::array::from_fn(|k| [((seg_index * 7 + k as u32) % 64) as u8; 24]);

        let mut builder = SegmentBuilder::new(seg_index, seed)
            .with_scorecard(scorecard_bytes)
            .with_tile_digests(digests)
            .with_audio_slices(empty_audio_slices());
        builder.update_segment_bytes(fragment_bytes);

        let commitment = builder.build().unwrap();
        segment_roots.push(commitment.segment_root());
        disclosures.push(commitment.disclosure.clone());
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
    for (r, d) in chain_records.into_iter().zip(disclosures) {
        manifest_builder.add_segment(r, d);
    }
    let manifest = manifest_builder.build();

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let final_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    (final_mp4, manifest)
}

struct TestFrameDecoder {
    luma_val: u8,
    chroma_val: u8,
}

impl TestFrameDecoder {
    fn new(luma_val: u8, chroma_val: u8) -> Self {
        Self {
            luma_val,
            chroma_val,
        }
    }
}

impl FrameDecoder for TestFrameDecoder {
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

struct FailingFrameDecoder {
    err_message: String,
}

impl FrameDecoder for FailingFrameDecoder {
    fn decode_segment(
        &self,
        _init: Vec<u8>,
        _fragment: Vec<u8>,
    ) -> Result<Vec<DecodedFrame>, String> {
        Err(self.err_message.clone())
    }
}

struct EmptyFrameDecoder;

impl FrameDecoder for EmptyFrameDecoder {
    fn decode_segment(
        &self,
        _init: Vec<u8>,
        _fragment: Vec<u8>,
    ) -> Result<Vec<DecodedFrame>, String> {
        Ok(Vec::new())
    }
}

// =============================================================================
// 1. Truncation Exploits
// =============================================================================

#[test]
fn test_challenge_truncation_disclosures_fewer_than_chain_records() {
    let (raw_mp4, mut manifest, _) = build_redacted_test_session();

    // Adversary truncates segment_disclosures (1 disclosure vs 2 chain records)
    manifest.segment_disclosures.truncate(1);

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = TestFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report.failure_reason.as_ref().unwrap().contains(
        "Structure count mismatch: MP4 fragments (2), chain records (2), disclosures (1)"
    ));
}

#[test]
fn test_challenge_truncation_disclosures_empty() {
    let (raw_mp4, mut manifest, _) = build_redacted_test_session();

    // Adversary empties disclosures completely
    manifest.segment_disclosures.clear();

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = TestFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("No Layer 1 telemetry Leaf 0 payloads found in media container"));
}

#[test]
fn test_challenge_truncation_disclosures_outnumber_chain_records() {
    let (raw_mp4, mut manifest, _) = build_redacted_test_session();

    // Adversary injects extra disclosure: 3 disclosures vs 2 chain records
    let extra_disclosure = manifest.segment_disclosures[0].clone();
    manifest.segment_disclosures.push(extra_disclosure);

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = TestFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report.failure_reason.as_ref().unwrap().contains(
        "Structure count mismatch: MP4 fragments (2), chain records (2), disclosures (3)"
    ));
}

#[test]
fn test_challenge_truncation_chain_records_fewer_than_mp4_fragments() {
    let (raw_mp4, mut manifest, _) = build_redacted_test_session();

    // 1 chain record, 1 disclosure, but MP4 has 2 fragments
    manifest.chain_records.truncate(1);
    manifest.segment_disclosures.truncate(1);

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = TestFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report.failure_reason.as_ref().unwrap().contains(
        "Structure count mismatch: MP4 fragments (2), chain records (1), disclosures (1)"
    ));
}

// =============================================================================
// 2. Alignment Exploits
// =============================================================================

#[test]
fn test_challenge_alignment_swapped_disclosures() {
    let (raw_mp4, mut manifest, _) = build_redacted_test_session();

    // Adversary swaps disclosures: disclosure 0 is for seg 2, disclosure 1 is for seg 1
    manifest.segment_disclosures.swap(0, 1);

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = TestFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Mismatched segment index at position 0: chain record has 1, disclosure has 2"));
}

#[test]
fn test_challenge_alignment_off_by_one_segment_indices() {
    let (raw_mp4, mut manifest, _) = build_redacted_test_session();

    // Shift disclosures by +1 (record 1 has disclosure 2; record 2 has disclosure 3)
    manifest.segment_disclosures[0].segment_index = 2;
    manifest.segment_disclosures[1].segment_index = 3;

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = TestFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Mismatched segment index at position 0: chain record has 1, disclosure has 2"));
}

#[test]
fn test_challenge_alignment_perturbed_zero_index() {
    let (raw_mp4, mut manifest, _) = build_redacted_test_session();

    // Adversary sets segment_index to 0
    manifest.segment_disclosures[0].segment_index = 0;

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = TestFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Mismatched segment index at position 0: chain record has 1, disclosure has 0"));
}

#[test]
fn test_challenge_alignment_perturbed_u32_max_index() {
    let (raw_mp4, mut manifest, _) = build_redacted_test_session();

    manifest.segment_disclosures[1].segment_index = u64::MAX;

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = TestFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Mismatched segment index at position 1: chain record has 2, disclosure has 18446744073709551615"));
}

// =============================================================================
// 3. Scorecard Corruption
// =============================================================================

#[test]
fn test_challenge_scorecard_corrupted_bytes_segment_1() {
    let (raw_mp4, mut manifest, _) = build_redacted_test_session();

    // Corrupted bytes in segment 1 scorecard
    manifest.segment_disclosures[0].scorecard = vec![0xDE, 0xAD, 0xBE, 0xEF];

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = TestFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Invalid Leaf 0 CBOR in segment 1:"));
}

#[test]
fn test_challenge_scorecard_corrupted_bytes_segment_2() {
    let (raw_mp4, mut manifest, _) = build_redacted_test_session();

    // Corrupted bytes in segment 2 scorecard
    manifest.segment_disclosures[1].scorecard = vec![0xBA, 0xAD, 0xF0, 0x0D];

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = TestFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Invalid Leaf 0 CBOR in segment 2:"));
}

#[test]
fn test_challenge_scorecard_truncated_cbor_header() {
    let (raw_mp4, mut manifest, _) = build_redacted_test_session();

    // Truncated CBOR: map header with no entries
    manifest.segment_disclosures[0].scorecard = vec![0xA5];

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = TestFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Invalid Leaf 0 CBOR in segment 1:"));
}

#[test]
fn test_challenge_scorecard_wrong_cbor_data_types() {
    let wrong_cbor_types: Vec<(&'static str, Vec<u8>)> = vec![
        ("CBOR text string", vec![0x64, b't', b'e', b's', b't']),
        ("CBOR integer", vec![0x18, 0x2A]),
        ("CBOR array", vec![0x82, 0x01, 0x02]),
        ("CBOR boolean true", vec![0xF5]),
        ("CBOR null", vec![0xF6]),
        (
            "100 bytes random noise",
            (0..100).map(|x| (x * 37 + 13) as u8).collect(),
        ),
    ];

    for (name, mutant_scorecard) in wrong_cbor_types {
        let (raw_mp4, mut manifest, _) = build_redacted_test_session();
        manifest.segment_disclosures[1].scorecard = mutant_scorecard;

        let manifest_cbor = serialize_manifest(&manifest).unwrap();
        let jumbf = wrap_jumbf_manifest(&manifest_cbor);
        let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

        let decoder = TestFrameDecoder::new(32, 32);
        let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

        assert_eq!(
            report.authenticity_status,
            AuthenticityStatus::TamperedInvalid,
            "Wrong CBOR type '{name}' in segment 2 MUST fail closed with TamperedInvalid"
        );
        assert!(
            report
                .failure_reason
                .as_ref()
                .unwrap()
                .contains("Invalid Leaf 0 CBOR in segment 2:"),
            "Expected 'Invalid Leaf 0 CBOR in segment 2:' for '{name}', got: {:?}",
            report.failure_reason
        );
    }
}

#[test]
fn test_challenge_scorecard_all_empty_scorecards() {
    let (raw_mp4, mut manifest, _) = build_redacted_test_session();

    manifest.segment_disclosures[0].scorecard = Vec::new();
    manifest.segment_disclosures[1].scorecard = Vec::new();

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    let tampered_mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();

    let decoder = TestFrameDecoder::new(32, 32);
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("No Layer 1 telemetry Leaf 0 payloads found in media container"));
}

// =============================================================================
// 4. Decoder Bypass Exploits
// =============================================================================

#[test]
fn test_challenge_decoder_bypass_none_fails_closed_on_redacted() {
    let (raw_mp4, _manifest, _) = build_redacted_test_session();

    // Calling verify_session_with_decoder with None on redacted video
    let report = verify_session_with_decoder(&raw_mp4, true, None);

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Redacted video without FrameDecoder MUST fail closed with TAMPERED_INVALID"
    );
    assert_ne!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );
    assert_ne!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("FrameDecoder required for media tile verification"));
}

#[test]
fn test_challenge_decoder_bypass_none_with_tampered_mdat_payload() {
    let (mut raw_mp4, _manifest, _) = build_redacted_test_session();

    // Adversary tampers mdat bytes directly and passes decoder: None
    let len = raw_mp4.len();
    raw_mp4[len - 20] ^= 0xFF;
    raw_mp4[len - 15] ^= 0xAA;

    let report = verify_session_with_decoder(&raw_mp4, true, None);

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Tampered mdat with decoder: None MUST fail closed with TAMPERED_INVALID"
    );
    assert_ne!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );
    assert_ne!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
}

#[test]
fn test_challenge_decoder_bypass_tampered_frames_detected_by_decoder() {
    let (raw_mp4, _manifest, _) = build_redacted_test_session();

    // Decoder returns tampered frame: luma 200 (expected ~32)
    let bad_decoder = TestFrameDecoder::new(200, 32);
    let report = verify_session_with_decoder(&raw_mp4, true, Some(&bad_decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Decoder with tampered frame pixels MUST fail closed"
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("exceeded tolerance thresholds"));
}

#[test]
fn test_challenge_decoder_bypass_failing_decoder_returns_tampered_invalid() {
    let (raw_mp4, _manifest, _) = build_redacted_test_session();

    let failing_decoder = FailingFrameDecoder {
        err_message: "Hardware decoder core fault".to_string(),
    };
    let report = verify_session_with_decoder(&raw_mp4, true, Some(&failing_decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Frame decoding failed for segment 2: Hardware decoder core fault"));
}

#[test]
fn test_challenge_decoder_bypass_empty_frames_returns_tampered_invalid() {
    let (raw_mp4, _manifest, _) = build_redacted_test_session();

    let empty_decoder = EmptyFrameDecoder;
    let report = verify_session_with_decoder(&raw_mp4, true, Some(&empty_decoder));

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Decoder produced 0 frames for segment 2"));
}

#[test]
fn test_challenge_decoder_not_required_for_unredacted_video() {
    let (raw_mp4, _manifest) = build_unredacted_test_session();

    // For unredacted video, Leaf 1 verifies raw fragment bytes bit-exactly; decoder is not required
    let report = verify_session(&raw_mp4, true);

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedExact,
        "Unredacted video with intact Leaf 1 must verify as VerifiedExact without decoder"
    );
    assert_eq!(report.completeness, CompletenessStatus::CompleteSession);
    assert!(report.failure_reason.is_none());
}
