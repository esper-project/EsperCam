use esper_jpeg::{
    build_synthetic_baseline_jpeg, extract_app11_jumbf, inject_app11_jumbf, parse_marker_stream,
    strip_app11_markers, wipe_tiles_lossless, MARKER_APP0, MARKER_APP1, MARKER_APP11, MARKER_SOI,
    MARKER_SOS,
};
use esper_types::{CanonicalCbor, EsperManifest, RedactedLeafEntry, SPEC_VERSION_U8};
use esper_verify::{verify_session, AuthenticityStatus, CompletenessStatus};

struct MockPhotoSigner(esper_l2::signer::MockHardwareSigner);

impl MockPhotoSigner {
    fn new() -> Self {
        Self(esper_l2::signer::MockHardwareSigner::new_hybrid())
    }
}

impl esper_l2::signer::HardwareSigner for MockPhotoSigner {
    fn public_key(&self, format: u32) -> Result<Vec<u8>, esper_l2::error::SignerError> {
        self.0.public_key(format)
    }

    fn sign(&self, format: u32, payload: &[u8]) -> Result<Vec<u8>, esper_l2::error::SignerError> {
        self.0.sign(format, payload)
    }

    fn certificate(&self) -> Result<(u32, Vec<u8>), esper_l2::error::SignerError> {
        self.0.certificate()
    }

    fn destroy(&mut self) -> Result<(), esper_l2::error::SignerError> {
        self.0.destroy()
    }
}

fn sign_test_photo(
    jpeg_bytes: &[u8],
    signer: &MockPhotoSigner,
    segment_index: u32,
    is_final: bool,
) -> Vec<u8> {
    let stripped_jpeg = strip_app11_markers(jpeg_bytes).unwrap();
    let scorecard = esper_telemetry::default_rear_3d_leaf0(1_700_000_000_000)
        .to_cbor()
        .unwrap();
    let tile_digests = esper_jpeg::extract_tile_digests_from_jpeg(&stripped_jpeg).unwrap();

    let seed = [0x77u8; 16];
    let commitment = esper_l1::PhotoSegmentBuilder::new(seed)
        .with_segment_index(segment_index)
        .with_scorecard(scorecard)
        .with_stripped_jpeg(&stripped_jpeg)
        .with_tile_digests(tile_digests)
        .build()
        .unwrap();

    let ephemeral_signer = esper_crypto::EphemeralSigner::generate();
    let header_root = esper_jpeg::compute_jpeg_header_root(&stripped_jpeg).unwrap();
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x42u8; 16], None).unwrap();
    let anchor = esper_l2::anchor::build_anchor(
        esper_types::PROFILE_STANDARD,
        esper_types::CRYPTO_SUITE_P256_SW_MLDSA,
        1700000000000,
        1,
        esper_attest::build_test_tsa_token_mldsa65(&[0xaa; 32], 1_700_000_000_000),
        ephemeral_signer.pubkey(),
        header_root,
        meta_hash,
        signer,
    )
    .unwrap();

    let mut engine =
        esper_l2::chain::L2SessionEngine::new(anchor.clone(), ephemeral_signer).unwrap();
    let chain_record = engine
        .step_segment(&commitment.segment_root(), 0, is_final, Some(signer))
        .unwrap();

    let manifest = EsperManifest {
        spec_version: SPEC_VERSION_U8,
        session_id: [0x42u8; 16],
        session_anchor: anchor,
        chain_records: vec![chain_record],
        segment_disclosures: vec![commitment.disclosure],
        redacted_leaves: None,
        t_max_receipt: None,
        diagnostics: None,
    };

    let manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let jumbf = esper_jumbf::wrap_jumbf_manifest(&manifest_cbor);
    inject_app11_jumbf(&stripped_jpeg, &jumbf, 1).unwrap()
}

// ============================================================================
// 1. JPEG Photo Verification State Machine Tests
// ============================================================================

#[test]
fn test_1_valid_signed_jpeg_exact_verification() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    let report = verify_session(&signed_jpeg, true);

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    assert_eq!(report.completeness, CompletenessStatus::CompleteSession);
    assert_eq!(report.segment_count, Some(1));
    assert_eq!(report.checkpoints_verified, Some(1));
    assert_eq!(report.duration_seconds, Some(0.0));

    // Verify plain-language physical context summary
    assert!(report.physical_context_summary.contains("3D_VERIFIED"));

    // Verify telemetry evaluation and ScorecardSummary readouts
    let tel = report
        .telemetry_evaluation
        .as_ref()
        .expect("telemetry_evaluation must be present");
    assert_eq!(tel.rule_set_id, esper_telemetry::RULE_SET_ID);
    assert_eq!(tel.overall_verdict, esper_telemetry::Verdict::Verified3D);

    assert!(report.scorecard_summary.is_some());
    let sc = report.scorecard_summary.unwrap();
    assert_eq!(sc.schema_ver, 1);
    assert!(sc.p_nonplanar_bp > 1_800);
    assert!(sc.tiles_depth_step > 0);
}

#[test]
fn test_8c_arbitrary_tampering_of_unredacted_tile_masquerading_as_redaction() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    let pre_redaction_stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let seed = manifest.segment_disclosures[0]
        .salt_disclosure
        .seed
        .unwrap();
    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &pre_redaction_stripped);

    let orig_leaf_2 = esper_crypto::leaf_hash(
        &salts[2],
        &manifest.segment_disclosures[0]
            .dk_table
            .as_ref()
            .unwrap()
            .tiles[0],
    );

    // ATTACK:
    // Only Tile 1 was wiped.
    let wiped_stripped = wipe_tiles_lossless(&pre_redaction_stripped, &[1]).unwrap();

    // Now tamper inside the SOS entropy scan payload (after the SOS header and before EOI),
    // avoiding 0xFF marker/byte-stuffing boundaries so the JPEG remains parseable.
    let segments = parse_marker_stream(&wiped_stripped).unwrap();
    let sos = segments
        .iter()
        .find(|s| s.marker == MARKER_SOS)
        .expect("SOS marker must exist");
    let scan_start = sos.offset + sos.length;
    let scan_end = wiped_stripped.len().saturating_sub(2);
    assert!(scan_end > scan_start + 4);
    let tamper_idx = (scan_start..scan_end)
        .skip((scan_end - scan_start) / 2)
        .find(|&i| {
            wiped_stripped[i] != 0xFF
                && wiped_stripped[i - 1] != 0xFF
                && (wiped_stripped[i] ^ 0x01) != 0xFF
        })
        .expect("must find non-0xFF entropy payload byte to tamper");

    let mut maliciously_tampered_stripped = wiped_stripped.clone();
    maliciously_tampered_stripped[tamper_idx] ^= 0x01;

    // The attacker claims only Tile 1 was redacted (disclosing both leaf 1 and leaf 2):
    manifest.redacted_leaves = Some(vec![
        RedactedLeafEntry::new(1, 1, orig_leaf_1),
        RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    manifest.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(covering_nodes);
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();

    let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
    let attack_jpeg = inject_app11_jumbf(&maliciously_tampered_stripped, &new_jumbf, 1).unwrap();

    let report = verify_session(&attack_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    let reason = report
        .failure_reason
        .as_deref()
        .expect("failure_reason must explain unredacted tile tampering");
    assert!(
        !reason.contains("missing leaf 2"),
        "expected tile/digest failure rather than missing leaf 2: {reason}"
    );
}

#[test]
fn test_2_stripped_jpeg_bit_flip_tampered_invalid() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    // Tamper single bit in scan data (near the end of file before EOI)
    let mut tampered_jpeg = signed_jpeg.clone();
    let len = tampered_jpeg.len();
    assert!(len > 10);
    tampered_jpeg[len - 10] ^= 0x01; // single bit flip

    let report = verify_session(&tampered_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Leaf 1 hash mismatch"));
}

#[test]
fn test_3_manifest_bit_flip_tampered_invalid() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    // Locate APP11 segment in JPEG
    let parsed = parse_marker_stream(&signed_jpeg).unwrap();
    let app11_seg = parsed
        .iter()
        .find(|s| s.marker == MARKER_APP11)
        .expect("Must have APP11 marker");

    // Corrupt a byte in the middle of APP11 payload
    let mut tampered_jpeg = signed_jpeg.clone();
    let corrupt_offset = app11_seg.offset + 20;
    tampered_jpeg[corrupt_offset] ^= 0x40; // bit flip inside CBOR/JUMBF

    let report = verify_session(&tampered_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
}

#[test]
fn test_4_scorecard_cbor_corruption_leaf_0_mismatch() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    // Extract manifest
    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    // Corrupt Leaf 0 scorecard bytes
    let sc_len = manifest.segment_disclosures[0].scorecard.len();
    manifest.segment_disclosures[0].scorecard[sc_len - 1] ^= 0xFF;

    let stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
    let corrupted_jpeg = inject_app11_jumbf(&stripped, &new_jumbf, 1).unwrap();

    let report = verify_session(&corrupted_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    let reason = report.failure_reason.as_ref().unwrap();
    assert!(
        reason.contains("Invalid Leaf 0 CBOR in photo segment:")
            || reason.contains("Leaf 1 hash mismatch"),
        "Unexpected failure reason: {}",
        reason
    );
}

#[test]
fn test_4b_scorecard_substituted_valid_cbor_leaf_0_root_mismatch() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    // Extract manifest
    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    // Substitute Leaf 0 with a DIFFERENT valid Leaf 0 CBOR (not corrupted CBOR)
    let alt_scorecard = esper_telemetry::default_front_3d_leaf0(1_700_000_000_999)
        .to_cbor()
        .unwrap();
    manifest.segment_disclosures[0].scorecard = alt_scorecard;

    let stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
    let substituted_jpeg = inject_app11_jumbf(&stripped, &new_jumbf, 1).unwrap();

    let report = verify_session(&substituted_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Leaf 1 hash mismatch"));
}

#[test]
fn test_5_missing_app11_unverifiable_no_manifest() {
    let plain_jpeg = build_synthetic_baseline_jpeg(64, 64);
    let report = verify_session(&plain_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::UnverifiableNoManifest
    );
    assert_eq!(
        report.failure_reason,
        Some("No Esper manifest found in JPEG APP11 segments".to_string())
    );
}

#[test]
fn test_6a_single_segment_chain_constraint_segment_index_2_rejected() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    // Extract manifest and corrupt segment_index to 2
    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    manifest.chain_records[0].segment_index = 2;

    let stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
    let corrupted_jpeg = inject_app11_jumbf(&stripped, &new_jumbf, 1).unwrap();

    let report = verify_session(&corrupted_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_ref()
        .unwrap()
        .contains("Discontinuous segment index at index 0: expected 1, got 2"));
}

#[test]
fn test_6b_single_segment_chain_constraint_missing_flag_final() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    // Intentionally construct photo segment with is_final = false (FLAG_FINAL missing)
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, false);

    let report = verify_session(&signed_jpeg, true);
    // Missing FLAG_FINAL rejects VERIFIED_EXACT
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedIncomplete
    );
    assert_eq!(report.completeness, CompletenessStatus::TruncatedSession);
}

#[test]
fn test_6c_multi_segment_chain_in_photo_manifest() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();

    let stripped_jpeg = strip_app11_markers(&raw_jpeg).unwrap();
    let scorecard = esper_telemetry::default_rear_3d_leaf0(1_700_000_000_000)
        .to_cbor()
        .unwrap();
    let tile_digests = esper_jpeg::extract_tile_digests_from_jpeg(&stripped_jpeg).unwrap();

    let seed = [0x77u8; 16];
    let commitment_1 = esper_l1::PhotoSegmentBuilder::new(seed)
        .with_segment_index(1)
        .with_scorecard(scorecard.clone())
        .with_stripped_jpeg(&stripped_jpeg)
        .with_tile_digests(tile_digests)
        .build()
        .unwrap();

    let commitment_2 = esper_l1::PhotoSegmentBuilder::new(seed)
        .with_segment_index(2)
        .with_scorecard(scorecard)
        .with_stripped_jpeg(&stripped_jpeg)
        .with_tile_digests(tile_digests)
        .build()
        .unwrap();

    let ephemeral_signer = esper_crypto::EphemeralSigner::generate();
    let header_root = esper_jpeg::compute_jpeg_header_root(&stripped_jpeg).unwrap();
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x42u8; 16], None).unwrap();
    let anchor = esper_l2::anchor::build_anchor(
        esper_types::PROFILE_STANDARD,
        esper_types::CRYPTO_SUITE_P256_SW_MLDSA,
        1700000000000,
        1,
        esper_attest::build_test_tsa_token_mldsa65(&[0xaa; 32], 1_700_000_000_000),
        ephemeral_signer.pubkey(),
        header_root,
        meta_hash,
        &signer,
    )
    .unwrap();

    let mut engine =
        esper_l2::chain::L2SessionEngine::new(anchor.clone(), ephemeral_signer).unwrap();
    let chain_record_1 = engine
        .step_segment(&commitment_1.segment_root(), 0, false, Some(&signer))
        .unwrap();
    let chain_record_2 = engine
        .step_segment(&commitment_2.segment_root(), 0, true, Some(&signer))
        .unwrap();

    let manifest = EsperManifest {
        spec_version: SPEC_VERSION_U8,
        session_id: [0x42u8; 16],
        session_anchor: anchor,
        chain_records: vec![chain_record_1, chain_record_2],
        segment_disclosures: vec![commitment_1.disclosure, commitment_2.disclosure],
        redacted_leaves: None,
        t_max_receipt: None,
        diagnostics: None,
    };

    let manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let jumbf = esper_jumbf::wrap_jumbf_manifest(&manifest_cbor);
    let multi_seg_jpeg = inject_app11_jumbf(&stripped_jpeg, &jumbf, 1).unwrap();

    let report = verify_session(&multi_seg_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Photo manifest with multiple segments (count: 2) must be rejected with TAMPERED_INVALID, but verifier returned {:?}",
        report.authenticity_status
    );
}

#[test]
fn test_8b_malicious_redaction_alter_unredacted_tile_coefficients_in_jpeg() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    let pre_redaction_stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let seed = manifest.segment_disclosures[0]
        .salt_disclosure
        .seed
        .unwrap();
    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &pre_redaction_stripped);

    // ATTACK SCENARIO:
    // Redaction was authorized ONLY for Tile 1 (e.g. Leaf 1 recorded in redacted_leaves).
    // But the attacker modifies an UNREDACTED tile (Tile 2) in the JPEG data.
    // For example, both Tile 1 and Tile 2 are modified/wiped in the JPEG image bytes:
    let tampered_wiped_stripped = wipe_tiles_lossless(&pre_redaction_stripped, &[1, 2]).unwrap();

    // Manifest only registers pre-redaction Leaf 1 and Leaf 2 (Tile 1 authorized):
    let orig_leaf_2 = esper_crypto::leaf_hash(
        &salts[2],
        &manifest.segment_disclosures[0]
            .dk_table
            .as_ref()
            .unwrap()
            .tiles[0],
    );
    manifest.redacted_leaves = Some(vec![
        RedactedLeafEntry::new(1, 1, orig_leaf_1),
        RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    manifest.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(covering_nodes);
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();
    // DkTable remains the authentic signed DkTable from capture:
    // (Tile 2's expected digest is the authentic un-wiped digest)

    let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
    let attack_jpeg = inject_app11_jumbf(&tampered_wiped_stripped, &new_jumbf, 1).unwrap();

    let report = verify_session(&attack_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Altering unredacted tile coefficients in the JPEG must be rejected with TAMPERED_INVALID, but verifier returned {:?}",
        report.authenticity_status
    );
}

// ============================================================================
// 2. Redacted Photo Verification Tests
// ============================================================================

#[test]
fn test_7_lossless_wiped_photo_verified_redacted_exact() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    let pre_redaction_stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let seed = manifest.segment_disclosures[0]
        .salt_disclosure
        .seed
        .unwrap();
    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &pre_redaction_stripped);

    // Wipe Tile 1 losslessly
    let wiped_stripped = wipe_tiles_lossless(&pre_redaction_stripped, &[1]).unwrap();

    // Register pre-redaction Leaf 1 and Leaf 2 in redacted_leaves
    let orig_leaf_2 = esper_crypto::leaf_hash(
        &salts[2],
        &manifest.segment_disclosures[0]
            .dk_table
            .as_ref()
            .unwrap()
            .tiles[0],
    );
    manifest.redacted_leaves = Some(vec![
        RedactedLeafEntry::new(1, 1, orig_leaf_1),
        RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    manifest.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(covering_nodes);
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();

    let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
    let redacted_signed_jpeg = inject_app11_jumbf(&wiped_stripped, &new_jumbf, 1).unwrap();

    let report = verify_session(&redacted_signed_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );
    assert_eq!(report.completeness, CompletenessStatus::CompleteSession);
    assert_eq!(report.redaction_map.len(), 1);
    assert_eq!(report.redaction_map[0].redacted_tiles, vec![1]);
    assert!(report.redaction_map[0].raw_bytes_redacted);
}

#[test]
fn test_8_malicious_redaction_tampered_unredacted_tile_in_dk_table_fails() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    let pre_redaction_stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let seed = manifest.segment_disclosures[0]
        .salt_disclosure
        .seed
        .unwrap();
    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &pre_redaction_stripped);

    let wiped_stripped = wipe_tiles_lossless(&pre_redaction_stripped, &[1]).unwrap();
    let orig_leaf_2 = esper_crypto::leaf_hash(
        &salts[2],
        &manifest.segment_disclosures[0]
            .dk_table
            .as_ref()
            .unwrap()
            .tiles[0],
    );
    manifest.redacted_leaves = Some(vec![
        RedactedLeafEntry::new(1, 1, orig_leaf_1),
        RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    manifest.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(covering_nodes);
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();

    // Maliciously tamper with tile 2 digest in the disclosed D_k table
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[1][0] ^= 0xFF;

    let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
    let redacted_signed_jpeg = inject_app11_jumbf(&wiped_stripped, &new_jumbf, 1).unwrap();

    let report = verify_session(&redacted_signed_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    let reason = report.failure_reason.as_ref().unwrap();
    assert!(
        reason.contains("Branch B does not match DkTable digests")
            || reason.contains("was altered without authorized redaction disclosure"),
        "Unexpected failure reason: {}",
        reason
    );
}

// ============================================================================
// 3. Apple Preview & Photos Viewer Interoperability Tests
// ============================================================================

#[test]
fn test_9_apple_preview_marker_placement_and_length_invariants() {
    // Construct JPEG with SOI, APP0, APP1 (Exif), DQT, SOF0, DHT, SOS
    let mut jpeg = Vec::new();
    jpeg.extend_from_slice(&[0xFF, MARKER_SOI]);
    // APP0 (JFIF)
    jpeg.extend_from_slice(&[0xFF, MARKER_APP0, 0x00, 0x07, 0x4A, 0x46, 0x49, 0x46, 0x00]);
    // APP1 (Exif mock)
    jpeg.extend_from_slice(&[
        0xFF,
        MARKER_APP1,
        0x00,
        0x08,
        0x45,
        0x78,
        0x69,
        0x66,
        0x00,
        0x00,
    ]);
    // DQT
    jpeg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x04, 0x00, 0x01]);
    // SOS + EOI
    jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x03, 0x00, 0xFF, 0xD9]);

    let large_jumbf = vec![0x42u8; 150_000]; // 150 KB requires 3 APP11 segments
    let signed_output = inject_app11_jumbf(&jpeg, &large_jumbf, 1).unwrap();

    let parsed = parse_marker_stream(&signed_output).unwrap();

    // Verify ordering: SOI -> APP0 -> APP1 -> APP11 -> DQT
    assert_eq!(parsed[0].marker, MARKER_SOI);
    assert_eq!(parsed[1].marker, MARKER_APP0);
    assert_eq!(parsed[2].marker, MARKER_APP1);
    assert_eq!(parsed[3].marker, MARKER_APP11);
    assert_eq!(parsed[4].marker, MARKER_APP11);
    assert_eq!(parsed[5].marker, MARKER_APP11);
    assert_eq!(parsed[6].marker, 0xDB); // DQT

    // Verify marker lengths <= 65,535
    for seg in &parsed {
        assert!(
            seg.length <= 65535,
            "Marker 0x{:02X} length {} exceeds 65535",
            seg.marker,
            seg.length
        );
    }
}

#[test]
fn test_10_signed_and_redacted_256x256_jpegs_in_memory_verification() {
    let raw_jpeg = build_synthetic_baseline_jpeg(256, 256);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    // Verify signed 256x256 JPEG marker layout and full cryptographic session
    let signed_segments = parse_marker_stream(&signed_jpeg).unwrap();
    assert!(signed_segments.len() >= 3);
    assert_eq!(signed_segments[0].marker, MARKER_SOI);
    assert_eq!(signed_segments[1].marker, MARKER_APP0);
    assert_eq!(signed_segments[2].marker, MARKER_APP11);
    for seg in &signed_segments {
        assert!(
            seg.length <= 65535,
            "Marker 0x{:02X} length {} exceeds 65535",
            seg.marker,
            seg.length
        );
    }

    let signed_report = verify_session(&signed_jpeg, true);
    assert_eq!(
        signed_report.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    assert_eq!(
        signed_report.completeness,
        CompletenessStatus::CompleteSession
    );
    assert_eq!(signed_report.segment_count, Some(1));
    assert_eq!(signed_report.checkpoints_verified, Some(1));

    // Create redacted 256x256 JPEG in memory (wiping tile 1: 4 MCUs per tile)
    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    let pre_redaction_stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let seed = manifest.segment_disclosures[0]
        .salt_disclosure
        .seed
        .unwrap();
    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &pre_redaction_stripped);

    let wiped_stripped = wipe_tiles_lossless(&pre_redaction_stripped, &[1]).unwrap();
    let orig_leaf_2 = esper_crypto::leaf_hash(
        &salts[2],
        &manifest.segment_disclosures[0]
            .dk_table
            .as_ref()
            .unwrap()
            .tiles[0],
    );
    manifest.redacted_leaves = Some(vec![
        RedactedLeafEntry::new(1, 1, orig_leaf_1),
        RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    manifest.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(covering_nodes);
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();

    let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
    let redacted_signed_jpeg = inject_app11_jumbf(&wiped_stripped, &new_jumbf, 1).unwrap();

    // Verify redacted 256x256 JPEG marker layout and cryptographic redaction state
    let redacted_segments = parse_marker_stream(&redacted_signed_jpeg).unwrap();
    assert!(redacted_segments.len() >= 3);
    assert_eq!(redacted_segments[0].marker, MARKER_SOI);
    assert_eq!(redacted_segments[1].marker, MARKER_APP0);
    assert_eq!(redacted_segments[2].marker, MARKER_APP11);
    for seg in &redacted_segments {
        assert!(
            seg.length <= 65535,
            "Marker 0x{:02X} length {} exceeds 65535",
            seg.marker,
            seg.length
        );
    }

    let redacted_report = verify_session(&redacted_signed_jpeg, true);
    assert_eq!(
        redacted_report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );
    assert_eq!(
        redacted_report.completeness,
        CompletenessStatus::CompleteSession
    );
    assert_eq!(redacted_report.redaction_map.len(), 1);
    assert_eq!(redacted_report.redaction_map[0].redacted_tiles, vec![1]);
    assert!(redacted_report.redaction_map[0].raw_bytes_redacted);
}

#[test]
fn test_11_crafted_app11_uuid_large_size_fails_closed() {
    let raw_jpeg = build_synthetic_baseline_jpeg(64, 64);

    // 1. Crafted APP11 JUMBF payload: uuid box with size=1 (header_size=16) and large_size=24
    let mut uuid_24 = Vec::new();
    uuid_24.extend_from_slice(&1u32.to_be_bytes());
    uuid_24.extend_from_slice(b"uuid");
    uuid_24.extend_from_slice(&24u64.to_be_bytes());
    uuid_24.extend_from_slice(&[0xAAu8; 8]);

    let jpeg_24 = inject_app11_jumbf(&raw_jpeg, &uuid_24, 1).unwrap();
    let report_24 = verify_session(&jpeg_24, true);
    assert_eq!(
        report_24.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report_24.failure_reason.is_some());

    // 2. Crafted APP11 JUMBF payload: uuid box with size=1, large_size=32, and ESPER_JUMBF_UUID
    let mut uuid_32 = Vec::new();
    uuid_32.extend_from_slice(&1u32.to_be_bytes());
    uuid_32.extend_from_slice(b"uuid");
    uuid_32.extend_from_slice(&32u64.to_be_bytes());
    uuid_32.extend_from_slice(&esper_types::ESPER_JUMBF_UUID);

    let jpeg_32 = inject_app11_jumbf(&raw_jpeg, &uuid_32, 1).unwrap();
    let report_32 = verify_session(&jpeg_32, true);
    assert_eq!(
        report_32.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report_32.failure_reason.is_some());
}

#[test]
fn test_12_crafted_app11_deep_cbor_fails_closed() {
    let raw_jpeg = build_synthetic_baseline_jpeg(64, 64);

    // Crafted APP11 JUMBF payload wrapping 50,000-deep nested CBOR arrays (0x81 * 50_000 + 0x00).
    let mut deep_cbor = vec![0x81u8; 50_000];
    deep_cbor.push(0x00);
    let jumbf = esper_jumbf::wrap_jumbf_manifest(&deep_cbor);
    let crafted_jpeg = inject_app11_jumbf(&raw_jpeg, &jumbf, 1).unwrap();

    let report = verify_session(&crafted_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(report
        .failure_reason
        .as_deref()
        .is_some_and(|r| r.contains("nesting depth")));
}

#[test]
fn test_13_forged_nonzero_dct_in_redacted_tile_with_rewritten_dktable_fails_closed() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    let pre_redaction_stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let seed = manifest.segment_disclosures[0]
        .salt_disclosure
        .seed
        .unwrap();
    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &pre_redaction_stripped);
    let orig_tile_0_digest = manifest.segment_disclosures[0]
        .dk_table
        .as_ref()
        .unwrap()
        .tiles[0]
        .clone();
    let orig_leaf_2 = esper_crypto::leaf_hash(&salts[2], &orig_tile_0_digest);

    manifest.redacted_leaves = Some(vec![
        RedactedLeafEntry::new(1, 1, orig_leaf_1),
        RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    manifest.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(covering_nodes);

    // Attack A: keep original non-zero DCT pixels on tile 1 AND leave matching dk_table.tiles[0]
    let cbor_leaked = esper_manifest::serialize_manifest(&manifest).unwrap();
    let jumbf_leaked = esper_jumbf::wrap_jumbf_manifest(&cbor_leaked);
    let attack_a = inject_app11_jumbf(&pre_redaction_stripped, &jumbf_leaked, 1).unwrap();
    let rep_a = verify_session(&attack_a, true);
    assert_eq!(
        rep_a.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // Attack B: clear dk_table.tiles[0] properly, but keep non-zero DCT pixels in redacted tile 1
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();
    let cbor_cleared = esper_manifest::serialize_manifest(&manifest).unwrap();
    let jumbf_cleared = esper_jumbf::wrap_jumbf_manifest(&cbor_cleared);
    let attack_b = inject_app11_jumbf(&pre_redaction_stripped, &jumbf_cleared, 1).unwrap();
    let rep_b = verify_session(&attack_b, true);
    assert_eq!(
        rep_b.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(
        rep_b
            .failure_reason
            .as_deref()
            .unwrap_or("")
            .contains("non-zero DCT coefficients"),
        "expected non-zero DCT coefficient rejection, got {:?}",
        rep_b.failure_reason
    );
}

#[test]
fn test_14_redacted_photo_retaining_plaintext_dktable_digest_fails_closed() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    let orig_jumbf = extract_app11_jumbf(&signed_jpeg).unwrap();
    let orig_cbor = esper_jumbf::extract_jumbf_manifest(&orig_jumbf).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&orig_cbor).unwrap();

    let pre_stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let seed = manifest.segment_disclosures[0]
        .salt_disclosure
        .seed
        .unwrap();
    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &pre_stripped);
    let leaked_digest = manifest.segment_disclosures[0]
        .dk_table
        .as_ref()
        .unwrap()
        .tiles[0]
        .clone();
    let orig_leaf_2 = esper_crypto::leaf_hash(&salts[2], &leaked_digest);

    manifest.redacted_leaves = Some(vec![
        RedactedLeafEntry::new(1, 1, orig_leaf_1),
        RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    manifest.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(covering_nodes);

    // Retaining the plaintext pre-redaction digest on a redacted tile must fail closed
    let wiped_stripped = wipe_tiles_lossless(&pre_stripped, &[1]).unwrap();
    let tampered_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let tampered_jumbf = esper_jumbf::wrap_jumbf_manifest(&tampered_cbor);
    let tampered_jpeg = inject_app11_jumbf(&wiped_stripped, &tampered_jumbf, 1).unwrap();
    let rep = verify_session(&tampered_jpeg, true);
    assert_eq!(rep.authenticity_status, AuthenticityStatus::TamperedInvalid);
    assert!(
        rep.failure_reason
            .as_deref()
            .unwrap_or("")
            .contains("leaked plaintext digest in DkTable"),
        "expected leaked digest failure reason, got {:?}",
        rep.failure_reason
    );
}

#[test]
fn test_15_redacted_photo_rejects_duplicate_audio_and_invalid_redacted_leaves() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    let orig_jumbf = extract_app11_jumbf(&signed_jpeg).unwrap();
    let orig_cbor = esper_jumbf::extract_jumbf_manifest(&orig_jumbf).unwrap();
    let mut base_manifest = esper_manifest::deserialize_manifest(&orig_cbor).unwrap();

    let pre_stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let seed = base_manifest.segment_disclosures[0]
        .salt_disclosure
        .seed
        .unwrap();
    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &pre_stripped);
    let orig_digest_0 = base_manifest.segment_disclosures[0]
        .dk_table
        .as_ref()
        .unwrap()
        .tiles[0]
        .clone();
    let orig_leaf_2 = esper_crypto::leaf_hash(&salts[2], &orig_digest_0);

    base_manifest.redacted_leaves = Some(vec![
        RedactedLeafEntry::new(1, 1, orig_leaf_1),
        RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    base_manifest.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(covering_nodes);
    base_manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();

    let wiped_stripped = wipe_tiles_lossless(&pre_stripped, &[1]).unwrap();

    // 1. Duplicate (1, 2) entry
    let mut dup = base_manifest.clone();
    dup.redacted_leaves
        .as_mut()
        .unwrap()
        .push(RedactedLeafEntry::new(1, 2, orig_leaf_2));
    let dup_jpeg = inject_app11_jumbf(
        &wiped_stripped,
        &esper_jumbf::wrap_jumbf_manifest(&esper_manifest::serialize_manifest(&dup).unwrap()),
        1,
    )
    .unwrap();
    assert_eq!(
        verify_session(&dup_jpeg, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // 2. Invalid JPEG leaf indices: 0 (scorecard) and 66 (audio slice out of range for photo)
    for bad_leaf in [0u8, 66u8] {
        let mut bad = base_manifest.clone();
        bad.redacted_leaves
            .as_mut()
            .unwrap()
            .push(RedactedLeafEntry::new(1, bad_leaf, [0x55; 32]));
        let bad_jpeg = inject_app11_jumbf(
            &wiped_stripped,
            &esper_jumbf::wrap_jumbf_manifest(&esper_manifest::serialize_manifest(&bad).unwrap()),
            1,
        )
        .unwrap();
        assert_eq!(
            verify_session(&bad_jpeg, true).authenticity_status,
            AuthenticityStatus::TamperedInvalid
        );
    }
}

// ============================================================================
// 4. Two-Layer JPEG Hardening & Canonical Redacted Encoding Adversarial Tests
// ============================================================================

fn build_valid_redacted_photo() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer, 1, true);

    let orig_jumbf = extract_app11_jumbf(&signed_jpeg).unwrap();
    let orig_cbor = esper_jumbf::extract_jumbf_manifest(&orig_jumbf).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&orig_cbor).unwrap();

    let pre_stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let seed = manifest.segment_disclosures[0]
        .salt_disclosure
        .seed
        .unwrap();
    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &pre_stripped);
    let orig_digest_0 = manifest.segment_disclosures[0]
        .dk_table
        .as_ref()
        .unwrap()
        .tiles[0]
        .clone();
    let orig_leaf_2 = esper_crypto::leaf_hash(&salts[2], &orig_digest_0);

    manifest.redacted_leaves = Some(vec![
        RedactedLeafEntry::new(1, 1, orig_leaf_1),
        RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    manifest.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(covering_nodes);
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();

    let wiped_stripped = wipe_tiles_lossless(&pre_stripped, &[1]).unwrap();
    let new_jumbf =
        esper_jumbf::wrap_jumbf_manifest(&esper_manifest::serialize_manifest(&manifest).unwrap());
    (signed_jpeg, wiped_stripped, new_jumbf)
}

#[test]
fn test_16_path_b_rejects_jpeg_parser_differentials_and_non_canonical_encodings() {
    let (signed_jpeg, wiped_stripped, jumbf) = build_valid_redacted_photo();

    // Sanity check: unmodified canonical redacted photo verifies cleanly
    let valid_redacted = inject_app11_jumbf(&wiped_stripped, &jumbf, 1).unwrap();
    assert_eq!(
        verify_session(&valid_redacted, true).authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );

    let segs = esper_jpeg::parse_marker_stream_strict(&wiped_stripped).unwrap();
    let first_dht = segs
        .iter()
        .find(|s| s.marker == esper_jpeg::MARKER_DHT)
        .unwrap();
    let sos = segs.iter().find(|s| s.marker == MARKER_SOS).unwrap();

    // 1. Duplicate DHT table appended after first DHT
    let mut dup_dht = Vec::new();
    dup_dht.extend_from_slice(&wiped_stripped[..sos.offset]);
    dup_dht
        .extend_from_slice(&wiped_stripped[first_dht.offset..first_dht.offset + first_dht.length]);
    dup_dht.extend_from_slice(&wiped_stripped[sos.offset..]);
    let dup_dht_jpeg = inject_app11_jumbf(&dup_dht, &jumbf, 1).unwrap();
    assert_eq!(
        verify_session(&dup_dht_jpeg, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // 2. Swapped Cb/Cr component order in SOS
    let mut swapped_sos = wiped_stripped.clone();
    // SOS payload: [Ns=3, id1, t1, id2, t2, id3, t3, Ss, Se, AhAl]
    let comp2_off = sos.offset + 4 + 3;
    let comp3_off = sos.offset + 4 + 5;
    swapped_sos.swap(comp2_off, comp3_off);
    swapped_sos.swap(comp2_off + 1, comp3_off + 1);
    let swapped_sos_jpeg = inject_app11_jumbf(&swapped_sos, &jumbf, 1).unwrap();
    assert_eq!(
        verify_session(&swapped_sos_jpeg, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // 3. Valid non-canonical single DHT (rename DC chroma dest_id from 1 -> 2 in DHT and SOS)
    let mut custom_dht = wiped_stripped.clone();
    let dc_chroma = segs
        .iter()
        .find(|s| s.marker == esper_jpeg::MARKER_DHT && s.payload[0] == 0x01)
        .unwrap();
    custom_dht[dc_chroma.offset + 4] = 0x02;
    custom_dht[sos.offset + 4 + 4] = 0x21; // Cb DC=2, AC=1
    custom_dht[sos.offset + 4 + 6] = 0x21; // Cr DC=2, AC=1
    let custom_dht_jpeg = inject_app11_jumbf(&custom_dht, &jumbf, 1).unwrap();
    let rep_custom = verify_session(&custom_dht_jpeg, true);
    assert_eq!(
        rep_custom.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(
        rep_custom
            .failure_reason
            .as_deref()
            .unwrap_or("")
            .contains("canonical Annex K"),
        "expected canonical Annex K rejection, got {:?}",
        rep_custom.failure_reason
    );

    // 4. Valid DRI + matching RSTn markers injected into redacted photo (no DCT change)
    let mut dri_only = Vec::new();
    dri_only.extend_from_slice(&wiped_stripped[..sos.offset]);
    dri_only.extend_from_slice(&[0xFF, esper_jpeg::MARKER_DRI, 0x00, 0x04, 0x00, 0x40]);
    dri_only.extend_from_slice(&wiped_stripped[sos.offset..]);
    let dri_jpeg = inject_app11_jumbf(&dri_only, &jumbf, 1).unwrap();
    assert_eq!(
        verify_session(&dri_jpeg, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // 5. Mid-scan RST0 marker when DRI == 0
    let mut mid_rst = wiped_stripped[..sos.offset + sos.length].to_vec();
    mid_rst.extend_from_slice(&[0xFF, 0xD0]);
    mid_rst.extend_from_slice(&wiped_stripped[sos.offset + sos.length..]);
    let mid_rst_jpeg = inject_app11_jumbf(&mid_rst, &jumbf, 1).unwrap();
    assert_eq!(
        verify_session(&mid_rst_jpeg, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // 6. Extra 0xFF fill byte before DQT on Path B (canonical re-encode) and Path A (Leaf 1)
    let dqt = segs
        .iter()
        .find(|s| s.marker == esper_jpeg::MARKER_DQT)
        .unwrap();
    let mut fill_b = Vec::with_capacity(wiped_stripped.len() + 1);
    fill_b.extend_from_slice(&wiped_stripped[..dqt.offset]);
    fill_b.push(0xFF);
    fill_b.extend_from_slice(&wiped_stripped[dqt.offset..]);
    let fill_b_jpeg = inject_app11_jumbf(&fill_b, &jumbf, 1).unwrap();
    assert_eq!(
        verify_session(&fill_b_jpeg, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    let signed_segs = esper_jpeg::parse_marker_stream_strict(&signed_jpeg).unwrap();
    let signed_dqt = signed_segs
        .iter()
        .find(|s| s.marker == esper_jpeg::MARKER_DQT)
        .unwrap();
    let mut fill_a = Vec::with_capacity(signed_jpeg.len() + 1);
    fill_a.extend_from_slice(&signed_jpeg[..signed_dqt.offset]);
    fill_a.push(0xFF);
    fill_a.extend_from_slice(&signed_jpeg[signed_dqt.offset..]);
    assert_eq!(
        verify_session(&fill_a, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
}
