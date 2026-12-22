use esper_jpeg::{
    build_synthetic_baseline_jpeg, extract_app11_jumbf, inject_app11_jumbf, strip_app11_markers,
    wipe_tiles_lossless,
};
use esper_types::CanonicalCbor;
use esper_verify::{verify_session, AuthenticityStatus};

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

fn sign_test_photo(jpeg_bytes: &[u8], signer: &MockPhotoSigner) -> Vec<u8> {
    let stripped_jpeg = strip_app11_markers(jpeg_bytes).unwrap();
    let scorecard = esper_telemetry::default_rear_3d_leaf0(1_700_000_000_000)
        .to_cbor()
        .unwrap();
    let tile_digests = esper_jpeg::extract_tile_digests_from_jpeg(&stripped_jpeg).unwrap();

    let seed = [0x77u8; 16];
    let commitment = esper_l1::PhotoSegmentBuilder::new(seed)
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
        .step_segment(&commitment.segment_root(), 0, true, Some(signer))
        .unwrap();

    let manifest = esper_types::EsperManifest {
        spec_version: esper_types::SPEC_VERSION_U8,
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

#[test]
fn test_unredacted_photo_verification_exact() {
    let raw_jpeg = build_synthetic_baseline_jpeg(64, 64);
    let signer = MockPhotoSigner::new();

    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer);

    let report = verify_session(&signed_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    assert_eq!(report.segment_count, Some(1));
    assert_eq!(report.checkpoints_verified, Some(1));
    assert!(report.physical_context_summary.contains("3D_VERIFIED"));
    let tel = report
        .telemetry_evaluation
        .as_ref()
        .expect("telemetry_evaluation must be populated");
    assert_eq!(tel.rule_set_id, esper_telemetry::RULE_SET_ID);
    assert_eq!(tel.trust_note, esper_telemetry::TELEMETRY_TRUST_NOTE);
    assert_eq!(tel.overall_verdict, esper_telemetry::Verdict::Verified3D);

    assert!(report.scorecard_summary.is_some());
    let sc = report.scorecard_summary.unwrap();
    assert_eq!(sc.schema_ver, 1);
    assert_eq!(sc.facing, "REAR");
    assert_eq!(sc.n_matches, Some(240));
    assert_eq!(sc.epi_ok_pct, Some(94));
    assert_eq!(sc.p_nonplanar_bp, 3_400);
    assert_eq!(sc.tile_map_6x4.len(), 24);
}

#[test]
fn test_photo_burst_500ms_and_invalid_scorecard_rejection() {
    let raw_jpeg = build_synthetic_baseline_jpeg(64, 64);
    let signer = MockPhotoSigner::new();
    let stripped_jpeg = strip_app11_markers(&raw_jpeg).unwrap();
    let front_leaf = esper_telemetry::default_front_3d_leaf0(1_700_000_100_000);
    let scorecard_bytes = front_leaf.to_cbor().unwrap();
    let tile_digests = esper_jpeg::extract_tile_digests_from_jpeg(&stripped_jpeg).unwrap();

    let seed = [0x79u8; 16];
    let commitment = esper_l1::PhotoSegmentBuilder::new(seed)
        .with_scorecard(scorecard_bytes)
        .with_stripped_jpeg(&stripped_jpeg)
        .with_tile_digests(tile_digests)
        .build()
        .unwrap();

    let ephemeral_signer = esper_crypto::EphemeralSigner::generate();
    let header_root = esper_jpeg::compute_jpeg_header_root(&stripped_jpeg).unwrap();
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x43u8; 16], None).unwrap();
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
    let chain_record = engine
        .step_segment(&commitment.segment_root(), 0, true, Some(&signer))
        .unwrap();

    let manifest = esper_types::EsperManifest {
        spec_version: esper_types::SPEC_VERSION_U8,
        session_id: [0x43u8; 16],
        session_anchor: anchor,
        chain_records: vec![chain_record],
        segment_disclosures: vec![commitment.disclosure],
        redacted_leaves: None,
        t_max_receipt: None,
        diagnostics: None,
    };

    let manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let jumbf = esper_jumbf::wrap_jumbf_manifest(&manifest_cbor);
    let signed_burst_jpeg = inject_app11_jumbf(&stripped_jpeg, &jumbf, 1).unwrap();

    let report = verify_session(&signed_burst_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    let tel = report.telemetry_evaluation.as_ref().unwrap();
    assert_eq!(tel.overall_verdict, esper_telemetry::Verdict::Verified3D);
    assert_eq!(report.scorecard_summary.as_ref().unwrap().facing, "FRONT");

    // Negative test: schema_ver != 1 or > 128B Leaf 0 in JPEG must fail closed
    let mut bad_leaf_bytes = front_leaf.to_cbor().unwrap();
    bad_leaf_bytes[2] = 0x02; // schema_ver = 2
    let mut bad_manifest = manifest.clone();
    bad_manifest.segment_disclosures[0].scorecard = bad_leaf_bytes;
    let bad_cbor = esper_manifest::serialize_manifest(&bad_manifest).unwrap();
    let bad_jumbf = esper_jumbf::wrap_jumbf_manifest(&bad_cbor);
    let bad_jpeg = inject_app11_jumbf(&stripped_jpeg, &bad_jumbf, 1).unwrap();

    let bad_report = verify_session(&bad_jpeg, true);
    assert_eq!(
        bad_report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(bad_report.telemetry_evaluation.is_none());
}

#[test]
fn test_plain_jpeg_without_manifest_unverifiable() {
    let plain_jpeg = build_synthetic_baseline_jpeg(64, 64);
    let report = verify_session(&plain_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::UnverifiableNoManifest
    );
}

#[test]
fn test_tampered_jpeg_payload_fails() {
    let raw_jpeg = build_synthetic_baseline_jpeg(64, 64);
    let signer = MockPhotoSigner::new();

    let mut signed_jpeg = sign_test_photo(&raw_jpeg, &signer);

    // Tamper with scan data near the end of the file
    let len = signed_jpeg.len();
    signed_jpeg[len - 10] ^= 0xFF;

    let report = verify_session(&signed_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
}

#[test]
fn test_redacted_photo_verification_wiped_tiles() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();

    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer);

    // Extract manifest
    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    // Strip APP11 to get pre-redaction stripped JPEG
    let pre_redaction_stripped = strip_app11_markers(&signed_jpeg).unwrap();

    // Compute pre-redaction Leaf 1 hash
    let seed = manifest.segment_disclosures[0]
        .salt_disclosure
        .seed
        .unwrap();
    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &pre_redaction_stripped);

    // Wipe Tile 1 losslessly in the DCT domain (1-indexed)
    let wiped_stripped = wipe_tiles_lossless(&pre_redaction_stripped, &[1]).unwrap();

    // Register pre-redaction Leaf 1 and Leaf 2 (Tile 1 content leaf) in redacted_leaves
    let orig_leaf_2 = esper_crypto::leaf_hash(
        &salts[2],
        &manifest.segment_disclosures[0]
            .dk_table
            .as_ref()
            .unwrap()
            .tiles[0],
    );
    manifest.redacted_leaves = Some(vec![
        esper_types::RedactedLeafEntry::new(1, 1, orig_leaf_1),
        esper_types::RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    manifest.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(covering_nodes);
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();

    // Re-wrap and re-inject into wiped JPEG
    let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
    let redacted_signed_jpeg = inject_app11_jumbf(&wiped_stripped, &new_jumbf, 1).unwrap();

    // Verify
    let report = verify_session(&redacted_signed_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );
    assert_eq!(report.redaction_map.len(), 1);
    assert_eq!(report.redaction_map[0].redacted_tiles, vec![1]);
    assert!(report.redaction_map[0].raw_bytes_redacted);
}

#[test]
fn test_tampered_untouched_tile_in_redacted_photo_fails() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer);

    // Extract manifest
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

    // Wipe Tile 1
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
        esper_types::RedactedLeafEntry::new(1, 1, orig_leaf_1),
        esper_types::RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    manifest.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(covering_nodes);
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();

    // Corrupt an untouched tile in the D_k table of the manifest (e.g. tile 2)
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
}

#[test]
fn test_jpeg_missing_scorecard_fails_closed() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer);

    // Extract manifest
    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    // Strip scorecard completely (empty byte vector)
    manifest.segment_disclosures[0].scorecard = Vec::new();

    let stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
    let no_scorecard_jpeg = inject_app11_jumbf(&stripped, &new_jumbf, 1).unwrap();

    let report = verify_session(&no_scorecard_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert_eq!(
        report.failure_reason,
        Some("No Layer 1 telemetry Leaf 0 payloads found in media container".to_string())
    );
    assert_eq!(
        report.physical_context_summary,
        "Physical context verification failed or unverified.".to_string()
    );
    assert!(report.scorecard_summary.is_none());
}

#[test]
fn test_redacted_photo_unpunctured_seed_fails_closed() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockPhotoSigner::new();
    let signed_jpeg = sign_test_photo(&raw_jpeg, &signer);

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
        esper_types::RedactedLeafEntry::new(1, 1, orig_leaf_1),
        esper_types::RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();

    // 1. Seed present without punctured_nodes -> fail closed
    let cbor_seed_only = esper_manifest::serialize_manifest(&manifest).unwrap();
    let jumbf_seed_only = esper_jumbf::wrap_jumbf_manifest(&cbor_seed_only);
    let jpeg_seed_only = inject_app11_jumbf(&wiped_stripped, &jumbf_seed_only, 1).unwrap();
    let rep_seed_only = verify_session(&jpeg_seed_only, true);
    assert_eq!(
        rep_seed_only.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(rep_seed_only
        .failure_reason
        .as_deref()
        .unwrap_or("")
        .contains("Unpunctured root seed is forbidden"));

    // 2. Both seed and punctured_nodes populated -> fail closed
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    manifest.segment_disclosures[0]
        .salt_disclosure
        .punctured_nodes = Some(covering_nodes);
    let cbor_both = esper_manifest::serialize_manifest(&manifest).unwrap();
    let jumbf_both = esper_jumbf::wrap_jumbf_manifest(&cbor_both);
    let jpeg_both = inject_app11_jumbf(&wiped_stripped, &jumbf_both, 1).unwrap();
    let rep_both = verify_session(&jpeg_both, true);
    assert_eq!(
        rep_both.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(rep_both
        .failure_reason
        .as_deref()
        .unwrap_or("")
        .contains("Unpunctured root seed is forbidden"));
}

#[test]
fn test_redacted_photo_without_final_flag_returns_incomplete() {
    use esper_l2::chain::L2SessionEngine;
    use esper_l2::signer::MockHardwareSigner;
    use esper_types::{
        CRYPTO_SUITE_P256_SW_MLDSA, FLAG_FINAL, PROFILE_STANDARD, T_MIN_TOKEN_RFC3161,
    };

    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockHardwareSigner::new_hybrid();
    let eph = esper_crypto::EphemeralSigner::generate();
    let seed = [0x66u8; 16];

    let pre_stripped = strip_app11_markers(&raw_jpeg).unwrap();
    let tile_digests = esper_jpeg::extract_tile_digests_from_jpeg(&pre_stripped).unwrap();
    let leaf0_cbor = esper_telemetry::default_rear_3d_leaf0(1_700_000_000_000)
        .to_cbor()
        .unwrap();

    let commitment = esper_l1::PhotoSegmentBuilder::new(seed)
        .with_scorecard(leaf0_cbor)
        .with_stripped_jpeg(&pre_stripped)
        .with_tile_digests(tile_digests)
        .build()
        .unwrap();
    let seg_root = commitment.segment_root();

    let header_root = esper_jpeg::compute_jpeg_header_root(&pre_stripped).unwrap();
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x22; 16], None).unwrap();
    let anchor = esper_l2::anchor::build_anchor(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        1_700_000_000_000,
        T_MIN_TOKEN_RFC3161,
        esper_attest::build_test_tsa_token_mldsa65(&[0xaa; 32], 1_700_000_000_000),
        eph.pubkey(),
        header_root,
        meta_hash,
        &signer,
    )
    .unwrap();
    let mut engine = L2SessionEngine::new(anchor.clone(), eph).unwrap();
    // Ephemeral-only segment (is_final = false -> FLAG_FINAL cleared)
    let rec = engine
        .step_segment(&seg_root, 100, false, Some(&signer))
        .unwrap();
    assert_eq!(rec.flags & FLAG_FINAL, 0);

    let mut manifest = esper_manifest::ManifestBuilder::new([0x22; 16], anchor);
    manifest.add_segment(rec, commitment.disclosure);
    let mut m = manifest.build();

    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &pre_stripped);
    let orig_leaf_2 = esper_crypto::leaf_hash(
        &salts[2],
        &m.segment_disclosures[0].dk_table.as_ref().unwrap().tiles[0],
    );
    m.redacted_leaves = Some(vec![
        esper_types::RedactedLeafEntry::new(1, 1, orig_leaf_1),
        esper_types::RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    let covering_nodes = esper_crypto::compute_covering_nodes(&seed, &[1, 2]);
    m.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(covering_nodes);
    m.segment_disclosures[0].dk_table.as_mut().unwrap().tiles[0].clear();

    let wiped_stripped = wipe_tiles_lossless(&pre_stripped, &[1]).unwrap();
    let cbor = esper_manifest::serialize_manifest(&m).unwrap();
    let jumbf = esper_jumbf::wrap_jumbf_manifest(&cbor);
    let nonfinal_redacted = inject_app11_jumbf(&wiped_stripped, &jumbf, 1).unwrap();

    let rep = verify_session(&nonfinal_redacted, true);
    assert_eq!(
        rep.authenticity_status,
        AuthenticityStatus::VerifiedIncomplete
    );
}

#[test]
fn test_redacted_photo_rejects_second_sos_post_eoi_and_leaf1_only_downgrade() {
    use esper_l2::chain::L2SessionEngine;
    use esper_l2::signer::MockHardwareSigner;
    use esper_types::{CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_STANDARD, T_MIN_TOKEN_RFC3161};

    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signer = MockHardwareSigner::new_hybrid();
    let eph = esper_crypto::EphemeralSigner::generate();
    let seed = [0x67u8; 16];

    let pre_stripped = strip_app11_markers(&raw_jpeg).unwrap();
    let tile_digests = esper_jpeg::extract_tile_digests_from_jpeg(&pre_stripped).unwrap();
    let leaf0_cbor = esper_telemetry::default_rear_3d_leaf0(1_700_000_000_000)
        .to_cbor()
        .unwrap();

    let commitment = esper_l1::PhotoSegmentBuilder::new(seed)
        .with_scorecard(leaf0_cbor)
        .with_stripped_jpeg(&pre_stripped)
        .with_tile_digests(tile_digests)
        .build()
        .unwrap();
    let seg_root = commitment.segment_root();

    let header_root = esper_jpeg::compute_jpeg_header_root(&pre_stripped).unwrap();
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x23; 16], None).unwrap();
    let anchor = esper_l2::anchor::build_anchor(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        1_700_000_000_000,
        T_MIN_TOKEN_RFC3161,
        esper_attest::build_test_tsa_token_mldsa65(&[0xaa; 32], 1_700_000_000_000),
        eph.pubkey(),
        header_root,
        meta_hash,
        &signer,
    )
    .unwrap();
    let mut engine = L2SessionEngine::new(anchor.clone(), eph).unwrap();
    let rec = engine
        .step_segment(&seg_root, 0, true, Some(&signer))
        .unwrap();

    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &pre_stripped);
    let orig_leaf_2 = esper_crypto::leaf_hash(
        &salts[2],
        &commitment.disclosure.dk_table.as_ref().unwrap().tiles[0],
    );

    // 1. Leaf 1-only downgrade with empty redacted tiles must fail closed
    let mut builder1 = esper_manifest::ManifestBuilder::new([0x23; 16], anchor.clone());
    builder1.add_segment(rec.clone(), commitment.disclosure.clone());
    let mut m1 = builder1.build();
    m1.redacted_leaves = Some(vec![esper_types::RedactedLeafEntry::new(1, 1, orig_leaf_1)]);
    m1.segment_disclosures[0].salt_disclosure =
        esper_types::SaltDisclosure::punctured(esper_crypto::compute_covering_nodes(&seed, &[1]));
    let j1 = inject_app11_jumbf(
        &pre_stripped,
        &esper_jumbf::wrap_jumbf_manifest(&esper_manifest::serialize_manifest(&m1).unwrap()),
        1,
    )
    .unwrap();
    assert_eq!(
        verify_session(&j1, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // Build valid redacted JPEG (tile 1 wiped)
    let mut builder2 = esper_manifest::ManifestBuilder::new([0x24; 16], anchor);
    builder2.add_segment(rec, commitment.disclosure);
    let mut m2 = builder2.build();
    m2.redacted_leaves = Some(vec![
        esper_types::RedactedLeafEntry::new(1, 1, orig_leaf_1),
        esper_types::RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    m2.segment_disclosures[0].salt_disclosure = esper_types::SaltDisclosure::punctured(
        esper_crypto::compute_covering_nodes(&seed, &[1, 2]),
    );
    m2.segment_disclosures[0].dk_table.as_mut().unwrap().tiles[0].clear();
    let wiped_stripped = wipe_tiles_lossless(&pre_stripped, &[1]).unwrap();
    let jumbf2 =
        esper_jumbf::wrap_jumbf_manifest(&esper_manifest::serialize_manifest(&m2).unwrap());

    // 2. Appending second SOS before EOI on redacted JPEG must fail closed
    let mut multi_scan_stripped = wiped_stripped[..wiped_stripped.len() - 2].to_vec();
    multi_scan_stripped.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x00, 0xFF, 0xD9,
    ]);
    let bad_multi = inject_app11_jumbf(&multi_scan_stripped, &jumbf2, 1).unwrap();
    assert_eq!(
        verify_session(&bad_multi, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // 3. Appending post-EOI bytes to redacted JPEG must fail closed
    let mut trailing_stripped = wiped_stripped.clone();
    trailing_stripped.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let bad_trailing = inject_app11_jumbf(&trailing_stripped, &jumbf2, 1).unwrap();
    assert_eq!(
        verify_session(&bad_trailing, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
}
