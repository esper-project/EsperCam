use esper_jpeg::{
    build_synthetic_baseline_jpeg, extract_app11_jumbf, inject_app11_jumbf, strip_app11_markers,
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

fn create_valid_signed_photo() -> (Vec<u8>, MockPhotoSigner) {
    let raw_jpeg = build_synthetic_baseline_jpeg(64, 64);
    let signer = MockPhotoSigner::new();
    let stripped_jpeg = strip_app11_markers(&raw_jpeg).unwrap();
    let scorecard = esper_telemetry::default_rear_3d_leaf0(1_700_000_000_000)
        .to_cbor()
        .unwrap();
    let tile_digests = esper_jpeg::extract_tile_digests_from_jpeg(&stripped_jpeg).unwrap();

    let seed = [0x55u8; 16];
    let commitment = esper_l1::PhotoSegmentBuilder::new(seed)
        .with_scorecard(scorecard)
        .with_stripped_jpeg(&stripped_jpeg)
        .with_tile_digests(tile_digests)
        .build()
        .unwrap();

    let ephemeral_signer = esper_crypto::EphemeralSigner::generate();
    let header_root = esper_jpeg::compute_jpeg_header_root(&stripped_jpeg).unwrap();
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x33u8; 16], None).unwrap();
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
        session_id: [0x33u8; 16],
        session_anchor: anchor,
        chain_records: vec![chain_record],
        segment_disclosures: vec![commitment.disclosure],
        redacted_leaves: None,
        t_max_receipt: None,
        diagnostics: None,
    };

    let manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let jumbf = esper_jumbf::wrap_jumbf_manifest(&manifest_cbor);
    let signed_jpeg = inject_app11_jumbf(&stripped_jpeg, &jumbf, 1).unwrap();
    (signed_jpeg, signer)
}

#[test]
fn test_adversarial_missing_scorecard_cannot_produce_verified_exact() {
    let (signed_jpeg, _) = create_valid_signed_photo();

    // Adversarial mutations on scorecard payload
    let test_mutations: Vec<(&'static str, Vec<u8>)> = vec![
        ("empty byte vector", Vec::new()),
        ("non-cbor corrupt bytes", vec![0xFF, 0xAA, 0x55, 0x00]),
        ("truncated cbor header", vec![0xA1]), // Map of 1 item with missing key-value
        ("cbor null value", vec![0xF6]),       // CBOR null
        ("cbor integer instead of map", vec![0x18, 0x2A]), // integer 42
        ("cbor text string", vec![0x64, 0x74, 0x65, 0x73, 0x74]), // "test"
    ];

    for (name, mutant_scorecard) in test_mutations {
        let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
        let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
        let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

        manifest.segment_disclosures[0].scorecard = mutant_scorecard;

        let stripped = strip_app11_markers(&signed_jpeg).unwrap();
        let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
        let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
        let tampered_jpeg = inject_app11_jumbf(&stripped, &new_jumbf, 1).unwrap();

        let report = verify_session(&tampered_jpeg, true);

        // Invariant 1: Missing / invalid scorecard MUST fail closed and CANNOT produce VerifiedExact
        assert_ne!(
            report.authenticity_status,
            AuthenticityStatus::VerifiedExact,
            "Adversarial mutation '{}' produced VerifiedExact!",
            name
        );
        assert_eq!(
            report.authenticity_status,
            AuthenticityStatus::TamperedInvalid,
            "Adversarial mutation '{}' did not fail closed with TamperedInvalid",
            name
        );
        if name == "empty byte vector" {
            assert_eq!(
                report.failure_reason,
                Some("No Layer 1 telemetry Leaf 0 payloads found in media container".to_string()),
                "Adversarial mutation '{}' produced wrong failure reason",
                name
            );
        } else {
            let reason = report.failure_reason.as_deref().unwrap_or("");
            assert!(
                reason.starts_with("Invalid Leaf 0 CBOR in photo segment: "),
                "Adversarial mutation '{}' produced wrong failure reason: {:?}",
                name,
                report.failure_reason
            );
        }
        assert!(
            report.scorecard_summary.is_none(),
            "Adversarial mutation '{}' produced non-null scorecard summary",
            name
        );
    }
}

#[test]
fn test_adversarial_empty_segment_disclosures_fails_closed() {
    let (signed_jpeg, _) = create_valid_signed_photo();

    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    // Adversarially delete disclosures array
    manifest.segment_disclosures = Vec::new();

    let stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
    let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
    let tampered_jpeg = inject_app11_jumbf(&stripped, &new_jumbf, 1).unwrap();

    let report = verify_session(&tampered_jpeg, true);

    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(
        report.authenticity_status != AuthenticityStatus::VerifiedExact,
        "Empty segment disclosures must not verify exact"
    );
}

#[test]
fn test_adversarial_scorecard_summary_empty_scorecards_text() {
    let summary_obj = esper_telemetry::summarize_reports(&[], "iPhone16,2");
    assert_eq!(summary_obj.schema_ver, 0);
    assert_eq!(summary_obj.n_matches, None);
    assert_eq!(summary_obj.td_median_mm, None);
}

#[test]
fn test_adversarial_zero_assurance_scorecard_summary() {
    let blind = esper_telemetry::telemetry_blind_leaf0(0);
    assert_eq!(blind.schema_ver, 1);

    let eval_blind = esper_telemetry::evaluate_leaf0_payload(&blind).unwrap();
    assert_eq!(
        eval_blind.verdict,
        esper_telemetry::Verdict::TelemetryAbsent
    );

    let summary_blind = esper_telemetry::generate_physical_context_summary(&blind);
    assert!(
        summary_blind.contains("telemetry-blind"),
        "Unexpected telemetry-blind summary: {summary_blind}"
    );

    let low_sig = esper_types::Leaf0Payload::from_rear(
        1_000,
        500,
        esper_types::Leaf0Flags {
            facing: esper_types::CameraFacing::Rear,
            capture_status: esper_types::CaptureStatus::UnobservableLowSignal,
            flag_bit4: false,
            flag_bit5: true,
            lens_pair_id: esper_types::LENS_PAIR_W_UW,
        },
        esper_types::RearExtV1 {
            zoom_d10: 10,
            n_matches: 8,
            epi_ok_pct: 50,
            sigma_perp_urad: 600,
            tau_epi_urad: 1_350,
            p_nonplanar_bp: 0,
            center_p_nonplanar_bp: 0,
            tile_map_6x4: esper_types::TileMap6x4::default(),
        },
    )
    .unwrap();
    let eval_inc = esper_telemetry::evaluate_leaf0_payload(&low_sig).unwrap();
    assert_eq!(eval_inc.verdict, esper_telemetry::Verdict::Inconclusive);
}

#[test]
fn test_adversarial_unimplemented_cert_types_and_bad_time_receipts_fail_closed() {
    let (signed_jpeg, _) = create_valid_signed_photo();
    let jumbf_data = extract_app11_jumbf(&signed_jpeg).unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).unwrap();
    let base_manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    // Unimplemented cert_types (2, 3, 16) with arbitrary bytes must fail closed.
    for cert_type in [2u32, 3u32, 16u32] {
        let mut manifest = base_manifest.clone();
        manifest.session_anchor.capture_start_unix_ms = u64::MAX;
        manifest.session_anchor.signer_certificate_type = cert_type;
        manifest.session_anchor.signer_certificate = vec![0x30, 0x03, 0x01, 0x01, 0xff];
        manifest.t_max_receipt = Some(esper_types::TMaxReceipt::new(1, vec![0x01, 0x02, 0x03]));

        let stripped = strip_app11_markers(&signed_jpeg).unwrap();
        let new_manifest_cbor = esper_manifest::serialize_manifest(&manifest).unwrap();
        let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
        let crafted_jpeg = inject_app11_jumbf(&stripped, &new_jumbf, 1).unwrap();

        let report_jpeg = verify_session(&crafted_jpeg, false);
        assert_eq!(
            report_jpeg.authenticity_status,
            AuthenticityStatus::TamperedInvalid,
            "cert_type={cert_type} JPEG must fail closed without panic"
        );

        let report_mp4 = esper_verify::verify_manifest_and_media(&manifest, &[], false);
        assert_eq!(
            report_mp4.authenticity_status,
            AuthenticityStatus::TamperedInvalid,
            "cert_type={cert_type} MP4 must fail closed without panic"
        );
    }

    // Invalid t_max receipt_type must fail closed with Time bounds validation failed.
    let mut bad_receipt_manifest = base_manifest.clone();
    bad_receipt_manifest.t_max_receipt =
        Some(esper_types::TMaxReceipt::new(99, vec![0x01, 0x02, 0x03]));
    let bad_report = esper_verify::verify_manifest_and_media(&bad_receipt_manifest, &[], true);
    assert_eq!(
        bad_report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(bad_report
        .failure_reason
        .as_deref()
        .unwrap_or("")
        .contains("Time bounds validation failed"));

    // Malformed / dummy t_max receipt bytes must fail closed with Time bounds validation failed.
    let mut bad_bytes_manifest = base_manifest.clone();
    bad_bytes_manifest.t_max_receipt =
        Some(esper_types::TMaxReceipt::new(1, vec![0x01, 0x02, 0x03]));
    let bad_bytes_report = esper_verify::verify_manifest_and_media(&bad_bytes_manifest, &[], true);
    assert_eq!(
        bad_bytes_report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(bad_bytes_report
        .failure_reason
        .as_deref()
        .unwrap_or("")
        .contains("Time bounds validation failed"));

    // Valid test TSA T_max receipt bound to Final_Chain_Hash populates t_max under allow_test_roots
    // while keeping verified_offline = false (never claims production offline verification).
    use esper_types::{CanonicalCbor, TAG_CHAIN};
    use sha2::{Digest, Sha256};
    let tbs_cbor = base_manifest.session_anchor.to_tbs().to_cbor().unwrap();
    let mut chain: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(TAG_CHAIN.as_bytes());
        h.update(Sha256::digest(&tbs_cbor));
        h.finalize().into()
    };
    for rec in &base_manifest.chain_records {
        let mut h = Sha256::new();
        h.update(chain);
        h.update(rec.segment_root);
        h.update((rec.delta_time_ms as u16).to_be_bytes());
        chain = h.finalize().into();
    }
    let mut ok_receipt_manifest = base_manifest;
    let t_max_tok = esper_attest::build_test_tsa_token_mldsa65(&chain, 1_700_000_005_000);
    ok_receipt_manifest.t_max_receipt = Some(esper_types::TMaxReceipt::new(1, t_max_tok));
    let stripped = strip_app11_markers(&signed_jpeg).unwrap();
    let new_manifest_cbor = esper_manifest::serialize_manifest(&ok_receipt_manifest).unwrap();
    let new_jumbf = esper_jumbf::wrap_jumbf_manifest(&new_manifest_cbor);
    let crafted_jpeg = inject_app11_jumbf(&stripped, &new_jumbf, 1).unwrap();
    let ok_report = verify_session(&crafted_jpeg, true);
    assert_eq!(
        ok_report.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    assert_eq!(ok_report.time_bounds.t_max, Some(1_700_000_005_000));
    assert!(!ok_report.time_bounds.verified_offline);
    assert!(ok_report.time_bounds.tsa_pq_protected);
}

#[test]
fn test_adversarial_redacted_jpeg_header_and_metadata_tampering_rejected() {
    use esper_jpeg::{
        build_synthetic_baseline_jpeg, compute_jpeg_header_root, extract_tile_digests_from_jpeg,
        inject_app11_jumbf, parse_marker_stream_strict, strip_app11_markers, wipe_tiles_lossless,
        MARKER_APP1, MARKER_DQT, MARKER_SOF0, MARKER_SOS,
    };

    // Build baseline JPEG with APP1/EXIF and COM before SOS
    let base = build_synthetic_baseline_jpeg(64, 64);
    let segs = parse_marker_stream_strict(&base).unwrap();
    let sos_off = segs.iter().find(|s| s.marker == MARKER_SOS).unwrap().offset;
    let app1 = [
        0xFF,
        MARKER_APP1,
        0x00,
        0x0E,
        b'E',
        b'x',
        b'i',
        b'f',
        0x00,
        0x00,
        0x49,
        0x49,
        0x2A,
        0x00,
        0x08,
        0x00,
    ];
    let com = [0xFF, 0xFE, 0x00, 0x06, b't', b'e', b's', b't'];
    let mut raw_jpeg = Vec::new();
    raw_jpeg.extend_from_slice(&base[..2]);
    raw_jpeg.extend_from_slice(&app1);
    raw_jpeg.extend_from_slice(&com);
    raw_jpeg.extend_from_slice(&base[2..sos_off]);
    raw_jpeg.extend_from_slice(&base[sos_off..]);

    let stripped = strip_app11_markers(&raw_jpeg).unwrap();
    let signer = MockPhotoSigner::new();
    let eph = esper_crypto::EphemeralSigner::generate();
    let seed = [0x61u8; 16];
    let session_id = [0x71u8; 16];
    let mut diagnostics = std::collections::BTreeMap::new();
    diagnostics.insert("device_model".to_string(), "iPhone15,4".to_string());

    let scorecard = esper_telemetry::default_rear_3d_leaf0(1_700_000_000_000)
        .to_cbor()
        .unwrap();
    let tile_digests = extract_tile_digests_from_jpeg(&stripped).unwrap();
    let commitment = esper_l1::PhotoSegmentBuilder::new(seed)
        .with_scorecard(scorecard)
        .with_stripped_jpeg(&stripped)
        .with_tile_digests(tile_digests)
        .build()
        .unwrap();

    let header_root = compute_jpeg_header_root(&stripped).unwrap();
    let meta_hash =
        esper_crypto::compute_manifest_metadata_hash(&session_id, Some(&diagnostics)).unwrap();
    let anchor = esper_l2::anchor::build_anchor(
        esper_types::PROFILE_STANDARD,
        esper_types::CRYPTO_SUITE_P256_SW_MLDSA,
        1_700_000_000_000,
        1,
        esper_attest::build_test_tsa_token_mldsa65(&[0xaa; 32], 1_700_000_000_000),
        eph.pubkey(),
        header_root,
        meta_hash,
        &signer,
    )
    .unwrap();
    let mut engine = esper_l2::chain::L2SessionEngine::new(anchor.clone(), eph).unwrap();
    let rec = engine
        .step_segment(&commitment.segment_root(), 0, true, Some(&signer))
        .unwrap();

    let mut manifest = esper_types::EsperManifest {
        spec_version: esper_types::SPEC_VERSION_U8,
        session_id,
        session_anchor: anchor,
        chain_records: vec![rec],
        segment_disclosures: vec![commitment.disclosure],
        redacted_leaves: None,
        t_max_receipt: None,
        diagnostics: Some(diagnostics),
    };
    let signed_unredacted = inject_app11_jumbf(
        &stripped,
        &esper_jumbf::wrap_jumbf_manifest(&esper_manifest::serialize_manifest(&manifest).unwrap()),
        1,
    )
    .unwrap();
    assert_eq!(
        verify_session(&signed_unredacted, true).authenticity_status,
        AuthenticityStatus::VerifiedExact
    );

    // 1. Metadata tampering on unredacted photo fails closed
    let mut bad_sid = manifest.clone();
    bad_sid.session_id[0] ^= 0x01;
    let bad_sid_jpg = inject_app11_jumbf(
        &stripped,
        &esper_jumbf::wrap_jumbf_manifest(&esper_manifest::serialize_manifest(&bad_sid).unwrap()),
        1,
    )
    .unwrap();
    assert_eq!(
        verify_session(&bad_sid_jpg, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    let mut bad_model = manifest.clone();
    bad_model
        .diagnostics
        .as_mut()
        .unwrap()
        .insert("device_model".to_string(), "FakePhone".to_string());
    let bad_model_jpg = inject_app11_jumbf(
        &stripped,
        &esper_jumbf::wrap_jumbf_manifest(&esper_manifest::serialize_manifest(&bad_model).unwrap()),
        1,
    )
    .unwrap();
    assert_eq!(
        verify_session(&bad_model_jpg, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    let mut extra_diag = manifest.clone();
    extra_diag
        .diagnostics
        .as_mut()
        .unwrap()
        .insert("extra".to_string(), "injected".to_string());
    let extra_diag_jpg = inject_app11_jumbf(
        &stripped,
        &esper_jumbf::wrap_jumbf_manifest(
            &esper_manifest::serialize_manifest(&extra_diag).unwrap(),
        ),
        1,
    )
    .unwrap();
    assert_eq!(
        verify_session(&extra_diag_jpg, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // 2. Redact tile 1 -> MUST verify as VerifiedRedactedExact
    let salts = esper_crypto::derive_all_salts(&seed);
    let orig_leaf_1 = esper_crypto::leaf_hash(&salts[1], &stripped);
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
    manifest.segment_disclosures[0].salt_disclosure = esper_types::SaltDisclosure::punctured(
        esper_crypto::compute_covering_nodes(&seed, &[1, 2]),
    );
    manifest.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();
    let wiped_stripped = wipe_tiles_lossless(&stripped, &[1]).unwrap();
    let redacted_jumbf =
        esper_jumbf::wrap_jumbf_manifest(&esper_manifest::serialize_manifest(&manifest).unwrap());
    let signed_redacted = inject_app11_jumbf(&wiped_stripped, &redacted_jumbf, 1).unwrap();
    assert_eq!(
        verify_session(&signed_redacted, true).authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );

    // 3. Mutating DQT, SOF0, APP1/EXIF, COM, or injecting stray pre-SOS bytes MUST fail closed
    for target_marker in [MARKER_DQT, MARKER_SOF0, MARKER_APP1, 0xFE] {
        let mut tampered_stripped = wiped_stripped.clone();
        let seg = parse_marker_stream_strict(&tampered_stripped)
            .unwrap()
            .into_iter()
            .find(|s| s.marker == target_marker)
            .unwrap();
        let flip_idx = seg.offset + seg.length - 1;
        tampered_stripped[flip_idx] ^= 0x01;
        let tampered_jpg = inject_app11_jumbf(&tampered_stripped, &redacted_jumbf, 1).unwrap();
        assert_eq!(
            verify_session(&tampered_jpg, true).authenticity_status,
            AuthenticityStatus::TamperedInvalid,
            "Redacted JPEG marker 0x{target_marker:02X} tampering must fail closed"
        );
    }

    let mut stray_with_app11 = Vec::with_capacity(signed_redacted.len() + 1);
    stray_with_app11.extend_from_slice(&signed_redacted[..2]);
    stray_with_app11.push(0x99);
    stray_with_app11.extend_from_slice(&signed_redacted[2..]);
    assert_eq!(
        verify_session(&stray_with_app11, true).authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
}
