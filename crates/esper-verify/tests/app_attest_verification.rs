use esper_attest::{
    build_test_app_attest_envelope, build_test_tsa_token_mldsa65, test_app_attest_root_cert_der,
    HardwareTrustRoot, TrustStore, AAGUID_APP_ATTEST_DEV, AAGUID_APP_ATTEST_PROD,
    TEST_APP_ATTEST_APP_ID,
};
use esper_bmff::append_esper_uuid;
use esper_crypto::EphemeralSigner;
use esper_jpeg::{
    build_synthetic_baseline_jpeg, extract_tile_digests_from_jpeg, inject_app11_jumbf,
    strip_app11_markers,
};
use esper_jumbf::wrap_jumbf_manifest;
use esper_l1::{PhotoSegmentBuilder, SegmentBuilder};
use esper_l2::anchor::build_anchor;
use esper_l2::chain::L2SessionEngine;
use esper_l2::signer::{HardwareSigner as _, MockHardwareSigner};
use esper_manifest::{embed_manifest_in_fmp4, serialize_manifest, ManifestBuilder};
use esper_telemetry::telemetry_blind_leaf0;
use esper_types::{
    CanonicalCbor, EsperManifest, Leaf0Payload, TMaxReceipt, CRYPTO_SUITE_P256_SW_MLDSA,
    PROFILE_STANDARD, SIGNER_CERT_APP_ATTEST, SIG_FORMAT_ECDSA_P256, SIG_FORMAT_ML_DSA_65,
    SPEC_VERSION_U8, T_MAX_RECEIPT_RFC3161, T_MIN_TOKEN_RFC3161,
};
use esper_verify::{verify_session_with_trust_store, AuthenticityStatus};

const CRED_NB_MS: u64 = 1_700_000_000_000;
const CRED_NA_MS: u64 = 1_700_259_200_000; // +72h

fn build_attested_jpeg(
    p256_seed: u8,
    mldsa_seed: u8,
    app_id: &str,
    aaguid: [u8; 16],
    capture_ms: u64,
) -> (Vec<u8>, MockHardwareSigner) {
    let base_signer =
        MockHardwareSigner::new_hybrid_deterministic([p256_seed; 32], [mldsa_seed; 32]).unwrap();
    let dsk_p256 = base_signer.public_key(SIG_FORMAT_ECDSA_P256).unwrap();
    let dsk_mldsa = base_signer.public_key(SIG_FORMAT_ML_DSA_65).unwrap();
    let cert_cbor = build_test_app_attest_envelope(
        &dsk_p256, &dsk_mldsa, app_id, aaguid, CRED_NB_MS, CRED_NA_MS,
    )
    .unwrap();
    let signer = base_signer.with_certificate(SIGNER_CERT_APP_ATTEST, cert_cbor);

    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let stripped = strip_app11_markers(&raw_jpeg).unwrap();
    let scorecard = Leaf0Payload::default().to_cbor().unwrap();
    let tile_digests = extract_tile_digests_from_jpeg(&stripped).unwrap();

    let commitment = PhotoSegmentBuilder::new([0x42; 16])
        .with_segment_index(1)
        .with_scorecard(scorecard)
        .with_stripped_jpeg(&stripped)
        .with_tile_digests(tile_digests)
        .build()
        .unwrap();

    let ephemeral = EphemeralSigner::from_bytes([0x77; 32]);
    let header_root = esper_jpeg::compute_jpeg_header_root(&stripped).unwrap();
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x11; 16], None).unwrap();
    let anchor = build_anchor(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        capture_ms,
        T_MIN_TOKEN_RFC3161,
        build_test_tsa_token_mldsa65(&[0xaa; 32], capture_ms),
        ephemeral.pubkey(),
        header_root,
        meta_hash,
        &signer,
    )
    .unwrap();

    let mut engine = L2SessionEngine::new(anchor.clone(), ephemeral).unwrap();
    let record = engine
        .step_segment(&commitment.segment_root(), 0, true, Some(&signer))
        .unwrap();
    let final_chain = *engine.current_chain();

    let manifest = EsperManifest {
        spec_version: SPEC_VERSION_U8,
        session_id: [0x11; 16],
        session_anchor: anchor,
        chain_records: vec![record],
        segment_disclosures: vec![commitment.disclosure],
        redacted_leaves: None,
        t_max_receipt: Some(TMaxReceipt::new(
            T_MAX_RECEIPT_RFC3161,
            build_test_tsa_token_mldsa65(&final_chain, capture_ms + 1_000),
        )),
        diagnostics: None,
    };

    let cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&cbor);
    (inject_app11_jumbf(&stripped, &jumbf, 1).unwrap(), signer)
}

fn build_attested_mp4(app_id: &str, aaguid: [u8; 16], capture_ms: u64) -> Vec<u8> {
    let base_signer = MockHardwareSigner::new_hybrid_deterministic([0x21; 32], [0x22; 32]).unwrap();
    let dsk_p256 = base_signer.public_key(SIG_FORMAT_ECDSA_P256).unwrap();
    let dsk_mldsa = base_signer.public_key(SIG_FORMAT_ML_DSA_65).unwrap();
    let cert_cbor = build_test_app_attest_envelope(
        &dsk_p256, &dsk_mldsa, app_id, aaguid, CRED_NB_MS, CRED_NA_MS,
    )
    .unwrap();
    let signer = base_signer.with_certificate(SIGNER_CERT_APP_ATTEST, cert_cbor);

    let mut mp4 = Vec::new();
    mp4.extend_from_slice(&24u32.to_be_bytes());
    mp4.extend_from_slice(b"ftypisom");
    mp4.extend_from_slice(&0x200u32.to_be_bytes());
    mp4.extend_from_slice(b"isommp42");
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"moov");
    mp4.extend_from_slice(&8u32.to_be_bytes());
    mp4.extend_from_slice(b"mvhd");

    let frag_start = mp4.len();
    mp4.extend_from_slice(&24u32.to_be_bytes());
    mp4.extend_from_slice(b"moof");
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"mfhd");
    mp4.extend_from_slice(&0u32.to_be_bytes());
    mp4.extend_from_slice(&1u32.to_be_bytes());
    mp4.extend_from_slice(&40u32.to_be_bytes());
    mp4.extend_from_slice(b"mdat");
    mp4.extend_from_slice(&[0x5au8; 32]);
    let frag = &mp4[frag_start..];

    let leaf0 = telemetry_blind_leaf0(capture_ms).to_cbor().unwrap();
    let mut seg_builder = SegmentBuilder::new(1, [0x33; 16])
        .with_scorecard(leaf0)
        .with_tile_digests([[0x11; 24]; 64])
        .with_audio_slices(std::array::from_fn(|_| vec![0x01; 8]));
    seg_builder.update_segment_bytes(frag);
    let commit = seg_builder.build().unwrap();

    let ephemeral = EphemeralSigner::from_bytes([0x88; 32]);
    let init_root = esper_bmff::compute_fmp4_init_root(&mp4[..frag_start]);
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x99; 16], None).unwrap();
    let anchor = build_anchor(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        capture_ms,
        T_MIN_TOKEN_RFC3161,
        build_test_tsa_token_mldsa65(&[0xbb; 32], capture_ms),
        ephemeral.pubkey(),
        init_root,
        meta_hash,
        &signer,
    )
    .unwrap();
    let mut engine = L2SessionEngine::new(anchor.clone(), ephemeral).unwrap();
    let record = engine
        .step_segment(&commit.segment_root(), 1000, true, Some(&signer))
        .unwrap();
    let final_chain = *engine.current_chain();

    let mut mb = ManifestBuilder::new([0x99; 16], anchor);
    mb.set_t_max_receipt(TMaxReceipt::new(
        T_MAX_RECEIPT_RFC3161,
        build_test_tsa_token_mldsa65(&final_chain, capture_ms + 1_000),
    ));
    mb.add_segment(record, commit.disclosure);
    let manifest = mb.build();
    let _ = append_esper_uuid;
    embed_manifest_in_fmp4(&mp4, &manifest).unwrap()
}

#[test]
fn test_app_attest_jpeg_and_mp4_end_to_end() {
    // Capture taken 30 days AFTER credCert.notAfter verifies (archival offline validity).
    let archival_capture_ms = CRED_NA_MS + 30 * 24 * 60 * 60 * 1_000;
    let (jpeg_prod, _) = build_attested_jpeg(
        0x11,
        0x12,
        TEST_APP_ATTEST_APP_ID,
        AAGUID_APP_ATTEST_PROD,
        archival_capture_ms,
    );
    let mp4_prod = build_attested_mp4(
        TEST_APP_ATTEST_APP_ID,
        AAGUID_APP_ATTEST_PROD,
        archival_capture_ms,
    );

    // 1. Default strict TrustStore rejects test App Attest root
    let strict = TrustStore::production();
    let rep_strict = verify_session_with_trust_store(&jpeg_prod, &strict, None);
    assert_eq!(
        rep_strict.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // 2. Test policy TrustStore verifies as SOFTWARE_MOCK_ROOT
    let dev = TrustStore::with_test_roots();
    let rep_dev = verify_session_with_trust_store(&jpeg_prod, &dev, None);
    assert_eq!(
        rep_dev.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    assert_eq!(
        rep_dev.hardware_trust_root,
        HardwareTrustRoot::SoftwareMockRoot
    );

    // 3. Simulated production App Attest root + pinned App ID emits APPLE_SEP_ATTESTED
    let prod_like = TrustStore::with_test_roots() // test TSA root needed for test RFC 3161 token
        .with_extra_app_attest_root_der(&test_app_attest_root_cert_der())
        .unwrap()
        .with_allowed_app_id(TEST_APP_ATTEST_APP_ID);
    let rep_jpeg = verify_session_with_trust_store(&jpeg_prod, &prod_like, None);
    assert_eq!(
        rep_jpeg.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    assert_eq!(
        rep_jpeg.hardware_trust_root,
        HardwareTrustRoot::AppleSepAttested
    );

    let rep_mp4 = verify_session_with_trust_store(&mp4_prod, &prod_like, None);
    assert_eq!(
        rep_mp4.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    assert_eq!(
        rep_mp4.hardware_trust_root,
        HardwareTrustRoot::AppleSepAttested
    );

    // 4. Apple Sandbox (DEV) AAGUID emits APPLE_SEP_DEV_ATTESTED when test roots allowed
    let (jpeg_dev, _) = build_attested_jpeg(
        0x11,
        0x12,
        TEST_APP_ATTEST_APP_ID,
        AAGUID_APP_ATTEST_DEV,
        CRED_NB_MS + 1_000,
    );
    let rep_sep_dev = verify_session_with_trust_store(&jpeg_dev, &prod_like, None);
    assert_eq!(
        rep_sep_dev.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    assert_eq!(
        rep_sep_dev.hardware_trust_root,
        HardwareTrustRoot::AppleSepDevAttested
    );

    // 5. Capture predating credCert.notBefore beyond 60s skew fails closed
    let (jpeg_early, _) = build_attested_jpeg(
        0x11,
        0x12,
        TEST_APP_ATTEST_APP_ID,
        AAGUID_APP_ATTEST_PROD,
        CRED_NB_MS - 120_000,
    );
    let rep_early = verify_session_with_trust_store(&jpeg_early, &prod_like, None);
    assert_eq!(
        rep_early.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // 6. Wrong App ID / rpIdHash fails closed
    let (jpeg_wrong_app, _) = build_attested_jpeg(
        0x11,
        0x12,
        "OTHERTEAM1.com.evil.app",
        AAGUID_APP_ATTEST_PROD,
        CRED_NB_MS + 1_000,
    );
    let rep_wrong_app = verify_session_with_trust_store(&jpeg_wrong_app, &prod_like, None);
    assert_eq!(
        rep_wrong_app.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
}
