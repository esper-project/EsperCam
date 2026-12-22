//! End-to-end integration tests connecting `esper-redact` and `esper-verify`.

use esper_jpeg::{
    build_synthetic_baseline_jpeg, extract_tile_digests_from_jpeg, inject_app11_jumbf,
    strip_app11_markers,
};
use esper_jumbf::wrap_jumbf_manifest;
use esper_l1::PhotoSegmentBuilder;
use esper_l2::anchor::build_anchor;
use esper_l2::chain::L2SessionEngine;
use esper_l2::signer::MockHardwareSigner;
use esper_manifest::serialize_manifest;
use esper_redact::{apply_redaction, redact_jpeg_tiles, RedactionPlan, TileId};
use esper_types::{
    CanonicalCbor, EsperManifest, Leaf0Payload, CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_STANDARD,
    SPEC_VERSION_U8,
};
use esper_verify::{verify_session, AuthenticityStatus, CompletenessStatus};

fn sign_test_photo(raw_jpeg: &[u8]) -> Vec<u8> {
    let stripped = strip_app11_markers(raw_jpeg).unwrap();
    let scorecard = Leaf0Payload::default().to_cbor().unwrap();
    let tile_digests = extract_tile_digests_from_jpeg(&stripped).unwrap();

    let seed = [0x99; 16];
    let commitment = PhotoSegmentBuilder::new(seed)
        .with_segment_index(1)
        .with_scorecard(scorecard)
        .with_stripped_jpeg(&stripped)
        .with_tile_digests(tile_digests)
        .build()
        .unwrap();

    let signer = MockHardwareSigner::new_hybrid();
    let ephemeral_signer = esper_crypto::EphemeralSigner::generate();
    let header_root = esper_jpeg::compute_jpeg_header_root(&stripped).unwrap();
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x55; 16], None).unwrap();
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
        session_id: [0x55; 16],
        session_anchor: anchor,
        chain_records: vec![record],
        segment_disclosures: vec![commitment.disclosure],
        redacted_leaves: None,
        t_max_receipt: None,
        diagnostics: None,
    };

    let manifest_cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&manifest_cbor);
    inject_app11_jumbf(&stripped, &jumbf, 1).unwrap()
}

#[test]
fn test_end_to_end_photo_redaction_and_verification() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signed_jpeg = sign_test_photo(&raw_jpeg);

    // 1. Initial verification of unredacted photo
    let initial_report = verify_session(&signed_jpeg, true);
    assert_eq!(
        initial_report.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    let tel = initial_report
        .telemetry_evaluation
        .as_ref()
        .expect("telemetry_evaluation must be populated");
    assert_eq!(tel.rule_set_id, "esper-l1-v1");

    // 2. Redact Tile 1 (top-left) using esper-redact
    let wiped_tiles = vec![TileId::new(0, 0)]; // Tile 1
    let (redacted_jpeg, _manifest) = redact_jpeg_tiles(&signed_jpeg, &wiped_tiles).unwrap();

    // 3. Verify redacted photo with esper-verify
    let report = verify_session(&redacted_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "Redacted photo must verify as VERIFIED_REDACTED_EXACT, got {:?}",
        report.failure_reason
    );
    assert_eq!(report.completeness, CompletenessStatus::CompleteSession);
    assert_eq!(report.redaction_map.len(), 1);
    assert_eq!(report.redaction_map[0].redacted_tiles, vec![1]);
    assert!(report.redaction_map[0].raw_bytes_redacted);
}

#[test]
fn test_end_to_end_apply_redaction_facade_photo() {
    let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
    let signed_jpeg = sign_test_photo(&raw_jpeg);

    let mut plan = RedactionPlan::new(1);
    plan.blurred_tiles.push(TileId::new(0, 0));
    plan.blurred_tiles.push(TileId::new(1, 1)); // Tiles 1 and 10

    let (redacted_jpeg, manifest) = apply_redaction(&signed_jpeg, &plan, None).unwrap();
    let dk = manifest.segment_disclosures[0].dk_table.as_ref().unwrap();
    assert!(dk.tiles[0].is_empty());
    assert!(dk.tiles[9].is_empty());
    assert!(!dk.tiles[1].is_empty());

    let report = verify_session(&redacted_jpeg, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );
    assert_eq!(report.redaction_map[0].redacted_tiles, vec![1, 10]);
}
