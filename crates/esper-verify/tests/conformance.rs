use esper_telemetry::{Verdict, RULE_SET_ID, TELEMETRY_TRUST_NOTE};
use esper_types::{CanonicalCbor, Leaf0Payload, LEAF0_MAX_BYTES};
use esper_verify::{verify_session, AuthenticityStatus};
use std::fs;
use std::path::Path;

fn resolve_test_vector_path(rel: &str) -> Option<std::path::PathBuf> {
    let root = Path::new(rel);
    if root.exists() {
        return Some(root.to_path_buf());
    }
    let parent = Path::new("../..").join(rel);
    if parent.exists() {
        return Some(parent);
    }
    None
}

#[test]
fn test_golden_session_verifies_exact() {
    let Some(path) = resolve_test_vector_path("test-vectors/v1/golden_session.mp4") else {
        return;
    };
    let data = fs::read(path).unwrap();
    let report = verify_session(&data, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    assert_eq!(report.segment_count, Some(5));
    assert_eq!(report.checkpoints_verified, Some(1));
    assert_eq!(report.time_bounds.t_min, 1_700_000_000_000);
    assert_eq!(report.time_bounds.t_max, Some(1_700_000_005_000));
    assert!(report.time_bounds.tsa_pq_protected);
    assert!(!report.time_bounds.verified_offline);

    let tel = report
        .telemetry_evaluation
        .as_ref()
        .expect("telemetry_evaluation must be populated");
    assert_eq!(tel.rule_set_id, RULE_SET_ID);
    assert_eq!(tel.trust_note, TELEMETRY_TRUST_NOTE);
    assert_eq!(tel.overall_verdict, Verdict::TelemetryAbsent);
    assert_eq!(tel.telemetry_absent_segments, 5);
    assert_eq!(tel.verified_3d_segments, 0);

    let summary = report
        .scorecard_summary
        .as_ref()
        .expect("scorecard_summary must be populated");
    assert_eq!(summary.schema_ver, 1);
    assert_eq!(summary.facing, "NONE");
    assert_eq!(summary.ext_id, esper_types::EXT_ID_NONE);

    let seg_cards = report
        .segment_scorecards
        .as_ref()
        .expect("segment_scorecards must be populated");
    assert_eq!(seg_cards.len(), 5);
    for seg in seg_cards {
        assert_eq!(seg.schema_ver, 1);
        assert!(seg.cbor_len <= LEAF0_MAX_BYTES);
        assert_eq!(seg.evaluation.rule_set_id, RULE_SET_ID);
        assert_eq!(seg.evaluation.verdict, Verdict::TelemetryAbsent);
    }
}

#[test]
fn test_all_tamper_variants_rejected() {
    let root = Path::new("test-vectors/v1");
    let fallback = Path::new("../../test-vectors/v1");
    let base = if root.exists() { root } else { fallback };
    if !base.exists() {
        return;
    }

    let entries = fs::read_dir(base).unwrap();
    let mut count = 0;
    for entry in entries {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("tamper_") && name.ends_with(".mp4") {
            let data = fs::read(entry.path()).unwrap();
            let report = verify_session(&data, true);
            assert!(
                report.authenticity_status == AuthenticityStatus::TamperedInvalid
                    || report.authenticity_status == AuthenticityStatus::UnverifiableNoManifest,
                "Variant {name} was not rejected! Got: {:?}",
                report.authenticity_status
            );
            count += 1;
        }
    }
    assert!(
        count >= 20,
        "Expected at least 20 tamper variants, found {count}"
    );
}

#[test]
fn test_mp4_missing_scorecard_fails_closed() {
    let path = Path::new("test-vectors/v1/golden_session.mp4");
    let fallback = Path::new("../../test-vectors/v1/golden_session.mp4");
    let target = if path.exists() { path } else { fallback };
    if !target.exists() {
        return;
    }
    let data = fs::read(target).unwrap();

    // Extract manifest
    let jumbf_data = esper_bmff::extract_esper_uuid(&data)
        .unwrap()
        .expect("Must contain Esper UUID box");
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    // Clear all scorecards in segment disclosures
    for disclosure in &mut manifest.segment_disclosures {
        disclosure.scorecard = Vec::new();
    }

    let report = esper_verify::verify_manifest_and_media(&manifest, &data, true);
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

    // Also test when segment_disclosures is completely empty
    manifest.segment_disclosures.clear();
    let report_empty = esper_verify::verify_manifest_and_media(&manifest, &data, true);
    assert_eq!(
        report_empty.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert_eq!(
        report_empty.failure_reason,
        Some("No Layer 1 telemetry Leaf 0 payloads found in media container".to_string())
    );
    assert_eq!(
        report_empty.physical_context_summary,
        "Physical context verification failed or unverified.".to_string()
    );
    assert!(report_empty.scorecard_summary.is_none());
    assert!(report_empty.telemetry_evaluation.is_none());
}

#[test]
fn test_scorecard_v1_conformance_vectors_and_negative_rejection() {
    let Some(json_path) = resolve_test_vector_path("test-vectors/v1/format/scorecard.json") else {
        return;
    };
    let Some(mp4_path) = resolve_test_vector_path("test-vectors/v1/golden_session.mp4") else {
        return;
    };

    let raw_json = fs::read_to_string(json_path).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(doc["leaf0_schema_ver"], 1);
    assert_eq!(doc["rule_set_id"], RULE_SET_ID);

    let pos_vectors = doc["positive_vectors"].as_array().unwrap();
    assert!(pos_vectors.len() >= 5);
    for entry in pos_vectors {
        let id = entry["id"].as_str().unwrap();
        let cbor_hex = entry["cbor_hex"].as_str().unwrap();
        let cbor_bytes = hex::decode(cbor_hex).unwrap();
        assert!(
            cbor_bytes.len() <= LEAF0_MAX_BYTES,
            "Vector {id} exceeded 128B"
        );
        let decoded = Leaf0Payload::from_cbor_strict_leaf0(&cbor_bytes)
            .unwrap_or_else(|e| panic!("Positive vector {id} failed strict Leaf 0 decode: {e}"));
        let reencoded = decoded.to_cbor().unwrap();
        assert_eq!(
            hex::encode(&reencoded),
            cbor_hex,
            "Deterministic CBOR roundtrip mismatch for {id}"
        );

        let eval = esper_telemetry::evaluate_leaf0_payload(&decoded).unwrap();
        assert_eq!(eval.rule_set_id, RULE_SET_ID);
        assert_eq!(
            eval.verdict.as_str(),
            entry["expected_verdict"].as_str().unwrap(),
            "Verdict mismatch for {id}"
        );
    }

    let mp4_data = fs::read(mp4_path).unwrap();
    let jumbf_data = esper_bmff::extract_esper_uuid(&mp4_data).unwrap().unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(jumbf_data).unwrap();
    let base_manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    let neg_vectors = doc["negative_vectors"].as_array().unwrap();
    assert!(neg_vectors.len() >= 4);
    for entry in neg_vectors {
        let id = entry["id"].as_str().unwrap();
        let cbor_hex = entry["cbor_hex"].as_str().unwrap();
        let cbor_bytes = hex::decode(cbor_hex).unwrap();

        let _err = Leaf0Payload::from_cbor_strict_leaf0(&cbor_bytes).expect_err(&format!(
            "Negative vector {id} must fail strict Leaf 0 decode"
        ));

        // Verify esper-verify fails closed with TamperedInvalid when this negative Leaf 0 is embedded
        let mut tampered_manifest = base_manifest.clone();
        tampered_manifest.segment_disclosures[0].scorecard = cbor_bytes;
        let report = esper_verify::verify_manifest_and_media(&tampered_manifest, &mp4_data, true);
        assert_eq!(
            report.authenticity_status,
            AuthenticityStatus::TamperedInvalid,
            "Negative vector {id} must be rejected with TamperedInvalid by verifier"
        );
        assert!(report.telemetry_evaluation.is_none());
    }
}

#[test]
fn test_segment_5_missing_mandatory_checkpoint_flag_fails_closed() {
    use esper_crypto::EphemeralSigner;
    use esper_types::{CanonicalCbor, TAG_CHAIN};
    use sha2::{Digest, Sha256};

    let Some(mp4_path) = resolve_test_vector_path("test-vectors/v1/golden_session.mp4") else {
        return;
    };
    let mp4_data = fs::read(mp4_path).unwrap();
    let jumbf_data = esper_bmff::extract_esper_uuid(&mp4_data).unwrap().unwrap();
    let manifest_cbor = esper_jumbf::extract_jumbf_manifest(jumbf_data).unwrap();
    let mut manifest = esper_manifest::deserialize_manifest(&manifest_cbor).unwrap();

    // Compute Chain_0 -> Chain_5 using the golden session's deterministic ephemeral key.
    let tbs_cbor = manifest.session_anchor.to_tbs().to_cbor().unwrap();
    let tbs_hash = Sha256::digest(&tbs_cbor);
    let mut chain_hasher = Sha256::new();
    chain_hasher.update(TAG_CHAIN.as_bytes());
    chain_hasher.update(tbs_hash);
    let mut chain: [u8; 32] = chain_hasher.finalize().into();

    for rec in &manifest.chain_records[..4] {
        let mut h = Sha256::new();
        h.update(chain);
        h.update(rec.segment_root);
        h.update((rec.delta_time_ms as u16).to_be_bytes());
        chain = h.finalize().into();
    }

    let rec5 = manifest.chain_records.last_mut().unwrap();
    assert_eq!(rec5.segment_index, 5);
    let mut h5 = Sha256::new();
    h5.update(chain);
    h5.update(rec5.segment_root);
    h5.update((rec5.delta_time_ms as u16).to_be_bytes());
    let chain_5: [u8; 32] = h5.finalize().into();

    // Forge segment 5 with flags = 0 and ephemeral signature only (stripping hardware checkpoint).
    let eph_seed: [u8; 32] = Sha256::digest(b"ESPER-TEST-VECTOR-EPHEMERAL-SEED").into();
    let eph = EphemeralSigner::from_bytes(eph_seed);
    rec5.flags = 0;
    rec5.checkpoint_sigs.clear();
    rec5.ephemeral_sig = eph.sign_segment(&chain_5);

    let report = esper_verify::verify_manifest_and_media(&manifest, &mp4_data, true);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(
        report
            .failure_reason
            .as_deref()
            .unwrap_or("")
            .contains("missing mandatory 5-segment FLAG_CHECKPOINT"),
        "Expected missing 5-segment FLAG_CHECKPOINT error, got {:?}",
        report.failure_reason
    );
}
