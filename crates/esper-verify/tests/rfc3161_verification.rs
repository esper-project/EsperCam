use esper_attest::{build_test_tsa_response_mldsa65, build_test_tsa_token_mldsa65};
use esper_bmff::replace_esper_uuid;
use esper_crypto::{compute_covering_nodes, derive_all_salts, leaf_hash, EphemeralSigner};
use esper_jpeg::{
    build_synthetic_baseline_jpeg, extract_app11_jumbf, inject_app11_jumbf, strip_app11_markers,
    wipe_tiles_lossless,
};
use esper_jumbf::{extract_jumbf_manifest, wrap_jumbf_manifest};
use esper_l1::{PhotoSegmentBuilder, SegmentBuilder};
use esper_l2::anchor::build_anchor;
use esper_l2::chain::L2SessionEngine;
use esper_l2::signer::MockHardwareSigner;
use esper_manifest::{deserialize_manifest, serialize_manifest, ManifestBuilder};
use esper_types::{
    CanonicalCbor, EsperManifest, RedactedLeafEntry, SaltDisclosure, TMaxReceipt,
    CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_STANDARD, TAG_CHAIN, T_MAX_RECEIPT_RFC3161,
    T_MIN_TOKEN_RFC3161,
};
use esper_verify::{verify_session, AuthenticityStatus};
use sha2::{Digest, Sha256};

fn build_synthetic_fmp4(segment_count: usize) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut mp4 = Vec::new();
    let mut ranges = Vec::new();
    mp4.extend_from_slice(&24u32.to_be_bytes());
    mp4.extend_from_slice(b"ftypisom");
    mp4.extend_from_slice(&0x200u32.to_be_bytes());
    mp4.extend_from_slice(b"isommp42");
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"moov");
    mp4.extend_from_slice(&8u32.to_be_bytes());
    mp4.extend_from_slice(b"mvhd");
    for i in 1..=segment_count {
        let s = mp4.len();
        mp4.extend_from_slice(&24u32.to_be_bytes());
        mp4.extend_from_slice(b"moof");
        mp4.extend_from_slice(&16u32.to_be_bytes());
        mp4.extend_from_slice(b"mfhd");
        mp4.extend_from_slice(&0u32.to_be_bytes());
        mp4.extend_from_slice(&(i as u32).to_be_bytes());
        mp4.extend_from_slice(&40u32.to_be_bytes());
        mp4.extend_from_slice(b"mdat");
        mp4.extend_from_slice(&[i as u8; 32]);
        ranges.push((s, mp4.len()));
    }
    (mp4, ranges)
}

fn build_mp4_with_times(
    t_min_ms: u64,
    capture_start_ms: u64,
    t_max_ms: Option<u64>,
) -> (Vec<u8>, EsperManifest, [u8; 32]) {
    let (raw_mp4, ranges) = build_synthetic_fmp4(2);
    let mut signer = MockHardwareSigner::new_hybrid();
    let eph = EphemeralSigner::generate();
    let mut roots = Vec::new();
    let mut disclosures = Vec::new();
    for (i, &(s, e)) in ranges.iter().enumerate() {
        let idx = (i + 1) as u32;
        let leaf0 =
            esper_telemetry::telemetry_blind_leaf0(capture_start_ms + (i as u64) * 1_000_000)
                .to_cbor()
                .unwrap();
        let mut sb = SegmentBuilder::new(idx, [idx as u8; 16])
            .with_scorecard(leaf0)
            .with_tile_digests([[idx as u8; 24]; 64])
            .with_audio_slices(std::array::from_fn(|_| vec![1u8; 10]));
        sb.update_segment_bytes(&raw_mp4[s..e]);
        let c = sb.build().unwrap();
        roots.push(c.segment_root());
        disclosures.push(c.disclosure);
    }

    let t_min_tok = build_test_tsa_token_mldsa65(&[0xaa; 32], t_min_ms);
    let init_bytes = esper_bmff::Fmp4Index::parse(&raw_mp4)
        .unwrap()
        .init_segment_bytes(&raw_mp4)
        .unwrap();
    let init_root = esper_bmff::compute_fmp4_init_root(init_bytes);
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x44; 16], None).unwrap();
    let anchor = build_anchor(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        capture_start_ms,
        T_MIN_TOKEN_RFC3161,
        t_min_tok,
        eph.pubkey(),
        init_root,
        meta_hash,
        &signer,
    )
    .unwrap();
    let mut eng = L2SessionEngine::new(anchor.clone(), eph).unwrap();
    let mut records = Vec::new();
    for (i, &r) in roots.iter().enumerate() {
        records.push(
            eng.step_segment(&r, 1000, i + 1 == roots.len(), Some(&signer))
                .unwrap(),
        );
    }
    let final_chain = *eng.current_chain();
    eng.stop_session(Some(&mut signer)).unwrap();

    let mut mb = ManifestBuilder::new([0x44; 16], anchor);
    for (r, d) in records.into_iter().zip(disclosures) {
        mb.add_segment(r, d);
    }
    if let Some(max_ms) = t_max_ms {
        let t_max_tok = build_test_tsa_token_mldsa65(&final_chain, max_ms);
        mb.set_t_max_receipt(TMaxReceipt::new(T_MAX_RECEIPT_RFC3161, t_max_tok));
    }
    let manifest = mb.build();
    let jumbf = wrap_jumbf_manifest(&serialize_manifest(&manifest).unwrap());
    let mp4 = replace_esper_uuid(&raw_mp4, &jumbf).unwrap();
    (mp4, manifest, final_chain)
}

fn build_photo_with_tmax(t_min_ms: u64, t_max_ms: u64) -> Vec<u8> {
    let raw_jpeg = build_synthetic_baseline_jpeg(64, 64);
    let stripped = strip_app11_markers(&raw_jpeg).unwrap();
    let signer = MockHardwareSigner::new_hybrid();
    let eph = EphemeralSigner::generate();
    let scorecard = esper_telemetry::default_rear_3d_leaf0(t_min_ms)
        .to_cbor()
        .unwrap();
    let tile_digests = esper_jpeg::extract_tile_digests_from_jpeg(&stripped).unwrap();
    let commitment = PhotoSegmentBuilder::new([0x55; 16])
        .with_scorecard(scorecard)
        .with_stripped_jpeg(&stripped)
        .with_tile_digests(tile_digests)
        .build()
        .unwrap();

    let t_min_tok = build_test_tsa_token_mldsa65(&[0xbb; 32], t_min_ms);
    let header_root = esper_jpeg::compute_jpeg_header_root(&stripped).unwrap();
    let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x99; 16], None).unwrap();
    let anchor = build_anchor(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        t_min_ms + 500,
        T_MIN_TOKEN_RFC3161,
        t_min_tok,
        eph.pubkey(),
        header_root,
        meta_hash,
        &signer,
    )
    .unwrap();
    let mut eng = L2SessionEngine::new(anchor.clone(), eph).unwrap();
    let rec = eng
        .step_segment(&commitment.segment_root(), 0, true, Some(&signer))
        .unwrap();
    let final_chain = *eng.current_chain();
    let t_max_tok = build_test_tsa_token_mldsa65(&final_chain, t_max_ms);

    let manifest = EsperManifest {
        spec_version: esper_types::SPEC_VERSION_U8,
        session_id: [0x99; 16],
        session_anchor: anchor,
        chain_records: vec![rec],
        segment_disclosures: vec![commitment.disclosure],
        redacted_leaves: None,
        t_max_receipt: Some(TMaxReceipt::new(T_MAX_RECEIPT_RFC3161, t_max_tok)),
        diagnostics: None,
    };
    let jumbf = wrap_jumbf_manifest(&serialize_manifest(&manifest).unwrap());
    inject_app11_jumbf(&stripped, &jumbf, 1).unwrap()
}

#[test]
fn test_mp4_two_sided_rfc3161_and_negative_tamper_checks() {
    let t_min = 1_700_000_000_000u64;
    let t_max = 1_700_000_005_000u64;
    let (mp4, mut manifest, final_chain) = build_mp4_with_times(t_min, t_min + 200, Some(t_max));

    // Positive: MP4 with valid ML-DSA-65 T_min and T_max verifies exact
    let rep = verify_session(&mp4, true);
    assert_eq!(rep.authenticity_status, AuthenticityStatus::VerifiedExact);
    assert_eq!(rep.time_bounds.t_min, t_min);
    assert_eq!(rep.time_bounds.t_max, Some(t_max));
    assert!(rep.time_bounds.tsa_pq_protected);
    assert!(!rep.time_bounds.verified_offline); // Test TSA root never claims prod verified_offline

    // Negative 1: T_max signed over wrong Final_Chain_Hash fails closed
    let wrong_hash = [0x00u8; 32];
    let bad_tmax = build_test_tsa_token_mldsa65(&wrong_hash, t_max);
    manifest.t_max_receipt = Some(TMaxReceipt::new(T_MAX_RECEIPT_RFC3161, bad_tmax));
    let rep_wrong_digest = esper_verify::verify_manifest_and_media(&manifest, &mp4, true);
    assert_eq!(
        rep_wrong_digest.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
    assert!(rep_wrong_digest
        .failure_reason
        .as_deref()
        .unwrap_or("")
        .contains("MessageImprint"));

    // Negative 2: T_max wrapped in raw TimeStampResp (instead of canonical TimeStampToken) fails closed
    let raw_resp = build_test_tsa_response_mldsa65(&final_chain, t_max);
    manifest.t_max_receipt = Some(TMaxReceipt::new(T_MAX_RECEIPT_RFC3161, raw_resp));
    let rep_resp = esper_verify::verify_manifest_and_media(&manifest, &mp4, true);
    assert_eq!(
        rep_resp.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // Negative 3: T_max precedes T_min beyond skew fails closed
    let early_tmax = build_test_tsa_token_mldsa65(&final_chain, t_min - 20_000);
    manifest.t_max_receipt = Some(TMaxReceipt::new(T_MAX_RECEIPT_RFC3161, early_tmax));
    let rep_order = esper_verify::verify_manifest_and_media(&manifest, &mp4, true);
    assert_eq!(
        rep_order.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // Negative 4: capture_start_unix_ms > T_min + 24h fails closed
    let (stale_mp4, _, _) = build_mp4_with_times(t_min, t_min + 86_400_001, None);
    let rep_stale = verify_session(&stale_mp4, true);
    assert_eq!(
        rep_stale.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
}

#[test]
fn test_jpeg_and_redacted_jpeg_preserve_verified_tmax_and_reject_wrong_digest() {
    let t_min = 1_700_000_000_000u64;
    let t_max = 1_700_000_003_500u64;
    let jpeg = build_photo_with_tmax(t_min, t_max);

    let rep = verify_session(&jpeg, true);
    assert_eq!(rep.authenticity_status, AuthenticityStatus::VerifiedExact);
    assert_eq!(rep.time_bounds.t_min, t_min);
    assert_eq!(rep.time_bounds.t_max, Some(t_max));
    assert!(rep.time_bounds.tsa_pq_protected);

    // Redact tile 1 (DCT wipe + punctured GGM tree) -> Final_Chain_Hash is unchanged so T_max remains cryptographically valid!
    let orig_jumbf = extract_app11_jumbf(&jpeg).unwrap();
    let orig_cbor = extract_jumbf_manifest(&orig_jumbf).unwrap();
    let mut red_m = deserialize_manifest(&orig_cbor).unwrap();
    let pre_stripped = strip_app11_markers(&jpeg).unwrap();
    let seed = red_m.segment_disclosures[0].salt_disclosure.seed.unwrap();
    let salts = derive_all_salts(&seed);
    let orig_leaf_1 = leaf_hash(&salts[1], &pre_stripped);
    let orig_leaf_2 = leaf_hash(
        &salts[2],
        &red_m.segment_disclosures[0]
            .dk_table
            .as_ref()
            .unwrap()
            .tiles[0],
    );
    red_m.redacted_leaves = Some(vec![
        RedactedLeafEntry::new(1, 1, orig_leaf_1),
        RedactedLeafEntry::new(1, 2, orig_leaf_2),
    ]);
    red_m.segment_disclosures[0].salt_disclosure =
        SaltDisclosure::punctured(compute_covering_nodes(&seed, &[1, 2]));
    red_m.segment_disclosures[0]
        .dk_table
        .as_mut()
        .unwrap()
        .tiles[0]
        .clear();
    let wiped_stripped = wipe_tiles_lossless(&pre_stripped, &[1]).unwrap();
    let red_jumbf = wrap_jumbf_manifest(&serialize_manifest(&red_m).unwrap());
    let redacted_jpeg = inject_app11_jumbf(&wiped_stripped, &red_jumbf, 1).unwrap();

    let rep_red = verify_session(&redacted_jpeg, true);
    assert_eq!(
        rep_red.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );
    assert_eq!(rep_red.time_bounds.t_min, t_min);
    assert_eq!(rep_red.time_bounds.t_max, Some(t_max));
    assert!(rep_red.time_bounds.tsa_pq_protected);

    // Tamper T_max digest on JPEG -> TamperedInvalid
    let jumbf = extract_app11_jumbf(&jpeg).unwrap();
    let cbor = extract_jumbf_manifest(&jumbf).unwrap();
    let mut m = deserialize_manifest(&cbor).unwrap();
    let tbs_hash = Sha256::digest(m.session_anchor.to_tbs().to_cbor().unwrap());
    let mut chain_0_hasher = Sha256::new();
    chain_0_hasher.update(TAG_CHAIN.as_bytes());
    chain_0_hasher.update(tbs_hash);
    let _chain_0: [u8; 32] = chain_0_hasher.finalize().into();

    m.t_max_receipt = Some(TMaxReceipt::new(
        T_MAX_RECEIPT_RFC3161,
        build_test_tsa_token_mldsa65(&[0x12u8; 32], t_max),
    ));
    let stripped = strip_app11_markers(&jpeg).unwrap();
    let bad_jumbf = wrap_jumbf_manifest(&serialize_manifest(&m).unwrap());
    let bad_jpeg = inject_app11_jumbf(&stripped, &bad_jumbf, 1).unwrap();
    let rep_bad = verify_session(&bad_jpeg, true);
    assert_eq!(
        rep_bad.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
}
