use esper_bmff::append_esper_uuid;
use esper_crypto::EphemeralSigner;
use esper_l1::SegmentBuilder;
use esper_l2::anchor::build_anchor;
use esper_l2::chain::L2SessionEngine;
use esper_l2::signer::MockHardwareSigner;
use esper_manifest::{embed_manifest_in_fmp4, ManifestBuilder};
use esper_telemetry::{
    default_front_3d_leaf0, default_rear_3d_leaf0, evaluate_leaf0, telemetry_blind_leaf0,
    RULE_SET_ID,
};
use esper_types::{
    CameraFacing, CanonicalCbor, CaptureStatus, EsperManifest, FrontExtV1, Leaf0Flags,
    Leaf0Payload, RearExtV1, TileMap6x4, TileState, LEAF0_MAX_BYTES, LEAF0_SCHEMA_VER,
    LENS_PAIR_NONE, LENS_PAIR_UW_W, LENS_PAIR_W_UW, PROFILE_STANDARD, TILE_COUNT,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Returns a deterministic Layer 1 `Leaf0Payload` (`schema_ver = 1`) representing an
/// authentic 3D Rear photo capture (`3D_VERIFIED`).
pub fn authentic_handheld_3d_leaf0() -> Leaf0Payload {
    default_rear_3d_leaf0(1_700_000_000_000)
}

/// Constructs a valid synthetic fMP4 bitstream with init segment and N fragments.
pub fn build_synthetic_fmp4_raw(segment_count: usize) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut mp4 = Vec::new();
    let mut fragment_ranges = Vec::new();

    // 1. ftyp box (24 bytes)
    mp4.extend_from_slice(&24u32.to_be_bytes());
    mp4.extend_from_slice(b"ftyp");
    mp4.extend_from_slice(b"isom");
    mp4.extend_from_slice(&0x200u32.to_be_bytes());
    mp4.extend_from_slice(b"isommp42");

    // 2. moov box (16 bytes)
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"moov");
    mp4.extend_from_slice(&8u32.to_be_bytes());
    mp4.extend_from_slice(b"mvhd");

    // 3. Fragments (moof + mdat)
    for i in 1..=segment_count {
        let frag_start = mp4.len();

        // moof box (24 bytes)
        mp4.extend_from_slice(&24u32.to_be_bytes());
        mp4.extend_from_slice(b"moof");
        // mfhd box inside moof (16 bytes)
        mp4.extend_from_slice(&16u32.to_be_bytes());
        mp4.extend_from_slice(b"mfhd");
        mp4.extend_from_slice(&0u32.to_be_bytes()); // version + flags
        mp4.extend_from_slice(&(i as u32).to_be_bytes()); // sequence number

        // mdat box (40 bytes)
        mp4.extend_from_slice(&40u32.to_be_bytes());
        mp4.extend_from_slice(b"mdat");
        // 32 bytes of deterministic media payload
        for byte_idx in 0..32 {
            mp4.push(((i * 37 + byte_idx * 13) % 256) as u8);
        }

        let frag_end = mp4.len();
        fragment_ranges.push((frag_start, frag_end));
    }

    (mp4, fragment_ranges)
}

/// Generates a complete valid golden fMP4 session.
pub fn generate_golden_session(
    segment_count: usize,
) -> std::io::Result<(Vec<u8>, EsperManifest, MockHardwareSigner)> {
    let (raw_mp4, fragment_ranges) = build_synthetic_fmp4_raw(segment_count);
    let p256_seed: [u8; 32] = Sha256::digest(b"ESPER-TEST-VECTOR-P256-SEED").into();
    let mldsa_seed: [u8; 32] = Sha256::digest(b"ESPER-TEST-VECTOR-MLDSA-SEED").into();
    let eph_seed: [u8; 32] = Sha256::digest(b"ESPER-TEST-VECTOR-EPHEMERAL-SEED").into();
    let mut signer = MockHardwareSigner::new_hybrid_deterministic(p256_seed, mldsa_seed)
        .map_err(std::io::Error::other)?;
    let ephemeral_signer = EphemeralSigner::from_bytes(eph_seed);
    let ephemeral_pubkey = ephemeral_signer.pubkey();

    let session_id = [0x55; 16];
    let mut segment_roots = Vec::new();
    let mut disclosures = Vec::new();

    // Prepare Layer 1 for each segment
    for (i, &(start, end)) in fragment_ranges.iter().enumerate() {
        let seg_index = (i + 1) as u32;
        let mut seed = [0u8; 16];
        let seed_hash = Sha256::digest(format!("ESPER-TEST-SEED-{seg_index}").as_bytes());
        seed.copy_from_slice(&seed_hash[..16]);

        let leaf0 = telemetry_blind_leaf0(1_700_000_000_000 + (i as u64) * 1_000_000);
        let leaf0_bytes = leaf0.to_cbor().map_err(std::io::Error::other)?;

        let fragment_bytes = &raw_mp4[start..end];
        let tile_digests = [[((seg_index * 7 + i as u32) % 64) as u8; 24]; 64];
        let audio_slices =
            std::array::from_fn(|idx| vec![((seg_index + idx as u32) % 256) as u8; 10]);

        let mut builder = SegmentBuilder::new(seg_index, seed)
            .with_scorecard(leaf0_bytes)
            .with_tile_digests(tile_digests)
            .with_audio_slices(audio_slices);
        builder.update_segment_bytes(fragment_bytes);

        let commitment = builder.build().map_err(std::io::Error::other)?;
        segment_roots.push(commitment.segment_root());
        disclosures.push(commitment.disclosure.clone());
    }

    let mut diagnostics = BTreeMap::new();
    diagnostics.insert("device_model".to_string(), "iPhone16,2".to_string());
    let init_bytes = esper_bmff::Fmp4Index::parse(&raw_mp4)
        .map_err(std::io::Error::other)?
        .init_segment_bytes(&raw_mp4)
        .ok_or_else(|| std::io::Error::other("missing init segment"))?;
    let init_root = esper_bmff::compute_fmp4_init_root(init_bytes);
    let metadata_hash =
        esper_crypto::compute_manifest_metadata_hash(&session_id, Some(&diagnostics))
            .map_err(std::io::Error::other)?;

    // Build Anchor
    let anchor = build_anchor(
        PROFILE_STANDARD,
        esper_types::CRYPTO_SUITE_P256_SW_MLDSA, // Suite 1 (0x0001): P-256 + ML-DSA-65 (Software)
        1_700_000_000_000,
        1, // RFC 3161
        esper_attest::build_test_tsa_token_mldsa65(&[0xaa; 32], 1_700_000_000_000),
        ephemeral_pubkey,
        init_root,
        metadata_hash,
        &signer,
    )
    .map_err(std::io::Error::other)?;

    // Run Layer 2 session engine
    let mut engine =
        L2SessionEngine::new(anchor.clone(), ephemeral_signer).map_err(std::io::Error::other)?;
    let mut chain_records = Vec::new();

    for (i, &root) in segment_roots.iter().enumerate() {
        let is_final = i == segment_roots.len() - 1;
        let record = engine
            .step_segment(&root, 1000, is_final, Some(&signer))
            .map_err(std::io::Error::other)?;
        chain_records.push(record);
    }

    let final_chain = *engine.current_chain();
    engine
        .stop_session(Some(&mut signer))
        .map_err(std::io::Error::other)?;

    let mut manifest_builder = ManifestBuilder::new(session_id, anchor);
    let t_max_token = esper_attest::build_test_tsa_token_mldsa65(&final_chain, 1_700_000_005_000);
    manifest_builder.set_t_max_receipt(esper_types::TMaxReceipt::new(
        esper_types::T_MAX_RECEIPT_RFC3161,
        t_max_token,
    ));
    manifest_builder.set_diagnostics(diagnostics);
    for (r, d) in chain_records.into_iter().zip(disclosures) {
        manifest_builder.add_segment(r, d);
    }
    let manifest = manifest_builder.build();

    let finalized_mp4 =
        embed_manifest_in_fmp4(&raw_mp4, &manifest).map_err(std::io::Error::other)?;
    Ok((finalized_mp4, manifest, signer))
}

/// Generates golden test vectors and >= 20 negative tamper vectors.
pub fn generate_conformance_vectors(out_dir: &Path) -> std::io::Result<usize> {
    fs::create_dir_all(out_dir)?;

    let (golden_mp4, golden_manifest, _signer) = generate_golden_session(5)?;

    // Save golden session
    fs::write(out_dir.join("golden_session.mp4"), &golden_mp4)?;
    let manifest_cbor = golden_manifest.to_cbor().map_err(std::io::Error::other)?;
    fs::write(out_dir.join("golden_manifest.cbor"), &manifest_cbor)?;

    let mut tamper_count = 0;

    // Helper to write a tamper variant
    let mut write_variant = |name: &str, data: &[u8]| -> std::io::Result<()> {
        fs::write(out_dir.join(format!("{name}.mp4")), data)?;
        tamper_count += 1;
        Ok(())
    };

    // 1. tamper_01_flipped_fragment_byte_0: flip 1 byte in fragment 0 mdat
    let mut v1 = golden_mp4.clone();
    if v1.len() > 75 {
        v1[75] ^= 0xff;
    }
    write_variant("tamper_01_flipped_fragment_byte_0", &v1)?;

    // 2. tamper_02_flipped_fragment_byte_1: flip 1 byte in fragment 1 moof header
    let mut v2 = golden_mp4.clone();
    let frag1_offset = 24 + 16 + (24 + 40); // 104
    if v2.len() > frag1_offset + 5 {
        v2[frag1_offset + 5] ^= 0xff;
    }
    write_variant("tamper_02_flipped_fragment_byte_1", &v2)?;

    // 3. tamper_03_flipped_scorecard_byte
    let mut m3 = golden_manifest.clone();
    m3.segment_disclosures[0].scorecard[0] ^= 0xff;
    let (raw_mp4, _) = build_synthetic_fmp4_raw(5);
    let v3 = embed_manifest_in_fmp4(&raw_mp4, &m3).map_err(std::io::Error::other)?;
    write_variant("tamper_03_flipped_scorecard_byte", &v3)?;

    // 4. tamper_04_wrong_segment_root
    let mut m4 = golden_manifest.clone();
    m4.chain_records[0].segment_root[0] ^= 0x01;
    let v4 = embed_manifest_in_fmp4(&raw_mp4, &m4).map_err(std::io::Error::other)?;
    write_variant("tamper_04_wrong_segment_root", &v4)?;

    // 5. tamper_05_dropped_segment_1
    let mut m5 = golden_manifest.clone();
    m5.chain_records.remove(1);
    m5.segment_disclosures.remove(1);
    let v5 = embed_manifest_in_fmp4(&raw_mp4, &m5).map_err(std::io::Error::other)?;
    write_variant("tamper_05_dropped_segment_1", &v5)?;

    // 6. tamper_06_reordered_segments
    let mut m6 = golden_manifest.clone();
    m6.chain_records.swap(0, 1);
    let v6 = embed_manifest_in_fmp4(&raw_mp4, &m6).map_err(std::io::Error::other)?;
    write_variant("tamper_06_reordered_segments", &v6)?;

    // 7. tamper_07_duplicate_segment
    let mut m7 = golden_manifest.clone();
    let dup = m7.chain_records[0].clone();
    m7.chain_records.insert(1, dup);
    let v7 = embed_manifest_in_fmp4(&raw_mp4, &m7).map_err(std::io::Error::other)?;
    write_variant("tamper_07_duplicate_segment", &v7)?;

    // 8. tamper_08_corrupted_ephemeral_sig
    let mut m8 = golden_manifest.clone();
    m8.chain_records[0].ephemeral_sig[0] ^= 0xff;
    let v8 = embed_manifest_in_fmp4(&raw_mp4, &m8).map_err(std::io::Error::other)?;
    write_variant("tamper_08_corrupted_ephemeral_sig", &v8)?;

    // 9. tamper_09_corrupted_checkpoint_sig
    let mut m9 = golden_manifest.clone();
    if let Some(sig) = m9
        .chain_records
        .last_mut()
        .and_then(|r| r.checkpoint_sigs.get_mut(0))
    {
        sig.signature_bytes[0] ^= 0xff;
    }
    let v9 = embed_manifest_in_fmp4(&raw_mp4, &m9).map_err(std::io::Error::other)?;
    write_variant("tamper_09_corrupted_checkpoint_sig", &v9)?;

    // 10. tamper_10_corrupted_anchor_sig
    let mut m10 = golden_manifest.clone();
    m10.session_anchor.anchor_hardware_sigs[0].signature_bytes[0] ^= 0xff;
    let v10 = embed_manifest_in_fmp4(&raw_mp4, &m10).map_err(std::io::Error::other)?;
    write_variant("tamper_10_corrupted_anchor_sig", &v10)?;

    // 11. tamper_11_corrupted_anchor_cert
    let mut m11 = golden_manifest.clone();
    m11.session_anchor.signer_certificate = b"MOCK-INVALID-CERT".to_vec();
    let v11 = embed_manifest_in_fmp4(&raw_mp4, &m11).map_err(std::io::Error::other)?;
    write_variant("tamper_11_corrupted_anchor_cert", &v11)?;

    // 12. tamper_12_tampered_delta_t
    let mut m12 = golden_manifest.clone();
    m12.chain_records[0].delta_time_ms += 100;
    let v12 = embed_manifest_in_fmp4(&raw_mp4, &m12).map_err(std::io::Error::other)?;
    write_variant("tamper_12_tampered_delta_t", &v12)?;

    // 13. tamper_13_tampered_chain_seq
    let mut m13 = golden_manifest.clone();
    m13.chain_records[1].segment_index = 99;
    let v13 = embed_manifest_in_fmp4(&raw_mp4, &m13).map_err(std::io::Error::other)?;
    write_variant("tamper_13_tampered_chain_seq", &v13)?;

    // 14. tamper_14_replayed_anchor
    let mut m14 = golden_manifest.clone();
    m14.session_anchor.ephemeral_pubkey[0] ^= 0xff;
    let v14 = embed_manifest_in_fmp4(&raw_mp4, &m14).map_err(std::io::Error::other)?;
    write_variant("tamper_14_replayed_anchor", &v14)?;

    // 15. tamper_15_tampered_seed
    let mut m15 = golden_manifest.clone();
    if let Some(seed) = m15.segment_disclosures[0].salt_disclosure.seed.as_mut() {
        seed[0] ^= 0xff;
    }
    let v15 = embed_manifest_in_fmp4(&raw_mp4, &m15).map_err(std::io::Error::other)?;
    write_variant("tamper_15_tampered_seed", &v15)?;

    // 16. tamper_16_tampered_branch_b
    let mut m16 = golden_manifest.clone();
    if let Some(branch_b) = m16.segment_disclosures[0].branch_b.as_mut() {
        branch_b[0] ^= 0xff;
    }
    let v16 = embed_manifest_in_fmp4(&raw_mp4, &m16).map_err(std::io::Error::other)?;
    write_variant("tamper_16_tampered_branch_b", &v16)?;

    // 17. tamper_17_truncated_mdat: remove 8 bytes from MP4
    let v17 = golden_mp4[..golden_mp4.len() - 8].to_vec();
    write_variant("tamper_17_truncated_mdat", &v17)?;

    // 18. tamper_18_extra_mdat_bytes: add 8 trailing bytes
    let mut v18 = golden_mp4.clone();
    v18.extend_from_slice(&[0xee; 8]);
    write_variant("tamper_18_extra_mdat_bytes", &v18)?;

    // 19. tamper_19_missing_checkpoint_sig: strip checkpoint sig
    let mut m19 = golden_manifest.clone();
    if let Some(rec) = m19.chain_records.last_mut() {
        rec.checkpoint_sigs.clear();
    }
    let v19 = embed_manifest_in_fmp4(&raw_mp4, &m19).map_err(std::io::Error::other)?;
    write_variant("tamper_19_missing_checkpoint_sig", &v19)?;

    // 20. tamper_20_wrong_crypto_suite (inject unsupported suite 3 / 0x0003)
    let mut m20 = golden_manifest.clone();
    m20.session_anchor.crypto_suite_id = 3;
    let v20 = embed_manifest_in_fmp4(&raw_mp4, &m20).map_err(std::io::Error::other)?;
    write_variant("tamper_20_wrong_crypto_suite", &v20)?;

    // 21. tamper_21_invalid_manifest_uuid: corrupt UUID
    let mut v21 = golden_mp4.clone();
    for i in 0..v21.len().saturating_sub(16) {
        if v21[i..i + 16] == esper_types::ESPER_JUMBF_UUID {
            v21[i] ^= 0xff;
            break;
        }
    }
    write_variant("tamper_21_invalid_manifest_uuid", &v21)?;

    // 22. tamper_22_non_canonical_cbor: append garbage to CBOR
    let mut bad_cbor = golden_manifest.to_cbor().map_err(std::io::Error::other)?;
    bad_cbor.extend_from_slice(&[0x00, 0x00]);
    let jumbf = esper_jumbf::wrap_jumbf_manifest(&bad_cbor);
    let mut v22 = raw_mp4.clone();
    append_esper_uuid(&mut v22, &jumbf);
    write_variant("tamper_22_non_canonical_cbor", &v22)?;

    // 23. tamper_23_tampered_moov_box: flip 1 byte inside moov box (offset 36)
    let mut v23 = golden_mp4.clone();
    v23[36] ^= 0xff;
    write_variant("tamper_23_tampered_moov_box", &v23)?;

    // 24. tamper_24_tampered_session_id: alter top-level manifest session_id
    let mut m24 = golden_manifest.clone();
    m24.session_id[0] ^= 0xff;
    let v24 = embed_manifest_in_fmp4(&raw_mp4, &m24).map_err(std::io::Error::other)?;
    write_variant("tamper_24_tampered_session_id", &v24)?;

    // 25. tamper_25_tampered_diagnostics_device_model: spoof diagnostics device_model
    let mut m25 = golden_manifest.clone();
    if let Some(diag) = m25.diagnostics.as_mut() {
        diag.insert("device_model".to_string(), "iPhone99,9".to_string());
    }
    let v25 = embed_manifest_in_fmp4(&raw_mp4, &m25).map_err(std::io::Error::other)?;
    write_variant("tamper_25_tampered_diagnostics_device_model", &v25)?;

    // 26. tamper_26_stray_top_level_box: inject unauthenticated top-level 'free' box after moov
    let mut free_box = Vec::new();
    free_box.extend_from_slice(&12u32.to_be_bytes());
    free_box.extend_from_slice(b"free");
    free_box.extend_from_slice(b"junk");
    let mut raw_with_free = Vec::with_capacity(raw_mp4.len() + free_box.len());
    raw_with_free.extend_from_slice(&raw_mp4[..40]);
    raw_with_free.extend_from_slice(&free_box);
    raw_with_free.extend_from_slice(&raw_mp4[40..]);
    let v26 =
        embed_manifest_in_fmp4(&raw_with_free, &golden_manifest).map_err(std::io::Error::other)?;
    write_variant("tamper_26_stray_top_level_box", &v26)?;

    generate_scorecard_conformance_json(out_dir)?;

    Ok(tamper_count)
}

/// Writes deterministic CBOR conformance vectors for Layer 1 `Leaf0Payload` (`schema_ver = 1`, `<= 128` bytes)
/// to `<out_dir>/format/scorecard.json`.
pub fn generate_scorecard_conformance_json(out_dir: &Path) -> std::io::Result<()> {
    let format_dir = out_dir.join("format");
    fs::create_dir_all(&format_dir)?;

    let rear_3d = authentic_handheld_3d_leaf0();
    let front_3d = default_front_3d_leaf0(1_700_000_500_000);

    let rear_planar = Leaf0Payload::from_rear(
        200_000,
        900,
        Leaf0Flags {
            facing: CameraFacing::Rear,
            capture_status: CaptureStatus::Valid,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: LENS_PAIR_W_UW,
        },
        RearExtV1 {
            zoom_d10: 10,
            n_matches: 160,
            epi_ok_pct: 96,
            sigma_perp_urad: 440,
            tau_epi_urad: 990,
            p_nonplanar_bp: 450,
            center_p_nonplanar_bp: 200,
            tile_map_6x4: TileMap6x4::pack(&[TileState::Planar; TILE_COUNT]),
        },
    )
    .map_err(std::io::Error::other)?;

    let front_planar = Leaf0Payload::from_front(
        300_000,
        500,
        Leaf0Flags {
            facing: CameraFacing::Front,
            capture_status: CaptureStatus::Valid,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: 0,
        },
        FrontExtV1 {
            td_valid_pct: 92,
            td_median_mm: 480,
            tau_mm_x10: 120,
            p_nonplanar_bp: 300,
            center_p_nonplanar_bp: 100,
            tile_map_6x4: TileMap6x4::pack(&[TileState::Planar; TILE_COUNT]),
        },
    )
    .map_err(std::io::Error::other)?;

    let rear_gdc_off = Leaf0Payload::from_rear(
        400_000,
        1_100,
        Leaf0Flags {
            facing: CameraFacing::Rear,
            capture_status: CaptureStatus::CalibrationViolation,
            flag_bit4: true,
            flag_bit5: false,
            lens_pair_id: LENS_PAIR_UW_W,
        },
        RearExtV1 {
            zoom_d10: 5,
            ..RearExtV1::default()
        },
    )
    .map_err(std::io::Error::other)?;

    let rear_low_matches = Leaf0Payload::from_rear(
        500_000,
        1_000,
        Leaf0Flags {
            facing: CameraFacing::Rear,
            capture_status: CaptureStatus::Valid,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: LENS_PAIR_W_UW,
        },
        RearExtV1 {
            zoom_d10: 10,
            n_matches: 10,
            epi_ok_pct: 90,
            sigma_perp_urad: 450,
            tau_epi_urad: 1_012,
            p_nonplanar_bp: 2_500,
            center_p_nonplanar_bp: 2_500,
            tile_map_6x4: TileMap6x4::default(),
        },
    )
    .map_err(std::io::Error::other)?;

    let clock_skew_inconclusive = Leaf0Payload::from_rear(
        600_000,
        12_500,
        Leaf0Flags {
            facing: CameraFacing::Rear,
            capture_status: CaptureStatus::ClockSkewExceeded,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: LENS_PAIR_W_UW,
        },
        RearExtV1 {
            zoom_d10: 10,
            ..RearExtV1::default()
        },
    )
    .map_err(std::io::Error::other)?;

    let front_filtered_violation = Leaf0Payload::from_front(
        700_000,
        300,
        Leaf0Flags {
            facing: CameraFacing::Front,
            capture_status: CaptureStatus::CalibrationViolation,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: 0,
        },
        FrontExtV1::default(),
    )
    .map_err(std::io::Error::other)?;

    let video_telemetry_blind = telemetry_blind_leaf0(800_000);

    let forward_compat_unknown = Leaf0Payload {
        schema_ver: LEAF0_SCHEMA_VER,
        capture_us: 900_000,
        max_skew_us: 0,
        flags: Leaf0Flags {
            facing: CameraFacing::Rear,
            capture_status: CaptureStatus::Valid,
            flag_bit4: false,
            flag_bit5: false,
            lens_pair_id: LENS_PAIR_NONE,
        }
        .pack()
        .map_err(std::io::Error::other)?,
        ext_id: 99,
        ext_payload: vec![0xa1, 0x00, 0x18, 0x2a], // canonical map {0: 42}
    };

    // Negative vectors rejected fail-closed by `Leaf0Payload::from_cbor_strict_leaf0`:
    let oversize_129b = hex::encode(vec![0x00u8; LEAF0_MAX_BYTES + 1]);
    let mut bad_schema_bytes = rear_3d.to_cbor().map_err(std::io::Error::other)?;
    if bad_schema_bytes.len() > 2 {
        bad_schema_bytes[2] = 0x02; // {0: 2, ...} -> invalid schema_ver = 2
    }
    let legacy_schema_cbor = hex::encode(bad_schema_bytes);
    // {0: 1, 1: 0, 2: 0, 3: 14 (capture_status=7), 4: 0, 5: h''}
    let bad_status_cbor = "a6000101000200030e04000540".to_string();
    let indef_map_cbor = "bf0001ff".to_string();
    let truncated_cbor = "a60001".to_string();

    let make_positive_entry =
        |id: &str, description: &str, leaf: &Leaf0Payload| -> std::io::Result<serde_json::Value> {
            let cbor_bytes = leaf.to_cbor().map_err(std::io::Error::other)?;
            if cbor_bytes.len() > LEAF0_MAX_BYTES {
                return Err(std::io::Error::other(format!(
                    "Leaf 0 vector {id} exceeded {LEAF0_MAX_BYTES} bytes: {}",
                    cbor_bytes.len()
                )));
            }
            let digest = Sha256::digest(&cbor_bytes);
            let eval = evaluate_leaf0(&cbor_bytes).map_err(std::io::Error::other)?;
            Ok(serde_json::json!({
                "id": id,
                "description": description,
                "schema_ver": leaf.schema_ver,
                "byte_len": cbor_bytes.len(),
                "rule_set_id": RULE_SET_ID,
                "expected_verdict": eval.verdict.as_str(),
                "p_nonplanar_bp": eval.p_nonplanar_bp,
                "center_p_nonplanar_bp": eval.center_p_nonplanar_bp,
                "tile_map_6x4": eval.tile_map_6x4,
                "cbor_hex": hex::encode(&cbor_bytes),
                "cbor_sha256_hex": hex::encode(digest),
                "leaf0": leaf
            }))
        };

    let doc = serde_json::json!({
        "version": "1.0",
        "spec_version": "1.0",
        "telemetry_version": "l1-leaf0-v1",
        "leaf0_schema_ver": LEAF0_SCHEMA_VER,
        "leaf0_max_bytes": LEAF0_MAX_BYTES,
        "rule_set_id": RULE_SET_ID,
        "description": "Deterministic RFC 8949 CDE CBOR conformance vectors for clean-slate v1 Layer 1 Leaf 0 (schema_ver = 1, <= 128 bytes)",
        "positive_vectors": [
            make_positive_entry(
                "LEAF0_V1_REAR_3D_VERIFIED",
                "Rear W/UW real 3D photo with 6x4 tile map above 0.180 threshold -> 3D_VERIFIED",
                &rear_3d
            )?,
            make_positive_entry(
                "LEAF0_V1_FRONT_TRUEDEPTH_3D_VERIFIED",
                "Front unfiltered TrueDepth real 3D selfie (ABS + HIGH accuracy/quality) -> 3D_VERIFIED",
                &front_3d
            )?,
            make_positive_entry(
                "LEAF0_V1_REAR_PLANAR_CONSISTENT",
                "Rear W/UW planar scene below 0.100 threshold across all 24 tiles -> PLANAR_CONSISTENT",
                &rear_planar
            )?,
            make_positive_entry(
                "LEAF0_V1_FRONT_PLANAR_CONSISTENT",
                "Front TrueDepth planar surface below 0.100 threshold -> PLANAR_CONSISTENT",
                &front_planar
            )?,
            make_positive_entry(
                "LEAF0_V1_REAR_CALIBRATION_GDC_OFF",
                "Rear UW+W hardware GDC disabled fails closed -> INCONCLUSIVE",
                &rear_gdc_off
            )?,
            make_positive_entry(
                "LEAF0_V1_REAR_LOW_MATCHES_INCONCLUSIVE",
                "Rear photo with fewer than 30 bidirectional matches -> INCONCLUSIVE",
                &rear_low_matches
            )?,
            make_positive_entry(
                "LEAF0_V1_CLOCK_SKEW_INCONCLUSIVE",
                "Pair skew exceeding threshold sets ClockSkewExceeded -> INCONCLUSIVE",
                &clock_skew_inconclusive
            )?,
            make_positive_entry(
                "LEAF0_V1_FRONT_FILTERING_VIOLATION",
                "TrueDepth isDepthDataFiltered=true emits CalibrationViolation -> INCONCLUSIVE",
                &front_filtered_violation
            )?,
            make_positive_entry(
                "LEAF0_V1_VIDEO_TELEMETRY_BLIND",
                "Video Mode segment carries ext_id = EXT_ID_NONE -> TELEMETRY_ABSENT",
                &video_telemetry_blind
            )?,
            make_positive_entry(
                "LEAF0_V1_FORWARD_COMPAT_UNKNOWN_EXT_99",
                "Unknown future extension id 99 preserves canonical map safely -> TELEMETRY_ABSENT",
                &forward_compat_unknown
            )?
        ],
        "negative_vectors": [
            {
                "id": "LEAF0_NEG_OVERSIZE_129B",
                "description": "Leaf 0 CBOR exceeding 128-byte cap rejected fail-closed",
                "cbor_hex": oversize_129b,
                "expected_authenticity_status": "TAMPERED_INVALID"
            },
            {
                "id": "LEAF0_NEG_WRONG_SCHEMA_VER_2",
                "description": "Leaf 0 schema_ver != 1 rejected fail-closed",
                "cbor_hex": legacy_schema_cbor,
                "expected_authenticity_status": "TAMPERED_INVALID"
            },
            {
                "id": "LEAF0_NEG_INVALID_CAPTURE_STATUS_7",
                "description": "Reserved 3-bit CaptureStatus value 7 rejected fail-closed",
                "cbor_hex": bad_status_cbor,
                "expected_authenticity_status": "TAMPERED_INVALID"
            },
            {
                "id": "LEAF0_NEG_INDEFINITE_LENGTH_CBOR",
                "description": "Non-canonical indefinite-length CBOR map rejected strictly",
                "cbor_hex": indef_map_cbor,
                "expected_authenticity_status": "TAMPERED_INVALID"
            },
            {
                "id": "LEAF0_NEG_TRUNCATED_CBOR",
                "description": "Truncated 6-key CBOR map rejected fail-closed",
                "cbor_hex": truncated_cbor,
                "expected_authenticity_status": "TAMPERED_INVALID"
            }
        ]
    });

    let pretty = serde_json::to_string_pretty(&doc).map_err(std::io::Error::other)?;
    fs::write(format_dir.join("scorecard.json"), format!("{pretty}\n"))?;
    Ok(())
}
