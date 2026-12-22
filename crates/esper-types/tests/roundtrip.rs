//! Round-trip, forward-compatibility, and property tests for Esper wire types and Leaf 0 (`schema_ver = 1`).

use esper_types::*;
use minicbor::encode::Encoder;
use proptest::prelude::*;
use std::collections::BTreeMap;

fn encode_valid_leaf0_map(
    e: &mut Encoder<&mut Vec<u8>>,
    skip_key: Option<u8>,
    extra_key: Option<u8>,
) {
    let ext_bytes = RearExtV1::default().to_cbor().unwrap();
    let count = 6 - usize::from(skip_key.is_some()) + usize::from(extra_key.is_some());
    e.map(count as u64).unwrap();
    for k in 0u8..=5u8 {
        if skip_key == Some(k) {
            continue;
        }
        e.u8(k).unwrap();
        match k {
            0 => {
                e.u8(LEAF0_SCHEMA_VER).unwrap();
            }
            1 => {
                e.u64(1_234_567_890).unwrap();
            }
            2 => {
                e.u16(250).unwrap();
            }
            3 => {
                e.u16(
                    Leaf0Flags {
                        facing: CameraFacing::Rear,
                        capture_status: CaptureStatus::Valid,
                        flag_bit4: true,
                        flag_bit5: true,
                        lens_pair_id: LENS_PAIR_W_UW,
                    }
                    .pack()
                    .unwrap(),
                )
                .unwrap();
            }
            4 => {
                e.u8(EXT_ID_REAR_V1).unwrap();
            }
            5 => {
                e.bytes(&ext_bytes).unwrap();
            }
            _ => unreachable!(),
        }
    }
    if let Some(ek) = extra_key {
        e.u8(ek).unwrap().u8(42).unwrap();
    }
}

#[test]
fn test_wire_types_roundtrip() {
    // 1. Signature
    let sig = Signature::new(SIG_FORMAT_ECDSA_P256, vec![1, 2, 3, 4, 5]);
    let cbor = sig.to_cbor().unwrap();
    let decoded = Signature::from_cbor_strict(&cbor).unwrap();
    assert_eq!(sig, decoded);

    // 2. AnchorTbs & L2SessionAnchor
    let anchor_tbs = AnchorTbs {
        spec_version: SPEC_VERSION_U8,
        profile_id: PROFILE_STANDARD,
        crypto_suite_id: CRYPTO_SUITE_P256_SW_MLDSA,
        capture_start_unix_ms: 1_700_000_000_000,
        t_min_token_type: T_MIN_TOKEN_RFC3161,
        t_min_time_token: vec![0x30, 0x82, 0x01],
        ephemeral_pubkey: [0xaa; 32],
        segment_0_root: [0xbb; 32],
        hardware_pubkeys: vec![0x02; 33 + 1952],
        signer_certificate_type: SIGNER_CERT_APP_ATTEST,
        signer_certificate: vec![0xcc; 100],
        metadata_hash: [0xdd; 32],
    };
    let cbor_tbs = anchor_tbs.to_cbor().unwrap();
    let decoded_tbs = AnchorTbs::from_cbor_strict(&cbor_tbs).unwrap();
    assert_eq!(anchor_tbs, decoded_tbs);

    let anchor = anchor_tbs.into_anchor(vec![sig.clone()]);
    let cbor_anchor = anchor.to_cbor().unwrap();
    let decoded_anchor = L2SessionAnchor::from_cbor_strict(&cbor_anchor).unwrap();
    assert_eq!(anchor, decoded_anchor);
    assert_eq!(anchor.to_tbs(), decoded_tbs);

    // 3. L2SegmentChainRecord
    let chain_record = L2SegmentChainRecord {
        segment_index: 1,
        delta_time_ms: 1000,
        flags: FLAG_CHECKPOINT,
        segment_root: [0x11; 32],
        ephemeral_sig: [0x22; 64],
        checkpoint_sigs: vec![sig.clone()],
    };
    let cbor_chain = chain_record.to_cbor().unwrap();
    let decoded_chain = L2SegmentChainRecord::from_cbor_strict(&cbor_chain).unwrap();
    assert_eq!(chain_record, decoded_chain);

    // 4. RFC9474BlindCertificate
    let blind_cert = RFC9474BlindCertificate {
        ca_key_id: vec![1, 2, 3],
        token_pubkey_bundle: vec![4, 5, 6],
        rsa_blind_sig: vec![7; 384],
        msg_prefix: [0x99; 32],
    };
    let cbor_blind = blind_cert.to_cbor().unwrap();
    let decoded_blind = RFC9474BlindCertificate::from_cbor_strict(&cbor_blind).unwrap();
    assert_eq!(blind_cert, decoded_blind);

    // 5. PuncturedNode & SaltDisclosure
    let pnode = PuncturedNode::new(3, 5, [0x55; 16]);
    let cbor_pnode = pnode.to_cbor().unwrap();
    let decoded_pnode = PuncturedNode::from_cbor_strict(&cbor_pnode).unwrap();
    assert_eq!(pnode, decoded_pnode);

    let salt_unredacted = SaltDisclosure::unredacted([0x42; 16]);
    let cbor_unred = salt_unredacted.to_cbor().unwrap();
    let decoded_unred = SaltDisclosure::from_cbor_strict(&cbor_unred).unwrap();
    assert_eq!(salt_unredacted, decoded_unred);

    let salt_punctured = SaltDisclosure::punctured(vec![pnode]);
    let cbor_punct = salt_punctured.to_cbor().unwrap();
    let decoded_punct = SaltDisclosure::from_cbor_strict(&cbor_punct).unwrap();
    assert_eq!(salt_punctured, decoded_punct);

    // 6. DkTable
    let dk = DkTable {
        media_type: MEDIA_TYPE_VIDEO,
        tiles: (0..64).map(|i| vec![i as u8; 24]).collect(),
    };
    let cbor_dk = dk.to_cbor().unwrap();
    let decoded_dk = DkTable::from_cbor_strict(&cbor_dk).unwrap();
    assert_eq!(dk, decoded_dk);

    // 7. SegmentL1Disclosure
    let default_leaf0_cbor = Leaf0Payload::default().to_cbor().unwrap();
    assert!(default_leaf0_cbor.len() <= LEAF0_MAX_BYTES);
    let disclosure = SegmentL1Disclosure {
        segment_index: 1,
        salt_disclosure: salt_unredacted,
        scorecard: default_leaf0_cbor,
        branch_b: Some([0x33; 32]),
        dk_table: Some(dk.clone()),
    };
    let cbor_disc = disclosure.to_cbor().unwrap();
    let decoded_disc = SegmentL1Disclosure::from_cbor_strict(&cbor_disc).unwrap();
    assert_eq!(disclosure, decoded_disc);

    // 8. RedactedLeafEntry
    let redacted_entry = RedactedLeafEntry::new(1, 12, [0x77; 32]);
    let cbor_red = redacted_entry.to_cbor().unwrap();
    let decoded_red = RedactedLeafEntry::from_cbor_strict(&cbor_red).unwrap();
    assert_eq!(redacted_entry, decoded_red);

    // 9. TMaxReceipt
    let t_max = TMaxReceipt::new(T_MAX_RECEIPT_RFC3161, vec![0x99; 50]);
    let cbor_tmax = t_max.to_cbor().unwrap();
    let decoded_tmax = TMaxReceipt::from_cbor_strict(&cbor_tmax).unwrap();
    assert_eq!(t_max, decoded_tmax);

    // 10. EsperManifest (multi-key diagnostics sorted per RFC 8949 §4.2.1 length-first)
    let mut diag = BTreeMap::new();
    diag.insert("device_model".to_string(), "iPhone15,4".to_string());
    diag.insert("os".to_string(), "iOS 26.0".to_string());
    let manifest = EsperManifest {
        spec_version: SPEC_VERSION_U8,
        session_id: [0x55; 16],
        session_anchor: anchor.clone(),
        chain_records: vec![chain_record.clone()],
        segment_disclosures: vec![disclosure.clone()],
        redacted_leaves: Some(vec![redacted_entry]),
        t_max_receipt: Some(t_max.clone()),
        diagnostics: Some(diag),
    };
    let cbor_manifest = manifest.to_cbor().unwrap();
    let os_pos = cbor_manifest
        .windows(2)
        .position(|w| w == b"os")
        .expect("'os' key present");
    let dev_pos = cbor_manifest
        .windows(12)
        .position(|w| w == b"device_model")
        .expect("'device_model' key present");
    assert!(
        os_pos < dev_pos,
        "RFC 8949 canonical order requires shorter key 'os' before 'device_model'"
    );
    let decoded_manifest = EsperManifest::from_cbor_strict(&cbor_manifest).unwrap();
    assert_eq!(manifest, decoded_manifest);

    // 10b. EsperManifest with diagnostics: None must omit key 7 rather than emitting 7 => null
    let mut manifest_no_diag = manifest.clone();
    manifest_no_diag.diagnostics = None;
    let cbor_no_diag = manifest_no_diag.to_cbor().unwrap();
    let mut d = minicbor::Decoder::new(&cbor_no_diag);
    let top_len = d.map().unwrap().expect("definite manifest map");
    let mut saw_key_7 = false;
    for _ in 0..top_len {
        let key = d.u64().unwrap();
        if key == 7 {
            saw_key_7 = true;
        }
        d.skip().unwrap();
    }
    assert!(!saw_key_7, "key 7 (diagnostics) must be omitted when None");
    assert_eq!(
        EsperManifest::from_cbor_strict(&cbor_no_diag).unwrap(),
        manifest_no_diag
    );

    // 11. SidecarJournalEntry
    let journal = SidecarJournalEntry {
        entry_type: JOURNAL_ENTRY_SEGMENT,
        session_anchor: Some(anchor),
        chain_record: Some(chain_record),
        disclosure: Some(disclosure),
        t_max_receipt: Some(t_max),
        device_model: Some("iPhone15,4".to_string()),
        session_id: Some([0x55; 16]),
    };
    let cbor_journal = journal.to_cbor().unwrap();
    let decoded_journal = SidecarJournalEntry::from_cbor_strict(&cbor_journal).unwrap();
    assert_eq!(journal, decoded_journal);
}

#[test]
fn test_tile_map_pack_unpack_and_counts() {
    let mut tiles = [TileState::Unobservable; TILE_COUNT];
    tiles[0] = TileState::Planar;
    tiles[1] = TileState::DepthStep;
    tiles[5] = TileState::Planar;
    tiles[12] = TileState::DepthStep;
    tiles[23] = TileState::Planar;

    let packed = TileMap6x4::pack(&tiles);
    assert_eq!(packed.unpack(), tiles);
    assert_eq!(packed.counts(), (3, 2, 19));
}

#[test]
fn test_leaf0_worst_case_byte_size_budget() {
    let mut tile_states = [TileState::Planar; TILE_COUNT];
    tile_states[3] = TileState::DepthStep;
    tile_states[9] = TileState::Unobservable;
    let tile_map = TileMap6x4::pack(&tile_states);

    let rear_max = Leaf0Payload::from_rear(
        u64::MAX,
        u16::MAX,
        Leaf0Flags {
            facing: CameraFacing::Rear,
            capture_status: CaptureStatus::CalibrationViolation,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: LENS_PAIR_NONE,
        },
        RearExtV1 {
            zoom_d10: u8::MAX,
            n_matches: u16::MAX,
            epi_ok_pct: 100,
            sigma_perp_urad: u16::MAX,
            tau_epi_urad: u16::MAX,
            p_nonplanar_bp: 10_000,
            center_p_nonplanar_bp: 10_000,
            tile_map_6x4: tile_map,
        },
    )
    .unwrap();
    let rear_bytes = rear_max.to_cbor().unwrap();
    assert!(
        rear_bytes.len() <= LEAF0_MAX_BYTES,
        "rear len = {}",
        rear_bytes.len()
    );
    let decoded_rear = Leaf0Payload::from_cbor_strict_leaf0(&rear_bytes).unwrap();
    assert_eq!(decoded_rear, rear_max);

    let front_max = Leaf0Payload::from_front(
        u64::MAX,
        u16::MAX,
        Leaf0Flags {
            facing: CameraFacing::Front,
            capture_status: CaptureStatus::CalibrationViolation,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: 0,
        },
        FrontExtV1 {
            td_valid_pct: 100,
            td_median_mm: u16::MAX,
            tau_mm_x10: u16::MAX,
            p_nonplanar_bp: 10_000,
            center_p_nonplanar_bp: 10_000,
            tile_map_6x4: tile_map,
        },
    )
    .unwrap();
    let front_bytes = front_max.to_cbor().unwrap();
    assert!(
        front_bytes.len() <= LEAF0_MAX_BYTES,
        "front len = {}",
        front_bytes.len()
    );
    let decoded_front = Leaf0Payload::from_cbor_strict_leaf0(&front_bytes).unwrap();
    assert_eq!(decoded_front, front_max);

    // Telemetry-blind payload (video / fallback)
    let blind = Leaf0Payload::telemetry_blind(1_700_000_000_000);
    let blind_bytes = blind.to_cbor().unwrap();
    assert!(blind_bytes.len() <= 24, "blind len = {}", blind_bytes.len());
    let decoded_blind = Leaf0Payload::from_cbor_strict_leaf0(&blind_bytes).unwrap();
    assert_eq!(decoded_blind, blind);
    assert_eq!(
        decoded_blind.decode_extension().unwrap(),
        Leaf0Extension::None
    );
}

#[test]
fn test_leaf0_forward_compatibility() {
    // 1. Reserved flag bits 9..15 set on the wire are accepted cleanly on decode
    let mut rear = Leaf0Payload::from_rear(
        1000,
        500,
        Leaf0Flags {
            facing: CameraFacing::Rear,
            capture_status: CaptureStatus::Valid,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: LENS_PAIR_W_UW,
        },
        RearExtV1::default(),
    )
    .unwrap();
    rear.flags |= 0xFE00;
    let cbor = rear.to_cbor().unwrap();
    let decoded = Leaf0Payload::from_cbor_strict_leaf0(&cbor).unwrap();
    assert_eq!(
        decoded.decode_flags().unwrap().capture_status,
        CaptureStatus::Valid
    );

    // 2. Unknown extension id (>= 3) decodes gracefully as Leaf0Extension::Unknown
    let future_ext = Leaf0Payload {
        schema_ver: LEAF0_SCHEMA_VER,
        capture_us: 2000,
        max_skew_us: 100,
        flags: 0,
        ext_id: 99,
        ext_payload: vec![0xa1, 0x00, 0x01],
    };
    let future_cbor = future_ext.to_cbor().unwrap();
    let decoded_future = Leaf0Payload::from_cbor_strict_leaf0(&future_cbor).unwrap();
    assert_eq!(
        decoded_future.decode_extension().unwrap(),
        Leaf0Extension::Unknown {
            ext_id: 99,
            raw: vec![0xa1, 0x00, 0x01]
        }
    );

    // 3. Unknown higher key inside outer Leaf0Payload (key 6) is cleanly skipped
    let mut outer_extra = Vec::new();
    {
        let mut e = Encoder::new(&mut outer_extra);
        encode_valid_leaf0_map(&mut e, None, Some(6));
    }
    assert!(Leaf0Payload::from_cbor_strict_leaf0(&outer_extra).is_ok());

    // 4. Unknown higher key inside RearExtV1 (key 8) is cleanly skipped
    let mut inner_extra = Vec::new();
    {
        let mut e = Encoder::new(&mut inner_extra);
        e.map(9).unwrap();
        e.u8(0).unwrap().u8(10).unwrap();
        e.u8(1).unwrap().u16(120).unwrap();
        e.u8(2).unwrap().u8(90).unwrap();
        e.u8(3).unwrap().u16(500).unwrap();
        e.u8(4).unwrap().u16(1125).unwrap();
        e.u8(5).unwrap().u16(2500).unwrap();
        e.u8(6).unwrap().u16(2200).unwrap();
        e.u8(7).unwrap().bytes(&[0u8; 6]).unwrap();
        e.u8(8).unwrap().u16(777).unwrap();
    }
    let mut payload_inner_extra =
        Leaf0Payload::from_rear(1000, 500, Leaf0Flags::default(), RearExtV1::default()).unwrap();
    payload_inner_extra.ext_payload = inner_extra;
    let cbor_inner = payload_inner_extra.to_cbor().unwrap();
    let dec = Leaf0Payload::from_cbor_strict_leaf0(&cbor_inner).unwrap();
    match dec.decode_extension().unwrap() {
        Leaf0Extension::Rear(ext) => assert_eq!(ext.n_matches, 120),
        other => panic!("expected Rear extension, got {other:?}"),
    }
}

#[test]
fn test_leaf0_negative_validation() {
    // 1. Wrong schema_ver
    for bad_ver in [0u8, 2, 255] {
        let p = Leaf0Payload {
            schema_ver: bad_ver,
            ..Default::default()
        };
        assert!(p.validate().is_err());
    }

    // 2. Invalid 3-bit capture_status code 7
    let bad_status = Leaf0Payload {
        flags: 7 << 1,
        ..Default::default()
    };
    assert!(bad_status.validate().is_err());

    // 3. Invalid rear lens_pair_id (3..=6)
    for bad_lp in 3u16..=6u16 {
        let bad = Leaf0Payload {
            flags: bad_lp << 6,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    // 4. Facing / ext_id mismatch
    let front_ok = Leaf0Payload::from_front(
        1000,
        500,
        Leaf0Flags {
            facing: CameraFacing::Front,
            capture_status: CaptureStatus::Valid,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: 0,
        },
        FrontExtV1::default(),
    )
    .unwrap();
    let mut mismatch = front_ok.clone();
    mismatch.ext_id = EXT_ID_REAR_V1;
    assert!(mismatch.validate().is_err());

    // 5. Missing any required key 0..=5
    for missing in 0u8..=5u8 {
        let mut buf = Vec::new();
        {
            let mut e = Encoder::new(&mut buf);
            encode_valid_leaf0_map(&mut e, Some(missing), None);
        }
        assert!(
            Leaf0Payload::from_cbor_strict_leaf0(&buf).is_err(),
            "missing key {missing} must fail"
        );
    }

    // 6. Non-canonical inner ext_payload (pos array instead of map, or unsorted)
    let mut bad_inner = front_ok.clone();
    bad_inner.ext_payload = vec![0x82, 0x00, 0x00];
    assert!(bad_inner.validate().is_err());

    // 7. Out-of-range fields
    let bad_epi = RearExtV1 {
        epi_ok_pct: 101,
        ..Default::default()
    };
    assert!(bad_epi.validate().is_err());
    let bad_bp = RearExtV1 {
        p_nonplanar_bp: 10_001,
        ..Default::default()
    };
    assert!(bad_bp.validate().is_err());
    let bad_td = FrontExtV1 {
        td_valid_pct: 101,
        ..Default::default()
    };
    assert!(bad_td.validate().is_err());

    // 8. Non-empty payload for EXT_ID_NONE
    let bad_none = Leaf0Payload {
        schema_ver: LEAF0_SCHEMA_VER,
        capture_us: 100,
        max_skew_us: 0,
        flags: 0,
        ext_id: EXT_ID_NONE,
        ext_payload: vec![0x01],
    };
    assert!(bad_none.validate().is_err());

    // 9. Payload exceeding 128 bytes
    let mut over = vec![0u8; 129];
    over[0] = 0xa6;
    assert!(Leaf0Payload::from_cbor_strict_leaf0(&over).is_err());
}

fn status_strategy() -> impl Strategy<Value = CaptureStatus> {
    (0u8..=6u8).prop_map(|v| CaptureStatus::from_u8(v).unwrap())
}

fn lens_pair_strategy() -> impl Strategy<Value = u8> {
    prop_oneof![
        Just(LENS_PAIR_UW_W),
        Just(LENS_PAIR_W_UW),
        Just(LENS_PAIR_TELE_W),
        Just(LENS_PAIR_NONE),
    ]
}

fn tile_map_strategy() -> impl Strategy<Value = TileMap6x4> {
    proptest::collection::vec(0u8..=3u8, TILE_COUNT).prop_map(|vals| {
        let mut arr = [TileState::Unobservable; TILE_COUNT];
        for (i, &v) in vals.iter().enumerate() {
            arr[i] = TileState::from_bits(v);
        }
        TileMap6x4::pack(&arr)
    })
}

proptest! {
    #[test]
    fn proptest_signature_roundtrip(
        sig_format in any::<u32>(),
        bytes in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let sig = Signature::new(sig_format, bytes);
        let cbor = sig.to_cbor().unwrap();
        let decoded = Signature::from_cbor_strict(&cbor).unwrap();
        prop_assert_eq!(sig, decoded);
    }

    #[test]
    fn proptest_rear_leaf0_roundtrip(
        capture_us in any::<u64>(),
        max_skew_us in any::<u16>(),
        capture_status in status_strategy(),
        wide_lut_applied in any::<bool>(),
        shadow_gdc_on in any::<bool>(),
        lens_pair_id in lens_pair_strategy(),
        zoom_d10 in any::<u8>(),
        n_matches in any::<u16>(),
        epi_ok_pct in 0u8..=100u8,
        sigma_perp_urad in any::<u16>(),
        tau_epi_urad in any::<u16>(),
        p_nonplanar_bp in 0u16..=10_000u16,
        center_p_nonplanar_bp in 0u16..=10_000u16,
        tile_map_6x4 in tile_map_strategy(),
    ) {
        let flags = Leaf0Flags {
            facing: CameraFacing::Rear,
            capture_status,
            flag_bit4: wide_lut_applied,
            flag_bit5: shadow_gdc_on,
            lens_pair_id,
        };
        let ext = RearExtV1 {
            zoom_d10,
            n_matches,
            epi_ok_pct,
            sigma_perp_urad,
            tau_epi_urad,
            p_nonplanar_bp,
            center_p_nonplanar_bp,
            tile_map_6x4,
        };
        let payload = Leaf0Payload::from_rear(capture_us, max_skew_us, flags, ext).unwrap();
        let cbor = payload.to_cbor().unwrap();
        prop_assert!(cbor.len() <= LEAF0_MAX_BYTES);
        prop_assert!(validate_strict_cbor(&cbor).is_ok());
        let decoded = Leaf0Payload::from_cbor_strict_leaf0(&cbor).unwrap();
        prop_assert_eq!(&payload, &decoded);
        prop_assert_eq!(decoded.decode_flags().unwrap(), flags);
        prop_assert_eq!(decoded.decode_extension().unwrap(), Leaf0Extension::Rear(ext));
    }

    #[test]
    fn proptest_front_leaf0_roundtrip(
        capture_us in any::<u64>(),
        max_skew_us in any::<u16>(),
        capture_status in status_strategy(),
        td_accuracy_abs in any::<bool>(),
        td_quality_high in any::<bool>(),
        td_valid_pct in 0u8..=100u8,
        td_median_mm in any::<u16>(),
        tau_mm_x10 in any::<u16>(),
        p_nonplanar_bp in 0u16..=10_000u16,
        center_p_nonplanar_bp in 0u16..=10_000u16,
        tile_map_6x4 in tile_map_strategy(),
    ) {
        let flags = Leaf0Flags {
            facing: CameraFacing::Front,
            capture_status,
            flag_bit4: td_accuracy_abs,
            flag_bit5: td_quality_high,
            lens_pair_id: 0,
        };
        let ext = FrontExtV1 {
            td_valid_pct,
            td_median_mm,
            tau_mm_x10,
            p_nonplanar_bp,
            center_p_nonplanar_bp,
            tile_map_6x4,
        };
        let payload = Leaf0Payload::from_front(capture_us, max_skew_us, flags, ext).unwrap();
        let cbor = payload.to_cbor().unwrap();
        prop_assert!(cbor.len() <= LEAF0_MAX_BYTES);
        prop_assert!(validate_strict_cbor(&cbor).is_ok());
        let decoded = Leaf0Payload::from_cbor_strict_leaf0(&cbor).unwrap();
        prop_assert_eq!(&payload, &decoded);
        prop_assert_eq!(decoded.decode_flags().unwrap(), flags);
        prop_assert_eq!(decoded.decode_extension().unwrap(), Leaf0Extension::Front(ext));
    }
}

#[test]
fn test_blind_cert_rejects_missing_or_wrong_size_msg_prefix() {
    // Missing key 3 (msg_prefix)
    let mut missing = Vec::new();
    let mut enc = Encoder::new(&mut missing);
    enc.map(3).unwrap();
    enc.u8(0).unwrap().bytes(&[1, 2, 3]).unwrap();
    enc.u8(1).unwrap().bytes(&[4, 5, 6]).unwrap();
    enc.u8(2).unwrap().bytes(&[7u8; 384]).unwrap();
    assert!(RFC9474BlindCertificate::from_cbor_strict(&missing).is_err());

    // Wrong length (31 bytes instead of 32 bytes)
    let mut short = Vec::new();
    let mut enc = Encoder::new(&mut short);
    enc.map(4).unwrap();
    enc.u8(0).unwrap().bytes(&[1, 2, 3]).unwrap();
    enc.u8(1).unwrap().bytes(&[4, 5, 6]).unwrap();
    enc.u8(2).unwrap().bytes(&[7u8; 384]).unwrap();
    enc.u8(3).unwrap().bytes(&[0x99u8; 31]).unwrap();
    assert!(RFC9474BlindCertificate::from_cbor_strict(&short).is_err());
}

#[test]
fn test_manifest_metadata_tbs_canonical_encoding_and_null_vs_empty_map() {
    let sid = [0x42; 16];

    // None encodes explicitly as CBOR null (0xF6)
    let tbs_none = ManifestMetadataTbs {
        session_id: sid,
        diagnostics: None,
    };
    let cbor_none = tbs_none.to_cbor().unwrap();
    assert_eq!(cbor_none.last(), Some(&0xF6));
    assert_eq!(
        ManifestMetadataTbs::from_cbor_strict(&cbor_none).unwrap(),
        tbs_none
    );

    // Some(empty) encodes explicitly as empty CBOR map (0xA0), distinct from None
    let tbs_empty = ManifestMetadataTbs {
        session_id: sid,
        diagnostics: Some(BTreeMap::new()),
    };
    let cbor_empty = tbs_empty.to_cbor().unwrap();
    assert_eq!(cbor_empty.last(), Some(&0xA0));
    assert_ne!(cbor_none, cbor_empty);
    assert_eq!(
        ManifestMetadataTbs::from_cbor_strict(&cbor_empty).unwrap(),
        tbs_empty
    );

    // Multi-key diagnostics map uses RFC 8949 length-first canonical order
    let mut diag = BTreeMap::new();
    diag.insert("device_model".to_string(), "iPhone15,4".to_string());
    diag.insert("os".to_string(), "iOS 26.0".to_string());
    let tbs_diag = ManifestMetadataTbs {
        session_id: sid,
        diagnostics: Some(diag),
    };
    let cbor_diag = tbs_diag.to_cbor().unwrap();
    let os_pos = cbor_diag.windows(2).position(|w| w == b"os").unwrap();
    let dev_pos = cbor_diag
        .windows(12)
        .position(|w| w == b"device_model")
        .unwrap();
    assert!(os_pos < dev_pos);
    assert_eq!(
        ManifestMetadataTbs::from_cbor_strict(&cbor_diag).unwrap(),
        tbs_diag
    );
}
