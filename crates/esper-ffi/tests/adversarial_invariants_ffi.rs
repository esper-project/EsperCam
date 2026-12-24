use esper_ffi::c_abi::{
    esper_l1_evaluate_leaf0, esper_l1_process_front_photo, esper_l1_process_rear_photo,
    EsperEvalResult, EsperExtrinsics, EsperFrontPhotoInput, EsperIntrinsics, EsperRearPhotoInput,
    ERR_BUF_TOO_SMALL, ERR_INVALID_INPUT, ERR_NULL_PTR,
};
use esper_ffi::{
    capture_photo, decode_leaf0_cbor, evaluate_leaf0_cbor, recover_session, verify_file,
    CaptureSession, EsperError, HardwarePublicKeys, HardwareSigner, PhotoInput, SegmentReport,
    SessionConfig, SignerCertificate, SignerError, TimeToken, VerifyOptions,
};
use esper_types::{CanonicalCbor, CaptureStatus, Leaf0Payload, LEAF0_MAX_BYTES, LENS_PAIR_W_UW};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::SigningKey;
use std::sync::Arc;

struct TestSigner {
    sk: SigningKey,
    cert_bytes: Vec<u8>,
}

impl TestSigner {
    fn new() -> Self {
        let sk = SigningKey::random(&mut rand_core::OsRng);
        Self {
            sk,
            cert_bytes: b"ESPER-MOCK-APP-ATTEST-CERTIFICATE".to_vec(),
        }
    }
}

impl HardwareSigner for TestSigner {
    fn public_keys(&self) -> HardwarePublicKeys {
        let vk = p256::ecdsa::VerifyingKey::from(&self.sk);
        HardwarePublicKeys {
            p256_compressed: vk.to_encoded_point(true).as_bytes().to_vec(),
            mldsa65: Some(esper_ffi::mldsa65_pubkey_from_seed(vec![0x51u8; 32]).unwrap()),
        }
    }

    fn signer_certificate(&self) -> SignerCertificate {
        SignerCertificate {
            cert_type: 0x01,
            bytes: self.cert_bytes.clone(),
        }
    }

    fn sign_p256(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError> {
        let sig: p256::ecdsa::Signature = self.sk.sign(&message);
        Ok(sig.to_bytes().to_vec())
    }

    fn sign_mldsa65(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError> {
        esper_ffi::mldsa65_sign_with_seed(vec![0x51u8; 32], message).map_err(|e| {
            SignerError::SignatureFailed {
                reason: e.to_string(),
            }
        })
    }

    fn destroy(&self) -> Result<(), SignerError> {
        Ok(())
    }
}

fn make_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let size = (8 + payload.len()) as u32;
    let mut b = Vec::with_capacity(size as usize);
    b.extend_from_slice(&size.to_be_bytes());
    b.extend_from_slice(fourcc);
    b.extend_from_slice(payload);
    b
}

fn make_test_t_min_token() -> TimeToken {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    TimeToken {
        token_type: 0x01,
        bytes: esper_attest::build_test_tsa_token_mldsa65(&[0xaa; 32], now_ms),
    }
}

#[test]
fn test_invariant_empty_or_oversize_leaf0_rejected_fail_closed() {
    let signer = Arc::new(TestSigner::new());
    let t_min = make_test_t_min_token();
    let raw_jpeg = esper_jpeg::build_synthetic_baseline_jpeg(64, 64);

    // 1. Empty Leaf 0 fails closed
    let err_empty = capture_photo(
        PhotoInput {
            jpeg_bytes: raw_jpeg.clone(),
            leaf0_cbor: Vec::new(),
            device_model: "iPhone16,2".to_string(),
            crypto_suite_id: 0,
        },
        signer.clone(),
        t_min.clone(),
    )
    .expect_err("empty leaf0_cbor must fail closed");
    assert!(matches!(err_empty, EsperError::CaptureError { .. }));

    // 2. Oversize 129-byte Leaf 0 fails closed
    let err_over = capture_photo(
        PhotoInput {
            jpeg_bytes: raw_jpeg,
            leaf0_cbor: vec![0xA6; LEAF0_MAX_BYTES + 1],
            device_model: "iPhone16,2".to_string(),
            crypto_suite_id: 0,
        },
        signer,
        t_min,
    )
    .expect_err("oversize leaf0_cbor must fail closed");
    assert!(matches!(err_over, EsperError::CaptureError { .. }));
}

#[test]
fn test_invariant_video_session_emits_telemetry_blind_leaf0() {
    let tmp_dir = std::env::temp_dir();
    let pid = std::process::id();
    let journal_path = tmp_dir
        .join(format!("ffi_unavail_{pid}.esper"))
        .to_string_lossy()
        .to_string();
    let media_path = tmp_dir
        .join(format!("ffi_unavail_{pid}.mp4"))
        .to_string_lossy()
        .to_string();

    let session = CaptureSession::start(
        SessionConfig {
            profile_id: 0x01,
            crypto_suite_id: 0x0001,
            frame_width: 0,
            frame_height: 0,
            fps: 30,
            device_model: "iPhone16,2".to_string(),
        },
        Arc::new(TestSigner::new()),
        make_test_t_min_token(),
        journal_path.clone(),
    )
    .unwrap();

    let init_seg = [
        make_box(b"ftyp", b"isom\0\0\0\0"),
        make_box(b"moov", b"mvhd"),
    ]
    .concat();
    session.on_init_segment(init_seg.clone()).unwrap();

    let frag = [make_box(b"moof", b"abc"), make_box(b"mdat", b"def")].concat();
    let _ = session
        .on_media_segment(
            frag.clone(),
            SegmentReport {
                segment_index: 1,
                duration_ms: 1000,
                is_idr: true,
                start_pts_ns: 0,
                end_pts_ns: 0,
            },
        )
        .unwrap();
    let _ = session.stop().unwrap();

    let mp4 = [init_seg, frag].concat();
    std::fs::write(&media_path, &mp4).unwrap();
    let _ = recover_session(journal_path.clone(), media_path.clone()).unwrap();
    let rep = verify_file(
        media_path.clone(),
        VerifyOptions {
            allow_test_roots: true,
            verify_redacted: false,
            allowed_app_ids: vec![],
        },
        None,
    );
    assert_eq!(rep.authenticity_status, "VERIFIED_EXACT");
    assert_eq!(rep.overall_verdict, "TELEMETRY_ABSENT");
    assert_eq!(rep.device_model, "iPhone16,2");
    assert_eq!(
        rep.latest_leaf0.as_ref().unwrap().ext_id,
        esper_types::EXT_ID_NONE
    );

    let _ = std::fs::remove_file(journal_path);
    let _ = std::fs::remove_file(media_path);
}

#[test]
fn test_invariant_uniffi_decode_and_evaluate_leaf0_consistency() {
    let rear_cbor = esper_telemetry::default_rear_3d_leaf0(500_000)
        .to_cbor()
        .unwrap();
    assert!(rear_cbor.len() <= LEAF0_MAX_BYTES);

    let decoded = decode_leaf0_cbor(rear_cbor.clone()).unwrap();
    let eval = evaluate_leaf0_cbor(rear_cbor).unwrap();
    assert_eq!(decoded.eval, eval);
    assert_eq!(decoded.facing, "REAR");
    assert_eq!(decoded.lens_pair.as_deref(), Some("W_UW"));
    assert_eq!(decoded.eval.verdict, "3D_VERIFIED");
    assert_eq!(decoded.tile_map_6x4.len(), 24);

    assert!(evaluate_leaf0_cbor(vec![0xFF; 10]).is_err());
    assert!(evaluate_leaf0_cbor(vec![0x00; LEAF0_MAX_BYTES + 1]).is_err());
}

#[test]
// JUSTIFICATION: Exercises the C-ABI raw-pointer entrypoints with explicit // SAFETY: invariants per block.
#[allow(unsafe_code)]
fn test_invariant_c_abi_boundary_guards_and_determinism() {
    let mut cbor_buf = [0u8; 136];
    let mut eval_out = EsperEvalResult::default();

    // Oversize length rejected
    // SAFETY: Buffer allocated with 136 bytes; length 129 tests explicit bounds guard.
    unsafe {
        assert_eq!(
            esper_l1_evaluate_leaf0(cbor_buf.as_ptr(), LEAF0_MAX_BYTES + 1, &mut eval_out),
            ERR_INVALID_INPUT
        );
        assert_eq!(
            esper_l1_evaluate_leaf0(cbor_buf.as_ptr(), 0, &mut eval_out),
            ERR_INVALID_INPUT
        );
    }

    // Filtered TrueDepth -> CalibrationViolation & INCONCLUSIVE
    let front = EsperFrontPhotoInput {
        capture_us: 1234,
        truedepth_available: true,
        truedepth_supported_mode: true,
        truedepth_dropped: false,
        imu_hardware_available: true,
        imu_samples_present: true,
        td_is_filtered: true,
        td_accuracy_abs: true,
        td_quality_high: true,
        depth_skew_us: 0,
        imu_excess_skew_us: 0,
        depth_f16: std::ptr::null(),
        depth_w: 16,
        depth_h: 16,
        depth_stride_elems: 16,
        k_td: EsperIntrinsics {
            fx: 200.0,
            fy: 200.0,
            cx: 8.0,
            cy: 8.0,
        },
        inverse_lens_distortion_lut: std::ptr::null(),
        inverse_lens_distortion_lut_len: 0,
        distortion_center_x: 0.0,
        distortion_center_y: 0.0,
    };
    // SAFETY: Valid pointers passed; output capacity 128 >= LEAF0_MAX_BYTES.
    unsafe {
        assert_eq!(
            esper_l1_process_front_photo(&front, cbor_buf.as_mut_ptr(), 127),
            ERR_BUF_TOO_SMALL
        );
        assert_eq!(
            esper_l1_process_rear_photo(std::ptr::null(), cbor_buf.as_mut_ptr(), 128),
            ERR_NULL_PTR
        );
        let len = esper_l1_process_front_photo(&front, cbor_buf.as_mut_ptr(), 128);
        assert!(len > 0);
        let leaf = Leaf0Payload::from_cbor_strict_leaf0(&cbor_buf[..len as usize]).unwrap();
        let flags = leaf.decode_flags().unwrap();
        assert_eq!(flags.capture_status, CaptureStatus::CalibrationViolation);
    }

    // Null LUT with nonzero len fails closed
    let mut rear = EsperRearPhotoInput {
        capture_us: 5678,
        lens_pair_id: LENS_PAIR_W_UW,
        zoom_d10: 10,
        hardware_multi_cam_available: true,
        multi_cam_supported_mode: true,
        shadow_sensor_dropped: false,
        primary_gdc_enabled: true,
        shadow_gdc_enabled: true,
        imu_hardware_available: true,
        imu_samples_present: true,
        pair_skew_us: 200,
        imu_excess_skew_us: 200,
        primary_y: std::ptr::null(),
        primary_w: 0,
        primary_h: 0,
        primary_stride: 0,
        shadow_y: std::ptr::null(),
        shadow_w: 0,
        shadow_h: 0,
        shadow_stride: 0,
        k_p: EsperIntrinsics {
            fx: 600.0,
            fy: 600.0,
            cx: 320.0,
            cy: 240.0,
        },
        k_s: EsperIntrinsics {
            fx: 600.0,
            fy: 600.0,
            cx: 320.0,
            cy: 240.0,
        },
        extrinsics: EsperExtrinsics {
            r_row_major: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0],
            t_meters: [0.02, 0.0, 0.0],
        },
        wide_inverse_lut: std::ptr::null(),
        wide_inverse_lut_len: 42,
        wide_distortion_center_x: 0.0,
        wide_distortion_center_y: 0.0,
        wide_lut_ref_w: 0.0,
        wide_lut_ref_h: 0.0,
    };
    // SAFETY: Stack pointers valid; null LUT with nonzero len explicitly tested.
    unsafe {
        assert_eq!(
            esper_l1_process_rear_photo(&rear, cbor_buf.as_mut_ptr(), 128),
            ERR_NULL_PTR
        );
        rear.wide_inverse_lut_len = 0;
        let len = esper_l1_process_rear_photo(&rear, cbor_buf.as_mut_ptr(), 128);
        assert!(len > 0);
        let leaf = Leaf0Payload::from_cbor_strict_leaf0(&cbor_buf[..len as usize]).unwrap();
        let flags = leaf.decode_flags().unwrap();
        assert_eq!(flags.capture_status, CaptureStatus::SensorBlockedOrDropped);

        // Non-finite distortion center / negative LUT ref dimensions rejected at C-ABI boundary
        let mut rear_nan = rear;
        rear_nan.wide_distortion_center_x = f64::NAN;
        assert_eq!(
            esper_l1_process_rear_photo(&rear_nan, cbor_buf.as_mut_ptr(), 128),
            ERR_INVALID_INPUT
        );
        let mut rear_neg = rear;
        rear_neg.wide_lut_ref_w = -10.0;
        assert_eq!(
            esper_l1_process_rear_photo(&rear_neg, cbor_buf.as_mut_ptr(), 128),
            ERR_INVALID_INPUT
        );
        let mut front_inf = front;
        front_inf.distortion_center_y = f64::INFINITY;
        assert_eq!(
            esper_l1_process_front_photo(&front_inf, cbor_buf.as_mut_ptr(), 128),
            ERR_INVALID_INPUT
        );
    }
}

#[test]
fn test_invariant_stop_session_propagates_signer_destroy_error() {
    struct DestroyFailingSigner(TestSigner);

    impl HardwareSigner for DestroyFailingSigner {
        fn public_keys(&self) -> HardwarePublicKeys {
            self.0.public_keys()
        }

        fn signer_certificate(&self) -> SignerCertificate {
            self.0.signer_certificate()
        }

        fn sign_p256(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError> {
            self.0.sign_p256(message)
        }

        fn sign_mldsa65(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError> {
            self.0.sign_mldsa65(message)
        }

        fn destroy(&self) -> Result<(), SignerError> {
            Err(SignerError::SignatureFailed {
                reason: "simulated hardware key burn failure".to_string(),
            })
        }
    }

    let journal_path = std::env::temp_dir()
        .join(format!("esper_ffi_destroy_{}.journal", std::process::id()))
        .to_string_lossy()
        .to_string();
    let signer = Arc::new(DestroyFailingSigner(TestSigner::new()));
    let session = CaptureSession::start(
        SessionConfig {
            profile_id: 0x02,
            crypto_suite_id: 0x0001,
            frame_width: 0,
            frame_height: 0,
            fps: 30,
            device_model: "iPhone16,2".to_string(),
        },
        signer,
        make_test_t_min_token(),
        journal_path.clone(),
    )
    .unwrap();

    let init_seg = [
        make_box(b"ftyp", b"isom\0\0\0\0"),
        make_box(b"moov", b"mvhd"),
    ]
    .concat();
    session.on_init_segment(init_seg).unwrap();

    let frag = [make_box(b"moof", b"abc"), make_box(b"mdat", b"def")].concat();
    let _ = session
        .on_media_segment(
            frag,
            SegmentReport {
                segment_index: 1,
                duration_ms: 1000,
                is_idr: true,
                start_pts_ns: 0,
                end_pts_ns: 0,
            },
        )
        .unwrap();

    let err = session.stop().unwrap_err();
    assert!(
        err.to_string().contains("Session key destruction failed"),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_file(journal_path);
}
