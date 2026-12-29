//! Conformance, adversarial fail-closed, and determinism tests for Stage 3 Layer 1 telemetry.

use esper_telemetry::{
    analyze_front_truedepth, analyze_rear_stereo, default_front_3d_leaf0, default_rear_3d_leaf0,
    evaluate_leaf0, evaluate_leaf0_payload, evaluate_photo_session, evaluate_video_segments,
    process_front_photo, process_rear_photo, telemetry_blind_leaf0, DepthMapF16View, Extrinsics,
    FrontPhotoInput, Intrinsics, RearPhotoInput, RearStereoInput, TrueDepthMetadata, Verdict,
    YPlaneView,
};
use esper_types::{
    CameraFacing, CanonicalCbor, CaptureStatus, FrontExtV1, Leaf0Flags, Leaf0Payload, RearExtV1,
    TileMap6x4, TileState, LEAF0_MAX_BYTES, LEAF0_SCHEMA_VER, LENS_PAIR_TELE_W, LENS_PAIR_UW_W,
    LENS_PAIR_W_UW, TILE_COUNT,
};

/// Exact IEEE-754 f32 -> binary16 encoder for synthetic `DepthFloat16` conformance fixtures.
fn f32_to_f16(v: f32) -> u16 {
    let bits = v.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xFF) as i32 - 127 + 15;
    let frac = (bits >> 13) & 0x03FF;
    if exp <= 0 {
        sign
    } else if exp >= 31 {
        sign | 0x7C00
    } else {
        sign | ((exp as u16) << 10) | (frac as u16)
    }
}

fn synthetic_textured_pattern(x: usize, y: usize) -> f64 {
    let xf = x as f64;
    let yf = y as f64;
    // Rich multi-frequency texture yielding crisp Shi-Tomasi corners across all tiles
    let val = 128.0
        + 45.0 * libm::sin(xf * 0.13) * libm::cos(yf * 0.17)
        + 35.0 * libm::sin(xf * 0.31 + yf * 0.23)
        + 25.0 * libm::cos(xf * 0.07 - yf * 0.29);
    val.clamp(0.0, 255.0)
}

fn sample_synthetic_bilinear(x: f64, y: f64) -> u8 {
    let ix = libm::floor(x) as isize;
    let iy = libm::floor(y) as isize;
    let fx = x - (ix as f64);
    let fy = y - (iy as f64);
    let p00 = synthetic_textured_pattern(ix.max(0) as usize, iy.max(0) as usize);
    let p10 = synthetic_textured_pattern((ix + 1).max(0) as usize, iy.max(0) as usize);
    let p01 = synthetic_textured_pattern(ix.max(0) as usize, (iy + 1).max(0) as usize);
    let p11 = synthetic_textured_pattern((ix + 1).max(0) as usize, (iy + 1).max(0) as usize);
    let v = (1.0 - fx) * (1.0 - fy) * p00
        + fx * (1.0 - fy) * p10
        + (1.0 - fx) * fy * p01
        + fx * fy * p11;
    libm::round(v).clamp(0.0, 255.0) as u8
}

#[test]
fn test_synthetic_rear_flat_vs_3d_scene_and_determinism() {
    let w = 960usize;
    let h = 540usize;
    let k_p = Intrinsics {
        fx: 700.0,
        fy: 700.0,
        cx: 480.0,
        cy: 270.0,
    };
    let k_s = Intrinsics {
        fx: 700.0,
        fy: 700.0,
        cx: 480.0,
        cy: 270.0,
    };
    let r_mat = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
    // Horizontal stereo baseline 18 mm along +X
    let t_meters = [0.018, 0.0, 0.0];
    let extrinsics = Extrinsics { r_mat, t_meters };

    let mut primary = vec![0u8; w * h];
    let mut shadow_flat = vec![0u8; w * h];
    let mut shadow_3d = vec![0u8; w * h];

    // Background plane at Z = 3.0 m, plus close foreground cube/object on right half at Z = 0.40 m
    let z_bg = 3.0f64;
    let z_fg = 0.40f64;
    for y in 0..h {
        for x in 0..w {
            let p_val = sample_synthetic_bilinear(x as f64, y as f64);
            primary[y * w + x] = p_val;

            // Shadow pixel x_s observes Primary world point at x_p = x_s - fx * tx / Z
            let disp_bg = k_s.fx * t_meters[0] / z_bg;
            shadow_flat[y * w + x] = sample_synthetic_bilinear((x as f64) - disp_bg, y as f64);

            let disp_3d = if x >= (w / 3) && y >= (h / 4) && y < (3 * h / 4) {
                k_s.fx * t_meters[0] / z_fg
            } else {
                disp_bg
            };
            shadow_3d[y * w + x] = sample_synthetic_bilinear((x as f64) - disp_3d, y as f64);
        }
    }

    let input_flat = RearPhotoInput {
        capture_us: 100_000,
        lens_pair_id: LENS_PAIR_W_UW,
        zoom_d10: 10,
        hardware_multi_cam_available: true,
        multi_cam_supported_mode: true,
        shadow_sensor_dropped: false,
        primary_gdc_enabled: true,
        shadow_gdc_enabled: true,
        imu_hardware_available: true,
        imu_samples_present: true,
        pair_skew_us: 1_200,
        imu_excess_skew_us: 500,
        primary_y: YPlaneView {
            data: &primary,
            width: w,
            height: h,
            stride: w,
        },
        shadow_y: YPlaneView {
            data: &shadow_flat,
            width: w,
            height: h,
            stride: w,
        },
        k_p,
        k_s,
        extrinsics,
        wide_inverse_lut: &[],
        wide_distortion_center: (0.0, 0.0),
        wide_lut_ref_w: 4032.0,
        wide_lut_ref_h: 3024.0,
    };

    let leaf_flat_1 = process_rear_photo(&input_flat);
    let leaf_flat_2 = process_rear_photo(&input_flat);
    assert_eq!(leaf_flat_1, leaf_flat_2, "Bit-for-bit determinism violated");
    let ev_flat = evaluate_leaf0_payload(&leaf_flat_1).unwrap();
    assert_eq!(
        ev_flat.verdict,
        Verdict::PlanarConsistent,
        "Flat scene eval = {ev_flat:?}"
    );
    assert_eq!(ev_flat.tiles_depth_step, 0);

    let input_3d = RearPhotoInput {
        shadow_y: YPlaneView {
            data: &shadow_3d,
            width: w,
            height: h,
            stride: w,
        },
        ..input_flat
    };
    let leaf_3d = process_rear_photo(&input_3d);
    let ev_3d = evaluate_leaf0_payload(&leaf_3d).unwrap();
    assert_eq!(
        ev_3d.verdict,
        Verdict::Verified3D,
        "3D scene eval = {ev_3d:?}"
    );
    assert!(
        ev_3d.tiles_depth_step >= 2,
        "tiles_depth_step = {}",
        ev_3d.tiles_depth_step
    );
}

#[test]
fn test_rear_fail_closed_gates() {
    let w = 960usize;
    let h = 540usize;
    let img = vec![120u8; w * h];
    let k = Intrinsics {
        fx: 700.0,
        fy: 700.0,
        cx: 480.0,
        cy: 270.0,
    };
    let ext = Extrinsics {
        r_mat: [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
        t_meters: [0.018, 0.0, 0.0],
    };

    // 1. Pair skew > 5,000 us -> ClockSkewExceeded -> Inconclusive
    let skew_leaf = process_rear_photo(&RearPhotoInput {
        capture_us: 1_000,
        lens_pair_id: LENS_PAIR_W_UW,
        zoom_d10: 10,
        hardware_multi_cam_available: true,
        multi_cam_supported_mode: true,
        shadow_sensor_dropped: false,
        primary_gdc_enabled: true,
        shadow_gdc_enabled: true,
        imu_hardware_available: true,
        imu_samples_present: true,
        pair_skew_us: 5_001,
        imu_excess_skew_us: 0,
        primary_y: YPlaneView {
            data: &img,
            width: w,
            height: h,
            stride: w,
        },
        shadow_y: YPlaneView {
            data: &img,
            width: w,
            height: h,
            stride: w,
        },
        k_p: k,
        k_s: k,
        extrinsics: ext,
        wide_inverse_lut: &[],
        wide_distortion_center: (0.0, 0.0),
        wide_lut_ref_w: 4032.0,
        wide_lut_ref_h: 3024.0,
    });
    let ev_skew = evaluate_leaf0_payload(&skew_leaf).unwrap();
    assert_eq!(ev_skew.verdict, Verdict::Inconclusive);
    assert_eq!(ev_skew.capture_status, CaptureStatus::ClockSkewExceeded);

    // 2. shadow_gdc_enabled == false on W_UW -> CalibrationViolation -> Inconclusive
    let gdc_off = analyze_rear_stereo(&RearStereoInput {
        lens_pair_id: LENS_PAIR_W_UW,
        zoom_d10: 10,
        primary_gdc_enabled: false,
        shadow_gdc_enabled: false,
        primary_y: YPlaneView {
            data: &img,
            width: w,
            height: h,
            stride: w,
        },
        shadow_y: YPlaneView {
            data: &img,
            width: w,
            height: h,
            stride: w,
        },
        k_p: k,
        k_s: k,
        extrinsics: ext,
        wide_inverse_lut: &[],
        wide_distortion_center: (0.0, 0.0),
        wide_lut_ref_w: 4032.0,
        wide_lut_ref_h: 3024.0,
    });
    assert_eq!(gdc_off.status, CaptureStatus::CalibrationViolation);

    // 3. Evaluator rejects forged valid status when shadow_gdc_on bit is false
    let forged_gdc = Leaf0Payload::from_rear(
        1_000,
        500,
        Leaf0Flags {
            facing: CameraFacing::Rear,
            capture_status: CaptureStatus::Valid,
            flag_bit4: false,
            flag_bit5: false,
            lens_pair_id: LENS_PAIR_W_UW,
        },
        RearExtV1 {
            zoom_d10: 10,
            n_matches: 200,
            epi_ok_pct: 95,
            sigma_perp_urad: 400,
            tau_epi_urad: 900,
            p_nonplanar_bp: 4_000,
            center_p_nonplanar_bp: 4_000,
            tile_map_6x4: TileMap6x4::pack(&[TileState::DepthStep; TILE_COUNT]),
        },
    )
    .unwrap();
    let ev_forged = evaluate_leaf0_payload(&forged_gdc).unwrap();
    assert_eq!(ev_forged.verdict, Verdict::Inconclusive);
    assert_eq!(ev_forged.reason, "ULTRAWIDE_GDC_DISABLED");

    // 4. Low epi_ok_pct (< 70%) -> Inconclusive
    let low_epi = Leaf0Payload::from_rear(
        1_000,
        500,
        Leaf0Flags {
            facing: CameraFacing::Rear,
            capture_status: CaptureStatus::Valid,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: LENS_PAIR_W_UW,
        },
        RearExtV1 {
            zoom_d10: 10,
            n_matches: 150,
            epi_ok_pct: 69,
            sigma_perp_urad: 900,
            tau_epi_urad: 2025,
            p_nonplanar_bp: 4_000,
            center_p_nonplanar_bp: 4_000,
            tile_map_6x4: TileMap6x4::pack(&[TileState::DepthStep; TILE_COUNT]),
        },
    )
    .unwrap();
    let ev_low_epi = evaluate_leaf0_payload(&low_epi).unwrap();
    assert_eq!(ev_low_epi.verdict, Verdict::Inconclusive);
    assert_eq!(ev_low_epi.reason, "INSUFFICIENT_OBSERVABILITY");
}

#[test]
fn test_synthetic_front_truedepth_flat_vs_face_and_filtered_rejection() {
    let w = 240usize;
    let h = 180usize;
    let k_td = Intrinsics {
        fx: 280.0,
        fy: 280.0,
        cx: 120.0,
        cy: 90.0,
    };

    let mut flat_f16 = vec![0u16; w * h];
    let mut face_f16 = vec![0u16; w * h];
    for y in 0..h {
        for x in 0..w {
            // Slanted flat monitor at ~0.55 m + tiny x tilt
            let z_flat = 0.55 + 0.05 * (((x as f32) - 120.0) / 120.0);
            flat_f16[y * w + x] = f32_to_f16(z_flat);

            // Center 3D head/nose bump protruding 9 cm forward relative to wall/background at 0.70 m
            let dx = (x as f32) - 120.0;
            let dy = (y as f32) - 90.0;
            let dist = libm::hypotf(dx, dy);
            let z_face = if dist < 75.0 {
                0.55 - 0.09 * (1.0 - dist / 75.0)
            } else {
                0.70
            };
            face_f16[y * w + x] = f32_to_f16(z_face);
        }
    }

    let flat_leaf = process_front_photo(&FrontPhotoInput {
        capture_us: 200_000,
        truedepth_available: true,
        truedepth_supported_mode: true,
        truedepth_dropped: false,
        imu_hardware_available: true,
        imu_samples_present: true,
        td_is_filtered: false,
        td_accuracy_abs: true,
        td_quality_high: true,
        depth_skew_us: 500,
        imu_excess_skew_us: 200,
        depth_f16: DepthMapF16View {
            data: &flat_f16,
            width: w,
            height: h,
            stride_elems: w,
        },
        k_td,
        inverse_lut: &[],
        distortion_center: (0.0, 0.0),
    });
    let ev_flat = evaluate_leaf0_payload(&flat_leaf).unwrap();
    assert_eq!(ev_flat.verdict, Verdict::PlanarConsistent);

    let face_leaf = process_front_photo(&FrontPhotoInput {
        capture_us: 200_000,
        truedepth_available: true,
        truedepth_supported_mode: true,
        truedepth_dropped: false,
        imu_hardware_available: true,
        imu_samples_present: true,
        td_is_filtered: false,
        td_accuracy_abs: true,
        td_quality_high: true,
        depth_skew_us: 500,
        imu_excess_skew_us: 200,
        depth_f16: DepthMapF16View {
            data: &face_f16,
            width: w,
            height: h,
            stride_elems: w,
        },
        k_td,
        inverse_lut: &[],
        distortion_center: (0.0, 0.0),
    });
    let ev_face = evaluate_leaf0_payload(&face_leaf).unwrap();
    assert_eq!(ev_face.verdict, Verdict::Verified3D);

    // Filtered TrueDepth must fail closed
    let filtered = analyze_front_truedepth(
        &DepthMapF16View {
            data: &face_f16,
            width: w,
            height: h,
            stride_elems: w,
        },
        k_td,
        None,
        TrueDepthMetadata {
            is_filtered: true,
            accuracy_abs: true,
            quality_high: true,
        },
    );
    assert_eq!(filtered.status, CaptureStatus::CalibrationViolation);
}

#[test]
fn test_telemetry_blind_and_forward_compatibility() {
    // 1. Video telemetry-blind segment -> TelemetryAbsent
    let blind = telemetry_blind_leaf0(500_000);
    let blind_cbor = blind.to_cbor().unwrap();
    assert!(blind_cbor.len() <= LEAF0_MAX_BYTES);
    let ev_blind = evaluate_leaf0(&blind_cbor).unwrap();
    assert_eq!(ev_blind.verdict, Verdict::TelemetryAbsent);
    let video_eval = evaluate_video_segments(&[(1, ev_blind.clone()), (2, ev_blind)]);
    assert_eq!(video_eval.overall_verdict, Verdict::TelemetryAbsent);
    assert_eq!(video_eval.telemetry_absent_segments, 2);

    // 2. Unknown ext_id = 42 -> TelemetryAbsent (graceful forward compat)
    let future = Leaf0Payload {
        schema_ver: LEAF0_SCHEMA_VER,
        capture_us: 600_000,
        max_skew_us: 0,
        flags: 0x0200, // bit 9 (reserved)
        ext_id: 42,
        ext_payload: vec![0xa1, 0x00, 0x01],
    };
    let future_cbor = future.to_cbor().unwrap();
    let ev_future = evaluate_leaf0(&future_cbor).unwrap();
    assert_eq!(ev_future.verdict, Verdict::TelemetryAbsent);
    assert_eq!(ev_future.reason, "UNSUPPORTED_EXTENSION_ID_42");

    // 3. Unknown higher map key in FrontExtV1 is ignored while still evaluating 3D_VERIFIED
    // Map(7): { 0: 80 (0x18 0x50), 1: 500 (0x19 0x01 0xf4), 2: 120 (0x18 0x78),
    //           3: 4200 (0x19 0x10 0x68), 4: 4600 (0x19 0x11 0xf8), 5: bstr(6) [0xaa; 6], 6: 999 (0x19 0x03 0xe7) }
    let mut front_extra = vec![
        0xa7, 0x00, 0x18, 0x50, 0x01, 0x19, 0x01, 0xf4, 0x02, 0x18, 0x78, 0x03, 0x19, 0x10, 0x68,
        0x04, 0x19, 0x11, 0xf8, 0x05, 0x46, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x06, 0x19, 0x03,
        0xe7,
    ];
    // Fix tile_map_6x4 byte pattern to valid TileState::DepthStep (0xaa)
    front_extra[0] = 0xa7;
    let mut base_front = default_front_3d_leaf0(1_000);
    base_front.ext_payload = front_extra;
    let cbor_front = base_front.to_cbor().unwrap();
    let ev_front = evaluate_leaf0(&cbor_front).unwrap();
    assert_eq!(ev_front.verdict, Verdict::Verified3D);

    // 4. Default Rear 3D helper verifies cleanly
    let rear_cbor = default_rear_3d_leaf0(2_000).to_cbor().unwrap();
    let ev_rear = evaluate_leaf0(&rear_cbor).unwrap();
    assert_eq!(ev_rear.verdict, Verdict::Verified3D);
    let photo_sess = evaluate_photo_session(ev_rear);
    assert_eq!(photo_sess.overall_verdict, Verdict::Verified3D);
}

#[test]
fn test_front_ext_cbor_roundtrip_sanity() {
    let mut tiles = [TileState::Planar; TILE_COUNT];
    tiles[0] = TileState::DepthStep;
    let payload = Leaf0Payload::from_front(
        42,
        123,
        Leaf0Flags {
            facing: CameraFacing::Front,
            capture_status: CaptureStatus::Valid,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: 0,
        },
        FrontExtV1 {
            td_valid_pct: 90,
            td_median_mm: 500,
            tau_mm_x10: 120,
            p_nonplanar_bp: 500,
            center_p_nonplanar_bp: 400,
            tile_map_6x4: TileMap6x4::pack(&tiles),
        },
    )
    .unwrap();
    let cbor = payload.to_cbor().unwrap();
    let ev = evaluate_leaf0(&cbor).unwrap();
    assert_eq!(ev.verdict, Verdict::PlanarConsistent);
}

#[test]
fn test_non_finite_distortion_center_and_ref_dims_fail_closed_calibration() {
    let lut = [0.0f32, 0.01f32];
    let front_nan = process_front_photo(&FrontPhotoInput {
        capture_us: 100,
        truedepth_available: true,
        truedepth_supported_mode: true,
        truedepth_dropped: false,
        imu_hardware_available: true,
        imu_samples_present: true,
        td_is_filtered: false,
        td_accuracy_abs: true,
        td_quality_high: true,
        depth_skew_us: 0,
        imu_excess_skew_us: 0,
        depth_f16: DepthMapF16View {
            data: &[],
            width: 0,
            height: 0,
            stride_elems: 0,
        },
        k_td: Intrinsics {
            fx: 280.0,
            fy: 280.0,
            cx: 120.0,
            cy: 90.0,
        },
        inverse_lut: &lut,
        distortion_center: (f64::NAN, 90.0),
    });
    assert_eq!(
        front_nan.decode_flags().unwrap().capture_status,
        CaptureStatus::CalibrationViolation
    );

    let rear_neg_ref = process_rear_photo(&RearPhotoInput {
        capture_us: 100,
        lens_pair_id: LENS_PAIR_W_UW,
        zoom_d10: 10,
        hardware_multi_cam_available: true,
        multi_cam_supported_mode: true,
        shadow_sensor_dropped: false,
        primary_gdc_enabled: true,
        shadow_gdc_enabled: true,
        imu_hardware_available: true,
        imu_samples_present: true,
        pair_skew_us: 0,
        imu_excess_skew_us: 0,
        primary_y: YPlaneView {
            data: &[],
            width: 0,
            height: 0,
            stride: 0,
        },
        shadow_y: YPlaneView {
            data: &[],
            width: 0,
            height: 0,
            stride: 0,
        },
        k_p: Intrinsics {
            fx: 600.0,
            fy: 600.0,
            cx: 320.0,
            cy: 240.0,
        },
        k_s: Intrinsics {
            fx: 600.0,
            fy: 600.0,
            cx: 320.0,
            cy: 240.0,
        },
        extrinsics: Extrinsics {
            r_mat: [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
            t_meters: [0.02, 0.0, 0.0],
        },
        wide_inverse_lut: &lut,
        wide_distortion_center: (f64::INFINITY, 1512.0),
        wide_lut_ref_w: -1.0,
        wide_lut_ref_h: 3024.0,
    });
    assert_eq!(
        rear_neg_ref.decode_flags().unwrap().capture_status,
        CaptureStatus::CalibrationViolation
    );
}

fn make_synthetic_rear_3d_pair() -> (Vec<u8>, Vec<u8>, Intrinsics, Intrinsics, Extrinsics) {
    let w = 960usize;
    let h = 540usize;
    let k = Intrinsics {
        fx: 700.0,
        fy: 700.0,
        cx: 480.0,
        cy: 270.0,
    };
    let extrinsics = Extrinsics {
        r_mat: [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
        t_meters: [0.018, 0.0, 0.0],
    };
    let mut primary = vec![0u8; w * h];
    let mut shadow_3d = vec![0u8; w * h];
    for y in 0..h {
        for x in 0..w {
            primary[y * w + x] = sample_synthetic_bilinear(x as f64, y as f64);
            let z = if x >= (w / 3) && y >= (h / 4) && y < (3 * h / 4) {
                0.40
            } else {
                3.0
            };
            let disp = k.fx * extrinsics.t_meters[0] / z;
            shadow_3d[y * w + x] = sample_synthetic_bilinear((x as f64) - disp, y as f64);
        }
    }
    (primary, shadow_3d, k, k, extrinsics)
}

#[test]
fn test_tele_w_pair_succeeds_without_ultrawide_gdc() {
    let (primary, shadow_3d, k_p, k_s, extrinsics) = make_synthetic_rear_3d_pair();
    let leaf0 = process_rear_photo(&RearPhotoInput {
        capture_us: 200_000,
        lens_pair_id: LENS_PAIR_TELE_W,
        zoom_d10: 30,
        hardware_multi_cam_available: true,
        multi_cam_supported_mode: true,
        shadow_sensor_dropped: false,
        primary_gdc_enabled: false,
        shadow_gdc_enabled: false,
        imu_hardware_available: true,
        imu_samples_present: true,
        pair_skew_us: 1_000,
        imu_excess_skew_us: 200,
        primary_y: YPlaneView {
            data: &primary,
            width: 960,
            height: 540,
            stride: 960,
        },
        shadow_y: YPlaneView {
            data: &shadow_3d,
            width: 960,
            height: 540,
            stride: 960,
        },
        k_p,
        k_s,
        extrinsics,
        wide_inverse_lut: &[],
        wide_distortion_center: (0.0, 0.0),
        wide_lut_ref_w: 0.0,
        wide_lut_ref_h: 0.0,
    });
    let flags = leaf0.decode_flags().unwrap();
    assert_eq!(flags.lens_pair_id, LENS_PAIR_TELE_W);
    assert!(!flags.ultrawide_gdc_on());
    assert_eq!(flags.capture_status, CaptureStatus::Valid);

    let eval = evaluate_leaf0_payload(&leaf0).unwrap();
    assert_eq!(eval.verdict, Verdict::Verified3D);
    assert_ne!(eval.reason, "ULTRAWIDE_GDC_DISABLED");
}

#[test]
fn test_uw_w_and_w_uw_still_fail_closed_without_ultrawide_gdc() {
    let (primary, shadow_3d, k_p, k_s, extrinsics) = make_synthetic_rear_3d_pair();
    let cases = [(LENS_PAIR_UW_W, false, true), (LENS_PAIR_W_UW, true, false)];
    for (pair_id, p_gdc, s_gdc) in cases {
        let stereo = analyze_rear_stereo(&RearStereoInput {
            lens_pair_id: pair_id,
            zoom_d10: 10,
            primary_gdc_enabled: p_gdc,
            shadow_gdc_enabled: s_gdc,
            primary_y: YPlaneView {
                data: &primary,
                width: 960,
                height: 540,
                stride: 960,
            },
            shadow_y: YPlaneView {
                data: &shadow_3d,
                width: 960,
                height: 540,
                stride: 960,
            },
            k_p,
            k_s,
            extrinsics,
            wide_inverse_lut: &[],
            wide_distortion_center: (0.0, 0.0),
            wide_lut_ref_w: 0.0,
            wide_lut_ref_h: 0.0,
        });
        assert_eq!(stereo.status, CaptureStatus::CalibrationViolation);
        assert!(!stereo.ultrawide_gdc_on);

        let fake_valid_uw_off = Leaf0Payload::from_rear(
            200_000,
            500,
            Leaf0Flags {
                facing: CameraFacing::Rear,
                capture_status: CaptureStatus::Valid,
                flag_bit4: false,
                flag_bit5: false,
                lens_pair_id: pair_id,
            },
            RearExtV1 {
                zoom_d10: 10,
                n_matches: 100,
                epi_ok_pct: 95,
                sigma_perp_urad: 200,
                tau_epi_urad: 675,
                p_nonplanar_bp: 5_000,
                center_p_nonplanar_bp: 5_000,
                tile_map_6x4: TileMap6x4::default(),
            },
        )
        .unwrap();
        let eval = evaluate_leaf0_payload(&fake_valid_uw_off).unwrap();
        assert_eq!(eval.verdict, Verdict::Inconclusive);
        assert_eq!(eval.reason, "ULTRAWIDE_GDC_DISABLED");
    }
}
