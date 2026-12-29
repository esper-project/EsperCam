//! Layer 1 Photo capture pipelines and telemetry-blind video builder (`schema_ver = 1`).

use crate::front_truedepth::{
    analyze_front_truedepth, DepthMapF16View, LensDistortion, TrueDepthMetadata, FRONT_FLOOR_MM,
};
use crate::rear_stereo::{
    analyze_rear_stereo, Extrinsics, Intrinsics, RearStereoInput, YPlaneView, K_SIGMA,
    REAR_FLOOR_URAD,
};
use esper_types::{
    CameraFacing, CaptureStatus, FrontExtV1, Leaf0Flags, Leaf0Payload, RearExtV1, TileMap6x4,
    LENS_PAIR_NONE, LENS_PAIR_UW_W, LENS_PAIR_W_UW,
};

/// Hard Rear synchronization skew ceiling (`5.0 ms` in microseconds).
pub const MAX_REAR_PAIR_SKEW_US: u32 = 5_000;
/// Hard Front TrueDepth synchronization skew ceiling (`10.0 ms` in microseconds).
pub const MAX_FRONT_DEPTH_SKEW_US: u32 = 10_000;
/// Hard IMU host-clock jitter ceiling (`10.0 ms` in microseconds).
pub const MAX_IMU_EXCESS_SKEW_US: u32 = 10_000;

/// Full raw input for a single Rear Dual-Camera photo capture.
#[derive(Clone, Copy, Debug)]
pub struct RearPhotoInput<'a> {
    pub capture_us: u64,
    pub lens_pair_id: u8,
    pub zoom_d10: u8,
    pub hardware_multi_cam_available: bool,
    pub multi_cam_supported_mode: bool,
    pub shadow_sensor_dropped: bool,
    pub primary_gdc_enabled: bool,
    pub shadow_gdc_enabled: bool,
    pub imu_hardware_available: bool,
    pub imu_samples_present: bool,
    pub pair_skew_us: u32,
    pub imu_excess_skew_us: u32,
    pub primary_y: YPlaneView<'a>,
    pub shadow_y: YPlaneView<'a>,
    pub k_p: Intrinsics,
    pub k_s: Intrinsics,
    pub extrinsics: Extrinsics,
    pub wide_inverse_lut: &'a [f32],
    pub wide_distortion_center: (f64, f64),
    pub wide_lut_ref_w: f64,
    pub wide_lut_ref_h: f64,
}

/// Full raw input for a single Front TrueDepth photo capture.
#[derive(Clone, Copy, Debug)]
pub struct FrontPhotoInput<'a> {
    pub capture_us: u64,
    pub truedepth_available: bool,
    pub truedepth_supported_mode: bool,
    pub truedepth_dropped: bool,
    pub imu_hardware_available: bool,
    pub imu_samples_present: bool,
    pub td_is_filtered: bool,
    pub td_accuracy_abs: bool,
    pub td_quality_high: bool,
    pub depth_skew_us: u32,
    pub imu_excess_skew_us: u32,
    pub depth_f16: DepthMapF16View<'a>,
    pub k_td: Intrinsics,
    pub inverse_lut: &'a [f32],
    pub distortion_center: (f64, f64),
}

fn build_rear_error_leaf0(
    input: &RearPhotoInput<'_>,
    status: CaptureStatus,
    max_skew_us: u16,
) -> Leaf0Payload {
    let flags = Leaf0Flags {
        facing: CameraFacing::Rear,
        capture_status: status,
        flag_bit4: false,
        flag_bit5: match input.lens_pair_id {
            LENS_PAIR_UW_W => input.primary_gdc_enabled,
            LENS_PAIR_W_UW => input.shadow_gdc_enabled,
            _ => false,
        },
        lens_pair_id: if input.hardware_multi_cam_available {
            input.lens_pair_id
        } else {
            LENS_PAIR_NONE
        },
    };
    let ext = RearExtV1 {
        zoom_d10: input.zoom_d10,
        n_matches: 0,
        epi_ok_pct: 0,
        sigma_perp_urad: 0,
        tau_epi_urad: (K_SIGMA * REAR_FLOOR_URAD) as u16,
        p_nonplanar_bp: 0,
        center_p_nonplanar_bp: 0,
        tile_map_6x4: TileMap6x4::default(),
    };
    Leaf0Payload::from_rear(input.capture_us, max_skew_us, flags, ext)
        .unwrap_or_else(|_| Leaf0Payload::telemetry_blind(input.capture_us))
}

fn build_front_error_leaf0(
    input: &FrontPhotoInput<'_>,
    status: CaptureStatus,
    max_skew_us: u16,
) -> Leaf0Payload {
    let flags = Leaf0Flags {
        facing: CameraFacing::Front,
        capture_status: status,
        flag_bit4: input.td_accuracy_abs,
        flag_bit5: input.td_quality_high,
        lens_pair_id: 0,
    };
    let ext = FrontExtV1 {
        td_valid_pct: 0,
        td_median_mm: 0,
        tau_mm_x10: (FRONT_FLOOR_MM * 10.0) as u16,
        p_nonplanar_bp: 0,
        center_p_nonplanar_bp: 0,
        tile_map_6x4: TileMap6x4::default(),
    };
    Leaf0Payload::from_front(input.capture_us, max_skew_us, flags, ext)
        .unwrap_or_else(|_| Leaf0Payload::telemetry_blind(input.capture_us))
}

/// Processes a synchronized Rear MultiCam photo frame pair into a signed Leaf 0 CBOR payload.
pub fn process_rear_photo(input: &RearPhotoInput<'_>) -> Leaf0Payload {
    let imu_skew = if input.imu_hardware_available && input.imu_samples_present {
        input.imu_excess_skew_us
    } else {
        0
    };
    let max_skew_us = input.pair_skew_us.max(imu_skew).min(u16::MAX as u32) as u16;

    if !input.hardware_multi_cam_available || input.lens_pair_id == LENS_PAIR_NONE {
        return build_rear_error_leaf0(input, CaptureStatus::UnavailableHardware, max_skew_us);
    }
    if !input.multi_cam_supported_mode {
        return build_rear_error_leaf0(input, CaptureStatus::UnsupportedCaptureMode, max_skew_us);
    }
    if input.shadow_sensor_dropped {
        return build_rear_error_leaf0(input, CaptureStatus::SensorBlockedOrDropped, max_skew_us);
    }
    if input.pair_skew_us > MAX_REAR_PAIR_SKEW_US || imu_skew > MAX_IMU_EXCESS_SKEW_US {
        return build_rear_error_leaf0(input, CaptureStatus::ClockSkewExceeded, max_skew_us);
    }

    let stereo = analyze_rear_stereo(&RearStereoInput {
        lens_pair_id: input.lens_pair_id,
        zoom_d10: input.zoom_d10,
        primary_gdc_enabled: input.primary_gdc_enabled,
        shadow_gdc_enabled: input.shadow_gdc_enabled,
        primary_y: input.primary_y,
        shadow_y: input.shadow_y,
        k_p: input.k_p,
        k_s: input.k_s,
        extrinsics: input.extrinsics,
        wide_inverse_lut: input.wide_inverse_lut,
        wide_distortion_center: input.wide_distortion_center,
        wide_lut_ref_w: input.wide_lut_ref_w,
        wide_lut_ref_h: input.wide_lut_ref_h,
    });

    let flags = Leaf0Flags {
        facing: CameraFacing::Rear,
        capture_status: stereo.status,
        flag_bit4: stereo.wide_lut_applied,
        flag_bit5: stereo.ultrawide_gdc_on,
        lens_pair_id: input.lens_pair_id,
    };

    Leaf0Payload::from_rear(input.capture_us, max_skew_us, flags, stereo.ext).unwrap_or_else(|_| {
        build_rear_error_leaf0(input, CaptureStatus::CalibrationViolation, max_skew_us)
    })
}

/// Processes a synchronized Front TrueDepth photo frame into a signed Leaf 0 CBOR payload.
pub fn process_front_photo(input: &FrontPhotoInput<'_>) -> Leaf0Payload {
    let imu_skew = if input.imu_hardware_available && input.imu_samples_present {
        input.imu_excess_skew_us
    } else {
        0
    };
    let max_skew_us = input.depth_skew_us.max(imu_skew).min(u16::MAX as u32) as u16;

    if !input.truedepth_available {
        return build_front_error_leaf0(input, CaptureStatus::UnavailableHardware, max_skew_us);
    }
    if !input.truedepth_supported_mode {
        return build_front_error_leaf0(input, CaptureStatus::UnsupportedCaptureMode, max_skew_us);
    }
    if input.truedepth_dropped {
        return build_front_error_leaf0(input, CaptureStatus::SensorBlockedOrDropped, max_skew_us);
    }
    if input.td_is_filtered {
        return build_front_error_leaf0(input, CaptureStatus::CalibrationViolation, max_skew_us);
    }
    if input.depth_skew_us > MAX_FRONT_DEPTH_SKEW_US || imu_skew > MAX_IMU_EXCESS_SKEW_US {
        return build_front_error_leaf0(input, CaptureStatus::ClockSkewExceeded, max_skew_us);
    }

    let dist = if input.inverse_lut.len() >= 2 {
        Some(LensDistortion {
            inverse_lut: input.inverse_lut,
            center_x: input.distortion_center.0,
            center_y: input.distortion_center.1,
        })
    } else {
        None
    };
    let res = analyze_front_truedepth(
        &input.depth_f16,
        input.k_td,
        dist.as_ref(),
        TrueDepthMetadata {
            is_filtered: input.td_is_filtered,
            accuracy_abs: input.td_accuracy_abs,
            quality_high: input.td_quality_high,
        },
    );

    let flags = Leaf0Flags {
        facing: CameraFacing::Front,
        capture_status: res.status,
        flag_bit4: res.td_accuracy_abs,
        flag_bit5: res.td_quality_high,
        lens_pair_id: 0,
    };
    Leaf0Payload::from_front(input.capture_us, max_skew_us, flags, res.ext).unwrap_or_else(|_| {
        build_front_error_leaf0(input, CaptureStatus::CalibrationViolation, max_skew_us)
    })
}

/// Telemetry-blind Leaf 0 payload (`ext_id = 0`) for video segments.
pub fn telemetry_blind_leaf0(capture_us: u64) -> Leaf0Payload {
    Leaf0Payload::telemetry_blind(capture_us)
}
