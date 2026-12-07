#ifndef ESPER_L1_FFI_H
#define ESPER_L1_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    double fx;
    double fy;
    double cx;
    double cy;
} EsperIntrinsics;

typedef struct {
    double r_row_major[9];
    double t_meters[3];
} EsperExtrinsics;

typedef struct {
    uint64_t capture_us;
    uint8_t lens_pair_id;
    uint8_t zoom_d10;
    bool hardware_multi_cam_available;
    bool multi_cam_supported_mode;
    bool shadow_sensor_dropped;
    bool primary_gdc_enabled;
    bool shadow_gdc_enabled;
    bool imu_hardware_available;
    bool imu_samples_present;
    uint32_t pair_skew_us;
    uint32_t imu_excess_skew_us;
    const uint8_t *primary_y;
    uint32_t primary_w;
    uint32_t primary_h;
    uint32_t primary_stride;
    const uint8_t *shadow_y;
    uint32_t shadow_w;
    uint32_t shadow_h;
    uint32_t shadow_stride;
    EsperIntrinsics k_p;
    EsperIntrinsics k_s;
    EsperExtrinsics extrinsics;
    const float *wide_inverse_lut; /* NULL / len=0 if unavailable */
    uint32_t wide_inverse_lut_len;
    double wide_distortion_center_x;
    double wide_distortion_center_y;
    double wide_lut_ref_w;
    double wide_lut_ref_h;
} EsperRearPhotoInput;

typedef struct {
    uint64_t capture_us;
    bool truedepth_available;
    bool truedepth_supported_mode;
    bool truedepth_dropped;
    bool imu_hardware_available;
    bool imu_samples_present;
    bool td_is_filtered;
    bool td_accuracy_abs;
    bool td_quality_high;
    uint32_t depth_skew_us;
    uint32_t imu_excess_skew_us;
    const uint16_t *depth_f16;
    uint32_t depth_w;
    uint32_t depth_h;
    uint32_t depth_stride_elems;
    EsperIntrinsics k_td;
    const float *inverse_lens_distortion_lut; /* NULL / len=0 if rectilinear or unavailable */
    uint32_t inverse_lens_distortion_lut_len;
    double distortion_center_x;
    double distortion_center_y;
} EsperFrontPhotoInput;

typedef struct {
    uint8_t verdict_code;         /* 0=3D_VERIFIED, 1=PLANAR_CONSISTENT, 2=INCONCLUSIVE, 3=TELEMETRY_ABSENT */
    uint8_t facing_code;          /* 0=REAR, 1=FRONT */
    uint8_t capture_status_code;  /* 0..=6 CaptureStatus */
    uint16_t p_nonplanar_bp;
    uint16_t center_p_nonplanar_bp;
    uint8_t epi_ok_pct;
    uint8_t tiles_planar;
    uint8_t tiles_depth_step;
    uint8_t tiles_unobservable;
    uint8_t tile_map_6x4[24];
} EsperEvalResult;

/* Computes deterministic Rear Layer 1 Leaf 0 CBOR (<= 128 bytes) into out_leaf0_cbor_buf.
 * Returns byte length (>= 0) on success, or negative error code on failure. */
int32_t esper_l1_process_rear_photo(
    const EsperRearPhotoInput *input,
    uint8_t *out_leaf0_cbor_buf,
    uint32_t buf_cap
);

/* Computes deterministic Front TrueDepth Layer 1 Leaf 0 CBOR (<= 128 bytes) into out_leaf0_cbor_buf.
 * Returns byte length (>= 0) on success, or negative error code on failure. */
int32_t esper_l1_process_front_photo(
    const EsperFrontPhotoInput *input,
    uint8_t *out_leaf0_cbor_buf,
    uint32_t buf_cap
);

/* Decodes and evaluates Leaf 0 CBOR (<= 128 bytes).
 * Returns 0 on success, or negative error code on validation failure. */
int32_t esper_l1_evaluate_leaf0(
    const uint8_t *leaf0_cbor,
    size_t leaf0_len,
    EsperEvalResult *out_eval
);

#ifdef __cplusplus
}
#endif

#endif /* ESPER_L1_FFI_H */
