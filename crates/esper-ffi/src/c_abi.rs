use std::panic::{catch_unwind, AssertUnwindSafe};

use esper_telemetry::{
    evaluate_leaf0, process_front_photo, process_rear_photo, DepthMapF16View, Extrinsics,
    FrontPhotoInput, Intrinsics, RearPhotoInput, YPlaneView,
};
use esper_types::{CameraFacing, CanonicalCbor, LEAF0_MAX_BYTES, TILE_COUNT};

pub const ERR_NULL_PTR: i32 = -1;
pub const ERR_BUF_TOO_SMALL: i32 = -2;
pub const ERR_INVALID_INPUT: i32 = -3;
pub const ERR_INTERNAL_PANIC: i32 = -4;
pub const ERR_OVERFLOW: i32 = -5;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EsperIntrinsics {
    pub fx: f64,
    pub fy: f64,
    pub cx: f64,
    pub cy: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EsperExtrinsics {
    pub r_row_major: [f64; 9],
    pub t_meters: [f64; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EsperRearPhotoInput {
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
    pub primary_y: *const u8,
    pub primary_w: u32,
    pub primary_h: u32,
    pub primary_stride: u32,
    pub shadow_y: *const u8,
    pub shadow_w: u32,
    pub shadow_h: u32,
    pub shadow_stride: u32,
    pub k_p: EsperIntrinsics,
    pub k_s: EsperIntrinsics,
    pub extrinsics: EsperExtrinsics,
    pub wide_inverse_lut: *const f32,
    pub wide_inverse_lut_len: u32,
    pub wide_distortion_center_x: f64,
    pub wide_distortion_center_y: f64,
    pub wide_lut_ref_w: f64,
    pub wide_lut_ref_h: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EsperFrontPhotoInput {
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
    pub depth_f16: *const u16,
    pub depth_w: u32,
    pub depth_h: u32,
    pub depth_stride_elems: u32,
    pub k_td: EsperIntrinsics,
    pub inverse_lens_distortion_lut: *const f32,
    pub inverse_lens_distortion_lut_len: u32,
    pub distortion_center_x: f64,
    pub distortion_center_y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EsperEvalResult {
    pub verdict_code: u8,
    pub facing_code: u8,
    pub capture_status_code: u8,
    pub p_nonplanar_bp: u16,
    pub center_p_nonplanar_bp: u16,
    pub epi_ok_pct: u8,
    pub tiles_planar: u8,
    pub tiles_depth_step: u8,
    pub tiles_unobservable: u8,
    pub tile_map_6x4: [u8; TILE_COUNT],
}

/// Validates and computes a plane span `(height - 1) * stride + width`.
fn plane_len(width: u32, height: u32, stride: u32) -> Option<usize> {
    if width == 0 || height == 0 || stride < width {
        return None;
    }
    let h_minus_1 = (height as usize).checked_sub(1)?;
    let row_span = h_minus_1.checked_mul(stride as usize)?;
    row_span.checked_add(width as usize)
}

/// # Safety
///
/// If `ptr` is non-null and `plane_len(w, h, stride)` returns `Some(total)` with
/// `total <= isize::MAX as usize`, `ptr` must point to a single contiguous allocation of at
/// least `total` initialized, readable `u8` bytes that are not mutated for `'a`.
// JUSTIFICATION: Audited C-ABI raw-pointer boundary; #![deny(unsafe_op_in_unsafe_fn)] and per-block // SAFETY: invariants enforced.
#[allow(unsafe_code)]
unsafe fn slice_from_y_ptr<'a>(
    ptr: *const u8,
    w: u32,
    h: u32,
    stride: u32,
) -> Option<YPlaneView<'a>> {
    if ptr.is_null() {
        return None;
    }
    let total = plane_len(w, h, stride).filter(|&n| n <= isize::MAX as usize)?;
    // SAFETY: Caller guarantees `ptr` points to a single contiguous readable allocation of at
    // least `total <= isize::MAX` `u8` bytes alive and immutable for `'a`.
    let data = unsafe { std::slice::from_raw_parts(ptr, total) };
    Some(YPlaneView {
        data,
        width: w as usize,
        height: h as usize,
        stride: stride as usize,
    })
}

/// # Safety
///
/// If `len > 0` and `ptr` is non-null, `ptr` must be 4-byte aligned and point to a single
/// contiguous allocation of at least `len` initialized, readable `f32` elements that are not
/// mutated for `'a`.
// JUSTIFICATION: Audited C-ABI raw-pointer boundary; #![deny(unsafe_op_in_unsafe_fn)] and per-block // SAFETY: invariants enforced.
#[allow(unsafe_code)]
unsafe fn slice_from_lut_ptr<'a>(ptr: *const f32, len: u32) -> Result<&'a [f32], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(ERR_NULL_PTR);
    }
    if !(ptr as usize).is_multiple_of(std::mem::align_of::<f32>()) || len > 1024 {
        return Err(ERR_INVALID_INPUT);
    }
    // SAFETY: Caller guarantees `ptr` is non-null, 4-byte aligned, and points to `len <= 1024`
    // readable, initialized `f32` values alive and immutable for `'a`.
    let lut = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    if !lut.iter().all(|v| v.is_finite()) {
        return Err(ERR_INVALID_INPUT);
    }
    Ok(lut)
}

/// Computes deterministic Rear Layer 1 Leaf 0 CBOR (`<= 128` bytes) into `out_leaf0_cbor_buf`.
///
/// # Safety
///
/// - `input` must be null (returns `ERR_NULL_PTR`) or a valid, `align_of::<EsperRearPhotoInput>()`-aligned
///   pointer to an initialized `EsperRearPhotoInput` that remains immutable for the duration of the call.
/// - `out_leaf0_cbor_buf` must be null (returns `ERR_NULL_PTR`) or valid for writes of `buf_cap` bytes,
///   non-aliasing with all input buffers, and live for the duration of the call.
/// - Inside `input`:
///   - If `primary_y` is non-null with `primary_w > 0`, `primary_h > 0`, and `primary_stride >= primary_w`,
///     it must point to at least `(primary_h - 1) * primary_stride + primary_w` initialized `u8` bytes
///     (`<= isize::MAX`), immutable for the duration of the call.
///   - The same requirement applies to `shadow_y` with `(shadow_w, shadow_h, shadow_stride)`.
///   - If `wide_inverse_lut_len > 0` and `wide_inverse_lut` is non-null, it must be 4-byte aligned
///     and point to `wide_inverse_lut_len` (`<= 1024`) initialized `f32` values, immutable for the
///     duration of the call.
// JUSTIFICATION: Audited C-ABI raw-pointer boundary; #![deny(unsafe_op_in_unsafe_fn)] and per-block // SAFETY: invariants enforced.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn esper_l1_process_rear_photo(
    input: *const EsperRearPhotoInput,
    out_leaf0_cbor_buf: *mut u8,
    buf_cap: u32,
) -> i32 {
    if input.is_null() || out_leaf0_cbor_buf.is_null() {
        return ERR_NULL_PTR;
    }
    if (buf_cap as usize) < LEAF0_MAX_BYTES {
        return ERR_BUF_TOO_SMALL;
    }

    let res = catch_unwind(AssertUnwindSafe(|| -> Result<i32, i32> {
        // SAFETY: Caller passed non-null, properly aligned `input` pointing to initialized `EsperRearPhotoInput`.
        let inp = unsafe { &*input };

        // SAFETY: Caller guarantees `wide_inverse_lut` holds `wide_inverse_lut_len` `f32` elements if non-zero.
        let wide_inverse_lut =
            unsafe { slice_from_lut_ptr(inp.wide_inverse_lut, inp.wide_inverse_lut_len) }?;
        if !inp.wide_distortion_center_x.is_finite()
            || !inp.wide_distortion_center_y.is_finite()
            || !inp.wide_lut_ref_w.is_finite()
            || inp.wide_lut_ref_w < 0.0
            || !inp.wide_lut_ref_h.is_finite()
            || inp.wide_lut_ref_h < 0.0
        {
            return Err(ERR_INVALID_INPUT);
        }

        // SAFETY: Caller guarantees `primary_y` and `shadow_y` planes cover declared spans or are null.
        let primary_y = unsafe {
            slice_from_y_ptr(
                inp.primary_y,
                inp.primary_w,
                inp.primary_h,
                inp.primary_stride,
            )
        }
        .unwrap_or(YPlaneView {
            data: &[],
            width: 0,
            height: 0,
            stride: 0,
        });
        // SAFETY: Caller guarantees `shadow_y` plane covers declared span or is null.
        let shadow_y = unsafe {
            slice_from_y_ptr(inp.shadow_y, inp.shadow_w, inp.shadow_h, inp.shadow_stride)
        }
        .unwrap_or(YPlaneView {
            data: &[],
            width: 0,
            height: 0,
            stride: 0,
        });

        let r = inp.extrinsics.r_row_major;
        let rust_in = RearPhotoInput {
            capture_us: inp.capture_us,
            lens_pair_id: inp.lens_pair_id,
            zoom_d10: inp.zoom_d10,
            hardware_multi_cam_available: inp.hardware_multi_cam_available,
            multi_cam_supported_mode: inp.multi_cam_supported_mode,
            shadow_sensor_dropped: inp.shadow_sensor_dropped,
            primary_gdc_enabled: inp.primary_gdc_enabled,
            shadow_gdc_enabled: inp.shadow_gdc_enabled,
            imu_hardware_available: inp.imu_hardware_available,
            imu_samples_present: inp.imu_samples_present,
            pair_skew_us: inp.pair_skew_us,
            imu_excess_skew_us: inp.imu_excess_skew_us,
            primary_y,
            shadow_y,
            k_p: Intrinsics {
                fx: inp.k_p.fx,
                fy: inp.k_p.fy,
                cx: inp.k_p.cx,
                cy: inp.k_p.cy,
            },
            k_s: Intrinsics {
                fx: inp.k_s.fx,
                fy: inp.k_s.fy,
                cx: inp.k_s.cx,
                cy: inp.k_s.cy,
            },
            extrinsics: Extrinsics {
                r_mat: [[r[0], r[1], r[2]], [r[3], r[4], r[5]], [r[6], r[7], r[8]]],
                t_meters: inp.extrinsics.t_meters,
            },
            wide_inverse_lut,
            wide_distortion_center: (inp.wide_distortion_center_x, inp.wide_distortion_center_y),
            wide_lut_ref_w: inp.wide_lut_ref_w,
            wide_lut_ref_h: inp.wide_lut_ref_h,
        };

        let leaf = process_rear_photo(&rust_in);
        let cbor = leaf.to_cbor().map_err(|_| ERR_INVALID_INPUT)?;
        if cbor.len() > LEAF0_MAX_BYTES || cbor.len() > buf_cap as usize {
            return Err(ERR_OVERFLOW);
        }
        // SAFETY: `out_leaf0_cbor_buf` is non-null and writable for `buf_cap >= cbor.len()` bytes.
        let out_slice = unsafe { std::slice::from_raw_parts_mut(out_leaf0_cbor_buf, cbor.len()) };
        out_slice.copy_from_slice(&cbor);
        Ok(cbor.len() as i32)
    }));

    match res {
        Ok(Ok(len)) => len,
        Ok(Err(code)) => code,
        Err(_) => ERR_INTERNAL_PANIC,
    }
}

/// Computes deterministic Front TrueDepth Layer 1 Leaf 0 CBOR (`<= 128` bytes) into `out_leaf0_cbor_buf`.
///
/// # Safety
///
/// - `input` must be null (returns `ERR_NULL_PTR`) or a valid, `align_of::<EsperFrontPhotoInput>()`-aligned
///   pointer to an initialized `EsperFrontPhotoInput` that remains immutable for the duration of the call.
/// - `out_leaf0_cbor_buf` must be null (returns `ERR_NULL_PTR`) or valid for writes of `buf_cap` bytes,
///   non-aliasing with all input buffers, and live for the duration of the call.
/// - Inside `input`:
///   - If `depth_f16` is non-null, 2-byte aligned, `depth_w > 0`, `depth_h > 0`, and
///     `depth_stride_elems >= depth_w`, it must point to at least
///     `(depth_h - 1) * depth_stride_elems + depth_w` initialized `u16` elements (byte length `<= isize::MAX`),
///     immutable for the duration of the call.
///   - If `inverse_lens_distortion_lut_len > 0` and `inverse_lens_distortion_lut` is non-null, it must
///     be 4-byte aligned and point to `inverse_lens_distortion_lut_len` (`<= 1024`) initialized `f32`
///     values, immutable for the duration of the call.
// JUSTIFICATION: Audited C-ABI raw-pointer boundary; #![deny(unsafe_op_in_unsafe_fn)] and per-block // SAFETY: invariants enforced.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn esper_l1_process_front_photo(
    input: *const EsperFrontPhotoInput,
    out_leaf0_cbor_buf: *mut u8,
    buf_cap: u32,
) -> i32 {
    if input.is_null() || out_leaf0_cbor_buf.is_null() {
        return ERR_NULL_PTR;
    }
    if (buf_cap as usize) < LEAF0_MAX_BYTES {
        return ERR_BUF_TOO_SMALL;
    }

    let res = catch_unwind(AssertUnwindSafe(|| -> Result<i32, i32> {
        // SAFETY: Caller passed non-null, properly aligned `input` pointing to initialized `EsperFrontPhotoInput`.
        let inp = unsafe { &*input };

        // SAFETY: Caller guarantees `inverse_lens_distortion_lut` holds declared `f32` elements if non-zero.
        let inverse_lut = unsafe {
            slice_from_lut_ptr(
                inp.inverse_lens_distortion_lut,
                inp.inverse_lens_distortion_lut_len,
            )
        }?;
        if !inp.distortion_center_x.is_finite() || !inp.distortion_center_y.is_finite() {
            return Err(ERR_INVALID_INPUT);
        }

        let depth_f16 = if !inp.depth_f16.is_null() && (inp.depth_f16 as usize).is_multiple_of(2) {
            if let Some(total) =
                plane_len(inp.depth_w, inp.depth_h, inp.depth_stride_elems).filter(|&n| {
                    n.checked_mul(std::mem::size_of::<u16>())
                        .is_some_and(|b| b <= isize::MAX as usize)
                })
            {
                // SAFETY: Caller guarantees `depth_f16` is 2-byte aligned and points to >= `total`
                // readable `u16` elements (byte length <= `isize::MAX`) alive for this call.
                let data = unsafe { std::slice::from_raw_parts(inp.depth_f16, total) };
                DepthMapF16View {
                    data,
                    width: inp.depth_w as usize,
                    height: inp.depth_h as usize,
                    stride_elems: inp.depth_stride_elems as usize,
                }
            } else {
                DepthMapF16View {
                    data: &[],
                    width: 0,
                    height: 0,
                    stride_elems: 0,
                }
            }
        } else {
            DepthMapF16View {
                data: &[],
                width: 0,
                height: 0,
                stride_elems: 0,
            }
        };

        let rust_in = FrontPhotoInput {
            capture_us: inp.capture_us,
            truedepth_available: inp.truedepth_available,
            truedepth_supported_mode: inp.truedepth_supported_mode,
            truedepth_dropped: inp.truedepth_dropped,
            imu_hardware_available: inp.imu_hardware_available,
            imu_samples_present: inp.imu_samples_present,
            td_is_filtered: inp.td_is_filtered,
            td_accuracy_abs: inp.td_accuracy_abs,
            td_quality_high: inp.td_quality_high,
            depth_skew_us: inp.depth_skew_us,
            imu_excess_skew_us: inp.imu_excess_skew_us,
            depth_f16,
            k_td: Intrinsics {
                fx: inp.k_td.fx,
                fy: inp.k_td.fy,
                cx: inp.k_td.cx,
                cy: inp.k_td.cy,
            },
            inverse_lut,
            distortion_center: (inp.distortion_center_x, inp.distortion_center_y),
        };

        let leaf = process_front_photo(&rust_in);
        let cbor = leaf.to_cbor().map_err(|_| ERR_INVALID_INPUT)?;
        if cbor.len() > LEAF0_MAX_BYTES || cbor.len() > buf_cap as usize {
            return Err(ERR_OVERFLOW);
        }
        // SAFETY: `out_leaf0_cbor_buf` is non-null and writable for `buf_cap >= cbor.len()` bytes.
        let out_slice = unsafe { std::slice::from_raw_parts_mut(out_leaf0_cbor_buf, cbor.len()) };
        out_slice.copy_from_slice(&cbor);
        Ok(cbor.len() as i32)
    }));

    match res {
        Ok(Ok(len)) => len,
        Ok(Err(code)) => code,
        Err(_) => ERR_INTERNAL_PANIC,
    }
}

/// Decodes and evaluates Leaf 0 CBOR (`1..=128` bytes) into `out_eval`.
///
/// # Safety
///
/// - `leaf0_cbor` must be null (returns `ERR_NULL_PTR`) or valid for reads of `leaf0_len`
///   initialized `u8` bytes (when `1 <= leaf0_len <= 128`), immutable for the duration of the call.
/// - `out_eval` must be null (returns `ERR_NULL_PTR`) or a valid,
///   `align_of::<EsperEvalResult>()`-aligned, non-aliased pointer to writable `EsperEvalResult`
///   storage live for the duration of the call.
// JUSTIFICATION: Audited C-ABI raw-pointer boundary; #![deny(unsafe_op_in_unsafe_fn)] and per-block // SAFETY: invariants enforced.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn esper_l1_evaluate_leaf0(
    leaf0_cbor: *const u8,
    leaf0_len: usize,
    out_eval: *mut EsperEvalResult,
) -> i32 {
    if leaf0_cbor.is_null() || out_eval.is_null() {
        return ERR_NULL_PTR;
    }
    if leaf0_len == 0 || leaf0_len > LEAF0_MAX_BYTES {
        return ERR_INVALID_INPUT;
    }

    let res = catch_unwind(AssertUnwindSafe(|| -> Result<i32, i32> {
        // SAFETY: `leaf0_cbor` is non-null and covers `leaf0_len` (`1..=128`) readable bytes.
        let bytes = unsafe { std::slice::from_raw_parts(leaf0_cbor, leaf0_len) };
        let eval = evaluate_leaf0(bytes).map_err(|_| ERR_INVALID_INPUT)?;

        let facing_code = match eval.facing {
            CameraFacing::Rear => 0,
            CameraFacing::Front => 1,
        };
        let mut tile_map = [0u8; TILE_COUNT];
        let n_tiles = eval.tile_map_6x4.len().min(TILE_COUNT);
        tile_map[..n_tiles].copy_from_slice(&eval.tile_map_6x4[..n_tiles]);

        // SAFETY: `out_eval` is non-null, properly aligned, non-aliased, and points to caller-owned `EsperEvalResult`.
        unsafe {
            *out_eval = EsperEvalResult {
                verdict_code: eval.verdict.code(),
                facing_code,
                capture_status_code: eval.capture_status.as_u8(),
                p_nonplanar_bp: eval.p_nonplanar_bp,
                center_p_nonplanar_bp: eval.center_p_nonplanar_bp,
                epi_ok_pct: eval.epi_ok_pct,
                tiles_planar: eval.tiles_planar,
                tiles_depth_step: eval.tiles_depth_step,
                tiles_unobservable: eval.tiles_unobservable,
                tile_map_6x4: tile_map,
            };
        }
        Ok(0)
    }));

    match res {
        Ok(Ok(rc)) => rc,
        Ok(Err(code)) => code,
        Err(_) => ERR_INTERNAL_PANIC,
    }
}
