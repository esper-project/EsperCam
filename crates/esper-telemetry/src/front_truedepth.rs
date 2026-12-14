//! Stage 3 deterministic Front TrueDepth geometry and `6x4` spatial tile planarity.
//!
//! 1-to-1 Rust port of `tools/lab/stage3_deterministic.py` (`evaluate_front_deterministic`)
//! using deterministic IEEE-754 `f64` (`libm`), zero library RNG, and fail-closed checks
//! on `is_filtered == true` or non-finite/all-zero depth buffers.

use crate::math::{median_inplace, smallest_eigenvector_3x3, splitmix64, SEED_STAGE3};
use crate::rear_stereo::{Intrinsics, K_SIGMA, TILE_NONPLANAR_THRESHOLD};
use esper_types::{
    CaptureStatus, FrontExtV1, TileMap6x4, TileState, TILE_COLS, TILE_COUNT, TILE_ROWS,
};
use libm::{fabs, floor, hypot, round, sqrt};

pub const VALID_PCT_MIN_FRONT: f64 = 25.0;
pub const FRONT_FLOOR_MM: f64 = 12.0;
pub const MIN_DEPTH_MM: f64 = 150.0;
pub const MAX_DEPTH_MM: f64 = 3500.0;
pub const MIN_TILE_FRONT_PIXELS: usize = 50;
const FRONT_RANSAC_ITERS: usize = 300;

/// Borrowed view of raw uncompressed IEEE-754 `DepthFloat16` pixels (`meters`).
#[derive(Clone, Copy, Debug)]
pub struct DepthMapF16View<'a> {
    pub data: &'a [u16],
    pub width: usize,
    pub height: usize,
    pub stride_elems: usize,
}

impl<'a> DepthMapF16View<'a> {
    pub fn validate(&self) -> bool {
        if self.width < 16 || self.height < 16 || self.stride_elems < self.width {
            return false;
        }
        let Some(row_off) = (self.height - 1).checked_mul(self.stride_elems) else {
            return false;
        };
        let Some(needed) = row_off.checked_add(self.width) else {
            return false;
        };
        self.data.len() >= needed
    }
}

/// Optional radial inverse lens distortion LUT matching Apple `AVCameraCalibrationData`.
#[derive(Clone, Copy, Debug)]
pub struct LensDistortion<'a> {
    pub inverse_lut: &'a [f32],
    pub center_x: f64,
    pub center_y: f64,
}

/// Metadata flags accompanying an `AVDepthData` frame for Front TrueDepth capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrueDepthMetadata {
    pub is_filtered: bool,
    pub accuracy_abs: bool,
    pub quality_high: bool,
}

/// Full deterministic diagnostic output from [`analyze_front_truedepth`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FrontTrueDepthResult {
    pub status: CaptureStatus,
    pub td_accuracy_abs: bool,
    pub td_quality_high: bool,
    pub ext: FrontExtV1,
    pub z_median_mm: f64,
    pub sigma_td_mm: f64,
    pub tau_mm: f64,
    pub p_nonplanar: f64,
    pub center_p_nonplanar: f64,
}

impl FrontTrueDepthResult {
    fn empty(status: CaptureStatus, meta: TrueDepthMetadata) -> Self {
        Self {
            status,
            td_accuracy_abs: meta.accuracy_abs,
            td_quality_high: meta.quality_high,
            ext: FrontExtV1 {
                td_valid_pct: 0,
                td_median_mm: 0,
                tau_mm_x10: round(FRONT_FLOOR_MM * 10.0) as u16,
                p_nonplanar_bp: 0,
                center_p_nonplanar_bp: 0,
                tile_map_6x4: TileMap6x4::default(),
            },
            z_median_mm: 0.0,
            sigma_td_mm: 0.0,
            tau_mm: FRONT_FLOOR_MM,
            p_nonplanar: 0.0,
            center_p_nonplanar: 0.0,
        }
    }
}

/// Exact IEEE-754 binary16 -> `f64` millimeters (`* 1000.0`). Returns `None` for NaN/Inf.
#[inline]
pub fn decode_f16_mm(bits: u16) -> Option<f64> {
    let sign = if (bits & 0x8000) != 0 {
        -1.0f64
    } else {
        1.0f64
    };
    let exp = (bits >> 10) & 0x1F;
    let frac = bits & 0x03FF;
    let val = if exp == 0 {
        if frac == 0 {
            0.0
        } else {
            // Subnormal: (-1)^s * 2^-14 * (frac / 1024)
            sign * (f64::from(frac) / 1024.0) * (1.0 / 16384.0)
        }
    } else if exp == 0x1F {
        return None; // Inf or NaN
    } else {
        // Normal: (-1)^s * 2^(exp - 15) * (1 + frac / 1024)
        let pow2 = libm::exp2(f64::from(exp as i32 - 15));
        sign * pow2 * (1.0 + f64::from(frac) / 1024.0)
    };
    Some(val * 1000.0)
}

#[inline]
fn cross(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}

#[inline]
fn dot(a: [f64; 3], b: [f64; 3]) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

/// Runs deterministic Stage 3 TrueDepth analysis over raw unfiltered `DepthFloat16`.
pub fn analyze_front_truedepth(
    depth: &DepthMapF16View<'_>,
    k_td: Intrinsics,
    distortion: Option<&LensDistortion<'_>>,
    meta: TrueDepthMetadata,
) -> FrontTrueDepthResult {
    if meta.is_filtered {
        return FrontTrueDepthResult::empty(CaptureStatus::CalibrationViolation, meta);
    }
    if let Some(d) = distortion {
        if !d.center_x.is_finite()
            || !d.center_y.is_finite()
            || !d.inverse_lut.iter().all(|v| v.is_finite())
        {
            return FrontTrueDepthResult::empty(CaptureStatus::CalibrationViolation, meta);
        }
    }
    if !depth.validate() || !k_td.is_valid() {
        return FrontTrueDepthResult::empty(CaptureStatus::SensorBlockedOrDropped, meta);
    }

    let w = depth.width;
    let h = depth.height;
    let total_pix = w * h;

    let mut valid = vec![false; total_pix];
    let mut vx = Vec::with_capacity(total_pix);
    let mut vy = Vec::with_capacity(total_pix);
    let mut vz = Vec::with_capacity(total_pix);
    let mut any_nonzero = false;

    for y in 0..h {
        let row = y * depth.stride_elems;
        let vrow = y * w;
        for x in 0..w {
            let bits = depth.data[row + x];
            if (bits & 0x7FFF) != 0 {
                any_nonzero = true;
            }
            if let Some(mm) = decode_f16_mm(bits) {
                if mm.is_finite() && (MIN_DEPTH_MM..=MAX_DEPTH_MM).contains(&mm) {
                    valid[vrow + x] = true;
                    vx.push(x as f64);
                    vy.push(y as f64);
                    vz.push(mm);
                }
            }
        }
    }

    if !any_nonzero {
        return FrontTrueDepthResult::empty(CaptureStatus::SensorBlockedOrDropped, meta);
    }

    let valid_cnt = vz.len();
    let valid_pct = 100.0 * (valid_cnt as f64) / (total_pix as f64);
    let valid_pct_u8 = round(valid_pct).clamp(0.0, 100.0) as u8;
    if valid_pct < VALID_PCT_MIN_FRONT || valid_cnt < 12 {
        return FrontTrueDepthResult {
            status: CaptureStatus::UnobservableLowSignal,
            td_accuracy_abs: meta.accuracy_abs,
            td_quality_high: meta.quality_high,
            ext: FrontExtV1 {
                td_valid_pct: valid_pct_u8,
                td_median_mm: 0,
                tau_mm_x10: round(FRONT_FLOOR_MM * 10.0) as u16,
                p_nonplanar_bp: 0,
                center_p_nonplanar_bp: 0,
                tile_map_6x4: TileMap6x4::default(),
            },
            z_median_mm: 0.0,
            sigma_td_mm: 0.0,
            tau_mm: FRONT_FLOOR_MM,
            p_nonplanar: 0.0,
            center_p_nonplanar: 0.0,
        };
    }

    // Back-project valid pixels with optional radial inverseLUT undistortion
    let mut pts = Vec::with_capacity(valid_cnt);
    let use_lut = distortion.filter(|d| d.inverse_lut.len() >= 2);
    let (dcx, dcy, r_max, lut_slice): (f64, f64, f64, &[f32]) = if let Some(d) = use_lut {
        let rm = hypot(
            d.center_x.max(((w - 1) as f64) - d.center_x),
            d.center_y.max(((h - 1) as f64) - d.center_y),
        );
        (d.center_x, d.center_y, rm, d.inverse_lut)
    } else {
        (0.0, 0.0, 0.0, &[])
    };

    for i in 0..valid_cnt {
        let (xu, yu) = if r_max > 0.0 {
            let dxc = vx[i] - dcx;
            let dyc = vy[i] - dcy;
            let r = hypot(dxc, dyc);
            let pos = (r / r_max).clamp(0.0, 1.0) * ((lut_slice.len() - 1) as f64);
            let idx0 = (floor(pos) as usize).min(lut_slice.len() - 2);
            let frac = pos - (idx0 as f64);
            let mag = ((1.0 - frac) * f64::from(lut_slice[idx0])
                + frac * f64::from(lut_slice[idx0 + 1]))
            .clamp(-0.5, 0.5);
            (vx[i] + mag * dxc, vy[i] + mag * dyc)
        } else {
            (vx[i], vy[i])
        };
        let z = vz[i];
        pts.push([
            (xu - k_td.cx) * z / k_td.fx,
            (yu - k_td.cy) * z / k_td.fy,
            z,
        ]);
    }

    let mut vz_sorted = vz.clone();
    let z_med = median_inplace(&mut vz_sorted);
    let sigma_td = 1.5 + 4.0e-6 * z_med * z_med;
    let tau_mm = FRONT_FLOOR_MM.max(K_SIGMA * sigma_td);

    let stride = (valid_cnt / 4000).max(1);
    let mut stride_pts = Vec::with_capacity((valid_cnt / stride) + 1);
    let mut idx_s = 0usize;
    while idx_s < valid_cnt {
        stride_pts.push(pts[idx_s]);
        idx_s += stride;
    }

    let n_sub = stride_pts.len();
    let mut state = SEED_STAGE3;
    let mut best_cnt = 0usize;
    let mut best_n = [0.0f64, 0.0, 1.0];
    let mut best_d = -z_med;
    let gate = (2.0 * sigma_td).max(6.0);
    let mut best_inliers = vec![false; n_sub];
    let mut cur_inliers = vec![false; n_sub];

    if n_sub >= 3 {
        for _ in 0..FRONT_RANSAC_ITERS {
            let mut picks = [0usize; 3];
            let mut got = 0usize;
            let mut tries = 0usize;
            while got < 3 && tries < 24 {
                let c = (splitmix64(&mut state) as usize) % n_sub;
                if !picks[..got].contains(&c) {
                    picks[got] = c;
                    got += 1;
                }
                tries += 1;
            }
            if got < 3 {
                continue;
            }
            let p0 = stride_pts[picks[0]];
            let p1 = stride_pts[picks[1]];
            let p2 = stride_pts[picks[2]];
            let raw_n = cross(
                [p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]],
                [p2[0] - p0[0], p2[1] - p0[1], p2[2] - p0[2]],
            );
            let nn = sqrt(dot(raw_n, raw_n));
            if nn < 1e-6 {
                continue;
            }
            let n = [raw_n[0] / nn, raw_n[1] / nn, raw_n[2] / nn];
            let d = -dot(n, p0);
            let mut cnt = 0usize;
            for (k, &pt) in stride_pts.iter().enumerate() {
                let inl = fabs(dot(n, pt) + d) <= gate;
                cur_inliers[k] = inl;
                if inl {
                    cnt += 1;
                }
            }
            if cnt > best_cnt {
                best_cnt = cnt;
                best_n = n;
                best_d = d;
                best_inliers.copy_from_slice(&cur_inliers);
            }
        }
    }

    let (n_fit, d_fit) = if best_cnt >= 20 {
        let mut centroid = [0.0f64; 3];
        let inv_cnt = 1.0 / (best_cnt as f64);
        for (k, &inl) in best_inliers.iter().enumerate() {
            if inl {
                centroid[0] += stride_pts[k][0];
                centroid[1] += stride_pts[k][1];
                centroid[2] += stride_pts[k][2];
            }
        }
        centroid[0] *= inv_cnt;
        centroid[1] *= inv_cnt;
        centroid[2] *= inv_cnt;

        let mut cov = [[0.0f64; 3]; 3];
        for (k, &inl) in best_inliers.iter().enumerate() {
            if inl {
                let dx = stride_pts[k][0] - centroid[0];
                let dy = stride_pts[k][1] - centroid[1];
                let dz = stride_pts[k][2] - centroid[2];
                cov[0][0] += dx * dx;
                cov[0][1] += dx * dy;
                cov[0][2] += dx * dz;
                cov[1][1] += dy * dy;
                cov[1][2] += dy * dz;
                cov[2][2] += dz * dz;
            }
        }
        cov[1][0] = cov[0][1];
        cov[2][0] = cov[0][2];
        cov[2][1] = cov[1][2];

        if let Some(mut nf) = smallest_eigenvector_3x3(&cov) {
            if nf[2] < 0.0 {
                nf = [-nf[0], -nf[1], -nf[2]];
            }
            let df = -dot(nf, centroid);
            (nf, df)
        } else {
            (best_n, best_d)
        }
    } else {
        (best_n, best_d)
    };

    let mut signed_map = vec![0.0f64; total_pix];
    let mut out_cnt = 0usize;
    let mut vi = 0usize;
    for idx in 0..total_pix {
        if valid[idx] {
            let sr = dot(n_fit, pts[vi]) + d_fit;
            signed_map[idx] = sr;
            if fabs(sr) > tau_mm {
                out_cnt += 1;
            }
            vi += 1;
        }
    }
    let p_nonplanar = (out_cnt as f64) / (valid_cnt as f64);

    // 6x4 spatial tile map
    let tw = (w as f64) / (TILE_COLS as f64);
    let th = (h as f64) / (TILE_ROWS as f64);
    let mut tile_states = [TileState::Unobservable; TILE_COUNT];
    let mut tile_vals: Vec<f64> = Vec::with_capacity(2048);

    for row in 0..TILE_ROWS {
        let y0 = round((row as f64) * th) as usize;
        let y1 = if row + 1 < TILE_ROWS {
            round(((row + 1) as f64) * th) as usize
        } else {
            h
        };
        for col in 0..TILE_COLS {
            let x0 = round((col as f64) * tw) as usize;
            let x1 = if col + 1 < TILE_COLS {
                round(((col + 1) as f64) * tw) as usize
            } else {
                w
            };
            tile_vals.clear();
            let mut t_out = 0usize;
            for py in y0..y1 {
                let prow = py * w;
                for px in x0..x1 {
                    let p_idx = prow + px;
                    if valid[p_idx] {
                        let v = signed_map[p_idx];
                        tile_vals.push(v);
                        if fabs(v) > tau_mm {
                            t_out += 1;
                        }
                    }
                }
            }
            let tid = row * TILE_COLS + col;
            if tile_vals.len() < MIN_TILE_FRONT_PIXELS {
                tile_states[tid] = TileState::Unobservable;
            } else {
                let tp = (t_out as f64) / (tile_vals.len() as f64);
                let ms = median_inplace(&mut tile_vals) / tau_mm;
                if tp >= TILE_NONPLANAR_THRESHOLD || fabs(ms) >= 1.0 {
                    tile_states[tid] = TileState::DepthStep;
                } else {
                    tile_states[tid] = TileState::Planar;
                }
            }
        }
    }

    let cy0 = round(1.0 * th) as usize;
    let cy1 = round(3.0 * th) as usize;
    let cx0 = round(1.0 * tw) as usize;
    let cx1 = round(5.0 * tw) as usize;
    let mut c_tot = 0usize;
    let mut c_out = 0usize;
    for py in cy0..cy1 {
        let prow = py * w;
        for px in cx0..cx1 {
            let p_idx = prow + px;
            if valid[p_idx] {
                c_tot += 1;
                if fabs(signed_map[p_idx]) > tau_mm {
                    c_out += 1;
                }
            }
        }
    }
    let center_p = if c_tot >= 50 {
        (c_out as f64) / (c_tot as f64)
    } else {
        0.0
    };

    let ext = FrontExtV1 {
        td_valid_pct: valid_pct_u8,
        td_median_mm: (round(z_med).clamp(0.0, u16::MAX as f64)) as u16,
        tau_mm_x10: (round(tau_mm * 10.0).clamp(0.0, u16::MAX as f64)) as u16,
        p_nonplanar_bp: (round(p_nonplanar * 10_000.0).clamp(0.0, 10_000.0)) as u16,
        center_p_nonplanar_bp: (round(center_p * 10_000.0).clamp(0.0, 10_000.0)) as u16,
        tile_map_6x4: TileMap6x4::pack(&tile_states),
    };

    FrontTrueDepthResult {
        status: CaptureStatus::Valid,
        td_accuracy_abs: meta.accuracy_abs,
        td_quality_high: meta.quality_high,
        ext,
        z_median_mm: z_med,
        sigma_td_mm: sigma_td,
        tau_mm,
        p_nonplanar,
        center_p_nonplanar: center_p,
    }
}
