//! Stage 3 deterministic Rear Dual-Camera holistic epipolar & spatial tile geometry.
//!
//! 1-to-1 Rust port of `tools/lab/stage3_deterministic.py` using only deterministic
//! IEEE-754 `f64` (`libm`), zero SIFT/RANSAC/RNG library calls, and a fixed `6x4` tile grid.

use crate::math::{
    mat3_inv, mat3_mul, mat3_mul_vec, median_inplace, proj_h, solve_weighted_dlt_homography,
    splitmix64, SEED_STAGE3,
};
use esper_types::{
    CaptureStatus, RearExtV1, TileMap6x4, TileState, LENS_PAIR_UW_W, LENS_PAIR_W_UW, TILE_COLS,
    TILE_COUNT, TILE_ROWS,
};
use libm::{fabs, floor, hypot, round, sqrt};

pub const WORK_W: usize = 960;
pub const WORK_H: usize = 540;

// Minimal 3-constant holistic model + observability & quality guards
pub const N_MIN_REAR: usize = 30;
pub const MIN_ACTIVE_QUADS_REAR: usize = 3;
pub const MIN_OBS_TILES_REAR: u8 = 4;
pub const MIN_EPI_OK_PCT: u8 = 70;
pub const K_SIGMA: f64 = 2.25;
pub const REAR_FLOOR_URAD: f64 = 300.0;
pub const MIN_TILE_REAR_MATCHES: usize = 5;
pub const TILE_NONPLANAR_THRESHOLD: f64 = 0.25;

// Deterministic corner + ZNCC matcher constants
const BORDER_MARGIN_PX: usize = 16;
const VALID_ERODE_RADIUS: usize = 18;
const SHI_TOMASI_MIN_LAMBDA: f64 = 40.0;
const MAX_KP_PER_TILE: usize = 25;
const KP_MIN_DIST2_PX: i32 = 100; // 10 px

const L1_PATCH_R: usize = 4; // 9x9 at 480x270
const L1_EPI_NEG_HALF: i32 = -6;
const L1_PERP_HALF: i32 = 5;
const L1_TMPL_MIN_STD: f64 = 6.0;
const L1_CAND_MIN_STD: f64 = 3.0;
const L1_MIN_NCC: f64 = 0.72;
const L1_PEAK_MARGIN: f64 = 0.04;
const L1_MARGIN_MIN_DIST2: i32 = 9; // >= 3 px in half-res

const L0_PATCH_R: usize = 6; // 13x13 at 960x540
const L0_SEARCH_R: usize = 3; // 7x7 inner window
const L0_TMPL_MIN_STD: f64 = 6.0;
const L0_CAND_MIN_STD: f64 = 3.0;
const L0_MIN_NCC: f64 = 0.80;
const BIDIR_MAX_ERR_PX: f64 = 1.0;

const RANSAC_H_ITERS: usize = 300;
const RANSAC_H_THRESH_PX: f64 = 2.0;
const MIN_TRI_AREA_PX2: f64 = 200.0;
const IRLS_ITERS: usize = 5;
const IRLS_OUTLIER_GATE_PX: f64 = 6.0;

/// Borrowed luma (`Y`) plane view.
#[derive(Clone, Copy, Debug)]
pub struct YPlaneView<'a> {
    pub data: &'a [u8],
    pub width: usize,
    pub height: usize,
    pub stride: usize,
}

impl<'a> YPlaneView<'a> {
    pub fn is_valid(&self) -> bool {
        if self.width == 0 || self.height == 0 || self.stride < self.width {
            return false;
        }
        let Some(rows_m1) = self.height.checked_sub(1) else {
            return false;
        };
        let Some(span) = rows_m1
            .checked_mul(self.stride)
            .and_then(|v| v.checked_add(self.width))
        else {
            return false;
        };
        self.data.len() >= span
    }

    pub fn is_all_zero(&self) -> bool {
        if !self.is_valid() {
            return true;
        }
        let step_x = (self.width / 16).max(1);
        let step_y = (self.height / 16).max(1);
        let mut y = 0;
        while y < self.height {
            let row = y * self.stride;
            let mut x = 0;
            while x < self.width {
                if self.data[row + x] != 0 {
                    return false;
                }
                x += step_x;
            }
            y += step_y;
        }
        true
    }
}

/// Pinhole intrinsics `(fx, fy, cx, cy)` in pixels.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Intrinsics {
    pub fx: f64,
    pub fy: f64,
    pub cx: f64,
    pub cy: f64,
}

impl Intrinsics {
    pub fn is_valid(&self) -> bool {
        self.fx.is_finite()
            && self.fy.is_finite()
            && self.cx.is_finite()
            && self.cy.is_finite()
            && self.fx > 0.0
            && self.fy > 0.0
    }

    pub fn to_matrix(&self) -> [[f64; 3]; 3] {
        [
            [self.fx, 0.0, self.cx],
            [0.0, self.fy, self.cy],
            [0.0, 0.0, 1.0],
        ]
    }
}

/// Rigid extrinsics mapping Primary camera coords -> Shadow camera coords (`X_s = R * X_p + t`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Extrinsics {
    pub r_mat: [[f64; 3]; 3],
    pub t_meters: [f64; 3],
}

impl Extrinsics {
    pub fn is_valid(&self) -> bool {
        let r_ok = self.r_mat.iter().flatten().all(|v| v.is_finite());
        let t_ok = self.t_meters.iter().all(|v| v.is_finite());
        let baseline = hypot(hypot(self.t_meters[0], self.t_meters[1]), self.t_meters[2]);
        r_ok && t_ok && baseline > 1e-4 && baseline < 0.5
    }
}

/// Pure geometric input for Rear Dual-Camera Stage 3 analysis.
#[derive(Clone, Copy, Debug)]
pub struct RearStereoInput<'a> {
    pub lens_pair_id: u8,
    pub zoom_d10: u8,
    pub primary_gdc_enabled: bool,
    pub shadow_gdc_enabled: bool,
    pub primary_y: YPlaneView<'a>,
    pub shadow_y: YPlaneView<'a>,
    pub k_p: Intrinsics,
    pub k_s: Intrinsics,
    pub extrinsics: Extrinsics,
    /// Optional per-device Wide factory `inverseLensDistortionLut` (applied on 1x when `!primary_gdc`).
    pub wide_inverse_lut: &'a [f32],
    pub wide_distortion_center: (f64, f64),
    pub wide_lut_ref_w: f64,
    pub wide_lut_ref_h: f64,
}

/// Full deterministic diagnostic output from [`analyze_rear_stereo`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RearStereoResult {
    pub status: CaptureStatus,
    pub ext: RearExtV1,
    pub wide_lut_applied: bool,
    pub ultrawide_gdc_on: bool,
    pub active_quads: u8,
    pub obs_tiles: u8,
    pub n_kpts: usize,
    pub p_nonplanar: f64,
    pub center_p_nonplanar: f64,
    pub sigma_perp_urad: f64,
    pub tau_epi_urad: f64,
}

fn downsample_area_deterministic(src: &YPlaneView<'_>, out_w: usize, out_h: usize) -> Vec<f64> {
    let mut out = vec![0.0f64; out_w * out_h];
    if src.width == out_w && src.height == out_h {
        for y in 0..out_h {
            let srow = &src.data[y * src.stride..y * src.stride + out_w];
            let drow = &mut out[y * out_w..(y + 1) * out_w];
            for x in 0..out_w {
                drow[x] = f64::from(srow[x]);
            }
        }
        return out;
    }

    if src.width.is_multiple_of(out_w) && src.height.is_multiple_of(out_h) {
        let sx = src.width / out_w;
        let sy = src.height / out_h;
        let inv = 1.0 / ((sx * sy) as f64);
        for oy in 0..out_h {
            let y0 = oy * sy;
            for ox in 0..out_w {
                let x0 = ox * sx;
                let mut sum = 0u32;
                for dy in 0..sy {
                    let row = (y0 + dy) * src.stride + x0;
                    for dx in 0..sx {
                        sum += u32::from(src.data[row + dx]);
                    }
                }
                out[oy * out_w + ox] = f64::from(sum) * inv;
            }
        }
        return out;
    }

    // General deterministic area overlap average
    let scale_x = (src.width as f64) / (out_w as f64);
    let scale_y = (src.height as f64) / (out_h as f64);
    for oy in 0..out_h {
        let sy0 = (oy as f64) * scale_y;
        let sy1 = ((oy + 1) as f64) * scale_y;
        let iy0 = floor(sy0) as usize;
        let iy1 = (sy1.ceil() as usize).min(src.height);
        for ox in 0..out_w {
            let sx0 = (ox as f64) * scale_x;
            let sx1 = ((ox + 1) as f64) * scale_x;
            let ix0 = floor(sx0) as usize;
            let ix1 = (sx1.ceil() as usize).min(src.width);
            let mut acc = 0.0f64;
            let mut wsum = 0.0f64;
            for iy in iy0..iy1 {
                let wy = (sy1.min((iy + 1) as f64) - sy0.max(iy as f64)).max(0.0);
                let row = iy * src.stride;
                for ix in ix0..ix1 {
                    let wx = (sx1.min((ix + 1) as f64) - sx0.max(ix as f64)).max(0.0);
                    let w = wx * wy;
                    acc += w * f64::from(src.data[row + ix]);
                    wsum += w;
                }
            }
            out[oy * out_w + ox] = if wsum > 0.0 { acc / wsum } else { 0.0 };
        }
    }
    out
}

fn binomial5_blur(src: &YPlaneView<'_>, passes: usize) -> Vec<f64> {
    let w = src.width;
    let h = src.height;
    let mut cur = Vec::with_capacity(w * h);
    for y in 0..h {
        let row = &src.data[y * src.stride..y * src.stride + w];
        for &b in row {
            cur.push(f64::from(b));
        }
    }
    if passes == 0 {
        return cur;
    }

    let mut tmp = vec![0.0f64; w * h];
    let wm1 = w - 1;
    let hm1 = h - 1;
    let k16 = 1.0 / 16.0;

    for _ in 0..passes {
        // Horizontal [1, 4, 6, 4, 1] / 16 with edge clamping
        for y in 0..h {
            let ro = y * w;
            for x in 0..w {
                let xm2 = x.saturating_sub(2);
                let xm1 = x.saturating_sub(1);
                let xp1 = (x + 1).min(wm1);
                let xp2 = (x + 2).min(wm1);
                tmp[ro + x] = (cur[ro + xm2]
                    + 4.0 * cur[ro + xm1]
                    + 6.0 * cur[ro + x]
                    + 4.0 * cur[ro + xp1]
                    + cur[ro + xp2])
                    * k16;
            }
        }
        // Vertical [1, 4, 6, 4, 1] / 16 with edge clamping
        for y in 0..h {
            let ym2 = y.saturating_sub(2) * w;
            let ym1 = y.saturating_sub(1) * w;
            let y0 = y * w;
            let yp1 = (y + 1).min(hm1) * w;
            let yp2 = (y + 2).min(hm1) * w;
            for x in 0..w {
                cur[y0 + x] = (tmp[ym2 + x]
                    + 4.0 * tmp[ym1 + x]
                    + 6.0 * tmp[y0 + x]
                    + 4.0 * tmp[yp1 + x]
                    + tmp[yp2 + x])
                    * k16;
            }
        }
    }
    cur
}

fn warp_shadow_deterministic(
    s_prefilt: &[f64],
    sw: usize,
    sh: usize,
    h0_work_to_s: &[[f64; 3]; 3],
) -> (Vec<f64>, Vec<bool>) {
    let mut s_warped = vec![0.0f64; WORK_W * WORK_H];
    let mut in_bounds = vec![0i32; WORK_W * WORK_H];
    let max_x = (sw as f64) - 1.000_001;
    let max_y = (sh as f64) - 1.000_001;

    for gy in 0..WORK_H {
        let fy_g = gy as f64;
        for gx in 0..WORK_W {
            let fx_g = gx as f64;
            let denom = h0_work_to_s[2][0] * fx_g + h0_work_to_s[2][1] * fy_g + h0_work_to_s[2][2];
            let safe_d = if fabs(denom) < 1e-12 {
                if denom < 0.0 {
                    -1e-12
                } else {
                    1e-12
                }
            } else {
                denom
            };
            let sx = (h0_work_to_s[0][0] * fx_g + h0_work_to_s[0][1] * fy_g + h0_work_to_s[0][2])
                / safe_d;
            let sy = (h0_work_to_s[1][0] * fx_g + h0_work_to_s[1][1] * fy_g + h0_work_to_s[1][2])
                / safe_d;

            let idx = gy * WORK_W + gx;
            if denom > 1e-9 && sx >= 0.0 && sx <= max_x && sy >= 0.0 && sy <= max_y {
                in_bounds[idx] = 1;
                let x0 = floor(sx) as usize;
                let y0 = floor(sy) as usize;
                let fx = sx - (x0 as f64);
                let fy = sy - (y0 as f64);
                let r0 = y0 * sw + x0;
                let r1 = (y0 + 1) * sw + x0;
                let v00 = s_prefilt[r0];
                let v10 = s_prefilt[r0 + 1];
                let v01 = s_prefilt[r1];
                let v11 = s_prefilt[r1 + 1];
                s_warped[idx] = (1.0 - fx) * (1.0 - fy) * v00
                    + fx * (1.0 - fy) * v10
                    + (1.0 - fx) * fy * v01
                    + fx * fy * v11;
            }
        }
    }

    // Separable 37x37 box erosion (VALID_ERODE_RADIUS = 18) via exact 1D prefix sums
    let r = VALID_ERODE_RADIUS;
    let k = (2 * r + 1) as i32;
    let mut row_sums = vec![0i32; WORK_W * WORK_H];
    let mut prefix = vec![0i32; WORK_W + 1];
    for y in 0..WORK_H {
        prefix[0] = 0;
        let row = y * WORK_W;
        for x in 0..WORK_W {
            prefix[x + 1] = prefix[x] + in_bounds[row + x];
        }
        for x in 0..WORK_W {
            let x_lo = x.saturating_sub(r);
            let x_hi = (x + r).min(WORK_W - 1);
            if x >= r && x + r < WORK_W {
                row_sums[row + x] = prefix[x_hi + 1] - prefix[x_lo];
            }
        }
    }

    let mut valid_mask = vec![false; WORK_W * WORK_H];
    let req = k * k;
    let mut col_prefix = vec![0i32; WORK_H + 1];
    for x in r..(WORK_W - r) {
        col_prefix[0] = 0;
        for y in 0..WORK_H {
            col_prefix[y + 1] = col_prefix[y] + row_sums[y * WORK_W + x];
        }
        for y in r..(WORK_H - r) {
            let sum = col_prefix[y + r + 1] - col_prefix[y - r];
            valid_mask[y * WORK_W + x] = sum == req;
        }
    }

    (s_warped, valid_mask)
}

#[derive(Clone, Copy, Debug)]
struct Keypoint {
    tile_id: usize,
    x: usize,
    y: usize,
}

fn detect_tile_stratified_shi_tomasi(p_work: &[f64], valid_mask: &[bool]) -> Vec<Keypoint> {
    let n = WORK_W * WORK_H;
    let mut ix2 = vec![0.0f64; n];
    let mut iy2 = vec![0.0f64; n];
    let mut ixy = vec![0.0f64; n];

    let wm1 = WORK_W - 1;
    let hm1 = WORK_H - 1;
    for y in 0..WORK_H {
        let ym1 = y.saturating_sub(1) * WORK_W;
        let y0 = y * WORK_W;
        let yp1 = (y + 1).min(hm1) * WORK_W;
        for x in 0..WORK_W {
            let xm1 = x.saturating_sub(1);
            let xp1 = (x + 1).min(wm1);
            let gx = ((p_work[ym1 + xp1] + 2.0 * p_work[y0 + xp1] + p_work[yp1 + xp1])
                - (p_work[ym1 + xm1] + 2.0 * p_work[y0 + xm1] + p_work[yp1 + xm1]))
                * 0.125;
            let gy = ((p_work[yp1 + xm1] + 2.0 * p_work[yp1 + x] + p_work[yp1 + xp1])
                - (p_work[ym1 + xm1] + 2.0 * p_work[ym1 + x] + p_work[ym1 + xp1]))
                * 0.125;
            let idx = y0 + x;
            ix2[idx] = gx * gx;
            iy2[idx] = gy * gy;
            ixy[idx] = gx * gy;
        }
    }

    // 5x5 box average -> Shi-Tomasi minimum eigenvalue
    let mut lam_min = vec![0.0f64; n];
    let k1_25 = 1.0 / 25.0;
    for y in BORDER_MARGIN_PX..(WORK_H - BORDER_MARGIN_PX) {
        for x in BORDER_MARGIN_PX..(WORK_W - BORDER_MARGIN_PX) {
            let mut sxx = 0.0f64;
            let mut syy = 0.0f64;
            let mut sxy = 0.0f64;
            for dy in -2isize..=2 {
                let row = ((y as isize + dy) as usize) * WORK_W;
                for dx in -2isize..=2 {
                    let i = row + ((x as isize + dx) as usize);
                    sxx += ix2[i];
                    syy += iy2[i];
                    sxy += ixy[i];
                }
            }
            sxx *= k1_25;
            syy *= k1_25;
            sxy *= k1_25;
            let diff = sxx - syy;
            let disc = sqrt((diff * diff + 4.0 * sxy * sxy).max(0.0));
            lam_min[y * WORK_W + x] = 0.5 * ((sxx + syy) - disc);
        }
    }

    let tw = (WORK_W as f64) / (TILE_COLS as f64);
    let th = (WORK_H as f64) / (TILE_ROWS as f64);
    let mut per_tile: [Vec<(usize, usize, f64)>; TILE_COUNT] = std::array::from_fn(|_| Vec::new());

    for y in BORDER_MARGIN_PX..(WORK_H - BORDER_MARGIN_PX) {
        let trow = (floor((y as f64) / th) as usize).min(TILE_ROWS - 1);
        for x in BORDER_MARGIN_PX..(WORK_W - BORDER_MARGIN_PX) {
            let idx = y * WORK_W + x;
            if !valid_mask[idx] {
                continue;
            }
            let sc = lam_min[idx];
            if sc < SHI_TOMASI_MIN_LAMBDA {
                continue;
            }
            let mut is_max = true;
            'nbr: for dy in -1isize..=1 {
                let row = ((y as isize + dy) as usize) * WORK_W;
                for dx in -1isize..=1 {
                    if dx == 0 && dy == 0 {
                        continue;
                    }
                    let nb = lam_min[row + ((x as isize + dx) as usize)];
                    if sc < nb {
                        is_max = false;
                        break 'nbr;
                    }
                }
            }
            if is_max {
                let tcol = (floor((x as f64) / tw) as usize).min(TILE_COLS - 1);
                per_tile[trow * TILE_COLS + tcol].push((x, y, sc));
            }
        }
    }

    let mut selected = Vec::with_capacity(TILE_COUNT * MAX_KP_PER_TILE);
    for (tid, cands) in per_tile.iter_mut().enumerate() {
        cands.sort_by(|a, b| {
            b.2.total_cmp(&a.2)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.0.cmp(&b.0))
        });
        let mut accepted: Vec<(i32, i32)> = Vec::with_capacity(MAX_KP_PER_TILE);
        for &(xk, yk, _sc) in cands.iter() {
            let xi = xk as i32;
            let yi = yk as i32;
            if accepted
                .iter()
                .all(|&(ax, ay)| (xi - ax) * (xi - ax) + (yi - ay) * (yi - ay) >= KP_MIN_DIST2_PX)
            {
                accepted.push((xi, yi));
                selected.push(Keypoint {
                    tile_id: tid,
                    x: xk,
                    y: yk,
                });
                if accepted.len() >= MAX_KP_PER_TILE {
                    break;
                }
            }
        }
    }
    selected
}

#[inline]
fn subpixel_1d_quad(v_minus: f64, v_zero: f64, v_plus: f64) -> f64 {
    let denom = 2.0 * (v_minus - 2.0 * v_zero + v_plus);
    if fabs(denom) < 1e-12 {
        return 0.0;
    }
    ((v_minus - v_plus) / denom).clamp(-0.5, 0.5)
}

fn compute_epipolar_axis_at_kp(
    xp: f64,
    yp: f64,
    kp_inv: &[[f64; 3]; 3],
    h0_inv: &[[f64; 3]; 3],
    k_s: &[[f64; 3]; 3],
    r_mat: &[[f64; 3]; 3],
    t_vec: [f64; 3],
) -> ([f64; 2], [f64; 2]) {
    let ray = mat3_mul_vec(kp_inv, [xp, yp, 1.0]);
    let rot_ray = mat3_mul_vec(r_mat, ray);
    let cam_s_1m = [
        rot_ray[0] + t_vec[0],
        rot_ray[1] + t_vec[1],
        rot_ray[2] + t_vec[2],
    ];
    let xs1 = mat3_mul_vec(k_s, cam_s_1m);
    let w = if fabs(xs1[2]) < 1e-12 {
        if xs1[2] < 0.0 {
            -1e-12
        } else {
            1e-12
        }
    } else {
        xs1[2]
    };
    let p_1m = proj_h(h0_inv, xs1[0] / w, xs1[1] / w);
    let dx = p_1m[0] - xp;
    let dy = p_1m[1] - yp;
    let mag = hypot(dx, dy);
    if mag > 1e-9 {
        let ux = dx / mag;
        let uy = dy / mag;
        ([ux, uy], [-uy, ux])
    } else {
        ([1.0, 0.0], [0.0, 1.0])
    }
}

#[derive(Clone, Copy)]
struct PatchGrid<'a> {
    img: &'a [f64],
    valid: Option<&'a [bool]>,
    w: usize,
    h: usize,
}

/// Extracts zero-mean unit-norm patch into `dst` if valid & `std >= min_std`.
fn extract_unit_patch(
    grid: PatchGrid<'_>,
    cx: usize,
    cy: usize,
    r: usize,
    min_std: f64,
    dst: &mut [f64],
) -> bool {
    if cx < r || cy < r || cx + r >= grid.w || cy + r >= grid.h {
        return false;
    }
    let k = 2 * r + 1;
    let n_pix = k * k;
    let mut sum = 0.0f64;
    let mut idx = 0usize;
    for dy in (cy - r)..=(cy + r) {
        let row = dy * grid.w;
        for dx in (cx - r)..=(cx + r) {
            let p_idx = row + dx;
            if let Some(vm) = grid.valid {
                if !vm[p_idx] {
                    return false;
                }
            }
            let v = grid.img[p_idx];
            dst[idx] = v;
            sum += v;
            idx += 1;
        }
    }
    let mean = sum / (n_pix as f64);
    let mut l2_sq = 0.0f64;
    for slot in &mut dst[..n_pix] {
        let c = *slot - mean;
        *slot = c;
        l2_sq += c * c;
    }
    let l2 = sqrt(l2_sq);
    if l2 < min_std * sqrt(n_pix as f64) {
        return false;
    }
    let inv = 1.0 / l2;
    for slot in &mut dst[..n_pix] {
        *slot *= inv;
    }
    true
}

#[inline]
fn dot_unit_patch(
    img: &[f64],
    w: usize,
    cx: usize,
    cy: usize,
    r: usize,
    inv_l2: f64,
    tmpl_unit: &[f64],
) -> f64 {
    let mut dot = 0.0f64;
    let mut t_idx = 0usize;
    for py in (cy - r)..=(cy + r) {
        let row = py * w + (cx - r);
        let k = 2 * r + 1;
        for dx in 0..k {
            dot += img[row + dx] * tmpl_unit[t_idx + dx];
        }
        t_idx += k;
    }
    dot * inv_l2
}

#[derive(Clone, Copy, Debug)]
struct Match {
    tile_id: usize,
    xp: f64,
    yp: f64,
    xs: f64,
    ys: f64,
}

struct StereoMatchGeom<'a> {
    k_p_work: &'a [[f64; 3]; 3],
    k_s: &'a [[f64; 3]; 3],
    r_mat: &'a [[f64; 3]; 3],
    t_vec: [f64; 3],
}

fn match_deterministic_zncc(
    p_work: &[f64],
    s_warped: &[f64],
    valid_mask: &[bool],
    kpts: &[Keypoint],
    geom: &StereoMatchGeom<'_>,
) -> Vec<Match> {
    let k_p_work = geom.k_p_work;
    let k_s = geom.k_s;
    let r_mat = geom.r_mat;
    let t_vec = geom.t_vec;
    if kpts.is_empty() {
        return Vec::new();
    }

    let w1 = WORK_W / 2;
    let h1 = WORK_H / 2;
    let n1 = w1 * h1;
    let mut p_half = vec![0.0f64; n1];
    let mut s_half = vec![0.0f64; n1];
    let mut v_half = vec![false; n1];

    for y1 in 0..h1 {
        let y0 = y1 * 2;
        for x1 in 0..w1 {
            let x0 = x1 * 2;
            let i00 = y0 * WORK_W + x0;
            let i10 = i00 + 1;
            let i01 = i00 + WORK_W;
            let i11 = i01 + 1;
            let idx1 = y1 * w1 + x1;
            p_half[idx1] = 0.25 * (p_work[i00] + p_work[i10] + p_work[i01] + p_work[i11]);
            s_half[idx1] = 0.25 * (s_warped[i00] + s_warped[i10] + s_warped[i01] + s_warped[i11]);
            v_half[idx1] = valid_mask[i00] && valid_mask[i10] && valid_mask[i01] && valid_mask[i11];
        }
    }

    // Precompute Level 1 valid 9x9 patch inv_l2 only (minimal RAM, zero-mean template identity)
    let mut s1_inv_l2 = vec![0.0f64; n1];
    let mut s1_ok = vec![false; n1];
    let min_l2_s1 = L1_CAND_MIN_STD * 9.0; // sqrt(81) = 9.0
    for y in L1_PATCH_R..(h1 - L1_PATCH_R) {
        for x in L1_PATCH_R..(w1 - L1_PATCH_R) {
            let mut all_v = true;
            let mut sum = 0.0f64;
            let mut sum_sq = 0.0f64;
            'check_v: for py in (y - L1_PATCH_R)..=(y + L1_PATCH_R) {
                let row = py * w1;
                for px in (x - L1_PATCH_R)..=(x + L1_PATCH_R) {
                    if !v_half[row + px] {
                        all_v = false;
                        break 'check_v;
                    }
                    let v = s_half[row + px];
                    sum += v;
                    sum_sq += v * v;
                }
            }
            if all_v {
                let l2_sq = (sum_sq - (sum * sum) / 81.0).max(0.0);
                let l2 = sqrt(l2_sq);
                if l2 >= min_l2_s1 {
                    s1_inv_l2[y * w1 + x] = 1.0 / l2;
                    s1_ok[y * w1 + x] = true;
                }
            }
        }
    }

    let Some(kp_inv) = mat3_inv(k_p_work) else {
        return Vec::new();
    };
    let Some(ks_inv) = mat3_inv(k_s) else {
        return Vec::new();
    };
    let h0_inv = mat3_mul(
        k_p_work,
        &mat3_mul(
            &[
                [r_mat[0][0], r_mat[1][0], r_mat[2][0]],
                [r_mat[0][1], r_mat[1][1], r_mat[2][1]],
                [r_mat[0][2], r_mat[1][2], r_mat[2][2]],
            ],
            &ks_inv,
        ),
    );

    let f_work = 0.5 * (k_p_work[0][0] + k_p_work[1][1]);
    let baseline_m = hypot(hypot(t_vec[0], t_vec[1]), t_vec[2]);
    let d_max_half = ((round(0.5 * baseline_m * f_work / 0.10) as i32) + 8).clamp(45, 110);

    let mut stamp = vec![0u32; n1];
    let mut cur_stamp = 0u32;
    let mut cands: Vec<(usize, usize, f64)> = Vec::with_capacity(1024);
    let mut tmpl1 = [0.0f64; 81];
    let mut tmpl0 = [0.0f64; 169];
    let mut tmpl_s0 = [0.0f64; 169];
    let mut tmp_patch0 = [0.0f64; 169];
    let mut matches = Vec::with_capacity(kpts.len());
    let r_outer = L0_SEARCH_R + 1;

    for kp in kpts {
        let xp = kp.x;
        let yp = kp.y;
        let xh = xp / 2;
        let yh = yp / 2;
        if xh < L1_PATCH_R || xh >= w1 - L1_PATCH_R || yh < L1_PATCH_R || yh >= h1 - L1_PATCH_R {
            continue;
        }
        if !extract_unit_patch(
            PatchGrid {
                img: &p_half,
                valid: None,
                w: w1,
                h: h1,
            },
            xh,
            yh,
            L1_PATCH_R,
            L1_TMPL_MIN_STD,
            &mut tmpl1,
        ) {
            continue;
        }
        if !extract_unit_patch(
            PatchGrid {
                img: p_work,
                valid: None,
                w: WORK_W,
                h: WORK_H,
            },
            xp,
            yp,
            L0_PATCH_R,
            L0_TMPL_MIN_STD,
            &mut tmpl0,
        ) {
            continue;
        }

        let (ue, up) =
            compute_epipolar_axis_at_kp(xp as f64, yp as f64, &kp_inv, &h0_inv, k_s, r_mat, t_vec);

        cur_stamp += 1;
        cands.clear();
        let mut best_ncc1 = -2.0f64;
        let mut bx1 = 0usize;
        let mut by1 = 0usize;

        for ge in L1_EPI_NEG_HALF..=d_max_half {
            let fx_e = (xh as f64) + (ge as f64) * ue[0];
            let fy_e = (yh as f64) + (ge as f64) * ue[1];
            for gp in -L1_PERP_HALF..=L1_PERP_HALF {
                let cx = round(fx_e + (gp as f64) * up[0]) as i32;
                let cy = round(fy_e + (gp as f64) * up[1]) as i32;
                if cx < (L1_PATCH_R as i32)
                    || cx >= (w1 - L1_PATCH_R) as i32
                    || cy < (L1_PATCH_R as i32)
                    || cy >= (h1 - L1_PATCH_R) as i32
                {
                    continue;
                }
                let ux = cx as usize;
                let uy = cy as usize;
                let idx1 = uy * w1 + ux;
                if stamp[idx1] == cur_stamp || !s1_ok[idx1] {
                    continue;
                }
                stamp[idx1] = cur_stamp;
                let ncc = dot_unit_patch(&s_half, w1, ux, uy, L1_PATCH_R, s1_inv_l2[idx1], &tmpl1);
                cands.push((ux, uy, ncc));
                if ncc > best_ncc1 {
                    best_ncc1 = ncc;
                    bx1 = ux;
                    by1 = uy;
                }
            }
        }

        if best_ncc1 < L1_MIN_NCC {
            continue;
        }

        let mut second_ncc1 = -2.0f64;
        let mut has_far = false;
        let bx_i = bx1 as i32;
        let by_i = by1 as i32;
        for &(ux, uy, ncc) in &cands {
            let d2 =
                (ux as i32 - bx_i) * (ux as i32 - bx_i) + (uy as i32 - by_i) * (uy as i32 - by_i);
            if d2 >= L1_MARGIN_MIN_DIST2 {
                has_far = true;
                if ncc > second_ncc1 {
                    second_ncc1 = ncc;
                }
            }
        }
        if has_far && (best_ncc1 - second_ncc1) < L1_PEAK_MARGIN {
            continue;
        }

        // Level 0 local 9x9 grid centered at (cx0, cy0) (inner 7x7 + 1px ring for quad subpixel)
        let cx0 = 2 * bx1 + (xp & 1);
        let cy0 = 2 * by1 + (yp & 1);
        let margin0 = L0_PATCH_R + r_outer;
        if cx0 < margin0 || cx0 + margin0 >= WORK_W || cy0 < margin0 || cy0 + margin0 >= WORK_H {
            continue;
        }

        let mut ncc0_grid = [[-2.0f64; 9]; 9];
        let mut ok_s0 = [[false; 9]; 9];
        let mut best_ncc0 = -2.0f64;
        let mut best_ix = 0usize;
        let mut best_iy = 0usize;

        for gy in 0..9usize {
            let sy = cy0 + gy - r_outer;
            for gx in 0..9usize {
                let sx = cx0 + gx - r_outer;
                if extract_unit_patch(
                    PatchGrid {
                        img: s_warped,
                        valid: Some(valid_mask),
                        w: WORK_W,
                        h: WORK_H,
                    },
                    sx,
                    sy,
                    L0_PATCH_R,
                    L0_CAND_MIN_STD,
                    &mut tmp_patch0,
                ) {
                    ok_s0[gy][gx] = true;
                    let mut dot = 0.0f64;
                    for k in 0..169 {
                        dot += tmp_patch0[k] * tmpl0[k];
                    }
                    ncc0_grid[gy][gx] = dot;
                    if (1..=7).contains(&gy) && (1..=7).contains(&gx) && dot > best_ncc0 {
                        best_ncc0 = dot;
                        best_ix = gx - 1;
                        best_iy = gy - 1;
                    }
                }
            }
        }

        if best_ncc0 < L0_MIN_NCC {
            continue;
        }
        let gy_i = best_iy + 1;
        let gx_i = best_ix + 1;
        let sub_x = if ok_s0[gy_i][gx_i - 1] && ok_s0[gy_i][gx_i + 1] {
            subpixel_1d_quad(
                ncc0_grid[gy_i][gx_i - 1],
                best_ncc0,
                ncc0_grid[gy_i][gx_i + 1],
            )
        } else {
            0.0
        };
        let sub_y = if ok_s0[gy_i - 1][gx_i] && ok_s0[gy_i + 1][gx_i] {
            subpixel_1d_quad(
                ncc0_grid[gy_i - 1][gx_i],
                best_ncc0,
                ncc0_grid[gy_i + 1][gx_i],
            )
        } else {
            0.0
        };
        let xs_sub = ((cx0 + best_ix) as f64 - (L0_SEARCH_R as f64)) + sub_x;
        let ys_sub = ((cy0 + best_iy) as f64 - (L0_SEARCH_R as f64)) + sub_y;

        // Reverse bidirectional check: Shadow (round(xs), round(ys)) -> Primary around (xp, yp)
        let rxs_i = round(xs_sub) as i32;
        let rys_i = round(ys_sub) as i32;
        if rxs_i < (L0_PATCH_R as i32) + 1
            || rxs_i >= (WORK_W - L0_PATCH_R - 1) as i32
            || rys_i < (L0_PATCH_R as i32) + 1
            || rys_i >= (WORK_H - L0_PATCH_R - 1) as i32
        {
            continue;
        }
        let rxs = rxs_i as usize;
        let rys = rys_i as usize;
        if !extract_unit_patch(
            PatchGrid {
                img: s_warped,
                valid: Some(valid_mask),
                w: WORK_W,
                h: WORK_H,
            },
            rxs,
            rys,
            L0_PATCH_R,
            L0_CAND_MIN_STD,
            &mut tmpl_s0,
        ) {
            continue;
        }
        if xp < margin0 || xp + margin0 >= WORK_W || yp < margin0 || yp + margin0 >= WORK_H {
            continue;
        }

        let mut rev_grid = [[-2.0f64; 9]; 9];
        let mut ok_rev = [[false; 9]; 9];
        let mut rev_peak = -2.0f64;
        let mut rev_ix = 0usize;
        let mut rev_iy = 0usize;
        for gy in 0..9usize {
            let py = yp + gy - r_outer;
            for gx in 0..9usize {
                let px = xp + gx - r_outer;
                if extract_unit_patch(
                    PatchGrid {
                        img: p_work,
                        valid: None,
                        w: WORK_W,
                        h: WORK_H,
                    },
                    px,
                    py,
                    L0_PATCH_R,
                    L0_TMPL_MIN_STD,
                    &mut tmp_patch0,
                ) {
                    ok_rev[gy][gx] = true;
                    let mut dot = 0.0f64;
                    for k in 0..169 {
                        dot += tmp_patch0[k] * tmpl_s0[k];
                    }
                    rev_grid[gy][gx] = dot;
                    if (1..=7).contains(&gy) && (1..=7).contains(&gx) && dot > rev_peak {
                        rev_peak = dot;
                        rev_ix = gx - 1;
                        rev_iy = gy - 1;
                    }
                }
            }
        }
        if rev_peak < L0_MIN_NCC {
            continue;
        }
        let rgy = rev_iy + 1;
        let rgx = rev_ix + 1;
        let rev_sx = if ok_rev[rgy][rgx - 1] && ok_rev[rgy][rgx + 1] {
            subpixel_1d_quad(rev_grid[rgy][rgx - 1], rev_peak, rev_grid[rgy][rgx + 1])
        } else {
            0.0
        };
        let rev_sy = if ok_rev[rgy - 1][rgx] && ok_rev[rgy + 1][rgx] {
            subpixel_1d_quad(rev_grid[rgy - 1][rgx], rev_peak, rev_grid[rgy + 1][rgx])
        } else {
            0.0
        };
        let xp_rev = ((xp + rev_ix) as f64 - (L0_SEARCH_R as f64)) + rev_sx;
        let yp_rev = ((yp + rev_iy) as f64 - (L0_SEARCH_R as f64)) + rev_sy;
        if hypot(xp_rev - (xp as f64), yp_rev - (yp as f64)) > BIDIR_MAX_ERR_PX {
            continue;
        }

        matches.push(Match {
            tile_id: kp.tile_id,
            xp: xp as f64,
            yp: yp as f64,
            xs: xs_sub,
            ys: ys_sub,
        });
    }

    matches.sort_by(|a, b| {
        a.tile_id
            .cmp(&b.tile_id)
            .then_with(|| a.yp.total_cmp(&b.yp))
            .then_with(|| a.xp.total_cmp(&b.xp))
    });
    matches
}

fn undistort_wide_lut(
    pt_nat: [f64; 2],
    width: usize,
    height: usize,
    inv_lut: &[f32],
    center_ref: (f64, f64),
    ref_w: f64,
    ref_h: f64,
) -> [f64; 2] {
    let fw = width as f64;
    let fh = height as f64;
    let scale = fw / ref_w;
    let crop_y = (ref_h - (ref_w * fh / fw)) * 0.5;
    let cx = center_ref.0 * scale;
    let cy = (center_ref.1 - crop_y) * scale;
    let r_max_ref = hypot(center_ref.0, center_ref.1)
        .max(hypot(ref_w - center_ref.0, center_ref.1))
        .max(hypot(center_ref.0, ref_h - center_ref.1))
        .max(hypot(ref_w - center_ref.0, ref_h - center_ref.1));
    let r_max = (r_max_ref * scale).max(1.0);
    let dx = pt_nat[0] - cx;
    let dy = pt_nat[1] - cy;
    let r = hypot(dx, dy);
    let max_idx = (inv_lut.len() - 1) as f64;
    let pos = (r / r_max).clamp(0.0, 1.0) * max_idx;
    let idx0 = (floor(pos) as usize).min(inv_lut.len() - 2);
    let frac = pos - (idx0 as f64);
    let v0 = f64::from(inv_lut[idx0]);
    let v1 = f64::from(inv_lut[idx0 + 1]);
    let mag = ((1.0 - frac) * v0 + frac * v1).clamp(-0.5, 0.5);
    [cx + dx * (1.0 + mag), cy + dy * (1.0 + mag)]
}

fn non_collinear_quad(pts4: &[[f64; 2]; 4]) -> bool {
    for skip in 0..4 {
        let mut tri = [[0.0f64; 2]; 3];
        let mut ti = 0;
        for (k, &p) in pts4.iter().enumerate() {
            if k != skip {
                tri[ti] = p;
                ti += 1;
            }
        }
        let area2 = fabs(
            (tri[1][0] - tri[0][0]) * (tri[2][1] - tri[0][1])
                - (tri[2][0] - tri[0][0]) * (tri[1][1] - tri[0][1]),
        );
        if area2 < 2.0 * MIN_TRI_AREA_PX2 {
            return false;
        }
    }
    true
}

fn solve_homography_deterministic(src: &[[f64; 2]], dst: &[[f64; 2]]) -> [[f64; 3]; 3] {
    let n = src.len();
    if n < 4 {
        return [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
    }

    let mut q_lists: [Vec<usize>; 4] = std::array::from_fn(|_| Vec::new());
    for (i, p) in src.iter().enumerate() {
        let qx = usize::from(p[0] >= (WORK_W as f64) * 0.5);
        let qy = usize::from(p[1] >= (WORK_H as f64) * 0.5);
        q_lists[qy * 2 + qx].push(i);
    }
    let all_four_nonempty = q_lists.iter().all(|ql| !ql.is_empty());

    let mut state = SEED_STAGE3;
    let mut best_score = f64::INFINITY;
    let mut best_h: Option<[[f64; 3]; 3]> = None;
    let thr2 = RANSAC_H_THRESH_PX * RANSAC_H_THRESH_PX;

    for it in 0..RANSAC_H_ITERS {
        let mut idxs = [0usize; 4];
        let mut got = 0usize;
        if all_four_nonempty && (it % 4 != 3) {
            for q in 0..4 {
                let rnd = splitmix64(&mut state) as usize;
                idxs[q] = q_lists[q][rnd % q_lists[q].len()];
            }
            got = 4;
        } else {
            let mut tries = 0usize;
            while got < 4 && tries < 24 {
                let cand = (splitmix64(&mut state) as usize) % n;
                if !idxs[..got].contains(&cand) {
                    idxs[got] = cand;
                    got += 1;
                }
                tries += 1;
            }
        }
        if got < 4 {
            continue;
        }

        let s4 = [src[idxs[0]], src[idxs[1]], src[idxs[2]], src[idxs[3]]];
        let d4 = [dst[idxs[0]], dst[idxs[1]], dst[idxs[2]], dst[idxs[3]]];
        if !non_collinear_quad(&s4) || !non_collinear_quad(&d4) {
            continue;
        }
        let Some(h_cand) = solve_weighted_dlt_homography(&s4, &d4, None) else {
            continue;
        };

        let mut score = 0.0f64;
        let mut valid_h = true;
        for i in 0..n {
            let w = h_cand[2][0] * src[i][0] + h_cand[2][1] * src[i][1] + h_cand[2][2];
            if fabs(w) < 1e-9 {
                valid_h = false;
                break;
            }
            let px = (h_cand[0][0] * src[i][0] + h_cand[0][1] * src[i][1] + h_cand[0][2]) / w;
            let py = (h_cand[1][0] * src[i][0] + h_cand[1][1] * src[i][1] + h_cand[1][2]) / w;
            let err2 = (px - dst[i][0]) * (px - dst[i][0]) + (py - dst[i][1]) * (py - dst[i][1]);
            score += err2.min(thr2);
        }
        if valid_h && score < best_score {
            best_score = score;
            best_h = Some(h_cand);
        }
    }

    let mut h_cur = match best_h {
        Some(h) => h,
        None => solve_weighted_dlt_homography(src, dst, None).unwrap_or([
            [1.0, 0.0, 0.0],
            [0.0, 1.0, 0.0],
            [0.0, 0.0, 1.0],
        ]),
    };

    let mut inl_src = Vec::with_capacity(n);
    let mut inl_dst = Vec::with_capacity(n);
    let mut inl_w = Vec::with_capacity(n);
    for _ in 0..IRLS_ITERS {
        inl_src.clear();
        inl_dst.clear();
        inl_w.clear();
        for i in 0..n {
            let proj = proj_h(&h_cur, src[i][0], src[i][1]);
            let err = hypot(proj[0] - dst[i][0], proj[1] - dst[i][1]);
            if err <= IRLS_OUTLIER_GATE_PX {
                let t = err / RANSAC_H_THRESH_PX;
                inl_src.push(src[i]);
                inl_dst.push(dst[i]);
                inl_w.push(1.0 / (1.0 + t * t));
            }
        }
        if inl_src.len() < 8 {
            break;
        }
        if let Some(h_next) = solve_weighted_dlt_homography(&inl_src, &inl_dst, Some(&inl_w)) {
            h_cur = h_next;
        }
    }
    h_cur
}

fn empty_rear_result(
    status: CaptureStatus,
    zoom_d10: u8,
    n_matches: u16,
    n_kpts: usize,
    ultrawide_gdc_on: bool,
) -> RearStereoResult {
    let tau = K_SIGMA * REAR_FLOOR_URAD;
    RearStereoResult {
        status,
        ext: RearExtV1 {
            zoom_d10,
            n_matches,
            epi_ok_pct: 0,
            sigma_perp_urad: 0,
            tau_epi_urad: round(tau) as u16,
            p_nonplanar_bp: 0,
            center_p_nonplanar_bp: 0,
            tile_map_6x4: TileMap6x4::default(),
        },
        wide_lut_applied: false,
        ultrawide_gdc_on,
        active_quads: 0,
        obs_tiles: 0,
        n_kpts,
        p_nonplanar: 0.0,
        center_p_nonplanar: 0.0,
        sigma_perp_urad: 0.0,
        tau_epi_urad: tau,
    }
}

/// Executes deterministic Stage 3 Rear stereo analysis on one synchronized Y-plane pair.
pub fn analyze_rear_stereo(input: &RearStereoInput<'_>) -> RearStereoResult {
    // Require hardware GDC only on pairs containing UltraWide (`UW_W`, `W_UW`).
    // `TELE_W` (Telephoto primary + Wide shadow) has no UltraWide lens, so `ultrawide_gdc_on` is `false` honestly.
    let requires_ultrawide_gdc = matches!(input.lens_pair_id, LENS_PAIR_UW_W | LENS_PAIR_W_UW);
    let ultrawide_gdc_on = match input.lens_pair_id {
        LENS_PAIR_UW_W => input.primary_gdc_enabled,
        LENS_PAIR_W_UW => input.shadow_gdc_enabled,
        _ => false,
    };

    if (requires_ultrawide_gdc && !ultrawide_gdc_on)
        || !input.k_p.is_valid()
        || !input.k_s.is_valid()
        || !input.extrinsics.is_valid()
        || !input.wide_distortion_center.0.is_finite()
        || !input.wide_distortion_center.1.is_finite()
        || !input.wide_lut_ref_w.is_finite()
        || input.wide_lut_ref_w < 0.0
        || !input.wide_lut_ref_h.is_finite()
        || input.wide_lut_ref_h < 0.0
        || !input.wide_inverse_lut.iter().all(|v| v.is_finite())
    {
        return empty_rear_result(
            CaptureStatus::CalibrationViolation,
            input.zoom_d10,
            0,
            0,
            ultrawide_gdc_on,
        );
    }
    if !input.primary_y.is_valid()
        || !input.shadow_y.is_valid()
        || input.primary_y.is_all_zero()
        || input.shadow_y.is_all_zero()
    {
        return empty_rear_result(
            CaptureStatus::SensorBlockedOrDropped,
            input.zoom_d10,
            0,
            0,
            ultrawide_gdc_on,
        );
    }

    let pw = input.primary_y.width as f64;
    let ph = input.primary_y.height as f64;
    let scale_x = (WORK_W as f64) / pw;
    let scale_y = (WORK_H as f64) / ph;
    let s_diag = [[scale_x, 0.0, 0.0], [0.0, scale_y, 0.0], [0.0, 0.0, 1.0]];

    let p_work = downsample_area_deterministic(&input.primary_y, WORK_W, WORK_H);
    let k_p = input.k_p.to_matrix();
    let k_s = input.k_s.to_matrix();
    let k_p_work = mat3_mul(&s_diag, &k_p);
    let Some(kp_work_inv) = mat3_inv(&k_p_work) else {
        return empty_rear_result(
            CaptureStatus::CalibrationViolation,
            input.zoom_d10,
            0,
            0,
            ultrawide_gdc_on,
        );
    };
    let h0_work_to_s = mat3_mul(&k_s, &mat3_mul(&input.extrinsics.r_mat, &kp_work_inv));

    let c0 = proj_h(&h0_work_to_s, (WORK_W as f64) * 0.5, (WORK_H as f64) * 0.5);
    let c1 = proj_h(
        &h0_work_to_s,
        (WORK_W as f64) * 0.5 + 1.0,
        (WORK_H as f64) * 0.5,
    );
    let nat_step = hypot(c1[0] - c0[0], c1[1] - c0[1]);
    let passes = if nat_step > 1.35 {
        let target_sigma = (0.45 * nat_step).min(3.5);
        (round(target_sigma * target_sigma) as usize).clamp(1, 12)
    } else {
        0
    };
    let s_prefilt = binomial5_blur(&input.shadow_y, passes);
    let (s_warped, valid_mask) = warp_shadow_deterministic(
        &s_prefilt,
        input.shadow_y.width,
        input.shadow_y.height,
        &h0_work_to_s,
    );

    let kpts = detect_tile_stratified_shi_tomasi(&p_work, &valid_mask);
    let matches = match_deterministic_zncc(
        &p_work,
        &s_warped,
        &valid_mask,
        &kpts,
        &StereoMatchGeom {
            k_p_work: &k_p_work,
            k_s: &k_s,
            r_mat: &input.extrinsics.r_mat,
            t_vec: input.extrinsics.t_meters,
        },
    );

    if matches.len() < N_MIN_REAR {
        return empty_rear_result(
            CaptureStatus::UnobservableLowSignal,
            input.zoom_d10,
            matches.len().min(u16::MAX as usize) as u16,
            kpts.len(),
            ultrawide_gdc_on,
        );
    }

    let apply_lut =
        input.zoom_d10 == 10 && !input.primary_gdc_enabled && input.wide_inverse_lut.len() >= 2;
    let ref_w = if input.wide_lut_ref_w > 0.0 {
        input.wide_lut_ref_w
    } else {
        4032.0
    };
    let ref_h = if input.wide_lut_ref_h > 0.0 {
        input.wide_lut_ref_h
    } else {
        3024.0
    };

    let n = matches.len();
    let mut pts_p_work_fit = Vec::with_capacity(n);
    let mut pts_w_work = Vec::with_capacity(n);
    let mut pts_p_nat = Vec::with_capacity(n);
    let mut pts_s_nat = Vec::with_capacity(n);

    for m in &matches {
        let p_nat_raw = [m.xp / scale_x, m.yp / scale_y];
        let p_nat = if apply_lut {
            undistort_wide_lut(
                p_nat_raw,
                input.primary_y.width,
                input.primary_y.height,
                input.wide_inverse_lut,
                input.wide_distortion_center,
                ref_w,
                ref_h,
            )
        } else {
            p_nat_raw
        };
        pts_p_nat.push(p_nat);
        pts_p_work_fit.push([p_nat[0] * scale_x, p_nat[1] * scale_y]);
        pts_w_work.push([m.xs, m.ys]);
        pts_s_nat.push(proj_h(&h0_work_to_s, m.xs, m.ys));
    }

    let h_plane = solve_homography_deterministic(&pts_p_work_fit, &pts_w_work);
    let h_nat = mat3_mul(&h0_work_to_s, &mat3_mul(&h_plane, &s_diag));

    let f_s_px = 0.5 * (input.k_s.fx + input.k_s.fy);
    let es = mat3_mul_vec(&k_s, input.extrinsics.t_meters);

    let mut r_epi_signed = vec![0.0f64; n];
    let mut r_perp_abs = vec![0.0f64; n];
    for i in 0..n {
        let pred = proj_h(&h_nat, pts_p_nat[i][0], pts_p_nat[i][1]);
        let drx = pts_s_nat[i][0] - pred[0];
        let dry = pts_s_nat[i][1] - pred[1];
        let dx_e = es[0] - pts_s_nat[i][0] * es[2];
        let dy_e = es[1] - pts_s_nat[i][1] * es[2];
        let norm_e = hypot(dx_e, dy_e);
        let (ux, uy) = if norm_e > 1e-12 {
            (dx_e / norm_e, dy_e / norm_e)
        } else {
            (1.0, 0.0)
        };
        let px = -uy;
        let py = ux;
        r_epi_signed[i] = (drx * ux + dry * uy) * (1e6 / f_s_px);
        r_perp_abs[i] = fabs(drx * px + dry * py) * (1e6 / f_s_px);
    }

    let mut perp_sorted = r_perp_abs.clone();
    let sigma_perp = 1.4826 * median_inplace(&mut perp_sorted);
    let tau_epi = K_SIGMA * sigma_perp.max(REAR_FLOOR_URAD);

    let mut epi_ok = vec![false; n];
    let mut n_epi_ok = 0usize;
    let mut quad_counts = [0usize; 4];
    for i in 0..n {
        if r_perp_abs[i] <= tau_epi {
            epi_ok[i] = true;
            n_epi_ok += 1;
            let qx = usize::from(matches[i].xp >= (WORK_W as f64) * 0.5);
            let qy = usize::from(matches[i].yp >= (WORK_H as f64) * 0.5);
            quad_counts[qy * 2 + qx] += 1;
        }
    }
    let epi_ok_pct = round(100.0 * (n_epi_ok as f64) / (n as f64)).clamp(0.0, 100.0) as u8;
    let active_quads = quad_counts.iter().filter(|&&c| c >= 3).count() as u8;

    let mut tile_states = [TileState::Unobservable; TILE_COUNT];
    let mut obs_tiles = 0u8;
    let mut center_tot = 0usize;
    let mut center_out = 0usize;
    let mut tile_res: Vec<f64> = Vec::with_capacity(64);

    for (tid, tile_slot) in tile_states.iter_mut().enumerate() {
        let row = tid / TILE_COLS;
        let col = tid % TILE_COLS;
        let is_ctr = (row == 1 || row == 2) && (1..=4).contains(&col);
        tile_res.clear();
        let mut tile_out = 0usize;
        for i in 0..n {
            if epi_ok[i] && matches[i].tile_id == tid {
                let val = r_epi_signed[i];
                tile_res.push(val);
                if fabs(val) > tau_epi {
                    tile_out += 1;
                }
                if is_ctr {
                    center_tot += 1;
                    if fabs(val) > tau_epi {
                        center_out += 1;
                    }
                }
            }
        }
        if tile_res.len() < MIN_TILE_REAR_MATCHES {
            *tile_slot = TileState::Unobservable;
        } else {
            obs_tiles += 1;
            let tp = (tile_out as f64) / (tile_res.len() as f64);
            let ms = median_inplace(&mut tile_res) / tau_epi;
            if tp >= TILE_NONPLANAR_THRESHOLD || fabs(ms) >= 1.0 {
                *tile_slot = TileState::DepthStep;
            } else {
                *tile_slot = TileState::Planar;
            }
        }
    }

    let tile_map = TileMap6x4::pack(&tile_states);
    let observable = n_epi_ok >= N_MIN_REAR
        && (active_quads as usize) >= MIN_ACTIVE_QUADS_REAR
        && obs_tiles >= MIN_OBS_TILES_REAR
        && epi_ok_pct >= MIN_EPI_OK_PCT;

    let (status, p_nonplanar, center_p_nonplanar) = if !observable {
        (CaptureStatus::UnobservableLowSignal, 0.0, 0.0)
    } else {
        let mut glb_out = 0usize;
        for i in 0..n {
            if epi_ok[i] && fabs(r_epi_signed[i]) > tau_epi {
                glb_out += 1;
            }
        }
        let glb_p = (glb_out as f64) / (n_epi_ok as f64);
        let ctr_p = if center_tot >= 8 {
            (center_out as f64) / (center_tot as f64)
        } else {
            0.0
        };
        (CaptureStatus::Valid, glb_p, ctr_p)
    };

    let ext = RearExtV1 {
        zoom_d10: input.zoom_d10,
        n_matches: n.min(u16::MAX as usize) as u16,
        epi_ok_pct,
        sigma_perp_urad: (round(sigma_perp).clamp(0.0, u16::MAX as f64)) as u16,
        tau_epi_urad: (round(tau_epi).clamp(0.0, u16::MAX as f64)) as u16,
        p_nonplanar_bp: (round(p_nonplanar * 10_000.0).clamp(0.0, 10_000.0)) as u16,
        center_p_nonplanar_bp: (round(center_p_nonplanar * 10_000.0).clamp(0.0, 10_000.0)) as u16,
        tile_map_6x4: tile_map,
    };

    RearStereoResult {
        status,
        ext,
        wide_lut_applied: apply_lut,
        ultrawide_gdc_on,
        active_quads,
        obs_tiles,
        n_kpts: kpts.len(),
        p_nonplanar,
        center_p_nonplanar,
        sigma_perp_urad: sigma_perp,
        tau_epi_urad: tau_epi,
    }
}
