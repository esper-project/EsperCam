//! Deterministic cross-platform IEEE-754 `f64` math primitives using `libm`.
//!
//! Guarantees identical bit-for-bit results across `x86_64`, `aarch64`, iOS, and Linux
//! without OS `libm` divergence or unsafe code.

use libm::{fabs, hypot, sqrt};

/// Fixed deterministic SplitMix64 seed (`"ESPER_H0"`).
pub const SEED_STAGE3: u64 = 0x4553_5045_525F_4830;

/// Single SplitMix64 PRNG step.
#[inline]
pub fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[inline]
pub fn mat3_mul(a: &[[f64; 3]; 3], b: &[[f64; 3]; 3]) -> [[f64; 3]; 3] {
    let mut out = [[0.0f64; 3]; 3];
    for r in 0..3 {
        for c in 0..3 {
            out[r][c] = a[r][0] * b[0][c] + a[r][1] * b[1][c] + a[r][2] * b[2][c];
        }
    }
    out
}

#[inline]
pub fn mat3_mul_vec(m: &[[f64; 3]; 3], v: [f64; 3]) -> [f64; 3] {
    [
        m[0][0] * v[0] + m[0][1] * v[1] + m[0][2] * v[2],
        m[1][0] * v[0] + m[1][1] * v[1] + m[1][2] * v[2],
        m[2][0] * v[0] + m[2][1] * v[1] + m[2][2] * v[2],
    ]
}

#[inline]
pub fn mat3_inv(m: &[[f64; 3]; 3]) -> Option<[[f64; 3]; 3]> {
    let c00 = m[1][1] * m[2][2] - m[1][2] * m[2][1];
    let c01 = m[1][2] * m[2][0] - m[1][0] * m[2][2];
    let c02 = m[1][0] * m[2][1] - m[1][1] * m[2][0];
    let det = m[0][0] * c00 + m[0][1] * c01 + m[0][2] * c02;
    if !det.is_finite() || fabs(det) < 1e-18 {
        return None;
    }
    let inv_d = 1.0 / det;
    let c10 = m[0][2] * m[2][1] - m[0][1] * m[2][2];
    let c11 = m[0][0] * m[2][2] - m[0][2] * m[2][0];
    let c12 = m[0][1] * m[2][0] - m[0][0] * m[2][1];
    let c20 = m[0][1] * m[1][2] - m[0][2] * m[1][1];
    let c21 = m[0][2] * m[1][0] - m[0][0] * m[1][2];
    let c22 = m[0][0] * m[1][1] - m[0][1] * m[1][0];
    Some([
        [c00 * inv_d, c10 * inv_d, c20 * inv_d],
        [c01 * inv_d, c11 * inv_d, c21 * inv_d],
        [c02 * inv_d, c12 * inv_d, c22 * inv_d],
    ])
}

#[inline]
pub fn proj_h(h: &[[f64; 3]; 3], x: f64, y: f64) -> [f64; 2] {
    let p = mat3_mul_vec(h, [x, y, 1.0]);
    let w = if fabs(p[2]) < 1e-12 {
        if p[2] < 0.0 {
            -1e-12
        } else {
            1e-12
        }
    } else {
        p[2]
    };
    [p[0] / w, p[1] / w]
}

#[inline]
pub fn median_inplace(vals: &mut [f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(f64::total_cmp);
    let n = vals.len();
    if n % 2 == 1 {
        vals[n / 2]
    } else {
        0.5 * (vals[n / 2 - 1] + vals[n / 2])
    }
}

/// Deterministic cyclic Jacobi eigensolver returning the eigenvector corresponding
/// to the smallest eigenvalue of a symmetric `N x N` positive semidefinite matrix.
fn jacobi_smallest_eigenvector<const N: usize>(mat: &[[f64; N]; N]) -> Option<[f64; N]> {
    let mut a = *mat;
    let mut v = [[0.0f64; N]; N];
    for (i, row) in v.iter_mut().enumerate() {
        row[i] = 1.0;
    }

    for _sweep in 0..48 {
        let mut max_off = 0.0f64;
        for (p, row) in a.iter().enumerate() {
            for &apq_raw in &row[(p + 1)..] {
                let apq = fabs(apq_raw);
                if apq > max_off {
                    max_off = apq;
                }
            }
        }
        if max_off < 1e-15 {
            break;
        }
        for p in 0..N {
            for q in (p + 1)..N {
                let g = a[p][q];
                if fabs(g) <= 1e-18 {
                    continue;
                }
                let app = a[p][p];
                let aqq = a[q][q];
                let tau = (aqq - app) / (2.0 * g);
                let t = if tau >= 0.0 {
                    1.0 / (tau + hypot(1.0, tau))
                } else {
                    -1.0 / (-tau + hypot(1.0, tau))
                };
                let c = 1.0 / sqrt(1.0 + t * t);
                let s = t * c;

                a[p][p] = app - t * g;
                a[q][q] = aqq + t * g;
                a[p][q] = 0.0;
                a[q][p] = 0.0;

                for k in 0..N {
                    if k != p && k != q {
                        let akp = a[k][p];
                        let akq = a[k][q];
                        let nkp = c * akp - s * akq;
                        let nkq = s * akp + c * akq;
                        a[k][p] = nkp;
                        a[p][k] = nkp;
                        a[k][q] = nkq;
                        a[q][k] = nkq;
                    }
                    let vkp = v[k][p];
                    let vkq = v[k][q];
                    v[k][p] = c * vkp - s * vkq;
                    v[k][q] = s * vkp + c * vkq;
                }
            }
        }
    }

    let mut min_idx = 0usize;
    let mut min_val = a[0][0];
    for (i, row) in a.iter().enumerate().skip(1) {
        if row[i] < min_val {
            min_val = row[i];
            min_idx = i;
        }
    }
    let mut out = [0.0f64; N];
    let mut norm2 = 0.0f64;
    for (i, slot) in out.iter_mut().enumerate() {
        let val = v[i][min_idx];
        if !val.is_finite() {
            return None;
        }
        *slot = val;
        norm2 += val * val;
    }
    if norm2 <= 1e-24 {
        return None;
    }
    let inv_n = 1.0 / sqrt(norm2);
    for slot in &mut out {
        *slot *= inv_n;
    }
    Some(out)
}

#[inline]
pub fn smallest_eigenvector_9x9(mat: &[[f64; 9]; 9]) -> Option<[f64; 9]> {
    jacobi_smallest_eigenvector(mat)
}

#[inline]
pub fn smallest_eigenvector_3x3(mat: &[[f64; 3]; 3]) -> Option<[f64; 3]> {
    jacobi_smallest_eigenvector(mat)
}

/// Computes weighted Hartley 2D isotropic normalization matrix `T`.
fn norm_matrix_2d(pts: &[[f64; 2]], weights: &[f64]) -> Option<[[f64; 3]; 3]> {
    let mut w_sum = 0.0f64;
    let mut mx = 0.0f64;
    let mut my = 0.0f64;
    for (p, &w) in pts.iter().zip(weights.iter()) {
        w_sum += w;
        mx += w * p[0];
        my += w * p[1];
    }
    if w_sum <= 1e-12 {
        return None;
    }
    mx /= w_sum;
    my /= w_sum;

    let mut mean_d = 0.0f64;
    for (p, &w) in pts.iter().zip(weights.iter()) {
        mean_d += w * hypot(p[0] - mx, p[1] - my);
    }
    mean_d /= w_sum;
    if mean_d <= 1e-9 {
        return None;
    }
    let s = sqrt(2.0) / mean_d;
    Some([[s, 0.0, -s * mx], [0.0, s, -s * my], [0.0, 0.0, 1.0]])
}

/// Solves weighted Normalized DLT homography `dst ~ H * src` via `9x9` symmetric Jacobi.
pub fn solve_weighted_dlt_homography(
    src: &[[f64; 2]],
    dst: &[[f64; 2]],
    weights: Option<&[f64]>,
) -> Option<[[f64; 3]; 3]> {
    let n = src.len();
    if n < 4 || dst.len() != n {
        return None;
    }
    let default_w;
    let w: &[f64] = match weights {
        Some(ws) if ws.len() == n => ws,
        Some(_) => return None,
        None => {
            default_w = vec![1.0f64; n];
            &default_w
        }
    };

    let ta = norm_matrix_2d(src, w)?;
    let tb = norm_matrix_2d(dst, w)?;
    let tb_inv = mat3_inv(&tb)?;

    let mut mtm = [[0.0f64; 9]; 9];
    for i in 0..n {
        let wi = if w[i] > 0.0 { w[i] } else { 0.0 };
        if wi <= 0.0 {
            continue;
        }
        let ap = proj_h(&ta, src[i][0], src[i][1]);
        let bp = proj_h(&tb, dst[i][0], dst[i][1]);
        let (x, y) = (ap[0], ap[1]);
        let (u, v) = (bp[0], bp[1]);

        let row0 = [-x, -y, -1.0, 0.0, 0.0, 0.0, u * x, u * y, u];
        let row1 = [0.0, 0.0, 0.0, -x, -y, -1.0, v * x, v * y, v];
        for r in 0..9 {
            for c in 0..9 {
                mtm[r][c] += wi * (row0[r] * row0[c] + row1[r] * row1[c]);
            }
        }
    }

    let eig = smallest_eigenvector_9x9(&mtm)?;
    let h_norm = [
        [eig[0], eig[1], eig[2]],
        [eig[3], eig[4], eig[5]],
        [eig[6], eig[7], eig[8]],
    ];
    let mut h_mat = mat3_mul(&tb_inv, &mat3_mul(&h_norm, &ta));
    if fabs(h_mat[2][2]) < 1e-12 {
        return None;
    }
    let scale = 1.0 / h_mat[2][2];
    for row in &mut h_mat {
        for val in row.iter_mut() {
            *val *= scale;
            if !val.is_finite() {
                return None;
            }
        }
    }
    let det2 = h_mat[0][0] * h_mat[1][1] - h_mat[0][1] * h_mat[1][0];
    if fabs(det2) < 1e-4 {
        return None;
    }
    Some(h_mat)
}
