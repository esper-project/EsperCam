"""Stage 3: Deterministic, Rust-portable (zero SIFT / zero MAGSAC / zero library RNG) pipeline."""

from __future__ import annotations

import csv
import html
import json
import math
import time
from collections import Counter
from pathlib import Path
from typing import Any

import cv2
import numpy as np
from numpy.lib.stride_tricks import sliding_window_view

from loader import FrontBundle, RearBundle, discover_bundles
from stage0_oracle import (
    _compute_roc,
    _proj_h,
    _sampson_epipolar_dist,
    _shadow_epipolar_axes,
    _skew,
)
from stage2_holistic import (
    ALL_ROOTS,
    FRONT_FLOOR_MM,
    K_SIGMA,
    MIN_OBS_TILES_REAR,
    MIN_TILE_FRONT_PIXELS,
    MIN_TILE_REAR_MATCHES,
    N_MIN_REAR,
    P_HIGH,
    P_LOW,
    REAR_FLOOR_URAD,
    TILE_COLS,
    TILE_NONPLANAR_THRESHOLD,
    TILE_ROWS,
    VALID_PCT_MIN_FRONT,
    WORK_H,
    WORK_W,
    _bucket_front,
    _bucket_rear,
    _load_wide_inverse_lut,
    _resolve_roots,
    _render_front_tile_png,
    _render_rear_tile_png,
    _verdict_from_fraction,
    undistort_pts_wide_lut,
)

SEED_STAGE3 = 0x45535045525F4830  # "ESPER_H0"

# Deterministic Shi-Tomasi + ZNCC parameters
BORDER_MARGIN_PX = 16
VALID_ERODE_RADIUS = 18
SHI_TOMASI_MIN_LAMBDA = 40.0
MAX_KP_PER_TILE = 25
KP_MIN_DIST_PX = 10

L1_PATCH_R = 4          # 9x9 patch at 480x270
L1_EPI_NEG_HALF = -6
L1_PERP_HALF = 5
L1_TMPL_MIN_STD = 6.0
L1_CAND_MIN_STD = 3.0
L1_MIN_NCC = 0.72
L1_PEAK_MARGIN = 0.04
L1_MARGIN_MIN_DIST2 = 9  # distance >= 3 px in half-res

L0_PATCH_R = 6          # 13x13 patch at 960x540
L0_SEARCH_R = 3         # 7x7 search window around 2x L1 offset
L0_TMPL_MIN_STD = 6.0
L0_CAND_MIN_STD = 3.0
L0_MIN_NCC = 0.80
BIDIR_MAX_ERR_PX = 1.0

RANSAC_H_ITERS = 300
RANSAC_H_THRESH_PX = 2.0
MIN_TRI_AREA_PX2 = 200.0
IRLS_ITERS = 5
IRLS_OUTLIER_GATE_PX = 6.0


def _splitmix64(state: int) -> tuple[int, int]:
    """Deterministic 64-bit SplitMix64 step (exact integer port to Rust)."""
    state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    z = z ^ (z >> 31)
    return state, z


def _downsample_area_deterministic(img: np.ndarray, out_w: int, out_h: int) -> np.ndarray:
    """Deterministic area downsample (exact integer box mean when divisible)."""
    h, w = img.shape
    if w == out_w and h == out_h:
        return img.astype(np.float64, copy=True)
    if w % out_w == 0 and h % out_h == 0:
        sx = w // out_w
        sy = h // out_h
        blk = img.reshape(out_h, sy, out_w, sx).astype(np.float64)
        return blk.mean(axis=(1, 3))
    return cv2.resize(img, (out_w, out_h), interpolation=cv2.INTER_AREA).astype(np.float64)


def _binomial5_blur(img: np.ndarray, passes: int) -> np.ndarray:
    """Applies `passes` iterations of separable [1, 4, 6, 4, 1]/16 binomial blur."""
    out = img.astype(np.float64, copy=True)
    for _ in range(passes):
        px = np.pad(out, ((0, 0), (2, 2)), mode="edge")
        hx = (px[:, 0:-4] + 4.0 * px[:, 1:-3] + 6.0 * px[:, 2:-2] + 4.0 * px[:, 3:-1] + px[:, 4:]) * (1.0 / 16.0)
        py = np.pad(hx, ((2, 2), (0, 0)), mode="edge")
        out = (py[0:-4, :] + 4.0 * py[1:-3, :] + 6.0 * py[2:-2, :] + 4.0 * py[3:-1, :] + py[4:, :]) * (1.0 / 16.0)
    return out


def _warp_shadow_deterministic(
    s_prefilt: np.ndarray, h0_work_to_s: np.ndarray, out_w: int, out_h: int
) -> tuple[np.ndarray, np.ndarray]:
    """Deterministic projective bilinear warp + eroded valid mask (pure NumPy)."""
    sh, sw = s_prefilt.shape
    xs = np.arange(out_w, dtype=np.float64)
    ys = np.arange(out_h, dtype=np.float64)
    gx, gy = np.meshgrid(xs, ys)

    denom = h0_work_to_s[2, 0] * gx + h0_work_to_s[2, 1] * gy + h0_work_to_s[2, 2]
    safe_d = np.where(np.abs(denom) < 1e-12, 1e-12, denom)
    sx = (h0_work_to_s[0, 0] * gx + h0_work_to_s[0, 1] * gy + h0_work_to_s[0, 2]) / safe_d
    sy = (h0_work_to_s[1, 0] * gx + h0_work_to_s[1, 1] * gy + h0_work_to_s[1, 2]) / safe_d

    in_bounds = (denom > 1e-9) & (sx >= 0.0) & (sx <= sw - 1.000001) & (sy >= 0.0) & (sy <= sh - 1.000001)
    sx_c = np.clip(sx, 0.0, sw - 1.000001)
    sy_c = np.clip(sy, 0.0, sh - 1.000001)
    x0 = np.floor(sx_c).astype(np.int32)
    y0 = np.floor(sy_c).astype(np.int32)
    fx = sx_c - x0
    fy = sy_c - y0

    v00 = s_prefilt[y0, x0]
    v10 = s_prefilt[y0, x0 + 1]
    v01 = s_prefilt[y0 + 1, x0]
    v11 = s_prefilt[y0 + 1, x0 + 1]
    interp = (
        (1.0 - fx) * (1.0 - fy) * v00
        + fx * (1.0 - fy) * v10
        + (1.0 - fx) * fy * v01
        + fx * fy * v11
    )
    s_warped = np.where(in_bounds, interp, 0.0)

    # Pure deterministic separable box erosion by VALID_ERODE_RADIUS (18 px)
    r = VALID_ERODE_RADIUS
    k = 2 * r + 1
    mask_u8 = in_bounds.astype(np.int32)
    pad_m = np.pad(mask_u8, ((r, r), (r, r)), mode="constant", constant_values=0)
    # Row-wise integral
    cs_x = np.cumsum(pad_m, axis=1)
    cs_x = np.hstack([np.zeros((pad_m.shape[0], 1), dtype=np.int32), cs_x])
    row_sums = cs_x[:, k:] - cs_x[:, :-k]
    # Col-wise integral
    cs_y = np.cumsum(row_sums, axis=0)
    cs_y = np.vstack([np.zeros((1, row_sums.shape[1]), dtype=np.int32), cs_y])
    win_sums = cs_y[k:, :] - cs_y[:-k, :]
    valid_mask = win_sums == (k * k)
    return s_warped, valid_mask


def _box_sum_5x5(arr: np.ndarray) -> np.ndarray:
    """Exact 5x5 box sum via replicate padding."""
    p = np.pad(arr, ((2, 2), (2, 2)), mode="edge")
    return (
        p[0:-4, 0:-4] + p[0:-4, 1:-3] + p[0:-4, 2:-2] + p[0:-4, 3:-1] + p[0:-4, 4:]
        + p[1:-3, 0:-4] + p[1:-3, 1:-3] + p[1:-3, 2:-2] + p[1:-3, 3:-1] + p[1:-3, 4:]
        + p[2:-2, 0:-4] + p[2:-2, 1:-3] + p[2:-2, 2:-2] + p[2:-2, 3:-1] + p[2:-2, 4:]
        + p[3:-1, 0:-4] + p[3:-1, 1:-3] + p[3:-1, 2:-2] + p[3:-1, 3:-1] + p[3:-1, 4:]
        + p[4:, 0:-4] + p[4:, 1:-3] + p[4:, 2:-2] + p[4:, 3:-1] + p[4:, 4:]
    )


def _detect_tile_stratified_shi_tomasi(
    p_work: np.ndarray, valid_mask: np.ndarray
) -> list[tuple[int, int, int, float]]:
    """Detects tile-stratified 3x3 local maxima of Shi-Tomasi lambda_min."""
    h, w = p_work.shape
    pp = np.pad(p_work, ((1, 1), (1, 1)), mode="edge")
    ix = (
        (pp[0:-2, 2:] + 2.0 * pp[1:-1, 2:] + pp[2:, 2:])
        - (pp[0:-2, 0:-2] + 2.0 * pp[1:-1, 0:-2] + pp[2:, 0:-2])
    )
    iy = (
        (pp[2:, 0:-2] + 2.0 * pp[2:, 1:-1] + pp[2:, 2:])
        - (pp[0:-2, 0:-2] + 2.0 * pp[0:-2, 1:-1] + pp[0:-2, 2:])
    )
    # Normalize 3x3 Sobel response by 8 before squaring
    ix *= 0.125
    iy *= 0.125

    sxx = _box_sum_5x5(ix * ix) / 25.0
    syy = _box_sum_5x5(iy * iy) / 25.0
    sxy = _box_sum_5x5(ix * iy) / 25.0

    disc = np.sqrt(np.maximum((sxx - syy) ** 2 + 4.0 * (sxy * sxy), 0.0))
    lam_min = 0.5 * ((sxx + syy) - disc)

    # 3x3 local maximum + border & valid mask checks
    lp = np.pad(lam_min, ((1, 1), (1, 1)), mode="constant", constant_values=-1.0)
    is_max = np.ones((h, w), dtype=bool)
    for dy in (-1, 0, 1):
        for dx in (-1, 0, 1):
            if dx == 0 and dy == 0:
                continue
            nb = lp[1 + dy : 1 + dy + h, 1 + dx : 1 + dx + w]
            is_max &= lam_min >= nb

    in_interior = np.zeros((h, w), dtype=bool)
    in_interior[BORDER_MARGIN_PX : h - BORDER_MARGIN_PX, BORDER_MARGIN_PX : w - BORDER_MARGIN_PX] = True
    cand_mask = is_max & in_interior & valid_mask & (lam_min >= SHI_TOMASI_MIN_LAMBDA)

    tw = w / float(TILE_COLS)
    th = h / float(TILE_ROWS)
    selected: list[tuple[int, int, int, float]] = []
    min_d2 = KP_MIN_DIST_PX * KP_MIN_DIST_PX

    ys_all, xs_all = np.nonzero(cand_mask)
    if ys_all.size == 0:
        return selected

    scores_all = lam_min[ys_all, xs_all]
    tcols = np.minimum((xs_all.astype(np.float64) / tw).astype(np.int32), TILE_COLS - 1)
    trows = np.minimum((ys_all.astype(np.float64) / th).astype(np.int32), TILE_ROWS - 1)
    tids = trows * TILE_COLS + tcols

    for tid in range(TILE_ROWS * TILE_COLS):
        idx = np.nonzero(tids == tid)[0]
        if idx.size == 0:
            continue
        # Deterministic sort by (-score, y, x)
        order = sorted(
            idx.tolist(),
            key=lambda k: (-float(scores_all[k]), int(ys_all[k]), int(xs_all[k])),
        )
        tile_pts: list[tuple[int, int, float]] = []
        for k in order:
            xk = int(xs_all[k])
            yk = int(ys_all[k])
            if all((xk - px) * (xk - px) + (yk - py) * (yk - py) >= min_d2 for px, py, _ in tile_pts):
                tile_pts.append((xk, yk, float(scores_all[k])))
                selected.append((tid, xk, yk, float(scores_all[k])))
                if len(tile_pts) >= MAX_KP_PER_TILE:
                    break
    return selected


def _precompute_norm_patches(
    img: np.ndarray, valid_mask: np.ndarray, radius: int, min_std: float
) -> tuple[np.ndarray, np.ndarray]:
    """Precomputes unit-norm zero-mean patches (H, W, K^2) and validity (H, W)."""
    h, w = img.shape
    k = 2 * radius + 1
    n_pix = k * k
    pad_img = np.pad(img, ((radius, radius), (radius, radius)), mode="constant", constant_values=0.0)
    win = sliding_window_view(pad_img, (k, k)).reshape(h, w, n_pix)

    pad_v = np.pad(valid_mask, ((radius, radius), (radius, radius)), mode="constant", constant_values=False)
    win_v = sliding_window_view(pad_v, (k, k)).reshape(h, w, n_pix)
    all_v = np.all(win_v, axis=2)

    mean = np.mean(win, axis=2, keepdims=True)
    centered = win - mean
    l2 = np.sqrt(np.sum(centered * centered, axis=2))
    ok = all_v & (l2 >= (min_std * math.sqrt(float(n_pix))))
    denom = np.where(ok, l2, 1.0)[..., None]
    normed = np.where(ok[..., None], centered / denom, 0.0)
    return normed, ok


def _compute_epipolar_axes_work(
    pts_work: np.ndarray, k_p_work: np.ndarray, k_s: np.ndarray, r_mat: np.ndarray, t_vec: np.ndarray
) -> tuple[np.ndarray, np.ndarray]:
    """Computes local unit epipolar and orthogonal vectors in work coordinates at each keypoint."""
    kp_inv = np.linalg.inv(k_p_work)
    h0_inv = k_p_work @ r_mat.T @ np.linalg.inv(k_s)
    ones = np.ones((pts_work.shape[0], 1), dtype=np.float64)
    rays = np.hstack([pts_work, ones]) @ kp_inv.T
    cam_s_1m = rays @ r_mat.T + t_vec[None, :]
    x_s_1m = cam_s_1m @ k_s.T
    s_1m = x_s_1m[:, :2] / np.where(np.abs(x_s_1m[:, 2:3]) < 1e-12, 1e-12, x_s_1m[:, 2:3])
    p_1m_work = _proj_h(h0_inv, s_1m)

    d = p_1m_work - pts_work
    mag = np.hypot(d[:, 0], d[:, 1])
    valid_d = mag > 1e-9
    ux = np.where(valid_d, d[:, 0] / np.where(valid_d, mag, 1.0), 1.0)
    uy = np.where(valid_d, d[:, 1] / np.where(valid_d, mag, 1.0), 0.0)
    u_epi = np.stack([ux, uy], axis=1)
    u_perp = np.stack([-uy, ux], axis=1)
    return u_epi, u_perp


def _subpixel_1d_quad(v_minus: float, v_zero: float, v_plus: float) -> float:
    denom = 2.0 * (v_minus - 2.0 * v_zero + v_plus)
    if abs(denom) < 1e-12:
        return 0.0
    delta = (v_minus - v_plus) / denom
    return float(max(-0.5, min(0.5, delta)))


def _local_zncc_grid(
    img: np.ndarray,
    valid: np.ndarray,
    cx: int,
    cy: int,
    patch_r: int,
    outer_r: int,
    min_std: float,
    tmpl_norm: np.ndarray,
) -> tuple[np.ndarray, np.ndarray]:
    """Computes normalized cross-correlation grid (2*outer_r+1, 2*outer_r+1) on a tiny slice."""
    k = 2 * patch_r + 1
    n_pix = k * k
    half = patch_r + outer_r
    tile = img[cy - half : cy + half + 1, cx - half : cx + half + 1]
    tile_v = valid[cy - half : cy + half + 1, cx - half : cx + half + 1]
    win = sliding_window_view(tile, (k, k)).reshape(2 * outer_r + 1, 2 * outer_r + 1, n_pix)
    win_v = sliding_window_view(tile_v, (k, k)).reshape(2 * outer_r + 1, 2 * outer_r + 1, n_pix)
    all_v = np.all(win_v, axis=2)
    centered = win - np.mean(win, axis=2, keepdims=True)
    l2 = np.sqrt(np.sum(centered * centered, axis=2))
    ok = all_v & (l2 >= (min_std * math.sqrt(float(n_pix))))
    denom = np.where(ok, l2, 1.0)[..., None]
    ncc = np.sum(centered / denom * tmpl_norm[None, None, :], axis=2)
    return np.where(ok, ncc, -2.0), ok


def _extract_unit_patch(
    img: np.ndarray, valid: np.ndarray, cx: int, cy: int, patch_r: int, min_std: float
) -> tuple[np.ndarray | None, bool]:
    """Extracts one zero-mean unit-L2 patch at (cx, cy)."""
    h, w = img.shape
    if not (patch_r <= cx < w - patch_r and patch_r <= cy < h - patch_r):
        return None, False
    pv = valid[cy - patch_r : cy + patch_r + 1, cx - patch_r : cx + patch_r + 1]
    if not np.all(pv):
        return None, False
    p = img[cy - patch_r : cy + patch_r + 1, cx - patch_r : cx + patch_r + 1].ravel()
    centered = p - float(np.mean(p))
    l2 = float(np.linalg.norm(centered))
    if l2 < min_std * math.sqrt(float(p.size)):
        return None, False
    return centered / l2, True


def _match_deterministic_zncc(
    p_work: np.ndarray,
    s_warped: np.ndarray,
    valid_mask: np.ndarray,
    kpts: list[tuple[int, int, int, float]],
    k_p_work: np.ndarray,
    k_s: np.ndarray,
    r_mat: np.ndarray,
    t_vec: np.ndarray,
) -> list[tuple[int, float, float, float, float]]:
    """2-level calibrated symmetric epipolar-band ZNCC matcher with bidirectional check."""
    if not kpts:
        return []

    h0, w0 = p_work.shape
    h1, w1 = h0 // 2, w0 // 2

    # Level 1 (480x270) exact 2x2 box average
    p_half = p_work.reshape(h1, 2, w1, 2).mean(axis=(1, 3))
    s_half = s_warped.reshape(h1, 2, w1, 2).mean(axis=(1, 3))
    v_half = valid_mask.reshape(h1, 2, w1, 2).all(axis=(1, 3))
    v_p_half = np.ones((h1, w1), dtype=bool)
    v_p_zero = np.ones((h0, w0), dtype=bool)

    s1_norm, s1_ok = _precompute_norm_patches(s_half, v_half, L1_PATCH_R, L1_CAND_MIN_STD)
    p1_norm, p1_ok = _precompute_norm_patches(p_half, v_p_half, L1_PATCH_R, L1_TMPL_MIN_STD)

    f_work = float(0.5 * (k_p_work[0, 0] + k_p_work[1, 1]))
    baseline_m = float(np.linalg.norm(t_vec))
    d_max_half = min(110, max(45, int(round(0.5 * baseline_m * f_work / 0.10)) + 8))

    pts_arr = np.array([[kp[1], kp[2]] for kp in kpts], dtype=np.float64)
    u_epi, u_perp = _compute_epipolar_axes_work(pts_arr, k_p_work, k_s, r_mat, t_vec)

    # Precompute Level 1 discrete epipolar-band offsets per direction grid
    d_epi_vals = np.arange(L1_EPI_NEG_HALF, d_max_half + 1, dtype=np.float64)
    d_perp_vals = np.arange(-L1_PERP_HALF, L1_PERP_HALF + 1, dtype=np.float64)
    ge, gp = np.meshgrid(d_epi_vals, d_perp_vals, indexing="ij")
    ge_flat = ge.ravel()
    gp_flat = gp.ravel()

    matches: list[tuple[int, float, float, float, float]] = []
    r_outer = L0_SEARCH_R + 1  # 4 -> 9x9 grid centered at (cx0, cy0)

    # Level 1 -> Level 0 per keypoint (local tiny-slice Level 0 to avoid full-frame allocation)
    for idx, (tid, xp, yp, _) in enumerate(kpts):
        xh = xp // 2
        yh = yp // 2
        if not (L1_PATCH_R <= xh < w1 - L1_PATCH_R and L1_PATCH_R <= yh < h1 - L1_PATCH_R):
            continue
        if not p1_ok[yh, xh]:
            continue
        tmpl_p0, p0_valid = _extract_unit_patch(p_work, v_p_zero, xp, yp, L0_PATCH_R, L0_TMPL_MIN_STD)
        if not p0_valid or tmpl_p0 is None:
            continue

        ue = u_epi[idx]
        up = u_perp[idx]
        # Shift points in half-res along symmetric calibrated epipolar band
        cand_xy = np.round(
            np.stack(
                [
                    xh + ge_flat * ue[0] + gp_flat * up[0],
                    yh + ge_flat * ue[1] + gp_flat * up[1],
                ],
                axis=1,
            )
        ).astype(np.int32)
        in_b = (
            (cand_xy[:, 0] >= L1_PATCH_R)
            & (cand_xy[:, 0] < w1 - L1_PATCH_R)
            & (cand_xy[:, 1] >= L1_PATCH_R)
            & (cand_xy[:, 1] < h1 - L1_PATCH_R)
        )
        if not np.any(in_b):
            continue
        cand_xy = np.unique(cand_xy[in_b], axis=0)
        ok_flags = s1_ok[cand_xy[:, 1], cand_xy[:, 0]]
        cand_xy = cand_xy[ok_flags]
        if cand_xy.shape[0] == 0:
            continue

        ncc1 = s1_norm[cand_xy[:, 1], cand_xy[:, 0]] @ p1_norm[yh, xh]
        best_i = int(np.argmax(ncc1))
        best_ncc1 = float(ncc1[best_i])
        if best_ncc1 < L1_MIN_NCC:
            continue

        bx1, by1 = int(cand_xy[best_i, 0]), int(cand_xy[best_i, 1])
        dx2 = (cand_xy[:, 0] - bx1) ** 2 + (cand_xy[:, 1] - by1) ** 2
        far = dx2 >= L1_MARGIN_MIN_DIST2
        if np.any(far):
            second_ncc1 = float(np.max(ncc1[far]))
            if best_ncc1 - second_ncc1 < L1_PEAK_MARGIN:
                continue

        # Level 0 fine search: 7x7 inner window + 1px ring for quadratic subpixel (9x9 total)
        cx0 = 2 * bx1 + (xp & 1)
        cy0 = 2 * by1 + (yp & 1)
        if not (
            L0_PATCH_R + r_outer <= cx0 < w0 - L0_PATCH_R - r_outer
            and L0_PATCH_R + r_outer <= cy0 < h0 - L0_PATCH_R - r_outer
        ):
            continue

        ncc0_grid, ok_s0 = _local_zncc_grid(
            s_warped, valid_mask, cx0, cy0, L0_PATCH_R, r_outer, L0_CAND_MIN_STD, tmpl_p0
        )

        inner = ncc0_grid[1:-1, 1:-1]  # 7x7 inner offsets [-3..+3]
        flat_best = int(np.argmax(inner))
        iy0, ix0 = divmod(flat_best, 2 * L0_SEARCH_R + 1)
        best_ncc0 = float(inner[iy0, ix0])
        if best_ncc0 < L0_MIN_NCC:
            continue

        gy_idx = iy0 + 1
        gx_idx = ix0 + 1
        sub_x = (
            _subpixel_1d_quad(
                float(ncc0_grid[gy_idx, gx_idx - 1]),
                best_ncc0,
                float(ncc0_grid[gy_idx, gx_idx + 1]),
            )
            if (ok_s0[gy_idx, gx_idx - 1] and ok_s0[gy_idx, gx_idx + 1])
            else 0.0
        )
        sub_y = (
            _subpixel_1d_quad(
                float(ncc0_grid[gy_idx - 1, gx_idx]),
                best_ncc0,
                float(ncc0_grid[gy_idx + 1, gx_idx]),
            )
            if (ok_s0[gy_idx - 1, gx_idx] and ok_s0[gy_idx + 1, gx_idx])
            else 0.0
        )
        xs_sub = float(cx0 + (ix0 - L0_SEARCH_R)) + sub_x
        ys_sub = float(cy0 + (iy0 - L0_SEARCH_R)) + sub_y

        # Reverse bidirectional check: Shadow (round(xs), round(ys)) -> Primary around (xp, yp)
        rxs = int(round(xs_sub))
        rys = int(round(ys_sub))
        tmpl_s0, s0_valid = _extract_unit_patch(
            s_warped, valid_mask, rxs, rys, L0_PATCH_R, L0_CAND_MIN_STD
        )
        if not s0_valid or tmpl_s0 is None:
            continue
        if not (
            L0_PATCH_R + r_outer <= xp < w0 - L0_PATCH_R - r_outer
            and L0_PATCH_R + r_outer <= yp < h0 - L0_PATCH_R - r_outer
        ):
            continue

        rev_grid, ok_rev = _local_zncc_grid(
            p_work, v_p_zero, xp, yp, L0_PATCH_R, r_outer, L0_TMPL_MIN_STD, tmpl_s0
        )
        rev_inner = rev_grid[1:-1, 1:-1]
        ry_i, rx_i = divmod(int(np.argmax(rev_inner)), 2 * L0_SEARCH_R + 1)
        rev_peak = float(rev_inner[ry_i, rx_i])
        if rev_peak < L0_MIN_NCC:
            continue
        rgy, rgx = ry_i + 1, rx_i + 1
        rev_sx = (
            _subpixel_1d_quad(
                float(rev_grid[rgy, rgx - 1]), rev_peak, float(rev_grid[rgy, rgx + 1])
            )
            if (ok_rev[rgy, rgx - 1] and ok_rev[rgy, rgx + 1])
            else 0.0
        )
        rev_sy = (
            _subpixel_1d_quad(
                float(rev_grid[rgy - 1, rgx]), rev_peak, float(rev_grid[rgy + 1, rgx])
            )
            if (ok_rev[rgy - 1, rgx] and ok_rev[rgy + 1, rgx])
            else 0.0
        )
        xp_rev = float(xp + (rx_i - L0_SEARCH_R)) + rev_sx
        yp_rev = float(yp + (ry_i - L0_SEARCH_R)) + rev_sy
        if math.hypot(xp_rev - float(xp), yp_rev - float(yp)) > BIDIR_MAX_ERR_PX:
            continue

        matches.append((tid, float(xp), float(yp), xs_sub, ys_sub))

    # Deterministic sort by (tile_id, yp, xp)
    matches.sort(key=lambda m: (m[0], m[2], m[1]))
    return matches


def _norm_matrix_2d(pts: np.ndarray, weights: np.ndarray) -> np.ndarray | None:
    """Hartley 2D isotropic point normalization weighted by `weights`."""
    w_sum = float(np.sum(weights))
    if w_sum <= 1e-12:
        return None
    mean = np.sum(pts * weights[:, None], axis=0) / w_sum
    diff = pts - mean[None, :]
    d = np.hypot(diff[:, 0], diff[:, 1])
    mean_d = float(np.sum(d * weights)) / w_sum
    if mean_d <= 1e-9:
        return None
    s = math.sqrt(2.0) / mean_d
    return np.array(
        [[s, 0.0, -s * mean[0]], [0.0, s, -s * mean[1]], [0.0, 0.0, 1.0]],
        dtype=np.float64,
    )


def _solve_weighted_dlt_homography(
    src: np.ndarray, dst: np.ndarray, weights: np.ndarray | None = None
) -> np.ndarray | None:
    """Deterministic weighted Normalized DLT via 9x9 symmetric M^T M eigendecomposition."""
    n = src.shape[0]
    if n < 4:
        return None
    w = np.ones(n, dtype=np.float64) if weights is None else weights.astype(np.float64)
    ta = _norm_matrix_2d(src, w)
    tb = _norm_matrix_2d(dst, w)
    if ta is None or tb is None:
        return None

    an = (ta @ np.hstack([src, np.ones((n, 1))]).T).T[:, :2]
    bn = (tb @ np.hstack([dst, np.ones((n, 1))]).T).T[:, :2]

    sw = np.sqrt(np.maximum(w, 0.0))
    m = np.zeros((2 * n, 9), dtype=np.float64)
    x, y = an[:, 0], an[:, 1]
    u, v = bn[:, 0], bn[:, 1]

    m[0::2, 0] = -x * sw
    m[0::2, 1] = -y * sw
    m[0::2, 2] = -sw
    m[0::2, 6] = u * x * sw
    m[0::2, 7] = u * y * sw
    m[0::2, 8] = u * sw

    m[1::2, 3] = -x * sw
    m[1::2, 4] = -y * sw
    m[1::2, 5] = -sw
    m[1::2, 6] = v * x * sw
    m[1::2, 7] = v * y * sw
    m[1::2, 8] = v * sw

    mtm = m.T @ m
    _, eigvecs = np.linalg.eigh(mtm)
    h_norm = eigvecs[:, 0].reshape(3, 3)
    try:
        h_mat = np.linalg.inv(tb) @ h_norm @ ta
    except np.linalg.LinAlgError:
        return None
    if abs(h_mat[2, 2]) < 1e-12:
        return None
    h_mat /= h_mat[2, 2]
    if not np.all(np.isfinite(h_mat)):
        return None
    if abs(float(np.linalg.det(h_mat[:2, :2]))) < 1e-4:
        return None
    return h_mat


def _non_collinear_quad(pts4: np.ndarray) -> bool:
    """Checks all 4 triangles in a 4-tuple have area >= MIN_TRI_AREA_PX2."""
    for skip in range(4):
        tri = [pts4[k] for k in range(4) if k != skip]
        area2 = abs(
            (tri[1][0] - tri[0][0]) * (tri[2][1] - tri[0][1])
            - (tri[2][0] - tri[0][0]) * (tri[1][1] - tri[0][1])
        )
        if area2 < 2.0 * MIN_TRI_AREA_PX2:
            return False
    return True


def _solve_homography_deterministic(
    src: np.ndarray, dst: np.ndarray
) -> np.ndarray:
    """Deterministic MSAC 4-pt Normalized DLT + Cauchy IRLS homography solver."""
    n = src.shape[0]
    if n < 4:
        return np.eye(3, dtype=np.float64)

    qx = (src[:, 0] >= (WORK_W * 0.5)).astype(np.int32)
    qy = (src[:, 1] >= (WORK_H * 0.5)).astype(np.int32)
    quads = qy * 2 + qx
    q_lists = [np.nonzero(quads == q)[0] for q in range(4)]
    all_four_nonempty = all(ql.size > 0 for ql in q_lists)

    state = SEED_STAGE3
    best_score = float("inf")
    best_h = None
    thr2 = RANSAC_H_THRESH_PX * RANSAC_H_THRESH_PX
    ones = np.ones((n, 1), dtype=np.float64)
    src_h = np.hstack([src, ones])

    for it in range(RANSAC_H_ITERS):
        if all_four_nonempty and (it % 4 != 3):
            idxs = []
            for q in range(4):
                state, rnd = _splitmix64(state)
                idxs.append(int(q_lists[q][rnd % q_lists[q].size]))
        else:
            idxs = []
            tries = 0
            while len(idxs) < 4 and tries < 24:
                state, rnd = _splitmix64(state)
                cand = int(rnd % n)
                if cand not in idxs:
                    idxs.append(cand)
                tries += 1
            if len(idxs) < 4:
                continue

        s4 = src[idxs]
        d4 = dst[idxs]
        if not _non_collinear_quad(s4) or not _non_collinear_quad(d4):
            continue

        h_cand = _solve_weighted_dlt_homography(s4, d4)
        if h_cand is None:
            continue

        proj = src_h @ h_cand.T
        denom = proj[:, 2:3]
        if np.any(np.abs(denom) < 1e-9):
            continue
        err = (proj[:, :2] / denom) - dst
        err2 = err[:, 0] ** 2 + err[:, 1] ** 2
        score = float(np.sum(np.minimum(err2, thr2)))
        if score < best_score:
            best_score = score
            best_h = h_cand

    if best_h is None:
        h_ls = _solve_weighted_dlt_homography(src, dst)
        return h_ls if h_ls is not None else np.eye(3, dtype=np.float64)

    # Deterministic Cauchy IRLS polish on <= 6 px inliers
    h_cur = best_h
    for _ in range(IRLS_ITERS):
        proj = src_h @ h_cur.T
        denom = np.where(np.abs(proj[:, 2:3]) < 1e-12, 1e-12, proj[:, 2:3])
        err = np.linalg.norm((proj[:, :2] / denom) - dst, axis=1)
        inl = err <= IRLS_OUTLIER_GATE_PX
        if int(np.count_nonzero(inl)) < 8:
            break
        w_inl = 1.0 / (1.0 + (err[inl] / RANSAC_H_THRESH_PX) ** 2)
        h_next = _solve_weighted_dlt_homography(src[inl], dst[inl], weights=w_inl)
        if h_next is not None:
            h_cur = h_next
    return h_cur


def evaluate_rear_deterministic(
    b: RearBundle,
    wide_lut: tuple[np.ndarray, tuple[float, float]] | None,
    img_dir: Path | None,
) -> dict[str, Any]:
    """Runs deterministic Rust-portable Rear verification on a single bundle."""
    t0 = time.perf_counter()
    bucket = _bucket_rear(b)
    p_img = b.load_primary_y()
    s_img = b.load_shadow_y()

    scale_x = WORK_W / float(b.primary_width)
    scale_y = WORK_H / float(b.primary_height)
    p_work = _downsample_area_deterministic(p_img, WORK_W, WORK_H)

    s_diag = np.diag([scale_x, scale_y, 1.0])
    k_p_work = s_diag @ b.k_p
    h0_work_to_s = b.k_s @ b.r_mat @ np.linalg.inv(k_p_work)

    center_w = np.array([[WORK_W * 0.5, WORK_H * 0.5], [WORK_W * 0.5 + 1.0, WORK_H * 0.5]])
    center_s = _proj_h(h0_work_to_s, center_w)
    nat_step = float(np.linalg.norm(center_s[1] - center_s[0]))
    if nat_step > 1.35:
        target_sigma = min(3.5, 0.45 * nat_step)
        passes = max(1, min(12, int(round(target_sigma * target_sigma))))
        s_prefilt = _binomial5_blur(s_img, passes)
    else:
        s_prefilt = s_img.astype(np.float64)

    s_warped, valid_mask = _warp_shadow_deterministic(s_prefilt, h0_work_to_s, WORK_W, WORK_H)
    kpts = _detect_tile_stratified_shi_tomasi(p_work, valid_mask)
    matches = _match_deterministic_zncc(
        p_work, s_warped, valid_mask, kpts, k_p_work, b.k_s, b.r_mat, b.t_vec
    )

    out_png = (img_dir / f"{b.bundle_id}.png") if img_dir is not None else None
    base: dict[str, Any] = {
        "facing": "rear",
        "bundle_id": b.bundle_id,
        "folder_group": b.folder_group,
        "bucket": bucket,
        "scene_class": b.scene_class or b.audit_class,
        "distance_label": b.distance_label,
        "zoom_d10": b.zoom_d10,
        "primary_gdc": b.primary_gdc,
        "shadow_gdc": b.shadow_gdc,
        "pair_skew_us": b.pair_skew_us,
        "ambient_ev_milli": b.ambient_ev_milli,
        "n_kpts": len(kpts),
        "n_matches": len(matches),
        "lut_applied": False,
        "image_rel": f"images/{b.bundle_id}.png",
    }

    if len(matches) < N_MIN_REAR:
        empty_tiles = [
            {"row": r, "col": c, "n": 0, "p_nonplanar": 0.0, "med_sigma": 0.0, "state": "UNOBSERVABLE"}
            for r in range(TILE_ROWS)
            for c in range(TILE_COLS)
        ]
        if out_png is not None:
            _render_rear_tile_png(
                out_png, b, bucket, np.clip(p_work, 0, 255).astype(np.uint8),
                np.zeros((0, 2)), np.zeros(0), np.zeros(0), np.zeros(0, dtype=bool),
                K_SIGMA * REAR_FLOOR_URAD, empty_tiles,
                "INCONCLUSIVE", "INSUFFICIENT_FEATURES", 0.0, 0.0,
            )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        base.update({
            "verdict": "INCONCLUSIVE",
            "reason": "INSUFFICIENT_FEATURES",
            "n_epi_ok": 0,
            "epi_ok_pct": 0.0,
            "active_quads": 0,
            "sigma_perp_urad": 0.0,
            "tau_epi_urad": K_SIGMA * REAR_FLOOR_URAD,
            "cal_epi_p50_px": 0.0,
            "p_nonplanar": 0.0,
            "center_p_nonplanar": 0.0,
            "tiles_planar": 0,
            "tiles_depth_step": 0,
            "tiles_unobservable": TILE_ROWS * TILE_COLS,
            "tiles": empty_tiles,
            "runtime_ms": round(dt_ms, 1),
        })
        return base

    pts_p_work_raw = np.array([[m[1], m[2]] for m in matches], dtype=np.float64)
    pts_w_work = np.array([[m[3], m[4]] for m in matches], dtype=np.float64)
    pts_p_nat_raw = np.stack([pts_p_work_raw[:, 0] / scale_x, pts_p_work_raw[:, 1] / scale_y], axis=1)
    pts_s_nat = _proj_h(h0_work_to_s, pts_w_work)

    lut_applied = False
    if b.zoom_d10 == 10 and (not b.primary_gdc) and wide_lut is not None:
        inv_lut, center_ref = wide_lut
        pts_p_nat = undistort_pts_wide_lut(
            pts_p_nat_raw, b.primary_width, b.primary_height, inv_lut, center_ref
        )
        pts_p_work_fit = np.stack([pts_p_nat[:, 0] * scale_x, pts_p_nat[:, 1] * scale_y], axis=1)
        lut_applied = True
    else:
        pts_p_nat = pts_p_nat_raw
        pts_p_work_fit = pts_p_work_raw

    f_cal = np.linalg.inv(b.k_s).T @ _skew(b.t_vec) @ b.r_mat @ np.linalg.inv(b.k_p)
    cal_epi_p50 = float(np.median(_sampson_epipolar_dist(f_cal, pts_p_nat, pts_s_nat)))

    h_plane = _solve_homography_deterministic(pts_p_work_fit, pts_w_work)
    h_nat = h0_work_to_s @ h_plane @ s_diag
    pts_s_pred = _proj_h(h_nat, pts_p_nat)
    dr_s = pts_s_nat - pts_s_pred

    f_s_px = float(0.5 * (b.k_s[0, 0] + b.k_s[1, 1]))
    e_s, e_perp = _shadow_epipolar_axes(pts_s_nat, b.k_s, b.t_vec)
    r_epi_signed = np.sum(dr_s * e_s, axis=1) * (1e6 / f_s_px)
    r_perp_signed = np.sum(dr_s * e_perp, axis=1) * (1e6 / f_s_px)
    r_perp_abs = np.abs(r_perp_signed)

    # Identical 3-constant holistic evaluation + 6x4 tile map
    sigma_perp = float(1.4826 * np.median(r_perp_abs))
    tau_epi = float(K_SIGMA * max(sigma_perp, REAR_FLOOR_URAD))

    epi_ok = r_perp_abs <= tau_epi
    n_epi_ok = int(np.count_nonzero(epi_ok))
    epi_ok_pct = 100.0 * float(n_epi_ok) / float(len(matches))

    qx = pts_p_work_raw[:, 0] >= (WORK_W * 0.5)
    qy = pts_p_work_raw[:, 1] >= (WORK_H * 0.5)
    quad_ids = qy.astype(np.int32) * 2 + qx.astype(np.int32)
    active_quads = sum(1 for q in range(4) if int(np.count_nonzero(epi_ok & (quad_ids == q))) >= 3)

    tw = WORK_W / float(TILE_COLS)
    th = WORK_H / float(TILE_ROWS)
    tiles: list[dict[str, Any]] = []
    n_planar = 0
    n_step = 0
    n_unobs = 0
    center_mask = np.zeros(len(matches), dtype=bool)
    for row in range(TILE_ROWS):
        for col in range(TILE_COLS):
            in_tile = (
                epi_ok
                & (pts_p_work_raw[:, 0] >= col * tw)
                & (pts_p_work_raw[:, 0] < (col + 1) * tw if col < TILE_COLS - 1 else pts_p_work_raw[:, 0] <= WORK_W)
                & (pts_p_work_raw[:, 1] >= row * th)
                & (pts_p_work_raw[:, 1] < (row + 1) * th if row < TILE_ROWS - 1 else pts_p_work_raw[:, 1] <= WORK_H)
            )
            if row in (1, 2) and col in (1, 2, 3, 4):
                center_mask |= in_tile
            cnt = int(np.count_nonzero(in_tile))
            if cnt < MIN_TILE_REAR_MATCHES:
                state_t = "UNOBSERVABLE"
                tp = 0.0
                ms = 0.0
                n_unobs += 1
            else:
                tp = float(np.mean(np.abs(r_epi_signed[in_tile]) > tau_epi))
                ms = float(np.median(r_epi_signed[in_tile]) / tau_epi)
                if tp >= TILE_NONPLANAR_THRESHOLD or abs(ms) >= 1.0:
                    state_t = "DEPTH_STEP"
                    n_step += 1
                else:
                    state_t = "PLANAR"
                    n_planar += 1
            tiles.append({
                "row": row,
                "col": col,
                "n": cnt,
                "p_nonplanar": round(tp, 3),
                "med_sigma": round(ms, 2),
                "state": state_t,
            })

    obs_tiles = n_planar + n_step
    if n_epi_ok < N_MIN_REAR or active_quads < 3 or obs_tiles < MIN_OBS_TILES_REAR:
        verdict = "INCONCLUSIVE"
        reason = "INSUFFICIENT_OBSERVABILITY"
        p_nonplanar = 0.0
    else:
        p_nonplanar = float(np.mean(np.abs(r_epi_signed[epi_ok]) > tau_epi))
        verdict = _verdict_from_fraction(p_nonplanar)
        reason = "FAR_OR_BORDERLINE_PARALLAX" if verdict == "INCONCLUSIVE" else ""

    center_p = (
        float(np.mean(np.abs(r_epi_signed[center_mask]) > tau_epi))
        if int(np.count_nonzero(center_mask)) >= 8
        else 0.0
    )

    if out_png is not None:
        _render_rear_tile_png(
            out_png, b, bucket, np.clip(p_work, 0, 255).astype(np.uint8),
            pts_p_work_raw, r_epi_signed, r_perp_abs, epi_ok,
            tau_epi, tiles, verdict, reason, p_nonplanar, sigma_perp,
        )

    dt_ms = (time.perf_counter() - t0) * 1000.0
    base.update({
        "lut_applied": lut_applied,
        "verdict": verdict,
        "reason": reason,
        "n_epi_ok": n_epi_ok,
        "epi_ok_pct": round(epi_ok_pct, 1),
        "active_quads": active_quads,
        "sigma_perp_urad": round(sigma_perp, 1),
        "tau_epi_urad": round(tau_epi, 1),
        "cal_epi_p50_px": round(cal_epi_p50, 2),
        "p_nonplanar": round(p_nonplanar, 4),
        "center_p_nonplanar": round(center_p, 4),
        "tiles_planar": n_planar,
        "tiles_depth_step": n_step,
        "tiles_unobservable": n_unobs,
        "tiles": tiles,
        "runtime_ms": round(dt_ms, 1),
    })
    return base


def evaluate_front_deterministic(f: FrontBundle, img_dir: Path | None) -> dict[str, Any]:
    """Runs deterministic TrueDepth plane-fit verification using SplitMix64 triplets."""
    t0 = time.perf_counter()
    bucket = _bucket_front(f)
    depth_mm = f.load_depth_mm()
    h, w = depth_mm.shape
    valid = np.isfinite(depth_mm) & (depth_mm >= 150.0) & (depth_mm <= 3500.0)
    valid_pct = float(np.mean(valid) * 100.0)
    out_png = (img_dir / f"{f.bundle_id}.png") if img_dir is not None else None

    base: dict[str, Any] = {
        "facing": "front",
        "bundle_id": f.bundle_id,
        "folder_group": f.folder_group,
        "bucket": bucket,
        "scene_class": f.scene_class or f.audit_class,
        "distance_label": f.distance_label,
        "valid_pct": round(valid_pct, 1),
        "depth_skew_us": f.depth_skew_us,
        "image_rel": f"images/{f.bundle_id}.png",
    }

    if valid_pct < VALID_PCT_MIN_FRONT:
        empty_tiles = [
            {"row": r, "col": c, "n": 0, "p_nonplanar": 0.0, "med_sigma": 0.0, "state": "UNOBSERVABLE"}
            for r in range(TILE_ROWS)
            for c in range(TILE_COLS)
        ]
        if out_png is not None:
            _render_front_tile_png(
                out_png, f, bucket, depth_mm, valid, np.zeros_like(depth_mm), FRONT_FLOOR_MM,
                empty_tiles, "INCONCLUSIVE", "LOW_VALID_DEPTH", 0.0, 0.0, 0.0,
            )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        base.update({
            "verdict": "INCONCLUSIVE",
            "reason": "LOW_VALID_DEPTH",
            "z_median_mm": 0.0,
            "sigma_td_mm": 0.0,
            "tau_mm": FRONT_FLOOR_MM,
            "p_nonplanar": 0.0,
            "center_p_nonplanar": 0.0,
            "tiles_planar": 0,
            "tiles_depth_step": 0,
            "tiles_unobservable": TILE_ROWS * TILE_COLS,
            "tiles": empty_tiles,
            "runtime_ms": round(dt_ms, 1),
        })
        return base

    ys, xs = np.mgrid[0:h, 0:w]
    vx = xs[valid].astype(np.float64)
    vy = ys[valid].astype(np.float64)
    vz = depth_mm[valid]

    if f.inverse_lut.size >= 2:
        dcx, dcy = f.distortion_center
        r_max = math.hypot(max(dcx, (w - 1) - dcx), max(dcy, (h - 1) - dcy))
        if r_max > 0.0:
            dx_c = vx - dcx
            dy_c = vy - dcy
            r = np.hypot(dx_c, dy_c)
            pos = np.clip(r / r_max, 0.0, 1.0) * (f.inverse_lut.size - 1)
            idx0 = np.minimum(np.floor(pos).astype(np.int32), f.inverse_lut.size - 2)
            frac = pos - idx0
            mag = np.clip((1.0 - frac) * f.inverse_lut[idx0] + frac * f.inverse_lut[idx0 + 1], -0.5, 0.5)
            vx_u = vx + mag * dx_c
            vy_u = vy + mag * dy_c
        else:
            vx_u, vy_u = vx, vy
    else:
        vx_u, vy_u = vx, vy

    fx, fy, cx, cy = f.k_td
    pts = np.stack([(vx_u - cx) * vz / fx, (vy_u - cy) * vz / fy, vz], axis=1)
    z_med = float(np.median(vz))
    sigma_td = 1.5 + 4.0e-6 * (z_med * z_med)
    tau_mm = max(FRONT_FLOOR_MM, K_SIGMA * sigma_td)

    stride_pts = pts[:: max(1, pts.shape[0] // 4000)]
    n_sub = stride_pts.shape[0]
    state = SEED_STAGE3
    best_inliers = np.zeros(n_sub, dtype=bool)
    best_cnt = 0
    best_n = np.array([0.0, 0.0, 1.0])
    best_d = -z_med
    gate = max(6.0, 2.0 * sigma_td)
    for _ in range(300):
        idx_t: list[int] = []
        while len(idx_t) < 3:
            state, rnd = _splitmix64(state)
            cand = int(rnd % n_sub)
            if cand not in idx_t:
                idx_t.append(cand)
        p0, p1, p2 = stride_pts[idx_t[0]], stride_pts[idx_t[1]], stride_pts[idx_t[2]]
        n = np.cross(p1 - p0, p2 - p0)
        nn = float(np.linalg.norm(n))
        if nn < 1e-6:
            continue
        n /= nn
        d = -float(np.dot(n, p0))
        inl = np.abs(stride_pts @ n + d) <= gate
        cnt = int(np.count_nonzero(inl))
        if cnt > best_cnt:
            best_cnt = cnt
            best_inliers = inl
            best_n = n
            best_d = d

    if best_cnt >= 20:
        in_pts = stride_pts[best_inliers]
        centroid = np.mean(in_pts, axis=0)
        _, _, vh = np.linalg.svd(in_pts - centroid, full_matrices=False)
        n_fit = vh[-1]
        if n_fit[2] < 0.0:
            n_fit = -n_fit
        d_fit = -float(np.dot(n_fit, centroid))
    else:
        n_fit, d_fit = best_n, best_d

    signed_res = pts @ n_fit + d_fit
    p_nonplanar = float(np.mean(np.abs(signed_res) > tau_mm))
    verdict = _verdict_from_fraction(p_nonplanar)
    reason = "BORDERLINE_DEPTH" if verdict == "INCONCLUSIVE" else ""

    signed_map = np.zeros((h, w), dtype=np.float64)
    signed_map[valid] = signed_res

    tw = w / float(TILE_COLS)
    th = h / float(TILE_ROWS)
    tiles: list[dict[str, Any]] = []
    n_planar = 0
    n_step = 0
    n_unobs = 0
    for row in range(TILE_ROWS):
        y0 = int(round(row * th))
        y1 = int(round((row + 1) * th)) if row < TILE_ROWS - 1 else h
        for col in range(TILE_COLS):
            x0 = int(round(col * tw))
            x1 = int(round((col + 1) * tw)) if col < TILE_COLS - 1 else w
            m_tile = valid[y0:y1, x0:x1]
            cnt = int(np.count_nonzero(m_tile))
            if cnt < MIN_TILE_FRONT_PIXELS:
                state_t = "UNOBSERVABLE"
                tp = 0.0
                ms = 0.0
                n_unobs += 1
            else:
                vals = signed_map[y0:y1, x0:x1][m_tile]
                tp = float(np.mean(np.abs(vals) > tau_mm))
                ms = float(np.median(vals) / tau_mm)
                if tp >= TILE_NONPLANAR_THRESHOLD or abs(ms) >= 1.0:
                    state_t = "DEPTH_STEP"
                    n_step += 1
                else:
                    state_t = "PLANAR"
                    n_planar += 1
            tiles.append({
                "row": row,
                "col": col,
                "n": cnt,
                "p_nonplanar": round(tp, 3),
                "med_sigma": round(ms, 2),
                "state": state_t,
            })

    cy0, cy1 = int(round(1 * th)), int(round(3 * th))
    cx0, cx1 = int(round(1 * tw)), int(round(5 * tw))
    c_val = valid[cy0:cy1, cx0:cx1]
    center_p = (
        float(np.mean(np.abs(signed_map[cy0:cy1, cx0:cx1][c_val]) > tau_mm))
        if int(np.count_nonzero(c_val)) >= 50
        else 0.0
    )

    if out_png is not None:
        _render_front_tile_png(
            out_png, f, bucket, depth_mm, valid, signed_map, tau_mm, tiles,
            verdict, reason, p_nonplanar, z_med, sigma_td,
        )

    dt_ms = (time.perf_counter() - t0) * 1000.0
    base.update({
        "verdict": verdict,
        "reason": reason,
        "z_median_mm": round(z_med, 1),
        "sigma_td_mm": round(sigma_td, 2),
        "tau_mm": round(tau_mm, 2),
        "p_nonplanar": round(p_nonplanar, 4),
        "center_p_nonplanar": round(center_p, 4),
        "tiles_planar": n_planar,
        "tiles_depth_step": n_step,
        "tiles_unobservable": n_unobs,
        "tiles": tiles,
        "runtime_ms": round(dt_ms, 1),
    })
    return base


def _write_html_report(
    records: list[dict[str, Any]],
    confusion: dict[str, dict[str, int]],
    rocs: dict[str, dict[str, Any]],
    out_dir: Path,
) -> None:
    buckets = sorted(confusion.keys())
    conf_rows = []
    for bk in buckets:
        c = confusion[bk]
        tot = sum(c.values())
        conf_rows.append(
            f"<tr><td><b>{html.escape(bk)}</b></td><td>{tot}</td>"
            f"<td style='color:#0a7d32;font-weight:bold'>{c.get('3D_VERIFIED', 0)}</td>"
            f"<td style='color:#c62828;font-weight:bold'>{c.get('PLANAR_CONSISTENT', 0)}</td>"
            f"<td style='color:#ef6c00;font-weight:bold'>{c.get('INCONCLUSIVE', 0)}</td></tr>"
        )

    roc_items = "".join(
        f"<li><b>{html.escape(k)}</b>: AUC = {v['auc']:.3f}, "
        f"TPR @ 0% FPR = {100.0 * v['tpr_at_0fp']:.1f}% (max flat p_nonplanar = {v['threshold_0fp']:.3f})</li>"
        for k, v in rocs.items()
    )

    filter_btns = ["ALL"] + buckets + ["3D_VERIFIED", "PLANAR_CONSISTENT", "INCONCLUSIVE"]
    btns_html = " ".join(
        f"<button onclick=\"filterCards('{html.escape(tag)}')\">{html.escape(tag)}</button>"
        for tag in filter_btns
    )

    table_rows = []
    cards = []
    for r in records:
        verdict = r["verdict"]
        v_color = "#0a7d32" if verdict == "3D_VERIFIED" else ("#c62828" if verdict == "PLANAR_CONSISTENT" else "#ef6c00")
        extra = (
            f"kpts={r.get('n_kpts', 0)} matches={r.get('n_matches', 0)} epi_ok={r.get('epi_ok_pct', 0)}% "
            f"sigma_perp={r.get('sigma_perp_urad', 0)} LUT={int(r.get('lut_applied', False))} ({r.get('runtime_ms', 0):.0f}ms)"
            if r["facing"] == "rear"
            else f"valid={r.get('valid_pct', 0)}% z={r.get('z_median_mm', 0)}mm tau={r.get('tau_mm', 0)}mm ({r.get('runtime_ms', 0):.0f}ms)"
        )
        tile_str = f"P:{r['tiles_planar']} / 3D:{r['tiles_depth_step']} / ?:{r['tiles_unobservable']}"
        table_rows.append(
            f"<tr data-bucket='{html.escape(r['bucket'])}' data-verdict='{html.escape(verdict)}'>"
            f"<td><a href='{html.escape(r['image_rel'])}'>{html.escape(r['bundle_id'][-32:])}</a></td>"
            f"<td>{html.escape(r['facing'])}</td>"
            f"<td>{html.escape(r['bucket'])}</td>"
            f"<td>{html.escape(str(r.get('distance_label') or ''))}</td>"
            f"<td style='color:{v_color};font-weight:bold'>{html.escape(verdict)}"
            + (f" ({html.escape(r['reason'])})" if r.get("reason") else "")
            + "</td>"
            f"<td>{r['p_nonplanar']:.3f}</td>"
            f"<td>{r['center_p_nonplanar']:.3f}</td>"
            f"<td>{tile_str}</td>"
            f"<td>{html.escape(extra)}</td>"
            "</tr>"
        )
        cards.append(
            f"<div class='card' data-bucket='{html.escape(r['bucket'])}' data-verdict='{html.escape(verdict)}'>"
            f"<div><b>{html.escape(r['bundle_id'][-32:])}</b> | {html.escape(r['bucket'])} | "
            f"<span style='color:{v_color};font-weight:bold'>{html.escape(verdict)}</span> "
            f"(p_3D={r['p_nonplanar']:.3f}, ctr={r['center_p_nonplanar']:.3f}, tiles {tile_str})</div>"
            f"<a href='{html.escape(r['image_rel'])}'><img loading='lazy' src='{html.escape(r['image_rel'])}' alt='{html.escape(r['bundle_id'])}'></a>"
            "</div>"
        )

    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Esper Stage 3 Deterministic Pipeline (Rust-Portable)</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 24px; color: #1a1a1a; }}
table {{ border-collapse: collapse; font-size: 12px; width: 100%; margin: 14px 0; }}
th, td {{ border: 1px solid #d0d7de; padding: 5px 8px; text-align: right; }}
th {{ background: #f6f8fa; position: sticky; top: 0; }}
td:first-child, th:first-child, td:nth-child(2), th:nth-child(2), td:nth-child(3), th:nth-child(3), td:nth-child(5), th:nth-child(5), td:last-child, th:last-child {{ text-align: left; }}
.filters {{ display: flex; flex-wrap: wrap; gap: 6px; margin: 12px 0; }}
.filters button {{ padding: 5px 10px; border: 1px solid #bbb; background: #fff; border-radius: 5px; cursor: pointer; font-size: 12px; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(560px, 1fr)); gap: 12px; }}
.card {{ border: 1px solid #d0d7de; padding: 8px; border-radius: 6px; font-size: 12px; }}
.card img {{ width: 100%; margin-top: 6px; }}
</style>
<script>
function filterCards(tag) {{
  for (const el of document.querySelectorAll('[data-bucket]')) {{
    const ok = (tag === 'ALL') || el.dataset.bucket === tag || el.dataset.verdict === tag;
    el.style.display = ok ? '' : 'none';
  }}
}}
</script>
</head>
<body>
<h1>Esper Stage 3 Deterministic Pipeline (Zero SIFT / Zero MAGSAC / SplitMix64, n={len(records)})</h1>
<p>Constants: <code>N_MIN_REAR={N_MIN_REAR}</code> (>=3 quadrants, >={MIN_OBS_TILES_REAR}/24 tiles), <code>VALID_PCT_MIN_FRONT={VALID_PCT_MIN_FRONT}%</code>, <code>K_SIGMA={K_SIGMA}</code> (floor {REAR_FLOOR_URAD:.0f} urad / {FRONT_FLOOR_MM:.0f} mm), band <code>[P_LOW={P_LOW}, P_HIGH={P_HIGH}]</code>.</p>

<h2>1. Confusion Matrix by Bucket</h2>
<table>
<thead><tr><th>Bucket</th><th>Total</th><th>3D_VERIFIED</th><th>PLANAR_CONSISTENT</th><th>INCONCLUSIVE</th></tr></thead>
<tbody>{''.join(conf_rows)}</tbody>
</table>

<h2>2. ROC Separation Summary (on <code>p_nonplanar</code>)</h2>
<ul>{roc_items}</ul>

<h2>3. Filter &amp; Per-Capture Table</h2>
<div class="filters">{btns_html}</div>
<table>
<thead><tr><th>Bundle</th><th>Cam</th><th>Bucket</th><th>Dist</th><th>Verdict</th><th>p_3D</th><th>Ctr p_3D</th><th>Tiles (P/3D/?)</th><th>Deterministic Details</th></tr></thead>
<tbody>{''.join(table_rows)}</tbody>
</table>

<h2>4. 6x4 Spatial Tile Overlays</h2>
<div class="grid">{''.join(cards)}</div>
</body>
</html>
"""
    (out_dir / "index.html").write_text(page, encoding="utf-8")


def main() -> None:
    t0 = time.perf_counter()
    repo_root = Path(__file__).resolve().parents[2]
    out_dir = Path(__file__).resolve().parent / "reports" / "stage3_deterministic"
    img_dir = out_dir / "images"
    out_dir.mkdir(parents=True, exist_ok=True)
    img_dir.mkdir(parents=True, exist_ok=True)

    wide_lut = _load_wide_inverse_lut(repo_root)
    rear_bundles, front_bundles = discover_bundles(repo_root, roots=_resolve_roots())
    if not rear_bundles and not front_bundles:
        print("No local capture bundles found under tools/lab/sessions (or ESPER_LAB_DATA_DIRS). Skipping.")
        return

    rear_recs = [evaluate_rear_deterministic(b, wide_lut, img_dir) for b in rear_bundles]
    front_recs = [evaluate_front_deterministic(f, img_dir) for f in front_bundles]
    records = rear_recs + front_recs

    # Bit-for-bit determinism assertion across available Rear and Front bundles
    det_rear = [rear_bundles[0], rear_bundles[-1]] if len(rear_bundles) >= 2 else rear_bundles
    det_front = [front_bundles[0]] if front_bundles else []
    for b in det_rear:
        r_a = evaluate_rear_deterministic(b, wide_lut, None)
        r_b = evaluate_rear_deterministic(b, wide_lut, None)
        for key in ("verdict", "reason", "p_nonplanar", "sigma_perp_urad", "n_matches", "n_epi_ok"):
            assert r_a[key] == r_b[key], f"Determinism failure on {b.bundle_id} ({key}: {r_a[key]} != {r_b[key]})"
        assert r_a["tiles"] == r_b["tiles"], f"Tile determinism failure on {b.bundle_id}"
    for f in det_front:
        f_a = evaluate_front_deterministic(f, None)
        f_b = evaluate_front_deterministic(f, None)
        for key in ("verdict", "reason", "p_nonplanar", "sigma_td_mm", "tau_mm"):
            assert f_a[key] == f_b[key], f"Front determinism failure on {f.bundle_id} ({key})"
        assert f_a["tiles"] == f_b["tiles"], f"Front tile determinism failure on {f.bundle_id}"

    confusion: dict[str, dict[str, int]] = {}
    for r in records:
        bk = r["bucket"]
        confusion.setdefault(bk, Counter())[r["verdict"]] += 1

    rocs = {
        "REAR: INDOOR_3D + TRAP_BLINDS vs PURE_FLAT_REAR": _compute_roc(
            [r["p_nonplanar"] for r in rear_recs if r["bucket"] in ("INDOOR_3D", "TRAP_BLINDS") and r["reason"] not in ("INSUFFICIENT_FEATURES", "INSUFFICIENT_OBSERVABILITY")],
            [r["p_nonplanar"] for r in rear_recs if r["bucket"] == "PURE_FLAT_REAR" and r["reason"] not in ("INSUFFICIENT_FEATURES", "INSUFFICIENT_OBSERVABILITY")],
        ),
        "REAR: All Observable 3D (INDOOR + OUTDOOR + TRAP) vs PURE_FLAT_REAR": _compute_roc(
            [r["p_nonplanar"] for r in rear_recs if r["bucket"] in ("INDOOR_3D", "OUTDOOR_3D", "TRAP_BLINDS") and r["reason"] not in ("INSUFFICIENT_FEATURES", "INSUFFICIENT_OBSERVABILITY")],
            [r["p_nonplanar"] for r in rear_recs if r["bucket"] == "PURE_FLAT_REAR" and r["reason"] not in ("INSUFFICIENT_FEATURES", "INSUFFICIENT_OBSERVABILITY")],
        ),
        "FRONT: FRONT_SELFIE_3D vs FRONT_PURE_FLAT": _compute_roc(
            [r["p_nonplanar"] for r in front_recs if r["bucket"] == "FRONT_SELFIE_3D"],
            [r["p_nonplanar"] for r in front_recs if r["bucket"] == "FRONT_PURE_FLAT"],
        ),
    }

    _write_html_report(records, {k: dict(v) for k, v in confusion.items()}, rocs, out_dir)

    summary_fields = [
        "facing", "bundle_id", "folder_group", "bucket", "scene_class", "distance_label",
        "verdict", "reason", "p_nonplanar", "center_p_nonplanar",
        "tiles_planar", "tiles_depth_step", "tiles_unobservable",
        "lut_applied", "n_kpts", "n_matches", "epi_ok_pct", "sigma_perp_urad", "tau_epi_urad", "runtime_ms",
    ]
    with (out_dir / "summary.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=summary_fields)
        w.writeheader()
        for r in records:
            w.writerow({k: r.get(k, "") for k in summary_fields})

    metrics = {
        "counts": {"total": len(records), "rear": len(rear_recs), "front": len(front_recs)},
        "confusion": {k: dict(v) for k, v in confusion.items()},
        "roc": {
            k: {"auc": round(v["auc"], 4), "tpr_at_0fp": round(v["tpr_at_0fp"], 4), "threshold_0fp": round(v["threshold_0fp"], 4)}
            for k, v in rocs.items()
        },
        "records": records,
    }
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    dt = time.perf_counter() - t0
    rear_med_matches = float(np.median([r["n_matches"] for r in rear_recs]))
    rear_mean_ms = float(np.mean([r["runtime_ms"] for r in rear_recs]))
    front_mean_ms = float(np.mean([r["runtime_ms"] for r in front_recs]))

    print(f"Stage 3 Deterministic complete in {dt:.2f}s: {len(rear_recs)} Rear + {len(front_recs)} Front = {len(records)} bundles.")
    print(f"Determinism check: PASSED (bit-for-bit identical on {len(det_rear)} Rear + {len(det_front)} Front).")
    print(f"Rear median matches/capture: {rear_med_matches:.1f} | mean runtime: Rear={rear_mean_ms:.1f}ms, Front={front_mean_ms:.1f}ms")
    print(f"HTML Report: {out_dir / 'index.html'}")

    print("\n=== STAGE 3 CONFUSION MATRIX ===")
    print(f"{'Bucket':22s} | {'N':3s} | {'3D_VERIFIED':11s} | {'PLANAR':8s} | {'INCONCLUSIVE':12s}")
    print("-" * 68)
    for bk in sorted(confusion.keys()):
        c = confusion[bk]
        tot = sum(c.values())
        print(f"{bk:22s} | {tot:3d} | {c.get('3D_VERIFIED', 0):11d} | {c.get('PLANAR_CONSISTENT', 0):8d} | {c.get('INCONCLUSIVE', 0):12d}")

    print("\n=== STAGE 3 ROC SUMMARY ===")
    for k, v in metrics["roc"].items():
        print(f"  {k}: AUC={v['auc']:.3f}, TPR@0%FP={100*v['tpr_at_0fp']:.1f}% (max flat={v['threshold_0fp']:.3f})")

    s2_path = Path(__file__).resolve().parent / "reports" / "stage2_holistic" / "metrics.json"
    if s2_path.exists():
        s2 = json.loads(s2_path.read_text(encoding="utf-8"))
        print("\n=== STAGE 2 (SIFT/MAGSAC) VS STAGE 3 (DETERMINISTIC) ===")
        for rk in metrics["roc"]:
            a2 = s2["roc"].get(rk, {})
            a3 = metrics["roc"][rk]
            print(
                f"  {rk}:\n"
                f"    Stage 2: AUC={a2.get('auc', 0):.3f} TPR@0%FP={100*a2.get('tpr_at_0fp', 0):.1f}% max_flat={a2.get('threshold_0fp', 0):.3f}\n"
                f"    Stage 3: AUC={a3['auc']:.3f} TPR@0%FP={100*a3['tpr_at_0fp']:.1f}% max_flat={a3['threshold_0fp']:.3f}"
            )
        diffs = 0
        s2_by_id = {r["bundle_id"]: r for r in s2["records"]}
        print("\n=== VERDICT DIFFERENCES VS STAGE 2 ===")
        for r3 in records:
            r2 = s2_by_id.get(r3["bundle_id"])
            if r2 and r2["verdict"] != r3["verdict"]:
                diffs += 1
                print(
                    f"  {r3['bundle_id'][-24:]} ({r3['bucket']}): "
                    f"S2={r2['verdict']} ({r2['p_nonplanar']:.3f}) -> "
                    f"S3={r3['verdict']} ({r3['p_nonplanar']:.3f}, matches={r3.get('n_matches', '-')}, sigma={r3.get('sigma_perp_urad', '-')})"
                )
        if diffs == 0:
            print("  (Zero verdict differences)")


if __name__ == "__main__":
    main()
