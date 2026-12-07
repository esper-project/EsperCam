"""Stage 0: Unconstrained float64 visual forensics & ROC oracle on existing captures."""

from __future__ import annotations

import html
import json
import math
import time
from pathlib import Path
from typing import Any

import cv2
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from loader import FrontBundle, RearBundle, discover_bundles, write_manifest_csv

WORK_W = 960
WORK_H = 540
FLOOR_URAD = 150.0


def _skew(v: np.ndarray) -> np.ndarray:
    x, y, z = float(v[0]), float(v[1]), float(v[2])
    return np.array(
        [[0.0, -z, y], [z, 0.0, -x], [-y, x, 0.0]],
        dtype=np.float64,
    )


def _proj_h(h: np.ndarray, pts_xy: np.ndarray) -> np.ndarray:
    """Projects (N, 2) points through (3, 3) homography -> (N, 2)."""
    ones = np.ones((pts_xy.shape[0], 1), dtype=np.float64)
    hom = np.hstack([pts_xy, ones]) @ h.T
    w = np.where(np.abs(hom[:, 2:3]) < 1e-12, 1e-12, hom[:, 2:3])
    return hom[:, :2] / w


def _shadow_epipolar_axes(
    pts_s: np.ndarray, k_s: np.ndarray, t_vec: np.ndarray
) -> tuple[np.ndarray, np.ndarray]:
    """Returns (e_S, e_perp) unit vectors in Shadow pixels matching E_S = K_S * t."""
    es = k_s @ t_vec
    dx = es[0] - pts_s[:, 0] * es[2]
    dy = es[1] - pts_s[:, 1] * es[2]
    norm = np.hypot(dx, dy)
    norm = np.where(norm < 1e-12, 1.0, norm)
    ux = dx / norm
    uy = dy / norm
    e_s = np.stack([ux, uy], axis=1)
    e_perp = np.stack([-uy, ux], axis=1)
    return e_s, e_perp


def _sampson_epipolar_dist(
    f_mat: np.ndarray, pts_p: np.ndarray, pts_s: np.ndarray
) -> np.ndarray:
    """Computes symmetric epipolar distance (approx Shadow px) for F_cal."""
    ones = np.ones((pts_p.shape[0], 1), dtype=np.float64)
    hp = np.hstack([pts_p, ones])
    hs = np.hstack([pts_s, ones])
    fp = hp @ f_mat.T  # (N, 3): line in Shadow
    ft_s = hs @ f_mat  # (N, 3): line in Primary
    alg = np.sum(hs * fp, axis=1)
    denom = np.hypot(fp[:, 0], fp[:, 1])
    denom = np.where(denom < 1e-12, 1e-12, denom)
    # Distance to epipolar line in Shadow pixels:
    _ = ft_s
    return np.abs(alg) / denom


def _quadrant_indices(pts_p: np.ndarray, w: int, h: int) -> np.ndarray:
    qx = (pts_p[:, 0] >= (w * 0.5)).astype(np.int32)
    qy = (pts_p[:, 1] >= (h * 0.5)).astype(np.int32)
    return qy * 2 + qx


def _fit_ae_gain_bias(src: np.ndarray, dst: np.ndarray, mask: np.ndarray) -> np.ndarray:
    """Matches affine gain/bias of `src` to `dst` inside `mask` for robust optical flow."""
    valid = mask > 0
    if int(np.count_nonzero(valid)) < 200:
        return src
    s = src[valid].astype(np.float64)
    d = dst[valid].astype(np.float64)
    s_mean = float(np.mean(s))
    d_mean = float(np.mean(d))
    var_s = float(np.var(s))
    if var_s < 1.0:
        return src
    cov = float(np.mean((s - s_mean) * (d - d_mean)))
    gain = float(np.clip(cov / var_s, 0.35, 2.8))
    bias = d_mean - gain * s_mean
    matched = np.clip(src.astype(np.float64) * gain + bias, 0.0, 255.0).astype(np.uint8)
    return np.where(valid, matched, 0)


def _compute_roc(
    pos_scores: list[float], neg_scores: list[float]
) -> dict[str, Any]:
    """Computes exact ROC curve, AUC, and TPR @ 0% FPR (pure numpy)."""
    if not pos_scores or not neg_scores:
        return {"auc": 0.0, "tpr_at_0fp": 0.0, "threshold_0fp": 0.0, "fpr": [0.0, 1.0], "tpr": [0.0, 1.0]}
    pos = np.asarray(pos_scores, dtype=np.float64)
    neg = np.asarray(neg_scores, dtype=np.float64)
    thresholds = np.unique(np.concatenate([pos, neg, [np.inf, -np.inf]]))[::-1]
    fprs = [float(np.mean(neg >= thr)) for thr in thresholds]
    tprs = [float(np.mean(pos >= thr)) for thr in thresholds]
    auc = float(np.trapezoid(tprs, fprs))
    max_neg = float(np.max(neg))
    tpr_at_0fp = float(np.mean(pos > max_neg))
    return {
        "auc": auc,
        "tpr_at_0fp": tpr_at_0fp,
        "threshold_0fp": max_neg,
        "fpr": fprs,
        "tpr": tprs,
    }


def analyze_rear(bundle: RearBundle, img_dir: Path) -> dict[str, Any]:
    """Runs unconstrained float64 Rear oracle & writes 4-panel visual PNG."""
    p_img = bundle.load_primary_y()
    s_img = bundle.load_shadow_y()

    scale_x = WORK_W / float(bundle.primary_width)
    scale_y = WORK_H / float(bundle.primary_height)
    p_work = cv2.resize(p_img, (WORK_W, WORK_H), interpolation=cv2.INTER_AREA)

    s_diag = np.diag([scale_x, scale_y, 1.0])
    k_p_work = s_diag @ bundle.k_p
    h0_work_to_s = bundle.k_s @ bundle.r_mat @ np.linalg.inv(k_p_work)

    # Estimate pixel pitch of native Shadow per 1 work pixel for AA pre-blur
    center_w = np.array([[WORK_W * 0.5, WORK_H * 0.5], [WORK_W * 0.5 + 1.0, WORK_H * 0.5]])
    center_s = _proj_h(h0_work_to_s, center_w)
    nat_step = float(np.linalg.norm(center_s[1] - center_s[0]))
    if nat_step > 1.35:
        sigma = min(3.5, 0.45 * nat_step)
        ksize = int(math.ceil(sigma * 4.0)) | 1
        s_prefilt = cv2.GaussianBlur(s_img, (ksize, ksize), sigmaX=sigma, sigmaY=sigma)
    else:
        s_prefilt = s_img

    s_warped = cv2.warpPerspective(
        s_prefilt,
        h0_work_to_s,
        (WORK_W, WORK_H),
        flags=cv2.WARP_INVERSE_MAP | cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_CONSTANT,
        borderValue=0,
    )
    ones_s = np.full(s_img.shape, 255, dtype=np.uint8)
    valid_raw = cv2.warpPerspective(
        ones_s,
        h0_work_to_s,
        (WORK_W, WORK_H),
        flags=cv2.WARP_INVERSE_MAP | cv2.INTER_NEAREST,
        borderMode=cv2.BORDER_CONSTANT,
        borderValue=0,
    )
    valid_mask = cv2.erode(valid_raw, np.ones((17, 17), np.uint8), iterations=1)

    sift = cv2.SIFT_create(nfeatures=2500)
    kp_p, des_p = sift.detectAndCompute(p_work, valid_mask)
    kp_s, des_s = sift.detectAndCompute(s_warped, valid_mask)

    good_matches: list[tuple[int, int]] = []
    if des_p is not None and des_s is not None and len(kp_p) >= 8 and len(kp_s) >= 8:
        bf = cv2.BFMatcher(cv2.NORM_L2, crossCheck=False)
        knn_ps = bf.knnMatch(des_p, des_s, k=2)
        knn_sp = bf.knnMatch(des_s, des_p, k=2)

        best_sp: dict[int, int] = {}
        for pair in knn_sp:
            if len(pair) == 2 and pair[0].distance < 0.78 * pair[1].distance:
                best_sp[pair[0].queryIdx] = pair[0].trainIdx

        for pair in knn_ps:
            if len(pair) == 2 and pair[0].distance < 0.78 * pair[1].distance:
                m = pair[0]
                if best_sp.get(m.trainIdx) == m.queryIdx:
                    good_matches.append((m.queryIdx, m.trainIdx))

    n_matches = len(good_matches)
    f_s_px = float((bundle.k_s[0, 0] + bundle.k_s[1, 1]) * 0.5)
    baseline_mm = float(np.linalg.norm(bundle.t_vec) * 1000.0)

    out_png = img_dir / f"{bundle.bundle_id}.png"

    base_record: dict[str, Any] = {
        "facing": "rear",
        "bundle_id": bundle.bundle_id,
        "folder_group": bundle.folder_group,
        "audit_class": bundle.audit_class,
        "meta_scene_label": bundle.meta_scene_label,
        "label_mismatch": bundle.label_mismatch,
        "zoom_d10": bundle.zoom_d10,
        "lens_pair_id": bundle.lens_pair_id,
        "primary_gdc": bundle.primary_gdc,
        "shadow_gdc": bundle.shadow_gdc,
        "pair_skew_us": bundle.pair_skew_us,
        "imu_rot_urps": bundle.imu_rot_urps,
        "ambient_ev_milli": bundle.ambient_ev_milli,
        "burst_count": bundle.burst_count,
        "baseline_mm": round(baseline_mm, 2),
        "nat_step_s_per_work": round(nat_step, 3),
        "n_sift_matches": n_matches,
        "image_rel": f"images/{bundle.bundle_id}.png",
    }

    if n_matches < 15:
        _render_rear_png(
            out_png,
            bundle,
            p_work,
            s_warped,
            None,
            None,
            None,
            None,
            "INSUFFICIENT_FEATURES",
        )
        base_record.update(
            {
                "status": "INSUFFICIENT_FEATURES",
                "h_inlier_ratio": 0.0,
                "cal_epi_p50_px": 0.0,
                "cal_epi_p90_px": 0.0,
                "r_epi_p50_urad": 0.0,
                "r_epi_p75_urad": 0.0,
                "r_epi_p90_urad": 0.0,
                "r_perp_p50_urad": 0.0,
                "r_perp_p75_urad": 0.0,
                "r_perp_p90_urad": 0.0,
                "r_perp_center_urad": 0.0,
                "r_perp_outer_urad": 0.0,
                "quad2_epi_p90_urad": 0.0,
                "quad2_epi_snr": 0.0,
                "dense_quad2_epi_p90_urad": 0.0,
                "dense_perp_p50_urad": 0.0,
                "dense_epi_snr": 0.0,
                "dense_3d_area_pct": 0.0,
            }
        )
        return base_record

    pts_p_work = np.array([kp_p[i].pt for i, _ in good_matches], dtype=np.float64)
    pts_w_work = np.array([kp_s[j].pt for _, j in good_matches], dtype=np.float64)
    pts_p_nat = np.stack([pts_p_work[:, 0] / scale_x, pts_p_work[:, 1] / scale_y], axis=1)
    pts_s_nat = _proj_h(h0_work_to_s, pts_w_work)

    # Calibrated epipolar error test
    f_cal = np.linalg.inv(bundle.k_s).T @ _skew(bundle.t_vec) @ bundle.r_mat @ np.linalg.inv(bundle.k_p)
    cal_epi_err = _sampson_epipolar_dist(f_cal, pts_p_nat, pts_s_nat)

    # Fit best global 8-DOF homography in symmetric work coordinates using MAGSAC
    h_plane, inlier_mask = cv2.findHomography(
        pts_p_work, pts_w_work, method=cv2.USAC_MAGSAC, ransacReprojThreshold=1.5
    )
    if h_plane is None:
        h_plane = np.eye(3, dtype=np.float64)
        inliers = np.zeros(n_matches, dtype=bool)
    else:
        inliers = inlier_mask.ravel().astype(bool)

    h_nat = h0_work_to_s @ h_plane @ s_diag
    pts_s_pred = _proj_h(h_nat, pts_p_nat)
    dr_s = pts_s_nat - pts_s_pred

    e_s, e_perp = _shadow_epipolar_axes(pts_s_nat, bundle.k_s, bundle.t_vec)
    r_epi_urad = np.abs(np.sum(dr_s * e_s, axis=1)) * (1e6 / f_s_px)
    r_perp_urad = np.abs(np.sum(dr_s * e_perp, axis=1)) * (1e6 / f_s_px)

    # Radial distortion check on Primary intrinsics (center vs outer ring)
    fx_p = float(bundle.k_p[0, 0])
    fy_p = float(bundle.k_p[1, 1])
    cx_p = float(bundle.k_p[0, 2])
    cy_p = float(bundle.k_p[1, 2])
    r_norm = np.hypot((pts_p_nat[:, 0] - cx_p) / fx_p, (pts_p_nat[:, 1] - cy_p) / fy_p)
    center_mask = r_norm < 0.30
    outer_mask = r_norm >= 0.30
    r_perp_center = float(np.percentile(r_perp_urad[center_mask], 75)) if np.any(center_mask) else 0.0
    r_perp_outer = float(np.percentile(r_perp_urad[outer_mask], 75)) if np.any(outer_mask) else 0.0

    # Quadrant P90 along epipolar axis (>= 8 matches per quadrant)
    quads = _quadrant_indices(pts_p_nat, bundle.primary_width, bundle.primary_height)
    q_p90 = []
    for q in range(4):
        qm = quads == q
        if int(np.count_nonzero(qm)) >= 6:
            q_p90.append(float(np.percentile(r_epi_urad[qm], 90)))
        else:
            q_p90.append(0.0)
    q_p90_sorted = sorted(q_p90, reverse=True)
    quad2_epi_p90 = q_p90_sorted[1]
    r_perp_p75 = float(np.percentile(r_perp_urad, 75))
    quad2_epi_snr = quad2_epi_p90 / max(r_perp_p75, FLOOR_URAD)

    # Dense DIS optical flow on H_nat-aligned Shadow
    s_aligned = cv2.warpPerspective(
        s_prefilt,
        h_nat,
        (WORK_W, WORK_H),
        flags=cv2.WARP_INVERSE_MAP | cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_CONSTANT,
        borderValue=0,
    )
    valid_h_raw = cv2.warpPerspective(
        ones_s,
        h_nat,
        (WORK_W, WORK_H),
        flags=cv2.WARP_INVERSE_MAP | cv2.INTER_NEAREST,
        borderMode=cv2.BORDER_CONSTANT,
        borderValue=0,
    )
    valid_h = cv2.erode(valid_h_raw, np.ones((19, 19), np.uint8), iterations=1)
    s_aligned_ae = _fit_ae_gain_bias(s_aligned, p_work, valid_h)

    dis = cv2.DISOpticalFlow_create(cv2.DISOPTICAL_FLOW_PRESET_MEDIUM)
    flow = dis.calc(p_work, s_aligned_ae, None)

    # Compute dense flow vectors decomposed along native Shadow (e_S, e_perp)
    ys_idx, xs_idx = np.mgrid[0:WORK_H, 0:WORK_W]
    p_grid_nat = np.stack([xs_idx.ravel() / scale_x, ys_idx.ravel() / scale_y], axis=1)
    p_flow_nat = np.stack(
        [(xs_idx + flow[:, :, 0]).ravel() / scale_x, (ys_idx + flow[:, :, 1]).ravel() / scale_y],
        axis=1,
    )
    s_base = _proj_h(h_nat, p_grid_nat)
    s_flow = _proj_h(h_nat, p_flow_nat)
    dr_dense = s_flow - s_base
    e_s_d, e_perp_d = _shadow_epipolar_axes(s_base, bundle.k_s, bundle.t_vec)
    flow_epi_map = (np.sum(dr_dense * e_s_d, axis=1) * (1e6 / f_s_px)).reshape((WORK_H, WORK_W))
    flow_perp_map = (np.sum(dr_dense * e_perp_d, axis=1) * (1e6 / f_s_px)).reshape((WORK_H, WORK_W))

    vm = valid_h > 0
    if int(np.count_nonzero(vm)) >= 1000:
        dense_perp_p50 = float(np.median(np.abs(flow_perp_map[vm])))
        dense_q_p90 = []
        hw, hh = WORK_W // 2, WORK_H // 2
        for (y0, y1, x0, x1) in [
            (0, hh, 0, hw),
            (0, hh, hw, WORK_W),
            (hh, WORK_H, 0, hw),
            (hh, WORK_H, hw, WORK_W),
        ]:
            q_vm = vm[y0:y1, x0:x1]
            if int(np.count_nonzero(q_vm)) >= 400:
                dense_q_p90.append(float(np.percentile(np.abs(flow_epi_map[y0:y1, x0:x1][q_vm]), 90)))
            else:
                dense_q_p90.append(0.0)
        dense_q_p90.sort(reverse=True)
        dense_quad2_epi_p90 = dense_q_p90[1]
        dense_epi_snr = dense_quad2_epi_p90 / max(dense_perp_p50, FLOOR_URAD)
        area_3d = (np.abs(flow_epi_map[vm]) > 2000.0) & (
            np.abs(flow_epi_map[vm]) > 3.0 * np.maximum(np.abs(flow_perp_map[vm]), 200.0)
        )
        dense_3d_area_pct = float(np.mean(area_3d) * 100.0)
    else:
        dense_perp_p50 = 0.0
        dense_quad2_epi_p90 = 0.0
        dense_epi_snr = 0.0
        dense_3d_area_pct = 0.0

    _render_rear_png(
        out_png,
        bundle,
        p_work,
        s_aligned_ae,
        flow_epi_map,
        vm,
        r_epi_urad,
        r_perp_urad,
        f"quad2={quad2_epi_p90:.0f} urad (SNR={quad2_epi_snr:.2f}) | dense_SNR={dense_epi_snr:.2f}",
        quads=quads,
    )

    base_record.update(
        {
            "status": "OK",
            "h_inlier_ratio": round(float(np.mean(inliers)), 4),
            "cal_epi_p50_px": round(float(np.percentile(cal_epi_err, 50)), 2),
            "cal_epi_p90_px": round(float(np.percentile(cal_epi_err, 90)), 2),
            "r_epi_p50_urad": round(float(np.percentile(r_epi_urad, 50)), 1),
            "r_epi_p75_urad": round(float(np.percentile(r_epi_urad, 75)), 1),
            "r_epi_p90_urad": round(float(np.percentile(r_epi_urad, 90)), 1),
            "r_perp_p50_urad": round(float(np.percentile(r_perp_urad, 50)), 1),
            "r_perp_p75_urad": round(r_perp_p75, 1),
            "r_perp_p90_urad": round(float(np.percentile(r_perp_urad, 90)), 1),
            "r_perp_center_urad": round(r_perp_center, 1),
            "r_perp_outer_urad": round(r_perp_outer, 1),
            "quad2_epi_p90_urad": round(quad2_epi_p90, 1),
            "quad2_epi_snr": round(quad2_epi_snr, 2),
            "dense_quad2_epi_p90_urad": round(dense_quad2_epi_p90, 1),
            "dense_perp_p50_urad": round(dense_perp_p50, 1),
            "dense_epi_snr": round(dense_epi_snr, 2),
            "dense_3d_area_pct": round(dense_3d_area_pct, 2),
        }
    )
    return base_record


def _render_rear_png(
    out_path: Path,
    bundle: RearBundle,
    p_work: np.ndarray,
    s_aligned: np.ndarray,
    flow_epi_map: np.ndarray | None,
    valid_mask: np.ndarray | None,
    r_epi_urad: np.ndarray | None,
    r_perp_urad: np.ndarray | None,
    subtitle: str,
    quads: np.ndarray | None = None,
) -> None:
    fig, axes = plt.subplots(2, 2, figsize=(12, 7.2), dpi=110)
    fig.suptitle(
        f"{bundle.bundle_id} | {bundle.audit_class} (zoom={bundle.zoom_d10/10:.1f}x, "
        f"pGDC={bundle.primary_gdc}, skew={bundle.pair_skew_us}us, burst={bundle.burst_count}, "
        f"EV={bundle.ambient_ev_milli/1000:.1f})\n{subtitle}",
        fontsize=9.5,
    )

    axes[0, 0].imshow(p_work, cmap="gray", vmin=0, vmax=255)
    axes[0, 0].set_title("Primary Luma (960x540)", fontsize=9)
    axes[0, 0].axis("off")

    axes[0, 1].imshow(s_aligned, cmap="gray", vmin=0, vmax=255)
    axes[0, 1].set_title("H-Aligned Shadow Luma (AE-matched)", fontsize=9)
    axes[0, 1].axis("off")

    if flow_epi_map is not None and valid_mask is not None:
        disp = np.where(valid_mask, np.clip(flow_epi_map, -8000.0, 8000.0), np.nan)
        cmap = plt.get_cmap("RdBu_r").copy()
        cmap.set_bad(color="#222222")
        im = axes[1, 0].imshow(disp, cmap=cmap, vmin=-8000.0, vmax=8000.0)
        fig.colorbar(im, ax=axes[1, 0], fraction=0.046, pad=0.03, label="urad")
        axes[1, 0].set_title("Dense Epipolar Residual vs Plane (clipped +-8000 urad)", fontsize=9)
    else:
        axes[1, 0].text(0.5, 0.5, "Insufficient SIFT Matches", ha="center", va="center")
    axes[1, 0].axis("off")

    ax_sc = axes[1, 1]
    if r_epi_urad is not None and r_perp_urad is not None and quads is not None:
        colors = ["#1f77b4", "#ff7f0e", "#2ca02c", "#d62728"]
        for q in range(4):
            qm = quads == q
            if np.any(qm):
                ax_sc.scatter(
                    np.minimum(r_perp_urad[qm], 10000.0),
                    np.minimum(r_epi_urad[qm], 20000.0),
                    s=14,
                    alpha=0.7,
                    color=colors[q],
                    label=f"Q{q}",
                )
        lim = max(1200.0, float(np.percentile(r_perp_urad, 95)) * 1.4)
        ax_sc.plot([0, lim], [0, lim], "k--", lw=1.0, label="y=x")
        ax_sc.set_xlim(0, min(lim, 10000.0))
        ax_sc.set_ylim(0, max(2000.0, min(float(np.percentile(r_epi_urad, 98)) * 1.15, 20000.0)))
        ax_sc.set_xlabel("|r_perp| (urad) [model / distortion error]")
        ax_sc.set_ylabel("|r_epi| (urad) [parallax off plane]")
        ax_sc.set_title("Sparse SIFT Plane Residuals by Quadrant", fontsize=9)
        ax_sc.legend(fontsize=7, loc="upper right")
        ax_sc.grid(alpha=0.25)
    else:
        ax_sc.text(0.5, 0.5, "No Sparse Residual Plot", ha="center", va="center")
        ax_sc.axis("off")

    fig.tight_layout(rect=[0, 0, 1, 0.92])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)


def analyze_front(bundle: FrontBundle, img_dir: Path) -> dict[str, Any]:
    """Runs unconstrained float64 Front TrueDepth 3D plane-fit oracle."""
    depth_mm = bundle.load_depth_mm()
    h, w = depth_mm.shape
    valid = np.isfinite(depth_mm) & (depth_mm >= 150.0) & (depth_mm <= 3000.0)
    valid_pct = float(np.mean(valid) * 100.0)

    out_png = img_dir / f"{bundle.bundle_id}.png"
    base_record: dict[str, Any] = {
        "facing": "front",
        "bundle_id": bundle.bundle_id,
        "audit_class": bundle.audit_class,
        "meta_scene_label": bundle.meta_scene_label,
        "label_mismatch": bundle.label_mismatch,
        "td_accuracy_abs": bundle.td_accuracy_abs,
        "td_quality_high": bundle.td_quality_high,
        "td_is_filtered": bundle.td_is_filtered,
        "depth_skew_us": bundle.depth_skew_us,
        "imu_rot_urps": bundle.imu_rot_urps,
        "valid_pct": round(valid_pct, 1),
        "image_rel": f"images/{bundle.bundle_id}.png",
    }

    if valid_pct < 10.0:
        base_record.update(
            {
                "status": "LOW_VALID",
                "z_median_mm": 0.0,
                "sigma_td_mm": 0.0,
                "quad2_p75_mm": 0.0,
                "p95_mm": 0.0,
                "z_relief": 0.0,
            }
        )
        return base_record

    ys, xs = np.mgrid[0:h, 0:w]
    vx = xs[valid].astype(np.float64)
    vy = ys[valid].astype(np.float64)
    vz = depth_mm[valid]

    # Undistort pixels using Apple inverseLensDistortionLut matching front_truedepth.rs
    if bundle.inverse_lut.size >= 2:
        dcx, dcy = bundle.distortion_center
        r_max = math.hypot(max(dcx, (w - 1) - dcx), max(dcy, (h - 1) - dcy))
        if r_max > 0.0:
            dx_c = vx - dcx
            dy_c = vy - dcy
            r = np.hypot(dx_c, dy_c)
            pos = np.clip(r / r_max, 0.0, 1.0) * (bundle.inverse_lut.size - 1)
            idx0 = np.minimum(np.floor(pos).astype(np.int32), bundle.inverse_lut.size - 2)
            frac = pos - idx0
            mag = (1.0 - frac) * bundle.inverse_lut[idx0] + frac * bundle.inverse_lut[idx0 + 1]
            mag = np.clip(mag, -0.5, 0.5)
            vx_u = vx + mag * dx_c
            vy_u = vy + mag * dy_c
        else:
            vx_u, vy_u = vx, vy
    else:
        vx_u, vy_u = vx, vy

    fx, fy, cx, cy = bundle.k_td
    pts = np.stack(
        [(vx_u - cx) * vz / fx, (vy_u - cy) * vz / fy, vz],
        axis=1,
    )
    z_med = float(np.median(vz))
    sigma_td = 1.5 + 4.0e-6 * (z_med * z_med)
    gate = max(6.0, 2.0 * sigma_td)

    # Subsample deterministically for fast 300-iter RANSAC
    stride_pts = pts[:: max(1, pts.shape[0] // 4000)]
    rng = np.random.default_rng(42)
    best_inliers = np.zeros(stride_pts.shape[0], dtype=bool)
    best_cnt = 0
    best_normal = np.array([0.0, 0.0, 1.0])
    best_d = -z_med

    for _ in range(300):
        idx = rng.choice(stride_pts.shape[0], size=3, replace=False)
        p0, p1, p2 = stride_pts[idx]
        n = np.cross(p1 - p0, p2 - p0)
        n_norm = float(np.linalg.norm(n))
        if n_norm < 1e-6:
            continue
        n /= n_norm
        d = -float(np.dot(n, p0))
        inl = np.abs(stride_pts @ n + d) <= gate
        cnt = int(np.count_nonzero(inl))
        if cnt > best_cnt:
            best_cnt = cnt
            best_inliers = inl
            best_normal = n
            best_d = d

    if best_cnt >= 12:
        inl_pts = stride_pts[best_inliers]
        centroid = np.mean(inl_pts, axis=0)
        _, _, vt = np.linalg.svd(inl_pts - centroid, full_matrices=False)
        n = vt[-1]
        if n[2] < 0:
            n = -n
        d = -float(np.dot(n, centroid))
    else:
        n, d = best_normal, best_d

    signed_res = pts @ n + d
    abs_res = np.abs(signed_res)
    qx = vx >= (w * 0.5)
    qy = vy >= (h * 0.5)
    q_idx = qy.astype(np.int32) * 2 + qx.astype(np.int32)
    q_p75 = [
        float(np.percentile(abs_res[q_idx == q], 75)) if int(np.count_nonzero(q_idx == q)) >= 20 else 0.0
        for q in range(4)
    ]
    q_p75.sort(reverse=True)
    quad2_p75 = q_p75[1]
    p95_mm = float(np.percentile(abs_res, 95))
    z_relief = quad2_p75 / sigma_td

    # Render 2-panel TrueDepth visual PNG
    res_map = np.full((h, w), np.nan, dtype=np.float64)
    res_map[valid] = np.clip(signed_res, -50.0, 50.0)
    depth_vis = np.where(valid, depth_mm, np.nan)

    fig, axes = plt.subplots(1, 2, figsize=(10.5, 4.3), dpi=110)
    fig.suptitle(
        f"{bundle.bundle_id} | {bundle.audit_class} | z_med={z_med:.0f}mm, "
        f"quad2={quad2_p75:.1f}mm, sigma={sigma_td:.1f}mm, relief={z_relief:.2f}x",
        fontsize=9.5,
    )
    cmap_d = plt.get_cmap("turbo").copy()
    cmap_d.set_bad("#222222")
    im0 = axes[0].imshow(depth_vis, cmap=cmap_d, vmin=150.0, vmax=2600.0)
    fig.colorbar(im0, ax=axes[0], fraction=0.046, pad=0.03, label="mm")
    axes[0].set_title("Unfiltered TrueDepth Map (mm)", fontsize=9)
    axes[0].axis("off")

    cmap_r = plt.get_cmap("RdBu_r").copy()
    cmap_r.set_bad("#222222")
    im1 = axes[1].imshow(res_map, cmap=cmap_r, vmin=-50.0, vmax=50.0)
    fig.colorbar(im1, ax=axes[1], fraction=0.046, pad=0.03, label="mm")
    axes[1].set_title("3D Plane-Fit Residual (clipped +-50 mm)", fontsize=9)
    axes[1].axis("off")

    fig.tight_layout(rect=[0, 0, 1, 0.91])
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png)
    plt.close(fig)

    base_record.update(
        {
            "status": "OK",
            "z_median_mm": round(z_med, 1),
            "sigma_td_mm": round(sigma_td, 2),
            "quad2_p75_mm": round(quad2_p75, 2),
            "p95_mm": round(p95_mm, 2),
            "z_relief": round(z_relief, 2),
        }
    )
    return base_record


def _render_summary_plots(
    rear_recs: list[dict[str, Any]],
    front_recs: list[dict[str, Any]],
    out_dir: Path,
) -> dict[str, Any]:
    class_colors = {
        "INDOOR_3D": "#2ca02c",
        "OUTDOOR_3D": "#1f77b4",
        "FLAT_DISPLAY_1X2X": "#d62728",
        "FLAT_DISPLAY_05X": "#ff7f0e",
        "BLANK_WALL": "#7f7f7f",
    }

    # 1. Rear Scatter: quad2_epi_p90 vs r_perp_p75 & dense_quad2 vs dense_perp
    fig, axes = plt.subplots(1, 2, figsize=(12.5, 5.2), dpi=120)
    ok_rear = [r for r in rear_recs if r["status"] == "OK"]
    for cls, col in class_colors.items():
        sub = [r for r in ok_rear if r["audit_class"] == cls]
        if not sub:
            continue
        axes[0].scatter(
            [r["r_perp_p75_urad"] for r in sub],
            [r["quad2_epi_p90_urad"] for r in sub],
            s=55,
            color=col,
            edgecolors="k",
            linewidths=0.5,
            label=f"{cls} (n={len(sub)})",
        )
        axes[1].scatter(
            [r["dense_perp_p50_urad"] for r in sub],
            [r["dense_quad2_epi_p90_urad"] for r in sub],
            s=55,
            color=col,
            edgecolors="k",
            linewidths=0.5,
            label=f"{cls} (n={len(sub)})",
        )
    axes[0].set_xscale("log")
    axes[0].set_yscale("log")
    axes[0].set_xlabel("Off-Epipolar Noise r_perp_p75 (urad)")
    axes[0].set_ylabel("Sparse Quad-2 Epipolar Jump P90 (urad)")
    axes[0].set_title("Sparse SIFT Plane-Model Residual Space")
    axes[0].grid(True, which="both", alpha=0.25)
    axes[0].legend(fontsize=8)

    axes[1].set_xscale("log")
    axes[1].set_yscale("log")
    axes[1].set_xlabel("Dense Flow Off-Epipolar Median (urad)")
    axes[1].set_ylabel("Dense DIS Quad-2 Epipolar P90 (urad)")
    axes[1].set_title("Dense Optical Flow Residual Space")
    axes[1].grid(True, which="both", alpha=0.25)
    axes[1].legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(out_dir / "summary_rear_scatter.png")
    plt.close(fig)

    # 2. ROC Curves (Indoor 3D vs Flat+Wall; and All 3D vs Flat+Wall; and Front 3D vs Flat)
    neg_rear = [r for r in ok_rear if r["audit_class"] in ("FLAT_DISPLAY_1X2X", "FLAT_DISPLAY_05X", "BLANK_WALL")]
    pos_indoor = [r for r in ok_rear if r["audit_class"] == "INDOOR_3D"]
    pos_all3d = [r for r in ok_rear if r["audit_class"] in ("INDOOR_3D", "OUTDOOR_3D")]

    rocs = {
        "rear_indoor_sparse_snr": _compute_roc(
            [r["quad2_epi_snr"] for r in pos_indoor],
            [r["quad2_epi_snr"] for r in neg_rear],
        ),
        "rear_indoor_dense_snr": _compute_roc(
            [r["dense_epi_snr"] for r in pos_indoor],
            [r["dense_epi_snr"] for r in neg_rear],
        ),
        "rear_indoor_nonplanar": _compute_roc(
            [1.0 - r["h_inlier_ratio"] for r in pos_indoor],
            [1.0 - r["h_inlier_ratio"] for r in neg_rear],
        ),
        "rear_all3d_sparse_snr": _compute_roc(
            [r["quad2_epi_snr"] for r in pos_all3d],
            [r["quad2_epi_snr"] for r in neg_rear],
        ),
        "front_truedepth_relief": _compute_roc(
            [r["z_relief"] for r in front_recs if r["audit_class"] == "FRONT_SELFIE_3D"],
            [r["z_relief"] for r in front_recs if r["audit_class"] == "FRONT_FLAT_DISPLAY"],
        ),
    }

    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8), dpi=120)
    for key, label, col in [
        ("rear_indoor_sparse_snr", "Rear Indoor vs Flat/Wall (Sparse SNR)", "#1f77b4"),
        ("rear_indoor_dense_snr", "Rear Indoor vs Flat/Wall (Dense SNR)", "#2ca02c"),
        ("rear_indoor_nonplanar", "Rear Indoor vs Flat/Wall (1 - H_inlier)", "#ff7f0e"),
        ("rear_all3d_sparse_snr", "Rear All 3D vs Flat/Wall (Sparse SNR)", "#9467bd"),
    ]:
        r = rocs[key]
        axes[0].plot(r["fpr"], r["tpr"], lw=2.0, color=col, label=f"{label}\nAUC={r['auc']:.3f}, TPR@0FP={r['tpr_at_0fp']*100:.0f}%")
    axes[0].plot([0, 1], [0, 1], "k--", lw=1, alpha=0.5)
    axes[0].set_title("Rear Stereo Float64 Oracle ROC")
    axes[0].set_xlabel("False Positive Rate (Flat Displays + Blank Walls)")
    axes[0].set_ylabel("True Positive Rate")
    axes[0].legend(fontsize=7.5, loc="lower right")
    axes[0].grid(alpha=0.25)

    rf = rocs["front_truedepth_relief"]
    axes[1].plot(
        rf["fpr"],
        rf["tpr"],
        lw=2.2,
        color="#d62728",
        label=f"Front TrueDepth Relief\nAUC={rf['auc']:.3f}, TPR@0FP={rf['tpr_at_0fp']*100:.0f}%",
    )
    axes[1].plot([0, 1], [0, 1], "k--", lw=1, alpha=0.5)
    axes[1].set_title("Front TrueDepth Float64 Oracle ROC")
    axes[1].set_xlabel("False Positive Rate (Flat Displays)")
    axes[1].set_ylabel("True Positive Rate (Selfies)")
    axes[1].legend(fontsize=8, loc="lower right")
    axes[1].grid(alpha=0.25)
    fig.tight_layout()
    fig.savefig(out_dir / "summary_roc.png")
    plt.close(fig)

    # 3. Capture-layer Defect Audit: Center vs Outer distortion error, Skew, and Burst counts
    fig, axes = plt.subplots(1, 3, figsize=(13.5, 4.3), dpi=120)
    flat_recs = [r for r in ok_rear if "FLAT_DISPLAY" in r["audit_class"]]
    if flat_recs:
        x = np.arange(len(flat_recs))
        w_bar = 0.36
        axes[0].bar(x - w_bar / 2, [r["r_perp_center_urad"] for r in flat_recs], width=w_bar, label="Center (r<0.30)")
        axes[0].bar(x + w_bar / 2, [r["r_perp_outer_urad"] for r in flat_recs], width=w_bar, label="Outer (r>=0.30)")
        axes[0].set_xticks(x)
        axes[0].set_xticklabels([r["bundle_id"][-8:] for r in flat_recs], rotation=45, ha="right", fontsize=7.5)
        axes[0].set_ylabel("Off-Epipolar Error P75 (urad)")
        axes[0].set_title("Flat Displays: Center vs Outer Distortion")
        axes[0].legend(fontsize=7.5)
        axes[0].grid(axis="y", alpha=0.25)

    axes[1].hist([r["pair_skew_us"] for r in rear_recs], bins=10, color="#1f77b4", edgecolor="k")
    axes[1].set_xlabel("Primary-Shadow Skew (us)")
    axes[1].set_ylabel("Count")
    axes[1].set_title("Rear Pair Sync Skew Distribution")
    axes[1].grid(axis="y", alpha=0.25)

    bursts = [r["burst_count"] for r in rear_recs]
    b_vals, b_cnts = np.unique(bursts, return_counts=True)
    axes[2].bar([str(v) for v in b_vals], b_cnts, color="#ff7f0e", edgecolor="k")
    axes[2].set_xlabel("Short-Shutter Burst Frames Saved")
    axes[2].set_ylabel("Capture Count (out of 33)")
    axes[2].set_title("Short-Shutter Burst Starvation Audit")
    axes[2].grid(axis="y", alpha=0.25)

    fig.tight_layout()
    fig.savefig(out_dir / "summary_capture_audit.png")
    plt.close(fig)

    return rocs


def _write_html_report(
    rear_recs: list[dict[str, Any]],
    front_recs: list[dict[str, Any]],
    rocs: dict[str, Any],
    out_dir: Path,
) -> None:
    def td(v: Any) -> str:
        return f"<td>{html.escape(str(v))}</td>"

    rear_rows = []
    for r in rear_recs:
        badge = " <span style='color:#c00;font-weight:bold'>(LABEL MISMATCH)</span>" if r["label_mismatch"] else ""
        rear_rows.append(
            "<tr>"
            f"<td><a href='{html.escape(r['image_rel'])}'>{html.escape(r['bundle_id'])}</a>{badge}</td>"
            + td(r["audit_class"])
            + td(f"{r['zoom_d10']/10:.1f}x")
            + td(f"p={r['primary_gdc']} / s={r['shadow_gdc']}")
            + td(r["pair_skew_us"])
            + td(r["burst_count"])
            + td(r["n_sift_matches"])
            + td(r["h_inlier_ratio"])
            + td(r["r_perp_center_urad"])
            + td(r["r_perp_outer_urad"])
            + td(r["quad2_epi_p90_urad"])
            + td(r["quad2_epi_snr"])
            + td(r["dense_quad2_epi_p90_urad"])
            + td(r["dense_epi_snr"])
            + "</tr>"
        )

    front_rows = []
    for f in front_recs:
        front_rows.append(
            "<tr>"
            f"<td><a href='{html.escape(f['image_rel'])}'>{html.escape(f['bundle_id'])}</a></td>"
            + td(f["audit_class"])
            + td(f["valid_pct"])
            + td(f["z_median_mm"])
            + td(f["sigma_td_mm"])
            + td(f["quad2_p75_mm"])
            + td(f["p95_mm"])
            + td(f["z_relief"])
            + "</tr>"
        )

    roc_items = "".join(
        f"<li><b>{html.escape(k)}</b>: AUC = {v['auc']:.3f}, "
        f"TPR @ 0% FPR = {v['tpr_at_0fp']*100:.1f}% (threshold > {v['threshold_0fp']:.2f})</li>"
        for k, v in rocs.items()
    )

    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Esper Stage 0 Visual Oracle Report</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 24px; color: #1a1a1a; }}
table {{ border-collapse: collapse; font-size: 12px; width: 100%; margin: 16px 0; }}
th, td {{ border: 1px solid #d0d7de; padding: 5px 8px; text-align: right; }}
th {{ background: #f6f8fa; position: sticky; top: 0; }}
td:first-child, th:first-child, td:nth-child(2), th:nth-child(2) {{ text-align: left; }}
.plots img {{ max-width: 100%; border: 1px solid #d0d7de; margin: 8px 0; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 12px; }}
.card {{ border: 1px solid #d0d7de; padding: 8px; border-radius: 6px; }}
.card img {{ width: 100%; }}
</style>
</head>
<body>
<h1>Esper Layer 1 — Stage 0 Offline Float64 Visual Oracle</h1>
<p>Captures analyzed: <b>{len(rear_recs)}</b> Rear bundles + <b>{len(front_recs)}</b> Front TrueDepth bundles.</p>

<h2>1. Summary ROC &amp; Signal Ceiling</h2>
<ul>{roc_items}</ul>
<div class="plots">
  <img src="summary_roc.png" alt="ROC curves">
  <img src="summary_rear_scatter.png" alt="Rear scatter">
  <img src="summary_capture_audit.png" alt="Capture audit">
</div>

<h2>2. Rear Captures Table ({len(rear_recs)})</h2>
<table>
<thead>
<tr>
<th>Bundle ID</th><th>Class</th><th>Zoom</th><th>GDC</th><th>Skew (us)</th><th>Burst</th>
<th>SIFT</th><th>H inlier</th><th>Perp Ctr</th><th>Perp Out</th>
<th>Sparse Q2 P90</th><th>Sparse SNR</th><th>Dense Q2 P90</th><th>Dense SNR</th>
</tr>
</thead>
<tbody>
{''.join(rear_rows)}
</tbody>
</table>

<h2>3. Front TrueDepth Captures Table ({len(front_recs)})</h2>
<table>
<thead>
<tr>
<th>Bundle ID</th><th>Class</th><th>Valid %</th><th>Z Med (mm)</th>
<th>Sigma (mm)</th><th>Quad2 P75 (mm)</th><th>P95 (mm)</th><th>Relief SNR</th>
</tr>
</thead>
<tbody>
{''.join(front_rows)}
</tbody>
</table>

<h2>4. Per-Capture Visual Diagnostics</h2>
<div class="grid">
{''.join(f"<div class='card'><a href='{html.escape(r['image_rel'])}'><img loading='lazy' src='{html.escape(r['image_rel'])}' alt='{html.escape(r['bundle_id'])}'></a></div>" for r in rear_recs + front_recs)}
</div>
</body>
</html>
"""
    (out_dir / "index.html").write_text(page, encoding="utf-8")


def main() -> None:
    t0 = time.perf_counter()
    repo_root = Path(__file__).resolve().parents[2]
    out_dir = Path(__file__).resolve().parent / "reports" / "stage0"
    img_dir = out_dir / "images"
    out_dir.mkdir(parents=True, exist_ok=True)
    img_dir.mkdir(parents=True, exist_ok=True)

    rear_bundles, front_bundles = discover_bundles(repo_root)
    write_manifest_csv(rear_bundles, front_bundles, out_dir / "manifest.csv")

    rear_recs = [analyze_rear(b, img_dir) for b in rear_bundles]
    front_recs = [analyze_front(b, img_dir) for b in front_bundles]
    rocs = _render_summary_plots(rear_recs, front_recs, out_dir)
    _write_html_report(rear_recs, front_recs, rocs, out_dir)

    metrics = {
        "counts": {
            "rear": len(rear_recs),
            "front": len(front_recs),
        },
        "roc": {
            k: {
                "auc": round(v["auc"], 4),
                "tpr_at_0fp": round(v["tpr_at_0fp"], 4),
                "threshold_0fp": round(v["threshold_0fp"], 4),
            }
            for k, v in rocs.items()
        },
        "rear": rear_recs,
        "front": front_recs,
    }
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    dt = time.perf_counter() - t0
    print(f"Stage 0 complete in {dt:.2f}s: {len(rear_recs)} Rear + {len(front_recs)} Front bundles.")
    print(f"Report: {out_dir / 'index.html'}")
    print("\n=== ORACLE ROC SUMMARY ===")
    for k, v in metrics["roc"].items():
        print(f"  {k:26s}: AUC={v['auc']:.3f}  TPR@0%FP={v['tpr_at_0fp']*100:5.1f}%  (thr>{v['threshold_0fp']:.2f})")

    print("\n=== CAPTURE-LAYER AUDIT (33 Rear) ===")
    gdc_mismatch = sum(1 for r in rear_recs if (not r["primary_gdc"]) != (not r["shadow_gdc"]))
    burst01 = sum(1 for r in rear_recs if r["burst_count"] <= 1)
    skew_gt_1ms = sum(1 for r in rear_recs if r["pair_skew_us"] > 1000)
    print(f"  GDC mismatch (Primary!=Shadow): {gdc_mismatch}/{len(rear_recs)}")
    print(f"  Burst starved (burst_count<=1): {burst01}/{len(rear_recs)}")
    print(f"  Pair skew > 1000 us:            {skew_gt_1ms}/{len(rear_recs)}")

    print("\n=== REAR PER-CLASS SUMMARY ===")
    print(f"{'Bundle':38s} | {'Class':17s} | {'Z':3s} | {'Skew':5s} | {'SIFT':4s} | {'Hin':5s} | {'P_ctr':5s} | {'P_out':5s} | {'Q2epi':6s} | {'SpSNR':5s} | {'DnQ2':6s} | {'DnSNR':5s}")
    print("-" * 135)
    for r in rear_recs:
        print(
            f"{r['bundle_id'][-38:]:38s} | {r['audit_class']:17s} | {r['zoom_d10']/10:3.1f} | "
            f"{r['pair_skew_us']:5d} | {r['n_sift_matches']:4d} | {r['h_inlier_ratio']:5.2f} | "
            f"{r['r_perp_center_urad']:5.0f} | {r['r_perp_outer_urad']:5.0f} | "
            f"{r['quad2_epi_p90_urad']:6.0f} | {r['quad2_epi_snr']:5.2f} | "
            f"{r['dense_quad2_epi_p90_urad']:6.0f} | {r['dense_epi_snr']:5.2f}"
        )


if __name__ == "__main__":
    main()
