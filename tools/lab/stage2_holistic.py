"""Stage 2: Holistic 3-constant self-calibrating geometry + 6x4 spatial tile planarity evaluation."""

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
import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as patches
import matplotlib.pyplot as plt
import numpy as np

from loader import FrontBundle, RearBundle, discover_bundles
from stage0_oracle import (
    _compute_roc,
    _proj_h,
    _sampson_epipolar_dist,
    _shadow_epipolar_axes,
    _skew,
)

# ==============================================================================
# Minimal 3-Constant Physics Model (Zero per-zoom or per-scene magic thresholds)
# ==============================================================================
N_MIN_REAR = 30                 # Constant 1a: min epipolar-consistent matches (across >= 3 quadrants)
MIN_OBS_TILES_REAR = 4          # Min observable 6x4 tiles (4 projective DoF of homography)
VALID_PCT_MIN_FRONT = 25.0      # Constant 1b: min valid depth pixel percentage on Front TrueDepth

K_SIGMA = 2.25                  # Constant 2: self-calibrating plane tolerance multiplier (sigma_perp)
REAR_FLOOR_URAD = 300.0         # Physical sub-pixel matching quantization floor (urad)
FRONT_FLOOR_MM = 12.0           # TrueDepth quantization noise floor (mm)

P_LOW = 0.10                    # Constant 3a: <= 0.10 non-planar => PLANAR_CONSISTENT
P_HIGH = 0.18                   # Constant 3b: >= 0.18 non-planar => 3D_VERIFIED (else INCONCLUSIVE)

# Fixed 6x4 spatial tile grid parameters (uniform across 0.5x, 1x, 2x, Rear, and Front)
TILE_COLS = 6
TILE_ROWS = 4
MIN_TILE_REAR_MATCHES = 5
MIN_TILE_FRONT_PIXELS = 50
TILE_NONPLANAR_THRESHOLD = 0.25

WORK_W = 960
WORK_H = 540

ALL_ROOTS = (
    "FrontLogs/raw_captures",
    "OutsideLogs/raw_captures",
    "RearFlatScreenLogs/raw_captures",
    "RearIndoorAndWall/raw_captures",
    "EsperLab_2026-12-03T16-46-33Z",
    "E2Logs",
    "E3Logs",
    "E4Logs",
    "E5Logs",
)

WIDE_LUT_SOURCE = Path(
    "EsperLab_2026-12-03T16-46-33Z/private1796316518216_FLAT_MONITOR_921b92/meta.json"
)


def _load_wide_inverse_lut(repo_root: Path) -> tuple[np.ndarray, tuple[float, float]] | None:
    path = repo_root / WIDE_LUT_SOURCE
    if not path.exists():
        return None
    meta = json.loads(path.read_text(encoding="utf-8"))
    inv_lut = meta.get("wideCalibrationInverseLut") or []
    center = meta.get("wideCalibrationDistortionCenter") or []
    if len(inv_lut) < 2 or len(center) < 2:
        return None
    return np.array(inv_lut, dtype=np.float64), (float(center[0]), float(center[1]))


def undistort_pts_wide_lut(
    pts_xy: np.ndarray,
    width: int,
    height: int,
    inv_lut: np.ndarray,
    center_ref: tuple[float, float],
    ref_w: float = 4032.0,
    ref_h: float = 3024.0,
) -> np.ndarray:
    """Applies Apple's factory Wide inverseLensDistortionLut scaled to the current crop."""
    cx_ref, cy_ref = center_ref
    scale = float(width) / ref_w
    crop_y = (ref_h - (ref_w * float(height) / float(width))) * 0.5
    cx = cx_ref * scale
    cy = (cy_ref - crop_y) * scale
    r_max_ref = max(
        math.hypot(cx_ref, cy_ref),
        math.hypot(ref_w - cx_ref, cy_ref),
        math.hypot(cx_ref, ref_h - cy_ref),
        math.hypot(ref_w - cx_ref, ref_h - cy_ref),
    )
    r_max = max(r_max_ref * scale, 1.0)
    dx = pts_xy[:, 0] - cx
    dy = pts_xy[:, 1] - cy
    r = np.hypot(dx, dy)
    pos = np.clip(r / r_max, 0.0, 1.0) * (inv_lut.size - 1)
    idx0 = np.minimum(np.floor(pos).astype(np.int64), inv_lut.size - 2)
    frac = pos - idx0
    mag = np.clip((1.0 - frac) * inv_lut[idx0] + frac * inv_lut[idx0 + 1], -0.5, 0.5)
    return np.stack([cx + dx * (1.0 + mag), cy + dy * (1.0 + mag)], axis=1)


def _verdict_from_fraction(p_nonplanar: float) -> str:
    if p_nonplanar <= P_LOW:
        return "PLANAR_CONSISTENT"
    if p_nonplanar < P_HIGH:
        return "INCONCLUSIVE"
    return "3D_VERIFIED"


def _bucket_rear(b: RearBundle) -> str:
    bid = b.bundle_id
    if b.folder_group == "EsperLab_2026-12-03T16-46-33Z":
        if bid.endswith("638db3"):
            return "DIAG_GDC_OFF"
        if bid.endswith(("68e8c9", "3403a3")):
            return "MONITOR_IN_3D_ROOM"
        return "PURE_FLAT_REAR"
    if b.folder_group == "E2Logs":
        if bid.endswith("66ba1f") or b.scene_class == "BLANK_WALL":
            return "BLANK_WALL"
        if bid.endswith("7b3378"):
            return "LOW_LIGHT_DARK"
        if b.scene_class == "OUTDOOR_3D":
            return "OUTDOOR_3D"
        return "INDOOR_3D"
    if b.folder_group == "E3Logs":
        if bid.endswith("5f527f"):
            return "MONITOR_IN_3D_ROOM"
        if bid.endswith("0c548e") or b.scene_class == "TRAP_BLINDS":
            return "TRAP_BLINDS"
        return "PURE_FLAT_REAR"
    if b.folder_group == "E5Logs":
        if bid.endswith("0e4132"):
            return "MONITOR_IN_3D_ROOM"
        if b.scene_class in ("FLAT_MONITOR", "PRINTED_PHOTO"):
            return "PURE_FLAT_REAR"
        if b.scene_class == "OUTDOOR_3D":
            return "OUTDOOR_3D"
        return "INDOOR_3D"
    if "RearFlatScreen" in b.folder_group:
        return "PURE_FLAT_REAR"
    if "Outside" in b.folder_group:
        return "OUTDOOR_3D"
    if b.audit_class == "BLANK_WALL":
        return "BLANK_WALL"
    return "INDOOR_3D"


def _bucket_front(f: FrontBundle) -> str:
    if f.folder_group == "E4Logs":
        if f.bundle_id.endswith(("e3d544", "90fa04")):
            return "MONITOR_IN_3D_ROOM"
        return "FRONT_SELFIE_3D"
    if f.audit_class == "FRONT_FLAT_DISPLAY":
        return "FRONT_PURE_FLAT"
    return "FRONT_SELFIE_3D"


def _compute_motion_boost(b: RearBundle) -> tuple[bool, float, float]:
    frames = b.load_motion_frames()
    if len(frames) < 2:
        return False, 0.0, 0.0
    f0, f1 = frames[0], frames[-1]
    sift = cv2.SIFT_create(nfeatures=1500)
    kp0, des0 = sift.detectAndCompute(f0, None)
    kp1, des1 = sift.detectAndCompute(f1, None)
    if des0 is None or des1 is None or len(kp0) < 20 or len(kp1) < 20:
        return False, 0.0, 0.0
    bf = cv2.BFMatcher(cv2.NORM_L2)
    knn = bf.knnMatch(des0, des1, k=2)
    gm = [p[0] for p in knn if len(p) == 2 and p[0].distance < 0.75 * p[1].distance]
    if len(gm) < 20:
        return False, 0.0, 0.0
    p0 = np.array([kp0[m.queryIdx].pt for m in gm], dtype=np.float64)
    p1 = np.array([kp1[m.trainIdx].pt for m in gm], dtype=np.float64)
    flow_med = float(np.median(np.linalg.norm(p1 - p0, axis=1)))
    _, mask = cv2.findHomography(p0, p1, cv2.USAC_MAGSAC, 1.5)
    h_out = 1.0 - (float(np.mean(mask.ravel().astype(bool))) if mask is not None else 1.0)
    return True, h_out, flow_med


def _render_rear_tile_png(
    out_png: Path,
    b: RearBundle,
    bucket: str,
    p_work: np.ndarray,
    pts_work: np.ndarray,
    r_epi_signed: np.ndarray,
    r_perp_abs: np.ndarray,
    epi_ok: np.ndarray,
    tau_epi: float,
    tiles: list[dict[str, Any]],
    verdict: str,
    reason: str,
    p_nonplanar: float,
    sigma_perp: float,
) -> None:
    fig, (ax_img, ax_sc) = plt.subplots(1, 2, figsize=(12.2, 4.6), dpi=110)
    title = (
        f"{b.bundle_id[-28:]} | {bucket} | z={b.zoom_d10/10:.1f}x | {verdict}"
        + (f" ({reason})" if reason else "")
        + f" | p_3D={p_nonplanar:.3f} | sigma_perp={sigma_perp:.0f} urad (tau={tau_epi:.0f})"
    )
    fig.suptitle(title, fontsize=9.2, fontweight="bold")

    ax_img.imshow(p_work, cmap="gray", vmin=0, vmax=255)
    tw = WORK_W / float(TILE_COLS)
    th = WORK_H / float(TILE_ROWS)
    for t in tiles:
        x0 = t["col"] * tw
        y0 = t["row"] * th
        st = t["state"]
        if st == "PLANAR":
            ec, fc, alpha = "#00e676", (0.0, 0.9, 0.45, 0.14), 0.7
            lbl = f"P ({t['n']})"
        elif st == "DEPTH_STEP":
            ec, fc, alpha = "#ff3d00", (1.0, 0.24, 0.0, 0.26), 0.9
            lbl = f"3D {t['med_sigma']:+.1f}s"
        else:
            ec, fc, alpha = "#9e9e9e", (0.5, 0.5, 0.5, 0.14), 0.5
            lbl = f"? ({t['n']})"
        rect = patches.Rectangle((x0, y0), tw, th, linewidth=1.3, edgecolor=ec, facecolor=fc, alpha=0.85 if st == "DEPTH_STEP" else alpha)
        ax_img.add_patch(rect)
        ax_img.text(
            x0 + 5,
            y0 + 16,
            lbl,
            color="#ffffff",
            fontsize=7.2,
            fontweight="bold",
            bbox=dict(boxstyle="round,pad=0.15", facecolor="black", alpha=0.55, edgecolor="none"),
        )

    if pts_work.shape[0] > 0:
        r_epi_abs = np.abs(r_epi_signed)
        is_pl = epi_ok & (r_epi_abs <= tau_epi)
        is_3d = epi_ok & (r_epi_abs > tau_epi)
        is_rej = ~epi_ok
        if np.any(is_pl):
            ax_img.scatter(pts_work[is_pl, 0], pts_work[is_pl, 1], s=7, c="#00e676", alpha=0.7, linewidths=0)
        if np.any(is_3d):
            ax_img.scatter(pts_work[is_3d, 0], pts_work[is_3d, 1], s=11, c="#ff1744", alpha=0.85, linewidths=0)
        if np.any(is_rej):
            ax_img.scatter(pts_work[is_rej, 0], pts_work[is_rej, 1], s=7, c="#ffd600", marker="x", alpha=0.7)

    ax_img.set_xlim(0, WORK_W)
    ax_img.set_ylim(WORK_H, 0)
    ax_img.set_title("6x4 Holistic Tile Map (Green=Planar, Red=3D, Gray=Unobs)", fontsize=8.8)
    ax_img.axis("off")

    if pts_work.shape[0] > 0:
        x_vals = np.clip(r_perp_abs, 0.0, max(tau_epi * 2.5, 5000.0))
        y_vals = np.clip(np.abs(r_epi_signed), 0.0, max(tau_epi * 4.0, 12000.0))
        ax_sc.scatter(x_vals[epi_ok], y_vals[epi_ok], s=9, c=np.where(np.abs(r_epi_signed[epi_ok]) > tau_epi, "#ff1744", "#00c853"), alpha=0.65, label="epi_ok pts")
        if np.any(~epi_ok):
            ax_sc.scatter(x_vals[~epi_ok], y_vals[~epi_ok], s=10, c="#fbc02d", marker="x", alpha=0.7, label="|r_perp| > tau")
        ax_sc.axvline(tau_epi, color="#1976d2", linestyle="--", linewidth=1.2, label=f"tau_perp={tau_epi:.0f}")
        ax_sc.axhline(tau_epi, color="#d32f2f", linestyle="--", linewidth=1.2, label=f"tau_epi={tau_epi:.0f}")
        ax_sc.legend(loc="upper right", fontsize=7.5)
    ax_sc.set_xlabel("|r_perp| (urad, orthogonal control noise)")
    ax_sc.set_ylabel("|r_epi| (urad, epipolar 3D residual)")
    ax_sc.set_title("Symmetric Signal vs Orthogonal Noise", fontsize=8.8)
    ax_sc.grid(True, alpha=0.25)

    fig.tight_layout(rect=[0, 0, 1, 0.92])
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png)
    plt.close(fig)


def _render_front_tile_png(
    out_png: Path,
    f: FrontBundle,
    bucket: str,
    depth_mm: np.ndarray,
    valid: np.ndarray,
    signed_res_map: np.ndarray,
    tau_mm: float,
    tiles: list[dict[str, Any]],
    verdict: str,
    reason: str,
    p_nonplanar: float,
    z_med: float,
    sigma_td: float,
) -> None:
    h, w = depth_mm.shape
    fig, (ax_img, ax_hist) = plt.subplots(1, 2, figsize=(12.2, 4.4), dpi=110)
    title = (
        f"{f.bundle_id[-28:]} | {bucket} | {verdict}"
        + (f" ({reason})" if reason else "")
        + f" | p_3D={p_nonplanar:.3f} | z={z_med:.0f}mm | tau={tau_mm:.1f}mm (sigma={sigma_td:.1f})"
    )
    fig.suptitle(title, fontsize=9.0, fontweight="bold")

    vis = np.where(valid, depth_mm, np.nan)
    cmap = plt.get_cmap("turbo").copy()
    cmap.set_bad("#222222")
    ax_img.imshow(vis, cmap=cmap, vmin=200.0, vmax=2600.0)
    tw = w / float(TILE_COLS)
    th = h / float(TILE_ROWS)
    for t in tiles:
        x0 = t["col"] * tw
        y0 = t["row"] * th
        st = t["state"]
        if st == "PLANAR":
            ec, fc = "#00e676", (0.0, 0.9, 0.45, 0.10)
            lbl = "P"
        elif st == "DEPTH_STEP":
            ec, fc = "#ff3d00", (1.0, 0.24, 0.0, 0.20)
            lbl = f"3D {t['med_sigma']:+.1f}s"
        else:
            ec, fc = "#9e9e9e", (0.5, 0.5, 0.5, 0.15)
            lbl = "?"
        ax_img.add_patch(patches.Rectangle((x0, y0), tw, th, linewidth=1.2, edgecolor=ec, facecolor=fc))
        ax_img.text(
            x0 + 4,
            y0 + 15,
            lbl,
            color="#ffffff",
            fontsize=7.0,
            fontweight="bold",
            bbox=dict(boxstyle="round,pad=0.15", facecolor="black", alpha=0.55, edgecolor="none"),
        )
    ax_img.set_title("TrueDepth 6x4 Holistic Tile Map", fontsize=8.8)
    ax_img.axis("off")

    vals = signed_res_map[valid]
    if vals.size > 0:
        clipped = np.clip(vals, -max(150.0, tau_mm * 5.0), max(150.0, tau_mm * 5.0))
        ax_hist.hist(clipped, bins=60, color="#1976d2", alpha=0.75)
        ax_hist.axvline(-tau_mm, color="#d32f2f", linestyle="--", linewidth=1.2, label=f"+/- tau = {tau_mm:.1f} mm")
        ax_hist.axvline(tau_mm, color="#d32f2f", linestyle="--", linewidth=1.2)
        ax_hist.legend(fontsize=8.0)
    ax_hist.set_xlabel("Signed plane-fit residual (mm)")
    ax_hist.set_ylabel("Pixel count")
    ax_hist.set_title("Depth Residual Distribution", fontsize=8.8)
    ax_hist.grid(True, alpha=0.25)

    fig.tight_layout(rect=[0, 0, 1, 0.92])
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png)
    plt.close(fig)


def evaluate_rear_holistic(
    b: RearBundle,
    wide_lut: tuple[np.ndarray, tuple[float, float]] | None,
    img_dir: Path,
) -> dict[str, Any]:
    bucket = _bucket_rear(b)
    p_img = b.load_primary_y()
    s_img = b.load_shadow_y()

    scale_x = WORK_W / float(b.primary_width)
    scale_y = WORK_H / float(b.primary_height)
    p_work = cv2.resize(p_img, (WORK_W, WORK_H), interpolation=cv2.INTER_AREA)

    s_diag = np.diag([scale_x, scale_y, 1.0])
    k_p_work = s_diag @ b.k_p
    h0_work_to_s = b.k_s @ b.r_mat @ np.linalg.inv(k_p_work)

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

    has_mot, mot_h_out, mot_flow_med = _compute_motion_boost(b)
    out_png = img_dir / f"{b.bundle_id}.png"

    base = {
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
        "n_sift": len(good_matches),
        "lut_applied": False,
        "motion_has": has_mot,
        "motion_h_out": round(mot_h_out, 3),
        "motion_flow_med_px": round(mot_flow_med, 2),
        "motion_promoted": False,
        "image_rel": f"images/{b.bundle_id}.png",
    }

    if len(good_matches) < N_MIN_REAR:
        empty_tiles = [
            {"row": r, "col": c, "n": 0, "p_nonplanar": 0.0, "med_sigma": 0.0, "state": "UNOBSERVABLE"}
            for r in range(TILE_ROWS)
            for c in range(TILE_COLS)
        ]
        _render_rear_tile_png(
            out_png, b, bucket, p_work, np.zeros((0, 2)), np.zeros(0), np.zeros(0),
            np.zeros(0, dtype=bool), K_SIGMA * REAR_FLOOR_URAD, empty_tiles,
            "INCONCLUSIVE", "INSUFFICIENT_FEATURES", 0.0, 0.0,
        )
        base.update({
            "single_shot_verdict": "INCONCLUSIVE",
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
        })
        return base

    pts_p_work_raw = np.array([kp_p[i].pt for i, _ in good_matches], dtype=np.float64)
    pts_w_work = np.array([kp_s[j].pt for _, j in good_matches], dtype=np.float64)
    pts_p_nat_raw = np.stack([pts_p_work_raw[:, 0] / scale_x, pts_p_work_raw[:, 1] / scale_y], axis=1)
    pts_s_nat = _proj_h(h0_work_to_s, pts_w_work)

    # Apply Apple Wide factory inverseLUT on 1x when Primary has no hardware GDC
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

    h_plane, _ = cv2.findHomography(
        pts_p_work_fit, pts_w_work, method=cv2.USAC_MAGSAC, ransacReprojThreshold=2.0
    )
    if h_plane is None:
        h_plane = np.eye(3, dtype=np.float64)
    h_nat = h0_work_to_s @ h_plane @ s_diag
    pts_s_pred = _proj_h(h_nat, pts_p_nat)
    dr_s = pts_s_nat - pts_s_pred

    f_s_px = float(0.5 * (b.k_s[0, 0] + b.k_s[1, 1]))
    e_s, e_perp = _shadow_epipolar_axes(pts_s_nat, b.k_s, b.t_vec)
    r_epi_signed = np.sum(dr_s * e_s, axis=1) * (1e6 / f_s_px)
    r_perp_signed = np.sum(dr_s * e_perp, axis=1) * (1e6 / f_s_px)
    r_perp_abs = np.abs(r_perp_signed)

    # Unbiased noise floor on ALL matches
    sigma_perp = float(1.4826 * np.median(r_perp_abs))
    tau_epi = float(K_SIGMA * max(sigma_perp, REAR_FLOOR_URAD))

    epi_ok = r_perp_abs <= tau_epi
    n_epi_ok = int(np.count_nonzero(epi_ok))
    epi_ok_pct = 100.0 * float(n_epi_ok) / float(len(good_matches))

    qx = pts_p_work_raw[:, 0] >= (WORK_W * 0.5)
    qy = pts_p_work_raw[:, 1] >= (WORK_H * 0.5)
    quad_ids = qy.astype(np.int32) * 2 + qx.astype(np.int32)
    active_quads = sum(1 for q in range(4) if int(np.count_nonzero(epi_ok & (quad_ids == q))) >= 3)

    # Uniform 6x4 spatial tile map in Primary image coordinates
    tw = WORK_W / float(TILE_COLS)
    th = WORK_H / float(TILE_ROWS)
    tiles: list[dict[str, Any]] = []
    n_planar = 0
    n_step = 0
    n_unobs = 0
    center_mask = np.zeros(len(good_matches), dtype=bool)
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
                state = "UNOBSERVABLE"
                tp = 0.0
                ms = 0.0
                n_unobs += 1
            else:
                tp = float(np.mean(np.abs(r_epi_signed[in_tile]) > tau_epi))
                ms = float(np.median(r_epi_signed[in_tile]) / tau_epi)
                if tp >= TILE_NONPLANAR_THRESHOLD or abs(ms) >= 1.0:
                    state = "DEPTH_STEP"
                    n_step += 1
                else:
                    state = "PLANAR"
                    n_planar += 1
            tiles.append({
                "row": row,
                "col": col,
                "n": cnt,
                "p_nonplanar": round(tp, 3),
                "med_sigma": round(ms, 2),
                "state": state,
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
    single_shot_verdict = verdict
    motion_promoted = False

    center_p = float(np.mean(np.abs(r_epi_signed[center_mask]) > tau_epi)) if int(np.count_nonzero(center_mask)) >= 8 else 0.0

    _render_rear_tile_png(
        out_png, b, bucket, p_work, pts_p_work_raw, r_epi_signed, r_perp_abs, epi_ok,
        tau_epi, tiles, verdict, reason, p_nonplanar, sigma_perp,
    )

    base.update({
        "lut_applied": lut_applied,
        "single_shot_verdict": single_shot_verdict,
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
        "motion_promoted": motion_promoted,
        "tiles_planar": n_planar,
        "tiles_depth_step": n_step,
        "tiles_unobservable": n_unobs,
        "tiles": tiles,
    })
    return base


def evaluate_front_holistic(f: FrontBundle, img_dir: Path) -> dict[str, Any]:
    bucket = _bucket_front(f)
    depth_mm = f.load_depth_mm()
    h, w = depth_mm.shape
    valid = np.isfinite(depth_mm) & (depth_mm >= 150.0) & (depth_mm <= 3500.0)
    valid_pct = float(np.mean(valid) * 100.0)
    out_png = img_dir / f"{f.bundle_id}.png"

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
        _render_front_tile_png(
            out_png, f, bucket, depth_mm, valid, np.zeros_like(depth_mm), FRONT_FLOOR_MM,
            empty_tiles, "INCONCLUSIVE", "LOW_VALID_DEPTH", 0.0, 0.0, 0.0,
        )
        base.update({
            "single_shot_verdict": "INCONCLUSIVE",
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
    rng = np.random.default_rng(42)
    best_inliers = np.zeros(stride_pts.shape[0], dtype=bool)
    best_cnt = 0
    best_n = np.array([0.0, 0.0, 1.0])
    best_d = -z_med
    gate = max(6.0, 2.0 * sigma_td)
    for _ in range(300):
        idx = rng.choice(stride_pts.shape[0], size=3, replace=False)
        p0, p1, p2 = stride_pts[idx]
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

    if best_cnt >= 12:
        inl_pts = stride_pts[best_inliers]
        centroid = np.mean(inl_pts, axis=0)
        _, _, vt = np.linalg.svd(inl_pts - centroid, full_matrices=False)
        n = vt[-1]
        if n[2] < 0:
            n = -n
        d = -float(np.dot(n, centroid))
    else:
        n, d = best_n, best_d

    signed_res = pts @ n + d
    signed_map = np.zeros((h, w), dtype=np.float64)
    signed_map[valid] = signed_res

    p_nonplanar = float(np.mean(np.abs(signed_res) > tau_mm))
    verdict = _verdict_from_fraction(p_nonplanar)
    reason = ""

    # Uniform 6x4 spatial tile map
    tw = w / float(TILE_COLS)
    th = h / float(TILE_ROWS)
    tiles: list[dict[str, Any]] = []
    n_planar = 0
    n_step = 0
    n_unobs = 0
    for row in range(TILE_ROWS):
        y0 = int(round(row * th))
        y1 = int(round((row + 1) * th))
        for col in range(TILE_COLS):
            x0 = int(round(col * tw))
            x1 = int(round((col + 1) * tw))
            t_valid = valid[y0:y1, x0:x1]
            cnt = int(np.count_nonzero(t_valid))
            if cnt < MIN_TILE_FRONT_PIXELS:
                state = "UNOBSERVABLE"
                tp = 0.0
                ms = 0.0
                n_unobs += 1
            else:
                t_res = signed_map[y0:y1, x0:x1][t_valid]
                tp = float(np.mean(np.abs(t_res) > tau_mm))
                ms = float(np.median(t_res) / tau_mm)
                if tp >= TILE_NONPLANAR_THRESHOLD:
                    state = "DEPTH_STEP"
                    n_step += 1
                else:
                    state = "PLANAR"
                    n_planar += 1
            tiles.append({
                "row": row,
                "col": col,
                "n": cnt,
                "p_nonplanar": round(tp, 3),
                "med_sigma": round(ms, 2),
                "state": state,
            })

    cy0, cy1 = int(round(1 * th)), int(round(3 * th))
    cx0, cx1 = int(round(1 * tw)), int(round(5 * tw))
    c_val = valid[cy0:cy1, cx0:cx1]
    center_p = float(np.mean(np.abs(signed_map[cy0:cy1, cx0:cx1][c_val]) > tau_mm)) if int(np.count_nonzero(c_val)) >= 50 else 0.0

    _render_front_tile_png(
        out_png, f, bucket, depth_mm, valid, signed_map, tau_mm, tiles,
        verdict, reason, p_nonplanar, z_med, sigma_td,
    )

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
            f"LUT={int(r.get('lut_applied', False))} | epi_ok={r.get('epi_ok_pct', 0)}% ({r.get('n_epi_ok', 0)}) | sigma_perp={r.get('sigma_perp_urad', 0)}"
            if r["facing"] == "rear"
            else f"valid={r.get('valid_pct', 0)}% | z={r.get('z_median_mm', 0)}mm | tau={r.get('tau_mm', 0)}mm"
        )
        tile_str = f"P:{r['tiles_planar']} / 3D:{r['tiles_depth_step']} / ?:{r['tiles_unobservable']}"
        mot_str = "PROMOTED" if r.get("motion_promoted") else (f"{r.get('motion_h_out', 0):.2f} ({r.get('motion_flow_med_px', 0):.1f}px)" if r.get("motion_has") else "—")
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
            f"<td>{mot_str}</td>"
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
<title>Esper Holistic 3-Constant Geometry + Spatial Tile Map</title>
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
<h1>Esper Holistic 3-Constant Geometry + 6x4 Spatial Tile Map (n={len(records)})</h1>
<p>Constants: <code>N_MIN_REAR={N_MIN_REAR}</code> (>=3 quadrants, >= {MIN_OBS_TILES_REAR}/24 observable tiles; single-shot simultaneous geometry only), <code>VALID_PCT_MIN_FRONT={VALID_PCT_MIN_FRONT}%</code>, <code>K_SIGMA={K_SIGMA}</code> (floor {REAR_FLOOR_URAD:.0f} urad / {FRONT_FLOOR_MM:.0f} mm), band <code>[P_LOW={P_LOW}, P_HIGH={P_HIGH}]</code>.</p>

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
<thead><tr><th>Bundle</th><th>Cam</th><th>Bucket</th><th>Dist</th><th>Verdict</th><th>p_3D</th><th>Ctr p_3D</th><th>Tiles (P/3D/?)</th><th>Motion</th><th>Calibration Details</th></tr></thead>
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
    out_dir = Path(__file__).resolve().parent / "reports" / "stage2_holistic"
    img_dir = out_dir / "images"
    out_dir.mkdir(parents=True, exist_ok=True)
    img_dir.mkdir(parents=True, exist_ok=True)

    wide_lut = _load_wide_inverse_lut(repo_root)
    rear_bundles, front_bundles = discover_bundles(repo_root, roots=ALL_ROOTS)

    rear_recs = [evaluate_rear_holistic(b, wide_lut, img_dir) for b in rear_bundles]
    front_recs = [evaluate_front_holistic(f, img_dir) for f in front_bundles]
    records = rear_recs + front_recs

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
        "lut_applied", "epi_ok_pct", "sigma_perp_urad", "tau_epi_urad", "motion_promoted",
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
    print(f"Stage 2 Holistic complete in {dt:.2f}s: {len(rear_recs)} Rear + {len(front_recs)} Front = {len(records)} bundles.")
    print(f"HTML Report: {out_dir / 'index.html'}")
    print("\n=== CONFUSION MATRIX ===")
    print(f"{'Bucket':22s} | {'N':3s} | {'3D_VERIFIED':11s} | {'PLANAR':8s} | {'INCONCLUSIVE':12s}")
    print("-" * 68)
    for bk in sorted(confusion.keys()):
        c = confusion[bk]
        tot = sum(c.values())
        print(f"{bk:22s} | {tot:3d} | {c.get('3D_VERIFIED', 0):11d} | {c.get('PLANAR_CONSISTENT', 0):8d} | {c.get('INCONCLUSIVE', 0):12d}")

    print("\n=== ROC SUMMARY ===")
    for k, v in metrics["roc"].items():
        print(f"  {k}: AUC={v['auc']:.3f}, TPR@0%FP={100*v['tpr_at_0fp']:.1f}% (max flat={v['threshold_0fp']:.3f})")

    print("\n=== MONITOR_IN_3D_ROOM CENTER VS GLOBAL TILES ===")
    for r in records:
        if r["bucket"] == "MONITOR_IN_3D_ROOM":
            print(
                f"  {r['bundle_id'][-18:]} ({r['facing']}): {r['verdict']} | "
                f"global_p3D={r['p_nonplanar']:.3f} center_p3D={r['center_p_nonplanar']:.3f} "
                f"tiles(P={r['tiles_planar']}, 3D={r['tiles_depth_step']}, ?={r['tiles_unobservable']})"
            )

    print("\n=== EDGE / SURPRISE CASES ===")
    for r in records:
        if (r["bucket"] == "PURE_FLAT_REAR" and r["verdict"] != "PLANAR_CONSISTENT") or (
            r["bucket"] in ("INDOOR_3D", "OUTDOOR_3D", "FRONT_SELFIE_3D") and r["verdict"] != "3D_VERIFIED"
        ):
            print(
                f"  {r['bundle_id'][-24:]} [{r['folder_group']}] ({r['bucket']}): {r['verdict']} ({r['reason']}) "
                f"p_3D={r['p_nonplanar']:.3f} ctr={r['center_p_nonplanar']:.3f} "
                f"sift={r.get('n_sift', '-')} epi_ok%={r.get('epi_ok_pct', '-')} sigma_perp={r.get('sigma_perp_urad', '-')}"
            )


if __name__ == "__main__":
    main()
