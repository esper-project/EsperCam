"""Bundle discovery and raw sensor stream loader for Esper Layer 1 feasibility lab."""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

BLANK_WALL_SUFFIXES = ("58412465", "6465ded5", "ac0c7432", "22c1bef4")

DEFAULT_RAW_ROOTS = (
    "FrontLogs/raw_captures",
    "OutsideLogs/raw_captures",
    "RearFlatScreenLogs/raw_captures",
    "RearIndoorAndWall/raw_captures",
    "tools/lab/sessions",
)


@dataclass
class RearBundle:
    bundle_id: str
    bundle_dir: Path
    folder_group: str
    audit_class: str
    meta_scene_label: str
    label_mismatch: bool
    timestamp: str
    device_model: str
    capture_mode: str
    lens_pair_id: int
    zoom_d10: int
    shadow_res_tier: int
    primary_width: int
    primary_height: int
    primary_stride: int
    primary_gdc: bool
    primary_intrinsics_ok: bool
    shadow_width: int
    shadow_height: int
    shadow_stride: int
    shadow_gdc: bool
    shadow_intrinsics_ok: bool
    k_p: np.ndarray  # (3, 3) float64
    k_s: np.ndarray  # (3, 3) float64
    r_mat: np.ndarray  # (3, 3) float64
    t_vec: np.ndarray  # (3,) float64
    pair_skew_us: int
    imu_rot_urps: int
    imu_excess_skew_us: int
    ambient_ev_milli: int
    burst_count: int
    burst_exposure_us: list[int]
    burst_host_us: list[int]
    shadow_sensor_dropped: bool
    leaf0_cbor_hex: str
    meta: dict[str, Any] = field(repr=False)
    schema_version: int = 1
    experiment_id: str = ""
    scene_class: str = ""
    distance_label: str = ""
    tilt_deg: int = 0
    hold_mode: str = ""

    def load_primary_y(self) -> np.ndarray:
        """Loads Primary luma plane as (H, W) uint8."""
        path = self.bundle_dir / "primary_y.bin"
        raw = np.fromfile(path, dtype=np.uint8)
        expected = self.primary_height * self.primary_stride
        if raw.size < expected:
            raise ValueError(
                f"{self.bundle_id}: primary_y.bin truncated ({raw.size} < {expected})"
            )
        arr = raw[:expected].reshape((self.primary_height, self.primary_stride))
        return np.ascontiguousarray(arr[:, : self.primary_width])

    def load_shadow_y(self) -> np.ndarray:
        """Loads Shadow luma plane as (H, W) uint8."""
        path = self.bundle_dir / "shadow_y.bin"
        raw = np.fromfile(path, dtype=np.uint8)
        expected = self.shadow_height * self.shadow_stride
        if raw.size < expected:
            raise ValueError(
                f"{self.bundle_id}: shadow_y.bin truncated ({raw.size} < {expected})"
            )
        arr = raw[:expected].reshape((self.shadow_height, self.shadow_stride))
        return np.ascontiguousarray(arr[:, : self.shadow_width])

    def load_burst_frames(self) -> list[np.ndarray]:
        """Loads available short-shutter burst luma planes as (H, W) uint8 arrays."""
        bw = int(self.meta.get("burstWidth", self.shadow_width))
        bh = int(self.meta.get("burstHeight", self.shadow_height))
        bs = int(self.meta.get("burstStride", bw))
        frames: list[np.ndarray] = []
        idx = 0
        while True:
            fpath = self.bundle_dir / f"burst_{idx}.bin"
            if not fpath.exists():
                break
            raw = np.fromfile(fpath, dtype=np.uint8)
            expected = bh * bs
            if raw.size >= expected and bh > 0 and bw > 0:
                arr = raw[:expected].reshape((bh, bs))
                frames.append(np.ascontiguousarray(arr[:, :bw]))
            idx += 1
        return frames

    def load_imu(self) -> list[dict[str, Any]]:
        """Loads optional Schema-2 100 Hz IMU JSON samples if present."""
        path = self.bundle_dir / "imu.json"
        if not path.exists():
            return []
        return list(json.loads(path.read_text(encoding="utf-8")))

    def load_motion_frames(self) -> list[np.ndarray]:
        """Loads optional Schema-2 0.5s micro-motion luma planes if present."""
        mw = int(self.meta.get("motionWidth", 0))
        mh = int(self.meta.get("motionHeight", 0))
        if mw <= 0 or mh <= 0:
            return []
        frames: list[np.ndarray] = []
        idx = 0
        while True:
            fpath = self.bundle_dir / f"motion_{idx}.bin"
            if not fpath.exists():
                break
            raw = np.fromfile(fpath, dtype=np.uint8)
            expected = mw * mh
            if raw.size >= expected:
                frames.append(np.ascontiguousarray(raw[:expected].reshape((mh, mw))))
            idx += 1
        return frames

    def load_apple_disparity(self) -> np.ndarray | None:
        """Loads optional Schema-2 Apple DualWide DisparityFloat32 map if present."""
        path = self.bundle_dir / "apple_disparity_f32.bin"
        if not path.exists():
            return None
        aw = int(self.meta.get("appleDepthWidth", 0))
        ah = int(self.meta.get("appleDepthHeight", 0))
        if aw <= 0 or ah <= 0:
            return None
        raw = np.fromfile(path, dtype="<f4")
        if raw.size < aw * ah:
            return None
        return np.ascontiguousarray(raw[: aw * ah].reshape((ah, aw)).astype(np.float64))


@dataclass
class FrontBundle:
    bundle_id: str
    bundle_dir: Path
    folder_group: str
    audit_class: str
    meta_scene_label: str
    label_mismatch: bool
    timestamp: str
    device_model: str
    capture_mode: str
    depth_width: int
    depth_height: int
    depth_stride_elems: int
    k_td: tuple[float, float, float, float]
    distortion_center: tuple[float, float]
    inverse_lut: np.ndarray
    td_accuracy_abs: bool
    td_is_filtered: bool
    td_quality_high: bool
    depth_skew_us: int
    imu_rot_urps: int
    imu_excess_skew_us: int
    has_paired_video_frame: bool
    leaf0_cbor_hex: str
    meta: dict[str, Any] = field(repr=False)
    schema_version: int = 1
    experiment_id: str = ""
    scene_class: str = ""
    distance_label: str = ""
    tilt_deg: int = 0
    hold_mode: str = ""

    def load_depth_mm(self) -> np.ndarray:
        """Loads unfiltered TrueDepth float16 map in millimeters as (H, W) float64."""
        path = self.bundle_dir / "depth_f16.bin"
        raw = np.fromfile(path, dtype="<f2")
        expected = self.depth_height * self.depth_stride_elems
        if raw.size < expected:
            raise ValueError(
                f"{self.bundle_id}: depth_f16.bin truncated ({raw.size} < {expected})"
            )
        arr = raw[:expected].reshape((self.depth_height, self.depth_stride_elems))
        return np.ascontiguousarray(arr[:, : self.depth_width].astype(np.float64) * 1000.0)


def _k_matrix(vals: list[float]) -> np.ndarray:
    fx, fy, cx, cy = float(vals[0]), float(vals[1]), float(vals[2]), float(vals[3])
    return np.array(
        [[fx, 0.0, cx], [0.0, fy, cy], [0.0, 0.0, 1.0]],
        dtype=np.float64,
    )


def _classify_rear(folder_group: str, bundle_id: str, meta: dict[str, Any]) -> tuple[str, bool]:
    meta_label = str(meta.get("sceneLabel", "UNKNOWN"))
    zoom_d10 = int(meta.get("zoomD10", 10))
    if int(meta.get("schemaVersion", 1)) >= 2 and "sceneClass" in meta:
        sc = str(meta["sceneClass"])
        if sc in ("FLAT_MONITOR", "FLAT_POSTER", "PRINTED_PHOTO"):
            return ("FLAT_DISPLAY_05X" if zoom_d10 <= 6 else "FLAT_DISPLAY_1X2X"), False
        if sc == "CURVED_SCREEN":
            return "CURVED_SCREEN", False
        if sc in ("OUTDOOR_3D", "BLANK_WALL", "INDOOR_3D", "TRAP_BLINDS"):
            return sc, False
    if "Outside" in folder_group:
        return "OUTDOOR_3D", meta_label not in ("REAL_OUTDOOR_3D", "REAL_INDOOR_3D")
    if "RearFlatScreen" in folder_group:
        cls = "FLAT_DISPLAY_05X" if zoom_d10 <= 6 else "FLAT_DISPLAY_1X2X"
        return cls, meta_label != "FLAT_DISPLAY"
    if "RearIndoorAndWall" in folder_group:
        if any(bundle_id.endswith(suffix) for suffix in BLANK_WALL_SUFFIXES):
            return "BLANK_WALL", meta_label != "BLANK_WALL"
        return "INDOOR_3D", meta_label != "REAL_INDOOR_3D"
    return meta_label, False


def _classify_front(bundle_id: str, meta: dict[str, Any]) -> tuple[str, bool]:
    meta_label = str(meta.get("sceneLabel", "UNKNOWN"))
    if int(meta.get("schemaVersion", 1)) >= 2 and "sceneClass" in meta:
        sc = str(meta["sceneClass"])
        if sc in ("FLAT_MONITOR", "FLAT_POSTER", "PRINTED_PHOTO", "CURVED_SCREEN"):
            return "FRONT_FLAT_DISPLAY", False
        return "FRONT_SELFIE_3D", False
    if "FLAT_DISPLAY" in bundle_id or meta_label == "FLAT_DISPLAY":
        return "FRONT_FLAT_DISPLAY", meta_label != "FLAT_DISPLAY"
    return "FRONT_SELFIE_3D", meta_label != "REAL_INDOOR_3D"


def discover_bundles(
    repo_root: Path,
    roots: tuple[str, ...] = DEFAULT_RAW_ROOTS,
) -> tuple[list[RearBundle], list[FrontBundle]]:
    """Discovers and parses metadata for all Rear and Front raw bundles under `roots`."""
    rear_bundles: list[RearBundle] = []
    front_bundles: list[FrontBundle] = []

    for rel in roots:
        root = repo_root / rel
        if not root.exists():
            continue
        folder_group = Path(rel).parts[0]
        for meta_path in sorted(root.rglob("meta.json")):
            bundle_dir = meta_path.parent
            bundle_id = bundle_dir.name
            meta = json.loads(meta_path.read_text(encoding="utf-8"))

            if "kTd" in meta or (bundle_dir / "depth_f16.bin").exists():
                audit_class, label_mismatch = _classify_front(bundle_id, meta)
                k_td_raw = meta["kTd"]
                front_bundles.append(
                    FrontBundle(
                        bundle_id=bundle_id,
                        bundle_dir=bundle_dir,
                        folder_group=folder_group,
                        audit_class=audit_class,
                        meta_scene_label=str(meta.get("sceneLabel", "UNKNOWN")),
                        label_mismatch=label_mismatch,
                        timestamp=str(meta.get("timestamp", "")),
                        device_model=str(meta.get("deviceModel", "unknown")),
                        capture_mode=str(meta.get("captureMode", "")),
                        depth_width=int(meta["depthWidth"]),
                        depth_height=int(meta["depthHeight"]),
                        depth_stride_elems=int(meta.get("depthStrideElems", meta["depthWidth"])),
                        k_td=(
                            float(k_td_raw[0]),
                            float(k_td_raw[1]),
                            float(k_td_raw[2]),
                            float(k_td_raw[3]),
                        ),
                        distortion_center=(
                            float(meta.get("distortionCenterX", k_td_raw[2])),
                            float(meta.get("distortionCenterY", k_td_raw[3])),
                        ),
                        inverse_lut=np.array(
                            meta.get("inverseLensDistortionLut", []),
                            dtype=np.float64,
                        ),
                        td_accuracy_abs=bool(meta.get("tdAccuracyAbs", False)),
                        td_is_filtered=bool(meta.get("tdIsFiltered", False)),
                        td_quality_high=bool(meta.get("tdQualityHigh", False)),
                        depth_skew_us=int(meta.get("depthSkewUs", 0)),
                        imu_rot_urps=int(meta.get("imuRotMeanUrps", 0)),
                        imu_excess_skew_us=int(meta.get("imuExcessSkewUs", 0)),
                        has_paired_video_frame=bool(meta.get("hasPairedVideoFrame", False)),
                        leaf0_cbor_hex=str(meta.get("leaf0CborHex", "")),
                        meta=meta,
                        schema_version=int(meta.get("schemaVersion", 1)),
                        experiment_id=str(meta.get("experimentId", "")),
                        scene_class=str(meta.get("sceneClass", "")),
                        distance_label=str(meta.get("distanceLabel", "")),
                        tilt_deg=int(meta.get("tiltDeg", 0)),
                        hold_mode=str(meta.get("holdMode", "")),
                    )
                )
            elif (bundle_dir / "primary_y.bin").exists() and (bundle_dir / "shadow_y.bin").exists():
                audit_class, label_mismatch = _classify_rear(folder_group, bundle_id, meta)
                r_raw = np.array(meta["rRowMajor"], dtype=np.float64).reshape((3, 3))
                t_raw = np.array(meta["tMeters"], dtype=np.float64).reshape((3,))
                rear_bundles.append(
                    RearBundle(
                        bundle_id=bundle_id,
                        bundle_dir=bundle_dir,
                        folder_group=folder_group,
                        audit_class=audit_class,
                        meta_scene_label=str(meta.get("sceneLabel", "UNKNOWN")),
                        label_mismatch=label_mismatch,
                        timestamp=str(meta.get("timestamp", "")),
                        device_model=str(meta.get("deviceModel", "unknown")),
                        capture_mode=str(meta.get("captureMode", "")),
                        lens_pair_id=int(meta.get("lensPairId", 0)),
                        zoom_d10=int(meta.get("zoomD10", 10)),
                        shadow_res_tier=int(meta.get("shadowResTier", 0)),
                        primary_width=int(meta["primaryWidth"]),
                        primary_height=int(meta["primaryHeight"]),
                        primary_stride=int(meta.get("primaryStride", meta["primaryWidth"])),
                        primary_gdc=bool(meta.get("primaryGdcEnabled", False)),
                        primary_intrinsics_ok=bool(meta.get("primaryIntrinsicsFromAttachment", False)),
                        shadow_width=int(meta["shadowWidth"]),
                        shadow_height=int(meta["shadowHeight"]),
                        shadow_stride=int(meta.get("shadowStride", meta["shadowWidth"])),
                        shadow_gdc=bool(meta.get("shadowGdcEnabled", False)),
                        shadow_intrinsics_ok=bool(meta.get("shadowIntrinsicsFromAttachment", False)),
                        k_p=_k_matrix(meta["kPrimary"]),
                        k_s=_k_matrix(meta["kShadow"]),
                        r_mat=r_raw,
                        t_vec=t_raw,
                        pair_skew_us=int(meta.get("pairSkewUs", 0)),
                        imu_rot_urps=int(meta.get("imuRotMeanUrps", 0)),
                        imu_excess_skew_us=int(meta.get("imuExcessSkewUs", 0)),
                        ambient_ev_milli=int(meta.get("ambientEvMilli", 0)),
                        burst_count=int(meta.get("burstCount", 0)),
                        burst_exposure_us=[int(x) for x in meta.get("burstExposureUs", [])],
                        burst_host_us=[int(x) for x in meta.get("burstHostUs", [])],
                        shadow_sensor_dropped=bool(meta.get("shadowSensorDropped", False)),
                        leaf0_cbor_hex=str(meta.get("leaf0CborHex", "")),
                        meta=meta,
                        schema_version=int(meta.get("schemaVersion", 1)),
                        experiment_id=str(meta.get("experimentId", "")),
                        scene_class=str(meta.get("sceneClass", "")),
                        distance_label=str(meta.get("distanceLabel", "")),
                        tilt_deg=int(meta.get("tiltDeg", 0)),
                        hold_mode=str(meta.get("holdMode", "")),
                    )
                )

    return rear_bundles, front_bundles


def write_manifest_csv(
    rear_bundles: list[RearBundle],
    front_bundles: list[FrontBundle],
    out_path: Path,
) -> None:
    """Exports an audit CSV covering all Rear and Front capture metadata."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "facing",
        "bundle_id",
        "folder_group",
        "audit_class",
        "meta_scene_label",
        "label_mismatch",
        "device_model",
        "zoom_d10",
        "lens_pair_id",
        "primary_res",
        "shadow_res",
        "primary_gdc",
        "shadow_gdc",
        "pair_skew_us",
        "imu_rot_urps",
        "ambient_ev_milli",
        "burst_count",
        "baseline_mm",
        "depth_res",
        "td_accuracy_abs",
        "td_quality_high",
        "td_is_filtered",
    ]
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for b in rear_bundles:
            writer.writerow(
                {
                    "facing": "rear",
                    "bundle_id": b.bundle_id,
                    "folder_group": b.folder_group,
                    "audit_class": b.audit_class,
                    "meta_scene_label": b.meta_scene_label,
                    "label_mismatch": b.label_mismatch,
                    "device_model": b.device_model,
                    "zoom_d10": b.zoom_d10,
                    "lens_pair_id": b.lens_pair_id,
                    "primary_res": f"{b.primary_width}x{b.primary_height}",
                    "shadow_res": f"{b.shadow_width}x{b.shadow_height}",
                    "primary_gdc": b.primary_gdc,
                    "shadow_gdc": b.shadow_gdc,
                    "pair_skew_us": b.pair_skew_us,
                    "imu_rot_urps": b.imu_rot_urps,
                    "ambient_ev_milli": b.ambient_ev_milli,
                    "burst_count": b.burst_count,
                    "baseline_mm": f"{np.linalg.norm(b.t_vec) * 1000.0:.2f}",
                    "depth_res": "",
                    "td_accuracy_abs": "",
                    "td_quality_high": "",
                    "td_is_filtered": "",
                }
            )
        for f in front_bundles:
            writer.writerow(
                {
                    "facing": "front",
                    "bundle_id": f.bundle_id,
                    "folder_group": f.folder_group,
                    "audit_class": f.audit_class,
                    "meta_scene_label": f.meta_scene_label,
                    "label_mismatch": f.label_mismatch,
                    "device_model": f.device_model,
                    "zoom_d10": "",
                    "lens_pair_id": "",
                    "primary_res": "",
                    "shadow_res": "",
                    "primary_gdc": "",
                    "shadow_gdc": "",
                    "pair_skew_us": f.depth_skew_us,
                    "imu_rot_urps": f.imu_rot_urps,
                    "ambient_ev_milli": "",
                    "burst_count": "",
                    "baseline_mm": "",
                    "depth_res": f"{f.depth_width}x{f.depth_height}",
                    "td_accuracy_abs": f.td_accuracy_abs,
                    "td_quality_high": f.td_quality_high,
                    "td_is_filtered": f.td_is_filtered,
                }
            )
