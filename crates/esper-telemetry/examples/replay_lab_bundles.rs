//! Replays local sensor capture bundles through `esper-telemetry` (`Stage 3`) and verifies
//! bit-for-bit determinism, `--release` latency, confusion matrix, and optional Python parity.
//!
//! Usage:
//!   cargo run --release -p esper-telemetry --example replay_lab_bundles -- \
//!     --data-dir <CAPTURE_DIR> [--data-dir <CAPTURE_DIR_2> ...] \
//!     [--lut-meta <PATH_TO_META_JSON>] [--py-metrics <PATH_TO_METRICS_JSON>]
//!
//! Alternatively set `ESPER_LAB_DATA_DIRS` (comma/colon-separated), `ESPER_LAB_LUT_META`,
//! and `ESPER_LAB_PY_METRICS`.

use esper_telemetry::{
    analyze_front_truedepth, analyze_rear_stereo, evaluate_leaf0, DepthMapF16View, Extrinsics,
    Intrinsics, LensDistortion, RearStereoInput, TrueDepthMetadata, Verdict, YPlaneView, P_HIGH_BP,
    P_LOW_BP,
};
use esper_types::{
    CameraFacing, CanonicalCbor, CaptureStatus, Leaf0Flags, Leaf0Payload, LEAF0_MAX_BYTES,
    LENS_PAIR_UW_W, LENS_PAIR_W_UW,
};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const DEFAULT_ROOTS: &[&str] = &["tools/lab/sessions"];

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMeta {
    bundle_id: Option<String>,
    capture_mode: Option<String>,
    lens_pair_id: Option<u8>,
    zoom_d10: Option<u8>,
    primary_width: Option<usize>,
    primary_height: Option<usize>,
    primary_stride: Option<usize>,
    primary_gdc_enabled: Option<bool>,
    shadow_width: Option<usize>,
    shadow_height: Option<usize>,
    shadow_stride: Option<usize>,
    shadow_gdc_enabled: Option<bool>,
    k_primary: Option<[f64; 4]>,
    k_shadow: Option<[f64; 4]>,
    r_row_major: Option<[f64; 9]>,
    t_meters: Option<[f64; 3]>,
    pair_skew_us: Option<u32>,
    wide_calibration_inverse_lut: Option<Vec<f32>>,
    wide_calibration_distortion_center: Option<[f64; 2]>,
    // Front TrueDepth fields
    depth_width: Option<usize>,
    depth_height: Option<usize>,
    depth_stride_elems: Option<usize>,
    k_td: Option<[f64; 4]>,
    inverse_lens_distortion_lut: Option<Vec<f32>>,
    distortion_center_x: Option<f64>,
    distortion_center_y: Option<f64>,
    td_is_filtered: Option<bool>,
    td_accuracy_abs: Option<bool>,
    td_quality_high: Option<bool>,
    depth_skew_us: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct PyMetricsFile {
    records: Vec<PyRecord>,
}

#[derive(Debug, Deserialize)]
struct PyRecord {
    bundle_id: String,
    bucket: String,
    verdict: String,
    p_nonplanar: f64,
    n_matches: Option<usize>,
}

fn find_meta_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let Ok(entries) = fs::read_dir(root) else {
        return dirs;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_dir() {
            if p.join("meta.json").exists() {
                dirs.push(p);
            } else {
                dirs.extend(find_meta_dirs(&p));
            }
        }
    }
    dirs.sort();
    dirs
}

fn compute_roc(pos: &[f64], neg: &[f64]) -> (f64, f64, f64) {
    if pos.is_empty() || neg.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let mut thrs: Vec<f64> = pos.iter().chain(neg.iter()).copied().collect();
    thrs.push(f64::INFINITY);
    thrs.push(-f64::INFINITY);
    thrs.sort_by(|a, b| b.total_cmp(a));
    thrs.dedup();

    let mut fprs = Vec::with_capacity(thrs.len());
    let mut tprs = Vec::with_capacity(thrs.len());
    for thr in thrs {
        let fp = neg.iter().filter(|&&v| v >= thr).count() as f64 / (neg.len() as f64);
        let tp = pos.iter().filter(|&&v| v >= thr).count() as f64 / (pos.len() as f64);
        fprs.push(fp);
        tprs.push(tp);
    }
    let mut auc = 0.0f64;
    for i in 1..fprs.len() {
        auc += 0.5 * (tprs[i] + tprs[i - 1]) * (fprs[i] - fprs[i - 1]);
    }
    let max_neg = neg.iter().copied().fold(-f64::INFINITY, f64::max);
    let tpr_0fp = pos.iter().filter(|&&v| v > max_neg).count() as f64 / (pos.len() as f64);
    (auc, tpr_0fp, max_neg)
}

fn parse_cli_or_env(repo_root: &Path) -> (Vec<PathBuf>, Option<PathBuf>, Option<PathBuf>) {
    let mut data_dirs: Vec<PathBuf> = Vec::new();
    let mut lut_meta: Option<PathBuf> = std::env::var_os("ESPER_LAB_LUT_META").map(PathBuf::from);
    let mut py_metrics: Option<PathBuf> =
        std::env::var_os("ESPER_LAB_PY_METRICS").map(PathBuf::from);

    if let Ok(env_dirs) = std::env::var("ESPER_LAB_DATA_DIRS") {
        for part in env_dirs.split([':', ',']).filter(|s| !s.is_empty()) {
            data_dirs.push(PathBuf::from(part));
        }
    }

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => {
                if let Some(val) = args.next() {
                    data_dirs.push(PathBuf::from(val));
                }
            }
            "--lut-meta" => {
                if let Some(val) = args.next() {
                    lut_meta = Some(PathBuf::from(val));
                }
            }
            "--py-metrics" => {
                if let Some(val) = args.next() {
                    py_metrics = Some(PathBuf::from(val));
                }
            }
            _ => {}
        }
    }

    if data_dirs.is_empty() {
        for rel in DEFAULT_ROOTS {
            let p = repo_root.join(rel);
            if p.is_dir() {
                data_dirs.push(p);
            }
        }
    }

    if py_metrics.is_none() {
        let default_py = repo_root.join("tools/lab/reports/stage3_deterministic/metrics.json");
        if default_py.is_file() {
            py_metrics = Some(default_py);
        }
    }

    (data_dirs, lut_meta, py_metrics)
}

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let (data_dirs, lut_meta_opt, py_metrics_opt) = parse_cli_or_env(repo_root);

    if data_dirs.is_empty() {
        eprintln!(
            "No local capture bundles found. Pass --data-dir <PATH> (or set ESPER_LAB_DATA_DIRS) pointing to EsperLab captures."
        );
        return;
    }

    let py_metrics: PyMetricsFile = if let Some(py_metrics_path) = py_metrics_opt {
        serde_json::from_str(
            &fs::read_to_string(&py_metrics_path).expect("read stage3_deterministic/metrics.json"),
        )
        .expect("parse stage3_deterministic/metrics.json")
    } else {
        PyMetricsFile {
            records: Vec::new(),
        }
    };
    let py_by_id: HashMap<String, &PyRecord> = py_metrics
        .records
        .iter()
        .map(|r| (r.bundle_id.clone(), r))
        .collect();

    let (wide_lut, wide_ctr) = if let Some(lut_meta_path) = lut_meta_opt {
        let lut_meta: RawMeta =
            serde_json::from_str(&fs::read_to_string(&lut_meta_path).expect("read LUT meta"))
                .expect("parse LUT meta");
        (
            lut_meta.wide_calibration_inverse_lut.unwrap_or_default(),
            lut_meta
                .wide_calibration_distortion_center
                .map(|c| (c[0], c[1]))
                .unwrap_or((0.0, 0.0)),
        )
    } else {
        (Vec::new(), (0.0, 0.0))
    };

    let mut confusion: BTreeMap<String, [usize; 3]> = BTreeMap::new(); // [3D, Planar, Inconc]
    let mut rear_pos_in = Vec::new();
    let mut rear_pos_all = Vec::new();
    let mut rear_neg = Vec::new();
    let mut front_pos = Vec::new();
    let mut front_neg = Vec::new();

    let mut rear_times_ms = Vec::new();
    let mut front_times_ms = Vec::new();
    let mut diffs = Vec::new();
    let mut det_checked_rear = 0usize;
    let mut det_checked_front = 0usize;

    for root_dir in &data_dirs {
        for dir in find_meta_dirs(root_dir) {
            let meta_bytes = fs::read(dir.join("meta.json")).expect("read bundle meta.json");
            let meta: RawMeta = serde_json::from_slice(&meta_bytes).expect("parse bundle meta");
            let bid = meta
                .bundle_id
                .clone()
                .unwrap_or_else(|| dir.file_name().unwrap().to_string_lossy().into_owned());
            let dir_name = dir.file_name().unwrap().to_string_lossy().into_owned();
            let (lookup_key, py_opt) = if let Some(&rec) = py_by_id.get(&bid) {
                (bid.clone(), Some(rec))
            } else if let Some(&rec) = py_by_id.get(&dir_name) {
                (dir_name.clone(), Some(rec))
            } else {
                (bid.clone(), None)
            };
            if !py_by_id.is_empty() && py_opt.is_none() {
                continue;
            }
            let fallback_py = PyRecord {
                bundle_id: bid.clone(),
                bucket: "UNLABELED".to_string(),
                verdict: String::new(),
                p_nonplanar: 0.0,
                n_matches: None,
            };
            let py = py_opt.unwrap_or(&fallback_py);
            let mode = meta.capture_mode.as_deref().unwrap_or("");

            if mode == "FRONT_TRUEDEPTH"
                || (meta.depth_width.is_some() && dir.join("depth_f16.bin").exists())
            {
                let raw = fs::read(dir.join("depth_f16.bin")).expect("read depth_f16.bin");
                let depth_u16: Vec<u16> = raw
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                let dw = meta.depth_width.unwrap();
                let dh = meta.depth_height.unwrap();
                let ds = meta.depth_stride_elems.unwrap_or(dw);
                let kt = meta.k_td.unwrap();
                let ilut = meta.inverse_lens_distortion_lut.clone().unwrap_or_default();
                let dc = [
                    meta.distortion_center_x.unwrap_or(kt[2]),
                    meta.distortion_center_y.unwrap_or(kt[3]),
                ];
                let dist = LensDistortion {
                    inverse_lut: &ilut,
                    center_x: dc[0],
                    center_y: dc[1],
                };
                let t0 = Instant::now();
                let res = analyze_front_truedepth(
                    &DepthMapF16View {
                        data: &depth_u16,
                        width: dw,
                        height: dh,
                        stride_elems: ds,
                    },
                    Intrinsics {
                        fx: kt[0],
                        fy: kt[1],
                        cx: kt[2],
                        cy: kt[3],
                    },
                    if ilut.len() >= 2 { Some(&dist) } else { None },
                    TrueDepthMetadata {
                        is_filtered: meta.td_is_filtered.unwrap_or(false),
                        accuracy_abs: meta.td_accuracy_abs.unwrap_or(true),
                        quality_high: meta.td_quality_high.unwrap_or(true),
                    },
                );
                front_times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

                let leaf = Leaf0Payload::from_front(
                    1_000,
                    meta.depth_skew_us.unwrap_or(0).min(u16::MAX as u32) as u16,
                    Leaf0Flags {
                        facing: CameraFacing::Front,
                        capture_status: res.status,
                        flag_bit4: res.td_accuracy_abs,
                        flag_bit5: res.td_quality_high,
                        lens_pair_id: 0,
                    },
                    res.ext,
                )
                .unwrap();
                let cbor = leaf.to_cbor().unwrap();
                assert!(cbor.len() <= LEAF0_MAX_BYTES);
                if det_checked_front < 2 {
                    let res2 = analyze_front_truedepth(
                        &DepthMapF16View {
                            data: &depth_u16,
                            width: dw,
                            height: dh,
                            stride_elems: ds,
                        },
                        Intrinsics {
                            fx: kt[0],
                            fy: kt[1],
                            cx: kt[2],
                            cy: kt[3],
                        },
                        if ilut.len() >= 2 { Some(&dist) } else { None },
                        TrueDepthMetadata {
                            is_filtered: meta.td_is_filtered.unwrap_or(false),
                            accuracy_abs: res.td_accuracy_abs,
                            quality_high: res.td_quality_high,
                        },
                    );
                    assert_eq!(res, res2, "Front determinism mismatch on {bid}");
                    det_checked_front += 1;
                }

                let ev = evaluate_leaf0(&cbor).unwrap();
                let entry = confusion.entry(py.bucket.clone()).or_insert([0, 0, 0]);
                match ev.verdict {
                    Verdict::Verified3D => entry[0] += 1,
                    Verdict::PlanarConsistent => entry[1] += 1,
                    Verdict::Inconclusive | Verdict::TelemetryAbsent => entry[2] += 1,
                }
                if py.bucket == "FRONT_SELFIE_3D" {
                    front_pos.push(res.p_nonplanar);
                } else if py.bucket == "FRONT_PURE_FLAT" {
                    front_neg.push(res.p_nonplanar);
                }
                if !py.verdict.is_empty() && ev.verdict.as_str() != py.verdict {
                    diffs.push(format!(
                        "{} ({}): PY={} ({:.3}) vs RS={} ({:.3})",
                        lookup_key,
                        py.bucket,
                        py.verdict,
                        py.p_nonplanar,
                        ev.verdict,
                        res.p_nonplanar
                    ));
                }
            } else {
                let p_raw = fs::read(dir.join("primary_y.bin")).expect("read primary_y.bin");
                let s_raw = fs::read(dir.join("shadow_y.bin")).expect("read shadow_y.bin");
                let pw = meta.primary_width.unwrap();
                let ph = meta.primary_height.unwrap();
                let ps = meta.primary_stride.unwrap_or(pw);
                let sw = meta.shadow_width.unwrap();
                let sh = meta.shadow_height.unwrap();
                let ss = meta.shadow_stride.unwrap_or(sw);
                let kp = meta.k_primary.unwrap();
                let ks = meta.k_shadow.unwrap();
                let r = meta.r_row_major.unwrap();
                let t = meta.t_meters.unwrap();

                let zoom_d10 = meta.zoom_d10.unwrap_or(10);
                let lens_pair_id = meta.lens_pair_id.unwrap_or(if zoom_d10 <= 6 {
                    LENS_PAIR_UW_W
                } else {
                    LENS_PAIR_W_UW
                });
                let stereo_in = RearStereoInput {
                    lens_pair_id,
                    zoom_d10,
                    primary_gdc_enabled: meta.primary_gdc_enabled.unwrap_or(false),
                    shadow_gdc_enabled: meta.shadow_gdc_enabled.unwrap_or(true),
                    primary_y: YPlaneView {
                        data: &p_raw,
                        width: pw,
                        height: ph,
                        stride: ps,
                    },
                    shadow_y: YPlaneView {
                        data: &s_raw,
                        width: sw,
                        height: sh,
                        stride: ss,
                    },
                    k_p: Intrinsics {
                        fx: kp[0],
                        fy: kp[1],
                        cx: kp[2],
                        cy: kp[3],
                    },
                    k_s: Intrinsics {
                        fx: ks[0],
                        fy: ks[1],
                        cx: ks[2],
                        cy: ks[3],
                    },
                    extrinsics: Extrinsics {
                        r_mat: [[r[0], r[1], r[2]], [r[3], r[4], r[5]], [r[6], r[7], r[8]]],
                        t_meters: t,
                    },
                    wide_inverse_lut: &wide_lut,
                    wide_distortion_center: wide_ctr,
                    wide_lut_ref_w: 4032.0,
                    wide_lut_ref_h: 3024.0,
                };

                let t0 = Instant::now();
                let res = analyze_rear_stereo(&stereo_in);
                rear_times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

                if det_checked_rear < 3 {
                    let res2 = analyze_rear_stereo(&stereo_in);
                    assert_eq!(res, res2, "Rear determinism mismatch on {bid}");
                    det_checked_rear += 1;
                }

                // Serialize into Leaf 0 CBOR (with shadow_gdc flag forced true for DIAG_GDC_OFF
                // evaluator parity check? No — keep authentic shadow_gdc_enabled!)
                let leaf = Leaf0Payload::from_rear(
                    1_000,
                    meta.pair_skew_us.unwrap_or(0).min(u16::MAX as u32) as u16,
                    Leaf0Flags {
                        facing: CameraFacing::Rear,
                        capture_status: res.status,
                        flag_bit4: res.wide_lut_applied,
                        flag_bit5: res.ultrawide_gdc_on,
                        lens_pair_id,
                    },
                    res.ext,
                )
                .unwrap();
                let cbor = leaf.to_cbor().unwrap();
                assert!(
                    cbor.len() <= LEAF0_MAX_BYTES,
                    "{bid}: cbor len {}",
                    cbor.len()
                );
                let ev = evaluate_leaf0(&cbor).unwrap();

                let entry = confusion.entry(py.bucket.clone()).or_insert([0, 0, 0]);
                match ev.verdict {
                    Verdict::Verified3D => entry[0] += 1,
                    Verdict::PlanarConsistent => entry[1] += 1,
                    Verdict::Inconclusive | Verdict::TelemetryAbsent => entry[2] += 1,
                }
                if res.status == CaptureStatus::Valid {
                    if matches!(py.bucket.as_str(), "INDOOR_3D" | "TRAP_BLINDS") {
                        rear_pos_in.push(res.p_nonplanar);
                        rear_pos_all.push(res.p_nonplanar);
                    } else if py.bucket == "OUTDOOR_3D" {
                        rear_pos_all.push(res.p_nonplanar);
                    } else if py.bucket == "PURE_FLAT_REAR" {
                        rear_neg.push(res.p_nonplanar);
                    }
                }

                if !py.verdict.is_empty() && ev.verdict.as_str() != py.verdict {
                    diffs.push(format!(
                        "{} ({}): PY={} ({:.3}, m={:?}) vs RS={} ({:.3}, m={}, epi_ok={}%)",
                        lookup_key,
                        py.bucket,
                        py.verdict,
                        py.p_nonplanar,
                        py.n_matches,
                        ev.verdict,
                        res.p_nonplanar,
                        res.ext.n_matches,
                        res.ext.epi_ok_pct,
                    ));
                }
            }
        }
    }

    let rear_mean_ms = rear_times_ms.iter().sum::<f64>() / (rear_times_ms.len().max(1) as f64);
    let front_mean_ms = front_times_ms.iter().sum::<f64>() / (front_times_ms.len().max(1) as f64);
    println!(
        "Rust Stage 3 Replay complete: {} Rear ({:.1} ms/photo) + {} Front ({:.1} ms/photo) = {} total bundles",
        rear_times_ms.len(),
        rear_mean_ms,
        front_times_ms.len(),
        front_mean_ms,
        rear_times_ms.len() + front_times_ms.len()
    );
    println!(
        "Bit-for-bit determinism check PASSED ({det_checked_rear} Rear, {det_checked_front} Front)."
    );

    println!("\n=== RUST STAGE 3 CONFUSION MATRIX ===");
    println!(
        "{:<22} | {:>3} | {:>11} | {:>8} | {:>12}",
        "Bucket", "N", "3D_VERIFIED", "PLANAR", "INCONCLUSIVE"
    );
    println!("{}", "-".repeat(68));
    for (bk, c) in &confusion {
        let tot = c[0] + c[1] + c[2];
        println!(
            "{:<22} | {:>3} | {:>11} | {:>8} | {:>12}",
            bk, tot, c[0], c[1], c[2]
        );
    }

    let (auc_in, tpr_in, max_f) = compute_roc(&rear_pos_in, &rear_neg);
    let (auc_all, tpr_all, _) = compute_roc(&rear_pos_all, &rear_neg);
    let (auc_fr, tpr_fr, max_ff) = compute_roc(&front_pos, &front_neg);
    println!("\n=== RUST STAGE 3 ROC SUMMARY ===");
    println!(
        "  REAR INDOOR+TRAP vs PURE_FLAT: AUC={auc_in:.3}, TPR@0%FP={:.1}% (max_flat={max_f:.3})",
        100.0 * tpr_in
    );
    println!(
        "  REAR ALL_OBS_3D  vs PURE_FLAT: AUC={auc_all:.3}, TPR@0%FP={:.1}% (max_flat={max_f:.3})",
        100.0 * tpr_all
    );
    println!(
        "  FRONT SELFIE_3D  vs PURE_FLAT: AUC={auc_fr:.3}, TPR@0%FP={:.1}% (max_flat={max_ff:.3})",
        100.0 * tpr_fr
    );

    println!(
        "\n=== VERDICT DIFFERENCES VS PYTHON STAGE 3 ({} total) ===",
        diffs.len()
    );
    for d in &diffs {
        println!("  {d}");
    }

    if let Some(c) = confusion.get("PURE_FLAT_REAR") {
        assert_eq!(c[0], 0, "Rear flat false positive!");
    }
    if let Some(c) = confusion.get("FRONT_PURE_FLAT") {
        assert_eq!(c[0], 0, "Front flat false positive!");
    }
    if !rear_pos_in.is_empty() && !rear_neg.is_empty() {
        assert!(auc_in >= 0.99, "Rear indoor AUC dropped: {auc_in}");
    }
    if !front_pos.is_empty() && !front_neg.is_empty() {
        assert!((auc_fr - 1.0).abs() < 1e-6, "Front AUC dropped: {auc_fr}");
    }
    const {
        assert!(P_LOW_BP < P_HIGH_BP);
    }
}
