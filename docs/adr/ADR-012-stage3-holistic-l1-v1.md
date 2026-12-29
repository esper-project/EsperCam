# ADR-012: Clean-Slate Layer 1 v1 (`esper-l1-v1`) — Stage 3 Holistic Epigeometry & Telemetry-Blind Video

**Status:** Accepted (supersedes Layer 1 telemetry pipeline in ADR-011; remains `v1`)  
**Date:** 2026-12-04  
**Normative References:** `AGENTS.md` (§1, §3), `docs/format/cddl/scorecard.cddl`, `docs/format/cddl/esper-v1.cddl`, `tools/lab/stage3_deterministic.py`

---

## 1. Context

Experimental field testing across 84 real-hardware iPhone 15 calibration bundles (spanning indoor 3D, outdoor 3D, flat monitors, printed photos, slatted blinds, blank walls, and front TrueDepth captures) showed that the legacy 4-stage Layer 1 design (4-DOF vs. 8-DOF homography heuristic, bezel orthogonal corner SNR, short-shutter PWM rolling-shutter FFT / 2D Radon, fixed-point lookup scaling, and 1.0 s video segment telemetry) suffered from:
1. False positives on high-contrast structural edges, slatted blinds, and curved monitor edges or narrow parallax regions.
2. High maintenance burden from device-model lookup tables, `CalibrationLogger` raw diagnostics plumbing, and short-shutter Auto Exposure locking.
3. Noisy or constrained Video Mode capture paths where multi-cam co-capture restricts frame rate and resolution without delivering reliable rebroadcast evidence.

This architectural reset keeps the entire protocol on a **clean-slate v1** wire format (`LEAF0_SCHEMA_VER = 1`, `RULE_SET_ID = "esper-l1-v1"`, `EXT_ID_NONE = 0`, `EXT_ID_REAR_V1 = 1`, `EXT_ID_FRONT_V1 = 2`, `test-vectors/v1/`).

---

## 2. Decisions

1. **Scrap Legacy Pipeline & Telemetry-Blind Video Mode:**
   - Remove `stage1_align.rs`, `stage2_stereo.rs`, `stage3_bezel.rs`, `stage4_display.rs`, `fixed_math.rs`, `tables.rs`, `CalibrationLogger.swift`, Stage 4 short-shutter ISO/exposure locking, and per-video-segment telemetry capture.
   - Video Mode uses `EXT_ID_NONE = 0` (`Leaf0Extension::None`, `TELEMETRY_ABSENT`), skips MultiCam and TrueDepth stream attachment, and preserves Layer 0 / Layer 2 cryptographic signing and redaction unaffected. *(3D physical telemetry for Video Mode on iOS is listed as future planned work in `README.md`.)*
2. **Stage 3 Deterministic Single-Shot Photo Pipeline (`crates/esper-telemetry`):**
   - Port `tools/lab/stage3_deterministic.py` 1-to-1 using strictly deterministic IEEE-754 `f64` (`libm`), zero dynamic SIFT/RNG libraries:
     - **Rear (`EXT_ID_REAR_V1 = 1`):** Multi-scale deterministic Shi-Tomasi (`960x540` work resolution), pyramid epipolar ZNCC matching (`L1` half-res + `L0` bidirectional sub-pixel), calibrated essential-matrix epipolar orthogonality gate (`epi_ok_pct >= 70%`, `tau_epi = max(2.25 * sigma_perp, 300 urad)`), 300-iteration deterministic SplitMix64 RANSAC homography + 5-iteration Huber IRLS, and a `6x4` spatial tile classification grid.
       - *Amendment (2026-12-29, `LENS_PAIR_TELE_W` GDC):* Bit 5 (`ultrawide_gdc_on`) is enforced only for pairs that include the UltraWide lens (`LENS_PAIR_UW_W` checks `primary_gdc_enabled`; `LENS_PAIR_W_UW` checks `shadow_gdc_enabled`). `LENS_PAIR_TELE_W` (Telephoto primary + Wide shadow) has no UltraWide lens, so it records `ultrawide_gdc_on = false` honestly and is not rejected with `CalibrationViolation` or `ULTRAWIDE_GDC_DISABLED`. Wire encoding is unchanged.
     - **Front (`EXT_ID_FRONT_V1 = 2`):** Unfiltered TrueDepth `DepthFloat16` rectification, deterministic plane RANSAC + IRLS (`K_SIGMA = 2.25`, `tau_mm = 2.25 * sigma_depth`), and matching `6x4` tile classification grid.
   - **3-Constant Holistic Rule:**
     - If `ext_id == 0` -> `TELEMETRY_ABSENT`.
     - Else if hardware/mode/skew/calibration/observability gates fail -> `INCONCLUSIVE`.
     - Else if `p_nonplanar_bp <= 1000` (`0.100`) -> `PLANAR_CONSISTENT`.
     - Else if `p_nonplanar_bp >= 1800` (`0.180`) -> `3D_VERIFIED`.
     - Else (`1001..=1799` bp) -> `INCONCLUSIVE`.
3. **Wire Format & Forward Compatibility (`scorecard.cddl`, `LEAF0_MAX_BYTES = 128`):**
   - Leaf 0 raises its hard CBOR cap from `55 B` to `128 B` canonical CBOR to carry the signed `6x4` tile map (`24` 2-bit tile codes packed into `6` bytes) plus holistic metrics (`p_nonplanar_bp`, `center_p_nonplanar_bp`, `sigma_perp_urad`, `tau_epi_urad`, `tau_mm_x10`).
   - Unknown future integer CBOR keys (`>= N`) and unknown future `ext_id > 2` extensions decode deterministically and evaluate fail-safe to `TELEMETRY_ABSENT` rather than breaking old verifiers.
4. **Per-Device Wide `1x` `inverseLUT` Startup Cache (`EsperL1Bridge.swift`, `EsperCaptureController.swift`):**
   - Keep zero static device-model lookup tables in Rust. On iOS, `EsperCaptureController` probes `AVCaptureDevice.builtInDualWideCamera` once per device model via `AVDepthData.cameraCalibrationData.inverseLensDistortionLookupTable`, caches it in `UserDefaults`, and applies it inside `processRearPhoto` with a safe `nil` fallback when unavailable.

---

## 3. Verification & Residual Hardware Limits

- **84-Bundle Real-Hardware Replay (`cargo run --release --offline -p esper-telemetry --example replay_lab_bundles`):**
  - Executed `65` Rear bundles (`72.3 ms/photo` average, `0/23` flat-screen false positives: `21 PLANAR_CONSISTENT`, `2 INCONCLUSIVE`, `0 3D_VERIFIED`; `6/6` `MONITOR_IN_3D_ROOM` detected `3D_VERIFIED` with background/frame context visible in tile map) and `19` Front bundles (`7.6 ms/photo` average, `0/5` flat-screen false positives, `12/12` selfie 3D detected `3D_VERIFIED`).
  - Bit-for-bit determinism across repeated evaluations passed (`0` mismatches); Rear indoor `AUC = 1.000`, Rear all-obs `AUC = 0.981`, Front `AUC = 1.000`.
- **Residual Hardware Verification Gap (`AGENTS.md §1`):**
  - Offline conformance, Rust workspace tests (`esper-verify`, `esper-ffi`, `esper-cli`), `EsperKit` Swift tests (`82/82` `EsperKitTests` + `6/6` `EsperCoreTests`), and `EsperCam` iOS compilation succeeded on macOS.
  - End-to-end live capture on physical iPhone hardware (`EsperCam` startup `builtInDualWideCamera` `inverseLUT` probe + live Rear MultiCam / Front TrueDepth `6x4` HUD and photo sealing) remains unverified in simulator/macOS CI and requires physical iPhone execution before production release.
