# ADR-011: Layer 1 Telemetry Adversarial Peer-Review Hardening

**Status:** Superseded by ADR-012  
**Date:** 2026-11-25  
**Normative References:** `AGENTS.md` (§1.1–§1.4, §3), `docs/format/cddl/scorecard.cddl` (`schema_ver = 1`), [ADR-012](./ADR-012-stage3-holistic-l1-v1.md) (superseding ADR)

> [!NOTE]
> **Superseded:** [ADR-012](./ADR-012-stage3-holistic-l1-v1.md) supersedes the legacy 4-stage Layer 1 telemetry pipeline hardened in this ADR with Stage 3 deterministic single-shot Photo `6x4` epigeometry and `ext_id = 0` telemetry-blind Video Mode (`esper-l1-v1`).

---

## 1. Context

An end-to-end adversarial peer-review audit of Layer 1 (`esper-l1-v1`) identified six methodological defects that could undermine repeatability, introduce estimator bias, or cause false-positive `DETECTED_REBROADCAST` verdicts on real 3D physical scenes without altering the `<= 55` byte `Leaf0Payload` CBOR wire format:

1. **Stage 1 asymmetric competition coordinate space:** 4-DOF similarity RANSAC scored inliers using a `2.0 px` threshold in `primary_small`, whereas 8-DOF homography RANSAC scored `2.0 px` in `shadow_small`. On `W_UW` and `TELE_W` pairs, `2.0 px` in `shadow_small` projects to `4.0–6.0 px` in `primary_small`, letting `h8` absorb real 3D parallax outliers and overtake similarity selection.
2. **Stage 3 sparse indexing bug, parallel-bar fallback, and narrow edge step floor:** `out_vals[k]` and `drops[k]` stored sparse sample index `k` while slicing `[..valid_samples]` (incorporating uninitialized zeros on skipped edge points); `compute_orthogonal_pair_snr` fell back to `sorted[1]` for non-orthogonal parallel edges; `drop >= 8` and `var_out.max(4)` triggered on uniform indoor ceiling/wall shadows without verifying an orthogonal screen corner wrap.
3. **Stage 4 estimator bias and static-texture PWM false positives:**
   - Zero-clamping negative cross-power bins before taking `median_u128(&neighbor_pwrs)` collapsed ~50% of uncorrelated noise bins toward `0`, inflating `pwm_snr_qdb`.
   - Running PWM FFT on `burst_frames[0]` alone without temporal mean subtraction caused static horizontal scene textures (window blinds, bricks, wall stripes) to trigger `[350, 3000]` Hz PWM false rebroadcasts.
   - 2D Radon lacked left/right spatial coherence and a physical camera-pitch angular-rate slope guard, allowing localized foreground motion or handheld pitch tilt to mimic scrolling refresh seams; and `pipeline.rs` executed Stages 3 and 4 during `imu_rot_mean_urps > 2.0 rad/s`.
   - `.serious` thermal throttling previously capped the Shadow burst at `1` frame, starving both multi-frame temporal PWM separation and Radon.
4. **Front TrueDepth distance-invariant RANSAC gate:** `fit_dominant_plane_3d` and `refine_plane_jacobi` fixed `PLANE_INLIER_GATE_DMM = 60` (`6.0 mm`), which drops below `0.7 * sigma_td` at `1.3–1.5 m`, impairing plane convergence on noisy flat displays at arm's reach.
5. **Summary aggregation and Leaf 0 ring consumption:** `summarize_reports` copied several Rear/Front fields from `reports[0]` instead of aggregating across segments; `consumeSegmentLeaf0` could repeat a previously consumed Leaf 0 across stalled video segments and lacked facing-matched fallback; Front capture lacked EXIF/skew fail-closed guards and opt-in raw diagnostic export.

---

## 2. Decisions

1. **Stage 1 (`stage1_align.rs`):** Evaluate both 4-DOF similarity and 8-DOF homography RANSAC in the identical `primary_small -> s_warped` coordinate space (`2.0 px` threshold) and compose winning `h8` via `compose_warped_homography_to_native`.
2. **Stage 3 (`stage3_bezel.rs`):** Index `out_vals`/`drops` contiguously via `valid_samples`, include along-edge `var_drop` alongside `var_out` and `MIN_NOISE_VAR = 16`, raise bezel contrast gates (`MIN_INNER_LUMA = 32`, `MIN_BEZEL_DROP = 24`), and require `verify_orthogonal_corner` (relative tilt difference `<= 6 deg`, valid interior intersection, diagonal corner-wrap drop) before reporting `bezel_sides >= 2`. Parallel opposite edges report at most `1` border so `trig_a` never fires without a true corner while `trig_d` preserves flat-display corroboration.
3. **Stage 4 (`stage4_display.rs`, `pipeline.rs`):** Require `PWM_MIN_FRAMES = 2` (raising `.serious` thermal cap to `2` burst frames in `RearTelemetryScheduler.swift` while suppressing Stage 4 at `critical` pause or `imu_rot_mean_urps > MAX_IMU_ROT_URPS`). Subtract temporal per-row means independently on left and right ROI halves (`left_ac`, `right_ac`), accumulate multi-frame positive cross-power paired against unbiased neighbor `|S_l| * |S_r|` magnitude median (`mag_sum`) with zero sign-clamping in the baseline, and enforce left-right coherence + `v_cam + 2 px/frame` IMU-pitch exclusion in 2D Radon.
4. **Front TrueDepth (`front_truedepth.rs`):** Scale plane inlier gate cleanly as `max(60, 2 * sigma_base_dmm(td_median_mm))` matching the baseline noise law (`15 + (4 * d^2) / 100_000` dmm).
5. **Summary, Bridge, and Calibration Observability:** Aggregate `summarize_reports` deterministically over `Valid` segments; verify `<= 1200 us` EXIF integration time on iOS Stage 4 burst frames using the active session `synchronizationClock`; track `lastConsumedSegmentLeaf0HostEndUs` + `activeCameraPosition` to prevent silent Leaf 0 replay; fail closed on unpaired Front depth (`maxPairSkewUs + 1`); and add opt-in Front TrueDepth raw bundle export + `replay_front_capture` A/B LUT verification.

---

## 3. Consequences

- Wire format `Leaf0Payload` (`<= 55 B` canonical CBOR) and `docs/format/cddl/scorecard.cddl` remain **bit-identical** and backward compatible.
- Single-frame Shadow bursts now return `s4_status = UnobservableLowSignal` rather than risking false-positive rebroadcast accusations from static horizontal room patterns.
- Provisional numerical constants in the legacy 4-stage pipeline were previously tagged with `TODO(CAL-REQ)` pending real-hardware validation on `iPhone15,4` and sibling models; that legacy calibration effort was retired when [ADR-012](./ADR-012-stage3-holistic-l1-v1.md) replaced the 4-stage pipeline with the Stage 3 deterministic model and `tools/lab/` replay harness.
