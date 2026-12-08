# Telemetry Replay & Calibration Harness (`tools/lab`)

Offline Python harness used to evaluate and verify the Layer 1 physical telemetry algorithms (`esper-l1-v1`, [ADR-012](../../docs/adr/ADR-012-stage3-holistic-l1-v1.md)) against captured sensor bundles.

## Contents

* `loader.py`: Parses `EsperLab` capture directories (`meta.json`, `imu.json`, `primary_y.bin`, `shadow_y.bin`, `apple_disparity_f32.bin`, depth buffers).
* `stage0_oracle.py`, `stage2_holistic.py`: Exploratory evaluation scripts.
* `stage3_deterministic.py`: Deterministic Python reference for the Stage 3 Rear epigeometry and Front TrueDepth plane-RANSAC algorithms ported 1-to-1 to `crates/esper-telemetry`.

## Setup

Using [`uv`](https://docs.astral.sh/uv/) from `tools/lab/`:

```bash
cd tools/lab
uv sync --frozen
```

## Local Capture Data

Raw capture directories under `tools/lab/sessions/` are excluded from Git via `.gitignore`. To run the replay scripts, capture your own raw bundles using `ios/EsperLab` and place them inside `tools/lab/sessions/`.
