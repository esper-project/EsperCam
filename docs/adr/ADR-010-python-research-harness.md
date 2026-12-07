# ADR-010: Python Research Harness in `tools/`

- **Status:** Accepted
- **Date:** 2026-11-05
- **Squad:** MEDIA, CORE
- **Applies to:** `tools/`, `crates/esper-l1`, `crates/esper-telemetry`, `test-vectors/`

---

## Context & Problem Statement

Developing the physical telemetry and commitment algorithms in Esper v1 involves rapid experimentation, heuristic calibration, and numerical analysis across diverse recorded datasets:
1. **Structural Tile Digest ($D_k$):** Integer cell averaging, quantization to 6 bits (`q = mean >> 2`), and calibration of the dual tolerance thresholds ($\tau_Y=3, \tau_C=4, \tau_{L1}=1.5$) against generation-2 re-encoding artifacts.
2. **Physical Context Telemetry:** 32-point Lucas-Kanade optical flow, IMU gyroscope angular velocity correlation, depth map planarity metrics, and stereo microphone TDOA/RT60 algorithms.
3. **Cryptographic Reference Verification:** Independent mathematical reference implementations of the 86-leaf Salted Merkle Tree, the 7-level GGM seed tree, and RFC 6962 tree hash structures.

If research and parameter tuning were conducted directly in production Rust or Swift code:
- Compilation cycles and strict type systems would slow down data exploration and visual plotting.
- Heuristics tested on small sets could be prematurely locked into production crates.
- There would be no independent secondary implementation to cross-check Rust algorithmic correctness when generating golden conformance test vectors.

Conversely, research scripts must never leak into shipping client applications or production server binaries.

---

## Decision Drivers

- **Rapid Scientific Iteration:** Use high-level data science and computer vision tools (NumPy, OpenCV, SciPy, Matplotlib) to analyze large video/sensor datasets and sweep parameter thresholds.
- **Independent Algorithmic Oracle:** A Python implementation of the core mathematical algorithms serves as an independent reference oracle to validate Rust unit tests and generate synthetic golden test vectors.
- **Strict Separation from Shipped Binaries:** The research tooling must live in an isolated directory (`tools/`) and be explicitly excluded from production packages and mobile builds.

---

## Considered Options

1. **Conduct All Research in Rust:** Write research scripts as Rust integration tests or CLI binaries in the workspace.
   - *Rejected:* Slower prototyping iteration; lack of dynamic plotting, visual overlay inspection, and exploratory data science tooling; high development overhead for throwaway experiments.
2. **Conduct Research in Swift Playgrounds:**
   - *Rejected:* Swift lacks equivalent scientific/numerical computing ecosystems; Playgrounds do not run in headless Linux CI; cannot easily generate cross-platform test fixtures.
3. **Dedicated Python Research & Reference Harness in `tools/`:**
   - Establish `tools/ref` for independent reference implementations of the Merkle tree, seed tree, and tile digests.
   - Establish `tools/harness` for telemetry analysis, threshold tuning, and dataset evaluation.
   - Establish `tools/datasets` for loading and labeling multi-modal test recordings.
   - Use Python scripts to generate golden test vectors in `test-vectors/conformance/`.
   - Never ship Python code in production iOS or CLI distribution artifacts.
   - *Chosen.*

---

## Decision Outcome

Adopt **Option 3: Python Research Harness in `tools/`**.

### Structure of `tools/`

```
tools/
├── ref/
│   ├── seed_tree.py           # Independent GGM 7-level seed tree reference
│   ├── merkle_tree.py         # 86-leaf Salted Merkle tree + RFC 6962 audio tree
│   ├── tile_digest.py         # 64-tile video (24B) & disjoint MCU JPEG (32B) digest
│   └── cbor_canonical.py      # Reference RFC 8949 §4.2.1 CBOR emitter
├── harness/
│   ├── sweep_tau.py           # Tolerance parameter sweep over re-encoded video clips
│   ├── telemetry_eval.py      # Optical flow vs Gyro correlation evaluation
│   └── depth_planarity.py     # Multi-plane depth analysis evaluation
├── datasets/
│   ├── loader.py              # Loader for multi-modal raw sensor streams
│   └── labels.json            # Ground truth classifications (real 3D, monitor, replay)
└── gen_vectors.py             # Generates test-vectors/conformance/ golden files
```

### Invariants & Boundaries

1. **Non-Shipped Code:** The `tools/` directory is excluded from `Cargo.toml` workspace members, `Package.swift` targets, and Xcode build phases.
2. **Reference Oracle Role:** When developing Rust primitives (`L1-02`, `CRY-03`, `CRY-04`), unit tests run comparisons against outputs produced by the Python reference scripts across 100+ randomized inputs.
3. **Reproducibility:** A pinned `requirements.txt` / `pyproject.toml` in `tools/` specifies exact versions of Python dependencies (`numpy`, `opencv-python-headless`, `scipy`, `cbor2`).

---

## Consequences

### Positive
- Accelerates computer vision and sensor algorithm exploration by an order of magnitude.
- Provides an independent secondary implementation, catching subtle bugs (such as off-by-one errors in RFC 6962 power-of-two splits or MCU coordinate rounding) before code hits production.
- Keeps production Rust and Swift codebases clean and focused on hardened implementation.

### Negative & Mitigations
- **Maintaining Dual Implementations:** Changes to the spec require updating both Rust and Python reference code. *Mitigation:* The Python reference scope is strictly limited to mathematical algorithms (Merkle, seed, tile digest, telemetry formulas) and frozen at Milestone M0 format freeze.
