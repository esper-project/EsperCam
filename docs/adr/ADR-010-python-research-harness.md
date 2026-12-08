# ADR-010: Python Research Harness in `tools/lab/`

- **Status:** Accepted
- **Date:** 2026-11-05
- **Applies to:** `tools/`, `crates/esper-l1`, `crates/esper-telemetry`, `test-vectors/`

---

## Context & Problem Statement

Developing the Layer 1 physical telemetry algorithms (`esper-l1-v1`) involves parameter evaluation and numerical analysis across captured sensor bundles:
1. **Stage 0 Oracle (`stage0_oracle.py`):** Unconstrained floating-point visual forensics and ROC evaluation on captured multi-camera and TrueDepth streams.
2. **Stage 2 Holistic Geometry (`stage2_holistic.py`):** 3-constant holistic epipolar and TrueDepth 3D plane-RANSAC calibration with a `6x4` spatial tile map.
3. **Stage 3 Deterministic Reference (`stage3_deterministic.py`):** Zero-SIFT, zero-library-RNG deterministic Python reference implementation ported 1-to-1 to `crates/esper-telemetry`.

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
- **Dedicated Python Research & Replay Harness in `tools/lab/`:**
  - `loader.py` discovers and parses local `EsperLab` raw capture bundles.
  - `stage0_oracle.py`, `stage2_holistic.py`, and `stage3_deterministic.py` run offline ROC, determinism, and telemetry evaluations.
  - Conformance vectors in `test-vectors/v1/` are generated directly in Rust via `esper vectors gen`.
  - Python code never ships in production iOS or CLI distribution artifacts.
  - *Chosen.*

---

## Decision Outcome

Adopt **Option 3: Python Research Harness in `tools/lab/`**.

### Structure of `tools/lab/`

```text
tools/lab/
├── pyproject.toml           # Python environment and dependencies (uv-managed)
├── uv.lock                  # Locked dependency versions
├── README.md                # Setup and local capture instructions
├── loader.py                # Raw sensor stream and metadata bundle loader
├── stage0_oracle.py         # Unconstrained float64 visual forensics oracle
├── stage2_holistic.py       # 3-constant holistic geometry + 6x4 tile map
└── stage3_deterministic.py  # Deterministic Python reference matching crates/esper-telemetry
```

### Invariants & Boundaries

1. **Non-Shipped Code:** The `tools/` directory is excluded from `Cargo.toml` workspace members, `Package.swift` targets, and Xcode build phases.
2. **Reference Oracle Role:** `stage3_deterministic.py` serves as the Python reference compared against `crates/esper-telemetry` (`examples/replay_lab_bundles.rs`).
3. **Reproducibility:** `pyproject.toml` and `uv.lock` pin exact dependency versions (`numpy`, `opencv-python-headless`, `scipy`, `matplotlib`, `pillow`).

---

## Consequences

### Positive
- Accelerates computer vision and sensor algorithm exploration by an order of magnitude.
- Provides an independent secondary implementation, catching subtle bugs (such as off-by-one errors in RFC 6962 power-of-two splits or MCU coordinate rounding) before code hits production.
- Keeps production Rust and Swift codebases clean and focused on hardened implementation.

### Negative & Mitigations
- **Maintaining Dual Implementations:** Changes to the spec require updating both Rust and Python reference code. *Mitigation:* The Python reference scope is strictly limited to telemetry replay and mathematical verification, kept synchronized with the Esper v1 wire format and `crates/esper-telemetry`.
