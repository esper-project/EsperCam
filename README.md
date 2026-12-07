# EsperCam v1

[![CI](https://github.com/StanWski/EsperCam/actions/workflows/ci.yml/badge.svg)](https://github.com/StanWski/EsperCam/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](https://www.rust-lang.org)
[![Swift](https://img.shields.io/badge/swift-5.9%2B-blue.svg)](https://swift.org)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-green.svg)](#license)

**EsperCam (Esper v1)** is an end-to-end, format-compatible media provenance and reality attestation pipeline designed to run on existing commercial hardware (iOS, Android, and embedded Linux/RTOS cameras).

Esper proves that a photo, video, or audio recording was captured by a genuine physical device in a physical 3D environment—reliably rejecting flat-screen replays, synthetic deepfakes, and presentation attacks—while supporting selective redaction (e.g., blurring faces or muting audio with information-theoretic hiding) and recorder anonymity without breaking standard media playback.

---

## Key Pillars

1. **Deterministic Physical Reality Telemetry (`esper-l1-v1`)**
   - **Rear MultiCam Epigeometry (`EXT_ID_REAR_V1`)**: Deterministic multi-scale Shi-Tomasi corners, epipolar ZNCC matching, essential-matrix orthogonality gating, and `SplitMix64` RANSAC homography with a `6x4` spatial tile map (`ADR-012`).
   - **Front TrueDepth 3D Plane RANSAC (`EXT_ID_FRONT_V1`)**: Unfiltered `DepthFloat16` back-projection, radial `inverseLUT` undistortion, deterministic 3D plane RANSAC + `3x3` Jacobi polish, and `6x4` spatial tile classification.
   - **Telemetry-Blind Video Mode (`EXT_ID_NONE`)**: Video segments emit `ext_id = 0` (`TELEMETRY_ABSENT`) while keeping full Layer 0 / Layer 2 cryptographic integrity and selective redaction intact.

2. **Dual-Commitment Framing & Selective Redaction**
   - Employs deterministic Merkle hash trees and seed-tree puncturing to allow redaction (blurring faces or muting audio) while preserving verifiable mathematical integrity of unredacted media.

3. **Hardware-Backed Cryptographic Attestation**
   - **Profile 1 (Standard)**: Pseudonymous hardware attestation via Apple App Attest / Secure Enclave or Android StrongBox/KeyAttestation.
   - **Profile 2 (High-Assurance)**: Single-use blind-signed hardware certificates (RFC 9474 Blind RSA-3072) with post-quantum `ML-DSA-65` counter-signatures and ephemeral key zeroization on recording completion.

4. **Standards & Codec Compatibility**
   - Output wraps seamlessly into standard ISO BMFF / fragmented MP4 (`.mp4`) and JPEG (`.jpg`) containers with standard JUMBF (ISO/IEC 19566-5) boxes. Files remain playable on standard media players.

---

## Documentation

| Document | Purpose |
|---|---|
| [**`AGENTS.md`**](./AGENTS.md) | **Engineering & Evidentiary Standards**: Court-admissible rigor, cryptographic hygiene, memory safety, and peer-review gates. |
| [**`docs/adr/`**](./docs/adr/) | **Architecture Decision Records**: Formal ADRs (`ADR-001` through `ADR-013`) covering UniFFI, deterministic CBOR, PQC hybrid suites, and Layer 1 telemetry (`esper-l1-v1`). |
| [**`docs/format/cddl/`**](./docs/format/cddl/) | **Normative Wire Schemas (RFC 8610 CDDL)**: [`esper-v1.cddl`](./docs/format/cddl/esper-v1.cddl) and Layer 1 [`scorecard.cddl`](./docs/format/cddl/scorecard.cddl). |
| [**`docs/format/json-schema/verification-report.json`**](./docs/format/json-schema/verification-report.json) | **Verification Report Schema**: JSON Schema for `esper verify --json` outputs. |
| [**`test-vectors/`**](./test-vectors/) | **Conformance Test Vectors**: Golden MP4/CBOR artifacts (`golden_session.mp4`, `tamper_01..22_*.mp4`, `format/scorecard.json`) validated by Rust and Swift tests. |

---

## Repository Architecture

```
EsperCam/
├── AGENTS.md                       # Engineering & evidentiary standards
├── Cargo.toml                      # Rust workspace manifest (16 workspace members)
├── crates/                         # Shared Rust core libraries
│   ├── esper-types/                # Wire types, deterministic CBOR, error types
│   ├── esper-crypto/               # Hash trees, seed trees, Ed25519 / P-256 / ML-DSA-65
│   ├── esper-l1/                   # Layer 1 commitment builder: Merkle trees, tile digests
│   ├── esper-telemetry/            # Stage 3 epigeometry (Rear) & TrueDepth 3D RANSAC (Front)
│   ├── esper-l2/                   # Layer 2 session engine: hash chaining, hardware signers
│   ├── esper-bmff/                 # ISO BMFF / fMP4 segment parser and box injector
│   ├── esper-jpeg/                 # JPEG MCU parser, APP11 JUMBF, DCT coefficient wipe
│   ├── esper-jumbf/                # Minimal JUMBF (ISO/IEC 19566-5) reader/writer
│   ├── esper-manifest/             # Layer 3 manifest serialization and sidecar journal
│   ├── esper-attest/               # Apple App Attest, RFC 3161 TSA, blind certificates
│   ├── esper-redact/               # Selective redaction engine: seed puncturing, DCT wipe
│   ├── esper-verify/               # Standalone media verification engine & JSON reporter
│   ├── esper-net/                  # Profile 2 network client scaffold (ADR-007)
│   ├── esper-ffi/                  # UniFFI + C-ABI façade for mobile integration
│   └── esper-cli/                  # Command-line verifier & conformance generator (`esper`)
├── docs/                           # ADRs (`docs/adr/`) and normative CDDL/JSON schemas (`docs/format/`)
├── ios/                            # iOS Swift platform workspace (`Esper.xcworkspace`)
│   ├── EsperKit/                   # Swift package (Capture, Sensors, Security, Editing, Storage, Core)
│   ├── EsperCam/                   # Production SwiftUI application for physical capture
│   └── EsperLab/                   # Calibration capture app for lab bundles
├── services/                       # Backend services
│   └── blind-ca/                   # Profile 2 Blind Certificate Authority scaffold (ADR-007)
├── test-vectors/                   # Golden conformance vectors (Rust & Swift)
├── tools/lab/                      # Python telemetry research & replay harness (`ADR-010`, `ADR-012`)
└── scripts/                        # XCFramework build and dependency validation scripts
```

---

## Getting Started

### Prerequisites

- **Rust**: 1.80 or later (`rustup default stable`)
- **Python**: 3.11 or later
- **macOS / Xcode** (for iOS framework and app):
  - Xcode 15+ / macOS 14+
  - Apple targets for cross-compiling Rust:
    ```bash
    rustup target add aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim
    ```

### Building and Testing the Rust Core

Run the entire workspace test suite:
```bash
cargo test --workspace --all-targets
```

Run linter checks and dependency direction enforcement:
```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
python3 scripts/check-dependency-rules.py
```

### Building the iOS Framework (`EsperCore.xcframework`)

`ios/EsperKit/Frameworks/EsperCore.xcframework` is gitignored and is not checked into the repository. You must build it from the repository root before running `swift test` or opening `ios/Esper.xcworkspace` in Xcode:
```bash
./scripts/build-xcframework.sh release
```
This cross-compiles `esper-ffi` for macOS, iOS device, and iOS simulator, regenerates the Swift UniFFI bindings in `ios/EsperKit/Sources/EsperCore/Generated/`, and outputs `ios/EsperKit/Frameworks/EsperCore.xcframework`.

### Running Swift Unit Tests

After building `EsperCore.xcframework`:
```bash
swift test --package-path ios/EsperKit
```

### Physical iOS Device Validation

To test physical reality attestation and screen replay rejection on an iPhone (iOS 17.0+, with hardware `SecureEnclave.MLDSA65` Suite `0x0002` supported on iOS 26+ capable devices per [`ADR-013`](./docs/adr/ADR-013-pqc-hybrid-activation-and-transport.md)):
1. Build `EsperCore.xcframework` via `./scripts/build-xcframework.sh release`.
2. Open `ios/Esper.xcworkspace` in Xcode, configure your Apple signing team for the `EsperCam` target, and deploy `ios/EsperCam` to a physical iPhone.

---

## License

This project is dual-licensed under either the Apache License, Version 2.0 or the MIT License, in accordance with `Cargo.toml`.
