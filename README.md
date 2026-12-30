# EsperCam

[![CI](https://github.com/esper-project/EsperCam/actions/workflows/ci.yml/badge.svg)](https://github.com/esper-project/EsperCam/actions/workflows/ci.yml)
[![TestFlight](https://img.shields.io/badge/iOS-TestFlight%20Beta-0ea5e9.svg)](https://testflight.apple.com/join/eckFAXVz)
[![Rust](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Swift](https://img.shields.io/badge/swift-5.9%2B-blue.svg)](https://swift.org)
[![Live Demo](https://img.shields.io/badge/demo-live%20browser%20verifier-22c55e.svg)](https://esper-project.github.io/EsperCam/)

**[Join the public iOS TestFlight beta (iPhone, iOS 17+) →](https://testflight.apple.com/join/eckFAXVz)** &middot; **[Try the interactive showcase & offline browser verifier →](https://esper-project.github.io/EsperCam/)** *(runs real `esper-verify` & `esper-redact` in WebAssembly — no install required)*

**EsperCam** is an open-source camera app and offline verifier that cryptographically proves a photo or video was captured by a real camera—not AI-generated, tampered with, or photographed off a screen. It also enables redaction of sensitive regions of a signed photo (such as faces or license plates) while keeping a verifiable proof that the rest of the image is untouched.

Under the hood, EsperCam (`Esper v1`, Rust + Swift) signs `.jpg` and fragmented `.mp4` captures during recording, pairs them with deterministic 3D physical-sensor checks, and embeds canonical CBOR manifests inside standard ISO/IEC 19566-5 JUMBF boxes so signed files remain playable in standard viewers.

> **Status: Experimental / Pre-Audit (`0.1.0`, wire format `Esper v1`)**
>
> EsperCam has not undergone an independent cryptographic or security audit. Core commitment trees, hybrid `P-256 + ML-DSA-65` signatures, Apple App Attest X.509 chain and nonce-binding verification, offline RFC 3161 CMS timestamp verification, redaction, and Layer 1 telemetry are implemented and tested; live Debug and Release Apple App Attest captures were manually verified on a physical `iPhone 15` (`iPhone15,4`, `iOS 26+`), while automated CI runs offline with deterministic test PKI. Do not rely on this codebase for legal proceedings or high-risk operational use yet. See [docs/threat-model.md](./docs/threat-model.md) and [SECURITY.md](./SECURITY.md).

---

## Implementation Status

| Component | Status | Notes |
|---|---|---|
| Layer 1 Merkle & GGM seed-tree commitments | Implemented | 86-leaf salted Merkle trees, 7-level GGM seed trees, deterministic CBOR (`RFC 8949`) |
| Layer 2 chain & hybrid `P-256 + ML-DSA-65` signatures | Implemented | Rolling SHA-256 segment chains; Suites `0x0001` (software PQ) and `0x0002` (`SecureEnclave.MLDSA65`) |
| Selective redaction (`esper-redact`, `EsperEditing`) | Photo MVP / Video Deferred | GGM seed-tree puncturing and lossless JPEG DCT/MCU wipe implemented for photos; fMP4 video/audio redaction left as a fail-closed future placeholder |
| Container packaging (`esper-bmff`, `esper-jpeg`, `esper-jumbf`) | Implemented | Top-level MP4 `uuid` boxes and chunked JPEG `APP11` markers (`ISO/IEC 19566-5`) |
| Layer 1 physical telemetry (`esper-l1-v1`) | Implemented | Deterministic `f64` Rear MultiCam epigeometry & Front TrueDepth 3D RANSAC; replayed offline on 84 `iPhone 15` `EsperLab` bundles ([ADR-012](./docs/adr/ADR-012-stage3-holistic-l1-v1.md)) |
| Standalone verifier & CLI (`esper-verify`, `esper-cli`) | Implemented | Tested against golden session + 26 negative tamper vectors (`test-vectors/v1/`) |
| Browser showcase & WASM verifier (`esper-wasm`, `web/`) | Implemented | Static GitHub Pages showcase & client-side WebAssembly verifier/redactor ([live demo](https://esper-project.github.io/EsperCam/)) |
| iOS SDK & capture apps (`EsperKit`, `EsperCam`, `EsperLab`) | Implemented | Public iOS TestFlight beta (`iPhone`, `iOS 17.0+`) and Xcode source builds bridged via UniFFI (`EsperCore.xcframework`); live 3D guidance, lossless Esper Photos album saving, Apple Photos edit detection (`Edited` / `Esper Original` toggle), inline exact-MCU JPEG photo redaction (photo-only in `0.1.0`), plain-English & researcher seal details, smart `.zip` sharing, and Files / Open-In verification; Suite `0x0002` verified on physical `iPhone 15` / `iOS 26+` ([ADR-013](./docs/adr/ADR-013-pqc-hybrid-activation-and-transport.md)) |
| Apple App Attest root chain & nonce binding (`esper-attest`) | Implemented | Pure-Rust 9-step X.509 chain check against pinned Apple App Attestation Root CA (`secp384r1`), strict DER OID `1.2.840.113635.100.8.2` nonce + `ESPER-v1-DSK-BIND` binding, `credentialId`/COSE P-256 check, `signCount == 0`, `AT` flag, archival `credCert.notBefore` validity, and hashed `rpIdHash` pinning ([ADR-014](./docs/adr/ADR-014-apple-app-attest-chain-and-appid-pinning.md)); verified on physical `iPhone 15` (`iOS 26+`) Debug & Release; automated CI runs offline test PKI |
| RFC 3161 TSA verification (`esper-attest`) | Implemented | Pure-Rust offline CMS `SignedData`, RFC 5816 `ESSCertIDv2`, X.509 chain verification against bundled public TSA roots (`--tsa-root` for custom anchors), `Final_Chain_Hash` `MessageImprint` binding, and RFC 9881/9882 `ML-DSA-44`/`65`/`87` support (`verified_offline`, `tsa_pq_protected`); Profile 2 Roughtime remains unimplemented |
| Profile 2 Blind CA & OHTTP (`services/blind-ca`, `esper-net`) | Scaffold only | Placeholder crates; RFC 9474 issuance endpoints and OHTTP (`RFC 9458`) transport not implemented |
| Android capture client | Planned | See Planned Work below; embedded Linux clients are deferred beyond `v1.0` |

---

## Planned Work

| Area | Scope |
|---|---|
| Video & audio selective redaction (`esper-redact`, `EsperEditing`) | fMP4 spatial video tile redaction and 50 ms audio-slice muting (replacing current fail-closed placeholders). |
| 3D physical telemetry for Video Mode (iOS MVP) | To be added for video capture on iOS (currently photo-only in `0.1.0`). |
| Container & manifest hardening (`SECURITY.md` gaps) | Add parser `cargo-fuzz` targets, automated `c2pa-rs` interop tests, and optional selective `APP1`/EXIF redaction if needed. |
| Profile 2 anonymous issuance (`services/blind-ca`, `crates/esper-net`) | OHTTP Gateway + RFC 9474 Blind RSA-3072 (`Attest-Once` + assertion quotas, constant-time RSA or PKCS#11 HSM), independent OHTTP Relay docs, OHTTP-proxied `T_max` timestamps, signed Key Directory, and Roughtime (`t_min_token_type = 0x02`). |
| Android capture & redaction app | Native Android client over the shared Rust `esper-ffi` core, plus Android Hardware `KeyAttestation` verification (`cert_type = 2`). |
| Multi-device validation & security audit | Live capture validation across diverse iOS (`iOS 17–26+`) and Android hardware, plus an independent third-party cryptographic and code audit. |

**Out of scope / deferred beyond `v1.0`:** Embedded Linux capture clients (`ADR-001`), `.wav` container embedding (`ADR-003`), desktop CLI FFmpeg video redaction/verification (`ADR-005`), Sigstore Rekor `T_max` receipts (`receipt_type = 2`), TPM/ATECC608 hardware attestation (`cert_type = 3`), and the reserved `VERIFIED_SOCIAL_REENCODE` verification flow.

---

## Quick Start

### Prerequisites

* **Rust**: 1.88 or later (`rustup default stable`)
* **Python**: 3.12 or later (for dependency-rule and E2E scripts)
* **macOS 26 / Xcode 26+** (only required for building `EsperCore.xcframework` and running Swift/iOS targets)

### Build and Test the Rust Workspace

```bash
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
python3 scripts/check-dependency-rules.py
```

### Run the `esper` CLI

Verify the included synthetic conformance session (signed with the test root CA, which requires `--allow-test-roots`):

```bash
cargo run -q -p esper-cli -- verify --allow-test-roots test-vectors/v1/golden_session.mp4
```

Emit structured JSON verification output or inspect container structure:

```bash
cargo run -q -p esper-cli -- verify --json --allow-test-roots test-vectors/v1/golden_session.mp4
cargo run -q -p esper-cli -- dump test-vectors/v1/golden_session.mp4
```

See [docs/verification.md](./docs/verification.md) for all subcommands (`verify`, `dump`, `redact`, `vectors gen`), exit codes, and field definitions.

---

## Documentation

| Document | Purpose |
|---|---|
| [docs/architecture.md](./docs/architecture.md) | 4-layer data model, Merkle/GGM seed trees, crate dependency DAG, and UniFFI bridge |
| [docs/threat-model.md](./docs/threat-model.md) | Trust assumptions, what EsperCam proves vs. non-goals, and open verification gaps |
| [docs/verification.md](./docs/verification.md) | `esper` CLI reference, verdicts, exit codes, and JSON output guide |
| [docs/format/](./docs/format/README.md) | Normative RFC 8610 CDDL schemas and verification report JSON Schema |
| [docs/adr/](./docs/adr/README.md) | Architecture Decision Records (`ADR-001` through `ADR-014`) |
| [ios/README.md](./ios/README.md) | Building `EsperCore.xcframework`, running `EsperKit` tests, and deploying `EsperCam` |
| [tools/lab/README.md](./tools/lab/README.md) | Offline Python telemetry replay and evaluation harness |
| [SECURITY.md](./SECURITY.md) | Vulnerability reporting policy and pre-audit disclosure |
| [CONTRIBUTING.md](./CONTRIBUTING.md) | Contributor workflow, synchronization invariants, and verification gates |

---

## Repository Layout

```text
EsperCam/
├── Cargo.toml                  # Rust workspace manifest (17 workspace members)
├── crates/                     # Core Rust libraries and CLI
│   ├── esper-types/            # Wire types, deterministic CBOR, domain tags, errors
│   ├── esper-crypto/           # Salted Merkle trees, GGM seed trees, Ed25519 / P-256 / ML-DSA-65
│   ├── esper-l1/               # Layer 1 segment commitment builder (video, photo, audio)
│   ├── esper-telemetry/        # Deterministic Layer 1 telemetry (Rear epigeometry & Front TrueDepth)
│   ├── esper-l2/               # Layer 2 anchor, rolling chain, checkpoints, HardwareSigner trait
│   ├── esper-bmff/             # ISO BMFF / fMP4 box parser, fragment indexer, uuid box injector
│   ├── esper-jpeg/             # Pure-Rust JPEG marker parser, APP11 JUMBF, DCT/MCU wipe
│   ├── esper-jumbf/            # Minimal ISO/IEC 19566-5 JUMBF reader/writer
│   ├── esper-manifest/         # Layer 3 manifest model, sidecar journal, compact/full export
│   ├── esper-attest/           # App Attest X.509/ASN.1/COSE verifier, offline RFC 3161 CMS/X.509/ML-DSA TSA verifier, trust stores
│   ├── esper-redact/           # Seed-tree puncturing, lossless JPEG wipe, future video redaction placeholder
│   ├── esper-verify/           # Verification state machine and JSON report builder
│   ├── esper-net/              # Network client scaffold (TSA request re-export; OHTTP/Roughtime pending)
│   ├── esper-ffi/              # UniFFI + C-ABI facade for mobile targets
│   ├── esper-wasm/             # WebAssembly bindings for browser verification and JPEG redaction
│   └── esper-cli/              # Command-line verifier, redactor, and conformance generator (esper)
├── docs/                       # Architecture, threat model, CLI guide, schemas, and ADRs
├── ios/                        # Xcode workspace (Esper.xcworkspace), EsperKit, EsperCam, EsperLab
├── services/blind-ca/          # Blind Certificate Authority scaffold (placeholder)
├── test-vectors/               # Golden session, 26 negative tamper vectors, scorecard vectors
├── tools/lab/                  # Python telemetry replay harness
├── tests/e2e/                  # Opaque-box E2E and repository hygiene test suite
├── web/                        # Interactive GitHub Pages showcase and offline WASM verifier
└── scripts/                    # XCFramework build, WASM showcase build, sample prep, and dependency checks
```

---

## License

Licensed under the [Apache License, Version 2.0](./LICENSE). See [NOTICE](./NOTICE) for attribution notices.
