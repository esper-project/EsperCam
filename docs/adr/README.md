# Esper Architecture Decision Records (ADRs)

This directory contains the formal Architecture Decision Records (ADRs) establishing the technical and cryptographic foundations for **EsperCam (Esper v1)**.

These decisions are approved as part of **Milestone M0 (Foundations & Format Freeze)** and govern all subsequent squad implementations.

---

## Index of Approved ADRs

| ADR | Title | Primary Squad | Status | Summary |
|---|---|---|---|---|
| [**ADR-001**](./ADR-001-shared-rust-core-uniffi.md) | **Rust shared core + native Swift shell bridged with UniFFI** | CORE | Accepted | Implements all byte-exact cryptographic, tree, and format logic in a safe, shared Rust core. Bridges to iOS via Mozilla UniFFI and an XCFramework. |
| [**ADR-002**](./ADR-002-minimum-platform-ios26-mldsa-fallback.md) | **Minimum platform iOS 26 with runtime silicon detection for `SecureEnclave.MLDSA65` and fallback to suite `0x0002`** | IOS-SEC | Superseded by ADR-013 | Historical design replaced by ADR-013 (`iOS 17.0` floor and clean-slate `0x0001`/`0x0002` hybrid suite numbering; corrected Apple SDK errata). |
| [**ADR-003**](./ADR-003-minimal-jumbf-c2pa-interop.md) | **Minimal JUMBF implementation (`esper-jumbf`) with `c2pa-rs` interop** | CORE | Accepted | Builds a minimal, fuzzed ISO/IEC 19566-5 parser/writer without the full C2PA SDK, while maintaining automated interop tests against `c2pa-rs`. |
| [**ADR-004**](./ADR-004-deterministic-cbor-minicbor-cddl.md) | **Deterministic CBOR (RFC 8949 §4.2.1) via `minicbor` and CDDL specifications** | CORE | Accepted | Mandates canonical CBOR serialization across all wire types. CDDL schemas serve as the normative contract; `minicbor` enforces strict decoding. |
| [**ADR-005**](./ADR-005-media-codec-platform-shell-callback-traits.md) | **Media decoding and encoding in platform shell behind callback traits** | MEDIA | Accepted | Keeps video/audio decoders and encoders in the native platform shell (VideoToolbox on iOS, FFmpeg in CLI), accessed by Rust through abstract callback traits. |
| [**ADR-006**](./ADR-006-pure-rust-crypto-hardware-enclave-boundary.md) | **Pure-Rust cryptographic libraries, explicit Secure Enclave hardware boundary** | CORE | Accepted | Uses audited RustCrypto crates. Private hardware keys remain permanently in hardware enclaves, accessed solely via the `HardwareSigner` trait. |
| [**ADR-007**](./ADR-007-backend-rust-axum-ohttp.md) | **Backend in Rust (`axum`) with Oblivious HTTP (OHTTP)** | BACKEND | Accepted | Implements the Profile 2 Blind CA in Rust using `axum` and `tokio`, reusing core crates and fronted by an OHTTP relay for true network anonymity. |
| [**ADR-008**](./ADR-008-time-anchoring-rfc3161-roughtime.md) | **Time anchoring via RFC 3161 in Phase 1 with Roughtime in Profile 2** | CORE | Accepted | Anchors recordings with two-sided time bounds ($T_{\min}$ and $T_{\max}$) using RFC 3161 `TimeStampToken` structures, expanding to Roughtime for Profile 2 in M5. |
| [**ADR-009**](./ADR-009-software-mock-signer-test-root.md) | **Software mock signer and Esper Test Root CA for simulator and CI** | INFRA/QA | Accepted | Enables full testing in Xcode Simulator and headless CI using a software mock signer and synthetic Test Root CA, gated by `--allow-test-roots`. |
| [**ADR-010**](./ADR-010-python-research-harness.md) | **Python research harness in `tools/`** | MEDIA | Accepted | Maintains an independent Python research harness in `tools/` for parameter tuning and golden vector generation. Excluded from production builds. |
| [**ADR-011**](./ADR-011-l1-telemetry-peer-review-hardening.md) | **Layer 1 telemetry adversarial peer-review hardening** | CORE/IOS-MED | Superseded by ADR-012 | Hardened the legacy 4-stage pipeline prior to its Stage 3 replacement. |
| [**ADR-012**](./ADR-012-stage3-holistic-l1-v1.md) | **Clean-slate Layer 1 v1 (`esper-l1-v1`) Stage 3 holistic epigeometry & telemetry-blind video** | CORE/IOS-MED | Accepted | Replaces the legacy 4-stage pipeline and video telemetry with Stage 3 single-shot Photo `6x4` epigeometry (`<= 128 B` Leaf 0) and `ext_id = 0` telemetry-blind Video Mode. |
| [**ADR-013**](./ADR-013-pqc-hybrid-activation-and-transport.md) | **Post-quantum hybrid ML-DSA-65 activation and HTTPS PQ-TLS transport** | IOS-SEC/CORE | Accepted | Activates hybrid `P-256 + ML-DSA-65` across Suites `0x0001` (CryptoKit / Rust seed fallback on iOS 17+) and `0x0002` (`SecureEnclave.MLDSA65` on supported iOS 26+ devices), switches TSA transport to HTTPS, and records PQC triage bounds. |

---

## Governance & Modifications

Any proposed amendment or addition to these records requires review and consensus from the respective Squad Lead, CORE Architecture Lead, and the Program Lead, accompanied by updates to conformance test vectors.
