# Esper Architecture Decision Records (ADRs)

This directory contains the Architecture Decision Records (ADRs) documenting the technical and cryptographic design choices for **EsperCam (Esper v1)**.

---

## Index of ADRs

| ADR | Title | Status | Summary |
|---|---|---|---|
| [**ADR-001**](./ADR-001-shared-rust-core-uniffi.md) | **Rust shared core + native Swift shell bridged with UniFFI** | Accepted | Implements byte-exact cryptographic, tree, and format logic in a shared Rust core, bridged to iOS via Mozilla UniFFI and an XCFramework. |
| [**ADR-002**](./ADR-002-minimum-platform-ios26-mldsa-fallback.md) | **Minimum platform iOS 26 with runtime silicon detection for `SecureEnclave.MLDSA65` and fallback to suite `0x0002`** | Superseded by ADR-013 | Historical design replaced by ADR-013 (`iOS 17.0` floor and clean-slate `0x0001`/`0x0002` hybrid suite numbering; corrected Apple SDK errata). |
| [**ADR-003**](./ADR-003-minimal-jumbf-c2pa-interop.md) | **Minimal JUMBF implementation (`esper-jumbf`) with `c2pa-rs` interop** | Accepted (Partial) | Implements a minimal ISO/IEC 19566-5 parser/writer (`esper-jumbf`) for MP4 and JPEG; `c2pa-rs` interop tests, fuzz targets, and WAV support are planned. |
| [**ADR-004**](./ADR-004-deterministic-cbor-minicbor-cddl.md) | **Deterministic CBOR (RFC 8949 §4.2.1) via `minicbor` and CDDL specifications** | Accepted | Mandates canonical CBOR serialization across all wire types. CDDL schemas serve as the normative contract; `minicbor` enforces strict decoding. |
| [**ADR-005**](./ADR-005-media-codec-platform-shell-callback-traits.md) | **Media decoding and encoding in platform shell behind callback traits** | Accepted | Keeps video/audio decoders and encoders in the native platform shell (VideoToolbox on iOS), accessed by Rust through abstract callback traits. |
| [**ADR-006**](./ADR-006-pure-rust-crypto-hardware-enclave-boundary.md) | **Pure-Rust cryptographic libraries, explicit Secure Enclave hardware boundary** | Accepted | Uses pure-Rust cryptographic crates (including Apple App Attest and RFC 3161 X.509 verification). Private hardware keys remain inside hardware enclaves, accessed solely via the `HardwareSigner` trait. |
| [**ADR-007**](./ADR-007-backend-rust-axum-ohttp.md) | **Backend in Rust (`axum`) with Oblivious HTTP (OHTTP)** | Accepted (Design — Scaffold Only) | Combined OHTTP Gateway + RFC 9474 Blind RSA-3072 CA (`Attest-Once` + assertion quotas, `msg_prefix`, constant-time RSA or PKCS#11 HSM, `/v1/tsa` proxy, signed Key Directory) paired with an independent partner OHTTP Relay. `services/blind-ca` and `crates/esper-net` are currently scaffolds. |
| [**ADR-008**](./ADR-008-time-anchoring-rfc3161-roughtime.md) | **Time anchoring via RFC 3161 in Phase 1 with Roughtime in Profile 2** | Accepted (Phase 1 Active) | Two-sided time bounds ($T_{\min}$ and $T_{\max}$) via RFC 3161 `TimeStampToken`. Offline RFC 3161 CMS, `ESSCertIDv2`, X.509 chain, and RFC 9881/9882 ML-DSA verification are implemented; Profile 2 Roughtime is pending. |
| [**ADR-009**](./ADR-009-software-mock-signer-test-root.md) | **Software mock signer and Esper Test Root CA for simulator and CI** | Accepted | Enables testing in Simulator and CI using a software mock signer and deterministic Test App Attest / TSA PKIs, gated by `--allow-test-roots`. |
| [**ADR-010**](./ADR-010-python-research-harness.md) | **Python research harness in `tools/`** | Accepted | Maintains an independent Python research harness in `tools/lab/` for telemetry replay and evaluation, excluded from production builds. |
| [**ADR-011**](./ADR-011-l1-telemetry-peer-review-hardening.md) | **Layer 1 telemetry adversarial peer-review hardening** | Superseded by ADR-012 | Hardened the legacy 4-stage pipeline prior to its Stage 3 replacement. |
| [**ADR-012**](./ADR-012-stage3-holistic-l1-v1.md) | **Clean-slate Layer 1 v1 (`esper-l1-v1`) Stage 3 holistic epigeometry & telemetry-blind video** | Accepted | Replaces the legacy 4-stage pipeline and video telemetry with Stage 3 single-shot Photo `6x4` epigeometry (`<= 128 B` Leaf 0) and `ext_id = 0` telemetry-blind Video Mode. |
| [**ADR-013**](./ADR-013-pqc-hybrid-activation-and-transport.md) | **Post-quantum hybrid ML-DSA-65 activation and HTTPS PQ-TLS transport** | Accepted | Activates hybrid `P-256 + ML-DSA-65` across Suites `0x0001` (CryptoKit / Rust seed fallback on iOS 17+) and `0x0002` (`SecureEnclave.MLDSA65` on supported iOS 26+ devices), switches TSA transport to HTTPS, and records PQC triage bounds. |
| [**ADR-014**](./ADR-014-apple-app-attest-chain-and-appid-pinning.md) | **Apple App Attest X.509 root chain, nonce binding & App ID pinning** | Accepted | Pure-Rust 9-step App Attest verifier with pinned official Apple App Attestation Root CA, strict ASN.1 nonce/COSE binding, archival `credCert.notBefore` validity, hashed `rpIdHash` pinning, and genuine App Attest on physical iPhones. |

---

## Modifying or Proposing ADRs

Proposals to modify existing ADRs or introduce new ones should be submitted via pull request and include corresponding updates to normative schemas (`docs/format/`) and conformance test vectors (`test-vectors/`).
