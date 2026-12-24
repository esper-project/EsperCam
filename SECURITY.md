# Security Policy

## Audit & Readiness Notice

EsperCam is currently **experimental (`0.1.0`)** and has **not** undergone an independent cryptographic or security audit.

In particular, one verification and hardening limitation applies in `0.1.0`:
1. **Unimplemented hardware attestation formats (`crates/esper-attest/src/trust_store.rs`):** `validate_signer_cert_at_time` implements full 9-step pure-Rust Apple App Attest (`cert_type = 1`) verification against the pinned official Apple App Attestation Root CA and hashed `rpIdHash` pins, while failing closed on `cert_type` `2` (Android KeyAttest), `3` (TPM/ATECC), and `16` (RFC 9474 Blind Certificate). Physical `iPhone 15` (`iPhone15,4`, `iOS 26+`) Debug and Release Apple-issued `credCert` chains were verified manually, while automated CI tests offline using the deterministic ECDSA test PKI.

See [docs/threat-model.md](./docs/threat-model.md) for the complete trust boundary and non-goals.

---

## Reporting a Vulnerability

**Do not open public GitHub issues for security vulnerabilities.**

Please report suspected vulnerabilities privately via GitHub Private Vulnerability Reporting:
* <https://github.com/esper-project/EsperCam/security/advisories/new>

Include as much of the following as possible:
* Affected crate, file, or component (for example, `esper-bmff`, `esper-verify`, `esper-redact`, or `EsperKit`).
* Minimal reproduction input (such as a malformed `.mp4`, `.jpg`, or CBOR payload) or step-by-step instructions.
* Impact assessment (for example, parser panic, fail-open signature acceptance, redaction data leak, or cross-platform determinism mismatch).

### Expected Timeline
* **Initial acknowledgment:** within 7 days.
* **Triage and severity assessment:** within 14 days.
* **Coordinated disclosure:** we aim to ship a fix and coordinate an advisory before public disclosure.

---

## Scope

### In Scope
* Memory-safety bugs, panics, or unbounded allocations when parsing untrusted `.mp4`, `.jpg`, JUMBF, or CBOR inputs.
* Fail-open verification bugs (accepting tampered media, invalid signatures, unpunctured redacted salts, or mock roots without `--allow-test-roots`).
* Information leakage after redaction (recoverable DCT coefficients, audio samples, or unpunctured seed-tree nodes).
* Key-zeroization failures or Secure Enclave key boundary bypasses.
* Cross-architecture determinism divergence in `esper-telemetry`, `esper-l1`, or canonical CBOR serialization.

### Out of Scope
* Physical "analog hole" attacks (capturing genuinely 3D staged scenes, physical sculptures, or stereoscopic displays that satisfy the physical depth bounds documented in [docs/threat-model.md](./docs/threat-model.md)).
* Compromised device kernels or OS-level camera/sensor spoofing prior to framework ingestion.
* Verification passes produced when `--allow-test-roots` / `allow_test_roots: true` is explicitly enabled.
* Placeholder/scaffold components and `0.1.0` limits explicitly documented above (`services/blind-ca`, `crates/esper-net`, deferred video/audio redaction placeholders in `crates/esper-redact/src/video.rs` and `EsperEditing`, and unimplemented `cert_type` `2`, `3`, and `16` validators).
