# EsperCam Engineering Standards

These invariants govern changes to the EsperCam Rust core (`crates/*`), iOS shell (`ios/`), schemas (`docs/format/`), and conformance vectors (`test-vectors/`).

---

## 1. Verification & Telemetry Rigor

1. **No Silent Fallbacks or Unverified Claims:**
   - Never silently downgrade security profiles, accept mock/unverified hardware attestations in strict mode, or emit verified trust-root/time-bound flags without performing the underlying cryptographic check.
   - `esper-verify` reports must explicitly distinguish between cryptographically verified facts, unverified/mock roots (`SOFTWARE_MOCK_ROOT` / `UNKNOWN_UNTRUSTED`), physical telemetry evaluations (`esper-l1-v1`), and missing data.
2. **Deterministic Execution:**
   - Canonical CBOR serialization (`RFC 8949 §4.2.1`), Merkle tree construction, tile digests, GGM seed-tree puncturing, and Stage 3 Layer 1 telemetry (`esper-telemetry`, IEEE-754 `f64` via `libm`) must produce bit-identical results across `x86_64` and `aarch64` targets.
3. **Explainable Algorithms & Calibration:**
   - Physical telemetry rules and thresholds must cite their basis in `docs/format/cddl/scorecard.cddl`, `docs/adr/ADR-012-stage3-holistic-l1-v1.md`, or reproducible evaluation in `tools/lab/`.
   - Never introduce ungrounded constants or asymmetric estimators (for example, evaluating noise floors over a filtered subset while scoring residuals over an unfiltered set). Verify null/flat-screen behavior directly alongside positive 3D captures.
   - Do not treat synthetic or offline replay results as proof of live field behavior on new iPhone hardware revisions without real-device validation.

---

## 2. Cryptography & Memory Safety

1. **Standards-Only Primitives:**
   - Use standard primitives specified in `docs/format/cddl/esper-v1.cddl` and `docs/adr/` (`SHA-256`, `HMAC-SHA256`, `Ed25519`, `ECDSA P-256`, `ML-DSA-65`, `RFC 9474`, `RFC 3161`). Do not introduce custom cryptographic constructions.
2. **Zeroization & Redaction Secrecy:**
   - Ephemeral signing keys and software ML-DSA seeds must be zeroized in memory immediately on termination (`Zeroizing` / in-place buffer wiping).
   - Redacted regions (JPEG DCT coefficient wiping, fMP4 audio muting, GGM seed-tree puncturing) must prevent recovery of redacted payloads or salts.
3. **Fail-Closed Parsing:**
   - Parsers and verifiers (`esper-bmff`, `esper-jpeg`, `esper-jumbf`, `esper-manifest`, `esper-attest`, `esper-verify`) must fail closed on malformed boxes, truncated streams, integer overflows, non-canonical CBOR, or signature/digest mismatches.

---

## 3. Code & Synchronization Invariants

1. **No Panics on Untrusted Input:**
   - Avoid `unwrap()`, `expect()`, or unchecked indexing in library and FFI crates on untrusted inputs or media buffers; return typed `Result` errors.
   - Core library crates retain `#![forbid(unsafe_code)]`; any `unsafe` block at an FFI boundary (`crates/esper-ffi`) must include a `// SAFETY:` comment proving memory and concurrency invariants.
2. **Schema, Code & Vector Alignment:**
   - Wire-format or telemetry rule changes must keep `docs/format/`, `docs/adr/`, `test-vectors/`, and crate implementations synchronized, with both positive conformance tests and negative tamper/forgery tests.
3. **Root-Cause Fixes:**
   - Fix architectural, lifecycle, or algorithmic root causes directly rather than layering surface workarounds or loosening tolerances to hide defects.
4. **Honest Documentation & Dependency Hygiene:**
   - Document known constraints, incomplete checks, and residual attack surfaces candidly in `docs/threat-model.md`, `SECURITY.md`, and crate docs.
   - All dependencies must pass `cargo deny check advisories licenses bans sources` (`deny.toml`).
