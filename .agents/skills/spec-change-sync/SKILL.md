---
name: spec-change-sync
description: >-
  Use this skill when modifying EsperCam wire formats, CBOR/CDDL schemas,
  cryptographic primitives, attestation or time-anchoring verification
  (App Attest, RFC 3161, Profile 2 Blind CA), Layer 1 scorecard encoding,
  redaction behavior, or when closing limitations documented in SECURITY.md.
  Ensures schemas, ADRs, conformance vectors, cross-target bindings, and
  security documentation stay synchronized in the same change.
---

# Spec Change Synchronization (`spec-change-sync`)

Run through every touchpoint below before completing any protocol, cryptography, attestation, telemetry wire-format, or `SECURITY.md` change.

## 1. Synchronization Checklist

Inspect each item and update it or confirm no change is required:

1. **Wire & Report Schemas**
   - `docs/format/cddl/esper-v1.cddl` (manifest, anchor, chain record, domain tags, signature/cert types)
   - `docs/format/cddl/scorecard.cddl` (Layer 1 Leaf 0 canonical CBOR `<= 128` bytes)
   - `docs/format/json-schema/verification-report.json` (`esper verify --json` output fields and flags)
2. **Architecture Decision Records (ADRs)**
   - Check `docs/adr/` for affected ADRs (for example `ADR-004`, `ADR-006`, `ADR-007`, `ADR-008`, `ADR-009`, `ADR-012`, `ADR-013`, `ADR-014`).
   - Amend the existing ADR or add the next numbered ADR and register it in `docs/adr/README.md`.
3. **Conformance Vectors**
   - Regenerate `test-vectors/v1/` when wire encodings or primitives change:
     `cargo run -p esper-cli -- vectors gen`
   - Update `test-vectors/README.md` if vector counts, layout, or expected failure statuses change.
4. **Paired Positive & Negative Tests**
   - Add positive conformance tests and negative tamper/forgery/truncation tests in the affected crates.
   - Verify strict mode rejects mock/test roots (`SOFTWARE_MOCK_ROOT` / `UNKNOWN_UNTRUSTED`) without silent fallback.
5. **Cross-Target Bridges**
   - If `crates/esper-ffi/` changed: regenerate bindings with `./scripts/build-xcframework.sh release` and keep `ios/EsperKit/Sources/EsperCore/Generated/` in sync.
   - If `crates/esper-wasm/` changed or verifier output changed for demo media: rebuild with `./scripts/build-wasm.sh` and update showcase samples via `scripts/prepare-demo-samples.py` if verdicts changed.
6. **Honesty & Security Documentation**
   - `SECURITY.md` (limitations, verified guarantees, supported modes)
   - `docs/threat-model.md` (residual attack surfaces, assumptions)
   - `docs/verification.md` (verifier behavior and status meanings)
   - `docs/architecture.md` and `README.md` (status tables and feature claims)

## 2. Verification Commands

Run every command that applies to the touched areas:

```bash
# When docs/format/cddl/ changed
cddl compile-cddl --cddl docs/format/cddl/esper-v1.cddl && cddl compile-cddl --cddl docs/format/cddl/scorecard.cddl

# Always
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
python3 scripts/check-dependency-rules.py
python3 tests/e2e/run_e2e.py --functional-only
python3 -m unittest tests.e2e.run_e2e.PublishHygieneTests

# When crates/esper-ffi/ or ios/ changed
swift test --package-path ios/EsperKit
```

## 3. Completion Summary Format

End the task with a compact table covering every touchpoint:

| Touchpoint | Status | Notes |
| --- | --- | --- |
| `docs/format/` schemas | Updated / Verified unchanged / Deferred (`<reason>`) | ... |
| `docs/adr/` + index | ... | ... |
| `test-vectors/v1/` + README | ... | ... |
| Positive & negative tests | ... | ... |
| `esper-ffi` / Swift bindings | ... | ... |
| `esper-wasm` / `web/` showcase | ... | ... |
| `SECURITY.md` / `threat-model.md` / `verification.md` / `architecture.md` / `README.md` | ... | ... |
