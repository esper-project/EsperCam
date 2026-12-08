# Contributing to EsperCam

Thank you for your interest in contributing. Because EsperCam is a cryptographic and evidentiary provenance system, pull requests are reviewed for correctness, determinism, and alignment with the normative schemas.

---

## Prerequisites

* **Rust:** 1.88 or later (`rustup default stable`)
* **Python:** 3.12 or later
* **RFC 8610 CDDL validator** (optional locally, enforced in CI): `cargo install cddl`
* **macOS 26 + Xcode 26+** (only required when modifying `crates/esper-ffi` or `ios/`)

---

## Local Verification Checks

Run these checks before opening a pull request:

```bash
# 1. Rust unit, integration, and conformance tests
cargo test --workspace --all-targets

# 2. Strict linter and formatting
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check

# 3. Crate dependency layering rules
python3 scripts/check-dependency-rules.py

# 4. E2E and hygiene checks
python3 tests/e2e/run_e2e.py --functional-only
python3 -m unittest tests.e2e.run_e2e.PublishHygieneTests
```

If you modify CDDL schemas under `docs/format/cddl/`:

```bash
cddl compile-cddl --cddl docs/format/cddl/esper-v1.cddl
cddl compile-cddl --cddl docs/format/cddl/scorecard.cddl
```

If you modify `crates/esper-ffi` or `ios/EsperKit`:

```bash
./scripts/build-xcframework.sh release
swift test --package-path ios/EsperKit
```

---

## Engineering & Review Standards

1. **Synchronize specs, vectors, and code:** Any wire-format, CBOR tag, or telemetry scoring change must update the corresponding CDDL schema in `docs/format/cddl/`, regenerate or update conformance vectors in `test-vectors/v1/`, and add or amend an ADR in `docs/adr/`.
2. **Fail closed on untrusted input:** Parsers and verifiers (`esper-bmff`, `esper-jpeg`, `esper-jumbf`, `esper-manifest`, `esper-verify`) must never panic (`unwrap()`, `expect()`, or unchecked indexing) on malformed files.
3. **Preserve layering invariants:** `esper-l2` must remain blind to media crates (`esper-bmff`, `esper-jpeg`, `esper-jumbf`, `esper-l1`), and crate dependencies must remain strictly downward as enforced by `scripts/check-dependency-rules.py`.
4. **Minimize `unsafe`:** Core library crates enforce `#![forbid(unsafe_code)]` where applicable. Any required `unsafe` block (for example at FFI boundaries) must include a `// SAFETY:` comment proving memory and concurrency invariants.
5. **Pair positive and negative tests:** Security invariants and failure modes require both valid conformance tests and negative tamper/forgery rejection tests.
6. **Keep documentation honest:** Never claim hardware validation or cryptographic verification guarantees that the code does not actually enforce. See [docs/threat-model.md](./docs/threat-model.md).

---

## Reporting Security Issues

Do not open public issues for security vulnerabilities. Follow [SECURITY.md](./SECURITY.md).
