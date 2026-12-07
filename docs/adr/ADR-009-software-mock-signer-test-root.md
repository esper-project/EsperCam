# ADR-009: Software Mock Signer and Esper Test Root CA for Simulator and CI

- **Status:** Accepted
- **Date:** 2026-11-05
- **Squad:** INFRA/QA, CORE, IOS-SEC
- **Applies to:** `crates/esper-attest`, `crates/esper-l2`, `crates/esper-ffi`, CI pipelines

---

## Context & Problem Statement

Production Esper operation relies on physical hardware security features:
- Apple Secure Enclave (`SecureEnclave.P256` and `SecureEnclave.MLDSA65`).
- Apple App Attest (`DCAppAttestService`), which returns attestation certificates signed by the Apple App Attestation Root CA.
- Physical camera sensors, gyroscopes, and LiDAR hardware.

However:
1. The **Xcode iOS Simulator** does not simulate the Secure Enclave or Apple App Attest service; attempting to access these APIs results in runtime failures (`DCErrorFeatureUnsupported`).
2. Automated Continuous Integration (CI) test runners execute on headless macOS or Linux cloud instances without physical iOS hardware attached.
3. Requiring physical iPhones for every developer test, commit hook, and unit test would severely throttle velocity, introduce flaky device connection issues, and prevent automated pull request verification.

At the same time, test credentials or simulator bypasses must **never** be accepted by production verifiers, which would create a catastrophic vulnerability allowing software-generated mock attestations to pass as genuine hardware capture.

---

## Decision Drivers

- **Developer Velocity & Automated CI:** Full test suites, UniFFI Swift calls, capture mocks, and verification pipelines must execute cleanly in the Simulator and headless CI.
- **Strict Cryptographic Isolation:** Synthetic test attestations must be mathematically and cryptographically distinct from real hardware attestations.
- **Fail-Closed Verification in Production:** Production verifiers must reject mock certificates by default, failing closed unless an explicit, auditable flag is passed.

---

## Considered Options

1. **Test Only on Physical Hardware in a Dedicated Device Farm:**
   - *Rejected:* Slows CI cycles from 2 minutes to 20+ minutes; prone to USB disconnects, battery swelling, and provisioning certificate issues; blocks developers without assigned physical test phones.
2. **Conditional Compilation (`#if DEBUG`) That Skips Verification in Debug Builds:**
   - *Rejected:* Extremely dangerous; creates disparate code paths between debug and release builds; bugs in production verification logic would go undetected in test runs.
3. **Software Mock Signer + "Esper Test Root CA" with Strict Verifier Gating:**
   - Implement a software mock signer in `esper-attest` and `esper-ffi` that generates genuine cryptographic ECDSA and ML-DSA signatures using software keys.
   - Issue mock App Attest certificates chained to a dedicated, self-signed **Esper Test Root CA**.
   - Verifiers in production reject the Esper Test Root CA unconditionally.
   - Verifiers accept the Test Root ONLY when explicit flags are set (`--allow-test-roots` in CLI, or `allow_test_roots: true` in API config).
   - *Chosen.*

---

## Decision Outcome

Adopt **Option 3: Software Mock Signer and Esper Test Root CA with Explicit Verifier Gating**.

### Technical Design

1. **Esper Test Root CA (`crates/esper-attest`):**
   - A dedicated, hardcoded, self-signed root certificate embedded in test harnesses:
     `CN = Esper Test Root CA (SIMULATOR AND CI ONLY)`.
   - Never used for production signing keys.
2. **Software Mock Signer:**
   - Implements the `HardwareSigner` trait in safe Rust (`crates/esper-l2/src/mock.rs`).
   - Generates deterministic test keys using `ed25519-dalek`, `p256`, and `ml-dsa`.
   - Synthesizes valid CBOR App Attest attestation objects containing the mock certificate chain and the exact `clientDataHash` binding.
3. **Verifier Policy Enforcement (`crates/esper-verify`):**
   - Default behavior: The verifier trust store contains ONLY the production Apple App Attestation Root CA (and official Blind CA production roots).
   - If an attestation chains to the Esper Test Root CA, verification fails immediately with:
     `VERIFICATION_FAILED_UNTRUSTED_ROOT` / `hardware_trust_root: SOFTWARE_MOCK_ROOT`.
   - When running with `--allow-test-roots` (CLI) or `VerifierConfig { allow_test_roots: true, .. }`, the verifier accepts the test root, but explicitly marks the report:
     `hardware_trust_root: SOFTWARE_MOCK_ROOT`, preventing any test file from falsely claiming genuine hardware provenance.

---

## Consequences

### Positive
- 100% automated test coverage in Linux and macOS CI without physical hardware dependencies.
- Swift engineers can develop and debug the full capture-to-verification pipeline in the iOS Simulator.
- Complete parity of code paths: the verifier runs the identical cryptographic verification logic against mock certificates as it does against production certificates.
- Zero risk of mock attestations verifying in production environments.

### Negative & Mitigations
- **Simulator Cannot Catch Hardware-Specific Timing Stalls:** Bus stalls, thermal throttling, or Secure Enclave latency cannot be measured on the mock signer. *Mitigation:* Milestone M0 includes Task `F-07` establishing a physical device lab with 3 iPhones (Pro with LiDAR, dual-camera, single-camera) for scheduled nightly integration runs.
