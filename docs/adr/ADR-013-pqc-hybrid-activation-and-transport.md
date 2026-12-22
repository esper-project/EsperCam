# ADR-013: Post-Quantum Hybrid ML-DSA-65 Activation and HTTPS PQ-TLS Transport

- **Status:** Accepted
- **Date:** 2026-12-04 (Updated 2026-12-22)
- **Applies to:** `crates/esper-crypto`, `crates/esper-ffi`, `ios/EsperKit/Sources/EsperSecurity`, `ios/EsperKit/Sources/EsperCore`, `ios/EsperKit/Sources/EsperCapture`, `ios/EsperCam/Sources`

---

## Context & Problem Statement

Post-quantum standards guidance drives EsperCam's hybrid signature design:
- **NIST IR 8547:** Uniformly deprecates RSA, ECDSA, Ed25519, and ECDH after **2030** and disallows them after **2035**, specifying **FIPS 203 (`ML-KEM`)** and **FIPS 204 (`ML-DSA`)**.
- **Apple iOS 26 Native PQC:** Introduced hardware-isolated `SecureEnclave.MLDSA65` (gated by `@available(iOS 26.0, *)` and `SecureEnclave.isAvailable` in Apple CryptoKit; Apple does not publish a per-SoC allowlist and hardware support is probed at runtime in `sepOS`), software `CryptoKit.MLDSA65` (all iOS 26+ devices), `XWingMLKEM768X25519` HPKE, and OS-level `X25519MLKEM768` TLS 1.3 for HTTPS connections.

Although Esper's Rust crates already verified FIPS 204 ML-DSA-65 and ADR-002 originally sketched Suites `0x0002` and `0x0003` behind classical `0x0001`, live iPhone captures previously remained on classical ECDSA P-256 because:
1. `EsperHardwareSigner` returned `mldsa65: nil` and threw `HardwareUnavailable` in `signMldsa65`.
2. `esper_ffi::capture_photo` hardcoded `CRYPTO_SUITE_P256`.
3. `SessionConfig` builders defaulted to `0x0001`.
4. `EsperSecurityManager.defaultTSAURL` used plaintext `http://timestamp.digicert.com`, bypassing TLS 1.3 and `X25519MLKEM768`.

---

## Cryptographic Triage & Decisions

1. **Remove Classical-Only Suite & Renumber Clean-Slate v1 Hybrid Suites (`iOS 17.0+`):**
   - Clean-slate Esper v1 removes classical P-256-only signing from capture, verification, conformance vectors, and schemas (`esper-v1.cddl`). Clean-slate v1 supersedes ADR-002's historical `0x0001`/`0x0002`/`0x0003` numbering so no unused suite slot remains:
     - **Suite `0x0001` (`PqProtection::Software`):** `SecureEnclave.P256` + `CryptoKit.MLDSA65` (`integrityCheckedRepresentation` in Keychain `ThisDeviceOnly`) on iOS 26+ devices or environments where `SecureEnclave.MLDSA65.PrivateKey()` is unavailable or throws (such as Simulator or unsupported Secure Enclave revisions), or pure-Rust `ml-dsa` (`0.1.2`) 32-byte seed fallback (zeroized in memory, stored in Keychain `ThisDeviceOnly`) on iOS 17–18.
     - **Suite `0x0002` (`PqProtection::Hardware`):** `SecureEnclave.P256` + `SecureEnclave.MLDSA65` on iOS 26+ devices where `SecureEnclave.isAvailable` is `true` and `SecureEnclave.MLDSA65.PrivateKey()` succeeds (empirically verified on physical iPhone 15 / A16 Bionic running iOS 26+).
   - Verifiers fail closed if any manifest specifies an unsupported `crypto_suite_id` (anything outside `0x0001` or `0x0002`).
   - Keep minimum deployment target at **`iOS 17.0`** so older devices are not excluded, while probing hardware capability seamlessly at runtime.
   - Persist Profile 1 DSK keys in Keychain with a public-key bundle SHA-256 binding check so existing classical-only App Attest enrollments are invalidated and re-enrolled with both P-256 and ML-DSA-65 keys.
   - Keep Profile 2 signers strictly ephemeral and wipe keys via `destroy()` / `deinit`.

2. **Switch Default TSA Transport to HTTPS:**
   - Move `EsperSecurityManager.defaultTSAURL` off plaintext HTTP (`http://timestamp.digicert.com`) to ATS-compliant HTTPS endpoints (`https://timestamp.acs.microsoft.com` primary, `https://zeitstempel.dfn.de` fallback, per ADR-008), inheriting OS-level `X25519MLKEM768` hybrid TLS 1.3 on iOS 26+.
   - In `esper-attest`, support RFC 9881/9882 pure `ML-DSA-44`/`65`/`87` RFC 3161 `TimeStampToken` CMS and X.509 chain verification (`time_bounds.tsa_pq_protected = true`) alongside classical RSA/ECDSA TSAs until public TSAs deploy PQ certificates.

3. **Explicitly Deferred / Non-Prioritized Primitives:**
   - **`AES-256-GCM` & `SHA-256` / `HMAC-SHA256`:** Retained (already $\ge 128$-bit post-quantum secure against Grover under NIST IR 8547).
   - **Per-segment ephemeral `Ed25519` (Video Mode):** Retained for 1-second rolling chain performance; still photos and complete videos (`FLAG_FINAL`) are unconditionally sealed by `ML-DSA-65` + `SHA-256` chain, leaving only un-checkpointed 1–4 s crash-truncated video tails classical-only.
   - **Profile 2 Blind Certificates (`RFC 9474` RSA-3072) & OHTTP:** Keep `signer_certificate_type` agile (`0x10` transitional RSA with short 30-day CA epochs + $T_{\max}$; reserve future code points for standardized lattice/hash blind certificates — do not deploy custom unstandardized lattice blind signatures). For initial Profile 2 OHTTP transport, use standard RFC 9458 / RFC 9180 HPKE (`X25519` via pure-Rust `ohttp`/`hpke`) paired with OS-level `X25519MLKEM768` outer TLS 1.3; upgrade inner OHTTP HPKE to `X-Wing` (`XWingMLKEM768X25519`) once standardized Rust crate support is available rather than writing custom HPKE.

---

## Consequences

- **Positive:**
  - Seamless, zero-prompt post-quantum hybrid signing on all iOS 17–26+ iPhones, upgrading automatically to dual-enclave Suite `0x0002` on all iOS 26+ devices whose Secure Enclave supports `SecureEnclave.MLDSA65`.
  - Bit-exact FIPS 204 interoperability verified in both directions between Apple `CryptoKit.MLDSA65` and Rust `ml-dsa 0.1.2` (1,952-byte public key, 3,309-byte signature, empty context `""`).
- **Residual Risks:**
  - External trust roots (Apple App Attest CA and public RFC 3161 TSA X.509 certificates) remain classical until Apple and public CAs issue post-quantum / Merkle Tree certificates; Esper mitigates retroactive forgery via $T_{\max}$ time anchoring and ML-DSA-65 DSK binding.
  - Live Suite `0x0002` (`SecureEnclave.MLDSA65`) execution is verified on physical iPhone 15 (A16 Bionic, iOS 26+); older iOS 26-supported chips (e.g., A13–A15) and physical iOS 17–18 devices remain unverified on hardware.
  - Apple App Attest binds the app binary and `SHA256("ESPER-v1-DSK-BIND" || p256_pub || mldsa_pub)` but does not emit a separate Apple-signed SEP-residency flag for the ML-DSA key; verifiers rely on the attested Esper binary reporting `0x0002` only when `SecureEnclave.MLDSA65` succeeds.
