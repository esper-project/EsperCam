# ADR-002: Minimum Platform iOS 26 with Runtime Silicon Capability Detection for `SecureEnclave.MLDSA65` and Fallback to Suite `0x0002`

- **Status:** Superseded by ADR-013
- **Date:** 2026-11-05
- **Squad:** IOS-SEC, CORE
- **Applies to:** `ios/EsperKit/Sources/EsperSecurity`, `crates/esper-l2`, `crates/esper-types`

> [!NOTE]
> **Superseded & Erratum:** [ADR-013](./ADR-013-pqc-hybrid-activation-and-transport.md) supersedes this ADR's iOS 26 minimum deployment target (restored to `iOS 17.0` with a zeroized Rust `ml-dsa` seed fallback) and renumbers the clean-slate v1 hybrid suites to `0x0001` (Software PQ) and `0x0002` (Hardware PQ). In addition, Apple's CryptoKit SDK does not expose a `CryptoKitError.hardwareNotSupported` case or claim hardware lattice acceleration is required: `SecureEnclave.MLDSA65` is gated by `@available(iOS 26.0, *)`, `SecureEnclave.isAvailable`, and thrown errors from `SecureEnclave.MLDSA65.PrivateKey()`, and executes in `sepOS` firmware on supported Secure Enclave devices (empirically verified on A16 Bionic).

---

## Context & Problem Statement

To withstand quantum computing threats (Shor's algorithm breaking ECDSA and RSA), Esper v1 specifies Post-Quantum agility using FIPS 204 **ML-DSA-65** counter-signatures across Layer 2 Session Anchors and hardware checkpoints.

Starting with iOS 26, Apple introduced native support for ML-DSA in CryptoKit (`CryptoKit.MLDSA65`). However, hardware execution of ML-DSA within the **Secure Enclave processor** (`SecureEnclave.MLDSA65.PrivateKey()`) is tied directly to the physical generation of Apple Silicon (A-series/M-series chips with hardware lattice acceleration). 

When running iOS 26 on older iPhone hardware (such as devices with earlier Secure Enclave revisions):
- Standard `SecureEnclave.P256.PrivateKey()` is fully supported.
- Software CryptoKit `MLDSA65.PrivateKey()` is available in the user-space application sandbox.
- But attempting to instantiate `SecureEnclave.MLDSA65.PrivateKey()` throws an unsupported hardware exception (`CryptoKitError.hardwareNotSupported`).

If the application assumed uniform hardware ML-DSA availability, enrollment and capture would crash or fail on a significant portion of active iOS 26 devices.

---

## Decision Drivers

- **Post-Quantum Security:** Provide immediate hybrid protection (classical P-256 + post-quantum ML-DSA-65) so an adversary must break both curve and lattice cryptography to forge attestation proofs.
- **Broad Device Support:** Enable Esper on all iOS 26 devices without hard crashes or exclusionary hardware gates.
- **Cryptographic Binding:** Ensure that even when ML-DSA is executed in software, the ML-DSA public key is irrevocably bound to the physical device's Secure Enclave hardware attestation.

---

## Considered Options

1. **Restrict Support Exclusively to Hardware ML-DSA Devices (Suite `0x0003` only):** Reject all older iPhones.
   - *Rejected:* Excludes widespread active hardware, crippling user adoption and whistleblower access.
2. **Defer ML-DSA Entirely and Use Classical ECDSA P-256 Only (Suite `0x0001`):**
   - *Rejected:* Vulnerable to "harvest now, decrypt/forge later" attacks by state-level adversaries anticipating cryptanalytically relevant quantum computers (CRQCs).
3. **Runtime Silicon Detection with Automatic Fallback from Suite `0x0003` to `0x0002`:**
   - Define three distinct crypto suites:
     - `0x0001`: Classical `ECDSA P-256` (Profile 1 baseline).
     - `0x0002`: Hybrid `ECDSA P-256` (Secure Enclave) + Software `ML-DSA-65` (CryptoKit/Keychain) bound inside the hardware attestation.
     - `0x0003`: Pure Hardware Hybrid `ECDSA P-256` + `ML-DSA-65` inside the Secure Enclave.
   - Dynamically probe silicon capability at enrollment or token pre-fetch.
   - *Chosen.*

---

## Decision Outcome

Adopt **Option 3: Runtime Silicon Detection with Fallback to Suite `0x0002`**.

### Implementation Architecture

1. **Minimum Platform Baseline:** The iOS application sets `IPHONEOS_DEPLOYMENT_TARGET = 26.0`.
2. **Runtime Silicon Probe:**
   During initial device enrollment (Profile 1) or single-use token pre-fetch (Profile 2), the iOS security layer executes:
   ```swift
   if SecureEnclave.isAvailable {
       do {
           _ = try SecureEnclave.MLDSA65.PrivateKey()
           selectedSuite = .suite0x0003 // Pure Hardware Hybrid
       } catch {
           selectedSuite = .suite0x0002 // Hardware P-256 + Software ML-DSA-65 Fallback
       }
   }
   ```
3. **Cryptographic Binding under Suite `0x0002`:**
   - The device creates a hardware `SecureEnclave.P256` Device Signing Key (DSK).
   - The device creates a software CryptoKit `MLDSA65` private key stored in the Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
   - The device requests an Apple App Attest attestation with:
     $$\text{clientDataHash} = \text{SHA256}(\texttt{"Esper-v1-DSK-BIND"} \parallel \text{dsk\_p256\_pub} \parallel \text{dsk\_mldsa\_pub})$$
   - The resulting Apple attestation certificate chain guarantees that the software ML-DSA-65 key is permanently bound to that specific physical device.
4. **Wire Format Agility:** The `crypto_suite_id` field in `L2_Session_Anchor` explicitly communicates `0x0001`, `0x0002`, or `0x0003`, allowing verifiers to apply the matching verification policies.

---

## Consequences

### Positive
- Zero hardware crashes; universal support across all iPhones capable of running iOS 26.
- Full post-quantum lattice security on both older and newer devices.
- Seamless forward compatibility when users upgrade to newer Apple silicon.

### Negative & Mitigations
- **Software Key Residency Risk on Older Silicon:** Under suite `0x0002`, the ML-DSA private key resides in the application sandbox Keychain rather than the Secure Enclave. *Mitigation:* The primary hardware anchor is still the Secure Enclave P-256 key; breaking the session requires compromising both the Secure Enclave AND the software sandbox.
