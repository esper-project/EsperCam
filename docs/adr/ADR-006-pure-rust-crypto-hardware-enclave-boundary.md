# ADR-006: Pure-Rust Cryptographic Libraries, Explicit Secure Enclave Hardware Boundary

- **Status:** Accepted
- **Date:** 2026-11-05
- **Applies to:** `crates/esper-crypto`, `crates/esper-l2`, `ios/EsperKit/Sources/EsperSecurity`

> [!NOTE]
> **Implementation Status:** Core pure-Rust crates (`sha2`, `hmac`, `ed25519-dalek`, `p256`, `p384`, `rsa`, `ml-dsa`, `der`, `x509-cert`, `zeroize`), the `HardwareSigner` boundary, offline RFC 3161 CMS/X.509 verification, and Apple App Attest X.509/ASN.1/COSE chain verification (`ADR-014`) are implemented (RFC 3161 CMS `SignedData` is parsed directly over `der` without a separate `cms` crate). `blind-rsa-signatures` (Profile 2 Blind CA — requiring constant-time `rsa >= 0.10` or PKCS#11 HSM `CKM_RSA_X_509` on the server per `ADR-007`) remains planned.

---

## Context & Problem Statement

Cryptographic integrity in Esper v1 demands strict isolation between hardware-backed private keys and application memory.
- In **Profile 1**, the device uses a permanent hardware Device Signing Key (DSK) inside the Secure Enclave.
- In **Profile 2**, the device uses a single-use blind-certified keypair, also generated inside the Secure Enclave (or Keychain fallback under Suite `0x0001` per ADR-013).
- Across both profiles, each session generates an ephemeral in-memory **`Ed25519`** keypair for fast per-segment chain signing.

If hardware private keys were extracted or handled within user-space application memory or the Rust heap, a buffer overrun or memory disclosure bug could compromise device identity or recording non-repudiation.
Simultaneously, cryptographic operations performed purely in software (hashing, Merkle trees, Ed25519 ephemeral signing, ML-DSA-65 signature verification, RFC 9474 RSA blind signature unblinding) must be memory-safe, constant-time where appropriate, and free of proprietary or unmaintained dependencies.

---

## Decision Drivers

- **Zero Hardware Key Exposure:** Hardware private keys must NEVER cross into application RAM, C pointers, or the Rust runtime.
- **Pure-Rust, Audited Cryptography:** Standardize on high-assurance, widely audited crates from the RustCrypto project and official RFC implementations.
- **Zeroization of Ephemeral Secrets:** Any in-memory private key material (such as the ephemeral Ed25519 key) must be explicitly wiped from memory when dropped.
- **Cross-Platform Target Portability:** The crypto library set must compile cleanly to ARM64 iOS, ARM64/x86_64 Linux, and `wasm32`.

---

## Considered Options

1. **Use OpenSSL / BoringSSL C Wrappers (`openssl-sys`):**
   - *Rejected:* Complex C cross-compilation on iOS; risk of memory unsafety in C libraries; challenging WASM compilation; difficult to enforce strict memory wipe boundaries.
2. **Apple CommonCrypto / CryptoKit for Everything on iOS:**
   - *Rejected:* Destroys cross-platform compatibility; Rust verifier cannot run CommonCrypto on Linux or Android; creates algorithmic divergence between verifier and capture shell.
3. **RustCrypto Suite + Explicit Hardware Boundary Trait (`HardwareSigner`):**
   - Software crypto: Pure Rust crates (`sha2`, `hmac`, `ed25519-dalek`, `p256`, `ml-dsa`, `blind-rsa-signatures`, `x509-cert`, `cms`, `der`, `zeroize`, `getrandom`).
   - Hardware boundary: Private keys reside in Secure Enclave / CryptoKit. Rust defines a `HardwareSigner` callback trait. Rust requests signatures by passing hashes across the FFI; Swift invokes CryptoKit / Secure Enclave and returns raw signature bytes.
   - *Chosen.*

---

## Decision Outcome

Adopt **Option 3: RustCrypto Suite with Explicit Hardware Boundary Trait**.

### Selected Software Cryptographic Stack

| Primitive | Crate | Purpose |
|---|---|---|
| **SHA-256** | `sha2` | Leaf hashing, Merkle tree nodes, chain rolling, domain separation |
| **HMAC-SHA256** | `hmac` | GGM seed tree derivation ($128$ slots) |
| **Ed25519** | `ed25519-dalek` | Ephemeral session key generation, per-segment signing |
| **ECDSA P-256 / P-384** | `p256`, `p384` | Hardware DSK signature verification, SEC1 point parsing, and classical TSA signatures |
| **RSA (PKCS#1 v1.5 / PSS)** | `rsa` | Classical RFC 3161 TSA CMS signature and X.509 chain verification |
| **ML-DSA-44 / 65 / 87** | `ml-dsa` | FIPS 204 post-quantum DSK verification (ML-DSA-65) and RFC 9881/9882 TSA verification (`ML-DSA-44`/`65`/`87`) |
| **Blind RSA** | `blind-rsa-signatures` *(planned)* | IETF RFC 9474 `RSABSSA-SHA384-PSS-Randomized` blinding & unblinding (server blind signing must use constant-time `rsa >= 0.10` or PKCS#11 HSM `CKM_RSA_X_509` per `ADR-007`; `deny.toml`'s `RUSTSEC-2023-0071` ignore applies only to client-side `rsa 0.9.x` verification) |
| **X.509 / DER / CMS** | `der`, `x509-cert` | Implemented for RFC 3161 CMS `SignedData`/TSA X.509 chains and Apple App Attest (`ADR-014`) |
| **Secret Zeroization** | `zeroize` | Secure RAM wiping for ephemeral keys upon session close |
| **Entropy** | `rand_core` (`OsRng`) | OS-backed CSPRNG for seed trees and ephemeral keys |

### Hardware Signer Trait (`crates/esper-l2/src/signer.rs`)

```rust
pub trait HardwareSigner: Send + Sync {
    fn sign(&self, format: u32, payload: &[u8]) -> Result<Vec<u8>, SignerError>;
    fn public_key(&self, format: u32) -> Result<Vec<u8>, SignerError>;
    fn certificate(&self) -> Result<(u32, Vec<u8>), SignerError>;
    fn destroy(&mut self) -> Result<(), SignerError>;
}
```

- In the iOS app, `EsperSecurity` implements `HardwareSigner` using CryptoKit `SecureEnclave.P256` and `SecureEnclave.MLDSA65` (or software fallback).
- Private key handles never leave the Secure Enclave or Keychain.
- Rust receives only the resulting signature bytes (`r || s` for P-256, 3,309 bytes for ML-DSA-65).

---

## Consequences

### Positive
- Strict, mathematically verifiable hardware boundary: zero risk of hardware key leakage from Rust memory.
- Ephemeral Ed25519 keys are wrapped with `Zeroizing` and destroyed immediately on recording termination.
- Pure Rust codebase compiles seamlessly for iOS, Linux, Android, and WebAssembly without C toolchain dependencies.
- Fully compatible with NIST CAVP / ACVP test vectors.

### Negative & Mitigations
- **Context Switch Latency:** Passing hashes across the FFI to the Secure Enclave introduces $\approx 50\text{ ms}$ latency. *Mitigation:* Layer 2 calls the hardware signer only on Session Anchor, every 5 seconds at checkpoints, and on session stop. Per-segment signing uses fast in-memory Ed25519 ($<10\ \mu\text{s}$), running hardware signatures asynchronously.
