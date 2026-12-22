# ADR-001: Rust Shared Core + Native Swift Shell Bridged with Mozilla UniFFI

- **Status:** Accepted
- **Date:** 2026-11-05
- **Applies to:** Shared Rust Core (`crates/*`), iOS Shell (`ios/EsperKit`), CLI Verifier (`crates/esper-cli`)

---

## Context & Problem Statement

EsperCam (Esper v1) mandates byte-exact cryptographic commitments across multi-layered data structures:
1. 86-leaf Salted Merkle Trees computed over pre-encode video frames, disjoint JPEG MCU blocks, and continuous audio slices.
2. 7-level GGM binary seed trees for salt derivation and puncturing.
3. Rolling SHA-256 hash chains over segment roots and monotonic deltas.
4. Deterministic CBOR wire encodings and JUMBF ISO/IEC 19566-5 container packaging.

The client capture implementation targets Apple iOS devices initially, with future expansion to Android, embedded Linux (dashcams/bodycams), and web-based WASM verification. Meanwhile, the standalone verifier runs on macOS and Linux desktop/server environments.

If cryptographic algorithms, tree hashing, serialization, or container packing are re-implemented natively on each platform (e.g., Swift for iOS, Kotlin for Android, C/C++ for embedded), subtle differences in endianness, memory handling, padding, or canonical sorting inevitably cause algorithmic drift. Furthermore, the verifier must parse untrusted, potentially hostile media files; building it in memory-unsafe languages (C/C++) poses severe memory corruption and code execution vulnerabilities.

---

## Decision Drivers

- **Zero Algorithmic Drift:** A single, authoritative implementation for every byte-exact calculation (Merkle tree, seed tree, hash chain, CBOR serialization, JUMBF serialization, tile digest extraction).
- **Memory Safety:** The verifier parses attacker-controlled files and must run with zero risk of buffer overflows, use-after-free, or memory corruption.
- **Portability:** The core engine must compile to `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64`/`aarch64` Linux/macOS, and `wasm32-unknown-unknown` without code alterations.
- **Developer Experience:** Native platform developers (Swift on iOS) must interact with modern, ergonomic, type-safe idiomatic APIs rather than manual C header glue.

---

## Considered Options

1. **Pure Swift Core for iOS + Independent Rust Verifier:** Implement capture and packaging in native Swift, write the verifier in Rust.
   - *Rejected:* High probability of format divergence and serialization mismatches between Swift and Rust; duplicates implementation effort and tests; leaves Android and embedded Linux without a shared engine.
2. **C/C++ Shared Core with C FFI:** Write the core in C++20 and bind to Swift and Kotlin.
   - *Rejected:* Memory-safety vulnerabilities in the verifier when parsing untrusted files; high build configuration complexity across mobile toolchains; difficult concurrency model.
3. **Shared Rust Core with Mozilla UniFFI and Native Swift Shell:** Implement all format, crypto, session chaining, and verification logic in a modular Rust workspace (`crates/*`). Expose a high-level façade crate (`esper-ffi`) via Mozilla UniFFI, generating native Swift bindings compiled into an XCFramework (`EsperCore.xcframework`). Native platform concerns (UI, AVCaptureSession, CoreMotion, CryptoKit, VideoToolbox) remain in Swift.
   - *Chosen.*

---

## Decision Outcome

Adopt **Option 3: Rust Shared Core with Native Swift Shell Bridged via Mozilla UniFFI**.

### Implementation Architecture

- **Rust Workspace:** The core comprises focused, single-responsibility crates (`esper-types`, `esper-crypto`, `esper-l1`, `esper-telemetry`, `esper-l2`, `esper-bmff`, `esper-jpeg`, `esper-jumbf`, `esper-manifest`, `esper-attest`, `esper-redact`, `esper-verify`, `esper-net`), plus endpoint/service targets (`esper-ffi`, `esper-cli`, `esper-wasm`, `services/blind-ca`).
- **Dependency Rule:** Enforced strictly in CI:
  `esper-types` → `esper-crypto` → (`esper-l1`, `esper-telemetry`, `esper-l2`, `esper-bmff`, `esper-jpeg`, `esper-jumbf`) → (`esper-manifest`, `esper-attest`) → (`esper-redact`, `esper-verify`, `esper-net`) → (`esper-ffi`, `esper-cli`).
  `esper-l2` is blind to media representations and MUST NOT depend on any media crate.
- **FFI Façade (`esper-ffi`):** The only crate linked by the iOS app. Defines an interface via UniFFI UDL / proc-macros exposing session managers, commitment builders, and verification pipelines.
- **Packaging:** Built for `aarch64-apple-ios` and `aarch64-apple-ios-sim`, assembled into `EsperCore.xcframework`, and wrapped by the `EsperKit` Swift package.

---

## Consequences

### Positive
- Single authoritative codebase for all byte-exact commitments, preventing cross-platform verification failures.
- Rust's compile-time memory safety ensures safe parsing of untrusted attacker-controlled inputs.
- Swift code interacts with idiomatic Swift structures, Swift errors, and `async/await` patterns generated automatically by UniFFI.
- Direct path to Android (UniFFI Kotlin), embedded Linux (native Rust), and WebAssembly.

### Negative & Mitigations
- **Cross-Compilation Complexity:** Requires maintaining cross-compilation toolchains in CI (`cargo-swift` / `xcodebuild`). *Mitigation:* Scripted build pipeline (`scripts/build-xcframework.sh`) pinned in CI.
- **FFI Boundary Overhead:** Crossing the FFI boundary on every pixel would degrade capture performance. *Mitigation:* Heavy computation (e.g. frame downscaling or audio chunking) is batched in buffers; FFI calls occur once per segment or once per frame buffer handoff.
