# Architecture

EsperCam structures media provenance into four layered commitments (`Esper v1`), implemented in a shared Rust core (`crates/*`) and bridged to Apple platforms through Mozilla UniFFI (`crates/esper-ffi` -> `EsperCore.xcframework`).

---

## 1. Four-Layer Commitment Model

1. **Layer 0 — Standard Media Containers (`esper-bmff`, `esper-jpeg`):**
   * **Video + Audio (`.mp4`):** Fragmented MP4 (`moov` + 1-second `moof`/`mdat` segments) playable in standard decoders.
   * **Still Photos (`.jpg`):** Standard JPEG bitstreams partitioned into disjoint `8x8` MCU tile regions.
2. **Layer 1 — Segment Merkle Trees, Seed Trees & Physical Telemetry (`esper-l1`, `esper-crypto`, `esper-telemetry`):**
   * Each 1-second segment (or still photo) derives 86 per-leaf salts deterministically from a 16-byte segment root seed via a 7-level GGM binary seed tree (`esper-crypto/src/seed_tree.rs`).
   * An 86-leaf salted Merkle tree commits to:
     * **Leaf `0`:** Canonical CBOR Physical Context Scorecard (`docs/format/cddl/scorecard.cddl`, `<= 128` bytes), evaluated deterministically under `esper-l1-v1`.
     * **Leaf `1`:** Bit-exact raw media payload digest (`moof || mdat` for fMP4; raw image payload before redaction).
     * **Leaves `2..65`:** `64` spatial tile digests (`8x8` grid) enabling verification of unredacted regions after selective blurring or JPEG MCU wiping.
     * **Leaves `66..85`:** `20` audio slice commitments (`50 ms` slices over a 1-second fMP4 segment) via an RFC 6962 sub-tree.
3. **Layer 2 — Rolling Session Chain & Hardware Anchor (`esper-l2`, `esper-attest`):**
   * **Session Anchor (`L2_Session_Anchor`):** Binds the crypto suite (`0x0001` or `0x0002`), profile ID, ephemeral `Ed25519` public key, lower time bound (`t_min`), hardware attestation certificate, `segment_0_root` (fMP4 `ftyp..=moov` via `TAG_INIT` or immutable pre-`SOS` JPEG headers via `TAG_JPEG_HDR`), and `metadata_hash` (top-level `session_id` and `diagnostics` via `TAG_META`), signed by the device's `P-256` and `ML-DSA-65` keys (`Anchor_TBS`).
   * **Rolling Chain (`L2_Segment_Chain_Record`):** Initializes `Chain_0 = SHA256(TAG_CHAIN || SHA256(Anchor_TBS))` (`TAG_CHAIN = "ESPER-v1-CHAIN"`), then links each segment root to the previous chain hash (`Chain_i = SHA256(Chain_{i-1} || segment_root_hash || uint16_be(delta_time_ms))`), signed per segment by the ephemeral `Ed25519` key (and periodically / finally by the hardware `P-256 + ML-DSA-65` keys via `FLAG_CHECKPOINT` / `FLAG_FINAL`).
   * **Media Blindness Invariant:** `esper-l2` handles only 32-byte roots and chain metadata; it has zero compile-time dependency on media parsers or containers.
4. **Layer 3 — Container Packaging & Sidecar Journal (`esper-manifest`, `esper-jumbf`):**
   * Deterministic RFC 8949 CBOR (`minicbor`) packages `Esper_Manifest` inside ISO/IEC 19566-5 JUMBF boxes: a top-level `uuid` box in `.mp4` files or chunked `APP11` marker segments in `.jpg` files.
   * Crash-resilient sidecar journaling supports recovery if a capture stops unexpectedly before finalization.

---

## 2. Selective Redaction Mechanics

To redact specific spatial regions on signed `.jpg` photos in `0.1.0` without breaking provenance of untouched regions:
1. **Information-theoretic removal:** Redacted JPEG MCU blocks have their DCT coefficients zeroed (`esper-jpeg/src/wipe.rs`). Video and audio fragment redaction (`esper-redact/src/video.rs`) is left as a fail-closed future placeholder in this MVP release.
2. **GGM seed-tree puncturing (`esper-redact/src/puncture.rs`):** Instead of publishing the segment root seed, the manifest publishes only the minimal GGM covering nodes needed to re-derive salts for **unredacted** leaves. Salts for redacted leaves cannot be derived, preventing dictionary/rainbow guessing over low-entropy content.
3. **Verification after redaction (`esper-verify`):** For redacted JPEG photos, the verifier checks unredacted tiles against **exact SHA-256 `D_k` digests**, confirms all redacted tile DCT coefficients are zeroed (`DC=0, AC=0`), enforces byte-for-byte canonical Annex K baseline re-encoding (`encode_canonical_baseline_jpeg`), and reports `VERIFIED_REDACTED_EXACT` along with `redaction_map`. (The verifier's `FrameDecoder` trait and perceptual tolerance bounds apply to future video redaction verification.)

---

## 3. Workspace Crate Dependency DAG

Crate dependencies flow strictly downward across six architectural levels, enforced in CI by [scripts/check-dependency-rules.py](../scripts/check-dependency-rules.py):

```mermaid
flowchart TD
    L5_FFI["esper-ffi (UniFFI / C-ABI)"]
    L5_CLI["esper-cli (esper binary)"]
    L5_WASM["esper-wasm (WebAssembly)"]
    L5_CA["blind-ca (scaffold)"]

    L4_RED["esper-redact"]
    L4_VER["esper-verify"]
    L4_NET["esper-net (scaffold)"]

    L3_MAN["esper-manifest"]
    L3_ATT["esper-attest"]

    L2_L1["esper-l1"]
    L2_TEL["esper-telemetry"]
    L2_L2["esper-l2 (media-blind)"]
    L2_BMFF["esper-bmff"]
    L2_JPG["esper-jpeg"]
    L2_JUM["esper-jumbf"]

    L1_CRY["esper-crypto"]
    L0_TYP["esper-types"]

    L5_FFI --> L4_VER
    L5_FFI --> L4_RED
    L5_CLI --> L4_VER
    L5_CLI --> L4_RED
    L5_WASM --> L4_VER
    L5_WASM --> L4_RED
    L5_CA --> L0_TYP
    L4_VER --> L3_MAN
    L4_VER --> L3_ATT
    L4_VER --> L2_TEL
    L4_RED --> L3_MAN
    L4_NET --> L3_ATT
    L3_MAN --> L2_BMFF
    L3_MAN --> L2_JUM
    L3_ATT --> L1_CRY
    L2_L1 --> L1_CRY
    L2_TEL --> L0_TYP
    L2_L2 --> L1_CRY
    L2_BMFF --> L0_TYP
    L2_JPG --> L0_TYP
    L2_JUM --> L0_TYP
    L1_CRY --> L0_TYP
```

---

## 4. Cross-Platform Mobile Bridge

* **Shared Core:** All deterministic CBOR encoding, tree hashing, telemetry math (`libm` IEEE-754 `f64`), redaction, and verification run in Rust (`crates/esper-ffi`).
* **Platform Shell (`ios/EsperKit`):** Media encoding/decoding (VideoToolbox / AVFoundation), sensor capture (Dual-Camera `AVCaptureMultiCamSession`, TrueDepth `AVCaptureDataOutputSynchronizer`, `CMMotionManager` IMU), and hardware key operations (`SecureEnclave.P256`, `SecureEnclave.MLDSA65`, `DCAppAttestService`) live in Swift behind callback traits (`ADR-001`, `ADR-005`, `ADR-006`).
* **Build Script:** [scripts/build-xcframework.sh](../scripts/build-xcframework.sh) cross-compiles `esper-ffi` for `aarch64-apple-darwin`, `aarch64-apple-ios`, and `aarch64-apple-ios-sim`, regenerates UniFFI Swift/C headers in `ios/EsperKit/Sources/EsperCore/Generated/`, and outputs `ios/EsperKit/Frameworks/EsperCore.xcframework`.
