# Threat Model

This document defines the trust assumptions, security guarantees, explicit non-goals, and currently incomplete verification checks for **EsperCam (`Esper v1`)**.

---

## 1. Trust Assumptions

EsperCam assumes:
1. **Hardware Root Integrity:** The capture device's Secure Enclave (`P-256`, `SecureEnclave.MLDSA65` on iOS 26+) and OS attestation service (Apple App Attest) have not been compromised.
2. **Capture Pipeline Integrity:** The OS camera/sensor stack delivers genuine frames, depth maps, and IMU samples to the signed `EsperCam` binary without kernel-level injection.
3. **Standard Cryptographic Primitives:** SHA-256, HMAC-SHA256, Ed25519, ECDSA P-256, and FIPS 204 ML-DSA-65 remain secure under standard assumptions.
4. **Verifier Execution Environment:** The verifier (`esper-verify` / `esper`) runs on a trusted host and parses untrusted media files fail-closed.

---

## 2. What EsperCam Proves (When Fully Verified)

1. **Media Integrity & Segment Ordering:**
   * Every byte of an unredacted MP4 fragment (`Leaf 1`) or JPEG image (`Leaf 1`) matches the signed Merkle root and rolling SHA-256 chain (`Chain_i`), rejecting dropped, reordered, duplicated, or modified segments.
   * `L2_Session_Anchor` also commits to fMP4 `ftyp..=moov` initialization metadata (with strict 100% top-level ISO BMFF box coverage), immutable pre-`SOS` JPEG headers (`SOF0`, `DQT`, `APP0`, `APP1`/EXIF, `APP2`/ICC, `APP14`/Adobe, `COM`) on both unredacted and redacted photos via `segment_0_root`, and top-level `session_id` and `diagnostics` (including `device_model`) via `metadata_hash`.
2. **Information-Theoretic Selective Redaction (JPEG Photos in `0.1.0`):**
   * Redacted JPEG MCU regions have DCT coefficients zeroed; video/audio redaction is deferred past the `0.1.0` photo-editing MVP (`esper-redact/src/video.rs` and `EsperEditing.redactVideo` fail closed as placeholders).
   * GGM seed-tree puncturing omits the root seed and releases only covering nodes for unredacted leaves, preventing derivation of redacted leaf salts while allowing independent verification of all unredacted tiles.
   * Redacted JPEGs (`VERIFIED_REDACTED_EXACT`) must pass both strict ITU-T T.81 8-bit baseline decoding and bijective canonical Annex K re-encoding byte equality (`encode_canonical_baseline_jpeg(&stripped_jpeg, &dct_image) == stripped_jpeg`), eliminating JPEG `DHT`/`DRI`/`RSTn`/`SOS`/bitstream parser differentials across viewers.
3. **Device Key Binding & Post-Quantum Hybrid Signing:**
   * Still photos and completed sessions (`FLAG_FINAL`) are counter-signed by hybrid `P-256 + ML-DSA-65` keys (Suites `0x0001` and `0x0002`).
   * Ephemeral `Ed25519` keys sign per-segment rolling chain records and are zeroized on session completion.
4. **Physical Scene Consistency (`esper-l1-v1`):**
   * Evaluates signed Leaf 0 telemetry (`6x4` tile map and `p_nonplanar_bp`) deterministically for single-shot captures:
     * `3D_VERIFIED`: Rear dual-camera epipolar parallax or Front TrueDepth geometry exceeded planar noise bounds (`p_nonplanar_bp >= 1800`).
     * `PLANAR_CONSISTENT`: No 3D depth step exceeded noise bounds (consistent with a flat display, curved screen ambiguity, or distant >4 m scene).
     * `INCONCLUSIVE` / `TELEMETRY_ABSENT`: Gate failure, intermediate score, or telemetry-blind mode (such as Video Mode `ext_id = 0` in `0.1.0`; Video Mode 3D telemetry is planned work).

---

## 3. Explicit Non-Goals & Residual Attack Surface

1. **The Analog Hole (Physical 3D Spoofing):**
   * EsperCam cannot distinguish a naturally occurring scene from a staged physical scene, a 3D physical model, or a stereoscopic/holographic display that reproduces true metric parallax and depth discontinuities.
   * Video Mode (`ext_id = 0`) records `TELEMETRY_ABSENT` in `0.1.0` and provides cryptographic provenance without 3D physical-scene claims (`ADR-012`). 3D physical telemetry for Video Mode (iOS MVP) is planned future work.
2. **Compromised Kernel / Pre-Capture Sensor Injection:**
   * If an attacker has kernel-level control over a jailbroken device and feeds synthetic frames into `AVFoundation` while running an attested binary, Layer 2 signatures will attest to the injected frames.
3. **Crash-Truncated Video Tails:**
   * Between hardware checkpoints, individual 1-second video segments are signed only by the ephemeral `Ed25519` key (`ADR-013`). Complete sessions (`FLAG_FINAL`) and still photos are unconditionally signed with `ML-DSA-65`.
4. **Hardware Validation Scope:**
   * Layer 1 telemetry thresholds (`esper-l1-v1`, [ADR-012](./adr/ADR-012-stage3-holistic-l1-v1.md)) were calibrated and deterministically replayed offline against `84` physical `iPhone 15` (`iPhone15,4`) `EsperLab` sensor bundles, and live `EsperCam` Debug/Release photo capture (Apple App Attest, hardware `SecureEnclave.MLDSA65` Suite `0x0002`, `3D_VERIFIED` telemetry, and offline RFC 3161 TSA bounds per [ADR-013](./adr/ADR-013-pqc-hybrid-activation-and-transport.md) and [ADR-014](./adr/ADR-014-apple-app-attest-chain-and-appid-pinning.md)) was verified on physical `iPhone 15` (`iPhone15,4`, `iOS 26+`). Other iPhone hardware revisions and `iOS 17–18` fallback behavior require separate on-device testing.
5. **Profile 2 Anonymous Issuance Residual Risks (Planned):**
   * Low-traffic 30-day epochs yield small anonymity sets until adoption grows (mitigated by shared 30-day epoch keys across all Profile 2 users).
   * Collusion between the OHTTP Relay operator and the Blind CA could correlate a user's IP with enrollment/fetch timestamps (though not directly with unblinded photos unless the epoch set is tiny or `/v1/tsa` is queried immediately after `/v1/issue` without pre-fetch separation).
   * Optional Apple App Attest server-to-server receipt fraud checks, if enabled, would let Apple observe a receipt query (not the user's IP or blinded keys).

---

## 4. Known Incomplete Verification Checks in Current Code (`0.1.0`)

Auditors and users must account for these unimplemented components in the current release:

| Component | Current Behavior | Missing Verification |
|---|---|---|
| `crates/esper-attest/src/trust_store.rs` | Full 9-step pure-Rust Apple App Attest (`cert_type = 1`) verification against pinned official Apple App Attestation Root CA (`secp384r1`), strict DER OID `1.2.840.113635.100.8.2` nonce + `ESPER-v1-DSK-BIND` binding, `credentialId`/COSE P-256 check, `signCount == 0`, `AT` flag, archival `credCert.notBefore` validity, and hashed `rpIdHash` pinning (`ADR-014`). Fails closed on `cert_type` `2`, `3`, `16`. | Cryptographic validation of `cert_type` `2`, `3`, and `16`; online Apple fraud/risk receipt metrics (`attStmt.receipt`) and revocation checks. Physical `iPhone 15` (`iPhone15,4`) Debug/Release Apple-issued chains were verified manually; automated CI runs offline with the deterministic ECDSA test PKI, and other iPhone hardware revisions remain to be tested. Note that `pq_protection: HARDWARE` (`crypto_suite = 0x0002`) relies on Apple code-signing integrity of `<TeamID>.org.esper.app` binding `dsk_p256`/`dsk_mldsa65` via App Attest `clientDataHash`. |
| `crates/esper-attest/src/time.rs` & `tsa.rs` | Verifies canonical DER `TimeStampToken` (`CMS SignedData`, RFC 5816 `ESSCertIDv2` only—rejecting legacy SHA-1 `ESSCertID` v1, `id-kp-timeStamping` EKU, X.509 chain to bundled TSA roots + `--tsa-root`), checks `T_max` `MessageImprint == Final_Chain_Hash`, and checks `T_min` / `T_max` ordering and `tsa_pq_protected`. | Offline CRL/OCSP revocation checks at `genTime`, Profile 2 Roughtime (`token_type = 0x02`), and public ML-DSA TSA root availability (current free public WebPKI TSAs use classical RSA/ECDSA, so `tsa_pq_protected` is `false` until ML-DSA TSAs deploy). |
| `ios/EsperKit/Sources/EsperSecurity/EsperSecurity.swift` (`fetchTMinToken`) | Queries primary (`timestamp.acs.microsoft.com`) and fallback (`zeitstempel.dfn.de`) HTTPS TSAs with a fresh random 32-byte SHA-256 digest, verifies responses offline via `EsperCore.verifyTsaResponse`, and caches the unwrapped `TimeStampToken` in Keychain for up to 22 hours against `genTime`. | Per-session nonce-bound `T_min` without caching (`T_min` can precede offline capture by up to 22h, enforced at <=24h by verifier). |
| `crates/esper-verify/src/verifier.rs` & `crates/esper-ffi/src/lib.rs` | `CaptureSession` defers anchor signing to `on_init_segment`, commits `ftyp..=moov` into `anchor.segment_0_root` (`TAG_INIT`), and `esper-verify` verifies both `segment_0_root` and strict 100% top-level BMFF box coverage. | None for `ftyp`/`moov` or stray top-level boxes (resolved). |
| `crates/esper-jpeg/src/marker.rs` & `crates/esper-verify/src/verifier.rs` | Commits all immutable pre-`SOS` JPEG headers (`SOF0`, `DQT`, `APP0`, `APP1`/EXIF, `APP2`/ICC, `APP14`/Adobe, `COM`, and non-Esper markers) into `anchor.segment_0_root` (`TAG_JPEG_HDR`) using strict pre-`SOS` parsing (rejecting stray non-`0xFF` bytes and duplicate frame headers) on both unredacted and redacted photos. Layer 1 enforces strict ITU-T T.81 8-bit baseline parsing (`DQT`, duplicate/malformed `DHT`, `SOS`-ordered decoding, strict `DRI`/`RSTn`, DC/AC bounds, AC overflow). Layer 2 enforces byte-for-byte canonical Annex K baseline re-encoding on redacted JPEGs (`encode_canonical_baseline_jpeg`). | Selective redaction of `APP1`/EXIF fields while preserving seal validity is not supported (`APP1` remains immutable). |
| `crates/esper-types/src/wire.rs` & `crates/esper-verify/src/verifier.rs` | `Anchor_TBS.metadata_hash` commits to `Esper_Manifest.session_id` and `Esper_Manifest.diagnostics` (including `device_model`) via `TAG_META` over canonical `Manifest_Metadata_TBS`. | Bound to the hardware-attested DSK via Apple App Attest (`ADR-014`); OS-attested binding for `cert_type` `2`, `3`, and `16` remains unimplemented. |
| `crates/esper-crypto/src/signature.rs` (software ML-DSA-65 fallback) | Zeroizes the 32-byte input `seed_buf` via `Zeroizing`, enables `ml-dsa 0.1.2`'s `zeroize` feature (`ZeroizeOnDrop` on `SigningKey<MlDsa65>`, `ExpandedSigningKey<MlDsa65>`, and SHAKE sponges), and wipes Swift fallback seeds in place via `memset_s` (`ZeroizingSeedBox`), while production iOS 26+ hardware signing uses Secure Enclave / CryptoKit keys. | Upstream `ml-dsa 0.1.2` does not yet zeroize transient signing stack locals (`rhop`, `rhopp`, `y`), and passing the 32-byte seed across UniFFI (`mldsa65SignWithSeed`) creates a transient unzeroized `RustBuffer` on the iOS 17–25 fallback path. |
| `crates/esper-redact/src/video.rs` & `ios/EsperKit/Sources/EsperEditing` | Editing/redaction is scoped to lossless `.jpg` photos in `0.1.0`; `redact_video_segment` / `EsperEditingManager.redactVideo` fail closed as unsupported-media placeholders. | Video tile re-encoding and audio-slice redaction (`fMP4` redaction UI and codecs deferred post-MVP). |
| `services/blind-ca` & `crates/esper-net` | Minimal placeholder scaffolds. | Attest-Once + assertion-quota RFC 9474 Blind RSA-3072 CA (`RSABSSA-SHA384-PSS-Randomized` with `msg_prefix`, constant-time `rsa >= 0.10` or PKCS#11 HSM `CKM_RSA_X_509`), signed offline-pinned Key Directory, OHTTP (`RFC 9458`) transport via an independent partner relay, OHTTP-proxied `/v1/tsa`, and Roughtime client (`ADR-007`). |

In production workflows, omit `--allow-test-roots` so only pinned production roots (`APPLE_SEP_ATTESTED`) are accepted.
