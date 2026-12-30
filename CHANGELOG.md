# Changelog

All notable changes to EsperCam will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
* Initial public repository release (`0.1.0`, `Esper v1` wire format).
* Rust workspace (`crates/*`) implementing deterministic CBOR (`RFC 8949`), 86-leaf salted Merkle trees, 7-level GGM puncturable seed trees, rolling SHA-256 segment chains, `P-256 + ML-DSA-65` hybrid signatures (`0x0001` / `0x0002`), ISO BMFF/fMP4 and JPEG JUMBF packaging, lossless selective JPEG photo redaction (with fail-closed video redaction placeholders), and standalone verification (`esper` CLI).
* Deterministic Layer 1 physical telemetry (`esper-telemetry`, rule set `esper-l1-v1`) for Rear dual-camera epigeometry and Front TrueDepth 3D plane RANSAC, plus Python replay harness (`tools/lab/`).
* Native iOS SDK and applications (`ios/EsperKit`, `ios/EsperCam`, `ios/EsperLab`) bridged via UniFFI (`EsperCore.xcframework`).
* Normative RFC 8610 CDDL schemas, verification report JSON Schema, and `test-vectors/v1/` conformance suite (golden session + 26 negative tamper vectors).
* Documentation suite covering architecture (`docs/architecture.md`), threat model (`docs/threat-model.md`), CLI verification (`docs/verification.md`), ADRs (`docs/adr/`), security policy (`SECURITY.md`), and contributor guide (`CONTRIBUTING.md`).
* Pure-Rust offline RFC 3161 TSA verification (`esper-attest`, `esper-verify`, `esper-ffi`, `esper-cli --tsa-root`) covering CMS `SignedData`, RFC 5816 `SigningCertificateV2` (`ESSCertIDv2`), bundled public TSA root CAs, `Final_Chain_Hash` `MessageImprint` binding, RFC 9881/9882 pure `ML-DSA-44`/`65`/`87` TSA verification (`tsa_pq_protected`), and iOS HTTPS TSA integration (`timestamp.acs.microsoft.com` primary, `zeitstempel.dfn.de` fallback).
* Browser WebAssembly bridge (`crates/esper-wasm`), interactive dark-theme GitHub Pages showcase and offline verifier/redactor (`web/`), local WASM build and demo-sample scripts (`scripts/build-wasm.sh`, `scripts/prepare-demo-samples.py`), and GitHub Actions deployment workflow (`.github/workflows/pages.yml`).
* Pure-Rust 9-step Apple App Attest verification (`ADR-014`) with pinned official Apple App Attestation Root CA (`secp384r1`), strict DER OID `1.2.840.113635.100.8.2` nonce and `ESPER-v1-DSK-BIND` binding, `credentialId`/COSE P-256 verification, archival `credCert.notBefore` validity, hashed `rpIdHash` pinning, `APPLE_SEP_DEV_ATTESTED` sandbox mapping under `--allow-test-roots`, CLI/FFI/WASM `--app-id` / `allowed_app_ids` support, and physical-iPhone `Debug`/`Release` entitlements and enrollment.
* Public iOS TestFlight beta (`https://testflight.apple.com/join/eckFAXVz`) with automated TestFlight upload workflow (`.github/workflows/testflight.yml`), plus `EsperCam` iOS app updates: 3-card onboarding, unified `AVCapturePhotoOutput` with rear flash and aspect-ratio viewfinder, dynamic telephoto (`TELE_W`) support, lossless Esper Photos album saving, Apple Photos-style gallery viewer with inline exact-MCU JPEG photo redaction, redesigned Esper seal details sheet (plain-English proof, swipe-up Esper Info, and researcher drawer), Apple Photos edit detection with `Edited` / `Esper Original` toggle, smart `.zip` sharing with verification instructions, and Files / Open-In local verification.

### Security
* Hardened `0.1.0` container, manifest, and memory hygiene (`SECURITY.md` items 2–5):
  * Authenticated fMP4 `ftyp..=moov` initialization metadata via `anchor.segment_0_root` (`TAG_INIT`), deferred anchor signing to `on_init_segment`, and enforced strict 100% top-level ISO BMFF box coverage in `esper-verify`.
  * Authenticated immutable pre-`SOS` JPEG headers (`SOF0`, `DQT`, `APP0`, `APP1`/EXIF, `APP2`/ICC, `APP14`/Adobe, `COM`, and other non-Esper markers) via `anchor.segment_0_root` (`TAG_JPEG_HDR`) using strict pre-`SOS` parsing on both unredacted and redacted photos.
  * Committed top-level `Esper_Manifest.session_id` and `Esper_Manifest.diagnostics` (including `device_model`) via `Anchor_TBS.metadata_hash` (`TAG_META` over canonical `Manifest_Metadata_TBS`), moving `anchor_hardware_sigs` to index `12`, and added tamper vectors `tamper_23` through `tamper_26`.
  * Enabled `ml-dsa/zeroize`, wrapped software fallback seeds and redaction secrets in `Zeroizing`, zeroized redacted `DkTable` tile digests before clearing, and replaced Swift `Data` fallback seed storage with `ZeroizingSeedBox` (`memset_s`).
  * Implemented two-layer JPEG parser-differential hardening in `esper-jpeg` and `esper-verify`: strict ITU-T T.81 8-bit baseline decoding (`SOF0`/`DQT` validation, `DHT` uniqueness and Kraft-inequality checks, `SOS`-ordered decoding, strict `DRI`/`RSTn`, baseline DC/AC bounds, and AC/ZRL overflow rejection), exact pre-`SOS` `0xFF` fill-byte preservation in `strip_app11_markers`, and bijective canonical Annex K baseline re-encoding verification (`encode_canonical_baseline_jpeg`) on redacted JPEGs (`VERIFIED_REDACTED_EXACT`).

### Changed
* Hardened real-time Layer 1 photo telemetry pipeline (`EsperCapture`, `EsperCam`, `Cargo.toml`):
  * Enabled `opt-level = 3` for `esper-telemetry` and `libm` under `[profile.dev.package.*]` for release-parity stereo latency in dev builds.
  * Added latest-slot coalescing (`EsperAnalysisCoalescer`) with immediate zeroization of overwritten/cancelled window payloads, while keeping `resolveSettledImuMetrics` delivering on `org.esper.capture.analysisQueue`.
  * Bound Rear MultiCam still captures to the captured primary `CMSampleBuffer` hardware `ptsNs` (replacing post-encode host time) and added a bounded (`<= 0.40 s`) pre-shutter barrier for in-flight `endUs <= shutterUs` windows.
  * Unified the `2.5 s` freshness window (`leaf0MaxStaleUs`) across shutter binding, the Developer HUD, the Scene Readiness Pill watchdog, and `interruptionEnded` recovery.
  * Added `PhotoFallbackTelemetryContext` so active MultiCam/TrueDepth hardware without a fresh window reports `SENSOR_BLOCKED_OR_DROPPED` (`3:DROP`), 4K60 reports `UNSUPPORTED_CAPTURE_MODE` (`2:MODE`), and only absent hardware reports `UNAVAILABLE_HARDWARE` (`1:NOHW`).
