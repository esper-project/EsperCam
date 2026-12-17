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
* Normative RFC 8610 CDDL schemas, verification report JSON Schema, and `test-vectors/v1/` conformance suite (golden session + 22 negative tamper vectors).
* Documentation suite covering architecture (`docs/architecture.md`), threat model (`docs/threat-model.md`), CLI verification (`docs/verification.md`), ADRs (`docs/adr/`), security policy (`SECURITY.md`), and contributor guide (`CONTRIBUTING.md`).
* Pure-Rust offline RFC 3161 TSA verification (`esper-attest`, `esper-verify`, `esper-ffi`, `esper-cli --tsa-root`) covering CMS `SignedData`, RFC 5816 `SigningCertificateV2` (`ESSCertIDv2`), bundled public TSA root CAs, `Final_Chain_Hash` `MessageImprint` binding, RFC 9881/9882 pure `ML-DSA-44`/`65`/`87` TSA verification (`tsa_pq_protected`), and iOS HTTPS TSA integration (`timestamp.acs.microsoft.com` primary, `zeitstempel.dfn.de` fallback).
* Browser WebAssembly bridge (`crates/esper-wasm`), interactive dark-theme GitHub Pages showcase and offline verifier/redactor (`web/`), local WASM build and demo-sample scripts (`scripts/build-wasm.sh`, `scripts/prepare-demo-samples.py`), and GitHub Actions deployment workflow (`.github/workflows/pages.yml`).
