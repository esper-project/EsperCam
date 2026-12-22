# Esper Conformance Test Vectors

This directory contains versioned golden conformance vectors for EsperCam (Esper v1).

Both Rust core test suites and Swift/iOS test suites (interacting via UniFFI) validate against these identical vectors to ensure bit-exact cross-platform determinism without platform drift.

## Directory Layout

```
test-vectors/
├── README.md                       # Conformance specification and layout
└── v1/                             # Format Version 1 (Esper v1)
    ├── format/                     # Deterministic CBOR encodings (RFC 8949 CDE)
    │   └── scorecard.json          # Layer 1 Leaf 0 (schema_ver = 1, <= 128 B) positive & negative vectors
    ├── golden_manifest.cbor        # Valid canonical CBOR Esper_Manifest artifact
    ├── golden_session.mp4          # Valid 5-segment fMP4 session (telemetry-blind Video Mode, ext_id = 0)
    └── tamper_01..26_*.mp4         # 26 negative tamper/forgery/truncation fMP4 vectors
```

## Schema & Conformance Rules

1. **Deterministic Representation**: All binary values in JSON vectors are hexadecimal-encoded strings or base64 when specified; `.mp4` and `.cbor` artifacts use canonical wire encodings (`docs/format/cddl/esper-v1.cddl`, `docs/format/cddl/scorecard.cddl`).
2. **Synchronized Updates**: Any change affecting wire formats, serialization, or cryptographic primitives MUST update the vectors in `test-vectors/` within the same pull request (regenerated via `cargo run -p esper-cli -- vectors gen`).
3. **Negative Test Vectors**: Negative tests must explicitly indicate the expected failure status or error variant (e.g., `TAMPERED_INVALID`, `UNVERIFIABLE_NO_MANIFEST`).
4. **Layer 1 Clean-Slate v1 (`format/scorecard.json` & `golden_session.mp4`)**:
   - `format/scorecard.json` exercises `LEAF0_SCHEMA_VER = 1` (`<= 128 B` canonical CBOR) across `ext_id = 0` (`TELEMETRY_ABSENT`), `ext_id = 1` (`RearExtV1`), `ext_id = 2` (`FrontExtV1`), forward-compatible unknown `ext_id = 99` (`TELEMETRY_ABSENT`), and oversized `129 B` / non-canonical CBOR fail-closed rejections.
   - `golden_session.mp4` uses `ext_id = 0` telemetry-blind video leaves (`TELEMETRY_ABSENT`) matching Video Mode, while `tamper_01_flipped_fragment_byte_0.mp4` through `tamper_26_stray_top_level_box.mp4` verify fail-closed rejection across fragment, scorecard, Merkle root, segment ordering, signature, certificate, chain sequence, seed, CBOR canonicalization, `moov` init-segment, `session_id`, `diagnostics`, and stray top-level BMFF box tampering.
