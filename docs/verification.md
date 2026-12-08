# Verification & CLI Reference

The `esper` CLI (`crates/esper-cli`) verifies media files, inspects container structure, performs selective redaction, and generates conformance test vectors.

---

## 1. Commands

### `esper verify`

Verifies an `.mp4` or `.jpg` file and exits with status `0` for `VERIFIED_EXACT`, `VERIFIED_REDACTED_EXACT`, or `VERIFIED_INCOMPLETE`, and non-zero otherwise.

```bash
cargo run -q -p esper-cli -- verify [--json] [--allow-test-roots] <FILE>
```

* `--json`: Emit the machine-readable JSON report conforming to [docs/format/json-schema/verification-report.json](./format/json-schema/verification-report.json).
* `--allow-test-roots`: Accept synthetic test root certificates (`ESPER-MOCK` / `cert_type = 0` or `255` / `t_min_token_type = 0`) and permit unverified App Attest envelopes as `UNKNOWN_UNTRUSTED`. Omit in production verification workflows.
* **Note on redacted `.mp4` files:** `esper verify` currently passes `decoder = None` (FFmpeg desktop integration is planned), so verifying any redacted `.mp4` segment—including audio-only redactions (`--audio-slices`)—requires a platform `FrameDecoder` such as VideoToolbox in `EsperKit`. Unredacted `.mp4` and `.jpg` (both unredacted and tile-wiped) verify directly in the CLI.

### `esper dump`

Inspects fMP4 fragment offsets or JPEG marker segments and prints summary fields from the embedded `Esper_Manifest`.

```bash
cargo run -q -p esper-cli -- dump test-vectors/v1/golden_session.mp4
```

### `esper redact`

Redacts 1-based `8x8` spatial tiles (`1..=64`) on `.jpg` files and/or 0-based 50 ms audio slices (`0..19`) on `.mp4` files, rewriting the JUMBF manifest with a punctured GGM seed tree:

```bash
cargo run -q -p esper-cli -- redact <INPUT> --output <OUTPUT> [--segment 1] [--tiles 1,2] [--audio-slices 0,1] [--guard-band]
```

> **Note:** MP4 video-tile redaction (`--tiles` on `.mp4`) requires a platform `SegmentReencoder` (`EsperKit`/VideoToolbox) and is not yet supported in the standalone CLI. JPEG `--tiles` wiping and MP4 `--audio-slices` muting work directly in the CLI.

### `esper vectors gen`

Regenerates `golden_session.mp4` and negative tamper vectors under `test-vectors/v1/`:

```bash
cargo run -q -p esper-cli -- vectors gen --out-dir test-vectors/v1
```

---

## 2. Verification Report Fields

### `authenticity_status`

| Value | Meaning |
|---|---|
| `VERIFIED_EXACT` | All signatures, rolling chain hashes, and raw `Leaf 1` payloads match byte-for-byte. |
| `VERIFIED_REDACTED_EXACT` | Redacted leaves have punctured salts and removed content; all unredacted leaves and tiles verify within tolerance. |
| `VERIFIED_INCOMPLETE` | Crash-truncated session without `FLAG_FINAL` whose surviving segments verify along the signed chain (against hardware checkpoints and/or the signed session anchor's ephemeral key). |
| `TAMPERED_INVALID` | Box parsing failed, canonical CBOR decoding failed, signatures failed, or media hashes mismatched. |
| `UNVERIFIABLE_NO_MANIFEST` | No Esper JUMBF manifest was found in the container. |
| `VERIFIED_SOCIAL_REENCODE` | Reserved report variant for re-encoded media matching a known manifest. |

### `telemetry_evaluation.overall_verdict` (`esper-l1-v1`)

| Verdict | Meaning |
|---|---|
| `3D_VERIFIED` | Single-shot Rear epigeometry or Front TrueDepth geometry exceeded planar noise bounds (`p_nonplanar_bp >= 1800`). |
| `PLANAR_CONSISTENT` | No 3D depth step exceeded noise bounds (`p_nonplanar_bp <= 1000`). Consistent with a flat screen, curved display, or >4 m distant scene. |
| `INCONCLUSIVE` | Calibration, skew, or observability gate failed, or `1000 < p_nonplanar_bp < 1800`. |
| `TELEMETRY_ABSENT` | No Layer 1 telemetry recorded (`ext_id = 0`, such as Video Mode). |

> **Note on `time_bounds`:** While offline RFC 3161 CMS verification is unimplemented, `verified_offline` is unconditionally `false`, `t_max` is `null`, and `t_min` reflects the unverified device anchor clock (`capture_start_unix_ms`).

---

## 3. Sample JSON Output

Running:

```bash
cargo run -q -p esper-cli -- verify --json --allow-test-roots test-vectors/v1/golden_session.mp4
```

produces (segments 2–5 in `segments`, `scorecard_summary`, and `segment_scorecards` abbreviated for clarity):

```json
{
  "spec_version": "1.0",
  "authenticity_status": "VERIFIED_EXACT",
  "hardware_trust_root": "SOFTWARE_MOCK_ROOT",
  "identity_mode": "DEVICE_CERT_VERIFIED",
  "crypto_suite": "0x0001",
  "pq_protection": "SOFTWARE",
  "time_bounds": {
    "t_min": 1700000000000,
    "t_min_source": "RFC3161_TSA",
    "t_max": null,
    "t_max_source": null,
    "verified_offline": false
  },
  "completeness": "COMPLETE_SESSION",
  "redaction_map": [],
  "physical_context_summary": "Layer 1 physical telemetry not recorded (telemetry-blind video capture).",
  "telemetry_evaluation": {
    "rule_set_id": "esper-l1-v1",
    "trust_note": "Layer 1 physical telemetry evaluates single-shot Rear dual-camera epipolar planarity (0.2-3 m effective range) or Front unfiltered TrueDepth 3D geometry and outputs a signed 6x4 spatial tile map. PLANAR_CONSISTENT means no 3D depth step exceeded noise bounds (consistent with a flat surface, curved monitor ambiguity, or >4 m distant scene); it is physical scene context separate from Layer 2 hardware signing.",
    "overall_verdict": "TELEMETRY_ABSENT",
    "total_segments": 5,
    "verified_3d_segments": 0,
    "planar_consistent_segments": 0,
    "inconclusive_segments": 0,
    "telemetry_absent_segments": 5,
    "segments": [
      {
        "segment_index": 1,
        "verdict": "TELEMETRY_ABSENT",
        "facing": "Rear",
        "capture_status": "Valid",
        "p_nonplanar_bp": 0,
        "center_p_nonplanar_bp": 0,
        "tiles_planar": 0,
        "tiles_depth_step": 0,
        "tiles_unobservable": 24,
        "reason": "TELEMETRY_BLIND_SEGMENT"
      }
    ]
  },
  "session_id": "55555555555555555555555555555555",
  "segment_count": 5,
  "duration_seconds": 5.0,
  "checkpoints_verified": 1
}
```
