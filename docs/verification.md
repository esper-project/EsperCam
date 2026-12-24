# Verification & CLI Reference

The `esper` CLI (`crates/esper-cli`) verifies media files, inspects container structure, performs selective redaction, and generates conformance test vectors.

---

## 1. Commands

### `esper verify`

Verifies an `.mp4` or `.jpg` file and exits with status `0` for `VERIFIED_EXACT`, `VERIFIED_REDACTED_EXACT`, or `VERIFIED_INCOMPLETE`, and non-zero otherwise.

```bash
cargo run -q -p esper-cli -- verify [--json] [--allow-test-roots] [--tsa-root <PATH>] [--app-id <TEAMID.BUNDLEID>] <FILE>
```

* `--json`: Emit the machine-readable JSON report conforming to [docs/format/json-schema/verification-report.json](./format/json-schema/verification-report.json).
* `--allow-test-roots`: Accept synthetic test root certificates (`ESPER-MOCK` / `cert_type = 0` or `255` / `t_min_token_type = 0` / deterministic test TSA and App Attest PKIs) and permit Apple Sandbox (`appattestdevelop`) chains as `APPLE_SEP_DEV_ATTESTED`. Omit in production verification workflows. Note that synthetic test TSA roots never set `time_bounds.verified_offline = true`.
* `--tsa-root <PATH>`: Load an additional DER or PEM root CA certificate (repeatable) into the offline RFC 3161 TSA trust store.
* `--app-id <TEAMID.BUNDLEID>`: Allow an additional Apple App Attest App ID (repeatable, hashed to `rpIdHash = SHA256(app_id)`) beyond the pinned `OFFICIAL_PRODUCTION_RP_ID_HASHES`.
* **Note on `.mp4` verification:** Signed `.mp4` videos verify exact (`VERIFIED_EXACT` / `VERIFIED_INCOMPLETE`). Video/audio redaction in `0.1.0` is deferred as a future placeholder, while signed `.jpg` photos verify both unredacted and tile-wiped (`VERIFIED_REDACTED_EXACT`) directly in the CLI.

### `esper dump`

Inspects fMP4 fragment offsets or JPEG marker segments and prints summary fields from the embedded `Esper_Manifest`.

```bash
cargo run -q -p esper-cli -- dump test-vectors/v1/golden_session.mp4
```

### `esper redact`

Redacts 1-based `8x8` spatial tiles (`1..=64`) on `.jpg` photos, rewriting the `APP11` JUMBF manifest with a punctured GGM seed tree (`--segment`, `--audio-slices`, and `--guard-band` are reserved flags for future `.mp4` video support):

```bash
cargo run -q -p esper-cli -- redact <INPUT.jpg> --output <OUTPUT.jpg> --tiles 1,2
```

> **Note:** Editing and redaction in `0.1.0` are scoped to lossless `.jpg` photo tile wiping only. Passing `.mp4` video or audio slice inputs fails closed with an unsupported-media placeholder error (`Video redaction is not implemented in this MVP release`). Redacted `.jpg` files verified as `VERIFIED_REDACTED_EXACT` must match the canonical ITU-T T.81 Annex K baseline encoding emitted by `wipe_tiles_lossless` (standard Annex K `DHT` segments immediately before a canonical `SOF0`-ordered `SOS`, no `DRI`/`RSTn`, single-`0xFF` pre-`SOS` framing, and `1`-bit scan flush padding).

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
| `TELEMETRY_ABSENT` | No Layer 1 telemetry recorded (`ext_id = 0`, such as Video Mode in `0.1.0`; Video Mode 3D telemetry is planned future work). |

> **Note on `time_bounds`:** Offline RFC 3161 CMS/ESS/X.509/TSTInfo verification validates `t_min` and `t_max` against bundled public TSA root CAs (and any `--tsa-root` certificates), setting `verified_offline = true` when all present tokens verify against production trusted roots and `tsa_pq_protected = true` when verified tokens use pure ML-DSA (RFC 9881/9882). Software mock test roots (`--allow-test-roots`) keep `verified_offline = false`. Because `t_max_receipt` is fetched after `Final_Chain_Hash` is sealed and is not signed by the device, a third party can strip `t_max_receipt` (leaving `t_max: null`) or replace it with a later RFC 3161 TSA token, though they cannot backdate `T_max` earlier than capture.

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
    "t_min_iso": "2023-11-14T22:13:20Z",
    "t_min_source": "RFC3161_TSA",
    "t_max": 1700000005000,
    "t_max_iso": "2023-11-14T22:13:25Z",
    "t_max_source": "RFC3161_TSA",
    "verified_offline": false,
    "tsa_pq_protected": true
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
