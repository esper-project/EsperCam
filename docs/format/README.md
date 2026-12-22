# Normative Wire & Report Schemas

This directory contains the normative wire schemas for **EsperCam (`Esper v1`)**.

## Files

* [`cddl/esper-v1.cddl`](./cddl/esper-v1.cddl): RFC 8610 CDDL schema for deterministic CBOR (`RFC 8949 §4.2.1`) structures (`Esper_Manifest`, `Sidecar_Journal_Entry`, `L2_Session_Anchor`, `Manifest_Metadata_TBS`, `L2_Segment_Chain_Record`, `Segment_L1_Disclosure`).
* [`cddl/scorecard.cddl`](./cddl/scorecard.cddl): RFC 8610 CDDL schema for Layer 1 Leaf 0 Physical Context Scorecards (`<= 128` bytes canonical CBOR).
* [`json-schema/verification-report.json`](./json-schema/verification-report.json): JSON Schema (Draft-07) for `esper verify --json` output.

## Validation

Compile-check the CDDL schemas locally (matching CI):

```bash
cargo install cddl
cddl compile-cddl --cddl docs/format/cddl/esper-v1.cddl
cddl compile-cddl --cddl docs/format/cddl/scorecard.cddl
```
