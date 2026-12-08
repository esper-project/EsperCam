# ADR-003: Minimal JUMBF Implementation (`esper-jumbf`) with `c2pa-rs` Interop

- **Status:** Accepted (Partial)
- **Date:** 2026-11-05
- **Applies to:** `crates/esper-jumbf`, `crates/esper-manifest`, `crates/esper-verify`

> [!NOTE]
> **Implementation Status:** `crates/esper-jumbf` is implemented and unit-tested for MP4 (`uuid`) and JPEG (`APP11`) JUMBF box packaging. Automated `c2pa-rs` interop tests, `cargo-fuzz` targets, and `.wav` chunk embedding are planned and not yet present in the repository.

---

## Context & Problem Statement

Esper manifests encapsulate Layer 2 Session Anchors, rolling chain records, Layer 1 Merkle disclosures, tile digests, and physical context scorecards. To ensure media files play universally without breaking standard decoders while allowing provenance tools to locate attestation data, Esper packages its manifest inside **ISO/IEC 19566-5 JUMBF (JPEG Universal Metadata Box Format)** structures:
- In `.mp4` / `.mov` files: embedded as a top-level `uuid` box appended after the final media fragment.
- In `.jpg` files: embedded across one or more `APP11` marker segments (chunked when exceeding 64 KB).
- In `.wav` files: embedded in an `iXML` or `bext` chunk.

The Coalition for Content Provenance and Authenticity (C2PA) also uses JUMBF boxes. However:
1. The official `c2pa-rs` SDK is a large, complex framework that mandates full C2PA manifest claims, assertions, signing models, and hardcoded trust relationships that conflict with Esper's multi-layered, privacy-preserving, and post-quantum hybrid architecture.
2. Bending `c2pa-rs` to represent Esper's custom Layer 1/2/3 data model would require extensive fork maintenance or unnatural hacks.
3. Conversely, writing completely proprietary containers would break compatibility with third-party tools that inspect ISO/IEC 19566-5 metadata boxes.

---

## Decision Drivers

- **Zero Unnecessary Dependencies:** The shared Rust core must remain lean, fast to compile, and free of massive transitive dependency trees.
- **Strict ISO/IEC 19566-5 Compliance:** JUMBF boxes produced by Esper must be structurally valid so external parsers and C2PA tooling can parse box headers without syntax errors.
- **Memory Safety & Fuzzability:** JUMBF parsing code must be minimal, self-contained, and aggressively fuzzed (`cargo-fuzz`) since it parses untrusted media files directly.
- **Interoperability Verification:** Automated CI tests must continuously verify structural compatibility against `c2pa-rs`.

---

## Considered Options

1. **Adopt `c2pa-rs` Directly:** Re-architect Esper to fit inside standard C2PA claims.
   - *Rejected:* Esper is not a C2PA manifest; Esper's 1-second segment Merkle tree, seed tree puncturing, rolling hardware checkpoints, and RFC 9474 blind certificates do not map to C2PA's static assertion model. Transitive dependency overhead is excessive for mobile and embedded targets.
2. **Proprietary Non-Standard Metadata Boxes:** Use custom MP4 user boxes (`uuid`) and custom JPEG application markers without JUMBF formatting.
   - *Rejected:* Breaks standardization; metadata would be discarded or misidentified by media tooling; fails the goal of structural compatibility.
3. **Build a Minimal Dedicated Crate (`esper-jumbf`) + Automated `c2pa-rs` Interop Tests:** Implement a lightweight, strictly conforming ISO/IEC 19566-5 parser and writer. Use `c2pa-rs` as a test dev-dependency in CI to confirm that C2PA parsers can successfully traverse the JUMBF hierarchy without error.
   - *Chosen.*

---

## Decision Outcome

Adopt **Option 3: Minimal Dedicated JUMBF Implementation (`esper-jumbf`) with `c2pa-rs` Interop Testing**.

### Technical Design

- **Crate Scope:** `crates/esper-jumbf` contains fewer than 1,000 lines of safe Rust. It implements:
  - JUMBF Superbox (`jumb`) reading and writing.
  - JUMBF Description Box (`jumd`) with Esper UUIDs (`uuid` type box).
  - JUMBF Content Box (`cbor` / `free` / `embedded-file`).
  - Safe splitting and reassembly across multiple JPEG `APP11` segments (65,533 byte limit).
  - MP4 `uuid` box header wrapping (`0x75756964`).
- **Security & Quality:**
  - `#![forbid(unsafe_code)]` enabled.
  - Bounds-checked box lengths and nesting limits to reject cyclic box references, out-of-bounds offsets, and malformed sizes (unit-tested in `crates/esper-jumbf/src/tests.rs`; dedicated `cargo-fuzz` targets planned).
- **Planned Interop Validation:**
  - Future integration tests will load media files carrying Esper JUMBF boxes into `c2pa-rs::Reader` to verify C2PA structural coexistence without parse panics.

---

## Consequences

### Positive
- Small binary footprint ($<50\text{ KB}$ compiled size vs several megabytes for full C2PA).
- Complete architectural freedom to evolve Esper's multi-layered attestation structures.
- Designed for structural coexistence with C2PA-enabled software and media workflows (automated `c2pa-rs` interop tests planned).
- Fully auditable and fuzzable parser.

### Negative & Mitigations
- **Maintenance of JUMBF Spec Details:** Requires maintaining ISO/IEC 19566-5 box specification compliance ourselves. *Mitigation:* The JUMBF specification is stable and simple; covered by RFC/ISO golden test vectors.
