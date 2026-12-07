# ADR-004: Deterministic CBOR (RFC 8949 §4.2.1) via `minicbor` and CDDL Specifications

- **Status:** Accepted
- **Date:** 2026-11-05
- **Squad:** CORE & Architecture
- **Applies to:** `crates/esper-types`, `docs/format/cddl/*`, Verifier

---

## Context & Problem Statement

Cryptographic commitments in Esper v1 are formed by hashing and signing serialized representations of complex structures:
- `Anchor_TBS`: The deterministic serialization of `L2_Session_Anchor` (with `anchor_hardware_sigs` omitted), hashed to compute the Anchor signature.
- `L2_Segment_Chain_Record`: Rolling chain links signed by the ephemeral `Ed25519` key.
- Physical Context Scorecards (`Leaf 0` of every segment Merkle tree).
- Layer 3 Manifests, salt disclosures, and redaction metadata.

In standard JSON or non-deterministic binary formats, multiple distinct byte streams can represent the exact same semantic data:
- Non-canonical integer encodings (e.g., encoding `1` as a 64-bit integer instead of 8-bit).
- Arbitrary key ordering in maps.
- Indefinite-length strings or arrays (`0x9f ... 0xff`).
- Floating point NaN representations.

If two implementations or two runs serialize the same data into different byte sequences, all cryptographic signatures and Merkle roots will fail verification. Therefore, absolute canonical reproducibility is required across all platforms, languages, and architectures.

---

## Decision Drivers

- **Bit-Exact Determinism:** Every semantic object must have exactly one unique valid byte representation.
- **Standards Conformance:** Must adhere to **RFC 8949 §4.2.1 Core Deterministic Encoding Rules**.
- **Formal Contract (CDDL):** The wire format must be formally defined using **Concise Data Definition Language (RFC 8610)** as the authoritative specification, enabling parallel client and verifier development.
- **Embedded & Mobile Friendly:** The serialization library must support `#![no_std]`, have zero hidden allocations, and avoid macro bloat.
- **Strict Decoding:** Non-canonical inputs must be rejected during verification to prevent signature malleability.

---

## Considered Options

1. **Protocol Buffers / FlatBuffers:**
   - *Rejected:* Protobuf does not guarantee canonical binary determinism across different language runtimes without complex extensions; FlatBuffers requires manual vtable construction; neither is standard in web/C2PA metadata containers.
2. **Serde-CBOR / Ciborium:**
   - *Rejected:* `serde_cbor` is unmaintained; `ciborium` uses Serde data models which do not give fine-grained, byte-exact control over tag ordering, integer width truncation, and strict decoding rejections.
3. **`minicbor` with Normative CDDL Schemas:**
   - Use `minicbor` in Rust: provides explicit, zero-copy, byte-exact control over encoding, no-std support, and lightweight binary size.
   - Maintain normative schema files in `docs/format/cddl/`.
   - Implement strict decoding in `crates/esper-types`: decoders reject non-canonical integers, duplicate or unsorted map keys, indefinite-length items, and trailing garbage.
   - *Chosen.*

---

## Decision Outcome

Adopt **Option 3: Deterministic CBOR (RFC 8949 §4.2.1) via `minicbor` and CDDL Source of Truth**.

### Canonical Encoding Rules Mandated

1. **Integer Encoding:** Integers MUST be encoded in the smallest possible CBOR major type representation (1 byte for $0..23$, 2 bytes for $24..255$, 3 bytes for $256..65535$, 5 bytes for $65536..2^{32}-1$, 9 bytes for $\ge 2^{32}$). Overlong integers MUST cause immediate parse failure.
2. **Deterministic Arrays:** Layer 2 structures (`L2_Session_Anchor`, `L2_Segment_Chain_Record`, `Signature`) are encoded as fixed-order CBOR arrays to maximize encoding speed and minimize overhead.
3. **Canonical Maps:** Where maps are used (e.g., Scorecards, Manifest options), map keys MUST be sorted in bytewise lexicographic order of their deterministic CBOR encodings (for integer keys, sorted numerically by value: $0, 1, 2...$). Duplicate keys are illegal.
4. **Definite Lengths Only:** Indefinite-length arrays (`0x9f`) and byte strings (`0x5f`) are forbidden.
5. **Zero Trailing Bytes:** The decoder enforces that the input slice is completely consumed.

---

## Consequences

### Positive
- Cryptographic signatures and Merkle leaf hashes are 100% deterministic and portable across all operating systems and architectures.
- CDDL serves as a single, unambiguous formal contract for all engineering squads.
- High-speed zero-copy decoding without memory allocations on constrained devices.
- Prevents signature malleability and parser-differential attacks.

### Negative & Mitigations
- **Strict Parsing Discipline:** Hand-crafted tests or lazy decoders will fail if they omit canonical sorting. *Mitigation:* Property tests with `proptest` in `crates/esper-types` assert round-trip canonical compliance, and CI runs `cddl compile-cddl` checks.
