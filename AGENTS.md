# EsperCam Engineering & Evidentiary Standards

EsperCam is an open-source media provenance and reality attestation framework built for high-stakes use by journalists, human rights investigators, insurance firms, and legal proceedings.

**Core Mandate**: Every line of code, cryptographic construction, sensor telemetry algorithm, verification check, and documentation artifact must be engineered to withstand **adversarial peer review and cross-examination in a court of law**.

---

## 1. Forensic & Evidentiary Soundness (Court-Admissible Rigor)

1. **No Silent Fallbacks or Unverified Claims**:
   - Never silently downgrade security profiles, mock hardware attestation in production paths, or substitute heuristic approximations when a cryptographic or physical sensor check fails.
   - Verification results (`esper-verify`) must explicitly distinguish between **cryptographically verified facts**, **hardware-attested claims**, **statistical/physical telemetry confidence**, and **unverified/missing data**.
2. **Deterministic & Reproducible Execution**:
   - Serialization (RFC 8949 deterministic CBOR), Merkle tree construction, tile hashing, seed puncturing, and telemetry scoring must be strictly deterministic across architectures (`x86_64`, `aarch64`, iOS, Linux).
   - Floating-point telemetry or signal-processing routines must document precision bounds, thresholds, and failure modes so results are reproducible and explainable to an expert witness.
3. **Explainable & Auditable Algorithms**:
   - Every threshold, statistical test (e.g., 3D RANSAC depth, IMU-to-optical-flow cross-correlation, acoustic variance), and cryptographic primitive must cite its normative basis in the normative schemas (`docs/format/`), an ADR (`docs/adr/`), or published peer-reviewed literature.
   - Avoid "magic numbers" without documented mathematical or empirical justification and reproducible evaluation references (e.g., in `docs/adr/` or `tools/lab/`).
4. **Adversarial Peer-Review Gate (Mandatory Before Every Merge or Final Claim)**:
   - **Unbiased Noise & Signal Estimators**: Never select a cleaner, higher-correlation, or filtered subset to estimate an empirical noise floor (`noise_emp_urad`, `sigma_eff`) while evaluating the signal statistic (`jump_q2_urad`, residual) over a noisier or asymmetric set.
   - **Verify the Null / Spoof Distribution Directly**: A fix is not valid merely because a secondary check blocks false positives; null inputs (flat displays, curved screens, blank walls) must stay inside their calibrated null bands (e.g., `z_jump <= 1.50` for flat-screen `trig_d`).
   - **No Discontinuous Metric Switches or Silent Spec Drift**: Never add piecewise denominator switches or silently alter a published statistic (such as changing `P75` to `P87.5` or redefining a ratio) without synchronized updates to `docs/format/cddl/scorecard.cddl`, `docs/format/cddl/esper-v1.cddl`, and an ADR (`docs/adr/`).
   - **No Ungrounded Magic Constants**: Every new threshold must carry either a documented physical/mathematical derivation or an explicit `TODO(CAL-REQ)` tag backed by a real-hardware calibration plan (e.g., in `docs/adr/` and `tools/lab/`).
   - **Real-Hardware Evidence Before Field Claims**: Synthetic ray-traced tests prove algorithmic consistency only. Never claim a real-device sensor or optical defect is resolved in the field until validated on real captures from target hardware; state any real-hardware verification gap explicitly.
   - **Hostile Self-Audit**: Before reporting work as complete, inspect the full `git diff` as a hostile peer reviewer or opposing expert witness looking for estimator bias, spec drift, spoof regressions, and unverified hardware assumptions.

---

## 2. Cryptographic & Security Hygiene

1. **Standards-Only Cryptography**:
   - Use only well-vetted, standard primitives as specified in `docs/format/cddl/esper-v1.cddl` and `docs/adr/` (e.g., SHA-256, Ed25519, RFC 9474 Blind RSA-3072, ML-DSA-65, RFC 3161 TSA). Never invent custom cryptographic primitives or ad-hoc hashing schemes.
2. **Key & Secret Zeroization**:
   - Ephemeral signing keys, puncturable seed tree secrets, and redaction keys must be explicitly zeroized in memory immediately after use.
   - Redacted regions (DCT coefficient wipe / audio muting / seed puncturing) must guarantee information-theoretic removal of redacted content—never rely on reversible obfuscation or metadata-only hiding.
3. **Fail-Closed Verification**:
   - Parsers (`esper-bmff`, `esper-jpeg`, `esper-jumbf`, `esper-manifest`) and verifiers (`esper-verify`) must be strictly fail-closed on malformed boxes, truncated streams, non-canonical CBOR, or signature/digest mismatches.

---

## 3. Code Quality & Safety Invariants

1. **Memory Safety & Error Handling**:
   - Forbid `unwrap()`, `expect()`, or unchecked indexing in library and FFI crates (`crates/esper-*`) on untrusted inputs or media buffers. All fallible operations must return typed, descriptive `Result` errors.
   - Minimize `unsafe` code; where required (such as `esper-ffi` C/Swift boundaries), accompany every `unsafe` block with a `// SAFETY:` comment proving memory and concurrency invariants.
2. **Spec, Implementation & Test Alignment**:
   - Changes to wire formats, CDDL schemas, cryptographic trees, or telemetry algorithms must keep the ADRs (`docs/adr/`), normative schemas (`docs/format/`), golden conformance vectors (`test-vectors/`), and crate implementations strictly synchronized.
   - Every security invariant and failure mode must have both positive conformance tests and negative tamper/forgery rejection tests.
3. **Root-Cause Fixes Over Bolt-On Workarounds**:
   - Locate and fix the underlying architectural or algorithmic root cause of every defect. Never apply surface-level bolt-on workarounds (such as widening magic tolerance margins, adding fallback timers, suppressing race conditions with boolean UI guards, or layering synchronous cross-thread bridges) to mask a broken lifecycle, ownership boundary, or timing contract.
   - When a clean root-cause fix requires refactoring ownership, threading, or state transitions, perform the refactor directly rather than patching around the symptom.
   - If a genuine platform or hardware constraint makes a compromise unavoidable, report the constraint and get explicit user approval before introducing any workaround.

---

## 4. Open-Source Transparency & Documentation

1. **Honest Threat Modeling & Limitations**:
   - Clearly document known hardware constraints, OS quirks, and residual attack surfaces in the relevant ADRs (`docs/adr/`) and crate documentation. Never overstate security guarantees beyond what the physical sensors and hardware attestation mathematically prove.
2. **License & Dependency Hygiene**:
   - All dependencies must pass `cargo deny` auditing (`deny.toml`) for permissive open-source licensing (`Apache-2.0 OR MIT`), known advisories, and supply-chain integrity.

---

## 5. Communication Style: ~80% ASD-STE100 (Simplified Technical English)

Use roughly **80% ASD-STE100 Simplified Technical English (STE)** for all chat replies and technical explanations, with reasonable deviations (~20%) where technical precision or natural flow requires it:

1. **Active Voice & Direct Verbs**:
   - Use active voice instead of passive voice (e.g., "The verifier checks the signature" instead of "The signature is checked by the verifier").
   - Prefer simple verb tenses (present, past, future) and imperative verbs for procedural steps ("Run the test", "Check the digest").
2. **Sentence & Paragraph Length**:
   - Keep procedural sentences under 20 words and descriptive sentences under 25 words where practical.
   - Put one instruction or main technical idea per sentence.
3. **Unambiguous Vocabulary (One Word, One Meaning)**:
   - Use consistent, specific terms for technical concepts. Avoid idioms, filler words, and vague qualifiers.
   - Limit noun clusters to at most 3 nouns (use prepositions to clarify relationships when needed, except for established standard names like "ISO BMFF box").
4. **Reasonable Deviations (~20% Flexibility)**:
   - Domain-specific terms (cryptographic primitives, Rust/Swift types, court/evidentiary standards, mathematical formulas, and CLI flags) are exempt from strict STE base-vocabulary limits.
   - Do not sacrifice technical accuracy or readability to force a strict STE word substitution.
