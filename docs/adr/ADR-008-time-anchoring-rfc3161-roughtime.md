# ADR-008: Time Anchoring via RFC 3161 in Phase 1 with Roughtime in Profile 2

- **Status:** Accepted (Partial)
- **Date:** 2026-11-05
- **Applies to:** `crates/esper-attest`, `crates/esper-l2`, `crates/esper-net`, `crates/esper-verify`

> [!NOTE]
> **Implementation Status:** `TimeStampReq` DER encoding (`crates/esper-attest/src/tsa.rs`) and iOS HTTPS TSA requests (`EsperSecurity`) are implemented. Offline RFC 3161 CMS signature verification, `TSTInfo.genTime` parsing in `crates/esper-attest/src/time.rs`, and Profile 2 Roughtime support are not yet implemented.

---

## Context & Problem Statement

Attested hardware recordings must withstand two critical temporal attack vectors:
1. **Expired-Key Backdating Attack:** An attacker acquires an expired or revoked device (e.g., buying a decommissioned bodycam or jailbroken iPhone years later) and backdates the device's system clock to create forged recordings that falsely claim to have been made when the certificate was valid.
2. **Post-Expiration Decay:** Hardware attestation certificates and Blind CA epoch keys have limited lifespans (e.g., 30 days to 2 years). Decades later, when the key certificate has expired or its CRL/OCSP responder is defunct, an authentic archival video must still verify as valid without failing certificate expiry checks.

To defeat these attacks, Esper implements **Two-Sided Time Bounding**:
- **Lower Bound ($T_{\min}$):** Cryptographically proves that the recording could not have started before time $T_{\min}$.
- **Upper Bound ($T_{\max}$):** Cryptographically proves that the recording was completed before time $T_{\max}$.

Selecting the time anchoring protocols must balance ecosystem availability, offline verifiability, and privacy.

---

## Decision Drivers

- **Offline Verifiability:** A verifier examining a file on an air-gapped machine must verify the time proofs without making live network requests.
- **Widespread Public Availability:** Clients should utilize existing, globally deployed public time-stamping infrastructure without requiring proprietary infrastructure.
- **Privacy & Anonymity:** Time-stamping requests must not leak recording content, metadata, or the recorder's identity.
- **Longevity:** Timestamp tokens must conform to international standards (e.g. ANSI, ETSI, IETF) recognized in judicial and archival contexts.

---

## Considered Options

1. **Rely Solely on the Device's Hardware Monotonic Clock:**
   - *Rejected:* Hardware clocks drift, can be reset during battery depletion, and can be manipulated by malicious firmware modifications or physical hardware attacks.
2. **Proprietary Blockchain / Transparency Log Only (e.g., Sigstore Rekor):**
   - *Rejected:* Adds dependency on specific centralized or decentralized services; offline verification of Rekor inclusion proofs requires bundling log checkpoints; not ready for initial Phase 1 deployment.
3. **Phased Approach: RFC 3161 in Phase 1, Expanding to Roughtime in Profile 2:**
   - **Phase 1 Baseline:** Use IETF RFC 3161 `TimeStampToken` structures for both $T_{\min}$ and $T_{\max}$.
     - $T_{\min}$: Captured at or cached within 24 hours of recording start, embedded directly inside `L2_Session_Anchor`.
     - $T_{\max}$: Created after recording by timestamping ONLY the blind 32-byte `Final_Chain_Hash` (`Chain_N`) and attached to the JUMBF manifest.
   - **Profile 2 Extension:** Add multi-server Roughtime support (querying $\ge 2$ independent Roughtime servers) for low-latency, lightweight lower bounds while preserving anonymity.
   - *Chosen.*

---

## Decision Outcome

Adopt **Option 3: RFC 3161 in Phase 1, Expanding to Roughtime in Profile 2**.

### Architecture & Protocol Rules

1. **Lower Bound ($T_{\min}$):**
   - At capture initialization, the client provides a signed time token embedded in `L2_Session_Anchor`:
     - `t_min_token_type`: `0x01` (RFC 3161) or `0x02` (Roughtime).
     - `t_min_time_token`: Raw DER bytes of the RFC 3161 `TimeStampToken` or Roughtime response.
   - The token may be pre-cached within the preceding 24 hours to enable instant, 100% offline field capture.
   - Verifier check: `capture_start_unix_ms` MUST satisfy:
     $$T_{\min} \le \text{capture\_start\_unix\_ms} \le T_{\min} + 24\text{ hours}$$
2. **Upper Bound ($T_{\max}$):**
   - After recording finishes, the client (or journalist receiving the file) submits the 32-byte `Final_Chain_Hash` to a public RFC 3161 TSA (via OHTTP in Profile 2).
   - The returned RFC 3161 `TimeStampToken` is attached to the JUMBF container as `t_max_receipt`.
   - Verifier check: Confirms the TSA signature covers `SHA256(Final_Chain_Hash)` and that $T_{\max} \ge T_{\min}$.
3. **Permanent Archival Validity:**
   - If both $T_{\min}$ and $T_{\max}$ fall within the signer certificate's validity interval ($[\text{notBefore}, \text{notAfter}]$) and the certificate was not revoked prior to $T_{\max}$, the recording verifies permanently, even 50 years into the future.

---

## Consequences

### Positive
- Fully standard RFC 3161 tokens are supported by hundreds of global commercial and governmental TSAs.
- Tokens are verified completely offline against the TSA's X.509 certificate chain.
- Zero media or metadata leakage: the TSA only ever sees a cryptographic SHA-256 digest.
- Prevents retroactive backdating attacks with retired hardware.

### Negative & Mitigations
- **DER Token Size:** RFC 3161 tokens include full X.509 certificate chains, measuring $1.5\text{ KB} - 6\text{ KB}$. *Mitigation:* Addressed in ADR-004 by replacing fixed buffers with variable-length CBOR byte strings. Roughtime multi-server queries are planned for Profile 2.
