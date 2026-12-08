# ADR-007: Backend in Rust (`axum`) with Oblivious HTTP (OHTTP)

- **Status:** Accepted (Design — Scaffold Only)
- **Date:** 2026-11-05
- **Applies to:** `services/blind-ca`, `crates/esper-net`, `crates/esper-attest`

> [!NOTE]
> **Implementation Status:** `services/blind-ca` and `crates/esper-net` are currently minimal scaffolds. The `axum` server endpoints, RFC 9474 blind issuance, and Oblivious HTTP (RFC 9458) client/gateway transport are not yet implemented.

---

## Context & Problem Statement

Profile 2 (Anonymous Whistleblower Protection) requires a backend **Esper Blind Certificate Authority** service.
Before heading into the field, a user's phone connects to the Blind CA to pre-fetch a batch of single-use certificates:
1. The client presents an Apple App Attest attestation or Android Hardware `KeyAttestation` statement to prove it is a genuine, uncompromised device on physical silicon.
2. The client provides blinded public key bundles blinded according to **RFC 9474** (`RSABSSA-SHA384-PSS-Randomized`).
3. The Blind CA evaluates the hardware attestation and issues blind RSA signatures over the messages.
4. The client unblinds the signatures locally to yield 50 unlinkable single-use certificates.

If the client connected directly over standard HTTPS, the Blind CA or an intermediate network observer could log the client's IP address, timestamp, and TLS fingerprint during token issuance. When the whistleblower later publishes a verified recording, a subpoena or breach of the CA server logs could correlate the token's epoch key or issuance time window with the user's IP.

Furthermore, implementing the backend in a disparate language (e.g., Python, Go, Node.js) would duplicate complex Apple App Attest parsing, ASN.1/DER decoding, and RFC 9474 cryptographic signing logic.

---

## Decision Drivers

- **Code & Logic Reuse:** Re-use the existing pure-Rust crates (`esper-types`, `esper-attest`, `esper-crypto`) directly on the server for App Attest verification and RFC 9474 signing.
- **Network-Level Anonymity:** Ensure the Blind CA server cannot observe or log client IP addresses during token pre-fetch.
- **High Concurrency & Async Performance:** Handle thousands of concurrent attestation validations with minimal memory overhead and low latency.
- **Single Language Ecosystem:** Maintain a unified Rust codebase across client core and backend services.

---

## Considered Options

1. **Python / FastAPI Backend + Tor Transport:**
   - *Rejected:* Duplicates App Attest and ASN.1 verification logic in Python; Python ASN.1 parsers are slower and prone to parser differential attacks; Tor client libraries are notoriously difficult to embed and maintain reliably on stock iOS devices.
2. **Go Backend + Direct HTTPS:**
   - *Rejected:* Requires maintaining parallel cryptographic verifiers in Go; direct HTTPS exposes client IP addresses to server logging.
3. **Rust Backend (`axum`) + Oblivious HTTP Gateway (RFC 9458):**
   - Write `services/blind-ca` using the `axum` web framework and `tokio`.
   - Link `esper-types` and `esper-attest` directly.
   - Front the Blind CA with an **Oblivious HTTP (OHTTP, RFC 9458)** relay (via `ohttp` and `bhttp` crates). The relay sees client IP addresses but only forwards encrypted binary HTTP capsules; the Blind CA decapsulates requests and sees client payloads but never the client IP.
   - *Chosen.*

---

## Decision Outcome

Adopt **Option 3: Rust Backend (`axum`) with Oblivious HTTP (OHTTP)**.

### Architectural Layout

```
[ iOS Client ]  ──(Encrypted OHTTP Request)──>  [ OHTTP Relay ]  ──(Decapsulated Stream)──>  [ Blind CA (axum) ]
(Hides Payload)                                (Hides Client IP)                            (Validates Attest,
                                                                                             Blind Signs)
```

1. **Service Implementation (`services/blind-ca`):**
   - Built on `axum`, `tower`, and `tokio`.
   - Reuses `esper-attest` for parsing Apple App Attest CBOR/X.509 chains, verifying receipt metrics, and confirming production environment flags.
   - Implements RFC 9474 blind RSA-3072 signing via the `blind-rsa-signatures` crate.
   - Supports both standard issuance and the **Cut-and-Choose Issuance Protocol** ($2N$ blinded candidates submitted, $N$ challenged for hardware attestation unblinding before signing the remainder).
2. **Key Directory & Epoch Management:**
   - The CA maintains short epoch keys (e.g., 30-day epochs).
   - Generates and publishes a signed JSON key directory mapping each `ca_key_id` to its public RSA key, platform class, validity window, and crypto suite.
3. **OHTTP Capsule Handling:**
   - Client requests are encapsulated using HPKE (RFC 9180) and Binary HTTP (RFC 9292) targeting the Blind CA's published key.
   - The OHTTP gateway is decoupled from the CA, ensuring mathematical isolation between identity (IP address) and attestation credentials.

---

## Consequences

### Positive
- Unified language and codebase across core, verifier, and backend, eliminating divergent implementations.
- True cryptographic and network-level anonymity for whistleblowers using standard shipping iOS devices.
- High-performance, memory-safe backend capable of processing thousands of requests per second.
- Strict protection against compromised-device token farming via Cut-and-Choose protocol.

### Negative & Mitigations
- **Relay Infrastructure Dependency:** Requires deploying or procuring access to an OHTTP relay. *Mitigation:* OHTTP relays are stateless, standardized, and commercially available (e.g., Cloudflare, Fastly), or easily self-hosted on lightweight container infrastructure.
