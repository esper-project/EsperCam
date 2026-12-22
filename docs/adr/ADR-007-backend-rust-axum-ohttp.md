# ADR-007: Backend in Rust (`axum`) with Oblivious HTTP (OHTTP)

- **Status:** Accepted (Design — Scaffold Only)
- **Date:** 2026-11-05 (Updated 2026-12-22)
- **Applies to:** `services/blind-ca`, `crates/esper-net`, `crates/esper-attest`

> [!NOTE]
> **Implementation Status:** `services/blind-ca` and `crates/esper-net` are currently minimal scaffolds. The `axum` server endpoints, RFC 9474 blind issuance, and Oblivious HTTP (RFC 9458) client/gateway transport are not yet implemented.

---

## Context & Problem Statement

Profile 2 (Anonymous Whistleblower Protection) requires a backend **Esper Blind Certificate Authority** service.
Before heading into the field, a user's phone connects to the Blind CA to pre-fetch a batch of single-use certificates:
1. The client enrolls once with Apple App Attest (`DCAppAttestService.attestKey()`) or Android Hardware `KeyAttestation` to prove it is a genuine, unmodified EsperCam binary on physical silicon.
2. The client generates a batch (e.g., 50) of fresh single-use hardware keypairs locally, prepares each message using **RFC 9474** (`RSABSSA-SHA384-PSS-Randomized`) with a fresh 32-byte random `msg_prefix` (`msg_prefix || "ESPER-v1-BLINDCERT" || pubkey_bundle`), and blinds each prepared message.
3. The client proves ongoing device authorization via a local assertion (`generateAssertion()`) over a server-issued challenge nonce and the blinded batch, without calling Apple's rate-limited attestation servers again.
4. The Blind CA checks the assertion, increments the monotonic `signCount`, enforces a per-device 30-day epoch quota, and blind-signs the batch with its 30-day RSA-3072 epoch key.
5. The client unblinds the signatures locally to yield 50 unlinkable single-use `RFC9474_Blind_Certificate` entries (storing `ca_key_id`, `token_pubkey_bundle`, `rsa_blind_sig`, and the 32-byte `msg_prefix` per `docs/format/cddl/esper-v1.cddl`).

If the client connected directly over standard HTTPS, the Blind CA or an intermediate network observer could log the client's IP address, timestamp, and TLS fingerprint during token issuance or `T_max` timestamping. When the whistleblower later publishes a verified recording, a subpoena or breach of server logs could correlate the issuance time window or `Final_Chain_Hash` with the user's IP.

Furthermore, implementing the backend in a disparate language (e.g., Python, Go, Node.js) would duplicate complex Apple App Attest parsing, ASN.1/DER decoding, and RFC 9474 cryptographic logic.

---

## Decision Drivers

- **Code & Logic Reuse:** Reuse pure-Rust crates (`esper-types`, `esper-attest`, `esper-crypto`) directly on the server for attestation verification and wire types.
- **Real Platform API Constraints:** Apple strictly rate-limits `DCAppAttestService.attestKey()` and does not emit per-key Apple attestation certificates for arbitrary raw `SecureEnclave.P256`/`MLDSA65` keys. Earlier Cut-and-Choose unblinding (`2N` submitted, `N` unblinded for hardware attestation) is therefore not implementable against iOS App Attest.
- **Network-Level Anonymity:** Ensure the Blind CA server and public RFC 3161 TSAs cannot observe client IP addresses during token pre-fetch or Profile 2 `T_max` timestamping.
- **Single Language & Pure-Rust Dependencies:** Maintain a unified Rust codebase compliant with `deny.toml` (`MIT`/`Apache-2.0` pure-Rust crates, no C/NSS or OpenSSL dependencies).

---

## Considered Options

1. **Python / FastAPI Backend + Tor Transport:**
   - *Rejected:* Duplicates App Attest and ASN.1 verification logic in Python; Tor client libraries are difficult to embed and maintain reliably on stock iOS devices.
2. **Go Backend + Direct HTTPS:**
   - *Rejected:* Requires maintaining parallel cryptographic verifiers in Go; direct HTTPS exposes client IP addresses to server logging.
3. **Cut-and-Choose Issuance (`2N`/`N`) over iOS App Attest:**
   - *Rejected:* Calling `attestKey()` repeatedly triggers Apple throttling, and raw `SecureEnclave` keys lack per-key Apple attestation certificates, so unblinding `N` keys cannot prove Secure Enclave residency for the remaining `N`.
4. **Rust Backend (`axum`) combining OHTTP Gateway + Blind CA, Attest-Once + Local Assertion Quotas, and an Independent Partner OHTTP Relay:**
   - Write `services/blind-ca` using `axum` and `tokio`, combining the **OHTTP Gateway (RFC 9458)** and the **Blind CA** in a single binary using pure-Rust `ohttp` (`rust-hpke` feature, `MIT OR Apache-2.0`, standard RFC 9180 HPKE `X25519` — zero C/NSS dependency).
   - Pair it in production with an **independently operated stateless OHTTP Relay** hosted by a non-colluding partner (self-hosting both is for development/testing only; managed Cloudflare/Fastly relays are enterprise-gated).
   - Authenticate clients with **Attest-Once + `generateAssertion()` + monotonic `signCount` + per-device 30-day epoch quota**.
   - *Chosen.*

---

## Decision Outcome

Adopt **Option 4: Rust Backend (`axum`) combining OHTTP Gateway + Blind CA with Attest-Once + Assertion Quotas and an Independent OHTTP Relay**.

### Architectural Layout

```text
[ EsperCam Phone ]
        │  (Encrypted OHTTP Request — HPKE RFC 9180 over TLS 1.3)
        ▼
[ OHTTP Relay ]                <── INDEPENDENT PARTNER (production)
        │                          Sees: Client IP; Cannot see: Request payload
        ▼
[ OHTTP Gateway + Blind CA ]   <── EsperCam server (services/blind-ca, axum)
        │                          Sees: Decrypted payload; Cannot see: Client IP
        ├──> /v1/enroll, /v1/challenge, /v1/issue, /v1/keys
        └──> /v1/tsa ──(HTTPS, 59 B SHA-256 req)──> Allowlisted Public RFC 3161 TSA
```

1. **API Endpoints (`services/blind-ca`):**
   - `POST /v1/enroll` (OHTTP): Verifies the one-time Apple App Attest (`attestKey()`) or Android `KeyAttestation` certificate chain and stores only `(SHA256(key_id), pubkey, last_sign_count = 0, epoch_tokens_issued = 0)` in SQLite/Postgres.
   - `POST /v1/challenge` (OHTTP): Issues a fresh single-use random `challenge_nonce`.
   - `POST /v1/issue` (OHTTP): Verifies the client's `generateAssertion()` signature over `SHA256(challenge_nonce || blinded_batch)`, enforces `sign_count > last_sign_count`, enforces the per-device 30-day epoch quota, and returns RFC 9474 blind signatures for the batch. A database breach reveals only which attested device fetched a quota count during an epoch—never which blind certificates or published media belong to it.
   - `POST /v1/tsa` (OHTTP): Proxies Profile 2 `T_max` RFC 3161 timestamp requests over HTTPS to allowlisted public TSAs (`timestamp.acs.microsoft.com`, `zeitstempel.dfn.de`) and returns the signed `TimeStampResp` through the Relay so public TSAs never observe client IPs. Clients should separate token pre-fetch and `T_max` requests in time (or delay `T_max` until on a safe network) to reduce low-traffic timing correlation.
   - `GET /v1/keys`: Serves the **Signed Key Directory** mapping each 30-day `ca_key_id` to its RSA-3072 public key, platform class, validity window, and crypto suite, signed by an offline root key and bundled/pinned inside verifier releases (`esper-attest`) for air-gapped verification.

2. **RFC 9474 `RSABSSA-SHA384-PSS-Randomized` & `msg_prefix`:**
   - Clients generate a fresh 32-byte random `msg_prefix` per token (`PrepareRandomize`) before blinding `"ESPER-v1-BLINDCERT" || token_pubkey_bundle` (`blind-rsa-signatures` crate).
   - Per RFC 9474 §4.5, the unblinded `RFC9474_Blind_Certificate` must carry that 32-byte `msg_prefix` in map key `3` (`docs/format/cddl/esper-v1.cddl`, `crates/esper-types/src/wire.rs`) so offline verifiers can reconstruct `input_msg = msg_prefix || "ESPER-v1-BLINDCERT" || token_pubkey_bundle` and verify the signature.

3. **Epoch Signing Key Security & Constant-Time RSA Requirement:**
   - Managed cloud KMS APIs (AWS KMS, GCP Cloud KMS) enforce internal hashing/padding and do **not** expose raw modular exponentiation (`CKM_RSA_X_509`) required for blind RSA signing.
   - `services/blind-ca` must therefore perform blind signing either with a **constant-time pure-Rust RSA implementation (`rsa >= 0.10` with `crypto-bigint`)** holding an encrypted-at-rest, zeroized-on-exit 30-day epoch key, or inside a **dedicated PKCS#11 HSM supporting `CKM_RSA_X_509`** (e.g., YubiHSM 2).
   - The `RUSTSEC-2023-0071` (Marvin Attack) ignore entry in `deny.toml` applies **exclusively** to client-side `rsa 0.9.x` public-key verification and must **never** be extended to server-side blind signing.

4. **OHTTP Transport (`RFC 9458`):**
   - Uses the pure-Rust `ohttp` crate with the `rust-hpke` feature (`MIT OR Apache-2.0`, standard RFC 9180 HPKE `X25519`, avoiding `nss`/`MPL-2.0` C bindings).
   - Outer HTTPS connections inherit OS-level hybrid post-quantum TLS 1.3 (`X25519MLKEM768` on iOS 26+). Inner OHTTP HPKE may upgrade to `X-Wing` once standardized Rust crate support is available (`ADR-013`).

---

## Consequences

### Positive
- Unified pure-Rust codebase across core, verifier, and backend with zero C/NSS dependencies.
- Matches Apple's actual `App Attest` rate limits and APIs (`attestKey()` once, `generateAssertion()` locally with monotonic `signCount`).
- Correct RFC 9474 §4.5 `Randomized` verification via explicit 32-byte `msg_prefix` storage.
- Eliminates IP exposure to both the Blind CA and public RFC 3161 TSAs via `/v1/tsa` proxying through an independent OHTTP Relay.
- Low operational cost (one lightweight `services/blind-ca` server plus one partner-hosted stateless relay).

### Negative & Mitigations
- **Independent Relay Operator Requirement:** Self-hosting both the OHTTP Relay and the Blind CA breaks IP anonymity. *Mitigation:* Production deployments require a separate non-colluding partner (e.g., a civil-society organization, university lab, or press-freedom group) operating the stateless relay; publish minimal reproducible deployment configs for operators.
- **Low-Traffic Anonymity Set & Timing Correlation:** Early epochs with few users shrink the anonymity set, and querying `/v1/tsa` immediately after `/v1/issue` could allow timing correlation if Relay and CA collude. *Mitigation:* Use shared 30-day epoch keys, document residual risks candidly in `docs/threat-model.md`, and separate pre-fetch from capture/timestamping.
- **Epoch Key Compromise Risk:** Without a dedicated HSM, a compromised Blind CA host could mint fraudulent tokens for the active 30-day epoch. *Mitigation:* Rotate epoch keys every 30 days, use constant-time `rsa >= 0.10` or PKCS#11 HSM (`CKM_RSA_X_509`), keep the Key Directory signing root offline, and bound captures with two-sided timestamps (`T_min` / `T_max`).
