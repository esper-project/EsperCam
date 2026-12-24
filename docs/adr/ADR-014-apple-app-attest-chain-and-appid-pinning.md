# ADR-014: Apple App Attest X.509 Root Chain, Nonce Binding & App ID Pinning

- **Status:** Accepted (Implemented; verified on physical iPhone 15 Debug & Release)
- **Date:** 2026-12-24
- **Applies to:** `crates/esper-attest`, `crates/esper-verify`, `crates/esper-cli`, `crates/esper-ffi`, `crates/esper-wasm`, `ios/EsperKit/Sources/EsperSecurity`, `ios/EsperCam`

---

## Context & Problem Statement

EsperCam Profile 1 binds each device's persistent hybrid Device Signing Key (`SecureEnclave.P256` + `SecureEnclave.MLDSA65` on iOS 26+, or `0x0001` hybrid fallback) into an Apple App Attest attestation envelope (`signer_certificate_type = 1`). Prior to this ADR, `crates/esper-attest` parsed only the CBOR envelope and `authData` prefix without validating the `x5c` certificate chain, strict ASN.1 nonce extension, `credentialId`, COSE public key, `signCount`, or `rpIdHash`.

---

## Decision Outcome

Implement all **9 official Apple App Attest validation steps** offline in pure Rust (`crates/esper-attest`) with zero new dependencies:

1. **Pinned Official Root CA:** Embed Apple's official `Apple App Attestation Root CA` (`secp384r1` / `ecdsa-with-SHA384`, SHA-256 `1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32`) at `crates/esper-attest/roots/apple_app_attestation_root_ca.der`, separate from the RSA-2048 TSA WebPKI `apple_root_ca.der`.
2. **Strict X.509 Chain & Archival Offline Validity:** Verify `x5c` (`2 <= len <= 6`, leaf `credCert` + intermediate CA(s)) up to the pinned root with `BasicConstraints`, `KeyUsage`, extension hygiene, and EC `secp256r1` 65-byte uncompressed leaf SPKI validation.
   - Because Apple issues short-lived (~72 hour) `credCert` leaf certificates for immediate online server checks while EsperCam enrolls persistent Secure Enclave keys once for offline capture, intermediate and root CA validity windows are evaluated at **`credCert.notBefore`**.
   - Verifiers enforce `credCert.notBefore < credCert.notAfter` and `credCert.notBefore <= capture_start_unix_ms + 60_000` (captures cannot predate hardware enrollment), while allowing offline captures taken after `credCert.notAfter`.
3. **Strict ASN.1 Nonce Extension & Hybrid DSK Binding:** Parse extension OID `1.2.840.113635.100.8.2` strictly as DER `SEQUENCE { [1] EXPLICIT OCTET STRING }` (32 bytes, zero trailing bytes) from the parsed `x509_cert::Certificate`, and verify equality with `SHA256(authData || SHA256("ESPER-v1-DSK-BIND" || dsk_p256_33B || dsk_mldsa65_1952B))`.
4. **`authData`, `credentialId` & COSE Key Invariants:** Require `AT` flag (`0x40`), `signCount == 0`, 32-byte `credentialId == SHA256(credCert_uncompressed_65B)`, and COSE EC2 P-256 (`kty=2, alg=-7, crv=1`) match against `credCert`.
5. **Hashed `rpIdHash` App ID Pinning:** Store only the 32-byte `SHA256("<TeamID>.<BundleID>")` digest in `OFFICIAL_PRODUCTION_RP_ID_HASHES` so plaintext Apple Team IDs never enter Git. CLI (`--app-id`), FFI (`allowed_app_ids`), and WASM allow pinning additional App IDs.
6. **Distinct Trust Root Reporting:**
   - Apple Root + production AAGUID (`"appattest\0\0\0\0\0\0\0"`) + matched `rpIdHash` → `APPLE_SEP_ATTESTED`
   - Apple Root + sandbox AAGUID (`"appattestdevelop"`) + matched `rpIdHash` (under `--allow-test-roots` only) → `APPLE_SEP_DEV_ATTESTED`
   - Deterministic Esper Test App Attest PKI / `ESPER-MOCK` fixtures (under `--allow-test-roots` only) → `SOFTWARE_MOCK_ROOT`
7. **Genuine App Attest on All Physical iPhones:** Both `Debug` and `Release` builds of `EsperCam` attach environment-specific entitlements (`Config/EsperCam.Debug.entitlements` = `development`, `Config/EsperCam.Release.entitlements` = `production`), store verified attestations in separate Keychain slots (`prod` vs. `dev`), and fail closed on physical devices without valid enrollment. Simulator and CI retain explicit `allow_test_roots` fixtures.

---

## Residual Constraints

- Live Apple-issued sandbox (`Debug`) and production (`Release`) attestation objects were verified on physical `iPhone 15` (`iPhone15,4`, `iOS 26+`), while automated CI remains offline with the deterministic ECDSA test PKI; other iPhone hardware revisions and `iOS 17–18` fallback behavior remain to be tested separately.
- Offline verifiers do not query Apple's online fraud/risk receipt metrics (`attStmt.receipt`) or online revocation endpoints.
- Profile 1 enrollment binds `SecureEnclave` keys once per device/environment; cross-capture compromise of an unlocked jailbroken kernel remains outside the threat model.
