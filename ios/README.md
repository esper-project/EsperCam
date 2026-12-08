# EsperCam iOS Workspace

This directory contains the Apple platform Swift package and Xcode projects (`Esper.xcworkspace`):

* **`EsperKit/`**: SwiftPM library (`iOS 17.0+` / `macOS 14.0+`) wrapping the Rust FFI (`EsperCore`), AVFoundation/MultiCam/TrueDepth capture (`EsperCapture`), IMU motion capture (`EsperSensors`), Secure Enclave & App Attest (`EsperSecurity`), sidecar storage (`EsperStorage`), and media redaction (`EsperEditing`).
* **`EsperCam/`**: SwiftUI camera capture, gallery, selective redaction, and local verification app (`iOS 17.0+`).
* **`EsperLab/`**: Calibration and raw sensor bundle capture app for offline telemetry evaluation in `tools/lab/`.

---

## 1. Prerequisites

* macOS 26+ with Xcode 26+ (required for the iOS 26 `CryptoKit.MLDSA65` / `SecureEnclave.MLDSA65` SDK symbols)
* Rust 1.88+ with Apple cross-compilation targets installed:
  ```bash
  rustup target add aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim
  ```

---

## 2. Build `EsperCore.xcframework`

`ios/EsperKit/Frameworks/EsperCore.xcframework` is gitignored. Build it from the **repository root** before running Swift tests or opening Xcode:

```bash
./scripts/build-xcframework.sh release
```

This script cross-compiles `crates/esper-ffi` for macOS, iOS device, and iOS Simulator, regenerates the UniFFI Swift/C bindings in `ios/EsperKit/Sources/EsperCore/Generated/`, and packages `EsperCore.xcframework`.

---

## 3. Run Swift Package Tests

```bash
swift test --package-path ios/EsperKit
```

---

## 4. Run on a Physical iPhone

1. For `EsperCam`, open `ios/Esper.xcworkspace` in Xcode. For `EsperLab` (calibration & raw sensor bundle capture), open `ios/EsperLab/EsperLab.xcodeproj`.
2. Select the `EsperCam` (or `EsperLab`) target under **Signing & Capabilities**.
3. Choose your own Apple Development Team and adjust `PRODUCT_BUNDLE_IDENTIFIER` if needed.
4. Build and run on a physical iPhone (`iOS 17.0+`).

> **Note on Physical-Device App Attest Enrollment (`0.1.0`):** `EsperHardwareSigner.enrollWithAppAttest()` requires Apple's `App Attest` capability (a paid Apple Developer Program membership) and is not yet wired into the `EsperCam` app UI. On a physical iPhone without prior App Attest enrollment, `EsperCam` signs with Secure Enclave keys (`testMode: false`) and attaches an empty certificate envelope that `esper-verify` rejects fail-closed even in Debug builds. iOS Simulator builds use `testMode: true` (`SOFTWARE_MOCK_ROOT`) with `allowDevTestRoots = true` in Debug for local end-to-end testing.

### Runtime Post-Quantum Key Selection (`ADR-013`)

* **iOS 26+ with compatible Secure Enclave:** Automatically uses Suite `0x0002` (`SecureEnclave.P256` + `SecureEnclave.MLDSA65`).
* **iOS 26+ Simulator / unsupported Secure Enclave:** Falls back to Suite `0x0001` (`SecureEnclave.P256` + `CryptoKit.MLDSA65` stored in Keychain `ThisDeviceOnly`).
* **iOS 17–18:** Uses Suite `0x0001` (`SecureEnclave.P256` + pure-Rust `ml-dsa` 32-byte zeroized seed stored in Keychain `ThisDeviceOnly`).
