# EsperCam iOS Workspace

This directory contains the Apple platform Swift package and Xcode projects (`Esper.xcworkspace`):

* **`EsperKit/`**: SwiftPM library (`iOS 17.0+` / `macOS 14.0+`) wrapping the Rust FFI (`EsperCore`), AVFoundation/MultiCam/TrueDepth capture (`EsperCapture`), IMU motion capture (`EsperSensors`), Secure Enclave & App Attest (`EsperSecurity`), sidecar storage (`EsperStorage`), and JPEG photo redaction (`EsperEditing`, with video redaction deferred as a future placeholder).
* **`EsperCam/`**: SwiftUI iPhone capture app (`iOS 17.0+`) with live 3D scene guidance, lossless Esper Photos album saving, Apple Photos edit detection (`Edited` / `Esper Original` toggle), inline lossless JPEG photo redaction, plain-English and researcher seal details, smart `.zip` sharing, and Files / Open-In local verification.
* **`EsperLab/`**: Calibration and raw sensor bundle capture app for offline telemetry evaluation in `tools/lab/`.

---

## Install via TestFlight

To try `EsperCam` on an iPhone (`iOS 17.0+`) without building from source in Xcode, join the public TestFlight beta:

* <https://testflight.apple.com/join/eckFAXVz>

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
2. To keep your Apple Development Team out of Git, create `ios/EsperCam/Config/LocalSigning.xcconfig` (gitignored and included automatically by `ios/EsperCam/Config/Signing.xcconfig`):
   ```xcconfig
   DEVELOPMENT_TEAM = <YOUR_TEAM_ID>
   ```
   Or select your team in Xcode under **Signing & Capabilities** without committing personal Team IDs to `project.pbxproj`. Adjust `PRODUCT_BUNDLE_IDENTIFIER` if needed.
3. Build and run on a physical iPhone (`iOS 17.0+`).

> **Physical-Device App Attest (`ADR-014`):** Both `Debug` (`Config/EsperCam.Debug.entitlements`, `development` environment) and `Release` (`Config/EsperCam.Release.entitlements`, `production` environment) builds on physical iPhones use genuine Secure Enclave keys and genuine Apple App Attest enrollment (`DCAppAttestService`), storing verified attestations in separate Keychain slots (`prod` vs. `dev`). The iOS Simulator continues to use `testMode: true` (`SOFTWARE_MOCK_ROOT`) for local UI/pipeline testing. To deploy on a physical iPhone, enable the **App Attest** capability on your explicit App ID and set `DEVELOPMENT_TEAM` in gitignored `ios/EsperCam/Config/LocalSigning.xcconfig`.

### Runtime Post-Quantum Key Selection (`ADR-013`)

* **iOS 26+ with compatible Secure Enclave:** Automatically uses Suite `0x0002` (`SecureEnclave.P256` + `SecureEnclave.MLDSA65`).
* **iOS 26+ Simulator / unsupported Secure Enclave:** Falls back to Suite `0x0001` (`SecureEnclave.P256` + `CryptoKit.MLDSA65` stored in Keychain `ThisDeviceOnly`).
* **iOS 17–18:** Uses Suite `0x0001` (`SecureEnclave.P256` + pure-Rust `ml-dsa` 32-byte zeroized seed stored in Keychain `ThisDeviceOnly`).
