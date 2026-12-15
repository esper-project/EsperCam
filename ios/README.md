# EsperCam iOS Workspace

This directory contains the Apple platform Swift package and Xcode projects (`Esper.xcworkspace`):

* **`EsperKit/`**: SwiftPM library (`iOS 17.0+` / `macOS 14.0+`) wrapping the Rust FFI (`EsperCore`), AVFoundation/MultiCam/TrueDepth capture (`EsperCapture`), IMU motion capture (`EsperSensors`), Secure Enclave & App Attest (`EsperSecurity`), sidecar storage (`EsperStorage`), and JPEG photo redaction (`EsperEditing`, with video redaction deferred as a future placeholder).
* **`EsperCam/`**: SwiftUI photo/video capture, gallery, lossless photo redaction/cropping, and local verification app (`iOS 17.0+`).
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
2. To keep your Apple Development Team out of Git, create `ios/EsperCam/Config/LocalSigning.xcconfig` (gitignored and included automatically by `ios/EsperCam/Config/Signing.xcconfig`):
   ```xcconfig
   DEVELOPMENT_TEAM = <YOUR_TEAM_ID>
   ```
   Or select your team in Xcode under **Signing & Capabilities** without committing personal Team IDs to `project.pbxproj`. Adjust `PRODUCT_BUNDLE_IDENTIFIER` if needed.
3. Build and run on a physical iPhone (`iOS 17.0+`).

> **Note on Physical-Device App Attest Enrollment (`0.1.0`):** `EsperHardwareSigner.enrollWithAppAttest()` requires Apple's `App Attest` capability (a paid Apple Developer Program membership) and is not yet wired into the `EsperCam` app UI. `Debug` builds (physical device and iOS Simulator) use `testMode: true` (`SOFTWARE_MOCK_ROOT`) with `allowDevTestRoots = true` so you can test locally with a free Apple Personal Team. `Release` physical-device builds use `testMode: false` and attach an empty certificate envelope that `esper-verify` rejects fail-closed without prior App Attest enrollment.

### Runtime Post-Quantum Key Selection (`ADR-013`)

* **iOS 26+ with compatible Secure Enclave:** Automatically uses Suite `0x0002` (`SecureEnclave.P256` + `SecureEnclave.MLDSA65`).
* **iOS 26+ Simulator / unsupported Secure Enclave:** Falls back to Suite `0x0001` (`SecureEnclave.P256` + `CryptoKit.MLDSA65` stored in Keychain `ThisDeviceOnly`).
* **iOS 17–18:** Uses Suite `0x0001` (`SecureEnclave.P256` + pure-Rust `ml-dsa` 32-byte zeroized seed stored in Keychain `ThisDeviceOnly`).
