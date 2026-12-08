#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Esper v1 — XCFramework Build Script
# Builds esper-ffi for macOS, iOS, and iOS Simulator, generates UniFFI Swift
# bindings, and packages them into EsperCore.xcframework.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROFILE="${1:-release}"
TARGET_DIR="${REPO_ROOT}/target"
OUTPUT_DIR="${REPO_ROOT}/ios/EsperKit/Frameworks"
GENERATED_DIR="${REPO_ROOT}/ios/EsperKit/Sources/EsperCore/Generated"
HEADERS_DIR=""
cleanup() {
    if [ -n "${HEADERS_DIR}" ] && [ -d "${HEADERS_DIR}" ]; then
        rm -rf "${HEADERS_DIR}"
    fi
}
trap cleanup EXIT

echo "==> Building esper-ffi static libraries (profile: ${PROFILE})..."

CARGO_FLAGS=""
if [ "${PROFILE}" = "release" ]; then
    CARGO_FLAGS="--release"
fi

cargo build -p esper-ffi ${CARGO_FLAGS} --target aarch64-apple-darwin
cargo build -p esper-ffi ${CARGO_FLAGS} --target aarch64-apple-ios
cargo build -p esper-ffi ${CARGO_FLAGS} --target aarch64-apple-ios-sim

# Build host cdylib for uniffi-bindgen metadata extraction
cargo build -p esper-ffi ${CARGO_FLAGS}

echo "==> Generating UniFFI Swift bindings & C headers..."
mkdir -p "${GENERATED_DIR}"
TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
HEADERS_DIR="$(mktemp -d "${TMP_BASE:-/tmp}/esper_xcframework_headers.XXXXXX")"

HOST_DYLIB="${TARGET_DIR}/${PROFILE}/libesper_ffi.dylib"
if [ ! -f "${HOST_DYLIB}" ]; then
    # In case of non-standard target path
    HOST_DYLIB="${TARGET_DIR}/aarch64-apple-darwin/${PROFILE}/libesper_ffi.dylib"
fi

cargo run -p esper-ffi --bin uniffi-bindgen generate \
    --no-format \
    --library "${HOST_DYLIB}" \
    --language swift \
    --out-dir "${GENERATED_DIR}"

cp "${GENERATED_DIR}/esper_ffiFFI.h" "${HEADERS_DIR}/"
cp "${REPO_ROOT}/crates/esper-ffi/include/esper_l1_ffi.h" "${HEADERS_DIR}/"
cp "${GENERATED_DIR}/esper_ffiFFI.modulemap" "${HEADERS_DIR}/module.modulemap"
python3 - "${HEADERS_DIR}/module.modulemap" <<'PY'
import sys
p = sys.argv[1]
txt = open(p, "r").read()
if "esper_l1_ffi.h" not in txt:
    txt = txt.replace('header "esper_ffiFFI.h"', 'header "esper_ffiFFI.h"\n    header "esper_l1_ffi.h"')
    with open(p, "w") as f:
        f.write(txt)
PY

echo "==> Packaging into EsperCore.xcframework..."
mkdir -p "${OUTPUT_DIR}"
rm -rf "${OUTPUT_DIR}/EsperCore.xcframework"

xcodebuild -create-xcframework \
    -library "${TARGET_DIR}/aarch64-apple-ios/${PROFILE}/libesper_ffi.a" -headers "${HEADERS_DIR}" \
    -library "${TARGET_DIR}/aarch64-apple-ios-sim/${PROFILE}/libesper_ffi.a" -headers "${HEADERS_DIR}" \
    -library "${TARGET_DIR}/aarch64-apple-darwin/${PROFILE}/libesper_ffi.a" -headers "${HEADERS_DIR}" \
    -output "${OUTPUT_DIR}/EsperCore.xcframework"

echo "==> XCFramework successfully built at: ${OUTPUT_DIR}/EsperCore.xcframework"
