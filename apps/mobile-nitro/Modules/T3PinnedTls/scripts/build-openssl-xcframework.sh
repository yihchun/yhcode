#!/usr/bin/env bash
# Builds a static OpenSSL 3.5.x XCFramework (iOS arm64 + iOS Simulator arm64)
# for Modules/T3PinnedTls on an Apple Silicon Mac with Xcode installed.
#
# Output: Modules/T3PinnedTls/Vendor/OpenSSL.xcframework
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
VENDOR_DIR="${MODULE_DIR}/Vendor"
OUT_XCFRAMEWORK="${VENDOR_DIR}/OpenSSL.xcframework"

OPENSSL_VERSION="${OPENSSL_VERSION:-3.5.10}"
OPENSSL_SHA256="${OPENSSL_SHA256:-809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03}"
IOS_MIN_VERSION="${IOS_MIN_VERSION:-17.0}"
TARBALL_URL="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: build-openssl-xcframework.sh must be run on macOS with Xcode." >&2
  exit 1
fi

if [[ -d "${OUT_XCFRAMEWORK}" && "${FORCE_REBUILD:-0}" != "1" ]]; then
  echo "OpenSSL.xcframework already exists at ${OUT_XCFRAMEWORK} (set FORCE_REBUILD=1 to rebuild)."
  exit 0
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

TARBALL="${WORK_DIR}/openssl-${OPENSSL_VERSION}.tar.gz"
echo "Downloading OpenSSL ${OPENSSL_VERSION}..."
curl -fSL --retry 3 -o "${TARBALL}" "${TARBALL_URL}"

ACTUAL_SHA256="$(shasum -a 256 "${TARBALL}" | awk '{print $1}')"
if [[ "${ACTUAL_SHA256}" != "${OPENSSL_SHA256}" ]]; then
  echo "error: SHA-256 mismatch for openssl-${OPENSSL_VERSION}.tar.gz" >&2
  echo "  expected: ${OPENSSL_SHA256}" >&2
  echo "  actual:   ${ACTUAL_SHA256}" >&2
  exit 1
fi

JOBS="$(sysctl -n hw.ncpu)"
COMMON_CONFIG_FLAGS=(
  no-shared
  no-tests
  no-apps
  no-docs
  no-legacy
  no-deprecated
  no-ui-console
  no-engine
  no-async
  no-comp
  no-dso
  no-srp
  no-tls1
  no-tls1_1
  no-tls1_2
  no-dtls
  no-ssl3
)

build_slice() {
  local slice_name="$1"
  local openssl_target="$2"
  local sdk_name="$3"
  local min_flag="$4"

  local src_dir="${WORK_DIR}/src-${slice_name}"
  local prefix_dir="${WORK_DIR}/out-${slice_name}"
  mkdir -p "${src_dir}" "${prefix_dir}"
  tar -xzf "${TARBALL}" -C "${src_dir}" --strip-components=1

  local sdk_path
  sdk_path="$(xcrun --sdk "${sdk_name}" --show-sdk-path)"

  echo "Building OpenSSL ${OPENSSL_VERSION} for ${slice_name} (${sdk_name})..."
  (
    cd "${src_dir}"
    export CROSS_TOP="$(dirname "$(dirname "${sdk_path}")")"
    export CROSS_SDK="$(basename "${sdk_path}")"
    export CC="xcrun --sdk ${sdk_name} clang"
    ./Configure "${openssl_target}" \
      "${COMMON_CONFIG_FLAGS[@]}" \
      --prefix="${prefix_dir}" \
      --openssldir="${prefix_dir}/ssl" \
      "${min_flag}"
    make -j"${JOBS}" build_libs
    make install_dev
  )

  # Combine libssl.a and libcrypto.a into a single static archive for SwiftPM binaryTarget.
  libtool -static -o "${prefix_dir}/lib/libopenssl.a" \
    "${prefix_dir}/lib/libssl.a" \
    "${prefix_dir}/lib/libcrypto.a"

  # Keep module.modulemap inside include/openssl/ so ProcessXCFramework does not collide
  # with ghostty-vt.xcframework's top-level include/module.modulemap in BuildProductsPath.
  cat > "${prefix_dir}/include/openssl/module.modulemap" <<'EOF'
module OpenSSL [system] {
  header "ssl.h"
  header "err.h"
  header "evp.h"
  header "x509.h"
  header "crypto.h"
  export *
}
EOF
}

build_slice "ios-arm64" "ios64-xcrun" "iphoneos" "-mios-version-min=${IOS_MIN_VERSION}"
build_slice "ios-arm64-simulator" "iossimulator-arm64-xcrun" "iphonesimulator" "-mios-simulator-version-min=${IOS_MIN_VERSION}"

mkdir -p "${VENDOR_DIR}"
rm -rf "${OUT_XCFRAMEWORK}"
xcodebuild -create-xcframework \
  -library "${WORK_DIR}/out-ios-arm64/lib/libopenssl.a" \
  -headers "${WORK_DIR}/out-ios-arm64/include" \
  -library "${WORK_DIR}/out-ios-arm64-simulator/lib/libopenssl.a" \
  -headers "${WORK_DIR}/out-ios-arm64-simulator/include" \
  -output "${OUT_XCFRAMEWORK}"

echo "Built ${OUT_XCFRAMEWORK} successfully."
