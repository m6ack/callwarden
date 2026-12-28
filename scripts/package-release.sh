#!/usr/bin/env bash
# Package a local CallWarden release archive and SHA256SUMS.txt.
#
# Usage:
#   scripts/package-release.sh [--tag vX.Y.Z] [--out dist]
#
# Produces:
#   <out>/callwarden-<tag>-<target>.tar.gz
#   <out>/SHA256SUMS.txt
#
# Layout inside the archive:
#   bin/warden
#   bin/callwarden-gateway
#   lib/libcallwarden_ffi.{dylib,so}
#   policies/personal-assistant-v1.json
#   policies/example-registry.json
#   LICENSE
#   README.md
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/package-release.sh [options]

Options:
  --tag <vX.Y.Z>   Release tag used in the archive name (default: v<binary version>)
  --out <dir>      Output directory (default: dist)
  -h, --help       Show this help

Builds the release binaries on demand and writes a deterministic archive plus
SHA256SUMS.txt containing its SHA-256 checksum.
EOF
}

TAG=""
OUT_DIR="dist"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --tag)
            [ "$#" -ge 2 ] || { echo "error: --tag requires a value" >&2; exit 2; }
            TAG="$2"; shift 2 ;;
        --out)
            [ "$#" -ge 2 ] || { echo "error: --out requires a value" >&2; exit 2; }
            OUT_DIR="$2"; shift 2 ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2 ;;
    esac
done

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
    Darwin)
        case "$ARCH" in
            arm64) TARGET="aarch64-apple-darwin"; LIB_NAME="libcallwarden_ffi.dylib" ;;
            *) echo "error: unsupported macOS architecture: $ARCH (supported: arm64)" >&2; exit 1 ;;
        esac
        ;;
    Linux)
        case "$ARCH" in
            x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
            aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
            *) echo "error: unsupported Linux architecture: $ARCH" >&2; exit 1 ;;
        esac
        LIB_NAME="libcallwarden_ffi.so"
        ;;
    *)
        echo "error: unsupported OS: $OS (use the release workflow for Windows packaging)" >&2
        exit 1
        ;;
esac

BUILD_DIR="target/release"
if [ -d "target/${TARGET}/release" ] && [ -x "target/${TARGET}/release/warden" ]; then
    BUILD_DIR="target/${TARGET}/release"
fi

if [ ! -x "${BUILD_DIR}/warden" ] || [ ! -x "${BUILD_DIR}/callwarden-gateway" ] || [ ! -f "${BUILD_DIR}/${LIB_NAME}" ]; then
    echo "[package] building release binaries for ${TARGET}..."
    cargo build --release --target "${TARGET}" -p callwarden-cli -p callwarden-gateway -p callwarden-ffi
    BUILD_DIR="target/${TARGET}/release"
fi

if [ -z "$TAG" ]; then
    VERSION="$("${BUILD_DIR}/warden" --version | awk '{print $2}')"
    TAG="v${VERSION}"
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
ARCHIVE_NAME="callwarden-${TAG}-${TARGET}.tar.gz"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/cw-pkg-stage.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/bin" "$STAGE/lib" "$STAGE/policies"
cp "${BUILD_DIR}/warden" "$STAGE/bin/warden"
cp "${BUILD_DIR}/callwarden-gateway" "$STAGE/bin/callwarden-gateway"
cp "${BUILD_DIR}/${LIB_NAME}" "$STAGE/lib/${LIB_NAME}"
cp "policies/personal-assistant-v1.json" "$STAGE/policies/personal-assistant-v1.json"
cp "policies/personal-assistant-registry.example.json" "$STAGE/policies/example-registry.json"
cp "LICENSE" "$STAGE/LICENSE"
cp "README.md" "$STAGE/README.md"

chmod 755 "$STAGE/bin/warden" "$STAGE/bin/callwarden-gateway"
chmod 644 "$STAGE/lib/${LIB_NAME}" "$STAGE/policies/personal-assistant-v1.json" \
    "$STAGE/policies/example-registry.json" "$STAGE/LICENSE" "$STAGE/README.md"

tar -czf "${OUT_DIR}/${ARCHIVE_NAME}" -C "$STAGE" bin lib policies LICENSE README.md

if command -v sha256sum >/dev/null 2>&1; then
    HASH="$(sha256sum "${OUT_DIR}/${ARCHIVE_NAME}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
    HASH="$(shasum -a 256 "${OUT_DIR}/${ARCHIVE_NAME}" | awk '{print $1}')"
else
    echo "error: neither sha256sum nor shasum is available" >&2
    exit 1
fi

# Merge with existing checksum entries so packaging several targets into the
# same output directory keeps one complete SHA256SUMS.txt.
CHECKSUMS="${OUT_DIR}/SHA256SUMS.txt"
TMP_SUMS="${CHECKSUMS}.tmp"
if [ -f "$CHECKSUMS" ]; then
    grep -v "  ${ARCHIVE_NAME}\$" "$CHECKSUMS" > "$TMP_SUMS" || true
else
    : > "$TMP_SUMS"
fi
printf '%s  %s\n' "$HASH" "$ARCHIVE_NAME" >> "$TMP_SUMS"
sort -k2 "$TMP_SUMS" > "$CHECKSUMS"
rm -f "$TMP_SUMS"

echo "[package] wrote ${OUT_DIR}/${ARCHIVE_NAME}"
echo "[package] wrote ${CHECKSUMS}"
