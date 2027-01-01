#!/usr/bin/env bash
# Package a local NanoWarden release archive and SHA256SUMS.txt.
#
# Usage:
#   scripts/package-release.sh [--tag vX.Y.Z] [--out dist]
#
# Produces:
#   <out>/nanowarden-<tag>-<target>.tar.gz            (core package, unchanged)
#   <out>/nanowarden-dashboard-<tag>-<target>.tar.gz  (optional standalone dashboard)
#   <out>/SHA256SUMS.txt                              (both archives)
#
# Layout inside the core archive:
#   bin/warden
#   bin/nanowarden-gateway
#   lib/libnanowarden_ffi.{dylib,so}
#   policies/personal-assistant-v1.json
#   policies/example-registry.json
#   policies/openclaw-registry.example.json
#   share/nanowarden/probes/openclaw/   (OpenClaw plugin, offline install)
#   LICENSE
#   README.md
#
# Layout inside the optional dashboard archive:
#   bin/nanowarden-dashboard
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

Builds the release binaries on demand and writes deterministic archives plus
SHA256SUMS.txt containing both SHA-256 checksums. The optional dashboard archive
is separate so the core package stays unchanged and is never bloated by it.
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
            arm64) TARGET="aarch64-apple-darwin"; LIB_NAME="libnanowarden_ffi.dylib" ;;
            *) echo "error: unsupported macOS architecture: $ARCH (supported: arm64)" >&2; exit 1 ;;
        esac
        ;;
    Linux)
        case "$ARCH" in
            x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
            aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
            *) echo "error: unsupported Linux architecture: $ARCH" >&2; exit 1 ;;
        esac
        LIB_NAME="libnanowarden_ffi.so"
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

if [ ! -x "${BUILD_DIR}/warden" ] || [ ! -x "${BUILD_DIR}/nanowarden-gateway" ] || [ ! -f "${BUILD_DIR}/${LIB_NAME}" ] || [ ! -x "${BUILD_DIR}/nanowarden-dashboard" ]; then
    echo "[package] building release binaries for ${TARGET}..."
    cargo build --release --target "${TARGET}" -p nanowarden-cli -p nanowarden-gateway -p nanowarden-ffi -p nanowarden-dashboard
    BUILD_DIR="target/${TARGET}/release"
fi

if [ -z "$TAG" ]; then
    VERSION="$("${BUILD_DIR}/warden" --version | awk '{print $2}')"
    TAG="v${VERSION}"
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
ARCHIVE_NAME="nanowarden-${TAG}-${TARGET}.tar.gz"
DASHBOARD_ARCHIVE_NAME="nanowarden-dashboard-${TAG}-${TARGET}.tar.gz"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/cw-pkg-stage.XXXXXX")"
DASHBOARD_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/cw-dashboard-stage.XXXXXX")"
trap 'rm -rf "$STAGE" "$DASHBOARD_STAGE"' EXIT

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "error: neither sha256sum nor shasum is available" >&2
        exit 1
    fi
}

merge_checksum() {
    archive_name="$1"
    hash="$2"
    checksums="$3"
    tmp_sums="${checksums}.tmp"
    if [ -f "$checksums" ]; then
        grep -v "  ${archive_name}\$" "$checksums" > "$tmp_sums" || true
    else
        : > "$tmp_sums"
    fi
    printf '%s  %s\n' "$hash" "$archive_name" >> "$tmp_sums"
    sort -k2 "$tmp_sums" > "$checksums"
    rm -f "$tmp_sums"
}

mkdir -p "$STAGE/bin" "$STAGE/lib" "$STAGE/policies" "$STAGE/share/nanowarden/probes/openclaw"
cp "${BUILD_DIR}/warden" "$STAGE/bin/warden"
cp "${BUILD_DIR}/nanowarden-gateway" "$STAGE/bin/nanowarden-gateway"
cp "${BUILD_DIR}/${LIB_NAME}" "$STAGE/lib/${LIB_NAME}"
cp "policies/personal-assistant-v1.json" "$STAGE/policies/personal-assistant-v1.json"
cp "policies/personal-assistant-registry.example.json" "$STAGE/policies/example-registry.json"
cp "policies/openclaw-registry.example.json" "$STAGE/policies/openclaw-registry.example.json"
cp "LICENSE" "$STAGE/LICENSE"
cp "README.md" "$STAGE/README.md"

# Ship the OpenClaw plugin inside the release archive so `warden openclaw
# install` works fully offline — no `git clone` of this repository.
for probe_file in openclaw.plugin.json package.json plugin.mjs core.mjs index.mjs integrity.mjs index.d.ts; do
    if [ -f "probes/openclaw/${probe_file}" ]; then
        cp "probes/openclaw/${probe_file}" "$STAGE/share/nanowarden/probes/openclaw/${probe_file}"
    else
        echo "error: probe file missing: probes/openclaw/${probe_file}" >&2
        exit 1
    fi
done

chmod 755 "$STAGE/bin/warden" "$STAGE/bin/nanowarden-gateway"
chmod 644 "$STAGE/lib/${LIB_NAME}" "$STAGE/policies/personal-assistant-v1.json" \
    "$STAGE/policies/example-registry.json" "$STAGE/policies/openclaw-registry.example.json" \
    "$STAGE"/share/nanowarden/probes/openclaw/* \
    "$STAGE/LICENSE" "$STAGE/README.md"

tar -czf "${OUT_DIR}/${ARCHIVE_NAME}" -C "$STAGE" bin lib policies share LICENSE README.md

# Optional standalone dashboard archive (never part of the core archive).
mkdir -p "$DASHBOARD_STAGE/bin"
cp "${BUILD_DIR}/nanowarden-dashboard" "$DASHBOARD_STAGE/bin/nanowarden-dashboard"
cp "LICENSE" "$DASHBOARD_STAGE/LICENSE"
cp "README.md" "$DASHBOARD_STAGE/README.md"
chmod 755 "$DASHBOARD_STAGE/bin/nanowarden-dashboard"
chmod 644 "$DASHBOARD_STAGE/LICENSE" "$DASHBOARD_STAGE/README.md"
tar -czf "${OUT_DIR}/${DASHBOARD_ARCHIVE_NAME}" -C "$DASHBOARD_STAGE" bin LICENSE README.md

CHECKSUMS="${OUT_DIR}/SHA256SUMS.txt"
merge_checksum "$ARCHIVE_NAME" "$(sha256_of "${OUT_DIR}/${ARCHIVE_NAME}")" "$CHECKSUMS"
merge_checksum "$DASHBOARD_ARCHIVE_NAME" "$(sha256_of "${OUT_DIR}/${DASHBOARD_ARCHIVE_NAME}")" "$CHECKSUMS"

echo "[package] wrote ${OUT_DIR}/${ARCHIVE_NAME}"
echo "[package] wrote ${OUT_DIR}/${DASHBOARD_ARCHIVE_NAME}"
echo "[package] wrote ${CHECKSUMS}"
