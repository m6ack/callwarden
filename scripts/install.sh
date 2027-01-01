#!/bin/sh
# NanoWarden zero-dependency installer for macOS (arm64) and Linux (x86_64/arm64).
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.sh | sh
#   scripts/install.sh --version v1.0.0 --prefix "$HOME/.local"
#   scripts/install.sh --version v1.3.0 --with-dashboard [--prefix "$HOME/.local"]
#   scripts/install.sh --from-local dist/nanowarden-v1.0.0-....tar.gz \
#                      --checksums dist/SHA256SUMS.txt --prefix /tmp/cw-install
#   scripts/install.sh --from-local dist/nanowarden-v1.3.0-<target>.tar.gz \
#                      --with-dashboard --from-local-dashboard \
#                      dist/nanowarden-dashboard-v1.3.0-<target>.tar.gz \
#                      --checksums dist/SHA256SUMS.txt --prefix /tmp/cw-install
#
# The optional dashboard is NEVER installed by default: pass --with-dashboard
# to additionally verify and install nanowarden-dashboard from its own archive.
#
# SHA-256 verification is mandatory: a missing entry or a single tampered byte
# aborts installation with a non-zero exit code before anything is installed.
set -eu

REPO_SLUG="m6ack/nanowarden"
VERSION=""
PREFIX="${HOME:-/tmp}/.local"
FROM_LOCAL=""
CHECKSUMS=""
DRY_RUN=0
WITH_DASHBOARD=0
FROM_LOCAL_DASHBOARD=""

usage() {
    cat <<'EOF'
Usage: scripts/install.sh [options]

Options:
  --version <vX.Y.Z>        Release tag to install (default: latest GitHub release)
  --prefix <dir>            Install prefix (default: ~/.local)
  --from-local <tarball>    Install from a local release archive (offline)
  --checksums <file>        SHA256SUMS.txt for --from-local
  --with-dashboard          Also verify and install the optional standalone
                            nanowarden-dashboard binary (default: omitted)
  --from-local-dashboard <tarball>
                            Local dashboard archive for --with-dashboard (offline);
                            defaults to the sibling nanowarden-dashboard-*.tar.gz
  --dry-run                 Print the plan without downloading or writing files
  -h, --help                Show this help
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || { echo "error: --version requires a value" >&2; exit 2; }
            VERSION="$2"; shift 2 ;;
        --prefix)
            [ "$#" -ge 2 ] || { echo "error: --prefix requires a value" >&2; exit 2; }
            PREFIX="$2"; shift 2 ;;
        --from-local)
            [ "$#" -ge 2 ] || { echo "error: --from-local requires a path" >&2; exit 2; }
            FROM_LOCAL="$2"; shift 2 ;;
        --checksums)
            [ "$#" -ge 2 ] || { echo "error: --checksums requires a path" >&2; exit 2; }
            CHECKSUMS="$2"; shift 2 ;;
        --with-dashboard)
            WITH_DASHBOARD=1; shift ;;
        --from-local-dashboard)
            [ "$#" -ge 2 ] || { echo "error: --from-local-dashboard requires a path" >&2; exit 2; }
            FROM_LOCAL_DASHBOARD="$2"; shift 2 ;;
        --dry-run)
            DRY_RUN=1; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2 ;;
    esac
done

if [ -n "$FROM_LOCAL_DASHBOARD" ] && [ "$WITH_DASHBOARD" -ne 1 ]; then
    echo "error: --from-local-dashboard requires --with-dashboard" >&2
    exit 2
fi

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
    Darwin)
        case "$ARCH" in
            arm64) TARGET="aarch64-apple-darwin" ;;
            *)
                echo "error: unsupported macOS architecture: $ARCH (prebuilt: arm64; build from source: https://github.com/${REPO_SLUG}#30-second-quickstart)" >&2
                exit 1 ;;
        esac ;;
    Linux)
        case "$ARCH" in
            x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
            aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
            *)
                echo "error: unsupported Linux architecture: $ARCH (prebuilt: x86_64, aarch64; build from source: https://github.com/${REPO_SLUG}#30-second-quickstart)" >&2
                exit 1 ;;
        esac ;;
    *)
        echo "error: unsupported platform: $OS ${ARCH} (prebuilt: macOS arm64, Linux x86_64/aarch64; Windows: use scripts/install.ps1; source build: https://github.com/${REPO_SLUG})" >&2
        exit 1 ;;
esac

if [ -n "$FROM_LOCAL" ]; then
    if [ -z "$CHECKSUMS" ]; then
        SIBLING="$(dirname "$FROM_LOCAL")/SHA256SUMS.txt"
        if [ -f "$SIBLING" ]; then
            CHECKSUMS="$SIBLING"
        else
            echo "error: --from-local requires --checksums <SHA256SUMS.txt> (mandatory SHA-256 check)" >&2
            exit 2
        fi
    fi
    [ -f "$FROM_LOCAL" ] || { echo "error: local archive not found: $FROM_LOCAL" >&2; exit 1; }
    [ -f "$CHECKSUMS" ] || { echo "error: checksums file not found: $CHECKSUMS" >&2; exit 1; }
    ASSET="$(basename "$FROM_LOCAL")"
    if [ "$WITH_DASHBOARD" -eq 1 ]; then
        if [ -n "$FROM_LOCAL_DASHBOARD" ]; then
            [ -f "$FROM_LOCAL_DASHBOARD" ] || { echo "error: local dashboard archive not found: $FROM_LOCAL_DASHBOARD" >&2; exit 1; }
            DASHBOARD_ARCHIVE="$FROM_LOCAL_DASHBOARD"
        else
            case "$ASSET" in
                nanowarden-*)
                    DASHBOARD_ARCHIVE="$(dirname "$FROM_LOCAL")/nanowarden-dashboard-${ASSET#nanowarden-}" ;;
                *)
                    echo "error: cannot derive dashboard archive name from $ASSET; pass --from-local-dashboard <archive>" >&2; exit 2 ;;
            esac
            [ -f "$DASHBOARD_ARCHIVE" ] || { echo "error: local dashboard archive not found: $DASHBOARD_ARCHIVE (pass --from-local-dashboard)" >&2; exit 1; }
        fi
    fi
elif [ -n "$VERSION" ]; then
    case "$VERSION" in
        v*) ;;
        *) VERSION="v${VERSION}" ;;
    esac
    ASSET="nanowarden-${VERSION}-${TARGET}.tar.gz"
else
    ASSET="nanowarden-<latest>-${TARGET}.tar.gz"
fi

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] platform:   ${OS} ${ARCH} (${TARGET})"
    if [ -n "$FROM_LOCAL" ]; then
        echo "[dry-run] archive:    ${FROM_LOCAL}"
        echo "[dry-run] checksums:  ${CHECKSUMS}"
    else
        if [ -n "$VERSION" ]; then
            echo "[dry-run] version:    ${VERSION}"
        else
            echo "[dry-run] version:    latest GitHub release"
        fi
        echo "[dry-run] url:        https://github.com/${REPO_SLUG}/releases/download/${VERSION:-latest}/${ASSET}"
        echo "[dry-run] checksums:  SHA256SUMS.txt from the same release"
    fi
    echo "[dry-run] install to: ${PREFIX}/bin and ${PREFIX}/lib"
    if [ "$WITH_DASHBOARD" -eq 1 ]; then
        if [ -n "$FROM_LOCAL_DASHBOARD" ]; then
            echo "[dry-run] dashboard:  ${FROM_LOCAL_DASHBOARD} (verify SHA-256, install bin/nanowarden-dashboard)"
        else
            echo "[dry-run] dashboard:  optional archive nanowarden-dashboard-<tag>-${TARGET}.tar.gz (verify SHA-256, install bin/nanowarden-dashboard)"
        fi
    fi
    echo "[dry-run] would verify SHA-256 before installing"
    exit 0
fi

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || { echo "error: required command not found: $1" >&2; exit 1; }
}
need_cmd curl
need_cmd tar

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cw-install.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

if [ -n "$FROM_LOCAL" ]; then
    ARCHIVE="$FROM_LOCAL"
    SUMS="$CHECKSUMS"
else
    need_cmd uname
    if [ -z "$VERSION" ]; then
        LATEST_URL="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO_SLUG}/releases/latest")" || {
            echo "error: failed to resolve the latest release; pass --version vX.Y.Z" >&2; exit 1; }
        VERSION="${LATEST_URL##*/}"
        case "$VERSION" in
            v*) ;;
            *) echo "error: could not determine latest release tag; pass --version vX.Y.Z" >&2; exit 1 ;;
        esac
        ASSET="nanowarden-${VERSION}-${TARGET}.tar.gz"
    fi
    BASE_URL="https://github.com/${REPO_SLUG}/releases/download/${VERSION}"
    ARCHIVE="${TMP_DIR}/${ASSET}"
    SUMS="${TMP_DIR}/SHA256SUMS.txt"
    echo "[install] downloading ${ASSET} (${VERSION})..."
    curl -fsSL "${BASE_URL}/${ASSET}" -o "$ARCHIVE" || { echo "error: download failed: ${BASE_URL}/${ASSET}" >&2; exit 1; }
    curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "$SUMS" || { echo "error: checksum download failed: ${BASE_URL}/SHA256SUMS.txt" >&2; exit 1; }
    if [ "$WITH_DASHBOARD" -eq 1 ]; then
        DASHBOARD_ASSET="nanowarden-dashboard-${VERSION}-${TARGET}.tar.gz"
        EXISTS="$(awk -v f="$DASHBOARD_ASSET" '{name=$2; sub(/^\*/,"",name); if (name==f) {found=1}} END {print found+0}' "$SUMS")"
        if [ "$EXISTS" != "1" ]; then
            echo "error: release ${VERSION} does not ship ${DASHBOARD_ASSET} (entry missing from SHA256SUMS.txt)" >&2
            exit 1
        fi
        DASHBOARD_ARCHIVE="${TMP_DIR}/${DASHBOARD_ASSET}"
        echo "[install] downloading ${DASHBOARD_ASSET} (${VERSION})..."
        curl -fsSL "${BASE_URL}/${DASHBOARD_ASSET}" -o "$DASHBOARD_ARCHIVE" || { echo "error: dashboard download failed: ${BASE_URL}/${DASHBOARD_ASSET}" >&2; exit 1; }
    fi
fi

verify_archive() {
    archive_path="$1"
    archive_name="$2"
    expected="$(awk -v f="$archive_name" '{name=$2; sub(/^\*/,"",name); if (name==f) {print tolower($1); exit}}' "$SUMS")"
    if [ -z "$expected" ]; then
        echo "error: no SHA-256 entry for ${archive_name} in ${SUMS}" >&2
        exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive_path" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive_path" | awk '{print $1}')"
    else
        echo "error: neither sha256sum nor shasum is available for mandatory verification" >&2
        exit 1
    fi
    actual="$(printf '%s' "$actual" | tr 'A-Z' 'a-z')"
    if [ "$actual" != "$expected" ]; then
        echo "error: SHA-256 verification FAILED for ${archive_name}" >&2
        echo "  expected: ${expected}" >&2
        echo "  actual:   ${actual}" >&2
        echo "Refusing to install an unverified or tampered artifact." >&2
        exit 1
    fi
    echo "[install] SHA-256 verified: ${actual}"
}

ASSET="$(basename "$ARCHIVE")"
verify_archive "$ARCHIVE" "$ASSET"
if [ "$WITH_DASHBOARD" -eq 1 ]; then
    DASHBOARD_ARCHIVE_NAME="$(basename "$DASHBOARD_ARCHIVE")"
    verify_archive "$DASHBOARD_ARCHIVE" "$DASHBOARD_ARCHIVE_NAME"
fi

EXTRACT="${TMP_DIR}/extract"
mkdir -p "$EXTRACT"
tar -xzf "$ARCHIVE" -C "$EXTRACT"
[ -x "${EXTRACT}/bin/warden" ] || { echo "error: archive missing bin/warden" >&2; exit 1; }
[ -x "${EXTRACT}/bin/nanowarden-gateway" ] || { echo "error: archive missing bin/nanowarden-gateway" >&2; exit 1; }
[ -f "${EXTRACT}/lib/libnanowarden_ffi.dylib" ] || [ -f "${EXTRACT}/lib/libnanowarden_ffi.so" ] || {
    echo "error: archive missing lib/libnanowarden_ffi.{dylib,so}" >&2; exit 1; }

mkdir -p "${PREFIX}/bin" "${PREFIX}/lib" "${PREFIX}/share/nanowarden/policies"
cp "${EXTRACT}/bin/warden" "${PREFIX}/bin/warden"
cp "${EXTRACT}/bin/nanowarden-gateway" "${PREFIX}/bin/nanowarden-gateway"
chmod 755 "${PREFIX}/bin/warden" "${PREFIX}/bin/nanowarden-gateway"
for lib in "${EXTRACT}"/lib/libnanowarden_ffi.*; do
    [ -f "$lib" ] || continue
    cp "$lib" "${PREFIX}/lib/$(basename "$lib")"
    chmod 644 "${PREFIX}/lib/$(basename "$lib")"
done
for policy in "${EXTRACT}"/policies/*.json; do
    [ -f "$policy" ] || continue
    cp "$policy" "${PREFIX}/share/nanowarden/policies/$(basename "$policy")"
done
# Ship the bundled OpenClaw plugin beside the binaries so
# `warden openclaw install` works fully offline (no git clone).
if [ -d "${EXTRACT}/share/nanowarden/probes/openclaw" ]; then
    mkdir -p "${PREFIX}/share/nanowarden/probes/openclaw"
    cp "${EXTRACT}"/share/nanowarden/probes/openclaw/* \
        "${PREFIX}/share/nanowarden/probes/openclaw/"
    chmod 644 "${PREFIX}"/share/nanowarden/probes/openclaw/*
fi

echo "[install] installed into ${PREFIX}"
"${PREFIX}/bin/warden" --version || {
    echo "error: installed warden failed to run" >&2; exit 1; }

if [ "$WITH_DASHBOARD" -eq 1 ]; then
    DASH_EXTRACT="${TMP_DIR}/dashboard-extract"
    mkdir -p "$DASH_EXTRACT"
    tar -xzf "$DASHBOARD_ARCHIVE" -C "$DASH_EXTRACT"
    [ -x "${DASH_EXTRACT}/bin/nanowarden-dashboard" ] || {
        echo "error: dashboard archive missing bin/nanowarden-dashboard" >&2; exit 1; }
    cp "${DASH_EXTRACT}/bin/nanowarden-dashboard" "${PREFIX}/bin/nanowarden-dashboard"
    chmod 755 "${PREFIX}/bin/nanowarden-dashboard"
    echo "[install] installed optional dashboard: ${PREFIX}/bin/nanowarden-dashboard"
    "${PREFIX}/bin/nanowarden-dashboard" --version || {
        echo "error: installed nanowarden-dashboard failed to run" >&2; exit 1; }
fi

case ":${PATH}:" in
    *":${PREFIX}/bin:"*) ;;
    *) echo "[install] add to PATH: export PATH=\"${PREFIX}/bin:\$PATH\"" ;;
esac
