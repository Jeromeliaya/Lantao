#!/usr/bin/env bash
set -euo pipefail

MODE="both"
PREFIX="/usr/local"
REPO="${LANTAO_REPO:-Jeromeliaya/Lantao}"
VERSION="${LANTAO_VERSION:-latest}"
RELEASE_URL="${LANTAO_RELEASE_URL:-}"
FROM_SOURCE=0
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: scripts/install.sh [OPTIONS]

Install lantao-proxy binaries into <prefix>/bin from prebuilt release archives
(latest stable Release by default) or with --from-source from the local checkout.

Options:
  --mode <server|client|both>   Select binaries to install (default: both)
  --prefix <dir>                Installation prefix (default: /usr/local)
  --repo <owner/repo>           GitHub repository (default: Jeromeliaya/Lantao)
  --version <tag>               Release tag to download (default: latest stable)
  --release-url <url>           Direct base URL containing lantao-proxy-<os>-<arch>.tar.gz
  --from-source                 Always build locally with cargo build --release
  --dry-run                     Print planned commands without building or installing
  -h, --help                    Show this help message
EOF
}

error() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --mode)
            [ "$#" -ge 2 ] || error "--mode requires an argument"
            MODE="$2"
            shift 2
            ;;
        --mode=*)
            MODE="${1#*=}"
            shift
            ;;
        --prefix)
            [ "$#" -ge 2 ] || error "--prefix requires an argument"
            PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#*=}"
            shift
            ;;
        --repo)
            [ "$#" -ge 2 ] || error "--repo requires an argument"
            REPO="$2"
            shift 2
            ;;
        --repo=*)
            REPO="${1#*=}"
            shift
            ;;
        --version)
            [ "$#" -ge 2 ] || error "--version requires an argument"
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#*=}"
            shift
            ;;
        --release-url)
            [ "$#" -ge 2 ] || error "--release-url requires an argument"
            RELEASE_URL="$2"
            shift 2
            ;;
        --release-url=*)
            RELEASE_URL="${1#*=}"
            shift
            ;;
        --from-source)
            FROM_SOURCE=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

case "$MODE" in
    server)
        BINS=("lantao-server")
        ;;
    client)
        BINS=("lantao-client")
        ;;
    both)
        BINS=("lantao-server" "lantao-client")
        ;;
    *)
        echo "error: invalid --mode '$MODE' (expected server, client, or both)" >&2
        exit 1
        ;;
esac

if [ -z "$PREFIX" ]; then
    error "--prefix must not be empty"
fi

# Resolve once before examining installed binaries: a healthy old executable is not
# evidence that it is the current stable Release. GitHub /latest excludes drafts
# and prereleases. Direct release URLs intentionally have no GitHub metadata.
resolve_latest_version() {
    [ "$VERSION" = latest ] && [ -n "$REPO" ] && [ -z "$RELEASE_URL" ] || return 0
    [ "$DRY_RUN" -eq 0 ] || return 0
    local metadata tag
    command -v curl >/dev/null 2>&1 || { printf 'error: curl is required to resolve latest; use --version <tag> explicitly\n' >&2; return 1; }
    metadata="$(curl -fsSL --max-time 20 "https://api.github.com/repos/${REPO}/releases/latest")" || {
        printf 'error: cannot resolve latest stable Release; retry or use --version <tag> explicitly\n' >&2; return 1;
    }
    tag="$(printf '%s\n' "$metadata" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    [[ "$tag" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]] || { printf 'error: invalid latest stable Release tag: %s\n' "$tag" >&2; return 1; }
    VERSION="$tag"
    printf 'Resolved latest stable Release: %s\n' "$VERSION" >&2
}

detect_platform() {
    local os arch
    case "$(uname -s)" in
        Linux) os="linux" ;;
        Darwin) os="darwin" ;;
        *) error "unsupported OS for prebuilt binaries: $(uname -s)" ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64) arch="x86_64" ;;
        aarch64|arm64) arch="aarch64" ;;
        *) error "unsupported CPU architecture for prebuilt binaries: $(uname -m)" ;;
    esac
    printf '%s-%s' "$os" "$arch"
}

verify_sha256() {
    local archive="$1" sums_file="$2" asset_name="$3" expected actual
    expected="$(awk -v name="$asset_name" '$2 == name || $2 == ("*" name) { print $1; exit }' "$sums_file")"
    [ -n "$expected" ] || return 0
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive" | awk '{print $1}')"
    else
        printf 'warning: neither sha256sum nor shasum found; skipping checksum verification\n' >&2
        return 0
    fi
    if [ "$actual" != "$expected" ]; then
        error "SHA-256 mismatch for $asset_name (expected $expected, got $actual)"
    fi
}

# Execute candidates before changing the installation: -x alone does not detect
# missing loaders, unsupported glibc, or an archive containing the wrong program.
validate_binary() {
    local candidate="$1" bin_name="$2" requested="${3:-latest}" output reported
    [ -x "$candidate" ] || { printf 'error: %s is not executable\n' "$candidate" >&2; return 1; }
    if ! output="$("$candidate" --version 2>&1)"; then
        printf 'error: %s --version failed: %s\n' "$candidate" "$output" >&2
        return 1
    fi
    output="${output%$'\r'}"
    if [[ ! "$output" =~ ^${bin_name}[[:blank:]]+v?([0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?)$ ]]; then
        printf 'error: unexpected %s --version output: %s\n' "$bin_name" "$output" >&2
        return 1
    fi
    reported="${BASH_REMATCH[1]}"
    if [ "$requested" != "latest" ] && [ "${requested#v}" != "$reported" ]; then
        printf 'error: %s reports %s, requested %s\n' "$candidate" "$reported" "$requested" >&2
        return 1
    fi
}

# Prepare every file and backup before replacing any target. Renames are atomic
# per binary; if a later rename fails, restore the binaries already replaced.
install_staged_binaries() (
    local staged_dir="$1" install_tmp bin old_bin
    local -a committed=()
    install -d "$BIN_DIR" || return 1
    install_tmp="$(mktemp -d "$BIN_DIR/.lantao-install.XXXXXX")" || return 1
    trap 'rm -rf "${install_tmp:?}"' EXIT
    for bin in "${BINS[@]}"; do
        [ ! -d "$BIN_DIR/$bin" ] || { printf 'error: %s is a directory\n' "$BIN_DIR/$bin" >&2; return 1; }
        install -m 0755 "$staged_dir/$bin" "$install_tmp/$bin" || return 1
        if [ -e "$BIN_DIR/$bin" ] || [ -L "$BIN_DIR/$bin" ]; then
            cp -pP "$BIN_DIR/$bin" "$install_tmp/old-$bin" || return 1
        fi
    done
    for bin in "${BINS[@]}"; do
        if ! mv -f "$install_tmp/$bin" "$BIN_DIR/$bin"; then
            for old_bin in "${committed[@]}"; do
                if [ -e "$install_tmp/old-$old_bin" ] || [ -L "$install_tmp/old-$old_bin" ]; then
                    mv -f "$install_tmp/old-$old_bin" "$BIN_DIR/$old_bin" || printf 'error: could not restore %s\n' "$BIN_DIR/$old_bin" >&2
                else
                    rm -f "$BIN_DIR/$old_bin"
                fi
            done
            return 1
        fi
        committed+=("$bin")
    done
)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_DIR="${PREFIX%/}/bin"
if [ "$BIN_DIR" = "/bin" ]; then
    BIN_DIR="/bin"
fi

USE_RELEASE=0
if [ "$FROM_SOURCE" -eq 0 ] && { [ -n "$RELEASE_URL" ] || [ -n "$REPO" ]; }; then
    USE_RELEASE=1
fi

if [ "$USE_RELEASE" -eq 1 ]; then
    resolve_latest_version || exit 1
    PLATFORM="$(detect_platform)"
    ASSET="lantao-proxy-${PLATFORM}.tar.gz"
    if [ -n "$RELEASE_URL" ]; then
        BASE_URL="${RELEASE_URL%/}"
    elif [ "$VERSION" = "latest" ]; then
        BASE_URL="https://github.com/${REPO}/releases/latest/download"
    else
        BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
    fi
    ARCHIVE_URL="${BASE_URL}/${ASSET}"
    SUMS_URL="${BASE_URL}/SHA256SUMS"

    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[dry-run] source: prebuilt release (${PLATFORM})"
        echo "[dry-run] mode: $MODE"
        echo "[dry-run] prefix: $PREFIX"
        echo "[dry-run] curl -fsSL \"$ARCHIVE_URL\" -o <tmp>/$ASSET"
        echo "[dry-run] verify optional checksum from \"$SUMS_URL\""
        echo "[dry-run] install -d \"$BIN_DIR\""
        for bin in "${BINS[@]}"; do
            echo "[dry-run] install -m 0755 <extracted>/$bin \"$BIN_DIR/$bin\""
        done
        exit 0
    fi

    command -v curl >/dev/null 2>&1 || error "curl is required to download prebuilt binaries"
    command -v tar >/dev/null 2>&1 || error "tar is required to extract prebuilt binaries"

    DL_TMP="$(mktemp -d "${TMPDIR:-/tmp}/lantao-install.XXXXXX")"
    cleanup_dl() {
        rm -rf "$DL_TMP"
    }
    trap cleanup_dl EXIT

    printf 'Downloading %s ...\n' "$ARCHIVE_URL"
    curl -fsSL "$ARCHIVE_URL" -o "$DL_TMP/$ASSET"
    if curl -fsSL "$SUMS_URL" -o "$DL_TMP/SHA256SUMS" 2>/dev/null; then
        verify_sha256 "$DL_TMP/$ASSET" "$DL_TMP/SHA256SUMS" "$ASSET"
    fi
    tar -xzf "$DL_TMP/$ASSET" -C "$DL_TMP"

    install -d "$DL_TMP/staged"
    for bin in "${BINS[@]}"; do
        FOUND="$(find "$DL_TMP" -maxdepth 3 -type f -name "$bin" ! -path "$DL_TMP/staged/*" | head -n 1 || true)"
        [ -n "$FOUND" ] || error "binary '$bin' was not found inside $ASSET"
        install -m 0755 "$FOUND" "$DL_TMP/staged/$bin"
        validate_binary "$DL_TMP/staged/$bin" "$bin" "$VERSION" || exit 1
    done
    install_staged_binaries "$DL_TMP/staged" || error "could not install validated binaries into $BIN_DIR"
    echo "Installed ${BINS[*]} into $BIN_DIR (prebuilt ${PLATFORM})"
    exit 0
fi

BUILD_ARGS=("cargo" "build" "--release" "--locked")
for bin in "${BINS[@]}"; do
    BUILD_ARGS+=("--bin" "$bin")
done

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] repo: $REPO_ROOT"
    echo "[dry-run] mode: $MODE"
    echo "[dry-run] prefix: $PREFIX"
    echo "[dry-run] ${BUILD_ARGS[*]}"
    echo "[dry-run] install -d \"$BIN_DIR\""
    for bin in "${BINS[@]}"; do
        echo "[dry-run] install -m 0755 \"$REPO_ROOT/target/release/$bin\" \"$BIN_DIR/$bin\""
    done
    exit 0
fi

command -v cargo >/dev/null 2>&1 || error "cargo was not found; install Rust >= 1.87 or pass --repo <owner/repo> / --release-url <url> for prebuilt binaries"

cd "$REPO_ROOT"
"${BUILD_ARGS[@]}"
BUILD_TMP="$(mktemp -d "${TMPDIR:-/tmp}/lantao-build-install.XXXXXX")"
trap 'rm -rf "${BUILD_TMP:?}"' EXIT
for bin in "${BINS[@]}"; do
    install -m 0755 "$REPO_ROOT/target/release/$bin" "$BUILD_TMP/$bin"
    validate_binary "$BUILD_TMP/$bin" "$bin" "$VERSION" || exit 1
done
install_staged_binaries "$BUILD_TMP" || error "could not install validated binaries into $BIN_DIR"

echo "Installed ${BINS[*]} into $BIN_DIR"
