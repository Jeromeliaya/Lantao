#!/usr/bin/env bash
set -euo pipefail

# Build Android JNI shared libraries (liblantao_android.so) with 16KB ELF page alignment
# (Android 15+ compatibility, minSdk 26) for arm64-v8a and optional x86_64.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ABIS="arm64-v8a"
API_LEVEL="26"
PROFILE="release"
OUT_DIR=""
AAR_JNI_DIR="${REPO_ROOT}/android/lib/src/main/jniLibs"
COPY_TO_AAR=1
NDK_PATH=""
USE_CARGO_NDK="auto"
LOCKED_FLAG=""
OFFLINE_FLAG=""
STRIP_BIN=0
DRY_RUN=0
VERIFY_ONLY=""

usage() {
    cat <<'EOF'
Usage: scripts/build-android.sh [OPTIONS]

Build liblantao_android.so for Android (minSdk 26, Android 15+ 16KB page aligned).

Options:
  --abis <csv>         Comma-separated Android ABIs (default: arm64-v8a)
                       Supported: arm64-v8a, x86_64 (e.g. --abis arm64-v8a,x86_64)
  --api <level>        Android NDK API level / minSdk (default: 26)
  --out <dir>          Optional extra output directory (<dir>/<abi>/liblantao_android.so)
  --no-aar-copy        Do not copy .so files into android/lib/src/main/jniLibs/
  --profile <name>     Cargo profile: release or debug (default: release)
  --ndk <path>         Explicit Android NDK directory (overrides ANDROID_NDK_HOME)
  --direct             Force direct NDK toolchain instead of cargo-ndk
  --cargo-ndk          Require cargo-ndk instead of direct NDK toolchain
  --locked             Pass --locked to cargo
  --offline            Pass --offline to cargo
  --strip              Strip unneeded symbols with llvm-strip after build
  --verify-only <so>   Only verify 16KB ELF PT_LOAD alignment and exported JNI symbols
                       on an existing .so file
  --dry-run            Print resolved configuration and commands without building
  -h, --help           Show this help message
EOF
}

die() {
    echo "error: $*" >&2
    exit 1
}

while [ $# -gt 0 ]; do
    case "$1" in
        --abis)
            [ $# -ge 2 ] || die "--abis requires a value"
            ABIS="$2"
            shift 2
            ;;
        --api)
            [ $# -ge 2 ] || die "--api requires a value"
            API_LEVEL="$2"
            shift 2
            ;;
        --out)
            [ $# -ge 2 ] || die "--out requires a value"
            OUT_DIR="$2"
            shift 2
            ;;
        --no-aar-copy)
            COPY_TO_AAR=0
            shift
            ;;
        --profile)
            [ $# -ge 2 ] || die "--profile requires a value"
            PROFILE="$2"
            shift 2
            ;;
        --ndk)
            [ $# -ge 2 ] || die "--ndk requires a value"
            NDK_PATH="$2"
            shift 2
            ;;
        --direct)
            USE_CARGO_NDK="no"
            shift
            ;;
        --cargo-ndk)
            USE_CARGO_NDK="yes"
            shift
            ;;
        --locked)
            LOCKED_FLAG="--locked"
            shift
            ;;
        --offline)
            OFFLINE_FLAG="--offline"
            shift
            ;;
        --strip)
            STRIP_BIN=1
            shift
            ;;
        --verify-only)
            [ $# -ge 2 ] || die "--verify-only requires a path"
            VERIFY_ONLY="$2"
            shift 2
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
            die "unknown option: $1 (use --help)"
            ;;
    esac
done

case "$API_LEVEL" in
    ''|*[!0-9]*)
        die "--api must be a positive integer (got: ${API_LEVEL})"
        ;;
esac
if [ "$API_LEVEL" -lt 26 ]; then
    echo "warning: --api ${API_LEVEL} is below recommended minSdk 26" >&2
fi

case "$PROFILE" in
    release|debug) ;;
    *) die "--profile must be 'release' or 'debug' (got: ${PROFILE})" ;;
esac

find_readelf() {
    local toolchain_bin="${1:-}"
    if [ -n "$toolchain_bin" ] && [ -x "${toolchain_bin}/llvm-readelf" ]; then
        echo "${toolchain_bin}/llvm-readelf"
        return 0
    fi
    for candidate in llvm-readelf readelf greadelf; do
        if command -v "$candidate" >/dev/null 2>&1; then
            command -v "$candidate"
            return 0
        fi
    done
    return 1
}

find_nm() {
    local toolchain_bin="${1:-}"
    if [ -n "$toolchain_bin" ] && [ -x "${toolchain_bin}/llvm-nm" ]; then
        echo "${toolchain_bin}/llvm-nm"
        return 0
    fi
    for candidate in llvm-nm nm gnm; do
        if command -v "$candidate" >/dev/null 2>&1; then
            command -v "$candidate"
            return 0
        fi
    done
    return 1
}

# JNI resolution is name-based: if Kotlin declarations and Rust exports drift
# apart the library still builds, and only a device run fails with
# UnsatisfiedLinkError. Check the dynamic symbol table after building/stripping.
verify_jni_symbols() {
    local so_path="$1"
    local toolchain_bin="${2:-}"
    [ -f "$so_path" ] || die "cannot verify JNI exports; file not found: ${so_path}"

    local nm_bin
    nm_bin="$(find_nm "$toolchain_bin")" || die "neither llvm-nm nor nm found in PATH or NDK"
    local symbols
    symbols="$("$nm_bin" -D --defined-only "$so_path" 2>/dev/null)" \
        || symbols="$("$nm_bin" -D "$so_path" 2>/dev/null)" \
        || die "failed to list dynamic symbols of ${so_path} with ${nm_bin}"

    local symbol
    for symbol in \
        JNI_OnLoad \
        Java_io_lantao_android_LantaoProxy_start \
        Java_io_lantao_android_LantaoProxy_stop \
        Java_io_lantao_android_LantaoProxy_getPort \
        Java_io_lantao_android_LantaoProxy_statusJson; do
        if ! printf '%s\n' "$symbols" | awk -v s="$symbol" '$NF == s { found = 1 } END { exit !found }'; then
            die "missing exported JNI symbol '${symbol}' in ${so_path} (Kotlin and Rust declarations drifted)"
        fi
    done
    printf '[ok] JNI exports verified: %s (JNI_OnLoad + 4 LantaoProxy natives)\n' "$so_path"
}

verify_16kb_alignment() {
    local so_path="$1"
    local toolchain_bin="${2:-}"
    [ -f "$so_path" ] || die "cannot verify ELF alignment; file not found: ${so_path}"

    local readelf_bin
    readelf_bin="$(find_readelf "$toolchain_bin")" || die "neither llvm-readelf nor readelf found in PATH or NDK"

    local phdrs
    phdrs="$("$readelf_bin" -lW "$so_path")"

    local load_lines
    load_lines="$(printf '%s\n' "$phdrs" | awk '$1 == "LOAD" { print $NF "|" $0 }')"
    if [ -z "$load_lines" ]; then
        die "no PT_LOAD program headers found in ${so_path}"
    fi

    local load_count=0
    local min_align=""
    local bad_lines=""
    local entry align_str raw_line align_val

    while IFS= read -r entry; do
        [ -n "$entry" ] || continue
        align_str="${entry%%|*}"
        raw_line="${entry#*|}"
        load_count=$((load_count + 1))
        case "$align_str" in
            0x*|0X*)
                align_val=$((align_str))
                ;;
            *[!0-9]*|'')
                die "unexpected PT_LOAD Align value '${align_str}' in ${so_path}"
                ;;
            *)
                align_val=$((align_str))
                ;;
        esac
        if [ -z "$min_align" ] || [ "$align_val" -lt "$min_align" ]; then
            min_align="$align_val"
        fi
        if [ "$align_val" -lt 16384 ] || [ $((align_val % 16384)) -ne 0 ]; then
            bad_lines="${bad_lines}${raw_line}
"
        fi
    done <<EOF
${load_lines}
EOF

    if [ -n "$bad_lines" ]; then
        echo "error: ${so_path} failed Android 15+ 16KB page-size alignment check (p_align must be >= 0x4000):" >&2
        printf '%s' "$bad_lines" >&2
        exit 1
    fi
    printf '[ok] 16KB ELF alignment verified: %s (PT_LOAD=%d, min_align=0x%x)\n' \
        "$so_path" "$load_count" "$min_align"
}

if [ -n "$VERIFY_ONLY" ]; then
    verify_16kb_alignment "$VERIFY_ONLY" ""
    verify_jni_symbols "$VERIFY_ONLY" ""
    exit 0
fi

detect_ndk() {
    if [ -n "$NDK_PATH" ]; then
        [ -d "$NDK_PATH" ] || die "specified --ndk directory does not exist: ${NDK_PATH}"
        echo "$NDK_PATH"
        return 0
    fi
    local env_candidate
    for env_candidate in \
        "${ANDROID_NDK_HOME:-}" \
        "${ANDROID_NDK_ROOT:-}" \
        "${ANDROID_NDK_LATEST_HOME:-}" \
        "${ANDROID_NDK:-}"; do
        if [ -n "$env_candidate" ] && [ -d "${env_candidate}/toolchains/llvm/prebuilt" ]; then
            echo "$env_candidate"
            return 0
        fi
    done

    local sdk_root latest_dir
    for sdk_root in \
        "${ANDROID_HOME:-}" \
        "${ANDROID_SDK_ROOT:-}" \
        "/usr/local/lib/android/sdk" \
        "${HOME}/Library/Android/sdk" \
        "${HOME}/Android/Sdk"; do
        if [ -n "$sdk_root" ] && [ -d "${sdk_root}/ndk" ]; then
            if printf '1\n2\n' | sort -V >/dev/null 2>&1; then
                latest_dir="$(ls -1d "${sdk_root}/ndk"/* 2>/dev/null | sort -V | tail -n 1 || true)"
            else
                latest_dir="$(ls -1d "${sdk_root}/ndk"/* 2>/dev/null | sort | tail -n 1 || true)"
            fi
            if [ -n "$latest_dir" ] && [ -d "${latest_dir}/toolchains/llvm/prebuilt" ]; then
                echo "$latest_dir"
                return 0
            fi
        fi
    done
    return 1
}

detect_toolchain_bin() {
    local ndk_dir="$1"
    local prebuilt_root="${ndk_dir}/toolchains/llvm/prebuilt"
    local host_os host_arch tag
    host_os="$(uname -s)"
    host_arch="$(uname -m)"

    case "${host_os}" in
        Linux)
            for tag in "linux-${host_arch}" "linux-x86_64"; do
                if [ -d "${prebuilt_root}/${tag}/bin" ]; then
                    echo "${prebuilt_root}/${tag}/bin"
                    return 0
                fi
            done
            ;;
        Darwin)
            for tag in "darwin-${host_arch}" "darwin-x86_64" "darwin-arm64"; do
                if [ -d "${prebuilt_root}/${tag}/bin" ]; then
                    echo "${prebuilt_root}/${tag}/bin"
                    return 0
                fi
            done
            ;;
        *)
            for tag in "${prebuilt_root}"/*; do
                if [ -d "${tag}/bin" ]; then
                    echo "${tag}/bin"
                    return 0
                fi
            done
            ;;
    esac
    return 1
}

abi_to_target() {
    case "$1" in
        arm64-v8a) echo "aarch64-linux-android" ;;
        x86_64)    echo "x86_64-linux-android" ;;
        *)         die "unsupported Android ABI '$1' (supported: arm64-v8a, x86_64)" ;;
    esac
}

abi_to_env_lower() {
    case "$1" in
        arm64-v8a) echo "aarch64_linux_android" ;;
        x86_64)    echo "x86_64_linux_android" ;;
        *)         die "unsupported Android ABI '$1'" ;;
    esac
}

abi_to_env_upper() {
    case "$1" in
        arm64-v8a) echo "AARCH64_LINUX_ANDROID" ;;
        x86_64)    echo "X86_64_LINUX_ANDROID" ;;
        *)         die "unsupported Android ABI '$1'" ;;
    esac
}

# Parse and validate ABIs upfront.
ABI_LIST=""
OLD_IFS="$IFS"
IFS=","
for raw_abi in $ABIS; do
    trimmed_abi="$(echo "$raw_abi" | tr -d '[:space:]')"
    [ -n "$trimmed_abi" ] || continue
    abi_to_target "$trimmed_abi" >/dev/null
    if [ -n "$ABI_LIST" ]; then
        ABI_LIST="${ABI_LIST} ${trimmed_abi}"
    else
        ABI_LIST="${trimmed_abi}"
    fi
done
IFS="$OLD_IFS"
[ -n "$ABI_LIST" ] || die "at least one ABI must be specified via --abis"

RESOLVED_NDK=""
TOOLCHAIN_BIN=""
if RESOLVED_NDK="$(detect_ndk)"; then
    TOOLCHAIN_BIN="$(detect_toolchain_bin "$RESOLVED_NDK")" || die "NDK LLVM prebuilt toolchain not found under ${RESOLVED_NDK}"
elif [ "$DRY_RUN" -eq 1 ]; then
    RESOLVED_NDK="${ANDROID_NDK_HOME:-/path/to/android-ndk}"
    TOOLCHAIN_BIN="${RESOLVED_NDK}/toolchains/llvm/prebuilt/linux-x86_64/bin"
else
    die "Android NDK not found. Set ANDROID_NDK_HOME or pass --ndk <path>."
fi

BUILD_MODE="direct"
if [ "$USE_CARGO_NDK" = "yes" ]; then
    if [ "$DRY_RUN" -eq 0 ] && ! cargo ndk --version >/dev/null 2>&1; then
        die "--cargo-ndk requested, but cargo-ndk is not installed"
    fi
    BUILD_MODE="cargo-ndk"
elif [ "$USE_CARGO_NDK" = "auto" ]; then
    if command -v cargo >/dev/null 2>&1 && cargo ndk --version >/dev/null 2>&1; then
        BUILD_MODE="cargo-ndk"
    fi
fi

echo "==> Lantao Android JNI build"
echo "    ABIs       : ${ABI_LIST}"
echo "    API level  : ${API_LEVEL}"
echo "    Profile    : ${PROFILE}"
echo "    Mode       : ${BUILD_MODE}"
echo "    NDK        : ${RESOLVED_NDK}"
echo "    Page align : -Wl,-z,max-page-size=16384 (16KB Android 15+)"

cd "$REPO_ROOT"

for abi in $ABI_LIST; do
    target="$(abi_to_target "$abi")"
    env_lower="$(abi_to_env_lower "$abi")"
    env_upper="$(abi_to_env_upper "$abi")"
    clang_bin="${TOOLCHAIN_BIN}/${target}${API_LEVEL}-clang"
    ar_bin="${TOOLCHAIN_BIN}/llvm-ar"
    ranlib_bin="${TOOLCHAIN_BIN}/llvm-ranlib"
    strip_tool="${TOOLCHAIN_BIN}/llvm-strip"

    if [ "$DRY_RUN" -eq 0 ] && [ "$BUILD_MODE" = "direct" ]; then
        [ -x "$clang_bin" ] || die "NDK clang wrapper not found: ${clang_bin}"
        [ -x "$ar_bin" ] || die "NDK llvm-ar not found: ${ar_bin}"
    fi

    # Combine existing target rustflags (if any) with 16KB ELF page-size link-arg.
    existing_rf=""
    eval "existing_rf=\${CARGO_TARGET_${env_upper}_RUSTFLAGS:-}"
    combined_rf="${existing_rf} -C link-arg=-Wl,-z,max-page-size=16384"
    combined_rf="${combined_rf# }"

    cargo_args="-p lantao-android"
    if [ "$PROFILE" = "release" ]; then
        cargo_args="${cargo_args} --release"
    fi
    if [ -n "$LOCKED_FLAG" ]; then
        cargo_args="${cargo_args} ${LOCKED_FLAG}"
    fi
    if [ -n "$OFFLINE_FLAG" ]; then
        cargo_args="${cargo_args} ${OFFLINE_FLAG}"
    fi

    built_so="${REPO_ROOT}/target/${target}/${PROFILE}/liblantao_android.so"

    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[dry-run] ABI=${abi} target=${target}"
        if [ "$BUILD_MODE" = "cargo-ndk" ]; then
            echo "[dry-run] ANDROID_NDK_HOME=${RESOLVED_NDK} CARGO_TARGET_${env_upper}_RUSTFLAGS=\"${combined_rf}\" cargo ndk -t ${abi} -p ${API_LEVEL} build ${cargo_args}"
        else
            echo "[dry-run] CC_${env_lower}=${clang_bin} AR_${env_lower}=${ar_bin} RANLIB_${env_lower}=${ranlib_bin} CARGO_TARGET_${env_upper}_LINKER=${clang_bin} CARGO_TARGET_${env_upper}_AR=${ar_bin} CARGO_TARGET_${env_upper}_RUSTFLAGS=\"${combined_rf}\" cargo build --target ${target} ${cargo_args}"
        fi
        if [ "$STRIP_BIN" -eq 1 ]; then
            echo "[dry-run] ${strip_tool} --strip-unneeded ${built_so}"
        fi
        if [ "$COPY_TO_AAR" -eq 1 ]; then
            echo "[dry-run] cp ${built_so} ${AAR_JNI_DIR}/${abi}/liblantao_android.so"
        fi
        if [ -n "$OUT_DIR" ]; then
            echo "[dry-run] cp ${built_so} ${OUT_DIR}/${abi}/liblantao_android.so"
        fi
        echo "[dry-run] verify 16KB ELF PT_LOAD alignment on ${built_so}"
        echo "[dry-run] verify JNI exports (JNI_OnLoad + 4 LantaoProxy natives) on ${built_so}"
        continue
    fi

    echo "==> Building ${abi} (${target}, API ${API_LEVEL})..."
    if [ "$BUILD_MODE" = "cargo-ndk" ]; then
        env \
            "ANDROID_NDK_HOME=${RESOLVED_NDK}" \
            "CARGO_TARGET_${env_upper}_RUSTFLAGS=${combined_rf}" \
            cargo ndk -t "$abi" -p "$API_LEVEL" build $cargo_args
    else
        env \
            "CC_${env_lower}=${clang_bin}" \
            "AR_${env_lower}=${ar_bin}" \
            "RANLIB_${env_lower}=${ranlib_bin}" \
            "CARGO_TARGET_${env_upper}_LINKER=${clang_bin}" \
            "CARGO_TARGET_${env_upper}_AR=${ar_bin}" \
            "CARGO_TARGET_${env_upper}_RUSTFLAGS=${combined_rf}" \
            cargo build --target "$target" $cargo_args
    fi

    [ -f "$built_so" ] || die "expected build output missing: ${built_so}"

    if [ "$STRIP_BIN" -eq 1 ] && [ -x "$strip_tool" ]; then
        echo "==> Stripping ${built_so}..."
        "$strip_tool" --strip-unneeded "$built_so"
    fi

    verify_16kb_alignment "$built_so" "$TOOLCHAIN_BIN"
    verify_jni_symbols "$built_so" "$TOOLCHAIN_BIN"

    if [ "$COPY_TO_AAR" -eq 1 ]; then
        mkdir -p "${AAR_JNI_DIR}/${abi}"
        cp "$built_so" "${AAR_JNI_DIR}/${abi}/liblantao_android.so"
        echo "    copied -> ${AAR_JNI_DIR}/${abi}/liblantao_android.so"
    fi

    if [ -n "$OUT_DIR" ]; then
        mkdir -p "${OUT_DIR}/${abi}"
        cp "$built_so" "${OUT_DIR}/${abi}/liblantao_android.so"
        echo "    copied -> ${OUT_DIR}/${abi}/liblantao_android.so"
    fi
done

echo "==> Android JNI build complete."
