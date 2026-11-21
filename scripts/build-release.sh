#!/usr/bin/env bash
# ==============================================================================
# PolarDNS Release Build & Cross-Compilation Script
#
# Builds optimized, stripped production binaries and release distribution
# packages across Linux (static musl), Windows (.exe, .zip), and macOS (Mach-O, .tar.gz).
# Links embedded wolfSSL statically across platforms (dynamic linking is not used).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POLAR_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Default settings
DIST_DIR="${POLAR_ROOT}/release"
OPTIMIZE="ReleaseFast"
ENABLE_TLS=true
ENABLE_QUIC=true
LEAN_BUILD=false
STRIP_BIN=true
MAKE_ARCHIVE=true
GEN_CHECKSUM=true
AUTO_WOLFSSL=true
DO_CLEAN=false

# Locate Zig compiler
ZIG_BIN="$(which zig 2>/dev/null || echo "/home/robin/.local/lib/ziglang/0.17.1/zig")"
if [ ! -x "${ZIG_BIN}" ]; then
    ZIG_BIN="/home/robin/.local/bin/zig"
fi
if [ ! -x "${ZIG_BIN}" ]; then
    echo "Error: zig binary not found in PATH or standard locations." >&2
    exit 1
fi

# Detect PolarDNS version and commit
VERSION="$(grep -o 'pkg_version = "[^"]*"' "${POLAR_ROOT}/build.zig" | head -n1 | cut -d'"' -f2 || echo "1.23.1")"
COMMIT="$(cd "${POLAR_ROOT}" && git rev-parse --short HEAD 2>/dev/null || echo "unknown")"

# Target Presets
MUSL_PRESETS=(
    "linux-amd64v3-musl"
    "linux-amd64-musl"
    "linux-arm64-musl"
)

WINDOWS_PRESETS=(
    "windows-amd64v3"
    "windows-amd64"
    "windows-arm64"
)

DARWIN_PRESETS=(
    "darwin-arm64"
    "darwin-amd64v3"
    "darwin-amd64"
)

ALL_PRESETS=(
    "${MUSL_PRESETS[@]}"
    "${WINDOWS_PRESETS[@]}"
    "${DARWIN_PRESETS[@]}"
)

# ------------------------------------------------------------------------------
# Embedded wolfSSL Cross-Platform Builder
# ------------------------------------------------------------------------------
build_embedded_wolfssl() {
    local target_abi="${1:-x86_64-linux-musl}"
    local target_dir="${2:-}"

    local wolfssl_version="v5.9.1-stable"
    local work_dir="${POLAR_ROOT}/.zig-cache/wolfssl-src"

    local host_triplet="${target_abi}"
    local extra_configure_flags=()
    local env_vars=()

    if [[ "${target_abi}" == *"windows"* ]] || [[ "${target_abi}" == *"mingw"* ]]; then
        if [[ "${target_abi}" =~ ^(aarch64|arm64) ]]; then
            host_triplet="aarch64-w64-mingw32"
            target_abi="aarch64-windows-gnu"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded-windows-aarch64"
        else
            host_triplet="x86_64-w64-mingw32"
            target_abi="x86_64-windows-gnu"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded-windows-x86_64"
        fi
        extra_configure_flags+=(
            "--disable-sp-asm"
        )
        env_vars+=("ax_cv_check_cflags___Werror=no" "ax_cv_check_ldflags___Werror=no")
    elif [[ "${target_abi}" == *"macos"* ]] || [[ "${target_abi}" == *"darwin"* ]]; then
        if [[ "${target_abi}" =~ ^(aarch64|arm64) ]]; then
            host_triplet="aarch64-apple-darwin"
            target_abi="aarch64-macos"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded-macos-aarch64"
        else
            host_triplet="x86_64-apple-darwin"
            target_abi="x86_64-macos"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded-macos-x86_64"
        fi
        extra_configure_flags+=(
            "--disable-sys-ca-certs"
            "--disable-sp-asm"
        )
    else
        # Linux musl
        if [[ "${target_abi}" =~ ^(aarch64|arm64) ]]; then
            host_triplet="aarch64-linux-musl"
            target_abi="aarch64-linux-musl"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded-aarch64"
        else
            host_triplet="x86_64-linux-musl"
            target_abi="x86_64-linux-musl"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded"
        fi
        extra_configure_flags+=(
            "--enable-sp-asm"
        )
    fi

    echo "===> Building embedded wolfSSL (${wolfssl_version}) for ${target_abi}..."
    echo "     Host:   ${host_triplet}"
    echo "     Target: ${target_dir}"

    # 1. Clone or locate source
    if [ -d "${work_dir}/.git" ]; then
        echo "Using existing wolfSSL source in ${work_dir}"
    elif [ -d "/home/robin/Source/wolfssl-src" ]; then
        echo "Copying wolfSSL source from /home/robin/Source/wolfssl-src..."
        mkdir -p "$(dirname "${work_dir}")"
        cp -a /home/robin/Source/wolfssl-src "${work_dir}"
    else
        echo "Cloning wolfSSL ${wolfssl_version}..."
        mkdir -p "$(dirname "${work_dir}")"
        git clone --depth 1 --branch "${wolfssl_version}" https://github.com/wolfSSL/wolfssl.git "${work_dir}"
    fi

    cd "${work_dir}"

    if [ ! -f "configure" ]; then
        echo "Running autogen.sh..."
        ./autogen.sh
    fi

    mkdir -p "${target_dir}"

    make clean 2>/dev/null || true

    env ${env_vars[@]+"${env_vars[@]}"} \
        CC="${ZIG_BIN} cc -target ${target_abi}" \
        AR="${ZIG_BIN} ar" \
        RANLIB="${ZIG_BIN} ranlib" \
        CFLAGS="-O2 -DRSA_LOW_MEM -DCURVE25519_SMALL -DED25519_SMALL \
                -DWOLFSSL_SMALL_CERT_VERIFY -DWOLFSSL_NO_ASYNC_IO -DGCM_SMALL \
                -DWOLFSSL_AES_NO_UNROLL -DWOLFSSL_AES_SMALL_TABLES" \
        ./configure \
            --host="${host_triplet}" \
            --prefix="${target_dir}" \
            --enable-static --disable-shared \
            --enable-quic --enable-tls13 --enable-alpn --enable-sni --enable-session-ticket \
            --enable-opensslextra --enable-opensslall \
            --enable-sp-math-all \
            --enable-smallstack --enable-smallcache \
            --enable-maxfragment \
            "${extra_configure_flags[@]}"

    make -j"$(nproc)"
    make install

    echo "===> Embedded wolfSSL successfully installed to ${target_dir}."
    cd "${POLAR_ROOT}"
}

# Standalone embedded wolfSSL build invocation
if [ "${1:-}" = "--wolfssl-only" ] || [ "${1:-}" = "--build-wolfssl" ]; then
    build_embedded_wolfssl "${2:-x86_64-linux-musl}" "${3:-}"
    exit 0
fi

show_help() {
    cat << EOF
PolarDNS Cross-Platform Release Build & Packaging Script
Version: ${VERSION} (${COMMIT})
Platforms: Linux (static musl), Windows (PE32+), macOS (Mach-O)
Crypto: Embedded wolfSSL static linking

Usage: $(basename "$0") [OPTIONS] [TARGETS...]

Target Groups:
  -m, --musl                 Build all static Linux musl targets [default]
  -w, --windows              Build all Windows targets (.zip packages)
  -d, --darwin, --macos      Build all macOS targets (Apple Silicon + Intel)
  -a, --all                  Build all targets across Linux, Windows, and macOS

Individual Presets:
  Linux (Static musl):
    linux-amd64v3-musl, v3     Linux x86_64-v3 (AVX2/FMA) static musl (ultra-low RSS, embedded wolfSSL)
    linux-amd64-musl, amd64    Linux x86_64 baseline static musl (embedded wolfSSL)
    linux-arm64-musl, arm64    Linux aarch64 static musl (embedded wolfSSL)

  Windows:
    windows-amd64v3            Windows x86_64-v3 (.exe)
    windows-amd64              Windows x86_64 baseline (.exe)
    windows-arm64              Windows ARM64 (.exe)

  macOS / Darwin:
    darwin-arm64               macOS Apple Silicon (M1/M2/M3/M4)
    darwin-amd64v3             macOS Intel x86_64-v3
    darwin-amd64               macOS Intel baseline

Build Options:
  -O, --optimize <mode>      Optimization mode: ReleaseFast (default), ReleaseSmall, ReleaseSafe, Debug
  --lean                     Build ultra-lean variant (-Dlean=true, minimal size)
  --no-tls                   Disable TLS (DoT, DoH) support
  --no-quic                  Disable QUIC (DoH3, DoQ) support
  --no-strip                 Do not strip debug symbols
  --no-archive, --no-package Skip creating .tar.gz / .zip packages (raw binaries only)
  --no-checksum              Skip creating SHA256SUMS.txt
  --skip-wolfssl             Do not auto-build embedded wolfSSL
  --dist-dir <path>          Output directory for release packages (default: polardns/release)
  --clean                    Clean dist directory and zig-out before building
  --wolfssl-only [ABI] [DIR] Build embedded wolfSSL only and exit
  -h, --help                 Show this help message

Examples:
  $(basename "$0")                                 # Build all static musl release targets
  $(basename "$0") --windows                       # Cross-build all Windows targets
  $(basename "$0") --darwin                        # Cross-build all macOS targets
  $(basename "$0") --all                           # Cross-build all Linux, Windows, and macOS targets
  $(basename "$0") darwin-arm64 windows-amd64v3    # Cross-build specific targets
EOF
    exit 0
}

SELECTED_TARGETS=()

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            show_help
            ;;
        -m|--musl)
            SELECTED_TARGETS+=("${MUSL_PRESETS[@]}")
            shift
            ;;
        -w|--windows)
            SELECTED_TARGETS+=("${WINDOWS_PRESETS[@]}")
            shift
            ;;
        -d|--darwin|--macos)
            SELECTED_TARGETS+=("${DARWIN_PRESETS[@]}")
            shift
            ;;
        -a|--all)
            SELECTED_TARGETS+=("${ALL_PRESETS[@]}")
            shift
            ;;
        -O|--optimize)
            OPTIMIZE="$2"
            shift 2
            ;;
        --optimize=*)
            OPTIMIZE="${1#*=}"
            shift
            ;;
        --lean)
            LEAN_BUILD=true
            shift
            ;;
        --no-tls)
            ENABLE_TLS=false
            shift
            ;;
        --tls)
            ENABLE_TLS=true
            shift
            ;;
        --no-quic)
            ENABLE_QUIC=false
            shift
            ;;
        --quic)
            ENABLE_QUIC=true
            shift
            ;;
        --no-strip)
            STRIP_BIN=false
            shift
            ;;
        --strip)
            STRIP_BIN=true
            shift
            ;;
        --no-archive|--no-package)
            MAKE_ARCHIVE=false
            shift
            ;;
        --archive|--package)
            MAKE_ARCHIVE=true
            shift
            ;;
        --no-checksum)
            GEN_CHECKSUM=false
            shift
            ;;
        --skip-wolfssl)
            AUTO_WOLFSSL=false
            shift
            ;;
        --clean)
            DO_CLEAN=true
            shift
            ;;
        --dist-dir)
            DIST_DIR="$2"
            shift 2
            ;;
        --dist-dir=*)
            DIST_DIR="${1#*=}"
            shift
            ;;
        amd64|x86_64|amd64v1|v1|linux-amd64)
            SELECTED_TARGETS+=("linux-amd64-musl")
            shift
            ;;
        amd64v3|v3|linux-amd64v3)
            SELECTED_TARGETS+=("linux-amd64v3-musl")
            shift
            ;;
        arm64|aarch64|linux-arm64)
            SELECTED_TARGETS+=("linux-arm64-musl")
            shift
            ;;
        musl|linux)
            SELECTED_TARGETS+=("${MUSL_PRESETS[@]}")
            shift
            ;;
        win|windows)
            SELECTED_TARGETS+=("${WINDOWS_PRESETS[@]}")
            shift
            ;;
        mac|macos|darwin)
            SELECTED_TARGETS+=("${DARWIN_PRESETS[@]}")
            shift
            ;;
        windows-amd64|win-amd64|win-x86_64)
            SELECTED_TARGETS+=("windows-amd64")
            shift
            ;;
        windows-amd64v3|win-amd64v3|win-x86_64-v3)
            SELECTED_TARGETS+=("windows-amd64v3")
            shift
            ;;
        windows-arm64|win-arm64|win-aarch64)
            SELECTED_TARGETS+=("windows-arm64")
            shift
            ;;
        darwin-amd64|mac-amd64|darwin-x86_64|mac-x86_64)
            SELECTED_TARGETS+=("darwin-amd64")
            shift
            ;;
        darwin-amd64v3|mac-amd64v3|darwin-x86_64-v3|mac-x86_64-v3)
            SELECTED_TARGETS+=("darwin-amd64v3")
            shift
            ;;
        darwin-arm64|mac-arm64|darwin-aarch64|mac-aarch64)
            SELECTED_TARGETS+=("darwin-arm64")
            shift
            ;;
        *)
            # Check if it matches a preset name directly
            matched=false
            for p in "${ALL_PRESETS[@]}"; do
                if [ "$1" == "$p" ]; then
                    SELECTED_TARGETS+=("$p")
                    matched=true
                    break
                fi
            done
            if [ "$matched" = false ]; then
                echo "Error: Unknown argument or preset '$1'" >&2
                echo "Run '$(basename "$0") --help' for available options." >&2
                exit 1
            fi
            shift
            ;;
    esac
done

# Default to all static musl release presets if no target was selected
if [ ${#SELECTED_TARGETS[@]} -eq 0 ]; then
    SELECTED_TARGETS=("${MUSL_PRESETS[@]}")
fi

# Deduplicate selected targets while preserving order
dedupe_targets() {
    local -A seen=()
    local deduped=()
    for t in "${SELECTED_TARGETS[@]}"; do
        if [ -z "${seen[$t]:-}" ]; then
            seen["$t"]=1
            deduped+=("$t")
        fi
    done
    SELECTED_TARGETS=("${deduped[@]}")
}
dedupe_targets

# Prepare directories
mkdir -p "${DIST_DIR}"
if [ "${DO_CLEAN}" = true ]; then
    echo "===> Cleaning dist directory and zig-out..."
    rm -rf "${DIST_DIR:?}"/*
    rm -rf "${POLAR_ROOT}/zig-out"
fi

cd "${POLAR_ROOT}"

echo "======================================================================"
echo " PolarDNS Cross-Platform Release Build: v${VERSION} (${COMMIT})"
echo " Compiler:   $("${ZIG_BIN}" version)"
echo " Optimize:   ${OPTIMIZE}"
echo " Lean Mode:  ${LEAN_BUILD}"
echo " TLS/QUIC:   TLS=${ENABLE_TLS}, QUIC=${ENABLE_QUIC}"
echo " Output Dir: ${DIST_DIR}"
echo " Targets:    ${SELECTED_TARGETS[*]}"
echo "======================================================================"

# Ensure embedded wolfSSL is available for target
ensure_wolfssl_for_target() {
    local preset="$1"
    if [ "${ENABLE_TLS}" != true ] || [ "${AUTO_WOLFSSL}" != true ]; then
        return 0
    fi

    local target_abi=""
    local lib_path=""

    case "${preset}" in
        linux-amd64*musl)
            target_abi="x86_64-linux-musl"
            lib_path="${POLAR_ROOT}/c/wolfssl-embedded/lib/libwolfssl.a"
            ;;
        linux-arm64*musl)
            target_abi="aarch64-linux-musl"
            lib_path="${POLAR_ROOT}/c/wolfssl-embedded-aarch64/lib/libwolfssl.a"
            ;;
        windows-amd64*)
            target_abi="x86_64-windows-gnu"
            lib_path="${POLAR_ROOT}/c/wolfssl-embedded-windows-x86_64/lib/libwolfssl.a"
            ;;
        windows-arm64*)
            target_abi="aarch64-windows-gnu"
            lib_path="${POLAR_ROOT}/c/wolfssl-embedded-windows-aarch64/lib/libwolfssl.a"
            ;;
        darwin-arm64*)
            target_abi="aarch64-macos"
            lib_path="${POLAR_ROOT}/c/wolfssl-embedded-macos-aarch64/lib/libwolfssl.a"
            ;;
        darwin-amd64*)
            target_abi="x86_64-macos"
            lib_path="${POLAR_ROOT}/c/wolfssl-embedded-macos-x86_64/lib/libwolfssl.a"
            ;;
        *)
            return 0
            ;;
    esac

    if [ ! -f "${lib_path}" ]; then
        echo "===> Embedded wolfSSL static library missing at ${lib_path}."
        echo "===> Automatically building embedded wolfSSL for ${target_abi}..."
        build_embedded_wolfssl "${target_abi}"
    fi
}

SUCCESS_TARGETS=()
FAILED_TARGETS=()

build_target() {
    local preset="$1"
    echo ""
    echo "----------------------------------------------------------------------"
    echo ">>> Building target: ${preset}"
    echo "----------------------------------------------------------------------"

    ensure_wolfssl_for_target "${preset}"

    # Target-specific QUIC handling:
    # On cross-compilation targets (windows/darwin/arm64 without cross ngtcp2 static libs),
    # build with TLS (DoT/DoH) enabled and QUIC disabled.
    local target_quic="${ENABLE_QUIC}"
    local host_arch="$(uname -m)"
    if [ "${target_quic}" = true ]; then
        if [[ "${preset}" == *"arm64"* ]] && [ "${host_arch}" != "aarch64" ]; then
            if [ ! -f "/usr/lib/aarch64-linux-gnu/libngtcp2.a" ]; then
                echo "Notice: Non-native static ngtcp2 not detected for ${preset}; building with TLS (DoT/DoH) enabled, QUIC disabled."
                target_quic=false
            fi
        elif [[ "${preset}" == *"windows"* ]] || [[ "${preset}" == *"darwin"* ]]; then
            echo "Notice: Cross-platform QUIC libraries not present for ${preset}; building with TLS (DoT/DoH) enabled, QUIC disabled."
            target_quic=false
        fi
    fi

    local zig_args=(
        "build"
        "-Dtarget-preset=${preset}"
        "-Doptimize=${OPTIMIZE}"
        "-Denable-tls=${ENABLE_TLS}"
        "-Denable-quic=${target_quic}"
    )

    if [ "${LEAN_BUILD}" = true ]; then
        zig_args+=("-Dlean=true")
    fi

    if [ "${STRIP_BIN}" = true ]; then
        zig_args+=("-Dstrip=true")
    else
        zig_args+=("-Dstrip=false")
    fi

    echo "Running: ${ZIG_BIN} ${zig_args[*]}"
    if ! "${ZIG_BIN}" "${zig_args[@]}"; then
        echo "Error: Build failed for ${preset}" >&2
        FAILED_TARGETS+=("${preset}")
        return 1
    fi

    local ext=""
    if [[ "${preset}" == *"windows"* ]]; then
        ext=".exe"
    fi

    local built_bin="${POLAR_ROOT}/zig-out/bin/polardns${ext}"
    if [ ! -f "${built_bin}" ]; then
        echo "Error: Built executable not found at ${built_bin}" >&2
        FAILED_TARGETS+=("${preset}")
        return 1
    fi

    local out_bin_name="polardns-${preset}${ext}"
    if [ "${LEAN_BUILD}" = true ]; then
        out_bin_name="polardns-lean-${preset}${ext}"
    fi

    local dest_bin="${DIST_DIR}/${out_bin_name}"
    cp "${built_bin}" "${dest_bin}"
    echo "Copied binary to: ${dest_bin}"

    # Package archive (.tar.gz for Unix/macOS, .zip for Windows)
    if [ "${MAKE_ARCHIVE}" = true ]; then
        local archive_name="polardns-v${VERSION}-${preset}"
        if [ "${LEAN_BUILD}" = true ]; then
            archive_name="polardns-lean-v${VERSION}-${preset}"
        fi

        local temp_pkg_dir="${POLAR_ROOT}/.zig-cache/pkg-${preset}"
        rm -rf "${temp_pkg_dir}"
        mkdir -p "${temp_pkg_dir}"

        # Copy executable with clean name inside archive
        cp "${built_bin}" "${temp_pkg_dir}/polardns${ext}"

        # Copy accompanying documentation and sample configs if present
        [ -f "${POLAR_ROOT}/LICENSE" ] && cp "${POLAR_ROOT}/LICENSE" "${temp_pkg_dir}/"
        [ -f "${POLAR_ROOT}/README.md" ] && cp "${POLAR_ROOT}/README.md" "${temp_pkg_dir}/"
        [ -f "${POLAR_ROOT}/examples/config.toml" ] && cp "${POLAR_ROOT}/examples/config.toml" "${temp_pkg_dir}/"
        [ -f "${POLAR_ROOT}/examples/config.yaml" ] && cp "${POLAR_ROOT}/examples/config.yaml" "${temp_pkg_dir}/"
        if [[ "${preset}" == *"linux"* ]]; then
            [ -f "${POLAR_ROOT}/examples/polardns.service" ] && cp "${POLAR_ROOT}/examples/polardns.service" "${temp_pkg_dir}/"
        fi

        if [[ "${preset}" == *"windows"* ]]; then
            local zip_out="${DIST_DIR}/${archive_name}.zip"
            (cd "${temp_pkg_dir}" && zip -q -9 -r "${zip_out}" ./*)
            echo "Packaged: ${zip_out}"
        else
            local tar_out="${DIST_DIR}/${archive_name}.tar.gz"
            tar -czf "${tar_out}" -C "${temp_pkg_dir}" .
            echo "Packaged: ${tar_out}"
        fi

        rm -rf "${temp_pkg_dir}"
    fi

    SUCCESS_TARGETS+=("${preset}")
    return 0
}

# Run build across all selected targets
for target_preset in "${SELECTED_TARGETS[@]}"; do
    build_target "${target_preset}" || true
done

# Generate SHA256 checksums for release files
if [ "${GEN_CHECKSUM}" = true ] && [ ${#SUCCESS_TARGETS[@]} -gt 0 ]; then
    echo ""
    echo "===> Generating SHA256SUMS.txt..."
    (
        cd "${DIST_DIR}"
        rm -f SHA256SUMS.txt
        sha256sum polardns-* > SHA256SUMS.txt
    )
    echo "Wrote: ${DIST_DIR}/SHA256SUMS.txt"
fi

# Print final summary table
echo ""
echo "======================================================================"
echo " RELEASE BUILD SUMMARY"
echo "======================================================================"
echo "Version: ${VERSION} (${COMMIT})"
echo "Output:  ${DIST_DIR}"
echo ""
printf "%-26s | %-10s | %-10s | %-10s\n" "Preset" "Status" "Binary Size" "Archive Size"
printf "%-26s-+-%-10s-+-%-10s-+-%-10s\n" "--------------------------" "----------" "----------" "----------"

for p in "${SELECTED_TARGETS[@]}"; do
    ext=""
    [[ "${p}" == *"windows"* ]] && ext=".exe"

    bin_name="polardns-${p}${ext}"
    [ "${LEAN_BUILD}" = true ] && bin_name="polardns-lean-${p}${ext}"

    arch_name="polardns-v${VERSION}-${p}.tar.gz"
    [[ "${p}" == *"windows"* ]] && arch_name="polardns-v${VERSION}-${p}.zip"
    [ "${LEAN_BUILD}" = true ] && arch_name="polardns-lean-v${VERSION}-${p}.tar.gz"
    [[ "${p}" == *"windows"* ]] && [ "${LEAN_BUILD}" = true ] && arch_name="polardns-lean-v${VERSION}-${p}.zip"

    if [ -f "${DIST_DIR}/${bin_name}" ]; then
        bsize="$(ls -lh "${DIST_DIR}/${bin_name}" | awk '{print $5}')"
        asize="-"
        [ -f "${DIST_DIR}/${arch_name}" ] && asize="$(ls -lh "${DIST_DIR}/${arch_name}" | awk '{print $5}')"
        printf "%-26s | \033[32m%-10s\033[0m | %-10s | %-10s\n" "${p}" "SUCCESS" "${bsize}" "${asize}"
    else
        printf "%-26s | \033[31m%-10s\033[0m | %-10s | %-10s\n" "${p}" "FAILED" "-" "-"
    fi
done
echo "======================================================================"

if [ ${#FAILED_TARGETS[@]} -gt 0 ]; then
    echo "Warning: ${#FAILED_TARGETS[@]} target(s) failed to build: ${FAILED_TARGETS[*]}" >&2
    exit 1
else
    echo "All ${#SUCCESS_TARGETS[@]} target(s) built and packaged successfully."
    exit 0
fi
