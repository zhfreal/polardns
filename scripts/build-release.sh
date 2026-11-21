#!/usr/bin/env bash
# ==============================================================================
# PolarDNS Release Build Script
#
# Builds optimized, stripped production binaries and release distribution
# packages (.tar.gz / .zip) across target presets, with embedded wolfSSL
# static linking for ultra-low-memory musl targets.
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

# Detect PolarDNS version
VERSION="$(grep -o 'pkg_version = "[^"]*"' "${POLAR_ROOT}/build.zig" | head -n1 | cut -d'"' -f2 || echo "1.23.1")"
COMMIT="$(cd "${POLAR_ROOT}" && git rev-parse --short HEAD 2>/dev/null || echo "unknown")"

# Supported target presets
ALL_PRESETS=(
    "linux-amd64v3-musl"
    "linux-amd64-musl"
    "linux-arm64-musl"
    "linux-amd64v3"
    "linux-amd64"
    "linux-arm64"
    "windows-amd64v3"
    "windows-amd64"
    "windows-arm64"
    "darwin-arm64"
    "darwin-amd64v3"
    "darwin-amd64"
)

MUSL_PRESETS=(
    "linux-amd64v3-musl"
    "linux-amd64-musl"
    "linux-arm64-musl"
)

LINUX_PRESETS=(
    "linux-amd64v3-musl"
    "linux-amd64-musl"
    "linux-arm64-musl"
    "linux-amd64v3"
    "linux-amd64"
    "linux-arm64"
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

SELECTED_TARGETS=()

show_help() {
    cat << EOF
PolarDNS Release Build & Packaging Script
Version: ${VERSION} (${COMMIT})

Usage: $(basename "$0") [OPTIONS] [TARGETS...]

Target Groups:
  -m, --musl                 Build all static musl targets (amd64v3, amd64, arm64) [default]
  -l, --linux                Build all Linux targets (musl + glibc)
  -w, --windows              Build all Windows targets
  -d, --darwin, --macos      Build all macOS / Darwin targets
  -a, --all                  Build all supported release presets

Individual Presets:
  linux-amd64v3-musl         Linux x86_64-v3 (AVX2/FMA) static musl (ultra-low RSS, embedded wolfSSL)
  linux-amd64-musl           Linux x86_64 baseline static musl (embedded wolfSSL)
  linux-arm64-musl           Linux aarch64 static musl (embedded wolfSSL)
  linux-amd64v3              Linux x86_64-v3 glibc
  linux-amd64                Linux x86_64 baseline glibc
  linux-arm64                Linux aarch64 glibc
  windows-amd64v3            Windows x86_64-v3
  windows-amd64              Windows x86_64 baseline
  windows-arm64              Windows ARM64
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
  --skip-wolfssl             Do not auto-build embedded wolfSSL for musl targets
  --dist-dir <path>          Output directory for release packages (default: polardns/release)
  --clean                    Clean dist directory and zig-out before building
  -h, --help                 Show this help message

Examples:
  $(basename "$0")                                 # Build default static musl targets (amd64v3, amd64)
  $(basename "$0") --musl                          # Build all static musl targets (amd64v3, amd64, arm64)
  $(basename "$0") linux-amd64v3-musl              # Build single target
  $(basename "$0") --lean linux-amd64v3-musl       # Build ultra-lean musl binary
  $(basename "$0") --linux                         # Build all 6 Linux targets
  $(basename "$0") --all --optimize ReleaseSmall   # Build all targets optimized for size
EOF
    exit 0
}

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
        -l|--linux)
            SELECTED_TARGETS+=("${LINUX_PRESETS[@]}")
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
        amd64|x86_64)
            SELECTED_TARGETS+=("linux-amd64-musl" "linux-amd64v3-musl")
            shift
            ;;
        amd64v1|v1)
            SELECTED_TARGETS+=("linux-amd64-musl")
            shift
            ;;
        amd64v3|v3)
            SELECTED_TARGETS+=("linux-amd64v3-musl")
            shift
            ;;
        arm64|aarch64)
            SELECTED_TARGETS+=("linux-arm64-musl")
            shift
            ;;
        musl)
            SELECTED_TARGETS+=("${MUSL_PRESETS[@]}")
            shift
            ;;
        gnu|glibc)
            SELECTED_TARGETS+=("linux-amd64v3" "linux-amd64" "linux-arm64")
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

# Default to primary static musl presets if no target was selected
if [ ${#SELECTED_TARGETS[@]} -eq 0 ]; then
    SELECTED_TARGETS=("linux-amd64v3-musl" "linux-amd64-musl")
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
echo " PolarDNS Release Build: v${VERSION} (${COMMIT})"
echo " Compiler:   $("${ZIG_BIN}" version)"
echo " Optimize:   ${OPTIMIZE}"
echo " Lean Mode:  ${LEAN_BUILD}"
echo " TLS/QUIC:   TLS=${ENABLE_TLS}, QUIC=${ENABLE_QUIC}"
echo " Output Dir: ${DIST_DIR}"
echo " Targets:    ${SELECTED_TARGETS[*]}"
echo "======================================================================"

# Ensure embedded wolfSSL is available for musl targets
ensure_wolfssl_for_target() {
    local preset="$1"
    if [ "${ENABLE_TLS}" != true ] || [ "${AUTO_WOLFSSL}" != true ]; then
        return 0
    fi

    if [[ "${preset}" == *"musl"* ]]; then
        local arch="x86_64"
        local target_abi="x86_64-linux-musl"
        local lib_path="${POLAR_ROOT}/c/wolfssl-embedded/lib/libwolfssl.a"

        if [[ "${preset}" == *"arm64"* ]]; then
            arch="aarch64"
            target_abi="aarch64-linux-musl"
            lib_path="${POLAR_ROOT}/c/wolfssl-embedded-aarch64/lib/libwolfssl.a"
        fi

        if [ ! -f "${lib_path}" ]; then
            echo "===> Embedded wolfSSL (${arch}) static library missing at ${lib_path}."
            echo "===> Automatically building embedded wolfSSL for ${target_abi}..."
            "${SCRIPT_DIR}/build-embedded-wolfssl.sh" "${target_abi}"
        fi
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
    # On x86_64 Linux hosts, static ngtcp2/nghttp3 are typically available for x86_64.
    # If cross-compiling to a foreign architecture (e.g. arm64/windows/macos) without
    # target-specific ngtcp2 libs, automatically fall back to TLS-only so release succeeds.
    local target_quic="${ENABLE_QUIC}"
    local host_arch="$(uname -m)"
    if [ "${target_quic}" = true ]; then
        if [[ "${preset}" == *"arm64"* ]] && [ "${host_arch}" != "aarch64" ]; then
            if [ ! -f "/usr/lib/aarch64-linux-gnu/libngtcp2.a" ]; then
                echo "Notice: Non-native static ngtcp2 not detected for ${preset}; building with TLS (DoT/DoH) enabled, QUIC disabled."
                target_quic=false
            fi
        elif [[ "${preset}" == *"windows"* ]] || [[ "${preset}" == *"darwin"* ]]; then
            echo "Notice: Cross-platform QUIC libraries not present for ${preset}; building with TLS enabled, QUIC disabled."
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

    # Determine executable name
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

    # Package archive (.tar.gz for Unix, .zip for Windows)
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
        [ -f "${POLAR_ROOT}/examples/polardns.service" ] && cp "${POLAR_ROOT}/examples/polardns.service" "${temp_pkg_dir}/"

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
