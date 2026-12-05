#!/usr/bin/env bash
# ==============================================================================
# PolarDNS Release Build & Cross-Compilation Script
#
# Builds optimized, stripped production binaries and release distribution
# packages across Linux (static musl), Windows (.exe, .zip), and macOS (Mach-O, .tar.gz).
# Links embedded wolfSSL, ngtcp2, and nghttp3 statically across platforms.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POLAR_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Default settings
DIST_DIR="${POLAR_ROOT}/release"
OPTIMIZE="${OPTIMIZE:-}"
VARIANT_MODE="default"   # default | full | lean | both
ENABLE_TLS=true
ENABLE_QUIC=true
LEAN_BUILD=false
STRIP_BIN=true
MAKE_ARCHIVE=true
GEN_CHECKSUM=true
AUTO_WOLFSSL=true
AUTO_QUIC=true
DO_CLEAN=false

WOLFSSL_VERSION="${WOLFSSL_VERSION:-v5.9.1-stable}"
NGTCP2_VERSION="${NGTCP2_VERSION:-v1.16.0}"
NGHTTP3_VERSION="${NGHTTP3_VERSION:-v1.12.0}"

# Locate Zig compiler
if [ -z "${ZIG_BIN:-}" ]; then
    ZIG_BIN="$(command -v zig 2>/dev/null || echo "/home/robin/.local/lib/ziglang/0.17.1/zig")"
fi
if [ ! -x "${ZIG_BIN}" ]; then
    ZIG_BIN="/home/robin/.local/bin/zig"
fi
if [ ! -x "${ZIG_BIN}" ]; then
    echo "Error: zig binary not found in PATH or standard locations." >&2
    exit 1
fi

# Detect PolarDNS version and commit
DEFAULT_VERSION="$(grep -o 'pkg_version = "[^"]*"' "${POLAR_ROOT}/build.zig" | head -n1 | cut -d'"' -f2 || echo "1.24.0")"
VERSION="${VERSION:-${DEFAULT_VERSION}}"
COMMIT="$(cd "${POLAR_ROOT}" && git rev-parse --short HEAD 2>/dev/null || echo "unknown")"

# Target Presets
MUSL_PRESETS=(
    "linux-amd64v3-musl"
    "linux-amd64-musl"
    "linux-arm64-musl"
    "linux-x86-musl"
    "linux-armv7-musl"
)

WINDOWS_PRESETS=(
    "windows-amd64v3"
    "windows-amd64"
    "windows-arm64"
    "windows-x86"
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

download_and_extract_tarball() {
    local url="$1"
    local dest_tar="$2"
    local extract_parent="$3"
    local expected_dir="$4"

    if [ -d "${expected_dir}" ] && [ -f "${expected_dir}/configure" ]; then
        return 0
    fi

    mkdir -p "${extract_parent}"
    rm -rf "${dest_tar}.tmp"
    if [ ! -f "${dest_tar}" ]; then
        echo "Downloading ${url}..."
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL --retry 3 --retry-delay 2 -o "${dest_tar}.tmp" "${url}" || return 1
            mv "${dest_tar}.tmp" "${dest_tar}" || return 1
        elif command -v wget >/dev/null 2>&1; then
            wget -q -O "${dest_tar}.tmp" "${url}" || return 1
            mv "${dest_tar}.tmp" "${dest_tar}" || return 1
        else
            echo "Error: neither curl nor wget is available to download ${url}" >&2
            return 1
        fi
    fi

    rm -rf "${expected_dir}"
    tar -xJf "${dest_tar}" -C "${extract_parent}" || { rm -f "${dest_tar}"; return 1; }
    [ -f "${expected_dir}/configure" ] || return 1
}

# ------------------------------------------------------------------------------
# Embedded wolfSSL Cross-Platform Builder
# ------------------------------------------------------------------------------
build_embedded_wolfssl() {
    local target_abi="${1:-x86_64-linux-musl}"
    local target_dir="${2:-}"

    local work_dir="${POLAR_ROOT}/.zig-cache/wolfssl-src"
    local host_triplet="${target_abi}"
    local cc_flags=""
    local extra_configure_flags=()
    local env_vars=()

    if [[ "${target_abi}" == *"windows"* ]] || [[ "${target_abi}" == *"mingw"* ]]; then
        if [[ "${target_abi}" =~ ^(aarch64|arm64) ]]; then
            host_triplet="aarch64-w64-mingw32"
            target_abi="aarch64-windows-gnu"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded-windows-aarch64"
        elif [[ "${target_abi}" =~ ^(i686|i386|x86)- ]] || [ "${target_abi}" = "x86-windows-gnu" ]; then
            host_triplet="i686-w64-mingw32"
            target_abi="x86-windows-gnu"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded-windows-x86"
        else
            host_triplet="x86_64-w64-mingw32"
            target_abi="x86_64-windows-gnu"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded-windows-x86_64"
        fi
        extra_configure_flags+=("--disable-sp-asm")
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
        extra_configure_flags+=("--disable-sys-ca-certs" "--disable-sp-asm")
    else
        if [[ "${target_abi}" =~ ^(aarch64|arm64) ]]; then
            host_triplet="aarch64-linux-musl"
            target_abi="aarch64-linux-musl"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded-aarch64"
            extra_configure_flags+=("--enable-sp-asm")
        elif [[ "${target_abi}" == arm* ]]; then
            host_triplet="arm-linux-musleabihf"
            target_abi="arm-linux-musleabihf"
            cc_flags=" -mcpu=baseline+vfp3d16-neon"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded-linux-arm"
            extra_configure_flags+=("--disable-sp-asm")
        elif [[ "${target_abi}" =~ ^(i686|i386|x86)- ]] || [ "${target_abi}" = "x86-linux-musl" ]; then
            host_triplet="i686-linux-musl"
            target_abi="x86-linux-musl"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded-linux-x86"
            extra_configure_flags+=("--disable-sp-asm")
        else
            host_triplet="x86_64-linux-musl"
            target_abi="x86_64-linux-musl"
            [ -z "${target_dir}" ] && target_dir="${POLAR_ROOT}/c/wolfssl-embedded"
            extra_configure_flags+=("--enable-sp-asm")
        fi
    fi

    echo "===> Building embedded wolfSSL (${WOLFSSL_VERSION}) for ${target_abi}..."
    echo "     Host:   ${host_triplet}"
    echo "     Target: ${target_dir}"

    if [ -d "${work_dir}/.git" ]; then
        echo "Using existing wolfSSL source in ${work_dir}"
    elif [ -d "/home/robin/Source/wolfssl-src" ]; then
        echo "Copying wolfSSL source from /home/robin/Source/wolfssl-src..."
        mkdir -p "$(dirname "${work_dir}")"
        cp -a /home/robin/Source/wolfssl-src "${work_dir}"
    else
        echo "Cloning wolfSSL ${WOLFSSL_VERSION}..."
        mkdir -p "$(dirname "${work_dir}")"
        git clone --depth 1 --branch "${WOLFSSL_VERSION}" https://github.com/wolfSSL/wolfssl.git "${work_dir}"
    fi

    cd "${work_dir}"
    if [ ! -f "configure" ]; then
        echo "Running autogen.sh..."
        ./autogen.sh
    fi

    mkdir -p "${target_dir}"
    make distclean 2>/dev/null || make clean 2>/dev/null || true

    env ${env_vars[@]+"${env_vars[@]}"} \
        CC="${ZIG_BIN} cc -target ${target_abi}${cc_flags}" \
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
            --disable-examples --disable-crypttests \
            "${extra_configure_flags[@]}" || { cd "${POLAR_ROOT}"; return 1; }

    make -j"$(nproc)" || { cd "${POLAR_ROOT}"; return 1; }
    make install || { cd "${POLAR_ROOT}"; return 1; }

    echo "===> Embedded wolfSSL successfully installed to ${target_dir}."
    cd "${POLAR_ROOT}"
}

# ------------------------------------------------------------------------------
# Embedded ngtcp2 + nghttp3 Cross-Platform Static Builder
# ------------------------------------------------------------------------------
build_embedded_quic() {
    local target_abi="${1:-x86_64-linux-musl}"
    local ngtcp2_ver_num="${NGTCP2_VERSION#v}"
    local nghttp3_ver_num="${NGHTTP3_VERSION#v}"

    local quic_src_root="${POLAR_ROOT}/.zig-cache/quic-src"
    local host_triplet=""
    local os_arch_suffix=""
    local cc_flags=""
    local extra_cflags=""
    local env_vars=(
        "ac_cv_func_malloc_0_nonnull=yes"
        "ac_cv_func_realloc_0_nonnull=yes"
    )

    if [[ "${target_abi}" == *"windows"* ]] || [[ "${target_abi}" == *"mingw"* ]]; then
        if [[ "${target_abi}" =~ ^(aarch64|arm64) ]]; then
            host_triplet="aarch64-w64-mingw32"
            target_abi="aarch64-windows-gnu"
            os_arch_suffix="windows-aarch64"
        elif [[ "${target_abi}" =~ ^(i686|i386|x86)- ]] || [ "${target_abi}" = "x86-windows-gnu" ]; then
            host_triplet="i686-w64-mingw32"
            target_abi="x86-windows-gnu"
            os_arch_suffix="windows-x86"
        else
            host_triplet="x86_64-w64-mingw32"
            target_abi="x86_64-windows-gnu"
            os_arch_suffix="windows-x86_64"
        fi
        extra_cflags=" -DNGTCP2_STATICLIB -DNGHTTP3_STATICLIB"
        env_vars+=("ax_cv_check_cflags___Werror=no" "ax_cv_check_ldflags___Werror=no")
    elif [[ "${target_abi}" == *"macos"* ]] || [[ "${target_abi}" == *"darwin"* ]]; then
        if [[ "${target_abi}" =~ ^(aarch64|arm64) ]]; then
            host_triplet="aarch64-apple-darwin"
            target_abi="aarch64-macos"
            os_arch_suffix="macos-aarch64"
        else
            host_triplet="x86_64-apple-darwin"
            target_abi="x86_64-macos"
            os_arch_suffix="macos-x86_64"
        fi
    else
        if [[ "${target_abi}" =~ ^(aarch64|arm64) ]]; then
            host_triplet="aarch64-linux-musl"
            target_abi="aarch64-linux-musl"
            os_arch_suffix="linux-aarch64"
        elif [[ "${target_abi}" == arm* ]]; then
            host_triplet="arm-linux-musleabihf"
            target_abi="arm-linux-musleabihf"
            cc_flags=" -mcpu=baseline+vfp3d16-neon"
            os_arch_suffix="linux-arm"
        elif [[ "${target_abi}" =~ ^(i686|i386|x86)- ]] || [ "${target_abi}" = "x86-linux-musl" ]; then
            host_triplet="i686-linux-musl"
            target_abi="x86-linux-musl"
            os_arch_suffix="linux-x86"
        else
            host_triplet="x86_64-linux-musl"
            target_abi="x86_64-linux-musl"
            os_arch_suffix="linux-x86_64"
        fi
    fi

    local ngtcp2_dir="${POLAR_ROOT}/c/ngtcp2-embedded-${os_arch_suffix}"
    local nghttp3_dir="${POLAR_ROOT}/c/nghttp3-embedded-${os_arch_suffix}"
    local ngtcp2_src="${quic_src_root}/ngtcp2-${ngtcp2_ver_num}"
    local nghttp3_src="${quic_src_root}/nghttp3-${nghttp3_ver_num}"

    echo "===> Building embedded QUIC (ngtcp2 ${NGTCP2_VERSION} + nghttp3 ${NGHTTP3_VERSION}) for ${target_abi}..."
    echo "     Host:        ${host_triplet}"
    echo "     ngtcp2 dir:  ${ngtcp2_dir}"
    echo "     nghttp3 dir: ${nghttp3_dir}"

    if [ ! -f "${ngtcp2_dir}/lib/libngtcp2.a" ] || [ ! -f "${ngtcp2_dir}/include/ngtcp2/ngtcp2_crypto.h" ]; then
        download_and_extract_tarball \
            "https://github.com/ngtcp2/ngtcp2/releases/download/${NGTCP2_VERSION}/ngtcp2-${ngtcp2_ver_num}.tar.xz" \
            "${quic_src_root}/ngtcp2-${ngtcp2_ver_num}.tar.xz" \
            "${quic_src_root}" \
            "${ngtcp2_src}" || return 1

        if [ ! -f "${ngtcp2_dir}/lib/libngtcp2.a" ]; then
            local build_ngtcp2="${POLAR_ROOT}/.zig-cache/build-ngtcp2-${os_arch_suffix}"
            rm -rf "${build_ngtcp2}"
            mkdir -p "${build_ngtcp2}" "${ngtcp2_dir}"
            cd "${build_ngtcp2}"

            env ${env_vars[@]+"${env_vars[@]}"} \
                CC="${ZIG_BIN} cc -target ${target_abi}${cc_flags}" \
                AR="${ZIG_BIN} ar" \
                RANLIB="${ZIG_BIN} ranlib" \
                CFLAGS="-O2 -ffunction-sections -fdata-sections${extra_cflags}" \
                "${ngtcp2_src}/configure" \
                    --host="${host_triplet}" \
                    --prefix="${ngtcp2_dir}" \
                    --enable-lib-only \
                    --enable-static --disable-shared \
                    --without-gnutls --without-openssl --without-wolfssl \
                    --without-boringssl --without-picotls --without-ossl || return 1

            make -j"$(nproc)" || return 1
            make install || return 1
            rm -rf "${build_ngtcp2}"
        fi

        mkdir -p "${ngtcp2_dir}/include/ngtcp2"
        cp -f "${ngtcp2_src}/crypto/includes/ngtcp2/ngtcp2_crypto.h" "${ngtcp2_dir}/include/ngtcp2/"
        cp -f "${ngtcp2_src}/crypto/includes/ngtcp2/ngtcp2_crypto_wolfssl.h" "${ngtcp2_dir}/include/ngtcp2/"
    fi

    if [ ! -f "${nghttp3_dir}/lib/libnghttp3.a" ]; then
        download_and_extract_tarball \
            "https://github.com/ngtcp2/nghttp3/releases/download/${NGHTTP3_VERSION}/nghttp3-${nghttp3_ver_num}.tar.xz" \
            "${quic_src_root}/nghttp3-${nghttp3_ver_num}.tar.xz" \
            "${quic_src_root}" \
            "${nghttp3_src}" || return 1

        local build_nghttp3="${POLAR_ROOT}/.zig-cache/build-nghttp3-${os_arch_suffix}"
        rm -rf "${build_nghttp3}"
        mkdir -p "${build_nghttp3}" "${nghttp3_dir}"
        cd "${build_nghttp3}"

        env ${env_vars[@]+"${env_vars[@]}"} \
            CC="${ZIG_BIN} cc -target ${target_abi}${cc_flags}" \
            AR="${ZIG_BIN} ar" \
            RANLIB="${ZIG_BIN} ranlib" \
            CFLAGS="-O2 -ffunction-sections -fdata-sections${extra_cflags}" \
            "${nghttp3_src}/configure" \
                --host="${host_triplet}" \
                --prefix="${nghttp3_dir}" \
                --enable-lib-only \
                --enable-static --disable-shared || return 1

        make -j"$(nproc)" || return 1
        make install || return 1
        rm -rf "${build_nghttp3}"
    fi

    echo "===> Embedded QUIC libraries installed for ${target_abi}."
    cd "${POLAR_ROOT}"
}

# Standalone embedded library build invocations
if [ "${1:-}" = "--wolfssl-only" ] || [ "${1:-}" = "--build-wolfssl" ]; then
    build_embedded_wolfssl "${2:-x86_64-linux-musl}" "${3:-}"
    exit 0
fi
if [ "${1:-}" = "--quic-only" ] || [ "${1:-}" = "--build-quic" ]; then
    build_embedded_quic "${2:-x86_64-linux-musl}"
    exit 0
fi

show_help() {
    cat << EOF
PolarDNS Cross-Platform Release Build & Packaging Script
Version: ${VERSION} (${COMMIT})
Platforms: Linux (static musl), Windows (PE32+), macOS (Mach-O)
Crypto: Embedded wolfSSL + ngtcp2 + nghttp3 static linking

Usage: $(basename "$0") [OPTIONS] [TARGETS...]

Target Groups:
  -m, --musl                 Build all static Linux musl targets [default]
  -w, --windows              Build all Windows targets (.zip packages)
  -d, --darwin, --macos      Build all macOS targets (Apple Silicon + Intel)
  -a, --all                  Build all targets across Linux, Windows, and macOS

Individual Presets:
  Linux (Static musl):
    linux-amd64v3-musl, v3     Linux x86_64-v3 (AVX2/FMA) static musl
    linux-amd64-musl, amd64    Linux x86_64 baseline static musl
    linux-arm64-musl, arm64    Linux aarch64 static musl
    linux-x86-musl, x86        Linux i686 (32-bit x86) static musl
    linux-armv7-musl, armv7    Linux ARMv7 hard-float (armhf/armv7hl) static musl

  Windows:
    windows-amd64v3            Windows x86_64-v3 (.exe)
    windows-amd64              Windows x86_64 baseline (.exe)
    windows-arm64              Windows ARM64 (.exe)
    windows-x86                Windows x86 32-bit (.exe)

  macOS / Darwin:
    darwin-arm64               macOS Apple Silicon (M1/M2/M3/M4)
    darwin-amd64v3             macOS Intel x86_64-v3
    darwin-amd64               macOS Intel baseline

Build Options:
  --variant <mode>           Build variant: full, lean, or both (default: full)
  --version <ver>            Override embedded version string (default: ${DEFAULT_VERSION})
  -O, --optimize <mode>      Override optimize mode (ReleaseFast, ReleaseSmall, ReleaseSafe, Debug)
  --lean                     Shortcut for --variant lean (TLS+TOML+wolfSSL, ReleaseSmall)
  --no-tls                   Disable TLS (DoT, DoH) support
  --no-quic                  Disable QUIC (DoH3, DoQ) support
  --no-strip                 Do not strip debug symbols
  --no-archive, --no-package Skip creating .tar.gz / .zip packages (raw binaries only)
  --no-checksum              Skip creating SHA256SUMS.txt
  --skip-wolfssl             Do not auto-build embedded wolfSSL
  --skip-quic-build          Do not auto-build embedded ngtcp2/nghttp3
  --dist-dir <path>          Output directory for release packages (default: polardns/release)
  --clean                    Clean dist directory and zig-out before building
  --wolfssl-only [ABI] [DIR] Build embedded wolfSSL only and exit
  --quic-only [ABI]          Build embedded ngtcp2 + nghttp3 only and exit
  -h, --help                 Show this help message

Examples:
  $(basename "$0")                                 # Build full static musl release targets
  $(basename "$0") --variant both --all            # Cross-build full & lean for all 9 targets (18 binaries)
  $(basename "$0") --lean --musl                   # Build lean (tls,toml,wolfssl) musl targets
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
        --variant)
            VARIANT_MODE="$2"
            shift 2
            ;;
        --variant=*)
            VARIANT_MODE="${1#*=}"
            shift
            ;;
        --version)
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#*=}"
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
            VARIANT_MODE="lean"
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
        --skip-quic-build)
            AUTO_QUIC=false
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
        x86|i386|i686|linux-x86|linux-i386|linux-i686)
            SELECTED_TARGETS+=("linux-x86-musl")
            shift
            ;;
        armv7|armv7l|armv7hl|armhf|arm|linux-armv7|linux-armhf)
            SELECTED_TARGETS+=("linux-armv7-musl")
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
        windows-x86|win-x86|windows-i386|windows-i686|win32)
            SELECTED_TARGETS+=("windows-x86")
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

case "${VARIANT_MODE}" in
    default|full|lean|both) ;;
    *)
        echo "Error: Invalid --variant '${VARIANT_MODE}' (expected full, lean, or both)" >&2
        exit 1
        ;;
esac

# Default to all static musl release presets if no target was selected
if [ ${#SELECTED_TARGETS[@]} -eq 0 ]; then
    SELECTED_TARGETS=("${MUSL_PRESETS[@]}")
fi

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

mkdir -p "${DIST_DIR}"
DIST_DIR="$(cd "${DIST_DIR}" && pwd)"
if [ "${DO_CLEAN}" = true ]; then
    echo "===> Cleaning dist directory and zig-out..."
    rm -rf "${DIST_DIR:?}"/*
    rm -rf "${POLAR_ROOT}/zig-out"
fi

cd "${POLAR_ROOT}"

echo "======================================================================"
echo " PolarDNS Cross-Platform Release Build: v${VERSION} (${COMMIT})"
echo " Compiler:   $("${ZIG_BIN}" version)"
echo " Variant:    ${VARIANT_MODE}"
echo " Output Dir: ${DIST_DIR}"
echo " Targets:    ${SELECTED_TARGETS[*]}"
echo "======================================================================"

resolve_target_abi_and_paths() {
    local preset="$1"
    case "${preset}" in
        linux-amd64*musl)
            RESOLVED_ABI="x86_64-linux-musl"
            RESOLVED_WOLFSSL_LIB="${POLAR_ROOT}/c/wolfssl-embedded/lib/libwolfssl.a"
            RESOLVED_NGTCP2_LIB="${POLAR_ROOT}/c/ngtcp2-embedded-linux-x86_64/lib/libngtcp2.a"
            RESOLVED_NGHTTP3_LIB="${POLAR_ROOT}/c/nghttp3-embedded-linux-x86_64/lib/libnghttp3.a"
            ;;
        linux-arm64*musl)
            RESOLVED_ABI="aarch64-linux-musl"
            RESOLVED_WOLFSSL_LIB="${POLAR_ROOT}/c/wolfssl-embedded-aarch64/lib/libwolfssl.a"
            RESOLVED_NGTCP2_LIB="${POLAR_ROOT}/c/ngtcp2-embedded-linux-aarch64/lib/libngtcp2.a"
            RESOLVED_NGHTTP3_LIB="${POLAR_ROOT}/c/nghttp3-embedded-linux-aarch64/lib/libnghttp3.a"
            ;;
        linux-x86*musl)
            RESOLVED_ABI="x86-linux-musl"
            RESOLVED_WOLFSSL_LIB="${POLAR_ROOT}/c/wolfssl-embedded-linux-x86/lib/libwolfssl.a"
            RESOLVED_NGTCP2_LIB="${POLAR_ROOT}/c/ngtcp2-embedded-linux-x86/lib/libngtcp2.a"
            RESOLVED_NGHTTP3_LIB="${POLAR_ROOT}/c/nghttp3-embedded-linux-x86/lib/libnghttp3.a"
            ;;
        linux-armv7*musl)
            RESOLVED_ABI="arm-linux-musleabihf"
            RESOLVED_WOLFSSL_LIB="${POLAR_ROOT}/c/wolfssl-embedded-linux-arm/lib/libwolfssl.a"
            RESOLVED_NGTCP2_LIB="${POLAR_ROOT}/c/ngtcp2-embedded-linux-arm/lib/libngtcp2.a"
            RESOLVED_NGHTTP3_LIB="${POLAR_ROOT}/c/nghttp3-embedded-linux-arm/lib/libnghttp3.a"
            ;;
        windows-amd64*)
            RESOLVED_ABI="x86_64-windows-gnu"
            RESOLVED_WOLFSSL_LIB="${POLAR_ROOT}/c/wolfssl-embedded-windows-x86_64/lib/libwolfssl.a"
            RESOLVED_NGTCP2_LIB="${POLAR_ROOT}/c/ngtcp2-embedded-windows-x86_64/lib/libngtcp2.a"
            RESOLVED_NGHTTP3_LIB="${POLAR_ROOT}/c/nghttp3-embedded-windows-x86_64/lib/libnghttp3.a"
            ;;
        windows-arm64*)
            RESOLVED_ABI="aarch64-windows-gnu"
            RESOLVED_WOLFSSL_LIB="${POLAR_ROOT}/c/wolfssl-embedded-windows-aarch64/lib/libwolfssl.a"
            RESOLVED_NGTCP2_LIB="${POLAR_ROOT}/c/ngtcp2-embedded-windows-aarch64/lib/libngtcp2.a"
            RESOLVED_NGHTTP3_LIB="${POLAR_ROOT}/c/nghttp3-embedded-windows-aarch64/lib/libnghttp3.a"
            ;;
        windows-x86*)
            RESOLVED_ABI="x86-windows-gnu"
            RESOLVED_WOLFSSL_LIB="${POLAR_ROOT}/c/wolfssl-embedded-windows-x86/lib/libwolfssl.a"
            RESOLVED_NGTCP2_LIB="${POLAR_ROOT}/c/ngtcp2-embedded-windows-x86/lib/libngtcp2.a"
            RESOLVED_NGHTTP3_LIB="${POLAR_ROOT}/c/nghttp3-embedded-windows-x86/lib/libnghttp3.a"
            ;;
        darwin-arm64*)
            RESOLVED_ABI="aarch64-macos"
            RESOLVED_WOLFSSL_LIB="${POLAR_ROOT}/c/wolfssl-embedded-macos-aarch64/lib/libwolfssl.a"
            RESOLVED_NGTCP2_LIB="${POLAR_ROOT}/c/ngtcp2-embedded-macos-aarch64/lib/libngtcp2.a"
            RESOLVED_NGHTTP3_LIB="${POLAR_ROOT}/c/nghttp3-embedded-macos-aarch64/lib/libnghttp3.a"
            ;;
        darwin-amd64*)
            RESOLVED_ABI="x86_64-macos"
            RESOLVED_WOLFSSL_LIB="${POLAR_ROOT}/c/wolfssl-embedded-macos-x86_64/lib/libwolfssl.a"
            RESOLVED_NGTCP2_LIB="${POLAR_ROOT}/c/ngtcp2-embedded-macos-x86_64/lib/libngtcp2.a"
            RESOLVED_NGHTTP3_LIB="${POLAR_ROOT}/c/nghttp3-embedded-macos-x86_64/lib/libnghttp3.a"
            ;;
        *)
            return 1
            ;;
    esac
}

ensure_deps_for_target() {
    local preset="$1"
    local need_tls="$2"
    local need_quic="$3"

    resolve_target_abi_and_paths "${preset}" || return 0

    if [ "${need_tls}" = true ] && [ "${AUTO_WOLFSSL}" = true ]; then
        local wolf_opts="${RESOLVED_WOLFSSL_LIB%/lib/libwolfssl.a}/include/wolfssl/options.h"
        local need_wolfssl_rebuild=false
        if [ ! -f "${RESOLVED_WOLFSSL_LIB}" ]; then
            need_wolfssl_rebuild=true
        elif [ "${need_quic}" = true ] && { [ ! -f "${wolf_opts}" ] || ! grep -q "define WOLFSSL_QUIC" "${wolf_opts}" || ! grep -qa "wolfSSL_quic_get_md" "${RESOLVED_WOLFSSL_LIB}"; }; then
            echo "===> Existing wolfSSL at ${RESOLVED_WOLFSSL_LIB} lacks QUIC symbols; rebuilding for ${RESOLVED_ABI}..."
            need_wolfssl_rebuild=true
        fi
        if [ "${need_wolfssl_rebuild}" = true ]; then
            echo "===> Building embedded wolfSSL for ${RESOLVED_ABI}..."
            build_embedded_wolfssl "${RESOLVED_ABI}" || return 1
        fi
    fi

    if [ "${need_quic}" = true ] && [ "${AUTO_QUIC}" = true ]; then
        local ngtcp2_inc="${RESOLVED_NGTCP2_LIB%/lib/libngtcp2.a}/include/ngtcp2/ngtcp2_crypto.h"
        if [ ! -f "${RESOLVED_NGTCP2_LIB}" ] || [ ! -f "${ngtcp2_inc}" ] || [ ! -f "${RESOLVED_NGHTTP3_LIB}" ]; then
            echo "===> Embedded QUIC libs missing for ${RESOLVED_ABI}; building ngtcp2 + nghttp3..."
            build_embedded_quic "${RESOLVED_ABI}" || return 1
        fi
    fi
}

SUMMARY_ROWS=()
FAIL_COUNT=0
SUCCESS_COUNT=0

build_target_variant() {
    local preset="$1"
    local variant="$2"   # full | lean

    local opt_mode="${OPTIMIZE}"
    local is_lean=false
    local target_tls="${ENABLE_TLS}"
    local target_quic="${ENABLE_QUIC}"

    if [ "${variant}" = "lean" ]; then
        is_lean=true
        target_tls=true
        target_quic=false
        [ -z "${opt_mode}" ] && opt_mode="ReleaseSmall"
    else
        is_lean=false
        [ -z "${opt_mode}" ] && opt_mode="ReleaseFast"
    fi

    echo ""
    echo "----------------------------------------------------------------------"
    echo ">>> Building target: ${preset} [${variant}] (opt=${opt_mode}, tls=${target_tls}, quic=${target_quic})"
    echo "----------------------------------------------------------------------"

    if ! ensure_deps_for_target "${preset}" "${target_tls}" "${target_quic}"; then
        SUMMARY_ROWS+=("${preset}|${variant}|FAILED|-|-|dependency build error")
        FAIL_COUNT=$((FAIL_COUNT + 1))
        return 1
    fi

    resolve_target_abi_and_paths "${preset}" || true

    local zig_args=(
        "build"
        "-Dtarget-preset=${preset}"
        "-Doptimize=${opt_mode}"
        "-Dtls=${target_tls}"
        "-Dquic=${target_quic}"
        "-Dversion=${VERSION}"
    )

    if [ "${target_tls}" = true ] && [ -n "${RESOLVED_WOLFSSL_LIB:-}" ] && [ -f "${RESOLVED_WOLFSSL_LIB}" ]; then
        local wolf_root="${RESOLVED_WOLFSSL_LIB%/lib/libwolfssl.a}"
        zig_args+=(
            "-Dwolfssl-include-dir=${wolf_root}/include"
            "-Dwolfssl-lib-dir=${wolf_root}/lib"
        )
    fi

    if [ "${target_quic}" = true ]; then
        if [ -n "${RESOLVED_NGTCP2_LIB:-}" ] && [ -f "${RESOLVED_NGTCP2_LIB}" ]; then
            local ngtcp2_root="${RESOLVED_NGTCP2_LIB%/lib/libngtcp2.a}"
            zig_args+=(
                "-Dngtcp2-include-dir=${ngtcp2_root}/include"
                "-Dngtcp2-lib-dir=${ngtcp2_root}/lib"
            )
        fi
        if [ -n "${RESOLVED_NGHTTP3_LIB:-}" ] && [ -f "${RESOLVED_NGHTTP3_LIB}" ]; then
            local nghttp3_root="${RESOLVED_NGHTTP3_LIB%/lib/libnghttp3.a}"
            zig_args+=(
                "-Dnghttp3-include-dir=${nghttp3_root}/include"
                "-Dnghttp3-lib-dir=${nghttp3_root}/lib"
            )
        fi
    fi

    if [ "${is_lean}" = true ]; then
        zig_args+=("-Dlean=true" "-Dtoml=true")
    fi

    if [ "${STRIP_BIN}" = true ]; then
        zig_args+=("-Dstrip=true")
    else
        zig_args+=("-Dstrip=false")
    fi

    local ext=""
    if [[ "${preset}" == *"windows"* ]]; then
        ext=".exe"
    fi

    local out_bin_name="polardns-${preset}${ext}"
    local archive_name="polardns-v${VERSION}-${preset}"
    if [ "${is_lean}" = true ]; then
        out_bin_name="polardns-lean-${preset}${ext}"
        archive_name="polardns-lean-v${VERSION}-${preset}"
    fi

    echo "Running: ${ZIG_BIN} ${zig_args[*]}"
    if ! "${ZIG_BIN}" "${zig_args[@]}"; then
        echo "Error: Build failed for ${preset} [${variant}]" >&2
        SUMMARY_ROWS+=("${preset}|${variant}|FAILED|-|-|build error")
        FAIL_COUNT=$((FAIL_COUNT + 1))
        return 1
    fi

    local built_bin="${POLAR_ROOT}/zig-out/bin/polardns${ext}"
    if [ ! -f "${built_bin}" ]; then
        echo "Error: Built executable not found at ${built_bin}" >&2
        SUMMARY_ROWS+=("${preset}|${variant}|FAILED|-|-|missing binary")
        FAIL_COUNT=$((FAIL_COUNT + 1))
        return 1
    fi

    local dest_bin="${DIST_DIR}/${out_bin_name}"
    install -m 0755 "${built_bin}" "${dest_bin}"

    # Verify static musl linkage on Linux targets
    if [[ "${preset}" == *"linux"* ]]; then
        local ldd_out=""
        ldd_out="$(ldd "${dest_bin}" 2>&1 || true)"
        if [[ "${ldd_out}" != *"not a dynamic executable"* ]] && [[ "${ldd_out}" != *"statically linked"* ]]; then
            echo "Error: ${dest_bin} is NOT statically linked: ${ldd_out}" >&2
            SUMMARY_ROWS+=("${preset}|${variant}|FAILED|-|-|dynamic link!")
            FAIL_COUNT=$((FAIL_COUNT + 1))
            return 1
        fi
    fi

    # Smoke-check --version when running on matching Linux host architecture
    local host_arch
    host_arch="$(uname -m)"
    local ver_info="-"
    if [[ "${preset}" == *"linux"* ]]; then
        local can_exec=false
        if [[ "${preset}" == *"amd64"* ]] && [ "${host_arch}" = "x86_64" ]; then
            if [[ "${preset}" != *"amd64v3"* ]] || (grep -q "avx2" /proc/cpuinfo && grep -q "fma" /proc/cpuinfo && grep -q "bmi2" /proc/cpuinfo); then
                can_exec=true
            fi
        elif [[ "${preset}" == *"x86"* ]] && { [ "${host_arch}" = "i386" ] || [ "${host_arch}" = "i686" ] || [ "${host_arch}" = "x86_64" ]; }; then
            if "${dest_bin}" --version >/dev/null 2>&1; then
                can_exec=true
            fi
        elif [[ "${preset}" == *"arm64"* ]] && [ "${host_arch}" = "aarch64" ]; then
            can_exec=true
        elif [[ "${preset}" == *"armv7"* ]] && [[ "${host_arch}" == armv7* ]]; then
            can_exec=true
        fi
        if [ "${can_exec}" = true ]; then
            ver_info="$("${dest_bin}" --version 2>&1 | head -n 1 || true)"
            if [ "${is_lean}" = true ] && [[ "${ver_info}" != *"features: tls,toml,wolfssl"* ]]; then
                echo "Error: Lean binary ${dest_bin} unexpected features: ${ver_info}" >&2
                SUMMARY_ROWS+=("${preset}|${variant}|FAILED|-|-|bad lean features")
                FAIL_COUNT=$((FAIL_COUNT + 1))
                return 1
            fi
        fi
    fi

    local bsize
    bsize="$(du -h "${dest_bin}" | awk '{print $1}')"
    local asize="-"

    # Package archive (.tar.gz for Unix/macOS, .zip for Windows)
    if [ "${MAKE_ARCHIVE}" = true ]; then
        local temp_pkg_dir="${POLAR_ROOT}/.zig-cache/pkg-${preset}-${variant}"
        rm -rf "${temp_pkg_dir}"
        mkdir -p "${temp_pkg_dir}"

        cp "${built_bin}" "${temp_pkg_dir}/polardns${ext}"
        [ -f "${POLAR_ROOT}/LICENSE" ] && cp "${POLAR_ROOT}/LICENSE" "${temp_pkg_dir}/"
        [ -f "${POLAR_ROOT}/README.md" ] && cp "${POLAR_ROOT}/README.md" "${temp_pkg_dir}/"
        [ -f "${POLAR_ROOT}/examples/config.toml" ] && cp "${POLAR_ROOT}/examples/config.toml" "${temp_pkg_dir}/"
        [ -f "${POLAR_ROOT}/examples/config.yaml" ] && cp "${POLAR_ROOT}/examples/config.yaml" "${temp_pkg_dir}/"
        if [[ "${preset}" == *"linux"* ]]; then
            local svc_src="${POLAR_ROOT}/packaging/common/polardns.service"
            [ -f "${svc_src}" ] || svc_src="${POLAR_ROOT}/examples/polardns.service"
            [ -f "${svc_src}" ] && cp "${svc_src}" "${temp_pkg_dir}/polardns.service"
        fi

        if [[ "${preset}" == *"windows"* ]]; then
            local zip_out="${DIST_DIR}/${archive_name}.zip"
            (cd "${temp_pkg_dir}" && zip -q -9 -r "${zip_out}" ./*)
            asize="$(du -h "${zip_out}" | awk '{print $1}')"
            echo "Packaged: ${zip_out}"
        else
            local tar_out="${DIST_DIR}/${archive_name}.tar.gz"
            tar -czf "${tar_out}" -C "${temp_pkg_dir}" .
            asize="$(du -h "${tar_out}" | awk '{print $1}')"
            echo "Packaged: ${tar_out}"
        fi

        rm -rf "${temp_pkg_dir}"
    fi

    SUMMARY_ROWS+=("${preset}|${variant}|SUCCESS|${bsize}|${asize}|${ver_info}")
    SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    return 0
}

# Build requested variants
VARIANTS_TO_BUILD=()
case "${VARIANT_MODE}" in
    default)
        if [ "${LEAN_BUILD}" = true ]; then
            VARIANTS_TO_BUILD=("lean")
        else
            VARIANTS_TO_BUILD=("full")
        fi
        ;;
    full)
        VARIANTS_TO_BUILD=("full")
        ;;
    lean)
        VARIANTS_TO_BUILD=("lean")
        ;;
    both)
        VARIANTS_TO_BUILD=("full" "lean")
        ;;
esac

for v in "${VARIANTS_TO_BUILD[@]}"; do
    for target_preset in "${SELECTED_TARGETS[@]}"; do
        build_target_variant "${target_preset}" "${v}" || true
    done
done

# Generate SHA256 checksums for release files
if [ "${GEN_CHECKSUM}" = true ] && [ "${SUCCESS_COUNT}" -gt 0 ]; then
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
printf "%-22s | %-7s | %-8s | %-8s | %-8s | %s\n" "Preset" "Variant" "Status" "BinSize" "ArchSize" "Details"
printf "%-22s-+-%-7s-+-%-8s-+-%-8s-+-%-8s-+-%s\n" "----------------------" "-------" "--------" "--------" "--------" "--------------------"

for row in "${SUMMARY_ROWS[@]}"; do
    IFS='|' read -r r_preset r_var r_status r_bsize r_asize r_info <<< "${row}"
    if [ "${r_status}" = "SUCCESS" ]; then
        printf "%-22s | %-7s | \033[32m%-8s\033[0m | %-8s | %-8s | %s\n" "${r_preset}" "${r_var}" "${r_status}" "${r_bsize}" "${r_asize}" "${r_info}"
    else
        printf "%-22s | %-7s | \033[31m%-8s\033[0m | %-8s | %-8s | %s\n" "${r_preset}" "${r_var}" "${r_status}" "${r_bsize}" "${r_asize}" "${r_info}"
    fi
done
echo "======================================================================"

if [ "${FAIL_COUNT}" -gt 0 ]; then
    echo "Error: ${FAIL_COUNT} build(s) failed." >&2
    exit 1
fi

echo "All ${SUCCESS_COUNT} build(s) completed successfully."
