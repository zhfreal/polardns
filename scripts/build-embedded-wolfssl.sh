#!/usr/bin/env bash
set -euo pipefail

# build-embedded-wolfssl.sh
# Builds an embedded, ultra-low-memory static build of wolfSSL for musl targets.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POLAR_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_ABI="${1:-x86_64-linux-musl}"

# Auto-detect target directory based on ABI if not explicitly supplied
if [ -n "${2:-}" ]; then
    TARGET_DIR="$2"
elif [[ "${TARGET_ABI}" =~ ^(aarch64|arm64) ]]; then
    TARGET_DIR="${POLAR_ROOT}/c/wolfssl-embedded-aarch64"
else
    TARGET_DIR="${POLAR_ROOT}/c/wolfssl-embedded"
fi

echo "===> Building embedded wolfSSL (${WOLFSSL_VERSION}) for ${TARGET_ABI}..."

# 1. Clone or locate source
if [ -d "${WORK_DIR}/.git" ]; then
    echo "Using existing wolfSSL source in ${WORK_DIR}"
elif [ -d "/home/robin/Source/wolfssl-src" ]; then
    echo "Copying wolfSSL source from /home/robin/Source/wolfssl-src..."
    mkdir -p "$(dirname "${WORK_DIR}")"
    cp -a /home/robin/Source/wolfssl-src "${WORK_DIR}"
else
    echo "Cloning wolfSSL ${WOLFSSL_VERSION}..."
    mkdir -p "$(dirname "${WORK_DIR}")"
    git clone --depth 1 --branch "${WOLFSSL_VERSION}" https://github.com/wolfSSL/wolfssl.git "${WORK_DIR}"
fi

cd "${WORK_DIR}"

if [ ! -f "configure" ]; then
    echo "Running autogen.sh..."
    ./autogen.sh
fi

# Locate zig
ZIG_BIN="$(which zig 2>/dev/null || echo "/home/robin/.local/lib/ziglang/0.17.1/zig")"
if [ ! -x "${ZIG_BIN}" ]; then
    echo "Error: zig binary not found" >&2
    exit 1
fi

echo "Using compiler: ${ZIG_BIN} cc -target ${TARGET_ABI}"

mkdir -p "${TARGET_DIR}"

CC="${ZIG_BIN} cc -target ${TARGET_ABI}" \
AR="${ZIG_BIN} ar" \
RANLIB="${ZIG_BIN} ranlib" \
CFLAGS="-O2 -DRSA_LOW_MEM -DCURVE25519_SMALL -DED25519_SMALL \
        -DWOLFSSL_SMALL_CERT_VERIFY -DWOLFSSL_NO_ASYNC_IO -DGCM_SMALL \
        -DWOLFSSL_AES_NO_UNROLL -DWOLFSSL_AES_SMALL_TABLES" \
./configure \
    --host="${TARGET_ABI}" \
    --prefix="${TARGET_DIR}" \
    --enable-static --disable-shared \
    --enable-quic --enable-tls13 --enable-alpn --enable-sni --enable-session-ticket \
    --enable-opensslextra --enable-opensslall \
    --enable-sp-math-all --enable-sp-asm \
    --enable-smallstack --enable-smallcache \
    --enable-maxfragment

make -j"$(nproc)"
make install

echo "===> Embedded wolfSSL successfully installed to ${TARGET_DIR}."
