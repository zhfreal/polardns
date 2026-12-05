#!/usr/bin/env bash
# ==============================================================================
# PolarDNS Universal RPM Package Builder (RHEL 8+, CentOS Stream 9+, Fedora 43+)
#
# Builds XZ-compressed, SHA-256 RPMs containing full-featured static musl
# binaries for x86_64 (amd64), aarch64 (arm64), i686 (x86), and armv7hl (armv7).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POLAR_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DEFAULT_VERSION="$(grep -o 'pkg_version = "[^"]*"' "${POLAR_ROOT}/build.zig" | head -n1 | cut -d'"' -f2 || echo "1.24.0")"
VERSION="${VERSION:-${DEFAULT_VERSION}}"
RELEASE="1"
CHANNEL="stable"    # stable | testing
ARCH="all"          # x86_64 | aarch64 | i686 | armv7hl | all
BIN_DIR="${POLAR_ROOT}/release"
OUT_DIR="${POLAR_ROOT}/dist-pkg/rpm"
SIGN_GPG=""
BUILD_BINARIES=false

show_help() {
    cat <<EOF
PolarDNS Universal .rpm Package Builder (RHEL 8+, CentOS Stream 9+, Fedora 43+)

Usage: $(basename "$0") [OPTIONS]

Options:
  --version <ver>       Package upstream version (default: ${DEFAULT_VERSION})
  --release <rel>       RPM release number (default: ${RELEASE})
  --channel <ch>        Release channel: stable or testing (default: ${CHANNEL})
  --arch <arch>         Architecture: x86_64 (amd64), aarch64 (arm64), i686 (x86), armv7hl (armv7), or all (default: ${ARCH})
  --bin-dir <dir>       Directory containing built binaries (default: ${BIN_DIR})
  --out-dir <dir>       Output directory for .rpm files (default: ${OUT_DIR})
  --sign-gpg <key>      Sign built RPMs with GPG key ID/fingerprint via rpmsign
  --build-binaries      Build missing binaries automatically via build-release.sh
  -h, --help            Show this help message

Examples:
  $(basename "$0") --arch all
  $(basename "$0") --channel testing --version 1.24.0-rc.1 --arch x86_64 --sign-gpg KEYID
EOF
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            show_help
            ;;
        --version)
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#*=}"
            shift
            ;;
        --release)
            RELEASE="$2"
            shift 2
            ;;
        --release=*)
            RELEASE="${1#*=}"
            shift
            ;;
        --channel)
            CHANNEL="$2"
            shift 2
            ;;
        --channel=*)
            CHANNEL="${1#*=}"
            shift
            ;;
        --arch)
            ARCH="$2"
            shift 2
            ;;
        --arch=*)
            ARCH="${1#*=}"
            shift
            ;;
        --bin-dir)
            BIN_DIR="$2"
            shift 2
            ;;
        --bin-dir=*)
            BIN_DIR="${1#*=}"
            shift
            ;;
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --out-dir=*)
            OUT_DIR="${1#*=}"
            shift
            ;;
        --sign-gpg)
            SIGN_GPG="$2"
            shift 2
            ;;
        --sign-gpg=*)
            SIGN_GPG="${1#*=}"
            shift
            ;;
        --build-binaries)
            BUILD_BINARIES=true
            shift
            ;;
        *)
            echo "Error: Unknown option '$1'" >&2
            exit 1
            ;;
    esac
done

if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "Error: rpmbuild is required to build .rpm packages (install 'rpm' on Debian/Ubuntu or 'rpm-build' on RHEL/Fedora)." >&2
    exit 1
fi

# Convert SemVer prerelease (e.g. 1.24.0-rc.1) -> RPM tilde sort (1.24.0~rc.1)
to_rpm_version() {
    local raw="${1#v}"
    if [[ "${raw}" == *-* ]]; then
        echo "${raw/-/\~}"
    else
        echo "${raw}"
    fi
}

case "${CHANNEL}" in
    stable)
        PKG_NAME="polardns"
        ;;
    testing)
        PKG_NAME="polardns-test"
        ;;
    *)
        echo "Error: Invalid --channel '${CHANNEL}' (expected: stable, testing)" >&2
        exit 1
        ;;
esac

RPM_VERSION="$(to_rpm_version "${VERSION}")"

ARCHES=()
case "${ARCH}" in
    amd64|x86_64)               ARCHES=("x86_64") ;;
    arm64|aarch64)              ARCHES=("aarch64") ;;
    i386|i686|x86)              ARCHES=("i686") ;;
    armhf|armv7|armv7l|armv7hl) ARCHES=("armv7hl") ;;
    all)                        ARCHES=("x86_64" "aarch64" "i686" "armv7hl") ;;
    *)
        echo "Error: Invalid --arch '${ARCH}' (expected x86_64/amd64, aarch64/arm64, i686/x86, armv7hl/armv7, or all)" >&2
        exit 1
        ;;
esac

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
if [ "${BUILD_BINARIES}" = true ]; then
    mkdir -p "${BIN_DIR}"
fi
if [ -d "${BIN_DIR}" ]; then
    BIN_DIR="$(cd "${BIN_DIR}" && pwd)"
fi

resolve_target_preset_for_rpm_arch() {
    local rpm_arch="$1"
    case "${rpm_arch}" in
        x86_64)  echo "linux-amd64-musl" ;;
        aarch64) echo "linux-arm64-musl" ;;
        i686)    echo "linux-x86-musl" ;;
        armv7hl) echo "linux-armv7-musl" ;;
        *)
            echo "Error: Unsupported rpm architecture '${rpm_arch}'" >&2
            return 1
            ;;
    esac
}

resolve_binary_for_rpm_arch() {
    local rpm_arch="$1"
    local preset
    preset="$(resolve_target_preset_for_rpm_arch "${rpm_arch}")"
    echo "${BIN_DIR}/polardns-${preset}"
}

verify_static_binary() {
    local bin_path="$1"
    local rpm_arch="$2"

    if [ ! -f "${bin_path}" ]; then
        echo "Error: Binary not found: ${bin_path}" >&2
        return 1
    fi

    local ldd_out=""
    ldd_out="$(ldd "${bin_path}" 2>&1 || true)"
    if [[ "${ldd_out}" != *"not a dynamic executable"* ]] && [[ "${ldd_out}" != *"statically linked"* ]]; then
        echo "Error: Binary is not statically linked (${bin_path}): ${ldd_out}" >&2
        return 1
    fi

    if command -v file >/dev/null 2>&1; then
        local file_info=""
        file_info="$(file -b "${bin_path}")"
        if [ "${rpm_arch}" = "x86_64" ] && [[ "${file_info}" != *"x86-64"* ]]; then
            echo "Error: Expected x86-64 ELF for ${bin_path}, got: ${file_info}" >&2
            return 1
        fi
        if [ "${rpm_arch}" = "aarch64" ] && [[ "${file_info}" != *"ARM aarch64"* ]]; then
            echo "Error: Expected ARM aarch64 ELF for ${bin_path}, got: ${file_info}" >&2
            return 1
        fi
        if [ "${rpm_arch}" = "i686" ] && { [[ "${file_info}" != *"32-bit"* ]] || { [[ "${file_info}" != *"80386"* ]] && [[ "${file_info}" != *"i386"* ]]; }; }; then
            echo "Error: Expected 32-bit x86 ELF for ${bin_path}, got: ${file_info}" >&2
            return 1
        fi
        if [ "${rpm_arch}" = "armv7hl" ] && { [[ "${file_info}" != *"32-bit"* ]] || [[ "${file_info}" != *"ARM"* ]] || [[ "${file_info}" == *"aarch64"* ]]; }; then
            echo "Error: Expected 32-bit ARM ELF for ${bin_path}, got: ${file_info}" >&2
            return 1
        fi
    fi
}

build_one_rpm() {
    local rpm_arch="$1"
    local bin_path
    bin_path="$(resolve_binary_for_rpm_arch "${rpm_arch}")"

    if [ ! -f "${bin_path}" ] && [ "${BUILD_BINARIES}" = true ]; then
        local preset
        preset="$(resolve_target_preset_for_rpm_arch "${rpm_arch}")"
        echo "===> Missing ${bin_path}; building via build-release.sh..."
        "${POLAR_ROOT}/scripts/build-release.sh" \
            --variant full \
            --version "${VERSION#v}" \
            --no-archive \
            --no-checksum \
            --dist-dir "${BIN_DIR}" \
            "${preset}"
    fi

    verify_static_binary "${bin_path}" "${rpm_arch}"

    local topdir
    topdir="$(mktemp -d "${TMPDIR:-/tmp}/polardns-rpm-${rpm_arch}.XXXXXX")"
    trap 'rm -rf "${topdir}"' RETURN

    mkdir -p "${topdir}"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}

    rpmbuild -bb \
        --target "${rpm_arch}-linux" \
        --define "_topdir ${topdir}" \
        --define "pkg_name ${PKG_NAME}" \
        --define "pkg_version ${RPM_VERSION}" \
        --define "pkg_release ${RELEASE}" \
        --define "binary_path ${bin_path}" \
        --define "repo_root ${POLAR_ROOT}" \
        "${POLAR_ROOT}/packaging/rpm/polardns.spec"

    local built_rpm
    built_rpm="$(find "${topdir}/RPMS" -name '*.rpm' -type f | head -n 1)"
    if [ -z "${built_rpm}" ] || [ ! -f "${built_rpm}" ]; then
        echo "Error: Expected RPM output missing in ${topdir}/RPMS" >&2
        return 1
    fi

    local out_rpm="${OUT_DIR}/${PKG_NAME}-${RPM_VERSION}-${RELEASE}.${rpm_arch}.rpm"
    cp -f "${built_rpm}" "${out_rpm}"

    if [ -n "${SIGN_GPG}" ]; then
        if ! command -v rpmsign >/dev/null 2>&1; then
            echo "Error: rpmsign not found for --sign-gpg" >&2
            return 1
        fi
        rpmsign --addsign \
            --define "_gpg_name ${SIGN_GPG}" \
            --define "_gpg_digest_algo sha256" \
            "${out_rpm}"
    fi

    echo "===> Built: ${out_rpm} ($(du -h "${out_rpm}" | awk '{print $1}'))"
}

for a in "${ARCHES[@]}"; do
    build_one_rpm "${a}"
done

echo ""
echo "All requested .rpm packages built in ${OUT_DIR}:"
ls -lh "${OUT_DIR}/"*.rpm
