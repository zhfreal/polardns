#!/usr/bin/env bash
# ==============================================================================
# PolarDNS Universal Debian / Ubuntu (.deb) Package Builder
#
# Builds XZ-compressed universal .deb packages (Debian 12+, Ubuntu 20.04+) for:
#   - stable: polardns (full), polardns-lean (tls,toml,wolfssl)
#   - testing: polardns-test (full), polardns-lean-test (tls,toml,wolfssl)
#   - architectures: amd64, arm64, i386, armhf
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POLAR_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DEFAULT_VERSION="$(grep -o 'pkg_version = "[^"]*"' "${POLAR_ROOT}/build.zig" | head -n1 | cut -d'"' -f2 || echo "1.24.0")"
VERSION="${VERSION:-${DEFAULT_VERSION}}"
REVISION="1"
CHANNEL="stable"    # stable | testing
VARIANT="all"       # full | lean | all
ARCH="all"          # amd64 | arm64 | i386 | armhf | all
BIN_DIR="${POLAR_ROOT}/release"
OUT_DIR="${POLAR_ROOT}/dist-pkg/deb"
BUILD_BINARIES=false

show_help() {
    cat <<EOF
PolarDNS Universal .deb Package Builder (Debian 12+, Ubuntu 20.04+)

Usage: $(basename "$0") [OPTIONS]

Options:
  --version <ver>       Package upstream version (default: ${DEFAULT_VERSION})
  --revision <rev>      Debian package revision (default: ${REVISION})
  --channel <ch>        Release channel: stable or testing (default: ${CHANNEL})
  --variant <mode>      Variant: full, lean, or all (default: ${VARIANT})
  --arch <arch>         Architecture: amd64, arm64, i386, armhf, or all (default: ${ARCH})
  --bin-dir <dir>       Directory containing built binaries (default: ${BIN_DIR})
  --out-dir <dir>       Output directory for .deb files (default: ${OUT_DIR})
  --build-binaries      Build missing binaries automatically via build-release.sh
  -h, --help            Show this help message

Examples:
  $(basename "$0") --variant all --arch all
  $(basename "$0") --channel testing --version 1.24.0-rc.1 --variant all --arch all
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
        --revision)
            REVISION="$2"
            shift 2
            ;;
        --revision=*)
            REVISION="${1#*=}"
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
        --variant)
            VARIANT="$2"
            shift 2
            ;;
        --variant=*)
            VARIANT="${1#*=}"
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

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "Error: dpkg-deb is required to build .deb packages." >&2
    exit 1
fi

# Convert SemVer prerelease (e.g. 1.24.0-rc.1) -> Debian tilde sort (1.24.0~rc.1)
to_deb_version() {
    local raw="${1#v}"
    if [[ "${raw}" == *-* ]]; then
        echo "${raw/-/\~}"
    else
        echo "${raw}"
    fi
}

DEB_VERSION="$(to_deb_version "${VERSION}")"
FULL_DEB_VERSION="${DEB_VERSION}-${REVISION}"

case "${CHANNEL}" in
    stable|testing) ;;
    *)
        echo "Error: Invalid --channel '${CHANNEL}' (expected: stable, testing)" >&2
        exit 1
        ;;
esac

VARIANTS=()
case "${VARIANT}" in
    full) VARIANTS=("full") ;;
    lean) VARIANTS=("lean") ;;
    all)  VARIANTS=("full" "lean") ;;
    *)
        echo "Error: Invalid --variant '${VARIANT}' (expected full, lean, or all)" >&2
        exit 1
        ;;
esac

ARCHES=()
case "${ARCH}" in
    amd64|x86_64)               ARCHES=("amd64") ;;
    arm64|aarch64)              ARCHES=("arm64") ;;
    i386|i686|x86)              ARCHES=("i386") ;;
    armhf|armv7|armv7l|armv7hl) ARCHES=("armhf") ;;
    all)                        ARCHES=("amd64" "arm64" "i386" "armhf") ;;
    *)
        echo "Error: Invalid --arch '${ARCH}' (expected amd64, arm64, i386, armhf, or all)" >&2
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

resolve_target_preset() {
    local arch="$1"
    case "${arch}" in
        amd64) echo "linux-amd64-musl" ;;
        arm64) echo "linux-arm64-musl" ;;
        i386)  echo "linux-x86-musl" ;;
        armhf) echo "linux-armv7-musl" ;;
        *)
            echo "Error: Unsupported deb architecture '${arch}'" >&2
            return 1
            ;;
    esac
}

resolve_binary_path() {
    local var="$1"
    local arch="$2"
    local preset
    preset="$(resolve_target_preset "${arch}")"
    local bin_name="polardns-${preset}"
    [ "${var}" = "lean" ] && bin_name="polardns-lean-${preset}"
    echo "${BIN_DIR}/${bin_name}"
}

verify_static_binary() {
    local bin_path="$1"
    local arch="$2"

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
        if [ "${arch}" = "amd64" ] && [[ "${file_info}" != *"x86-64"* ]]; then
            echo "Error: Expected x86-64 ELF for ${bin_path}, got: ${file_info}" >&2
            return 1
        fi
        if [ "${arch}" = "arm64" ] && [[ "${file_info}" != *"ARM aarch64"* ]]; then
            echo "Error: Expected ARM aarch64 ELF for ${bin_path}, got: ${file_info}" >&2
            return 1
        fi
        if [ "${arch}" = "i386" ] && { [[ "${file_info}" != *"32-bit"* ]] || { [[ "${file_info}" != *"80386"* ]] && [[ "${file_info}" != *"i386"* ]]; }; }; then
            echo "Error: Expected 32-bit x86 ELF for ${bin_path}, got: ${file_info}" >&2
            return 1
        fi
        if [ "${arch}" = "armhf" ] && { [[ "${file_info}" != *"32-bit"* ]] || [[ "${file_info}" != *"ARM"* ]] || [[ "${file_info}" == *"aarch64"* ]]; }; then
            echo "Error: Expected 32-bit ARM ELF for ${bin_path}, got: ${file_info}" >&2
            return 1
        fi
    fi
}

generate_copyright() {
    local dest="$1"
    cat > "${dest}" <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: PolarDNS
Source: https://github.com/zhfreal/polardns

Files: *
Copyright: PolarDNS Contributors
License: AGPL-3.0-only
 On Debian and Ubuntu systems, the complete text of the GNU Affero General
 Public License version 3 can be found in /usr/share/common-licenses/AGPL-3
 or in the upstream LICENSE file at https://github.com/zhfreal/polardns.
EOF
}

build_one_deb() {
    local var="$1"
    local arch="$2"
    local bin_path
    bin_path="$(resolve_binary_path "${var}" "${arch}")"

    if [ ! -f "${bin_path}" ] && [ "${BUILD_BINARIES}" = true ]; then
        local preset
        preset="$(resolve_target_preset "${arch}")"
        echo "===> Missing ${bin_path}; building via build-release.sh..."
        "${POLAR_ROOT}/scripts/build-release.sh" \
            --variant "${var}" \
            --version "${VERSION#v}" \
            --no-archive \
            --no-checksum \
            --dist-dir "${BIN_DIR}" \
            "${preset}"
    fi

    verify_static_binary "${bin_path}" "${arch}"

    local suffix=""
    local channel_note=""
    if [ "${CHANNEL}" = "testing" ]; then
        suffix="-test"
        channel_note=" (testing channel)"
    fi

    local pkg_name="polardns${suffix}"
    local summary="High-performance rule-based DNS proxy and router (full static build${channel_note})"
    local extra_desc=" This package provides the full-featured static musl build including DoT, DoH,
 DoQ, DoH3 (QUIC), TOML/YAML configuration, web-rules, ipset/nftables, and
 regex/keyword rule matching."

    if [ "${var}" = "lean" ]; then
        pkg_name="polardns-lean${suffix}"
        summary="High-performance rule-based DNS proxy and router (lean tls,toml,wolfssl${channel_note})"
        extra_desc=" This package provides the ultra-lean static musl build (features:
 tls,toml,wolfssl) optimized for minimal disk and memory footprint."
    fi

    if [ "${CHANNEL}" = "testing" ]; then
        extra_desc="${extra_desc}
 .
 Packaged from the PolarDNS testing/prerelease channel."
    fi

    local provides_line=""
    if [ "${pkg_name}" != "polardns" ]; then
        provides_line="Provides: polardns"$'\n'
    fi

    local conflict_pkg=""
    local p
    for p in "polardns" "polardns-lean" "polardns-test" "polardns-lean-test"; do
        if [ "${p}" != "${pkg_name}" ]; then
            conflict_pkg="${conflict_pkg:+${conflict_pkg}, }${p}"
        fi
    done

    local stage_dir
    stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/polardns-deb-${var}-${arch}.XXXXXX")"
    trap 'rm -rf "${stage_dir}"' RETURN

    # Stage filesystem tree with explicit 0755 directory permissions
    chmod 0755 "${stage_dir}"
    install -d -m 0755 \
        "${stage_dir}/DEBIAN" \
        "${stage_dir}/etc" \
        "${stage_dir}/etc/polardns" \
        "${stage_dir}/usr" \
        "${stage_dir}/usr/bin" \
        "${stage_dir}/usr/lib" \
        "${stage_dir}/usr/lib/systemd" \
        "${stage_dir}/usr/lib/systemd/system" \
        "${stage_dir}/usr/share" \
        "${stage_dir}/usr/share/doc" \
        "${stage_dir}/usr/share/doc/${pkg_name}" \
        "${stage_dir}/usr/share/doc/${pkg_name}/examples"

    install -m 0755 "${bin_path}" "${stage_dir}/usr/bin/polardns"
    install -m 0644 "${POLAR_ROOT}/packaging/common/polardns.service" \
        "${stage_dir}/usr/lib/systemd/system/polardns.service"
    install -m 0640 "${POLAR_ROOT}/packaging/common/config.toml" \
        "${stage_dir}/etc/polardns/config.toml"

    # Documentation and examples
    [ -f "${POLAR_ROOT}/README.md" ] && install -m 0644 "${POLAR_ROOT}/README.md" \
        "${stage_dir}/usr/share/doc/${pkg_name}/README.md"
    generate_copyright "${stage_dir}/usr/share/doc/${pkg_name}/copyright"
    chmod 0644 "${stage_dir}/usr/share/doc/${pkg_name}/copyright"

    if [ -d "${POLAR_ROOT}/examples" ]; then
        [ -f "${POLAR_ROOT}/examples/config.toml" ] && install -m 0644 "${POLAR_ROOT}/examples/config.toml" \
            "${stage_dir}/usr/share/doc/${pkg_name}/examples/config.toml"
        [ -f "${POLAR_ROOT}/examples/config.yaml" ] && install -m 0644 "${POLAR_ROOT}/examples/config.yaml" \
            "${stage_dir}/usr/share/doc/${pkg_name}/examples/config.yaml"
        [ -f "${POLAR_ROOT}/examples/upstreams.rules" ] && install -m 0644 "${POLAR_ROOT}/examples/upstreams.rules" \
            "${stage_dir}/usr/share/doc/${pkg_name}/examples/upstreams.rules"
        if [ -d "${POLAR_ROOT}/examples/rules" ]; then
            install -d -m 0755 "${stage_dir}/usr/share/doc/${pkg_name}/examples/rules"
            for f in "${POLAR_ROOT}/examples/rules/"*; do
                [ -f "$f" ] && install -m 0644 "$f" "${stage_dir}/usr/share/doc/${pkg_name}/examples/rules/"
            done
        fi
    fi

    # Conffiles & maintainer scripts
    printf "/etc/polardns/config.toml\n" > "${stage_dir}/DEBIAN/conffiles"
    install -m 0755 "${POLAR_ROOT}/packaging/deb/postinst" "${stage_dir}/DEBIAN/postinst"
    install -m 0755 "${POLAR_ROOT}/packaging/deb/prerm" "${stage_dir}/DEBIAN/prerm"
    install -m 0755 "${POLAR_ROOT}/packaging/deb/postrm" "${stage_dir}/DEBIAN/postrm"

    # Generate md5sums for non-conffile packaged files
    (
        cd "${stage_dir}"
        find usr -type f | LC_ALL=C sort | xargs md5sum > DEBIAN/md5sums
    )

    local installed_size_kb
    installed_size_kb="$(du -sk "${stage_dir}/usr" "${stage_dir}/etc" | awk '{s+=$1} END {print s}')"

    cat > "${stage_dir}/DEBIAN/control" <<EOF
Package: ${pkg_name}
Version: ${FULL_DEB_VERSION}
Section: net
Priority: optional
Architecture: ${arch}
Maintainer: PolarDNS Maintainers <https://github.com/zhfreal/polardns>
Homepage: https://github.com/zhfreal/polardns
Installed-Size: ${installed_size_kb}
Depends: ca-certificates, libcap2-bin
Recommends: systemd
${provides_line}Conflicts: ${conflict_pkg}
Replaces: ${conflict_pkg}
Description: ${summary}
 PolarDNS is a modern, high-performance rule-based DNS proxy and router
 supporting smart domain routing, encrypted DNS (DoT/DoH/DoQ/DoH3), local
 caching, adblocking, and Linux firewall set integration.
 .
${extra_desc}
EOF

    local out_deb="${OUT_DIR}/${pkg_name}_${FULL_DEB_VERSION}_${arch}.deb"
    # Force XZ compression + root ownership for Debian 12+ and Ubuntu 20.04+ compatibility
    dpkg-deb --root-owner-group -Zxz --build "${stage_dir}" "${out_deb}"
    echo "===> Built: ${out_deb} ($(du -h "${out_deb}" | awk '{print $1}'))"
}

for v in "${VARIANTS[@]}"; do
    for a in "${ARCHES[@]}"; do
        build_one_deb "${v}" "${a}"
    done
done

echo ""
echo "All requested .deb packages built in ${OUT_DIR}:"
ls -lh "${OUT_DIR}/"*.deb
