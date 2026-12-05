#!/usr/bin/env bash
# ==============================================================================
# PolarDNS APT & DNF/YUM Package Repository Generator (GitHub Pages)
#
# Generates and GPG-signs APT (Debian 12+/Ubuntu 20.04+) and RPM (RHEL 8+/
# CentOS Stream 9+/Fedora 43+) repository trees across stable & testing channels.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POLAR_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

REPO_DIR=""
CHANNEL="stable"       # stable | testing
DEB_DIR=""
RPM_DIR=""
GPG_KEY="${GPG_KEY:-}"
KEEP_VERSIONS=5
BASE_URL="${BASE_URL:-https://zhfreal.github.io/polardns}"

show_help() {
    cat <<EOF
PolarDNS APT & RPM Repository Generator

Usage: $(basename "$0") [OPTIONS]

Options:
  --repo-dir <dir>       Target GitHub Pages repository directory (required)
  --channel <name>       Target channel: stable or testing (default: ${CHANNEL})
  --deb-dir <dir>        Directory containing .deb files to add
  --rpm-dir <dir>        Directory containing .rpm files to add
  --gpg-key <key>        GPG key ID or fingerprint for signing metadata
  --keep-versions <N>    Max versions to retain per package/arch (default: ${KEEP_VERSIONS})
  --base-url <url>       Public base URL (default: ${BASE_URL})
  -h, --help             Show this help message

Environment:
  GPG_PASSPHRASE         Optional passphrase for the GPG signing key
EOF
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            show_help
            ;;
        --repo-dir)
            REPO_DIR="$2"
            shift 2
            ;;
        --repo-dir=*)
            REPO_DIR="${1#*=}"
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
        --deb-dir)
            DEB_DIR="$2"
            shift 2
            ;;
        --deb-dir=*)
            DEB_DIR="${1#*=}"
            shift
            ;;
        --rpm-dir)
            RPM_DIR="$2"
            shift 2
            ;;
        --rpm-dir=*)
            RPM_DIR="${1#*=}"
            shift
            ;;
        --gpg-key)
            GPG_KEY="$2"
            shift 2
            ;;
        --gpg-key=*)
            GPG_KEY="${1#*=}"
            shift
            ;;
        --keep-versions)
            KEEP_VERSIONS="$2"
            shift 2
            ;;
        --keep-versions=*)
            KEEP_VERSIONS="${1#*=}"
            shift
            ;;
        --base-url)
            BASE_URL="$2"
            shift 2
            ;;
        --base-url=*)
            BASE_URL="${1#*=}"
            shift
            ;;
        *)
            echo "Error: Unknown option '$1'" >&2
            exit 1
            ;;
    esac
done

if [ -z "${REPO_DIR}" ]; then
    echo "Error: --repo-dir is required" >&2
    exit 1
fi

case "${CHANNEL}" in
    stable|testing) ;;
    *)
        echo "Error: Invalid --channel '${CHANNEL}' (expected stable or testing)" >&2
        exit 1
        ;;
esac

mkdir -p "${REPO_DIR}"
REPO_DIR="$(cd "${REPO_DIR}" && pwd)"
BASE_URL="${BASE_URL%/}"

GPG_PASS_FILE=""
cleanup() {
    if [ -n "${GPG_PASS_FILE}" ] && [ -f "${GPG_PASS_FILE}" ]; then
        rm -f "${GPG_PASS_FILE}"
    fi
}
trap cleanup EXIT

if [ -n "${GPG_PASSPHRASE:-}" ]; then
    GPG_PASS_FILE="$(mktemp "${TMPDIR:-/tmp}/polardns-gpg-pass.XXXXXX")"
    chmod 0600 "${GPG_PASS_FILE}"
    printf '%s' "${GPG_PASSPHRASE}" > "${GPG_PASS_FILE}"
fi

gpg_cmd() {
    local args=(--batch --yes --pinentry-mode loopback)
    if [ -n "${GPG_PASS_FILE}" ] && [ -s "${GPG_PASS_FILE}" ]; then
        args+=(--passphrase-file "${GPG_PASS_FILE}")
    fi
    gpg "${args[@]}" "$@"
}

if [ -n "${GPG_KEY}" ]; then
    if ! command -v gpg >/dev/null 2>&1; then
        echo "Error: gpg not found for --gpg-key" >&2
        exit 1
    fi
    gpg_cmd --armor --export "${GPG_KEY}" > "${REPO_DIR}/gpg.key"
    echo "===> Exported GPG public key to ${REPO_DIR}/gpg.key"
fi

# Sort version strings using dpkg --compare-versions (handles ~rc prereleases properly)
prune_old_debs() {
    local pool_dir="$1"
    local keep="$2"
    [ -d "${pool_dir}" ] || return 0

    local -A groups=()
    local f pkg arch ver
    for f in "${pool_dir}"/*.deb; do
        [ -f "$f" ] || continue
        pkg="$(dpkg-deb -f "$f" Package)"
        arch="$(dpkg-deb -f "$f" Architecture)"
        groups["${pkg}:${arch}"]+="$f"$'\n'
    done

    local key files_str sorted=()
    for key in "${!groups[@]}"; do
        files_str="${groups[$key]}"
        mapfile -t sorted < <(
            while IFS= read -r path; do
                [ -n "${path}" ] || continue
                ver="$(dpkg-deb -f "${path}" Version)"
                printf '%s\t%s\n' "${ver}" "${path}"
            done <<< "${files_str}" | python3 -c '
import functools, subprocess, sys
rows = [line.rstrip("\n").split("\t", 1) for line in sys.stdin if "\t" in line]
def cmp_ver(a, b):
    if a[0] == b[0]:
        return 0
    rc = subprocess.run(["dpkg", "--compare-versions", a[0], "gt", b[0]]).returncode
    return -1 if rc == 0 else 1
rows.sort(key=functools.cmp_to_key(cmp_ver))
for _, path in rows:
    print(path)
'
        )
        local i
        for (( i=keep; i<${#sorted[@]}; i++ )); do
            echo "Pruning old .deb: $(basename "${sorted[$i]}")"
            rm -f "${sorted[$i]}"
        done
    done
}

prune_old_rpms() {
    local pkg_dir="$1"
    local keep="$2"
    [ -d "${pkg_dir}" ] || return 0

    local -A groups=()
    local f name arch evr
    for f in "${pkg_dir}"/*.rpm; do
        [ -f "$f" ] || continue
        name="$(rpm -qp --qf '%{NAME}' "$f" 2>/dev/null || true)"
        arch="$(rpm -qp --qf '%{ARCH}' "$f" 2>/dev/null || true)"
        [ -n "${name}" ] || continue
        groups["${name}:${arch}"]+="$f"$'\n'
    done

    local key files_str sorted=()
    for key in "${!groups[@]}"; do
        files_str="${groups[$key]}"
        mapfile -t sorted < <(
            while IFS= read -r path; do
                [ -n "${path}" ] || continue
                evr="$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "${path}" 2>/dev/null)"
                printf '%s\t%s\n' "${evr}" "${path}"
            done <<< "${files_str}" | python3 -c '
import functools, re, sys
def ver_key(v):
    parts = re.split(r"([~^.]|-)", v)
    out = []
    for p in parts:
        if not p or p in ".-":
            continue
        if p == "~":
            out.append((0, 0, ""))
        elif p == "^":
            out.append((1, 0, ""))
        elif p.isdigit():
            out.append((2, int(p), ""))
        else:
            out.append((3, 0, p))
    return out
def cmp_evr(a, b):
    ka, kb = ver_key(a[0]), ver_key(b[0])
    return -1 if ka > kb else (1 if ka < kb else 0)
rows = [line.rstrip("\n").split("\t", 1) for line in sys.stdin if "\t" in line]
rows.sort(key=functools.cmp_to_key(cmp_evr))
for _, path in rows:
    print(path)
'
        )
        local i
        for (( i=keep; i<${#sorted[@]}; i++ )); do
            echo "Pruning old .rpm: $(basename "${sorted[$i]}")"
            rm -f "${sorted[$i]}"
        done
    done
}

update_apt_channel() {
    local ch="$1"
    local apt_root="${REPO_DIR}/apt"
    local pool_dir="${apt_root}/pool/${ch}/p/polardns"
    mkdir -p "${pool_dir}"

    if [ -n "${DEB_DIR}" ] && [ -d "${DEB_DIR}" ]; then
        shopt -s nullglob
        local debs=("${DEB_DIR}"/*.deb)
        shopt -u nullglob
        if [ ${#debs[@]} -gt 0 ]; then
            cp -f "${debs[@]}" "${pool_dir}/"
        fi
    fi

    if [ "${ch}" = "testing" ]; then
        rm -f "${pool_dir}/"polardns_*.deb "${pool_dir}/"polardns-lean_*.deb
    fi

    prune_old_debs "${pool_dir}" "${KEEP_VERSIONS}"

    if ! command -v dpkg-scanpackages >/dev/null 2>&1 || ! command -v apt-ftparchive >/dev/null 2>&1; then
        echo "Error: dpkg-scanpackages and apt-ftparchive are required to build APT metadata." >&2
        exit 1
    fi

    (
        cd "${apt_root}"
        local arch comp_dir
        for arch in amd64 arm64 i386 armhf; do
            comp_dir="dists/${ch}/main/binary-${arch}"
            mkdir -p "${comp_dir}"
            dpkg-scanpackages --multiversion --arch "${arch}" "pool/${ch}" > "${comp_dir}/Packages"
            gzip -9 -k -f "${comp_dir}/Packages"
            xz -9 -k -f "${comp_dir}/Packages"
        done

        local rel_dir="dists/${ch}"
        rm -f "${rel_dir}/Release" "${rel_dir}/Release.gpg" "${rel_dir}/InRelease"
        apt-ftparchive \
            -o "APT::FTPArchive::Release::Origin=PolarDNS" \
            -o "APT::FTPArchive::Release::Label=PolarDNS" \
            -o "APT::FTPArchive::Release::Suite=${ch}" \
            -o "APT::FTPArchive::Release::Codename=${ch}" \
            -o "APT::FTPArchive::Release::Architectures=amd64 arm64 i386 armhf" \
            -o "APT::FTPArchive::Release::Components=main" \
            -o "APT::FTPArchive::Release::Description=PolarDNS APT Repository (${ch})" \
            release "${rel_dir}" > "${rel_dir}/Release.tmp"
        mv -f "${rel_dir}/Release.tmp" "${rel_dir}/Release"

        if [ -n "${GPG_KEY}" ]; then
            gpg_cmd --local-user "${GPG_KEY}" --digest-algo SHA512 --clearsign \
                -o "${rel_dir}/InRelease" "${rel_dir}/Release"
            gpg_cmd --local-user "${GPG_KEY}" --digest-algo SHA512 --armor --detach-sign \
                -o "${rel_dir}/Release.gpg" "${rel_dir}/Release"
        fi
    )
    echo "===> Updated APT channel '${ch}' in ${apt_root}/dists/${ch}"
}

update_rpm_channel() {
    local ch="$1"
    local rpm_root="${REPO_DIR}/rpm"

    if ! command -v createrepo_c >/dev/null 2>&1; then
        echo "Error: createrepo_c is required to build RPM repository metadata." >&2
        exit 1
    fi

    local rpm_arch pkg_dir ch_arch_dir
    for rpm_arch in x86_64 aarch64 i686 armv7hl; do
        ch_arch_dir="${rpm_root}/${ch}/${rpm_arch}"
        pkg_dir="${ch_arch_dir}/Packages"
        mkdir -p "${pkg_dir}"

        if [ -n "${RPM_DIR}" ] && [ -d "${RPM_DIR}" ]; then
            shopt -s nullglob
            local rpms=("${RPM_DIR}"/*."${rpm_arch}".rpm)
            shopt -u nullglob
            if [ ${#rpms[@]} -gt 0 ]; then
                cp -f "${rpms[@]}" "${pkg_dir}/"
            fi
        fi

        if [ "${ch}" = "testing" ]; then
            rm -f "${pkg_dir}/"polardns-[0-9]*.rpm
        fi

        prune_old_rpms "${pkg_dir}" "${KEEP_VERSIONS}"

        rm -rf "${ch_arch_dir}/repodata"
        createrepo_c --checksum sha256 "${ch_arch_dir}"

        if [ -n "${GPG_KEY}" ]; then
            gpg_cmd --local-user "${GPG_KEY}" --digest-algo SHA256 --armor --detach-sign \
                -o "${ch_arch_dir}/repodata/repomd.xml.asc" \
                "${ch_arch_dir}/repodata/repomd.xml"
        fi
    done

    cat > "${rpm_root}/polardns.repo" <<EOF
[polardns]
name=PolarDNS Repository (stable)
baseurl=${BASE_URL}/rpm/stable/\$basearch/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=${BASE_URL}/gpg.key
EOF

    cat > "${rpm_root}/polardns-testing.repo" <<EOF
[polardns-testing]
name=PolarDNS Repository (testing)
baseurl=${BASE_URL}/rpm/testing/\$basearch/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=${BASE_URL}/gpg.key
EOF

    echo "===> Updated RPM channel '${ch}' in ${rpm_root}/${ch}"
}

update_apt_channel "${CHANNEL}"
update_rpm_channel "${CHANNEL}"

if [ -f "${POLAR_ROOT}/packaging/repo/index.html" ]; then
    cp -f "${POLAR_ROOT}/packaging/repo/index.html" "${REPO_DIR}/index.html"
fi
touch "${REPO_DIR}/.nojekyll"

echo "===> Repository updated successfully at ${REPO_DIR}"
