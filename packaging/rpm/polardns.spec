%global _binary_payload w2.xzdio
%global _binary_filedigest_algorithm 8
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

%{!?pkg_name: %define pkg_name polardns}
%{!?pkg_version: %define pkg_version 1.24.1}
%{!?pkg_release: %define pkg_release 1}

Name:           %{pkg_name}
Version:        %{pkg_version}
Release:        %{pkg_release}
Summary:        High-performance rule-based DNS proxy and router (static build)

License:        AGPL-3.0-only
URL:            https://github.com/zhfreal/polardns
AutoReqProv:    no

Requires:       ca-certificates
Requires(pre):  shadow-utils
Requires(post): libcap
Recommends:     systemd

%if "%{pkg_name}" == "polardns-test"
Provides:       polardns = %{version}-%{release}
Conflicts:      polardns
%else
Conflicts:      polardns-test
%endif

%description
PolarDNS is a modern, high-performance rule-based DNS proxy and router
supporting smart domain routing, encrypted DNS (DoT/DoH/DoQ/DoH3), local
caching, adblocking, and Linux firewall set integration.

This package provides the full-featured static musl build with systemd
integration, dedicated polardns system user, and Linux network capabilities.

%prep
# Pre-built static binary packaged directly from %{binary_path}

%build
# Nothing to compile here

%install
rm -rf %{buildroot}
install -d -m 0755 \
    %{buildroot}/usr/bin \
    %{buildroot}/usr/lib/systemd/system \
    %{buildroot}/etc/polardns \
    %{buildroot}/etc/polardns/rules \
    %{buildroot}/var/lib/polardns \
    %{buildroot}/var/cache/polardns \
    %{buildroot}/var/log/polardns \
    %{buildroot}/usr/share/licenses/%{name} \
    %{buildroot}/usr/share/doc/%{name}/examples/rules

install -m 0755 "%{binary_path}" %{buildroot}/usr/bin/polardns
install -m 0644 "%{repo_root}/packaging/common/polardns.service" %{buildroot}/usr/lib/systemd/system/polardns.service
install -m 0640 "%{repo_root}/packaging/common/config.toml" %{buildroot}/etc/polardns/config.toml

if [ -f "%{repo_root}/LICENSE" ]; then
    install -m 0644 "%{repo_root}/LICENSE" %{buildroot}/usr/share/licenses/%{name}/LICENSE
fi
if [ -f "%{repo_root}/README.md" ]; then
    install -m 0644 "%{repo_root}/README.md" %{buildroot}/usr/share/doc/%{name}/README.md
fi
if [ -f "%{repo_root}/examples/config.toml" ]; then
    install -m 0644 "%{repo_root}/examples/config.toml" %{buildroot}/usr/share/doc/%{name}/examples/config.toml
fi
if [ -f "%{repo_root}/examples/config.yaml" ]; then
    install -m 0644 "%{repo_root}/examples/config.yaml" %{buildroot}/usr/share/doc/%{name}/examples/config.yaml
fi
if [ -f "%{repo_root}/examples/upstreams.rules" ]; then
    install -m 0644 "%{repo_root}/examples/upstreams.rules" %{buildroot}/usr/share/doc/%{name}/examples/upstreams.rules
fi
if [ -d "%{repo_root}/examples/rules" ]; then
    for f in "%{repo_root}/examples/rules/"*; do
        [ -f "$f" ] && install -m 0644 "$f" %{buildroot}/usr/share/doc/%{name}/examples/rules/
    done
fi

%pre
if ! getent group polardns >/dev/null 2>&1; then
    groupadd --system polardns
fi
if ! getent passwd polardns >/dev/null 2>&1; then
    useradd --system \
        --gid polardns \
        --home-dir /var/lib/polardns \
        --no-create-home \
        --shell /usr/sbin/nologin \
        --comment "PolarDNS service user" \
        polardns
fi

%post
if command -v setcap >/dev/null 2>&1; then
    if ! setcap 'cap_net_bind_service,cap_net_admin,cap_net_raw=+ep' /usr/bin/polardns; then
        echo "Warning: Failed to set file capabilities on /usr/bin/polardns (unsupported filesystem or unprivileged container)." >&2
    fi
else
    echo "Warning: setcap not found; /usr/bin/polardns relies on systemd AmbientCapabilities." >&2
fi

if command -v restorecon >/dev/null 2>&1; then
    restorecon -R /usr/bin/polardns /usr/lib/systemd/system/polardns.service \
        /etc/polardns /var/lib/polardns /var/cache/polardns /var/log/polardns >/dev/null 2>&1 || true
fi

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    if [ "$1" -eq 1 ]; then
        systemctl enable --now polardns.service || true
    elif [ "$1" -ge 2 ]; then
        systemctl try-restart polardns.service || true
    fi
fi

cat <<'EOF'
------------------------------------------------------------------------
PolarDNS installed!
  - Service user : polardns (system account)
  - Config file  : /etc/polardns/config.toml
  - Default bind : 127.0.0.1:1054, [::1]:1054

Next steps:
  1. Edit /etc/polardns/config.toml to customize listeners (e.g. port 53,
     interface binding), upstreams, and routing rules.
  2. Apply changes:
       sudo systemctl restart polardns
     Check logs:
       sudo journalctl -u polardns -f
------------------------------------------------------------------------
EOF

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop polardns.service || true
    systemctl disable polardns.service || true
fi

%postun
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi

%files
%attr(0755, root, root) %caps(cap_net_bind_service,cap_net_admin,cap_net_raw=ep) /usr/bin/polardns
%attr(0644, root, root) /usr/lib/systemd/system/polardns.service
%dir %attr(0755, root, polardns) /etc/polardns
%dir %attr(0750, polardns, polardns) /etc/polardns/rules
%config(noreplace) %attr(0640, root, polardns) /etc/polardns/config.toml
%dir %attr(0750, polardns, polardns) /var/lib/polardns
%dir %attr(0750, polardns, polardns) /var/cache/polardns
%dir %attr(0750, polardns, polardns) /var/log/polardns
%dir %attr(0755, root, root) /usr/share/licenses/%{name}
%attr(0644, root, root) /usr/share/licenses/%{name}/LICENSE
%dir %attr(0755, root, root) /usr/share/doc/%{name}
%attr(0644, root, root) /usr/share/doc/%{name}/README.md
%dir %attr(0755, root, root) /usr/share/doc/%{name}/examples
%attr(0644, root, root) /usr/share/doc/%{name}/examples/config.toml
%attr(0644, root, root) /usr/share/doc/%{name}/examples/config.yaml
%attr(0644, root, root) /usr/share/doc/%{name}/examples/upstreams.rules
%dir %attr(0755, root, root) /usr/share/doc/%{name}/examples/rules
%attr(0644, root, root) /usr/share/doc/%{name}/examples/rules/*

%changelog
* Thu Dec 24 2026 PolarDNS Maintainers <https://github.com/zhfreal/polardns> - 1.24.1-1
- Fix wolfSSL TLS 1.3 session cache corruption and permanent decrypt_error lockout on DoT/DoH
- Disable unused wolfSSL internal global session cache on DoH3/DoQ client contexts

* Sat Dec 05 2026 PolarDNS Maintainers <https://github.com/zhfreal/polardns> - 1.24.0-1
- Add 32-bit Linux (i686/armv7hl) and Windows (x86) compatibility and packaging

* Tue Dec 01 2026 PolarDNS Maintainers <https://github.com/zhfreal/polardns> - 1.23.2-1
- Universal static musl RPM packaging for RHEL 8+, CentOS Stream 9+, and Fedora 43+
