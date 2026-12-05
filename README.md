# PolarDNS

**PolarDNS** is a modern, high-performance rule-based DNS proxy and router designed for smart traffic splitting, privacy protection, and adblocking. It allows you to route DNS queries intelligently to different upstream resolvers (such as direct domestic DNS, secure encrypted DNS, or custom internal resolvers) based on flexible domain matching rules.

PolarDNS runs efficiently on everything from low-resource embedded home routers (such as OpenWrt) to high-concurrency cloud servers.

---

## 🌟 Key Features

* 🎯 **Smart Rule-Based Routing**: Route domains to specific upstream servers (e.g. `direct`, `proxy`, or custom groups) using widely-adopted Mihomo/Clash provider-domain and classical rule formats (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `+.example.com`, wildcards, and regex).
* 🔒 **All-in-One Encrypted DNS (Client & Server)**:
  * **Local Server**: Serve local network clients over DNS-over-HTTPS (DoH), DNS-over-HTTP/3 (DoH3), DNS-over-QUIC (DoQ, RFC 9250), DNS-over-TLS (DoT), and standard UDP/TCP.
  * **Upstreams**: Query remote upstreams via DoH (`https://`), DoH3 (`h3://`), DoQ (`doq://`), DoT (`tls://`), and standard UDP/TCP. Supports custom root CA certificate pinning (`|ca=/path/to/ca.pem`).
* 🛡️ **Built-in Adblocking**: Load one or more adblocking domain lists. Queries matching ad or tracker domains immediately receive `NXDOMAIN`, preventing unwanted connections before they reach your upstreams.
* ⚡ **Fastest Server Auto-Selection & Instant Failover**: Continuous background latency tracking automatically routes queries to the lowest-latency upstream server, applying immediate failover penalties if a server becomes slow or unreachable.
* 🔄 **Web-Fetched Rules & Zero-Downtime Hot Reload**: Fetch domain lists directly from remote URLs with configurable auto-refresh intervals. Updated rule files on disk are hot-reloaded seamlessly into memory without dropping client connections or restarting the daemon.
* 🧱 **Automatic Firewall Integration (ipset & nftables)**: Automatically add resolved IP addresses into Linux `ipset` or `nftables` sets for transparent proxying, traffic bypass, and policy routing.
* 📝 **Local Hosts & Custom Records**: Easily define local static DNS mappings or import existing system hosts files (`/etc/hosts`).
* 🪶 **Lightweight & Router-Friendly**: Designed with minimal CPU and memory footprints. Features specialized low-memory profiles optimized for OpenWrt and embedded routers (< 14 MB RAM usage).
* ⚙️ **User-Friendly Configuration**: Structured, easy-to-read TOML and YAML configuration files, alongside full CLI flag support.

---

## 🚀 Quick Start

### 1. Download or Build

Install via the official signed [Linux APT & DNF/YUM repositories](#-package-installation-apt--dnf--deb--rpm) (https://zhfreal.github.io/polardns/), download pre-built binaries or packages from [GitHub Releases](https://github.com/zhfreal/polardns/releases), or build from source with Zig 0.17+:

```bash
zig build -Doptimize=ReleaseFast
```

The compiled binary will be located at `zig-out/bin/polardns`.

### 2. Basic Command Line Usage

Run PolarDNS to split traffic between a local direct DNS and an encrypted upstream:

```bash
polardns \
    --bind-addr 127.0.0.1 \
    --bind-port 1054 \
    --direct-dns 223.5.5.5 \
    --proxy-dns https://1.1.1.1/dns-query \
    --upstream-rule /etc/polardns/rules/direct.yaml@direct \
    --upstream-rule /etc/polardns/rules/proxy.rules@proxy \
    --default-tag direct
```

---

## 💡 How It Works

Every DNS request received by PolarDNS is processed in a clean, predictable order:

1. **Local Overrides**: Checks local custom domain records and `/etc/hosts`.
2. **Adblock**: Checks configured adblocking domain lists. If matched, returns `NXDOMAIN` immediately.
3. **Local Cache**: Returns the cached response if available.
4. **Rule Matching**: Matches the requested domain against your configured rule lists from top to bottom. The first matching rule assigns the query to a target group (e.g., `direct`, `proxy`, or a custom group). If no rule matches, the `default-tag` is used.
5. **Upstream Resolution**: Routes the query to the fastest available upstream server configured for that tag.

---

## 📋 Configuration Guide

PolarDNS supports **TOML** (recommended) and **YAML** configuration files, automatically detected by file extension.

### Example Configuration (`config.toml`)

```toml
# Base working directory for resolving relative rule and certificate paths
workspace = "/etc/polardns"

# ==============================================================================
# Listeners (Where PolarDNS accepts queries)
# ==============================================================================
[listeners]
# Listen on local IPv4 and IPv6 loopback on port 1054
bind_addr = ["127.0.0.1", "::1"]
bind_port = [1054]

# Optional: Enable local encrypted DNS listeners
[listeners.tls]
enable_dot = false
dot_port = [853]

enable_doh = false
doh_port = [443]
doh_path = "/dns-query"
enable_doh3 = false   # HTTP/3 over QUIC

enable_doq = false   # DNS-over-QUIC (RFC 9250)
doq_port = [853]

cert_file = "/etc/polardns/tls/default.crt"
key_file = "/etc/polardns/tls/default.key"

# ==============================================================================
# Upstream Resolvers
# ==============================================================================
[upstreams.direct]
# Direct resolvers for local domains
servers = ["223.5.5.5", "119.29.29.29"]
# Add resolved IPs to firewall sets for direct routing
sets = ["direct_v4", "direct_v6"]

[upstreams.proxy]
# Encrypted resolvers for proxied domains
servers = [
    "tls://1.1.1.1:853",
    "https://1.1.1.1/dns-query",
    "h3://dns.google/dns-query"
]
# Add resolved IPs to firewall sets for proxy routing
sets = ["proxy_v4", "proxy_v6"]

# Bootstrap resolver used to resolve DoH/DoT upstream domain names
[upstreams.fallback]
servers = ["223.5.5.5"]

# Optional: Custom routing groups (e.g., for streaming or corporate networks)
[upstreams.groups.streaming]
servers = ["https://dns.example/dns-query"]
sets = ["streaming_v4"]

# ==============================================================================
# Built-in Adblocking
# ==============================================================================
adblock = [
    "/etc/polardns/rules/adblock.list"
]

# ==============================================================================
# Rule-Based Routing
# ==============================================================================
# Rules are evaluated in top-to-bottom order. First match wins.

# Example 1: Web-fetched remote rule list with 24-hour auto-refresh
# [[rules]]
# type = "upstream"
# path = "rules/remote-proxy.txt"
# url = "https://example.com/rules/proxy-domains.txt"
# refresh = 86400
# tag = "proxy"

# Example 2: Explicit inline domain list
[[rules]]
type = "upstream"
domains = [
    "DOMAIN-SUFFIX,google.com",
    "DOMAIN-KEYWORD,github",
    "*.wikipedia.org"
]
tag = "proxy"

# Example 3: Rule files
[[rules]]
type = "upstream"
path = "rules/direct-domains.yaml"
tag = "direct"

[[rules]]
type = "upstream"
path = "rules/proxy-domains.rules"
tag = "proxy"

[[rules]]
type = "upstream"
path = "rules/streaming.yaml"
tag = "streaming"

# Default fallback tag for unmatched queries
[[rules]]
type = "default"
tag = "direct"

# ==============================================================================
# DNS Caching
# ==============================================================================
[cache]
size = 4096              # Number of cached records (0 to disable)
stale = 86400            # Serve stale entries on network errors (in seconds)
db_path = "/var/cache/polardns/cache.db" # Persistent cache across restarts

# ==============================================================================
# Local Overrides & Hosts
# ==============================================================================
[hosts]
hosts_file = "/etc/hosts"

[hosts.rr_records]
"router.local" = ["192.168.1.1"]
"nas.local" = ["192.168.1.100"]

# ==============================================================================
# Logging
# ==============================================================================
[logging]
log_level = "info"
log_dns_match = "/var/log/polardns/match.log"   # Logs domain routing decisions
```

---

## 📂 Rule Formats & Syntax

PolarDNS supports standard rule formats used across modern network tools:

### Provider Domain Syntax (`.yaml` / `.list`)
```yaml
payload:
  - example.com          # Exact match only
  - '+.example.net'      # example.net and all subdomains (Recommended suffix match)
  - '.internal.example'  # Subdomains only
  - '*.cdn.example'      # Wildcard match
  - 'api?.example.org'   # Single character wildcard
```

### Classical Rule Syntax (`.rules`)
```text
DOMAIN,example.com
DOMAIN-SUFFIX,example.net
DOMAIN-KEYWORD,google
DOMAIN-WILDCARD,*.video.example
DOMAIN-REGEX,^(.+\.)?service\.org$
```

---

## 🔀 Upstream Protocols & Routing Modifiers

PolarDNS supports flexible upstream URL definitions:

| Protocol | Syntax Example | Notes |
| :--- | :--- | :--- |
| **UDP / TCP** | `1.1.1.1:53` or `1.1.1.1` | Tries UDP first, falls back to TCP on truncation |
| **UDP Only** | `udp://1.1.1.1:1053` | Standard UDP transport on custom port |
| **TCP Only** | `tcp://1.1.1.1:1053` | Standard TCP transport on custom port |
| **DNS-over-TLS (DoT)** | `tls://1.1.1.1:853` | Encrypted TLS transport |
| **DNS-over-HTTPS (DoH)** | `https://1.1.1.1/dns-query` | Encrypted HTTP/2 or HTTP/1.1 transport |
| **DNS-over-HTTP/3 (DoH3)** | `h3://1.1.1.1/dns-query` | Encrypted QUIC / HTTP/3 transport |
| **DNS-over-QUIC (DoQ)** | `doq://dns.adguard-dns.com:853` | RFC 9250 QUIC transport |

### Per-Upstream Attributes
You can customize upstream behavior by appending modifiers to the URL:
* **Custom CA Pinning**: `https://dns.internal/dns-query|ca=/etc/polardns/internal-ca.pem`
* **Linux Socket Mark (SO_MARK)**: `tls://1.1.1.1:853|mark=100`

---

## 🚦 Firewall Integration (ipset & nftables)

PolarDNS can dynamically add resolved IPv4 and IPv6 addresses into kernel firewall sets, enabling seamless policy routing and traffic splitting:

```bash
# Add resolved IPs for direct and proxy domains to ipset or nftables
polardns \
    --direct-sets direct_v4,direct_v6 \
    --proxy-sets proxy_v4,nft:inet:fw4:proxy_set
```

* **ipset**: Specify the set name directly (e.g. `direct_v4`).
* **nftables**: Use the format `nft:<family>:<table>:<set>` (e.g. `nft:inet:fw4:proxy_set`).

---

## 🛠️ Building & Installation

### Build Requirements
* Zig toolchain (Zig 0.17+).

```bash
# Build standard release
zig build -Doptimize=ReleaseFast
```

### Build Options & Features
PolarDNS supports granular build options configured at compile time:

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-Doptimize=ReleaseFast` / `ReleaseSmall` / `ReleaseSafe` | enum | `Debug` | Optimization mode (`.fast`, `.small`, `.safe`, `.debug`) |
| `-Dlean` | bool | `false` | Ultra-lean router preset (disables optional features, defaults to `.small` + `strip`) |
| `-Dtls` | bool | `false` | Enable TLS support (upstream DoT/DoH + local DoT/DoH listeners, wolfSSL) |
| `-Dquic` | bool | `false` | Enable QUIC / HTTP/3 support (upstream DoQ/DoH3 + local DoQ/DoH3 listeners) |
| `-Dtoml` | bool | `true` | Enable TOML configuration file parser (tomlc99 C library) |
| `-Dyaml` | bool | `!lean` | Enable Clash/Mihomo YAML configuration and rule parsing |
| `-Dipset` | bool | `!lean` | Enable Linux ipset and nftables support |
| `-Dhot-reload` | bool | `!lean` | Enable inotify-based rule hot reloading |
| `-Dweb-rules` | bool | `!lean` | Enable remote HTTP/HTTPS rule file fetching and refresh |
| `-Dfile-log` | bool | `!lean` | Enable file logging, log rotation, and match logging |
| `-Dregex` | bool | `!lean` | Enable `DOMAIN-REGEX` NFA engine |
| `-Dkeyword-match` | bool | `!lean` | Enable multi-pattern `DOMAIN-KEYWORD` matching |
| `-Dpie` | bool | `false` | Build Position Independent Executable (PIE) |
| `-Dstrip` | bool | `lean` | Strip debug symbols and unwind tables for smaller binary size |

Example building a fully featured production binary:
```bash
zig build -Doptimize=ReleaseFast -Dtls -Dquic -Dipset -Dstrip=true -Dpie=true
```

### Router / Low-Memory Build
For resource-constrained devices like OpenWrt routers with 32MB–64MB RAM, build with `ReleaseSmall`, stripped debug symbols, and PIE:

```bash
zig build -Doptimize=ReleaseSmall -Dstrip=true -Dpie=true
```

### Running Tests
Execute the full test suite across all subsystems:

```bash
zig build test
```

---

## 📦 Package Installation (APT / DNF / `.deb` / `.rpm`)

Official GPG-signed Linux package repositories are hosted at https://zhfreal.github.io/polardns/. Pre-built static musl packages automatically create the dedicated `polardns` system user, install `/etc/polardns/config.toml` and `/usr/lib/systemd/system/polardns.service`, grant `CAP_NET_BIND_SERVICE`, `CAP_NET_ADMIN`, and `CAP_NET_RAW` on both the systemd unit and `/usr/bin/polardns`, and start PolarDNS listening on `127.0.0.1:1054` / `[::1]:1054`.

| Item | Details |
| :--- | :--- |
| **Repository Portal** | https://zhfreal.github.io/polardns/ |
| **GPG Signing Key** | https://zhfreal.github.io/polardns/gpg.key (RSA-4096, fingerprint `7413D5883D9779FA632476534F684EF7510D1CC5`) |
| **APT Repository** (Debian 12+, Ubuntu 20.04+) | `https://zhfreal.github.io/polardns/apt` — suites: `stable`, `testing`; component: `main`; arch: `amd64`, `arm64`, `i386`, `armhf`; packages: `polardns`, `polardns-lean` (`stable`), `polardns-test`, `polardns-lean-test` (`testing`) |
| **DNF / YUM Repository** (RHEL 8+, CentOS Stream 9+, Fedora 43+) | `https://zhfreal.github.io/polardns/rpm/{stable,testing}/$basearch/` — arch: `x86_64`, `aarch64`, `i686`, `armv7hl`; packages: `polardns` (`stable`), `polardns-test` (`testing`); repo files: `polardns.repo`, `polardns-testing.repo` |

### Debian 12+ / Ubuntu 20.04+ (APT Repository)

**Stable channel:**
```bash
curl -fsSL https://zhfreal.github.io/polardns/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/polardns-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/polardns-archive-keyring.gpg] https://zhfreal.github.io/polardns/apt stable main" | sudo tee /etc/apt/sources.list.d/polardns.list
sudo apt-get update
sudo apt-get install -y polardns       # Full-featured (DoT/DoH/DoQ/DoH3, YAML, ipset, regex)
# Or lean build (tls,toml,wolfssl):
# sudo apt-get install -y polardns-lean
```

**Testing channel (prereleases):**
```bash
curl -fsSL https://zhfreal.github.io/polardns/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/polardns-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/polardns-archive-keyring.gpg] https://zhfreal.github.io/polardns/apt testing main" | sudo tee /etc/apt/sources.list.d/polardns-testing.list
sudo apt-get update
sudo apt-get install -y polardns-test
# Or lean testing build:
# sudo apt-get install -y polardns-lean-test
```

### RHEL 8+ / CentOS Stream 9+ / Fedora 43+ (DNF / YUM Repository)

**Stable channel:**
```bash
sudo curl -fsSL https://zhfreal.github.io/polardns/rpm/polardns.repo -o /etc/yum.repos.d/polardns.repo
sudo dnf install -y polardns
```

**Testing channel (prereleases):**
```bash
sudo curl -fsSL https://zhfreal.github.io/polardns/rpm/polardns-testing.repo -o /etc/yum.repos.d/polardns-testing.repo
sudo dnf install -y polardns-test
```

### Standalone `.deb` / `.rpm` Installation

Download `.deb` or `.rpm` files from [GitHub Releases](https://github.com/zhfreal/polardns/releases):

```bash
# Debian / Ubuntu
sudo apt-get install ./polardns_<version>-1_amd64.deb

# RHEL / CentOS / Fedora
sudo dnf install ./polardns-<version>-1.x86_64.rpm
```

After installation, customize `/etc/polardns/config.toml` (e.g., set `bind_port = [53]` or configure interfaces/upstreams), restart, and verify status:

```bash
sudoedit /etc/polardns/config.toml
sudo systemctl restart polardns
sudo systemctl status polardns
```

---

## 🔧 Maintainer Release & Repository Setup

To enable signed APT/RPM repository publishing on GitHub Pages (`gh-pages`):

1. **Generate a passphrase-less RSA-4096 GPG signing key** (with SHA-256/SHA-512 preferences for RHEL 8+ and Fedora 43 `rpm-sequoia` compatibility):
   ```bash
   gpg --full-generate-key  # RSA 4096, SHA256/SHA512, no passphrase
   gpg --armor --export-secret-keys <KEY_FINGERPRINT> > private.asc
   ```
2. **Add the GitHub Actions Secret** in `Settings → Secrets and variables → Actions`:
   - `GPG_PRIVATE_KEY`: Contents of `private.asc`
3. **Enable GitHub Pages** in `Settings → Pages`:
   - Source: **Deploy from a branch** → Branch: `gh-pages` / `(root)`

Local package building:
```bash
./scripts/build-release.sh --variant both --musl
./scripts/build-deb.sh --variant all --arch all
./scripts/build-rpm.sh --arch all
```

---

## 📦 Manual Systemd Service Deployment

A sample systemd service file is provided at [`examples/polardns.service`](examples/polardns.service).

### Quick Setup

```bash
# 1. Install binary
sudo install -Dm755 zig-out/bin/polardns /usr/local/bin/polardns

# 2. Setup configuration directory
sudo install -d /etc/polardns /var/cache/polardns /var/log/polardns
sudo install -Dm644 examples/config.toml /etc/polardns/config.toml
sudo install -Dm644 examples/upstreams.rules /etc/polardns/upstreams.rules

# 3. Install systemd service
sudo install -Dm644 examples/polardns.service /etc/systemd/system/polardns.service

# 4. Enable and start
sudo systemctl daemon-reload
sudo systemctl enable --now polardns
```

To run with non-root security privileges, PolarDNS requests `CAP_NET_BIND_SERVICE` (to bind low ports), `CAP_NET_ADMIN` (for firewall set sync), and `CAP_NET_RAW` (for interface binding).

---

## ⚖️ License

Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE) for details.
