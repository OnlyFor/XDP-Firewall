[![XDP Firewall Build Workflow](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/build.yml/badge.svg)](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/build.yml) [![XDP Firewall Run Workflow](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/run.yml/badge.svg)](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/run.yml)

> **English** | [简体中文](./README.zh-CN.md)

XDP Firewall filters incoming Ethernet traffic on Linux hosts at the earliest point in the network stack. It combines stateless header/protocol prefiltering with local kernel socket lookups, `BPF_PROG_TYPE_SOCK_OPS` handshake/close signals, cgroup v2 UDP socket-identity hooks, dynamic rate-aware flow caching, and automatic/manual source bans—without conntrack or fixed ephemeral port ranges.

![Demo Run](./images/run.gif)

## Documentation

| Guide | Contents |
|---|---|
| **[Architecture & Pipeline](./docs/architecture.md)** | Stage 0–7 + Fast Path table, rate-limit scope table, TCP/QUIC/WG prefilters, `sock_ops`, `abuse_profile` scoring & exemption matrix, `block_time`/`allow_time` interactions, map sizing, BPF loops |
| **[Packet Lifecycle & Branch Decisions](./docs/packet_flow.md)** | Trace prefilters, bypasses, rules, final verdicts and `sock_ops` callbacks |
| **[Data Plane Functions & Reverse Call Chains](./docs/hotspot_callchains.md)** | Function index, call sites, ban flags, cache generations and loop bounds |
| **[Configuration Reference](./docs/configuration.md)** | `xdpfw.conf` settings & rule schema, IP/TCP/UDP/ICMP options, local address checks, runtime example, key build-time options ([`src/common/config.h`](./src/common/config.h)) |
| **[Operations, CLI & Troubleshooting](./docs/operations.md)** | `make check-host`, `xdpfw --audit`, **common false-positive & tuning table**, systemd/logrotate, reloads & ban snapshots, `xdpfw-add`/`xdpfw-del`, FAQ |
| **[Logging, `[STATS]` & Reason Codes](./docs/observability.md)** | `[STATS]` cumulative vs per-second format, `[ROLLUP]` delta ledger (`stats.log`), real-time event tags (`[FILTER]`, `[ABUSE]`, `[PORT_SCAN]`, `[OUTBOUND]`), complete XDP reason code dictionary |
| **[Codebase & Module Guide](./docs/codebase.md)** | Complete `src/` directory & file map (`common`, `xdp`, `loader`, `rule_add`, `rule_del`), include/dependency graph, and where to place new code |
| **[Testing & Verification](./docs/testing.md)** | Rootless test suites (`make test TESTS=...`), differential packet tracing, `check-configs`, kernel `check-verifier`, `BPF_PROG_TEST_RUN` policy tests |

## Features Overview

Choose optional features in [`src/common/config.h`](./src/common/config.h) before compilation; runtime settings live in `/etc/xdpfw/xdpfw.conf`.

* **XDP Multi-Stage Pipeline (Stage 0–7)** — Filters ARP/NDP, bogons, LAND attacks, IP fragments, active bans, junk/amplification ports, malformed TCP SYNs, UDP 443 QUIC headers, and UDP 51820 WireGuard headers before rule evaluation.
* **Port-Range-Free Outbound Bypass & Dynamic Allow Cache** — Identifies active TCP (`sock_ops`) and connected/unconnected UDP (cgroup socket-identity hooks, covering QUIC/DNS/NTP/WG) replies before inbound policy with zero conntrack or fixed ephemeral port ranges, preserves peer state across restarts via systemd `FDSTORE`, and caches eligible inbound flows with dynamic `map_cache_caps` auto-synced to active rate-limited DROP rules.
* **Automatic Abuse & Port-Scan Defenses** — Combines `PORT_SCAN` (cross-protocol TCP/UDP) and hot-reloadable `abuse_profile` (`relaxed` / `balanced` / `strict`) with `sock_ops` half-SYN refund, empty or short-reply close scoring, and outbound shield warm-up.
* **Dynamic Rules & Static CIDR Denies** — First-match-wins IPv4/IPv6 rules with per-IP and per-flow PPS/BPS limits, atomic rule bank switching, and optional Stage 2 IPv4/IPv6 CIDR tries (`ENABLE_IP_RANGE_DROP`).
* **Observability & Live CLI** — Real-time `[STATS]` with per-rule inline breakdown and RX pass/drop bytes, 256 KiB ring-buffer event logging, persistent ban snapshots (`preserve_blocks`), pinned-map CLI tools (`xdpfw-add`, `xdpfw-del`), and companion diagnostics (`xdpfw-trace`, `xdpfw-cpu`, `xdpfw-report`, `xdpfw-recovery`).

## Defense Coverage Matrix

The table below summarizes the default checks; actual scoring and bans depend on packet eligibility, exemptions, and map write outcomes (see the [architecture guide](./docs/architecture.md) for exact conditions).

| Threat / Scan Pattern | Examples | Coverage & Mechanism |
|---|---|---|
| **Malformed L3 / Fragments / LAND** | Bogons, `TTL=0`, `src==dst`, IP fragments, Smurf | **Stage 1 + 4** — Drops malformed IP, IPv4 fragments, and IPv6 base Next Header 44 before rules; Stage 4 also checks ICMP destinations |
| **ICMP Flood / Fake PMTUD / OS Probe** | Ping flood, forged ICMP errors, `Echo code!=0` | **Stage 4** — Checks type, code, and quoted headers; shared 20 PPS per-source cap before separate Echo/Error global buckets (cannot authenticate sender identity) |
| **Malformed TCP Flags & Raw SYN Scans** | `nmap -sN/-sF/-sX`, `masscan`, `zmap`, `hping3` | **Stage 5** — Drops illegal flag combos; malformed pure SYN options can score `+3`, and listed spoofed source ports on pure SYN can request a ban |
| **TCP Half-Open SYN Scans** | `nmap -sS` (SYN without completing handshake) | **Stage 5/7 + `sock_ops`** — Junk ports can request bans and closed ports feed `PORT_SCAN`; with active `sock_ops`, eligible listener SYNs can score `+2` `HALF_SYN` without caching the SYN |
| **TCP Connect / Empty-Close Probes** | `nmap -sT`, 0-byte connect-and-close probes | **`sock_ops`** — Passive closes with `rx==0` can score `+2` (2s cooldown), escalating on a later eligible packet |
| **TCP ACK / Window Scans & Orphan Floods** | `nmap -sA/-sW/-sM`, spoofed ACK/RST floods | **Stage 7** — Eligible orphan ACKs share a 100 PPS global budget; dropped orphans can score `+2` |
| **TCP SYN+ACK Reflection & SYN Floods** | Reflected SYN+ACK, bad AccECN, SYN floods | **Fast Path A + Stages 5/7** — Rejects SYN+ACKs that fail outbound verification, with global 1.5k PPS (independent of QUIC/WG's 500 PPS) + per-IP 15/40/200 PPS + SYN cookie awareness |
| **UDP Amplification & Junk / Protocol Probes** | DNS/NTP/SSDP/Memcached amp, UDP 443/51820 probes | **Stage 6** — `UDP_AMP_*`, `UDP_JUNK_PORTS`, QUIC v1/v2 (443) & WireGuard (51820) screens (`+3` abuse on invalid) |
| **Cross-Protocol Port Scans** | Slow/mixed TCP + UDP port scanning | **Stage 7** — Default `PORT_SCAN` requests a ban at three eligible strikes in 600 s; TCP and UDP share the last two credited destination ports |
| **Post-Connect Bandwidth / PPS Floods** | Established flow or single-IP flood | **Fast Path → Stage 7** — Reaching dynamic `map_cache_caps` (auto-derived from active rate-limited DROP rules) or exceeding `ALLOW_CACHE_MAX_*` evicts the 5-tuple and forces a rule rescan, dropping when a rule or guard matches |
| **Bad SNI / IP-Direct HTTPS / WAF Rejections** | Cert scanners, NGINX `return 444`, TLS Alert | **`sock_ops`** — Uses `acked <= 16 B` as a scoring signal (cannot identify SNI or WAF verdicts directly) |
| **L7 Brute-Force / Slow App Abuse** | SSH password brute-force, HTTP 404 scans, Slowloris | **L7 boundary** — Detect via application logs and external tools such as `Fail2Ban` or `CrowdSec`, which can invoke `xdpfw-add -m 2` to ban a source |

## Quick Start

### 1. Clone & Build

Clone with submodules (for an existing checkout run `git submodule update --init --recursive`):

```bash
git clone --recursive https://github.com/OnlyFor/XDP-Firewall.git
cd XDP-Firewall
```

**System libraries** — The default `BPF_CPU=v4` targets Linux 6.6+ with kernel BTF and Clang 18+. With Clang 21+ on Linux < 6.15, see [BPF loop selection](./docs/architecture.md#bpf-loop-selection).

> The [example](./xdpfw.conf.example) uses `ens18` and a catch-all ALLOW with `allow_time = 60`. Review both before starting.

```bash
sudo apt install -y build-essential clang llvm libconfig-dev libelf-dev zlib1g-dev libbpf-dev libxdp-dev
make LIBXDP_STATIC=0
sudo make install
```

**Or using [`install.sh`](./install.sh)** (uses the same Makefile; defaults to `LIBXDP_STATIC=1`, pass `--libxdp` on a fresh submodule to build bundled LibXDP first, or `--no-static` to link system `libxdp`/`libbpf`):

```bash
./install.sh --libxdp                   # build bundled LibXDP + static build and install
./install.sh --no-static --no-install   # dynamic build only (system libxdp/libbpf)
./install.sh --no-static                # dynamic build and install with sudo
```

| `install.sh` Flag | Effect |
| ---- | ------ |
| `--libxdp` | Build bundled LibXDP first (and install libraries when installing). |
| `--no-install` | Skip installation. |
| `--clean` | Clean build files and exit (add `--libxdp` to clean XDP Tools too). |
| `--no-static` | Link loader and CLI tools against shared libraries. |
| `--objdump` | Disassemble `build/xdp/xdp_prog.o` into `objdump.asm` and exit. |
| `--help` | Print usage and exit. |

### 2. Preflight, Configure & Start

```bash
# 1) Verify kernel, bpffs, cgroup2fs, and XDP/BPF support
make check-host

# 2) Edit /etc/xdpfw/xdpfw.conf (see xdpfw.conf.example and docs/configuration.md)
sudo nano /etc/xdpfw/xdpfw.conf

# 3) Audit configuration and local interface addresses before starting
sudo xdpfw --audit -c /etc/xdpfw/xdpfw.conf

# 4) Enable and start the systemd service
sudo systemctl daemon-reload
sudo systemctl enable --now xdpfw
sudo systemctl status xdpfw
```

> `make install` preserves existing `/etc/xdpfw/xdpfw.conf`, `/etc/systemd/system/xdpfw.service`, and `/etc/logrotate.d/xdpfw` (printing `[WARNING]` if the unit or logrotate file differs from the repository copy). See [Operations & Upgrading](./docs/operations.md#upgrading-systemd--log-rotation) before upgrading an existing host.

## Related Upstream Projects

* **[XDP Proxy](https://github.com/gamemann/XDP-Proxy)** — Stateless XDP NAT-like proxy using source-port mapping.
* **[XDP Stats](https://github.com/gamemann/xdpstats-rs)** — Packet and byte counting tool using XDP and AF_XDP sockets.
* **[Packet Batch (AF_XDP)](https://github.com/Packet-Batch/pktbatch-rs)** — Fast AF_XDP packet generator for benchmarking and testing.
* **[Kilimanjaro](https://github.com/gamemann/Kilimanjaro)** — XDP/AF_XDP packet processing project with IPIP tunneling.

## Credits

* [Christian Deacon](https://github.com/gamemann) — Creator.
* [Phil](https://github.com/Nasty07) — Contributor.
* [Hatamiarash7](https://github.com/Hatamiarash7) — Many improvements and bug fixes (PR [#91](https://github.com/gamemann/xdp-firewall/pull/91)).

**AI-Assisted Development**: Architectural refinement, code review, BPF verifier optimization, and bilingual documentation for this fork were developed with assistance from Gemini Neon, GPT Astra 6.3, and DeepSeek 4.1, with all changes reviewed and verified by the maintainer.
