[![XDP Firewall Build Workflow](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/build.yml/badge.svg)](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/build.yml) [![XDP Firewall Run Workflow](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/run.yml/badge.svg)](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/run.yml)

> **English** | [简体中文](./README.zh-CN.md)

XDP Firewall filters incoming Ethernet traffic on Linux hosts at the earliest point in the network stack. It combines stateless header/protocol prefiltering with local kernel socket lookups, `BPF_PROG_TYPE_SOCK_OPS` handshake/close signals, rate counters, temporary flow grants, and automatic/manual source bans.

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
* **Outbound Bypass & 5-Tuple Allow Cache** — Fast-paths replies for host-initiated TCP/UDP sockets and cached inbound TCP/UDP flows without conntrack.
* **Automatic Abuse & Port-Scan Defenses** — Combines `PORT_SCAN` (cross-protocol TCP/UDP) and hot-reloadable `abuse_profile` (`relaxed` / `balanced` / `strict`) with `sock_ops` half-SYN refund, empty/444 close scoring, and outbound shield warm-up.
* **Dynamic Rules & Static CIDR Denies** — First-match-wins IPv4/IPv6 rules with per-IP and per-flow PPS/BPS limits, atomic dual-bank reloads, and optional Stage 2 IPv4 CIDR trie (`ENABLE_IP_RANGE_DROP`).
* **Observability & Live CLI** — Real-time `[STATS]` with per-rule inline breakdown and RX pass/drop bytes, 256 KiB ring-buffer event logging, persistent ban snapshots (`preserve_blocks`), and pinned-map CLI tools (`xdpfw-add`, `xdpfw-del`).

## Defense Coverage Matrix

Quick checklist of real-world scan, probe, and flood patterns covered by the default build:

| Threat / Scan Pattern | Examples | Coverage & Mechanism |
|---|---|---|
| **Malformed L3 / Fragments / LAND** | Bogons, `TTL=0`, `src==dst`, IP fragments, Smurf | **✅ Covered (Stage 1)** — Dropped immediately before rules/caches |
| **ICMP Flood / Fake PMTUD / OS Probe** | Ping flood, forged ICMP errors, `Echo code!=0` | **✅ Covered (Stage 4 + 7)** — RFC whitelist, embedded-header check, dual-bucket global RL (Echo vs Error/PMTUD), per-IP 20 PPS |
| **Malformed TCP Flags & Raw SYN Scans** | `nmap -sN/-sF/-sX`, `masscan`, `zmap`, `hping3` | **✅ Covered (Stage 5)** — Invalid flags dropped; missing MSS/modern opts or tiny MSS score `+3` abuse; spoofed source ports ban |
| **TCP Half-Open SYN Scans** | `nmap -sS` (SYN without completing handshake) | **✅ Covered (Stage 5/7 + `sock_ops`)** — Junk ports ban on 1st pkt; closed ports hit `PORT_SCAN`; open cached ports score `+2` `HALF_SYN` |
| **TCP Connect / Empty-Close Probes** | `nmap -sT`, 0-byte connect-and-close probes | **✅ Covered (`sock_ops`)** — `ENABLE_ABUSE_EMPTY_CONN` (`rx==0`) scores `+2` (2s cooldown) and escalates to ban |
| **TCP ACK / Window Scans & Orphan Floods** | `nmap -sA/-sW/-sM`, spoofed ACK/RST floods | **✅ Covered (Stage 7)** — `bpf_skc_lookup_tcp` drops orphan traffic (100 PPS global ACK pass budget; excess/non-ACK (incl. spoofed RST/FIN) scores `+2`) |
| **TCP SYN+ACK Reflection & SYN Floods** | Reflected SYN+ACK, bad AccECN, SYN floods | **✅ Covered (Stage 5 + 7)** — Drops SYN+ACK outside `42000-43999`; global 2k PPS + per-IP 15/40/200 PPS + SYN cookie awareness |
| **UDP Amplification & Junk / Protocol Probes** | DNS/NTP/SSDP/Memcached amp, UDP 443/51820 probes | **✅ Covered (Stage 6)** — `UDP_AMP_*`, `UDP_JUNK_PORTS`, QUIC v1/v2 (443) & WireGuard (51820) screens (`+3` abuse on invalid) |
| **Cross-Protocol Port Scans** | Slow/mixed TCP + UDP port scanning | **✅ Covered (Stage 7)** — `PORT_SCAN` bans on `≥ 3` distinct eligible destination ports in 600s (shared TCP/UDP) |
| **Post-Connect Bandwidth / PPS Floods** | Established flow or single-IP flood | **✅ Covered (Fast Path → Stage 7)** — Exceeding `ALLOW_CACHE_MAX_*` forces Stage 7 rescan against `flow_*`/`ip_*` caps |
| **Bad SNI / IP-Direct HTTPS / WAF Rejections** | Cert scanners, NGINX `return 444`, TLS Alert | **✅ Covered (`sock_ops`)** — `ENABLE_ABUSE_EMPTY_CONN` (`acked <= 16 B`) auto-escalates repeat rejects into Stage 2 `map_block` |
| **L7 Brute-Force / Slow App Abuse** | SSH password brute-force, HTTP 404 scans, Slowloris | **⚠️ L7 boundary (via integration)** — Handled by `sshd`/NGINX + `Fail2Ban`/`CrowdSec` via `return 444`, `iptables DROP` (`HALF_SYN` auto-escalation), or `xdpfw-add -m 2` |

## Quick Start

### 1. Clone & Build

Clone with submodules (for an existing checkout run `git submodule update --init --recursive`):

```bash
git clone --recursive https://github.com/OnlyFor/XDP-Firewall.git
cd XDP-Firewall
```

**With system libraries** (default `BPF_CPU=v4` targets Linux 6.6+ and Clang 18+; see [BPF loop selection](./docs/architecture.md#bpf-loop-selection) for older kernels):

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
# 1) Verify kernel, sysctls (ip_local_port_range / tcp_timestamps / tcp_tw_reuse), bpffs, cgroup2fs, and listening ports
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
