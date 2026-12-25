> **English** | [简体中文](./zh-CN/operations.md)

# Operations, CLI & Troubleshooting

This guide covers host preflight checks, configuration auditing, **common false-positive & tuning table**, systemd/logrotate operations, reloads & ban snapshots, runtime CLI tools (`xdpfw`, `xdpfw-add`, `xdpfw-del`), and FAQ.

## Host Preflight & Configuration Audit

### Host Preflight (`make check-host`)

With outbound bypass enabled, the loader requires `net.ipv4.ip_local_port_range` to fit entirely within the compiled range (default `42000–43999`), plus `net.ipv4.tcp_timestamps=1` and `net.ipv4.tcp_tw_reuse=1` by default. By default (`AUTO_TUNE_SYSCTL=1`), `make install` installs and runs `/usr/bin/xdpfw-port-tune` (also invoked via `ExecStartPre` in `xdpfw.service` and `sudo make tune-sysctl`) to apply these sysctls and persist `/etc/sysctl.d/99-xdpfw.conf` automatically. Keep service listeners out of the entire reserved range.

Run `make check-host` on the target VPS with the same `BPF_CPU` and `OUTBOUND_PORT_MIN/MAX` overrides as the build. It checks kernel version, NAT/DNAT conflicts, listening port overlaps, outbound sysctls, `/sys/fs/bpf` (`bpffs`), `/sys/fs/cgroup` (`cgroup2fs` when `ENABLE_SOCKOPS` is enabled), `preserve_blocks = 2` clock-sync services (`systemd-time-wait-sync.service` / `chrony-wait.service`), and `bpftool` helper support. Blocking mismatches return nonzero.

#### Make Build / Preflight Overrides & Port-Overlap Behavior

`check-xdp-env` (automatically run by `make xdp` and `make check-host`) reads the compiled `OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX` macros and supports the following overrides:

| Make variable | Default | Purpose |
|---|---|---|
| `SKIP_KERNEL_CHECK=1` | `0` | Skip host kernel version, BTF, NAT, and `ss` port checks (useful when cross-compiling). |
| `SKIP_NAT_CHECK=1` | `0` | Skip `iptables`/`ip6tables`/`nft` checks for `DNAT`/`REDIRECT`/`TPROXY` rules. |
| `NAT_CHECK_WARN=1` | `0` | Downgrade detected `DNAT`/`REDIRECT`/`TPROXY` rules from a build error to a warning. |
| `MCPU=<arch>` | Auto-detected (fallback `native`) | Target CPU arch for userspace binaries (probed from host `gcc`, falling back to `native`; e.g. `MCPU=x86-64-v2` when cross-compiling for older VPS CPUs to avoid `SIGILL`). |
| `AUTO_TUNE_SYSCTL=1\|0` | `1` | Controls whether `make install` and `xdpfw.service` (`ExecStartPre=/usr/bin/xdpfw-port-tune`) auto-configure and persist outbound port/TCP sysctls. Set `0` to opt out (switching from `1` to `0` does not delete an existing `/etc/sysctl.d/99-xdpfw.conf`; remove it manually if reverting). |

**Port-overlap detection (`ss -tulnH`) & runtime impact**:
* The listener check inspects `ss -tulnH` against `OUTBOUND_PORT_MIN..MAX` and intentionally **skips loopback bindings** (`127.0.0.0/8`, `::1`, `*%lo`) and **`UNCONN` UDP sockets** (so active ephemeral outbound UDP clients do not trigger false warnings).
* **If a TCP service listens inside `OUTBOUND_PORT_MIN..MAX`**: Outbound connections risk `EADDRINUSE`; inbound packets still reach Stage 7 (since `LISTEN` is not an `ALLOW_OUTBOUND` state), but `IS_OUTBOUND_PORT(dst_port)` suppresses `map_allow` caching and skips `PORT_SCAN` for non-SYN packets (inbound pure TCP SYNs still feed `PORT_SCAN`).
* **If a UDP service listens inside `OUTBOUND_PORT_MIN..MAX` (higher risk)**: Unconnected UDP server sockets (`BPF_TCP_CLOSE`) match `OUTBOUND_MATCH_UDP_UNCONN` on the Fast Path and **bypass all Stage 7 rules** (subject only to `OUTBOUND_UDP_UNCONN_*` rate limits). While `make check-host`'s `ss` check skips `UNCONN` sockets, `xdpfw --audit` scans `/proc/net/udp{,6}` for non-loopback `TCP_CLOSE` (`0x07`) bindings overlapping `OUTBOUND_PORT_MIN..MAX` and emits a `[WARNING]`—always move UDP listeners (e.g. WireGuard, proxy inbound) outside `OUTBOUND_PORT_MIN..MAX`.

### Configuration Audit (`xdpfw --audit`)

Run `xdpfw --audit -c /etc/xdpfw/xdpfw.conf` on the target host. It validates the configuration, local interface addresses, and outbound sysctls without attaching XDP or changing maps. Findings fall into four levels:

| Level | `--audit` exit | Daemon startup / reload | `xdpfw-add` (mode 0) | Examples |
|---|---|---|---|---|
| **Hard error** | Nonzero | Rejected (keeps previous live policy on reload) | Rejected | Syntax/type/unknown field errors, negative `block_time`/`allow_time`, asymmetric dual-stack rules, invalid IP/CIDR/port, `> MAX_FILTERS` (daemon startup/reload also hard-fails on zero-match `my_ips`/`my_ip6s`, or exits `75` on startup if link-local/empty; `--audit` reports each missing address as `[WARNING]` and exits nonzero) |
| **Dead rule (auto-pruned)** | Nonzero (`[WARNING]` + `[INFO]`) | Skipped at publication; remaining rules load with original indices | Rejected before map write/save | Fully shadowed by an earlier rule, Stage 1 bogon-only source/dst, all ports in `TCP_JUNK_PORTS`/`UDP_JUNK_PORTS`/`UDP_AMP_*` or pure-SYN `TCP_SYN_SPOOF_SPORTS`, Stage 5 impossible TCP flags (e.g. `SYN+FIN`), `max_ttl=0` or zero-only port |
| **`[WARNING]` only** | Nonzero | Allowed (logged as warning) | Allowed (logged) | Empty or all-disabled Stage 7 `filters` (defaults to PASS), partial port overlap with `JUNK_PORTS`, partial missing `my_ips`/`my_ip6s`, `dst_ip` not matching local IPs, `allow_time > 0` on ICMP, `ALLOW` rate above `ALLOW_CACHE_MAX_*`, catch-all `block_time > 0` missing `42000-43999` UDP guard or missing ICMP ALLOW, host TCP `LISTEN` or unconnected UDP socket overlapping `OUTBOUND_PORT_MIN..MAX` |
| **`[INFO]` only** | `0` | Allowed (outbound sysctls hard-fail at daemon startup) | Allowed (does not check outbound sysctls) | Generic `DROP` with `0 < block_time < PORT_SCAN` duration (suggests `block_time = 0`), catch-all `block_time > 0` missing optional `42000-43999` TCP guard, selective `ALLOW` rules without a trailing catch-all `DROP` (default-pass reminder), default-pass summary notice when all enabled rules are pruned as dead (paired with per-rule dead `[WARNING]`s), HTTP/3 Happy Eyeballs notice on `QUIC_UDP_PORTS`, `WG_UDP_PORTS` UDP ALLOW notice under `ENABLE_WG_PREFILTER`, unrestricted ICMPv4/ICMPv6 ALLOW before catch-all `DROP`, confirmed outbound UDP guard OK, unreadable or non-compliant host outbound sysctls (handled by `xdpfw-port-tune` at startup; a narrower valid `ip_local_port_range` only warns at startup), non-cgroup2fs `/sys/fs/cgroup` or unsupported `BPF_PROG_TYPE_SOCK_OPS` under `ENABLE_SOCKOPS` (probed by `--audit` only under root), `xdp_prog.o` not yet readable (`make install`) |

## Common False-Positive & Conflict Tuning

Use this table to diagnose and tune legitimate Web, proxy, VPN, or container traffic:

| Scenario / Symptom | Root Cause | Recommended Fix |
|---|---|---|
| **UDP 443 / 51820 proxy/VPN blocked** (non-QUIC on 443, or AmneziaWG / custom UDP on 51820) | Stage 6 `ENABLE_QUIC_PREFILTER` / `ENABLE_WG_PREFILTER` runs before Stage 7 allowlists and scores non-matching packets as `+3` malformed (`QUIC_INVALID` / `WG_INVALID`) | Comment out `ENABLE_QUIC_PREFILTER` / `ENABLE_WG_PREFILTER` or edit `QUIC_UDP_PORTS` / `WG_UDP_PORTS` in `src/common/config.h` and rebuild |
| **1G VPS high-speed outbound QUIC / proxy UDP download replies stutter or ban upstream CDN** | Unconnected outbound UDP (`[unconn]`) return traffic hits default Tier 1 (100/120 Mbps `UDP_UNCONN_SOFT`) or Tier 2 (200 Mbps `UDP_UNCONN_HARD`) | Raise `OUTBOUND_UDP_UNCONN_MAX_*_BPS` in `src/common/config.h` to fit link speed, or set `OUTBOUND_UDP_UNCONN_BLOCK_TIME = 0` |
| **High-speed upload (high BPS) or high-speed download ACK burst (high PPS) drops out of `ALLOW_CACHE`** | Inbound flow > `20,000` PPS / `100 Mbps` or source IP > `30,000` PPS / `200 Mbps` exceeds `ALLOW_CACHE_MAX_*` (a 1 Gbps client download can still generate 20k–40k inbound ACK PPS even at low BPS), evicting cache and revoking inbound shield | Raise `ALLOW_CACHE_MAX_FLOW_*` / `ALLOW_CACHE_MAX_IP_*` (keep `<=` any custom Stage 7 rate-DROP rules, and leave PPS headroom for download ACKs) |
| **Docker bridge / DNAT / TPROXY forwarded ports fail or ban clients** | XDP runs before `PREROUTING`, so host `bpf_skc_lookup_tcp` finds no host socket (`CLOSED_PORT` / `PORT_SCAN`), and non-host outbound TCP using ports outside `42000-43999` hits Stage 5 `TCP_SYNACK_REFLECT` (cannot be bypassed by Stage 7 allowlists) | Use host networking, or disable `ENABLE_TCP_INBOUND_SOCK_CHECK` + `PORT_SCAN_STRIKES = 0` (and align container `ip_local_port_range` with `42000-43999`) |
| **Large UDP / tunnel transfers stall while small packets work** | Stage 1 drops all IP fragments (`L3_FRAG`) and PMTUD ICMP may be blocked by catch-all DROP | Allow PMTUD ICMP (`v4 type 3 code 4`, `v6 type 2`) before final DROP and lower tunnel MTU (e.g. `1280`–`1400`) |
| **HTTP/3 Happy Eyeballs or TCP health probes trigger `[ABUSE]`** | Abandoned TCP SYNs (`HALF_SYN`) or zero-byte/short-reply closes (`EMPTY_CONN`) from CGNAT/probes | Put known probe IPs in an explicit `src_ip` ALLOW rule; switch `abuse_profile = "relaxed"`; or tune `ABUSE_WEIGHT_HALF_SYN` / `ABUSE_WEIGHT_EMPTY_CONN` / `ABUSE_EMPTY_CONN_MAX_ACKED` |
| **Late outbound UDP/TCP replies trigger catch-all DROP bans** | Catch-all DROP uses `block_time > 0` without a non-blocking guard for `42000-43999` | Set catch-all DROP `block_time = 0` (lets scanners still escalate to `PORT_SCAN`), and/or add non-blocking `42000-43999` rules before it |
| **IPsec (ESP/AH), GRE, SCTP, or 802.1Q VLAN dropped** | Stage 3 accepts only direct TCP, UDP and family ICMP (`L3_PROTO`) | Out of scope for host-local TCP/UDP/ICMP mode (WireGuard over UDP works normally) |
| **Proxy exit / crawler / webhook host should not grant outbound peers an IP shield** | `OUTBOUND_BYPASS_ALLOW_IP_TIME = 300` grants any active outbound peer a 300 s `outbound_expires` shield (relaxing SYN cold-start limits and exempting `HALF_SYN`/orphan scoring) | Set `#define OUTBOUND_BYPASS_ALLOW_IP_TIME 0` in `src/common/config.h` and rebuild for pure outbound reply bypass without granting IP shields |
| **LAN / cloud VPC / CGNAT peers are dropped but never auto-banned** | `is_non_blockable_src4/6` intentionally exempts RFC1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), link-local, ULA (`fc00::/7`), and local host addresses from `map_block*` to prevent internal/metadata lockout | Expected behavior; packets are still dropped by prefilters and Stage 7 rules (use explicit `DROP` rules or `ip_drop_ranges` if internal source blocking is needed) |

## Upgrading, systemd & Log Rotation

### Upgrading

Rebuild and install `xdpfw`, `xdpfw-add`, `xdpfw-del` and `xdp_prog.o` together, then restart the service. The loader and CLI validate pinned map ABI sizes on open.

`make install` preserves existing `/etc/systemd/system/xdpfw.service` and `/etc/logrotate.d/xdpfw` and warns when they differ from [`other/xdpfw.service`](../other/xdpfw.service) or [`other/xdpfw.logrotate`](../other/xdpfw.logrotate) (pass `sudo make install FORCE_UNIT=1` to overwrite the systemd unit explicitly). After updating the systemd unit, run `systemctl daemon-reload` before restarting.

* **Crash recovery**: The shipped unit uses `RuntimeDirectory=xdpfw` and `ExecStopPost=/usr/bin/xdpfw --cleanup-service`, cleaning up only on abnormal crash or incomplete detach by verifying the program and its private stats map (`stats_id`) before detaching through libxdp.
* **`sock_ops` pin**: When attached, `xdpfw_sockops` is pinned at `/sys/fs/bpf/xdpfw/sockops_link_<stats_map_id>` independently of `pin_maps`. Check `systemctl status xdpfw` for `sock_ops disabled` and `journalctl -u xdpfw -b` for startup warnings.
* **Notification & retries**: `Type=notify` waits for `READY=1`. Both abnormal termination and exit `75` (pending local addresses or missing required interfaces) retry after 5s (`RestartSec=5s`, up to 15 starts per 120s), with `OOMScoreAdjust=-500` and `TimeoutStopSec=30s`.
* **Stdout & logrotate**: The unit sets `StandardOutput=null` and `StandardError=journal` by default; to send events and `[STATS]` to `journalctl -u xdpfw`, set `StandardOutput=journal` and `log_file = "";`. The shipped [`other/xdpfw.logrotate`](../other/xdpfw.logrotate) rotates only `/var/log/xdpfw.log` using `create 0640 root root` and relies on the daemon's automatic inode-change reopen (`copytruncate` is only needed when redirecting stdout to the file). If `stats_rollup_interval` is enabled, `/var/lib/xdpfw-state/<instance>/stats.log` is opened with `O_APPEND` and closed on every flush, so it can be archived or rotated independently.

### Startup, Reloads & Ban Snapshots

* **`systemctl reload xdpfw`** sends SIGHUP asynchronously. Changes to `interface`, `strict_attach`, `pin_maps`, `preserve_blocks`, `block_max_entries`, `block6_max_entries`, frozen `my_ips`/`my_ip6s`, or enabling `stats_rollup_interval` from `0` when the state directory was not opened at startup (`preserve_blocks = 0` and `stats_rollup_interval = 0` at startup) require a restart (reflected in `systemctl status xdpfw`).
* **Ban GC**: IPv4 and IPv6 bans use separate LRU maps. Expired bans stop matching immediately; the loader reclaims them in batches and speeds up GC at 80%/90%/95% occupancy.
* **Persistent snapshots (`preserve_blocks`)**: `0` off, `1` permanent bans, `2` all active bans. Stored in `/var/lib/xdpfw-state/<instance>/blocks` (0600), keyed by resolved config path and sorted interface names. Same-boot restarts preserve exact monotonic deadlines; cross-boot restarts subtract elapsed wall time (skipping temporary bans if the host clock moved backwards). Legacy path-only snapshots can be migrated offline with `sudo xdpfw --migrate-blocks -c /etc/xdpfw/xdpfw.conf`.
* **Atomic rule bank switching**: Writers fill the inactive bank, clear its `map_filter_stats` bank when the compiled rule table changes, and atomically flip `map_policy` only after all writes succeed. Changing the compiled rule table invalidates cached flows and rule-derived IP shields while keeping outbound shields, active bans, rate counters, scan history and abuse scores intact. An unchanged table preserves all caches.
* **Serialization**: The loader and CLI writers serialize changes with `/run/xdpfw.lock`. Successful reloads replace `--ephemeral` mode 0 CLI edits with the file's rules.

### Control-Plane Safety & Crash Recovery

* **Instance-scoped crash recovery (`INVOCATION_ID` + `stats_id`)**: Before attaching XDP, the daemon records its unique `stats_id`, all pinned map IDs, and resolved target interface indices in root-only `/run/xdpfw/$INVOCATION_ID` (and refreshes the record with the actual attached indices once attachment completes). Even after `SIGKILL` or OOM, `ExecStopPost=/usr/bin/xdpfw --cleanup-service` verifies kernel object IDs via `bpf_obj_get_info_by_fd()` and detaches/unpins **only** the crashed invocation's XDP program, maps, and `sockops_link_*`—never disturbing other XDP programs or a newer instance.
* **CLI publish ordering, ABI verification & atomic config saves**: `pin_maps_for_cli()` pins `map_policy` **last** on startup and unpins it **first** on teardown so external CLIs never observe a new selector paired with old maps. Every CLI map open validates `type`, `key_size`, and `value_size` (and also validates `max_entries` on `map_filters`, `map_policy`, and `map_filter_stats`) to block cross-version ABI mismatches. All writers serialize on `/run/xdpfw.lock`, and CLI `--save` stages and `fsync`s a sibling `mkstemp` file (copying owner/mode with `fchown`/`fchmod`) **before** updating live pinned maps, then atomically `rename`s it (preserving symlinks) and `fsync`s the parent directory so disk-full or permission failures leave live kernel state untouched and the config is never truncated.
* **Dual-clock ban snapshots**: In-kernel deadlines use `CLOCK_MONOTONIC` (immune to NTP jumps). Snapshots record each ban's raw `CLOCK_MONOTONIC` deadline alongside a single `# xdpfw-blocks-v2 <boot_id> <mono> <wall>` anchor header; cross-boot restores rebase deadlines by elapsed `CLOCK_REALTIME` and guard against clock rollback or pre-anchor deadlines (skipping suspect temporary bans with a warning while keeping permanent bans intact).

## `xdpfw` CLI Usage

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-c, --config` | `/etc/xdpfw/xdpfw.conf` | Path to the config file. |
| `-o, --offload` | N/A | Attempt hardware/offload XDP mode first. |
| `-s, --skb` | N/A | Force SKB/generic XDP mode instead of DRV/native. |
| `-t, --time` | N/A | Run for N seconds before exiting. |
| `-l, --list` | N/A | Print configuration from disk with CLI overrides. |
| `-a, --audit` | N/A | Audit config and local addresses (warnings/errors return nonzero). |
| `--migrate-blocks` | N/A | Migrate legacy block snapshot to the configured interface list and exit. |
| `--cleanup-service` | N/A | Standalone systemd `ExecStopPost` recovery mode (`argc == 2`); detaches/unpins only the crashed `INVOCATION_ID` instance. |
| `-h, --help` | N/A | Print help message. |

Config override flags: `-v/--verbose <>=0>`, `--log-file <path>`, `-i/--interface <if>`, `-p/--pin-maps <0|1>`, `-u/--update-time <>=0>`, `-n/--no-stats <0|1>`, `--stats-ps <0|1>`, `--stdout-ut <1..3600000>`. Mutually exclusive options: `--skb` vs `--offload`, `--audit` vs `--list`/`--migrate-blocks`, and `--migrate-blocks` vs `-i`/`-l`.

## `xdpfw-add` & `xdpfw-del` Utilities

When `pin_maps = true`, `xdpfw-add` and `xdpfw-del` manage live rules, static IPv4 ranges, single-IP bans, manual GC, and cache eviction without restarting `xdpfw`.

* Manual blocking (`xdpfw-add -m 2`) installs the ban, revokes UDP admission and IP shields, and resets peer strike histories.
* Manual unblocking (`xdpfw-del -m 2`) revokes grants and resets peer abuse, scan, and unconnected UDP confirmation histories before removing the ban.

### General Arguments

| Flag | Example | Description |
| ---- | ------- | ----------- |
| `-c, --cfg` | `-c ./local/conf` | Config file for mode 0 and saved (`-s`) range edits (default `/etc/xdpfw/xdpfw.conf`). |
| `-s, --save` | `-s` | Save changes to config file (default on in mode 0; optional in mode 1). |
| `--ephemeral` | `--ephemeral` | Update live filters in mode 0 without saving (replaced by next reload or mode 0 edit). |
| `-m, --mode` | `-m 2` | `0` = dynamic filters, `1` = static IPv4 CIDR drops, `2` = source IP block list. `xdpfw-del` also supports `3` = manual GC sweep and `4` = evict a source's shield and cached flows. |
| `-i, --idx` | `-i 3` | 1-based filter index (`xdpfw-add -i` replaces rule and requires `--action`; `xdpfw-del -i` deletes). |
| `-d, --ip` | `-d 192.168.1.0/24` | IP range or source IP for modes 1, 2, or 4. |
| `-v, --v6` | `-v` | Use IPv6 for mode 2 or `xdpfw-del` mode 4. |
| `-p, --prefix-stats` | `-p` | `xdpfw-del -m 3` only: rank top 10 IPv4 `/24` networks by active single-IP bans (`active / 256`). |
| `-h, --help` | `-h` | Print help message. |

### `xdpfw-add` Rule & Ban Options

Mode 0 appends by default (use `--insert-before N` to insert before an existing rule; `--insert-before` is mode 0 only and conflicts with `-i`). Mode 0 requires either at least one match condition or explicit `--match-all` (not both); replacing with `-i` requires explicit `--action`. Unreachable enabled rules are rejected before writing maps or saving.

```bash
# Insert a non-blocking TCP 8080 drop rule before rule #1
sudo xdpfw-add --insert-before 1 --tcp 1 --tdport 8080 --action 0 --block-time 0

# Manually ban an IPv4 address for 1 hour (omit -e or use 0 for permanent)
sudo xdpfw-add -m 2 -d 198.51.100.10 -e 3600

# Unblock a single IPv4 address and reset its strike history
sudo xdpfw-del -m 2 -d 198.51.100.10
```

#### `xdpfw-add` Specific Options

| Flag | Description |
|---|---|
| `-e, --expires` | Mode 2 ban duration in seconds (`0` or omitted = permanent). |
| `--match-all` | Explicitly create a mode 0 rule with no match conditions (catch-all). |
| `--insert-before` | Insert before existing 1-based mode 0 index (conflicts with `-i`). |
| `--enabled`, `--action`, `--log`, `--block-time`, `--allow-time` | Rule control fields. |
| `--sip`, `--dip`, `--sip6`, `--dip6`, `--min-ttl`, `--max-ttl`, `--min-len`, `--max-len`, `--tos` | IP match conditions. |
| `--ip-pps`, `--ip-bps`, `--flow-pps`, `--flow-bps` | Rate match conditions. |
| `--tcp`, `--tsport`, `--tdport`, `--urg`, `--ack`, `--rst`, `--psh`, `--syn`, `--fin`, `--ece`, `--cwr` | TCP match conditions. |
| `--udp`, `--usport`, `--udport`, `--icmp`, `--code`, `--type` | UDP and ICMP match conditions. |

### Static IPv4 Source Denies (Mode 1)

Requires `#define ENABLE_IP_RANGE_DROP` in `src/common/config.h`. Stage 2 checks `map_range_drop` before allowlists, caches, shields, and outbound bypass—never add your management IP or `0.0.0.0/0`.

```bash
sudo xdpfw-add -m 1 -d 203.0.113.0/24 -s
sudo xdpfw-del -m 1 -d 203.0.113.0/24 -s
```

Host bits are masked (`192.0.2.42/24` → `192.0.2.0/24`). Static prefixes have no expiry and are not managed by GC or `preserve_blocks`.

### Manual GC and IPv4 `/24` Prefix Statistics (`xdpfw-del -m 3`)

```bash
sudo xdpfw-del -m 3
sudo xdpfw-del -m 3 --prefix-stats
```

Runs GC across pinned ban, shield, and flow maps. `-p` / `--prefix-stats` ranks up to ten IPv4 `/24` networks by active single-address bans and reports density (`active / 256`).

## F.A.Q.

### Error loading shared libraries (`libxdp.so.1: cannot open shared object file`)
When built with `LIBXDP_STATIC=0` (`--no-static`), install LibXDP/LibBPF system packages or run `make libxdp && sudo make libxdp_install && sudo ldconfig`.

### Error related to toolchain hardening (`A call to built-in function '__stack_chk_fail' is not supported`)
Pass `-fno-stack-protector` to Clang when building LibBPF and the firewall (see upstream issue [#38](https://github.com/gamemann/XDP-Firewall/issues/38)).

### Can XDP react to downstream firewalls or app rejections (NGINX 444, Fail2Ban, `iptables`/`nftables`/`ufw`, WAFs)?
Yes—XDP does not need to inspect encrypted L7 payloads to collaborate with downstream defenses. Two complementary `sock_ops`-backed paths automatically escalate repeated rejections from **any** local firewall, reverse proxy, IPS, or service into Stage 2 XDP bans:

* **Application-level close / tiny reply (`ENABLE_ABUSE_EMPTY_CONN`, derived from `ABUSE_WEIGHT_EMPTY_CONN > 0` in `src/common/config.h`)**: Any service, reverse proxy, or WAF that closes a passive TCP connection with zero received bytes or `<= 16` acknowledged server bytes (e.g. NGINX `return 444` at 0 B or TLS fatal Alert rejections like `ssl_reject_handshake` at 7 B, while normal HTTP/TLS/SSH/SMTP initial replies are all `20–100+` B; see [Architecture](architecture.md#sock_ops-callback-details)) is scored by `sock_ops` `BPF_TCP_CLOSE` (`+2` pts, 2s cooldown). At threshold, the callback revokes inbound trust and UDP admission. A later packet reaching [Stage 7.5A](packet_flow.md) can attempt a ban if the score is still high enough. Only a new or extended ban requests an `[ABUSE]` event.
* **Host firewall / IPS `DROP` or `REJECT` (`ENABLE_ABUSE_HALF_SYN`, derived from `ABUSE_WEIGHT_HALF_SYN > 0` in `src/common/config.h`)**: Because XDP runs before Netfilter `INPUT`, any rule installed by `iptables`, `nftables`, `ipset`, `ufw`, `firewalld`, or Fail2Ban that drops/rejects incoming SYNs on an `allow_time > 0` listening port prevents `BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB` from refunding XDP's `+2` `HALF_SYN` charge (3s cooldown). Repeated retries automatically escalate into a Stage 2 XDP ban, offloading subsequent drops to the NIC driver layer. (Requires `allow_time > 0` and no explicit `src_ip` exemption; Fail2Ban/CrowdSec can also invoke `xdpfw-add -m 2` directly for immediate first-packet bans.)

### Does the firewall track connections?
Outbound bypass and inbound checks consult local kernel sockets (`bpf_skc_lookup_tcp` / `bpf_sk_lookup_udp`), and BPF maps store expiring grants, bans and rate windows. It does not reconstruct connection state for forwarded/DNAT traffic.
