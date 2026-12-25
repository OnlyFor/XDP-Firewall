> **English** | [简体中文](./zh-CN/configuration.md)

# Configuration Reference

XDP Firewall uses two configuration layers:

1. **Build-Time Configuration** — Hard-coded feature toggles and defaults in [`src/common/config.h`](../src/common/config.h) (requires rebuild & restart).
2. **Runtime Configuration** — A [`libconfig`](https://hyperrealm.github.io/libconfig/libconfig_manual.html) file (default `/etc/xdpfw/xdpfw.conf`, overridable via `-c` / `--config`). See [`xdpfw.conf.example`](../xdpfw.conf.example) for a commented template.

## Runtime Configuration

### Main Settings

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| `verbose` | int | `2` | Logging verbosity (`>= 0`). Use 5 or higher for LibBPF diagnostics at startup. |
| `log_file` | string | `/var/log/xdpfw.log` | Log file path. Empty string (`""`) disables file logging. |
| `interface` | string \| list of strings | `NULL` | One interface name or an ordered list of up to six names by default. Required for startup unless overridden with `-i`. Changing requires restart. |
| `abuse_profile` | string | Build preset (`balanced` by default) | Reloadable. Choose `"relaxed"`, `"balanced"` or `"strict"`. Omit to use compiled settings (CLI config saves omit this key unless explicitly configured). |
| `strict_attach` | bool | `false` | Require all distinct interface indices at startup; failed attach rolls back earlier attachments. Changing requires restart. |
| `pin_maps` | bool | `true` | Pins CLI maps under `/sys/fs/bpf/xdpfw/`. The `sock_ops` callback has its own link pin. Changing requires restart. |
| `block_snapshot_interval` | int | `600` | Seconds between periodic snapshots (`>= 0`, reloadable). `0` disables the timer. |
| `stats_rollup_interval` | int | `0` | Seconds between periodic plain-text `[ROLLUP]` delta lines appended to `/var/lib/xdpfw-state/<instance>/stats.log` (`0600`; `0` = off, or `>= 60`; e.g. `600` or `3600`). Reloadable when a state directory is already open; flushes before filter bank flips and on clean shutdown (omitted on CLI config save when `0`). |
| `preserve_blocks` | int | `0` | Persistent ban snapshots: `0` off, `1` permanent bans, `2` all active bans (cross-reboot TTL restoration uses `CLOCK_REALTIME`; enable `systemd-time-wait-sync.service` or `chrony-wait.service` if RTC drift occurs). Changing requires restart. |
| `block_max_entries` | int | `0` | IPv4 ban capacity (`0`–`1048576`; `0` uses the build's memory tier). Changing requires restart. |
| `block6_max_entries` | int | `0` | IPv6 ban capacity (`0`–`1048576`; `0` uses the build's memory tier). Changing requires restart. |
| `update_time` | int | `0` | Seconds between file checks (`>= 0`; `0` disables polling; SIGHUP still reloads). |
| `no_stats` | bool | `false` | Stop periodic userspace statistics output. XDP still updates counters and event logging remains independent. |
| `stats_per_second` | bool | `false` | Display packet rates in PPS, bitrate, and automatic ban counts as deltas since the previous sample. |
| `stdout_update_time` | int | `10000` | Interval in milliseconds (`1`–`3,600,000`) for reporting statistics and flushing buffered logs. |
| `filters` | list of filter objects | `()` | Dynamic rules evaluated in Stage 7 (first match wins). |
| `ip_drop_ranges` | list of strings | `()` | Static IPv4 CIDR prefixes to drop in Stage 2 (requires `ENABLE_IP_RANGE_DROP`). |
| `my_ips` | list of strings | `()` | Local IPv4 addresses for Stage 0/1 ARP & destination filtering (frozen in `.rodata.cfg` when `ENABLE_RODATA_MY_IP` is enabled; requires restart to update). |
| `my_ip6s` | list of strings | `()` | Local IPv6 addresses for Stage 1/4 NDP & destination filtering. Nonempty list also auto-adds `fe80::` link-local addresses discovered on configured interfaces (frozen in `.rodata.cfg` when `ENABLE_RODATA_MY_IP` is enabled; requires restart to update). |

#### Local Address Validation

* The rule banks, policy selector, local address maps, ARP/NDP switches and optional IPv4 deny trie use `BPF_F_RDONLY_PROG`. XDP can only read these maps; userspace can still publish updates where supported. The separate `.rodata.cfg` address snapshot stays fixed until restart.
* Before attaching, the loader checks each nonempty local address list (`my_ips` / `my_ip6s`) against the target interfaces. For a secondary IPv4 address labeled `eth0:1`, use `interface = "eth0";` and include the address in `my_ips`. A VLAN like `eth0.1` remains a separate interface.
* The loader warns about missing addresses and refuses to apply a list with no matches. Automatically discovered link-local addresses do not count toward this check; an explicitly listed matching link-local address counts and is not auto-added again. Map-based reloads use the same check and keep the old policy on failure. Include your SSH destination address even when another address matches.
* With `strict_attach = true`, a missing interface triggers exit `75` (`EX_TEMPFAIL`) before address validation. With the default best-effort setting (`strict_attach = false`), the loader can start on a subset of interfaces and retries via exit `75` when none resolve. If an unmatched family has only link-local addresses or no addresses at all, startup exits with status `75`; a family with non-link-local addresses but no match causes a configuration error. The loader does not follow DHCP/SLAAC lease changes automatically.
* For default-deny policies, place the PMTUD examples in [`xdpfw.conf.example`](../xdpfw.conf.example) (IPv4 `type 3, code 4`; IPv6 `type 2, code 0`) before the final DROP and replace each destination with your local address—otherwise Stage 1's fragment drop can cause MTU blackholes where handshakes succeed but large payloads stall. The TCP/UDP outbound bypass does not cover ICMP errors.

### Filter Object (`filters`)

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| `enabled` | bool | `true` | Whether the rule is enabled. |
| `log` | bool | `false` | Request rule events for eligible matches (cache hits skip; `block_time = 0` DROPs and ordinary ALLOWs sample at most 1 event/sec/rule). |
| `action` | int | `1` | `0` drops the packet; `1` allows/passes the packet. |
| `block_time` | int | `0` | DROP only. Seconds to request a source ban (`0`–`16,777,215`, i.e. 24-bit max ≈ 194 days). `0` (default) disables a direct ban; independent `PORT_SCAN` detection can still apply. |
| `allow_time` | int | `0` | ALLOW only. Seconds to cache eligible TCP or UDP flows (`0`–`65,535`). `0` disables caching. |
| `ip_pps` | int64 | `NULL` | Matches at or above this packets-per-second threshold for a source IP. |
| `ip_bps` | int64 | `NULL` | Matches at or above this bytes-per-second threshold for a source IP. |
| `flow_pps` | int64 | `NULL` | Matches at or above this packets-per-second threshold for a flow (src IP, src port, dst port, protocol). |
| `flow_bps` | int64 | `NULL` | Matches at or above this bytes-per-second threshold for a flow. |

#### IP Options

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| `src_ip` | string | `NULL` | Source IPv4 address or CIDR (e.g. `10.50.0.3` or `10.50.0.0/24`). |
| `dst_ip` | string | `NULL` | Destination IPv4 address or CIDR. |
| `src_ip6` | string | `NULL` | Source IPv6 address (single `/128`, e.g. `fe80::18c4:dfff:fe70:d8a6`). |
| `dst_ip6` | string | `NULL` | Destination IPv6 address (single `/128`). |
| `min_ttl` | int | `NULL` | Minimum IPv4 TTL or IPv6 Hop Limit (`0`–`255`; requires `min_ttl <= max_ttl` when both are set). |
| `max_ttl` | int | `NULL` | Maximum IPv4 TTL or IPv6 Hop Limit (`0`–`255`; requires `min_ttl <= max_ttl` when both are set). |
| `min_len` | int | `NULL` | Minimum XDP frame length in bytes, including Ethernet (`0`–`65,535`; requires `min_len <= max_len` when both are set). |
| `max_len` | int | `NULL` | Maximum XDP frame length in bytes, including Ethernet (`0`–`65,535`; requires `min_len <= max_len` when both are set). |
| `tos` | int | `NULL` | Exact 8-bit IPv4 ToS or IPv6 Traffic Class, including DSCP and ECN (`0`–`255`). |

#### TCP Options

Set `tcp_enabled = true` to match TCP. Each flag accepts `true` (must be set) or `false` (must be clear); omit to ignore.

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| `tcp_enabled` | bool | `false` | Enable TCP matching on this filter rule. |
| `tcp_sport` | int \| string | `NULL` | TCP source port or single inclusive range (e.g. `"20-22"`). |
| `tcp_dport` | int \| string | `NULL` | TCP destination port or single inclusive range (e.g. `"20-22"`). |
| `tcp_syn`, `tcp_ack`, `tcp_rst`, `tcp_psh`, `tcp_urg`, `tcp_fin`, `tcp_ece`, `tcp_cwr` | bool | `unset` | Required value of the corresponding TCP flag. |

#### UDP Options

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| `udp_enabled` | bool | `false` | Enable UDP matching on this filter rule. |
| `udp_sport` | int \| string | `NULL` | UDP source port or single inclusive range (e.g. `"9000-9010"`). |
| `udp_dport` | int \| string | `NULL` | UDP destination port or single inclusive range (e.g. `"9000-9010"`). |

#### ICMP Options

ICMPv4 and ICMPv6 share numeric `icmp_type` and `icmp_code` filters (e.g. type `3` is Destination Unreachable in IPv4 and Time Exceeded in IPv6). With `ALLOW_SINGLE_IP_V4_V6`, split IPv4 and IPv6 rules using `dst_ip` / `dst_ip6`.

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| `icmp_enabled` | bool | `false` | Enable ICMP matching on this filter rule. |
| `icmp_code` | int | `NULL` | ICMP code to match (`0`–`255`). |
| `icmp_type` | int | `NULL` | ICMP type to match (`0`–`255`). |

### Rule Semantics Notes

* Single-family address conditions restrict the rule to that family by default. Dual-stack rules must specify the same directions in both families. Source exemptions require a matching explicit source address in the packet's own family (IPv4 `/0` grants no exemption).
* Reserve the whole compiled `OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX` interval for outbound traffic, even when the system's `ip_local_port_range` is narrower.
* Stage 1 drops IPv4 fragments and IPv6 Fragment headers (including atomic fragments) before allowlists, outbound checks and dynamic rules, without banning the source.
* For host-local TCP services, orphan ACKs on listening and closed ports share `TCP_NO_SOCK_PASS_MAX_PPS`. Closed service ports count toward scan detection first; unmatched outbound ports skip scan detection for late non-SYN replies (inbound pure TCP SYNs to outbound ephemeral ports still feed `PORT_SCAN`).
* A successful dynamic ban revokes both IP grants and UDP admission. A service-port DROP (`block_time > 0`) can ban a shielded peer. On ephemeral ports, only an **outbound** IP shield prevents a late reply from triggering a ban.
* A failed `map_block` write still drops the packet (`FILTER_BLOCK_FAILED`, `PORT_SCAN_FAILED`, `ABUSE_STRIKE_FAILED`) and marks rule logs with `[block-failed]`.
* Omit optional fields to use defaults. Unknown rule fields and incorrect types fail validation.
* A valid cache hit skips the rule scan. TCP requires a live inbound grant with the same generation and nonzero `admission_id`; inbound UDP caches only the tuple and never grants an IP shield.
* Exceeding `ALLOW_CACHE_MAX_*` forces a rescan and prevents re-caching until the rate falls; an IP excess revokes inbound TCP trust.
* The first matching rule wins; conditions in one rule are combined with AND. The default limit of `1,000` configured entries (`MAX_FILTERS`) includes disabled and unreachable rules (publication skips unreachable rules and preserves original indices for logs).

### Runtime Example

```ini
verbose = 2;
log_file = "/var/log/xdpfw.log";
interface = "ens18";
pin_maps = true;
update_time = 0;
no_stats = false;
stats_per_second = false;

filters = (
    { action = 0; udp_enabled = true; udp_dport = 9000; block_time = 0; },
    { action = 1; tcp_enabled = true; tcp_dport = 443; allow_time = 300; }
);
```

## Key Build-Time Options

All compile-time switches and defaults live in [`src/common/config.h`](../src/common/config.h) (the single source of truth). Below are the most frequently tuned options:

| Option / Make variable | Default | Purpose |
|---|---|---|
| `MEM_TIER=auto\|1g\|2g\|4g\|high` | `auto` | Sizes BPF LRU maps to host RAM (`<=1.5 GiB` → tier 1 / `1g`). Override when cross-compiling. |
| `BPF_CPU=v4\|v3` | `v4` | BPF ISA version (`v4` needs Linux 6.6+ & Clang 18+; use `v3` for older kernels, Linux 5.18+). |
| `USE_BPF_FOR` / `USE_NEW_LOOP` | `USE_BPF_FOR` | Rule loop implementation (disable `USE_BPF_FOR` below Linux 6.4 or without BTF). |
| `ABUSE_PROFILE=relaxed\|balanced\|strict` | `balanced` | Default abuse scoring preset when `abuse_profile` is omitted from `xdpfw.conf`. |
| `OUTBOUND_PORT_MIN` / `OUTBOUND_PORT_MAX` | `42000` / `43999` | Reserved ephemeral outbound port range (must cover `net.ipv4.ip_local_port_range`). |
| `AUTO_TUNE_SYSCTL=1\|0` | `1` | Auto-tune & persist outbound port range / TCP `TIME_WAIT` sysctls during `make install` and `systemd` `ExecStartPre` (`xdpfw-port-tune`). Set `0` to disable. |
| `ENABLE_QUIC_PREFILTER` / `QUIC_UDP_PORTS` | Enabled (UDP `443`) | Stage 6 QUIC v1/v2 header screen. Disable or edit ports if running non-QUIC UDP on 443. |
| `ENABLE_WG_PREFILTER` / `WG_UDP_PORTS` | Enabled (UDP `51820`) | Stage 6 WireGuard header screen (WARP/Xray/mihomo compatible). Disable or edit ports if running AmneziaWG or non-WG UDP on 51820. |
| `ENABLE_TCP_INBOUND_SOCK_CHECK` | Enabled | Checks host TCP sockets in Stage 7. Disable if forwarding via DNAT / Docker bridge. |
| `ENABLE_RODATA_MY_IP` | Enabled | Freezes `my_ips`/`my_ip6s` in `.rodata.cfg` (disable to allow hot-reloading local IPs). |
| `ENABLE_IP_RANGE_DROP` | Disabled | Enables Stage 2 static IPv4 CIDR deny trie (`ip_drop_ranges`). |
| `ALLOW_CACHE_MAX_*` & `OUTBOUND_UDP_UNCONN_*` | 100–240 Mbps | Soft/hard bandwidth ceilings for cached flows and unconnected outbound UDP (raise as needed for high-speed proxies on 1 Gbps links). |
| `ABUSE_WEIGHT_HALF_SYN` / `ABUSE_WEIGHT_EMPTY_CONN` / `ABUSE_EMPTY_CONN_MAX_ACKED` | `2` / `2` / `16` | Fine-tune `sock_ops` half-SYN and empty/short-reply close scoring. |

## Built-In Auto-Tuning & Default Rationale

### Automatic Memory Tiers (`MEM_TIER=auto`)

At build time, `Makefile` inspects `/proc/meminfo` (`MemTotal`) and selects a BPF LRU capacity tier automatically (falling back conservatively to tier `1g` if `/proc/meminfo` is unavailable, so small VPS builds never OOM):

| `MEM_TIER` | Auto-selected host RAM | `MAX_RL_IP` / `MAX_RL_FLOW` / `MAX_BLOCK` | `MAX_ALLOW` |
|---|---|---|---|
| `1g` (`1`) | `<= 1.5 GiB` (or unknown) | `16,384` | `16,384` |
| `2g` (`2`) | `1.5–3 GiB` | `32,768` | `32,768` |
| `4g` (`3`) | `3–6 GiB` | `65,536` | `65,535` |
| `high` (`4`) | `> 6 GiB` | `100,000` | `65,535` |

### Built-In Default Limits & Design Rationale

| Subsystem (`src/common/config.h`) | Default values | Why these defaults |
|---|---|---|
| **Allow cache soft caps** (`ALLOW_CACHE_MAX_*`) | Flow: `20,000 PPS / 100 Mbps`<br>IP: `30,000 PPS / 200 Mbps` | Keeps normal Web/SSH/proxy flows on Fast Path (leaving headroom for 1 Gbps download ACK PPS) while forcing Stage 7 rescan before a single peer saturates a typical VPS link |
| **Unconnected outbound UDP** (`OUTBOUND_UDP_UNCONN_*`) | Tier 1: `10k/100M` flow, `12k/120M` IP, `24k/240M` port<br>Tier 2: `20k/200M` IP (2-window confirm, `300s` ban) | Unconnected UDP (`[unconn]`) cannot verify remote peer identity, so bounded Tier 1/2 caps prevent amplification floods through open ephemeral ports; 2-window confirmation prevents single-burst false bans |
| **Shared SYN + QUIC Initial** (`TCP_SYN_*`) | Global `2,000 PPS`; Per-IP cold `15`, hard `40`, shield-revoke `200 PPS` (`300s` ban) | Protects listen queues against SYN/QUIC floods while giving shielded peers a wider burst budget; `300s` cooldown is kept separate from scanner bans |
| **ICMP / ICMPv6** (`ICMP_*`) | Global `200 PPS` × 2 buckets (Echo vs Error/PMTUD); Per-IP `20 PPS`, `ICMP_IP_BLOCK_TIME = 0` | Separate global buckets isolate Ping/Echo floods (`ICMP_ECHO_RL`) from critical ICMP errors such as PMTUD (`ICMP_ERR_RL`: v4 `type 3/11/12`, v6 `type 1–4`); valid NDP is exempt, and drop-only per-IP cap avoids false bans |
| **Orphan TCP ACK pass** (`TCP_NO_SOCK_PASS_MAX_PPS`) | `100 PPS` global | Lets the kernel emit RST for occasional stale/post-restart connections without charging abuse points; only drops and scores during orphan floods |
| **Outbound ephemeral range** (`OUTBOUND_PORT_MIN..MAX`) | `42000–43999` (`2,000` ports), shield `300s` | Isolates host outbound replies from service ports so Stage 5 can reject spoofed SYN+ACKs elsewhere; `300s` shield protects late TCP/connected-UDP replies (set `OUTBOUND_BYPASS_ALLOW_IP_TIME = 0` for pure outbound reply bypass without granting IP shields, e.g. on proxy exits or crawlers). 2,000 ports is ample on a VPS because Linux reuses ephemeral ports per 4-tuple across distinct destinations, and `tcp_tw_reuse=1` + `tcp_timestamps=1` reclaims `TIME_WAIT` sockets after ~1s instead of 60s when rapidly reconnecting to the same peer |
| **Port scan & abuse presets** (`PORT_SCAN_*`, `ABUSE_PROFILE`) | `3` distinct ports / `600s`; `balanced` `10` pts / `60s` → `1,800s` ban (`relaxed` `600s`, `strict` `3,600s`) | Ignores 1–2 port noise; `1,800s`–`3,600s` outlasts typical two-stage internet scanner & botnet retry cycles while keeping `relaxed` (`600s`) quick to self-heal |

### Automatic Coupling, Adaptation & Log Behaviors

* **Outbound sysctl auto-tuning (`xdpfw-port-tune`, enabled by default)**: During `make install` (with `AUTO_TUNE_SYSCTL=1` and `ENABLE_OUTBOUND_BYPASS` active), the compiled `OUTBOUND_PORT_MIN..MAX`, `OUTBOUND_TCP_TIMESTAMPS`, and `OUTBOUND_TCP_TW_REUSE` values are stamped into `/usr/bin/xdpfw-port-tune`, applied immediately, persisted atomically to `/etc/sysctl.d/99-xdpfw.conf`, and re-verified on every service start via `ExecStartPre=/usr/bin/xdpfw-port-tune` in `xdpfw.service` (also runnable standalone via `sudo make tune-sysctl`). To opt out, pass `AUTO_TUNE_SYSCTL=0` to `make install`, set `ENABLED=0` in `/etc/xdpfw/port-tune.conf`, or add `Environment="XDPFW_AUTO_TUNE_SYSCTL=0"` via `systemctl edit xdpfw`.
* **`abuse_profile` coupling**: Reloading `abuse_profile` updates `map_abuse_cfg` live and automatically aligns `PORT_SCAN` and `JUNK` ban durations (for `JUNK`, requires `ENABLE_ABUSE_STRIKES` and `JUNK_FILTER_BLOCK_TIME > 0` for TCP or `UDP_JUNK_BLOCK_TIME > 0` for UDP — default `UDP_JUNK_BLOCK_TIME` is `0`; burst rate-limit bans keep their own `300s` cooldown). When hot-reloading to a stricter threshold (e.g. `relaxed`/`balanced` → `strict`), the loader flushes `map_abuse`/`map_abuse6` before applying the lower threshold so pre-existing tallies do not trigger instant bans.
* **`ENABLE_SOCKOPS` auto-aggregation**: `xdpfw_sockops` is compiled and attached whenever any of `ENABLE_ABUSE_HALF_SYN`, `ENABLE_ABUSE_EMPTY_CONN`, or `ENABLE_OUTBOUND_ALLOW_IP_SHIELD` is active; disabling one never silently disables the others. Note that both `ENABLE_ABUSE_HALF_SYN` and `ENABLE_ABUSE_EMPTY_CONN` require `ABUSE_STRIKE_THRESHOLD >= 2` (and `ENABLE_ABUSE_HALF_SYN` also requires `ENABLE_TCP_INBOUND_SOCK_CHECK` and `ENABLE_ALLOW_CACHE`), so setting `ABUSE_STRIKE_THRESHOLD < 2` disables both abuse `sock_ops` hooks regardless of their weights.
* **XDP attach fallback**: Tries `DRV/native` first and falls back automatically to `SKB/generic` (logging the native failure errno via `log_msg()`), remembering each interface's active mode for clean detach.
* **IPv6 link-local auto-completion**: When `my_ip6s` is nonempty and has free slots, link-local `fe80::` addresses on target interfaces are automatically added (without counting toward manual-address validation).
* **Adaptive ban GC**: Startup initial sweep delay scales by restored occupancy (`<80%`: `60s`, `80%`: `5s`, `90%`: `1s`, `95%`: immediate); at runtime, batches run every `100ms` (idle) or `50ms` (under pressure), and inter-round sleep is `60s` below `80%` or `1s` at `>=80%` (`5s` backoff on GC error under pressure, `60s` when idle, with 5% downward hysteresis at `75%`/`85%`/`90%`).
* **Dead-rule auto-pruning**: Unreachable (Stage 1/5/6) or shadowed rules are skipped during bank publication while preserving original rule indices in logs and `[STATS]`.
* **Log styling, sampling & rotation**:
  * `[STATS]` expands top `STATS_FILTER_TOP_N` (default `8`) rules in descending hit order inline as `FILTER_ALLOW[#i:N]` / `FILTER_DROP[#i:N]`, appending `,+N` when more than `STATS_FILTER_TOP_N` rules match (buffer sizes scale automatically at compile time; inactive `map_filter_stats` bank is cleared on policy switch).
  * Event logs use a 64 KiB buffer flushed every `stdout_update_time` and drain up to 4,096 queued events before orderly shutdown; `block_time = 0` DROPs and ordinary ALLOWs auto-sample at most 1 event/sec/rule.
  * The daemon checks log file `st_dev`/`st_ino` every 5 seconds (both on writes and during periodic `log_flush()`) and immediately on SIGHUP, closing and reopening rotated files automatically for zero-loss `logrotate` `create` rotation without holding old file descriptors open during low-traffic periods.
