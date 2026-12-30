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
| `preserve_blocks` | int | `0` | Persistent ban snapshots: `0` off, `1` permanent bans, `2` all active bans plus temporary `map_range_drop*` prefixes in `ranges` (cross-reboot TTL restoration uses `CLOCK_REALTIME`; enable `systemd-time-wait-sync.service` or `chrony-wait.service` if RTC drift occurs). Changing requires restart. |
| `block_max_entries` | int | `0` | IPv4 ban capacity (`0`–`1048576`; `0` uses the build's memory tier). Changing requires restart. |
| `block6_max_entries` | int | `0` | IPv6 ban capacity (`0`–`1048576`; `0` uses the build's memory tier). Changing requires restart. |
| `update_time` | int | `0` | Seconds between file checks (`>= 0`; `0` disables polling; SIGHUP still reloads). |
| `no_stats` | bool | `false` | Stop periodic userspace statistics output. XDP still updates counters and event logging remains independent. |
| `stats_per_second` | bool | `false` | Display packet rates in PPS, bitrate, and automatic ban counts as deltas since the previous sample. |
| `stdout_update_time` | int | `10000` | Interval in milliseconds (`1`–`3,600,000`) for reporting statistics and flushing buffered logs. |
| `filters` | list of filter objects | `()` | Dynamic rules evaluated in Stage 7 (first match wins). |
| `ip_drop_ranges` | list of strings | `()` | Static IPv4/IPv6 CIDR prefixes to drop in Stage 2 (`ENABLE_IP_RANGE_DROP`, enabled by default). |
| `ip_drop_ranges_file` | string | `""` | Optional external file with one IPv4/IPv6 CIDR per line (`#` comments and blank lines ignored), merged with inline `ip_drop_ranges` on startup, `SIGHUP`, and `update_time` reloads. Combined inline + external IPv4/IPv6 entries share one `MAX_IP_RANGES` parse cap (duplicates count toward the parse cap before map-sync deduplication). Missing/unreadable files, invalid/NUL/oversized lines, or concurrent changes during read reject the load (keeping the previous live policy on reload). CLI `-m 1 -s` edits only inline `ip_drop_ranges`, preserves this path, and never modifies the external file (so deleting an external entry with `xdpfw-del -m 1 -s` updates only the live map and it will return on the next reload unless removed from the external file). |
| `auto_subnet_ban_threshold` | int | `-1` | Userspace IPv4 `/24` & IPv6 `/64` auto-escalation threshold: prefixes reaching this count during initial GC aggregation enter the candidate set and must re-confirm enough distinct live single-IP bans right before installation (outbound shields veto both families; an active IPv4 inbound shield with `expires > now`, `admission_id != 0`, and matching current policy `generation` doubles the `/24` confirmation count, whereas single-tenant IPv6 `/64` does not double; a policy-generation read failure counts as a guard error and vetoes): `-1` = follow `abuse_profile` (IPv4/IPv6: `relaxed` `24`/`8`, `balanced` `16`/`4`, `strict` `10`/`3`), `0` = disabled, `4`–`256` = custom (applies to both families). Reloadable; omitted on CLI save when `-1`. Requires `ENABLE_IP_RANGE_DROP`. |
| `auto_subnet_ban_time` | int | `-1` | Duration in seconds for auto-escalated temporary IPv4 `/24` & IPv6 `/64` entries in `map_range_drop*`: `-1` = `2×` the profile's single-IP escalation ceiling (`relaxed` `43200` [12h], `balanced` `518400` [6d], `strict` `1209600` [14d]; inherits compile-time `BAN_ESCALATE_MAX_HOURS` when `abuse_profile` is unset, fallback `48h` if `0`), `0` = disabled, `60`–`2592000` = custom. Reloadable; omitted on CLI save when `-1`. |
| `my_ips` | list of strings | `()` | Local IPv4 addresses for Stage 0/1 ARP & destination filtering (frozen in `.rodata.cfg` when `ENABLE_RODATA_MY_IP` is enabled; requires restart to update). |
| `my_ip6s` | list of strings | `()` | Local IPv6 addresses for Stage 1/4 NDP & destination filtering. Nonempty list also auto-adds `fe80::` link-local addresses discovered on configured interfaces (frozen in `.rodata.cfg` when `ENABLE_RODATA_MY_IP` is enabled; requires restart to update). |

#### Local Address Validation

* The rule banks, policy selector, trusted-source maps, abuse-config map, `sock_ops` active flag, local address maps, ARP/NDP switches and IPv4/IPv6 CIDR deny tries (`map_range_drop*`, holding static config prefixes, CLI permanent/temporary prefixes, and auto-escalated temporary prefixes) use `BPF_F_RDONLY_PROG`. XDP can only read these maps; userspace can still publish updates where supported. The separate `.rodata.cfg` address snapshot stays fixed until restart.
* Before attaching, the loader checks each nonempty local address list (`my_ips` / `my_ip6s`) against the target interfaces. For a secondary IPv4 address labeled `eth0:1`, use `interface = "eth0";` and include the address in `my_ips`. A VLAN like `eth0.1` remains a separate interface. Empty lists disable address membership checks only. Compiling out `ENABLE_ARP_FILTER` or `ENABLE_NDP_FILTER` removes deeper ICMP validation for that family and requires disabling the corresponding ICMP rate-limit settings (`ICMP_GLOBAL_MAX_PPS` / `ICMP_IP_MAX_PPS` = `0`, enforced at compile time by `src/common/config_check.h`).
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
| `allow_time` | int | `0` | ALLOW only. Seconds to cache eligible TCP or UDP flows (`0`–`65,535`). `0` disables caching (omitted on CLI config save when `0`). |
| `ip_pps` | int \| int64 | `NULL` | Matches at or above this packets-per-second threshold for a source IP. |
| `ip_bps` | int \| int64 | `NULL` | Matches at or above this bytes-per-second threshold for a source IP. |
| `flow_pps` | int \| int64 | `NULL` | Matches at or above this packets-per-second threshold for a flow (src IP, src port, dst port, protocol). |
| `flow_bps` | int \| int64 | `NULL` | Matches at or above this bytes-per-second threshold for a flow. |

#### IP Options

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| `src_ip` | string | `NULL` | Source IPv4 address or CIDR (e.g. `10.50.0.3` or `10.50.0.0/24`). |
| `dst_ip` | string | `NULL` | Destination IPv4 address or CIDR. |
| `src_ip6` | string | `NULL` | IPv6 source address or CIDR, e.g. `2001:db8::1` or `2001:db8:1::/48` (omitting `/prefix` defaults to `/128`). |
| `dst_ip6` | string | `NULL` | IPv6 destination address or CIDR (omitting `/prefix` defaults to `/128`). |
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

ICMPv4 and ICMPv6 share numeric `icmp_type` and `icmp_code` filters (e.g. type `3` is Destination Unreachable in IPv4 and Time Exceeded in IPv6). With `ALLOW_SINGLE_IP_V4_V6`, split IPv4 and IPv6 rules using `dst_ip` / `dst_ip6`. Reachability checks for `icmp_type`/`icmp_code` depend on the matching address family and whether `ENABLE_ARP_FILTER` (IPv4) / `ENABLE_NDP_FILTER` (IPv6) are enabled.

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| `icmp_enabled` | bool | `false` | Enable ICMP matching on this filter rule. |
| `icmp_code` | int | `NULL` | ICMP code to match (`0`–`255`). |
| `icmp_type` | int | `NULL` | ICMP type to match (`0`–`255`). |

### Rule Semantics Notes

* A source exemption requires a matching ALLOW with no rate conditions and an explicit source in the packet family (IPv4 or IPv6 prefix length > 0). Single-family rules default to that family. Dual-stack rules require the same address directions in both families.
* Reserve the whole compiled `OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX` interval for outbound traffic, even when the system's `ip_local_port_range` is narrower.
* Stage 1 drops IPv4 fragments and IPv6 Fragment headers (including atomic fragments) before allowlists, outbound checks and dynamic rules, without banning the source.
* For host-local TCP services, orphan ACKs on listening and closed ports share `TCP_NO_SOCK_PASS_MAX_PPS`. Closed service ports count toward scan detection first; unmatched outbound ports skip scan detection for late non-SYN replies (inbound pure TCP SYNs to outbound ephemeral ports still feed `PORT_SCAN`).
* A successful dynamic ban revokes both IP grants and UDP admission. A DROP with `block_time > 0` ignores inbound shields. An outbound shield suppresses this ban only on outbound ports within cache limits.
* Rule ban write failures still drop the packet as `FILTER_BLOCK_FAILED`. Sampled rule events carry `[block-failed]`. Scan and abuse failures use `PORT_SCAN_FAILED` and `ABUSE_STRIKE_FAILED` respectively.
* Omit optional fields to use defaults; unknown fields and wrong types fail validation. Enable at most one protocol per rule (and enable it explicitly when using its subfields), and note that even a zero-valued `allow_time` on DROP or `block_time` on ALLOW is rejected. Rate fields ending in `_bps` use bytes per second including headers; omitted rate fields and `-1` mean unset, while `0` is an active matching minimum.
* A valid cache hit skips the rule scan. TCP requires a live inbound grant with the same generation and nonzero `admission_id`; inbound UDP caches only the tuple and never grants an IP shield.
* Exceeding a nonzero `ALLOW_CACHE_MAX_*` cap forces a rescan and prevents re-caching while over limit. Only an IP excess without an explicit source exemption triggers inbound shield revocation here.
* The first matching rule wins; conditions in one rule are combined with AND. The default limit of `1,000` configured entries (`MAX_FILTERS`) includes disabled and unreachable rules (publication skips unreachable rules and preserves original indices for logs). A source ALLOW with no positive rate threshold may confer address-wide trust even if scoped to one port. An explicit zero still sets a rate condition in XDP and prevents the Stage 7 packet exemption. Omit all rate fields or set them to `-1` if the exemption is intended. See [architecture](architecture.md).

### Runtime Example

This example blocks static IPv4/IPv6 CIDR ranges in Stage 2, trusts an IPv4 host and an IPv6 `/64` management subnet, drops UDP to port 9000, and allows eligible TCP flows to port 443 to be cached for 300 seconds. Unmatched packets still face built-in checks and default to PASS.

```ini
verbose = 2;
log_file = "/var/log/xdpfw.log";
interface = "ens18";
pin_maps = true;
update_time = 0;
no_stats = false;
stats_per_second = false;

ip_drop_ranges = ( "203.0.113.0/24", "2001:db8:bad::/48" );

filters = (
    { action = 1; src_ip = "198.51.100.10/32"; allow_time = 300; },
    { action = 1; src_ip6 = "2001:db8:1::/64"; allow_time = 300; },
    { action = 0; udp_enabled = true; udp_dport = 9000; block_time = 0; },
    { action = 1; tcp_enabled = true; tcp_dport = 443; allow_time = 300; }
);
```

## Key Build-Time Options

Feature switches and thresholds are in [config.h](../src/common/config.h). Build and installation variables are in the [Makefile](../Makefile).

| Option / Make variable | Default | Purpose |
|---|---|---|
| `MEM_TIER=auto\|1g\|2g\|4g\|high` | `auto` | Sizes BPF LRU maps to host RAM (`<=1.5 GiB` → tier 1 / `1g`). Override when cross-compiling. |
| `BPF_CPU=v4\|v3` | `v4` | See [BPF loop selection](architecture.md#bpf-loop-selection) for kernel, BTF and Clang 21+ requirements. |
| `USE_BPF_FOR` / `USE_NEW_LOOP` | `USE_BPF_FOR` | Rule loop implementation (disable `USE_BPF_FOR` below Linux 6.4 or without BTF). |
| `ABUSE_PROFILE=relaxed\|balanced\|strict` | `balanced` | Default abuse scoring preset when `abuse_profile` is omitted from `xdpfw.conf`. |
| `OUTBOUND_PORT_MIN` / `OUTBOUND_PORT_MAX` | `42000` / `43999` | Reserved ephemeral outbound port range (must cover `net.ipv4.ip_local_port_range`). |
| `AUTO_TUNE_SYSCTL=1\|0` | `1` | Auto-tune & persist outbound port range / TCP `TIME_WAIT` sysctls during `make install` and `systemd` `ExecStartPre` (`xdpfw-port-tune`). Set `0` to disable. |
| `ENABLE_QUIC_PREFILTER` / `QUIC_UDP_PORTS` | Enabled (UDP `443`) | Stage 6 QUIC v1/v2 header screen. Disable or edit ports if running non-QUIC UDP on 443. |
| `ENABLE_WG_PREFILTER` / `WG_UDP_PORTS` | Enabled (UDP `51820`) | Stage 6 checks message type and length, ignoring reserved bytes. Adjust ports or disable for other formats. |
| `ENABLE_TCP_INBOUND_SOCK_CHECK` | Enabled | Controls TCP orphan and half-open handling (`#define`/undef switch). Scan tracking can still query TCP sockets independently. `ENABLE_PORT_SCAN_STRIKES` requires `ENABLE_FILTERS`, `ENABLE_OUTBOUND_BYPASS` and `PORT_SCAN_STRIKES` of 2–255; setting `PORT_SCAN_STRIKES` to 0 removes scan tracking and the inbound UDP listener check while leaving this TCP guard selectable. |
| `ENABLE_RODATA_MY_IP` | Enabled | Freezes `my_ips`/`my_ip6s` in `.rodata.cfg` (disable to allow hot-reloading local IPs). |
| `ENABLE_IP_RANGE_DROP` | Enabled | Enables Stage 2 IPv4/IPv6 CIDR deny tries (`map_range_drop*`) for static `ip_drop_ranges` config prefixes, CLI permanent/temporary prefixes, and auto-escalated temporary prefixes (empty tries use minimal memory/CPU). |
| `ENABLE_IPV6_PREFIX64_TRACKING` | Enabled | Indexes IPv6 handshake RL (`map_syn_rl6`), ICMP RL (`map_icmp_rl6`), port-scan (`map_port_scan6`), and abuse/escalation (`map_abuse6`) maps by 8-byte `/64` prefix (`ipv6_track_key_t`) to block `/64` suffix rotation while keeping bans (`map_block6`), shields (`map_allow_ip6`), and Stage 7 rate maps per `/128`; comment out to revert all four maps to per-`/128` (`u128`) tracking. |
| `ALLOW_CACHE_MAX_*` & `OUTBOUND_UDP_UNCONN_*` | 100–240 Mbps | Soft/hard bandwidth ceilings for cached flows and unconnected outbound UDP (raise as needed for high-speed proxies on 1 Gbps links). |
| `ABUSE_WEIGHT_HALF_SYN` / `ABUSE_WEIGHT_EMPTY_CONN` / `ABUSE_EMPTY_CONN_MAX_ACKED` | `2` / `2` / `16` | Fine-tune `sock_ops` half-SYN and empty/short-reply close scoring. |
| `ABUSE_STRIKE_WINDOW_SEC` | Profile-aligned (`balanced`: `60`) | Abuse scoring window in seconds (valid `1–4,294,967`; `0` disallowed). |
| `BAN_ESCALATE_MAX_LEVEL` / `BAN_ESCALATE_SHIFT` / `BAN_ESCALATE_DECAY_HOURS` / `BAN_ESCALATE_MAX_HOURS` | Profile-aligned (`balanced`: `4` / `2` / `24` / `72`) | Compile-time defaults for automatic ban escalation and lazy quiet decay: `MAX_LEVEL` `0–15` (`0` disables), `SHIFT` `0–15` (`0` disables), `DECAY_HOURS` `0–255` (`0` disables quiet decay), `MAX_HOURS` `0–65535` (`0` falls back to the hard cap `XDP_MAX_BLOCK_TIME = 16,777,215` s; caps only escalated growth and never shortens a trigger's base ban duration); overridden live when `abuse_profile` is set. |
| `ENABLE_PERCPU_LRU` | Disabled | Rate counters are per CPU (`BPF_F_NO_COMMON_LRU`). Aggregate rates may exceed a single threshold and value storage scales with possible CPUs; avoid on single-RX-queue virtual NICs (e.g., `ethtool -l` shows 1 queue), where idle CPUs waste preallocated memory and shrink the active CPU's LRU slice. Grants, bans, scans, abuse scores and outbound log deduplication remain shared. |

## Built-In Auto-Tuning & Default Rationale

### Automatic Memory Tiers (`MEM_TIER=auto`)

The `Makefile` reads `MemTotal` from `/proc/meminfo` on the build host and falls back to `1g` when unavailable. Default tiers are sized as a lightweight baseline for typical small-RAM VPS hosts (roughly ~3%–3.7% of RAM on 1–4 GiB hosts with default shared dual-stack maps and empty `LPM_TRIE`s; actual share varies by host RAM and tier, and `map_range_drop*` uses `BPF_F_NO_PREALLOC`, adding ~0 KB when empty and up to ~4–35 MiB if filled to `MAX_IP_RANGES` in both families); actual memory also depends on enabled features, capacity overrides, `ENABLE_PERCPU_LRU`, and CPU count.

| `MEM_TIER` | Auto-selected host RAM | `MAX_RL_IP` / `MAX_RL_FLOW` | `MAX_ALLOW` | `MAX_BLOCK` | `MAX_IP_RANGES` | Est. BPF maps (shared) |
|---|---|---|---|---|---|---|
| `1g` (`1`) | `<= 1.5 GiB` (or unknown) | `16,384` | `16,384` | `65,536` | `16,384` | ~37 MiB |
| `2g` (`2`) | `> 1.5 GiB, <= 3 GiB` | `32,768` | `32,768` | `131,072` | `32,768` | ~65 MiB |
| `4g` (`3`) | `> 3 GiB, <= 6 GiB` | `65,536` | `65,535` | `262,144` | `65,536` | ~120 MiB |
| `high` (`4`) | `> 6 GiB` | `100,000` | `65,535` | `524,288` | `131,072` | ~190 MiB |

### Built-In Default Limits & Design Rationale

| Subsystem (`src/common/config.h`) | Default values | Why these defaults |
|---|---|---|
| **Allow cache soft caps** (`ALLOW_CACHE_MAX_*`) | Flow: `20,000 PPS / 100 Mbps`<br>IP: `30,000 PPS / 200 Mbps` | Exceeding a cap forces a Stage 7 rule rescan; add matching DROP rules to enforce rate limits, and account for inbound ACK PPS on high-throughput downloads |
| **Unconnected outbound UDP** (`OUTBOUND_UDP_UNCONN_*`) | Tier 1: `10k/100M` flow, `12k/120M` IP, `24k/240M` port<br>Tier 2: `20k/200M` IP (2-window confirm, `300s` base ban) | Bounds unconnected return traffic; ban confirmation requires qualifying excess across consecutive windows separated by the configured interval, so a single burst crossing a window boundary will not confirm |
| **Handshake RL: TCP SYN, QUIC Initial & WireGuard Type 1** (`TCP_SYN_*`, `QUIC_INITIAL_GLOBAL_MAX_PPS`) | Global (per family, IPv4 & IPv6 isolated): TCP SYN `1,500 PPS`, UDP handshake `500 PPS` via `QUIC_INITIAL_GLOBAL_MAX_PPS` (retained macro name for compatibility; active whenever `ENABLE_QUIC_PREFILTER` or `ENABLE_WG_PREFILTER` is enabled, shared by QUIC Initial and WG Type 1 when both are on; if omitted, defaults to `TCP_SYN_GLOBAL_MAX_PPS`; either can be set to `0` independently); Per-source shared cold `15`, hard `40`, shield-revoke `200 PPS` (`300s` base ban; IPv6 tracked per `/64` by default via `ENABLE_IPV6_PREFIX64_TRACKING`) | Separate per-protocol and per-family global buckets keep a flood in one protocol or IPv6 `/64` rotation from starving IPv4 or the other protocol; shared per-source limits still catch mixed-protocol floods, with handshake counters and their `300s` base ban configured separately from scanner bans (while sharing per-source escalation levels when escalation is enabled) |
| **ICMP / ICMPv6** (`ICMP_*`) | Global `200 PPS` × 2 buckets per family (Echo vs Error/PMTUD, IPv4 & IPv6 isolated); Per-IP `20 PPS`, `ICMP_IP_BLOCK_TIME = 0` | Separate per-family global buckets isolate Ping/Echo floods (`ICMP_ECHO_RL`) from critical ICMP errors such as PMTUD (`ICMP_ERR_RL`: v4 `type 3/11/12`, v6 `type 1–4`) and prevent IPv6 rotation from starving IPv4; valid NDP is exempt, and drop-only per-IP cap avoids false bans |
| **Orphan TCP ACK pass** (`TCP_NO_SOCK_PASS_MAX_PPS`) | `100 PPS` global | Eligible orphan ACKs share a global budget so the kernel can respond cleanly to stale connections; ineligible or over-budget orphans drop, with scoring governed by port and source exemptions |
| **Outbound ephemeral range** (`OUTBOUND_PORT_MIN..MAX`) | `42000–43999` (`2,000` ports), shield `300s` | Reserve the full range for outbound sockets (set `OUTBOUND_BYPASS_ALLOW_IP_TIME = 0` to disable outbound shields); verify port capacity under load, as the helper enables `tcp_tw_reuse=1` and `tcp_timestamps=1` by default without guaranteeing a fixed reuse time |
| **Port scan & abuse presets** (`PORT_SCAN_*`, `ABUSE_PROFILE`, `BAN_ESCALATE_*`) | `3` distinct ports / `600s`; `balanced` `10` pts / `60s` → `1,800s` base (`relaxed` `600s` ×2 cap `6h` / `-1` lvl per `12h`, `balanced` ×4 cap `72h` / `24h`, `strict` `3,600s` ×4 cap `7d` / `24h`) | Scan history and abuse scores are maintained separately; automatic bans escalate geometrically on repeat offenses and decay lazily during quiet periods (Stage 7 explicit rule `block_time` stays fixed). Review shared-address traffic and health probes before switching to a stricter profile |

### Automatic Coupling, Adaptation & Log Behaviors

* **Outbound sysctl auto-tuning (`xdpfw-port-tune`, enabled by default)**: During `make install` (with `AUTO_TUNE_SYSCTL=1` and `ENABLE_OUTBOUND_BYPASS` active), the compiled `OUTBOUND_PORT_MIN..MAX`, `OUTBOUND_TCP_TIMESTAMPS`, and `OUTBOUND_TCP_TW_REUSE` values are stamped into `/usr/bin/xdpfw-port-tune`, applied immediately, persisted atomically to `/etc/sysctl.d/99-xdpfw.conf`, and re-verified on every service start via `ExecStartPre=/usr/bin/xdpfw-port-tune` in `xdpfw.service` (also runnable standalone via `sudo make tune-sysctl`). To opt out, pass `AUTO_TUNE_SYSCTL=0` to `make install`, set `ENABLED=0` in `/etc/xdpfw/port-tune.conf`, or add `Environment="XDPFW_AUTO_TUNE_SYSCTL=0"` via `systemctl edit xdpfw`.
* **`abuse_profile` coupling**: Reloading `abuse_profile` updates `map_abuse_cfg2` live (explicit `abuse_profile` applies the full preset; leaving it unset uses the compile-time defaults) and aligns `PORT_SCAN` and enabled `JUNK` base ban durations as well as the automatic-ban escalation ladder and quiet decay period (for `JUNK`, requires `ENABLE_ABUSE_STRIKES` and `JUNK_FILTER_BLOCK_TIME > 0` for TCP or `UDP_JUNK_BLOCK_TIME > 0` for UDP — default `UDP_JUNK_BLOCK_TIME` is `0`; burst rate-limit bans keep their own `300s` base while still participating in automatic escalation, and Stage 7 explicit rule `block_time` does not escalate). When hot-reloading to a stricter threshold (e.g. `relaxed`/`balanced` → `strict`), the loader resets pending strike tallies and cooldowns in `map_abuse`/`map_abuse6` while preserving `ban_hist` escalation history before applying the lower threshold (and aborts/rolls back the reload if the reset walk is incomplete) so pre-existing tallies do not trigger instant bans.
* **`ENABLE_SOCKOPS` auto-aggregation**: Automatically compiles and attempts to attach `xdpfw_sockops` whenever any of `ENABLE_ABUSE_HALF_SYN`, `ENABLE_ABUSE_EMPTY_CONN`, or `ENABLE_OUTBOUND_ALLOW_IP_SHIELD` is enabled (check startup logs for attachment failures). Both scoring hooks require a positive weight and `ABUSE_STRIKE_THRESHOLD >= 2` (half-SYN also requires `ENABLE_TCP_INBOUND_SOCK_CHECK` and `ENABLE_ALLOW_CACHE`); threshold `0` disables scoring, while `1` fails compilation.
* **XDP attach fallback**: Tries `DRV/native` first and falls back automatically to `SKB/generic` (logging the native failure errno via `log_msg()`), remembering each interface's active mode for clean detach.
* **IPv6 link-local auto-completion**: When `my_ip6s` is nonempty and has free slots, link-local `fe80::` addresses on target interfaces are automatically added (without counting toward manual-address validation).
* **Adaptive ban GC**: Startup initial sweep delay scales by restored occupancy (`<80%`: `60s`, `80%`: `5s`, `90%`: `1s`, `95%`: immediate); at runtime, batches run every `100ms` (idle) or `50ms` (under pressure), and inter-round sleep is `60s` below `80%` or `1s` at `>=80%` (`5s` backoff on GC error under pressure, `60s` when idle, with 5% downward hysteresis at `75%`/`85%`/`90%`).
* **Dead-rule auto-pruning**: Unreachable (Stage 1/4/5/6) or shadowed rules are skipped during bank publication while preserving original rule indices in logs and `[STATS]`.
* **Log styling, sampling & rotation**:
  * `[STATS]` expands top `STATS_FILTER_TOP_N` (default `8`) rules in descending hit order inline as `FILTER_ALLOW[#i:N]` / `FILTER_DROP[#i:N]`, appending `,+N` when more than `STATS_FILTER_TOP_N` rules match (buffer sizes scale automatically at compile time; inactive `map_filter_stats` bank is cleared on policy switch).
  * Event logs use a 64 KiB buffer flushed every `stdout_update_time` and drain up to 4,096 queued events before orderly shutdown; `block_time = 0` DROPs and ordinary ALLOWs auto-sample at most 1 event/sec/rule.
  * File logging checks device and inode changes during writes and flushes at 5s intervals by default. Use the supplied logrotate `create` rule.
