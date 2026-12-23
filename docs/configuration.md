> **English** | [简体中文](./zh-CN/configuration.md)

# Configuration Reference

XDP Firewall uses two configuration layers:

1. **Build-Time Configuration** — Hard-coded feature toggles and defaults in [`src/common/config.h`](../src/common/config.h) (requires rebuild & restart).
2. **Runtime Configuration** — A [`libconfig`](https://hyperrealm.github.io/libconfig/libconfig_manual.html) file (default `/etc/xdpfw/xdpfw.conf`, overridable via `-c` / `--config`). See [`xdpfw.conf.example`](../xdpfw.conf.example) for a commented template.

## Runtime Configuration

### Main Settings

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| `verbose` | int | `2` | Logging verbosity. Use 5 or higher for LibBPF diagnostics at startup. |
| `log_file` | string | `/var/log/xdpfw.log` | Log file path. Empty string (`""`) disables file logging. |
| `interface` | string \| list of strings | `NULL` | One interface name or an ordered list of up to six names by default. Required for startup unless overridden with `-i`. Changing requires restart. |
| `abuse_profile` | string | Build preset (`balanced` by default) | Reloadable. Choose `relaxed`, `balanced` or `strict`. Omit to use compiled settings. |
| `strict_attach` | bool | `false` | Require all distinct interface indices at startup; failed attach rolls back earlier attachments. Changing requires restart. |
| `pin_maps` | bool | `true` | Pins CLI maps under `/sys/fs/bpf/xdpfw/`. The `sock_ops` callback has its own link pin. Changing requires restart. |
| `block_snapshot_interval` | int | `600` | Seconds between periodic snapshots (reloadable). `0` disables the timer. |
| `preserve_blocks` | int | `0` | Persistent ban snapshots: `0` off, `1` permanent bans, `2` all active bans. Changing requires restart. |
| `block_max_entries` | int | `0` | IPv4 ban capacity (`0` uses the build's memory tier). Changing requires restart. |
| `block6_max_entries` | int | `0` | IPv6 ban capacity (`0` uses the build's memory tier). Changing requires restart. |
| `update_time` | int | `0` | Seconds between file checks (`0` disables polling; SIGHUP still reloads). Shipped example sets `15`. |
| `no_stats` | bool | `false` | Stop periodic userspace statistics output. XDP still updates counters and event logging remains independent. |
| `stats_per_second` | bool | `false` | Display packet rates in PPS, bitrate, and automatic ban counts as deltas since the previous sample. |
| `stdout_update_time` | int | `10000` | Interval in milliseconds for reporting statistics and flushing buffered logs. |
| `filters` | list of filter objects | `()` | Dynamic rules evaluated in Stage 7 (first match wins). |
| `ip_drop_ranges` | list of strings | `()` | Static IPv4 CIDR prefixes to drop in Stage 2 (requires `ENABLE_IP_RANGE_DROP`). |
| `my_ips` | list of strings | `()` | Local IPv4 addresses for Stage 0/1 ARP & destination filtering (frozen in `.rodata.cfg` when `ENABLE_RODATA_MY_IP` is enabled; requires restart to update). |
| `my_ip6s` | list of strings | `()` | Local IPv6 addresses for Stage 1/4 NDP & destination filtering. Nonempty list also auto-adds link-local addresses discovered on configured interfaces (frozen when `ENABLE_RODATA_MY_IP` is enabled; requires restart to update). |

#### Local Address Validation

The rule banks, policy selector, local address maps, ARP/NDP switches and optional IPv4 deny trie use `BPF_F_RDONLY_PROG`. XDP can only read these maps; userspace can still publish updates where supported. The separate `.rodata.cfg` address snapshot stays fixed until restart.

Before attaching, the loader checks each nonempty local address list against the target interfaces. For a secondary IPv4 address labeled `eth0:1`, use `interface = "eth0";` and include the address in `my_ips`. A VLAN like `eth0.1` remains a separate interface.

The loader warns about missing addresses and refuses to apply a list with no matches. Automatically discovered link-local addresses do not count toward this check; an explicitly listed matching link-local address counts and is not auto-added again. Map-based reloads use the same check and keep the old policy on failure. Include your SSH destination address even when another address matches.

With `strict_attach = true`, a missing interface triggers exit 75 before address validation. With the default best-effort setting, the loader can start on a subset of interfaces and retries via exit 75 when none resolve. If an unmatched family has only link-local addresses or no addresses at all, startup exits with status 75; a family with non-link-local addresses but no match causes a configuration error. The loader does not follow DHCP/SLAAC lease changes automatically.

For default-deny policies, place the PMTUD examples in [`xdpfw.conf.example`](../xdpfw.conf.example) before the final DROP and replace each destination with your local address. The TCP/UDP outbound bypass does not cover ICMP errors.

### Filter Object

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| `enabled` | bool | `true` | Whether the rule is enabled. |
| `log` | bool | `false` | Request rule events for eligible matches (cache hits skip; non-blocking DROPs and ALLOWs are sampled). |
| `action` | int | `1` | `0` drops the packet; `1` allows/passes the packet. |
| `block_time` | int | `0` | DROP only. Seconds to request a source ban (`0`–`2,592,000`, i.e. 30 days). `0` (default) disables a direct ban; independent `PORT_SCAN` detection can still apply. |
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
| `min_ttl` | int | `NULL` | Minimum IPv4 TTL or IPv6 Hop Limit. |
| `max_ttl` | int | `NULL` | Maximum IPv4 TTL or IPv6 Hop Limit. |
| `min_len` | int | `NULL` | Minimum XDP frame length in bytes, including Ethernet. |
| `max_len` | int | `NULL` | Maximum XDP frame length in bytes, including Ethernet (capped at 65,535). |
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
| `icmp_code` | int | `NULL` | ICMP code to match. |
| `icmp_type` | int | `NULL` | ICMP type to match. |

### Rule Semantics Notes

* Single-family address conditions restrict the rule to that family by default. Dual-stack rules must specify the same directions in both families. Source exemptions require a matching explicit source address in the packet's own family (IPv4 `/0` grants no exemption).
* Reserve the whole compiled `OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX` interval for outbound traffic, even when the system's ephemeral range is narrower.
* Stage 1 drops IPv4 fragments and IPv6 Fragment headers (including atomic fragments) before allowlists, outbound checks and dynamic rules, without banning the source.
* For host-local TCP services, orphan ACKs on listening and closed ports share `TCP_NO_SOCK_PASS_MAX_PPS`. Closed service ports count toward scan detection first; unmatched outbound ports skip scan detection.
* A successful dynamic ban revokes both IP grants and UDP admission. A service-port DROP (`block_time > 0`) can ban a shielded peer. On ephemeral ports, a shield prevents a late reply from triggering a ban.
* A failed block-map write still drops the packet (`FILTER_BLOCK_FAILED`, `PORT_SCAN_FAILED`, `ABUSE_STRIKE_FAILED`) and marks rule logs with `[block-failed]`.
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
update_time = 15;
no_stats = false;
stats_per_second = true;

filters = (
    { action = 0; udp_enabled = true; udp_dport = 9000; block_time = 0; },
    { action = 1; tcp_enabled = true; tcp_dport = 443; allow_time = 300; }
);
```

## Key Build-Time Options

All compile-time switches and defaults live in [`src/common/config.h`](../src/common/config.h) (the single source of truth). Below are the most frequently tuned options:

| Option / Make variable | Default | Purpose |
|---|---|---|
| `MEM_TIER=auto\|1g\|2g\|4g\|high` | `auto` | Sizes BPF LRU maps to host RAM (`<=1.5 GiB` → tier 1). Override when cross-compiling. |
| `BPF_CPU=v4\|v3` | `v4` | BPF ISA version (`v4` needs Linux 6.6+ & Clang 18+; use `v3` for older kernels). |
| `USE_BPF_FOR` / `USE_NEW_LOOP` | `USE_BPF_FOR` | Rule loop implementation (disable `USE_BPF_FOR` below Linux 6.4 or without BTF). |
| `ABUSE_PROFILE=relaxed\|balanced\|strict` | `balanced` | Default abuse scoring preset when `abuse_profile` is omitted from `xdpfw.conf`. |
| `OUTBOUND_PORT_MIN` / `OUTBOUND_PORT_MAX` | `42000` / `43999` | Reserved ephemeral outbound port range (must cover `net.ipv4.ip_local_port_range`). |
| `ENABLE_QUIC_PREFILTER` / `QUIC_UDP_PORTS` | Enabled (UDP `443`) | Stage 6 QUIC v1/v2 header screen. Disable or edit ports if running non-QUIC UDP on 443. |
| `ENABLE_TCP_INBOUND_SOCK_CHECK` | Enabled | Checks host TCP sockets in Stage 7. Disable if forwarding via DNAT / Docker bridge. |
| `ENABLE_RODATA_MY_IP` | Enabled | Freezes `my_ips`/`my_ip6s` in `.rodata.cfg` (disable to allow hot-reloading local IPs). |
| `ENABLE_IP_RANGE_DROP` | Disabled | Enables Stage 2 static IPv4 CIDR deny trie (`ip_drop_ranges`). |
| `ALLOW_CACHE_MAX_*` & `OUTBOUND_UDP_UNCONN_*` | 100–240 Mbps | Soft/hard bandwidth ceilings for cached flows and unconnected outbound UDP. |
| `ABUSE_WEIGHT_HALF_SYN` / `ABUSE_WEIGHT_EMPTY_CONN` / `ABUSE_EMPTY_CONN_MAX_ACKED` | `2` / `2` / `16` | Fine-tune `sock_ops` half-SYN and empty/short-reply close scoring. |
