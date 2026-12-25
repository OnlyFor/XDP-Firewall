> **English** | [简体中文](./zh-CN/observability.md)

# Logging, `[STATS]` & Reason Code Reference

This document explains `[STATS]` summary output, real-time ring-buffer event log tags, buffering/sampling behavior, and the complete dictionary of XDP verdict reason codes defined in [`src/common/reasons.h`](../src/common/reasons.h).

Locate the verdict in the [packet flow](packet_flow.md), then check [callers and log fields](hotspot_callchains.md) for counter ownership and sampling.

## `[STATS]` Periodic Summary Format

Every `stdout_update_time` ms (default `10000` ms), the daemon prints a single-line `[STATS]` summary unless `no_stats = true`. Interactive TTYs always redraw; non-TTY stdout and `log_file` skip unchanged lines in cumulative mode (`stats_per_second = false`, tracking counters, policy generation, and active bans), while per-second mode (`stats_per_second = true`) skips only the initial baseline sample and consecutive all-zero idle intervals:

```text
[26-12-23 09:01:22][STATS] up=8h00m  |  Allowed: 220611(ALLOW_CACHE:41408,OUTBOUND:156136,OUTBOUND_UNCONN:20572,FILTER_ALLOW:1746[#26:737,#36:375],ARP_ALLOW:661,NDP_ALLOW:88)  |  Dropped: 531307  |  Passed: 43(TCP_ORPHAN_ACK:38,CLOSED_PORT:5)  |  RX: pass=194.4 MiB drop=30.8 MiB  |  IP: v4(pass=195000,drop=65000) v6(pass=24905,drop=3677)  |  Drops: BLOCK=47151(BLOCK_MAP:47151) L2=462630(ARP_FILTER:462630) L3=855(L3_NOT_MY_IP:12,L3_MCAST_BCAST:829,L3_PROTO:14) ICMP=2919(...) TCP=5686(...) UDP=108(...) FILTER=11958(FILTER_DROP:11727,FILTER_SHIELDED:19,ABUSE_STRIKE:212)[#45:5778,#44:5760]  |  Bans (total) active=142(0.9%) total=12423 restored=105 applied=12318 cancelled=0
```

### Top-Level Categories (`stat_cat_t`)

Every packet reaching `xdp_prog_main` is counted under **exactly one** final verdict reason, grouped into three top-level categories:

| Category | Meaning |
|---|---|
| **`Allowed`** | Explicitly permitted traffic: 5-tuple allow cache (`ALLOW_CACHE`), outbound bypass (`OUTBOUND`, `OUTBOUND_UNCONN`), Stage 7 ALLOW rules (`FILTER_ALLOW`), and valid ARP/NDP (`ARP_ALLOW`, `NDP_ALLOW`). |
| **`Dropped`** | Packets dropped with `XDP_DROP`, further broken down under `Drops:` by 7 pipeline layers (`BLOCK`, `L2`, `L3`, `ICMP`, `TCP`, `UDP`, `FILTER`). |
| **`Passed`** | Packets passed to the kernel stack without an explicit ALLOW rule or cache grant: orphan TCP ACKs within the 100 PPS global budget (`TCP_ORPHAN_ACK`), closed-port probes when not dropped by rules (`CLOSED_PORT`), and unmatched default passes (`DEFAULT_TCP`, `DEFAULT_UDP`, `DEFAULT_ICMP`). |

### Display Modes & Auxiliary Fields

* **Cumulative mode (`stats_per_second = false`, default)**: Shows process-lifetime packet totals, total RX bytes (`pass=` / `drop=`, counting full Ethernet frames across `xdp_frags`), and `Bans (total) active=N(P%) total=restored+applied restored=R applied=A cancelled=C` (shown when any of `restored`/`applied`/`cancelled`/`active` is nonzero; `active=N(P%)` is omitted if ban capacity is `0`), where `active` reflects the latest GC occupancy sample (initialized from `restored` before the first GC walk) as a percentage of combined IPv4+IPv6 block-map capacity. Note: per-rule breakdowns `[#i:N]` show the **current policy generation** (cleared whenever rules change), whereas `FILTER_ALLOW` / `FILTER_DROP` totals are process-lifetime.
* **Per-second mode (`stats_per_second = true`)**: Displays packet rates (`PPS`), RX bitrates (`bps`/`Kbps`/`Mbps`/`Gbps`), per-second rule rates `[#i:N]` (`PPS`, or `<1` when nonzero), and `Auto bans (delta)` (shown when nonzero) reporting only `applied` / `cancelled` changes during the sampling interval. Both cumulative and per-second modes prefix the line with daemon uptime (`up=...`).
* **IPv4 / IPv6 traffic breakdown (`IP: v4(...) v6(...)`)**: Shown next to `RX:` whenever IPv4 or IPv6 packets are observed, reporting pass (`XDP_PASS`) and drop (`XDP_DROP`) packet totals (or `PPS` in per-second mode) separately per address family (excluding non-IP L2 frames like ARP).
* **Per-rule inline breakdown (`[#i:N]`)**: Lists the top `STATS_FILTER_TOP_N` (default `8`) rules in descending hit order using their **original 1-based `xdpfw.conf` indices** (preserved even when dead rules are pruned), appending `,+N` when additional rules match.
* **Ban & ringbuf telemetry**:
  * `restored`: IPv4 + IPv6 entries loaded from the startup snapshot (including manual bans).
  * `applied`: Successful automatic ban writes (both new bans and deadline extensions; manual `xdpfw-add -m 2` bans do not increment this).
  * `cancelled`: Unconnected UDP ban claims invalidated under the per-IP guard.
  * `Ban failures (total|delta)` `busy` / `full` / `error` (shown when nonzero): Per-IP ban guard contention, map allocation failures, or other BPF write errors.
  * `Logs dropped (total|delta)` (shown when nonzero): Failed reservations in the 256 KiB ring buffer (excludes intentional per-rule sampling).

## Periodic Delta Rollup Ledger (`stats.log`)

Set `stats_rollup_interval` in `xdpfw.conf` (`0` disables, or `>= 60` seconds; e.g. `600` for 10 min or `3600` for 1 h) to append one plain-text `[ROLLUP]` delta line per interval to `/var/lib/xdpfw-state/<instance>/stats.log` (`0600`, reusing the same locked `0700` state directory as block snapshots). Each line carries the same local-time `[YY-MM-DD HH:MM:SS]` prefix as the main log, followed by space-separated `key=value` fields with raw integer counters; `drops=` and `top_drop=` are omitted when empty.

```text
[26-12-25 18:00:00][ROLLUP] dur_s=3600 pass=46621 drop=90836 rx_pass_b=45455769 rx_drop_b=5439488 bans_active=142 bans_applied=163 ban_cap_pct=0.9 drops=BLOCK_MAP:23186,ARP_FILTER:65436,L3_NOT_MY_IP:1,L3_MCAST_BCAST:712,TCP_BAD_SYN:476,FILTER_DROP:906,PORT_SCAN:95,ABUSE_STRIKE:24 top_drop=#45:422
```

* **Pure userspace, independent baseline**: Maintains its own snapshot independent of `stats_per_second` and `stdout_update_time` (zero BPF or map changes).
* **Delta vs. occupancy fields**: `pass` (`Allowed + Passed`), `drop`, `rx_pass_b`, `rx_drop_b`, `bans_applied`, `drops`, and `top_drop` (top `STATS_FILTER_TOP_N`, default `8`, in descending order by 1-based rule indices) are per-window deltas that can be summed directly across rows; **`bans_active` and `ban_cap_pct` are point-in-time occupancy snapshots** (do not sum them across rows).
* **Restart- & reload-safe**: Flushes the current bank's deltas right before daemon-triggered (`SIGHUP` or `update_time`) filter bank flips (preventing rule-counter underflow) and flushes the final partial window on clean `SIGTERM`/`SIGINT` shutdown so cross-restart totals are simply the sum of appended rows. (Note: direct `xdpfw-add`/`xdpfw-del` mode 0 edits flip the pinned bank without notifying the daemon to pre-flush, so per-rule `top_drop` deltas from the previous bank between rollup intervals are not flushed, while global `map_stats` totals remain unaffected.)
* **Rotation & archiving**: `other/xdpfw.logrotate` only rotates `/var/log/xdpfw.log`. Because each rollup opens `stats.log` with `O_APPEND` and closes it immediately after writing, you can archive, `mv`, or externally rotate `stats.log` (e.g. with `logrotate`) at any time without `copytruncate` or restarting the daemon.

## Real-Time Event Log Tags

Event logs are delivered asynchronously via a 256 KiB BPF ring buffer (`map_filter_log`), buffered in userspace (64 KiB, flushed every `stdout_update_time` ms; up to 4,096 queued events drained before clean shutdown). Non-blocking DROPs (`block_time = 0`) and ordinary ALLOWs with `log = true` are automatically sampled at most once per second per rule.

| Log Tag | Trigger | Key Fields & Notes |
|---|---|---|
| `[OUTBOUND]` | First packet of a host-initiated outbound TCP / connected UDP / unconnected UDP reply (requires `ENABLE_OUTBOUND_BYPASS_LOG`) | `Allow IP Time => 300` for connected TCP/UDP; `Allow IP Time => 0 [unconn]` for unconnected UDP (expected—unconnected UDP never mints an IP shield). |
| `[FILTER N]` | Stage 7 rule `#N` (`log = true`, 1-based config index) matched on the slow path | Shows `Passed` or `Dropped`, IP/Flow PPS & BPS, `Filter Block Time`, `Filter Allow Time`, and optional status suffix:<br>• `[shielded]`: DROP hit an outbound-shielded peer on an outbound port (dropped without banning)<br>• `[non-blockable]`: Private/loopback/link-local or `map_trusted_ip*` trusted source skipped from `map_block`<br>• `[block-failed]`: `map_block` write failed (guard busy / full) |
| `[JUNK <id>:<NAME>]` | Stage 5/6 junk port or spoofed SYN source port ban | `Junk Block Time` follows `abuse_profile` when `ENABLE_ABUSE_STRIKES` is active. |
| `[SYN_RL <id>:<NAME>]` / `[QUIC_RL <id>:<NAME>]` | Stage 7 per-IP shared handshake hard limit exceeded (`TCP_SYN_IP_MAX_PPS` or `TCP_SYN_IP_SHIELD_REVOKE_PPS`) | Tag names the triggering packet (`SYN_RL` vs `QUIC_RL`); both share the handshake PPS bucket (`QUIC/SYN` when `ENABLE_QUIC_PREFILTER` is enabled, otherwise `SYN`; `Block Time` default `300s`). |
| `[ICMP_RL <id>:<NAME>]` | Stage 7 per-IP ICMP limit exceeded (only logged when `ICMP_IP_BLOCK_TIME > 0`) | Shows `ICMP PPS` and `Block Time`. |
| `[UDP_UNCONN_RL <id>:<NAME>]` | Unconnected outbound UDP two-window confirmed Tier 2 hard-limit ban (`OUTBOUND_UDP_UNCONN_BLOCK_IP_*`, default `2` windows) | Shows `IP PPS [PPS/BPS limit]` and `Block Time` (default `300s`). |
| `[PORT_SCAN <id>:<NAME>]` | Cross-protocol port-scan threshold reached (`PORT_SCAN_STRIKES`, default `3` distinct ports in `600s`) | Shows `Strikes` and `Block Time` (aligned with `abuse_profile`). |
| `[ABUSE <id>:<NAME>]` | Composite abuse score reached `abuse_profile` threshold | Shows `Score` and `Block Time`. Note: when triggered by a deferred `sock_ops` empty-close threshold, the logged protocol/port belongs to the **eligible packet** that drained the pending ban in Stage 7. |

> Every ring-buffer event tag is unconditionally prefixed with `[0]` (regardless of `verbose`, including `verbose = 0`). Higher numeric prefixes such as `[1]` appear only on regular daemon `log_msg(..., req_lvl, ...)` lines when `verbose >= req_lvl`.

## Complete XDP Reason Code Dictionary

All reason display names map 1:1 to `XDP_REASON_TABLE` in [`src/common/reasons.h`](../src/common/reasons.h). Zero-count reasons are omitted from `[STATS]`.

### `ALLOW` Layer (`STAT_CAT_ALLOW`)

| Reason Name | Meaning |
|---|---|
| `ALLOW_CACHE` | Fast-path hit on 5-tuple `map_allow` cache (within `ALLOW_CACHE_MAX_*` soft caps). |
| `OUTBOUND` | Fast-path reply for host-initiated connected TCP (incl. `TIME_WAIT`) or connected UDP. |
| `OUTBOUND_UNCONN` | Fast-path reply for host-initiated unconnected UDP within Tier 1 limits. |
| `FILTER_ALLOW` | Allowed by a Stage 7 dynamic `action = 1` rule (with `[#i:N]` per-rule breakdown). |
| `ARP_ALLOW` | Valid ARP packet passed in Stage 0 (`ENABLE_ARP_FILTER`). |
| `NDP_ALLOW` | Valid IPv6 NDP (`RA 134` / `NS 135` / `NA 136`, `hop_limit == 255`) passed in Stage 4. |

### `PASS` Layer (`STAT_CAT_PASS`)

| Reason Name | Meaning |
|---|---|
| `TCP_ORPHAN_ACK` | Unmatched inbound TCP ACK passed to the kernel under the global 100 PPS RST budget (`TCP_NO_SOCK_PASS_MAX_PPS`). |
| `CLOSED_PORT` | Inbound packet targeting a closed host port that was not dropped by rules (still eligible for `PORT_SCAN`). |
| `DEFAULT_TCP` / `DEFAULT_UDP` / `DEFAULT_ICMP` | Unmatched packet reaching the end of Stage 7 with no catch-all DROP rule. |

### `BLOCK` Layer (Stage 2)

| Reason Name | Meaning |
|---|---|
| `BLOCK_MAP` | Source IP matched an active entry in `map_block` / `map_block6`. |
| `IP_RANGE` | Source IPv4 matched a static CIDR prefix in `map_range_drop` (`ENABLE_IP_RANGE_DROP`). |

### `L2` Layer (Stage 0)

| Reason Name | Meaning |
|---|---|
| `L2_MALFORMED` | Truncated Ethernet frame. |
| `L2_PROTO` | Unsupported EtherType (e.g. unstripped 802.1Q VLAN, non-IPv4/IPv6/ARP). |
| `ARP_INVALID` | Malformed or non-RFC-826 ARP frame. |
| `ARP_FILTER` | ARP target IP does not belong to `my_ips`, or sender IP spoofs one of `my_ips`. |

### `L3` Layer (Stage 1 & Stage 3)

| Reason Name | Meaning |
|---|---|
| `L3_NOT_MY_IP` | Unicast destination IP does not belong to `my_ips` / `my_ip6s`. |
| `L3_MCAST_BCAST` | Multicast or broadcast destination IP rejected in Stage 1 (excludes DHCPv4 `67→68` broadcast replies and IPv6 NDP `ICMPV6`). |
| `L3_MALFORMED` | Invalid IPv4/IPv6 header, `TTL/HopLimit == 0`, bogon, wire IPv4-mapped IPv6 (`::ffff:0:0/96`), LAND (`src == dst`), RFC 791 `0x8000` flag, or cross-family ICMP. |
| `L3_FRAG` | IPv4 fragment (`MF` or nonzero offset) or IPv6 Fragment header (including atomic fragments). |
| `L3_PROTO` | Unsupported L4 protocol (anything other than TCP, UDP, or family ICMP) or IPv6 extension header chain. |

### `ICMP` Layer (Stage 4 & Stage 7)

| Reason Name | Meaning |
|---|---|
| `ICMP4_INVALID` / `ICMP6_INVALID` | Truncated header, IPv4 options, disallowed type/code, Echo `code != 0`, Smurf mcast/bcast, or failed embedded-header check on ICMP errors. |
| `NDP_INVALID` | Malformed IPv6 NDP (`hop_limit != 255`, `code != 0`, invalid RA source, or `::` NA source). |
| `NDP_FILTER` | IPv6 Neighbor Solicitation targeting an address not in `my_ip6s`. |
| `ICMP_ECHO_RL` | Exceeded Stage 4 global Echo/informational ICMP bucket (`ICMP_GLOBAL_MAX_PPS`, default `200 PPS`). |
| `ICMP_ERR_RL` | Exceeded Stage 4 global Error/PMTUD ICMP bucket (`ICMP_GLOBAL_MAX_PPS`, default `200 PPS`). |
| `ICMP_IP_RL` | Exceeded Stage 7 per-IP ICMP limit (`ICMP_IP_MAX_PPS`, default `20 PPS`). |

### `TCP` Layer (Stage 5 & Stage 7)

*(Parenthetical `+3` / `+2` abuse scores below are the default `ABUSE_WEIGHT_*` macros in `src/common/config.h` when `ENABLE_ABUSE_STRIKES` is active.)*

| Reason Name | Meaning |
|---|---|
| `TCP_MALFORMED` | Truncated TCP header, invalid `doff`, or IPv4 options (`ihl != 5`). |
| `TCP_PORT0` | Zero source or destination port. |
| `TCP_MCAST_DST` | Multicast or limited-broadcast destination. |
| `TCP_JUNK_PORT` | Destination port matched `TCP_JUNK_PORTS` (triggers junk ban). |
| `TCP_SYN_COMBO` | Illegal flag combination with SYN (e.g. `SYN+FIN`, `SYN+RST`, `SYN+URG`). |
| `TCP_SYNACK_REFLECT` | Inbound `SYN+ACK` outside `OUTBOUND_PORT_MIN..MAX`. |
| `TCP_BAD_SYN` | Pure SYN with zero window or source port in `TCP_SYN_SPOOF_SPORTS` (triggers junk ban), or missing/malformed options, `MSS < 256`, SACK data block, or missing modern TCP option (`+3` abuse). |
| `TCP_SYN_DATA` | Pure SYN carrying payload without a valid TFO cookie (`+3` abuse). |
| `TCP_SYN_GLOBAL_RL` | Exceeded Stage 7 global pure-SYN + QUIC Initial cap (`2,000 PPS`, evaluated after explicit `src_ip` ALLOW). |
| `TCP_SYN_IP_SOFT` / `TCP_SYN_IP_RL` | Exceeded Stage 7 per-IP handshake soft (drop-only) or hard (drop + `300s` ban) cap. |
| `TCP_NULL_SCAN` | All TCP flags cleared (`0x00`). |
| `TCP_STEALTH_SCAN` | Stealth scan flag patterns (e.g. FIN-only, Xmas `FIN+PSH+URG`). |
| `TCP_BAD_FLAGS` / `TCP_BAD_CWR` | Other illegal TCP flag combinations, invalid CWR/ECE usage, or reserved/reflected AccECN `SYN+ACK` ACE `101`/`111` (when `ENABLE_OUTBOUND_BYPASS` is disabled, all `SYN+ACK` packets with `CWR` or `AE` set are dropped here). |
| `TCP_NO_SOCK` | Stage 7 orphan TCP packet with no matching host socket (non-ACK orphan or ACK over global 100 PPS budget; `+2` abuse). |

### `UDP` Layer (Stage 6 & Fast Path)

| Reason Name | Meaning |
|---|---|
| `UDP_MALFORMED` | Truncated UDP header, invalid length, or IPv4 options (`ihl != 5`). |
| `UDP_MCAST_DST` | Multicast or limited-broadcast destination (drop-only by default via `UDP_JUNK_BLOCK_TIME=0`; excludes DHCPv4 `67->68` broadcast). |
| `UDP_PORT0` | Zero source or destination port (drop-only by default via `UDP_JUNK_BLOCK_TIME=0`). |
| `UDP_V6_ZERO_CSUM` | IPv6 UDP packet with forbidden zero checksum (RFC 2460 / 8200; drop-only by default via `UDP_JUNK_BLOCK_TIME=0`). |
| `UDP_AMP_SPORT` | Source port matched `UDP_AMP_SPORTS` or `UDP_AMP_PRIV_SPORTS` (drop-only). |
| `UDP_JUNK_PORT` | Destination port matched `UDP_JUNK_PORTS` (drop-only by default via `UDP_JUNK_BLOCK_TIME=0`). |
| `QUIC_INVALID` | Failed Stage 6 QUIC v1/v2 screen on `QUIC_UDP_PORTS` (`+3` abuse). |
| `QUIC_GLOBAL_RL` / `QUIC_IP_SOFT` / `QUIC_IP_RL` | QUIC Initial (`>=1200 B`) exceeded shared global or per-IP handshake limits. |
| `WG_INVALID` | Failed Stage 6 WireGuard screen on `WG_UDP_PORTS` (`+3` abuse). |
| `UDP_UNCONN_PORT` | Unconnected outbound UDP local port bucket saturated (`24k PPS / 240 Mbps`, drop-only). |
| `UDP_UNCONN_SOFT` | Unconnected outbound UDP exceeded Tier 1 flow/IP soft cap (drop-only). |
| `UDP_UNCONN_HARD` / `UDP_UNCONN_HARD_FAILED` | Unconnected outbound UDP confirmed Tier 2 hard-limit ban (or failed ban write). |

### `FILTER` Layer (Stage 7)

| Reason Name | Meaning |
|---|---|
| `FILTER_DROP` | Dropped by a Stage 7 dynamic `action = 0` rule (with `[#i:N]` per-rule breakdown). |
| `FILTER_SHIELDED` | Dropped by a Stage 7 `block_time > 0` DROP rule on an outbound ephemeral port for an outbound-shielded source (dropped without banning). |
| `FILTER_BLOCK_FAILED` | Stage 7 DROP rule attempted a ban write that failed (guard busy / map full). |
| `PORT_SCAN` / `PORT_SCAN_FAILED` | Escalated to ban by cross-protocol `PORT_SCAN` (or failed ban write, 250 ms retry backoff). Under single-verdict accounting, the triggering packet is counted here rather than in per-rule `FILTER_DROP`. |
| `ABUSE_STRIKE` / `ABUSE_STRIKE_FAILED` | Escalated to ban by composite `map_abuse` score (or failed ban write, 250 ms retry backoff). |
| `POLICY_SWITCH` | Packet encountered an atomic `map_policy` generation flip mid-scan and was safely dropped without mixing rule banks. |
