> **English** | [简体中文](./zh-CN/observability.md)

# Logging, `[STATS]` & Reason Code Reference

This document explains `[STATS]` summary output, real-time ring-buffer event log tags, buffering/sampling behavior, and the complete dictionary of XDP verdict reason codes defined in [`src/common/reasons.h`](../src/common/reasons.h).

Locate the verdict in the [packet flow](packet_flow.md), then check [callers and log fields](hotspot_callchains.md) for counter ownership and sampling.

## `[STATS]` Periodic Summary Format

Every `stdout_update_time` ms (default `10000` ms), the daemon prints a single-line `[STATS]` summary unless `no_stats = true`. Interactive TTYs always redraw; non-TTY stdout and `log_file` skip unchanged lines in cumulative mode (`stats_per_second = false`, tracking counters, policy generation, and active bans), while per-second mode (`stats_per_second = true`) skips only the initial baseline sample and consecutive all-zero idle intervals:

```text
[26-12-23 09:01:22][STATS] up=8h00m  |  Allowed: 220611(ALLOW_CACHE:41408,OUTBOUND:156136,OUTBOUND_UNCONN:20572,FILTER_ALLOW:1746[#26:737,#36:375,#37:350,#38:284],ARP_ALLOW:661,NDP_ALLOW:88)  |  Dropped: 531307  |  Passed: 43(TCP_ORPHAN_ACK:38,CLOSED_PORT:5)  |  RX: pass=194.4 MiB drop=30.8 MiB  |  IP: v4(pass=195000,drop=65000) v6(pass=24993,drop=3677)  |  Drops: BLOCK=47151(BLOCK_MAP:47151) L2=462630(ARP_FILTER:462630) L3=855(L3_NOT_MY_IP:12,L3_MCAST_BCAST:829,L3_PROTO:14) ICMP=2919(...) TCP=5686(...) UDP=108(...) FILTER=11958(FILTER_DROP:11727,FILTER_SHIELDED:19,ABUSE_STRIKE:212)[#45:5778,#44:5760,#43:208]  |  Bans (total) active=142(0.9%) total=12423 restored=105 applied=12318 cancelled=0
```

### Top-Level Categories (`stat_cat_t`)

Each counted packet has one final reason. Stage 2 can omit reason counts via `DO_STATS_ON_BLOCK_MAP` or `DO_STATS_ON_IP_RANGE_DROP_MAP`. With `map_stats` available, RX bytes and EtherType totals still update independently.

| Category | Meaning |
|---|---|
| **`Allowed`** | Explicitly permitted traffic: 5-tuple allow cache (`ALLOW_CACHE`), outbound bypass (`OUTBOUND`, `OUTBOUND_UNCONN`), Stage 7 ALLOW rules (`FILTER_ALLOW`), and valid ARP/NDP (`ARP_ALLOW`, `NDP_ALLOW`). |
| **`Dropped`** | Packets dropped with `XDP_DROP`, further broken down under `Drops:` by 7 pipeline layers (`BLOCK`, `L2`, `L3`, `ICMP`, `TCP`, `UDP`, `FILTER`). |
| **`Passed`** | `TCP_ORPHAN_ACK` within the global 100 PPS budget and `CLOSED_PORT` can occur even after a matching ALLOW. Unmatched default passes also count here (`DEFAULT_TCP`, `DEFAULT_UDP`, `DEFAULT_ICMP`). |

### Display Modes & Auxiliary Fields

* **Cumulative mode (`stats_per_second = false`, default)**: Shows process-lifetime packet totals, total RX bytes (`pass=` / `drop=`, counting full Ethernet frames across `xdp_frags`), and `Bans (total) active=N(P%) total=restored+applied restored=R applied=A cancelled=C` (shown when any of `restored`/`applied`/`cancelled`/`active` is nonzero; `active=N(P%)` is omitted if ban capacity is `0`), where `active` reflects the latest GC occupancy sample (initialized from `restored` before the first GC walk) as a percentage of combined IPv4+IPv6 block-map capacity. Note: per-rule breakdowns `[#i:N]` show the **current policy generation** (a normal bank switch clears the new bank's counters, whereas rolling back to the previous bank preserves its counters while advancing generation), whereas `FILTER_ALLOW` / `FILTER_DROP` totals are process-lifetime.
* **Per-second mode (`stats_per_second = true`)**: Displays packet rates (`PPS`), RX bitrates (`bps`/`Kbps`/`Mbps`/`Gbps`), per-second rule rates `[#i:N]` (`PPS`, or `<1` when nonzero), and `Auto bans (delta)` (shown when nonzero) reporting only `applied` / `cancelled` changes during the sampling interval. Both cumulative and per-second modes prefix the line with daemon uptime (`up=...`).
* **IPv4 / IPv6 traffic breakdown (`IP: v4(...) v6(...)`)**: Shown next to `RX:` whenever IPv4 or IPv6 packets are observed, reporting pass (`XDP_PASS`) and drop (`XDP_DROP`) packet totals (or `PPS` in per-second mode) separately per address family (excluding non-IP L2 frames like ARP).
* **Per-rule inline breakdown (`[#i:N]`)**: Lists the top `STATS_FILTER_TOP_N` (default `8`) rules in descending hit order using their **original 1-based `xdpfw.conf` indices** (preserved even when dead rules are pruned), appending `,+N` when additional rules match. Per-rule drops include `FILTER_DROP`, `FILTER_SHIELDED` and `FILTER_BLOCK_FAILED`. A scan verdict returns before rule accounting. When shielded or failed drops occur, the list follows the entire `FILTER` group.
* **Ban & ringbuf telemetry**:
  * `restored`: IPv4 + IPv6 entries loaded from the startup snapshot (including manual bans).
  * `applied`: Successful automatic ban writes (both new bans and deadline extensions; manual `xdpfw-add -m 2` bans do not increment this).
  * `cancelled`: Compatibility counter retained at `0` in `[STATS]` / `[ROLLUP]`.
  * `Ban failures (total|delta)` `busy` / `full` / `error` (shown when nonzero): Per-IP ban guard contention, map allocation failures, or other BPF write errors.
  * `Logs dropped (total|delta)` (shown when nonzero): Failed reservations in the 256 KiB ring buffer (excludes intentional per-rule sampling).

## Periodic Delta Rollup Ledger (`stats.log`)

Set `stats_rollup_interval` in `xdpfw.conf` (`0` disables, or `>= 60` seconds; e.g. `600` or `3600`) to append one plain-text `[ROLLUP]` delta line per interval to `/var/lib/xdpfw-state/<instance>/stats.log` (`0600`, same locked `0700` state directory as block snapshots). Maintained purely in userspace with an independent baseline (zero BPF changes); `allows=`, `passes=`, `drops=`, `top_allow=`, and `top_drop=` emit only nonzero deltas.

```text
[26-12-25 18:00:00][ROLLUP] dur_s=3600 pass=46621 drop=90836 rx_pass_b=45455769 rx_drop_b=5439488 bans_active=142 bans_applied=163 ban_cap_pct=0.9 v4_pass=41200 v4_drop=21664 v6_pass=5411 v6_drop=3736 policy_generation=7 ban_busy=0 ban_full=0 ban_error=0 ban_cancelled=0 logs_dropped=2 allows=ALLOW_CACHE:1200,OUTBOUND:45000,OUTBOUND_UNCONN:300,FILTER_ALLOW:100,ARP_ALLOW:10,NDP_ALLOW:5 passes=TCP_ORPHAN_ACK:5,CLOSED_PORT:1 drops=BLOCK_MAP:23186,ARP_FILTER:65436,L3_NOT_MY_IP:1,L3_MCAST_BCAST:712,TCP_BAD_SYN:476,FILTER_DROP:906,PORT_SCAN:95,ABUSE_STRIKE:24 top_allow=#26:100 top_drop=#45:906
```

| Group | Fields | Semantics & Boundaries |
|---|---|---|
| **Window deltas** *(summable)* | `pass`, `drop`, `rx_pass_b`, `rx_drop_b`, `bans_applied`, `allows`, `passes`, `drops`, `ban_busy`, `ban_full`, `ban_error`, `ban_cancelled`, `logs_dropped` | Independent-baseline per-window deltas (`pass = Allowed + Passed`); directly summable across complete records. |
| **Address family** *(summable)* | `v4_pass`, `v4_drop`, `v6_pass`, `v6_drop` | EtherType-based window deltas; IPv6 fields are omitted when compiled without IPv6 support. |
| **Subnet escalation** *(summable)* | `subnet_bans`, `subnet_full`, `subnet_error` | Omitted when `0`. `subnet_bans` counts auto-escalated IPv4 `/24` & IPv6 `/64` installs + renewals (excluding skipped prefixes). `subnet_full`/`subnet_error` count per-family GC passes hitting `map_range_drop*` capacity or escalation/guard/release errors (independent of single-IP `ban_full`/`ban_error`, not failed-prefix counts; may both increment in one pass). |
| **Occupancy snapshots** *(do not sum)* | `bans_active`, `ban_cap_pct`, `ranges_active` | Point-in-time watermarks (`ranges_active` counts active permanent + temporary `map_range_drop*` entries and is omitted when `0`). |
| **Rule rankings & schema** | `top_allow`, `top_drop`, `policy_generation` | With reliable before/after snapshots, `top_allow`/`top_drop` list up to `STATS_FILTER_TOP_N` (default `8`) rules by descending delta (ties by ascending 1-based slot; omitted rules are not necessarily zero; match by content across policy changes). After a missing-snapshot window writes cleanly, the first reliable snapshot only rebuilds the baseline without emitting rule deltas; a failed write keeps the prior baseline for retry. `policy_generation` records the interval-end selector (omitted if unavailable; may reset on restart). Parse by key—older logs may omit `v4_*`/`v6_*`, `allows=`, `passes=`, `top_allow=`, `ranges_active=`, `subnet_bans=`, `subnet_full=`, and `subnet_error=`; do not treat missing historical keys as zero. |

* **Flush & retry boundaries**: Flushes after candidate config parsing and local-IP verification—before static range staging and `apply_policy()` (so a later range check or reload failure may still have produced a `[ROLLUP]` line)—and on clean shutdown. A failed pre-reload write logs a warning and continues the reload; failed writes keep their statistical baseline (periodic writes retry after 30s), though a policy bank switch can still lose unflushed per-rule deltas from the old bank. Direct mode 0 CLI edits do not pre-flush, while global `map_stats` totals continue uninterrupted.
* **Rotation & archiving**: `other/xdpfw.logrotate` rotates only `/var/log/xdpfw.log`, leaving `stats.log` continuous (typically tens of MiB/year at `600s` intervals, depending on active reasons, rule rankings, and counter widths). Each write opens with `O_APPEND` and closes immediately, so manual `mv`/archiving needs neither `copytruncate` nor a daemon restart.

## Real-Time Event Log Tags

Event logs are delivered asynchronously via a 256 KiB BPF ring buffer (`map_filter_log`), buffered in userspace (64 KiB, flushed every `stdout_update_time` ms; up to 4,096 queued events drained before clean shutdown). Non-blocking DROPs (`block_time = 0`) and ordinary ALLOWs with `log = true` are automatically sampled at most once per second per rule. Successful TCP cache fills bypass ALLOW sampling. Automatic ban tags below require a new ban or an extension.

| Log Tag | Trigger | Key Fields & Notes |
|---|---|---|
| `[OUTBOUND]` | `ENABLE_OUTBOUND_BYPASS_LOG` logs eligible SYN+ACK in `SYN_SENT` (1s per tuple), connected UDP (60s sliding idle) and unconnected UDP (1s per local endpoint). | Default `Allow IP Time => 60` for TCP and connected UDP, `Allow IP Time => 0 [unconn]` for unconnected UDP. The time is the IP shield TTL, independent of the UDP peer TTL. |
| `[FILTER N]` | Stage 7 rule `#N` (`log = true`, 1-based config index) matched on the slow path | Shows `Passed` or `Dropped`, IP/Flow PPS & BPS, `Filter Block Time`, `Filter Allow Time`, and optional status suffix:<br>• `[shielded]`: DROP hit an outbound-shielded peer on a non-service port (dropped without banning)<br>• `[non-blockable]`: Private/loopback/link-local or `map_trusted_ip*` trusted source skipped from `map_block`<br>• `[block-failed]`: `map_block` write failed (guard busy / full)<br>• Sampled drops with `block_time = 0` may show `[no-socket]`, `[udp-no-grant]` or `[tcp-no-owner]`. Missing TCP ownership does not imply a missing socket |
| `[JUNK <id>:<NAME>]` | Stage 5/6 junk port or spoofed SYN source port ban | `Junk Block Time` follows `abuse_profile` when `ENABLE_ABUSE_STRIKES` is active. |
| `[SYN_RL <id>:<NAME>]` / `[QUIC_RL <id>:<NAME>]` | Stage 7 per-IP shared handshake hard limit exceeded (`TCP_SYN_IP_MAX_PPS` or `TCP_SYN_IP_SHIELD_REVOKE_PPS`) | Tag names the triggering packet (`SYN_RL` vs `QUIC_RL`, which also covers WireGuard Type 1 Handshake Initiation); all share the handshake PPS bucket (`QUIC/WG/SYN` when both `ENABLE_QUIC_PREFILTER` and `ENABLE_WG_PREFILTER` are enabled, `QUIC/SYN` or `WG/SYN` when only one is enabled, otherwise `SYN`; `Block Time` reports the actual applied duration, base `300s`). |
| `[ICMP_RL <id>:<NAME>]` | Stage 4 per-IP ICMP limit exceeded (only logged when `ICMP_IP_BLOCK_TIME > 0`) | Shows `ICMP PPS` and actual applied `Block Time`. |
| `[PORT_SCAN <id>:<NAME>]` | Cross-protocol port-scan threshold reached (`PORT_SCAN_STRIKES`, default `3` distinct ports in `600s`) | Shows `Strikes` and actual applied `Block Time` (base aligned with `abuse_profile`). |
| `[ABUSE <id>:<NAME>]` | Composite abuse score reached `abuse_profile` threshold | Shows `Score` and actual applied `Block Time`. Note: when triggered by a deferred `sock_ops` empty-close threshold, the logged protocol/port belongs to the **eligible packet** that drained the pending ban in Stage 7. |
| `[SUBNET_BAN]` | Userspace GC auto-escalated an IPv4 `/24` or IPv6 `/64` prefix into `map_range_drop*` (`auto_subnet_ban_threshold`) | Daemon log line (not ringbuf): `[SUBNET_BAN] <cidr> (active=N, density=X.X%, released=M) -> <sec>s` (IPv6 `/64` omits `density`). `active` and `density` (`active / 256`) reflect the initial GC aggregation sample (pre-write confirmation stops as soon as the required live count is met rather than recounting all entries), while `released` is the actual count of covered temporary single-IP bans freed from `map_block*`. Emitted only on new installs or renewals (< 50% TTL remaining); up to 16 detailed lines per family per GC round (excess summarized without affecting actual installs). On capacity exhaustion or escalation/guard/release errors, logs `[WARNING] IPv<4\|6> subnet escalation incomplete:` with `installed`, `skipped`, `vetoed`, `full`, `install_errno`, `unattempted`, `guard_errors`, and `release_errors` (insufficient deduplicated live count increments only `vetoed`, not `guard_errors`/`subnet_error`, and duplicate sampled addresses alone do not trigger a veto or error; confirmation map-lookup or clock errors increment `vetoed`, `guard_errors`, and `subnet_error`). Partial-success behavior depends on phase: hitting capacity during candidate staging still commits the preceding candidates and releases their covered temporary single-IP bans; snapshot publication failures or partial map-write failures during projection release no single-IP bans; individual release errors after a successful commit keep the installed prefixes and increment `release_errors`. |

> Every ring-buffer event tag is unconditionally prefixed with `[0]` (regardless of `verbose`, including `verbose = 0`). Higher numeric prefixes such as `[1]` appear only on regular daemon `log_msg(..., req_lvl, ...)` lines when `verbose >= req_lvl`.

## Runtime Performance, Exact Latency Profiling & Offline Reports (`xdpfw-trace` / `xdpfw-cpu` / `xdpfw-report` / `xdpfw-recovery`)

Three complementary CLI tools are installed to `/usr/local/bin/` by `make install` (alongside `/etc/xdpfw/xdp_trace.o` and `/etc/xdpfw/xdp_capture.o`) without requiring `xdpfw` restarts:

| Tool | Mechanism | What It Measures | Best Used For |
|---|---|---|---|
| **`xdpfw-cpu`** (`sudo make check-cpu`) | Temporarily toggles `kernel.bpf_stats_enabled` + optional separate PMU window | Overall XDP/`xdpfw_sockops`/`xdpfw_udp_tx`/`xdpfw_udp_rx`/`xdpfw_udp_new`/daemon CPU %, BPF map memory footprint, attach mode (`driver`/`skb`), and NNLS per-path estimates | Routine health checks, memory sizing, and overall CPU budget verification |
| **`xdpfw-trace`** (`sudo xdpfw-trace [OPTIONS] [SECONDS]`) | Dynamically attaches temporary `fentry`/`fexit` probes (`xdp_trace.o` or `xdp_capture.o`) to live `xdp_prog_main`, reading `bpf_ktime_get_ns()` and Per-CPU `stats->last_reason` | **Exact** per-path/per-reason latency (`Avg`, `Min`, `Max`, log2-histogram `P50`/`P95`/`P99`, `Share`, single-core CPU %), optional per-CPU breakdown (`--per-cpu`), ASCII latency histograms (`--hist`), and live reason-filtered packet headers (`--drops` / `--reason`) | Pinpointing slow paths, checking CPU balance, exposing bimodal latency, and inspecting `XDP_DROP` packets invisible to `tcpdump` |
| **`xdpfw-report`** (`xdpfw-report [OPTIONS] [FILES...]`) | Pure offline Python parser (stdlib only) reading `/var/lib/xdpfw-state/*/stats.log`; does not require a running daemon | Daily (`24h`) or weekly (`7d`) pass/drop packets & GiB, dual-stack IPv4/IPv6 totals & coverage, `Background`/`Other` drop split & independent peak attribution, `Allowed`/`Passed`/`Unclassified` breakdown, independent `top_allow`/`top_drop` rankings, snapshot peaks, and ban/error deltas | Reviewing daily/weekly attack trends and archived rollup ledgers |
| **`xdpfw-recovery`** (`xdpfw-recovery [OPTIONS] [FILES...]`) | Pure offline Python parser (stdlib only, `.gz` supported) reading `/var/log/xdpfw.log`; does not require a running daemon | Same-tuple `DROP -> OUTBOUND/ALLOW` recovery, peer reconnects on new local ports, post-close `OUTBOUND -> DROP` late packets, and unrecovered `[tcp-no-owner]`/`[udp-no-grant]` drops split by post-restart window vs steady state | Verifying outbound TCP/UDP bypass health after restarts or upgrades |

When the maps can be identified, `UDP peer RX` shows whether the loader enabled UDP peer checks. `Service bits` counts service ports by protocol and family in the active bank. A count of `65536` covers every port, disabling compatibility UDP bypass for that family. These counts do not measure active peers or restrict TCP and identity-mode UDP lookups.

### `xdpfw-trace` Options & Behavior

| Option | Behavior & Boundaries |
|---|---|
| `--drops` / `--reason NAME` | Loads `xdp_capture.o` to stream matching headers (up to `96 B`, parsing IPv4/IPv6, ARP, 802.1Q/802.1ad VLAN, `first-fragment`/`fragment`, `truncated`, and TCP flags; length reflects XDP linear data). Filtering affects streamed output only—timing still covers all verdicts. |
| `--tcp-peer` | Streams TCP packets reaching outbound lookup with the lookup result and final verdict, plus available `PEER` events. Mutually exclusive with `--drops` and `--reason`. Requires a target built with outbound bypass. |
| `--ip ADDR[/BITS]` | Capture only. Match either endpoint of packets and peer events. Repeat or comma-separate up to 256 IPv4/IPv6 addresses or prefixes, counting duplicates. Overlap produces one event. `/0` matches only its own family. Mapped addresses use IPv4 (`::ffff:192.0.2.0/120` = `192.0.2.0/24`, mapped prefixes require /96–128). |
| `--hist [NAME]` | Prints a 16-bucket log2 histogram (`0–63 ns` to `>= 1,048,576 ns`) for all packets or one reason. Percentiles are bucket estimates; `Avg`/`Min`/`Max` are exact timestamp aggregates. Summary groups traffic into four paths plus `Uncounted` when present. |
| `--per-cpu` | Optionally prints packet count, packet share, average latency, and single-core CPU % for each active CPU (preserving real CPU IDs and omitting idle CPUs). Covers all timed verdicts independently of capture filters and reuses existing Per-CPU maps with no extra BPF lookups. |
| `-n N` / `--top N` / `[SECONDS]` | Default `10s`. In capture mode, `-n N` caps captured events (packets and PEER combined for `--tcp-peer`) (`-n 0` = unlimited, still bounded by duration/signals) while `--top N` independently sets summary rows (default `20`, `0` = all); without capture, `-n N` sets `--top N`. |
| `-o, --obj <path>` | Override the default `xdp_trace.o` or `xdp_capture.o` path (default probes `/etc/xdpfw/` then `build/xdp/`). |
| `-p, --prog-id <id>` | Auto-discovery matches loaded, ABI-compatible `xdp_prog_main` programs without guaranteeing they remain attached to an interface; specify `-p`/`--prog-id` when multiple matches exist or enumeration is incomplete. With libxdp select the firewall component, not the dispatcher. |
| `--btf PATH` | `fentry`/`fexit` attachment uses the target program's own BTF; `xdp_capture.o` additionally needs kernel CO-RE type info (`/sys/kernel/btf/vmlinux` or `--btf`) for `struct xdp_buff` (timing-only `xdp_trace.o` does not). On Linux 5.18–6.5, build with `BPF_CPU=v3`. |

* **Zero steady-state overhead**: When not running, the datapath only writes `stats->last_reason` alongside its Per-CPU counter update (0 B stack growth, no timestamps). Probes detach on completion, `Ctrl-C`, or process exit; active probe overhead varies by kernel, virtualization, capture mode, and output rate. Rebuild `xdpfw-trace` and both objects together with `make trace`.
* **TCP correlation** — Compare `lookup=syn-sent`, `accepted`, `synack-retransmit`, `no-socket`, `tcp-no-owner` or `state-or-hook` with the final reason. Match the tuple and monotonic `t` (ns) against `PEER active/passive/state`, socket `cookie` and the `owner` snapshot. State events include the transition. If the pinned `sock_ops` link or shared maps cannot be verified, or the optional probe fails, a warning indicates packet-only capture.
* **Bounded capture & exit** — IP filtering precedes reservation in the 256 KiB ring. Each family uses a direct mask for one prefix or a temporary LPM trie for multiple entries. Timing, histograms and Per-CPU totals cover all timed packets. PEER events do not enter latency bins. `reserve failures` counts unsuccessful reservations, `backoff skips` counts events skipped during the 50 μs per-CPU backoff, and `unread at stop` counts submitted events left unread. Output flushes per poll. Time, count or signal limits can leave unread events. A broken or stalled pipe may prevent a final report.
* **Metric definitions**: `Share` is a reason's share of all timed packets and `Time%` is its share of total timed duration (neither denominator changes with `--top N`). `CPU(1c)` is `total_ns / elapsed` (single-core equivalent; sums across CPUs and may exceed 100% on multi-core hosts, and on virtualized guests can include host scheduling pauses).
* **ABI safety**: Checks `map_stats` `value_size == sizeof(stats_t)` before attaching; after upgrading from a build without `last_reason`, rebuild and restart `xdpfw` once.

```bash
# Exact 10-second trace (default); Ctrl-C detaches cleanly and prints the partial report
sudo xdpfw-trace

# 30-second trace with ASCII latency histogram for ALLOW_CACHE, or 10s with per-CPU breakdown
sudo xdpfw-trace --hist ALLOW_CACHE 30
sudo xdpfw-trace --per-cpu --hist 10

# Stream up to 20 XDP_DROP packet headers (or filter a single reason)
sudo xdpfw-trace --drops -n 20
sudo xdpfw-trace --reason TCP_BAD_SYN -n 20 30
sudo xdpfw-trace --tcp-peer --ip 192.0.2.0/24,198.51.100.5 --ip 2001:db8::/32 60

# Under load (e.g. during an iperf3 or large download) to measure hot-cache latency
sudo xdpfw-trace 5
```

Sample output (idle 136 PPS KVM VPS, 30s):

```text
=== XDP-Firewall Exact Per-Path Latency Report (30.00s, 4088 packets, 136.3 PPS) ===
Overall: Avg 3971 ns | Min 83 ns | P50 ~1535 ns | P95 ~12287 ns | P99 ~12287 ns | Max 58829 ns | CPU 0.054% (1 core)

Path                                Packets   Share      Avg      P50      P99      Max   CPU(1c)
-----------------------------------------------------------------------------------------------------
Fast Path (bypass / cache)             3570   87.3%   4237 ns   3071 ns  12287 ns  45353 ns    0.050%
Early Drop (Stage 0-6 / block)          497   12.2%   1467 ns   1535 ns   6143 ns  11783 ns    0.002%
Stage 7 (rule scan / pass)               21    0.5%  18120 ns  12287 ns  49151 ns  58829 ns    0.001%
Slow Path (RL / ban escalation)           0    0.0%        -        -        -        -    0.000%

=== Exact Per-Reason Breakdown (top 5 of 12 active reasons, sorted by total time) ===
Reason                     Packets   Time%      Avg      Min      P50      P95      P99      Max   Share
-------------------------------------------------------------------------------------------------------------
ALLOW_CACHE                   1649   59.0%   5810 ns    265 ns   6143 ns  12287 ns  12287 ns  35955 ns   40.3%
OUTBOUND                      1919   33.9%   2871 ns    212 ns    383 ns  12287 ns  12287 ns  45353 ns   46.9%
ARP_FILTER                     447    3.4%   1235 ns     83 ns   1535 ns   1535 ns   3071 ns   4249 ns   10.9%
FILTER_ALLOW                    18    2.1%  18518 ns   1084 ns  12287 ns  49151 ns  49151 ns  58829 ns    0.4%
IP_RANGE                        37    0.8%   3626 ns    983 ns   3071 ns   6143 ns   6143 ns  10564 ns    0.9%
```

* **`Min` reflects hot-cache code cost**: Typical healthy minimums are ~80–250 ns for early L2 drops (`ARP_FILTER`), ~200–400 ns for `OUTBOUND` / `ALLOW_CACHE`, and ~1 μs for Stage 2 LPM lookups (`IP_RANGE`) or Stage 7 rule scans (`FILTER_ALLOW`).
* **Low-PPS VPS reference**: As a rule of thumb on KVM guests, sparse traffic below ~1,000 PPS often shows higher `Avg`/`P50` (3–18 μs) even when `Min` is a few hundred nanoseconds. `Min` and bimodal `--hist` shapes help distinguish hot and cold paths, though they cannot by themselves prove the exact source of jitter. Re-test under sustained traffic (`>= 2,000 PPS`) with `sudo xdpfw-trace 5`; investigate if `Fast Path` `P50` stays above ~1–1.5 μs under load, `Stage 7` share grows unexpectedly, or single-core `CPU(1c)` exceeds ~10%.

### `xdpfw-report` Offline Rollup Summaries

`xdpfw-report` (installed to `/usr/local/bin/xdpfw-report`) summarizes `[ROLLUP]` records offline with no running daemon required:

```bash
sudo xdpfw-report                                             # last 24h across /var/lib/xdpfw-state/*/stats.log
sudo xdpfw-report --window 7d --top 10                        # last 7 days, top 10 reasons/rules
xdpfw-report --window 7d --end 2026-12-30T00:00:00 stats.log  # archived ledger up to a historical cutoff
```

Sample output (24h ledger):

```text
ROLLUP window ends in (2026-12-29 21:43:07, 2026-12-30 21:43:07] local time, whole records

/var/lib/xdpfw-state/<instance>/stats.log   146 windows, 23.80 h recorded, 0 invalid
Window end       Pass pkt    Pass GiB       Drop pkt    Drop GiB    Bans   Subnets
2026-12-29        271,025      0.1489        126,263      0.0074     163         0
2026-12-30      1,984,540      1.1194      1,516,595      0.0862   1,568         4
Total           2,255,565      1.2682      1,642,858      0.0937   1,731         4
Counted drops   Background 1,474,488 (89.75%)   Other 168,370 (10.25%)   Unclassified 0
Peak drop rate (window mean)  34.27 pps   2026-12-30 13:15:50 to 2026-12-30 13:25:50
  Reasons  ARP_FILTER=18,412, BLOCK_MAP=1,840, IP_RANGE=310
  Whole window  bans_applied=14  subnet_bans=?  drop=0.016 Mbit/s
Peak other drop rate (window mean)  12.40 pps   2026-12-30 19:36:58 to 2026-12-30 19:46:58
  Reasons  BLOCK_MAP=4,910, IP_RANGE=1,820, FILTER_DROP=710
  Whole window  bans_applied=86  subnet_bans=1  drop=0.008 Mbit/s
Peak applied bans (window mean)  40.00/min   2026-12-30 19:46:58 to 2026-12-30 19:47:01
Snapshots at 2026-12-30 21:34:42 / recorded max (- = omitted)
  bans_active      120 / 343
  ban_cap_pct      0.1% / 0.3%
  ranges_active    4 / 4
ban_busy=0  ban_full=0  ban_error=0  ban_cancelled=0  subnet_full=0  subnet_error=0  logs_dropped=0
Recorded pass detail   Allowed 2,250,814   Passed 4,751   Unclassified 0 (missing or inconsistent detail)
Top Allowed reasons (% of all pass)
  OUTBOUND                        1,063,934   47.17%
  ALLOW_CACHE                     1,062,499   47.11%
  OUTBOUND_UNCONN                    89,075    3.95%
  FILTER_ALLOW                       34,043    1.51%
  ARP_ALLOW                             983    0.04%
Top Passed reasons (% of all pass)
  TCP_ORPHAN_ACK                      4,730    0.21%
  CLOSED_PORT                            21    0.00%
Top drop reasons (% of all counted drops)
  ARP_FILTER                      1,456,831   88.68%
  BLOCK_MAP                          97,599    5.94%
  IP_RANGE                           41,045    2.50%
  NDP_FILTER                         17,657    1.07%
  FILTER_DROP                        13,139    0.80%
Recorded rule hits (partial, generation and slot may repeat after restart)
  top_drop   gen=1 #38                           5,676
  top_drop   gen=1 #39                           5,622
```

| Section / Metric | Semantics & Caveats |
|---|---|
| **Window & dual-stack coverage** | Filters whole `[ROLLUP]` records by local window-end timestamp (`(start, end]`). Counts IPv4 and IPv6 independently for windows carrying both valid `pass` and `drop` fields (including windows where both are `0`); missing family fields never affect global packet or byte totals. |
| **Drop composition** | Splits counted drops into `Background` (`ARP_FILTER`, `NDP_FILTER`, `L3_MCAST_BCAST`, `L3_NOT_MY_IP`), `Other`, and `Unclassified` (when a window's drop breakdown is missing or inconsistent); percentages divide by all counted drops. `Background` and `Other` are traffic-analysis categories, not a strict normal-vs-attack classification. |
| **Peak attribution** | Selects total drop peak and `Other` drop peak independently (excluding zero-second `dur_s=0` windows; `Other` peak considers only windows with complete drop breakdowns and is omitted if none have non-zero `Other` drops, whereas total peak still displays with `Reasons unavailable` when incomplete). `--top N` also limits peak `Reasons`. Each peak is a single `[ROLLUP]` window mean; `Whole window` bans and drop bitrate cover the entire window, showing `subnet_bans=?` when omitted in that record (while contributing `0` to daily/overall totals). |
| **Pass breakdown** | Splits passed packets into `Allowed`, `Passed`, and `Unclassified`. Any window with a missing or mismatched breakdown assigns its entire `pass` count to `Unclassified` (printing `Pass detail unavailable` if no window has valid details); reason percentages always divide by total passed packets including `Unclassified`. |
| **Occupancy snapshots** | For `bans_active`, `ban_cap_pct`, and `ranges_active`: omits fields never seen in the period, takes peaks over recorded valid snapshots only, and prints `-` when a previously seen field is omitted in the final record (cannot be assumed `0`, e.g. `ranges_active=0` is omitted by the writer). |
| **Rule rankings & deltas** | Ranks `top_allow` and `top_drop` independently from recorded per-window entries, separated by ledger file and `policy_generation` (generations and slots may repeat after restart). Accumulates `ban_busy`, `ban_cancelled`, `ban_full`, `ban_error`, `subnet_full`, `subnet_error`, and `logs_dropped` deltas (missing optional fields in older logs default to `0`). |
| **Malformed field tolerance** | Malformed optional numeric fields or breakdown lists are ignored individually with a summary warning while keeping valid counters; a malformed `policy_generation` renders as `?`; malformed required fields still skip the whole window (`invalid`). |

## Complete XDP Reason Code Dictionary

All reason display names map 1:1 to `XDP_REASON_TABLE` in [`src/common/reasons.h`](../src/common/reasons.h). Zero-count reasons are omitted from `[STATS]`. The same table defines the path groups for `xdpfw-trace` and `xdpfw-cpu` and the background drops for `xdpfw-report`. The build embeds these classifications in both scripts so they run without the source tree.

### `ALLOW` Layer (`STAT_CAT_ALLOW`)

| Reason Name | Meaning |
|---|---|
| `ALLOW_CACHE` | Fast-path hit on 5-tuple `map_allow` cache (within `ALLOW_CACHE_MAX_*` soft caps). |
| `OUTBOUND` | TCP handshake response in `SYN_SENT`, a verified active open (including eligible closing states), or a connected UDP reply verified under the selected mode. |
| `OUTBOUND_UNCONN` | Unconnected outbound UDP reply matched via `cgroup_skb/egress` 4-tuple tracking within optional flow soft cap. |
| `FILTER_ALLOW` | Allowed by a Stage 7 dynamic `action = 1` rule (with `[#i:N]` per-rule breakdown). |
| `ARP_ALLOW` | Stage 0 ARP pass. `ENABLE_ARP_FILTER` enables format checks. Address checks also require nonempty `my_ips`. |
| `NDP_ALLOW` | Valid IPv6 NDP (`RA 134` / `NS 135` / `NA 136`, `hop_limit == 255`) passed in Stage 1 before Stage 2 bans/ranges. |

### `PASS` Layer (`STAT_CAT_PASS`)

| Reason Name | Meaning |
|---|---|
| `TCP_ORPHAN_ACK` | Unmatched inbound TCP ACK passed to the kernel under the global 100 PPS RST budget (`TCP_NO_SOCK_PASS_MAX_PPS`). |
| `CLOSED_PORT` | Passed with no listener. Only eligible probes feed `PORT_SCAN`. |
| `DEFAULT_TCP` / `DEFAULT_UDP` / `DEFAULT_ICMP` | Unmatched packet reaching the end of Stage 7 with no catch-all DROP rule. |

### `BLOCK` Layer (Stage 2)

| Reason Name | Meaning |
|---|---|
| `BLOCK_MAP` | Source IP matched an active entry in `map_block` / `map_block6`. |
| `IP_RANGE` | Source IPv4/IPv6 matched an active permanent or temporary CIDR prefix in `map_range_drop`/`map_range_drop6` (`ENABLE_IP_RANGE_DROP`). |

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
| `L3_NOT_MY_IP` | Destination fails an active local address check, including non-NDP ICMPv6 in Stage 4. |
| `L3_MCAST_BCAST` | Stage 1 local filtering rejects multicast/broadcast. DHCPv4 broadcast 67→68 is excepted. ICMPv6 destination checks are deferred. |
| `L3_MALFORMED` | Invalid IP header or address, zero TTL/hop limit, mapped IPv6, LAND, IPv4 reserved flag, cross-family ICMP or immediate IPv6 Next Header 59. |
| `L3_FRAG` | IPv4 MF or nonzero offset, or IPv6 base Next Header 44 (including atomic fragments). |
| `L3_PROTO` | Unsupported L4 protocol (anything other than TCP, UDP, or family ICMP) or IPv6 extension header chain. |

### `ICMP` Layer (Stage 1 NDP & Stage 4)

| Reason Name | Meaning |
|---|---|
| `ICMP4_INVALID` / `ICMP6_INVALID` | Truncated header, IPv4 options, disallowed type/code, Echo `code != 0`, Smurf mcast/bcast, or failed embedded-header check on ICMP errors. |
| `NDP_INVALID` | Malformed IPv6 NDP (`hop_limit != 255`, `code != 0`, invalid RA source, or `::` NA source). |
| `NDP_FILTER` | IPv6 Neighbor Solicitation targeting an address not in `my_ip6s`. |
| `ICMP_ECHO_RL` | Dropped after exceeding Stage 4 global Echo/informational ICMP bucket (`ICMP_GLOBAL_MAX_PPS`, default `200 PPS`; `map_trusted_ip*` trusted sources skip both per-IP and global ICMP buckets completely). |
| `ICMP_ERR_RL` | Dropped after exceeding Stage 4 global Error/PMTUD ICMP bucket (`ICMP_GLOBAL_MAX_PPS`, default `200 PPS`; `map_trusted_ip*` trusted sources skip both per-IP and global ICMP buckets completely). |
| `ICMP_IP_RL` | Exceeded Stage 4 per-IP ICMP limit (`ICMP_IP_MAX_PPS`, default `20 PPS`, evaluated before the global buckets; skipped for `map_trusted_ip*`). |

### `TCP` Layer (Stage 5 & Stage 7)

*(Parenthetical `+3` / `+2` abuse scores below are the default `ABUSE_WEIGHT_*` macros in `src/common/config.h` when `ENABLE_ABUSE_STRIKES` is active.)*

| Reason Name | Meaning |
|---|---|
| `TCP_MALFORMED` | Truncated TCP header, invalid `doff`, or IPv4 options (`ihl != 5`). |
| `TCP_PORT0` | Zero source or destination port. |
| `TCP_MCAST_DST` | Multicast or limited-broadcast destination. |
| `TCP_JUNK_PORT` | `TCP_JUNK_PORTS` match after exceptions. Requests a junk ban. |
| `TCP_SYN_COMBO` | Illegal flag combination with SYN (e.g. `SYN+FIN`, `SYN+RST`, `SYN+URG`). |
| `TCP_SYNACK_REFLECT` | SYN+ACK reaching the privileged-port check (below 1024 except 53) or a remaining SYN+ACK rejected after outbound lookup, excluding `TCP_BAD_CWR`. |
| `TCP_BAD_SYN` | Pure SYN with zero window or source port in `TCP_SYN_SPOOF_SPORTS` (requests a junk ban), or missing/malformed options, `MSS < 256`, SACK data block, or missing modern TCP option (`+3` abuse). |
| `TCP_SYN_DATA` | Pure SYN carrying payload without a valid TFO cookie (`+3` abuse). |
| `TCP_SYN_GLOBAL_RL` | Exceeded Stage 7 global pure-SYN budget (`TCP_SYN_GLOBAL_MAX_PPS`, default `1,500 PPS`, evaluated after explicit `src_ip` ALLOW and per-source handshake RL). |
| `TCP_SYN_IP_SOFT` / `TCP_SYN_IP_RL` | Per-source handshake excess. Soft drops only. Hard attempts a `300s` base ban and retains the hard reason on write failure. |
| `TCP_NULL_SCAN` | SYN, ACK, FIN, RST, PSH and URG are all clear regardless of ECN bits. |
| `TCP_STEALTH_SCAN` | Stealth scan flag patterns (e.g. FIN-only, Xmas `FIN+PSH+URG`). |
| `TCP_BAD_FLAGS` / `TCP_BAD_CWR` | Illegal flags or SYN CWR without ACK/ECE. With bypass, SYN+ACK with AE and ECE fails early. Remaining SYN+ACK with CWR or AE requires an outbound socket match. Without bypass, CWR or AE on SYN+ACK fails directly if reached. |
| `TCP_NO_SOCK` | Orphan TCP ineligible for or above the ACK budget. Eligible drops can score `+2`. |

### `UDP` Layer (Stage 6 & Fast Path)

| Reason Name | Meaning |
|---|---|
| `UDP_MALFORMED` | Truncated UDP header, invalid length, or IPv4 options (`ihl != 5`). |
| `UDP_MCAST_DST` | Multicast or limited-broadcast destination (drop-only by default via `UDP_JUNK_BLOCK_TIME=0`; excludes DHCPv4 `67->68` broadcast). |
| `UDP_PORT0` | Zero source or destination port (drop-only by default via `UDP_JUNK_BLOCK_TIME=0`). |
| `UDP_V6_ZERO_CSUM` | IPv6 UDP packet with forbidden zero checksum (RFC 2460 / 8200; drop-only by default via `UDP_JUNK_BLOCK_TIME=0`). |
| `UDP_AMP_SPORT` | Source port matched `UDP_AMP_SPORTS` or `UDP_AMP_PRIV_SPORTS` (drop-only). |
| `UDP_JUNK_PORT` | Destination port matched `UDP_JUNK_PORTS` (drop-only by default via `UDP_JUNK_BLOCK_TIME=0`). |
| `QUIC_INVALID` | Failed Stage 6 QUIC v1/v2 screen on `QUIC_UDP_PORTS` (`+3` abuse; QUIC-only). |
| `QUIC_GLOBAL_RL` / `QUIC_IP_SOFT` / `QUIC_IP_RL` | Shared UDP handshake RL counters (retaining historical `QUIC_*` names) triggered by **QUIC Initial** (`>=1200 B`) or **WireGuard Type 1** (`148 B`) exceeding per-source handshake limits or the shared UDP handshake global budget (`QUIC_INITIAL_GLOBAL_MAX_PPS`, default `500 PPS`). |
| `WG_INVALID` | Failed Stage 6 WireGuard screen on `WG_UDP_PORTS` (`+3` abuse; WireGuard-only). |
| `UDP_UNCONN_SOFT` | Unconnected outbound UDP flow exceeded optional per-flow soft cap (off by default, drop-only, counted under Slow Path). |

### `FILTER` Layer (Stage 7)

| Reason Name | Meaning |
|---|---|
| `FILTER_DROP` | Dropped by a Stage 7 dynamic `action = 0` rule (with `[#i:N]` per-rule breakdown). |
| `FILTER_SHIELDED` | Positive-duration DROP for outbound-shielded TCP/UDP within cache caps on a non-service port (pure SYN excluded). Drops without banning. |
| `FILTER_BLOCK_FAILED` | Stage 7 DROP rule attempted a ban write that failed (guard busy / map full). |
| `PORT_SCAN` / `PORT_SCAN_FAILED` | Escalated to ban by cross-protocol `PORT_SCAN`; `PORT_SCAN_FAILED` counts failed ban writes as well as subsequent qualifying hits during the 250 ms retry backoff (within the active scan window) or concurrent threshold races without necessarily re-attempting a map write. Under single-verdict accounting, the triggering packet is counted here rather than in per-rule `FILTER_DROP`. |
| `ABUSE_STRIKE` / `ABUSE_STRIKE_FAILED` | Escalated to ban by composite `map_abuse` score (auto-ban logs record the actual applied duration and real score without internal retry flags). Shield refusals on threshold retries return to the caller's original verdict and do **not** increment `ABUSE_STRIKE_FAILED`; failed ban writes, hits during the ~250 ms retry backoff, and CAS threshold races **do** count here—it is a dropped-packet counter, not the number of map write failures. |
| `POLICY_SWITCH` | Packet encountered an atomic `map_policy` generation flip mid-scan and was safely dropped without mixing rule banks. |
