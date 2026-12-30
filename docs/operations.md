> **English** | [简体中文](./zh-CN/operations.md)

# Operations, CLI & Troubleshooting

This guide covers host preflight checks, configuration auditing, **common false-positive & tuning table**, systemd/logrotate operations, reloads & ban snapshots, runtime CLI tools (`xdpfw`, `xdpfw-add`, `xdpfw-del`), and FAQ.

## Host Preflight & Configuration Audit

### Host Preflight (`make check-host`)

With outbound bypass enabled, the loader requires `net.ipv4.ip_local_port_range` to fit entirely within the compiled range (default `42000–43999`), plus `net.ipv4.tcp_timestamps=1` and `net.ipv4.tcp_tw_reuse=1` by default. By default (`AUTO_TUNE_SYSCTL=1`), `make install` installs and runs `/usr/bin/xdpfw-port-tune` (reusing the script generated during `make`, or regenerating it when `OUTBOUND_PORT_MIN/MAX` are passed to `make install`; also invoked via `ExecStartPre` in `xdpfw.service` and `sudo make tune-sysctl`) to apply these sysctls and persist `/etc/sysctl.d/99-xdpfw.conf` automatically. Keep service listeners out of the entire reserved range.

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
* **TCP listener in `OUTBOUND_PORT_MIN..MAX`** — Outbound connections risk `EADDRINUSE`. `LISTEN` does not match `ALLOW_OUTBOUND`. Ordinary Stage 7 guards treat the port as having no listener, suppress cache admission and consider only pure SYNs for `PORT_SCAN` on this path. Explicit source ALLOW skips these guards.
* **UDP listener in `OUTBOUND_PORT_MIN..MAX`** — An unconnected socket (`BPF_TCP_CLOSE`) can match `OUTBOUND_MATCH_UDP_UNCONN`. Within limits the packet bypasses rules. Port excess drops immediately. Source or flow excess defers to Stage 7.2 solely for the explicit source ALLOW exception. The `ss` check skips `UNCONN`, and `xdpfw --audit` reports overlapping non-loopback UDP bindings in `/proc/net/udp{,6}` as a summarized `[INFO]` notice (since ephemeral outbound UDP clients share the same state). Keep public UDP listeners outside the range.
* **Hardening tip**: For public-facing hosts, consider customizing `OUTBOUND_PORT_MIN..MAX` at build time (e.g. a non-default 2,000-port slice within `32768–60999` via `make OUTBOUND_PORT_MIN=... OUTBOUND_PORT_MAX=...`) instead of keeping the public default `42000–43999`, so white-box attackers cannot trivially target your ephemeral outbound UDP ports.

### Configuration Audit (`xdpfw --audit`)

Run `xdpfw --audit -c /etc/xdpfw/xdpfw.conf` on the target host to check the configuration, interface addresses and outbound sysctls without attaching XDP or modifying maps. The `Loader build` line describes the loader binary. It reports rule loop, rate mode, IPv6, cache, outbound bypass, memory tier and possible CPU count. With `rates=per-cpu`, rate windows are independent and per-CPU value storage scales with `possible_cpus`. `source trust candidate` identifies potential address-wide trust by rule number and configured source. Prefix precedence still applies. Zero rate fields are called out separately. These `[INFO]` messages do not change audit exit codes.

| Level | `--audit` exit | Daemon startup / reload | `xdpfw-add` (mode 0) | Examples |
|---|---|---|---|---|
| **Hard error** | Nonzero | Rejected (keeps previous live policy on reload) | Rejected | Syntax/type/unknown field errors, negative `block_time`/`allow_time`, asymmetric dual-stack rules, invalid IP/CIDR/port, `> MAX_FILTERS` (daemon startup/reload also hard-fails on zero-match `my_ips`/`my_ip6s`, or exits `75` on startup if link-local/empty; `--audit` reports each missing address as `[WARNING]` and exits nonzero) |
| **Dead rule (auto-pruned)** | Nonzero (`[WARNING]` + `[INFO]`) | Skipped at publication; remaining rules load with original indices | Rejected when the added/edited rule itself is unreachable | Fully shadowed by earlier rules (evaluated per address family, including multiple earlier rules separately shadowing different families), Stage 1 invalid/bogon-only addresses or ICMPv6 NDP `134–136` (under `ENABLE_NDP_FILTER`), Stage 4 rejected ICMP `type`/`code` combinations (dual-stack rules stay alive if reachable on either family, while trust sync skips the unreachable branch), all ports in `TCP_JUNK_PORTS`/`UDP_JUNK_PORTS`/`UDP_AMP_*` or pure-SYN `TCP_SYN_SPOOF_SPORTS`, Stage 5 impossible TCP flags (e.g. `SYN+FIN`), `max_ttl=0`, `max_len` below minimum valid frame length, or zero-only port |
| **`[WARNING]` only** | Nonzero | Allowed (logged as warning) | Allowed (logged) | Empty or all-disabled Stage 7 `filters` (defaults to PASS), Stage 2 `ip_drop_ranges` wildcard `/0`, `my_ips`/`my_ip6s` coverage, or overlap with enabled Stage 7 `ALLOW` `src_ip`/`src_ip6` checked on surviving reachable families (`xdpfw-add -m 1` always checks `/0`, and checks configured local IPs and `ALLOW` sources when `--save` loads the config), partial port overlap with `JUNK_PORTS`, partial missing `my_ips`/`my_ip6s`, `dst_ip` not matching local IPs, `allow_time > 0` on ICMP, cross-family ambiguity on address-unrestricted numeric ICMP types when both families are reachable, cached `ALLOW` rate above `ALLOW_CACHE_MAX_*` or potential overlap between a rate DROP and cached ALLOW checked at the protocol and surviving-family level (without full port/CIDR intersection), catch-all `block_time > 0` missing `42000-43999` UDP guard, catch-all DROP (regardless of `block_time`) missing ICMP ALLOW, host TCP `LISTEN` socket overlapping `OUTBOUND_PORT_MIN..MAX` |
| **`[INFO]` only** | `0` | Allowed (outbound sysctls hard-fail at daemon startup) | Allowed (does not check outbound sysctls) | Generic `DROP` with `0 < block_time < PORT_SCAN` duration (suggests `block_time = 0`), catch-all `block_time > 0` missing optional `42000-43999` TCP guard (all TCP flags must be wildcarded to qualify as a complete guard), selective `ALLOW` rules without a trailing catch-all `DROP` (default-pass reminder; accumulates coverage across all known local destinations per family, allowing multiple unconditional rules to combine for full coverage), cached `ALLOW` without a preceding rate-limit `DROP` checked by reachable family, protocol, and per-packet explicit source exemption eligibility (zero rate fields revoke per-packet exemption; `ALLOW_CACHE_MAX_*` evicts only), address-unrestricted numeric ICMP type reachable on only one family, default-pass summary notice when all enabled rules are pruned as dead (paired with per-rule dead `[WARNING]`s), HTTP/3 Happy Eyeballs notice when a cache-eligible TCP ALLOW and a UDP ALLOW overlap on the same `QUIC_UDP_PORTS` port and address family (UDP need not be cached; source-trust candidates remain excluded from scoring notices), explicit UDP ALLOW notice on `WG_UDP_PORTS` under `ENABLE_WG_PREFILTER`, unrestricted ICMPv4/ICMPv6 ALLOW before catch-all `DROP`, confirmed outbound UDP guard OK, host unconnected UDP socket summary inside `OUTBOUND_PORT_MIN..MAX` (normal for ephemeral outbound clients), unreadable or non-compliant host outbound sysctls (handled by `xdpfw-port-tune` at startup; a narrower valid `ip_local_port_range` only warns at startup), non-cgroup2fs `/sys/fs/cgroup` or unsupported `BPF_PROG_TYPE_SOCK_OPS` under `ENABLE_SOCKOPS` (probed by `--audit` only under root), `xdp_prog.o` not yet readable (`make install`) |

## Common False-Positive & Conflict Tuning

Use this table to diagnose and tune legitimate Web, proxy, VPN, or container traffic:

| Scenario / Symptom | Root Cause | Recommended Fix |
|---|---|---|
| **UDP 443 / 51820 proxy/VPN blocked** (non-QUIC on 443, or AmneziaWG / custom UDP on 51820) | Stage 6 `ENABLE_QUIC_PREFILTER` / `ENABLE_WG_PREFILTER` runs before Stage 7 allowlists and can score non-matching packets as `+3` malformed (`QUIC_INVALID` / `WG_INVALID`) | Comment out `ENABLE_QUIC_PREFILTER` / `ENABLE_WG_PREFILTER` or edit `QUIC_UDP_PORTS` / `WG_UDP_PORTS` in `src/common/config.h` and rebuild |
| **1G VPS high-speed outbound QUIC / proxy UDP download replies stutter or ban upstream CDN** | Unconnected outbound UDP (`[unconn]`) return traffic hits default Tier 1 (100/120 Mbps `UDP_UNCONN_SOFT`) or Tier 2 (200 Mbps `UDP_UNCONN_HARD`) | Review flow, IP and port PPS/BPS limits together. `OUTBOUND_UDP_UNCONN_BLOCK_TIME = 0` disables the ban only. Soft and port drops remain. |
| **Inbound cache misses at high rates** | Exceeding `ALLOW_CACHE_MAX_*` forces a rescan. Only IP excess without explicit source exemption revokes inbound trust here. | Keep each enabled cache cap strictly below the corresponding rate DROP threshold, or use `allow_time = 0`. Cache caps use `>` and rules use `>=`. |
| **Forwarded ports (DNAT, Docker bridge, TPROXY)** | XDP sees pre-translation addresses and may find no host listener. Stage 5 can reject SYN+ACK before rules. | Prefer host networking. Review both `ENABLE_TCP_INBOUND_SOCK_CHECK` and `PORT_SCAN_STRIKES` for forwarding. Matching the outbound range alone cannot supply host socket state. |
| **Large UDP / tunnel transfers stall while small packets work** | Stage 1 drops IPv4 fragments and immediate IPv6 Fragment headers (`L3_FRAG`) and PMTUD ICMP may be blocked by catch-all DROP | Allow PMTUD ICMP (`v4 type 3 code 4`, `v6 type 2`) before final DROP and lower tunnel MTU (e.g. `1280`–`1400`) |
| **HTTP/3 Happy Eyeballs or TCP health probes trigger `[ABUSE]`** | Abandoned TCP SYNs (`HALF_SYN`) or zero-byte/short-reply closes (`EMPTY_CONN`) from CGNAT/probes | Put known probe IPs in an explicit `src_ip` ALLOW rule; switch `abuse_profile = "relaxed"`; or tune `ABUSE_WEIGHT_HALF_SYN` / `ABUSE_WEIGHT_EMPTY_CONN` / `ABUSE_EMPTY_CONN_MAX_ACKED` |
| **Late outbound UDP/TCP replies trigger catch-all DROP bans** | Catch-all DROP uses `block_time > 0` without a non-blocking guard for `42000-43999` | Set catch-all DROP `block_time = 0` (lets scanners still escalate to `PORT_SCAN`), and/or add non-blocking `42000-43999` rules before it |
| **ESP/AH, GRE, SCTP or 802.1Q dropped** | A visible VLAN tag fails Stage 0 (`L2_PROTO`). Unsupported IP protocols fail Stage 3 (`L3_PROTO`). | Check the EtherType visible at XDP and the IP protocol. Stage 7 cannot override either drop. |
| **Outbound peers receive shields** | Eligible TCP and connected UDP replies can refresh a 300s shield. Active TCP establishment can also warm it. Unconnected UDP grants none. | Set `OUTBOUND_BYPASS_ALLOW_IP_TIME` to `0` in `src/common/config.h` and rebuild to disable outbound shields. |
| **Dropped without automatic ban** | `is_non_blockable_src4/6` covers IPv4 `0/8`, private, CGNAT, loopback, link-local and first byte ≥224, IPv6 `::/8` and `fc00::/6`, plus configured local addresses when the corresponding ARP/NDP filter is compiled. | Packet DROP still applies. See [helper details](hotspot_callchains.md) for ranges and trust exceptions. |

## Upgrading, systemd & Log Rotation

### Upgrading

Rebuild and install `xdpfw`, `xdpfw-add`, `xdpfw-del` and `xdp_prog.o` together, then restart the service. The loader and CLI validate pinned map ABI sizes on open (`map_range_drop*` values are `u64` expiry deadlines). On startup the service creates fresh runtime abuse maps (`map_abuse_cfg2` catches mismatched loader/BPF builds), while saved ban snapshots (`preserve_blocks`) remain compatible. `map_abuse` and `map_abuse6` keep the same names and 40-byte value size, but their internal field layout (`retry_left_ms` + `ban_hist`) changed—any external tool reading raw map bytes directly must update its struct parser.

`make install` preserves existing `/etc/systemd/system/xdpfw.service` and `/etc/logrotate.d/xdpfw` and warns when they differ from [`other/xdpfw.service`](../other/xdpfw.service) or [`other/xdpfw.logrotate`](../other/xdpfw.logrotate) (pass `sudo make install FORCE_UNIT=1` to overwrite the systemd unit explicitly). After updating the systemd unit, run `systemctl daemon-reload` before restarting.

* **Crash recovery**: The shipped unit uses `RuntimeDirectory=xdpfw` and `ExecStopPost=/usr/bin/xdpfw --cleanup-service`, cleaning up only on abnormal crash or incomplete detach by verifying the program and its private stats map (`stats_id`) before detaching through libxdp.
* **`sock_ops` pin**: When attached, `xdpfw_sockops` is pinned at `/sys/fs/bpf/xdpfw/sockops_link_<stats_map_id>` independently of `pin_maps`. Check `systemctl status xdpfw` for `sock_ops disabled` and `journalctl -u xdpfw -b` for startup warnings: when the link is unavailable, passive handshake refunds, close scoring, and active TCP shield warm-up are disabled (XDP half-open scoring also pauses without active refunds, though eligible outbound replies still refresh shields in XDP). At `verbose >= 1`, startup logs also report `Loader build` and the runtime `sock_ops` state (`active`, `unavailable`, or `not-built`); check per-interface logs for the actual XDP attach mode, as loader build flags alone do not prove the installed BPF object matches.
* **Notification & retries**: `Type=notify` waits for `READY=1`. Both abnormal termination and exit `75` (pending local addresses or missing required interfaces) retry after 5s (`RestartSec=5s`, up to 15 starts per 120s), with `OOMScoreAdjust=-500` and `TimeoutStopSec=30s`. Verify each requested interface and its actual attachment mode in startup logs. `strict_attach` requires all target interfaces but still permits native-to-generic fallback.
* **Stdout & logrotate**: The unit sets `StandardOutput=null` and `StandardError=journal` by default; to send events and `[STATS]` to `journalctl -u xdpfw`, set `StandardOutput=journal` and `log_file = "";`. The shipped [`other/xdpfw.logrotate`](../other/xdpfw.logrotate) rotates only `/var/log/xdpfw.log` using `create 0640 root root` and relies on the daemon's automatic inode-change reopen (`copytruncate` is only needed when redirecting stdout to the file). If `stats_rollup_interval` is enabled, `/var/lib/xdpfw-state/<instance>/stats.log` is opened with `O_APPEND` and closed on every flush, so it can be archived or rotated independently.

### Startup, Reloads & Ban Snapshots

* **`systemctl reload xdpfw`** sends SIGHUP asynchronously. Changes to `interface`, `strict_attach`, `pin_maps`, `preserve_blocks`, `block_max_entries`, `block6_max_entries`, frozen `my_ips`/`my_ip6s`, or enabling `stats_rollup_interval` from `0` when the state directory was not opened at startup (`preserve_blocks = 0` and `stats_rollup_interval = 0` at startup) require a restart (reflected in `systemctl status xdpfw`).
* **Ban GC**: IPv4 and IPv6 bans use separate LRU maps. Expired bans stop matching immediately; the loader reclaims them in batches and speeds up GC at 80%/90%/95% occupancy.
* **Persistent snapshots (`preserve_blocks`)**: `0` off, `1` permanent bans, `2` all active bans plus temporary `map_range_drop*` prefixes. Stored in `/var/lib/xdpfw-state/<instance>/blocks` (and `ranges` when `preserve_blocks = 2`, mode `0600`), keyed by resolved config path and sorted interface names. Same-boot restarts preserve exact monotonic deadlines; cross-boot restarts subtract elapsed wall time (skipping temporary entries if the host clock moved backwards). Legacy path-only snapshots can be migrated offline with `sudo xdpfw --migrate-blocks -c /etc/xdpfw/xdpfw.conf`.
* **Rule publication**: Every publication synchronizes applicable local addresses and IPv4/IPv6 ranges and delta-syncs trusted sources against live map keys and values (naturally reconciling any drift left by an interrupted writer). Only when the compiled rule table changes does the loader populate the inactive rule bank, clear the corresponding `map_filter_stats` bank, and atomically flip `map_policy` (invalidating old cached tuples and inbound shields while preserving outbound shields, active bans, rate counters, and scan history); an unchanged table keeps the current generation. Lowering the abuse threshold clears abuse scores after rule publication and before applying the new threshold.
* **Failed reload**: Both logs and systemd distinguish pre-publication rejection (`previous policy retained`), clean policy-map rollback (`policy maps rolled back`), and incomplete recovery (`Incomplete policy rollback`). On rollback, trusted sources attempt to restore their pre-update live state; if `map_policy` was already flipped, the original rule bank is re-enabled under a fresh generation so its rule counters stay intact while old caches and inbound shields are not restored. The incomplete-rollback warning persists across subsequent failed attempts until a reload succeeds—inspect live maps and reconcile the configuration (including any unsaved CLI edits), bearing in mind that rollback cannot restore cleared abuse scores.
* **Serialization**: The loader and CLI writers serialize changes with `/run/xdpfw.lock`. Successful reloads replace `--ephemeral` mode 0 CLI edits with the file's rules.

### Control-Plane Safety & Crash Recovery

* **Instance-scoped crash recovery (`INVOCATION_ID` + `stats_id`)**: Before attaching XDP, the daemon records its unique `stats_id`, all pinned map IDs, and resolved target interface indices in root-only `/run/xdpfw/$INVOCATION_ID` (and refreshes the record with the actual attached indices once attachment completes). Even after `SIGKILL` or OOM, `ExecStopPost=/usr/bin/xdpfw --cleanup-service` verifies kernel object IDs via `bpf_obj_get_info_by_fd()` and detaches/unpins **only** the crashed invocation's XDP program, maps, and `sockops_link_*`—never disturbing other XDP programs or a newer instance.
* **CLI publish ordering, ABI verification & atomic config saves**: `pin_maps_for_cli()` pins `map_policy` **last** on startup and unpins it **first** on teardown so external CLIs never observe a new selector paired with old maps. Every CLI map open validates `type`, `key_size`, and `value_size` (and also validates `max_entries` on `map_filters`, `map_policy`, `map_filter_stats`, and `map_trusted_ip*`) to block cross-version ABI mismatches. All writers serialize on `/run/xdpfw.lock`, and CLI `--save` stages and `fsync`s a sibling `mkstemp` file (copying owner/mode with `fchown`/`fchmod`) **before** updating live pinned maps, then atomically `rename`s it (preserving symlinks) and `fsync`s the parent directory. Staging failure leaves live maps untouched; if the rename fails after publication, the CLI attempts to restore the pre-update live policy (and after an interrupted write, the next successful publication resyncs trusted sources). A directory sync failure after rename leaves the new configuration in place with uncertain durability.
* **Dual-clock ban snapshots**: In-kernel deadlines use `CLOCK_MONOTONIC` (immune to NTP jumps). Snapshots record each ban's raw `CLOCK_MONOTONIC` deadline alongside a single `# xdpfw-blocks-v2 <boot_id> <mono> <wall>` anchor header; cross-boot restores rebase deadlines by elapsed `CLOCK_REALTIME` and guard against clock rollback or pre-anchor deadlines (skipping suspect temporary bans with a warning while keeping permanent bans intact).

## `xdpfw` CLI Usage

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-c, --config` | `/etc/xdpfw/xdpfw.conf` | Path to the config file. |
| `-o, --offload` | N/A | Attempt hardware/offload XDP mode first. |
| `-s, --skb` | N/A | Force SKB/generic XDP mode instead of DRV/native. |
| `-t, --time` | N/A | Run for N seconds before exiting (`0` or unset = infinite). |
| `-l, --list` | N/A | Print configuration from disk with CLI overrides. |
| `-a, --audit` | N/A | Audit config and local addresses (warnings/errors return nonzero). |
| `--migrate-blocks` | N/A | Migrate legacy block snapshot to the configured interface list and exit. |
| `--cleanup-service` | N/A | Standalone systemd `ExecStopPost` recovery mode (`argc == 2`); detaches/unpins only the crashed `INVOCATION_ID` instance. |
| `-h, --help` | N/A | Print help message. |

Config override flags: `-v/--verbose <N ≥ 0>`, `--log-file <path>`, `-i/--interface <if>`, `-p/--pin-maps <0|1>`, `-u/--update-time <N ≥ 0>`, `-n/--no-stats <0|1>`, `--stats-ps <0|1>`, `--stdout-ut <1..3600000>`. Mutually exclusive options: `--skb` vs `--offload`, `--audit` vs `--list`/`--migrate-blocks`, and `--migrate-blocks` vs `-i`/`-l`.

## `xdpfw-add` & `xdpfw-del` Utilities

When `pin_maps = true`, `xdpfw-add` and `xdpfw-del` manage live rules, permanent/temporary IPv4/IPv6 CIDR ranges, single-IP bans, manual GC, and cache eviction without restarting `xdpfw`.

* **Manual blocking (`xdpfw-add -m 2`)**: Installs the single-address ban, revokes that source's IP shields and UDP admission, and makes a best-effort reset of associated strike histories.
* **Manual unblocking (`xdpfw-del -m 2`)**: Revokes grants and runs the same best-effort history reset before removing an existing ban (missing or unremovable history maps warn without blocking emergency unban; if GC already removed the ban, history is not reset separately).

| Manual ban / unban scope (IPv6 with default `ENABLE_IPV6_PREFIX64_TRACKING`) | Affected state |
|---|---|
| **Exact `/128` address** | IPv6 ban entry, IP shields, UDP admission, unconnected UDP confirmation history |
| **Whole `/64` prefix (default)** | Abuse score & escalation history (`map_abuse6`), port-scan history (`map_port_scan6`) |
| **Not reset** | Handshake RL counters (`map_syn_rl*`), ICMP RL counters (`map_icmp_rl*`) |

### General Arguments

| Flag | Example | Description |
| ---- | ------- | ----------- |
| `-c, --cfg` | `-c ./local/conf` | Config file for mode 0 and saved (`-s`) range edits (default `/etc/xdpfw/xdpfw.conf`). |
| `-s, --save` | `-s` | Save changes to config file (default on in mode 0; optional in mode 1). |
| `--ephemeral` | `--ephemeral` | Update live filters in mode 0 without saving (replaced by next reload or mode 0 edit). |
| `-m, --mode` | `-m 2` | `0` = dynamic filters, `1` = IPv4/IPv6 CIDR drops (permanent or temporary via `-e`), `2` = source IP block list. `xdpfw-del` also supports `3` = manual GC sweep, `4` = evict a source's shield and cached flows, and `5` = read-only dump of active bans, `map_range_drop*`, and `map_trusted_ip*`. |
| `-i, --idx` | `-i 3` | 1-based filter index (`xdpfw-add -i` replaces rule and requires `--action`; `xdpfw-del -i` deletes). |
| `-d, --ip` | `-d 192.168.1.0/24` | IPv4/IPv6 CIDR prefix for mode 1 (auto-detected). Use a single address for modes 2 and 4. |
| `-n, --limit` | `-n 20` | `xdpfw-del -m 5` only: max active bans displayed per family (default `50`, range `1`–`100000`). |
| `-v, --v6` | `-v` | Use IPv6 for mode 2 or `xdpfw-del` mode 4. |
| `-p, --prefix-stats` | `-p` | `xdpfw-del -m 3` and `-m 5` only: rank top 10 IPv4 `/24` (`active / 256` density) and IPv6 `/64` (`Share` of sampled active bans) prefixes by active single-IP bans. |
| `-h, --help` | `-h` | Print help message. |

### `xdpfw-add` Rule & Ban Options

Mode 0 appends by default (use `--insert-before N` to insert before an existing rule; `--insert-before` is mode 0 only and conflicts with `-i`). Mode 0 requires either at least one match condition or explicit `--match-all` (not both); replacing with `-i` requires explicit `--action`. Unreachable enabled rules are rejected before writing maps or saving.

```bash
# Mode 0: insert a non-blocking TCP 8080 drop rule before rule #1 (saved to config)
sudo xdpfw-add --insert-before 1 --tcp 1 --tdport 8080 --action 0 --block-time 0

# Mode 0: allow an IPv6 /64 management subnet (ephemeral live-only edit without saving)
sudo xdpfw-add --ephemeral --sip6 2001:db8:1::/64 --action 1 --allow-time 300

# Mode 0: replace rule #2 or delete rule #3
sudo xdpfw-add -i 2 --tcp 1 --tdport 443 --action 1 --allow-time 300
sudo xdpfw-del -m 0 -i 3

# Mode 2: manually ban an IPv4 (1 hour) or IPv6 (permanent) address (with ENABLE_IPV6_PREFIX64_TRACKING, IPv6 bans /128 while clearing that /64 prefix's abuse & scan history)
sudo xdpfw-add -m 2 -d 198.51.100.10 -e 3600
sudo xdpfw-add -m 2 -v -d 2001:db8::5

# Mode 2: unblock an IPv4 or IPv6 address and reset its strike history (with ENABLE_IPV6_PREFIX64_TRACKING, IPv6 unbans /128 while clearing that /64 prefix's abuse & scan history; handshake/ICMP RL counters stay untouched)
sudo xdpfw-del -m 2 -d 198.51.100.10
sudo xdpfw-del -m 2 -v -d 2001:db8::5
```

> Note: toggling `ENABLE_IPV6_PREFIX64_TRACKING` in `src/common/config.h` changes the BPF map key size (`8 B` `/64` vs `16 B` `/128`) of `map_abuse6`, `map_port_scan6`, `map_syn_rl6`, and `map_icmp_rl6`, so rebuild and restart `xdpfw.service` (a `SIGHUP` reload cannot resize pinned maps).

#### `xdpfw-add` Specific Options

| Flag | Description |
|---|---|
| `-e, --expires` | Mode 1 or mode 2 ban duration in seconds (`0` or omitted = permanent; `--expires > 0` cannot be combined with `-s` in mode 1; for LRU-proof permanent single-IP bans, prefer mode 1 `/32` or `/128`). |
| `--match-all` | Explicitly create a mode 0 rule with no match conditions (catch-all). |
| `--insert-before` | Insert before existing 1-based mode 0 index (conflicts with `-i`). |
| `--enabled`, `--action`, `--log`, `--block-time`, `--allow-time` | Rule control fields. |
| `--sip`, `--dip`, `--sip6`, `--dip6`, `--min-ttl`, `--max-ttl`, `--min-len`, `--max-len`, `--tos` | IP match conditions. |
| `--ip-pps`, `--ip-bps`, `--flow-pps`, `--flow-bps` | Rate match conditions. |
| `--tcp`, `--tsport`, `--tdport`, `--urg`, `--ack`, `--rst`, `--psh`, `--syn`, `--fin`, `--ece`, `--cwr` | TCP match conditions. |
| `--udp`, `--usport`, `--udport`, `--icmp`, `--code`, `--type` | UDP and ICMP match conditions. |

### IPv4/IPv6 Source CIDR Denies (Mode 1)

Enabled by default via `#define ENABLE_IP_RANGE_DROP` in `src/common/config.h`. Stage 2 checks `map_range_drop` / `map_range_drop6` before allowlists, caches, shields, and outbound bypass—never add your management IP or `0.0.0.0/0` / `::/0`. Because Stage 7 `DROP` rules do not override outbound bypass replies and `map_block` is LRU-evictable under flood churn, use Mode 1 with `/32` or `/128` for mandatory, LRU-proof permanent single-IP denies.

```bash
sudo xdpfw-add -m 1 -d 203.0.113.0/24 -s
sudo xdpfw-add -m 1 -d 2001:db8::/32 -s
sudo xdpfw-add -m 1 -d 198.51.100.0/24 -e 3600
sudo xdpfw-del -m 1 -d 203.0.113.0/24 -s
sudo xdpfw-del -m 1 -d 2001:db8::/32 -s
```

Host bits are masked (`192.0.2.42/24` → `192.0.2.0/24`, `2001:db8::1/32` → `2001:db8::/32`). Static prefixes from config have no expiry (`0 = permanent`); temporary prefixes added with `-e / --expires` expire automatically in Stage 2, are swept by GC (both daemon GC and `xdpfw-del -m 3`), survive `SIGHUP` reloads (unless promoted to permanent or covered by a newly installed permanent parent prefix), and use userspace sparse LPM projection (`project_ranges()`): overlapping temporary children with deadlines `<=` an active ancestor's deadline are hidden from the physical LPM trie (still reserving logical capacity slots, so live physical map counts may be lower than logical counts) while retaining their independent deadlines in `/var/lib/xdpfw-state/<instance>/ranges` (`preserve_blocks = 2`) or a transient `/run` sidecar (`preserve_blocks = 0/1`, created while overlap exists or transiently during permanent-range update transactions).

In mode `0/1` without a sidecar, deleting a temporary range avoids walking LPM keys (an LPM lookup may hit an ancestor, so the original deadline is accepted only after exact deletion succeeds and a missing child never deletes its parent), and host/empty-map adds take a direct path only when the initial LPM lookup misses any existing prefix (falling back to full projection on `ENOSPC` and returning other write errors directly), while non-empty ordinary CIDR adds may still run full projection and mode `2` or hidden-child states use full transactions whenever temporary logical entries require modification (permanent-prefix hits still return early). When adding a permanent prefix via `xdpfw-add -m 1` hits `ENOSPC`, the CLI sweeps only expired temporary keys awaiting GC (zero coverage gap) and retries once. Static-range diffing and sparse projection share the same canonical network-byte-order sort (placing ancestors before descendants) and track the outermost active permanent ancestor in a linear pass; reload pre-checks (`prepare_static_ranges()`) reuse the logical snapshot to avoid an extra full LPM scan, static-range reloads under physical capacity pressure may reclaim expired temporary keys awaiting GC (included in delta rollback if policy publish fails), logical-snapshot reconciliation against live maps runs after a normal reload or complete rollback (not on pre-check failure or `RELOAD_INCOMPLETE`), and packets reaching Stage 2 range checks perform at most one range-drop LPM lookup per address family.

When shortening or deleting a temporary parent, still-valid children are restored before the parent is shortened or removed, and a `.pending` marker repairs interrupted updates. On startup restore (`preserve_blocks = 2`), the daemon validates the full snapshot first, coalesces duplicate canonical CIDRs keeping the longest valid deadline, projects visible prefixes into the LPM trie skipping entries already covered by a permanent prefix, and commits static-policy pruning back to an existing valid snapshot only after attachment succeeds. Both maps use `BPF_MAP_TYPE_LPM_TRIE` with `BPF_F_NO_PREALLOC` (each family map holds up to `MAX_IP_RANGES` entries, scaling with `MEM_TIER` from `16,384` to `131,072`; note that config loading shares a single `MAX_IP_RANGES` parse cap across combined inline `ip_drop_ranges` + `ip_drop_ranges_file` IPv4/IPv6 entries before map-sync deduplication; for hundreds of thousands of entries such as full-country GeoIP feeds, prefer `nftables` sets or `ipset` instead of inflating `MAX_IP_RANGES`).

### Manual GC (`-m 3`), Cache Eviction (`-m 4`) & Read-Only Inspection (`-m 5`)

```bash
# Mode 3: run GC across pinned maps (optionally pass --prefix-stats to rank top 10 IPv4 /24 & IPv6 /64 prefixes)
sudo xdpfw-del -m 3
sudo xdpfw-del -m 3 --prefix-stats

# Mode 4: evict a source IP's inbound shield and cached flows (IPv4 / IPv6)
sudo xdpfw-del -m 4 -d 198.51.100.10
sudo xdpfw-del -m 4 -v -d 2001:db8::5

# Mode 5: read-only dump of active bans (up to -n per family, default 50), ranges, and trusted prefixes
sudo xdpfw-del -m 5
sudo xdpfw-del -m 5 -n 20
```

Mode `3` runs GC across pinned ban, range-drop, shield, and flow maps; `-p` / `--prefix-stats` works in both mode `3` and mode `5`, ranking up to ten IPv4 `/24` networks (density `active / 256`) and, when `ENABLE_IPV6` is enabled, up to ten IPv6 `/64` prefixes (`Share` of sampled active IPv6 bans) across all active single-IP bans regardless of `-n`. Mode `5` is strictly read-only (no GC, no map writes, no writer lock) and requires no `bpftool`: traversal bounds follow live map capacity (supporting CLI and running loader builds on different memory tiers; if concurrent updates cause an abnormal traversal bound overrun during lockless reads, the dump aborts and asks to retry), listing active IPv4/IPv6 single-IP bans and physically active `map_range_drop*` CIDR entries (both sorted permanent-first then descending remaining time, with tied ranges ordered by network address and prefix length; excluding hidden logical children in `ranges`, capped at `-n` per family, default `50`), alongside `map_trusted_ip*` prefixes sorted by address and prefix length (zero-value exclusions shown as `(excluded)`, which exclude source trust without causing a DROP).

## F.A.Q.

### Error loading shared libraries (`libxdp.so.1: cannot open shared object file`)
When built with `LIBXDP_STATIC=0` (`--no-static`), install LibXDP/LibBPF system packages or run `make libxdp && sudo make libxdp_install && sudo ldconfig`.

### Error related to toolchain hardening (`A call to built-in function '__stack_chk_fail' is not supported`)
Pass `-fno-stack-protector` to Clang when building LibBPF and the firewall (see upstream issue [#38](https://github.com/gamemann/XDP-Firewall/issues/38)).

### Can XDP react to downstream firewalls or app rejections (NGINX 444, Fail2Ban, `iptables`/`nftables`/`ufw`, WAFs)?
XDP cannot read application verdicts directly, but when `sock_ops` is attached and scoring is enabled, two TCP lifecycle signals can escalate repeated downstream rejections into a later ban:

* **Passive empty / short-reply close (`ENABLE_ABUSE_EMPTY_CONN`)**: Scores passive closes with `bytes_received == 0` or `bytes_acked <= 16` by default (`+2`, 2s cooldown)—the signal produced by silent app closes (e.g. NGINX `return 444`) or TLS Alert rejections, though benign tiny probes can also match (see [callback details](architecture.md#sock_ops-callback-details)). Once at threshold, a later eligible packet triggers the ban, and only a new or extended ban requests an `[ABUSE]` event.
* **Incomplete handshake (`ENABLE_ABUSE_HALF_SYN`)**: With refund callbacks active, an eligible pure SYN to a listener matching `allow_time > 0` adds `+2` (3s cooldown); if a downstream firewall (e.g., `iptables`/`nftables`/Fail2Ban) DROP prevents the handshake from completing and refunding, repeated retries escalate to a ban (standard exemptions and thresholds still apply). External tools can also request immediate manual bans via `xdpfw-add -m 2`.

### Does the firewall track connections?
Outbound bypass and inbound checks consult local kernel sockets (`bpf_skc_lookup_tcp` / `bpf_sk_lookup_udp`), and BPF maps store expiring grants, bans and rate windows. It does not reconstruct connection state for forwarded/DNAT traffic.
