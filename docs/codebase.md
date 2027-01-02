> **English** | [简体中文](./zh-CN/codebase.md)

# Codebase & Module Architecture Guide

This developer guide maps every directory and file under [`src/`](../src/), explains how kernel BPF modules and userspace binaries depend on each other, and provides a quick reference for deciding where new features or fixes belong.

## Top-Level Architecture & Dependency Graph

The three BPF objects (`xdp_prog.o`, `xdp_trace.o`, `xdp_capture.o`) and four binaries (`xdpfw`, `xdpfw-add`, `xdpfw-del`, `xdpfw-trace`) share headers in `src/common/`. Only the daemon and rule CLIs use `src/loader/utils/`. The build also installs `xdpfw-cpu`, `xdpfw-report`, and `xdpfw-recovery`.

```text
[src/] Core Source
  ├── src/common/  (Single source of truth via all.h; shared by src/xdp/ and src/loader/)
  │     ├── config.h / config_check.h (compile-time toggles, port lists, thresholds & static asserts)
  │     ├── constants.h / int_types.h / types.h (global constants & shared BPF/userspace ABI structs)
  │     ├── reasons.h (XDP_REASON_TABLE verdict enums, layers & display strings)
  │     └── ip_policy.h / port_policy.h / tcp_policy.h / rate_limits.h (shared L3/L4 policy predicates)
  │
  ├── src/xdp/  (BPF data plane ──► build/xdp/xdp_prog.o; uses src/common/, layered bottom-up)
  │     ├── [Base]    maps.h (all BPF maps & .rodata.cfg)
  │     │     └──► helpers.h (local IP/generation/atomics; includes the 5 submodules below in order)
  │     │           ├── pps_rl.h / tuple.h (1s PPS RL buckets, socket lookup tuples)
  │     │           ├── block.h (bans, map_abuse, sock_ops scoring)
  │     │           ├── inbound.h (socket/SYN-cookie, allow cache, udp_id)
  │     │           └── outbound.h (host outbound socket lookup & shield helpers)
  │     ├── [Support] stats.{h,c} (per-CPU verdict counters)
  │     │             logging.{h,c} (256 KiB ringbuf events; uses maps.h/helpers.h)
  │     ├── [Policy]  rl.{h,c} (Fast Path B/C rate updates; uses maps.h/helpers.h)
  │     │             rule.{h,c} (Stage 7 rule matching loop; uses maps.h/logging.h)
  │     │             prefilter.h (Stages 0/2/4/5/6; uses maps.h/helpers.h/stats.h)
  │     │             stage7.h (unconn UDP limits & Stage 7 post-rule guards; uses maps.h/helpers.h/stats.h/rule.h)
  │     └── [Entry]   prog.c (aggregates above: SEC("xdp_prog") pipeline + SEC("sockops") + UDP cgroup hooks)
  │
  ├── src/trace/  (On-demand fentry/fexit latency profiler & packet capture; uses src/common/)
  │     ├── trace_types.h (16-bucket log2 histogram & ringbuf capture structs)
  │     ├── ip.h (capture address and CIDR matching)
  │     ├── display.h (captured header decoder, reason lookup & ASCII histogram renderer)
  │     ├── xdp_trace.bpf.c (fentry/fexit probes ──► build/xdp/xdp_trace.o & xdp_capture.o)
  │     └── prog.c (xdpfw-trace CLI ──► build/trace/xdpfw-trace)
  │
  └── src/loader/utils/  (Shared userspace utilities; uses src/common/; subset linked by CLI binaries)
        ├──► src/loader/prog.c    (xdpfw daemon)
        ├──► src/rule_add/        (xdpfw-add CLI)
        └──► src/rule_del/        (xdpfw-del CLI)

[tests/] Top-Level Test Suite (peer of src/; directly #includes or links src/ modules)
  ├── [BPF packet mocks]  packets_harness.h (#include <xdp/prog.c>)
  │     ├──► packets_prefilter.c (Stages 0–6 prefilters)
  │     ├──► packets_outbound.c  (outbound bypass & unconn UDP)
  │     └──► packets_abuse.c     (QUIC, WG, PORT_SCAN, map_abuse, sock_ops)
  ├── [Userspace & CLI]   userspace.c (links loader/utils/*.c)
  │                       cli.c (#include <rule_add/prog.c>), maps.c (#include <rule_del/prog.c>)
  │                       local_ips.c (#include <loader/prog.c>), service.c, blocks.c, pruning_rules.c, tcp_pruning.c
  ├── [Kernel / BPF run]  verifier.c (4 loop×LRU BPF objs), policy.c (BPF_PROG_TEST_RUN)
  └── [Variant runners]   check-variants.sh, check-audit.sh, check-policy-maps.sh, check-tcp-pruning.sh
```

> Legend: `├──` / `└──` indicates directory containment; `──►` indicates downstream dependency/consumption.

## 1. `src/common/` — Shared Kernel/Userspace Contract

Header-only definitions included by both Clang BPF (`-target bpf`) and userspace C builds via `common/all.h`:

| File | Responsibility |
|---|---|
| [`all.h`](../src/common/all.h) | Umbrella include (`config.h` [which includes `config_check.h`] → `constants.h` → `int_types.h` → `reasons.h` → `types.h`). |
| [`config.h`](../src/common/config.h) | **All compile-time feature flags, `MEM_TIER` sizing, `MAX_FILTERS`/`MAX_INTERFACES`/`MAX_IP_RANGES`, port lists, and default thresholds** (bilingual EN/ZH comments; runtime `CONFIG_DEFAULT_PATH` lives in `src/loader/utils/config.h`). |
| [`config_check.h`](../src/common/config_check.h) | Compile-time `_Static_assert` validation (`XDP_MAX_BLOCK_TIME`), feature dependency checks, derived macros (`ENABLE_SOCKOPS`, `IS_QUIC_UDP_PORT`, `IS_WG_UDP_PORT`), and QUIC/WG port conflict checks. |
| [`constants.h`](../src/common/constants.h) | Internal runtime constants (`MAX_BAN_GUARDS`, `BAN_GUARD_*`, `RL_WINDOW_BUSY`, `NANO_TO_SEC`). |
| [`int_types.h`](../src/common/int_types.h) | Fixed-width integer aliases (`u8`..`u64`, `s16`..`s64`, `be16`/`be32`/`be64`, `u128` for IPv6). |
| [`types.h`](../src/common/types.h) | **BPF/userspace shared ABI structs**: `filter_t`, `stats_t`, `filter_stats_t`, `filter_log_event_t`, `allow_key4_t`/`allow_key6_t`, `shield_value_t`, `abuse_state_t`, `port_scan_state_t`, `xdp_rodata_cfg_t`. |
| [`reasons.h`](../src/common/reasons.h) | Single X-macro table (`XDP_REASON_TABLE`) defining all verdict enums, top-level categories (`ALLOW`/`PASS`/`DROP`), 7 drop layers, and display strings. |
| [`ip_policy.h`](../src/common/ip_policy.h) | Shared Stage 1 IPv4 bogon predicate (`IPV4_STAGE1_BOGON`), IPv4 CIDR helpers (`ipv4_mask_be`, `is_ip_in_range`), and IPv6 prefix/mask helpers (`ipv6_mask_prefix`, `ipv6_mask64_be`, `ipv6_fill_mask`, `match_ip6_masked`). |
| [`port_policy.h`](../src/common/port_policy.h) | Shared Stage 5/6 static port lookup predicates (`is_tcp_junk_port`, `is_spoofed_syn_port`, `match_udp_amp_port`, `is_udp_junk_port`, `TCP_SYNACK_REFLECTION`). |
| [`tcp_policy.h`](../src/common/tcp_policy.h) | Shared Stage 5 TCP flag validity predicates (NULL/FIN/Xmas/SYN-combo/CWR checks). |
| [`rate_limits.h`](../src/common/rate_limits.h) | Shared rate-limit threshold comparisons (`rl_exceeds`) and `ALLOW_CACHE_MAX_*` soft-cap checks (`cache_flow_over_limit`, `cache_ip_over_limit`). |

## 2. `src/xdp/` — BPF Data Plane (`xdp_prog.o`)

Before changing a verdict, locate it in the [packet flow](packet_flow.md), then check all callers and loop bounds in the [reverse function index](hotspot_callchains.md).

`src/xdp/prog.c` is the sole BPF translation unit compiled into `xdp_prog.o`; `src/xdp/utils/*.c` are `#include`d directly by their matching headers (`helpers.h`, `logging.h`, `rl.h`, `rule.h`, `stats.h`), while `src/xdp/utils/*.h` hold `__always_inline` / `__noinline` helpers grouped by subsystem.

| File | Responsibility |
|---|---|
| [`prog.c`](../src/xdp/prog.c) | `xdp_prog_main` (0 → 1 → 3 → A/B → 2 → 4/5/6 → C → 7) and `xdpfw_sockops` (active TCP owners, passive refunds, close scoring, and shields); includes `udp_hooks.h`. |
| [`utils/udp_hooks.h`](../src/xdp/utils/udp_hooks.h) | UDP cgroup hooks: `xdpfw_udp_tx` (TX grants), plus `xdpfw_udp_new` and `xdpfw_udp_rx` in socket-identity mode (socket enrollment, passive peer bitmap, and cold enrollment). |
| [`utils/maps.h`](../src/xdp/utils/maps.h) | All BPF map declarations (`map_stats`, `map_block*`, `map_ban_guard*`, `map_filters`, `map_policy`, `map_filter_stats`, `map_passive_open`, `map_outbound_tcp_peer`, `map_udp_passive`, `map_service_ports`, `map_cache_caps`, `map_outbound_udp_peer`, `map_udp_egress_active`, `map_trusted_ip*`, `map_range_drop*`, `map_my_ip*`, `map_arp_enabled`/`map_ndp_enabled`, `map_sockops_active`, `map_abuse_cfg2`, `map_allow*`, `map_allow_ip*`, `map_udp_id*` [alias of `map_ip*_stats` in shared builds], `map_abuse*`, `map_port_scan*`, `map_filter_log`, `map_outbound_log*`, rate/SYN/ICMP maps; `map_*_global_rl` are BPF maps under `ENABLE_PERCPU_LRU` and static BSS globals in default shared builds) and `.rodata.cfg`. |
| [`utils/helpers.h`](../src/xdp/utils/helpers.h) & [`.c`](../src/xdp/utils/helpers.c) | Local IP checks (`.rodata.cfg` + overflow hash), `policy_generation()`, `allow_valid_gen()`, `revoke_udp_admission()`, acquire/release atomic wrappers, and umbrella includes for `pps_rl.h`..`outbound.h`. |
| [`utils/prefilter.h`](../src/xdp/utils/prefilter.h) | **Stages 0, 2, 4, 5, 6**: ARP filter, Stage 2 blocklist & LPM CIDR drop, ICMP/ICMPv6 RFC + embedded-header + NDP + trusted-source-exempt per-IP & dual-bucket global RL, TCP junk/flags/SYN-options/AccECN, UDP amp/junk/QUIC/WireGuard prefilters. |
| [`utils/stage7.h`](../src/xdp/utils/stage7.h) | **Unconnected outbound UDP soft cap & Stage 7 post-rule guards**: unconnected outbound UDP (`[unconn]`) optional per-flow soft cap (`handle_outbound_udp_unconn()`), per-IP-before-global SYN/QUIC/WG handshake rate limits, `sock_ops` pending ban drain, explicit `src_ip` empty-close refund, inbound TCP/UDP socket checks, `PORT_SCAN`, `HALF_SYN`, and orphan ACK budget (`map_allow` / shield minting helpers live in `inbound.h` and are invoked from `prog.c`). |
| [`utils/block.h`](../src/xdp/utils/block.h) | Non-blockable source guards, `is_trusted_src4/6()` (`map_trusted_ip*` auto-ban exemption), `map_ban_guard` mutex & `install_auto_block()`, O(1) `revoke_banned_peer()`, escalating ban duration & independent `ban_hist` updates, composite `map_abuse` scoring, and `sock_ops` refund/empty-close handlers. `ban_frame_len4/6`, `PACK_BAN_PACKET` and `pack_ban_*` encode shared ban event fields. |
| [`utils/inbound.h`](../src/xdp/utils/inbound.h) | `bpf_skc_lookup_tcp` + `bpf_tcp_check_syncookie()` classification, `allow_cache_check4/6()`, `allow_cache_insert4/6()`, monotonic `udp_id` binding, and `ALLOW_GENERATION_BUSY` TCP grant publishing. |
| [`utils/outbound.h`](../src/xdp/utils/outbound.h) | TCP ownership and socket state, UDP service ports or socket cookies, peer expiry checks and outbound shields. |
| [`utils/pps_rl.h`](../src/xdp/utils/pps_rl.h) | Reusable 1-second PPS LRU & global bucket primitives shared by SYN/QUIC/WG, ICMP, and orphan TCP ACK rate limiters. |
| [`utils/rl.h`](../src/xdp/utils/rl.h) & [`.c`](../src/xdp/utils/rl.c) | Fast Path B/C per-IP and per-flow PPS/BPS counter updates (`map_ip_stats`, `map_flow_stats`). |
| [`utils/rule.h`](../src/xdp/utils/rule.h) & [`.c`](../src/xdp/utils/rule.c) | Stage 7 dynamic rule matching engine (`bpf_for` / `bpf_loop` / bounded loop) evaluating IP/TCP/UDP/ICMP/rate fields against the active `map_filters` bank. `rule_ctx_t` groups result fields ahead of rates and packet pointers and picks a `u16`/`u32` bank offset from `MAX_FILTERS`; `RULE_IS_EXPLICIT_SRC_ALLOW` identifies rate-free explicit-source ALLOW short-circuit exemptions. |
| [`utils/stats.h`](../src/xdp/utils/stats.h) & [`.c`](../src/xdp/utils/stats.c) | Per-CPU `map_stats` reason counters (`drop_with_reason`, `pass_with_reason`). `count_filter_stat` in `stage7.h` updates `map_filter_stats`. `xdp_prog_main` in `prog.c` counts bytes and IP families. |
| [`utils/logging.h`](../src/xdp/utils/logging.h) & [`.c`](../src/xdp/utils/logging.c) | Ring-buffer (`map_filter_log`) event reservation, sampling, and submission. |
| [`utils/tuple.h`](../src/xdp/utils/tuple.h) | Helpers constructing `struct bpf_sock_tuple` for IPv4 and IPv6 kernel socket lookups. |

## 3. `src/loader/` — Main Daemon (`xdpfw`) & Shared Userspace Library

| File | Responsibility |
|---|---|
| [`prog.c`](../src/loader/prog.c) | `xdpfw` daemon entrypoint: CLI/config load, `--audit` / `--migrate-blocks` / `--cleanup-service` modes, local-IP validation, cgroup hooks and XDP attach/detach, `sd_notify`, SIGHUP/polling hot reload, adaptive ban GC loop, and graceful shutdown. |
| [`utils/config.h`](../src/loader/utils/config.h) & [`.c`](../src/loader/utils/config.c) | `libconfig` parser and atomic serializer (`mkstemp` → `fchown`/`fchmod` → `fsync` → `rename`), single `rule_fields[]` metadata table driving both `read_filter()` and `write_filter()`, defaults, and schema validation. |
| [`utils/audit.h`](../src/loader/utils/audit.h) & [`.c`](../src/loader/utils/audit.c) | 4-level configuration auditor (`xdpfw --audit`, reload, and `xdpfw-add`): dead-rule detection & pruning (shadowing, Stage 1/4/5/6 unreachability), Stage 2 `ip_drop_ranges` `/0`/local-IP/`ALLOW` conflict checks (`audit_drop_range()`), empty/all-disabled filter warnings, ICMP/PMTUD checks, and HTTP/3 Happy Eyeballs notice. |
| [`utils/xdp.h`](../src/loader/utils/xdp.h) & [`.c`](../src/loader/utils/xdp.c) | LibXDP/LibBPF object loading, DRV→SKB attach fallback, `.rodata.cfg` initialization, dual-bank `map_filters` staging & atomic `map_policy` flip, `publish_cli_filters()` two-phase CLI commit/rollback, `stage_trust()` / `finish_trust()` (`map_trusted_ip*` delta sync & rollback), `map_range_drop*` TTL/GC/lookup helpers (`sweep_range_drops()`, `range_drop_covered_by_permanent()`), daemon complete-IP sampling (`collect_block_batch_sample()` → `apply_auto_subnet_bans()` / `confirm_subnet()`) vs CLI prefix-stats sampling (`collect_blocks()`), `get_map_fd_pin()` ABI verification, manual ban/unblock, and peer history reset. |
| [`utils/blocks.h`](../src/loader/utils/blocks.h), [`.c`](../src/loader/utils/blocks.c) & [`ranges.h`](../src/loader/utils/ranges.h) | Persistent ban & temporary range snapshots (`preserve_blocks = 0/1/2`, `blocks` / `ranges`), userspace sparse LPM projection (`project_ranges()`) & transactional logical range store (`stage_range()` / `commit_ranges()` / `recover_ranges()` / `edit_pinned_range()`), `CLOCK_MONOTONIC_COARSE` ↔ `CLOCK_REALTIME` conversion, clock-rollback protection, and offline legacy snapshot migration. |
| [`utils/service.h`](../src/loader/utils/service.h) & [`.c`](../src/loader/utils/service.c) | FDSTORE peer recovery, `/run/xdpfw/$INVOCATION_ID` ownership tracking, `pin_maps_for_cli()` publish/unpin ordering (`map_policy` last-in / first-out), and `--cleanup-service` crash recovery. |
| [`utils/logging.h`](../src/loader/utils/logging.h) & [`.c`](../src/loader/utils/logging.c) | 64 KiB buffered file/stdout logger, 5s inode rotation recheck, `doing_stats` TTY coordination, and ringbuf event formatter (`[FILTER]`, `[OUTBOUND]`, `[ABUSE]`, `[PORT_SCAN]`, `[JUNK]`, etc.). |
| [`utils/stats.h`](../src/loader/utils/stats.h) & [`.c`](../src/loader/utils/stats.c) | Aggregates `map_stats` and `map_filter_stats`, formats `[STATS]`, suppresses idle output and writes `[ROLLUP]` deltas to `stats.log` using a separate baseline. |
| [`utils/helpers.h`](../src/loader/utils/helpers.h) & [`.c`](../src/loader/utils/helpers.c) | Cross-process `/run/xdpfw.lock` (`flock`), IP/CIDR/port-range parsers, string helpers, and `cont` signal handler. |
| [`utils/cli.h`](../src/loader/utils/cli.h) & [`.c`](../src/loader/utils/cli.c) | `xdpfw` daemon command-line argument parser. |

## 4. `src/rule_add/`, `src/rule_del/` & `src/trace/` — Live Management & Profiling CLIs

`xdpfw-add` and `xdpfw-del` link against `RULE_OBJS` (`src/loader/utils/{config,xdp,logging,helpers,audit}.o`, excluding `cli.o`, `stats.o`, and `service.o`) and compile `src/loader/utils/blocks.c` directly, sharing `/run/xdpfw.lock`, `config.c`, `audit.c`, and `xdp.c`. `xdpfw-trace` is standalone (`libbpf` + `src/common/` only):

| File | Responsibility |
|---|---|
| [`rule_add/prog.c`](../src/rule_add/prog.c) & [`utils/cli.{h,c}`](../src/rule_add/utils/cli.c) | `xdpfw-add`: live rule append/replace/`--insert-before` (mode 0, with `--ephemeral`, audit check, and `publish_cli_filters()`), permanent/temporary IPv4/IPv6 CIDR add (mode 1, with `-e`/`--expires` and `audit_drop_range()`), and manual source ban with history reset (mode 2). |
| [`rule_del/prog.c`](../src/rule_del/prog.c) & [`utils/cli.{h,c}`](../src/rule_del/utils/cli.c) | `xdpfw-del`: live rule delete (mode 0, with `--ephemeral` and `publish_cli_filters()`), permanent/temporary IPv4/IPv6 CIDR delete (mode 1), manual unblock with history reset (mode 2), manual GC + IPv4 `/24` & IPv6 `/64` prefix stats (mode 3), per-IP shield/flow cache eviction (mode 4), and read-only live ban/range/trusted dump (mode 5). |
| [`trace/xdp_trace.bpf.c`](../src/trace/xdp_trace.bpf.c), [`trace/prog.c`](../src/trace/prog.c), [`trace/ip.h`](../src/trace/ip.h), [`trace/display.h`](../src/trace/display.h) & [`trace/trace_types.h`](../src/trace/trace_types.h) | `xdpfw-trace` + `xdp_trace.o` / `xdp_capture.o`: on-demand `fentry`/`fexit` latency profiler and bounded reason-filtered packet header capture (`--drops`/`--reason`/`--tcp-peer`/`--ip`/`--hist`/`--btf`) attaching to live `xdp_prog_main`, reusing `map_stats->last_reason`, and detaching automatically on exit. |

## 5. `tests/` — Test Suite & `src/` Coupling Map

The `make test` targets use ASan and UBSan by default. Packet tests mock BPF helpers in userspace. The shell scripts have separate prerequisites and build steps. See [testing](testing.md).

| File | `src/` Target Tested | Responsibility |
|---|---|---|
| [`packets_harness.h`](../tests/packets_harness.h) | `#include <xdp/prog.c>` | Shared in-memory BPF map/helper/ringbuf/socket mock harness (`run()`, `lookup()`, `mock_time_ns`, `mock_sock`, `mock_block_updates`) reused by all packet tests. |
| [`packets_prefilter.c`](../tests/packets_prefilter.c) | via `packets_harness.h` | Stage 0–6 prefilter tests: ARP/NDP, Stage 1 bogons/frags/LAND, ICMP RFC + embedded headers + dual-bucket RL, TCP flags/MSS/modern opts/AccECN/TFO, UDP amp/junk, and `map_trusted_ip*` auto-ban exemption. |
| [`packets_outbound.c`](../tests/packets_outbound.c) | via `packets_harness.h` | TCP peer lifecycle and outbound ordering, UDP compatibility and socket identity, grant expiry, shields and optional unconnected flow limits. |
| [`packets_abuse.c`](../tests/packets_abuse.c) | via `packets_harness.h` | Stage 6 QUIC v1/v2 & WireGuard prefilters, isolated SYN vs QUIC/WG global handshake budgets & mixed per-source counting, cross-protocol `PORT_SCAN`, composite `map_abuse`, and `sock_ops` SYN/empty-close refunds & shield revocations. |
| [`userspace.c`](../tests/userspace.c) | links `loader/utils/{config,helpers,xdp,logging,audit,stats}.c` | Config parsing/saving (with `--wrap=strdup` OOM & `fsync` failure injection), 4-level audit & dead-rule pruning, log rotation/buffering, and `[STATS]` formatting. |
| [`cli.c`](../tests/cli.c) | `#include <rule_add/prog.c>` | `xdpfw-add` CLI regression tests (modes 0/1/2, `--insert-before`, `--ephemeral`, argument/time validation, manual ban guard/history reset). |
| [`maps.c`](../tests/maps.c) | `#include <rule_del/prog.c>` | `xdpfw-del` CLI & pinned map lifecycle (modes 0–5, manual unblock/GC/`/24` & `/64` prefix stats/eviction/read-only dump, ABI mismatch checks, and `apply_auto_subnet_bans()` guardrails, sorted candidate matching, complete-IP pre-write confirmation [duplicates, expiry, `2×` inbound-shield threshold, lookup errors], partial install failure, capacity exhaustion, and release-error regressions). |
| [`local_ips.c`](../tests/local_ips.c) | `#include <loader/prog.c>` + `audit/config/helpers/xdp.c` | Startup & reload local-IP checks in both `ENABLE_RODATA_MY_IP` and map-based modes (mocking `getifaddrs` and `log_msg`, exit `75` retry, reload rollback). |
| [`service.c`](../tests/service.c) | `#include <loader/utils/service.c>` | FDSTORE descriptor passing, `/run/xdpfw/$INVOCATION_ID` ownership records, `pin_maps_for_cli()` ordering, and `--cleanup-service` crash recovery. |
| [`blocks.c`](../tests/blocks.c) | `#include <loader/utils/blocks.c>` | Persistent ban & temporary range snapshots (`preserve_blocks`), sparse range projection (hidden child reveal, `.pending` crash recovery, permanent-ancestor pruning), dual-clock conversion, rollback protection, corrupt snapshot preservation, and `--migrate-blocks` legacy migration. |
| [`pruning_rules.c`](../tests/pruning_rules.c) & [`tcp_pruning.c`](../tests/tcp_pruning.c) | `#include <loader/utils/xdp.c>` / `packets_harness.h` | Targeted dead-rule compaction (`pruning_rules.c`) and TCP prefilter pruning verification (`tcp_pruning.c`, calling `compile_tcp_case`). |
| [`verifier.c`](../tests/verifier.c) & [`policy.c`](../tests/policy.c) | BPF objs / `#include <loader/prog.c>` + `<loader/utils/service.c>` | Privileged kernel verification: loads all 4 `bpf_for`/`bpf_loop` × `shared`/`percpu` BPF objects through the kernel verifier (`make check-verifier`) and runs `BPF_PROG_TEST_RUN` policy tests (including ALLOW/DROP log snapshots, network-order ports, original config indices, cache/ban times, cache/ban-hit suppression, and pre/post-pruning log parity). |
| [`check-*.sh`](../tests/) & [`check-*.py`](../tests/) / [`trace.c`](../tests/trace.c) | `Makefile`, `config.h`, `scripts/` & `trace/` | `check-variants.sh`, `check-audit.sh`, `check-policy-maps.sh`, `check-tcp-pruning.sh`, `check-bpf-cpu.py`, `check-observation.py`, and `trace.c` — automated multi-variant compilation, differential, observation/CPU-report, and trace helper tests. |

## 6. Other Repository Directories (`scripts/`, `other/`, `modules/`)

| Directory / Files | Responsibility |
|---|---|
| **[`scripts/`](../scripts/)** | Host preflight, monitoring, and build wrappers (documented in [`scripts/README.md`](../scripts/README.md)):<br>• `check-host.sh` — read-only host environment checker invoked by `make check-host`.<br>• `build.sh`, `install.sh`, `clean.sh`, `objdump.sh`, `libxdp_build.sh`, `libxdp_install.sh`, `libxdp_clean.sh` — convenience wrappers around `Makefile` targets (also called by root `install.sh`).<br>• `update-xdp-tools.sh` / `update-xdp-tools.bat` — cross-platform helper (invoked by `make check-xdp-tools` / `make update-xdp-tools`, or via `.bat` on Windows CMD/PowerShell) to check or update `modules/xdp-tools` and its nested `libbpf` submodule to the latest stable release tag without auto-committing.<br>• `bpf-stack.py` — rootless BPF stack-frame & deepest call-chain analyzer invoked by `make check-stack`.<br>• `reason_table.py` — single-source parser of `src/common/reasons.h` embedding path buckets and background-drop flags into standalone `xdpfw-cpu` / `xdpfw-report` via `make observation-tools`.<br>• `bpf-cpu.sh` — live runtime CPU, BPF-map memory, and attach-mode health report (`sudo make check-cpu`, installed to `/usr/local/bin/xdpfw-cpu`).<br>• `xdpfw-report.py` — offline Python stdlib summary tool for `/var/lib/xdpfw-state/*/stats.log` `[ROLLUP]` ledgers (installed to `/usr/local/bin/xdpfw-report`).<br>• `xdpfw-recovery.py` — offline Python stdlib analyzer for `/var/log/xdpfw.log` TCP/UDP drop-and-recovery and `[tcp-no-owner]`/`[udp-no-grant]` events (`.gz` supported; installed to `/usr/local/bin/xdpfw-recovery`). |
| **[`other/`](../other/)** | Deployment unit files copied by `make install`:<br>• `xdpfw.service` — `systemd` unit (`Type=notify`, `FileDescriptorStoreMax=4`, `FileDescriptorStorePreserve=yes`, `RuntimeDirectory=xdpfw`, `ExecStopPost=/usr/bin/xdpfw --cleanup-service`).<br>• `xdpfw.logrotate` — logrotate rule (`create 0640 root root`, paired with the daemon's 5s inode recheck). |
| **[`modules/`](../modules/)** | Git submodules for bundled dependencies (`xdp-tools` containing `libxdp` and `libbpf`, used when building with default `LIBXDP_STATIC=1`). |
| **[`.github/`](../.github/)** | GitHub Actions CI workflows (`workflows/build.yml`, `workflows/run.yml`) and repository metadata (`FUNDING.yml`). |

## 7. Where Should New Code Go?

| Change You Want to Make | Files to Touch |
|---|---|
| **Add a compile-time threshold or feature toggle** | `src/common/config.h` (definition + bilingual comment) → `src/common/config_check.h` (bounds/dependency asserts). |
| **Add a new XDP drop/pass reason** | `src/common/reasons.h` (`XDP_REASON_TABLE` — automatically wires `[STATS]` and `logging.c` display names) → `docs/observability.md` & `docs/zh-CN/observability.md`. |
| **Add a Stage 4/5/6 stateless protocol prefilter** | `src/common/config.h` & `config_check.h` → `src/xdp/utils/prefilter.h` (and `src/common/port_policy.h` or `tcp_policy.h` if `audit.c` must know about it) → `tests/packets_abuse.c` or `tests/packets_prefilter.c` → `Makefile` (`check-configs`). |
| **Change ban/scan/abuse scoring or `sock_ops` logic** | `src/xdp/utils/block.h` (scoring/ban/refund logic), `src/xdp/prog.c` (`xdpfw_sockops` dispatch), `src/xdp/utils/stage7.h` (pending ban drain / exemptions) → `tests/packets_abuse.c`. |
| **Add a new dynamic `xdpfw.conf` rule field** | `src/common/types.h` (`filter_t`) → `src/loader/utils/config.h` (`filter_rule_cfg_t`) → `src/loader/utils/config.c` (`rule_fields[]` handles read & write, plus `set_filter_defaults()`, `validate_filter()`, and `print_filter()`) → `src/loader/utils/xdp.c` (`stage_filters`) → `src/xdp/utils/rule.c` → `src/rule_add/` (`cli.{h,c}` + `SET_OPT`/`SET_STR` in `prog.c`). |
| **Add a new configuration audit warning/pruning check** | `src/loader/utils/audit.c` → `tests/userspace.c`. |
| **Add a new pinned BPF map** | `src/xdp/utils/maps.h` → `src/loader/utils/service.c` (`pins[]`, **before `"map_policy"`!**) → `src/loader/utils/xdp.c` (`get_map_fd_pin()` ABI check!). |
