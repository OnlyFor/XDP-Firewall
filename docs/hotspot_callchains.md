> **English** | [简体中文](./zh-CN/hotspot_callchains.md)

# Data plane functions, reverse call chains and loop bounds

Use [packet flow](packet_flow.md) to follow one verdict. Here, start at a shared callee and trace each caller back to [prog.c](../src/xdp/prog.c). For example, `install_auto_block ← ban_source4 ← block_src4_with_log ← abuse_ban4 ← abuse_drop` and `install_auto_block ← ban_source4 ← handle_filter_drop` share a writer but have different logging contracts.

There are **203 distinct function names** under [xdp](../src/xdp/) and [common](../src/common/). Count each direct call, macro-body call and `bpf_loop` callback reference once at its spelling, including mutually exclusive and disabled branches. Exclude comments, declarations, definitions, external helpers and macro expansion copies. Merge the two implementations of each acquire/release wrapper. “Hot” means at least three source references. Runtime frequency requires measurement.

| References | ≥3 | 2 | 1 | 0 |
|---|---:|---:|---:|---:|
| Functions | 47 | 69 | 74 | 13 |

Why the distribution looks like this:

* **`≥3` (shared primitives & unified exits)**: Cross-stage building blocks such as verdict accounting (`drop_with_reason`, `pass_with_reason`), auto-ban/abuse entrypoints (`block_src_with_log_ex`, `abuse_drop`), and rate/generation guards (`rl_exceeds`, `policy_generation`, `block_active`). Centralizing them keeps stats accounting, concurrency guards, and logging contracts consistent across every stage.
* **`2` (dual-stack or dual-path reuse)**: Protocol-agnostic cores shared by IPv4 and IPv6 wrappers (`install_auto_block`, `lookup_outbound_sk`, `check_cached_tuple`, `port_scan_strike_update`), plus helpers reused across a primary path and a secondary/deferred path (`scan_drop`, `should_log_outbound_flow`, `update_flow_stats`).
* **`1` (structural & BPF-verifier boundaries, not over-fragmentation)**: Falls into three intentional groups—per-stage pipeline units (`prefilter_*`, `check_allow_guards`, `handle_filter_drop`) for readability; `__noinline` BPF subprogram boundaries (`lookup_inbound_tcp6`, `abuse_score4/6`) that isolate local stack frames to stay within the 512-byte combined BPF stack limit and curb verifier state explosion; and IPv4/IPv6 family wrappers or `bpf_loop` callbacks (`scan_syn_option`).
* **`0` (not dead code)**: Functions invoked outside data-plane C calls—specifically the 5 kernel ELF entrypoints (`xdp_prog_main`, `xdpfw_sockops`, `xdpfw_udp_tx`, `xdpfw_udp_rx`, `xdpfw_udp_new`) and 8 shared `common/` helpers consumed by the userspace loader, stats formatter, or regression tests (`xdp_reason_get_meta`, `xdp_layer_name`, `ipv6_track_key`, `ipv6_mask_prefix`, `ipv6_fill_mask`, and 3 bitfield unpackers).

## Ban and scoring paths

[block.h](../src/xdp/utils/block.h) · [stage7.h](../src/xdp/utils/stage7.h) · [xdp.c](../src/loader/utils/xdp.c) · [blocks.c](../src/loader/utils/blocks.c)

On the **XDP data plane**, all automatic ban and abuse-scoring triggers converge on `block_src{4,6}_with_log` → `install_auto_block` and `emit_auto_ban_log`, whereas Stage 7 rule DROPs invoke `ban_source4/6` directly and log through `log_filter_msg`:

```text
[XDP data plane]
prefilter_tcp_junk → junk_block_src ─────┐
prefilter_udp_junk → udp_junk_block_src ┤
scan_drop                               ├→ block_src_with_log_ex ─┐
check_handshake_rl (SYN/QUIC/WG) ───────┘                         ↓
abuse_drop → abuse_score4/6 → positive score → abuse_ban4/6 → block_src{4,6}_with_log
                                                                ├→ is_non_blockable_src4/6 / is_trusted_src4/6 → NON_BLOCKABLE
                                                                ├→ ban_source4/6 → install_auto_block
                                                                └→ APPLIED → emit_auto_ban_log
handle_filter_drop → eligible rule ban → ban_source4/6 → install_auto_block
                   → optional rule log → log_filter_msg
```

On the **userspace control plane** (outside BPF verifier scope), both automatic `/24`/`/64` subnet escalation and full-transaction CLI temporary-range edits funnel into the shared `commit_ranges → apply_ranges → sync_range_maps` sparse-projection path (mode `0/1` direct fast paths without a sidecar bypass `stage_range` unless falling back on `ENOSPC`), backed by the four snapshot and recovery primitives below:

```text
[Userspace control plane: subnet escalation & range snapshot transactions (outside BPF verifier scope)]
prog.c IPv4/IPv6 GC → collect_block_batch_sample → apply_auto_subnet_bans
  ├── confirm_subnet          (pre-write map_block* verification)
  ├── stage_range             (per accepted candidate) ──────┐
  └── remove_covered_block    (post-commit map_block* sweep) │
                                                             │
CLI temp range (full tx) → edit_pinned_range → pinned_ranges │
  └→ recover_ranges → edit_range → load_ranges → stage_range ┤
                                                             ↓ (once per round / tx)
                                       commit_ranges → apply_ranges → sync_range_maps

Snapshot & recovery primitives:
  ├── load_ranges           → read_range_snapshot → scan_ranges → project_tx → project_ranges
  ├── restore_ranges        → load_ranges → sync_range_maps
  ├── recover_ranges        → load_ranges → apply_ranges → sync_range_maps
  └── prepare_static_ranges → recover_ranges → read_range_snapshot
                                ├── mode 0/1 without sidecar → return early
                                └── otherwise → (+ candidate static) → project_tx → mark_ranges
```

The six `abuse_drop` sites pass host-order ports. `weight_and_kind` packs weight in bits 0–15, XDP SYN kind in bit 16, `sock_ops` empty-close kind in bit 17, `ABUSE_IGNORE_SHIELD` (`BAN_IGNORE_SHIELD << 20`) in bit 20, and `ABUSE_IGNORE_INBOUND` (`BAN_IGNORE_INBOUND << 20`) in bit 23. `ABUSE_XDP_SCORE_MASK` retains the weight, SYN kind, and both shield flags while excluding the empty-close kind (passed directly by `sock_ops`). Both phases still reject non-blockable sources.

| Site | Weight | `is_syn` | `shield_mode` | When the helper returns 0 |
|---|---:|---:|---:|---|
| `prefilter.h` · `prefilter_tcp_junk` / `prefilter_udp_junk` | 3 | 0 | 1 (`IN`) | Keep original SYN option/data, QUIC or WG drop |
| `stage7.h` · `check_allow_guards` (pending ban) | 0 | 0 | 2 (`ALL`) | Mode 2 admits drain entry; retries still obey the saved threshold-reaching shield flags |
| `stage7.h` · `check_allow_guards` (orphan TCP) | 2 | 0 | 1 (`IN`) | Drop orphan as `DROP_TCP_NO_SOCK` |
| `stage7.h` · `check_allow_guards` (listening SYN) | 2 | 1 | 0 (`DEF`) | Continue with a listening SYN, no cache |

* **Bit-packed score & sliding expiry**: `abuse_strike_update` packs total (bits 0–15), pending SYN (16–31), pending empty (32–47), and the last positive event's ban flags (48–55; 56–63 reserved) into one 64-bit `tally`, updated via a single CAS alongside positive strikes. Refunds preserve the high flag bits (so `tally` need not be zero when total points hit 0), and saturated retries never overwrite saved flags. On an in-window positive strike still below threshold with less than half a window left, an independent CAS slides `expire` to `now + window / 2` (zero-weight drains, cooldown rejections, refunds, and saturated retries never open or slide it).
* **Shield refusal vs. `retry_left_ms`**: Depending on where a shield blocks the attempt:

| Shield refusal point | Return value | `retry_left_ms` already advanced? |
|---|---|---|
| `abuse_strike_update` entry check | `0` | No |
| `abuse_strike_update` saved-policy check | `0` | No |
| `block_src4/6_with_log` final recheck | `0` | Yes (newly acquired shield blocks the ban without rolling back backoff) |

* **Escalation history & IPv6 `/64` tracking**: Independent 32-bit `ban_hist` (bits 0–3 `next_level`, bits 4–31 absolute 10-minute `end_tick`) is read by `ban_escalate_compute` and written via 32-bit atomic exchange in `ban_escalate_commit` inside `block_src4/6_with_log`. With `ENABLE_IPV6_PREFIX64_TRACKING` on by default, `map_abuse6`, `map_port_scan6`, `map_syn_rl6`, and `map_icmp_rl6` key zero-copy on bytes `0..7` of `src_ip6` (`ipv6_track_key_t`, 0 B extra stack across all 8 verifier builds); commenting out the macro reverts all four maps to 16-byte `u128`.
* **Strike kinds, profiles & retries**: Kind 0 has no cooldown; kind 1 uses 3 s; kind 2 enters from `abuse_empty_conn_impl` (+2, 2 s cooldown, ignores shields; saturated closes can revoke inbound expiry and UDP ID again). `balanced` defaults to 10 points in 60 s and an 1800 s base ban (`get_abuse_cfg` reads `map_abuse_cfg2` with compile-time fallback). Failed XDP ban retries track window-relative `retry_left_ms` for at least 250 ms and less than 251 ms backoff (`DROP_ABUSE_STRIKE_FAILED`); applied or already-applied `ABUSE_STRIKE` bans atomically clear `tally` and zero `expire` when `ban_hist` is present (deleting the entry only when `ban_hist == 0`). Refunds reduce only the matching pending field and total (capped at 2 by default, 65535 for explicit source ALLOW empty refunds).

### Ban flags and log fields

`I` = `BAN_IGNORE_SHIELD` (both shields), `In` = `BAN_IGNORE_INBOUND` (ignores inbound only, respects active outbound shield), `R` = `BAN_REVOKE_ON_FAILURE`. `BAN_DEFAULT` honors either valid shield. `R` applies only to a failed block-map write while holding the guard.

| Path | Flags | Seconds | Logged `ip_pps` |
|---|---|---|---|
| TCP / UDP junk | In | `get_scanner_block_time` (UDP off by default) | 0 |
| `scan_drop` | In | `get_scanner_block_time` | `PORT_SCAN_STRIKES` (3) |
| `abuse_ban4/6` | In / I / `BAN_DEFAULT` | `get_abuse_cfg().block_time` | score |
| ICMP | `BAN_DEFAULT` | `ICMP_IP_BLOCK_TIME` (0) | `icmp_pps` |
| SYN / QUIC / WG 41–200 PPS | `BAN_DEFAULT` | 300 | `syn_pps` |
| SYN / QUIC / WG >200 PPS | I + R | 300 | `syn_pps` |
| `handle_filter_drop` | R | `rule->block_time` | `rule->ip_pps` |

* **Non-blockable & local addresses**: `is_non_blockable_src4` covers `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, and first byte ≥224; IPv6 covers `::/8` (first byte `0`) and `fc00::/6` (first byte `≥0xfc`). Each also checks local addresses when its ARP/NDP filter is compiled (`is_my_ip4/6` checks up to four addresses in `.rodata` by default and falls back to `map_my_ip`/`map_my_ip6` on overflow; runtime filter switches control destination checks separately).
* **Trusted sources (`is_trusted_src4/6`)**: Consults read-only `map_trusted_ip` / `map_trusted_ip6` LPM tries (populated from active explicit `src_ip`/`src_ip6` ALLOW rules without positive rate thresholds, skipping dead rules and respecting earlier unconditional source DROP overrides). Checked before Stage 4 per-IP and global ICMP rate-limit buckets (`prefilter_icmp4/6`, skipping both without consuming budget), at strike/empty-close entry (`abuse_score4/6`, `abuse_empty_conn_impl`, `port_scan_strike4/6`), in `block_src{4,6}_with_log`, and on generic dynamic DROPs (`handle_filter_drop` when `!rule->has_src_ip`), while preserving explicit source DROP decisions.

The scan counter shares destination-port history across TCP and UDP, remembers only the last two credited ports, and defaults to three strikes within 600 s. Both qualifying DROP rules and missing-listener checks call `scan_drop` across all ports. A successful ban, `BLOCK_NON_BLOCKABLE`, or `BLOCK_SHIELDED` clears scan state, while failed or backed-off scans emit their own drop reason (junk paths always retain their original reason regardless of ban outcome); once saturated, even a remembered port can retry after backoff.

`install_auto_block` acquires a per-source guard (`map_ban_guard*`): manual or GC ownership stops retries immediately, whereas another XDP owner may already have published sufficient coverage. Under the guard, permanent or sufficiently long bans remain untouched, and a successful insert or extension revokes both shields and UDP admission. `record_ban_result` tracks applied, busy, full, and other errors (retaining `cancelled` as a zero-valued compatibility counter), while already-applied returns skip both this counter and automatic ban events.

## Cache, tuples and generations

`block_src_with_log_ex` and `abuse_drop` share `ban_frame_len4/6` and `PACK_BAN_PACKET`, plus `pack_ban_addrs4` for IPv4. The general path and `abuse_ban4/6` use `pack_ban_reason4/6` for the reason and duration. IPv6 callers clamp seconds with `BAN_SEC24` first. Scan, abuse and unconnected UDP use `BLOCK_RESULT_IS_APPLIED` for new, extended or already sufficient bans. Only new or extended bans trigger automatic logging.

`pack_ports_proto` packs only the low 40 bits (source port at bit 0, destination port at bit 16, protocol at bit 32): socket and cache keys use network-order ports, while ban paths pack host-order ports with length at bit 40 and flags at bit 56, and IPv6 packs seconds, reason, and PPS into 24/8/32 bits with saturation. When initializing keys, `init_sock_tuple4/6` fills only the selected address family, whereas `init_allow_key4/6` zeroes the full struct before populating it.

Before Stage 2, `xdp_prog_eval` packs the ports, protocol, port flag and lookup result into `u64 l4_meta`. Fast Path C adds the handshake marker after prefiltering. Keeping a single scalar across helper calls limits spills. Only the lookup bits are copied to the corresponding flags on sampled rule drops with `block_time = 0`.

| Bits | Field | Meaning |
|---|---|---|
| 0–15 | `src_port` | Network-order source port |
| 16–31 | `dst_port` | Network-order destination port |
| 32–39 | `protocol` | L4 protocol |
| 40–47 | `handshake_proto` | Pure SYN (independent of `ENABLE_TCP_JUNK_FILTER`), QUIC Initial / WG Type 1 (`ENABLE_UDP_JUNK_FILTER` + `ENABLE_QUIC_PREFILTER`/`ENABLE_WG_PREFILTER`), or `0` |
| 48 | `has_l4_ports` | Whether valid L4 ports were parsed |
| 49–50 | `sock_state` | Stage 7.5B reuses `0` unknown, `1` no socket, `2` UDP socket without grant, `3` TCP owner missing (requires inbound lookup) |
| 51 | `L4_META_OVER_RATE` | Compile-time `ALLOW_CACHE_MAX_*` flow or IP soft limit exceeded (governs shield / SYN policy) |
| 52 | `L4_META_IP_OVER_RATE` | Compile-time `ALLOW_CACHE_MAX_IP_*` limit exceeded (revokes inbound shield unless explicit source ALLOW) |
| 53 | `L4_META_SKIP_CACHE` | Compile-time soft limit exceeded (`>`) or dynamic `map_cache_caps` threshold reached (`>=`) (evicts and skips tuple caching) |
| 54–63 | — | Unused |

| `cache_request` mode (starting at bit 40) | Caller | Live current-generation tuple |
|---|---|---|
| `ALLOW_CACHE_LOOKUP` | Fast Path C | UDP requires equal nonzero ID, mismatch retains tuple. TCP requires matching live inbound grant, mismatch deletes. |
| `ALLOW_CACHE_OVER_RATE` | Fast Path C | Delete and miss |
| `ALLOW_CACHE_NEW_SYN` | `retire_syn_allow_cache` | Delete and miss, UDP ID zero |

`policy_generation` selects the active rule bank, detects generation flips after scanning, and gates cache insertion, while three additional reads validate inbound shields, cached tuples, and grant replacement before claiming `ALLOW_GENERATION_BUSY`. For validation, `allow_valid_gen` requires a matching generation and an expiry strictly after `now`, whereas outbound expiry stands alone. Beyond Stage 2, `block_active` also rechecks outbound writes, TCP grant issuance, and UDP binding—removing the peer shield entry or attempting to undo a newly allocated UDP ID if a concurrent ban is found (the final tuple write runs separately and can still fail on its own). The seventh `policy_generation` site selects the service bank for compatibility UDP lookup.

## Rate windows and accounting

* **Per-flow & per-IP windows**: `rl_exceeds` checks either enabled dimension with strict `>`; BPS fields count bytes per 1-second window. `rl_window_elapsed` uses signed comparison so a busy deadline skips saturation shortcuts; `pps_rl_bump` reuses the window without bytes.
* **Global buckets & boundary rules**: Global buckets cover handshakes (separate 1,500 PPS TCP SYN and 500 PPS UDP handshake [QUIC Initial / WG Type 1] buckets per address family; per-source handshake limits remain shared), ICMP echo/error (200 each per address family), and orphan ACKs (100). Per-source LRUs separate address families and handshake vs ICMP traffic. Rate windows roll only after the deadline (during shared rollover, a busy observer counts the packet but judges against 1 packet and its length; saturated global buckets may skip increments). Scan, abuse, and ban windows include their deadline (`0` = permanent), while tuples and shields require a strictly future expiry.

| `log_filter_msg` | `filter_id` | Flags / time | Sampling |
|---|---|---|---|
| A | `-XDP_REASON_ALLOW_OUTBOUND` | 0 / 0 | TCP_NEW 1 s per tuple, connected UDP sliding 60 s |
| B | `-XDP_REASON_ALLOW_OUTBOUND` | OUTBOUND_UNCONN / 0 | Local endpoint 1 s, real peer in event |
| DROP | `config_idx` | RULE_SNAPSHOT + optional lookup bits (`block_time = 0`) or BLOCK_SHIELDED/FAILED/SKIPPED / `block_time` | Applied direct, already applied silent, otherwise 1 s per rule with separate failure slot |
| ALLOW | `config_idx` | RULE_SNAPSHOT + RULE_ALLOW / `cached ? allow_time : 0` | Cached TCP direct, otherwise 1 s per rule in NORMAL or PASS_ONLY |

Automatic ban events use `emit_auto_ban_log`, negative reason IDs and IP-derived frame lengths (IPv4 total +14 or IPv6 payload +54, capped at 65535). Both writers count ring buffer reservation failures. `pass_with_reason` and `drop_with_reason` call `inc_pkt_stats`. Stage 2 counts conditionally, `scan_drop` counts its own verdict and `abuse_drop` increments `stats->cnt` directly when available. Rule totals and outer byte/family totals are separate.

## Loop bounds and verifier considerations

There are 12 loop sites under `src/xdp/`. With other defaults, preprocessing selects nine in compatibility mode and ten in UDP identity mode, including one of three rule loops. Check the compiled object on the target kernel.

| Source | Bound | Strategy |
|---|---|---|
| `prog.c` · `xdp_prog_eval` | `MAX_FILTERS` (1000) | `USE_BPF_FOR` → `bpf_for`, else `USE_NEW_LOOP` → `bpf_loop`, else `for` + `unroll 30` |
| `udp_hooks.h` · `udp_rx_bit` | 4 | XOR remote address words (`ENABLE_UDP_SOCKET_ID` only) |
| `prefilter.h` · `tcp_inspect_syn_options` | 40 | `bpf_loop` → `scan_syn_option` |
| `block.h` · `install_auto_block` | `BAN_GUARD_RETRIES` (8) | `unroll(disable)` |
| `block.h` · `abuse_strike_update`, `stage7.h` · `port_scan_strike_update` | 2 | `unroll` (CAS) |
| `block.h` · `abuse_refund_syn_impl` / `abuse_refund_empty` | 4 | `unroll` (CAS) |
| `helpers.h` · `is_my_ip4` / `is_my_ip6` | `RODATA_MAX_MY_IPS` / `RODATA_MAX_MY_IP6S` (4) | `unroll` |

Bounded CAS attempts can finish without updating under contention. The two `xdp_store_rel_u64` sites publish a grant generation and a shared window deadline; [helpers.h](../src/xdp/utils/helpers.h) selects native acquire/release or volatile read + barrier and atomic exchange.

#### Compiler barriers (`barrier_var`) and live-range control

The 20 `barrier_var()` source sites under `src/xdp/` include 13 in `prog.c` (six `l4_meta`, one `rule.bank`, six header pointers), two in `prefilter.h` and five in `block.h`. The table lists scalar sites including mutually exclusive builds. These compiler barriers provide no CPU ordering or atomicity and add no per-rule work.

| Site | Variable | Purpose |
|---|---|---|
| Before Stage 2 (`ENABLE_FILTERS`) | `l4_meta` | Keeps the ports and lookup result packed across inbound prefilters |
| Fast Path C (`ENABLE_FILTERS`) | `l4_meta` | Packs the handshake marker before rates and cache checks |
| Before `bpf_for` (`USE_BPF_FOR` only) | `rule.bank` | Materializes the active bank offset before entering the iterator, simplifying loop-entry verifier states |
| Before `bpf_loop` (`USE_NEW_LOOP && !USE_BPF_FOR`) | `l4_meta` | Prevents unpacked L4 fields from staying live across the `bpf_loop` callback |
| After `bpf_loop` pointer reloads (`USE_NEW_LOOP && !USE_BPF_FOR`) | `l4_meta` | Re-extracts `src_port`, `dst_port`, `protocol`, and `has_l4_ports` needed by post-loop verdict paths |
| After matched DROP early return (`ENABLE_FILTERS`) | `l4_meta` | Re-extracts L4 metadata (including `handshake_proto`) for `check_allow_guards()` after the rule loop |
| Inside ALLOW log branch (`ENABLE_FILTER_LOGGING`) | `l4_meta` | Re-extracts `src_port`, `dst_port`, and `protocol` only after ALLOW log eligibility passes, shortening live ranges for `log_filter_msg()` |

### BPF constraints, `__noinline` / `__always_inline` layout & kernel/userspace split

Understanding why the data plane is structured this way starts with five hard Linux BPF verifier constraints:

1. **512-byte combined stack limit**: The deepest call chain must stay within the kernel's 512-byte stack limit. Raw per-function frame sizes alone do not determine peak stack—inlining, register spills, call nesting, and kernel stack accounting all affect the total, so the target kernel verifier's reported peak stack is always authoritative.
2. **Verifier complexity & global `__noinline` subprograms**: Global `__noinline` subprograms whose parameters are scalars or fixed-size pointers can be verified independently instead of re-explored across every caller branch state; this project guards nullable pointers at entry while keeping packet-dependent helpers such as `tcp_inspect_syn_options` `static`. Actual savings vary by kernel and compiler, so measure `verified_insns` per build variant.
3. **5-register call ABI (`r1`–`r5`)**: BPF-to-BPF `__noinline` calls accept at most five register-sized arguments; extra scalar fields must be bit-packed (`PACK_BAN_PACKET`, `pack_ban_reason4/6`) or passed via a struct pointer.
4. **Packet bounds & bounded loops**: Every packet read requires a verifier-provable `data`/`data_end` check, and range knowledge on packet pointers does not propagate cleanly across `__noinline` boundaries; every loop must have a statically provable upper bound (`bpf_for`, `bpf_loop`, or small `#pragma unroll`).
5. **No heap allocation or syscalls**: BPF cannot `malloc`, read `/proc`, or sort arbitrary lists; all persistent state lives in pre-declared maps (with policy maps locked read-only to BPF via `BPF_F_RDONLY_PROG`).

#### Eleven null guards in global BPF subprograms

Global `__noinline` helpers with suitable signatures can be checked independently using the BPF object’s BTF (`-g`), reducing repeated analysis across caller states. The function prototypes come from object BTF, separate from the host’s `/sys/kernel/btf/vmlinux`. This project keeps `tcp_inspect_syn_options` and `pps_rl_lru_check` static because they depend on packet bounds or generic `void *` arguments. Disabling either `ENABLE_FILTERS` or `ENABLE_FILTER_LOGGING` makes both `block_src4_with_log` and `block_src6_with_log` static to accommodate compiler elimination of unused arguments.

Current call sites always pass non-null stack addresses, but during independent verification the verifier treats these fixed-size pointers as `PTR_TO_MEM_OR_NULL`. The table below describes only the entry early-return behavior (it does not roll back earlier state changes, and the return values are internal signals rather than packet verdicts):

| Subprogram | Any null argument | Return | Caller behavior |
|---|---|---|---|
| [`check_ip6_range_drop`](../src/xdp/utils/helpers.c) | `src_ip6` | `0` | Optional (`ENABLE_IP_RANGE_DROP` + `ENABLE_IPV6`): skips IPv6 CIDR range lookup (`map_range_drop6`, permanent & temporary); packet continues past Stage 2. |
| [`lookup_outbound_sk6`](../src/xdp/utils/outbound.h) | `saddr`, `daddr` | `OUTBOUND_MATCH_NONE` | Skip outbound lookup and resume inbound checks. |
| [`is_non_blockable_src6`](../src/xdp/utils/block.h) | `src_ip6` | `1` | Fail-safe non-blockable classification; callers skip banning, scoring, or `sock_ops` scoring and shield updates. |
| [`is_trusted_src6`](../src/xdp/utils/block.h) | `src_ip6` | `0` | Treats null as untrusted; callers proceed with normal ICMP RL, strike, or generic DROP handling (`block_src6_with_log` uses `is_trusted_src6_inline` inside its own stack frame). |
| [`block_src6_with_log`](../src/xdp/utils/block.h) | `src_ip6`, `dst_ip6` | `BLOCK_FAILED` | No write, success event or `record_ban_result()` call. Existing callers still drop the packet. The caller selects the reason. |
| [`abuse_score6`](../src/xdp/utils/block.h) | `src_ip6` | `0` | No score update or escalation. The caller keeps its own decision. |
| [`abuse_ban6`](../src/xdp/utils/block.h) | `src_ip6`, `dst_ip6` | `-1` | Skips `abuse_ban_finish()`. Earlier scoring remains. `abuse_drop()` counts `ABUSE_STRIKE_FAILED` if stats exist and returns 1. The outer caller returns `XDP_DROP`. |
| [`port_scan_strike6`](../src/xdp/utils/stage7.h) | `src_ip6` | `0` | No strike or scan ban. `scan_drop()` returns 0. A matched DROP still drops, while the guard path continues. |
| [`allow_cache_check6`](../src/xdp/utils/inbound.h) | `src_ip6`, `dst_ip6` | `0` | Fast Path C proceeds to rule scanning without a hit or eviction. In `ALLOW_CACHE_NEW_SYN` mode, `retire_syn_allow_cache()` ignores the return and the old tuple remains untouched. |
| [`allow_cache_insert4`](../src/xdp/utils/inbound.h) | `entry` | `0` | Skips `insert_cached_tuple()` before grant or ID preparation. PASS stands. Any emitted ALLOW log reports zero cache time. |
| [`allow_cache_insert6`](../src/xdp/utils/inbound.h) | `src_ip6`, `dst_ip6`, `entry` | `0` | Same as IPv4 for any missing argument listed here. No tuple write or grant update. |

See the [testing guide](testing.md) to compare verifier work, loaded instructions, JIT size and peak stack before and after the change.

#### When to use `__always_inline` vs `__noinline` for new functions

| Category | Attribute | Representative functions | Design rule for new code |
|---|---|---|---|
| **Hot-path pipeline, packet parsing & tiny helpers** | `__always_inline` | `xdp_prog_eval`, `prefilter_*` (except `prefilter_ndp`), `check_allow_guards`, `process_rule`, `is_trusted_src4`, `is_trusted_src6_inline`, `block_active`, `rl_exceeds` | Use when a helper runs per packet, touches packet pointers (`data`/`data_end`), benefits from `.rodata.cfg` constant folding, or uses ≤16 B of stack, avoiding frame alignment and call overhead |
| **Large temporary keys / contexts** | `__noinline` (global where scalar/fixed-ptr) | `allow_cache_check4/6`, `allow_cache_insert4/6`, `lookup_outbound_sk4/6` (global); `prefilter_ndp`, `lookup_inbound_tcp4/6`, `has_inbound_udp_sock4/6`, `outbound_log_cache_check4/6`, `tcp_inspect_syn_options`, `lru_insert_rate_entry` (`static`) | Use when a helper constructs large stack structs (`bpf_sock_tuple` 36 B, `allow_key6_t` 64–88 B frames) or handles cold map insertion so `xdp_prog_main` does not absorb their stack; omit `static` when arguments are scalars/fixed-size pointers (with null guards) so the verifier checks it once |
| **Multi-site slow paths** | global `__noinline` / `static __noinline` | `block_src4/6_with_log` (global when `ENABLE_FILTERS && ENABLE_FILTER_LOGGING`, otherwise `static`), `abuse_score4/6`, `abuse_ban4/6`, `port_scan_strike4/6` (global); `outbound_allow_ip_touch4/6` (`static`) | Use when a slow path is called from multiple sites (avoiding instruction/stack duplication); keep parameters ≤5 via bit-packing or pointers, and prefer global `__noinline` for scalar/fixed-pointer signatures to cap verifier instruction growth |
| **Asymmetric family & leaf lookup tables** | `__noinline` (leaf) | `*_global_rl_check` (0 B), `is_non_blockable_src6` (16 B), `check_ip6_range_drop` / `is_trusted_src6` (20 B) (global); `PORT_LOOKUP` (0 B), `ban_escalate_commit` (0 B), `ban_escalate_compute` (4 B), `pps_rl_lru_check` (16–24 B) (`static`) | Use for leaf helpers that share unrolled IPv6, escalation, or port/RL logic at near-zero stack cost—never assume splitting always shrinks stack (`is_non_blockable_src4` stays `__always_inline` because splitting IPv4 increases peak stack on Clang 19) |

**Measured stack example (`BPF_CPU=v4`, Linux 6.18, Clang 19, `MEM_TIER=1g`)** — Exact frame sizes depend on the compiler, kernel, and build options; use the [testing guide](testing.md) to measure your own deployment object.

For `bpf_for` + Shared with UDP identity, raw offsets and verifier depths differ due to alignment.
* `xdp_prog_main` — main frame / peak **296 / 416 B**
* `xdpfw_sockops` — main frame / peak **80 / 112 B**
* `xdpfw_udp_tx` — **64 / 64 B**, `xdpfw_udp_rx` — **80 / 80 B**, `xdpfw_udp_new` — **8 / 16 B**

| Loop & counter mode | `v3` `main_frame` | `v3` peak stack | `v4` `main_frame` | `v4` peak stack |
|---|---:|---:|---:|---:|
| `bpf_for` / Shared | 296 B | 416 B | 296 B | 416 B |
| `bpf_for` / Per-CPU | 296 B | 416 B | 312 B | 432 B |
| `bpf_loop` / Shared | 344 B | 432 B | 344 B | 432 B |
| `bpf_loop` / Per-CPU | 352 B | 448 B | 344 B | 432 B |

Both UDP modes gave the same XDP depths. With `bpf_loop` + Per-CPU, `v3` leaves 64 B and `v4` leaves 80 B of headroom.

When adding new data-plane code, avoid adding large stack locals to `xdp_prog_main` or nesting new `__noinline` calls under `block_src6_with_log`, and always re-verify with `sudo make check-verifier` on the target kernel.

#### Kernel data plane vs userspace control plane split

Userspace parses configuration and prepares policy tables. BPF parses packets, reads policy and updates runtime state.

* **Kernel BPF (`src/xdp/`)**: Packet bounds checks, stateless L2–L4 prefilters, kernel socket lookups, lock-free reads of `BPF_F_RDONLY_PROG` policy maps (`map_filters`, `map_policy`, `map_cache_caps`, `map_trusted_ip*`, `map_range_drop*`, `map_abuse_cfg2`, `map_sockops_active`, `map_udp_egress_active`, `map_service_ports`, `map_arp_enabled`, `map_ndp_enabled`, `map_my_ip*`, `.rodata.cfg`), per-CPU stats, atomic 1-second rate windows, and slow-path auto-ban / cache / ringbuf writes.
* **Userspace loader & CLIs (`src/loader/`, `src/rule_add/`, `src/rule_del/`)**: `libconfig` parsing & atomic config saves, 4-level auditing (`audit.c`), cgroup probes, FDSTORE and `SOCK_DIAG` peer recovery, dead-rule pruning, offline dual-bank filter compilation & atomic generation flip, `map_trusted_ip*` / `map_range_drop*` / `map_my_ip*` reconciliation, adaptive ban GC + automatic IPv4 `/24` & IPv6 `/64` escalation (`apply_auto_subnet_bans` / `stage_range` / `commit_ranges` / `remove_covered_block`), and sparse-projected persistent ban/range snapshots.

## Complete data-plane reverse index (`src/xdp/` & `src/common/`)

Definition links locate each function. Uppercase callers are macros, including `PACK_BAN_PACKET` in `block.h`. `sockops_handle_peer` handles merged IPv4/mapped-IPv4 and native IPv6 peers (two call sites). Its two references to each close helper are alternative builds.

### ≥3 references

| Function | Definition | Sites | Callers |
|---|---|---:|---|
| `rl_exceeds` | [rate_limits.h](../src/common/rate_limits.h) | 3 | `cache_flow_over_limit`<br>`cache_ip_over_limit`<br>`handle_outbound_udp_unconn` |
| `tcp_is_pure_syn` | [tcp_policy.h](../src/common/tcp_policy.h) | 3 | `xdp_prog_eval`<br>`classify_inbound_tcp`<br>`prefilter_tcp_junk` |
| `ban_in_force` | [types.h](../src/common/types.h) | 4 | `block_active`<br>`install_auto_block`<br>`check_ip_range_drop`<br>`check_ip6_range_drop` |
| `block_active` | [block.h](../src/xdp/utils/block.h) | 4 | `bind_udp_admission`<br>`insert_cached_tuple`<br>`touch_outbound_shield`<br>`prefilter_block_map` |
| `record_ban_result` | [block.h](../src/xdp/utils/block.h) | 3 | `install_auto_block` (×3) |
| `is_non_blockable_src4` | [block.h](../src/xdp/utils/block.h) | 6 | `sockops_handle_peer` (×2)<br>`block_src4_with_log`<br>`abuse_score4`<br>`scan_drop`<br>`handle_filter_drop` |
| `is_non_blockable_src6` | [block.h](../src/xdp/utils/block.h) | 5 | `sockops_handle_peer`<br>`block_src6_with_log`<br>`abuse_score6`<br>`scan_drop`<br>`handle_filter_drop` |
| `is_trusted_src4` | [block.h](../src/xdp/utils/block.h) | 6 | `prefilter_icmp4`<br>`block_src4_with_log`<br>`abuse_score4`<br>`abuse_empty_conn_impl`<br>`port_scan_strike4`<br>`handle_filter_drop` |
| `is_trusted_src6` | [block.h](../src/xdp/utils/block.h) | 5 | `prefilter_icmp6`<br>`abuse_score6`<br>`abuse_empty_conn_impl`<br>`port_scan_strike6`<br>`handle_filter_drop` |
| `block_src_with_log_ex` | [block.h](../src/xdp/utils/block.h) | 6 | `junk_block_src`<br>`udp_junk_block_src`<br>`prefilter_icmp4`<br>`prefilter_icmp6`<br>`scan_drop`<br>`check_handshake_rl` |
| `get_scanner_block_time` | [block.h](../src/xdp/utils/block.h) | 3 | `junk_block_src`<br>`udp_junk_block_src`<br>`scan_drop` |
| `junk_block_src` | [block.h](../src/xdp/utils/block.h) | 8 | `prefilter_tcp_junk` (×8) |
| `udp_junk_block_src` | [block.h](../src/xdp/utils/block.h) | 3 | `prefilter_udp_junk` (×3) |
| `get_abuse_cfg` | [block.h](../src/xdp/utils/block.h) | 4 | `abuse_strike_update`<br>`abuse_ban4`<br>`abuse_ban6`<br>`abuse_pending_ban` |
| `abuse_strike_update` | [block.h](../src/xdp/utils/block.h) | 3 | `abuse_score4`<br>`abuse_score6`<br>`abuse_empty_conn_impl` |
| `abuse_refund_empty` | [block.h](../src/xdp/utils/block.h) | 3 | `abuse_empty_conn_impl`<br>`check_allow_guards` (×2) |
| `abuse_drop` | [block.h](../src/xdp/utils/block.h) | 6 | `prefilter_tcp_junk`<br>`prefilter_udp_junk` (×2)<br>`check_allow_guards` (×3) |
| `is_my_ip4` | [helpers.h](../src/xdp/utils/helpers.h) | 4 | `xdp_prog_eval`<br>`is_non_blockable_src4`<br>`prefilter_arp` (×2) |
| `is_ndp_filter_enabled` | [helpers.h](../src/xdp/utils/helpers.h) | 3 | `xdp_prog_eval`<br>`prefilter_ndp`<br>`prefilter_icmp6` |
| `is_my_ip6` | [helpers.h](../src/xdp/utils/helpers.h) | 4 | `xdp_prog_eval`<br>`is_non_blockable_src6`<br>`prefilter_ndp`<br>`prefilter_icmp6` |
| `policy_generation` | [helpers.h](../src/xdp/utils/helpers.h) | 7 | `xdp_prog_eval` (×3)<br>`allow_valid`<br>`check_cached_tuple`<br>`touch_inbound_shield`<br>`is_service_port` |
| `allow_valid_gen` | [helpers.h](../src/xdp/utils/helpers.h) | 3 | `allow_valid`<br>`tcp_grant_matches_gen`<br>`check_cached_tuple` |
| `outbound_shield_valid` | [helpers.h](../src/xdp/utils/helpers.h) | 5 | `is_peer_ban_shielded`<br>`abuse_shield_overrides`<br>`shield_valid`<br>`has_outbound_ip_shield` (×2) |
| `shield_valid` | [helpers.h](../src/xdp/utils/helpers.h) | 3 | `is_peer_ban_shielded`<br>`has_allow_ip_shield` (×2) |
| `revoke_udp_admission` | [helpers.h](../src/xdp/utils/helpers.h) | 4 | `revoke_banned_peer` (×2)<br>`abuse_empty_conn_impl` (×2) |
| `cache_request` | [inbound.h](../src/xdp/utils/inbound.h) | 4 | `xdp_prog_eval` (×2)<br>`retire_syn_allow_cache` (×2) |
| `log_filter_msg` | [logging.c](../src/xdp/utils/logging.c) | 4 | `xdp_prog_eval` (×2)<br>`handle_outbound_udp_unconn`<br>`handle_filter_drop` |
| `touch_outbound_shield` | [outbound.h](../src/xdp/utils/outbound.h) | 4 | `sockops_handle_peer` (×2)<br>`outbound_allow_ip_touch4`<br>`outbound_allow_ip_touch6` |
| `pps_rl_bump` | [pps_rl.h](../src/xdp/utils/pps_rl.h) | 3 | `pps_rl_lru_check` (×2)<br>`pps_rl_global_check` |
| `pps_rl_lru_check` | [pps_rl.h](../src/xdp/utils/pps_rl.h) | 4 | `syn_ip_rl_check4`<br>`syn_ip_rl_check6`<br>`icmp_ip_rl_check4`<br>`icmp_ip_rl_check6` |
| `pps_rl_global_check` | [pps_rl.h](../src/xdp/utils/pps_rl.h) | 3 | `syn_global_rl_check`<br>`icmp_global_rl_check`<br>`tcp_no_sock_global_rl_check` |
| `is_mcast_or_bcast_dst` | [prefilter.h](../src/xdp/utils/prefilter.h) | 3 | `xdp_prog_eval`<br>`prefilter_icmp4`<br>`transport_drop_reason` |
| `process_rule` | [rule.c](../src/xdp/utils/rule.c) | 3 | `xdp_prog_eval` (×3) |
| `inc_pkt_stats` | [stats.c](../src/xdp/utils/stats.c) | 6 | `prefilter_block_map` (×2)<br>`scan_drop` (×2)<br>`pass_with_reason`<br>`drop_with_reason` |
| `pass_with_reason` | [stats.h](../src/xdp/utils/stats.h) | 12 | `xdp_prog_eval` (×9)<br>`prefilter_arp`<br>`prefilter_ndp`<br>`handle_outbound_udp_unconn` |
| `drop_with_reason` | [stats.h](../src/xdp/utils/stats.h) | 67 | `xdp_prog_eval` (×21)<br>`prefilter_arp` (×4)<br>`prefilter_icmp4` (×6)<br>`prefilter_ndp` (×5)<br>`prefilter_icmp6` (×6)<br>`prefilter_tcp_junk` (×12)<br>`prefilter_udp_junk` (×7)<br>`check_handshake_rl` (×3)<br>`check_allow_guards`<br>`handle_outbound_udp_unconn`<br>`handle_filter_drop` |
| `pack_ports_proto` | [tuple.h](../src/xdp/utils/tuple.h) | 7 | `xdp_prog_eval` (×3)<br>`outbound_log_cache_check`<br>`should_log_outbound_flow`<br>`retire_syn_allow_cache`<br>`PACK_BAN_PACKET` |
| `init_allow_key4` | [tuple.h](../src/xdp/utils/tuple.h) | 3 | `allow_cache_check4`<br>`allow_cache_insert4`<br>`outbound_log_cache_check4` |
| `init_allow_key6` | [tuple.h](../src/xdp/utils/tuple.h) | 3 | `allow_cache_check6`<br>`allow_cache_insert6`<br>`outbound_log_cache_check6` |
| `init_sock_tuple4` | [tuple.h](../src/xdp/utils/tuple.h) | 4 | `track_tcp_open`<br>`lookup_inbound_tcp4`<br>`has_inbound_udp_sock4`<br>`lookup_outbound_sk4` |
| `init_sock_tuple6` | [tuple.h](../src/xdp/utils/tuple.h) | 4 | `track_tcp_open`<br>`lookup_inbound_tcp6`<br>`has_inbound_udp_sock6`<br>`lookup_outbound_sk6` |
| `tcp_ae` | [tcp_policy.h](../src/common/tcp_policy.h) | 3 | `TCP_SYNACK_NEEDS_SOCKET`<br>`is_local_outbound_flow`<br>`prefilter_tcp_junk` |
| `is_ipv6_unspec_or_loopback` | [ip_policy.h](../src/common/ip_policy.h) | 4 | `xdp_prog_eval`<br>`track_tcp_open`<br>`udp_skb_key` (×2) |
| `is_service_port_bank` | [outbound.h](../src/xdp/utils/outbound.h) | 5 | `xdpfw_udp_tx`<br>`is_service_port`<br>`handle_filter_drop` (×3) |
| `sockops_netns` | [helpers.h](../src/xdp/utils/helpers.h) | 3 | `xdpfw_sockops`<br>`lookup_outbound_sk`<br>`check_allow_guards` |
| `udp_egress_active` | [outbound.h](../src/xdp/utils/outbound.h) | 4 | `xdpfw_udp_new`<br>`xdpfw_udp_rx`<br>`xdpfw_udp_tx`<br>`udp_socket_peer` |
| `udp_passive` | [udp_hooks.h](../src/xdp/utils/udp_hooks.h) | 3 | `xdpfw_udp_tx` (×3) |

### 2 references

| Function | Definition | Sites | Callers |
|---|---|---:|---|
| `rl_window_elapsed` | [pps_rl.h](../src/xdp/utils/pps_rl.h) | 2 | `rl_window_bump`<br>`pps_rl_global_check` |
| `rl_cl_stats_lru_update` | [rl.c](../src/xdp/utils/rl.c) | 2 | `update_flow_stats`<br>`update_flow6_stats` |
| `is_ip_in_range` | [ip_policy.h](../src/common/ip_policy.h) | 2 | `process_rule` (×2) |
| `ipv6_mask64_be` | [ip_policy.h](../src/common/ip_policy.h) | 2 | `ipv6_fill_mask` (×2) |
| `match_ip6_masked` | [ip_policy.h](../src/common/ip_policy.h) | 2 | `process_rule` (×2) |
| `is_bcast_dhcp_reply` | [port_policy.h](../src/common/port_policy.h) | 2 | `xdp_prog_eval`<br>`prefilter_udp_junk` |
| `port_scan_pack` | [types.h](../src/common/types.h) | 2 | `port_scan_strike_update` (×2) |
| `abuse_time_tick` | [types.h](../src/common/types.h) | 2 | `ban_escalate_compute`<br>`ban_escalate_commit` |
| `sockops_handle_peer` | [prog.c](../src/xdp/prog.c) | 2 | `xdpfw_sockops` (×2) |
| `sockops_had_real_exchange` | [prog.c](../src/xdp/prog.c) | 2 | `sockops_handle_peer` (×2) |
| `install_auto_block` | [block.h](../src/xdp/utils/block.h) | 2 | `ban_source4`<br>`ban_source6` |
| `is_peer_ban_shielded` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src4_with_log`<br>`block_src6_with_log` |
| `is_trusted_src6_inline` | [block.h](../src/xdp/utils/block.h) | 2 | `is_trusted_src6`<br>`block_src6_with_log` |
| `ban_source4` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src4_with_log`<br>`handle_filter_drop` |
| `ban_source6` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src6_with_log`<br>`handle_filter_drop` |
| `emit_auto_ban_log` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src4_with_log`<br>`block_src6_with_log` |
| `ban_escalate_compute` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src4_with_log`<br>`block_src6_with_log` |
| `ban_escalate_commit` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src4_with_log`<br>`block_src6_with_log` |
| `block_src4_with_log` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_ban4` |
| `block_src6_with_log` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_ban6` |
| `ban_frame_len4` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_drop` |
| `ban_frame_len6` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_drop` |
| `pack_ban_addrs4` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_drop` |
| `pack_ban_reason4` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_ban4` |
| `pack_ban_reason6` | [block.h](../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_ban6` |
| `abuse_ban_finish` | [block.h](../src/xdp/utils/block.h) | 2 | `abuse_ban4`<br>`abuse_ban6` |
| `abuse_ban_packet` | [block.h](../src/xdp/utils/block.h) | 2 | `abuse_ban4`<br>`abuse_ban6` |
| `abuse_refund_syn_impl` | [block.h](../src/xdp/utils/block.h) | 2 | `sockops_handle_peer` (×2) |
| `abuse_empty_conn_impl` | [block.h](../src/xdp/utils/block.h) | 2 | `sockops_handle_peer` (×2) |
| `record_log_drop` | [helpers.h](../src/xdp/utils/helpers.h) | 2 | `emit_auto_ban_log`<br>`log_filter_msg` |
| `is_arp_filter_enabled` | [helpers.h](../src/xdp/utils/helpers.h) | 2 | `xdp_prog_eval`<br>`prefilter_arp` |
| `xdp_store_rel_u64` | [helpers.h](../src/xdp/utils/helpers.h) | 2 | `touch_inbound_shield`<br>`rl_window_bump` |
| `inbound_shield_valid` | [helpers.h](../src/xdp/utils/helpers.h) | 2 | `shield_valid`<br>`abuse_shield_overrides` |
| `classify_orphan_tcp` | [inbound.h](../src/xdp/utils/inbound.h) | 2 | `classify_inbound_tcp`<br>`check_allow_guards` |
| `classify_inbound_tcp` | [inbound.h](../src/xdp/utils/inbound.h) | 2 | `lookup_inbound_tcp4`<br>`lookup_inbound_tcp6` |
| `check_cached_tuple` | [inbound.h](../src/xdp/utils/inbound.h) | 2 | `allow_cache_check4`<br>`allow_cache_check6` |
| `allow_cache_check4` | [inbound.h](../src/xdp/utils/inbound.h) | 2 | `xdp_prog_eval`<br>`retire_syn_allow_cache` |
| `insert_cached_tuple` | [inbound.h](../src/xdp/utils/inbound.h) | 2 | `allow_cache_insert4`<br>`allow_cache_insert6` |
| `allow_cache_check6` | [inbound.h](../src/xdp/utils/inbound.h) | 2 | `xdp_prog_eval`<br>`retire_syn_allow_cache` |
| `lookup_outbound_sk` | [outbound.h](../src/xdp/utils/outbound.h) | 2 | `lookup_outbound_sk4`<br>`lookup_outbound_sk6` |
| `outbound_log_check_exp` | [outbound.h](../src/xdp/utils/outbound.h) | 2 | `outbound_log_cache_check4`<br>`outbound_log_cache_check6` |
| `outbound_log_cache_check4` | [outbound.h](../src/xdp/utils/outbound.h) | 2 | `outbound_log_cache_check`<br>`should_log_outbound_flow` |
| `outbound_log_cache_check6` | [outbound.h](../src/xdp/utils/outbound.h) | 2 | `outbound_log_cache_check`<br>`should_log_outbound_flow` |
| `should_log_outbound_flow` | [outbound.h](../src/xdp/utils/outbound.h) | 2 | `xdp_prog_eval`<br>`handle_outbound_udp_unconn` |
| `rl_window_bump` | [pps_rl.h](../src/xdp/utils/pps_rl.h) | 2 | `pps_rl_bump`<br>`rl_cl_stats_bump` |
| `icmp_global_rl_check` | [pps_rl.h](../src/xdp/utils/pps_rl.h) | 2 | `prefilter_icmp4`<br>`prefilter_icmp6` |
| `transport_drop_reason` | [prefilter.h](../src/xdp/utils/prefilter.h) | 2 | `prefilter_tcp_junk`<br>`prefilter_udp_junk` |
| `rl_cl_stats_bump` | [rl.c](../src/xdp/utils/rl.c) | 2 | `rl_cl_stats_lru_update`<br>`update_ip_stats` |
| `lru_insert_rate_entry` | [rl.c](../src/xdp/utils/rl.c) | 2 | `rl_cl_stats_lru_update`<br>`update_ip_stats` |
| `update_ip_stats` | [rl.c](../src/xdp/utils/rl.c) | 2 | `xdp_prog_eval` (×2) |
| `update_flow_stats` | [rl.c](../src/xdp/utils/rl.c) | 2 | `xdp_prog_eval`<br>`handle_outbound_udp_unconn` |
| `update_flow6_stats` | [rl.c](../src/xdp/utils/rl.c) | 2 | `xdp_prog_eval`<br>`handle_outbound_udp_unconn` |
| `port_scan_strike_update` | [stage7.h](../src/xdp/utils/stage7.h) | 2 | `port_scan_strike4`<br>`port_scan_strike6` |
| `scan_drop` | [stage7.h](../src/xdp/utils/stage7.h) | 2 | `check_allow_guards`<br>`handle_filter_drop` |
| `retire_syn_allow_cache` | [stage7.h](../src/xdp/utils/stage7.h) | 2 | `check_allow_guards` (×2) |
| `sample_log_slot` | [stage7.h](../src/xdp/utils/stage7.h) | 2 | `sample_allow_log`<br>`sample_drop_log` |
| `count_filter_stat` | [stage7.h](../src/xdp/utils/stage7.h) | 2 | `xdp_prog_eval`<br>`handle_filter_drop` |
| `pack_ports` | [tuple.h](../src/xdp/utils/tuple.h) | 2 | `has_inbound_udp_sock`<br>`is_local_outbound_flow` |
| `xdp_load_acq_u64` | [helpers.h](../src/xdp/utils/helpers.h) | 2 | `allow_valid_gen`<br>`touch_inbound_shield` |
| `outbound_udp_peer_valid` | [outbound.h](../src/xdp/utils/outbound.h) | 2 | `xdpfw_udp_rx`<br>`udp_socket_peer` |
| `udp_cold_eligible` | [udp_hooks.h](../src/xdp/utils/udp_hooks.h) | 2 | `xdpfw_udp_rx`<br>`xdpfw_udp_tx` |
| `is_service_port` | [outbound.h](../src/xdp/utils/outbound.h) | 2 | `lookup_outbound_sk`<br>`udp_cold_eligible` |
| `udp_skb_key` | [udp_hooks.h](../src/xdp/utils/udp_hooks.h) | 2 | `xdpfw_udp_rx`<br>`xdpfw_udp_tx` |
| `udp_rx_bit` | [udp_hooks.h](../src/xdp/utils/udp_hooks.h) | 2 | `udp_passive`<br>`xdpfw_udp_rx` |
| `udp_socket_peer` | [outbound.h](../src/xdp/utils/outbound.h) | 2 | `lookup_outbound_sk` (×2) |
| `is_ipv4_unspec_or_loopback` | [ip_policy.h](../src/common/ip_policy.h) | 2 | `track_tcp_open` (×2) |
| `udp_cast_sock` | [outbound.h](../src/xdp/utils/outbound.h) | 2 | `udp_socket_cookie`<br>`udp_socket_unbound_port` |
| `rl_reaches` | [rate_limits.h](../src/common/rate_limits.h) | 2 | `xdp_prog_eval` (×2) |
| `lookup_inbound_tcp` | [inbound.h](../src/xdp/utils/inbound.h) | 2 | `check_allow_guards`<br>`handle_filter_drop` |

### 1 references

| Function | Definition | Sites | Callers |
|---|---|---:|---|
| `is_non_blockable_ipv4_octets` | [ip_policy.h](../src/common/ip_policy.h) | 1 | `is_non_blockable_src4` (also called from userspace `apply_auto_subnet_bans`) |
| `is_non_blockable_ipv6_msb` | [ip_policy.h](../src/common/ip_policy.h) | 1 | `is_non_blockable_src6` (also called from userspace `apply_auto_subnet_bans`) |
| `ipv4_mask_be` | [ip_policy.h](../src/common/ip_policy.h) | 1 | `is_ip_in_range` |
| `is_spoofed_syn_port` | [port_policy.h](../src/common/port_policy.h) | 1 | `prefilter_tcp_junk` |
| `is_tcp_junk_port` | [port_policy.h](../src/common/port_policy.h) | 1 | `TCP_JUNK_DST` |
| `match_udp_amp_port` | [port_policy.h](../src/common/port_policy.h) | 1 | `is_udp_amp_port` |
| `is_udp_junk_port` | [port_policy.h](../src/common/port_policy.h) | 1 | `UDP_JUNK_DST` |
| `cache_flow_over_limit` | [rate_limits.h](../src/common/rate_limits.h) | 1 | `xdp_prog_eval` |
| `cache_ip_over_limit` | [rate_limits.h](../src/common/rate_limits.h) | 1 | `xdp_prog_eval` |
| `abuse_pack_ban_hist` | [types.h](../src/common/types.h) | 1 | `ban_escalate_commit` |
| `xdp_prog_eval` | [prog.c](../src/xdp/prog.c) | 1 | `xdp_prog_main` |
| `revoke_banned_peer` | [block.h](../src/xdp/utils/block.h) | 1 | `install_auto_block` |
| `abuse_score4` | [block.h](../src/xdp/utils/block.h) | 1 | `abuse_drop` |
| `abuse_ban4` | [block.h](../src/xdp/utils/block.h) | 1 | `abuse_drop` |
| `abuse_score6` | [block.h](../src/xdp/utils/block.h) | 1 | `abuse_drop` |
| `abuse_ban6` | [block.h](../src/xdp/utils/block.h) | 1 | `abuse_drop` |
| `abuse_shield_overrides` | [block.h](../src/xdp/utils/block.h) | 1 | `abuse_strike_update` |
| `abuse_pending_ban` | [block.h](../src/xdp/utils/block.h) | 1 | `check_allow_guards` |
| `check_ip_range_drop` | [helpers.c](../src/xdp/utils/helpers.c) | 1 | `prefilter_block_map` |
| `check_ip6_range_drop` | [helpers.c](../src/xdp/utils/helpers.c) | 1 | `prefilter_block_map` |
| `lpm4_lookup_u8` | [helpers.h](../src/xdp/utils/helpers.h) | 1 | `is_trusted_src4` |
| `lpm4_lookup_u64` | [helpers.h](../src/xdp/utils/helpers.h) | 1 | `check_ip_range_drop` |
| `lpm6_lookup_u8` | [helpers.h](../src/xdp/utils/helpers.h) | 1 | `is_trusted_src6_inline` |
| `lpm6_lookup_u64` | [helpers.h](../src/xdp/utils/helpers.h) | 1 | `check_ip6_range_drop` |
| `allow_valid` | [helpers.h](../src/xdp/utils/helpers.h) | 1 | `inbound_shield_valid` |
| `has_outbound_ip_shield` | [helpers.h](../src/xdp/utils/helpers.h) | 1 | `handle_filter_drop` |
| `has_allow_ip_shield` | [helpers.h](../src/xdp/utils/helpers.h) | 1 | `check_handshake_rl` |
| `lookup_inbound_tcp4` | [inbound.h](../src/xdp/utils/inbound.h) | 1 | `lookup_inbound_tcp` |
| `lookup_inbound_tcp6` | [inbound.h](../src/xdp/utils/inbound.h) | 1 | `lookup_inbound_tcp` |
| `has_inbound_udp_sock4` | [inbound.h](../src/xdp/utils/inbound.h) | 1 | `has_inbound_udp_sock` |
| `has_inbound_udp_sock6` | [inbound.h](../src/xdp/utils/inbound.h) | 1 | `has_inbound_udp_sock` |
| `has_inbound_udp_sock` | [inbound.h](../src/xdp/utils/inbound.h) | 1 | `check_allow_guards` |
| `tcp_grant_matches_gen` | [inbound.h](../src/xdp/utils/inbound.h) | 1 | `check_cached_tuple` |
| `bind_udp_admission` | [inbound.h](../src/xdp/utils/inbound.h) | 1 | `insert_cached_tuple` |
| `touch_inbound_shield` | [inbound.h](../src/xdp/utils/inbound.h) | 1 | `insert_cached_tuple` |
| `allow_cache_insert4` | [inbound.h](../src/xdp/utils/inbound.h) | 1 | `xdp_prog_eval` |
| `allow_cache_insert6` | [inbound.h](../src/xdp/utils/inbound.h) | 1 | `xdp_prog_eval` |
| `classify_outbound_tcp_state` | [outbound.h](../src/xdp/utils/outbound.h) | 1 | `lookup_outbound_sk` |
| `lookup_outbound_sk4` | [outbound.h](../src/xdp/utils/outbound.h) | 1 | `is_local_outbound_flow` |
| `lookup_outbound_sk6` | [outbound.h](../src/xdp/utils/outbound.h) | 1 | `is_local_outbound_flow` |
| `is_local_outbound_flow` | [outbound.h](../src/xdp/utils/outbound.h) | 1 | `xdp_prog_eval` |
| `outbound_allow_ip_touch4` | [outbound.h](../src/xdp/utils/outbound.h) | 1 | `outbound_allow_ip_touch` |
| `outbound_allow_ip_touch6` | [outbound.h](../src/xdp/utils/outbound.h) | 1 | `outbound_allow_ip_touch` |
| `outbound_allow_ip_touch` | [outbound.h](../src/xdp/utils/outbound.h) | 1 | `xdp_prog_eval` |
| `outbound_log_cache_check` | [outbound.h](../src/xdp/utils/outbound.h) | 1 | `should_log_outbound_flow` |
| `syn_ip_rl_check4` | [pps_rl.h](../src/xdp/utils/pps_rl.h) | 1 | `check_handshake_rl` |
| `syn_ip_rl_check6` | [pps_rl.h](../src/xdp/utils/pps_rl.h) | 1 | `check_handshake_rl` |
| `syn_global_rl_check` | [pps_rl.h](../src/xdp/utils/pps_rl.h) | 1 | `check_handshake_rl` |
| `icmp_ip_rl_check4` | [pps_rl.h](../src/xdp/utils/pps_rl.h) | 1 | `prefilter_icmp4` |
| `icmp_ip_rl_check6` | [pps_rl.h](../src/xdp/utils/pps_rl.h) | 1 | `prefilter_icmp6` |
| `tcp_no_sock_global_rl_check` | [pps_rl.h](../src/xdp/utils/pps_rl.h) | 1 | `check_allow_guards` |
| `prefilter_arp` | [prefilter.h](../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `prefilter_block_map` | [prefilter.h](../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `prefilter_icmp4` | [prefilter.h](../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `prefilter_ndp` | [prefilter.h](../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `prefilter_icmp6` | [prefilter.h](../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `scan_syn_option` | [prefilter.h](../src/xdp/utils/prefilter.h) | 1 | `tcp_inspect_syn_options` |
| `tcp_inspect_syn_options` | [prefilter.h](../src/xdp/utils/prefilter.h) | 1 | `prefilter_tcp_junk` |
| `prefilter_tcp_junk` | [prefilter.h](../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `is_udp_amp_port` | [prefilter.h](../src/xdp/utils/prefilter.h) | 1 | `prefilter_udp_junk` |
| `prefilter_udp_junk` | [prefilter.h](../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `revoke_inbound_allow_shield` | [stage7.h](../src/xdp/utils/stage7.h) | 1 | `xdp_prog_eval` |
| `port_scan_strike4` | [stage7.h](../src/xdp/utils/stage7.h) | 1 | `scan_drop` |
| `port_scan_strike6` | [stage7.h](../src/xdp/utils/stage7.h) | 1 | `scan_drop` |
| `check_handshake_rl` | [stage7.h](../src/xdp/utils/stage7.h) | 1 | `check_allow_guards` |
| `check_allow_guards` | [stage7.h](../src/xdp/utils/stage7.h) | 1 | `xdp_prog_eval` |
| `handle_outbound_udp_unconn` | [stage7.h](../src/xdp/utils/stage7.h) | 1 | `xdp_prog_eval` |
| `sample_allow_log` | [stage7.h](../src/xdp/utils/stage7.h) | 1 | `xdp_prog_eval` |
| `sample_drop_log` | [stage7.h](../src/xdp/utils/stage7.h) | 1 | `handle_filter_drop` |
| `handle_filter_drop` | [stage7.h](../src/xdp/utils/stage7.h) | 1 | `xdp_prog_eval` |
| `track_tcp_open` | [prog.c](../src/xdp/prog.c) | 1 | `sockops_handle_peer` |
| `udp_socket_cookie` | [outbound.h](../src/xdp/utils/outbound.h) | 1 | `UDP_SOCKET_COOKIE` |
| `udp_socket_unbound_port` | [outbound.h](../src/xdp/utils/outbound.h) | 1 | `UDP_SOCKET_UNBOUND_PORT` |
| `stage7_l4_meta` | [prog.c](../src/xdp/prog.c) | 1 | `xdp_prog_eval` |

### 0 references

| Function | Definition | Sites | Callers |
|---|---|---:|---|
| `ipv6_track_key` | [ip_policy.h](../src/common/ip_policy.h) | 0 | — |
| `ipv6_mask_prefix` | [ip_policy.h](../src/common/ip_policy.h) | 0 | — |
| `ipv6_fill_mask` | [ip_policy.h](../src/common/ip_policy.h) | 0 | — |
| `xdp_reason_get_meta` | [reasons.h](../src/common/reasons.h) | 0 | — |
| `xdp_layer_name` | [reasons.h](../src/common/reasons.h) | 0 | — |
| `port_scan_strikes` | [types.h](../src/common/types.h) | 0 | — |
| `abuse_points` | [types.h](../src/common/types.h) | 0 | — |
| `abuse_pending_syn` | [types.h](../src/common/types.h) | 0 | — |
| `xdp_prog_main` | [prog.c](../src/xdp/prog.c) | 0 | — |
| `xdpfw_sockops` | [prog.c](../src/xdp/prog.c) | 0 | — |
| `xdpfw_udp_new` | [udp_hooks.h](../src/xdp/utils/udp_hooks.h) | 0 | — |
| `xdpfw_udp_rx` | [udp_hooks.h](../src/xdp/utils/udp_hooks.h) | 0 | — |
| `xdpfw_udp_tx` | [udp_hooks.h](../src/xdp/utils/udp_hooks.h) | 0 | — |
