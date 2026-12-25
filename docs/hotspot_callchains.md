> **English** | [简体中文](./zh-CN/hotspot_callchains.md)

# Data plane functions, reverse call chains and loop bounds

Use [packet flow](packet_flow.md) to follow one verdict. Here, start at a shared callee and trace each caller back to [prog.c](../src/xdp/prog.c). For example, `install_auto_block ← ban_source4 ← block_src4_with_log ← abuse_ban4 ← abuse_drop` and `install_auto_block ← ban_source4 ← handle_filter_drop` share a writer but have different logging contracts.

There are **174 distinct function names** under [xdp](../src/xdp/) and [common](../src/common/). Count each direct call, macro-body call and `bpf_loop` callback reference once at its spelling, including mutually exclusive and disabled branches. Exclude comments, declarations, definitions, external helpers and macro expansion copies. Merge the two implementations of each acquire/release wrapper. “Hot” means at least three source references. Runtime frequency requires measurement.

| References | ≥3 | 2 | 1 | 0 |
|---|---:|---:|---:|---:|
| Functions | 42 | 51 | 74 | 7 |

## Ban and scoring paths

```text
prefilter_tcp_junk → junk_block_src ─────┐
prefilter_udp_junk → udp_junk_block_src ┤
scan_drop                               ├→ block_src_with_log_ex ─┐
check_handshake_icmp_rl (SYN/QUIC, ICMP)┤                         │
finish_outbound_udp_unconn_defer ────────┘                         ↓
abuse_drop → abuse_score4/6 → positive score → abuse_ban4/6 → block_src{4,6}_with_log
                                                                  ├→ is_non_blockable_src4/6 / is_trusted_src4/6 → NON_BLOCKABLE
                                                                  ├→ ban_source4/6 → install_auto_block
                                                                  └→ APPLIED → emit_auto_ban_log
handle_filter_drop → eligible rule ban → ban_source4/6 → install_auto_block
                   → optional rule log → log_filter_msg
```

The six `abuse_drop` sites pass host-order ports. Bit 31 requests `ABUSE_IGNORE_SHIELD` during scoring and maps to `BAN_IGNORE_SHIELD` during installation. The score wrapper removes bit 31 before decoding the kind. Both phases still reject non-blockable sources.

| Site | Weight | `is_syn` | `ignore_shield` | When the helper returns 0 |
|---|---:|---:|---:|---|
| `prefilter.h` 684 / 872 / 901 | 3 | 0 | 1 | Keep original SYN option/data, QUIC or WG drop |
| `stage7.h` 387 | 0 | 0 | 1 | Continue guards after checking a pending ban |
| `stage7.h` 479 | 2 | 0 | 0 | Drop non-ephemeral orphan as `DROP_TCP_NO_SOCK` |
| `stage7.h` 491 | 2 | 1 | 0 | Continue with a listening SYN, no cache |

`abuse_strike_update` packs total, pending SYN and pending empty points into bits 0–15, 16–31 and 32–47. Kind 0 has no cooldown. Kind 1 uses 3 s. Kind 2 enters directly from `abuse_empty_conn_impl` with +2 and 2 s, ignoring shields. The balanced defaults are 10 points in 60 s and a 1800 s ban. `get_abuse_cfg` reads the runtime profile with compile-time fallback. Saturated empty closes can revoke inbound expiry and UDP ID again. XDP retries use a 250 ms backoff. Applied or already applied bans remove the score. Backoff or failure counts `DROP_ABUSE_STRIKE_FAILED`. Refunds reduce only the corresponding pending field and total, capped at 2 by default or 65535 for explicit source ALLOW empty refunds.

### Ban flags and log fields

`I` = `BAN_IGNORE_SHIELD`, `R` = `BAN_REVOKE_ON_FAILURE`, `C` = `BAN_CHECK_UDP_CLAIM`. `BAN_DEFAULT` honors either valid shield. `R` applies only to a failed block-map write while holding the guard.

| Path | Flags | Seconds | Logged `ip_pps` |
|---|---|---|---|
| TCP / UDP junk | I | `get_scanner_block_time` (UDP off by default) | 0 |
| `scan_drop` | I | `get_scanner_block_time` | `PORT_SCAN_STRIKES` (3) |
| `abuse_ban4/6` | I / `BAN_DEFAULT` | `get_abuse_cfg().block_time` | score |
| ICMP | `BAN_DEFAULT` | `ICMP_IP_BLOCK_TIME` (0) | `icmp_pps` |
| SYN / QUIC 41–200 PPS | `BAN_DEFAULT` | 300 | `syn_pps` |
| SYN / QUIC >200 PPS | I + R | 300 | `syn_pps` |
| UDP Tier 2 | I + R (+ C) | 300 | `ip_pps ? ip_pps : flow_pps` |
| `handle_filter_drop` | R | `rule->block_time` | `rule->ip_pps` |

`is_non_blockable_src4` covers 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, first byte ≥224 and address zero. IPv6 checks first byte 0 or ≥0xfc. Each also checks local addresses when its ARP/NDP filter is compiled. On the auto-ban slow path (`block_src{4,6}_with_log`), `is_trusted_src4/6` additionally checks read-only `map_trusted_ip` (IPv4 LPM trie) and `map_trusted_ip6` (IPv6 hash), populated from explicit `src_ip`/`src_ip6` ALLOW rules (respecting earlier unconditional source DROP overrides), returning `BLOCK_NON_BLOCKABLE` so trusted sources are never auto-banned. `is_my_ip4/6` checks up to four configured addresses in read-only data by default and consults `map_my_ip` or `map_my_ip6` on overflow. The runtime filter switches control destination checks separately.

The scan counter shares destination ports across TCP and UDP, remembers the last two credited ports and defaults to three strikes in 600 s. Both a qualifying DROP rule and a missing listener can call `scan_drop`. Only the latter includes pure SYNs to outbound ports. Success clears scan state. Failed or backed-off scans own their drop reason. Junk paths retain the original reason regardless of ban result.

`install_auto_block` acquires a per-source guard. Manual or GC ownership stops retries. An XDP owner may already have published sufficient coverage. Under the guard, a stale UDP claim cancels, permanent or sufficiently long bans remain unchanged, and a successful insert or extension revokes both shields and UDP admission. `record_ban_result` counts applied, cancelled, busy, full or other errors. Already-applied returns skip this counter and the automatic event.

## Cache, tuples and generations

`block_src_with_log_ex` and `abuse_drop` share `ban_frame_len4/6` and `PACK_BAN_PACKET`, plus `pack_ban_addrs4` for IPv4. The general path and `abuse_ban4/6` use `pack_ban_reason4/6` for the reason and duration. IPv6 callers clamp seconds with `BAN_SEC24` first. Scan, abuse and unconnected UDP use `BLOCK_RESULT_IS_APPLIED` for new, extended or already sufficient bans. Only new or extended bans trigger automatic logging.

`pack_ports_proto` places source port, destination port and protocol at bits 0, 16 and 32. Socket and cache keys use network-order ports. Ban paths pack host-order ports, length at bit 40 and flags at bit 56. IPv6 packs seconds, reason and PPS into 24/8/32 bits, saturating seconds and PPS. `init_sock_tuple4/6` fills the selected family. `init_allow_key4/6` zeroes the full key before populating it.

| `cache_request` mode (bit 40) | Caller | Live current-generation tuple |
|---|---|---|
| `ALLOW_CACHE_LOOKUP` | Fast Path C | UDP requires equal nonzero ID, mismatch retains tuple. TCP requires matching live inbound grant, mismatch deletes. |
| `ALLOW_CACHE_OVER_RATE` | Fast Path C | Delete and miss |
| `ALLOW_CACHE_NEW_SYN` | `retire_syn_allow_cache` | Delete and miss, UDP ID zero |

`policy_generation` selects the rule bank, detects changes after scanning and gates insertion. The remaining reads validate the inbound shield, cached tuple and existing-grant replacement before claiming `ALLOW_GENERATION_BUSY`. `allow_valid_gen` requires a matching generation and expiry strictly after now. Outbound expiry stands alone. `block_active` is used in Stage 2 and to recheck outbound writes, TCP grant issuance and UDP binding. A detected ban removes the peer shield entry or attempts to undo a newly allocated UDP ID. The final tuple write is separate and can fail independently.

## Rate windows and accounting

`rl_exceeds` checks either enabled dimension with strict `>`. BPS fields count bytes per one-second window. Flow updates pass `unconn=0`. Dedicated unconnected UDP source updates pass 1. The top **two** bits of `hard_history` hold the epoch. Before a claim the lower bits track previous age and first excess. A claim replaces them with a marker and 61 timestamp bits. Claim, guarded recheck and rollback use `udp_claim_token`. `rl_window_elapsed` uses signed comparison so a busy deadline skips saturation shortcuts. `pps_rl_bump` reuses the window without bytes. The global buckets cover handshakes (2000), ICMP echo/error (200 each) and orphan ACKs (100). Per-source LRUs separate address families and handshake versus ICMP traffic.

| `log_filter_msg` | `filter_id` | Flags / time | Sampling |
|---|---|---|---|
| A | `-XDP_REASON_ALLOW_OUTBOUND` | 0 / 0 | TCP_NEW 1 s per tuple, connected UDP sliding 60 s |
| B | `-XDP_REASON_ALLOW_OUTBOUND` | OUTBOUND_UNCONN / 0 | Local endpoint 1 s, real peer in event |
| DROP | `config_idx` | RULE_SNAPSHOT + optional BLOCK_SHIELDED/FAILED/SKIPPED / `block_time` | Applied direct, already applied silent, otherwise 1 s per rule with separate failure slot |
| ALLOW | `config_idx` | RULE_SNAPSHOT + RULE_ALLOW / `cached ? allow_time : 0` | Cached TCP direct, otherwise 1 s per rule in NORMAL or PASS_ONLY |

Automatic ban events use `emit_auto_ban_log`, negative reason IDs and IP-derived frame lengths (IPv4 total +14 or IPv6 payload +54, capped at 65535). Both writers count ring buffer reservation failures. `pass_with_reason` and `drop_with_reason` call `inc_pkt_stats`. Stage 2 counts conditionally, `scan_drop` counts its own verdict and `abuse_drop` increments `stats->cnt` directly when available. Rule totals and outer byte/family totals are separate.

## Loop bounds and verifier considerations

There are 11 source sites, nine selected by default before optimization. Rule traversal selects one of three forms. Other feature switches can remove more sites. Pragmas express compiler intent. Verify the actual object and kernel separately using the [testing guide](testing.md).

| Source | Bound | Strategy |
|---|---|---|
| `prog.c:513/521/529` | `MAX_FILTERS` (1000) | `USE_BPF_FOR` → `bpf_for`, else `USE_NEW_LOOP` → `bpf_loop`, else `for` + `unroll 30` |
| `prefilter.h:552` | 40 | `bpf_loop` → `scan_syn_option` |
| `block.h:77` | `BAN_GUARD_RETRIES` (8) | `unroll(disable)` |
| `block.h:538`, `stage7.h:51` | 2 | `unroll` (CAS) |
| `block.h:645/670` | 4 | `unroll` (CAS) |
| `helpers.h:58/97` | `RODATA_MAX_MY_IPS` / `RODATA_MAX_MY_IP6S` (4) | `unroll` |

Bounded CAS attempts can finish without updating under contention. `__noinline` marks a subprogram boundary, including single-site wrappers such as `lookup_inbound_tcp6` and `claim_udp_ban`. Reference count alone cannot establish stack use or verifier cost. The two `xdp_store_rel_u64` sites publish a grant generation and a shared window deadline. [helpers.h](../src/xdp/utils/helpers.h#L164) selects native acquire/release or volatile read + barrier and atomic exchange.

## Complete reverse index

Definition links locate each function. Numbers after a caller are lines in **that caller’s file**. Uppercase callers are macros, including `PACK_BAN_PACKET` in `block.h`. `sockops_handle_peer` receives IPv4, mapped IPv4 and native IPv6 peers. Its two references to each close helper are alternative builds. The zero-reference group comprises two kernel entries, two metadata helpers and three test accessors.

### ≥3 references

| Function | Definition | Sites | Callers and lines |
|---|---|---:|---|
| `rl_exceeds` | [rate_limits.h:7](../src/common/rate_limits.h#L7) | 7 | `cache_flow_over_limit` 15<br>`cache_ip_over_limit` 20<br>`outbound_udp_port_is_saturated` 145<br>`outbound_udp_port_commit` 159<br>`udp_hard_exceeded` 511<br>`handle_outbound_udp_unconn` 571, 599 |
| `tcp_is_pure_syn` | [tcp_policy.h:8](../src/common/tcp_policy.h#L8) | 3 | `xdp_prog_eval` 295<br>`classify_inbound_tcp` 43<br>`prefilter_tcp_junk` 655 |
| `sockops_handle_peer` | [prog.c:696](../src/xdp/prog.c#L696) | 3 | `xdpfw_sockops` 770, 781, 790 |
| `block_active` | [block.h:7](../src/xdp/utils/block.h#L7) | 4 | `bind_udp_admission` 277<br>`insert_cached_tuple` 351<br>`touch_outbound_shield` 196<br>`prefilter_block_map` 107 |
| `record_ban_result` | [block.h:29](../src/xdp/utils/block.h#L29) | 4 | `install_auto_block` 95, 110, 112, 124 |
| `is_non_blockable_src4` | [block.h:132](../src/xdp/utils/block.h#L132) | 6 | `xdpfw_sockops` 769, 780<br>`block_src4_with_log` 290<br>`abuse_score4` 581<br>`scan_drop` 109<br>`handle_filter_drop` 845 |
| `is_non_blockable_src6` | [block.h:159](../src/xdp/utils/block.h#L159) | 5 | `xdpfw_sockops` 789<br>`block_src6_with_log` 335<br>`abuse_score6` 604<br>`scan_drop` 112<br>`handle_filter_drop` 848 |
| `is_peer_shielded` | [block.h:189](../src/xdp/utils/block.h#L189) | 4 | `block_src4_with_log` 301<br>`block_src6_with_log` 347<br>`abuse_score4` 582<br>`abuse_score6` 605 |
| `block_src_with_log_ex` | [block.h:414](../src/xdp/utils/block.h#L414) | 6 | `junk_block_src` 469<br>`udp_junk_block_src` 476<br>`scan_drop` 121<br>`check_handshake_icmp_rl` 202, 246<br>`finish_outbound_udp_unconn_defer` 726 |
| `get_scanner_block_time` | [block.h:455](../src/xdp/utils/block.h#L455) | 3 | `junk_block_src` 470<br>`udp_junk_block_src` 477<br>`scan_drop` 123 |
| `junk_block_src` | [block.h:466](../src/xdp/utils/block.h#L466) | 8 | `prefilter_tcp_junk` 601, 611, 620, 649, 660, 696, 705, 714 |
| `udp_junk_block_src` | [block.h:474](../src/xdp/utils/block.h#L474) | 3 | `prefilter_udp_junk` 783, 792, 807 |
| `get_abuse_cfg` | [block.h:483](../src/xdp/utils/block.h#L483) | 4 | `abuse_strike_update` 501<br>`abuse_ban4` 589<br>`abuse_ban6` 612<br>`abuse_pending_ban` 727 |
| `abuse_strike_update` | [block.h:499](../src/xdp/utils/block.h#L499) | 3 | `abuse_score4` 583<br>`abuse_score6` 606<br>`abuse_empty_conn_impl` 699 |
| `abuse_refund_empty` | [block.h:665](../src/xdp/utils/block.h#L665) | 3 | `abuse_empty_conn_impl` 695<br>`check_allow_guards` 349, 351 |
| `abuse_drop` | [block.h:735](../src/xdp/utils/block.h#L735) | 6 | `prefilter_tcp_junk` 684<br>`prefilter_udp_junk` 872, 901<br>`check_allow_guards` 387, 479, 491 |
| `is_my_ip4` | [helpers.h:54](../src/xdp/utils/helpers.h#L54) | 4 | `xdp_prog_eval` 117<br>`is_non_blockable_src4` 148<br>`prefilter_arp` 62, 70 |
| `is_ndp_filter_enabled` | [helpers.h:73](../src/xdp/utils/helpers.h#L73) | 3 | `xdp_prog_eval` 194<br>`prefilter_icmp6` 295, 322 |
| `is_my_ip6` | [helpers.h:91](../src/xdp/utils/helpers.h#L91) | 4 | `xdp_prog_eval` 194<br>`is_non_blockable_src6` 167<br>`prefilter_icmp6` 299, 322 |
| `policy_generation` | [helpers.h:151](../src/xdp/utils/helpers.h#L151) | 6 | `xdp_prog_eval` 488, 538, 597<br>`allow_valid` 195<br>`check_cached_tuple` 221<br>`touch_inbound_shield` 322 |
| `allow_valid_gen` | [helpers.h:186](../src/xdp/utils/helpers.h#L186) | 3 | `allow_valid` 195<br>`tcp_grant_matches_gen` 209<br>`check_cached_tuple` 222 |
| `outbound_shield_valid` | [helpers.h:198](../src/xdp/utils/helpers.h#L198) | 3 | `shield_valid` 206<br>`has_outbound_ip_shield` 224, 230 |
| `shield_valid` | [helpers.h:203](../src/xdp/utils/helpers.h#L203) | 3 | `is_peer_shielded` 192<br>`has_allow_ip_shield` 249, 255 |
| `revoke_udp_admission` | [helpers.h:264](../src/xdp/utils/helpers.h#L264) | 4 | `revoke_banned_peer` 52, 61<br>`abuse_empty_conn_impl` 678, 681 |
| `cache_request` | [inbound.h:201](../src/xdp/utils/inbound.h#L201) | 4 | `xdp_prog_eval` 463, 468<br>`retire_syn_allow_cache` 274, 277 |
| `log_filter_msg` | [logging.c:28](../src/xdp/utils/logging.c#L28) | 4 | `xdp_prog_eval` 373, 620<br>`handle_outbound_udp_unconn` 633<br>`handle_filter_drop` 882 |
| `touch_outbound_shield` | [outbound.h:177](../src/xdp/utils/outbound.h#L177) | 4 | `sockops_handle_peer` 721, 725<br>`outbound_allow_ip_touch4` 202<br>`outbound_allow_ip_touch6` 208 |
| `rl_window_elapsed` | [pps_rl.h:5](../src/xdp/utils/pps_rl.h#L5) | 3 | `rl_window_bump_with_history` 66<br>`pps_rl_global_check` 150<br>`outbound_udp_port_is_saturated` 138 |
| `udp_claim_token` | [pps_rl.h:21](../src/xdp/utils/pps_rl.h#L21) | 3 | `install_auto_block` 92<br>`claim_udp_ban` 660<br>`rollback_udp_ban` 670 |
| `pps_rl_bump` | [pps_rl.h:110](../src/xdp/utils/pps_rl.h#L110) | 3 | `pps_rl_lru_check` 124, 134<br>`pps_rl_global_check` 158 |
| `pps_rl_lru_check` | [pps_rl.h:119](../src/xdp/utils/pps_rl.h#L119) | 4 | `syn_ip_rl_check4` 165<br>`syn_ip_rl_check6` 171<br>`icmp_ip_rl_check4` 193<br>`icmp_ip_rl_check6` 200 |
| `pps_rl_global_check` | [pps_rl.h:143](../src/xdp/utils/pps_rl.h#L143) | 3 | `syn_global_rl_check` 185<br>`icmp_global_rl_check` 214<br>`tcp_no_sock_global_rl_check` 227 |
| `rl_cl_stats_lru_update` | [rl.c:47](../src/xdp/utils/rl.c#L47) | 4 | `update_flow_stats` 94<br>`update_flow6_stats` 106<br>`update_outbound_udp_ip_stats` 114<br>`update_outbound_udp_ip6_stats` 120 |
| `process_rule` | [rule.c:12](../src/xdp/utils/rule.c#L12) | 3 | `xdp_prog_eval` 515, 521, 531 |
| `inc_pkt_stats` | [stats.c:3](../src/xdp/utils/stats.c#L3) | 6 | `prefilter_block_map` 110, 119<br>`scan_drop` 118, 134<br>`pass_with_reason` 15<br>`drop_with_reason` 23 |
| `pass_with_reason` | [stats.h:13](../src/xdp/utils/stats.h#L13) | 13 | `xdp_prog_eval` 356, 377, 474, 632, 634, 639, 643, 645, 646<br>`prefilter_arp` 79<br>`prefilter_icmp6` 306<br>`handle_outbound_udp_unconn` 641<br>`finish_outbound_udp_unconn_defer` 705 |
| `drop_with_reason` | [stats.h:21](../src/xdp/utils/stats.h#L21) | 67 | `xdp_prog_eval` 38, 53, 79, 103, 113, 133, 144, 172, 182, 189, 196, 205, 231, 244, 259, 286, 308, 360, 541<br>`prefilter_arp` 41, 52, 64, 72<br>`prefilter_icmp4` 174, 193, 212, 221, 230<br>`prefilter_icmp6` 270, 280, 288, 301, 319, 324, 343, 352, 363<br>`prefilter_tcp_junk` 591, 603, 613, 622, 633, 644, 651, 662, 688, 698, 707, 716<br>`prefilter_udp_junk` 771, 785, 794, 800, 809, 876, 905<br>`check_handshake_icmp_rl` 177, 210, 216, 249<br>`check_allow_guards` 485<br>`handle_outbound_udp_unconn` 550, 625<br>`finish_outbound_udp_unconn_defer` 741, 745, 752<br>`handle_filter_drop` 893 |
| `pack_ports_proto` | [tuple.h:12](../src/xdp/utils/tuple.h#L12) | 6 | `xdp_prog_eval` 457, 601<br>`outbound_log_cache_check` 316<br>`should_log_outbound_flow` 364<br>`retire_syn_allow_cache` 272<br>`PACK_BAN_PACKET` 364 |
| `init_allow_key4` | [tuple.h:17](../src/xdp/utils/tuple.h#L17) | 3 | `allow_cache_check4` 239<br>`allow_cache_insert4` 368<br>`outbound_log_cache_check4` 267 |
| `init_allow_key6` | [tuple.h:28](../src/xdp/utils/tuple.h#L28) | 3 | `allow_cache_check6` 379<br>`allow_cache_insert6` 388<br>`outbound_log_cache_check6` 289 |
| `init_sock_tuple4` | [tuple.h:41](../src/xdp/utils/tuple.h#L41) | 3 | `lookup_inbound_tcp4` 63<br>`has_inbound_udp_sock4` 126<br>`lookup_outbound_sk4` 93 |
| `init_sock_tuple6` | [tuple.h:51](../src/xdp/utils/tuple.h#L51) | 3 | `lookup_inbound_tcp6` 83<br>`has_inbound_udp_sock6` 142<br>`lookup_outbound_sk6` 106 |

### 2 references

| Function | Definition | Sites | Callers and lines |
|---|---|---:|---|
| `is_ip_in_range` | [ip_policy.h:24](../src/common/ip_policy.h#L24) | 2 | `process_rule` 68, 77 |
| `is_bcast_dhcp_reply` | [port_policy.h:20](../src/common/port_policy.h#L20) | 2 | `xdp_prog_eval` 126<br>`prefilter_udp_junk` 777 |
| `tcp_ae` | [tcp_policy.h:14](../src/common/tcp_policy.h#L14) | 2 | `prefilter_tcp_junk` 639<br>`TCP_SYNACK_NEEDS_SOCKET` 25 |
| `ban_in_force` | [types.h:7](../src/common/types.h#L7) | 2 | `block_active` 10<br>`install_auto_block` 120 |
| `port_scan_pack` | [types.h:235](../src/common/types.h#L235) | 2 | `port_scan_strike_update` 61, 80 |
| `sockops_had_real_exchange` | [prog.c:686](../src/xdp/prog.c#L686) | 2 | `sockops_handle_peer` 735, 737 |
| `install_auto_block` | [block.h:69](../src/xdp/utils/block.h#L69) | 2 | `ban_source4` 179<br>`ban_source6` 185 |
| `ban_source4` | [block.h:177](../src/xdp/utils/block.h#L177) | 2 | `block_src4_with_log` 307<br>`handle_filter_drop` 846 |
| `ban_source6` | [block.h:183](../src/xdp/utils/block.h#L183) | 2 | `block_src6_with_log` 354<br>`handle_filter_drop` 849 |
| `emit_auto_ban_log` | [block.h:205](../src/xdp/utils/block.h#L205) | 2 | `block_src4_with_log` 311<br>`block_src6_with_log` 365 |
| `block_src4_with_log` | [block.h:273](../src/xdp/utils/block.h#L273) | 2 | `block_src_with_log_ex` 439<br>`abuse_ban4` 591 |
| `block_src6_with_log` | [block.h:328](../src/xdp/utils/block.h#L328) | 2 | `block_src_with_log_ex` 448<br>`abuse_ban6` 614 |
| `ban_frame_len4` | [block.h:375](../src/xdp/utils/block.h#L375) | 2 | `block_src_with_log_ex` 435<br>`abuse_drop` 753 |
| `ban_frame_len6` | [block.h:382](../src/xdp/utils/block.h#L382) | 2 | `block_src_with_log_ex` 444<br>`abuse_drop` 765 |
| `pack_ban_addrs4` | [block.h:394](../src/xdp/utils/block.h#L394) | 2 | `block_src_with_log_ex` 436<br>`abuse_drop` 754 |
| `pack_ban_reason4` | [block.h:399](../src/xdp/utils/block.h#L399) | 2 | `block_src_with_log_ex` 438<br>`abuse_ban4` 590 |
| `pack_ban_reason6` | [block.h:408](../src/xdp/utils/block.h#L408) | 2 | `block_src_with_log_ex` 447<br>`abuse_ban6` 613 |
| `abuse_refund_syn_impl` | [block.h:637](../src/xdp/utils/block.h#L637) | 2 | `sockops_handle_peer` 711, 713 |
| `abuse_empty_conn_impl` | [block.h:690](../src/xdp/utils/block.h#L690) | 2 | `sockops_handle_peer` 733, 737 |
| `record_log_drop` | [helpers.h:27](../src/xdp/utils/helpers.h#L27) | 2 | `emit_auto_ban_log` 213<br>`log_filter_msg` 84 |
| `is_arp_filter_enabled` | [helpers.h:36](../src/xdp/utils/helpers.h#L36) | 2 | `xdp_prog_eval` 117<br>`prefilter_arp` 56 |
| `xdp_store_rel_u64` | [helpers.h:169](../src/xdp/utils/helpers.h#L169), [helpers.h:180](../src/xdp/utils/helpers.h#L180) | 2 | `touch_inbound_shield` 340<br>`rl_window_bump_with_history` 79 |
| `classify_orphan_tcp` | [inbound.h:20](../src/xdp/utils/inbound.h#L20) | 2 | `classify_inbound_tcp` 43<br>`check_allow_guards` 463 |
| `classify_inbound_tcp` | [inbound.h:31](../src/xdp/utils/inbound.h#L31) | 2 | `lookup_inbound_tcp4` 73<br>`lookup_inbound_tcp6` 93 |
| `check_cached_tuple` | [inbound.h:216](../src/xdp/utils/inbound.h#L216) | 2 | `allow_cache_check4` 241<br>`allow_cache_check6` 381 |
| `allow_cache_check4` | [inbound.h:235](../src/xdp/utils/inbound.h#L235) | 2 | `xdp_prog_eval` 463<br>`retire_syn_allow_cache` 274 |
| `insert_cached_tuple` | [inbound.h:344](../src/xdp/utils/inbound.h#L344) | 2 | `allow_cache_insert4` 370<br>`allow_cache_insert6` 390 |
| `allow_cache_check6` | [inbound.h:375](../src/xdp/utils/inbound.h#L375) | 2 | `xdp_prog_eval` 468<br>`retire_syn_allow_cache` 277 |
| `lookup_outbound_sk` | [outbound.h:46](../src/xdp/utils/outbound.h#L46) | 2 | `lookup_outbound_sk4` 94<br>`lookup_outbound_sk6` 107 |
| `outbound_log_check_exp` | [outbound.h:237](../src/xdp/utils/outbound.h#L237) | 2 | `outbound_log_cache_check4` 274<br>`outbound_log_cache_check6` 296 |
| `outbound_log_cache_check4` | [outbound.h:256](../src/xdp/utils/outbound.h#L256) | 2 | `outbound_log_cache_check` 320<br>`should_log_outbound_flow` 368 |
| `outbound_log_cache_check6` | [outbound.h:278](../src/xdp/utils/outbound.h#L278) | 2 | `outbound_log_cache_check` 325<br>`should_log_outbound_flow` 374 |
| `should_log_outbound_flow` | [outbound.h:343](../src/xdp/utils/outbound.h#L343) | 2 | `xdp_prog_eval` 370<br>`handle_outbound_udp_unconn` 630 |
| `roll_udp_history` | [pps_rl.h:28](../src/xdp/utils/pps_rl.h#L28) | 2 | `rl_window_bump_with_history` 56, 78 |
| `rl_window_bump_with_history` | [pps_rl.h:50](../src/xdp/utils/pps_rl.h#L50) | 2 | `rl_window_bump` 104<br>`rl_cl_stats_lru_update` 57 |
| `rl_window_bump` | [pps_rl.h:101](../src/xdp/utils/pps_rl.h#L101) | 2 | `pps_rl_bump` 112<br>`rl_cl_stats_bump` 15 |
| `icmp_global_rl_check` | [pps_rl.h:206](../src/xdp/utils/pps_rl.h#L206) | 2 | `prefilter_icmp4` 228<br>`prefilter_icmp6` 361 |
| `is_mcast_or_bcast_dst` | [prefilter.h:129](../src/xdp/utils/prefilter.h#L129) | 2 | `prefilter_icmp4` 172<br>`transport_drop_reason` 379 |
| `transport_drop_reason` | [prefilter.h:376](../src/xdp/utils/prefilter.h#L376) | 2 | `prefilter_tcp_junk` 597<br>`prefilter_udp_junk` 779 |
| `rl_cl_stats_bump` | [rl.c:13](../src/xdp/utils/rl.c#L13) | 2 | `update_ip_stats` 75<br>`outbound_udp_port_commit` 157 |
| `update_ip_stats` | [rl.c:64](../src/xdp/utils/rl.c#L64) | 2 | `xdp_prog_eval` 407, 417 |
| `update_flow_stats` | [rl.c:86](../src/xdp/utils/rl.c#L86) | 2 | `xdp_prog_eval` 410<br>`handle_outbound_udp_unconn` 591 |
| `update_flow6_stats` | [rl.c:98](../src/xdp/utils/rl.c#L98) | 2 | `xdp_prog_eval` 420<br>`handle_outbound_udp_unconn` 596 |
| `port_scan_strike_update` | [stage7.h:35](../src/xdp/utils/stage7.h#L35) | 2 | `port_scan_strike4` 90<br>`port_scan_strike6` 96 |
| `scan_drop` | [stage7.h:103](../src/xdp/utils/stage7.h#L103) | 2 | `check_allow_guards` 454<br>`handle_filter_drop` 862 |
| `retire_syn_allow_cache` | [stage7.h:263](../src/xdp/utils/stage7.h#L263) | 2 | `check_allow_guards` 358, 379 |
| `udp_hard_exceeded` | [stage7.h:509](../src/xdp/utils/stage7.h#L509) | 2 | `handle_outbound_udp_unconn` 577<br>`finish_outbound_udp_unconn_defer` 718 |
| `rollback_udp_ban` | [stage7.h:667](../src/xdp/utils/stage7.h#L667) | 2 | `finish_outbound_udp_unconn_defer` 733, 735 |
| `sample_log_slot` | [stage7.h:757](../src/xdp/utils/stage7.h#L757) | 2 | `sample_allow_log` 769<br>`sample_drop_log` 776 |
| `count_filter_stat` | [stage7.h:781](../src/xdp/utils/stage7.h#L781) | 2 | `xdp_prog_eval` 638<br>`handle_filter_drop` 892 |
| `pack_ports` | [tuple.h:6](../src/xdp/utils/tuple.h#L6) | 2 | `has_inbound_udp_sock` 164<br>`is_local_outbound_flow` 160 |

### 1 references

| Function | Definition | Sites | Callers and lines |
|---|---|---:|---|
| `ipv4_mask_be` | [ip_policy.h:12](../src/common/ip_policy.h#L12) | 1 | `is_ip_in_range` 28 |
| `is_spoofed_syn_port` | [port_policy.h:33](../src/common/port_policy.h#L33) | 1 | `prefilter_tcp_junk` 657 |
| `is_tcp_junk_port` | [port_policy.h:38](../src/common/port_policy.h#L38) | 1 | `TCP_JUNK_DST` 44 |
| `match_udp_amp_port` | [port_policy.h:48](../src/common/port_policy.h#L48) | 1 | `is_udp_amp_port` 737 |
| `is_udp_junk_port` | [port_policy.h:53](../src/common/port_policy.h#L53) | 1 | `UDP_JUNK_DST` 59 |
| `cache_flow_over_limit` | [rate_limits.h:13](../src/common/rate_limits.h#L13) | 1 | `xdp_prog_eval` 428 |
| `cache_ip_over_limit` | [rate_limits.h:18](../src/common/rate_limits.h#L18) | 1 | `xdp_prog_eval` 434 |
| `xdp_prog_eval` | [prog.c:27](../src/xdp/prog.c#L27) | 1 | `xdp_prog_main` 661 |
| `revoke_banned_peer` | [block.h:46](../src/xdp/utils/block.h#L46) | 1 | `install_auto_block` 108 |
| `is_trusted_src4` | [block.h:253](../src/xdp/utils/block.h#L253) | 1 | `block_src4_with_log` 295 |
| `is_trusted_src6` | [block.h:260](../src/xdp/utils/block.h#L260) | 1 | `block_src6_with_log` 340 |
| `abuse_score4` | [block.h:579](../src/xdp/utils/block.h#L579) | 1 | `abuse_drop` 750 |
| `abuse_ban4` | [block.h:586](../src/xdp/utils/block.h#L586) | 1 | `abuse_drop` 756 |
| `abuse_score6` | [block.h:602](../src/xdp/utils/block.h#L602) | 1 | `abuse_drop` 762 |
| `abuse_ban6` | [block.h:609](../src/xdp/utils/block.h#L609) | 1 | `abuse_drop` 767 |
| `sockops_refund_active` | [block.h:626](../src/xdp/utils/block.h#L626) | 1 | `check_allow_guards` 490 |
| `abuse_pending_ban` | [block.h:714](../src/xdp/utils/block.h#L714) | 1 | `check_allow_guards` 386 |
| `check_ip_range_drop` | [helpers.c:11](../src/xdp/utils/helpers.c#L11) | 1 | `prefilter_block_map` 116 |
| `xdp_load_acq_u64` | [helpers.h:165](../src/xdp/utils/helpers.h#L165), [helpers.h:174](../src/xdp/utils/helpers.h#L174) | 1 | `allow_valid_gen` 188 |
| `allow_valid` | [helpers.h:193](../src/xdp/utils/helpers.h#L193) | 1 | `shield_valid` 207 |
| `has_outbound_ip_shield` | [helpers.h:211](../src/xdp/utils/helpers.h#L211) | 1 | `handle_filter_drop` 837 |
| `has_allow_ip_shield` | [helpers.h:236](../src/xdp/utils/helpers.h#L236) | 1 | `check_handshake_icmp_rl` 214 |
| `lookup_inbound_tcp4` | [inbound.h:60](../src/xdp/utils/inbound.h#L60) | 1 | `lookup_inbound_tcp` 111 |
| `lookup_inbound_tcp6` | [inbound.h:80](../src/xdp/utils/inbound.h#L80) | 1 | `lookup_inbound_tcp` 116 |
| `lookup_inbound_tcp` | [inbound.h:100](../src/xdp/utils/inbound.h#L100) | 1 | `check_allow_guards` 429 |
| `has_inbound_udp_sock4` | [inbound.h:123](../src/xdp/utils/inbound.h#L123) | 1 | `has_inbound_udp_sock` 172 |
| `has_inbound_udp_sock6` | [inbound.h:139](../src/xdp/utils/inbound.h#L139) | 1 | `has_inbound_udp_sock` 177 |
| `has_inbound_udp_sock` | [inbound.h:155](../src/xdp/utils/inbound.h#L155) | 1 | `check_allow_guards` 447 |
| `tcp_grant_matches_gen` | [inbound.h:206](../src/xdp/utils/inbound.h#L206) | 1 | `check_cached_tuple` 229 |
| `bind_udp_admission` | [inbound.h:252](../src/xdp/utils/inbound.h#L252) | 1 | `insert_cached_tuple` 359 |
| `touch_inbound_shield` | [inbound.h:291](../src/xdp/utils/inbound.h#L291) | 1 | `insert_cached_tuple` 350 |
| `allow_cache_insert4` | [inbound.h:365](../src/xdp/utils/inbound.h#L365) | 1 | `xdp_prog_eval` 605 |
| `allow_cache_insert6` | [inbound.h:385](../src/xdp/utils/inbound.h#L385) | 1 | `xdp_prog_eval` 610 |
| `classify_outbound_tcp_state` | [outbound.h:20](../src/xdp/utils/outbound.h#L20) | 1 | `lookup_outbound_sk` 82 |
| `lookup_outbound_sk4` | [outbound.h:85](../src/xdp/utils/outbound.h#L85) | 1 | `is_local_outbound_flow` 164 |
| `lookup_outbound_sk6` | [outbound.h:98](../src/xdp/utils/outbound.h#L98) | 1 | `is_local_outbound_flow` 169 |
| `is_local_outbound_flow` | [outbound.h:121](../src/xdp/utils/outbound.h#L121) | 1 | `xdp_prog_eval` 347 |
| `outbound_allow_ip_touch4` | [outbound.h:200](../src/xdp/utils/outbound.h#L200) | 1 | `outbound_allow_ip_touch` 225 |
| `outbound_allow_ip_touch6` | [outbound.h:206](../src/xdp/utils/outbound.h#L206) | 1 | `outbound_allow_ip_touch` 230 |
| `outbound_allow_ip_touch` | [outbound.h:212](../src/xdp/utils/outbound.h#L212) | 1 | `xdp_prog_eval` 367 |
| `outbound_log_cache_check` | [outbound.h:300](../src/xdp/utils/outbound.h#L300) | 1 | `should_log_outbound_flow` 358 |
| `syn_ip_rl_check4` | [pps_rl.h:163](../src/xdp/utils/pps_rl.h#L163) | 1 | `check_handshake_icmp_rl` 186 |
| `syn_ip_rl_check6` | [pps_rl.h:169](../src/xdp/utils/pps_rl.h#L169) | 1 | `check_handshake_icmp_rl` 191 |
| `syn_global_rl_check` | [pps_rl.h:177](../src/xdp/utils/pps_rl.h#L177) | 1 | `check_handshake_icmp_rl` 175 |
| `icmp_ip_rl_check4` | [pps_rl.h:191](../src/xdp/utils/pps_rl.h#L191) | 1 | `check_handshake_icmp_rl` 234 |
| `icmp_ip_rl_check6` | [pps_rl.h:198](../src/xdp/utils/pps_rl.h#L198) | 1 | `check_handshake_icmp_rl` 240 |
| `tcp_no_sock_global_rl_check` | [pps_rl.h:219](../src/xdp/utils/pps_rl.h#L219) | 1 | `check_allow_guards` 469 |
| `prefilter_arp` | [prefilter.h:33](../src/xdp/utils/prefilter.h#L33) | 1 | `xdp_prog_eval` 43 |
| `prefilter_block_map` | [prefilter.h:85](../src/xdp/utils/prefilter.h#L85) | 1 | `xdp_prog_eval` 219 |
| `prefilter_icmp4` | [prefilter.h:154](../src/xdp/utils/prefilter.h#L154) | 1 | `xdp_prog_eval` 247 |
| `prefilter_icmp6` | [prefilter.h:241](../src/xdp/utils/prefilter.h#L241) | 1 | `xdp_prog_eval` 262 |
| `scan_syn_option` | [prefilter.h:407](../src/xdp/utils/prefilter.h#L407) | 1 | `tcp_inspect_syn_options` 552 |
| `tcp_inspect_syn_options` | [prefilter.h:531](../src/xdp/utils/prefilter.h#L531) | 1 | `prefilter_tcp_junk` 668 |
| `prefilter_tcp_junk` | [prefilter.h:566](../src/xdp/utils/prefilter.h#L566) | 1 | `xdp_prog_eval` 289 |
| `is_udp_amp_port` | [prefilter.h:729](../src/xdp/utils/prefilter.h#L729) | 1 | `prefilter_udp_junk` 798 |
| `prefilter_udp_junk` | [prefilter.h:740](../src/xdp/utils/prefilter.h#L740) | 1 | `xdp_prog_eval` 311 |
| `lru_insert_cl` | [rl.c:19](../src/xdp/utils/rl.c#L19) | 1 | `rl_cl_stats_lru_update` 54 |
| `lru_insert_ip` | [rl.c:33](../src/xdp/utils/rl.c#L33) | 1 | `update_ip_stats` 72 |
| `update_outbound_udp_ip_stats` | [rl.c:112](../src/xdp/utils/rl.c#L112) | 1 | `handle_outbound_udp_unconn` 563 |
| `update_outbound_udp_ip6_stats` | [rl.c:118](../src/xdp/utils/rl.c#L118) | 1 | `handle_outbound_udp_unconn` 568 |
| `outbound_udp_port_stats_get` | [rl.c:126](../src/xdp/utils/rl.c#L126) | 1 | `handle_outbound_udp_unconn` 547 |
| `outbound_udp_port_is_saturated` | [rl.c:136](../src/xdp/utils/rl.c#L136) | 1 | `handle_outbound_udp_unconn` 548 |
| `outbound_udp_port_commit` | [rl.c:148](../src/xdp/utils/rl.c#L148) | 1 | `handle_outbound_udp_unconn` 623 |
| `revoke_inbound_allow_shield` | [stage7.h:15](../src/xdp/utils/stage7.h#L15) | 1 | `xdp_prog_eval` 561 |
| `port_scan_strike4` | [stage7.h:88](../src/xdp/utils/stage7.h#L88) | 1 | `scan_drop` 110 |
| `port_scan_strike6` | [stage7.h:94](../src/xdp/utils/stage7.h#L94) | 1 | `scan_drop` 113 |
| `check_handshake_icmp_rl` | [stage7.h:140](../src/xdp/utils/stage7.h#L140) | 1 | `check_allow_guards` 365 |
| `check_allow_guards` | [stage7.h:288](../src/xdp/utils/stage7.h#L288) | 1 | `xdp_prog_eval` 581 |
| `handle_outbound_udp_unconn` | [stage7.h:523](../src/xdp/utils/stage7.h#L523) | 1 | `xdp_prog_eval` 383 |
| `claim_udp_ban` | [stage7.h:647](../src/xdp/utils/stage7.h#L647) | 1 | `finish_outbound_udp_unconn_defer` 719 |
| `finish_outbound_udp_unconn_defer` | [stage7.h:675](../src/xdp/utils/stage7.h#L675) | 1 | `xdp_prog_eval` 547 |
| `sample_allow_log` | [stage7.h:765](../src/xdp/utils/stage7.h#L765) | 1 | `xdp_prog_eval` 618 |
| `sample_drop_log` | [stage7.h:772](../src/xdp/utils/stage7.h#L772) | 1 | `handle_filter_drop` 875 |
| `handle_filter_drop` | [stage7.h:789](../src/xdp/utils/stage7.h#L789) | 1 | `xdp_prog_eval` 567 |

### 0 references

| Function | Definition | Sites | Callers and lines |
|---|---|---:|---|
| `xdp_reason_get_meta` | [reasons.h:136](../src/common/reasons.h#L136) | 0 | — |
| `xdp_layer_name` | [reasons.h:152](../src/common/reasons.h#L152) | 0 | — |
| `port_scan_strikes` | [types.h:240](../src/common/types.h#L240) | 0 | — |
| `abuse_points` | [types.h:256](../src/common/types.h#L256) | 0 | — |
| `abuse_pending_syn` | [types.h:261](../src/common/types.h#L261) | 0 | — |
| `xdp_prog_main` | [prog.c:650](../src/xdp/prog.c#L650) | 0 | — |
| `xdpfw_sockops` | [prog.c:744](../src/xdp/prog.c#L744) | 0 | — |
