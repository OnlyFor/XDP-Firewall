> [English](../hotspot_callchains.md) | **简体中文**

# 数据面函数全量总览、热点反向调用链与循环边界说明

单包判决见[报文流转图](packet_flow.md)。本文从共享函数沿调用方反查到 [prog.c](../../src/xdp/prog.c)。例如 `install_auto_block ← ban_source4 ← block_src4_with_log ← abuse_ban4 ← abuse_drop` 与 `install_auto_block ← ban_source4 ← handle_filter_drop` 共用写表函数，日志约定却不同。

在 [xdp](../../src/xdp/) 和 [common](../../src/common/) 中共有 **174 个不同函数名**。直接调用、宏体调用与 `bpf_loop` 回调引用均按书写位置计一次，含互斥和未启用分支。排除注释、声明、定义、外部函数和宏展开副本。读写原语各自的两套实现按同名合并。本文把至少三处引用称为热点，运行频率需另行测量。

| 引用次数 | ≥3 | 2 | 1 | 0 |
|---|---:|---:|---:|---:|
| 函数数 | 42 | 51 | 74 | 7 |

## 封禁与计分路径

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

六处 `abuse_drop` 传主机字节序端口。第 31 位在计分时表示 `ABUSE_IGNORE_SHIELD`，封禁时对应 `BAN_IGNORE_SHIELD`。计分包装函数先清该位再解码类别。两个阶段仍排除不可封源。

| 入口 | 权重 | `is_syn` | `ignore_shield` | 返回 0 后的处理 |
|---|---:|---:|---:|---|
| `prefilter.h` 684 / 872 / 901 | 3 | 0 | 1 | 保留 SYN 选项或载荷、QUIC、WG 原丢弃原因 |
| `stage7.h` 387 | 0 | 0 | 1 | 检查待封记录后继续守卫 |
| `stage7.h` 479 | 2 | 0 | 0 | 非临时端口孤儿包记 `DROP_TCP_NO_SOCK` |
| `stage7.h` 491 | 2 | 1 | 0 | 监听端口 SYN 继续放行，不缓存 |

`abuse_strike_update` 将总分、待退半连接分、待退空连分依次存入位 0–15、16–31、32–47。类别 0 无冷却，类别 1 冷却 3 秒。类别 2 从 `abuse_empty_conn_impl` 直入，+2、冷却 2 秒，忽略护盾。balanced 默认 60 秒内 10 分，封禁 1800 秒。`get_abuse_cfg` 优先读运行时档位，失败回落编译值。已满分的空连关闭仍可再次撤销入站有效期与 UDP ID。XDP 重试退避 250 毫秒。已封或新封删除积分，退避或失败记 `DROP_ABUSE_STRIKE_FAILED`。退分只扣对应待退字段和总分，默认上限 2，显式源 ALLOW 退空连分上限 65535。

### 封禁标志与日志字段

`I` 表示 `BAN_IGNORE_SHIELD`，`R` 表示 `BAN_REVOKE_ON_FAILURE`，`C` 表示 `BAN_CHECK_UDP_CLAIM`。`BAN_DEFAULT` 尊重任一有效护盾。`R` 只在已取得守卫且封禁表写入失败时生效。

| 路径 | 标志 | 秒数 | 日志 `ip_pps` |
|---|---|---|---|
| TCP / UDP 垃圾包 | I | `get_scanner_block_time`（UDP 默认关闭） | 0 |
| `scan_drop` | I | `get_scanner_block_time` | `PORT_SCAN_STRIKES` (3) |
| `abuse_ban4/6` | I / `BAN_DEFAULT` | `get_abuse_cfg().block_time` | 总分 |
| ICMP | `BAN_DEFAULT` | `ICMP_IP_BLOCK_TIME` (0) | `icmp_pps` |
| SYN / QUIC 41–200 PPS | `BAN_DEFAULT` | 300 | `syn_pps` |
| SYN / QUIC >200 PPS | I + R | 300 | `syn_pps` |
| UDP Tier 2 | I + R (+ C) | 300 | `ip_pps ? ip_pps : flow_pps` |
| `handle_filter_drop` | R | `rule->block_time` | `rule->ip_pps` |

`is_non_blockable_src4` 覆盖 10/8、100.64/10、127/8、169.254/16、172.16/12、192.168/16、首字节 ≥224 以及全零地址。IPv6 判断首字节为 0 或 ≥0xfc。编译对应 ARP/NDP 过滤后还检查本机地址。在自动封禁慢路径（`block_src{4,6}_with_log`）中，`is_trusted_src4/6` 还会额外查询只读表 `map_trusted_ip`（IPv4 LPM 树）与 `map_trusted_ip6`（IPv6 哈希，由显式 `src_ip`/`src_ip6` ALLOW 规则提取并尊重前序无条件源 DROP 覆盖），命中即返回 `BLOCK_NON_BLOCKABLE`，确保受信源绝不会被自动封禁。`is_my_ip4/6` 默认先比对只读段中最多四项，溢出再查 `map_my_ip` 或 `map_my_ip6`。目的检查另受运行期开关控制。

扫描计数跨 TCP 和 UDP 共用目的端口，记住最近两个计分端口，默认 600 秒内三次触发。符合条件的 DROP 规则和无监听路径均可调用 `scan_drop`，只有后者包含出站端口纯 SYN。成功清扫描状态，失败或退避由扫描路径自行记丢弃原因。垃圾包不论封禁结果均保留原原因。

`install_auto_block` 争取单源守卫。手动或 GC 持有时停止重试，XDP 持有时可识别已发布的足期封禁。取得守卫后，失效的 UDP 认领取消操作，永久或足期封禁保持原样。新增或延长成功撤销双盾及 UDP 准入。`record_ban_result` 统计成功、取消、繁忙、容量或其他错误。已有足期封禁跳过该计数和自动事件。

## 缓存、元组与代次

`block_src_with_log_ex` 和 `abuse_drop` 共用 `ban_frame_len4/6` 和 `PACK_BAN_PACKET`，IPv4 还共用 `pack_ban_addrs4`。普通路径与 `abuse_ban4/6` 分别通过 `pack_ban_reason4/6` 编码原因和时长。IPv6 调用前用 `BAN_SEC24` 限制秒数。`BLOCK_RESULT_IS_APPLIED` 只判断封禁是否已满足，覆盖新增、延长和已有足期封禁。扫描、异常积分和未连接 UDP 共用此判断，只有新增或延长才触发自动封禁日志。

`pack_ports_proto` 在位 0、16、32 起分别放源端口、目的端口和协议。socket 与缓存键使用网络序端口。封禁路径使用主机序端口，位 40 起存长度，位 56 起存标志。IPv6 将秒数、原因和 PPS 压入 24/8/32 位，秒数和 PPS 饱和截断。`init_sock_tuple4/6` 填充所选地址族，`init_allow_key4/6` 先清空整个键再填充。

| `cache_request` 模式（位 40 起） | 调用方 | 当前代有效元组 |
|---|---|---|
| `ALLOW_CACHE_LOOKUP` | Fast Path C | UDP 需非零同 ID，不符保留。TCP 需有效且同 ID 的入站授权，不符删除。 |
| `ALLOW_CACHE_OVER_RATE` | Fast Path C | 删除并返回未命中 |
| `ALLOW_CACHE_NEW_SYN` | `retire_syn_allow_cache` | 删除并返回未命中，UDP ID 为零 |

`policy_generation` 用于选规则 bank、扫描后检测翻代和写缓存前复核。另三处用于入站盾校验、缓存查询、替换已有授权前抢占 `ALLOW_GENERATION_BUSY`。`allow_valid_gen` 要求代次相等且有效期严格晚于当前时间。出站盾单看有效期。`block_active` 除 Stage 2 外还用于出站写入、TCP 授权和 UDP 绑定复查。发现封禁时删除该源护盾条目或尝试回滚新分配的 UDP ID。最后的元组写入独立执行，可能单独失败。

## 速率窗口与统计

`rl_exceeds` 对启用的任一维度用严格大于判断。BPS 字段按一秒窗口统计字节。流更新传 `unconn=0`，未连接 UDP 专用源更新传 1。`hard_history` 的最高**两位**存代次，低位在认领前记录上窗年龄与本窗首次超限，认领后改存标记与 61 位时间戳。认领、守卫内复核与回滚共用 `udp_claim_token`。`rl_window_elapsed` 使用有符号比较，窗口忙时跳过饱和短路。`pps_rl_bump` 复用窗口但不统计字节。全局桶覆盖握手（2000）、ICMP 回显与错误（各 200）、孤儿 ACK（100）。单源 LRU 按地址族以及握手和 ICMP 分开。

| `log_filter_msg` | `filter_id` | 标志与时间 | 抽样 |
|---|---|---|---|
| A | `-XDP_REASON_ALLOW_OUTBOUND` | 0 / 0 | TCP_NEW 每元组 1 秒，已连接 UDP 滑动 60 秒 |
| B | `-XDP_REASON_ALLOW_OUTBOUND` | OUTBOUND_UNCONN / 0 | 本地端点 1 秒，事件保留真实对端 |
| DROP | `config_idx` | RULE_SNAPSHOT 加可选 BLOCK_SHIELDED/FAILED/SKIPPED / `block_time` | 成功直记，已有不记，其余每规则 1 秒，失败独立 |
| ALLOW | `config_idx` | RULE_SNAPSHOT + RULE_ALLOW / `cached ? allow_time : 0` | 成功缓存 TCP 直记，其余 NORMAL 或 PASS_ONLY 每规则 1 秒 |

自动封禁走 `emit_auto_ban_log`，使用负原因 ID 和按 IP 推算的帧长（IPv4 总长加 14 或 IPv6 载荷加 54，上限 65535）。两种写入均统计环形缓冲区预留失败。`pass_with_reason` 和 `drop_with_reason` 调用 `inc_pkt_stats`。Stage 2 按开关计数，`scan_drop` 自行记账，`abuse_drop` 在统计可用时直接递增 `stats->cnt`。规则计数与外层字节、分族计数相互独立。

## 循环边界与验证器

源码有 11 处，默认预处理后、优化前保留 9 处。规则循环三选一，关闭其他功能还会减少。展开指令表达编译意图，实际目标文件和内核验证结果需按[测试指南](testing.md)另行检查。

| 位置 | 上界 | 策略 |
|---|---|---|
| `prog.c:513/521/529` | `MAX_FILTERS` (1000) | `USE_BPF_FOR` → `bpf_for`, else `USE_NEW_LOOP` → `bpf_loop`, else `for` + `unroll 30` |
| `prefilter.h:552` | 40 | `bpf_loop` → `scan_syn_option` |
| `block.h:77` | `BAN_GUARD_RETRIES` (8) | `unroll(disable)` |
| `block.h:538`, `stage7.h:51` | 2 | `unroll` (CAS) |
| `block.h:645/670` | 4 | `unroll` (CAS) |
| `helpers.h:58/97` | `RODATA_MAX_MY_IPS` / `RODATA_MAX_MY_IP6S` (4) | `unroll` |

竞争下有限次 CAS 可能耗尽而未更新。`__noinline` 标记子程序边界，包括 `lookup_inbound_tcp6`、`claim_udp_ban` 等单点包装。仅凭引用次数无法判断栈占用或验证成本。两处 `xdp_store_rel_u64` 分别发布授权代次与共享窗口截止时间。[helpers.h](../../src/xdp/utils/helpers.h#L164) 按编译条件选择原生 acquire/release 或 volatile 读取加屏障与原子交换。

## 全量反向索引

函数定义可点击跳转。调用方后的数字是**调用方所在文件**的行号。全大写调用方为宏，其中 `PACK_BAN_PACKET` 定义在 `block.h`。`sockops_handle_peer` 接收 IPv4、映射 IPv4 和原生 IPv6，关闭辅助函数各自的两处引用属于互斥构建。零引用组包括两个内核入口、两个元数据辅助函数和三个测试解包函数。

### ≥3 处引用

| 函数 | 定义 | 处数 | 调用方与行号 |
|---|---|---:|---|
| `rl_exceeds` | [rate_limits.h:7](../../src/common/rate_limits.h#L7) | 7 | `cache_flow_over_limit` 15<br>`cache_ip_over_limit` 20<br>`outbound_udp_port_is_saturated` 145<br>`outbound_udp_port_commit` 159<br>`udp_hard_exceeded` 511<br>`handle_outbound_udp_unconn` 571, 599 |
| `tcp_is_pure_syn` | [tcp_policy.h:8](../../src/common/tcp_policy.h#L8) | 3 | `xdp_prog_eval` 295<br>`classify_inbound_tcp` 43<br>`prefilter_tcp_junk` 655 |
| `sockops_handle_peer` | [prog.c:696](../../src/xdp/prog.c#L696) | 3 | `xdpfw_sockops` 770, 781, 790 |
| `block_active` | [block.h:7](../../src/xdp/utils/block.h#L7) | 4 | `bind_udp_admission` 277<br>`insert_cached_tuple` 351<br>`touch_outbound_shield` 196<br>`prefilter_block_map` 107 |
| `record_ban_result` | [block.h:29](../../src/xdp/utils/block.h#L29) | 4 | `install_auto_block` 95, 110, 112, 124 |
| `is_non_blockable_src4` | [block.h:132](../../src/xdp/utils/block.h#L132) | 6 | `xdpfw_sockops` 769, 780<br>`block_src4_with_log` 290<br>`abuse_score4` 581<br>`scan_drop` 109<br>`handle_filter_drop` 845 |
| `is_non_blockable_src6` | [block.h:159](../../src/xdp/utils/block.h#L159) | 5 | `xdpfw_sockops` 789<br>`block_src6_with_log` 335<br>`abuse_score6` 604<br>`scan_drop` 112<br>`handle_filter_drop` 848 |
| `is_peer_shielded` | [block.h:189](../../src/xdp/utils/block.h#L189) | 4 | `block_src4_with_log` 301<br>`block_src6_with_log` 347<br>`abuse_score4` 582<br>`abuse_score6` 605 |
| `block_src_with_log_ex` | [block.h:414](../../src/xdp/utils/block.h#L414) | 6 | `junk_block_src` 469<br>`udp_junk_block_src` 476<br>`scan_drop` 121<br>`check_handshake_icmp_rl` 202, 246<br>`finish_outbound_udp_unconn_defer` 726 |
| `get_scanner_block_time` | [block.h:455](../../src/xdp/utils/block.h#L455) | 3 | `junk_block_src` 470<br>`udp_junk_block_src` 477<br>`scan_drop` 123 |
| `junk_block_src` | [block.h:466](../../src/xdp/utils/block.h#L466) | 8 | `prefilter_tcp_junk` 601, 611, 620, 649, 660, 696, 705, 714 |
| `udp_junk_block_src` | [block.h:474](../../src/xdp/utils/block.h#L474) | 3 | `prefilter_udp_junk` 783, 792, 807 |
| `get_abuse_cfg` | [block.h:483](../../src/xdp/utils/block.h#L483) | 4 | `abuse_strike_update` 501<br>`abuse_ban4` 589<br>`abuse_ban6` 612<br>`abuse_pending_ban` 727 |
| `abuse_strike_update` | [block.h:499](../../src/xdp/utils/block.h#L499) | 3 | `abuse_score4` 583<br>`abuse_score6` 606<br>`abuse_empty_conn_impl` 699 |
| `abuse_refund_empty` | [block.h:665](../../src/xdp/utils/block.h#L665) | 3 | `abuse_empty_conn_impl` 695<br>`check_allow_guards` 349, 351 |
| `abuse_drop` | [block.h:735](../../src/xdp/utils/block.h#L735) | 6 | `prefilter_tcp_junk` 684<br>`prefilter_udp_junk` 872, 901<br>`check_allow_guards` 387, 479, 491 |
| `is_my_ip4` | [helpers.h:54](../../src/xdp/utils/helpers.h#L54) | 4 | `xdp_prog_eval` 117<br>`is_non_blockable_src4` 148<br>`prefilter_arp` 62, 70 |
| `is_ndp_filter_enabled` | [helpers.h:73](../../src/xdp/utils/helpers.h#L73) | 3 | `xdp_prog_eval` 194<br>`prefilter_icmp6` 295, 322 |
| `is_my_ip6` | [helpers.h:91](../../src/xdp/utils/helpers.h#L91) | 4 | `xdp_prog_eval` 194<br>`is_non_blockable_src6` 167<br>`prefilter_icmp6` 299, 322 |
| `policy_generation` | [helpers.h:151](../../src/xdp/utils/helpers.h#L151) | 6 | `xdp_prog_eval` 488, 538, 597<br>`allow_valid` 195<br>`check_cached_tuple` 221<br>`touch_inbound_shield` 322 |
| `allow_valid_gen` | [helpers.h:186](../../src/xdp/utils/helpers.h#L186) | 3 | `allow_valid` 195<br>`tcp_grant_matches_gen` 209<br>`check_cached_tuple` 222 |
| `outbound_shield_valid` | [helpers.h:198](../../src/xdp/utils/helpers.h#L198) | 3 | `shield_valid` 206<br>`has_outbound_ip_shield` 224, 230 |
| `shield_valid` | [helpers.h:203](../../src/xdp/utils/helpers.h#L203) | 3 | `is_peer_shielded` 192<br>`has_allow_ip_shield` 249, 255 |
| `revoke_udp_admission` | [helpers.h:264](../../src/xdp/utils/helpers.h#L264) | 4 | `revoke_banned_peer` 52, 61<br>`abuse_empty_conn_impl` 678, 681 |
| `cache_request` | [inbound.h:201](../../src/xdp/utils/inbound.h#L201) | 4 | `xdp_prog_eval` 463, 468<br>`retire_syn_allow_cache` 274, 277 |
| `log_filter_msg` | [logging.c:28](../../src/xdp/utils/logging.c#L28) | 4 | `xdp_prog_eval` 373, 620<br>`handle_outbound_udp_unconn` 633<br>`handle_filter_drop` 882 |
| `touch_outbound_shield` | [outbound.h:177](../../src/xdp/utils/outbound.h#L177) | 4 | `sockops_handle_peer` 721, 725<br>`outbound_allow_ip_touch4` 202<br>`outbound_allow_ip_touch6` 208 |
| `rl_window_elapsed` | [pps_rl.h:5](../../src/xdp/utils/pps_rl.h#L5) | 3 | `rl_window_bump_with_history` 66<br>`pps_rl_global_check` 150<br>`outbound_udp_port_is_saturated` 138 |
| `udp_claim_token` | [pps_rl.h:21](../../src/xdp/utils/pps_rl.h#L21) | 3 | `install_auto_block` 92<br>`claim_udp_ban` 660<br>`rollback_udp_ban` 670 |
| `pps_rl_bump` | [pps_rl.h:110](../../src/xdp/utils/pps_rl.h#L110) | 3 | `pps_rl_lru_check` 124, 134<br>`pps_rl_global_check` 158 |
| `pps_rl_lru_check` | [pps_rl.h:119](../../src/xdp/utils/pps_rl.h#L119) | 4 | `syn_ip_rl_check4` 165<br>`syn_ip_rl_check6` 171<br>`icmp_ip_rl_check4` 193<br>`icmp_ip_rl_check6` 200 |
| `pps_rl_global_check` | [pps_rl.h:143](../../src/xdp/utils/pps_rl.h#L143) | 3 | `syn_global_rl_check` 185<br>`icmp_global_rl_check` 214<br>`tcp_no_sock_global_rl_check` 227 |
| `rl_cl_stats_lru_update` | [rl.c:47](../../src/xdp/utils/rl.c#L47) | 4 | `update_flow_stats` 94<br>`update_flow6_stats` 106<br>`update_outbound_udp_ip_stats` 114<br>`update_outbound_udp_ip6_stats` 120 |
| `process_rule` | [rule.c:12](../../src/xdp/utils/rule.c#L12) | 3 | `xdp_prog_eval` 515, 521, 531 |
| `inc_pkt_stats` | [stats.c:3](../../src/xdp/utils/stats.c#L3) | 6 | `prefilter_block_map` 110, 119<br>`scan_drop` 118, 134<br>`pass_with_reason` 15<br>`drop_with_reason` 23 |
| `pass_with_reason` | [stats.h:13](../../src/xdp/utils/stats.h#L13) | 13 | `xdp_prog_eval` 356, 377, 474, 632, 634, 639, 643, 645, 646<br>`prefilter_arp` 79<br>`prefilter_icmp6` 306<br>`handle_outbound_udp_unconn` 641<br>`finish_outbound_udp_unconn_defer` 705 |
| `drop_with_reason` | [stats.h:21](../../src/xdp/utils/stats.h#L21) | 67 | `xdp_prog_eval` 38, 53, 79, 103, 113, 133, 144, 172, 182, 189, 196, 205, 231, 244, 259, 286, 308, 360, 541<br>`prefilter_arp` 41, 52, 64, 72<br>`prefilter_icmp4` 174, 193, 212, 221, 230<br>`prefilter_icmp6` 270, 280, 288, 301, 319, 324, 343, 352, 363<br>`prefilter_tcp_junk` 591, 603, 613, 622, 633, 644, 651, 662, 688, 698, 707, 716<br>`prefilter_udp_junk` 771, 785, 794, 800, 809, 876, 905<br>`check_handshake_icmp_rl` 177, 210, 216, 249<br>`check_allow_guards` 485<br>`handle_outbound_udp_unconn` 550, 625<br>`finish_outbound_udp_unconn_defer` 741, 745, 752<br>`handle_filter_drop` 893 |
| `pack_ports_proto` | [tuple.h:12](../../src/xdp/utils/tuple.h#L12) | 6 | `xdp_prog_eval` 457, 601<br>`outbound_log_cache_check` 316<br>`should_log_outbound_flow` 364<br>`retire_syn_allow_cache` 272<br>`PACK_BAN_PACKET` 364 |
| `init_allow_key4` | [tuple.h:17](../../src/xdp/utils/tuple.h#L17) | 3 | `allow_cache_check4` 239<br>`allow_cache_insert4` 368<br>`outbound_log_cache_check4` 267 |
| `init_allow_key6` | [tuple.h:28](../../src/xdp/utils/tuple.h#L28) | 3 | `allow_cache_check6` 379<br>`allow_cache_insert6` 388<br>`outbound_log_cache_check6` 289 |
| `init_sock_tuple4` | [tuple.h:41](../../src/xdp/utils/tuple.h#L41) | 3 | `lookup_inbound_tcp4` 63<br>`has_inbound_udp_sock4` 126<br>`lookup_outbound_sk4` 93 |
| `init_sock_tuple6` | [tuple.h:51](../../src/xdp/utils/tuple.h#L51) | 3 | `lookup_inbound_tcp6` 83<br>`has_inbound_udp_sock6` 142<br>`lookup_outbound_sk6` 106 |

### 2 处引用

| 函数 | 定义 | 处数 | 调用方与行号 |
|---|---|---:|---|
| `is_ip_in_range` | [ip_policy.h:24](../../src/common/ip_policy.h#L24) | 2 | `process_rule` 68, 77 |
| `is_bcast_dhcp_reply` | [port_policy.h:20](../../src/common/port_policy.h#L20) | 2 | `xdp_prog_eval` 126<br>`prefilter_udp_junk` 777 |
| `tcp_ae` | [tcp_policy.h:14](../../src/common/tcp_policy.h#L14) | 2 | `prefilter_tcp_junk` 639<br>`TCP_SYNACK_NEEDS_SOCKET` 25 |
| `ban_in_force` | [types.h:7](../../src/common/types.h#L7) | 2 | `block_active` 10<br>`install_auto_block` 120 |
| `port_scan_pack` | [types.h:235](../../src/common/types.h#L235) | 2 | `port_scan_strike_update` 61, 80 |
| `sockops_had_real_exchange` | [prog.c:686](../../src/xdp/prog.c#L686) | 2 | `sockops_handle_peer` 735, 737 |
| `install_auto_block` | [block.h:69](../../src/xdp/utils/block.h#L69) | 2 | `ban_source4` 179<br>`ban_source6` 185 |
| `ban_source4` | [block.h:177](../../src/xdp/utils/block.h#L177) | 2 | `block_src4_with_log` 307<br>`handle_filter_drop` 846 |
| `ban_source6` | [block.h:183](../../src/xdp/utils/block.h#L183) | 2 | `block_src6_with_log` 354<br>`handle_filter_drop` 849 |
| `emit_auto_ban_log` | [block.h:205](../../src/xdp/utils/block.h#L205) | 2 | `block_src4_with_log` 311<br>`block_src6_with_log` 365 |
| `block_src4_with_log` | [block.h:273](../../src/xdp/utils/block.h#L273) | 2 | `block_src_with_log_ex` 439<br>`abuse_ban4` 591 |
| `block_src6_with_log` | [block.h:328](../../src/xdp/utils/block.h#L328) | 2 | `block_src_with_log_ex` 448<br>`abuse_ban6` 614 |
| `ban_frame_len4` | [block.h:375](../../src/xdp/utils/block.h#L375) | 2 | `block_src_with_log_ex` 435<br>`abuse_drop` 753 |
| `ban_frame_len6` | [block.h:382](../../src/xdp/utils/block.h#L382) | 2 | `block_src_with_log_ex` 444<br>`abuse_drop` 765 |
| `pack_ban_addrs4` | [block.h:394](../../src/xdp/utils/block.h#L394) | 2 | `block_src_with_log_ex` 436<br>`abuse_drop` 754 |
| `pack_ban_reason4` | [block.h:399](../../src/xdp/utils/block.h#L399) | 2 | `block_src_with_log_ex` 438<br>`abuse_ban4` 590 |
| `pack_ban_reason6` | [block.h:408](../../src/xdp/utils/block.h#L408) | 2 | `block_src_with_log_ex` 447<br>`abuse_ban6` 613 |
| `abuse_refund_syn_impl` | [block.h:637](../../src/xdp/utils/block.h#L637) | 2 | `sockops_handle_peer` 711, 713 |
| `abuse_empty_conn_impl` | [block.h:690](../../src/xdp/utils/block.h#L690) | 2 | `sockops_handle_peer` 733, 737 |
| `record_log_drop` | [helpers.h:27](../../src/xdp/utils/helpers.h#L27) | 2 | `emit_auto_ban_log` 213<br>`log_filter_msg` 84 |
| `is_arp_filter_enabled` | [helpers.h:36](../../src/xdp/utils/helpers.h#L36) | 2 | `xdp_prog_eval` 117<br>`prefilter_arp` 56 |
| `xdp_store_rel_u64` | [helpers.h:169](../../src/xdp/utils/helpers.h#L169), [helpers.h:180](../../src/xdp/utils/helpers.h#L180) | 2 | `touch_inbound_shield` 340<br>`rl_window_bump_with_history` 79 |
| `classify_orphan_tcp` | [inbound.h:20](../../src/xdp/utils/inbound.h#L20) | 2 | `classify_inbound_tcp` 43<br>`check_allow_guards` 463 |
| `classify_inbound_tcp` | [inbound.h:31](../../src/xdp/utils/inbound.h#L31) | 2 | `lookup_inbound_tcp4` 73<br>`lookup_inbound_tcp6` 93 |
| `check_cached_tuple` | [inbound.h:216](../../src/xdp/utils/inbound.h#L216) | 2 | `allow_cache_check4` 241<br>`allow_cache_check6` 381 |
| `allow_cache_check4` | [inbound.h:235](../../src/xdp/utils/inbound.h#L235) | 2 | `xdp_prog_eval` 463<br>`retire_syn_allow_cache` 274 |
| `insert_cached_tuple` | [inbound.h:344](../../src/xdp/utils/inbound.h#L344) | 2 | `allow_cache_insert4` 370<br>`allow_cache_insert6` 390 |
| `allow_cache_check6` | [inbound.h:375](../../src/xdp/utils/inbound.h#L375) | 2 | `xdp_prog_eval` 468<br>`retire_syn_allow_cache` 277 |
| `lookup_outbound_sk` | [outbound.h:46](../../src/xdp/utils/outbound.h#L46) | 2 | `lookup_outbound_sk4` 94<br>`lookup_outbound_sk6` 107 |
| `outbound_log_check_exp` | [outbound.h:237](../../src/xdp/utils/outbound.h#L237) | 2 | `outbound_log_cache_check4` 274<br>`outbound_log_cache_check6` 296 |
| `outbound_log_cache_check4` | [outbound.h:256](../../src/xdp/utils/outbound.h#L256) | 2 | `outbound_log_cache_check` 320<br>`should_log_outbound_flow` 368 |
| `outbound_log_cache_check6` | [outbound.h:278](../../src/xdp/utils/outbound.h#L278) | 2 | `outbound_log_cache_check` 325<br>`should_log_outbound_flow` 374 |
| `should_log_outbound_flow` | [outbound.h:343](../../src/xdp/utils/outbound.h#L343) | 2 | `xdp_prog_eval` 370<br>`handle_outbound_udp_unconn` 630 |
| `roll_udp_history` | [pps_rl.h:28](../../src/xdp/utils/pps_rl.h#L28) | 2 | `rl_window_bump_with_history` 56, 78 |
| `rl_window_bump_with_history` | [pps_rl.h:50](../../src/xdp/utils/pps_rl.h#L50) | 2 | `rl_window_bump` 104<br>`rl_cl_stats_lru_update` 57 |
| `rl_window_bump` | [pps_rl.h:101](../../src/xdp/utils/pps_rl.h#L101) | 2 | `pps_rl_bump` 112<br>`rl_cl_stats_bump` 15 |
| `icmp_global_rl_check` | [pps_rl.h:206](../../src/xdp/utils/pps_rl.h#L206) | 2 | `prefilter_icmp4` 228<br>`prefilter_icmp6` 361 |
| `is_mcast_or_bcast_dst` | [prefilter.h:129](../../src/xdp/utils/prefilter.h#L129) | 2 | `prefilter_icmp4` 172<br>`transport_drop_reason` 379 |
| `transport_drop_reason` | [prefilter.h:376](../../src/xdp/utils/prefilter.h#L376) | 2 | `prefilter_tcp_junk` 597<br>`prefilter_udp_junk` 779 |
| `rl_cl_stats_bump` | [rl.c:13](../../src/xdp/utils/rl.c#L13) | 2 | `update_ip_stats` 75<br>`outbound_udp_port_commit` 157 |
| `update_ip_stats` | [rl.c:64](../../src/xdp/utils/rl.c#L64) | 2 | `xdp_prog_eval` 407, 417 |
| `update_flow_stats` | [rl.c:86](../../src/xdp/utils/rl.c#L86) | 2 | `xdp_prog_eval` 410<br>`handle_outbound_udp_unconn` 591 |
| `update_flow6_stats` | [rl.c:98](../../src/xdp/utils/rl.c#L98) | 2 | `xdp_prog_eval` 420<br>`handle_outbound_udp_unconn` 596 |
| `port_scan_strike_update` | [stage7.h:35](../../src/xdp/utils/stage7.h#L35) | 2 | `port_scan_strike4` 90<br>`port_scan_strike6` 96 |
| `scan_drop` | [stage7.h:103](../../src/xdp/utils/stage7.h#L103) | 2 | `check_allow_guards` 454<br>`handle_filter_drop` 862 |
| `retire_syn_allow_cache` | [stage7.h:263](../../src/xdp/utils/stage7.h#L263) | 2 | `check_allow_guards` 358, 379 |
| `udp_hard_exceeded` | [stage7.h:509](../../src/xdp/utils/stage7.h#L509) | 2 | `handle_outbound_udp_unconn` 577<br>`finish_outbound_udp_unconn_defer` 718 |
| `rollback_udp_ban` | [stage7.h:667](../../src/xdp/utils/stage7.h#L667) | 2 | `finish_outbound_udp_unconn_defer` 733, 735 |
| `sample_log_slot` | [stage7.h:757](../../src/xdp/utils/stage7.h#L757) | 2 | `sample_allow_log` 769<br>`sample_drop_log` 776 |
| `count_filter_stat` | [stage7.h:781](../../src/xdp/utils/stage7.h#L781) | 2 | `xdp_prog_eval` 638<br>`handle_filter_drop` 892 |
| `pack_ports` | [tuple.h:6](../../src/xdp/utils/tuple.h#L6) | 2 | `has_inbound_udp_sock` 164<br>`is_local_outbound_flow` 160 |

### 1 处引用

| 函数 | 定义 | 处数 | 调用方与行号 |
|---|---|---:|---|
| `ipv4_mask_be` | [ip_policy.h:12](../../src/common/ip_policy.h#L12) | 1 | `is_ip_in_range` 28 |
| `is_spoofed_syn_port` | [port_policy.h:33](../../src/common/port_policy.h#L33) | 1 | `prefilter_tcp_junk` 657 |
| `is_tcp_junk_port` | [port_policy.h:38](../../src/common/port_policy.h#L38) | 1 | `TCP_JUNK_DST` 44 |
| `match_udp_amp_port` | [port_policy.h:48](../../src/common/port_policy.h#L48) | 1 | `is_udp_amp_port` 737 |
| `is_udp_junk_port` | [port_policy.h:53](../../src/common/port_policy.h#L53) | 1 | `UDP_JUNK_DST` 59 |
| `cache_flow_over_limit` | [rate_limits.h:13](../../src/common/rate_limits.h#L13) | 1 | `xdp_prog_eval` 428 |
| `cache_ip_over_limit` | [rate_limits.h:18](../../src/common/rate_limits.h#L18) | 1 | `xdp_prog_eval` 434 |
| `xdp_prog_eval` | [prog.c:27](../../src/xdp/prog.c#L27) | 1 | `xdp_prog_main` 661 |
| `revoke_banned_peer` | [block.h:46](../../src/xdp/utils/block.h#L46) | 1 | `install_auto_block` 108 |
| `is_trusted_src4` | [block.h:253](../../src/xdp/utils/block.h#L253) | 1 | `block_src4_with_log` 295 |
| `is_trusted_src6` | [block.h:260](../../src/xdp/utils/block.h#L260) | 1 | `block_src6_with_log` 340 |
| `abuse_score4` | [block.h:579](../../src/xdp/utils/block.h#L579) | 1 | `abuse_drop` 750 |
| `abuse_ban4` | [block.h:586](../../src/xdp/utils/block.h#L586) | 1 | `abuse_drop` 756 |
| `abuse_score6` | [block.h:602](../../src/xdp/utils/block.h#L602) | 1 | `abuse_drop` 762 |
| `abuse_ban6` | [block.h:609](../../src/xdp/utils/block.h#L609) | 1 | `abuse_drop` 767 |
| `sockops_refund_active` | [block.h:626](../../src/xdp/utils/block.h#L626) | 1 | `check_allow_guards` 490 |
| `abuse_pending_ban` | [block.h:714](../../src/xdp/utils/block.h#L714) | 1 | `check_allow_guards` 386 |
| `check_ip_range_drop` | [helpers.c:11](../../src/xdp/utils/helpers.c#L11) | 1 | `prefilter_block_map` 116 |
| `xdp_load_acq_u64` | [helpers.h:165](../../src/xdp/utils/helpers.h#L165), [helpers.h:174](../../src/xdp/utils/helpers.h#L174) | 1 | `allow_valid_gen` 188 |
| `allow_valid` | [helpers.h:193](../../src/xdp/utils/helpers.h#L193) | 1 | `shield_valid` 207 |
| `has_outbound_ip_shield` | [helpers.h:211](../../src/xdp/utils/helpers.h#L211) | 1 | `handle_filter_drop` 837 |
| `has_allow_ip_shield` | [helpers.h:236](../../src/xdp/utils/helpers.h#L236) | 1 | `check_handshake_icmp_rl` 214 |
| `lookup_inbound_tcp4` | [inbound.h:60](../../src/xdp/utils/inbound.h#L60) | 1 | `lookup_inbound_tcp` 111 |
| `lookup_inbound_tcp6` | [inbound.h:80](../../src/xdp/utils/inbound.h#L80) | 1 | `lookup_inbound_tcp` 116 |
| `lookup_inbound_tcp` | [inbound.h:100](../../src/xdp/utils/inbound.h#L100) | 1 | `check_allow_guards` 429 |
| `has_inbound_udp_sock4` | [inbound.h:123](../../src/xdp/utils/inbound.h#L123) | 1 | `has_inbound_udp_sock` 172 |
| `has_inbound_udp_sock6` | [inbound.h:139](../../src/xdp/utils/inbound.h#L139) | 1 | `has_inbound_udp_sock` 177 |
| `has_inbound_udp_sock` | [inbound.h:155](../../src/xdp/utils/inbound.h#L155) | 1 | `check_allow_guards` 447 |
| `tcp_grant_matches_gen` | [inbound.h:206](../../src/xdp/utils/inbound.h#L206) | 1 | `check_cached_tuple` 229 |
| `bind_udp_admission` | [inbound.h:252](../../src/xdp/utils/inbound.h#L252) | 1 | `insert_cached_tuple` 359 |
| `touch_inbound_shield` | [inbound.h:291](../../src/xdp/utils/inbound.h#L291) | 1 | `insert_cached_tuple` 350 |
| `allow_cache_insert4` | [inbound.h:365](../../src/xdp/utils/inbound.h#L365) | 1 | `xdp_prog_eval` 605 |
| `allow_cache_insert6` | [inbound.h:385](../../src/xdp/utils/inbound.h#L385) | 1 | `xdp_prog_eval` 610 |
| `classify_outbound_tcp_state` | [outbound.h:20](../../src/xdp/utils/outbound.h#L20) | 1 | `lookup_outbound_sk` 82 |
| `lookup_outbound_sk4` | [outbound.h:85](../../src/xdp/utils/outbound.h#L85) | 1 | `is_local_outbound_flow` 164 |
| `lookup_outbound_sk6` | [outbound.h:98](../../src/xdp/utils/outbound.h#L98) | 1 | `is_local_outbound_flow` 169 |
| `is_local_outbound_flow` | [outbound.h:121](../../src/xdp/utils/outbound.h#L121) | 1 | `xdp_prog_eval` 347 |
| `outbound_allow_ip_touch4` | [outbound.h:200](../../src/xdp/utils/outbound.h#L200) | 1 | `outbound_allow_ip_touch` 225 |
| `outbound_allow_ip_touch6` | [outbound.h:206](../../src/xdp/utils/outbound.h#L206) | 1 | `outbound_allow_ip_touch` 230 |
| `outbound_allow_ip_touch` | [outbound.h:212](../../src/xdp/utils/outbound.h#L212) | 1 | `xdp_prog_eval` 367 |
| `outbound_log_cache_check` | [outbound.h:300](../../src/xdp/utils/outbound.h#L300) | 1 | `should_log_outbound_flow` 358 |
| `syn_ip_rl_check4` | [pps_rl.h:163](../../src/xdp/utils/pps_rl.h#L163) | 1 | `check_handshake_icmp_rl` 186 |
| `syn_ip_rl_check6` | [pps_rl.h:169](../../src/xdp/utils/pps_rl.h#L169) | 1 | `check_handshake_icmp_rl` 191 |
| `syn_global_rl_check` | [pps_rl.h:177](../../src/xdp/utils/pps_rl.h#L177) | 1 | `check_handshake_icmp_rl` 175 |
| `icmp_ip_rl_check4` | [pps_rl.h:191](../../src/xdp/utils/pps_rl.h#L191) | 1 | `check_handshake_icmp_rl` 234 |
| `icmp_ip_rl_check6` | [pps_rl.h:198](../../src/xdp/utils/pps_rl.h#L198) | 1 | `check_handshake_icmp_rl` 240 |
| `tcp_no_sock_global_rl_check` | [pps_rl.h:219](../../src/xdp/utils/pps_rl.h#L219) | 1 | `check_allow_guards` 469 |
| `prefilter_arp` | [prefilter.h:33](../../src/xdp/utils/prefilter.h#L33) | 1 | `xdp_prog_eval` 43 |
| `prefilter_block_map` | [prefilter.h:85](../../src/xdp/utils/prefilter.h#L85) | 1 | `xdp_prog_eval` 219 |
| `prefilter_icmp4` | [prefilter.h:154](../../src/xdp/utils/prefilter.h#L154) | 1 | `xdp_prog_eval` 247 |
| `prefilter_icmp6` | [prefilter.h:241](../../src/xdp/utils/prefilter.h#L241) | 1 | `xdp_prog_eval` 262 |
| `scan_syn_option` | [prefilter.h:407](../../src/xdp/utils/prefilter.h#L407) | 1 | `tcp_inspect_syn_options` 552 |
| `tcp_inspect_syn_options` | [prefilter.h:531](../../src/xdp/utils/prefilter.h#L531) | 1 | `prefilter_tcp_junk` 668 |
| `prefilter_tcp_junk` | [prefilter.h:566](../../src/xdp/utils/prefilter.h#L566) | 1 | `xdp_prog_eval` 289 |
| `is_udp_amp_port` | [prefilter.h:729](../../src/xdp/utils/prefilter.h#L729) | 1 | `prefilter_udp_junk` 798 |
| `prefilter_udp_junk` | [prefilter.h:740](../../src/xdp/utils/prefilter.h#L740) | 1 | `xdp_prog_eval` 311 |
| `lru_insert_cl` | [rl.c:19](../../src/xdp/utils/rl.c#L19) | 1 | `rl_cl_stats_lru_update` 54 |
| `lru_insert_ip` | [rl.c:33](../../src/xdp/utils/rl.c#L33) | 1 | `update_ip_stats` 72 |
| `update_outbound_udp_ip_stats` | [rl.c:112](../../src/xdp/utils/rl.c#L112) | 1 | `handle_outbound_udp_unconn` 563 |
| `update_outbound_udp_ip6_stats` | [rl.c:118](../../src/xdp/utils/rl.c#L118) | 1 | `handle_outbound_udp_unconn` 568 |
| `outbound_udp_port_stats_get` | [rl.c:126](../../src/xdp/utils/rl.c#L126) | 1 | `handle_outbound_udp_unconn` 547 |
| `outbound_udp_port_is_saturated` | [rl.c:136](../../src/xdp/utils/rl.c#L136) | 1 | `handle_outbound_udp_unconn` 548 |
| `outbound_udp_port_commit` | [rl.c:148](../../src/xdp/utils/rl.c#L148) | 1 | `handle_outbound_udp_unconn` 623 |
| `revoke_inbound_allow_shield` | [stage7.h:15](../../src/xdp/utils/stage7.h#L15) | 1 | `xdp_prog_eval` 561 |
| `port_scan_strike4` | [stage7.h:88](../../src/xdp/utils/stage7.h#L88) | 1 | `scan_drop` 110 |
| `port_scan_strike6` | [stage7.h:94](../../src/xdp/utils/stage7.h#L94) | 1 | `scan_drop` 113 |
| `check_handshake_icmp_rl` | [stage7.h:140](../../src/xdp/utils/stage7.h#L140) | 1 | `check_allow_guards` 365 |
| `check_allow_guards` | [stage7.h:288](../../src/xdp/utils/stage7.h#L288) | 1 | `xdp_prog_eval` 581 |
| `handle_outbound_udp_unconn` | [stage7.h:523](../../src/xdp/utils/stage7.h#L523) | 1 | `xdp_prog_eval` 383 |
| `claim_udp_ban` | [stage7.h:647](../../src/xdp/utils/stage7.h#L647) | 1 | `finish_outbound_udp_unconn_defer` 719 |
| `finish_outbound_udp_unconn_defer` | [stage7.h:675](../../src/xdp/utils/stage7.h#L675) | 1 | `xdp_prog_eval` 547 |
| `sample_allow_log` | [stage7.h:765](../../src/xdp/utils/stage7.h#L765) | 1 | `xdp_prog_eval` 618 |
| `sample_drop_log` | [stage7.h:772](../../src/xdp/utils/stage7.h#L772) | 1 | `handle_filter_drop` 875 |
| `handle_filter_drop` | [stage7.h:789](../../src/xdp/utils/stage7.h#L789) | 1 | `xdp_prog_eval` 567 |

### 0 处引用

| 函数 | 定义 | 处数 | 调用方与行号 |
|---|---|---:|---|
| `xdp_reason_get_meta` | [reasons.h:136](../../src/common/reasons.h#L136) | 0 | — |
| `xdp_layer_name` | [reasons.h:152](../../src/common/reasons.h#L152) | 0 | — |
| `port_scan_strikes` | [types.h:240](../../src/common/types.h#L240) | 0 | — |
| `abuse_points` | [types.h:256](../../src/common/types.h#L256) | 0 | — |
| `abuse_pending_syn` | [types.h:261](../../src/common/types.h#L261) | 0 | — |
| `xdp_prog_main` | [prog.c:650](../../src/xdp/prog.c#L650) | 0 | — |
| `xdpfw_sockops` | [prog.c:744](../../src/xdp/prog.c#L744) | 0 | — |
