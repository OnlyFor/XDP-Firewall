> [English](https://www.google.com/search?q=..%2Fhotspot-callchains.md) | **简体中文**

# 数据面函数全量总览、热点反向调用链与循环边界说明

本文档与 `packet-flow.md` 配套使用，覆盖 `src/xdp/` 与 `src/common/` 共 **167 个函数**的完备性盘点与全量循环边界说明：从“被调用函数”反向视角解析全部**调用 ≥ 3 次**的核心热点函数（含全部调用来源、入参差异矩阵、内部兼容机制及一致性排查边界），按架构角色汇总全部**调用 ≤ 2 次**的函数，并记录数据面全部循环的上界与 BPF verifier 展开策略。

> 图例：`◄──` 表示上游调用来源，`──►` 表示向下游转发或触发的副作用。行号与调用次数均基于最新 commit 后的源码统计。

## 0. 函数总览

### 调用分布与分层结构说明

数据面与公共头文件共包含 **167 个函数**，按数据面静态调用频次自然分为四个架构层级：

| 数据面调用层级 | 函数数 | 占比 | 分层定位与设计说明 | 
| ----- | ----- | ----- | ----- | 
| **≥ 3 次（热点汇聚层）** | 43 | 25.7% | 承接封禁、异常积分、护盾/代次校验、限速与统一统计出口的公共能力，是排查跨路径参数一致性的重点关注层。 | 
| **2 次（双栈/双入口复用层）** | 46 | 27.5% | 绝大多数为 IPv4/IPv6 双栈共用内核（如 `install_auto_block`、`emit_auto_ban_log`、`check_cached_tuple`、`insert_cached_tuple`、`lookup_outbound_sk`）或双入口共享逻辑（如 `scan_drop`、`retire_syn_allow_cache`、`sample_log_slot`、`is_bcast_dhcp_reply`）。 | 
| **1 次（隔离与编排层）** | 71 | 42.5% | 其中 **61%（43 个）属于硬性工程隔离**：22 个刻意标注 `static __noinline` 以满足 eBPF 512B 栈帧上限并隔离 verifier 状态爆炸、14 个用于流水线阶段模块化拆解与 `bpf_loop` 回调、7 个在 `src/common/` 供 `loader`/`tests` 跨态共享；其余 28 个主要屏蔽 `#ifdef ENABLE_IPV6` 条件编译或提供可单测的语义封装。 | 
| **0 次（入口与用户态/测试辅助）** | 7 | 4.2% | 仅包含 2 个 BPF 程序入口（`xdp_prog_main`、`xdpfw_sockops`）、2 个用户态元数据查询（`reasons.h`）与 3 个测试位域解包辅助（`types.h`），数据面无冗余死函数。 | 

### 全量函数索引表

| 调用层级 | 功能域 / 架构角色 | 函数清单（括号内为数据面调用次数） | 定义位置 | 核心关注点 / 架构说明 | 
| ----- | ----- | ----- | ----- | ----- | 
| **≥ 3 次**（43 个） | **封禁与异常积分**（12 个） | `junk_block_src` (8)、`abuse_drop` (6)、`block_src_with_log_ex` (6)、`is_non_blockable_src4/6` (6/5)、`is_peer_shielded` (4)、`get_abuse_cfg` (4)、`record_ban_result` (4)、`udp_junk_block_src` (3)、`get_scanner_block_time` (3)、`abuse_strike_update` (3)、`abuse_refund_empty` (3) | `src/xdp/utils/block.h` | `weight / is_syn / outbound_only` 三参组合、`flags` 位掩码与 `ip_pps` 日志字段语义复用 | 
| **≥ 3 次**（43 个） | **护盾、缓存与代次**（8 个） | `policy_generation` (6)、`outbound_shield_valid` (4)、`block_active` (4)、`touch_outbound_shield` (4)、`revoke_udp_admission` (4)、`cache_request` (4)、`shield_valid` (3)、`allow_valid_gen` (3) | `helpers.h` / `inbound.h` / `outbound.h` / `block.h` | `ALLOW_CACHE_*` 三态模式、写后复检 `map_block` 防并发封禁复活、入站/出站护盾分离 | 
| **≥ 3 次**（43 个） | **速率、规则、日志与统计**（12 个） | `drop_with_reason` (67)、`pass_with_reason` (13)、`rl_exceeds` (7)、`inc_pkt_stats` (6)、`log_filter_msg` (4)、`pps_rl_lru_check` (4)、`rl_cl_stats_lru_update` (4)、`pps_rl_global_check` (3)、`pps_rl_bump` (3)、`rl_window_elapsed` (3)、`udp_claim_token` (3)、`process_rule` (3) | `rate_limits.h` / `pps_rl.h` / `rl.c` / `rule.c` / `logging.c` / `stats.h` | `unconn` 双窗口历史开关、`filter_id` 正负编码与抽样节流、`process_rule` 跨 3 种循环编译模式 | 
| **≥ 3 次**（43 个） | **本机地址、sock_ops 与原语**（11 个） | `pack_ports_proto` (9)、`is_my_ip4/6` (4/4)、`is_ndp_filter_enabled` (3)、`tcp_is_pure_syn` (3)、`sockops_handle_peer` (3)、`xdp_store_rel_u64` (3)、`init_allow_key4/6` (3/3)、`init_sock_tuple4/6` (3/3) | `helpers.h` / `tcp_policy.h` / `tuple.h` / `prog.c` | `.rodata.cfg` 常量折叠与溢出表回落、`sockops` 三分支归并、BPF 5 参数寄存器打包 | 
| **2 次**（46 个） | **双栈配对 / 底层汇聚 / 双入口复用** | `install_auto_block`、`emit_auto_ban_log`、`ban_source4/6`、`block_src4/6_with_log`、`lookup_outbound_sk`、`check_cached_tuple`、`insert_cached_tuple`、`retire_syn_allow_cache`、`sample_log_slot`、`record_log_drop` 等（详见第 5.1 节） | `block.h` / `inbound.h` / `outbound.h` / `pps_rl.h` / `rl.c` / `stage7.h` / `common/` | 覆盖 IPv4/IPv6 双栈汇聚内核、双窗口限速原语与双入口共享辅助 | 
| **1 次**（71 个） | **BPF `__noinline` 栈隔离（22 个）** | `abuse_score4/6`、`abuse_ban4/6`、`lookup_inbound_tcp4/6`、`has_inbound_udp_sock4/6`、`allow_cache_insert4/6`、`lookup_outbound_sk4/6`、`outbound_allow_ip_touch4/6`、`syn_global_rl_check`、`tcp_no_sock_global_rl_check`、`tcp_inspect_syn_options`、`lru_insert_cl/ip`、`port_scan_strike4/6`、`claim_udp_ban`（详见第 5.2 节） | `block.h` / `inbound.h` / `outbound.h` / `pps_rl.h` / `prefilter.h` / `rl.c` / `stage7.h` | **刻意单点拆分**：满足 BPF 512B 栈帧上限、隔离慢路径验证器状态爆炸与大结构体局部变量 | 
| **1 次**（71 个） | **阶段模块化（14）+ `common/`（7）+ 专用工具（28）** | `xdp_prog_eval`、`prefilter_*`、`check_allow_guards`、`handle_filter_drop`、`scan_syn_option`、`ipv4_mask_be`、`is_udp_junk_port`、`sockops_had_real_exchange`、`tcp_grant_matches_gen`、`sample_allow_log/drop_log` 等（详见第 5.2 节） | `prog.c` / `prefilter.h` / `stage7.h` / `inbound.h` / `common/` 等 | 阶段编排清晰且 `common/` 由 `loader`/`tests` 跨态复用；双栈薄壳屏蔽 `#ifdef ENABLE_IPV6` 噪音 | 
| **0 次**（7 个） | **BPF 入口（2）+ 用户态/测试辅助（5）** | `xdp_prog_main`、`xdpfw_sockops`；`xdp_reason_get_meta`、`xdp_layer_name`；`port_scan_strikes`、`abuse_points`、`abuse_pending_syn`（详见第 5.3 节） | `prog.c` / `common/reasons.h` / `common/types.h` | 均由内核挂载、loader 或单元测试调用，无数据面死函数 | 

## 1. 封禁与异常积分域

### 1.1 `abuse_drop()` — 综合异常积分统一入口（6 处调用）

* **定义**：`src/xdp/utils/block.h:690-731`

* **签名**：`abuse_drop(stats, iph, iph6, src_ip6, dst_ip6, now, protocol, sport_host, dport_host, weight, is_syn, outbound_only)`

```
abuse_drop()  (block.h:690)
  ◄── [1] prefilter.h:684  Stage 5B  TCP 畸形纯 SYN / 无 TFO 载荷     (weight=+3, is_syn=0, outbound_only=1)
  ◄── [2] prefilter.h:872  Stage 6B  UDP 443 非法 QUIC 首部           (weight=+3, is_syn=0, outbound_only=1)
  ◄── [3] prefilter.h:901  Stage 6B  UDP 51820 非法 WireGuard 首部    (weight=+3, is_syn=0, outbound_only=1)
  ◄── [4] stage7.h:386     Stage 7.5A 排空 sock_ops 待落盘空连封禁     (weight= 0, is_syn=0, outbound_only=1)
  ◄── [5] stage7.h:478     Stage 7.5B 非出站端口被丢弃的孤儿 TCP       (weight=+2, is_syn=0, outbound_only=0)
  ◄── [6] stage7.h:490     Stage 7.5B 监听端口半连接纯 SYN             (weight=+2, is_syn=1, outbound_only=0)
  │
  ▼ 内部兼容与分发逻辑
  ├── 打包参数：packed = (outbound_only ? ABUSE_OUTBOUND_SHIELD_ONLY : 0) | (is_syn << 16) | weight
  ├── 打包封禁标志：ban_flag = outbound_only ? BAN_OUTBOUND_SHIELD_ONLY : BAN_DEFAULT
  ├── 调用 abuse_score4/6(ip, packed, now)  [__noinline 隔离栈帧]
  │     ├── 跳过 is_non_blockable_src4/6() ──► 返回 0（调用方保留原始判决）
  │     ├── 调用 is_peer_shielded(..., packed & ABUSE_OUTBOUND_SHIELD_ONLY) ──► 有盾返 0
  │     └── 调用 abuse_strike_update()（见 1.2）：未达阈值返 0；退避期返 -1；达阈值返总分 score > 0
  ├── 若 rc > 0 ──► 调用 abuse_ban4/6(..., ban_flag, score)  [__noinline 隔离慢路径]
  │     └── 调 block_src4/6_with_log(reason=DROP_ABUSE_STRIKE, ip_pps=score)
  │           ├── BLOCK_SHIELDED / NON_BLOCKABLE ──► 返 0（不接管计数，调用方走原原因码）
  │           ├── BLOCK_APPLIED / ALREADY_APPLIED ──► 删除 map_abuse 条目，返 1
  │           └── BLOCK_FAILED ──► 返 -1（保留积分，靠 250ms retry_after 退避）
  └── 若最终 rc != 0 ──► 接管统计：stats->cnt[rc > 0 ? DROP_ABUSE_STRIKE : DROP_ABUSE_STRIKE_FAILED]++ 并返回 1



```

**入参差异与一致性排查要点**：

| 调用方 | `weight` | `is_syn` | `outbound_only` | 特殊设计意图 / 排查注意点 | 
| ----- | ----- | ----- | ----- | ----- | 
| 畸形 SYN / QUIC / WG (`prefilter.h`) | `+3` | `0` | `1` | **故意不豁免入站护盾**：即使客户端已建过合法 TCP 连接，后续发畸形包仍照常扣分；仅豁免本机主动连出的 `outbound` 护盾。 | 
| 排空 `sock_ops` 待落盘封禁 (`stage7.h:386`) | `0` | `0` | `1` | **零加分触发落盘**：`weight=0` 进来后，因为 `abuse_pending_ban()` 已确认当前总分 `>= threshold`，`abuse_strike_update` 立即命中饱和分支并启动封禁。 | 
| 被丢弃孤儿 TCP (`stage7.h:478`) | `+2` | `0` | `0` | 豁免入站+出站双护盾（`outbound_only=0`），且调用前显式排除 `ephemeral` 出站端口。 | 
| 监听端口半连接 SYN (`stage7.h:490`) | `+2` | `1` | `0` | `is_syn=1` 开启 **3 秒冷却** + 写入 `pending_syn` 高位，使 `sock_ops` 三次握手完成时可精准退还最多 2 分。 | 

### 1.2 `abuse_strike_update()` 与退分/空连族函数

* **定义**：`abuse_strike_update` (`block.h:442`, 3x)、`abuse_refund_empty` (`block.h:618`, 3x)、`abuse_refund_syn_impl` (`block.h:590`, 2x)、`abuse_empty_conn_impl` (`block.h:643`, 2x)

```
abuse_strike_update(map, key, weight_and_kind, now)  (block.h:442)
  ◄── [1] block.h:530  abuse_score4()          (kind = 0 普通 / 1 半连接SYN)
  ◄── [2] block.h:557  abuse_score6()          (kind = 0 普通 / 1 半连接SYN)
  ◄── [3] block.h:655  abuse_empty_conn_impl() (kind = 2 空连, weight = ABUSE_WEIGHT_EMPTY_CONN=2)
  │
  ▼ 内部如何用单个 u64 tally 兼容三类调用方
  ├── 位布局：[47:32] pending_empty | [31:16] pending_syn | [15:0] total_score
  ├── 饱和分支 ((u16)old >= threshold)：
  │     ├── kind==2 (is_empty) ──► 直接返 (u16)old（不走 retry_after，允许 sock_ops 每次空连关连接都再次撤盾）
  │     └── kind∈{0,1} (XDP包) ──► 若 now < retry_after 返 -1（250ms 退避）；否则刷 retry_after 并返 score 触发封禁
  ├── 冷却分支：
  │     ├── kind==1 (is_syn)   ──► 3s CAS 冷却（防正常 SYN 指数退避 0s/1s/3s 误封）
  │     ├── kind==2 (is_empty) ──► 2s CAS 冷却（防浏览器并发预连接/HTTP3 竞速关闭误封）
  │     └── kind==0 (畸形/孤儿) ──► 无冷却
  └── 原子 CAS（#pragma unroll 最多重试 2 次）：同步累加 total_score 与对应 pending 字段，与 sock_ops 退分无锁并发安全

abuse_refund_empty(st, now, cap)  (block.h:618)
  ◄── [1] block.h:651  abuse_empty_conn_impl()  (cap = 2：单次正常交互断开最多退 2 分)
  ◄── [2] stage7.h:348 check_allow_guards() IPv4 (cap = 65535：显式 src_ip 白名单一次清零全部待退空连分)
  ◄── [3] stage7.h:350 check_allow_guards() IPv6 (cap = 65535：同上)
  └── 仅扣减 [47:32] pending_empty 与 [15:0] total_score，绝不洗白畸形/孤儿/半连接分

abuse_refund_syn_impl() (2处) & abuse_empty_conn_impl() (2处)
  ◄── 均已收敛至 prog.c:696 sockops_handle_peer() 内的 !is_v6 / is_v6 两分支（由 xdpfw_sockops 的 AF_INET / ::ffff:v4 / AF_INET6 三入口统一转发）



```

### 1.3 `junk_block_src()` (8 处) & `udp_junk_block_src()` (3 处)

* **定义**：`src/xdp/utils/block.h:409-422`

```
junk_block_src()  (block.h:409，受 JUNK_FILTER_BLOCK_TIME > 0 门控，默认开启)
  ◄── [1] prefilter.h:601  TCP 组播/广播目的 或 零端口       (reason = TCP_MCAST_DST / TCP_PORT0)
  ◄── [2] prefilter.h:611  TCP 垃圾目的端口                  (reason = DROP_TCP_JUNK_PORT)
  ◄── [3] prefilter.h:620  SYN + FIN/RST/URG 冲突           (reason = DROP_TCP_SYN_COMBO)
  ◄── [4] prefilter.h:649  纯 SYN 带 CWR 但无 ECE           (reason = DROP_TCP_BAD_CWR)
  ◄── [5] prefilter.h:660  纯 SYN 零窗口 或 伪造源端口       (reason = DROP_TCP_BAD_SYN)
  ◄── [6] prefilter.h:696  TCP NULL 扫描                    (reason = DROP_TCP_NULL_SCAN)
  ◄── [7] prefilter.h:705  TCP Stealth (FIN/PSH/URG) 扫描   (reason = DROP_TCP_STEALTH)
  ◄── [8] prefilter.h:714  RST+FIN/URG、FIN+URG、URG零指针  (reason = DROP_TCP_BAD_FLAGS)
  └── 统一转发 ──► block_src_with_log_ex(..., ip_pps=0, get_scanner_block_time(JUNK_FILTER_BLOCK_TIME), reason, BAN_OUTBOUND_SHIELD_ONLY)

udp_junk_block_src()  (block.h:417，受 UDP_JUNK_BLOCK_TIME > 0 门控，默认=0 关闭)
  ◄── [1] prefilter.h:783  UDP 组播/广播目的(非DHCP) 或 零端口 (reason = UDP_MCAST_DST / UDP_PORT0)
  ◄── [2] prefilter.h:792  IPv6 UDP 零校验和                  (reason = DROP_UDP_V6_ZCSUM)
  ◄── [3] prefilter.h:807  UDP 垃圾目的端口                   (reason = DROP_UDP_JUNK_PORT)
  └── 统一转发 ──► block_src_with_log_ex(..., ip_pps=0, get_scanner_block_time(UDP_JUNK_BLOCK_TIME), reason, BAN_OUTBOUND_SHIELD_ONLY)



```

> **一致性注意点**：两函数均**忽略返回值**（调用方固定 `return drop_with_reason(stats, reason)`），意味着即使源 IP 持有 `outbound` 护盾或写封禁表失败，统计上仍计为对应的 `DROP_TCP_*` / `DROP_UDP_*`，不会像 `PORT_SCAN` / `ABUSE_STRIKE` 那样拆出 `*_FAILED` 原因码。

### 1.4 `block_src_with_log_ex()` (6 处) & 底层封禁汇聚 `install_auto_block()`

* **定义**：`block_src_with_log_ex` (`block.h:352`) → `block_src4/6_with_log` (`block.h:200, 282`) → `ban_source4/6` (`block.h:174, 180`) → `install_auto_block` (`block.h:66`)

```
block_src_with_log_ex()  (block.h:352，统一自动封禁与负 filter_id 日志入口)
  ◄── [1] block.h:412    junk_block_src()（Stage 5 TCP 垃圾/非法 Flags）
  ◄── [2] block.h:419    udp_junk_block_src()（Stage 6 UDP 垃圾，默认关闭）
  ◄── [3] stage7.h:122   scan_drop()（Stage 7 跨协议端口扫描，含 DROP 与 CLOSED_PORT 两入口）
  ◄── [4] stage7.h:203   check_per_ip_syn_icmp_rl()（Stage 7 SYN / QUIC Initial 单 IP 超限）
  ◄── [5] stage7.h:247   check_per_ip_syn_icmp_rl()（Stage 7 ICMP 单 IP 超限，传 BAN_DEFAULT，默认关闭）
  ◄── [6] stage7.h:725   finish_outbound_udp_unconn_defer()（Stage 7 未连接 UDP Tier 2 硬封）

[另两条直调底层路径，不经 block_src_with_log_ex]
  ├── block.h:538/567    abuse_ban4/6() ──► 直调 block_src4/6_with_log()（已手动打包参数）
  └── stage7.h:845/848   handle_filter_drop() ──► 直调 ban_source4/6()（自带规则日志逻辑，不走负 filter_id 事件）



```

**不同调用方的入参差异与 `flags` 矩阵**：

| 调用来源 | `flags` 组合 | `block_sec` 来源 | `ip_pps` 实际含义（日志复用） | 写失败时是否撤盾？ | 
| ----- | ----- | ----- | ----- | ----- | 
| `junk_block_src` / `udp_junk_block_src` | `BAN_OUTBOUND_SHIELD_ONLY` | `get_scanner_block_time(...)` | `0` | 否 | 
| `scan_drop` (`PORT_SCAN`) | `BAN_OUTBOUND_SHIELD_ONLY` | `get_scanner_block_time(1800)` | `PORT_SCAN_STRIKES` (`3`) | 否 | 
| `abuse_ban4/6` (`ABUSE_STRIKE`) | `BAN_OUTBOUND_SHIELD_ONLY` 或 `BAN_DEFAULT` | `get_abuse_cfg().block_time` | 当前异常总分 `score` | 否 | 
| `check_per_ip_syn_icmp_rl` (ICMP 单 IP) | `BAN_DEFAULT`（豁免双盾） | `ICMP_IP_BLOCK_TIME`（默认 `0` 关闭） | 真实 `icmp_pps` | 否 | 
| `check_per_ip_syn_icmp_rl` (41–200 PPS) | `BAN_DEFAULT`（豁免双盾） | `TCP_SYN_IP_BLOCK_TIME` (`300`) | 真实 `syn_pps` | 否 | 
| `check_per_ip_syn_icmp_rl` (>200 PPS) | \`BAN_IGNORE_SHIELD | BAN_REVOKE_ON_FAILURE\` | `TCP_SYN_IP_BLOCK_TIME` (`300`) | 真实 `syn_pps` | 
| `finish_outbound_udp_unconn_defer` (Tier 2) | \`BAN_IGNORE_SHIELD | BAN_REVOKE_ON_FAILURE \[ | BAN_CHECK_UDP_CLAIM\]\` | `OUTBOUND_UDP_UNCONN_BLOCK_TIME` (`300`) | 
| `handle_filter_drop` (`block_time > 0`) | `BAN_REVOKE_ON_FAILURE`（直调 `ban_source4/6`，出站端口护盾已在外层用 `has_outbound_ip_shield` 特判） | `rule->block_time` | 规则日志经 `log_filter_msg` 独立上报全量 4 速率（正 `filter_id`） | **是**（持锁时） | 

> **关联热点与刻意 ABI 边界**：
>
> * `is_non_blockable_src4/6` (6/5 处) 在 `xdpfw_sockops`、`block_src4/6_with_log`、`abuse_score4/6`、`scan_drop`、`handle_filter_drop` 全部作为入口前置守卫，确保私网/回环/CGNAT/本机地址永不进计分或封禁；IPv6 版标注 `__noinline` 以避免指令膨胀。
>
> * **IPv6 5 参数 ABI 打包约束**：因 eBPF 子程序最多 5 个寄存器参数，`block_src6_with_log()` 需占用 2 个指针参数（`src_ip6` / `dst_ip6`），因此将 `(ip_pps, reason, block_sec)` 压缩进单个 `u64 pps_sec_reason`（`block_sec` 24-bit 饱和截断至 \~194 天、`reason` 8-bit 已通过 `_Static_assert(XDP_REASON_MAX <= 0xFF, ...)` 在编译期锁死、`ip_pps` 32-bit）。
>
> * `get_scanner_block_time` (3 处) 让 `JUNK` / `UDP_JUNK` / `PORT_SCAN` 共享 `abuse_profile` 的动态封禁时长；`record_ban_result` (4 处) 在 `install_auto_block` 内部 4 个出口汇总封禁结果指标。

## 2. 护盾、缓存与策略代次域

### 2.1 `cache_request()` (4 处) & `allow_cache_check4/6()` (各 2 处)

* **定义**：`cache_request` (`inbound.h:201`)、`allow_cache_check4/6` (`inbound.h:236, 368`)、`retire_syn_allow_cache` (`stage7.h:269`)

```
allow_cache_check4/6(src, dst, cache_request(ports_proto, mode), now, udp_id)
  ◄── [1] prog.c:463/468     Fast Path C 正常查询 或 超软阈值逐出
  │         mode = allow_over_rate ? ALLOW_CACHE_OVER_RATE : ALLOW_CACHE_LOOKUP，传入当前 udp_id
  ◄── [2] stage7.h:276/281   retire_syn_allow_cache()（由 Stage 7.5A 白名单早返回与普通纯 SYN 两分支共用）
  │         mode = ALLOW_CACHE_NEW_SYN，udp_id = 0
  │
  ▼ check_cached_tuple() 内部如何兼容三态 mode
  ├── 查 map_allow[6]：不存在或 !allow_valid_gen(flow, now, gen) ──► 直接返 0（不删条目，等 LRU 自然淘汰）
  ├── if (mode == ALLOW_CACHE_LOOKUP)：
  │     ├── UDP ──► 返回 (udp_id && flow->admission_id == udp_id)（不匹配也不删，避免并发 refill 误删）
  │     └── TCP ──► 查 map_allow_ip[6] 调 tcp_grant_matches_gen()，匹配返 1；失配则落到下一行删除脏条目
  └── mode ∈ {ALLOW_CACHE_OVER_RATE, ALLOW_CACHE_NEW_SYN} 或 TCP 护盾失配 ──► bpf_map_delete_elem(flows, key) 并返 0



```

> **一致性说明**：`stage7.h:355`（白名单纯 SYN）与 `stage7.h:376`（普通纯 SYN）现已统一调用 `retire_syn_allow_cache()`；普通纯 SYN 仍严格排在 `check_per_ip_syn_icmp_rl()` 之后，防止 SYN 洪水利用清理逻辑高频触发 `bpf_map_delete_elem`。

### 2.2 `policy_generation()` (6 处)

* **定义**：`src/xdp/utils/helpers.h:151-160`

```
policy_generation()
  ◄── [1] prog.c:488       Stage 7.1 规则循环前快照 generation，选定 bank = (gen & 1) * MAX_FILTERS
  ◄── [2] prog.c:538       Stage 7.1 规则循环后复核：若翻代直接 XDP_DROP [DROP_POLICY_SWITCH]
  ◄── [3] prog.c:597       Stage 7.6 签发 map_allow 前再复核：若中途翻代仅放行本包、不签发脏缓存
  ◄── [4] helpers.h:195    allow_valid()（供 shield_valid() 校验入站护盾是否仍属当前代次）
  ◄── [5] inbound.h:222    check_cached_tuple()（Fast Path C 缓存命中校验）
  ◄── [6] inbound.h:323    touch_inbound_shield()（抢占 ALLOW_GENERATION_BUSY 前复核当前代次）



```

### 2.3 `is_peer_shielded()` (4 处)、`outbound_shield_valid()` (4 处)、`shield_valid()` (3 处)、`touch_outbound_shield()` (4 处)、`block_active()` (4 处)、`revoke_udp_admission()` (4 处)

```
[护盾判定双轨（已由 is_peer_shielded 收敛）]
is_peer_shielded(allow_ip_map, key, outbound_only, now)  (block.h，4 处调用)
  ◄── block_src4/6_with_log()  (outbound_only = flags & BAN_OUTBOUND_SHIELD_ONLY)
  ◄── abuse_score4/6()         (outbound_only = weight_and_syn & ABUSE_OUTBOUND_SHIELD_ONLY)
  └── 内部统一分发 ──► outbound_only ? outbound_shield_valid() : shield_valid()

outbound_shield_valid()  (helpers.h:198，4 处：is_peer_shielded + shield_valid + has_outbound_ip_shield v4/v6)
shield_valid()           (helpers.h:203，3 处：is_peer_shielded + has_allow_ip_shield v4/v6)

[护盾写入与防并发封禁复活]
touch_outbound_shield()  (outbound.h:200)
  ◄── prog.c:714/716       sockops_handle_peer() 主动建连预热（v4 / v6 两分支）
  ◄── outbound.h:225/231   Fast Path A 出站回包刷新（v4 / v6）
  └── 写入后必调 block_active()（outbound.h:219）：若 Stage 2 后并发触发封禁，立即删除刚写的护盾防复活

block_active()  (block.h:7，4 处调用)
  ◄── prefilter.h:107      Stage 2 主热路径封禁拦截
  ◄── outbound.h:219       touch_outbound_shield() 写后复检
  ◄── inbound.h:278        bind_udp_admission() 分配新 udp_id 后复检（命中则 CAS 回滚为 0）
  ◄── inbound.h:352        insert_cached_tuple() 签发 TCP 入站护盾后复检（v4/v6 共用，命中则删除护盾）

revoke_udp_admission()  (helpers.h:264，4 处调用)
  ◄── block.h:49/58        revoke_banned_peer()（自动封禁成功或持锁失败强制撤盾时，清零 udp_id）
  ◄── block.h:661/664      abuse_empty_conn_impl()（sock_ops 空连满阈值时，连带吊销该源全部 UDP 缓存）



```

## 3. 速率限制、日志与统计域

### 3.1 `rl_cl_stats_lru_update()` (4 处) & `rl_exceeds()` (7 处)

* **定义**：`rl_cl_stats_lru_update` (`src/xdp/utils/rl.c:47-60`)、`rl_exceeds` (`src/common/rate_limits.h:7-10`)

```
rl_cl_stats_lru_update(map, key, pkt_len, now, pps, bps, unconn)
  ◄── rl.c:94/106          update_flow[6]_stats()         (unconn = 0：普通流统计，不维护双窗口历史)
  ◄── rl.c:114/120         update_outbound_udp_ip[6]_stats() (unconn = 1：传 udp_unconn_stats_t* 维护 hard_history)
  └── 内部调用 rl_window_bump_with_history()：unconn=1 时窗口翻转触发 roll_udp_history() 推进 62-bit epoch

rl_exceeds(pps, bps, max_pps, max_bps)  （严格大于 >，0 表示该维度关闭）
  ◄── rate_limits.h:15/20  cache_flow_over_limit() / cache_ip_over_limit()（Fast Path C 缓存软阈值）
  ◄── rl.c:145/159         outbound_udp_port_is_saturated() / outbound_udp_port_commit() (24k PPS / 240 Mbps)
  ◄── stage7.h:510         udp_hard_exceeded() (Tier 2: 20k PPS / 200 Mbps)
  ◄── stage7.h:570         handle_outbound_udp_unconn() 单 IP (Tier 1: 12k PPS / 120 Mbps)
  ◄── stage7.h:598         handle_outbound_udp_unconn() 单流 (Tier 1: 10k PPS / 100 Mbps)



```

### 3.2 `pps_rl_lru_check()` (4 处) & `pps_rl_global_check()` (3 处)

* **定义**：`src/xdp/utils/pps_rl.h:119-160`

```
pps_rl_lru_check(map, key, now)  （__noinline，1s 单 IP PPS-only LRU 计数器）
  ◄── pps_rl.h:165/171     syn_ip_rl_check4/6()   ──► map_syn_rl / map_syn_rl6（TCP SYN + QUIC Initial 共享）
  ◄── pps_rl.h:193/200     icmp_ip_rl_check4/6()  ──► map_icmp_rl / map_icmp_rl6（非 NDP ICMP）

pps_rl_global_check(st, max_pps, now)  （带只读饱和短路，超限后避免跨核 LOCK XADD 抖动）
  ◄── pps_rl.h:185         syn_global_rl_check()         (TCP_SYN_GLOBAL_MAX_PPS = 2000)
  ◄── pps_rl.h:214         icmp_global_rl_check(is_err)  (ICMP_GLOBAL_MAX_PPS = 200，idx 0=Echo / 1=Error 双桶)
  ◄── pps_rl.h:227         tcp_no_sock_global_rl_check() (TCP_NO_SOCK_PASS_MAX_PPS = 100，孤儿 ACK 预算)



```

### 3.3 `log_filter_msg()` (4 处) & `drop_with_reason()` / `pass_with_reason()`

* **定义**：`log_filter_msg` (`src/xdp/utils/logging.c:28-88`)、`drop_with_reason` / `pass_with_reason` (`src/xdp/utils/stats.h:13-29`)

**`log_filter_msg()` 4 处调用方的参数编码差异**：

| 调用位置 | 场景 | `filter_id` | `flags` | `rule_time` | 节流策略 | 
| ----- | ----- | ----- | ----- | ----- | ----- | 
| `prog.c:373` | Fast Path A 已连接出站旁路 | `OUTBOUND_BYPASS_LOG_ID` (`-ALLOW_OUTBOUND`) | `0` | `0` | `map_outbound_log`（TCP 1s / UDP 滑动窗口） | 
| `stage7.h:632` | Fast Path B 未连接出站 UDP | `OUTBOUND_BYPASS_LOG_ID` | `FILTER_LOG_FLAG_OUTBOUND_UNCONN` | `0` | `map_outbound_log`（按本机端点 1s 去重） | 
| `stage7.h:881` | Stage 7.4 DROP 规则命中 | `rule->matched_id` (`>= 0`) | \`RULE_SNAPSHOT | (SHIELDED / FAILED / SKIPPED)\` | `rule->block_time` | 
| `prog.c:620` | Stage 7.6 ALLOW 规则命中 | `rule.matched_id` (`>= 0`) | \`RULE_SNAPSHOT | FILTER_LOG_FLAG_RULE_ALLOW\` | `cached ? rule.allow_time : 0` | 

> **补充**：前置自动封禁事件（`JUNK`、`PORT_SCAN`、`SYN_IP_RL`、`ABUSE_STRIKE`、`UDP_UNCONN_HARD`）不调用 `log_filter_msg()`，而是由 `block_src4/6_with_log()` 内部调用 `__always_inline` 的 `emit_auto_ban_log()` 统一写 `map_filter_log`（使用负值 `filter_id = -(int)reason`），并在 ringbuf 满时调 `record_log_drop()`（2 处：`emit_auto_ban_log` 与 `log_filter_msg`）。`drop_with_reason()` (67 处) 与 `pass_with_reason()` (13 处) 为全流水线唯一统一出口，保证每包严格对应一个 `XDP_REASON_*` 计数；`inc_pkt_stats()` (6 处) 负责基础收包计数。

## 4. 本机地址、`sock_ops` 与高频基础原语（≥ 3 次调用）

| 函数 | 调用数 | 全部调用位置与语义差异 | 
| ----- | ----- | ----- | 
| `is_my_ip4()` (`helpers.h:54`) | 4 | `prefilter.h:62`（ARP 目标 IP 必须为本机）、`prefilter.h:70`（ARP 源 IP 不可为本机防欺骗）、`prog.c:117`（Stage 1 目的 IP 校验）、`block.h:145`（`is_non_blockable_src4` 保护本机地址永不被封）。内部 `.rodata.cfg` 前 4 项 `#pragma unroll` 常量折叠，超出回落 `map_my_ips`。 | 
| `is_my_ip6()` (`helpers.h:91`) | 4 | `prog.c:194`（Stage 1 非 ICMPv6 目的校验）、`prefilter.h:299`（Stage 4B NS 135 目标地址校验）、`prefilter.h:322`（Stage 4B 非 NDP ICMPv6 目的校验）、`block.h:164`（`is_non_blockable_src6`）。同为 `.rodata.cfg` 折叠 + 溢出表回落。 | 
| `is_ndp_filter_enabled()` (`helpers.h:73`) | 3 | `prog.c:194`（Stage 1 IPv6 目的过滤开关）、`prefilter.h:295`（NS 目标过滤开关）、`prefilter.h:322`（非 NDP ICMPv6 目的过滤开关）。 | 
| `tcp_is_pure_syn()` (`tcp_policy.h:8`) | 3 | `prefilter.h:655`（Stage 5B 纯 SYN 校验）、`prog.c:296`（设置 `handshake_proto`）、`inbound.h:43`（`classify_inbound_tcp` 区分 `LISTEN_SYN` 与孤儿包）。 | 
| `sockops_handle_peer()` (`prog.c:696`) | 3 | `prog.c:758`（`AF_INET`）、`prog.c:770`（`::ffff:a.b.c.d` 映射地址，传 `is_v6=0`）、`prog.c:779`（原生 `AF_INET6`，传 `is_v6=1`）——以编译期常量 `is_v6` 让 Clang 折叠出静态 Map 指针，统一承接三次握手退分、主动建连预热与空连计分。 | 
| `xdp_store_rel_u64()` (`helpers.h:180`) | 3 | `inbound.h:341`（`touch_inbound_shield` 释放 `ALLOW_GENERATION_BUSY` 发布新代次）、`pps_rl.h:79`（`rl_window_bump_with_history` 释放 `RL_WINDOW_BUSY`）、`pps_rl.h:106`（`rl_window_bump` 释放 `RL_WINDOW_BUSY`）——均以 release 语义保证前置写入对其他 CPU 可见。 | 
| `rl_window_elapsed()` (`pps_rl.h:5`) / `pps_rl_bump()` (`pps_rl.h:110`) / `udp_claim_token()` (`pps_rl.h:21`) | 3/3/3 | 限速窗口翻页与未连接 UDP 2 秒跨窗认领令牌的基础内联原语，服务 `rl_window_bump*`、`pps_rl_lru_check`、`pps_rl_global_check`、`claim_udp_ban`、`install_auto_block`。 | 
| `process_rule()` (`rule.c:12`) | 3 | `prog.c:515/521/531`（Stage 7.1 三种互斥编译模式 `bpf_for` / `bpf_loop` / `#pragma unroll 30` 各引用 1 次，运行时仅激活其一）。 | 
| `pack_ports_proto()` (`tuple.h:12`) / `init_allow_key4/6` (3/3) / `init_sock_tuple4/6` (3/3) | 9 / 3x | 将 `(sport, dport, protocol)` 打包进单个 `u64` 寄存器满足 BPF 5 参数 ABI 上限，并统一构造 `allow_key` 与内核 `bpf_sock_tuple`。 | 

## 5. `≤ 2 次` 调用函数分类汇总与完备性盘点

下表按 `2 次`、`1 次`、`0 次` 三个层级列出其余全部 **124 个函数**，配合前 4 节实现全仓库数据面 **167 个函数 100% 覆盖**。

### 5.1 调用 `2 次` 的函数（46 个）

绝大多数属于 **IPv4 / IPv6 双栈共用内核** 或 **双入口复用**，属于最理想的复用粒度：

| 类别 | 函数清单（定义位置） | 两个调用点与设计作用 | 
| ----- | ----- | ----- | 
| **封禁与退分底座（8 个）** | `install_auto_block` (`block.h:66`)、`emit_auto_ban_log` (`block.h`)、`ban_source4/6` (`block.h`)、`block_src4/6_with_log` (`block.h`, `__noinline`)、`abuse_refund_syn_impl` (`block.h`)、`abuse_empty_conn_impl` (`block.h`) | `install_auto_block` 由 `ban_source4/6` 调用；`emit_auto_ban_log` 由 `block_src4/6_with_log` 共用；`ban_source4/6` 由 `block_src4/6_with_log` 与 `handle_filter_drop` 调用；`abuse_refund_syn_impl` 与 `abuse_empty_conn_impl` 在 `sockops_handle_peer` 中由 v4/v6 两分支调用。 | 
| **入站/出站与护盾内核（12 个）** | `allow_cache_check4/6` (`inbound.h:236,376`, `__noinline`)、`check_cached_tuple` (`inbound.h:217`)、`insert_cached_tuple` (`inbound.h:345`)、`classify_inbound_tcp` (`inbound.h:31`)、`classify_orphan_tcp` (`inbound.h:20`)、`lookup_outbound_sk` (`outbound.h:46`)、`outbound_log_check_exp` (`outbound.h`)、`outbound_log_cache_check4/6` (`outbound.h`, `__noinline`)、`should_log_outbound_flow` (`outbound.h`)、`retire_syn_allow_cache` (`stage7.h:269`) | 均为 IPv4/IPv6 双栈共用实现，或 Fast Path A/B/C 与 Stage 7.5A 双入口共享逻辑（如 `retire_syn_allow_cache` 同时服务白名单纯 SYN 与普通纯 SYN）。 | 
| **限速、日志抽样与统计内核（13 个）** | `rl_window_bump_with_history` (`pps_rl.h:50`)、`rl_window_bump` (`pps_rl.h:101`)、`roll_udp_history` (`pps_rl.h:28`)、`icmp_global_rl_check` (`pps_rl.h:206`, `__noinline`)、`rl_cl_stats_bump` (`rl.c:13`)、`update_ip_stats` (`rl.c:64`)、`update_flow_stats` (`rl.c:86`)、`update_flow6_stats` (`rl.c:98`)、`udp_hard_exceeded` (`stage7.h:508`)、`rollback_udp_ban` (`stage7.h:666`, `__noinline`)、`sample_log_slot` (`stage7.h:758`)、`count_filter_stat` (`stage7.h:780`)、`record_log_drop` (`helpers.h:27`) | `icmp_global_rl_check` 供 ICMPv4/v6 共用；`sample_log_slot` 供 `sample_allow_log` 与 `sample_drop_log` 共用 1s CAS 节流；`udp_hard_exceeded` 与 `rollback_udp_ban` 覆盖 Tier 2 双栈。 | 
| **Stage 5/6/7 双入口共享（8 个）** | `is_arp_filter_enabled` (`helpers.h:36`)、`xdp_load_acq_u64` (`helpers.h:174`)、`has_outbound_ip_shield` (`helpers.h:211`)、`is_mcast_or_bcast_dst` (`prefilter.h:129`)、`transport_drop_reason` (`prefilter.h:376`)、`port_scan_strike_update` (`stage7.h:35`)、`scan_drop` (`stage7.h:103`)、`pack_ports` (`tuple.h:6`) | `scan_drop` 同时承接 Stage 7.4 DROP 命中与 Stage 7.5B `CLOSED_PORT`；`is_mcast_or_bcast_dst` 同时服务 TCP/UDP 垃圾过滤；`transport_drop_reason` 统一映射规则丢弃原因码。 | 
| **`common/` 跨态共享谓词（5 个）** | `is_ip_in_range` (`ip_policy.h:24`, loader=2, tests=3)、`is_bcast_dhcp_reply` (`port_policy.h:18`)、`tcp_ae` (`tcp_policy.h:14`)、`ban_in_force` (`types.h:7`, loader=5)、`port_scan_pack` (`types.h:235`, tests=1) | 单一事实来源（SSOT）：`is_bcast_dhcp_reply` 由 Stage 1 与 Stage 6 共用；`ban_in_force` 与 `is_ip_in_range` 同时供 `loader` 使用。 | 

### 5.2 调用 `1 次` 的函数（71 个）

#### A. 刻意 `__noinline` 栈帧 / 验证器隔离边界（22 个）

eBPF 单个子程序栈上限仅 512 字节，且慢路径内联会成倍放大 verifier 分支复杂度。以下 22 个函数虽然在源码中仅被调用 1 次，但均为**刻意设为 `static __noinline` 的 BPF 子程序边界**：

* **封禁与异常积分（4 个）**：`abuse_score4/6` (`block.h:522,549`)、`abuse_ban4/6` (`block.h:533,560`) — 将计分与写封禁表拆离热路径。

* **入站/出站 socket 与缓存写入（10 个）**：`lookup_inbound_tcp4/6` (`inbound.h:60,80`)、`has_inbound_udp_sock4/6` (`inbound.h:123,139`)、`allow_cache_insert4/6` (`inbound.h:345,378`)、`lookup_outbound_sk4/6` (`outbound.h:46,90`)、`outbound_allow_ip_touch4/6` (`outbound.h:223,229`) — 隔离 `struct bpf_sock_tuple`（36B）与 `allow_key6_t` 等大栈变量，防止撑爆主函数 512B 栈帧。

* **全局限速、SYN 选项扫描与 LRU/扫描/UDP 认领（8 个）**：`syn_global_rl_check` (`pps_rl.h:177`)、`tcp_no_sock_global_rl_check` (`pps_rl.h:219`)、`tcp_inspect_syn_options` (`prefilter.h:531`，包裹 `bpf_loop(40)`)、`lru_insert_cl/ip` (`rl.c:19,33`)、`port_scan_strike4/6` (`stage7.h:88,94`)、`claim_udp_ban` (`stage7.h:646`，`tests=21`)。

#### B. 流水线阶段模块化与 `bpf_loop` 回调（14 个）

* **主流程编排（13 个）**：`xdp_prog_eval` (`prog.c:27`)、`prefilter_arp` (`prefilter.h:33`)、`prefilter_block_map` (`prefilter.h:85`)、`prefilter_icmp4/6` (`prefilter.h:154,241`)、`prefilter_tcp_junk` (`prefilter.h:566`)、`prefilter_udp_junk` (`prefilter.h:740`)、`is_local_outbound_flow` (`outbound.h:144`)、`check_per_ip_syn_icmp_rl` (`stage7.h:141`)、`check_allow_guards` (`stage7.h:287`)、`handle_outbound_udp_unconn` (`stage7.h:522`)、`finish_outbound_udp_unconn_defer` (`stage7.h:674`)、`handle_filter_drop` (`stage7.h:788`)。

* **内核回调（1 个）**：`scan_syn_option` (`prefilter.h:407`)，作为 `bpf_loop(40, scan_syn_option, ...)` 的纯 SYN 选项解析回调函数。

#### C. `src/common/` 跨态共享谓词（7 个）

数据面虽只调 1 次，但同时服务 `loader` 或单元测试，保证用户态/内核态策略零漂移：
`ipv4_mask_be` (`ip_policy.h:12`, loader=4)、`is_spoofed_syn_port` (`port_policy.h:33`, loader=1)、`is_tcp_junk_port` (`port_policy.h:38`, tests=2)、`match_udp_amp_port` (`port_policy.h:48`, loader=1, tests=3)、`is_udp_junk_port` (`port_policy.h:53`, tests=5)、`cache_flow_over_limit` (`rate_limits.h:13`, loader=1)、`cache_ip_over_limit` (`rate_limits.h:18`, loader=1)。

#### D. 双栈分发薄壳与单点语义封装（28 个）

| 子类 | 函数清单（定义位置） | 架构作用 | 
| ----- | ----- | ----- | 
| **双栈分发薄壳（10 个）** | `lookup_inbound_tcp` (`inbound.h:100`)、`has_inbound_udp_sock` (`inbound.h:155`)、`outbound_allow_ip_touch` (`outbound.h:235`)、`outbound_log_cache_check` (`outbound.h:323`)、`syn_ip_rl_check4/6` (`pps_rl.h:163,169`)、`icmp_ip_rl_check4/6` (`pps_rl.h:191,198`)、`update_outbound_udp_ip[6]_stats` (`rl.c:112,118`) | 屏蔽 `#ifdef ENABLE_IPV6` 条件编译与 map 选择，降低上层 `prog.c` / `stage7.h` 的宏噪音。 | 
| **语义封装（18 个）** | `sockops_had_real_exchange` (`prog.c:686`)、`classify_outbound_tcp_state` (`outbound.h:20`)、`revoke_banned_peer` (`block.h:43`)、`sockops_refund_active` (`block.h:566`)、`abuse_pending_ban` (`block.h:656`)、`check_ip_range_drop` (`helpers.c:11`)、`allow_valid` (`helpers.h:193`)、`has_allow_ip_shield` (`helpers.h:236`)、`tcp_grant_matches_gen` (`inbound.h:206`, tests=2)、`bind_udp_admission` (`inbound.h:253`, tests=2)、`touch_inbound_shield` (`inbound.h:292`, tests=2)、`is_udp_amp_port` (`prefilter.h:729`, tests=11)、`outbound_udp_port_stats_get/is_saturated/commit` (`rl.c:126,136,148`)、`revoke_inbound_allow_shield` (`stage7.h:15`)、`sample_allow_log` (`stage7.h:764`)、`sample_drop_log` (`stage7.h:771`) | 内联后零运行时开销，语义边界清晰且便于单元测试直接验证（如 `is_udp_amp_port`、`tcp_grant_matches_gen`）。 | 

### 5.3 数据面调用 `0 次` 的函数（7 个）

| 函数 | 定义位置 | 外部引用（loader / tests） | 归因说明 | 
| ----- | ----- | ----- | ----- | 
| `xdp_prog_main` | `src/xdp/prog.c:650` | loader=1, tests=5 | `SEC("xdp_prog")` 内核 XDP 入口函数。 | 
| `xdpfw_sockops` | `src/xdp/prog.c:733` | loader=4, tests=30 | `SEC("sockops")` 内核 cgroup sock_ops 入口函数。 | 
| `xdp_reason_get_meta` / `xdp_layer_name` | `src/common/reasons.h:136,152` | loader=6/1, tests=5/1 | 用户态统计报表与 CLI 解析原因码元数据，数据面无需调用。 | 
| `port_scan_strikes` / `abuse_points` / `abuse_pending_syn` | `src/common/types.h:240,256,261` | tests=1/15/6 | 与位域打包宏相邻的只读解包辅助，供单元测试断言校验并保持位布局同步。 | 

## 6. 数据面循环边界与 Verifier 展开策略

整个 `src/xdp/` 共有 **11 处循环定义**，受互斥编译宏门控后实际激活 **9 处**。所有循环均带有显式编译期上界，并按热/慢路径区分展开策略以控制 BPF verifier 复杂度：

| 位置 | 所属函数与用途 | 上界 | 编译展开策略 | 架构说明 | 
| ----- | ----- | ----- | ----- | ----- | 
| `prog.c:513` / `521` / `529` | `xdp_prog_eval()` Stage 7.1 规则遍历（三选一互斥宏） | `MAX_FILTERS` | `bpf_for`（默认）/ `bpf_loop` / `#pragma unroll 30` | 兼顾多代内核 verifier 能力；默认 `bpf_for` 配合 `bank` 偏移，既无展开指令膨胀又避免回调寄存器开销。 | 
| `prefilter.h:552` | `tcp_inspect_syn_options()` 纯 SYN TCP 选项步进解析 | `40`（TCP 选项最大字节数） | `bpf_loop(40, scan_syn_option, ...)` | 置于 `__noinline` 子程序内，彻底隔离变长选项步进对主流水线 verifier 状态数的放大。 | 
| `block.h:74` | `install_auto_block()` 封禁互斥锁自旋重试 | `BAN_GUARD_RETRIES` | `#pragma clang loop unroll(disable)` | **刻意禁用展开**：防止慢路径重试循环在多调用点或逻辑扩展时引发指令数/状态数激增。 | 
| `block.h:481`、`stage7.h:51` | `abuse_strike_update()` / `port_scan_strike_update()` 无锁 CAS 重试 | `2` | `#pragma unroll` | 极小固定上界，展开后分支极浅，兼顾并发计数正确性与零循环开销。 | 
| `block.h:598`、`block.h:623` | `abuse_refund_syn_impl()` / `abuse_refund_empty()` 无锁 CAS 退分重试 | `4` | `#pragma unroll` | 小常数无锁重试，主要执行于 `sock_ops` 与白名单早返回分支。 | 
| `helpers.h:58`、`helpers.h:97` | `is_my_ip4()` / `is_my_ip6()` 匹配 `.rodata.cfg` 本机地址表 | `RODATA_MAX_MY_IPS/IP6S` (`4`) | `#pragma unroll` | 配合只读全局常量段，JIT 可直接常量折叠为最多 4 条立即数比较，超长再回落哈希表。 | 
