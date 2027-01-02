> [English](../hotspot_callchains.md) | **简体中文**

# 数据面函数全量总览、热点反向调用链与循环边界说明

单包判决见[报文流转图](packet_flow.md)。本文从共享函数沿调用方反查到 [prog.c](../../src/xdp/prog.c)。例如 `install_auto_block ← ban_source4 ← block_src4_with_log ← abuse_ban4 ← abuse_drop` 与 `install_auto_block ← ban_source4 ← handle_filter_drop` 共用写表函数，日志约定却不同。

在 [xdp](../../src/xdp/) 与 [common](../../src/common/) 中共有 **203 个不同函数名**（按书写位置统计直接调用、宏体调用与 `bpf_loop` 回调引用，包含互斥与未启用分支，排除注释、声明、定义、外部函数及宏展开副本，并将两套读写原语实现按同名合并）。本文把源码引用至少三处的函数称为热点，实际运行时频率需另行实测。

| 引用次数 | ≥3 | 2 | 1 | 0 |
|---|---:|---:|---:|---:|
| 函数数 | 47 | 69 | 74 | 13 |

这一分布反映的是 BPF 数据面的工程分层，而不是随手拆分或死代码堆积：

* **`≥3`（共享基础原语与统一出口）**：跨阶段复用的核心原语，例如判决记账（`drop_with_reason`、`pass_with_reason`）、自动封禁与异常计分入口（`block_src_with_log_ex`、`abuse_drop`）以及速率/代次校验（`rl_exceeds`、`policy_generation`、`block_active`）。收口到单一原语可保证各阶段的统计口径、并发守卫和日志契约完全一致。
* **`2`（双栈对称或双路径复用）**：大量由 IPv4/IPv6 包装函数共用的协议无关核心（如 `install_auto_block`、`lookup_outbound_sk`、`check_cached_tuple`、`port_scan_strike_update`），以及“主流程 + 延迟/兜底路径”两处复用的辅助函数（如 `scan_drop`、`should_log_outbound_flow`、`update_flow_stats`）。
* **`1`（面向可读性与 BPF 验证器约束的结构边界）**：并非过度拆分，主要对应三类设计——① 按 Stage 划分的流水线阶段函数（`prefilter_*`、`check_allow_guards`、`handle_filter_drop`），让主流程清晰可维护；② 标记 `__noinline` 的 BPF 子程序边界（如 `lookup_inbound_tcp6`、`abuse_score4/6`），用于隔离局部栈帧、把整条调用链的合并栈深控制在 512 字节以内并抑制 verifier 状态爆炸；③ IPv4/IPv6 协议族包装器与 `bpf_loop` 回调（`scan_syn_option`）。
* **`0`（均非死代码）**：数据面源码内无直接调用，而是由外部入口或用户态调用——包括 5 个内核 ELF 入口（`xdp_prog_main`、`xdpfw_sockops`, `xdpfw_udp_tx`, `xdpfw_udp_rx`, `xdpfw_udp_new`），以及 8 个定义在 `common/` 中供用户态 loader、统计输出或回归测试使用的公共辅助函数（`xdp_reason_get_meta`、`xdp_layer_name`、`ipv6_track_key`、`ipv6_mask_prefix`、`ipv6_fill_mask` 与 3 个位域解包函数）。

## 封禁与计分路径

[block.h](../../src/xdp/utils/block.h) · [stage7.h](../../src/xdp/utils/stage7.h) · [xdp.c](../../src/loader/utils/xdp.c) · [blocks.c](../../src/loader/utils/blocks.c)

在 **XDP 数据面**，所有自动封禁与异常计分入口均收口至 `block_src{4,6}_with_log` → `install_auto_block` 与 `emit_auto_ban_log`，而 Stage 7 规则 DROP 直接调用 `ban_source4/6` 并经 `log_filter_msg` 输出日志：

```text
[XDP 数据面]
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

在**用户态控制面**（不计入 BPF 验证器范围），自动 `/24`/`/64` 网段升级与 CLI 完整事务临时网段编辑均汇聚到共享的 `commit_ranges → apply_ranges → sync_range_maps` 稀疏投影提交链（模式 `0/1` 无 sidecar 的直删/直写快路径会跳过 `stage_range`，仅在遇 `ENOSPC` 回退时进入该链），底层复用文末四组快照与恢复原语：

```text
[用户态控制面：网段升级与快照事务（不计入 BPF 验证器范围）]
prog.c IPv4/IPv6 GC → collect_block_batch_sample → apply_auto_subnet_bans
  ├── confirm_subnet          (写入前精确复核 map_block*)
  ├── stage_range             (逐候选暂存) ───────────────────┐
  └── remove_covered_block    (提交后释放被覆盖单 IP)         │
                                                             │
CLI 临时网段（完整事务）→ edit_pinned_range → pinned_ranges  │
  └→ recover_ranges → edit_range → load_ranges → stage_range ┤
                                                             ↓ (每轮 / 每次事务提交一次)
                                       commit_ranges → apply_ranges → sync_range_maps

快照与恢复原语：
  ├── load_ranges           → read_range_snapshot → scan_ranges → project_tx → project_ranges
  ├── restore_ranges        → load_ranges → sync_range_maps
  ├── recover_ranges        → load_ranges → apply_ranges → sync_range_maps
  └── prepare_static_ranges → recover_ranges → read_range_snapshot
                                ├── 模式 0/1 无 sidecar → 直接返回
                                └── 否则 → (叠加候选静态配置) → project_tx → mark_ranges
```

六处 `abuse_drop` 传主机字节序端口。`weight_and_kind` 按位打包：位 0–15 存权重、位 16 存 XDP SYN 类别、位 17 存 `sock_ops` 空连类别、位 20 存 `ABUSE_IGNORE_SHIELD`（`BAN_IGNORE_SHIELD << 20`）、位 23 存 `ABUSE_IGNORE_INBOUND`（`BAN_IGNORE_INBOUND << 20`）。XDP 计分包装函数通过 `ABUSE_XDP_SCORE_MASK` 保留权重、SYN 类别与两种护盾标志，排除仅由 `sock_ops` 直接传入的空连类别。两个阶段仍排除不可封源。

| 入口 | 权重 | `is_syn` | `shield_mode` | 返回 0 后的处理 |
|---|---:|---:|---:|---|
| `prefilter.h` · `prefilter_tcp_junk` / `prefilter_udp_junk` | 3 | 0 | 1 (`IN`) | 保留 SYN 选项或载荷、QUIC、WG 原丢弃原因 |
| `stage7.h` · `check_allow_guards`（排空待封） | 0 | 0 | 2 (`ALL`) | Mode 2 允许进入排空，但最终重试仍受已保存的达标护盾等级约束 |
| `stage7.h` · `check_allow_guards`（孤儿 TCP） | 2 | 0 | 1 (`IN`) | 孤儿包记 `DROP_TCP_NO_SOCK` |
| `stage7.h` · `check_allow_guards`（监听 SYN） | 2 | 1 | 0 (`DEF`) | 监听端口 SYN 继续放行，不缓存 |

* **位打包积分与滑动窗口**：`abuse_strike_update` 在单个 64 位 `tally` 中依次存放总分（位 0–15）、待退半连接分（16–31）、待退空连分（32–47）与最近一次正权重事件的封禁标志（48–55，56–63 保留），正权重计分与标志共用单次 CAS；退分均保留高位标志（总分为 0 时 `tally` 未必整体为零），已达标重试不覆盖原等级。窗口内新增有效正权重且仍低于阈值、剩余不足半窗时，通过独立 CAS 将 `expire` 延至 `now + window / 2`（零权重排空、冷却拒绝、退分与已达标重试均不延期）。
* **护盾拒绝与退避推进边界**：不同检查点被护盾拒绝时的 `retry_left_ms` 行为如下：

| 护盾拒绝位置 | 返回值 | 是否已推进 `retry_left_ms` |
|---|---|---|
| `abuse_strike_update` 入口等级检查 | `0` | 否 |
| `abuse_strike_update` 历史达标等级检查 | `0` | 否 |
| `block_src4/6_with_log` 写表前最终复核 | `0` | 是（新获护盾阻止封禁，不回滚已更新的退避） |

* **阶梯历史与 IPv6 `/64` 跟踪**：独立的 32 位 `ban_hist`（位 0–3 存 `next_level`、位 4–31 存绝对 10 分钟刻度 `end_tick`）在 `block_src4/6_with_log` 内由 `ban_escalate_compute` 读取、`ban_escalate_commit` 以 32 位原子交换更新。默认开启 `ENABLE_IPV6_PREFIX64_TRACKING` 时，`map_abuse6`、`map_port_scan6`、`map_syn_rl6` 与 `map_icmp_rl6` 零拷贝复用 `src_ip6` 前 8 字节（`ipv6_track_key_t`，8 组验证器构建 0 B 额外栈开销）；注释该宏则四张表回退为 16 字节 `u128`。
* **计分类别、档位与重试**：类别 0 无冷却，类别 1 冷却 3 s，类别 2 从 `abuse_empty_conn_impl` 直入（+2、冷却 2 s、忽略护盾；已满分仍可再次撤销入站有效期与 UDP ID）。`balanced` 默认 60 s 内 10 分、基础封禁 1800 s（`get_abuse_cfg` 优先读 `map_abuse_cfg2`，失败回落编译值）。XDP 写封禁失败以窗口相对剩余毫秒数 `retry_left_ms` 控制至少 250 ms、小于 251 ms 的退避（记 `DROP_ABUSE_STRIKE_FAILED`）；新封或已覆盖时，有 `ban_hist` 则清零 `expire` 并原子清零 `tally`，仅无 `ban_hist` 时删条目。退分仅扣对应待退字段与总分（默认上限 2，显式源 ALLOW 退空连分上限 65535）。

### 封禁标志与日志字段

`I` 表示 `BAN_IGNORE_SHIELD`（忽略双盾），`In` 表示 `BAN_IGNORE_INBOUND`（仅忽略入站护盾、尊重活跃出站护盾），`R` 表示 `BAN_REVOKE_ON_FAILURE`。`BAN_DEFAULT` 尊重任一有效护盾。`R` 只在已取得守卫且封禁表写入失败时生效。

| 路径 | 标志 | 秒数 | 日志 `ip_pps` |
|---|---|---|---|
| TCP / UDP 垃圾包 | In | `get_scanner_block_time`（UDP 默认关闭） | 0 |
| `scan_drop` | In | `get_scanner_block_time` | `PORT_SCAN_STRIKES` (3) |
| `abuse_ban4/6` | In / I / `BAN_DEFAULT` | `get_abuse_cfg().block_time` | 总分 |
| ICMP | `BAN_DEFAULT` | `ICMP_IP_BLOCK_TIME` (0) | `icmp_pps` |
| SYN / QUIC / WG 41–200 PPS | `BAN_DEFAULT` | 300 | `syn_pps` |
| SYN / QUIC / WG >200 PPS | I + R | 300 | `syn_pps` |
| `handle_filter_drop` | R | `rule->block_time` | `rule->ip_pps` |

* **不可封禁源与本机地址**：`is_non_blockable_src4` 覆盖 `0/8`、`10/8`、`100.64/10`、`127/8`、`169.254/16`、`172.16/12`、`192.168/16` 与首字节 ≥224；IPv6 覆盖 `::/8`（首字节 `0`）与 `fc00::/6`（首字节 `≥0xfc`）。编译对应 ARP/NDP 过滤后还会检查本机地址（`is_my_ip4/6` 默认先比对 `.rodata` 中最多四项，溢出再查 `map_my_ip`/`map_my_ip6`；目的检查另受运行期开关控制）。
* **受信源（`is_trusted_src4/6`）**：查询只读 LPM 树 `map_trusted_ip` / `map_trusted_ip6`（由活跃且无正值速率阈值的显式 `src_ip`/`src_ip6` ALLOW 规则提取，跳过死规则并尊重前序无条件源 DROP 覆盖）。在 Stage 4 单 IP 与全局 ICMP 限速桶之前（`prefilter_icmp4/6`，跳过双桶且不消耗预算）、异常/扫描计分入口（`abuse_score4/6`、`abuse_empty_conn_impl`、`port_scan_strike4/6`）、`block_src{4,6}_with_log` 及通用动态 DROP（`handle_filter_drop`，`!rule->has_src_ip`）生效，同时保留显式源 DROP 判决。

扫描计数器跨 TCP 与 UDP 共享目的端口历史，仅记住最近两个计分端口，默认在 600 秒内累计三次触发封禁。符合条件的 DROP 规则与无监听端口路径均可调用 `scan_drop`，不区分端口段。封禁成功、返回 `BLOCK_NON_BLOCKABLE` 或 `BLOCK_SHIELDED` 时会清空扫描状态，写入失败或处于退避期时由扫描路径自行记账（垃圾包路径则无论封禁结果如何均保留原始丢弃原因）；达到阈值后，即使是已记住的端口也能在退避结束后触发重试。

`install_auto_block` 负责争抢单源写锁（`map_ban_guard*`）：若锁被手动封禁或 GC 持有则停止重试，若被其他 XDP 核持有且已发布足够长的封禁则直接复用。取得写锁后，已有的永久或更长封禁保持不变；仅在新增或延长成功后撤销双盾与 UDP 准入。`record_ban_result` 负责统计成功、锁忙、容量满及其他错误（`cancelled` 作为恒 `0` 兼容计数保留），已有足期封禁时则跳过该计数与自动封禁事件。

## 缓存、元组与代次

`block_src_with_log_ex` 和 `abuse_drop` 共用 `ban_frame_len4/6` 和 `PACK_BAN_PACKET`，IPv4 还共用 `pack_ban_addrs4`。普通路径与 `abuse_ban4/6` 分别通过 `pack_ban_reason4/6` 编码原因和时长。IPv6 调用前用 `BAN_SEC24` 限制秒数。`BLOCK_RESULT_IS_APPLIED` 只判断封禁是否已满足，覆盖新增、延长和已有足期封禁。扫描、异常积分和未连接 UDP 共用此判断，只有新增或延长才触发自动封禁日志。

`pack_ports_proto` 仅打包低 40 位（位 0 放源端口、位 16 放目的端口、位 32 放协议）：socket 与缓存键使用网络序端口，封禁路径则使用主机序端口并在位 40 起存帧长、位 56 起存标志；IPv6 另将秒数、原因和 PPS 压入 24/8/32 位（秒数与 PPS 饱和截断）。构造键时，`init_sock_tuple4/6` 仅填充所选地址族，`init_allow_key4/6` 则先清零整个结构体再填充。

Stage 2 前，`xdp_prog_eval` 将端口、协议、端口标志与查询结果打包进 `u64 l4_meta`，预过滤后在快路径 C 补入握手标记。跨辅助函数调用时保留单个标量可减少栈溢出。`block_time = 0` 的抽样规则丢包日志还会将查询结果写入对应标志位。

| 位范围 | 字段 | 含义 |
|---|---|---|
| 0–15 | `src_port` | 网络字节序源端口 |
| 16–31 | `dst_port` | 网络字节序目的端口 |
| 32–39 | `protocol` | L4 协议 |
| 40–47 | `handshake_proto` | 纯 SYN（不依赖 `ENABLE_TCP_JUNK_FILTER`）、QUIC Initial / WG Type 1（依赖 `ENABLE_UDP_JUNK_FILTER` + `ENABLE_QUIC_PREFILTER`/`ENABLE_WG_PREFILTER`）或 `0` |
| 48 | `has_l4_ports` | 是否解析出有效 L4 端口 |
| 49–50 | `sock_state` | Stage 7.5B 复用查询结果，`0` 未知、`1` 无 socket、`2` UDP 有 socket 但缺授权、`3` TCP 缺主动记录（仍需入站查询） |
| 51 | `L4_META_OVER_RATE` | 超过编译期 `ALLOW_CACHE_MAX_*` 单流或单 IP 软上限（控制护盾与 SYN 策略） |
| 52 | `L4_META_IP_OVER_RATE` | 超过编译期 `ALLOW_CACHE_MAX_IP_*` 单 IP 软上限（非显式源 ALLOW 时撤销入站护盾） |
| 53 | `L4_META_SKIP_CACHE` | 超过编译期软上限（`>`）或达到动态 `map_cache_caps` 阈值（`>=`）（逐出并跳过五元组缓存） |
| 54–63 | — | 当前未使用 |

| `cache_request` 模式（位 40 起） | 调用方 | 当前代有效元组 |
|---|---|---|
| `ALLOW_CACHE_LOOKUP` | Fast Path C | UDP 需非零同 ID，不符保留。TCP 需有效且同 ID 的入站授权，不符删除。 |
| `ALLOW_CACHE_OVER_RATE` | Fast Path C | 删除并返回未命中 |
| `ALLOW_CACHE_NEW_SYN` | `retire_syn_allow_cache` | 删除并返回未命中，UDP ID 为零 |

`policy_generation` 在主流程中用于选择活跃规则 bank、扫描结束后检测翻代及写缓存前复核，另在三处用于入站盾校验、缓存查询以及替换已有授权前抢占 `ALLOW_GENERATION_BUSY`。校验时，`allow_valid_gen` 要求代次一致且有效期严格晚于当前时间，而出站盾仅看有效期。`block_active` 除用于 Stage 2 外，还会在出站写入、TCP 授权和 UDP 绑定时复查封禁：一旦发现源已被封禁，立即删除其护盾条目或尝试回滚新分配的 UDP ID（最终的元组写入独立执行，仍可能单独失败）。 第七处 `policy_generation` 调用为兼容模式 UDP 查询选择服务端口 bank。

## 速率窗口与统计

* **单流与单 IP 窗口**：`rl_exceeds` 对启用的任一维度用严格大于判断，BPS 字段按 1 秒窗口统计字节。`rl_window_elapsed` 用有符号比较使窗口忙时跳过饱和短路；`pps_rl_bump` 复用窗口但不统计字节。
* **全局桶与窗口边界**：全局桶覆盖握手（IPv4/IPv6 分族各设 TCP SYN 1,500 PPS 与 UDP 握手［QUIC Initial / WG Type 1］500 PPS 独立双桶；单源握手计数仍共用）、ICMP 回显/错误（分族各 200）及孤儿 ACK（100），单源 LRU 按协议族与握手/ICMP 分开。限速窗口超过截止时间才滚动（共享窗口切换忙时仍计入当前包，但判决按 1 包及其长度计算；全局桶超限后可跳过递增）。扫描、异常计分与封禁窗口均包含截止时刻（`0` 表示永久），元组与护盾则要求到期时间严格晚于当前时间。

| `log_filter_msg` | `filter_id` | 标志与时间 | 抽样 |
|---|---|---|---|
| A | `-XDP_REASON_ALLOW_OUTBOUND` | 0 / 0 | TCP_NEW 每元组 1 秒，已连接 UDP 滑动 60 秒 |
| B | `-XDP_REASON_ALLOW_OUTBOUND` | OUTBOUND_UNCONN / 0 | 本地端点 1 秒，事件保留真实对端 |
| DROP | `config_idx` | RULE_SNAPSHOT 加查询位（`block_time = 0`）或可选 BLOCK_SHIELDED/FAILED/SKIPPED / `block_time` | 成功直记，已有不记，其余每规则 1 秒，失败独立 |
| ALLOW | `config_idx` | RULE_SNAPSHOT + RULE_ALLOW / `cached ? allow_time : 0` | 成功缓存 TCP 直记，其余 NORMAL 或 PASS_ONLY 每规则 1 秒 |

自动封禁走 `emit_auto_ban_log`，使用负原因 ID 和按 IP 推算的帧长（IPv4 总长加 14 或 IPv6 载荷加 54，上限 65535）。两种写入均统计环形缓冲区预留失败。`pass_with_reason` 和 `drop_with_reason` 调用 `inc_pkt_stats`。Stage 2 按开关计数，`scan_drop` 自行记账，`abuse_drop` 在统计可用时直接递增 `stats->cnt`。规则计数与外层字节、分族计数相互独立。

## 循环边界与验证器

`src/xdp/` 共有 12 处循环。其他选项取默认值时，预处理后兼容模式保留 9 处，UDP 身份模式保留 10 处，其中规则循环三选一。实际结果请在目标内核上验证。

| 位置 | 上界 | 策略 |
|---|---|---|
| `prog.c` · `xdp_prog_eval` | `MAX_FILTERS` (1000) | `USE_BPF_FOR` → `bpf_for`, else `USE_NEW_LOOP` → `bpf_loop`, else `for` + `unroll 30` |
| `udp_hooks.h` · `udp_rx_bit` | 4 | 逐字异或对端地址（仅 `ENABLE_UDP_SOCKET_ID`） |
| `prefilter.h` · `tcp_inspect_syn_options` | 40 | `bpf_loop` → `scan_syn_option` |
| `block.h` · `install_auto_block` | `BAN_GUARD_RETRIES` (8) | `unroll(disable)` |
| `block.h` · `abuse_strike_update`, `stage7.h` · `port_scan_strike_update` | 2 | `unroll` (CAS) |
| `block.h` · `abuse_refund_syn_impl` / `abuse_refund_empty` | 4 | `unroll` (CAS) |
| `helpers.h` · `is_my_ip4` / `is_my_ip6` | `RODATA_MAX_MY_IPS` / `RODATA_MAX_MY_IP6S` (4) | `unroll` |

竞争下有限次 CAS 可能耗尽而未更新。两处 `xdp_store_rel_u64` 分别发布授权代次与共享窗口截止时间，[helpers.h](../../src/xdp/utils/helpers.h) 按编译条件选择原生 acquire/release 或 volatile 读取加屏障与原子交换。

#### 编译器屏障（`barrier_var`）与生命周期控制

`src/xdp/` 共有 20 处 `barrier_var()` 源码位置。`prog.c` 占 13 处（`l4_meta` 六处、`rule.bank` 一处、报头指针六处），`prefilter.h` 两处，`block.h` 五处。下表列出标量屏障，含互斥的编译分支。编译器屏障不提供 CPU 内存序或原子性，不增加逐条规则开销。

| 位置 | 对象 | 目的 |
|---|---|---|
| Stage 2 前（`ENABLE_FILTERS`） | `l4_meta` | 使端口和查询结果在入站预过滤期间保持打包状态 |
| 快路径 C（`ENABLE_FILTERS`） | `l4_meta` | 速率统计与缓存查询前补入握手标记 |
| `bpf_for` 循环之前（仅 `USE_BPF_FOR`） | `rule.bank` | 在进入迭代器前固定规则 bank 偏移，改善循环入口的验证器状态 |
| `bpf_loop` 调用前（`USE_NEW_LOOP && !USE_BPF_FOR`） | `l4_meta` | 限制已解包字段跨回调存活 |
| 回调返回并重载报文指针后（`USE_NEW_LOOP && !USE_BPF_FOR`） | `l4_meta` | 重新提取后续判决所需的 `src_port`、`dst_port`、`protocol` 及 `has_l4_ports` |
| 动态规则 DROP 提前返回之后（`ENABLE_FILTERS`） | `l4_meta` | 跨规则循环后重新提取 `check_allow_guards()` 所需的完整 L4 元数据（含 `handshake_proto`） |
| ALLOW 日志执行分支内（`ENABLE_FILTER_LOGGING`） | `l4_meta` | 仅在满足 ALLOW 日志记录条件后重新提取 `src_port`、`dst_port` 与 `protocol`，缩短 `log_filter_msg()` 参数活跃区间 |

### BPF 核心约束、`__noinline` / `__always_inline` 布局与内核/用户态分工

理解数据面为何如此组织，核心要看 Linux BPF 验证器的五条硬约束：

1. **512 字节合并栈深上限**：整条最深调用链必须满足内核的 512 字节栈限制。单个函数的原始栈帧并不能直接决定程序最大栈——内联、寄存器溢出、调用嵌套及内核栈计算方式都会影响结果，因此最终均以目标内核 verifier 报告的峰值栈深为准。
2. **验证复杂度与全局 `__noinline` 子程序**：参数仅为标量或定长指针的全局 `__noinline` 子程序可由验证器独立校验，避免随调用方分支状态重复展开；本项目在入口对可空指针做显式判空，同时将 `tcp_inspect_syn_options` 等依赖报文边界的辅助函数保持为 `static`。实际改善幅度因内核与编译器而异，请按目标变体实测 `verified_insns`。
3. **5 寄存器传参 ABI（`r1`–`r5`）**：BPF 内部 `__noinline` 子程序最多接收 5 个寄存器宽度参数；超出时必须通过位打包（`PACK_BAN_PACKET`、`pack_ban_reason4/6`）或结构体指针传递。
4. **包边界推导与有界循环**：每次读取报文字段都必须基于 `data`/`data_end` 做验证器可证明的边界检查，且包指针范围信息无法顺畅跨越 `__noinline` 边界；所有循环必须具备静态可证明上界（`bpf_for`、`bpf_loop` 或小规模 `#pragma unroll`）。
5. **无堆分配、无系统调用**：BPF 侧不能 `malloc`、不能读 `/proc` 或排序任意列表；所有状态都必须落在预声明 Map 中（策略类 Map 通过 `BPF_F_RDONLY_PROG` 锁定为内核只读）。

#### 全局 BPF 子程序的十一处空指针守卫

本项目将适合独立验证的 `__noinline` 辅助函数声明为全局子程序。验证器可依据 BPF 对象自身的 BTF（`-g`）独立检查函数，减少随调用方状态重复分析的工作。这里的函数原型来自对象 BTF，与主机的 `/sys/kernel/btf/vmlinux` 有别。依赖报文边界或通用 `void *` 参数的 `tcp_inspect_syn_options` 和 `pps_rl_lru_check` 在本项目中仍为静态函数。关闭 `ENABLE_FILTERS` 或 `ENABLE_FILTER_LOGGING` 时，`block_src4_with_log` 和 `block_src6_with_log` 都回退为静态函数，以适应编译器消除未用参数。

现有调用点均传入非空栈地址，但在独立验证时，验证器会将这些定长指针参数视为 `PTR_TO_MEM_OR_NULL`。下表仅说明入口提前返回的行为（不会回滚调用前已做的状态更新，返回值也是内部信号而非最终报文判决码）：

| 子程序 | 任一参数为空 | 返回值 | 调用方行为 |
|---|---|---|---|
| [`check_ip6_range_drop`](../../src/xdp/utils/helpers.c) | `src_ip6` | `0` | 可选（`ENABLE_IP_RANGE_DROP` + `ENABLE_IPV6`）：跳过 IPv6 CIDR 网段查询（`map_range_drop6`，含永久与临时条目），报文继续通过 Stage 2。 |
| [`lookup_outbound_sk6`](../../src/xdp/utils/outbound.h) | `saddr`, `daddr` | `OUTBOUND_MATCH_NONE` | 跳过出站查询，继续入站检查。 |
| [`is_non_blockable_src6`](../../src/xdp/utils/block.h) | `src_ip6` | `1` | 按不可封禁源安全兜底，调用方跳过封禁、计分或 `sock_ops` 计分与护盾更新。 |
| [`is_trusted_src6`](../../src/xdp/utils/block.h) | `src_ip6` | `0` | 按非受信源处理，调用方继续常规 ICMP 限速、计分或通用 DROP 处理（`block_src6_with_log` 内部复用 `is_trusted_src6_inline` 避免叠帧）。 |
| [`block_src6_with_log`](../../src/xdp/utils/block.h) | `src_ip6`、`dst_ip6` | `BLOCK_FAILED` | 不写表、不发成功事件，也不调用 `record_ban_result()`。现有调用路径仍丢包，原因由调用方决定。 |
| [`abuse_score6`](../../src/xdp/utils/block.h) | `src_ip6` | `0` | 不更新分数、不升级封禁，原路径继续判决。 |
| [`abuse_ban6`](../../src/xdp/utils/block.h) | `src_ip6`、`dst_ip6` | `-1` | 跳过 `abuse_ban_finish()`，保留此前计分。`abuse_drop()` 在统计可用时记录 `ABUSE_STRIKE_FAILED` 并返回 1，外层调用方返回 `XDP_DROP`。 |
| [`port_scan_strike6`](../../src/xdp/utils/stage7.h) | `src_ip6` | `0` | 不计扫描分、不触发扫描封禁。`scan_drop()` 返回 0。已命中的 DROP 仍丢包，守卫路径继续处理。 |
| [`allow_cache_check6`](../../src/xdp/utils/inbound.h) | `src_ip6`、`dst_ip6` | `0` | 快速路径 C 未命中且未淘汰元组，继续扫描规则。`ALLOW_CACHE_NEW_SYN` 模式下 `retire_syn_allow_cache()` 忽略返回值，旧元组保持不变。 |
| [`allow_cache_insert4`](../../src/xdp/utils/inbound.h) | `entry` | `0` | 在准备授权或 ID 前跳过 `insert_cached_tuple()`。维持 PASS，若发出 ALLOW 日志则缓存时长为零。 |
| [`allow_cache_insert6`](../../src/xdp/utils/inbound.h) | `src_ip6`、`dst_ip6`、`entry` | `0` | 所列任一参数为空时与 IPv4 相同。不写元组，不更新授权。 |

对比优化前后的验证工作量、加载后指令数、JIT 大小与峰值栈深，见[测试指南](testing.md)。

#### 新增函数时何时用 `__always_inline`、何时用 `__noinline`

| 类别 | 属性 | 代表函数 | 新增函数设计准则 |
|---|---|---|---|
| **热路径主流程、包头解析与轻量原语** | `__always_inline` | `xdp_prog_eval`、`prefilter_*`（`prefilter_ndp` 除外）、`check_allow_guards`、`process_rule`、`is_trusted_src4`、`is_trusted_src6_inline`、`block_active`、`rl_exceeds` | 每包必经、需要操作 `data`/`data_end` 包指针、依赖 `.rodata.cfg` 常量折叠，或自身栈占用 ≤16 B 时优先内联，避免 32 B 帧对齐与调用开销 |
| **大临时键 / 上下文隔离** | `__noinline`（标量/定长指针优先全局） | `allow_cache_check4/6`、`allow_cache_insert4/6`、`lookup_outbound_sk4/6`（全局）；`prefilter_ndp`、`lookup_inbound_tcp4/6`、`has_inbound_udp_sock4/6`、`outbound_log_cache_check4/6`、`tcp_inspect_syn_options`、`lru_insert_rate_entry`（`static`） | 函数内部需要构造较大栈结构体（如 36 B `bpf_sock_tuple`、64–88 B `allow_key6_t` 帧）或执行冷路径 LRU 插入时标 `__noinline`，避免把 `xdp_prog_main` 主栈帧撑爆；参数仅为标量/定长指针时去掉 `static`（加空指针守卫）让验证器仅验一次 |
| **多点复用的慢路径** | 全局 `__noinline` / `static __noinline` | `block_src4/6_with_log`（同时开启 `ENABLE_FILTERS` 与 `ENABLE_FILTER_LOGGING` 时全局，否则 `static`）、`abuse_score4/6`、`abuse_ban4/6`、`port_scan_strike4/6`（全局）；`outbound_allow_ip_touch4/6`（`static`） | 在多个阶段被重复调用的慢路径应抽成 `__noinline` 避免指令与栈槽多份展开；参数超过 5 个时做位打包或传指针，纯标量/定长指针签名优先全局 `__noinline` 控制验证复杂度 |
| **非对称协议族与叶子查表** | `__noinline`（叶节点） | `*_global_rl_check`（0 B）、`is_non_blockable_src6`（16 B）、`check_ip6_range_drop` / `is_trusted_src6`（20 B）（全局）；`PORT_LOOKUP`（0 B）、`ban_escalate_commit`（0 B）、`ban_escalate_compute`（4 B）、`pps_rl_lru_check`（16–24 B）（`static`） | 适合零栈或极低栈的叶子查表/阶梯计算/IPv6 比对函数；但不要盲目认为拆分一定省栈（`is_non_blockable_src4` 刻意保持 `__always_inline`，因拆分 IPv4 反而推高 Clang 19 峰值栈） |

**实测栈深示例（`BPF_CPU=v4`、Linux 6.18、Clang 19、`MEM_TIER=1g`）** — 具体栈帧取决于编译器、内核和构建选项，请按[测试指南](testing.md)实测部署对象。

以开启 UDP 身份模式的 `bpf_for` + 共享计数为例，原始偏移之和与验证器计入对齐后的栈深有所不同。
* `xdp_prog_main` — 主帧 / 峰值 **296 / 416 B**
* `xdpfw_sockops` — 主帧 / 峰值 **80 / 112 B**
* `xdpfw_udp_tx` — **64 / 64 B**，`xdpfw_udp_rx` — **80 / 80 B**，`xdpfw_udp_new` — **8 / 16 B**

| 循环与计数模式 | `v3` 主帧 | `v3` 最大栈 | `v4` 主帧 | `v4` 最大栈 |
|---|---:|---:|---:|---:|
| `bpf_for` / Shared | 296 B | 416 B | 296 B | 416 B |
| `bpf_for` / Per-CPU | 296 B | 416 B | 312 B | 432 B |
| `bpf_loop` / Shared | 344 B | 432 B | 344 B | 432 B |
| `bpf_loop` / Per-CPU | 352 B | 448 B | 344 B | 432 B |

两种 UDP 模式下 XDP 栈深一致。`bpf_loop` + Per-CPU 组合在 v3 上剩余 64 B、在 v4 上剩余 80 B。

后续新增或修改数据面代码时，避免在 `xdp_prog_main` 新增较大的栈局部变量，也不要在 `block_src6_with_log` 下再嵌套新的 `__noinline` 子程序；凡涉及栈布局变动，均应在目标内核运行 `sudo make check-verifier` 验证。

#### 内核态数据面 vs 用户态控制面分工

用户态解析配置并准备策略表。BPF 解析报文、读取策略并更新运行状态。

* **内核态 BPF（`src/xdp/`）**：报文边界校验、无状态 L2–L4 前置过滤、内核 socket 查询、无锁读取 `BPF_F_RDONLY_PROG` 策略表（`map_filters`、`map_policy`、`map_cache_caps`、`map_trusted_ip*`、`map_range_drop*`、`map_abuse_cfg2`、`map_sockops_active`、`map_udp_egress_active`、`map_service_ports`、`map_arp_enabled`、`map_ndp_enabled`、`map_my_ip*`、`.rodata.cfg`）、Per-CPU 统计、原子 1 秒限速窗口，以及慢路径上的自动封禁/缓存/ringbuf 写入。
* **用户态 Loader 与 CLI（`src/loader/`、`src/rule_add/`、`src/rule_del/`）**：`libconfig` 解析与原子写盘、4 级配置审计（`audit.c`）、cgroup 探测、FDSTORE 与 `SOCK_DIAG` 对端恢复、死规则剪枝、离线双 bank 编译与原子翻代、`map_trusted_ip*` / `map_range_drop*` / `map_my_ip*` 差异同步、自适应封禁 GC 与 IPv4 `/24` / IPv6 `/64` 自动网段升级（`apply_auto_subnet_bans` / `stage_range` / `commit_ranges` / `remove_covered_block`），以及稀疏投影封禁/网段持久化快照。

## 数据面全量反向索引（`src/xdp/` 与 `src/common/`）

函数定义可点击跳转。全大写调用方为宏，其中 `PACK_BAN_PACKET` 定义在 `block.h`。`sockops_handle_peer` 分别处理合并后的 IPv4/映射 IPv4 与原生 IPv6 对端（共两处调用），关闭辅助函数各自的两处引用属于互斥构建。

### ≥3 处引用

| 函数 | 定义 | 处数 | 调用方 |
|---|---|---:|---|
| `rl_exceeds` | [rate_limits.h](../../src/common/rate_limits.h) | 3 | `cache_flow_over_limit`<br>`cache_ip_over_limit`<br>`handle_outbound_udp_unconn` |
| `tcp_is_pure_syn` | [tcp_policy.h](../../src/common/tcp_policy.h) | 3 | `xdp_prog_eval`<br>`classify_inbound_tcp`<br>`prefilter_tcp_junk` |
| `ban_in_force` | [types.h](../../src/common/types.h) | 4 | `block_active`<br>`install_auto_block`<br>`check_ip_range_drop`<br>`check_ip6_range_drop` |
| `block_active` | [block.h](../../src/xdp/utils/block.h) | 4 | `bind_udp_admission`<br>`insert_cached_tuple`<br>`touch_outbound_shield`<br>`prefilter_block_map` |
| `record_ban_result` | [block.h](../../src/xdp/utils/block.h) | 3 | `install_auto_block` (×3) |
| `is_non_blockable_src4` | [block.h](../../src/xdp/utils/block.h) | 6 | `sockops_handle_peer` (×2)<br>`block_src4_with_log`<br>`abuse_score4`<br>`scan_drop`<br>`handle_filter_drop` |
| `is_non_blockable_src6` | [block.h](../../src/xdp/utils/block.h) | 5 | `sockops_handle_peer`<br>`block_src6_with_log`<br>`abuse_score6`<br>`scan_drop`<br>`handle_filter_drop` |
| `is_trusted_src4` | [block.h](../../src/xdp/utils/block.h) | 6 | `prefilter_icmp4`<br>`block_src4_with_log`<br>`abuse_score4`<br>`abuse_empty_conn_impl`<br>`port_scan_strike4`<br>`handle_filter_drop` |
| `is_trusted_src6` | [block.h](../../src/xdp/utils/block.h) | 5 | `prefilter_icmp6`<br>`abuse_score6`<br>`abuse_empty_conn_impl`<br>`port_scan_strike6`<br>`handle_filter_drop` |
| `block_src_with_log_ex` | [block.h](../../src/xdp/utils/block.h) | 6 | `junk_block_src`<br>`udp_junk_block_src`<br>`prefilter_icmp4`<br>`prefilter_icmp6`<br>`scan_drop`<br>`check_handshake_rl` |
| `get_scanner_block_time` | [block.h](../../src/xdp/utils/block.h) | 3 | `junk_block_src`<br>`udp_junk_block_src`<br>`scan_drop` |
| `junk_block_src` | [block.h](../../src/xdp/utils/block.h) | 8 | `prefilter_tcp_junk` (×8) |
| `udp_junk_block_src` | [block.h](../../src/xdp/utils/block.h) | 3 | `prefilter_udp_junk` (×3) |
| `get_abuse_cfg` | [block.h](../../src/xdp/utils/block.h) | 4 | `abuse_strike_update`<br>`abuse_ban4`<br>`abuse_ban6`<br>`abuse_pending_ban` |
| `abuse_strike_update` | [block.h](../../src/xdp/utils/block.h) | 3 | `abuse_score4`<br>`abuse_score6`<br>`abuse_empty_conn_impl` |
| `abuse_refund_empty` | [block.h](../../src/xdp/utils/block.h) | 3 | `abuse_empty_conn_impl`<br>`check_allow_guards` (×2) |
| `abuse_drop` | [block.h](../../src/xdp/utils/block.h) | 6 | `prefilter_tcp_junk`<br>`prefilter_udp_junk` (×2)<br>`check_allow_guards` (×3) |
| `is_my_ip4` | [helpers.h](../../src/xdp/utils/helpers.h) | 4 | `xdp_prog_eval`<br>`is_non_blockable_src4`<br>`prefilter_arp` (×2) |
| `is_ndp_filter_enabled` | [helpers.h](../../src/xdp/utils/helpers.h) | 3 | `xdp_prog_eval`<br>`prefilter_ndp`<br>`prefilter_icmp6` |
| `is_my_ip6` | [helpers.h](../../src/xdp/utils/helpers.h) | 4 | `xdp_prog_eval`<br>`is_non_blockable_src6`<br>`prefilter_ndp`<br>`prefilter_icmp6` |
| `policy_generation` | [helpers.h](../../src/xdp/utils/helpers.h) | 7 | `xdp_prog_eval` (×3)<br>`allow_valid`<br>`check_cached_tuple`<br>`touch_inbound_shield`<br>`is_service_port` |
| `allow_valid_gen` | [helpers.h](../../src/xdp/utils/helpers.h) | 3 | `allow_valid`<br>`tcp_grant_matches_gen`<br>`check_cached_tuple` |
| `outbound_shield_valid` | [helpers.h](../../src/xdp/utils/helpers.h) | 5 | `is_peer_ban_shielded`<br>`abuse_shield_overrides`<br>`shield_valid`<br>`has_outbound_ip_shield` (×2) |
| `shield_valid` | [helpers.h](../../src/xdp/utils/helpers.h) | 3 | `is_peer_ban_shielded`<br>`has_allow_ip_shield` (×2) |
| `revoke_udp_admission` | [helpers.h](../../src/xdp/utils/helpers.h) | 4 | `revoke_banned_peer` (×2)<br>`abuse_empty_conn_impl` (×2) |
| `cache_request` | [inbound.h](../../src/xdp/utils/inbound.h) | 4 | `xdp_prog_eval` (×2)<br>`retire_syn_allow_cache` (×2) |
| `log_filter_msg` | [logging.c](../../src/xdp/utils/logging.c) | 4 | `xdp_prog_eval` (×2)<br>`handle_outbound_udp_unconn`<br>`handle_filter_drop` |
| `touch_outbound_shield` | [outbound.h](../../src/xdp/utils/outbound.h) | 4 | `sockops_handle_peer` (×2)<br>`outbound_allow_ip_touch4`<br>`outbound_allow_ip_touch6` |
| `pps_rl_bump` | [pps_rl.h](../../src/xdp/utils/pps_rl.h) | 3 | `pps_rl_lru_check` (×2)<br>`pps_rl_global_check` |
| `pps_rl_lru_check` | [pps_rl.h](../../src/xdp/utils/pps_rl.h) | 4 | `syn_ip_rl_check4`<br>`syn_ip_rl_check6`<br>`icmp_ip_rl_check4`<br>`icmp_ip_rl_check6` |
| `pps_rl_global_check` | [pps_rl.h](../../src/xdp/utils/pps_rl.h) | 3 | `syn_global_rl_check`<br>`icmp_global_rl_check`<br>`tcp_no_sock_global_rl_check` |
| `is_mcast_or_bcast_dst` | [prefilter.h](../../src/xdp/utils/prefilter.h) | 3 | `xdp_prog_eval`<br>`prefilter_icmp4`<br>`transport_drop_reason` |
| `process_rule` | [rule.c](../../src/xdp/utils/rule.c) | 3 | `xdp_prog_eval` (×3) |
| `inc_pkt_stats` | [stats.c](../../src/xdp/utils/stats.c) | 6 | `prefilter_block_map` (×2)<br>`scan_drop` (×2)<br>`pass_with_reason`<br>`drop_with_reason` |
| `pass_with_reason` | [stats.h](../../src/xdp/utils/stats.h) | 12 | `xdp_prog_eval` (×9)<br>`prefilter_arp`<br>`prefilter_ndp`<br>`handle_outbound_udp_unconn` |
| `drop_with_reason` | [stats.h](../../src/xdp/utils/stats.h) | 67 | `xdp_prog_eval` (×21)<br>`prefilter_arp` (×4)<br>`prefilter_icmp4` (×6)<br>`prefilter_ndp` (×5)<br>`prefilter_icmp6` (×6)<br>`prefilter_tcp_junk` (×12)<br>`prefilter_udp_junk` (×7)<br>`check_handshake_rl` (×3)<br>`check_allow_guards`<br>`handle_outbound_udp_unconn`<br>`handle_filter_drop` |
| `pack_ports_proto` | [tuple.h](../../src/xdp/utils/tuple.h) | 7 | `xdp_prog_eval` (×3)<br>`outbound_log_cache_check`<br>`should_log_outbound_flow`<br>`retire_syn_allow_cache`<br>`PACK_BAN_PACKET` |
| `init_allow_key4` | [tuple.h](../../src/xdp/utils/tuple.h) | 3 | `allow_cache_check4`<br>`allow_cache_insert4`<br>`outbound_log_cache_check4` |
| `init_allow_key6` | [tuple.h](../../src/xdp/utils/tuple.h) | 3 | `allow_cache_check6`<br>`allow_cache_insert6`<br>`outbound_log_cache_check6` |
| `init_sock_tuple4` | [tuple.h](../../src/xdp/utils/tuple.h) | 4 | `track_tcp_open`<br>`lookup_inbound_tcp4`<br>`has_inbound_udp_sock4`<br>`lookup_outbound_sk4` |
| `init_sock_tuple6` | [tuple.h](../../src/xdp/utils/tuple.h) | 4 | `track_tcp_open`<br>`lookup_inbound_tcp6`<br>`has_inbound_udp_sock6`<br>`lookup_outbound_sk6` |
| `tcp_ae` | [tcp_policy.h](../../src/common/tcp_policy.h) | 3 | `TCP_SYNACK_NEEDS_SOCKET`<br>`is_local_outbound_flow`<br>`prefilter_tcp_junk` |
| `is_ipv6_unspec_or_loopback` | [ip_policy.h](../../src/common/ip_policy.h) | 4 | `xdp_prog_eval`<br>`track_tcp_open`<br>`udp_skb_key` (×2) |
| `is_service_port_bank` | [outbound.h](../../src/xdp/utils/outbound.h) | 5 | `xdpfw_udp_tx`<br>`is_service_port`<br>`handle_filter_drop` (×3) |
| `sockops_netns` | [helpers.h](../../src/xdp/utils/helpers.h) | 3 | `xdpfw_sockops`<br>`lookup_outbound_sk`<br>`check_allow_guards` |
| `udp_egress_active` | [outbound.h](../../src/xdp/utils/outbound.h) | 4 | `xdpfw_udp_new`<br>`xdpfw_udp_rx`<br>`xdpfw_udp_tx`<br>`udp_socket_peer` |
| `udp_passive` | [udp_hooks.h](../../src/xdp/utils/udp_hooks.h) | 3 | `xdpfw_udp_tx` (×3) |

### 2 处引用

| 函数 | 定义 | 处数 | 调用方 |
|---|---|---:|---|
| `rl_window_elapsed` | [pps_rl.h](../../src/xdp/utils/pps_rl.h) | 2 | `rl_window_bump`<br>`pps_rl_global_check` |
| `rl_cl_stats_lru_update` | [rl.c](../../src/xdp/utils/rl.c) | 2 | `update_flow_stats`<br>`update_flow6_stats` |
| `is_ip_in_range` | [ip_policy.h](../../src/common/ip_policy.h) | 2 | `process_rule` (×2) |
| `ipv6_mask64_be` | [ip_policy.h](../../src/common/ip_policy.h) | 2 | `ipv6_fill_mask` (×2) |
| `match_ip6_masked` | [ip_policy.h](../../src/common/ip_policy.h) | 2 | `process_rule` (×2) |
| `is_bcast_dhcp_reply` | [port_policy.h](../../src/common/port_policy.h) | 2 | `xdp_prog_eval`<br>`prefilter_udp_junk` |
| `port_scan_pack` | [types.h](../../src/common/types.h) | 2 | `port_scan_strike_update` (×2) |
| `abuse_time_tick` | [types.h](../../src/common/types.h) | 2 | `ban_escalate_compute`<br>`ban_escalate_commit` |
| `sockops_handle_peer` | [prog.c](../../src/xdp/prog.c) | 2 | `xdpfw_sockops` (×2) |
| `sockops_had_real_exchange` | [prog.c](../../src/xdp/prog.c) | 2 | `sockops_handle_peer` (×2) |
| `install_auto_block` | [block.h](../../src/xdp/utils/block.h) | 2 | `ban_source4`<br>`ban_source6` |
| `is_peer_ban_shielded` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src4_with_log`<br>`block_src6_with_log` |
| `is_trusted_src6_inline` | [block.h](../../src/xdp/utils/block.h) | 2 | `is_trusted_src6`<br>`block_src6_with_log` |
| `ban_source4` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src4_with_log`<br>`handle_filter_drop` |
| `ban_source6` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src6_with_log`<br>`handle_filter_drop` |
| `emit_auto_ban_log` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src4_with_log`<br>`block_src6_with_log` |
| `ban_escalate_compute` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src4_with_log`<br>`block_src6_with_log` |
| `ban_escalate_commit` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src4_with_log`<br>`block_src6_with_log` |
| `block_src4_with_log` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_ban4` |
| `block_src6_with_log` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_ban6` |
| `ban_frame_len4` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_drop` |
| `ban_frame_len6` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_drop` |
| `pack_ban_addrs4` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_drop` |
| `pack_ban_reason4` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_ban4` |
| `pack_ban_reason6` | [block.h](../../src/xdp/utils/block.h) | 2 | `block_src_with_log_ex`<br>`abuse_ban6` |
| `abuse_ban_finish` | [block.h](../../src/xdp/utils/block.h) | 2 | `abuse_ban4`<br>`abuse_ban6` |
| `abuse_ban_packet` | [block.h](../../src/xdp/utils/block.h) | 2 | `abuse_ban4`<br>`abuse_ban6` |
| `abuse_refund_syn_impl` | [block.h](../../src/xdp/utils/block.h) | 2 | `sockops_handle_peer` (×2) |
| `abuse_empty_conn_impl` | [block.h](../../src/xdp/utils/block.h) | 2 | `sockops_handle_peer` (×2) |
| `record_log_drop` | [helpers.h](../../src/xdp/utils/helpers.h) | 2 | `emit_auto_ban_log`<br>`log_filter_msg` |
| `is_arp_filter_enabled` | [helpers.h](../../src/xdp/utils/helpers.h) | 2 | `xdp_prog_eval`<br>`prefilter_arp` |
| `xdp_store_rel_u64` | [helpers.h](../../src/xdp/utils/helpers.h) | 2 | `touch_inbound_shield`<br>`rl_window_bump` |
| `inbound_shield_valid` | [helpers.h](../../src/xdp/utils/helpers.h) | 2 | `shield_valid`<br>`abuse_shield_overrides` |
| `classify_orphan_tcp` | [inbound.h](../../src/xdp/utils/inbound.h) | 2 | `classify_inbound_tcp`<br>`check_allow_guards` |
| `classify_inbound_tcp` | [inbound.h](../../src/xdp/utils/inbound.h) | 2 | `lookup_inbound_tcp4`<br>`lookup_inbound_tcp6` |
| `check_cached_tuple` | [inbound.h](../../src/xdp/utils/inbound.h) | 2 | `allow_cache_check4`<br>`allow_cache_check6` |
| `allow_cache_check4` | [inbound.h](../../src/xdp/utils/inbound.h) | 2 | `xdp_prog_eval`<br>`retire_syn_allow_cache` |
| `insert_cached_tuple` | [inbound.h](../../src/xdp/utils/inbound.h) | 2 | `allow_cache_insert4`<br>`allow_cache_insert6` |
| `allow_cache_check6` | [inbound.h](../../src/xdp/utils/inbound.h) | 2 | `xdp_prog_eval`<br>`retire_syn_allow_cache` |
| `lookup_outbound_sk` | [outbound.h](../../src/xdp/utils/outbound.h) | 2 | `lookup_outbound_sk4`<br>`lookup_outbound_sk6` |
| `outbound_log_check_exp` | [outbound.h](../../src/xdp/utils/outbound.h) | 2 | `outbound_log_cache_check4`<br>`outbound_log_cache_check6` |
| `outbound_log_cache_check4` | [outbound.h](../../src/xdp/utils/outbound.h) | 2 | `outbound_log_cache_check`<br>`should_log_outbound_flow` |
| `outbound_log_cache_check6` | [outbound.h](../../src/xdp/utils/outbound.h) | 2 | `outbound_log_cache_check`<br>`should_log_outbound_flow` |
| `should_log_outbound_flow` | [outbound.h](../../src/xdp/utils/outbound.h) | 2 | `xdp_prog_eval`<br>`handle_outbound_udp_unconn` |
| `rl_window_bump` | [pps_rl.h](../../src/xdp/utils/pps_rl.h) | 2 | `pps_rl_bump`<br>`rl_cl_stats_bump` |
| `icmp_global_rl_check` | [pps_rl.h](../../src/xdp/utils/pps_rl.h) | 2 | `prefilter_icmp4`<br>`prefilter_icmp6` |
| `transport_drop_reason` | [prefilter.h](../../src/xdp/utils/prefilter.h) | 2 | `prefilter_tcp_junk`<br>`prefilter_udp_junk` |
| `rl_cl_stats_bump` | [rl.c](../../src/xdp/utils/rl.c) | 2 | `rl_cl_stats_lru_update`<br>`update_ip_stats` |
| `lru_insert_rate_entry` | [rl.c](../../src/xdp/utils/rl.c) | 2 | `rl_cl_stats_lru_update`<br>`update_ip_stats` |
| `update_ip_stats` | [rl.c](../../src/xdp/utils/rl.c) | 2 | `xdp_prog_eval` (×2) |
| `update_flow_stats` | [rl.c](../../src/xdp/utils/rl.c) | 2 | `xdp_prog_eval`<br>`handle_outbound_udp_unconn` |
| `update_flow6_stats` | [rl.c](../../src/xdp/utils/rl.c) | 2 | `xdp_prog_eval`<br>`handle_outbound_udp_unconn` |
| `port_scan_strike_update` | [stage7.h](../../src/xdp/utils/stage7.h) | 2 | `port_scan_strike4`<br>`port_scan_strike6` |
| `scan_drop` | [stage7.h](../../src/xdp/utils/stage7.h) | 2 | `check_allow_guards`<br>`handle_filter_drop` |
| `retire_syn_allow_cache` | [stage7.h](../../src/xdp/utils/stage7.h) | 2 | `check_allow_guards` (×2) |
| `sample_log_slot` | [stage7.h](../../src/xdp/utils/stage7.h) | 2 | `sample_allow_log`<br>`sample_drop_log` |
| `count_filter_stat` | [stage7.h](../../src/xdp/utils/stage7.h) | 2 | `xdp_prog_eval`<br>`handle_filter_drop` |
| `pack_ports` | [tuple.h](../../src/xdp/utils/tuple.h) | 2 | `has_inbound_udp_sock`<br>`is_local_outbound_flow` |
| `xdp_load_acq_u64` | [helpers.h](../../src/xdp/utils/helpers.h) | 2 | `allow_valid_gen`<br>`touch_inbound_shield` |
| `outbound_udp_peer_valid` | [outbound.h](../../src/xdp/utils/outbound.h) | 2 | `xdpfw_udp_rx`<br>`udp_socket_peer` |
| `udp_cold_eligible` | [udp_hooks.h](../../src/xdp/utils/udp_hooks.h) | 2 | `xdpfw_udp_rx`<br>`xdpfw_udp_tx` |
| `is_service_port` | [outbound.h](../../src/xdp/utils/outbound.h) | 2 | `lookup_outbound_sk`<br>`udp_cold_eligible` |
| `udp_skb_key` | [udp_hooks.h](../../src/xdp/utils/udp_hooks.h) | 2 | `xdpfw_udp_rx`<br>`xdpfw_udp_tx` |
| `udp_rx_bit` | [udp_hooks.h](../../src/xdp/utils/udp_hooks.h) | 2 | `udp_passive`<br>`xdpfw_udp_rx` |
| `udp_socket_peer` | [outbound.h](../../src/xdp/utils/outbound.h) | 2 | `lookup_outbound_sk` (×2) |
| `is_ipv4_unspec_or_loopback` | [ip_policy.h](../../src/common/ip_policy.h) | 2 | `track_tcp_open` (×2) |
| `udp_cast_sock` | [outbound.h](../../src/xdp/utils/outbound.h) | 2 | `udp_socket_cookie`<br>`udp_socket_unbound_port` |
| `rl_reaches` | [rate_limits.h](../../src/common/rate_limits.h) | 2 | `xdp_prog_eval` (×2) |
| `lookup_inbound_tcp` | [inbound.h](../../src/xdp/utils/inbound.h) | 2 | `check_allow_guards`<br>`handle_filter_drop` |

### 1 处引用

| 函数 | 定义 | 处数 | 调用方 |
|---|---|---:|---|
| `is_non_blockable_ipv4_octets` | [ip_policy.h](../../src/common/ip_policy.h) | 1 | `is_non_blockable_src4`（同时被用户态 `apply_auto_subnet_bans` 调用） |
| `is_non_blockable_ipv6_msb` | [ip_policy.h](../../src/common/ip_policy.h) | 1 | `is_non_blockable_src6`（同时被用户态 `apply_auto_subnet_bans` 调用） |
| `ipv4_mask_be` | [ip_policy.h](../../src/common/ip_policy.h) | 1 | `is_ip_in_range` |
| `is_spoofed_syn_port` | [port_policy.h](../../src/common/port_policy.h) | 1 | `prefilter_tcp_junk` |
| `is_tcp_junk_port` | [port_policy.h](../../src/common/port_policy.h) | 1 | `TCP_JUNK_DST` |
| `match_udp_amp_port` | [port_policy.h](../../src/common/port_policy.h) | 1 | `is_udp_amp_port` |
| `is_udp_junk_port` | [port_policy.h](../../src/common/port_policy.h) | 1 | `UDP_JUNK_DST` |
| `cache_flow_over_limit` | [rate_limits.h](../../src/common/rate_limits.h) | 1 | `xdp_prog_eval` |
| `cache_ip_over_limit` | [rate_limits.h](../../src/common/rate_limits.h) | 1 | `xdp_prog_eval` |
| `abuse_pack_ban_hist` | [types.h](../../src/common/types.h) | 1 | `ban_escalate_commit` |
| `xdp_prog_eval` | [prog.c](../../src/xdp/prog.c) | 1 | `xdp_prog_main` |
| `revoke_banned_peer` | [block.h](../../src/xdp/utils/block.h) | 1 | `install_auto_block` |
| `abuse_score4` | [block.h](../../src/xdp/utils/block.h) | 1 | `abuse_drop` |
| `abuse_ban4` | [block.h](../../src/xdp/utils/block.h) | 1 | `abuse_drop` |
| `abuse_score6` | [block.h](../../src/xdp/utils/block.h) | 1 | `abuse_drop` |
| `abuse_ban6` | [block.h](../../src/xdp/utils/block.h) | 1 | `abuse_drop` |
| `abuse_shield_overrides` | [block.h](../../src/xdp/utils/block.h) | 1 | `abuse_strike_update` |
| `abuse_pending_ban` | [block.h](../../src/xdp/utils/block.h) | 1 | `check_allow_guards` |
| `check_ip_range_drop` | [helpers.c](../../src/xdp/utils/helpers.c) | 1 | `prefilter_block_map` |
| `check_ip6_range_drop` | [helpers.c](../../src/xdp/utils/helpers.c) | 1 | `prefilter_block_map` |
| `lpm4_lookup_u8` | [helpers.h](../../src/xdp/utils/helpers.h) | 1 | `is_trusted_src4` |
| `lpm4_lookup_u64` | [helpers.h](../../src/xdp/utils/helpers.h) | 1 | `check_ip_range_drop` |
| `lpm6_lookup_u8` | [helpers.h](../../src/xdp/utils/helpers.h) | 1 | `is_trusted_src6_inline` |
| `lpm6_lookup_u64` | [helpers.h](../../src/xdp/utils/helpers.h) | 1 | `check_ip6_range_drop` |
| `allow_valid` | [helpers.h](../../src/xdp/utils/helpers.h) | 1 | `inbound_shield_valid` |
| `has_outbound_ip_shield` | [helpers.h](../../src/xdp/utils/helpers.h) | 1 | `handle_filter_drop` |
| `has_allow_ip_shield` | [helpers.h](../../src/xdp/utils/helpers.h) | 1 | `check_handshake_rl` |
| `lookup_inbound_tcp4` | [inbound.h](../../src/xdp/utils/inbound.h) | 1 | `lookup_inbound_tcp` |
| `lookup_inbound_tcp6` | [inbound.h](../../src/xdp/utils/inbound.h) | 1 | `lookup_inbound_tcp` |
| `has_inbound_udp_sock4` | [inbound.h](../../src/xdp/utils/inbound.h) | 1 | `has_inbound_udp_sock` |
| `has_inbound_udp_sock6` | [inbound.h](../../src/xdp/utils/inbound.h) | 1 | `has_inbound_udp_sock` |
| `has_inbound_udp_sock` | [inbound.h](../../src/xdp/utils/inbound.h) | 1 | `check_allow_guards` |
| `tcp_grant_matches_gen` | [inbound.h](../../src/xdp/utils/inbound.h) | 1 | `check_cached_tuple` |
| `bind_udp_admission` | [inbound.h](../../src/xdp/utils/inbound.h) | 1 | `insert_cached_tuple` |
| `touch_inbound_shield` | [inbound.h](../../src/xdp/utils/inbound.h) | 1 | `insert_cached_tuple` |
| `allow_cache_insert4` | [inbound.h](../../src/xdp/utils/inbound.h) | 1 | `xdp_prog_eval` |
| `allow_cache_insert6` | [inbound.h](../../src/xdp/utils/inbound.h) | 1 | `xdp_prog_eval` |
| `classify_outbound_tcp_state` | [outbound.h](../../src/xdp/utils/outbound.h) | 1 | `lookup_outbound_sk` |
| `lookup_outbound_sk4` | [outbound.h](../../src/xdp/utils/outbound.h) | 1 | `is_local_outbound_flow` |
| `lookup_outbound_sk6` | [outbound.h](../../src/xdp/utils/outbound.h) | 1 | `is_local_outbound_flow` |
| `is_local_outbound_flow` | [outbound.h](../../src/xdp/utils/outbound.h) | 1 | `xdp_prog_eval` |
| `outbound_allow_ip_touch4` | [outbound.h](../../src/xdp/utils/outbound.h) | 1 | `outbound_allow_ip_touch` |
| `outbound_allow_ip_touch6` | [outbound.h](../../src/xdp/utils/outbound.h) | 1 | `outbound_allow_ip_touch` |
| `outbound_allow_ip_touch` | [outbound.h](../../src/xdp/utils/outbound.h) | 1 | `xdp_prog_eval` |
| `outbound_log_cache_check` | [outbound.h](../../src/xdp/utils/outbound.h) | 1 | `should_log_outbound_flow` |
| `syn_ip_rl_check4` | [pps_rl.h](../../src/xdp/utils/pps_rl.h) | 1 | `check_handshake_rl` |
| `syn_ip_rl_check6` | [pps_rl.h](../../src/xdp/utils/pps_rl.h) | 1 | `check_handshake_rl` |
| `syn_global_rl_check` | [pps_rl.h](../../src/xdp/utils/pps_rl.h) | 1 | `check_handshake_rl` |
| `icmp_ip_rl_check4` | [pps_rl.h](../../src/xdp/utils/pps_rl.h) | 1 | `prefilter_icmp4` |
| `icmp_ip_rl_check6` | [pps_rl.h](../../src/xdp/utils/pps_rl.h) | 1 | `prefilter_icmp6` |
| `tcp_no_sock_global_rl_check` | [pps_rl.h](../../src/xdp/utils/pps_rl.h) | 1 | `check_allow_guards` |
| `prefilter_arp` | [prefilter.h](../../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `prefilter_block_map` | [prefilter.h](../../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `prefilter_icmp4` | [prefilter.h](../../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `prefilter_ndp` | [prefilter.h](../../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `prefilter_icmp6` | [prefilter.h](../../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `scan_syn_option` | [prefilter.h](../../src/xdp/utils/prefilter.h) | 1 | `tcp_inspect_syn_options` |
| `tcp_inspect_syn_options` | [prefilter.h](../../src/xdp/utils/prefilter.h) | 1 | `prefilter_tcp_junk` |
| `prefilter_tcp_junk` | [prefilter.h](../../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `is_udp_amp_port` | [prefilter.h](../../src/xdp/utils/prefilter.h) | 1 | `prefilter_udp_junk` |
| `prefilter_udp_junk` | [prefilter.h](../../src/xdp/utils/prefilter.h) | 1 | `xdp_prog_eval` |
| `revoke_inbound_allow_shield` | [stage7.h](../../src/xdp/utils/stage7.h) | 1 | `xdp_prog_eval` |
| `port_scan_strike4` | [stage7.h](../../src/xdp/utils/stage7.h) | 1 | `scan_drop` |
| `port_scan_strike6` | [stage7.h](../../src/xdp/utils/stage7.h) | 1 | `scan_drop` |
| `check_handshake_rl` | [stage7.h](../../src/xdp/utils/stage7.h) | 1 | `check_allow_guards` |
| `check_allow_guards` | [stage7.h](../../src/xdp/utils/stage7.h) | 1 | `xdp_prog_eval` |
| `handle_outbound_udp_unconn` | [stage7.h](../../src/xdp/utils/stage7.h) | 1 | `xdp_prog_eval` |
| `sample_allow_log` | [stage7.h](../../src/xdp/utils/stage7.h) | 1 | `xdp_prog_eval` |
| `sample_drop_log` | [stage7.h](../../src/xdp/utils/stage7.h) | 1 | `handle_filter_drop` |
| `handle_filter_drop` | [stage7.h](../../src/xdp/utils/stage7.h) | 1 | `xdp_prog_eval` |
| `track_tcp_open` | [prog.c](../../src/xdp/prog.c) | 1 | `sockops_handle_peer` |
| `udp_socket_cookie` | [outbound.h](../../src/xdp/utils/outbound.h) | 1 | `UDP_SOCKET_COOKIE` |
| `udp_socket_unbound_port` | [outbound.h](../../src/xdp/utils/outbound.h) | 1 | `UDP_SOCKET_UNBOUND_PORT` |
| `stage7_l4_meta` | [prog.c](../../src/xdp/prog.c) | 1 | `xdp_prog_eval` |

### 0 处引用

| 函数 | 定义 | 处数 | 调用方 |
|---|---|---:|---|
| `ipv6_track_key` | [ip_policy.h](../../src/common/ip_policy.h) | 0 | — |
| `ipv6_mask_prefix` | [ip_policy.h](../../src/common/ip_policy.h) | 0 | — |
| `ipv6_fill_mask` | [ip_policy.h](../../src/common/ip_policy.h) | 0 | — |
| `xdp_reason_get_meta` | [reasons.h](../../src/common/reasons.h) | 0 | — |
| `xdp_layer_name` | [reasons.h](../../src/common/reasons.h) | 0 | — |
| `port_scan_strikes` | [types.h](../../src/common/types.h) | 0 | — |
| `abuse_points` | [types.h](../../src/common/types.h) | 0 | — |
| `abuse_pending_syn` | [types.h](../../src/common/types.h) | 0 | — |
| `xdp_prog_main` | [prog.c](../../src/xdp/prog.c) | 0 | — |
| `xdpfw_sockops` | [prog.c](../../src/xdp/prog.c) | 0 | — |
| `xdpfw_udp_new` | [udp_hooks.h](../../src/xdp/utils/udp_hooks.h) | 0 | — |
| `xdpfw_udp_rx` | [udp_hooks.h](../../src/xdp/utils/udp_hooks.h) | 0 | — |
| `xdpfw_udp_tx` | [udp_hooks.h](../../src/xdp/utils/udp_hooks.h) | 0 | — |
