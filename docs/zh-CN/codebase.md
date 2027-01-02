> [English](../codebase.md) | **简体中文**

# 代码结构与模块开发指南

本文档面向维护与二次开发，完整梳理 [`src/`](../../src/) 下每一个目录和文件的职责、内核态与用户态的依赖层次，并给出“新增功能应该放在哪里”的速查对照表。

## 顶层架构与模块依赖图

三个 BPF 对象（`xdp_prog.o`、`xdp_trace.o`、`xdp_capture.o`）和四个程序（`xdpfw`、`xdpfw-add`、`xdpfw-del`、`xdpfw-trace`）共用 `src/common/` 头文件。只有守护进程与规则管理 CLI 使用 `src/loader/utils/`。构建还会安装 `xdpfw-cpu`、`xdpfw-report` 与 `xdpfw-recovery`。

```text
[src/] 核心源码
  ├── src/common/  （单一事实来源，通过 all.h 聚合，供 src/xdp/ 与 src/loader/ 共用）
  │     ├── config.h / config_check.h（编译期开关、端口表、阈值与静态依赖/范围断言）
  │     ├── constants.h / int_types.h / types.h（全局常量与 BPF/用户态共享 ABI 结构体）
  │     ├── reasons.h（XDP_REASON_TABLE 全量原因码枚举、分层与显示名）
  │     └── ip_policy.h / port_policy.h / tcp_policy.h / rate_limits.h（共用 L3/L4 策略谓词）
  │
  ├── src/xdp/  （BPF 数据面 ──► build/xdp/xdp_prog.o，依赖 src/common/，自底向上分层）
  │     ├── [基础层] maps.h（全部 BPF Map 与 .rodata.cfg）
  │     │     └──► helpers.h（本机 IP/代次/原子原语，末尾按序引入以下 5 个子模块）
  │     │           ├── pps_rl.h / tuple.h（1s PPS 限速桶、socket 查询五元组）
  │     │           ├── block.h（封禁、map_abuse、sock_ops 计分）
  │     │           ├── inbound.h（socket/SYN Cookie、放行缓存、udp_id）
  │     │           └── outbound.h（本机出站 socket 查询与出站护盾辅助）
  │     ├── [辅助层] stats.{h,c}（Per-CPU 判决计数）
  │     │           logging.{h,c}（256 KiB ringbuf 事件上报，依赖 maps.h/helpers.h）
  │     ├── [策略层] rl.{h,c}（Fast Path B/C IP/Flow 速率更新，依赖 maps.h/helpers.h）
  │     │           rule.{h,c}（Stage 7 规则匹配循环，依赖 maps.h/logging.h）
  │     │           prefilter.h（Stage 0/2/4/5/6 前置过滤，依赖 maps.h/helpers.h/stats.h）
  │     │           stage7.h（未连接出站 UDP 限速与 Stage 7 规则后守卫，依赖 maps.h/helpers.h/stats.h/rule.h）
  │     └── [入口层] prog.c（汇总上述模块：SEC("xdp_prog") 主流水线 + SEC("sockops") 回调 + UDP cgroup hooks）
  │
  ├── src/trace/  （按需 fentry/fexit 精确耗时剖析与报头抓包，依赖 src/common/）
  │     ├── trace_types.h（16 桶 log2 延迟直方图与 ringbuf 抓包结构）
  │     ├── ip.h （抓包地址与 CIDR 匹配）
  │     ├── display.h（抓包报头解析、原因码查表与 ASCII 直方图渲染）
  │     ├── xdp_trace.bpf.c（fentry/fexit 探针 ──► build/xdp/xdp_trace.o 与 xdp_capture.o）
  │     └── prog.c（xdpfw-trace CLI ──► build/trace/xdpfw-trace）
  │
  └── src/loader/utils/  （共享用户态基础库，依赖 src/common/；CLI 仅链接其中子集）
        ├──► src/loader/prog.c    （xdpfw 守护进程）
        ├──► src/rule_add/        （xdpfw-add 管理工具）
        └──► src/rule_del/        （xdpfw-del 管理工具）

[tests/] 独立测试目录（与 src/ 同级，直接 #include 或链接 src/ 各模块）
  ├── [BPF 报文桩测]  packets_harness.h（#include <xdp/prog.c>）
  │     ├──► packets_prefilter.c（Stage 0–6 前置过滤）
  │     ├──► packets_outbound.c（出站旁路与未连接 UDP）
  │     └──► packets_abuse.c（QUIC、WG、PORT_SCAN、map_abuse、sock_ops）
  ├── [用户态与 CLI]  userspace.c（链接 loader/utils/*.c）
  │                  cli.c（#include <rule_add/prog.c>）、maps.c（#include <rule_del/prog.c>）
  │                  local_ips.c（#include <loader/prog.c>）、service.c、blocks.c、pruning_rules.c、tcp_pruning.c
  ├── [内核实测]      verifier.c（4 组循环×LRU 对象过校验器）、policy.c（BPF_PROG_TEST_RUN）
  └── [变体脚本]      check-variants.sh、check-audit.sh、check-policy-maps.sh、check-tcp-pruning.sh
```

> 图例：`├──` / `└──` 表示目录包含关系，`──►` 表示被下游依赖/消费。

## 1. `src/common/` — 内核态与用户态共享契约

纯头文件目录，由 `common/all.h` 统一聚合，同时被 BPF（`-target bpf`）和用户态 C 编译引入：

| 文件 | 职责说明 |
|---|---|
| [`all.h`](../../src/common/all.h) | 总入口头文件（按序引入 `config.h`（末尾内含 `config_check.h`）→ `constants.h` → `int_types.h` → `reasons.h` → `types.h`）。 |
| [`config.h`](../../src/common/config.h) | **所有编译期开关、`MEM_TIER` 容量分级、`MAX_FILTERS`/`MAX_INTERFACES`/`MAX_IP_RANGES`、端口清单与默认阈值的唯一定义处**（中英双语注释；默认配置路径 `CONFIG_DEFAULT_PATH` 定义在 `src/loader/utils/config.h`）。 |
| [`config_check.h`](../../src/common/config_check.h) | 编译期 `_Static_assert` 校验（`XDP_MAX_BLOCK_TIME`）、开关依赖检查、派生汇总宏（`ENABLE_SOCKOPS`、`IS_QUIC_UDP_PORT`、`IS_WG_UDP_PORT`）及 QUIC/WG 端口冲突检查。 |
| [`constants.h`](../../src/common/constants.h) | 内部运行时常量（`MAX_BAN_GUARDS`、`BAN_GUARD_*`、`RL_WINDOW_BUSY`、`NANO_TO_SEC`）。 |
| [`int_types.h`](../../src/common/int_types.h) | 固定宽度整数别名（`u8`..`u64`、`s16`..`s64`、`be16`/`be32`/`be64`、IPv6 用的 `u128`）。 |
| [`types.h`](../../src/common/types.h) | **BPF 与用户态共享 ABI 结构体**：`filter_t`、`stats_t`、`filter_stats_t`、`filter_log_event_t`、`allow_key4_t`/`allow_key6_t`、`shield_value_t`、`abuse_state_t`、`port_scan_state_t`、`xdp_rodata_cfg_t`。 |
| [`reasons.h`](../../src/common/reasons.h) | 单一 X-Macro 表（`XDP_REASON_TABLE`），统一定义全部判决枚举、顶层分类（`ALLOW`/`PASS`/`DROP`）、7 个丢包分层与显示名。 |
| [`ip_policy.h`](../../src/common/ip_policy.h) | 共用的 Stage 1 IPv4 bogon 判定谓词（`IPV4_STAGE1_BOGON`）、IPv4 CIDR 辅助函数（`ipv4_mask_be`、`is_ip_in_range`）及 IPv6 前缀/掩码匹配函数（`ipv6_mask_prefix`、`ipv6_mask64_be`、`ipv6_fill_mask`、`match_ip6_masked`）。 |
| [`port_policy.h`](../../src/common/port_policy.h) | 共用的 Stage 5/6 静态端口表查询谓词（`is_tcp_junk_port`、`is_spoofed_syn_port`、`match_udp_amp_port`、`is_udp_junk_port`、`TCP_SYNACK_REFLECTION`）。 |
| [`tcp_policy.h`](../../src/common/tcp_policy.h) | 共用的 Stage 5 TCP 标志位合法性判定（NULL/FIN/Xmas/SYN 冲突/CWR）。 |
| [`rate_limits.h`](../../src/common/rate_limits.h) | 共用的速率上限比较（`rl_exceeds`）及 `ALLOW_CACHE_MAX_*` 软阈值判定（`cache_flow_over_limit`、`cache_ip_over_limit`）。 |

## 2. `src/xdp/` — BPF 数据面（`xdp_prog.o`）

修改数据面前，先用[报文流转图](packet_flow.md)定位判决，再用[函数索引与反向调用链](hotspot_callchains.md)核对共享函数的全部入口和循环上界。

`src/xdp/prog.c` 是编译生成 `xdp_prog.o` 的唯一 BPF 翻译单元；`src/xdp/utils/*.c` 由各自对应的头文件（`helpers.h`、`logging.h`、`rl.h`、`rule.h`、`stats.h`）直接 `#include` 进同一编译单元，`src/xdp/utils/*.h` 按子系统拆分为 `__always_inline` / `__noinline` 内联模块。

| 文件 | 职责说明 |
|---|---|
| [`prog.c`](../../src/xdp/prog.c) | `xdp_prog_main`（0 → 1 → 3 → A/B → 2 → 4/5/6 → C → 7）与 `xdpfw_sockops`（TCP 主动记录、被动退分、断连计分与护盾）；引入 `udp_hooks.h`。 |
| [`utils/udp_hooks.h`](../../src/xdp/utils/udp_hooks.h) | UDP cgroup 钩子：`xdpfw_udp_tx`（TX 授权），身份模式另有 `xdpfw_udp_new` 与 `xdpfw_udp_rx`（新 socket 登记、被动对端位图与冷启动纳管）。 |
| [`utils/maps.h`](../../src/xdp/utils/maps.h) | 全部 BPF Map 定义（`map_stats`、`map_block*`、`map_ban_guard*`、`map_filters`、`map_policy`、`map_filter_stats`、`map_passive_open`、`map_outbound_tcp_peer`、`map_udp_passive`、`map_service_ports`、`map_cache_caps`、`map_outbound_udp_peer`、`map_udp_egress_active`、`map_trusted_ip*`、`map_range_drop*`、`map_my_ip*`、`map_arp_enabled`/`map_ndp_enabled`、`map_sockops_active`、`map_abuse_cfg2`、`map_allow*`、`map_allow_ip*`、`map_udp_id*`（共享构建下为 `map_ip*_stats` 别名）、`map_abuse*`、`map_port_scan*`、`map_filter_log`、`map_outbound_log*` 以及速率/SYN/ICMP 表；`map_*_global_rl` 仅在 `ENABLE_PERCPU_LRU` 下为 BPF Map，默认共享构建下为静态 BSS 全局变量）及 `.rodata.cfg`。 |
| [`utils/helpers.h`](../../src/xdp/utils/helpers.h) 与 [`.c`](../../src/xdp/utils/helpers.c) | 本机地址校验（`.rodata.cfg` + 溢出表）、`policy_generation()`、`allow_valid_gen()`、`revoke_udp_admission()`、acquire/release 原子封装，以及按序引入 `pps_rl.h`..`outbound.h`。 |
| [`utils/prefilter.h`](../../src/xdp/utils/prefilter.h) | **Stage 0 / 2 / 4 / 5 / 6 前置过滤**：ARP 过滤、Stage 2 封禁表与 LPM CIDR、ICMP/ICMPv6 RFC + 内嵌原包 + NDP + 受信源豁免的单 IP 与全局双桶限速、TCP 垃圾端口/flags/SYN 选项/AccECN、UDP 放大/垃圾端口/QUIC/WireGuard 粗筛。 |
| [`utils/stage7.h`](../../src/xdp/utils/stage7.h) | **未连接出站 UDP 软限速与 Stage 7 规则后守卫**：未连接出站 UDP（`[unconn]`）可选单流软限速（`handle_outbound_udp_unconn()`）、先单 IP 后全局 SYN/QUIC/WG 握手限速、排空 `sock_ops` 待写入封禁表、显式 `src_ip` 退清空连分、入站 TCP/UDP socket 检查、`PORT_SCAN`、`HALF_SYN` 与孤儿 ACK 预算（`map_allow`/护盾签发辅助函数定义在 `inbound.h` 并由 `prog.c` 调用）。 |
| [`utils/block.h`](../../src/xdp/utils/block.h) | 不可封禁源守卫、`is_trusted_src4/6()`（`map_trusted_ip*` 自动封禁豁免）、`map_ban_guard` 互斥锁与 `install_auto_block()`、O(1) `revoke_banned_peer()`、阶梯封禁时长计算与独立 `ban_hist` 更新、综合 `map_abuse` 计分与 `sock_ops` 退分/空连处理。封禁事件字段由 `ban_frame_len4/6`、`PACK_BAN_PACKET` 和 `pack_ban_*` 共用编码。 |
| [`utils/inbound.h`](../../src/xdp/utils/inbound.h) | `bpf_skc_lookup_tcp` + `bpf_tcp_check_syncookie()` 分类、`allow_cache_check4/6()`、`allow_cache_insert4/6()`、单调 `udp_id` 绑定与 `ALLOW_GENERATION_BUSY` TCP 授权发布。 |
| [`utils/outbound.h`](../../src/xdp/utils/outbound.h) | TCP 主动记录与 socket 状态、UDP 服务端口或 socket cookie、对端期限校验与出站护盾。 |
| [`utils/pps_rl.h`](../../src/xdp/utils/pps_rl.h) | 通用的 1 秒 PPS LRU 与全局桶原语，供 SYN/QUIC/WG、ICMP 与孤儿 TCP ACK 限速共用。 |
| [`utils/rl.h`](../../src/xdp/utils/rl.h) 与 [`.c`](../../src/xdp/utils/rl.c) | Fast Path B/C 单 IP / 单流 PPS 与 BPS 计数更新（`map_ip_stats`、`map_flow_stats`）。 |
| [`utils/rule.h`](../../src/xdp/utils/rule.h) 与 [`.c`](../../src/xdp/utils/rule.c) | Stage 7 动态规则匹配引擎（`bpf_for` / `bpf_loop` / 有限循环），针对活跃 `map_filters` bank 逐项匹配 IP/TCP/UDP/ICMP/速率条件。`rule_ctx_t` 将匹配结果排在速率输入与报文指针之前并按 `MAX_FILTERS` 选择 `u16`/`u32` bank 偏移；`RULE_IS_EXPLICIT_SRC_ALLOW` 判定无速率条件的显式源 ALLOW 短路豁免。 |
| [`utils/stats.h`](../../src/xdp/utils/stats.h) 与 [`.c`](../../src/xdp/utils/stats.c) | 每 CPU 的 `map_stats` 原因计数（`drop_with_reason`、`pass_with_reason`）。`stage7.h` 中的 `count_filter_stat` 更新 `map_filter_stats`。`prog.c` 中的 `xdp_prog_main` 负责字节和 IP 分族计数。 |
| [`utils/logging.h`](../../src/xdp/utils/logging.h) 与 [`.c`](../../src/xdp/utils/logging.c) | Ringbuf（`map_filter_log`）事件预留、抽样与提交。 |
| [`utils/tuple.h`](../../src/xdp/utils/tuple.h) | 构造 IPv4/IPv6 `struct bpf_sock_tuple` 供内核 socket 查询使用。 |

## 3. `src/loader/` — 主守护进程（`xdpfw`）与共享用户态库

| 文件 | 职责说明 |
|---|---|
| [`prog.c`](../../src/loader/prog.c) | `xdpfw` 守护进程主入口：CLI/配置加载、`--audit` / `--migrate-blocks` / `--cleanup-service` 模式、本机地址校验、cgroup 钩子与 XDP 挂卸载、`sd_notify`、SIGHUP/轮询热重载、自适应封禁 GC 循环与优雅退出。 |
| [`utils/config.h`](../../src/loader/utils/config.h) 与 [`.c`](../../src/loader/utils/config.c) | `libconfig` 解析与原子写盘（`mkstemp` → `fchown`/`fchmod` → `fsync` → `rename`）、单一 `rule_fields[]` 元数据表同时驱动 `read_filter()` 与 `write_filter()`、默认值填充与合法性校验。 |
| [`utils/audit.h`](../../src/loader/utils/audit.h) 与 [`.c`](../../src/loader/utils/audit.c) | 4 级配置审计器（服务于 `xdpfw --audit`、热重载与 `xdpfw-add`）：死规则检测与剪枝（遮蔽、Stage 1/4/5/6 不可达）、Stage 2 `ip_drop_ranges` `/0`/本机地址/`ALLOW` 冲突检查（`audit_drop_range()`）、空规则/全禁用告警、ICMP/PMTUD 检查与 HTTP/3 竞速提示。 |
| [`utils/xdp.h`](../../src/loader/utils/xdp.h) 与 [`.c`](../../src/loader/utils/xdp.c) | LibXDP/LibBPF 加载、DRV→SKB 回退挂载、`.rodata.cfg` 填充、双 bank `map_filters` 准备与 `map_policy` 原子翻代、`publish_cli_filters()` 两阶段 CLI 落盘与回滚、`stage_trust()` / `finish_trust()`（`map_trusted_ip*` 差量同步与回滚）、`map_range_drop*` 临时期限 GC 与覆盖查询（`sweep_range_drops()`、`range_drop_covered_by_permanent()`）、守护进程完整 IP 采样（`collect_block_batch_sample()` → `apply_auto_subnet_bans()` / `confirm_subnet()`）与 CLI 前缀统计采样（`collect_blocks()`）、`get_map_fd_pin()` ABI 校验、手动封禁/解封与历史计分清理。 |
| [`utils/blocks.h`](../../src/loader/utils/blocks.h)、[`.c`](../../src/loader/utils/blocks.c) 与 [`ranges.h`](../../src/loader/utils/ranges.h) | 封禁与临时网段持久化快照（`preserve_blocks = 0/1/2`，`blocks` / `ranges`）、用户态稀疏 LPM 投影（`project_ranges()`）与事务化逻辑网段存储（`stage_range()` / `commit_ranges()` / `recover_ranges()` / `edit_pinned_range()`）、`CLOCK_MONOTONIC_COARSE` ↔ `CLOCK_REALTIME` 双时钟换算、时钟回拨保护与离线旧版快照迁移。 |
| [`utils/service.h`](../../src/loader/utils/service.h) 与 [`.c`](../../src/loader/utils/service.c) | FDSTORE 对端恢复、`/run/xdpfw/$INVOCATION_ID` 实例归属追踪、`pin_maps_for_cli()` 发布/撤下顺序（`map_policy` 最后 pin、最先 unpin）与 `--cleanup-service` 崩溃自愈。 |
| [`utils/logging.h`](../../src/loader/utils/logging.h) 与 [`.c`](../../src/loader/utils/logging.c) | 64 KiB 缓冲文件/stdout 日志输出、5 秒 inode 轮转自动重开、`doing_stats` 终端协调与 ringbuf 事件格式化（`[FILTER]`、`[OUTBOUND]`、`[ABUSE]`、`[PORT_SCAN]`、`[JUNK]` 等）。 |
| [`utils/stats.h`](../../src/loader/utils/stats.h) 与 [`.c`](../../src/loader/utils/stats.c) | 聚合 `map_stats` 与 `map_filter_stats`，格式化 `[STATS]`，抑制空闲输出，使用独立基线向 `stats.log` 写入 `[ROLLUP]` 增量。 |
| [`utils/helpers.h`](../../src/loader/utils/helpers.h) 与 [`.c`](../../src/loader/utils/helpers.c) | 跨进程 `/run/xdpfw.lock`（`flock`）、IP/CIDR/端口范围解析、字符串辅助与信号标志 `cont`。 |
| [`utils/cli.h`](../../src/loader/utils/cli.h) 与 [`.c`](../../src/loader/utils/cli.c) | `xdpfw` 守护进程命令行参数解析。 |

## 4. `src/rule_add/`、`src/rule_del/` 与 `src/trace/` — 在线管理与剖析 CLI

`xdpfw-add` 与 `xdpfw-del` 链接 `RULE_OBJS`（`src/loader/utils/{config,xdp,logging,helpers,audit}.o`，不含 `cli.o`、`stats.o`、`service.o`）并直接编译 `src/loader/utils/blocks.c`，复用 `/run/xdpfw.lock`、`config.c`、`audit.c` 与 `xdp.c`；`xdpfw-trace` 为独立工具（仅依赖 `libbpf` 与 `src/common/`）：

| 文件 | 职责说明 |
|---|---|
| [`rule_add/prog.c`](../../src/rule_add/prog.c) 与 [`utils/cli.{h,c}`](../../src/rule_add/utils/cli.c) | `xdpfw-add`：在线追加/替换/`--insert-before` 动态规则（模式 0，支持 `--ephemeral`、前置审计与 `publish_cli_filters()`）、添加永久/临时 IPv4/IPv6 CIDR（模式 1，支持 `-e`/`--expires` 与 `audit_drop_range()`）、手动封禁源 IP 并清历史计分（模式 2）。 |
| [`rule_del/prog.c`](../../src/rule_del/prog.c) 与 [`utils/cli.{h,c}`](../../src/rule_del/utils/cli.c) | `xdpfw-del`：在线删除动态规则（模式 0，支持 `--ephemeral` 与 `publish_cli_filters()`）、删除永久/临时 IPv4/IPv6 CIDR（模式 1）、手动解封并清历史计分（模式 2）、手动 GC 与 IPv4 `/24`、IPv6 `/64` 前缀统计（模式 3）、驱逐指定 IP 护盾与流缓存（模式 4），以及只读查看活跃封禁/网段/受信源（模式 5）。 |
| [`trace/xdp_trace.bpf.c`](../../src/trace/xdp_trace.bpf.c)、[`trace/prog.c`](../../src/trace/prog.c)、[`trace/ip.h`](../../src/trace/ip.h)、[`trace/display.h`](../../src/trace/display.h) 与 [`trace/trace_types.h`](../../src/trace/trace_types.h) | `xdpfw-trace` + `xdp_trace.o` / `xdp_capture.o`：按需 `fentry`/`fexit` 耗时剖析与有界报头抓包工具（`--drops`/`--reason`/`--tcp-peer`/`--ip`/`--hist`/`--btf`），动态挂载到运行中的 `xdp_prog_main` 并复用 `map_stats->last_reason`，退出时自动卸载恢复零计时开销。 |

## 5. `tests/` — 测试套件与 `src/` 耦合关系

`make test` 默认开启 ASan 与 UBSan。报文测试在用户态模拟 BPF 辅助函数。各 Shell 脚本有独立的依赖和构建步骤，详见[测试指南](testing.md)。

| 文件 | 挂载的 `src/` 目标 | 职责说明 |
|---|---|---|
| [`packets_harness.h`](../../tests/packets_harness.h) | `#include <xdp/prog.c>` | 共用的用户态 BPF Map/helper/ringbuf/socket 桩框架（`run()`、`lookup()`、`mock_time_ns`、`mock_sock`、`mock_block_updates`），供全部报文测试复用。 |
| [`packets_prefilter.c`](../../tests/packets_prefilter.c) | 经由 `packets_harness.h` | Stage 0–6 前置过滤测试：ARP/NDP、Stage 1 bogon/分片/LAND、ICMP RFC + 内嵌原包 + 双桶限速、TCP flags/MSS/现代选项/AccECN/TFO、UDP 放大/垃圾端口，以及 `map_trusted_ip*` 自动封禁豁免。 |
| [`packets_outbound.c`](../../tests/packets_outbound.c) | 经由 `packets_harness.h` | TCP 对端生命周期与出站判决顺序、UDP 兼容和身份模式、授权到期、护盾与可选未连接单流限速。 |
| [`packets_abuse.c`](../../tests/packets_abuse.c) | 经由 `packets_harness.h` | Stage 6 QUIC v1/v2 与 WireGuard 粗筛、SYN 与 QUIC/WG 全局预算隔离与混合单源握手计数、跨协议 `PORT_SCAN`、综合 `map_abuse` 以及 `sock_ops` 半连接/空连退分与撤盾。 |
| [`userspace.c`](../../tests/userspace.c) | 链接 `loader/utils/{config,helpers,xdp,logging,audit,stats}.c` | 配置解析与写盘（含 `--wrap=strdup` OOM 与 `fsync` 故障注入）、4 级审计与死规则剪枝、日志轮转/缓冲及 `[STATS]` 格式化。 |
| [`cli.c`](../../tests/cli.c) | `#include <rule_add/prog.c>` | `xdpfw-add` 回归测试（模式 0/1/2、`--insert-before`、`--ephemeral`、参数/时间校验、手动封禁守卫与历史重置）。 |
| [`maps.c`](../../tests/maps.c) | `#include <rule_del/prog.c>` | `xdpfw-del` 与 pinned map 生命周期（模式 0–5、手动解封/GC/`/24` 与 `/64` 前缀统计/缓存驱逐/只读转储、ABI 错配校验，以及 `apply_auto_subnet_bans()` 护栏、有序候选查找、写入前完整地址复核［重复地址、过期、`2×` 入站护盾阈值、查询异常］、部分安装失败、容量不足与释放异常回归测试）。 |
| [`local_ips.c`](../../tests/local_ips.c) | `#include <loader/prog.c>` + `audit/config/helpers/xdp.c` | `ENABLE_RODATA_MY_IP` 与 map 双模式下的启动/重载本机地址校验（桩化 `getifaddrs` 与 `log_msg`，测试退出码 `75` 重试与重载回滚）。 |
| [`service.c`](../../tests/service.c) | `#include <loader/utils/service.c>` | FDSTORE 描述符传递、`/run/xdpfw/$INVOCATION_ID` 实例归属记录、`pin_maps_for_cli()` 发布顺序与 `--cleanup-service` 崩溃清理。 |
| [`blocks.c`](../../tests/blocks.c) | `#include <loader/utils/blocks.c>` | 封禁与临时网段持久化快照（`preserve_blocks`）、稀疏网段投影（隐藏子网恢复、`.pending` 崩溃重放、永久父网裁剪）、双时钟换算、时钟回拨保护、损坏快照保留与 `--migrate-blocks` 旧版快照迁移。 |
| [`pruning_rules.c`](../../tests/pruning_rules.c) 与 [`tcp_pruning.c`](../../tests/tcp_pruning.c) | `#include <loader/utils/xdp.c>` / `packets_harness.h` | 专项死规则压缩（`pruning_rules.c`）与 TCP 前置过滤剪枝校验（`tcp_pruning.c`，调用 `compile_tcp_case`）。 |
| [`verifier.c`](../../tests/verifier.c) 与 [`policy.c`](../../tests/policy.c) | BPF 目标文件 / `#include <loader/prog.c>` + `<loader/utils/service.c>` | 特权内核验证：加载 `bpf_for`/`bpf_loop` × `shared`/`percpu` 4 种 BPF 对象过内核 verifier（`make check-verifier`），并通过 `BPF_PROG_TEST_RUN` 执行真实内核策略回归（含 ALLOW/DROP 日志快照、网络序端口、原始规则索引、缓存/封禁时长、缓存/封禁命中不重复记日志及剪枝前后日志一致性）。 |
| [`check-*.sh`](../../tests/)、[`check-*.py`](../../tests/) 与 [`trace.c`](../../tests/trace.c) | `Makefile`、`config.h`、`scripts/` 与 `trace/` | `check-variants.sh`、`check-audit.sh`、`check-policy-maps.sh`、`check-tcp-pruning.sh`、`check-bpf-cpu.py`、`check-observation.py` 与 `trace.c` — 自动化多配置变体编译、差分、观测/CPU 报告与 trace 辅助测试。 |

## 6. 仓库其余顶层目录（`scripts/`、`other/`、`modules/`）

| 目录 / 文件 | 职责说明 |
|---|---|
| **[`scripts/`](../../scripts/)** | 宿主机预检、巡检与构建封装脚本（说明见 [`scripts/README.zh-CN.md`](../../scripts/README.zh-CN.md)）：<br>• `check-host.sh` — `make check-host` 调用的只读环境预检脚本。<br>• `build.sh`、`install.sh`、`clean.sh`、`objdump.sh`、`libxdp_build.sh`、`libxdp_install.sh`、`libxdp_clean.sh` — `Makefile` 目标的封装脚本（供根目录 `install.sh` 调用）。<br>• `update-xdp-tools.sh` / `update-xdp-tools.bat` — 跨平台子模块更新辅助脚本（对应 `make check-xdp-tools` / `make update-xdp-tools`，Windows CMD/PowerShell 可直接跑 `.bat`），检查或更新 `modules/xdp-tools` 及内嵌 `libbpf` 到上游最新正式 release tag 且不自动提交。<br>• `bpf-stack.py` — 无 root 的 BPF 栈帧与最深调用链分析脚本（`make check-stack`）。<br>• `reason_table.py` — 单源解析 `src/common/reasons.h`，经 `make observation-tools` 将路径分类与背景丢包表内嵌进独立版 `xdpfw-cpu` / `xdpfw-report`。<br>• `bpf-cpu.sh` — 在线运行时 CPU、BPF Map 内存与挂载模式体检脚本（`sudo make check-cpu`，`make install` 安装至 `/usr/local/bin/xdpfw-cpu`）。<br>• `xdpfw-report.py` — 离线汇总 `/var/lib/xdpfw-state/*/stats.log` `[ROLLUP]` 账本的 Python 标准库脚本（`make install` 安装至 `/usr/local/bin/xdpfw-report`）。<br>• `xdpfw-recovery.py` — 离线分析 `/var/log/xdpfw.log` 中 TCP/UDP 先丢后恢复与 `[tcp-no-owner]`/`[udp-no-grant]` 事件的 Python 标准库脚本（支持 `.gz`；`make install` 安装至 `/usr/local/bin/xdpfw-recovery`）。 |
| **[`other/`](../../other/)** | `make install` 使用的系统部署模板：<br>• `xdpfw.service` — `systemd` 服务单元（`Type=notify`、`FileDescriptorStoreMax=4`、`FileDescriptorStorePreserve=yes`、`RuntimeDirectory=xdpfw`、`ExecStopPost=/usr/bin/xdpfw --cleanup-service`）。<br>• `xdpfw.logrotate` — 日志轮转配置（`create 0640 root root`，配合守护进程 5 秒 inode 自动重开）。 |
| **[`modules/`](../../modules/)** | 第三方 Git 子模块依赖（`xdp-tools`，内含 `libxdp` 与 `libbpf`，在默认 `LIBXDP_STATIC=1` 静态构建时使用）。 |
| **[`.github/`](../../.github/)** | GitHub Actions CI 工作流（`workflows/build.yml`、`workflows/run.yml`）与仓库元数据（`FUNDING.yml`）。 |

## 7. 新增功能 / 修改代码应该放在哪里？

| 需求类型 | 对应要改动的文件 |
|---|---|
| **新增编译期阈值或功能开关** | `src/common/config.h`（定义 + 双语注释）→ `src/common/config_check.h`（范围与依赖断言）。 |
| **新增一个 XDP 丢包/放行原因码** | `src/common/reasons.h`（只需改 `XDP_REASON_TABLE`，`[STATS]` 与 `logging.c` 自动同步）→ `docs/observability.md` & `docs/zh-CN/observability.md`。 |
| **新增 Stage 4/5/6 无状态协议粗筛** | `src/common/config.h` & `config_check.h` → `src/xdp/utils/prefilter.h`（若需 `audit.c` 审计联动则同步 `src/common/port_policy.h` 或 `tcp_policy.h`）→ `tests/packets_abuse.c` 或 `tests/packets_prefilter.c` → `Makefile`（`check-configs`）。 |
| **调整封禁/扫描/异常积分或 `sock_ops` 逻辑** | `src/xdp/utils/block.h`（计分/封禁/退分）、`src/xdp/prog.c`（`xdpfw_sockops` 分发）、`src/xdp/utils/stage7.h`（待写表排空与白名单豁免）→ `tests/packets_abuse.c`。 |
| **给 `xdpfw.conf` 动态规则新增字段** | `src/common/types.h`（`filter_t`）→ `src/loader/utils/config.h`（`filter_rule_cfg_t`）→ `src/loader/utils/config.c`（改 `rule_fields[]` 即可同时驱动读写，并同步补充 `set_filter_defaults()`、`validate_filter()`、`print_filter()`）→ `src/loader/utils/xdp.c`（`stage_filters`）→ `src/xdp/utils/rule.c` → `src/rule_add/`（`cli.{h,c}` + `prog.c` 的 `SET_OPT`/`SET_STR`）。 |
| **新增配置审计告警或死规则剪枝逻辑** | `src/loader/utils/audit.c` → `tests/userspace.c`。 |
| **新增一个需要被 CLI 访问的 pinned BPF Map** | `src/xdp/utils/maps.h` → `src/loader/utils/service.c`（加入 `pins[]`，**必须放在 `"map_policy"` 之前！**）→ `src/loader/utils/xdp.c`（补全 `get_map_fd_pin()` ABI 校验！）。 |
