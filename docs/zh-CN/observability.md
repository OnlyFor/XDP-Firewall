> [English](../observability.md) | **简体中文**

# 日志、`[STATS]` 统计与原因码手册

本文档说明 `[STATS]` 周期统计输出口径、实时事件日志标签、缓冲与采样行为，以及 [`src/common/reasons.h`](../../src/common/reasons.h) 中全部 XDP 判决原因码的完整字典。

从[数据包流转图](packet_flow.md)查找判决分支，再按[调用链与日志字段](hotspot_callchains.md)核对记账位置和抽样条件。

## `[STATS]` 周期统计展示格式

每隔 `stdout_update_time` 毫秒（默认 `10000` ms），只要未开启 `no_stats = true`，守护进程就会输出一行 `[STATS]` 汇总。交互式 TTY 始终刷新；非 TTY 标准输出与 `log_file` 在累计模式（`stats_per_second = false`）下若全部跟踪计数、规则代次与活跃封禁数均无变化则跳过，在速率模式（`stats_per_second = true`）下仅跳过首次基线采样与连续全零的空闲周期：

```text
[26-12-23 09:01:22][STATS] up=8h00m  |  Allowed: 220611(ALLOW_CACHE:41408,OUTBOUND:156136,OUTBOUND_UNCONN:20572,FILTER_ALLOW:1746[#26:737,#36:375,#37:350,#38:284],ARP_ALLOW:661,NDP_ALLOW:88)  |  Dropped: 531307  |  Passed: 43(TCP_ORPHAN_ACK:38,CLOSED_PORT:5)  |  RX: pass=194.4 MiB drop=30.8 MiB  |  IP: v4(pass=195000,drop=65000) v6(pass=24993,drop=3677)  |  Drops: BLOCK=47151(BLOCK_MAP:47151) L2=462630(ARP_FILTER:462630) L3=855(L3_NOT_MY_IP:12,L3_MCAST_BCAST:829,L3_PROTO:14) ICMP=2919(...) TCP=5686(...) UDP=108(...) FILTER=11958(FILTER_DROP:11727,FILTER_SHIELDED:19,ABUSE_STRIKE:212)[#45:5778,#44:5760,#43:208]  |  Bans (total) active=142(0.9%) total=12423 restored=105 applied=12318 cancelled=0
```

### 顶层三大分类（`stat_cat_t`）

每个计入原因统计的包只有一个最终原因。Stage 2 可通过 `DO_STATS_ON_BLOCK_MAP` 或 `DO_STATS_ON_IP_RANGE_DROP_MAP` 关闭对应原因计数。只要 `map_stats` 可用，RX 字节和 EtherType 分族计数仍独立更新。

| 分类 | 含义 |
|---|---|
| **`Allowed`** | 显式放行流量：五元组缓存（`ALLOW_CACHE`）、出站旁路（`OUTBOUND`、`OUTBOUND_UNCONN`）、Stage 7 ALLOW 规则（`FILTER_ALLOW`）及合法 ARP/NDP（`ARP_ALLOW`、`NDP_ALLOW`）。 |
| **`Dropped`** | 执行 `XDP_DROP` 丢弃的报文，在 `Drops:` 中按 7 个流水线分层（`BLOCK`、`L2`、`L3`、`ICMP`、`TCP`、`UDP`、`FILTER`）展开明细。 |
| **`Passed`** | 即使命中 ALLOW，全局 100 PPS 预算内的 `TCP_ORPHAN_ACK` 以及 `CLOSED_PORT` 仍可计入此类（该 100 PPS 预算仅针对 `TCP_ORPHAN_ACK`）。未命中规则的默认放行也计入此类（`DEFAULT_TCP`、`DEFAULT_UDP`、`DEFAULT_ICMP`）。 |

### 两种展示模式与附加字段

* **累计模式（`stats_per_second = false`，默认）**：展示进程启动以来的累计包数、RX 累计字节数（`pass=` / `drop=`，按含 `xdp_frags` 在内的完整以太网帧长统计）以及 `Bans (total) active=N(P%) total=restored+applied restored=R applied=A cancelled=C`（当 `restored`/`applied`/`cancelled`/`active` 不全为 0 时显示；容量为 `0` 时省略 `active=N(P%)`），其中 `active` 为最近一次 GC 扫表得到的当前活跃封禁数（首次 GC 前以 `restored` 兜底）及其占 IPv4+IPv6 封禁表总容量的百分比。注意：单规则明细 `[#i:N]` 展示的是**当前规则代次**的计数（正常切换新规则区时会清零对应统计；失败回滚重新启用原规则区时，保留原规则计数并推进代次），而外层 `FILTER_ALLOW` / `FILTER_DROP` 是进程生命周期累计值。
* **增量/速率模式（`stats_per_second = true`）**：以每秒包速率（`PPS`）、RX 带宽（`bps`/`Kbps`/`Mbps`/`Gbps`）、每秒单规则速率 `[#i:N]`（`PPS`，非零极小值显示 `<1`），以及仅统计本周期 `applied`/`cancelled` 增量的 `Auto bans (delta)`（非零时显示）形式输出。两种模式均会在行首展示守护进程运行时长（`up=...`）。
* **IPv4 / IPv6 分族汇总（`IP: v4(...) v6(...)`）**：紧跟在 `RX:` 之后（仅在存在对应协议族流量时显示），按 IPv4/IPv6 分别展示放行（`XDP_PASS`）与丢弃（`XDP_DROP`）包数或 `PPS`（不含 ARP 等非 IP 二层帧）。
* **单规则内联明细（`[#i:N]`）**：按命中数降序展示前 `STATS_FILTER_TOP_N`（默认 `8`）条规则，编号始终使用 **`xdpfw.conf` 原始 1-based 规则序号**（即使中间存在被剪枝的死规则也不会错位），超出时末尾追加 `,+N` 表示省略条数。分规则丢弃包含 `FILTER_DROP`、`FILTER_SHIELDED` 与 `FILTER_BLOCK_FAILED`。扫描判决在规则计数前返回。有护盾豁免或写表失败的规则丢弃时，明细置于整个 `FILTER` 分组之后。
* **封禁与日志队列遥测**：
  * `restored`：启动时从快照恢复的 IPv4 + IPv6 封禁总数（含历史手动封禁）。
  * `applied`：本次运行自动封禁成功写入次数（含新封与续期；运行期 `xdpfw-add -m 2` 手动封禁不计入）。
  * `cancelled`：为保持 `[STATS]` / `[ROLLUP]` 与报表格式兼容保留的恒 `0` 计数。
  * `Ban failures (total|delta)` `busy` / `full` / `error`（非零时显示）：单 IP 封禁写锁竞争、Map 容量不足或其他 BPF 写入失败次数。
  * `Logs dropped (total|delta)`（非零时显示）：256 KiB ringbuf 预留失败次数（不含主动抽样节流）。

## 定时增量账本（`stats.log`）

在 `xdpfw.conf` 中设置 `stats_rollup_interval`（`0` 关闭，或 `>= 60` 秒；如 `600`、`3600`），守护进程会向 `/var/lib/xdpfw-state/<instance>/stats.log`（`0600`，复用封禁快照的受锁 `0700` 目录）每周期追加一行纯文本 `[ROLLUP]` 记录。纯用户态维护独立基线（0 BPF 改动）；`allows=`、`passes=`、`drops=`、`top_allow=` 与 `top_drop=` 仅输出非零增量。

```text
[26-12-25 18:00:00][ROLLUP] dur_s=3600 pass=46621 drop=90836 rx_pass_b=45455769 rx_drop_b=5439488 bans_active=142 bans_applied=163 ban_cap_pct=0.9 v4_pass=41200 v4_drop=21664 v6_pass=5411 v6_drop=3736 policy_generation=7 ban_busy=0 ban_full=0 ban_error=0 ban_cancelled=0 logs_dropped=2 allows=ALLOW_CACHE:1200,OUTBOUND:45000,OUTBOUND_UNCONN:300,FILTER_ALLOW:100,ARP_ALLOW:10,NDP_ALLOW:5 passes=TCP_ORPHAN_ACK:5,CLOSED_PORT:1 drops=BLOCK_MAP:23186,ARP_FILTER:65436,L3_NOT_MY_IP:1,L3_MCAST_BCAST:712,TCP_BAD_SYN:476,FILTER_DROP:906,PORT_SCAN:95,ABUSE_STRIKE:24 top_allow=#26:100 top_drop=#45:906
```

| 类别 | 字段 | 口径与边界 |
|---|---|---|
| **窗口增量** *（可累加）* | `pass`、`drop`、`rx_pass_b`、`rx_drop_b`、`bans_applied`、`allows`、`passes`、`drops`、`ban_busy`、`ban_full`、`ban_error`、`ban_cancelled`、`logs_dropped` | 独立基线的窗口增量（`pass = Allowed + Passed`），完整记录可直接跨行相加。 |
| **地址族** *（可累加）* | `v4_pass`、`v4_drop`、`v6_pass`、`v6_drop` | 按 EtherType 维度统计的窗口增量；未编译 IPv6 时省略 IPv6 字段。 |
| **网段升级** *（可累加）* | `subnet_bans`、`subnet_full`、`subnet_error` | 为 `0` 时省略。`subnet_bans` 统计自动升级的 IPv4 `/24` 与 IPv6 `/64` 次数（含新增与续期，不含已跳过前缀）；`subnet_full`/`subnet_error` 按遇到容量上限或升级/守卫/释放异常的分族 GC 轮次累计（独立于单 IP `ban_full`/`ban_error`，不代表失败前缀数，同轮允许同时增加）。 |
| **水位快照** *（勿累加）* | `bans_active`、`ban_cap_pct`、`ranges_active` | 当前时刻水位快照（`ranges_active` 为活跃永久 + 临时 `map_range_drop*` 总存量，为 `0` 时省略）。 |
| **规则排行与兼容** | `top_allow`、`top_drop`、`policy_generation` | 窗口前后均取得可靠快照时，`top_allow`/`top_drop` 分别按增量降序列出前 `STATS_FILTER_TOP_N`（默认 `8`）条规则（同值按 1-based 编号升序；未列出不代表零次；跨策略汇总前按规则内容核对）。规则快照缺失的窗口成功写入后，首次恢复可靠快照时仅重建规则基线而不输出本次排行；日志写入本身失败则保留原有基线等待重试。`policy_generation` 为窗口末规则代次（不可用时省略，重启后可重计）。解析时按键名读取——旧日志可能缺少 `v4_*`/`v6_*`、`allows=`、`passes=`、`top_allow=`、`ranges_active=`、`subnet_bans=`、`subnet_full=`、`subnet_error=`，切勿直接视缺失为零。 |

* **刷盘与重试边界**：在候选配置解析与本机地址校验之后、静态网段准备及 `apply_policy()` 之前（因此后续静态网段检查或策略重载失败也可能已产生 `[ROLLUP]`）以及优雅退出时刷盘。热重载前写入失败会输出警告并继续执行重载；写入失败均保留原有统计基线（周期写入于 30s 后重试），但策略切换仍可能丢失旧规则表未写入的单规则增量。模式 0 CLI 直接编辑不触发预刷盘，全局 `map_stats` 不受影响。
* **轮转与归档**：`other/xdpfw.logrotate` 仅轮转 `/var/log/xdpfw.log`，保留 `stats.log` 为连续历史文件（`600s` 周期下通常为每年数十 MiB，具体取决于活跃原因数量、规则排行及计数宽度）。每次写入以 `O_APPEND` 打开并立即关闭，手动 `mv` 归档无需 `copytruncate` 或重启服务。

## 实时事件日志标签

事件日志通过 256 KiB BPF ringbuf（`map_filter_log`）异步上报，用户态以 64 KiB 缓冲按 `stdout_update_time` 批量刷盘（正常停服前最多排空 4,096 条队列事件）。`block_time = 0` 的 DROP 规则和普通 ALLOW 规则开启 `log = true` 时，自动按每规则每秒最多抽样 1 条防刷爆。TCP 成功写入缓存时跳过 ALLOW 抽样。下列自动封禁标签仅在新增或延长封禁时请求记录。

| 日志标签 | 触发场景 | 关键字段与说明 |
|---|---|---|
| `[OUTBOUND]` | `ENABLE_OUTBOUND_BYPASS_LOG` 记录符合条件的 `SYN_SENT` 状态 SYN+ACK（每元组 1s）、已连接 UDP（滑动空闲 60s）和未连接 UDP（每本地端点 1s）。 | TCP 和已连接 UDP 默认显示 `Allow IP Time => 60`，未连接 UDP 显示 `Allow IP Time => 0 [unconn]`。此处显示 IP 护盾时长，与 UDP 对端授权期限无关。 |
| `[FILTER N]` | Stage 7 第 `N` 条规则（1-based 原始序号，`log = true`）慢路径命中 | 显示 `Passed` 或 `Dropped`、IP/Flow 的 PPS 与 BPS、`Filter Block Time`、`Filter Allow Time`，以及可选状态后缀：<br>• `[shielded]`：命中非服务端口上带出站护盾的源（仅丢包不封禁）<br>• `[non-blockable]`：私网/环回/链路本地或 `map_trusted_ip*` 受信源跳过写 `map_block`<br>• `[block-failed]`：写 `map_block` 失败（写锁忙或表满）<br>• `block_time = 0` 的抽样丢包可带 `[no-socket]`、`[udp-no-grant]` 或 `[tcp-no-owner]`。缺少 TCP 主动记录不代表没有 socket |
| `[JUNK <id>:<NAME>]` | Stage 5/6 垃圾端口或伪造 SYN 源端口直接封禁 | 开启 `ENABLE_ABUSE_STRIKES` 时 `Junk Block Time` 随 `abuse_profile` 联动。 |
| `[SYN_RL <id>:<NAME>]` / `[QUIC_RL <id>:<NAME>]` | Stage 7 单 IP 共享握手硬上限触发封禁（`TCP_SYN_IP_MAX_PPS` 或 `TCP_SYN_IP_SHIELD_REVOKE_PPS`） | 标签标明触发包类型（`SYN_RL` 或 `QUIC_RL`，后者同时涵盖 WireGuard Type 1 握手初始化包），共用握手计数桶（同时开启 `ENABLE_QUIC_PREFILTER` 与 `ENABLE_WG_PREFILTER` 时显示 `QUIC/WG/SYN`，仅开其一时分别显示 `QUIC/SYN` 或 `WG/SYN`，均关闭时显示 `SYN`；`Block Time` 显示实际应用的封禁时长，基础 `300s`）。 |
| `[ICMP_RL <id>:<NAME>]` | Stage 4 单 IP ICMP 限速封禁（仅当 `ICMP_IP_BLOCK_TIME > 0` 时产生） | 显示 `ICMP PPS` 与实际应用的 `Block Time`。 |
| `[PORT_SCAN <id>:<NAME>]` | 跨协议端口扫描达阈值（`PORT_SCAN_STRIKES`，默认 600s 内 3 个不同端口） | 显示 `Strikes` 与实际应用的 `Block Time`（基础时长随 `abuse_profile` 联动）。 |
| `[ABUSE <id>:<NAME>]` | 综合异常积分达到 `abuse_profile` 阈值 | 显示 `Score` 与实际应用的 `Block Time`。注意：由 `sock_ops` 空连达阈值后延迟写表时，日志中的协议/端口为在 Stage 7 实际触发待写入封禁表的**符合条件报文**的信息。 |
| `[SUBNET_BAN]` | 用户态 GC 将高密度 IPv4 `/24` 或 IPv6 `/64` 自动升级写入 `map_range_drop*`（`auto_subnet_ban_threshold`） | 守护进程日志（非 ringbuf）：`[SUBNET_BAN] <cidr> (active=N, density=X.X%, released=M) -> <sec>s`（IPv6 `/64` 省略 `density`）。`active` 与 `density`（`active / 256`）仍为首次 GC 聚合的活跃样本统计（写入前精确复核达标即止，不重算完整活跃数），`released` 为从 `map_block*` 实际释放的被覆盖临时单 IP 数量。仅在新增或剩余时长不足 50% 续期时记录；每族每轮最多展开 16 条明细（超出部分汇总输出，不影响实际升级数量）。遇到容量不足或升级/守卫/释放异常时，输出 `[WARNING] IPv<4\|6> subnet escalation incomplete:` 汇总告警，包含 `installed`、`skipped`、`vetoed`、`full`、`install_errno`、`unattempted`、`guard_errors` 与 `release_errors`（去重后有效数量不足时仅增加 `vetoed`、不增加 `guard_errors`/`subnet_error`，重复地址本身不单独计入否决或错误；精确查表或取时异常同时增加 `vetoed`、`guard_errors` 与 `subnet_error`）。部分成功按阶段区分：暂存候选时遇容量上限仍可提交此前候选并在提交成功后释放被覆盖临时单 IP；快照发布失败或投影写 Map 部分失败时不释放单 IP；提交成功后释放阶段个别失败则保留已写入网段并计入 `release_errors`。 |

> 所有 ringbuf 事件标签前在任意 `verbose` 值（包括 `verbose = 0`）下均固定带有 `[0]` 前缀；`[1]` 等更高级别前缀仅出现在 `verbose >= req_lvl` 时的常规守护进程 `log_msg(..., req_lvl, ...)` 日志中。

## 运行时性能诊断、按需精确剖析与离线分析（`xdpfw-trace` / `xdpfw-cpu` / `xdpfw-report` / `xdpfw-recovery`）

`make install` 会在 `/usr/local/bin/` 安装三个互补的观测工具（同时安装 `/etc/xdpfw/xdp_trace.o` 与 `/etc/xdpfw/xdp_capture.o`），均无需重启 `xdpfw`：

| 工具 | 采集机制 | 核心指标 | 适用场景 |
|---|---|---|---|
| **`xdpfw-cpu`**（`sudo make check-cpu`） | 临时开启 `kernel.bpf_stats_enabled` + 可选独立 PMU 窗口 | XDP / `xdpfw_sockops` / `xdpfw_udp_tx`/`xdpfw_udp_rx`/`xdpfw_udp_new` / 守护进程 CPU 占比、BPF Map 内存水位、挂载模式（`driver`/`skb`）及 NNLS 路径估算 | 日常资源体检、内存档位评估、整体 CPU 占用排查 |
| **`xdpfw-trace`**（`sudo xdpfw-trace [OPTIONS] [SECONDS]`） | 动态挂载临时 `fentry`/`fexit` 探针（`xdp_trace.o` 或 `xdp_capture.o`）到运行中的 `xdp_prog_main`，读取 `bpf_ktime_get_ns()` 与 Per-CPU `stats->last_reason` | **精确**的 4 路径及逐原因耗时（`Avg`、`Min`、`Max`、log2 直方图 `P50`/`P95`/`P99`、`Share` 与单核 CPU 占比）、可选分核统计（`--per-cpu`）、ASCII 延迟直方图（`--hist`）及按原因过滤的实时报头抓包（`--drops` / `--reason`） | 定位慢路径热点、检查多核均衡、识别双峰延迟、透视 `tcpdump` 抓不到的 `XDP_DROP` 报文 |
| **`xdpfw-report`**（`xdpfw-report [OPTIONS] [FILES...]`） | 纯离线 Python 标准库脚本，直接读取 `/var/lib/xdpfw-state/*/stats.log`，不依赖运行中的防火墙 | 最近 24 小时或 7 天的放行/丢弃包数与 GiB、双栈汇总与覆盖窗口数、`Background`/`Other` 丢包构成与独立峰值归因、`Allowed`/`Passed`/`Unclassified` 明细、独立 `top_allow`/`top_drop` 排行、水位快照及封禁异常增量 | 复盘每日/每周攻击趋势与历史归档账本 |
| **`xdpfw-recovery`**（`xdpfw-recovery [OPTIONS] [FILES...]`） | 纯离线 Python 标准库脚本（支持 `.gz`），直接读取 `/var/log/xdpfw.log`，不依赖运行中的防火墙 | 同四元组 `DROP -> OUTBOUND/ALLOW` 恢复、同远端换端口重连、`OUTBOUND -> DROP` 关连接迟到包，以及按重启窗口与稳态拆分的 `[tcp-no-owner]`/`[udp-no-grant]` 丢包 | 升级重启后快速复核出站 TCP/UDP 旁路健康度与稳态异常 |

能确定对应 Map 时，`UDP peer RX` 显示加载器是否启用 UDP 对端校验。`Service bits` 按协议和地址族统计活跃 bank 中的服务端口数，`65536` 表示覆盖全部端口，兼容模式下对应地址族的 UDP 旁路将失效。该计数不代表活跃对端数，也不限制 TCP 和身份模式 UDP 的出站识别。

### `xdpfw-trace` 参数与行为说明

| 选项 | 行为与边界 |
|---|---|
| `--drops` / `--reason NAME` | 加载 `xdp_capture.o` 实时输出匹配报头（最多前 `96 B`，解析 IPv4/IPv6、ARP、802.1Q/802.1ad VLAN、`first-fragment`/`fragment`、`truncated` 及 TCP Flags；包长来自 XDP 线性数据区）。过滤仅影响事件输出，计时汇总仍覆盖全部判决。 |
| `--tcp-peer` | 输出进入出站查询的 TCP 报文、查询结果与最终判决，以及可用的 `PEER` 事件。与 `--drops`、`--reason` 互斥。目标程序需编译出站旁路。 |
| `--ip ADDR[/BITS]` | 仅用于抓包，匹配报文及对端事件的任一端。可重复指定或用逗号分隔，最多 256 项 IPv4/IPv6 地址或前缀（含重复项）。重叠命中只输出一次，`/0` 仅匹配本地址族。映射地址按 IPv4 处理（`::ffff:192.0.2.0/120` 等价于 `192.0.2.0/24`，映射前缀长度限 /96–128）。 |
| `--hist [NAME]` | 输出全部流量或指定原因的 16 桶 log2 直方图（`0–63 ns` 至 `>= 1,048,576 ns`）。分位数为桶内估算，`Avg`/`Min`/`Max` 由时间戳精确累计。汇总按最终原因归入四类路径，存在未计入报文时额外显示 `Uncounted`。 |
| `--per-cpu` | 可选显示每个活跃 CPU 的包数、包占比、平均延迟及单核等效占用（保留实际 CPU 编号，省略无样本 CPU）。覆盖全部计时判决，独立于抓包筛选条件，直接复用现有 Per-CPU 统计且无额外 BPF 查询。 |
| `-n N` / `--top N` / `[SECONDS]` | 默认 `10s`。抓包模式下 `-n N` 限制输出事件数（`--tcp-peer` 合计报文与 PEER，`-n 0` 不限事件数，仍受时长与信号控制），`--top N` 独立控制汇总行数（默认 `20`，`0` 为全部）；非抓包模式下 `-n N` 等价于 `--top N`。 |
| `-o, --obj <path>` | 指定自定义的 `xdp_trace.o` 或 `xdp_capture.o` 路径（默认依次查找 `/etc/xdpfw/` 与 `build/xdp/`）。 |
| `-p, --prog-id <id>` | 自动发现仅匹配已加载且 ABI 兼容的 `xdp_prog_main`，不保证仍挂载在网卡；多实例或枚举不完整时需显式指定 `-p`/`--prog-id`。使用 libxdp 时指定防火墙组件的 ID，勿选 Dispatcher。 |
| `--btf PATH` | `fentry`/`fexit` 挂载依赖目标程序自带 BTF；`xdp_capture.o` 抓包额外需要内核 CO-RE 类型信息（`/sys/kernel/btf/vmlinux` 或 `--btf`）解析 `struct xdp_buff`（纯计时 `xdp_trace.o` 不需要）。Linux 5.18–6.5 需用 `BPF_CPU=v3` 构建。 |

* **常态零计时开销**：未运行时，数据面仅在既有 Per-CPU 计数旁记录 `stats->last_reason`（0 B 栈增长，无时间戳）。采样结束、`Ctrl-C` 或进程退出时自动卸载探针；采样期实际开销随内核、虚拟化、抓包模式与输出压力而异。 使用 `make trace` 同步重编 `xdpfw-trace` 和两个探针对象。
* **TCP 关联** — 对照最终原因与 `lookup=syn-sent`、`accepted`、`synack-retransmit`、`no-socket`、`tcp-no-owner` 或 `state-or-hook`。按四元组和单调时间 `t`（ns）关联 `PEER active/passive/state`、socket 的 `cookie` 与 `owner` 快照。state 事件还会显示状态变化。无法核验固定的 `sock_ops` 链接或共享 Map，或可选探针失败时，会告警并仅抓取报文。
* **有界抓包与退出** — 在 256 KiB RingBuffer 预留前过滤 IP。每个地址族单前缀直接比较掩码，多项使用临时 LPM 表。计时、直方图和 Per-CPU 汇总覆盖全部计时报文，PEER 事件不计入延迟桶。`reserve failures` 统计预留失败次数，`backoff skips` 统计每 CPU 退避 50 μs 期间跳过的事件，`unread at stop` 统计已提交但停止时未读的事件。每次 poll 后刷新输出，达到时长、条数或收到信号均可能留有未读事件。断管或输出阻塞时可能无法打印最终报告。
* **指标口径**：`Share` 为该原因包数占全部计时包数的比例，`Time%` 为该原因累计耗时占全部原因总计时的比例（两者分母均不受 `--top N` 影响）；`CPU(1c)` 为 `累计耗时 / 实际采样时长` 的单核等效占用（多核累加理论上可超过 100%，虚拟化环境下可能包含宿主机调度暂停带来的额外时间）。
* **ABI 校验**：挂载前校验 `map_stats` `value_size == sizeof(stats_t)`；从不含 `last_reason` 的旧版升级后需重新编译并重启一次 `xdpfw`。

```bash
# 默认精确采样 10 秒（Ctrl-C 可提前安全卸载并打印已采样本）
sudo xdpfw-trace

# 采样 30 秒并输出 ALLOW_CACHE 直方图，或 10 秒附带分核统计与全局直方图
sudo xdpfw-trace --hist ALLOW_CACHE 30
sudo xdpfw-trace --per-cpu --hist 10

# 实时抓最多 20 个 XDP_DROP 报头（或仅过滤单个原因）
sudo xdpfw-trace --drops -n 20
sudo xdpfw-trace --reason TCP_BAD_SYN -n 20 30
sudo xdpfw-trace --tcp-peer --ip 192.0.2.0/24,198.51.100.5 --ip 2001:db8::/32 60

# 配合 iperf3 或大文件下载，在数千 PPS 负载下测量热缓存真实耗时
sudo xdpfw-trace 5
```

典型输出（空闲 136 PPS KVM VPS，30 秒窗口）：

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

* **看 `Min` 判断热缓存成本**：健康基线通常为早期 L2 丢包（`ARP_FILTER`）约 80–250 ns、`OUTBOUND` / `ALLOW_CACHE` 约 200–400 ns、Stage 2 网段查表（`IP_RANGE`）与 Stage 7 规则扫描（`FILTER_ALLOW`）约 1 μs。
* **低 PPS 下的冷热路径参考**：作为 KVM VPS 的经验参考，低于 ~1,000 PPS 时零散包常呈现 3–18 μs 的 `Avg`/`P50` 而 `Min` 仅数百纳秒；`Min` 与 `--hist` 双峰分布可以辅助区分冷热路径，但无法单独证明具体抖动来源。建议在持续流量（`>= 2,000 PPS`）下跑 `sudo xdpfw-trace 5` 复核；仅当高负载下 `Fast Path` `P50` 仍明显高于 1–1.5 μs、`Stage 7` 包占比异常升高或单核 `CPU(1c)` 超过 10% 时才需要进一步优化。

### `xdpfw-report` 离线账本汇总

`xdpfw-report`（安装至 `/usr/local/bin/xdpfw-report`）直接离线汇总 `[ROLLUP]` 记录，不依赖运行中的防火墙：

```bash
sudo xdpfw-report                                             # 汇总 /var/lib/xdpfw-state/*/stats.log 最近 24 小时
sudo xdpfw-report --window 7d --top 10                        # 最近 7 天，展示前 10 条原因/规则
xdpfw-report --window 7d --end 2026-12-30T00:00:00 stats.log  # 按历史截止时间汇总归档日志
```

典型输出（24 小时账本）：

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

| 输出区块 / 指标 | 口径与边界 |
|---|---|
| **时间窗口与双栈覆盖** | 按本地时间与窗口结束时间归属（`(start, end]`），完整计入整个 `[ROLLUP]` 窗口。双栈覆盖对 IPv4 与 IPv6 各自独立统计同时包含有效 `pass` 与 `drop` 字段的窗口数（含两者均为 `0` 的窗口），地址族字段缺失不影响全局包数与字节数。 |
| **丢包构成** | 按 4 种 `Background` 原因（`ARP_FILTER`、`NDP_FILTER`、`L3_MCAST_BCAST`、`L3_NOT_MY_IP`）、`Other` 与 `Unclassified`（丢包明细缺失或不一致的窗口）拆分，百分比分母为全部已计数丢包。`Background` 与 `Other` 仅用于流量分析分类，不能直接等同于正常流量与攻击流量。 |
| **峰值归因** | 总丢包峰值与 `Other` 峰值独立选取（均排除 `dur_s=0` 零秒窗口；`Other` 峰值仅采纳原因明细完整的窗口，若无非零 `Other` 窗口则不展示，而总峰值明细缺失时仍展示并标注 `Reasons unavailable`）。`--top N` 同样限制峰值原因展示条数。峰值为单个 `[ROLLUP]` 窗口平均速率，`Whole window` 中的封禁数与丢包带宽属于整个窗口，该窗缺失 `subnet_bans` 时显示 `?`（对每日及全周期累计仍贡献 `0`）。 |
| **放行拆解** | 拆解为 `Allowed`、`Passed` 与 `Unclassified`。任一窗口只要明细缺失或加和不一致，该窗口的全部放行包整体归入 `Unclassified`（全部窗口均无有效明细时显示 `Pass detail unavailable`）；原因占比分母始终包含 `Unclassified`。 |
| **水位快照** | 对 `bans_active`、`ban_cap_pct`、`ranges_active`：统计期间从未出现的字段不展示；最高值仅取实际记录过的有效快照；曾经出现但末窗口省略时显示 `-`（不可直接视为 `0`，如写入端会省略 `ranges_active=0`）。 |
| **规则排行与异常增量** | `top_allow` 与 `top_drop` 分别独立排行，按账本文件与 `policy_generation` 区分（重启后代次与槽位编号仍可能复用）。累计 `ban_busy`、`ban_cancelled`、`ban_full`、`ban_error`、`subnet_full`、`subnet_error` 与 `logs_dropped` 增量（旧日志缺失的可选字段按 `0` 处理）。 |
| **异常字段容错** | 损坏的可选数字字段或明细列表会独立忽略并输出告警，保留同窗其余有效计数；损坏的 `policy_generation` 显示为 `?`；必需字段损坏仍跳过整条窗口并计入 `invalid`。 |

## 完整 XDP 原因码字典

所有原因显示名与 [`src/common/reasons.h`](../../src/common/reasons.h) 中的 `XDP_REASON_TABLE` 1:1 对应；计数为 0 的项在 `[STATS]` 中自动省略。同一张表还定义了 `xdpfw-trace` 与 `xdpfw-cpu` 的路径分类，以及 `xdpfw-report` 的背景丢包范围。构建时会将分类嵌入两个脚本，安装后无需源码。

### `ALLOW` 层（`STAT_CAT_ALLOW`）

| 原因码名称 | 含义 |
|---|---|
| `ALLOW_CACHE` | 命中五元组 `map_allow` 快路径缓存（未超 `ALLOW_CACHE_MAX_*` 软阈值）。 |
| `OUTBOUND` | TCP 在 `SYN_SENT` 收到握手响应、已验证的主动连接回包（含符合条件的关闭状态），或通过当前模式校验的已连接 UDP 回包。 |
| `OUTBOUND_UNCONN` | 经 `cgroup_skb/egress` 四元组跟踪命中且未超可选单流软上限的未连接出站 UDP 回包。 |
| `FILTER_ALLOW` | 命中 Stage 7 动态 `action = 1` 规则（附 `[#i:N]` 分规则明细）。 |
| `ARP_ALLOW` | Stage 0 放行 ARP。`ENABLE_ARP_FILTER` 开启格式校验，地址检查还要求 `my_ips` 非空。 |
| `NDP_ALLOW` | Stage 1（Stage 2 封禁/网段之前）放行的合法 IPv6 NDP（`RA 134` / `NS 135` / `NA 136`，`hop_limit == 255`）。 |

### `PASS` 层（`STAT_CAT_PASS`）

| 原因码名称 | 含义 |
|---|---|
| `TCP_ORPHAN_ACK` | 无匹配 socket 的入站孤儿 TCP ACK 在全局 100 PPS 预算内放行给内核回 RST（`TCP_NO_SOCK_PASS_MAX_PPS`）。 |
| `CLOSED_PORT` | 未找到监听时放行。只有符合条件的探测才计入 `PORT_SCAN`。 |
| `DEFAULT_TCP` / `DEFAULT_UDP` / `DEFAULT_ICMP` | 未命中任何 Stage 7 规则时的默认兜底放行。 |

### `BLOCK` 层（Stage 2）

| 原因码名称 | 含义 |
|---|---|
| `BLOCK_MAP` | 源 IP 命中活跃封禁表 `map_block` / `map_block6`。 |
| `IP_RANGE` | 源 IPv4/IPv6 命中 `map_range_drop`/`map_range_drop6` 中的活跃永久或临时 CIDR 前缀（`ENABLE_IP_RANGE_DROP`）。 |

### `L2` 层（Stage 0）

| 原因码名称 | 含义 |
|---|---|
| `L2_MALFORMED` | 截断或非法以太网帧。 |
| `L2_PROTO` | 不支持的 EtherType（如未剥离的 802.1Q VLAN 或非 IPv4/IPv6/ARP）。 |
| `ARP_INVALID` | 畸形或不符合 RFC 826 的 ARP 帧。 |
| `ARP_FILTER` | ARP 目标 IP 不属于 `my_ips`，或源 IP 伪造本机 `my_ips`（防 ARP 欺骗）。 |

### `L3` 层（Stage 1 & Stage 3）

| 原因码名称 | 含义 |
|---|---|
| `L3_NOT_MY_IP` | 目标未通过已启用的本机地址检查，包括 Stage 4 的非 NDP ICMPv6。 |
| `L3_MCAST_BCAST` | Stage 1 本机过滤拒绝组播或广播。DHCPv4 广播 67→68 例外。ICMPv6 目标检查延后。 |
| `L3_MALFORMED` | IP 头或地址无效、TTL/跳数为零、映射 IPv6、LAND、IPv4 保留位、跨族 ICMP 或 IPv6 基本头 Next Header 为 59。 |
| `L3_FRAG` | IPv4 置 MF 或偏移非零，或 IPv6 基本头 Next Header 为 44（含原子分片）。 |
| `L3_PROTO` | 不支持的 L4 协议（非 TCP/UDP/同族 ICMP）或 IPv6 扩展头链。 |

### `ICMP` 层（Stage 1 NDP & Stage 4）

| 原因码名称 | 含义 |
|---|---|
| `ICMP4_INVALID` / `ICMP6_INVALID` | 截断报头、IPv4 选项、非白名单 type/code、Echo `code != 0`、Smurf 广播/组播，或错误报文内嵌原包校验失败。 |
| `NDP_INVALID` | 畸形 IPv6 NDP（`hop_limit != 255`、`code != 0`、非法 RA 源地址或 `::` NA 源地址）。 |
| `NDP_FILTER` | IPv6 邻居请求（NS）目标地址不属于 `my_ip6s`。 |
| `ICMP_ECHO_RL` | 超过 Stage 4 全局 Echo/普通信息 ICMP 桶被丢弃（`ICMP_GLOBAL_MAX_PPS`，默认 `200 PPS`；`map_trusted_ip*` 受信源完全跳过单 IP 与全局 ICMP 桶，既不计入也不丢弃）。 |
| `ICMP_ERR_RL` | 超过 Stage 4 全局 Error/PMTUD ICMP 桶被丢弃（`ICMP_GLOBAL_MAX_PPS`，默认 `200 PPS`；`map_trusted_ip*` 受信源完全跳过单 IP 与全局 ICMP 桶，既不计入也不丢弃）。 |
| `ICMP_IP_RL` | 超过 Stage 4 单 IP ICMP 限速（`ICMP_IP_MAX_PPS`，默认 `20 PPS`，先于全局桶执行；`map_trusted_ip*` 受信源跳过）。 |

### `TCP` 层（Stage 5 & Stage 7）

*（下表中括号内的 `+3` / `+2` 异常分均为开启 `ENABLE_ABUSE_STRIKES` 时 `src/common/config.h` 的默认 `ABUSE_WEIGHT_*` 权重。）*

| 原因码名称 | 含义 |
|---|---|
| `TCP_MALFORMED` | 截断 TCP 头、非法 `doff` 或携带 IPv4 选项（`ihl != 5`）。 |
| `TCP_PORT0` | 源端口或目的端口为 0。 |
| `TCP_MCAST_DST` | 组播或受限广播目的地址。 |
| `TCP_JUNK_PORT` | 排除例外后命中 `TCP_JUNK_PORTS`，请求垃圾端口封禁。 |
| `TCP_SYN_COMBO` | 含 SYN 的非法标志组合（如 `SYN+FIN`、`SYN+RST`、`SYN+URG`）。 |
| `TCP_SYNACK_REFLECT` | 到达特权端口检查的 SYN+ACK（小于 1024，53 除外），或出站识别后仍被拒绝且未计入 `TCP_BAD_CWR` 的 SYN+ACK。 |
| `TCP_BAD_SYN` | 纯 SYN 零窗口或源端口命中 `TCP_SYN_SPOOF_SPORTS`（请求垃圾端口封禁）；或缺失/畸形选项、`MSS < 256`、带 SACK 数据块、缺少现代 TCP 选项（记 `+3` 异常分）。 |
| `TCP_SYN_DATA` | 无合法 TFO Cookie 却携带载荷的纯 SYN（记 `+3` 异常分）。 |
| `TCP_SYN_GLOBAL_RL` | 超过 Stage 7 独立的纯 SYN 全局预算（`TCP_SYN_GLOBAL_MAX_PPS`，默认 `1,500 PPS`，位于显式 `src_ip` 白名单与单源握手限速之后）。 |
| `TCP_SYN_IP_SOFT` / `TCP_SYN_IP_RL` | 握手单源超限。软判决只丢包，硬判决尝试 `300s` 基础封禁，写表失败仍使用硬判决原因。 |
| `TCP_NULL_SCAN` | SYN、ACK、FIN、RST、PSH、URG 六个标志均未置位，不检查 ECN 位。 |
| `TCP_STEALTH_SCAN` | 隐蔽扫描标志组合（如纯 FIN、Xmas `FIN+PSH+URG`）。 |
| `TCP_BAD_FLAGS` / `TCP_BAD_CWR` | 非法标志或 SYN 带 CWR 且无 ACK/ECE。开启旁路时，SYN+ACK 同时带 AE 与 ECE 会提前失败。其余带 CWR 或 AE 的 SYN+ACK 要求命中出站 socket。关闭旁路时，到达此检查的 SYN+ACK 带 CWR 或 AE 即失败。 |
| `TCP_NO_SOCK` | 孤儿 TCP 不符合 ACK 预算条件或已超预算，符合条件的丢弃可记 `+2` 分。 |

### `UDP` 层（Stage 6 & Fast Path）

| 原因码名称 | 含义 |
|---|---|
| `UDP_MALFORMED` | 截断 UDP 头、非法长度或携带 IPv4 选项（`ihl != 5`）。 |
| `UDP_MCAST_DST` | 组播或受限广播目的地址（默认 `UDP_JUNK_BLOCK_TIME=0` 只丢不封；放行 DHCPv4 `67->68` 广播）。 |
| `UDP_PORT0` | 源端口或目的端口为 0（默认 `UDP_JUNK_BLOCK_TIME=0` 只丢不封）。 |
| `UDP_V6_ZERO_CSUM` | IPv6 UDP 校验和为 0（RFC 2460 / 8200 禁止；默认 `UDP_JUNK_BLOCK_TIME=0` 只丢不封）。 |
| `UDP_AMP_SPORT` | 源端口命中 `UDP_AMP_SPORTS` 或 `UDP_AMP_PRIV_SPORTS`（只丢不封）。 |
| `UDP_JUNK_PORT` | 目的端口命中 `UDP_JUNK_PORTS`（默认 `UDP_JUNK_BLOCK_TIME=0` 只丢不封）。 |
| `QUIC_INVALID` | 未通过 Stage 6 `QUIC_UDP_PORTS` QUIC v1/v2 粗筛（记 `+3` 异常分；仅属 QUIC）。 |
| `QUIC_GLOBAL_RL` / `QUIC_IP_SOFT` / `QUIC_IP_RL` | 保留历史 `QUIC_*` 命名的共用 UDP 握手限速统计：**QUIC Initial**（`>=1200 B`）或 **WireGuard Type 1**（`148 B`）触发与 TCP SYN 共享的单源握手限速，或触发共用的 UDP 握手全局预算（`QUIC_INITIAL_GLOBAL_MAX_PPS`，默认 `500 PPS`）。 |
| `WG_INVALID` | 未通过 Stage 6 `WG_UDP_PORTS` WireGuard 粗筛（记 `+3` 异常分；仅属 WireGuard）。 |
| `UDP_UNCONN_SOFT` | 未连接出站 UDP 单流超出可选软上限（默认关闭，只丢不封，计入 Slow Path）。 |

### `FILTER` 层（Stage 7）

| 原因码名称 | 含义 |
|---|---|
| `FILTER_DROP` | 命中 Stage 7 动态 `action = 0` 规则丢弃（附 `[#i:N]` 分规则明细）。 |
| `FILTER_SHIELDED` | 非服务端口的 TCP/UDP 报文（纯 SYN 除外）命中正封禁时长的 DROP，未超缓存上限且出站护盾有效，只丢不封。 |
| `FILTER_BLOCK_FAILED` | Stage 7 DROP 规则尝试写入封禁失败（写锁忙或表满）。 |
| `PORT_SCAN` / `PORT_SCAN_FAILED` | 跨协议 `PORT_SCAN` 升级封禁；`PORT_SCAN_FAILED` 不仅统计封禁写入失败，也涵盖 250 ms 退避期内（当前扫描窗口有效时）再次命中的丢包及并发达阈值竞态，未必每次都重新执行写表。按单判决守恒口径，触发封禁的最后一包计入此处而非单规则 `FILTER_DROP`。 |
| `ABUSE_STRIKE` / `ABUSE_STRIKE_FAILED` | 综合 `map_abuse` 异常积分升级封禁（自动封禁日志记录实际阶梯时长与真实积分，不含内部重试标志）。达标后因护盾复核被拒绝的重试会交回原判决且**不计入** `ABUSE_STRIKE_FAILED`；封禁写入失败、约 250 ms 退避期内再次命中的丢包及并发达标竞态均计入此处——它统计的是丢包数，而非 Map 写入失败次数。 |
| `POLICY_SWITCH` | 规则扫描中途遇到 `map_policy` 原子翻代，安全丢弃以避免混用两代规则。 |
