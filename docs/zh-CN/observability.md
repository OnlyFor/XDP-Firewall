> [English](../observability.md) | **简体中文**

# 日志、`[STATS]` 统计与原因码手册

本文档说明 `[STATS]` 周期统计输出口径、实时事件日志标签、缓冲与采样行为，以及 [`src/common/reasons.h`](../../src/common/reasons.h) 中全部 XDP 判决原因码的完整字典。

从[数据包流转图](packet_flow.md)查找判决分支，再按[调用链与日志字段](hotspot_callchains.md)核对记账位置和抽样条件。

## `[STATS]` 周期统计展示格式

每隔 `stdout_update_time` 毫秒（默认 `10000` ms），只要未开启 `no_stats = true`，守护进程就会输出一行 `[STATS]` 汇总。交互式 TTY 始终刷新；非 TTY 标准输出与 `log_file` 在累计模式（`stats_per_second = false`）下若全部跟踪计数、规则代次与活跃封禁数均无变化则跳过，在速率模式（`stats_per_second = true`）下仅跳过首次基线采样与连续全零的空闲周期：

```text
[26-12-23 09:01:22][STATS] up=8h00m  |  Allowed: 220611(ALLOW_CACHE:41408,OUTBOUND:156136,OUTBOUND_UNCONN:20572,FILTER_ALLOW:1746[#26:737,#36:375],ARP_ALLOW:661,NDP_ALLOW:88)  |  Dropped: 531307  |  Passed: 43(TCP_ORPHAN_ACK:38,CLOSED_PORT:5)  |  RX: pass=194.4 MiB drop=30.8 MiB  |  IP: v4(pass=195000,drop=65000) v6(pass=24905,drop=3677)  |  Drops: BLOCK=47151(BLOCK_MAP:47151) L2=462630(ARP_FILTER:462630) L3=855(L3_NOT_MY_IP:12,L3_MCAST_BCAST:829,L3_PROTO:14) ICMP=2919(...) TCP=5686(...) UDP=108(...) FILTER=11958(FILTER_DROP:11727,FILTER_SHIELDED:19,ABUSE_STRIKE:212)[#45:5778,#44:5760]  |  Bans (total) active=142(0.9%) total=12423 restored=105 applied=12318 cancelled=0
```

### 顶层三大分类（`stat_cat_t`）

进入 `xdp_prog_main` 的每一个包都会且仅会被计入**一个**最终判决原因，归入三大分类：

| 分类 | 含义 |
|---|---|
| **`Allowed`** | 显式放行流量：五元组缓存（`ALLOW_CACHE`）、出站旁路（`OUTBOUND`、`OUTBOUND_UNCONN`）、Stage 7 ALLOW 规则（`FILTER_ALLOW`）及合法 ARP/NDP（`ARP_ALLOW`、`NDP_ALLOW`）。 |
| **`Dropped`** | 执行 `XDP_DROP` 丢弃的报文，在 `Drops:` 中按 7 个流水线分层（`BLOCK`、`L2`、`L3`、`ICMP`、`TCP`、`UDP`、`FILTER`）展开明细。 |
| **`Passed`** | 未经显式 ALLOW 或缓存授权但仍放行给内核栈的报文：100 PPS 全局预算内的孤儿 TCP ACK（`TCP_ORPHAN_ACK`）、未被规则丢弃的未监听端口包（`CLOSED_PORT`），以及无末尾拒绝规则时的默认放行（`DEFAULT_TCP`、`DEFAULT_UDP`、`DEFAULT_ICMP`）。 |

### 两种展示模式与附加字段

* **累计模式（`stats_per_second = false`，默认）**：展示进程启动以来的累计包数、RX 累计字节数（`pass=` / `drop=`，按含 `xdp_frags` 在内的完整以太网帧长统计）以及 `Bans (total) active=N(P%) total=restored+applied restored=R applied=A cancelled=C`（当 `restored`/`applied`/`cancelled`/`active` 不全为 0 时显示；容量为 `0` 时省略 `active=N(P%)`），其中 `active` 为最近一次 GC 扫表得到的当前活跃封禁数（首次 GC 前以 `restored` 兜底）及其占 IPv4+IPv6 封禁表总容量的百分比。注意：单规则明细 `[#i:N]` 展示的是**当前规则代次**的计数（每次改规则翻代清零），而外层 `FILTER_ALLOW` / `FILTER_DROP` 是进程生命周期累计值。
* **增量/速率模式（`stats_per_second = true`）**：以每秒包速率（`PPS`）、RX 带宽（`bps`/`Kbps`/`Mbps`/`Gbps`）、每秒单规则速率 `[#i:N]`（`PPS`，非零极小值显示 `<1`），以及仅统计本周期 `applied`/`cancelled` 增量的 `Auto bans (delta)`（非零时显示）形式输出。两种模式均会在行首展示守护进程运行时长（`up=...`）。
* **IPv4 / IPv6 分族汇总（`IP: v4(...) v6(...)`）**：紧跟在 `RX:` 之后（仅在存在对应协议族流量时显示），按 IPv4/IPv6 分别展示放行（`XDP_PASS`）与丢弃（`XDP_DROP`）包数或 `PPS`（不含 ARP 等非 IP 二层帧）。
* **单规则内联明细（`[#i:N]`）**：按命中数降序展示前 `STATS_FILTER_TOP_N`（默认 `8`）条规则，编号始终使用 **`xdpfw.conf` 原始 1-based 规则序号**（即使中间存在被剪枝的死规则也不会错位），超出时末尾追加 `,+N` 表示省略条数。
* **封禁与日志队列遥测**：
  * `restored`：启动时从快照恢复的 IPv4 + IPv6 封禁总数（含历史手动封禁）。
  * `applied`：本次运行自动封禁成功写入次数（含新封与续期；运行期 `xdpfw-add -m 2` 手动封禁不计入）。
  * `cancelled`：未连接出站 UDP 封禁在获取单 IP 守卫后因复验失效而取消的次数。
  * `Ban failures (total|delta)` `busy` / `full` / `error`（非零时显示）：单 IP 封禁写锁竞争、Map 容量不足或其他 BPF 写入失败次数。
  * `Logs dropped (total|delta)`（非零时显示）：256 KiB ringbuf 预留失败次数（不含主动抽样节流）。

## 定时增量账本（`stats.log`）

在 `xdpfw.conf` 中设置 `stats_rollup_interval`（`0` 关闭，或 `>= 60` 秒；如 `600` 表示每 10 分钟、`3600` 表示每小时），守护进程会向 `/var/lib/xdpfw-state/<instance>/stats.log`（`0600`，复用与封禁快照相同的受锁 `0700` 状态目录）每周期追加一行纯文本 `[ROLLUP]` 增量记录（行首为与主日志一致的本地时间 `[YY-MM-DD HH:MM:SS]` 前缀，其后为空格分隔的 `key=value` 原始整数计数；`drops=` 与 `top_drop=` 为空时省略）：

```text
[26-12-25 18:00:00][ROLLUP] dur_s=3600 pass=46621 drop=90836 rx_pass_b=45455769 rx_drop_b=5439488 bans_active=142 bans_applied=163 ban_cap_pct=0.9 drops=BLOCK_MAP:23186,ARP_FILTER:65436,L3_NOT_MY_IP:1,L3_MCAST_BCAST:712,TCP_BAD_SYN:476,FILTER_DROP:906,PORT_SCAN:95,ABUSE_STRIKE:24 top_drop=#45:422
```

* **纯用户态、独立基线**：维护独立于 `stats_per_second` 与 `stdout_update_time` 的增量快照（0 BPF 改动、0 新增 Map）。
* **增量字段 vs 水位快照**：`pass`（=`Allowed + Passed`）、`drop`、`rx_pass_b`、`rx_drop_b`、`bans_applied`、`drops` 以及 `top_drop`（按 `STATS_FILTER_TOP_N` 默认前 `8` 条降序输出 1-based 原始序号）均为窗口增量，可直接按行相加；**`bans_active` 与 `ban_cap_pct` 是当前活跃封禁水位快照，汇总时不要相加**。
* **跨重载与跨重启连续**：守护进程重载（`SIGHUP` 或 `update_time`）规则翻代切 bank 前自动结算当前 bank 增量（防分规则计数下溢），`SIGTERM`/`SIGINT` 优雅停服时自动刷出最后未满周期的残余增量，直接按行累加即可得到跨重启/跨天汇总。（注：`xdpfw-add`/`xdpfw-del` 模式 0 直接切 pinned bank 时不通知守护进程提前刷盘，因此两个 rollup 周期之间旧 bank 尚未落盘的单规则 `top_drop` 增量会被跳过，全局 `map_stats` 包/字节总数不受影响。）
* **轮转与归档**：`other/xdpfw.logrotate` 仅轮转 `/var/log/xdpfw.log`。由于每次刷盘均以 `O_APPEND` 打开 `stats.log` 并在写入后立即关闭，如需归档、`mv` 或外部轮转（如单独配置 `logrotate`）直接操作即可，无需 `copytruncate` 也无需重启服务。

## 实时事件日志标签

事件日志通过 256 KiB BPF ringbuf（`map_filter_log`）异步上报，用户态以 64 KiB 缓冲按 `stdout_update_time` 批量刷盘（正常停服前最多排空 4,096 条队列事件）。`block_time = 0` 的 DROP 规则和普通 ALLOW 规则开启 `log = true` 时，自动按每规则每秒最多抽样 1 条防刷爆。

| 日志标签 | 触发场景 | 关键字段与说明 |
|---|---|---|
| `[OUTBOUND]` | 本机主动出站 TCP / Connected UDP / Unconnected UDP 的首包放行（需开启 `ENABLE_OUTBOUND_BYPASS_LOG`） | 已连接 TCP/UDP 显示 `Allow IP Time => 300`；未连接 UDP 显示 `Allow IP Time => 0 [unconn]`（正常设计，未连接 UDP 永不签发 IP 护盾）。 |
| `[FILTER N]` | Stage 7 第 `N` 条规则（1-based 原始序号，`log = true`）慢路径命中 | 显示 `Passed` 或 `Dropped`、IP/Flow 的 PPS 与 BPS、`Filter Block Time`、`Filter Allow Time`，以及可选状态后缀：<br>• `[shielded]`：命中出站端口上带出站护盾的源（仅丢包不封禁）<br>• `[non-blockable]`：私网/环回/链路本地或 `map_trusted_ip*` 受信源跳过写 `map_block`<br>• `[block-failed]`：写 `map_block` 失败（写锁忙或表满） |
| `[JUNK <id>:<NAME>]` | Stage 5/6 垃圾端口或伪造 SYN 源端口直接封禁 | 开启 `ENABLE_ABUSE_STRIKES` 时 `Junk Block Time` 随 `abuse_profile` 联动。 |
| `[SYN_RL <id>:<NAME>]` / `[QUIC_RL <id>:<NAME>]` | Stage 7 单 IP 共享握手硬上限触发封禁（`TCP_SYN_IP_MAX_PPS` 或 `TCP_SYN_IP_SHIELD_REVOKE_PPS`） | 标签标明触发包类型（`SYN_RL` 或 `QUIC_RL`），两者共用握手计数桶（开启 `ENABLE_QUIC_PREFILTER` 时显示 `QUIC/SYN`，否则显示 `SYN`；`Block Time` 默认 `300s`）。 |
| `[ICMP_RL <id>:<NAME>]` | Stage 7 单 IP ICMP 限速封禁（仅当 `ICMP_IP_BLOCK_TIME > 0` 时产生） | 显示 `ICMP PPS` 与 `Block Time`。 |
| `[UDP_UNCONN_RL <id>:<NAME>]` | 未连接出站 UDP 双窗口确认超 Tier 2 硬限封禁（`OUTBOUND_UDP_UNCONN_BLOCK_IP_*`，默认 `2` 窗口） | 显示 `IP PPS [PPS/BPS limit]` 与 `Block Time`（默认 `300s`）。 |
| `[PORT_SCAN <id>:<NAME>]` | 跨协议端口扫描达阈值（`PORT_SCAN_STRIKES`，默认 600s 内 3 个不同端口） | 显示 `Strikes` 与 `Block Time`（随 `abuse_profile` 联动）。 |
| `[ABUSE <id>:<NAME>]` | 综合异常积分达到 `abuse_profile` 阈值 | 显示 `Score` 与 `Block Time`。注意：由 `sock_ops` 空连满阈值延迟落盘时，日志中的协议/端口为在 Stage 7 实际触发待落盘封禁的**符合条件报文**的信息。 |

> 所有 ringbuf 事件标签前在任意 `verbose` 值（包括 `verbose = 0`）下均固定带有 `[0]` 前缀；`[1]` 等更高级别前缀仅出现在 `verbose >= req_lvl` 时的常规守护进程 `log_msg(..., req_lvl, ...)` 日志中。

## 完整 XDP 原因码字典

所有原因显示名与 [`src/common/reasons.h`](../../src/common/reasons.h) 中的 `XDP_REASON_TABLE` 1:1 对应；计数为 0 的项在 `[STATS]` 中自动省略。

### `ALLOW` 层（`STAT_CAT_ALLOW`）

| 原因码名称 | 含义 |
|---|---|
| `ALLOW_CACHE` | 命中五元组 `map_allow` 快路径缓存（未超 `ALLOW_CACHE_MAX_*` 软阈值）。 |
| `OUTBOUND` | 本机主动发起的已连接 TCP（含 `TIME_WAIT`）或 Connected UDP 回包快路径放行。 |
| `OUTBOUND_UNCONN` | 本机未连接出站 UDP 回包在 Tier 1 限速内快路径放行。 |
| `FILTER_ALLOW` | 命中 Stage 7 动态 `action = 1` 规则（附 `[#i:N]` 分规则明细）。 |
| `ARP_ALLOW` | Stage 0 放行的合法本机 ARP（`ENABLE_ARP_FILTER`）。 |
| `NDP_ALLOW` | Stage 4 放行的合法 IPv6 NDP（`RA 134` / `NS 135` / `NA 136`，`hop_limit == 255`）。 |

### `PASS` 层（`STAT_CAT_PASS`）

| 原因码名称 | 含义 |
|---|---|
| `TCP_ORPHAN_ACK` | 无匹配 socket 的入站孤儿 TCP ACK 在全局 100 PPS 预算内放行给内核回 RST（`TCP_NO_SOCK_PASS_MAX_PPS`）。 |
| `CLOSED_PORT` | 发往本机未监听端口且未被规则丢弃的报文（仍会参与 `PORT_SCAN`）。 |
| `DEFAULT_TCP` / `DEFAULT_UDP` / `DEFAULT_ICMP` | 未命中任何 Stage 7 规则时的默认兜底放行。 |

### `BLOCK` 层（Stage 2）

| 原因码名称 | 含义 |
|---|---|
| `BLOCK_MAP` | 源 IP 命中活跃封禁表 `map_block` / `map_block6`。 |
| `IP_RANGE` | 源 IPv4 命中静态 CIDR 拦截树 `map_range_drop`（`ENABLE_IP_RANGE_DROP`）。 |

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
| `L3_NOT_MY_IP` | 单播目的地址不属于 `my_ips` / `my_ip6s`。 |
| `L3_MCAST_BCAST` | Stage 1 拦截的组播或广播目的地址（不含 DHCPv4 `67→68` 广播回包与 IPv6 NDP `ICMPV6`）。 |
| `L3_MALFORMED` | 非法 IPv4/IPv6 报头、`TTL/HopLimit == 0`、bogon、线上传输的 IPv4-mapped IPv6（`::ffff:0:0/96`）、LAND 攻击（`src == dst`）、RFC 791 `0x8000` 保留位或跨族 ICMP。 |
| `L3_FRAG` | IPv4 分片（`MF` 或非零偏移）或 IPv6 Fragment 扩展头（含原子分片）。 |
| `L3_PROTO` | 不支持的 L4 协议（非 TCP/UDP/同族 ICMP）或 IPv6 扩展头链。 |

### `ICMP` 层（Stage 4 & Stage 7）

| 原因码名称 | 含义 |
|---|---|
| `ICMP4_INVALID` / `ICMP6_INVALID` | 截断报头、IPv4 选项、非白名单 type/code、Echo `code != 0`、Smurf 广播/组播，或错误报文内嵌原包校验失败。 |
| `NDP_INVALID` | 畸形 IPv6 NDP（`hop_limit != 255`、`code != 0`、非法 RA 源地址或 `::` NA 源地址）。 |
| `NDP_FILTER` | IPv6 邻居请求（NS）目标地址不属于 `my_ip6s`。 |
| `ICMP_ECHO_RL` | 超过 Stage 4 全局 Echo/普通信息 ICMP 桶（`ICMP_GLOBAL_MAX_PPS`，默认 `200 PPS`）。 |
| `ICMP_ERR_RL` | 超过 Stage 4 全局 Error/PMTUD ICMP 桶（`ICMP_GLOBAL_MAX_PPS`，默认 `200 PPS`）。 |
| `ICMP_IP_RL` | 超过 Stage 7 单 IP ICMP 限速（`ICMP_IP_MAX_PPS`，默认 `20 PPS`）。 |

### `TCP` 层（Stage 5 & Stage 7）

*（下表中括号内的 `+3` / `+2` 异常分均为开启 `ENABLE_ABUSE_STRIKES` 时 `src/common/config.h` 的默认 `ABUSE_WEIGHT_*` 权重。）*

| 原因码名称 | 含义 |
|---|---|
| `TCP_MALFORMED` | 截断 TCP 头、非法 `doff` 或携带 IPv4 选项（`ihl != 5`）。 |
| `TCP_PORT0` | 源端口或目的端口为 0。 |
| `TCP_MCAST_DST` | 组播或受限广播目的地址。 |
| `TCP_JUNK_PORT` | 目的端口命中 `TCP_JUNK_PORTS`（触发垃圾端口封禁）。 |
| `TCP_SYN_COMBO` | 含 SYN 的非法标志组合（如 `SYN+FIN`、`SYN+RST`、`SYN+URG`）。 |
| `TCP_SYNACK_REFLECT` | 目的端口不在 `OUTBOUND_PORT_MIN..MAX` 的入站 `SYN+ACK`。 |
| `TCP_BAD_SYN` | 纯 SYN 零窗口或源端口命中 `TCP_SYN_SPOOF_SPORTS`（直接触发垃圾端口封禁）；或缺失/畸形选项、`MSS < 256`、带 SACK 数据块、缺少现代 TCP 选项（记 `+3` 异常分）。 |
| `TCP_SYN_DATA` | 无合法 TFO Cookie 却携带载荷的纯 SYN（记 `+3` 异常分）。 |
| `TCP_SYN_GLOBAL_RL` | 超过 Stage 7 全局共享纯 SYN + QUIC Initial 上限（`2,000 PPS`，位于显式 `src_ip` 白名单之后）。 |
| `TCP_SYN_IP_SOFT` / `TCP_SYN_IP_RL` | 超过 Stage 7 单 IP 握手软上限（只丢）或硬上限（丢包并封 `300s`）。 |
| `TCP_NULL_SCAN` | 全零 TCP 标志位（`0x00`）。 |
| `TCP_STEALTH_SCAN` | 隐蔽扫描标志组合（如纯 FIN、Xmas `FIN+PSH+URG`）。 |
| `TCP_BAD_FLAGS` / `TCP_BAD_CWR` | 其他非法 TCP 标志组合、异常 CWR/ECE 置位，或保留/反射 AccECN `SYN+ACK` ACE `101`/`111`（关闭 `ENABLE_OUTBOUND_BYPASS` 时此处会丢弃所有置位 `CWR` 或 `AE` 的 `SYN+ACK`）。 |
| `TCP_NO_SOCK` | Stage 7 无匹配宿主机 socket 的孤儿 TCP 包（非 ACK 孤儿或超出全局 100 PPS 预算的 ACK，记 `+2` 异常分）。 |

### `UDP` 层（Stage 6 & Fast Path）

| 原因码名称 | 含义 |
|---|---|
| `UDP_MALFORMED` | 截断 UDP 头、非法长度或携带 IPv4 选项（`ihl != 5`）。 |
| `UDP_MCAST_DST` | 组播或受限广播目的地址（默认 `UDP_JUNK_BLOCK_TIME=0` 只丢不封；放行 DHCPv4 `67->68` 广播）。 |
| `UDP_PORT0` | 源端口或目的端口为 0（默认 `UDP_JUNK_BLOCK_TIME=0` 只丢不封）。 |
| `UDP_V6_ZERO_CSUM` | IPv6 UDP 校验和为 0（RFC 2460 / 8200 禁止；默认 `UDP_JUNK_BLOCK_TIME=0` 只丢不封）。 |
| `UDP_AMP_SPORT` | 源端口命中 `UDP_AMP_SPORTS` 或 `UDP_AMP_PRIV_SPORTS`（只丢不封）。 |
| `UDP_JUNK_PORT` | 目的端口命中 `UDP_JUNK_PORTS`（默认 `UDP_JUNK_BLOCK_TIME=0` 只丢不封）。 |
| `QUIC_INVALID` | 未通过 Stage 6 `QUIC_UDP_PORTS` QUIC v1/v2 粗筛（记 `+3` 异常分）。 |
| `QUIC_GLOBAL_RL` / `QUIC_IP_SOFT` / `QUIC_IP_RL` | QUIC Initial（`>=1200 B`）触发全局或单 IP 共享握手限速。 |
| `WG_INVALID` | 未通过 Stage 6 `WG_UDP_PORTS` WireGuard 粗筛（记 `+3` 异常分）。 |
| `UDP_UNCONN_PORT` | 未连接出站 UDP 本地端口桶饱和（`24k PPS / 240 Mbps`，只丢不封）。 |
| `UDP_UNCONN_SOFT` | 未连接出站 UDP 超过 Tier 1 单流/单 IP 软上限（只丢不封）。 |
| `UDP_UNCONN_HARD` / `UDP_UNCONN_HARD_FAILED` | 未连接出站 UDP 双窗口确认超 Tier 2 硬上限封禁（或写封禁失败）。 |

### `FILTER` 层（Stage 7）

| 原因码名称 | 含义 |
|---|---|
| `FILTER_DROP` | 命中 Stage 7 动态 `action = 0` 规则丢弃（附 `[#i:N]` 分规则明细）。 |
| `FILTER_SHIELDED` | Stage 7 `block_time > 0` 规则在出站临时端口上命中带出站护盾的源（仅丢包不封禁）。 |
| `FILTER_BLOCK_FAILED` | Stage 7 DROP 规则尝试写入封禁失败（写锁忙或表满）。 |
| `PORT_SCAN` / `PORT_SCAN_FAILED` | 跨协议 `PORT_SCAN` 升级封禁（或写封禁失败，进入 250 ms 退避）。按单判决守恒口径，触发封禁的最后一包计入此处而非单规则 `FILTER_DROP`。 |
| `ABUSE_STRIKE` / `ABUSE_STRIKE_FAILED` | 综合 `map_abuse` 异常积分升级封禁（或写封禁失败，进入 250 ms 退避）。 |
| `POLICY_SWITCH` | 规则扫描中途遇到 `map_policy` 原子翻代，安全丢弃以避免混用两代规则。 |
