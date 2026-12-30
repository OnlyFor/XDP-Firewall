> [English](../configuration.md) | **简体中文**

# 配置参考

XDP Firewall 采用两层配置：

1. **编译期配置** — 修改 [`src/common/config.h`](../../src/common/config.h) 中的宏开关与常量（修改后需重新编译并重启服务）。
2. **运行期配置** — 使用 [`libconfig`](https://hyperrealm.github.io/libconfig/libconfig_manual.html) 语法的配置文件（默认 `/etc/xdpfw/xdpfw.conf`，可通过 `-c` / `--config` 指定）。完整带中文注释模板见 [`xdpfw.conf.example`](../../xdpfw.conf.example)。

## 运行期配置

### 全局主配置

| 配置项 | 类型 | 默认值 | 说明 |
| ---- | ---- | ------- | ----------- |
| `verbose` | int | `2` | 日志详细级别（`>= 0`）。设为 `5` 及以上可在启动阶段输出 LibBPF 诊断日志。 |
| `log_file` | string | `/var/log/xdpfw.log` | 日志文件路径。设为空字符串 `""` 时关闭文件日志。 |
| `interface` | string \| list | `NULL` | 单个网卡名或默认最多 6 个网卡名的有序列表。启动必需（除非通过 `-i` 覆盖）。**修改需重启**。 |
| `abuse_profile` | string | 编译预设（默认 `balanced`） | **支持热重载**。可选 `"relaxed"` / `"balanced"` / `"strict"`；省略则沿用编译默认值（CLI 写回配置时仅在显式配置过时写出）。 |
| `strict_attach` | bool | `false` | `true` 要求所有去重后的不同目标网卡索引均挂载成功，失败时回滚已挂载网卡。**修改需重启**。 |
| `pin_maps` | bool | `true` | 将 CLI 所需 BPF Map 固定到 `/sys/fs/bpf/xdpfw/`（`sock_ops` 链接独立固定）。**修改需重启**。 |
| `block_snapshot_interval` | int | `600` | 定时保存封禁快照的间隔（秒，`>= 0`，**支持热重载**）。`0` 仅关闭定时保存。 |
| `stats_rollup_interval` | int | `0` | 定时向 `/var/lib/xdpfw-state/<instance>/stats.log`（`0600`）追加纯文本 `[ROLLUP]` 增量账本的间隔（秒；`0` = 关闭，或 `>= 60`，常用 `600` 或 `3600`）。状态目录已打开时支持热重载，且在规则翻代前与优雅停服时自动刷盘（为 `0` 时 CLI 写盘省略该键）。 |
| `preserve_blocks` | int | `0` | 持久化封禁快照：`0` 关闭，`1` 仅永久封禁，`2` 全部未过期封禁及临时 `map_range_drop*` 网段（写入同目录 `ranges`；跨重启换算剩余时长依赖 `CLOCK_REALTIME`，若宿主机 RTC 易漂移建议启用 `systemd-time-wait-sync.service` 或 `chrony-wait.service`）。**修改需重启**。 |
| `block_max_entries` | int | `0` | IPv4 封禁表容量（`0`–`1048576`，`0` 使用编译内存档位）。**修改需重启**。 |
| `block6_max_entries` | int | `0` | IPv6 封禁表容量（`0`–`1048576`，`0` 使用编译内存档位）。**修改需重启**。 |
| `update_time` | int | `0` | 自动轮询配置文件变更的间隔（秒，`>= 0`；`0` 关闭轮询，仍可用 SIGHUP 重载）。 |
| `no_stats` | bool | `false` | 设为 `true` 仅关闭用户态定时统计输出，XDP 计数与事件日志不受影响。 |
| `stats_per_second` | bool | `false` | 开启后以 PPS、带宽及采样周期内自动封禁增量形式输出 `[STATS]`。 |
| `stdout_update_time` | int | `10000` | 统计输出与缓冲日志刷盘间隔（毫秒，范围 `1`–`3,600,000`）。 |
| `filters` | list | `()` | Stage 7 动态规则列表（自上而下，首条命中即停）。 |
| `ip_drop_ranges` | list | `()` | Stage 2 静态 IPv4/IPv6 CIDR 拦截列表（`ENABLE_IP_RANGE_DROP`，默认开启）。 |
| `ip_drop_ranges_file` | string | `""` | 可选外部 CIDR 文本文件路径（每行一条 IPv4/IPv6 CIDR，忽略 `#` 注释与空行），在启动、`SIGHUP` 与 `update_time` 轮询热重载时与内联 `ip_drop_ranges` 合并加载。内联与外部文件、IPv4 与 IPv6 共用单个 `MAX_IP_RANGES` 解析上限（重复条目在解析阶段同样计入额度，随后在 Map 同步阶段去重）。文件缺失、读取失败、非法/含 NUL/超长行或读取期间发生变更均会拒绝本次加载（热重载失败保留上一份生效策略）。CLI `-m 1 -s` 仅编辑内联 `ip_drop_ranges`、保留此路径且不修改外部文件（用 `xdpfw-del -m 1 -s` 删除外部条目仅改实时 Map，下次重载会恢复，需手动修改外部文件）。 |
| `auto_subnet_ban_threshold` | int | `-1` | 用户态 IPv4 `/24` 与 IPv6 `/64` 自动网段升级阈值（首次 GC 聚合达到该值后进入候选集合，实际写入前须重新确认足够数量的有效去重单 IP 封禁；出站护盾对双栈均直接否决，IPv4 入站护盾仅在 `expires > now`、`admission_id != 0` 且 `generation` 匹配当前策略时将 `/24` 确认阈值提高至 `2×`，IPv6 `/64` 不采用入站护盾翻倍，策略代次读取失败按守卫错误处理并保守否决）：`-1` = 跟随 `abuse_profile`（IPv4/IPv6：`relaxed` `24`/`8`、`balanced` `16`/`4`、`strict` `10`/`3`），`0` = 关闭，`4`–`256` = 自定义（双栈共用）。**支持热重载**；为 `-1` 时 CLI 写盘省略该键。依赖 `ENABLE_IP_RANGE_DROP`。 |
| `auto_subnet_ban_time` | int | `-1` | 自动升级写入 `map_range_drop*` 的 IPv4 `/24` 与 IPv6 `/64` 临时封禁时长（秒）：`-1` = 当前档位单 IP 阶梯封顶的 `2×`（`relaxed` `43200` [12h]、`balanced` `518400` [6天]、`strict` `1209600` [14天]；未显式设 `abuse_profile` 时自动继承编译期 `BAN_ESCALATE_MAX_HOURS`，为 `0` 时保底 `48h`），`0` = 关闭，`60`–`2592000` = 自定义。**支持热重载**；为 `-1` 时 CLI 写盘省略该键。 |
| `my_ips` | list | `()` | 本机 IPv4 地址列表，用于 Stage 0/1 ARP 与非本机目的 IP 过滤（默认开启 `ENABLE_RODATA_MY_IP` 时冻结于 `.rodata.cfg`，**修改需重启**）。 |
| `my_ip6s` | list | `()` | 本机 IPv6 地址列表，用于 Stage 1/4 NDP 与目的 IP 过滤。非空时会自动补充目标网卡上的 `fe80::` 链路本地地址（默认开启 `ENABLE_RODATA_MY_IP` 时冻结于 `.rodata.cfg`，**修改需重启**）。 |

#### 本机地址校验规则

* 规则 bank、策略选择器、受信源表、异常档位配置表、`sock_ops` 活跃标志、本机地址表、ARP/NDP 开关及 IPv4/IPv6 CIDR 拦截树（`map_range_drop*`，承载静态配置前缀、CLI 永久/临时前缀及自动升级临时前缀）均标记 `BPF_F_RDONLY_PROG`（XDP 只读，用户态在支持的场景下仍可发布更新）；独立的 `.rodata.cfg` 地址快照在重启前保持固定。
* 启动挂载前会校验每个非空 `my_ips` / `my_ip6s` 列表：带标签的辅助 IPv4 地址（如 `eth0:1`），`interface` 仍填 `"eth0"`，把该地址加入 `my_ips` 即可；VLAN 接口（如 `eth0.1`）视作独立网卡。空列表仅关闭地址归属检查。编译时关闭 `ENABLE_ARP_FILTER` 或 `ENABLE_NDP_FILTER` 会移除相应地址族的深层 ICMP 校验，并要求同步关闭对应 ICMP 限速（`ICMP_GLOBAL_MAX_PPS` / `ICMP_IP_MAX_PPS` 设为 `0`，否则 `src/common/config_check.h` 编译期报错）。
* loader 会对缺失地址打印告警，并拒绝应用零匹配的地址列表：自动发现的链路本地地址不计入该校验，而显式手填且匹配的链路本地地址计入校验且不会重复自动添加。基于 Map 的热重载沿用相同校验，失败时保留旧策略。**即使已有其他地址匹配，也务必把你的 SSH 目标地址包含在内**。
* 默认 `strict_attach = false` 允许部分目标网卡挂载成功即启动（全部缺失/失败时以退出码 `75` 退出由 systemd 重试）；开启 `strict_attach = true` 时，缺失网卡会在地址校验前直接以退出码 `75`（`EX_TEMPFAIL`）返回；若某地址族在网卡上仅有链路本地地址或尚无地址（如 DHCP/SLAAC 未就绪），返回 `75` 由 systemd 自动重试，若已有非链路本地地址却无一匹配则直接报配置错误。loader 不会自动跟踪运行期的 DHCP/SLAAC 租约变化。
* 默认拒绝策略下，请将 [`xdpfw.conf.example`](../../xdpfw.conf.example) 中的 PMTUD 示例（IPv4 `type 3, code 4`；IPv6 `type 2, code 0`）放在末尾 DROP 规则之前并替换为你的本机地址，否则配合 Stage 1 丢分片会产生 MTU 黑洞（握手成功但大包/大图卡死）。TCP/UDP 出站豁免不覆盖 ICMP 差错包。

### 规则对象（`filters`）

| 字段 | 类型 | 默认值 | 说明 |
| ---- | ---- | ------- | ----------- |
| `enabled` | bool | `true` | 是否启用本条规则。 |
| `log` | bool | `false` | 是否记录命中事件（缓存命中跳过；`block_time = 0` 的 DROP 与普通 ALLOW 每规则每秒最多抽样 1 条）。 |
| `action` | int | `1` | `0` = DROP（丢弃），`1` = ALLOW（放行）。 |
| `block_time` | int | `0` | 仅用于 DROP。封禁秒数（`0`–`16,777,215`，24 位上限约 194 天）。`0`（默认）表示不直接封禁（通用规则仍会喂给 `PORT_SCAN`）。 |
| `allow_time` | int | `0` | 仅用于 ALLOW。TCP/UDP 五元组缓存秒数（`0`–`65,535`）。`0` 关闭缓存（为 `0` 时 CLI 写盘省略该键）。 |
| `ip_pps` | int \| int64 | `NULL` | 源 IP 速率达到或超过此 PPS 时匹配。 |
| `ip_bps` | int \| int64 | `NULL` | 源 IP 速率达到或超过此 BPS 时匹配。 |
| `flow_pps` | int \| int64 | `NULL` | 单流（源 IP、源端口、目的端口、协议）速率达到或超过此 PPS 时匹配。 |
| `flow_bps` | int \| int64 | `NULL` | 单流速率达到或超过此 BPS 时匹配。 |

#### IP 匹配选项

| 字段 | 类型 | 默认值 | 说明 |
| ---- | ---- | ------- | ----------- |
| `src_ip` | string | `NULL` | 源 IPv4 地址或 CIDR（如 `10.50.0.3` 或 `10.50.0.0/24`）。 |
| `dst_ip` | string | `NULL` | 目的 IPv4 地址或 CIDR。 |
| `src_ip6` | string | `NULL` | IPv6 源地址或 CIDR，例如 `2001:db8::1` 或 `2001:db8:1::/48`（省略掩码默认 `/128`）。 |
| `dst_ip6` | string | `NULL` | IPv6 目的地址或 CIDR（省略掩码默认 `/128`）。 |
| `min_ttl` | int | `NULL` | 最小 IPv4 TTL 或 IPv6 Hop Limit（`0`–`255`；同时设置时要求 `min_ttl <= max_ttl`）。 |
| `max_ttl` | int | `NULL` | 最大 IPv4 TTL 或 IPv6 Hop Limit（`0`–`255`；同时设置时要求 `min_ttl <= max_ttl`）。 |
| `min_len` | int | `NULL` | 最小 XDP 帧长度（字节，含以太网头，`0`–`65,535`；同时设置时要求 `min_len <= max_len`）。 |
| `max_len` | int | `NULL` | 最大 XDP 帧长度（字节，含以太网头，`0`–`65,535`；同时设置时要求 `min_len <= max_len`）。 |
| `tos` | int | `NULL` | 精确匹配 8-bit IPv4 ToS 或 IPv6 Traffic Class，含 DSCP 与 ECN（`0`–`255`）。 |

#### TCP 选项

设置 `tcp_enabled = true` 启用 TCP 匹配。各标志位接受 `true`（必须置位）或 `false`（必须清零），省略则忽略。

| 字段 | 类型 | 默认值 | 说明 |
| ---- | ---- | ------- | ----------- |
| `tcp_enabled` | bool | `false` | 启用本条规则的 TCP 匹配。 |
| `tcp_sport` | int \| string | `NULL` | TCP 源端口或单个闭区间（如 `"20-22"`）。 |
| `tcp_dport` | int \| string | `NULL` | TCP 目的端口或单个闭区间（如 `"20-22"`）。 |
| `tcp_syn`、`tcp_ack`、`tcp_rst`、`tcp_psh`、`tcp_urg`、`tcp_fin`、`tcp_ece`、`tcp_cwr` | bool | `unset` | 对应 TCP 标志位的要求值。 |

#### UDP 选项

| 字段 | 类型 | 默认值 | 说明 |
| ---- | ---- | ------- | ----------- |
| `udp_enabled` | bool | `false` | 启用本条规则的 UDP 匹配。 |
| `udp_sport` | int \| string | `NULL` | UDP 源端口或单个闭区间（如 `"9000-9010"`）。 |
| `udp_dport` | int \| string | `NULL` | UDP 目的端口或单个闭区间（如 `"9000-9010"`）。 |

#### ICMP 选项

ICMPv4 与 ICMPv6 按数值共用 `icmp_type` 与 `icmp_code`（例如 `type 3` 在 IPv4 为目的不可达、在 IPv6 为超时）。开启 `ALLOW_SINGLE_IP_V4_V6` 时，请使用 `dst_ip` / `dst_ip6` 将 IPv4 与 IPv6 规则分开编写。`icmp_type`/`icmp_code` 的预过滤可达性校验受匹配地址族及对应的 `ENABLE_ARP_FILTER`（IPv4）/ `ENABLE_NDP_FILTER`（IPv6）开关约束。

| 字段 | 类型 | 默认值 | 说明 |
| ---- | ---- | ------- | ----------- |
| `icmp_enabled` | bool | `false` | 启用本条规则的 ICMP 匹配。 |
| `icmp_code` | int | `NULL` | 要匹配的 ICMP code（`0`–`255`）。 |
| `icmp_type` | int | `NULL` | 要匹配的 ICMP type（`0`–`255`）。 |

### 规则语义补充说明

* 源地址豁免要求命中不含速率条件的 ALLOW，且显式匹配报文所属地址族的源地址（IPv4 或 IPv6 前缀长度 > 0）。单栈规则默认仅匹配对应地址族。双栈规则的源、目的地址条件须在两族对称设置。
* 即使系统实际 `ip_local_port_range` 更窄，也请把整个编译期 `OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX` 留给出站流量。
* Stage 1 在白名单、出站检查与动态规则之前直接丢弃所有 IPv4 分片与 IPv6 Fragment 扩展头（含原子分片），不封禁源 IP。
* 对本机 TCP 服务，监听与关闭端口的孤儿 ACK 共享 `TCP_NO_SOCK_PASS_MAX_PPS`；关闭的服务端口先计入端口扫描检测，未匹配的出站临时端口对迟到非 SYN 回包跳过端口扫描（入站纯 TCP SYN 探测出站临时端口仍计入 `PORT_SCAN`）。
* 动态封禁成功会吊销两类 IP 护盾及 UDP 准入。设有 `block_time > 0` 的 DROP 忽略入站护盾。出站护盾仅在出站端口且未超缓存阈值时阻止该封禁。
* 规则写封禁表失败仍丢包并记为 `FILTER_BLOCK_FAILED`，抽样输出的规则日志带 `[block-failed]`。扫描和异常积分封禁失败分别使用 `PORT_SCAN_FAILED` 和 `ABUSE_STRIKE_FAILED`。
* 省略可选字段即使用默认值，未知字段或类型错误会直接触发校验失败；每条规则最多启用一种协议，使用协议子字段时必须显式启用对应协议，且 DROP 填 `allow_time` 或 ALLOW 填 `block_time`（即便为 `0`）均会被拒绝。以 `_bps` 结尾的速率字段按含报头的字节/秒计，规则速率字段省略或填 `-1` 表示未设置，填 `0` 则是有效的匹配下限。
* 有效缓存命中将跳过规则扫描：TCP 要求同代次且非零 `admission_id` 的活跃入站授权，入站 UDP 仅缓存五元组且永不签发 IP 护盾。
* 严格超过非零 `ALLOW_CACHE_MAX_*` 阈值会强制重扫，超限期间禁止重新缓存。此处仅单 IP 超限且无显式源豁免时才吊销入站护盾。
* 同一条规则内多个条件按 **AND** 组合，多条规则自上而下**首条命中即停**；上限 `MAX_FILTERS`（默认 `1,000`）包含已禁用和不可达规则（发布时自动跳过不可达规则并保留原始日志序号）。没有正值速率阈值的源 ALLOW 即使仅指定一个端口，也可能授予整个源地址信任。显式零值在 XDP 中仍设置速率条件，无法获得 Stage 7 单包豁免。若希望获得该豁免，请省略所有速率字段或将其设为 `-1`。详见[架构](architecture.md)。

### 运行配置示例

下例在 Stage 2 静态拦截 IPv4/IPv6 CIDR 网段，在 Stage 7 放行单个管理 IPv4 与管理 IPv6 `/64` 网段、丢弃发往 UDP 9000 的报文，并允许符合条件的 TCP 443 流缓存 300 秒。未匹配的报文仍经过内置检查，默认放行。

```ini
verbose = 2;
log_file = "/var/log/xdpfw.log";
interface = "ens18";
pin_maps = true;
update_time = 0;
no_stats = false;
stats_per_second = false;

ip_drop_ranges = ( "203.0.113.0/24", "2001:db8:bad::/48" );

filters = (
    { action = 1; src_ip = "198.51.100.10/32"; allow_time = 300; },
    { action = 1; src_ip6 = "2001:db8:1::/64"; allow_time = 300; },
    { action = 0; udp_enabled = true; udp_dport = 9000; block_time = 0; },
    { action = 1; tcp_enabled = true; tcp_dport = 443; allow_time = 300; }
);
```

## 常用编译期选项索引

功能开关和阈值见 [config.h](../../src/common/config.h)，构建与安装变量见 [Makefile](../../Makefile)。

| 选项 / Make 变量 | 默认值 | 作用 |
|---|---|---|
| `MEM_TIER=auto\|1g\|2g\|4g\|high` | `auto` | 按主机内存自动配置 BPF LRU 容量（`<=1.5 GiB` 自动选 tier 1 / `1g`）；跨机编译时请显式指定。 |
| `BPF_CPU=v4\|v3` | `v4` | 内核、BTF 及 Clang 21+ 的要求见 [BPF 循环选型](architecture.md#bpf-循环选型)。 |
| `USE_BPF_FOR` / `USE_NEW_LOOP` | `USE_BPF_FOR` | 规则循环实现（低于 Linux 6.4 或无 BTF 时请关闭 `USE_BPF_FOR`）。 |
| `ABUSE_PROFILE=relaxed\|balanced\|strict` | `balanced` | `xdpfw.conf` 未写 `abuse_profile` 时采用的默认异常积分档位。 |
| `OUTBOUND_PORT_MIN` / `OUTBOUND_PORT_MAX` | `42000` / `43999` | 预留出站临时端口范围（必须完整覆盖 `net.ipv4.ip_local_port_range`）。 |
| `AUTO_TUNE_SYSCTL=1\|0` | `1` | `make install` 及 `systemd` `ExecStartPre` 自动通过 `xdpfw-port-tune` 配置并持久化出站临时端口与 TCP `TIME_WAIT` 参数；传 `0` 可关闭。 |
| `ENABLE_QUIC_PREFILTER` / `QUIC_UDP_PORTS` | 开启（UDP `443`） | Stage 6 QUIC v1/v2 粗筛；若 UDP 443 复用给非 QUIC 协议请关闭或修改端口。 |
| `ENABLE_WG_PREFILTER` / `WG_UDP_PORTS` | 开启（UDP `51820`） | Stage 6 检查消息类型和长度，忽略保留字节。其他格式请调整端口或关闭检查。 |
| `ENABLE_TCP_INBOUND_SOCK_CHECK` | 开启 | 控制 TCP 孤儿与半开处理（`#define`/注释开关）。扫描跟踪仍可独立查询 TCP socket。`ENABLE_PORT_SCAN_STRIKES` 要求开启 `ENABLE_FILTERS`、`ENABLE_OUTBOUND_BYPASS` 且 `PORT_SCAN_STRIKES` 为 2–255；将 `PORT_SCAN_STRIKES` 设为 0 可移除扫描跟踪与入站 UDP 监听检查，本 TCP 守卫仍可单独开启。 |
| `ENABLE_RODATA_MY_IP` | 开启 | 将 `my_ips`/`my_ip6s` 冻结在 `.rodata.cfg`（关闭后支持热重载本机地址）。 |
| `ENABLE_IP_RANGE_DROP` | 开启 | 开启 Stage 2 IPv4/IPv6 CIDR 拦截树（`map_range_drop*`，同时承载静态 `ip_drop_ranges` 配置前缀、CLI 永久/临时前缀与自动升级临时前缀；空表内存与查表开销极低）。 |
| `ENABLE_IPV6_PREFIX64_TRACKING` | 开启 | 默认按 8 字节 IPv6 `/64` 前缀（`ipv6_track_key_t`）索引握手限速（`map_syn_rl6`）、ICMP 限速（`map_icmp_rl6`）、端口扫描（`map_port_scan6`）与异常积分/阶梯（`map_abuse6`）四张 Map，防止同 `/64` 内轮换后缀绕过，同时保持封禁（`map_block6`）、护盾（`map_allow_ip6`）与 Stage 7 速率表按 `/128` 精确匹配；注释关闭即可将这四张表回退为按 `/128`（`u128`）独立追踪。 |
| `ALLOW_CACHE_MAX_*` 与 `OUTBOUND_UDP_UNCONN_*` | 100–240 Mbps | 入站缓存与未连接出站 UDP 的软/硬带宽上限（1G 口跑高速代理可按需调高）。 |
| `ABUSE_WEIGHT_HALF_SYN` / `ABUSE_WEIGHT_EMPTY_CONN` / `ABUSE_EMPTY_CONN_MAX_ACKED` | `2` / `2` / `16` | 微调 `sock_ops` 半连接与空连/短回包断连计分。 |
| `ABUSE_STRIKE_WINDOW_SEC` | 随档位对齐（`balanced`：`60`） | 异常积分窗口秒数（合法范围 `1–4,294,967`，不允许 `0`）。 |
| `BAN_ESCALATE_MAX_LEVEL` / `BAN_ESCALATE_SHIFT` / `BAN_ESCALATE_DECAY_HOURS` / `BAN_ESCALATE_MAX_HOURS` | 随档位对齐（`balanced`：`4` / `2` / `24` / `72`） | 自动封禁阶梯递增与安静期惰性递减的编译期默认值：`MAX_LEVEL` `0–15`（`0` 关闭阶梯）、`SHIFT` `0–15`（`0` 关闭阶梯）、`DECAY_HOURS` `0–255`（`0` 禁用静默衰减）、`MAX_HOURS` `0–65535`（`0` 仅保留系统硬上限 `XDP_MAX_BLOCK_TIME = 16,777,215` 秒；上限仅约束阶梯放大后的时长，不会缩短触发器本身的基础封禁时长）；配置 `abuse_profile` 时按档位热覆盖。 |
| `ENABLE_PERCPU_LRU` | 关闭 | 按 CPU 独立计速（`BPF_F_NO_COMMON_LRU`），跨核合计可高于单个阈值，值存储随可能 CPU 数增加；单 RX 队列虚拟网卡（如 `ethtool -l` 显示单队列）通常不建议开启，否则不仅为闲置核白白预分配内存，还会将活跃核可用 LRU 容量按核数缩水。授权、封禁、扫描、异常积分与出站日志去重仍共享。 |

## 内置自动策略与默认值设计理念

### 内存档位自动选择（`MEM_TIER=auto`）

`Makefile` 读取构建机 `/proc/meminfo` 的 `MemTotal`，无法读取时回退到 `1g`。各档容量参考常见小内存 VPS 规格设定（在 1–4 GiB 主机且 `LPM_TRIE` 为空时，默认共享双栈 BPF Map 约占主机 RAM 的 3%–3.7%，实际占比随档位与主机内存变化；`map_range_drop*` 使用 `BPF_F_NO_PREALLOC`，空表近 0 KB，双栈填满至 `MAX_IP_RANGES` 时约额外增加 4–35 MiB）；实际占用还取决于启用的特性、容量覆盖值、`ENABLE_PERCPU_LRU` 及 CPU 核数。

| `MEM_TIER` | 自动匹配的主机内存 | `MAX_RL_IP` / `MAX_RL_FLOW` | `MAX_ALLOW` | `MAX_BLOCK` | `MAX_IP_RANGES` | 预估 BPF Map 内存（共享默认） |
|---|---|---|---|---|---|---|
| `1g`（`1`） | `<= 1.5 GiB`（或未知） | `16,384` | `16,384` | `65,536` | `16,384` | ~37 MiB |
| `2g`（`2`） | `> 1.5 GiB, <= 3 GiB` | `32,768` | `32,768` | `131,072` | `32,768` | ~65 MiB |
| `4g`（`3`） | `> 3 GiB, <= 6 GiB` | `65,536` | `65,535` | `262,144` | `65,536` | ~120 MiB |
| `high`（`4`） | `> 6 GiB` | `100,000` | `65,535` | `524,288` | `131,072` | ~190 MiB |

### 内置默认软/硬限速阈值与设计依据

| 子系统（`src/common/config.h`） | 默认值 | 设计依据 |
|---|---|---|
| **入站缓存软上限**（`ALLOW_CACHE_MAX_*`） | 单流：`20,000 PPS / 100 Mbps`<br>单 IP：`30,000 PPS / 200 Mbps` | 超限会踢出缓存并触发 Stage 7 规则重扫；如需真正限速丢包请配合相应的 DROP 规则，高速下载场景还需留意回传 ACK 的包速率 |
| **未连接出站 UDP**（`OUTBOUND_UDP_UNCONN_*`） | Tier 1：单流 `10k/100M`、单 IP `12k/120M`、单端口 `24k/240M`<br>Tier 2：单 IP `20k/200M`（双窗口确认，`300s` 基础封禁） | 用于约束未连接 UDP 回包；封禁确认要求在满足时间间隔的连续窗口内均出现符合条件的超限，仅跨窗口边界的单次突发不会误触发 |
| **握手限速：TCP SYN、QUIC Initial 与 WireGuard Type 1**（`TCP_SYN_*`、`QUIC_INITIAL_GLOBAL_MAX_PPS`） | 全局独立（按 IPv4/IPv6 分族隔离）：每族 TCP SYN `1,500 PPS`、UDP 握手 `500 PPS`（沿用 `QUIC_INITIAL_GLOBAL_MAX_PPS` 宏名以保持配置兼容；只要开启 `ENABLE_QUIC_PREFILTER` 或 `ENABLE_WG_PREFILTER` 任一即生效，同时开启时由 QUIC Initial 与 WG Type 1 共用 UDP 全局桶；未定义时默认沿用 `TCP_SYN_GLOBAL_MAX_PPS`，两者均可独立设 `0` 关闭）；单源共享冷 `15` / 硬 `40` / 撤盾 `200 PPS`（`300s` 基础封禁；IPv6 默认经 `ENABLE_IPV6_PREFIX64_TRACKING` 按 `/64` 统计） | 分协议且分地址族的独立全局桶可防止单一协议洪水或 IPv6 `/64` 轮换饿死 IPv4 或另一协议；单源仍共享计数拦截混合洪水，握手计数及其 `300s` 基础封禁时长独立于扫描封禁配置（开启阶梯后仍共享同一来源的自动封禁等级） |
| **ICMP / ICMPv6**（`ICMP_*`） | 全局每地址族双桶各 `200 PPS`（Echo 桶 vs Error/PMTUD 桶，IPv4/IPv6 隔离）；单 IP `20 PPS`，`ICMP_IP_BLOCK_TIME = 0` | 分地址族的全局双桶隔离 Ping/Echo 洪水（`ICMP_ECHO_RL`）与关键控制错误报文（`ICMP_ERR_RL`：v4 `type 3/11/12`、v6 `type 1–4`），避免 Ping 洪水或 IPv6 轮换饿死 IPv4 PMTUD；合法 NDP 完全豁免，单 IP 默认只丢不封防误伤 |
| **孤儿 TCP ACK 透传**（`TCP_NO_SOCK_PASS_MAX_PPS`） | 全局 `100 PPS` | 符合条件的孤儿 ACK 共享全局预算，便于内核温和响应旧连接；不符合条件或超预算的孤儿包会被丢弃，是否计分则取决于端口与源豁免 |
| **出站临时端口段**（`OUTBOUND_PORT_MIN..MAX`） | `42000–43999`（`2,000` 个端口），出站护盾 `300s` | 整个区间均应留给出站 socket（设 `OUTBOUND_BYPASS_ALLOW_IP_TIME = 0` 可关闭出站护盾）；请结合实际负载评估端口容量，辅助脚本默认开启 `tcp_tw_reuse=1` 与 `tcp_timestamps=1`，但不保证固定的复用耗时 |
| **端口扫描与异常积分预设**（`PORT_SCAN_*`、`ABUSE_PROFILE`、`BAN_ESCALATE_*`） | `3` 个不同端口 / `600s`；`balanced` `10` 分 / `60s` 基准 `1,800s`（`relaxed` `600s` ×2 封顶 `6h` / 每 `12h` 降 1 档，`balanced` ×4 封顶 `72h` / `24h`，`strict` `3,600s` ×4 封顶 `7d` / `24h`） | 扫描历史与异常积分彼此独立维护；自动封禁在复发时按阶梯递增、安静期惰性回落（Stage 7 显式规则 `block_time` 保持固定）。切向更严格档位前，建议先评估共享出口流量与存活探针是否会触发误伤 |

### 自动联动、自适应与日志输出机制

* **出站临时端口与 sysctl 自动配置（`xdpfw-port-tune`，默认开启）**：`make install` 在 `AUTO_TUNE_SYSCTL=1` 且启用 `ENABLE_OUTBOUND_BYPASS` 时，会自动从编译配置中提取 `OUTBOUND_PORT_MIN..MAX`、`OUTBOUND_TCP_TIMESTAMPS` 和 `OUTBOUND_TCP_TW_REUSE` 写入 `/usr/bin/xdpfw-port-tune`，立即生效并原子持久化到 `/etc/sysctl.d/99-xdpfw.conf`；同时 `xdpfw.service` 通过 `ExecStartPre=/usr/bin/xdpfw-port-tune` 在每次启动前兜底自检（也可随时运行 `sudo make tune-sysctl`）。如需关闭交由外部运维工具管理：可在安装时传 `make install AUTO_TUNE_SYSCTL=0`，或在 `/etc/xdpfw/port-tune.conf` 中写 `ENABLED=0`，或通过 `systemctl edit xdpfw` 添加 `Environment="XDPFW_AUTO_TUNE_SYSCTL=0"`。
* **`abuse_profile` 自动联动**：热切换 `abuse_profile` 实时更新 `map_abuse_cfg2`（显式指定时使用对应预设的完整参数，未指定时沿用编译期默认配置），并同步联动 `PORT_SCAN` 与启用封禁的 `JUNK` 基准封禁时长以及自动封禁阶梯上限与安静衰减周期（`JUNK` 联动需同时开启 `ENABLE_ABUSE_STRIKES` 且 TCP 满足 `JUNK_FILTER_BLOCK_TIME > 0` / UDP 满足 `UDP_JUNK_BLOCK_TIME > 0`（默认 `UDP_JUNK_BLOCK_TIME = 0`）；突发限速类保留独立 `300s` 基准并同样参与自动阶梯，Stage 7 显式规则 `block_time` 不参与阶梯递增）。热切换为更严格档位（阈值下调，如 `relaxed`/`balanced` → `strict`）时，loader 会先重置 `map_abuse`/`map_abuse6` 中的存量积分与冷却时间（保留 `ban_hist` 阶梯历史）再下发新阈值；若清理未完整则中止并回滚本次重载，避免已有低分来源瞬间被误封。
* **`ENABLE_SOCKOPS` 自动汇总**：只要 `ENABLE_ABUSE_HALF_SYN`、`ENABLE_ABUSE_EMPTY_CONN` 或 `ENABLE_OUTBOUND_ALLOW_IP_SHIELD` 任一开启，即会自动编译并尝试挂载 `xdpfw_sockops`（挂载失败请查看启动日志）。两项异常计分均要求对应权重大于 0 且 `ABUSE_STRIKE_THRESHOLD >= 2`（半连接计分另需 `ENABLE_TCP_INBOUND_SOCK_CHECK` 与 `ENABLE_ALLOW_CACHE`）；阈值设为 `0` 会关闭计分，设为 `1` 则无法通过编译。
* **XDP 挂载模式自动回退**：默认先试 `DRV/native`，失败自动回退 `SKB/generic` 并通过 `log_msg()` 记录真实 errno；卸载时严格按每张网卡实际记录的模式执行。
* **IPv6 `fe80::` 自动补全**：`my_ip6s` 非空且有空位时自动补入目标网卡的链路本地地址（不参与手填地址匹配校验）。
* **封禁表自适应 GC**：启动首次扫描延迟按恢复占用率分级（`<80%` 为 `60s`、`80%` 为 `5s`、`90%` 为 `1s`、`95%` 立即扫描）；运行期单轮内分批间隔为 `100ms`（常态）或 `50ms`（高压），轮间休眠在 `<80%` 时为 `60s`、`>=80%` 时为 `1s`（高压时 GC 出错退避 `5s`，空闲时仍为 `60s`，压力回落带 5% 迟滞，阈值 `75%`/`85%`/`90%`）。
* **死规则自动剪枝**：发布时自动跳过 Stage 1/4/5/6 不可达或被前序规则完全遮蔽的规则，日志与 `[STATS]` 保留原始规则编号。
* **日志样式、采样节流与自动轮转重开**：
  * `[STATS]` 按 `STATS_FILTER_TOP_N`（默认 `8`）降序内联展开 `FILTER_ALLOW[#i:N]` / `FILTER_DROP[#i:N]`，超出 `STATS_FILTER_TOP_N` 时末尾追加 `,+N` 表示省略条数（缓冲区大小编译期按比例自动派生；规则翻代自动清零非活跃 `map_filter_stats` bank 统计）。
  * 事件日志采用 64 KiB 缓冲按 `stdout_update_time` 批量刷盘，正常停服前排空最多 4,096 条残余事件；`block_time = 0` 的 DROP 与普通 ALLOW 自动按每规则每秒最多 1 条采样防刷爆。
  * 文件日志默认在写入和刷新时按 5s 间隔检查设备号及 inode 变化。请使用随附的 logrotate `create` 规则。
