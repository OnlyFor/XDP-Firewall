> [English](../operations.md) | **简体中文**

# 运维、CLI 与排障调参

本文档涵盖上线前主机检查、配置审计、**常见误伤/冲突场景调参表**、systemd/logrotate 运维、热重载与快照、`xdpfw` / `xdpfw-add` / `xdpfw-del` 命令以及 FAQ。

## 主机预检与配置审计

### 主机预检（`make check-host`）

启用出站旁路时，loader 要求 `net.ipv4.ip_local_port_range` 完全落在编译端口区间（默认 `42000–43999`）内，且默认要求 `net.ipv4.tcp_timestamps=1` 和 `net.ipv4.tcp_tw_reuse=1`。默认情况下（`AUTO_TUNE_SYSCTL=1`），`make install` 会安装并运行 `/usr/bin/xdpfw-port-tune`（同时接入 `xdpfw.service` 的 `ExecStartPre` 并支持 `sudo make tune-sysctl`），自动完成运行时调优与 `/etc/sysctl.d/99-xdpfw.conf` 持久化。请确保所有对外监听服务避开整个预留出站区间。

在目标 VPS 上用与构建相同的 `BPF_CPU` / `OUTBOUND_PORT_MIN/MAX` 参数执行 `make check-host`，它会自动检查内核版本、NAT/DNAT 冲突、监听端口重叠、出站 sysctl、`/sys/fs/bpf`（`bpffs`）、`/sys/fs/cgroup`（启用 `ENABLE_SOCKOPS` 时的 `cgroup2fs`）、`preserve_blocks = 2` 时的时钟同步服务（`systemd-time-wait-sync.service` / `chrony-wait.service`）以及 `bpftool` helper 支持情况。阻断性不匹配会返回非零退出码。

#### Makefile 预检控制变量与端口重叠运行行为

`check-xdp-env`（由 `make xdp` 和 `make check-host` 自动调用）直接复用编译展开后的 `OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX`，并支持以下控制变量：

| Make 变量 | 默认值 | 作用 |
|---|---|---|
| `SKIP_KERNEL_CHECK=1` | `0` | 跳过宿主机内核版本、BTF、NAT 及 `ss` 端口检查（跨机编译时必用）。 |
| `SKIP_NAT_CHECK=1` | `0` | 跳过 `iptables`/`ip6tables`/`nft` 的 `DNAT`/`REDIRECT`/`TPROXY` 冲突检查。 |
| `NAT_CHECK_WARN=1` | `0` | 将检测到的 `DNAT`/`REDIRECT`/`TPROXY` 规则从报错阻断降级为 `[WARNING]`。 |
| `MCPU=<arch>` | 自动探测（回退 `native`） | 指定用户态二进制的目标 CPU 架构（优先通过 `gcc` 探测本机微架构，失败回退 `native`；跨机编译到老 CPU VPS 时可设 `MCPU=x86-64-v2` 防 `SIGILL`）。 |
| `AUTO_TUNE_SYSCTL=1\|0` | `1` | 控制 `make install` 及 `xdpfw.service`（`ExecStartPre=/usr/bin/xdpfw-port-tune`）是否自动配置并持久化出站临时端口与 TCP sysctl；传 `0` 可关闭（从开启切回关闭不会自动删除之前生成的 `/etc/sysctl.d/99-xdpfw.conf`，如需恢复默认请手动删除）。 |

**端口占用检测（`ss -tulnH`）与运行时重叠差异**：
* **端口占用检测（`ss -tulnH`）**：检测通过 `ss -tulnH` 比对 `OUTBOUND_PORT_MIN..MAX`，刻意**排除了环回地址**（`127.0.0.0/8`、`::1`、`*%lo`）以及 **`UNCONN` 状态的 UDP socket**（避免把本机代理/QUIC 客户端已打开的临时出站 UDP 端口误报为冲突）。
* **TCP 监听端口落入 `OUTBOUND_PORT_MIN..MAX`**：本机出站连接可能报 `EADDRINUSE`；入站包虽仍会进 Stage 7（`LISTEN` 状态不走 `ALLOW_OUTBOUND`），但 `IS_OUTBOUND_PORT(dst_port)` 会导致该端口无法签发 `map_allow` 缓存并对非 SYN 包跳过 `PORT_SCAN`（入站纯 TCP SYN 仍会计入 `PORT_SCAN`）。
* **UDP 监听端口落入 `OUTBOUND_PORT_MIN..MAX`（风险更高）**：未 `connect()` 的 UDP 服务端（内核态为 `BPF_TCP_CLOSE`）会在 Fast Path 直接命中 **`OUTBOUND_MATCH_UDP_UNCONN`**，**绕过 Stage 7 全部规则表**（仅受 `OUTBOUND_UDP_UNCONN_*` 两级限速约束）。`make check-host` 的 `ss` 检查跳过了 `UNCONN` UDP，但 `xdpfw --audit` 会扫描 `/proc/net/udp{,6}` 中落入 `OUTBOUND_PORT_MIN..MAX` 的非环回 `TCP_CLOSE`（`0x07`）UDP socket 并报 `[WARNING]`——请务必将 WireGuard、代理入站等 UDP 监听端口移出 `OUTBOUND_PORT_MIN..MAX`。

### 配置审计（`xdpfw --audit`）

在目标机器上运行 `xdpfw --audit -c /etc/xdpfw/xdpfw.conf`，在不挂载 XDP、不改写 BPF Map 的前提下校验配置、本机网卡地址与出站 sysctl。各类检查结果按 4 个级别处理：

| 级别 | `--audit` 退出码 | 守护进程启动 / 重载 | `xdpfw-add`（模式 0） | 典型触发场景 |
|---|---|---|---|---|
| **硬错误（直接拒绝）** | 非零 | 拒绝加载（重载失败保留旧策略） | 拒绝写入与保存 | 语法/类型/未知字段错误、负数 `block_time`/`allow_time`、双栈方向不对称、非法 IP/CIDR/端口、超 `MAX_FILTERS`（守护进程启动/重载遇到 `my_ips`/`my_ip6s` 零匹配同样硬失败，仅链路本地/无地址时启动返回 `75` 重试；`--audit` 逐条报 `[WARNING]` 并返回非零） |
| **死规则（自动剪枝跳过）** | 非零（`[WARNING]` + `[INFO]`） | 发布时自动跳过、不写入 BPF 表，其余规则保留原始编号 | **直接拒绝**（防新加规则静默失效） | 被前序规则完全覆盖（shadowed）、仅匹配 Stage 1 bogon、端口全部落在 `TCP_JUNK_PORTS`/`UDP_JUNK_PORTS`/`UDP_AMP_*` 或纯 SYN `TCP_SYN_SPOOF_SPORTS`、Stage 5 必拒的 TCP flags（如 `SYN+FIN`）、`max_ttl=0` 或纯零端口 |
| **仅 `[WARNING]`** | 非零 | 放行加载（记录告警） | 放行（记录告警） | Stage 7 `filters` 为空或全部禁用（默认放行）、端口与 `JUNK_PORTS` 部分重叠、`my_ips`/`my_ip6s` 部分地址缺失、`dst_ip` 不在本机地址中、ICMP 写 `allow_time > 0`、`ALLOW` 限速高于 `ALLOW_CACHE_MAX_*`、末尾 `block_time > 0` 缺少 `42000-43999` UDP 兜底或缺少 ICMP ALLOW、宿主机 TCP `LISTEN` 或未连接 UDP 端口落入 `OUTBOUND_PORT_MIN..MAX` |
| **仅 `[INFO]`** | `0` | 放行加载（出站 sysctl 不合规会在守护进程启动时硬失败） | 放行（不检查出站 sysctl） | 通用 `DROP` 设 `0 < block_time < PORT_SCAN` 封禁时长（建议改为 `block_time = 0`）、末尾 `block_time > 0` 缺少可选 `42000-43999` TCP 兜底、仅有选择性 `ALLOW` 而无末尾全量 `DROP`（默认放行提示）、全部启用规则均被剪枝为死规则的默认放行汇总提示（与每条死规则的 `[WARNING]` 配对）、`QUIC_UDP_PORTS` 同时放行缓存 TCP/UDP 的 HTTP/3 竞速提示、`WG_UDP_PORTS` 在启用 `ENABLE_WG_PREFILTER` 时的 UDP ALLOW 提示、兜底 DROP 前存在全类型/全 code ICMPv4/ICMPv6 ALLOW 提示、已检测到出站 UDP 兜底确认、宿主机出站 sysctl 不可读或尚未达标（启动时由 `xdpfw-port-tune` 自动校准；落在编译区间内的更窄合法 `ip_local_port_range` 启动时仅告警）、`ENABLE_SOCKOPS` 下 `/sys/fs/cgroup` 非 `cgroup2fs` 或内核不支持 `BPF_PROG_TYPE_SOCK_OPS` 的降级提示（`--audit` 仅在 root 权限下探测 `BPF_PROG_TYPE_SOCK_OPS`）、`xdp_prog.o` 尚未可读提示（需先 `make install`） |

## 常见误伤 / 冲突场景与调参表

排查 Web、代理、VPN 或容器业务卡顿/断流时，可直接对照下表定位：

| 现象 / 场景 | 根因 | 建议调整方式 |
|---|---|---|
| **UDP 443 / 51820 代理/VPN 被封**（443 非 QUIC，或 51820 跑 AmneziaWG/其他 UDP） | Stage 6 `ENABLE_QUIC_PREFILTER` / `ENABLE_WG_PREFILTER` 早于白名单执行，将不合规 UDP 按 `+3` 畸形计分（`QUIC_INVALID` / `WG_INVALID`） | 在 `src/common/config.h` 中注释 `ENABLE_QUIC_PREFILTER` / `ENABLE_WG_PREFILTER` 或修改 `QUIC_UDP_PORTS` / `WG_UDP_PORTS` 后重编 |
| **1G 口高速出站 QUIC / 代理 UDP 下载回包锯齿卡顿或误封上游 CDN** | 未连接出站 UDP（`[unconn]`）回程流量触发默认 Tier 1（100/120 Mbps `UDP_UNCONN_SOFT`）或 Tier 2（200 Mbps `UDP_UNCONN_HARD`） | 在 `src/common/config.h` 按实际带宽调高 `OUTBOUND_UDP_UNCONN_MAX_*_BPS`，或将 `OUTBOUND_UDP_UNCONN_BLOCK_TIME` 设为 `0` |
| **高速上传（高 BPS）或高速下载回传密集 ACK（高 PPS）掉出 `ALLOW_CACHE`** | 入站单流 > `20,000` PPS / `100 Mbps` 或单 IP > `30,000` PPS / `200 Mbps` 超过 `ALLOW_CACHE_MAX_*`（1 Gbps 客户端下载即便入站 BPS 很低，密集回传的纯 ACK 也可达 20k–40k PPS），触发踢出缓存并撤销入站护盾 | 调高 `ALLOW_CACHE_MAX_FLOW_*` / `ALLOW_CACHE_MAX_IP_*`（保持 `<=` 自定义 Stage 7 限速规则，并为下载 ACK 留足 PPS 余量） |
| **Docker bridge / DNAT / TPROXY 转发端口不通或误封** | XDP 早于 `PREROUTING`，宿主机 `bpf_skc_lookup_tcp` 查不到容器 socket（`CLOSED_PORT` / `PORT_SCAN`），且非 host 容器/自定义源端口在 `42000-43999` 外主动出站会命中 Stage 5 `TCP_SYNACK_REFLECT`（白名单无法豁免） | 改用 `host` 网络，或同时关闭 `ENABLE_TCP_INBOUND_SOCK_CHECK` 与 `PORT_SCAN_STRIKES = 0`（并同步容器内 `ip_local_port_range` 为 `42000-43999`） |
| **大包 UDP / 隧道传输极卡，小包正常** | Stage 1 丢弃所有 IP 分片（`L3_FRAG`），或末尾规则拦截了 PMTUD ICMP | 在末尾 DROP 前放行 PMTUD（IPv4 `type 3 code 4` / IPv6 `type 2`），并将隧道 MTU 调小（如 `1280`–`1400`） |
| **HTTP/3 竞速或外部 TCP 存活探针触发 `[ABUSE]`** | 放弃的 TCP SYN（`HALF_SYN`）或 0 字节/短回包关闭（`EMPTY_CONN`）累计达阈值 | 将探针 IP 放入靠前的显式 `src_ip` ALLOW 规则；切到 `abuse_profile = "relaxed"`；或调低 `ABUSE_WEIGHT_HALF_SYN` / `ABUSE_WEIGHT_EMPTY_CONN` / `ABUSE_EMPTY_CONN_MAX_ACKED` |
| **出站迟到回包触发末尾默认拒绝误封** | 末尾默认拒绝设了 `block_time > 0` 且前面缺少 `42000-43999` 非封禁兜底 | 将末尾默认拒绝改为 `block_time = 0`（扫描器仍会自动升级 `PORT_SCAN` 长封禁），并在其前加上 `42000-43999` 非封禁规则隔离日志 |
| **IPsec (ESP/AH)、GRE、SCTP 或 802.1Q VLAN 被丢弃** | Stage 3 仅放行直连 TCP、UDP 和同族 ICMP（`L3_PROTO`） | 超出宿主机 TCP/UDP/ICMP 防护定位（注：WireGuard 走纯 UDP，完全不受影响） |
| **代理出口 / 爬虫 / Webhook 主机不希望给主动出站对端授信** | 默认 `OUTBOUND_BYPASS_ALLOW_IP_TIME = 300` 会给主动出站对端授予 300s `outbound_expires` 护盾（放宽 SYN 冷启动软限并豁免 `HALF_SYN`/孤儿计分） | 在 `src/common/config.h` 中将 `OUTBOUND_BYPASS_ALLOW_IP_TIME` 设为 `0` 并重编，开启“纯出站旁路、不授予 IP 护盾”模式 |
| **内网 / 云 VPC / CGNAT 来源只丢包不自动封禁** | `is_non_blockable_src4/6` 刻意排除 RFC1918（`10/8`、`172.16/12`、`192.168/16`）、CGNAT（`100.64/10`）、链路本地、ULA（`fc00::/7`）与本机地址免入 `map_block*`，防止内网或云元数据地址被误封锁死 | 属于有意护栏；相关报文仍会被前置过滤与 Stage 7 规则正常丢弃（如需拦截特定内网源，请使用显式 `DROP` 规则或 `ip_drop_ranges`） |

## 升级、systemd 与日志轮转

### 升级注意事项

升级时请同时重新编译并安装 `xdpfw`、`xdpfw-add`、`xdpfw-del` 与 `xdp_prog.o`，再重启服务（CLI 打开 pinned map 时会严格校验 ABI 大小）。

`make install` 会保留已存在的 `/etc/systemd/system/xdpfw.service` 和 `/etc/logrotate.d/xdpfw`，若与仓库 [`other/xdpfw.service`](../../other/xdpfw.service) 或 [`other/xdpfw.logrotate`](../../other/xdpfw.logrotate) 不一致会打印 `[WARNING]`（可传 `sudo make install FORCE_UNIT=1` 显式覆盖 unit）。更新 unit 后请在重启服务前执行 `systemctl daemon-reload`。

* **崩溃兜底**：unit 使用 `RuntimeDirectory=xdpfw` 与 `ExecStopPost=/usr/bin/xdpfw --cleanup-service`，仅在异常崩溃或卸载不完整时校验程序及其私有统计 map（`stats_id`）后再经 libxdp 精确清理。
* **`sock_ops` 链接固定**：挂载成功后 `xdpfw_sockops` 固定在 `/sys/fs/bpf/xdpfw/sockops_link_<stats_map_id>`（不受 `pin_maps` 控制）。启动后可通过 `systemctl status xdpfw` 检查是否存在 `sock_ops disabled`，并通过 `journalctl -u xdpfw -b` 排查启动告警。
* **启动通知与重试**：unit 使用 `Type=notify`（等待 `READY=1`），异常退出及退出码 `75`（等待地址/网卡就绪）均按 `RestartSec=5s` 重试（120 秒内最多 15 次），并设 `OOMScoreAdjust=-500` 与 `TimeoutStopSec=30s`。
* **日志与轮转**：unit 默认 `StandardOutput=null`、`StandardError=journal`（若想用 `journalctl -u xdpfw` 查看事件与 `[STATS]`，请改为 `StandardOutput=journal` 并设 `log_file = "";`）。自带的 [`other/xdpfw.logrotate`](../../other/xdpfw.logrotate) 仅轮转 `/var/log/xdpfw.log` 并默认使用 `create 0640 root root`，由 daemon 自动检测 inode 变化并重开日志文件（仅在重定向 stdout 写日志时才需要 `copytruncate`）。若启用了 `stats_rollup_interval`，`/var/lib/xdpfw-state/<instance>/stats.log` 每次刷盘按 `O_APPEND` 打开后立即关闭，可按需独立归档或轮转。

### 热重载与封禁快照

* **`systemctl reload xdpfw`** 异步发送 SIGHUP。修改 `interface`、`strict_attach`、`pin_maps`、`preserve_blocks`、`block_max_entries`、`block6_max_entries`、冻结的 `my_ips`/`my_ip6s`，或在启动时未打开状态目录（启动时 `preserve_blocks = 0` 且 `stats_rollup_interval = 0`）的情况下将 `stats_rollup_interval` 从 `0` 开启，均需要重启服务（`systemctl status xdpfw` 会给出提示）。
* **封禁 GC**：IPv4 与 IPv6 封禁使用独立 LRU Map。过期封禁立即停止匹配；loader 分批回收过期条目，并在占用率达到 80% / 90% / 95% 时自动加快 GC 节奏。
* **封禁快照（`preserve_blocks`）**：`0` 关闭、`1` 仅永久、`2` 全部未过期。保存在 `/var/lib/xdpfw-state/<instance>/blocks`（0600），按规范化配置路径与排序后的网卡名列表区分实例。同一次开机重启保留精确单调时钟期限；跨重启扣除流逝墙钟时间（若 RTC 回拨则跳过临时封禁）。从旧版仅按路径分目录的快照升级时，可离线执行 `sudo xdpfw --migrate-blocks -c /etc/xdpfw/xdpfw.conf`。
* **双 bank 原子换代**：写入方先填充非活跃 bank，规则表实际变更时清空新 bank 的 `map_filter_stats` 统计，待全部写入成功后再原子切换 `map_policy` 翻代，使旧缓存与入站护盾失效，同时保留出站护盾、活跃封禁、速率计数、扫描记录与异常积分；仅改日志/统计等无关配置时保留全部缓存。
* **写入串行化**：loader 与 CLI 写入进程通过 `/run/xdpfw.lock` 串行化修改；成功重载会用配置文件中的规则覆盖 `--ephemeral` 模式 0 的临时 CLI 修改。

### 控制面安全与崩溃自愈设计

* **基于 `INVOCATION_ID` + `stats_id` 的精准实例归属**：挂载 XDP **前**即在 root 独占的 `/run/xdpfw/$INVOCATION_ID` 记录本次独有的 `stats_id`、全部 pinned map ID 与解析后的目标网卡索引（挂载完成后再以实际挂载索引刷新）。即使进程被 `SIGKILL`/OOM 强杀，`ExecStopPost=/usr/bin/xdpfw --cleanup-service` 也会通过 `bpf_obj_get_info_by_fd()` 精确比对内核对象 ID，**只清理属于本次崩溃实例的 XDP 程序、pinned map 与 `sockops_link_*`**，绝不误拆同机其他 XDP 程序或新启动实例。
* **CLI 先撤后发 `map_policy`、ABI 校验与两阶段原子落盘**：`pin_maps_for_cli()` 正向发布时**最后** pin `map_policy`、反向清理时**最先**撤下 `map_policy`，杜绝 CLI 读到“新 selector 配旧表”；CLI 打开所有 pinned map 时均校验 `type / key_size / value_size`（并对 `map_filters`、`map_policy`、`map_filter_stats` 额外校验 `max_entries`）防止跨版本写坏内核态；所有写入进程共享 `/run/xdpfw.lock` 全局文件锁，CLI `--save` 先将同目录 `mkstemp` 临时文件写完（`fchown`/`fchmod` 保留属主与权限）并 `fsync`，确认磁盘可写后再更新在线 pinned map，最后原子 `rename`（保留符号链接）并 `fsync` 目录，确保磁盘满或无权限时完全不动内核态且绝不截断在线配置。
* **封禁快照的双时钟换算（`CLOCK_MONOTONIC` ↔ `CLOCK_REALTIME`）**：内核态过期时间使用单调时钟（免疫 NTP 时间跳变）；落盘快照时在文件首行写入单个 `# xdpfw-blocks-v2 <boot_id> <mono> <wall>` 锚点头，每条记录仍保存原始 `CLOCK_MONOTONIC` 截止时间，跨重启恢复时按 `CLOCK_REALTIME` 流逝时间重算期限（若检测到时钟回拨或期限早于锚点则自动跳过可疑临时封禁并告警，永久封禁不受影响）。

## `xdpfw` 命令行参数

| 参数 | 默认值 | 说明 |
| ---- | ------- | ----------- |
| `-c, --config` | `/etc/xdpfw/xdpfw.conf` | 指定配置文件路径。 |
| `-o, --offload` | 无 | 优先尝试硬件卸载模式。 |
| `-s, --skb` | 无 | 强制使用 SKB/generic 模式。 |
| `-t, --time` | 无 | 运行指定秒数后退出。 |
| `-l, --list` | 无 | 打印磁盘配置（含 CLI 覆盖值）。 |
| `-a, --audit` | 无 | 审计配置与本机地址（存在告警/错误返回非零）。 |
| `--migrate-blocks` | 无 | 离线迁移旧版封禁快照目录并退出。 |
| `--cleanup-service` | 无 | 供 systemd `ExecStopPost` 单独调用的崩溃清理模式（须 `argc == 2`），仅清理当前崩溃 `INVOCATION_ID` 实例。 |
| `-h, --help` | 无 | 打印帮助信息。 |

配置覆盖参数：`-v/--verbose <>=0>`、`--log-file <path>`、`-i/--interface <if>`、`-p/--pin-maps <0|1>`、`-u/--update-time <>=0>`、`-n/--no-stats <0|1>`、`--stats-ps <0|1>`、`--stdout-ut <1..3600000>`。互斥限制：`--skb` 与 `--offload`、`--audit` 与 `--list`/`--migrate-blocks`、`--migrate-blocks` 与 `-i`/`-l` 均不可混用。

## `xdpfw-add` 与 `xdpfw-del` 管理工具

开启 `pin_maps = true` 时，`xdpfw-add` 与 `xdpfw-del` 可在不重启 `xdpfw` 的情况下在线增删规则、静态 IPv4 CIDR、单 IP 封禁、手动 GC 与驱逐缓存：

* **手动封禁（`xdpfw-add -m 2`）**：写入封禁、吊销 UDP 准入与 IP 护盾，并清理该 IP 的历史异常/扫描/未连接 UDP 计分。
* **手动解封（`xdpfw-del -m 2`）**：先吊销授权并重置历史计分，再删除封禁条目。

### 通用参数

| 参数 | 示例 | 说明 |
| ---- | ------- | ----------- |
| `-c, --cfg` | `-c ./local/conf` | 指定配置文件（适用于模式 0 与带 `-s` 的网段保存；默认 `/etc/xdpfw/xdpfw.conf`）。 |
| `-s, --save` | `-s` | 将修改保存到配置文件（模式 0 默认开启；模式 1 可选）。 |
| `--ephemeral` | `--ephemeral` | 模式 0 仅更新实时规则不落盘（下次重载或模式 0 操作会覆盖）。 |
| `-m, --mode` | `-m 2` | `0` = 动态规则、`1` = 静态 IPv4 CIDR、`2` = 单 IP 封禁；`xdpfw-del` 额外支持 `3` = 手动 GC、`4` = 驱逐指定 IP 的护盾与缓存流。 |
| `-i, --idx` | `-i 3` | 1-based 规则下标（`xdpfw-add -i` 整条替换且需传 `--action`；`xdpfw-del -i` 删除）。 |
| `-d, --ip` | `-d 192.168.1.0/24` | 模式 1/2/4 的目标 IP 或 CIDR。 |
| `-v, --v6` | `-v` | 模式 2 或 `xdpfw-del` 模式 4 使用 IPv6。 |
| `-p, --prefix-stats` | `-p` | 仅用于 `xdpfw-del -m 3`：按活跃单 IP 封禁数统计前 10 个 IPv4 `/24` 网段密度（`active / 256`）。 |
| `-h, --help` | `-h` | 打印帮助信息。 |

### `xdpfw-add` 规则与封禁选项

模式 0 默认追加到规则末尾（使用 `--insert-before N` 可插在已有规则之前；`--insert-before` 仅支持模式 0 且与 `-i` 互斥）。模式 0 必须提供至少一个匹配条件或显式传 `--match-all`（两者皆无或同时传入均会报错）；用 `-i` 替换时必须显式传 `--action`。写入 Map 或保存配置前会直接拒绝不可达的已启用规则。

```bash
# 在第 1 条规则前插入一条不直接封禁的 TCP 8080 丢弃规则
sudo xdpfw-add --insert-before 1 --tcp 1 --tdport 8080 --action 0 --block-time 0

# 手动封禁单个 IPv4 1 小时（省略 -e 或传 0 为永久封禁）
sudo xdpfw-add -m 2 -d 198.51.100.10 -e 3600

# 解封单个 IPv4 并重置其历史计分
sudo xdpfw-del -m 2 -d 198.51.100.10
```

#### `xdpfw-add` 规则与封禁专用参数

| 参数 | 说明 |
|---|---|
| `-e, --expires` | 模式 2 封禁秒数（`0` 或省略为永久封禁）。 |
| `--match-all` | 模式 0 显式创建无匹配条件的兜底规则。 |
| `--insert-before` | 在指定 1-based 规则序号前插入（模式 0，与 `-i` 冲突）。 |
| `--enabled`, `--action`, `--log`, `--block-time`, `--allow-time` | 规则控制字段。 |
| `--sip`, `--dip`, `--sip6`, `--dip6`, `--min-ttl`, `--max-ttl`, `--min-len`, `--max-len`, `--tos` | IP 匹配条件。 |
| `--ip-pps`, `--ip-bps`, `--flow-pps`, `--flow-bps` | 速率匹配条件。 |
| `--tcp`, `--tsport`, `--tdport`, `--urg`, `--ack`, `--rst`, `--psh`, `--syn`, `--fin`, `--ece`, `--cwr` | TCP 匹配条件。 |
| `--udp`, `--usport`, `--udport`, `--icmp`, `--code`, `--type` | UDP 与 ICMP 匹配条件。 |

### 静态 IPv4 源网段拦截（模式 1）

需在 `src/common/config.h` 中开启 `#define ENABLE_IP_RANGE_DROP`。Stage 2 会在白名单、缓存、护盾和出站豁免**之前**检查 `map_range_drop`——**切勿加入你的管理 IP 或 `0.0.0.0/0`**。

```bash
sudo xdpfw-add -m 1 -d 203.0.113.0/24 -s
sudo xdpfw-del -m 1 -d 203.0.113.0/24 -s
```

主机位会自动掩码清零（`192.0.2.42/24` → `192.0.2.0/24`）。静态网段无过期时间，不受 GC 或 `preserve_blocks` 快照管理。

### 手动 GC 与 IPv4 `/24` 前缀统计（`xdpfw-del -m 3`）

```bash
sudo xdpfw-del -m 3
sudo xdpfw-del -m 3 --prefix-stats
```

对已固定的封禁、护盾与流缓存 Map 执行 GC。`-p` / `--prefix-stats` 按活跃单 IP 封禁数统计最多前 10 个 IPv4 `/24` 网段并输出密度（`active / 256`）。

## 常见问题（FAQ）

### 动态链接运行报 `libxdp.so.1: cannot open shared object file`
使用 `LIBXDP_STATIC=0`（`--no-static`）构建时，请安装系统 `libxdp` / `libbpf` 包，或运行 `make libxdp && sudo make libxdp_install && sudo ldconfig`。

### 编译报错 `A call to built-in function '__stack_chk_fail' is not supported`
工具链默认开启了栈保护 hardening，编译 LibBPF 和本项目时传入 `-fno-stack-protector` 即可（见上游 issue [#38](https://github.com/gamemann/XDP-Firewall/issues/38)）。

### XDP 能联动下游防火墙或应用层拒连（NGINX 444、Fail2Ban、`iptables`/`nftables`/`ufw`/WAF 等）吗？
可以——XDP 无需解密应用层载荷，两套互补的 `sock_ops` 机制就能把**任意**本地防火墙、反代、WAF 或 IPS 触发的持续拒连自动提权到 Stage 2 XDP 封禁：

* **应用层直接断连 / 极短回包（`ENABLE_ABUSE_EMPTY_CONN`，由 `src/common/config.h` 中 `ABUSE_WEIGHT_EMPTY_CONN > 0` 派生）**：任何反代、WAF 或服务只要在被动 TCP 连接上以“0 字节请求或服务端已确认回复 `<= 16` 字节”结束连接（例如 NGINX `return 444` 为 0 字节、TLS Alert 拒握如 `ssl_reject_handshake` 仅 7 字节，而正常 HTTP/TLS/SSH/SMTP 首包回复均在 `20–100+` 字节以上；详见 [架构文档](architecture.md#sock_ops-回调机制)），就会被 `sock_ops` `BPF_TCP_CLOSE` 计 `+2` 分（2s 冷却）。达阈值时撤销入站盾与 UDP 准入。后续报文到达[阶段 7.5A](packet_flow.md) 且积分仍达阈值时才尝试封禁，成功新增或延长封禁后才尝试写 `[ABUSE]` 日志。
* **宿主机防火墙 / IPS `DROP` 或 `REJECT`（`ENABLE_ABUSE_HALF_SYN`，由 `src/common/config.h` 中 `ABUSE_WEIGHT_HALF_SYN > 0` 派生）**：XDP 在 Netfilter `INPUT` 之前执行，由 `iptables`/`nftables`/`ipset`/`ufw`/`firewalld` 或 Fail2Ban 下发的拦截规则只要在握手前丢弃或拒绝发往 `allow_time > 0` 监听端口的纯 SYN，就会导致 `BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB` 永不退还 XDP 侧的 `+2` `HALF_SYN` 半连接分（3s 冷却）——对方重试几次后即自动提权到 Stage 2 XDP 封禁，把后续丢包直接卸载到网卡驱动层。（前提是对应 ALLOW 规则开启了 `allow_time > 0` 且未命中显式 `src_ip` 白名单；Fail2Ban/CrowdSec 亦可直接调用 `xdpfw-add -m 2` 实现首包即封。）

### 防火墙会跟踪连接状态吗？
出站旁路与入站校验会直接查询宿主机内核 socket（`bpf_skc_lookup_tcp` / `bpf_sk_lookup_udp`），并用 BPF Map 维护带过期时间的缓存、护盾、封禁与速率窗口；但不对转发/DNAT 流量重建连接状态。
