> [English](../operations.md) | **简体中文**

# 运维、CLI 与排障调参

本文档涵盖上线前主机检查、配置审计、**常见误伤/冲突场景调参表**、systemd/logrotate 运维、热重载与快照、`xdpfw` / `xdpfw-add` / `xdpfw-del` 命令以及 FAQ。

## 主机预检与配置审计

### 主机预检（`make check-host`）

启用出站旁路时，loader 要求 `net.ipv4.ip_local_port_range` 完全落在编译端口区间（默认 `42000–43999`）内，且默认要求 `net.ipv4.tcp_timestamps=1` 和 `net.ipv4.tcp_tw_reuse=1`。默认情况下（`AUTO_TUNE_SYSCTL=1`），`make install` 会安装并运行 `/usr/bin/xdpfw-port-tune`（直接复用 `make` 阶段生成的脚本，若向 `make install` 显式传入 `OUTBOUND_PORT_MIN/MAX` 则按新参数重生成；同时接入 `xdpfw.service` 的 `ExecStartPre` 并支持 `sudo make tune-sysctl`），自动完成运行时调优与 `/etc/sysctl.d/99-xdpfw.conf` 持久化。请确保所有对外监听服务避开整个预留出站区间。

在目标 VPS 上用与构建相同的 `BPF_CPU` / `OUTBOUND_PORT_MIN/MAX` 参数执行 `make check-host`，它会自动检查内核版本、NAT/DNAT 冲突、监听端口重叠、出站 sysctl、`/sys/fs/bpf`（`bpffs`）、`/sys/fs/cgroup`（启用 `ENABLE_SOCKOPS` 时的 `cgroup2fs`）、`preserve_blocks = 2` 时的时钟同步服务（`systemd-time-wait-sync.service` / `chrony-wait.service`）以及 `bpftool` helper 支持情况。阻断性不匹配会返回非零退出码。

#### Makefile 预检控制变量与端口重叠运行行为

`check-xdp-env`（由 `make xdp` 和 `make check-host` 自动调用）直接复用编译展开后的 `OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX`，并支持以下控制变量：

| Make 变量 | 默认值 | 作用 |
|---|---|---|
| `SKIP_KERNEL_CHECK=1` | `0` | 跳过宿主机内核版本、BTF、NAT 及 `ss` 端口检查（跨机编译时可用）。 |
| `SKIP_NAT_CHECK=1` | `0` | 跳过 `iptables`/`ip6tables`/`nft` 的 `DNAT`/`REDIRECT`/`TPROXY` 冲突检查。 |
| `NAT_CHECK_WARN=1` | `0` | 将检测到的 `DNAT`/`REDIRECT`/`TPROXY` 规则从报错阻断降级为 `[WARNING]`。 |
| `MCPU=<arch>` | 自动探测（回退 `native`） | 指定用户态二进制的目标 CPU 架构（优先通过 `gcc` 探测本机微架构，失败回退 `native`；跨机编译到老 CPU VPS 时可设 `MCPU=x86-64-v2` 防 `SIGILL`）。 |
| `AUTO_TUNE_SYSCTL=1\|0` | `1` | 控制 `make install` 及 `xdpfw.service`（`ExecStartPre=/usr/bin/xdpfw-port-tune`）是否自动配置并持久化出站临时端口与 TCP sysctl；传 `0` 可关闭（从开启切回关闭不会自动删除之前生成的 `/etc/sysctl.d/99-xdpfw.conf`，如需恢复默认请手动删除）。 |

**端口占用检测（`ss -tulnH`）与运行时重叠差异**：
* 检测通过 `ss -tulnH` 比对 `OUTBOUND_PORT_MIN..MAX`，刻意**排除了环回地址**（`127.0.0.0/8`、`::1`、`*%lo`）以及 **`UNCONN` 状态的 UDP socket**（避免把本机代理/QUIC 客户端已打开的临时出站 UDP 端口误报为冲突）。
* **TCP 监听端口落入 `OUTBOUND_PORT_MIN..MAX`** — 本机出站可能出现 `EADDRINUSE`。`LISTEN` 不匹配 `ALLOW_OUTBOUND`。普通 Stage 7 守卫将该端口按无监听处理，不签发缓存，仅纯 SYN 可在此路径计入 `PORT_SCAN`。显式源 ALLOW 会提前跳过这些守卫。
* **UDP 监听端口落入 `OUTBOUND_PORT_MIN..MAX`** — 未连接 socket（`BPF_TCP_CLOSE`）可命中 `OUTBOUND_MATCH_UDP_UNCONN`。限额内跳过规则，端口超限直接丢弃。单源或单流超限时延迟至 Stage 7.2，仅检查显式源 ALLOW 豁免。`ss` 检查跳过 `UNCONN`，而 `xdpfw --audit` 会对 `/proc/net/udp{,6}` 中落入该区间的非环回未连接 UDP 绑定输出汇总 `[INFO]` 提示（因为临时出站 UDP 客户端具有相同状态）。请将公网 UDP 监听端口移出该区间。
* **加固建议**：面向公网的高对抗主机建议在编译时自定义 `OUTBOUND_PORT_MIN..MAX`（例如在 `32768–60999` 内自选 2,000 个端口区间：`make OUTBOUND_PORT_MIN=... OUTBOUND_PORT_MAX=...`），避免直接使用公开默认值 `42000–43999`，降低白盒定位本机临时出站 UDP 端口的风险。

### 配置审计（`xdpfw --audit`）

在目标主机运行 `xdpfw --audit -c /etc/xdpfw/xdpfw.conf`，检查配置、接口地址及出站 sysctl，不挂载 XDP 或修改 Map。`Loader build` 行显示加载器的规则循环、计速模式、IPv6、缓存、出站旁路、内存档位及可能 CPU 数。`rates=per-cpu` 时各 CPU 独立计速，逐 CPU 值的存储量随 `possible_cpus` 增长。`source trust candidate` 按规则序号和配置源地址提示可能跨端口生效的信任，最终仍受前缀优先级影响。零值速率字段会另作说明。这些 `[INFO]` 消息不改变审计退出码。

| 级别 | `--audit` 退出码 | 守护进程启动 / 重载 | `xdpfw-add`（模式 0） | 典型触发场景 |
|---|---|---|---|---|
| **硬错误（直接拒绝）** | 非零 | 拒绝加载（重载失败保留旧策略） | 拒绝写入与保存 | 语法/类型/未知字段错误、负数 `block_time`/`allow_time`、双栈方向不对称、非法 IP/CIDR/端口、超 `MAX_FILTERS`（守护进程启动/重载遇到 `my_ips`/`my_ip6s` 零匹配同样硬失败，仅链路本地/无地址时启动返回 `75` 重试；`--audit` 逐条报 `[WARNING]` 并返回非零） |
| **死规则（自动剪枝跳过）** | 非零（`[WARNING]` + `[INFO]`） | 发布时自动跳过、不写入 BPF 表，其余规则保留原始编号 | **直接拒绝**（本次新增或编辑的规则自身不可达时拒绝） | 被前序规则完全覆盖（按地址族独立判断，支持多条前序规则分别遮蔽不同地址族）、仅匹配 Stage 1 非法/bogon 地址或已由 Stage 1 消费的 ICMPv6 NDP `134–136`（开启 `ENABLE_NDP_FILTER` 时）、Stage 4 拒绝的 ICMP `type`/`code` 组合（双栈规则只要任一地址族可达即保留，同步受信源时按族跳过不可达分支）、端口全部落在 `TCP_JUNK_PORTS`/`UDP_JUNK_PORTS`/`UDP_AMP_*` 或纯 SYN `TCP_SYN_SPOOF_SPORTS`、Stage 5 必拒的 TCP flags（如 `SYN+FIN`）、`max_ttl=0`、低于最小合法帧长的 `max_len` 或纯零端口 |
| **仅 `[WARNING]`** | 非零 | 放行加载（记录告警） | 放行（记录告警） | Stage 7 `filters` 为空或全部禁用（默认放行）、Stage 2 `ip_drop_ranges` 含 `/0` 全量网段、覆盖本机 `my_ips`/`my_ip6s` 或与启用中的 Stage 7 `ALLOW` `src_ip`/`src_ip6` 按最终可达地址族重叠（`xdpfw-add -m 1` 始终检查 `/0`，使用 `--save` 加载配置时才同时检查配置中的本机地址与 `ALLOW` 来源）、端口与 `JUNK_PORTS` 部分重叠、`my_ips`/`my_ip6s` 部分地址缺失、`dst_ip` 不在本机地址中、ICMP 写 `allow_time > 0`、无地址限制的 ICMP 数字类型在双栈两族均可达时的跨族歧义告警、可缓存 `ALLOW` 的速率阈值高于 `ALLOW_CACHE_MAX_*` 或按协议与可达地址族判断速率 DROP 与缓存 ALLOW 存在潜在冲突（未完整计算端口与 CIDR 交集）、末尾 `block_time > 0` 缺少 `42000-43999` UDP 兜底、兜底 DROP（不要求 `block_time > 0`）缺少 ICMP ALLOW、宿主机 TCP `LISTEN` 端口落入 `OUTBOUND_PORT_MIN..MAX` |
| **仅 `[INFO]`** | `0` | 放行加载（出站 sysctl 不合规会在守护进程启动时硬失败） | 放行（不检查出站 sysctl） | 通用 `DROP` 设 `0 < block_time < PORT_SCAN` 封禁时长（建议改为 `block_time = 0`）、末尾 `block_time > 0` 缺少可选 `42000-43999` TCP 兜底（TCP flags 须全部为通配状态才认定为完整兜底）、仅有选择性 `ALLOW` 而无末尾全量 `DROP`（默认放行提示；按地址族累计全部已知本机目的地址覆盖情况，支持多条无条件规则分别完成覆盖）、按可达地址族、协议与逐包显式来源豁免资格判断缓存 `ALLOW` 前方缺少速率 `DROP`（零值速率字段会取消逐包豁免；`ALLOW_CACHE_MAX_*` 仅驱逐缓存不丢包）、无地址限制的 ICMP 数字类型仅单族可达时的提示、全部启用规则均被剪枝为死规则的默认放行汇总提示（与每条死规则的 `[WARNING]` 配对）、`QUIC_UDP_PORTS` 上具备有效缓存资格的 TCP ALLOW 与 UDP ALLOW 存在同端口同地址族交集时的 HTTP/3 竞速提示（UDP 无须缓存，来源信任候选仍排除在计分提示外）、`WG_UDP_PORTS` 在启用 `ENABLE_WG_PREFILTER` 时的显式 UDP ALLOW 提示、兜底 DROP 前存在全类型/全 code ICMPv4/ICMPv6 ALLOW 提示、已检测到出站 UDP 兜底确认、宿主机落入 `OUTBOUND_PORT_MIN..MAX` 的未连接 UDP socket 汇总提示（临时出站客户端正常现象）、宿主机出站 sysctl 不可读或尚未达标（启动时由 `xdpfw-port-tune` 自动校准；落在编译区间内的更窄合法 `ip_local_port_range` 启动时仅告警）、`ENABLE_SOCKOPS` 下 `/sys/fs/cgroup` 非 `cgroup2fs` 或内核不支持 `BPF_PROG_TYPE_SOCK_OPS` 的降级提示（`--audit` 仅在 root 权限下探测 `BPF_PROG_TYPE_SOCK_OPS`）、`xdp_prog.o` 尚未可读提示（需先 `make install`） |

## 常见误伤 / 冲突场景与调参表

排查 Web、代理、VPN 或容器业务卡顿/断流时，可直接对照下表定位：

| 现象 / 场景 | 根因 | 建议调整方式 |
|---|---|---|
| **UDP 443 / 51820 代理/VPN 被封**（443 非 QUIC，或 51820 跑 AmneziaWG/其他 UDP） | Stage 6 `ENABLE_QUIC_PREFILTER` / `ENABLE_WG_PREFILTER` 早于 Stage 7 白名单执行，可将不合规 UDP 按 `+3` 畸形计分（`QUIC_INVALID` / `WG_INVALID`） | 在 `src/common/config.h` 中注释 `ENABLE_QUIC_PREFILTER` / `ENABLE_WG_PREFILTER` 或修改 `QUIC_UDP_PORTS` / `WG_UDP_PORTS` 后重编 |
| **1G 口高速出站 QUIC / 代理 UDP 下载回包锯齿卡顿或误封上游 CDN** | 未连接出站 UDP（`[unconn]`）回程流量触发默认 Tier 1（100/120 Mbps `UDP_UNCONN_SOFT`）或 Tier 2（200 Mbps `UDP_UNCONN_HARD`） | 一并核对单流、单 IP 和端口的 PPS/BPS 限额。`OUTBOUND_UDP_UNCONN_BLOCK_TIME = 0` 只关闭封禁，软限速和端口超限仍会丢包。 |
| **入站高速流量无法命中缓存** | 超过 `ALLOW_CACHE_MAX_*` 触发重扫。此处仅单 IP 超限且无显式源豁免时吊销入站信任。 | 启用的缓存阈值须严格低于对应速率 DROP 阈值，或设 `allow_time = 0`。缓存使用 `>`，规则使用 `>=`。 |
| **转发端口（DNAT、Docker 网桥、TPROXY）** | XDP 看到转换前的地址，可能查不到宿主机监听。Stage 5 可在规则之前拒绝 SYN+ACK。 | 优先使用主机网络。转发时同时检查 `ENABLE_TCP_INBOUND_SOCK_CHECK` 和 `PORT_SCAN_STRIKES`。仅对齐出站端口范围不能提供宿主机 socket 状态。 |
| **大包 UDP / 隧道传输极卡，小包正常** | Stage 1 丢弃 IPv4 分片与 IPv6 基本头直连的分片头（`L3_FRAG`），或末尾规则拦截了 PMTUD ICMP | 在末尾 DROP 前放行 PMTUD（IPv4 `type 3 code 4` / IPv6 `type 2`），并将隧道 MTU 调小（如 `1280`–`1400`） |
| **HTTP/3 竞速或 CGNAT / 外部 TCP 存活探针触发 `[ABUSE]`** | 放弃的 TCP SYN（`HALF_SYN`）或 0 字节/短回包关闭（`EMPTY_CONN`）累计达阈值 | 将探针 IP 放入靠前的显式 `src_ip` ALLOW 规则；切到 `abuse_profile = "relaxed"`；或调低 `ABUSE_WEIGHT_HALF_SYN` / `ABUSE_WEIGHT_EMPTY_CONN` / `ABUSE_EMPTY_CONN_MAX_ACKED` |
| **出站迟到回包触发末尾默认拒绝误封** | 末尾默认拒绝设了 `block_time > 0` 且前面缺少 `42000-43999` 非封禁兜底 | 将末尾默认拒绝改为 `block_time = 0`（扫描器仍会自动升级 `PORT_SCAN` 长封禁），并在其前加上 `42000-43999` 非封禁规则隔离日志 |
| **ESP/AH、GRE、SCTP 或 802.1Q 被丢弃** | 可见 VLAN 标签在 Stage 0 触发 `L2_PROTO`。不支持的 IP 协议在 Stage 3 触发 `L3_PROTO`。 | 检查 XDP 可见的 EtherType 和 IP 协议。Stage 7 无法覆盖这两种丢弃。 |
| **出站对端获得护盾** | 符合条件的 TCP 和已连接 UDP 回包可刷新 300s 护盾。主动 TCP 建连也可预热护盾。未连接 UDP 不授予护盾。 | 将 `src/common/config.h` 的 `OUTBOUND_BYPASS_ALLOW_IP_TIME` 设为 `0` 并重新编译可关闭出站护盾。 |
| **丢包但未自动封禁** | `is_non_blockable_src4/6` 覆盖 IPv4 `0/8`、私网、CGNAT、回环、链路本地及首字节 ≥224 的地址，IPv6 `::/8` 与 `fc00::/6`，以及编译对应 ARP/NDP 过滤时配置的本机地址。 | 单包 DROP 仍有效。地址范围和信任例外见[辅助函数说明](hotspot_callchains.md)。 |

## 升级、systemd 与日志轮转

### 升级注意事项

升级时请同时重新编译并安装 `xdpfw`、`xdpfw-add`、`xdpfw-del` 与 `xdp_prog.o`，再重启服务（CLI 打开 pinned map 时会严格校验 ABI 大小，`map_range_drop*` 值现为 `u64` 过期时间戳）。服务启动时会创建新的运行时异常积分 Map（`map_abuse_cfg2` 会在加载器与 BPF 对象版本错配时直接拒绝启动），已保存的封禁快照（`preserve_blocks`）格式保持兼容；`map_abuse` 与 `map_abuse6` 的名称和 40 字节值大小不变，但内部字段布局已更新为 `retry_left_ms` + `ban_hist`，自行读取原始 Map 二进制内容的外部工具需同步更新结构解析。

`make install` 会保留已存在的 `/etc/systemd/system/xdpfw.service` 和 `/etc/logrotate.d/xdpfw`，若与仓库 [`other/xdpfw.service`](../../other/xdpfw.service) 或 [`other/xdpfw.logrotate`](../../other/xdpfw.logrotate) 不一致会打印 `[WARNING]`（可传 `sudo make install FORCE_UNIT=1` 显式覆盖 unit）。更新 unit 后请在重启服务前执行 `systemctl daemon-reload`。

* **崩溃兜底**：unit 使用 `RuntimeDirectory=xdpfw` 与 `ExecStopPost=/usr/bin/xdpfw --cleanup-service`，仅在异常崩溃或卸载不完整时校验程序及其私有统计 map（`stats_id`）后再经 libxdp 精确清理。
* **`sock_ops` 链接固定**：挂载成功后 `xdpfw_sockops` 固定在 `/sys/fs/bpf/xdpfw/sockops_link_<stats_map_id>`（不受 `pin_maps` 控制）。启动后可通过 `systemctl status xdpfw` 检查是否存在 `sock_ops disabled`，并通过 `journalctl -u xdpfw -b` 排查启动告警：当链接不可用时，被动握手退分、空连断连计分与主动 TCP 护盾预热均会停用（XDP 半连接计分也会因缺少退分回调而暂停，但符合条件的出站回包仍可在 XDP 侧刷新护盾）。在 `verbose >= 1` 时，启动日志还会输出 `Loader build` 与运行时 `sock_ops` 状态（`active`、`unavailable` 或 `not-built`）；各网卡实际挂载模式请查看逐接口日志（加载器构建参数本身不能单独证明已安装的 BPF 对象与其一致）。
* **启动通知与重试**：unit 使用 `Type=notify`（等待 `READY=1`），异常退出及退出码 `75`（等待地址/网卡就绪）均按 `RestartSec=5s` 重试（120 秒内最多 15 次），并设 `OOMScoreAdjust=-500` 与 `TimeoutStopSec=30s`。请在启动日志中逐一核对目标网卡和实际挂载模式。`strict_attach` 要求全部目标网卡挂载成功，仍允许从原生模式回退到通用模式。
* **日志与轮转**：unit 默认 `StandardOutput=null`、`StandardError=journal`（若想用 `journalctl -u xdpfw` 查看事件与 `[STATS]`，请改为 `StandardOutput=journal` 并设 `log_file = "";`）。自带的 [`other/xdpfw.logrotate`](../../other/xdpfw.logrotate) 仅轮转 `/var/log/xdpfw.log` 并默认使用 `create 0640 root root`，由 daemon 自动检测 inode 变化并重开日志文件（仅在重定向 stdout 写日志时才需要 `copytruncate`）。若启用了 `stats_rollup_interval`，`/var/lib/xdpfw-state/<instance>/stats.log` 每次刷盘按 `O_APPEND` 打开后立即关闭，可按需独立归档或轮转。

### 热重载与封禁快照

* **`systemctl reload xdpfw`** 异步发送 SIGHUP。修改 `interface`、`strict_attach`、`pin_maps`、`preserve_blocks`、`block_max_entries`、`block6_max_entries`、冻结的 `my_ips`/`my_ip6s`，或在启动时未打开状态目录（启动时 `preserve_blocks = 0` 且 `stats_rollup_interval = 0`）的情况下将 `stats_rollup_interval` 从 `0` 开启，均需要重启服务（`systemctl status xdpfw` 会给出提示）。
* **封禁 GC**：IPv4 与 IPv6 封禁使用独立 LRU Map。过期封禁立即停止匹配；loader 分批回收过期条目，并在占用率达到 80% / 90% / 95% 时自动加快 GC 节奏。
* **封禁快照（`preserve_blocks`）**：`0` 关闭、`1` 仅永久、`2` 全部未过期单 IP 及临时 `map_range_drop*` 网段。保存在 `/var/lib/xdpfw-state/<instance>/blocks`（`preserve_blocks = 2` 时含同目录 `ranges`，权限 `0600`），按规范化配置路径与排序后的网卡名列表区分实例。同一次开机重启保留精确单调时钟期限；跨重启扣除流逝墙钟时间（若 RTC 回拨则跳过临时条目）。从旧版仅按路径分目录的快照升级时，可离线执行 `sudo xdpfw --migrate-blocks -c /etc/xdpfw/xdpfw.conf`。
* **规则发布**：每次发布都会按需同步本机地址与 IPv4/IPv6 网段，并依据实际信任 Map 键值进行差量同步（从而自动修复此前写入进程中断留下的受信源偏差）；仅当编译后的规则表发生变化时，才写入非活跃规则区、清空对应 `map_filter_stats` 区并原子切换 `map_policy` 代次（使旧五元组缓存与入站护盾失效，同时保留出站护盾、活跃封禁、速率计数与扫描历史），规则表未变时沿用原代次。调低异常阈值时，会在规则发布后、应用新阈值前清空异常积分。
* **重载失败**：日志与 systemd 会明确区分发布前拒绝（`previous policy retained`）、策略表回滚成功（`policy maps rolled back`）及恢复不完整（`Incomplete policy rollback`）。回滚时受信源尝试恢复更新前的在线状态；若规则已切换后发生回滚，会以新代次重新启用原规则区并保留原规则计数（旧缓存与入站护盾不恢复）。“恢复不完整”告警会跨后续失败重试持续保留，直到某次重载成功为止；遇到该状态请核对运行中的 Map 与配置（含未保存的 CLI 修改），同时注意回滚无法恢复已清空的异常积分。
* **写入串行化**：loader 与 CLI 写入进程通过 `/run/xdpfw.lock` 串行化修改；成功重载会用配置文件中的规则覆盖 `--ephemeral` 模式 0 的临时 CLI 修改。

### 控制面安全与崩溃自愈设计

* **基于 `INVOCATION_ID` + `stats_id` 的精准实例归属**：挂载 XDP **前**即在 root 独占的 `/run/xdpfw/$INVOCATION_ID` 记录本次独有的 `stats_id`、全部 pinned map ID 与解析后的目标网卡索引（挂载完成后再以实际挂载索引刷新）。即使进程被 `SIGKILL`/OOM 强杀，`ExecStopPost=/usr/bin/xdpfw --cleanup-service` 也会通过 `bpf_obj_get_info_by_fd()` 精确比对内核对象 ID，**只清理属于本次崩溃实例的 XDP 程序、pinned map 与 `sockops_link_*`**，绝不误拆同机其他 XDP 程序或新启动实例。
* **CLI 先撤后发 `map_policy`、ABI 校验与两阶段原子落盘**：`pin_maps_for_cli()` 正向发布时**最后** pin `map_policy`、反向清理时**最先**撤下 `map_policy`，杜绝 CLI 读到“新 selector 配旧表”；CLI 打开所有 pinned map 时均校验 `type / key_size / value_size`（并对 `map_filters`、`map_policy`、`map_filter_stats` 与 `map_trusted_ip*` 额外校验 `max_entries`）防止跨版本写坏内核态；所有写入进程共享 `/run/xdpfw.lock` 全局文件锁，CLI `--save` 先将同目录 `mkstemp` 临时文件写完（`fchown`/`fchmod` 保留属主与权限）并 `fsync`，确认磁盘可写后再更新在线 pinned map，最后原子 `rename`（保留符号链接）并 `fsync` 目录。暂存失败不会改变在线表；发布后若重命名失败，CLI 会尝试恢复更新前的实际在线策略（若写入意外中断，下一次成功发布会重新同步受信源）；重命名成功后若目录同步失败，新配置仍在，但无法保证断电后保留。
* **封禁快照的双时钟换算（`CLOCK_MONOTONIC` ↔ `CLOCK_REALTIME`）**：内核态过期时间使用单调时钟（免疫 NTP 时间跳变）；落盘快照时在文件首行写入单个 `# xdpfw-blocks-v2 <boot_id> <mono> <wall>` 锚点头，每条记录仍保存原始 `CLOCK_MONOTONIC` 截止时间，跨重启恢复时按 `CLOCK_REALTIME` 流逝时间重算期限（若检测到时钟回拨或期限早于锚点则自动跳过可疑临时封禁并告警，永久封禁不受影响）。

## `xdpfw` 命令行参数

| 参数 | 默认值 | 说明 |
| ---- | ------- | ----------- |
| `-c, --config` | `/etc/xdpfw/xdpfw.conf` | 指定配置文件路径。 |
| `-o, --offload` | 无 | 优先尝试硬件卸载模式。 |
| `-s, --skb` | 无 | 强制使用 SKB/generic 模式。 |
| `-t, --time` | 无 | 运行指定秒数后退出（`0` 或未设置 = 永久运行）。 |
| `-l, --list` | 无 | 打印磁盘配置（含 CLI 覆盖值）。 |
| `-a, --audit` | 无 | 审计配置与本机地址（存在告警/错误返回非零）。 |
| `--migrate-blocks` | 无 | 离线迁移旧版封禁快照目录并退出。 |
| `--cleanup-service` | 无 | 供 systemd `ExecStopPost` 单独调用的崩溃清理模式（须 `argc == 2`），仅清理当前崩溃 `INVOCATION_ID` 实例。 |
| `-h, --help` | 无 | 打印帮助信息。 |

配置覆盖参数：`-v/--verbose <N ≥ 0>`、`--log-file <path>`、`-i/--interface <if>`、`-p/--pin-maps <0|1>`、`-u/--update-time <N ≥ 0>`、`-n/--no-stats <0|1>`、`--stats-ps <0|1>`、`--stdout-ut <1..3600000>`。互斥限制：`--skb` 与 `--offload`、`--audit` 与 `--list`/`--migrate-blocks`、`--migrate-blocks` 与 `-i`/`-l` 均不可混用。

## `xdpfw-add` 与 `xdpfw-del` 管理工具

开启 `pin_maps = true` 时，`xdpfw-add` 与 `xdpfw-del` 可在不重启 `xdpfw` 的情况下在线增删规则、永久或临时 IPv4/IPv6 CIDR 网段、单 IP 封禁、手动 GC 与驱逐缓存：

* **手动封禁（`xdpfw-add -m 2`）**：写入单地址封禁，吊销该源的护盾与 UDP 准入，并尽力清理关联历史。
* **手动解封（`xdpfw-del -m 2`）**：在删除已有封禁条目前吊销授权并执行相同的历史清理（历史 Map 缺失或删除失败仅告警，不阻断紧急解封；若封禁已被 GC 回收，则不再单独清理历史）。

| 手动封禁 / 解封作用范围（IPv6 默认 `ENABLE_IPV6_PREFIX64_TRACKING`） | 涉及对象 |
|---|---|
| **指定 `/128` 精确处理** | IPv6 实际封禁、IP 护盾、UDP 准入、未连接 UDP 确认历史 |
| **默认整个 `/64` 前缀清理** | 异常积分与阶梯历史（`map_abuse6`）、端口扫描历史（`map_port_scan6`） |
| **不主动重置** | 握手限速计数（`map_syn_rl*`）、ICMP 限速计数（`map_icmp_rl*`） |

### 通用参数

| 参数 | 示例 | 说明 |
| ---- | ------- | ----------- |
| `-c, --cfg` | `-c ./local/conf` | 指定配置文件（适用于模式 0 与带 `-s` 的网段保存；默认 `/etc/xdpfw/xdpfw.conf`）。 |
| `-s, --save` | `-s` | 将修改保存到配置文件（模式 0 默认开启；模式 1 可选）。 |
| `--ephemeral` | `--ephemeral` | 模式 0 仅更新实时规则不落盘（下次重载或模式 0 操作会覆盖）。 |
| `-m, --mode` | `-m 2` | `0` = 动态规则、`1` = IPv4/IPv6 CIDR 网段拦截（永久或经 `-e` 临时生效）、`2` = 单 IP 封禁；`xdpfw-del` 额外支持 `3` = 手动 GC、`4` = 驱逐指定 IP 的护盾与缓存流、`5` = 只读查看在线活跃封禁、`map_range_drop*` 与 `map_trusted_ip*`。 |
| `-i, --idx` | `-i 3` | 1-based 规则下标（`xdpfw-add -i` 整条替换且需传 `--action`；`xdpfw-del -i` 删除）。 |
| `-d, --ip` | `-d 192.168.1.0/24` | 模式 1 使用 IPv4/IPv6 CIDR 前缀（自动识别协议族）。模式 2 和 4 使用单个地址。 |
| `-n, --limit` | `-n 20` | 仅用于 `xdpfw-del -m 5`：每个地址族最多展示的活跃封禁条数（默认 `50`，范围 `1`–`100000`）。 |
| `-v, --v6` | `-v` | 模式 2 或 `xdpfw-del` 模式 4 使用 IPv6。 |
| `-p, --prefix-stats` | `-p` | 仅用于 `xdpfw-del -m 3` 与 `-m 5`：按活跃单 IP 封禁数统计前 10 个 IPv4 `/24`（`active / 256` 密度）与 IPv6 `/64`（采样活跃封禁占比 `Share`）网段。 |
| `-h, --help` | `-h` | 打印帮助信息。 |

### `xdpfw-add` 规则与封禁选项

模式 0 默认追加到规则末尾（使用 `--insert-before N` 可插在已有规则之前；`--insert-before` 仅支持模式 0 且与 `-i` 互斥）。模式 0 必须提供至少一个匹配条件或显式传 `--match-all`（两者皆无或同时传入均会报错）；用 `-i` 替换时必须显式传 `--action`。写入 Map 或保存配置前会直接拒绝不可达的已启用规则。

```bash
# 模式 0：在第 1 条规则前插入一条不直接封禁的 TCP 8080 丢弃规则（自动落盘）
sudo xdpfw-add --insert-before 1 --tcp 1 --tdport 8080 --action 0 --block-time 0

# 模式 0：临时放行一个 IPv6 /64 管理网段（--ephemeral 仅改在线表不落盘）
sudo xdpfw-add --ephemeral --sip6 2001:db8:1::/64 --action 1 --allow-time 300

# 模式 0：替换第 2 条规则，或删除第 3 条规则
sudo xdpfw-add -i 2 --tcp 1 --tdport 443 --action 1 --allow-time 300
sudo xdpfw-del -m 0 -i 3

# 模式 2：手动封禁单个 IPv4（1 小时）或 IPv6（省略 -e 为永久封禁；开启 ENABLE_IPV6_PREFIX64_TRACKING 时，IPv6 封禁 /128 并清理该 /64 前缀的异常与扫描历史）
sudo xdpfw-add -m 2 -d 198.51.100.10 -e 3600
sudo xdpfw-add -m 2 -v -d 2001:db8::5

# 模式 2：解封单个 IPv4 或 IPv6 并重置其历史计分（开启 ENABLE_IPV6_PREFIX64_TRACKING 时，IPv6 解封 /128 并清理该 /64 前缀的异常与扫描历史；握手/ICMP 限速计数不重置）
sudo xdpfw-del -m 2 -d 198.51.100.10
sudo xdpfw-del -m 2 -v -d 2001:db8::5
```

> 注意：在 `src/common/config.h` 中切换 `ENABLE_IPV6_PREFIX64_TRACKING` 会改变 `map_abuse6`、`map_port_scan6`、`map_syn_rl6` 与 `map_icmp_rl6` 的 BPF Map 键长度（`8 B` `/64` 与 `16 B` `/128`），需要重新编译并重启 `xdpfw.service`（`SIGHUP` 热重载无法变更已固定 Map 的键大小）。

#### `xdpfw-add` 规则与封禁专用参数

| 参数 | 说明 |
|---|---|
| `-e, --expires` | 模式 1 或模式 2 封禁秒数（`0` 或省略为永久封禁；模式 1 下 `--expires > 0` 不可与 `-s` 同用；需抗 LRU 冲刷的永久单 IP 封禁推荐使用模式 1 `/32` 或 `/128`）。 |
| `--match-all` | 模式 0 显式创建无匹配条件的兜底规则。 |
| `--insert-before` | 在指定 1-based 规则序号前插入（模式 0，与 `-i` 冲突）。 |
| `--enabled`, `--action`, `--log`, `--block-time`, `--allow-time` | 规则控制字段。 |
| `--sip`, `--dip`, `--sip6`, `--dip6`, `--min-ttl`, `--max-ttl`, `--min-len`, `--max-len`, `--tos` | IP 匹配条件。 |
| `--ip-pps`, `--ip-bps`, `--flow-pps`, `--flow-bps` | 速率匹配条件。 |
| `--tcp`, `--tsport`, `--tdport`, `--urg`, `--ack`, `--rst`, `--psh`, `--syn`, `--fin`, `--ece`, `--cwr` | TCP 匹配条件。 |
| `--udp`, `--usport`, `--udport`, `--icmp`, `--code`, `--type` | UDP 与 ICMP 匹配条件。 |

### IPv4/IPv6 源网段拦截（模式 1）

默认通过 `src/common/config.h` 中的 `#define ENABLE_IP_RANGE_DROP` 开启。Stage 2 会在白名单、缓存、护盾和出站豁免**之前**检查 `map_range_drop` / `map_range_drop6`——**切勿加入你的管理 IP 或 `0.0.0.0/0`、`::/0`**。由于 Stage 7 `DROP` 规则管不到本机主动出站的回包，且 `map_block` 在泛洪冲刷下可能发生 LRU 淘汰，高价值或需要强制阻断的永久单 IP 拉黑推荐使用模式 1 写入 `/32` 或 `/128`（非 LRU 树）。

```bash
sudo xdpfw-add -m 1 -d 203.0.113.0/24 -s
sudo xdpfw-add -m 1 -d 2001:db8::/32 -s
sudo xdpfw-add -m 1 -d 198.51.100.0/24 -e 3600
sudo xdpfw-del -m 1 -d 203.0.113.0/24 -s
sudo xdpfw-del -m 1 -d 2001:db8::/32 -s
```

主机位会自动掩码清零（`192.0.2.42/24` → `192.0.2.0/24`、`2001:db8::1/32` → `2001:db8::/32`）。配置文件中的静态网段无过期时间（`0` = 永久）；通过 `-e / --expires` 添加的临时网段会在 Stage 2 自动失效，由后台 GC 与 `xdpfw-del -m 3` 清理，支持跨越 `SIGHUP` 热重载保留（除非被静态配置晋升为永久或被新永久父前缀覆盖），并采用用户态稀疏 LPM 投影（`project_ranges()`）：期限小于或等于有效祖先期限的重叠临时子网在物理 LPM 树中自动隐藏（仍保留逻辑容量槽位，因此物理 Map 活动条目数可能小于逻辑记录数），其独立期限保存在 `/var/lib/xdpfw-state/<instance>/ranges`（`preserve_blocks = 2`）或 `/run` 临时 sidecar（`preserve_blocks = 0/1`，存在重叠或永久网段更新事务期间可能短暂创建）。

模式 `0/1` 无 sidecar 时，删除临时网段不再遍历 LPM 键（LPM 查询可能命中祖先，仅在精确删除成功后才采用查询到的原始期限，子网不存在时绝不误删父网），主机新增与空表新增仅在首次 LPM 查询未命中任何已有前缀时走直写路径（遇 `ENOSPC` 回退完整投影，其余写入错误直接返回）；非空表普通 CIDR 新增仍可能需要完整投影，模式 `2` 或存在隐藏子网时在需要实际修改临时逻辑记录的情况下使用完整事务（命中永久网段或永久祖先仍直接返回）。通过 `xdpfw-add -m 1` 新增永久网段遇到 `ENOSPC` 时，CLI 仅回收尚未被 GC 清理的已过期临时键（无覆盖缺口）并重试一次。静态网段差量同步与稀疏投影共用规范化网络地址排序（同一网络地址下祖先前缀排在子网之前），归并时线性跟踪当前最外层永久覆盖前缀；热重载预检（`prepare_static_ranges()`）复用逻辑快照以省去一次完整 LPM 扫描，静态网段重载遇物理容量不足时可按需回收尚未被 GC 清理的已过期临时键（策略发布失败时纳入原差量回滚），正常成功或完整回滚后按实际 Map 内容重新协调逻辑快照（预检失败或 `RELOAD_INCOMPLETE` 不执行本轮协调），且到达 Stage 2 网段检查的报文按地址族最多执行一次网段 LPM 查询。

缩短或删除临时父网前，先恢复应重新显现的有效子网再缩短或移除父网，且通过 `.pending` 标记修复中断写入。启动恢复时（`preserve_blocks = 2`），先校验完整快照、合并重复标准化 CIDR 并保留最长有效期限、投影可见前缀写入 LPM 树并跳过已被永久网段覆盖的记录，且在成功挂载后才将静态策略裁剪正式提交回已有有效快照。两张表均基于带 `BPF_F_NO_PREALLOC` 的 `BPF_MAP_TYPE_LPM_TRIE`（IPv4 与 IPv6 各自拥有 `MAX_IP_RANGES` 容量，随 `MEM_TIER` 自动分级为 `16,384`–`131,072`；注意配置加载阶段内联 `ip_drop_ranges` 与外部 `ip_drop_ranges_file`、IPv4 与 IPv6 共用单个 `MAX_IP_RANGES` 解析上限，重复条目也会先占用解析额度再在 Map 同步阶段去重；若需加载十万级全量 GeoIP 黑名单，建议交给 `nftables` set 或 `ipset`，不要盲目调大 `MAX_IP_RANGES`）。

### 手动 GC（`-m 3`）、驱逐缓存（`-m 4`）与只读查看（`-m 5`）

```bash
# 模式 3：对已固定 Map 执行 GC（可加 --prefix-stats 统计前 10 个 IPv4 /24 与 IPv6 /64）
sudo xdpfw-del -m 3
sudo xdpfw-del -m 3 --prefix-stats

# 模式 4：驱逐指定源 IP 的入站护盾与缓存流（IPv4 / IPv6）
sudo xdpfw-del -m 4 -d 198.51.100.10
sudo xdpfw-del -m 4 -v -d 2001:db8::5

# 模式 5：纯只读查看活跃封禁（每族最多 -n 条，默认 50）、网段拦截与受信前缀
sudo xdpfw-del -m 5
sudo xdpfw-del -m 5 -n 20
```

模式 `3` 对已固定的封禁、网段拦截、护盾与流缓存 Map 执行 GC；`-p` / `--prefix-stats` 同时适用于模式 `3` 与模式 `5`，按活跃单 IP 封禁数统计最多前 10 个 IPv4 `/24` 网段（输出密度 `active / 256`）与（启用 `ENABLE_IPV6` 时）最多前 10 个 IPv6 `/64` 前缀（输出占采样活跃 IPv6 单 IP 封禁总数的比例 `Share`），统计范围不受 `-n` 展示数量限制。模式 `5` 为纯只读模式（不执行 GC、不写 Map、不抢写锁），遍历上限依据实时 Map 容量（支持 CLI 与运行中 Loader 使用不同内存档位；无锁读取期间若因并发修改导致异常遍历超限会中止并提示重试），无需 `bpftool` 即可输出：活跃 IPv4/IPv6 单 IP 封禁与物理生效的 `map_range_drop*` CIDR 条目（均按“永久优先、剩余时间降序”排列，网段同值按网络地址与前缀长度升序，不含 `ranges` 中被父网隐藏的逻辑子网，每族最终展示数量受 `-n` 限制，默认 `50`），以及按地址与前缀长度升序排列的 `map_trusted_ip*` 列表（零值排除项标注 `(excluded)`，表示排除来源信任，本身不产生 DROP 判决）。

## 常见问题（FAQ）

### 动态链接运行报 `libxdp.so.1: cannot open shared object file`
使用 `LIBXDP_STATIC=0`（`--no-static`）构建时，请安装系统 `libxdp` / `libbpf` 包，或运行 `make libxdp && sudo make libxdp_install && sudo ldconfig`。

### 编译报错 `A call to built-in function '__stack_chk_fail' is not supported`
工具链默认开启了栈保护 hardening，编译 LibBPF 和本项目时传入 `-fno-stack-protector` 即可（见上游 issue [#38](https://github.com/gamemann/XDP-Firewall/issues/38)）。

### XDP 能联动下游防火墙或应用层拒连（NGINX 444、Fail2Ban、`iptables`/`nftables`/`ufw`/WAF 等）吗？
XDP 本身无法直接读取应用层判决，但只要挂载了 `sock_ops` 并开启计分，下面两种 TCP 行为信号就能把下游持续拒连自动升级为后续封禁：

* **被动连接空关 / 极短回复（`ENABLE_ABUSE_EMPTY_CONN`）**：默认对 `bytes_received == 0` 或 `bytes_acked <= 16` 的被动关闭计 `+2` 分（冷却 2s），例如应用静默掐断（NGINX `return 444`）或 TLS Alert 拒握都会产生这一信号（正常极简探活也可能命中，详见[回调机制](architecture.md#sock_ops-回调机制)）。达阈值后由后续符合条件的报文触发封禁，且仅在新增或延长封禁时请求记录 `[ABUSE]` 事件。
* **握手未完成（`ENABLE_ABUSE_HALF_SYN`）**：开启该功能且退分回调生效时，发往监听端口并命中 `allow_time > 0` 的合格纯 SYN 会先记 `+2` 分（冷却 3s）；若下游防火墙（如 `iptables`/`nftables`/Fail2Ban）将握手拦截导致无法完成退分，达到阈值即可触发封禁（现有豁免与阈值规则依然生效）。此外，外部工具也可随时调用 `xdpfw-add -m 2` 直接下发手动封禁。

### 防火墙会跟踪连接状态吗？
出站旁路与入站校验会直接查询宿主机内核 socket（`bpf_skc_lookup_tcp` / `bpf_sk_lookup_udp`），并用 BPF Map 维护带过期时间的缓存、护盾、封禁与速率窗口；但不对转发/DNAT 流量重建连接状态。
