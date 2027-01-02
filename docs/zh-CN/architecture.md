> [English](../architecture.md) | **简体中文**

# 架构与过滤流水线

本文档说明 XDP 报文处理流水线、TCP/QUIC 前置策略、限速与缓存生效范围、异常行为积分与 `sock_ops` 机制，以及 Map 容量和 BPF 内部实现细节。

逐分支判决见[数据包流转图](packet_flow.md)。跨阶段的封禁、缓存和统计入口见[函数反向调用链](hotspot_callchains.md)。

## 报文过滤流水线总表

首个最终判决即结束处理。下表按实际执行顺序排列，沿用原阶段编号，协议检查先于 Stage 2。`XDP_CONTINUE` 仅在程序内部使用。

| 阶段 | 检查范围与功能 | 判决 / 效果 | 显式 `src_ip` 白名单能否绕过？ |
|---|---|---|---|
| **Stage 0** | 以太网与 ARP。编译 `ENABLE_ARP_FILTER` 时校验 ARP 格式。运行时过滤开启且 `my_ips` 非空时，要求目标 IP 属于本机、发送方 IP 不属于本机。 | ARP 在此返回，未编译过滤时直接放行 | 否 |
| **Stage 1** | IP 头、TTL/跳数、LAND、非法地址、IPv4 保留位、映射 IPv6、跨族 ICMP、按条件检查本机目标（非 NDP ICMPv6 延后）、可选 `ENABLE_NDP_FILTER` 片上 NDP（`RA 134`/`NS 135`/`NA 136`，启用本机过滤且 `my_ip6s` 非空时检查 NS 目标）。IPv4 置 MF 或偏移非零，IPv6 基本头的 Next Header 为 44（含原子分片）或 59 | 合法 RA/NS/NA 在 Stage 2 之前直接放行；其余仅丢包（44 计分片，59 计格式错误） | 否 |
| **Stage 3** | L4 协议白名单（仅允许 TCP、UDP、对应协议族 ICMP） | 丢弃其他 L4 协议及 IPv6 扩展头链 | 否 |
| **Fast Path A/B** | 校验 TCP 首部与选项边界 / UDP 长度，再识别出站回包 | 确认后跳过入站封禁、预过滤、限速、规则及扫描。未连接 UDP 超过可选单流上限时丢弃（`UDP_UNCONN_SOFT`） | 否 |
| **Stage 2** | 活跃源 IP 封禁表（`map_block`/`map_block6`）与 IPv4/IPv6 CIDR 拦截树（`map_range_drop`/`map_range_drop6`，支持 `0` 永久或 `u64` 过期时间） | 立即 `XDP_DROP`（纯只读热路径） | 否 |
| **Stage 4** | 非 NDP 的 ICMPv4/ICMPv6 合法性与本机目标校验 → `map_trusted_ip*` 受信源豁免 → 单源限速（20 PPS）→ 对应全局回显/信息与错误两桶（各 200 PPS） | 丢弃非法或超限 ICMP；合法非 NDP ICMP 进入 Stage 7 | 限速：是（`map_trusted_ip*`）；校验：否 |
| **Stage 5** | IPv4 选项、组播/广播、零端口、`TCP_JUNK_PORTS`、`TCP_SYNACK_REFLECTION`、`TCP_SYN_SPOOF_SPORTS`、非法 flags、纯 SYN 的 MSS/现代选项与 TFO 负载 | 丢弃（TCP 垃圾端口请求封禁；SYN 选项非法或无 TFO 携带数据可记 `+3` 异常分） | 丢包：否；自动封禁：是（`map_trusted_ip*`） |
| **Stage 6** | IPv4 选项、组播/广播、零端口、`UDP_JUNK_PORTS`、`UDP_AMP_SPORTS`、`ENABLE_QUIC_PREFILTER`（UDP 443 QUIC v1/v2）、`ENABLE_WG_PREFILTER`（UDP 51820 WireGuard） | 丢弃（UDP 垃圾默认 `UDP_JUNK_BLOCK_TIME=0` 只丢不封；非法 QUIC/WG 可记 `+3` 异常分） | 丢包：否；自动封禁：是（`map_trusted_ip*`） |
| **Fast Path C** | 常规速率计数与入站五元组缓存 | 未超限且有效命中时放行 | 否 |
| **Stage 7** | 首条命中 → 代号复查 → 入站护盾复查 → 命中 DROP 则返回 → 限速 → 纯 SYN 清理旧授权 → 待处理封禁 → socket/扫描 → 孤儿或 `HALF_SYN` → 缓存/日志 | `XDP_PASS` 或 `XDP_DROP` | 命中无速率条件的显式源 ALLOW 可跳过普通路径守卫，详见下文 |

### 部署限制与基础校验说明

本防火墙面向**宿主机本地服务**。若网卡未剥离 802.1Q VLAN 标签，XDP 不会匹配对应 EtherType；Stage 3 仅接受直连 TCP、UDP 和同族 ICMP，不覆盖 GRE、ESP、SCTP 及 IPv6 扩展头链。动态 ALLOW 规则无法覆盖前置阶段的丢弃。在目标宿主机启用严格挂载（`strict_attach`）前，请先确认 VLAN offload、隧道端点与容器端口映射情况。

即使关闭可选策略开关，仍会执行 ICMP/TCP/UDP 报头边界校验，且以太网填充字节不能补足过短的 IP 负载。默认 TCP/UDP 前置过滤按顺序拒绝 IPv4 选项、组播/IPv4 受限广播目的地址及零源/目的端口，首个命中的拒绝条件决定统计原因。TCP 还会丢弃无选项纯 SYN，并要求携带数据的纯 SYN 具备合法 TCP Fast Open cookie；UDP 会拒绝零源端口（尽管 [RFC 768](https://www.rfc-editor.org/rfc/rfc768.html) 允许）。这些限制可能影响少数特殊客户端。开启 NDP 过滤时，合法的 RA/NS/NA 在 Stage 1（早于 Stage 2 封禁/网段，与 Stage 0 ARP 对称）直接放行；其余合法 ICMP 进入规则表（不带四层端口）。

Stage 2 在出站识别之后、入站缓存查询之前检查活跃封禁。封禁按源地址跨协议生效。自动封禁写入通过单 IP 守卫串行化且只会延长已有期限；手动封禁可缩短期限。GC 清理会在守卫保护下再次复核截止时间；启动导入快照时先写入全新的 Map 再挂载程序，导入期间无需吊销活跃授权。

**兼容性注意事项**
* **丢弃全部分片 + 必须放行 PMTUD**：现代公网 TCP 与 QUIC 默认启用路径 MTU 发现（`DF=1`）避免中途分片，而非首片不含四层端口且常被用来绕过无状态过滤或制造重组 DoS。正因 Stage 1 丢弃全部分片，默认拒绝策略下**务必**放行 PMTUD ICMP（IPv4 `type 3, code 4` 需要分片；IPv6 `type 2` 包过大），否则会出现经典的 **MTU 黑洞**（能连上 SSH 但 `ls` 卡死、TLS 能握手但大图/大响应加载不动）。
* **源端口** — `TCP_SYN_SPOOF_SPORTS` 检查纯 SYN，包括合法客户端绑定 `80` 或 `443` 发出的纯 SYN。UDP 源端口 `53`、`123` 的 `UDP_AMP_PRIV_SPORTS` 检查要求 `dport < 1024 && dport != sport`。非特权端口回包（`dport >= 1024`）与对称 NTP `123→123` 跳过该项检查。

## TCP、UDP 与 ICMP 防护设计差异

下表按协议对比防护行为，假定使用默认守卫、符合缓存条件且缓存时长为正的服务 ALLOW 规则，并且状态写入成功。

| 维度 | TCP（有连接、可验证握手） | UDP（无连接、易伪造源 IP） | ICMP / ICMPv6（控制与诊断，无四层端口） |
|---|---|---|---|
| **Stage 4–6 前置过滤** | `TCP_JUNK_PORTS`、非法 flags、SYN+ACK 反射、`TCP_SYN_SPOOF_SPORTS`、纯 SYN 选项（MSS + 现代选项）与 TFO 校验 | `UDP_JUNK_PORTS`、`UDP_AMP_SPORTS` / `UDP_AMP_PRIV_SPORTS`（反射放大源端口）、UDP 443 QUIC v1/v2 与 UDP 51820 WireGuard 首部粗筛 | Stage 1 NDP（`ENABLE_NDP_FILTER`：在 Stage 2 之前放行合法 RA/NS/NA、启用本机过滤时检查 NS 目标）、Stage 4 边界/RFC 校验与**全局非 NDP ICMP 双桶独立限速**（各 `200 PPS`：**Echo/普通类** `ICMP_ECHO_RL` 与 **Error/PMTUD 类** `ICMP_ERR_RL`（v4 `type 3/11/12`、v6 `type 1–4`）分离计桶） |
| **单 IP / 握手限速** | 纯 SYN（先单 IP 冷 15 / 热 40 / 撤盾 200 PPS，再独立全局 1,500 PPS） | **QUIC Initial**（`>=1200 B`）与 **WireGuard Type 1**（`148 B`）：先与 TCP 纯 SYN 共用单源握手限速与封禁，再走共享的独立全局 500 PPS | Stage 4 `ENABLE_ICMP_IP_RL`（单 IP 默认 `20 PPS`，`ICMP_IP_BLOCK_TIME = 0` 只丢不封）早于全局 200 PPS 桶执行，豁免 NDP 与 `map_trusted_ip*` |
| **入站缓存与 IP 护盾** | 已建立连接上符合条件的 ACK 签发 `map_allow`（5 元组）**+ `map_allow_ip` 入站 IP 护盾**（放宽 SYN 放行上限 15→40 PPS 并豁免 `HALF_SYN`；不豁免 `PORT_SCAN`/`JUNK_PORTS`/畸形包/孤儿/空连） | 开放端口仅签发 `map_allow`（5 元组）+ `udp_id` 失效令牌，**永不签发全局 IP 护盾** | **永不进缓存、永不签发 IP 护盾**（无四层端口，且缓存会绕过按 `type/code` 区分的规则如拒 ping + 放 PMTUD） |
| **出站旁路** | 符合条件的 TCP socket 命中可刷新 60 秒 `outbound` 护盾。SYN+ACK 重传的特殊返回分支跳过刷新。 | 已连接 UDP 可刷新护盾。未连接 UDP（`[unconn]`）由 `cgroup_skb/egress` 四元组跟踪并支持可选单流软上限，不签发护盾。 | 不走 TCP/UDP 旁路。白名单模式下需在末尾 DROP 前放行 PMTUD（IPv4 type 3 code 4、IPv6 type 2）。 |
| **`sock_ops` 与 socket 校验** | `sock_ops`（半连接退分、空连或短回复断连计分、出站护盾预热）+ `bpf_skc_lookup_tcp`（孤儿 ACK 预算与 SYN Cookie） | 无 `sock_ops`；`bpf_sk_lookup_udp` 判断本机监听存在性（未监听端口喂给 `PORT_SCAN`） | **不适用**（无传输层 socket 或端口，不参与 `PORT_SCAN`） |
| **共享状态** | 同一地址族内 TCP 与 UDP 共享源封禁、`PORT_SCAN` 历史与 `map_abuse` 积分。 | 新增或延长自动封禁时撤销 TCP 双向护盾和 UDP `udp_id`。 | Stage 2 源封禁也覆盖 ICMP。`icmp_type` 和 `icmp_code` 使用数值，需要区分地址族时用 `dst_ip` 或 `dst_ip6`。 |

## TCP 握手策略

纯 SYN 指 `SYN=1` 且 `ACK`/`RST`/`FIN` 均为 0。Stage 5 和后续快路径对纯 SYN 与 AccECN / SYN+ACK 回包执行以下检查：

| 校验项 | 触发条件 | 处置 / 计分 |
|---|---|---|
| **零窗口 / 伪造源端口** | 纯 SYN 且 `window == 0` 或 `sport` 命中 `TCP_SYN_SPOOF_SPORTS` | 丢弃（`TCP_BAD_SYN`）+ 立即垃圾端口封禁（受信源/不可封禁源豁免） |
| **MSS 与选项帧校验** | 缺失 MSS、选项长度畸形、携带 SACK 数据块，或 `MSS < 256` B（正常公网 MSS 通常为 `1220–1460` B） | 丢弃（`TCP_BAD_SYN`）+ `+3` 异常分 |
| **现代 TCP 选项要求** | 默认开启 `ENABLE_TCP_SYN_MODERN_OPTS` 且除 MSS 外未携带 WScale、SACK-Permitted、Timestamps、可识别的 TFO 中的任何一种 | 丢弃（`TCP_BAD_SYN`）+ `+3` 异常分（其余格式合规的未知选项直接跳过） |
| **纯 SYN 携带载荷** | 纯 SYN 带载荷但无合法 TFO Cookie（仅 Cookie 请求不允许带数据；Cookie 合法性由内核协议栈验证） | 丢弃（`TCP_SYN_DATA`）+ `+3` 异常分 |
| **SYN+ACK 反射 / 非法 AE+ECE** | 进入 Stage 5 且目的端口 `< 1024`（53 除外）的 `SYN+ACK`，或 `AE=1 && ECE=1` | 只丢不封（`TCP_SYNACK_REFLECT` / `TCP_BAD_CWR`） |
| **需 socket 校验的 `SYN+ACK` / AccECN** | 任意本机端口上符合条件的 `SYN+ACK` | `SYN_SENT` 可刷新护盾。有主动记录的 `ESTABLISHED` 重传放行但不刷新、不记日志。默认在规则前丢弃其余 SYN+ACK |

#### TCP 扫描与滥用覆盖盘点

| TCP 扫描 / 滥用手法 | 常见工具 / 特征 | 防御机制 |
|---|---|---|
| **畸形 Flags 扫描**（NULL / FIN / Xmas / SYN+FIN / SYN+RST） | `nmap -sN/-sF/-sX` | **Stage 5 直接丢弃**（`TCP_SYN_COMBO`、`TCP_NULL_SCAN`、`TCP_STEALTH_SCAN`、`TCP_BAD_FLAGS`） |
| **原始套接字 / 畸形 SYN 扫描**（缺 MSS/现代选项、`MSS<256`、伪造源端口） | `masscan`、`zmap`、`hping3`、僵尸网络 | **Stage 5** — 记 `+3` 异常分（伪造源端口直接走垃圾端口封禁） |
| **SYN 半连接隐蔽扫描**（只发 SYN 不完成握手） | `nmap -sS` | Stage 5/7 可请求垃圾端口封禁或记录关闭端口。`sock_ops` 活跃时，符合条件、未超缓存上限且 `allow_time` 为正的监听端口 SYN 每 3 秒可加 2 分。SYN 本身不缓存。 |
| **全连接空扫 / 端口探活**（建连后 0 字节断开） | `nmap -sT`、存活探测 | **`sock_ops`** — `ENABLE_ABUSE_EMPTY_CONN` 对 `rx==0` 每 2s 最多记 `+2` 分。延迟封禁见下文。 |
| **ACK / Window 扫描与孤儿洪水** | `nmap -sA/-sW/-sM`、伪造 ACK/RST 洪水 | **Stage 7** — `bpf_skc_lookup_tcp`（100 PPS 全局 ACK 预算；超预算及非 ACK 孤儿包直接丢弃并可记 `+2` 分） |
| **SYN+ACK 反射与 SYN 洪水** | 反射 SYN+ACK、异常 AccECN、SYN Flood | **快路径 A + Stage 5/7** — 拦截未通过出站校验的 SYN+ACK，全局 1.5k PPS + 单 IP 15/40/200 PPS + SYN Cookie 感知 |
| **非法 SNI / WAF / `return 444` 拒连** | 扫证书、扫恶意 Host | **`sock_ops`** — `acked <= 16 B` 可计分，后续符合条件的包可能触发封禁。 |
| **L7 密码爆破 / 慢速应用层滥用**（握手合法且正常回包 `>16 B`） | SSH 爆破、HTTP 404 扫目录、Slowloris | **L7 边界** — 由 `sshd`/NGINX + `Fail2Ban`/`CrowdSec` 通过 `return 444`、`iptables DROP`（触发 `HALF_SYN` 提权）或 `xdpfw-add -m 2` 下沉封禁 |

## UDP 443 与 QUIC 粗筛

默认开启 `ENABLE_QUIC_PREFILTER`，在 Stage 6（**晚于出站识别，早于缓存和 Stage 7 规则白名单**）检查 `QUIC_UDP_PORTS`（默认 UDP 443）首部。如果 443 端口复用给了 WireGuard / Hysteria2 / TUIC 等非标准 QUIC 协议，请在 [`src/common/config.h`](../../src/common/config.h) 中关闭 `ENABLE_QUIC_PREFILTER` 或修改 `QUIC_UDP_PORTS`；关闭 `ENABLE_UDP_JUNK_FILTER` 时也必须一并关闭 `ENABLE_QUIC_PREFILTER`。

校验依据 RFC 9000 / RFC 9287 的协议物理下限：
* **短头**要求首字节可读且 UDP 声明的载荷至少为 18 字节。该检查不验证报文真实性。
* **长首部**：仅接受 QUIC v1/v2；源/目的连接 ID（SCID/DCID）长度上限 **20 字节**（RFC 9000 规定）；拒绝 **Retry** 包（Retry 仅由服务端发往客户端，客户端不会向服务端发送）；允许 **QUIC bit grease**（RFC 9287 中现代浏览器为防中间盒僵化随机翻转固定位的行为，放行避免误杀）。
* **Initial 包**：UDP 负载至少 **1,200 字节**（RFC 9000 强制客户端填充以防止 UDP 放大攻击并探测路径 MTU；后续 Initial 允许较短的服务端签发 DCID）。Initial 与 WireGuard Type 1 共用 UDP 握手全局预算（`QUIC_INITIAL_GLOBAL_MAX_PPS`，默认 `500 PPS`），并与 TCP 纯 SYN 共享单源握手限速与封禁，且不命中、不写入入站五元组缓存。

## UDP 51820 与 WireGuard 粗筛

默认开启 `ENABLE_WG_PREFILTER`，在 Stage 6（**晚于出站识别，早于缓存和 Stage 7 规则白名单**）对 `WG_UDP_PORTS`（默认 UDP `51820`）做轻量 WireGuard 首部粗筛：
* 放行标准消息类型与长度：Type `1` 握手发起（`148 B`）、Type `2` 握手响应（`92 B`）、Type `3` Cookie 回复（`64 B`）、Type `4` 数据/保活包（`≥ 32 B`）。
* 仅检查首字节与长度，不检查 `payload[1..3]`。通过检查不代表协议有效。
* Type `1` 握手发起（`148 B`）涉及非对称密码运算，因此走与 QUIC Initial 相同的 Stage 7 UDP 握手路径：跳过且不写入 `map_allow`，与 TCP 纯 SYN 及 QUIC Initial 共享单源握手限速与封禁，并与 QUIC Initial 共用 `QUIC_INITIAL_GLOBAL_MAX_PPS`（`500 PPS`）全局 UDP 握手预算。
* 失败时按 `WG_INVALID` 丢包，可能加 3 分。升级封禁时原因可改为 `ABUSE_STRIKE` 或 `ABUSE_STRIKE_FAILED`。若 51820 使用其他格式，请调整 `WG_UDP_PORTS` 或关闭 `ENABLE_WG_PREFILTER`。

#### 为什么 Stage 6 只默认对 QUIC（443）与 WireGuard（51820）做协议粗筛？

| 公网高频被扫 UDP 端口 | 当前处理方式 | 为什么不做默认协议粗筛？ |
|---|---|---|
| **161 (SNMP)、1900 (SSDP)、5060 (SIP)、389 (CLDAP)、11211 (Memcached)、137–138、111、1434、5353、5683、623、19、69、27015** | **Stage 6 `UDP_JUNK_PORTS`**（默认 `UDP_JUNK_BLOCK_TIME=0` 只丢不封；设为 `> 0` 可 1 包直封） | 已在 Stage 6 直接无条件丢弃，比协议解析更狠、开销更低 |
| **443 (QUIC) 与 51820 (WireGuard)** | **Stage 6 `ENABLE_QUIC_PREFILTER` / `ENABLE_WG_PREFILTER`** | 仅校验部分字段与长度。共用这些端口的其他协议可能被丢弃。 |
| **53 (DNS) 与 123 (NTP)** | 源端口反射在 `UDP_AMP_PRIV_SPORTS`（针对非同端口的 `dport < 1024`）；`dport` 交由 Stage 7 | 扫描器常发合法标准查询（`ANY .`、NTP `monlist`）会绕过首部校验，且个人 VPS 常在 UDP 53 挂隧道；若不开公网 DNS/NTP，可将 `53`/`123` 直接加进自己的 `UDP_JUNK_PORTS` 或 Stage 7 DROP 更彻底（本机出站查 DNS/同步 NTP 由 `cgroup_skb/egress` 四元组精确放行，不受影响） |
| **500 / 4500 (IKE) 与 1194 (OpenVPN)** | 交由 Stage 7（`PORT_SCAN`） | IKE 扫描器发合法 ISAKMP 头（且 Stage 3 已拦 ESP）；现代 OpenVPN `tls-crypt` 全加密首部，无状态粗筛会误杀正常客户端 |

## ICMP / ICMPv6 防护策略

Stage 4 先执行单源 ICMP 限额（20 PPS），再分别检查回显与错误/PMTUD 的全局预算（各 200 PPS），并对 `map_trusted_ip*` 受信源全部跳过。Stage 7 执行动态规则。

| ICMP 扫描 / 攻击手法 | 常见工具 / 特征 | 防御机制 |
|---|---|---|
| **非标准类型存活探测**（Timestamp `13`、Address Mask `17`、Info `15`、Redirect `5`） | `nmap -PP` / `-PM` 绕过简单禁 Ping 规则 | **Stage 4 直接丢弃** — 严格 RFC 白名单（IPv4 仅放 `0/8/3/11/12`；IPv6 仅放合法 NDP `134–136`、`1–4`、`128/129`），其余一律 `ICMP*_INVALID` |
| **ICMP OS 指纹识别** | `nmap -O`、`Sing`（Echo 带 `code != 0` 或 IPv4 选项） | **Stage 4 直接丢弃** — 拒绝 IPv4 选项（`ihl != 5`），且强制 Echo `code == 0` |
| **Ping Sweep（批量扫存活）** | `nmap -PE`、`fping` | **Stage 7 按需隐身** — 在 ICMP 放行规则前加一条 `icmp_type = 8, icmp_code = 0`（IPv6 为 `128`）的 `block_time = 0` DROP 即可拒 Ping 且保留 PMTUD |
| **Ping 洪水 / Ping of Death** | 高频 Echo 洪泛、超长分片 ICMP | **Stage 1 + 4** — 分片检查，先同源共享 20 PPS（默认只丢包），再进 `ICMP_ECHO_RL` 与 `ICMP_ERR_RL` 各自 200 PPS 全局桶。 |
| **Smurf 广播/组播放大** | 伪造源 IP 向广播/组播发 Echo | **Stage 1 + 4 直接丢弃** — 由 bogon、组播/广播及 `my_ips` 校验拦截 |
| **伪造 ICMP 错误拆链 / 假 PMTUD** | 伪造 `type 3/11` 掐断连接或恶意压低 MTU | Stage 4 检查引用头源地址和协议，允许 IPv6 分片头 44。仅对 IPv4 `ihl == 5` 的 TCP/UDP 或 IPv6 直接承载的 TCP/UDP 检查端口非零。单源上限 20 PPS 先于 200 PPS 错误桶执行。 |

## 握手限速（TCP SYN、QUIC Initial 与 WireGuard Type 1）

到达 Stage 7 的纯 TCP SYN 与 UDP 握手（QUIC Initial、WireGuard Type 1）默认先跨目的端口**共用单源计数与封禁**，通过后再按协议和地址族检查独立的全局 1 秒预算（IPv4/IPv6 各自隔离，防止单一协议洪水互相饿死）。超出单源上限的报文立即丢弃或尝试封禁，不消耗全局预算：

| 握手类型 | 单源预算 | 全局 1 秒预算（IPv4 / IPv6 各自独立） |
|---|---|---|
| TCP 纯 SYN | 跨协议共用 | `1,500 PPS`（`TCP_SYN_GLOBAL_MAX_PPS`） |
| QUIC Initial | 跨协议共用 | UDP 共用 `500 PPS`（`QUIC_INITIAL_GLOBAL_MAX_PPS`） |
| WireGuard Type 1 | 跨协议共用 | UDP 共用 `500 PPS`（`QUIC_INITIAL_GLOBAL_MAX_PPS`） |

单族全局合计仍保持 `2,000 PPS`；单源阈值按来源是否持有有效护盾分级：

| 检查时的来源状态 | 仅丢包 | 尝试封禁（300 秒基础时长） |
|---|---|---|
| 无有效 IP 护盾 | 16–40 PPS | > 40 PPS |
| 持有有效 IP 护盾 | 41–200 PPS | > 200 PPS（无视护盾强制封禁） |

例如，单个无护盾源在同一窗口内发送 10 个纯 SYN 和 6 个 QUIC Initial 就会超过 15 PPS 上限；其他策略仍可按各自条件丢弃或封禁来源。开启 `ENABLE_PERCPU_LRU` 时，握手、全局/单 IP ICMP、孤儿 TCP ACK 预算与 Stage 7 `map_ip_stats`/`map_flow_stats` 均按 CPU 独立统计（全局上限等效乘以核数）；`map_outbound_udp_peer`、端口扫描与异常积分仍跨核共享。

## 限速规则与缓存流量

### 各类流量的限速生效范围总表

XDP 只处理入站报文。UDP egress 钩子观测本机发包，始终返回 1。

| 流量类型 | 是否受 Stage 7 `ip_*` / `flow_*` 规则约束？ | 实际走的限速路径 |
|---|---|---|
| **显式 `src_ip`/`src_ip6` 白名单**（排在限速 DROP 之前） | **否** | 无速率条件的源 ALLOW 首先命中时结束扫描。普通路径已更新计数。 |
| **未缓存入站流量** | 到达普通规则扫描时 | 流键含源地址、两端端口与协议，不含目标地址。 |
| **已缓存入站流量** | 有效命中跳过规则 | 命中不续期。过期或代号不符时未命中，不立即删除。授权或 ID 无效、跳过查询、超限也会重新扫描。超限会淘汰已检查的元组。 |
| **出站 TCP 与已连接 UDP 回包** | **否（完全豁免）** | Fast Path 直接 `ALLOW_OUTBOUND` 放行，不更新入站速率表，也不进入 Stage 7 |
| **未连接 UDP 回包** | **否（旁路）** | `cgroup_skb/egress` 四元组命中时直接走 `ALLOW_OUTBOUND_UNCONN`，可选复用 `map_flow_stats*` 执行单流只丢不封软限速（`UDP_UNCONN_SOFT`）。 |

### 缓存软阈值与规则排序原则

* **速率窗口** — 1 秒窗口包含当前包。BPS 按含报头的字节数计，每帧最多 65,535 字节。RX 总量使用完整的 `bpf_xdp_get_buff_len(ctx)`。
* **高速下载与 NAT 余量**：默认缓存软上限为单流 `20,000 PPS / 100 Mbps`、单 IP `30,000 PPS / 200 Mbps`。注意客户端高速下载（VPS → 客户端）时虽然入站 BPS 很低，但 1 Gbps 下载回传的密集 TCP ACK 仍可达约 `20,000–40,000 PPS`，设置 `ALLOW_CACHE_MAX_*_PPS` 和自定义 `flow_pps`/`ip_pps` 规则时需为此留出余量；已验证的出站 TCP 与已连接 UDP 回包完全绕过入站计数。
* **动态缓存软上限（`map_cache_caps`）**：每次发布规则表时，loader 与 CLI 按协议（TCP/UDP）在各速率维度独立取编译期上限（非零时为 `ALLOW_CACHE_MAX_* + 1`）与生效 DROP 规则最小正值阈值的较小值，随 `map_policy` 双 bank 原子切换。将某维度的编译期 `ALLOW_CACHE_MAX_*` 设为 `0` 仅关闭编译期上限，不会关闭生效 DROP 规则提供的动态阈值。动态阈值仅驱逐五元组回退 Stage 7 并在超限期间禁止重新缓存，不会单独吊销入站 IP 护盾（仅超过编译期 `ALLOW_CACHE_MAX_IP_*` 安全上限时才吊销护盾）。
* **建议顺序** — 无速率条件的源 ALLOW → 速率 DROP → 服务 ALLOW → PMTUD ICMP → 兜底 DROP。建议先用 `block_time = 0`。正值即使只命中单流也会请求封禁整个源地址。

### 出站旁路与服务端口

出站旁路既不依赖固定的 `OUTBOUND_PORT_MIN..MAX` 临时端口段，也无需收缩宿主机 `net.ipv4.ip_local_port_range`：

* **双银行双栈服务端口位图（`map_service_ports`）**：Loader 与 CLI 按死规则剪枝后各地址族的可达规则生成 4 张 16 KiB 位图（槽 `0..1` 为 UDP 银行 0/1，槽 `2..3` 为 TCP 银行 0/1），随 `map_policy` generation 原子切换。显式允许入站的服务端口、无源限制的宽泛 ALLOW，以及缺少兜底 DROP（默认 PASS）的协议与地址族组合均保守排除；仅限定 `src_ip`/`src_ip6`、未指定目的端口的管理员白名单不会排除全部端口。位图用于兼容模式 UDP、存量未追踪 UDP socket 的冷纳管，以及 Stage 7 DROP 的出站护盾豁免（TCP 回包识别不再查此表）。
* **TCP（`map_outbound_tcp_peer`）**：`xdpfw_sockops` 将主动建连写入 `map_outbound_tcp_peer`（四元组 → socket cookie，`OUTBOUND_TCP_PEER_MAX = MAX_ALLOW / 4`），并跳过回环地址（`127/8`、`::`/`::1`）以避免表项抖动与 `STATE_CB` 开销。已建立/关闭中连接的回包要求存在有效记录、本 netns 的 `sock_ops` 钩子处于活跃状态且 socket 状态匹配；首个 `SYN+ACK` 与 `RST+ACK` 可在 `ACTIVE_ESTABLISHED` 回调前命中 `SYN_SENT`。被动建连会清除旧记录，`BPF_TCP_CLOSE` 则先核对 cookie 再删除。
* **UDP（`map_outbound_udp_peer`）**：兼容模式（`UDP_SOCKET_ID=0`）排除服务端口，已连接 socket 命中即放行，未连接 socket 需精确 TX 授权；身份模式（`UDP_SOCKET_ID=1`，Linux ≥ 6.12 且具备内核 BTF 时自动启用）下无论是否 `connect()` 均统一校验当前 socket cookie 与 TX 授权，不再依赖服务端口。共享 LRU `map_outbound_udp_peer` 以完整四元组为键（40 B，含 cookie 时 48 B），8 B 过期时间默认 30 秒，由 `xdpfw_udp_tx` 在剩余不足半个 TTL 时惰性续期。
* **UDP socket 身份与被动对端隔离**：身份模式下，`xdpfw_udp_new`（`cgroup/sock_create`）在 UDP socket 创建时即初始化 `map_udp_passive` 存储，`xdpfw_udp_rx`（`cgroup_skb/ingress`）将无有效授权就送达本机的远端 `(ip, port)` 写入 64 位布隆位图，防止入站服务端回包被误当成主动出站授权。回环、未指定与组播/广播报文会被直接跳过而不毒化位图，外部包的无法解析报头（IPv4 选项/分片、IPv6 扩展头或截断报头）则保持 fail-closed（置 `~0ULL`）。被动位图不随授权过期清空（全满后该 socket 无法新建授权），`map_passive_open` 用于区分自然凑齐的第 0/63 桶与冷启动待纳管标记。多成员 `SO_REUSEPORT` 组（`num_socks != 1`）不通过身份校验，单独设置 `SO_REUSEADDR` 不受影响。三个 UDP 钩子（`xdpfw_udp_tx`、`xdpfw_udp_rx`、`xdpfw_udp_new`）在 `map_udp_egress_active` 武装前均保持静默。
* **冷启动纳管与降级**：缺乏 `map_udp_passive` 的存量非服务端口 socket 可在启动后 60 秒窗口（`OUTBOUND_UDP_COLD_SEC`）内通过 TX 自动纳管；未显式 `bind(非零端口)` 的自动端口客户端（`SOCK_BINDPORT_LOCK == 0`）即便超过 60 秒窗口仍可纳管。当钩子不可用、记录被 LRU 淘汰或经 NAT 改写导致四元组不匹配时，报文回退至普通 Stage 7 入站策略。

## 封禁生命周期、异常积分与统计口径

综合异常积分（`map_abuse`）独立于端口扫描表（`map_port_scan`），按源 IP 跨协议与端口累计。首次有效计分建立完整窗口（默认 `balanced` 为 60 秒）；窗口内新增有效积分且仍低于阈值时，若剩余期限不足半个窗口，会滑动延长至 `now + window / 2`（零权重排空、冷却拒绝、退分与已达阈值重试均不延长窗口）。累计达到阈值后尝试基础封禁，并支持在 `xdpfw.conf` 中通过 `abuse_profile` 热切换档位：

| `abuse_profile` | 积分阈值 | 时间窗口 | 基础封禁 | 阶梯递增（上限 / 安静递减） |
|---|---:|---:|---:|---|
| `relaxed`（宽松） | 14 | 60 s | 600 s（10 分钟） | `×2`（`10m → 20m → 40m → 80m → 2.7h`，封顶 `6h`；每安静 `12h` 降 1 级） |
| `balanced`（均衡，默认） | 10 | 60 s | 1,800 s（30 分钟） | `×4`（`30m → 2h → 8h → 32h → 3d`，封顶 `72h`；每安静 `24h` 降 1 级） |
| `strict`（严格） | 6 | 120 s | 3,600 s（1 小时） | `×4`（`1h → 4h → 16h → 64h → 7d`，封顶 `168h`；每安静 `24h` 降 1 级） |

* **重试保留原护盾等级**：达到阈值时会记录触发事件的护盾等级，后续异常入口或 Stage 7.5A 统一待封排空均不能扩大原有封禁权限；写封禁失败时保留积分与原始等级，退分使积分回落至阈值以下后，下次重新达标再按新事件确定等级（内部位布局见[调用链与热点说明](hotspot_callchains.md)）。
* **热切换 `abuse_profile`**：保留已有封禁。收紧阈值（如 `balanced` → `strict`）时，loader 会在规则提交成功后、下发新阈值前清空 `map_abuse`/`map_abuse6` 中的待结算积分与冷却状态（保留 `ban_hist` 阶梯历史，仅无历史时删除条目），避免存量低分来源瞬间被误封；若任一表清理失败或未遍历完整，则中止重载并回滚策略 Map（已清积分不回退）。保持或放宽阈值时则保留存量积分与旧窗口（如 `strict` → `relaxed` 沿用 120s 窗口）。
* **共享阶梯历史（`ban_hist`）**：启用 `ENABLE_ABUSE_STRIKES` 时，`abuse_profile` 同步联动 `PORT_SCAN` 与开启封禁的 `JUNK` 基础时长，并驱动同地址族内按源共享的自动封禁阶梯递增（各自动封禁原因保留各自基础时长，静默衰减按 10 分钟刻度自上次封禁到期惰性结算）。Stage 7 显式 `FILTER_DROP` 保持自定义 `block_time`，不参与阶梯递增。
* **IPv6 `/64` 前缀聚合**：默认开启 `ENABLE_IPV6_PREFIX64_TRACKING` 后，`map_abuse6`、`map_port_scan6`、`map_syn_rl6` 与 `map_icmp_rl6` 按 `/64` 前缀聚合，防止轮换后缀重置积分或绕过限速；相应地，同 `/64` 内不同地址共享异常积分、保存的护盾等级、冷却、退分、阶梯历史、单个 `/128` 触发的显式白名单空连退分或护盾扫描清零，以及 Stage 7.5A 待封排空（按最先到达的同 `/64` 触发包 `/128` 写入封禁），而 `map_block6` 与护盾保持 `/128`（注释该宏可整体回退至 `/128`）。

| 事件 | 积分 | 阶梯历史（`ban_hist`） |
|---|---|---|
| 积分窗口到期 | 重置 | 保留 |
| SYN / 空连接退款 | 对应减少 | 保留 |
| `ABUSE_STRIKE` 成功封禁 | 清除 | 更新并保留 |
| 已有封禁覆盖当前请求（`BLOCK_ALREADY_APPLIED`） | 清除对应 `ABUSE_STRIKE` 积分 | 不额外升级 |
| 封禁写入失败 | 保留 | 不升级 |
| 手动封禁 / 解封（`xdpfw-add` / `xdpfw-del -m 2`） | 删除 | 删除 |
| 普通规则热更新 | 保留 | 保留 |
| 收紧 `abuse_profile` 阈值 | 清除 | 保留 |
| 放宽 `abuse_profile` 阈值 | 保留 | 保留 |
| LRU 淘汰 | 丢失 | 丢失 |
| 服务重启 | 不恢复 | 根据恢复的长期封禁近似重建 |

`preserve_blocks` 不持久化完整的异常积分和阶梯历史；启动时 `seed_escalated_levels_from_blocks()` 会扫描完整的已恢复 `map_block`/`map_block6`，仅根据剩余时长超过基础封禁时长的临时封禁近似推断初始等级（IPv6 `/64` 聚合下，同前缀多条封禁合并时取最高等级，同等级取更晚的到期刻度）。

### 计分与屏蔽/豁免总表

| 计分项 | 分值 / 触发条件 | 冷却与退分 | 豁免（不计分 / 屏蔽策略） |
|---|---|---|---|
| **畸形协议包**（Stage 5/6：非法/无选项 SYN、无 Cookie SYN+Data、非法 QUIC/WG） | `+3` | 无冷却 / 不退分 | 不可封禁源、受信源 `map_trusted_ip*` 与活跃**出站** IP 护盾（**不豁免入站护盾**；违规单包本身仍丢弃） |
| **被丢弃孤儿 TCP**（Stage 7 不适用或超过全局 ACK 预算时） | `+2` | 无冷却 / 不退分 | 不可封禁源、受信源、显式 `src_ip`/`src_ip6` 白名单、活跃**出站** IP 护盾、预算内放行的 ACK（**不豁免入站护盾**） |
| **半连接纯 SYN**（Stage 7 监听端口 + 命中缓存时长为正的 ALLOW 且未超限） | `+2` | 3s 冷却 / `PASSIVE_ESTABLISHED_CB` 最多退 `2` | 不可封禁源、受信源、有效 IP 护盾、显式 `src_ip`/`src_ip6` 白名单、`allow_time = 0`、`sock_ops` 未激活 |
| **空连 / 拒握断开**（`sock_ops` `BPF_TCP_CLOSE`：`rx == 0` 或 `acked <= 16`） | `+2` | 2s 冷却 / 正常交互断开最多退 `2`；达阈值撤 `inbound` 护盾与 `udp_id` | 不可封禁源或受信源（`map_trusted_ip*`）。护盾不豁免。Stage 7.5 显式源 ALLOW 尝试退还已累计的空连分。 |
| **端口扫描 `PORT_SCAN`**（独立 LRU：600s 内 ≥ 3 个不同的可计分目的端口，记最近 2 端口） | 累计 `3` 次计分后尝试封禁 | 不退分；单端口或双端口交替不涨分 | 不可封禁源、受信源、活跃**出站** IP 护盾（仅非纯 SYN 报文；纯 SYN 不豁免出站护盾）、显式 `src_ip`/`src_ip6` 白名单、带 `src_ip`/`src_ip6`/速率/`block_time > 0` 的 DROP（**不豁免入站护盾**） |

### `sock_ops` 回调机制

* **被动握手退分（`BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB`）**：内核完成三次握手后最多退还 `2` 分（1 次待退 SYN 积分；IPv4-mapped IPv6 对端记入 IPv4 积分表），保持畸形/孤儿分、计分窗口与 SYN 冷却不变，且永不借此授予流缓存或 IP 护盾。在 `src/common/config.h` 中将 `ABUSE_WEIGHT_HALF_SYN` 设为 `0` 仅关闭半连接计分，不影响其余 `sock_ops` 功能。
* **被动连接关闭（`BPF_SOCK_OPS_STATE_CB` → `BPF_TCP_CLOSE`）** — 默认对 `bytes_received == 0` 或 `bytes_acked <= 16` 的连接按源每 2s 最多记 `+2` 分。有实际收发时最多退还 2 分待退断连积分。达到阈值时，回调吊销入站信任和 `udp_id`。后续符合条件的报文到达 Stage 7.5A 且积分仍达标时才可能写入封禁表。
  * 短回复和健康检查也可能满足条件。回调无法识别具体应用层拒绝原因。设 `ABUSE_EMPTY_CONN_MAX_ACKED=0` 仅统计零接收断连，或设 `ABUSE_WEIGHT_EMPTY_CONN=0` 关闭断连计分。`bytes_received` 表示本机 socket 收到的数据量，`bytes_acked` 表示本机发出且已被对端确认的数据量。即使客户端发来请求，连接仍可能满足短回复条件。调参前应核对正常响应大小和探测行为。对于建连后不发数据也不主动关闭的 L7 占坑攻击（Slowloris），在服务端超时踢出前不会触发 `BPF_TCP_CLOSE`，应由应用层（如 Nginx 的 `client_header_timeout` / Caddy 的 `read_header_timeout` 与单 IP 并发连接限制）负责兜底。
* **主动出站护盾预热（`BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB`）**：本机主动建连成功时顺手刷新对端 `outbound` 护盾。开启旁路时，即使关闭护盾仍追踪主动连接；被动建连清除旧记录，关闭时先核对记录中的 cookie 再删除。

异常积分不逐点打日志，每个包仅对应一个最终判决。例如默认 `balanced` 档位下，同一窗口内的 4 个非法 QUIC 包中，前 3 个在 UDP 层记 `QUIC_INVALID`，第 4 个升级封禁成功时在 FILTER 层记 `ABUSE_STRIKE`；若写封禁失败，在当前积分窗口有效且满阈值期间会进入约 250 ms 的重试退避并记 `ABUSE_STRIKE_FAILED`。

### `block_time` / `allow_time` 交互矩阵

下表的 ALLOW 行描述普通服务规则。显式源 ALLOW（IPv4 或 IPv6 前缀长度大于零，且无速率条件）在 Stage 7.5 提前返回，跳过 socket 校验并保留 NORMAL，满足其余缓存条件即可尝试写入。

| 规则与参数 | 缓存与护盾行为 | 触发 / 跳过的自动防护 |
|---|---|---|
| DROP，`block_time > 0` | 请求封禁源地址。不可封禁源始终豁免，受信源仅在 DROP 未指定源时豁免。入站护盾无效，出站护盾仅对非纯 SYN 的 TCP/UDP 报文在非服务端口（`!is_service_port_bank`）且未超缓存上限时有效。 | 跳过 `PORT_SCAN`。`log = true` 时新增或延长封禁请求立即记录。 |
| **DROP + `block_time = 0`** | 只丢包，不直接封禁 | **喂给 `PORT_SCAN`**（前提：无 `src_ip`/`src_ip6`、无速率条件、有 L4 端口）；`log = true` 自动每规则每秒最多抽样 1 条 |
| ALLOW，`allow_time > 0`（TCP/UDP） | 未超限且符合条件时，不带 SYN/RST/FIN 的 TCP ACK 可写入 `map_allow` 并签发入站护盾。UDP 仅可写入 `map_allow` 和 `udp_id`。 | 普通 socket 守卫要求 TCP 已建立才能缓存，开启扫描跟踪时检查 UDP 监听。有效命中跳过规则。 |
| **ALLOW + `allow_time = 0`** | 不签发 `map_allow` 和入站护盾 | 跳过 `HALF_SYN`。未获显式豁免时仍执行普通守卫。 |

### 地址信任与单包豁免

* **逐包判定** — `RULE_IS_EXPLICIT_SRC_ALLOW` 要求首条命中为带 `src_ip` 或 `src_ip6` 且无速率条件的 ALLOW。零值也算速率条件。Stage 7.5 在相应功能开启时尝试退还空连分、为纯 SYN 清理旧元组，随后跳过握手限速、待处理封禁、socket 检查、扫描、孤儿与半开处理。符合条件时仍可按 NORMAL 模式缓存。
* **按地址判定** — 加载器与 CLI 从启用且未被裁剪的规则生成 `map_trusted_ip` 和 `map_trusted_ip6`。没有正值速率阈值的源 ALLOW 即使限定目标或设置 `allow_time = 0`，也可能跨端口授予信任。信任直接跳过 Stage 4 单 IP 与全局 ICMP 限速（不计入桶、不丢包也不触发 `ICMP_IP_RL` 封禁），并抑制新增异常与扫描计分、`block_src{4,6}_with_log` 自动封禁和通用 DROP 封禁。它不直接放行、不取消已有封禁、不免除 Stage 7 单源/单流限速检查，也不覆盖显式指定源的 DROP。`filter_has_rate_cond` 只检查正值阈值。因此速率字段显式为零时仍可成为受信候选，但不满足上面的单包豁免。
* **冲突处理** — IPv4 规范化 `/1`–`/32`、IPv6 规范化 `/1`–`/128`（均跳过 `/0`），同一前缀以首次记录为准：ALLOW 记 `1`，仅指定源的无条件 DROP（不得附加目标、协议、速率、长度、TTL 或 TOS 条件）记 `0`，先记录的覆盖性 DROP 会阻止后续 ALLOW 写入，双栈均按最长前缀 LPM 树查询。

### 端口扫描策略与封禁并发控制

默认端口扫描策略在 600 秒窗口内检测到未受信且可封禁的源 IP 访问 3 个不同的可计分目的端口时，尝试 1,800 秒基础封禁（随 `abuse_profile` 联动）：始终忽略入站护盾，且触发封禁的当前包为纯 TCP SYN 时同时忽略出站护盾（非纯 SYN 与 UDP 仍尊重活跃出站护盾）。计数器仅记录最近 2 个计分端口，因此重复访问单个端口或在 2 个端口间交替不会触发封禁；ALLOW 路径上探测未监听端口也会计分，且 TCP 与 UDP 共享同一目的端口历史。扫描封禁在 FILTER 层使用 `PORT_SCAN` / `PORT_SCAN_FAILED`（写入失败在当前扫描窗口有效期内进入精确 250 ms 退避，判定同为 `now <= expire`）。即使提高阈值也只记两个端口。达到阈值后，符合条件的重复端口也可在退避结束后触发重试。

端口扫描表与综合异常积分表按协议族分属独立 LRU Map：LRU 淘汰可能丢弃未达阈值的中间分与阶梯历史；多核并发计分可能存在轻微竞态；成功升级 `ABUSE_STRIKE` 封禁时会清空积分并保留 `ban_hist`（若无阶梯历史则删除条目）。普通规则重载不重置积分表（仅 `abuse_profile` 阈值收紧时清空 `map_abuse`/`map_abuse6`），封禁快照也不持久化完整积分与阶梯历史。

命中活跃封禁的报文在规则表之前直接丢弃且不刷新截止时间。并发自动封禁请求只保留更长的截止时间或已有永久封禁，而手动封禁可缩短或覆盖二者；封禁过期后，在 GC 清理旧条目之前新的违规即可开启下一轮封禁。

`map_ban_guard` 串行化单 IP 封禁写入并在释放守卫前同步吊销 UDP 准入令牌与入站/出站 IP 护盾；对于 `block_time` 为正值的动态 DROP 与极端握手速率，即使持锁写封禁表失败仍会吊销护盾与授权，而抢锁失败的写入者绝不撤盾。

### 自动 IPv4 `/24` 与 IPv6 `/64` 网段封禁升级（纯用户态）

* **触发条件与默认值**：依赖 `ENABLE_IP_RANGE_DROP` 与 `auto_subnet_ban_threshold` / `auto_subnet_ban_time`（默认 `-1` 跟随 `abuse_profile` 单 IP 阶梯封顶 `max_hours` 的 `2×`：IPv4/IPv6 `relaxed` 32/8 & 12h、`balanced` 16/4 & 6 天、`strict` 8/2 & 14 天；设为 `0` 关闭）。完全在用户态 IPv4/IPv6 `map_block*` GC 中执行（`apply_auto_subnet_bans()`，0 BPF 开销）。
* **四重安全护栏与写入前复核**：同一 `/24` 或 `/64` 达到阈值后，须通过不可封禁段、`my_ips`/`my_ip6s`、`map_trusted_ip*` 双向重叠与 `map_allow_ip*` 活跃护盾四重护栏（出站护盾始终否决；入站护盾仅在 IPv4 `/24` 下将确认阈值翻倍至 `2×threshold`，单租户 IPv6 `/64` 不翻倍）。跳过永久父前缀（`val == 0`）或剩余 TTL `>= 50%` 的精确临时网段后，`confirm_subnet()` 在写入前逐项重查采样到的去重单 IP 在 `map_block*` 中的实时状态，过滤跨批次已过期、手动解封或被淘汰的条目（逐项复核不构成原子快照）。
* **稀疏投影、单 IP 释放与持久化**：确认通过的前缀经用户态稀疏 LPM 投影批量暂存并提交（`stage_range()` → `commit_ranges()`，保留被覆盖临时子网的独立期限并在 `preserve_blocks = 2` 时持久化 `ranges`）；随后在 `map_ban_guard*` 下释放被覆盖的临时单 IP（`0 < until <= subnet_deadline`），`preserve_blocks = 2` 且有释放时持锁刷新 `blocks` 快照，最后释放策略锁并记录 `[SUBNET_BAN]` 与 rollup。完整流程图见 [用户态 GC · 单 IP 与 `/24` / `/64` 封禁生命周期](packet_flow.md#用户态-gc--单-ip-与-24--64-封禁生命周期)。

### 统计口径说明

累计模式日志包含启动时从快照恢复的条目。例如 `Bans (total) total=160 restored=128 applied=32 cancelled=0` 表示启动恢复 128 条加上本次运行成功写入自动封禁 32 次。`total` 计入新增与续期，不随过期或手动解封减少，因此不代表当前活跃封禁数。

* `Logs dropped`：仅统计 256 KiB ringbuf 预留失败，不含主动抽样节流，随累计/增量模式切换。
* `restored`：启动时从快照成功导入的 IPv4 与 IPv6 封禁总数（含手动封禁）。
* `total`：等于 `restored + applied`（不含运行期手动 CLI 封禁、豁免、写入失败或取消请求；不随过期/解封减少，不代表当前活跃封禁数）。增量模式（`stats_per_second = true`）下 `Auto bans (delta)` 仅报告采样周期内的 `applied` / `cancelled` 增量。
* `applied`：统计自动新增封禁与延长封禁期限的成功写入次数（并发请求已被现有期限覆盖时仅计丢包、不重复写封禁或事件）。
* `cancelled`：为保持 `[STATS]` / `[ROLLUP]` 报表格式兼容保留的恒 `0` 计数。
* `busy` / `full` / `error`：分别统计单 IP 守卫竞争、Map 容量/分配不足及其他 BPF 写入错误。

## 核心数据面工程设计

* **双缓冲规则表（`map_filters` / `map_policy`）**：`map_filters` 与逐 CPU 的 `map_filter_stats` 各分配 `2 * MAX_FILTERS` 个槽位（每区 `MAX_FILTERS` 项），其中 `map_filters` 与 `map_policy` 标记为 `BPF_F_RDONLY_PROG` 禁止 BPF 写入，计数器则由数据面更新。每次发布都会依据实际信任 Map 键值进行差量同步；仅当编译后的规则表发生变化时，才写入非活跃区、清空对应规则统计并原子切换 `map_policy` 代次；若扫描前后 `policy_generation()` 不一致，包会在延迟或普通判决前直接按 `POLICY_SWITCH` 丢弃，而仅在最终写缓存前发现翻代则只跳过缓存插入。
* **`O(1)` 瞬时吊销全流缓存与防 ABA 令牌（`map_ban_guard` / `udp_id` / `ALLOW_GENERATION_BUSY`）**：`map_ban_guard` 故意采用非 LRU 的普通 `BPF_MAP_TYPE_HASH`，保证单 IP 封禁写锁永不被 LRU 驱逐；UDP 缓存绑定 64 位单调递增的 `udp_id` 令牌防止同一代内 ABA 复用，TCP 缓存以 `ALLOW_GENERATION_BUSY` 哨兵 + acquire/release 语义原子发布。自动封禁新增或延长时，`revoke_banned_peer()` 只需 O(1) 删除 `map_allow_ip`/`map_allow_ip6` 对应表项并将该来源记录中的 `udp_id` 字段置零（默认共享计数构建位于 `map_ip_stats`/`map_ip6_stats` 内，开启 `ENABLE_PERCPU_LRU` 时位于独立 `map_udp_id`/`map_udp_id6` 中），该 IP 的全部已缓存 5 元组瞬间失效，无需扫描 `map_allow`。
* **ICMP 错误内嵌原包校验**：Stage 4 会剥开 ICMP 错误报文（IPv4 `type 3/11/12`、IPv6 `type 1–4`）中引用的内层 IP/L4 头，校验内层源地址与协议（IPv6 引用中也允许分片头 `44`），并对无 IP 选项（`ihl == 5`）的 IPv4 及直接携带 TCP/UDP 的 IPv6 要求四层端口非零。需要注意的是，这些属于无状态一致性检查，本身无法验证错误报文的密码学真实性。
* **`.rodata.cfg` JIT 常量折叠与热端口快路径**：最多 4 个本机 IPv4/IPv6 与 ARP/NDP 开关冻结在 `.rodata.cfg`，在 BPF JIT 期常量折叠实现 **0 次 map lookup**（超 4 个地址才回落只读溢出表）；`HOT_TCP_PORTS`（80/443/8443）与 `HOT_UDP_PORTS`（443/8443）短路跳过 `JUNK_PORTS` 查表；`is_udp_amp_port()` 编译期折叠最大端口上界，高于上界直接跳过 out-of-line 查表。
* **无 Conntrack 的 SYN Cookie 感知与“延后授信”**：SYN 洪水触发内核 SYN Cookie 时，XDP 看到的第三次握手 ACK 对应的内核 socket 仍是 `BPF_TCP_LISTEN`。防火墙调用 `bpf_tcp_check_syncookie()` 放行合法 Cookie ACK，但**刻意不在此时签发 `map_allow` 或入站护盾**，必须等到后续 ACK 观测到 `BPF_TCP_ESTABLISHED` 才授信，防止未建连伪造包骗盾。此检查属于普通入站 socket 守卫。
* **双栈 IPv4-mapped IPv6（`::ffff:a.b.c.d`）跨栈归并与 `xdp_frags` 真实帧长**：IPv4 客户端访问双栈 `[::]` 监听端口时，`sock_ops` 自动剥离 `::ffff:` 前缀归并到 IPv4 的 `map_abuse`/`map_allow_ip`，避免绕过联动（`remote_ip4` 与 `remote_ip6[3]` 通过固定上下文偏移读取，即使关闭 `ENABLE_IPV6` 仍保持该归一化路径的验证器兼容性）；字节统计统一使用 `bpf_xdp_get_buff_len(ctx)` 兼容多页非线性 `xdp_frags`。

## Map 容量与 BPF 实现细节

### Map 容量与 `MEM_TIER`

默认使用共享计数器并在部署主机上实测。每核速率 Map（`ENABLE_PERCPU_LRU`）会按可能 CPU 核数倍增内存占用并改变限速语义；实际内核占用可在 `/proc/<loader-pid>/fdinfo` 中按唯一 Map ID 汇总 `memlock` 核查。通过 `make MEM_TIER=auto|1g|2g|4g|high`（`auto` 在本机内存 `≤ 1.5 GiB` 时选 `1g`）控制整体 LRU 容量，并可通过 `block_max_entries` / `block6_max_entries` 单独微调封禁表容量；调小容量会导致活跃条目提前被 LRU 淘汰。关闭 `ENABLE_ALLOW_CACHE` 时，五元组缓存表仍保留 1 槽以兼容 CLI，IP 护盾表容量不变。（本文仅介绍核心架构 Map，完整 Map 清单见 [`src/xdp/utils/maps.h`](../../src/xdp/utils/maps.h) 与 [`docs/zh-CN/codebase.md`](./codebase.md)。）

### XDP 挂载模式

默认按 `DRV/native` → `SKB/generic` 顺序尝试；`--skb` 强制通用模式；`--offload` 按硬件卸载 → DRV → SKB 顺序尝试。`strict_attach = true` 要求每张目标网卡均挂载成功，但仍允许模式回退；自动回退到 SKB 时会通过 `log_msg()` 记录具体失败原因（errno），并记住每张网卡的实际挂载模式用于卸载。

### BPF 循环选型

[`Makefile`](../../Makefile) 要求构建主机内核 ≥ 5.18（`BPF_CPU=v4` 需 Linux 6.6+ 与 Clang 18+），指令集版本与规则循环方式可独立选择；对象自带的 BTF 用于描述全局辅助函数签名，而下表中的“内核 BTF”要求适用于 UDP socket 身份模式、 `bpf_for` 规则循环以及 `xdpfw-trace` 报头抓包（`xdp_capture.o` 的 CO-RE 重定位，可用 `--btf PATH` 指定）：

| 目标内核 | 规则循环构建配置 |
| --- | --- |
| 6.6+ 且支持内核 BTF | 默认 `BPF_CPU=v4` + `USE_BPF_FOR`。 |
| 6.4–6.5 且支持内核 BTF | 传 `BPF_CPU=v3`，保留 `USE_BPF_FOR`。 |
| 5.18–6.3 或无 `/sys/kernel/btf/vmlinux` | 在 [`src/common/config.h`](../../src/common/config.h) 中注释 `USE_BPF_FOR`，保留 `USE_NEW_LOOP`（使用 `bpf_loop()`），低于 6.6 传 `BPF_CPU=v3`。 |

Clang 21+ 编译 v4 可能生成原生 acquire/release 指令（`Makefile` 在 Linux `< 6.15` 上默认拦截 `Clang >= 21` + `BPF_CPU=v4`）；若目标内核/JIT 不支持，可在 `src/common/config.h` 中开启 `DISABLE_BPF_ACQ_REL` 或改用 `BPF_CPU=v3`。

当两个宏同时定义时，`bpf_for` 优先；两者都关闭时退回普通有界循环。纯 SYN 选项解析器也独立使用 `bpf_loop()`，不受规则扫描循环选项影响；请在实际部署内核上验证构建产物。

已确认的出站回包在 Stage 2 前返回，入站缓存命中也会跳过规则扫描。其余流量在命中首条规则、首个空槽位或到达 `MAX_FILTERS` 时停止；调整高频规则顺序时需注意保持优先级语义。

### 过滤事件与 LibBPF 日志

默认构建通过 256 KiB ringbuf 上报事件。每条规则的 `log` 字段仅控制自身事件；端口扫描、异常积分、垃圾端口等独立防护即使所有规则均关闭 `log` 仍会正常上报封禁事件。

* 缓存命中跳过规则日志；新签发的 TCP 缓存准入可立即记录，其余符合条件的 ALLOW（含 UDP 缓存填充）按每规则槽位每秒最多抽样 1 条。
* 软丢弃（`block_time = 0`）、带护盾丢弃及不可封禁源/`map_trusted_ip*` 受信源丢弃共享每规则槽位每秒 1 条抽样（跨 IPv4/IPv6）；封禁写入失败有独立的每秒 1 条窗口；出站旁路日志独立使用 `map_outbound_log`/`map_outbound_log6`。
* 已被更长封禁覆盖的重复触发不会重复打事件；主动抽样不会增加 `Logs dropped`。
* 正常停服或启动回滚时，loader 会先卸载 XDP 再排空队列中的残余事件（上限 4,096 条）；强杀（`SIGKILL`/OOM）可能丢失尚未刷盘的缓冲事件。
* 事件日志没有全局总速率上限，繁忙主机请监控磁盘占用；编译期在 `src/common/config.h` 中注释 `ENABLE_FILTER_LOGGING` 可彻底关闭事件日志。
* 以 `-v 5` 及以上级别启动守护进程可在加载挂载阶段输出 LibBPF 诊断日志。
