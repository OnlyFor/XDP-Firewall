> [English](../architecture.md) | **简体中文**

# 架构与过滤流水线

本文档说明 XDP 报文处理流水线、TCP/QUIC 前置策略、限速与缓存生效范围、异常行为积分与 `sock_ops` 机制，以及 Map 容量和 BPF 内部实现细节。

逐分支判决见[数据包流转图](packet_flow.md)。跨阶段的封禁、缓存和统计入口见[函数反向调用链](hotspot_callchains.md)。

## 报文过滤流水线总表

所有入站报文按阶段顺序处理，首次命中丢弃或快路径放行即立即终止：

| 阶段 | 检查范围与功能 | 判决 / 效果 | 显式 `src_ip` 白名单能否绕过？ |
|---|---|---|---|
| **Stage 0** | 以太网与 ARP（`ENABLE_ARP_FILTER`：RFC 826 校验、目标 IP 归属 `my_ips`） | 丢弃非法/非本机 ARP；放行合法 ARP | 否 |
| **Stage 1** | L3 IPv4/IPv6 校验（`TTL/HopLimit=0`、LAND 攻击 `src==dst`、RFC 791 保留位 `0x8000`、线上 `::ffff:0:0/96`、跨族 ICMP）、bogon（`0.0.0.0/8`、`127.0.0.0/8`、源地址 `>=224.0.0.0/3`、`::1`、`ff00::/8`）、**全部 IP 分片**、目的地址校验（`my_ips`/`my_ip6s`） | 只丢不封 | 否 |
| **Stage 2** | 活跃源 IP 封禁表（`map_block`/`map_block6`）与可选静态 IPv4 CIDR 拦截树（`map_range_drop`） | 立即 `XDP_DROP`（纯只读热路径） | 否 |
| **Stage 3** | L4 协议白名单（仅允许 TCP、UDP、对应协议族 ICMP） | 丢弃其他 L4 协议及 IPv6 扩展头链 | 否 |
| **Stage 4** | ICMP/ICMPv6 边界校验、RFC 合法性校验与 NDP（分别受 `ENABLE_ARP_FILTER` / `ENABLE_NDP_FILTER` 门控：校验 RFC 格式并丢弃非本机 NS `135`，放行合法 RA/NS/NA，不做 RA/NA 加密防欺骗）、全局双桶 ICMP 限速（Echo 与 Error/PMTUD 各 200 PPS） | 放行合法 NDP；丢弃非法/超限 ICMP | 否 |
| **Stage 5** | TCP 边界、IPv4 选项、组播/广播、零端口、`TCP_JUNK_PORTS`、`TCP_SYNACK_REFLECTION`、`TCP_SYN_SPOOF_SPORTS`、非法 flags、纯 SYN 的 MSS/现代选项与 TFO 负载 | 丢弃（TCP 垃圾端口直接封禁；SYN 选项非法或无 TFO 携带数据可记 `+3` 异常分） | 丢包：否；自动封禁：是（`map_trusted_ip*`） |
| **Stage 6** | UDP 边界、IPv4 选项、组播/广播、零端口、`UDP_JUNK_PORTS`、`UDP_AMP_SPORTS`、`ENABLE_QUIC_PREFILTER`（UDP 443 QUIC v1/v2）、`ENABLE_WG_PREFILTER`（UDP 51820 WireGuard） | 丢弃（UDP 垃圾默认 `UDP_JUNK_BLOCK_TIME=0` 只丢不封；非法 QUIC/WG 记 `+3` 异常分） | 丢包：否；自动封禁：是（`map_trusted_ip*`） |
| **Fast Path** | 出站 socket 旁路、未连接 UDP 限速、未超限的有效五元组缓存 | 命中放行，端口超限丢弃，未连接 UDP 单源或单流超限延迟至 Stage 7.2 | 仅延迟路径检查显式源 ALLOW |
| **Stage 7** | 动态规则表（`filters`，首条命中即停）→ 全局与单 IP SYN/QUIC 限速、单 IP ICMP 限速 → 排空 `sock_ops` 待落盘封禁 → 入站 TCP/UDP socket 检查、`PORT_SCAN`、`HALF_SYN`、孤儿 TCP → 签发 `map_allow` 与入站护盾 | `XDP_PASS` 或 `XDP_DROP`（可选封禁） | 是（跳过 Stage 7 守卫并退还空连积分） |

### 部署限制与基础校验说明

本防火墙面向**宿主机本地服务**。若网卡未剥离 802.1Q VLAN 标签，XDP 不会匹配对应 EtherType；Stage 3 仅接受直连 TCP、UDP 和同族 ICMP，不覆盖 GRE、ESP、SCTP 及 IPv6 扩展头链。动态 ALLOW 规则无法覆盖前置阶段的丢弃。在目标宿主机启用严格挂载（`strict_attach`）前，请先确认 VLAN offload、隧道端点与容器端口映射情况。

即使关闭可选策略开关，Stages 4–6 仍始终执行 ICMP/TCP/UDP 报头边界校验，且以太网填充字节不能补足过短的 IP 负载。默认 TCP/UDP 前置过滤按顺序拒绝 IPv4 选项、组播/IPv4 受限广播目的地址及零源/目的端口，首个命中的拒绝条件决定统计原因。TCP 还会丢弃无选项纯 SYN，并要求携带数据的纯 SYN 具备合法 TCP Fast Open cookie；UDP 会拒绝零源端口（尽管 [RFC 768](https://www.rfc-editor.org/rfc/rfc768.html) 允许）。这些限制可能影响少数特殊客户端。开启 NDP 过滤时，合法的 RA/NS/NA 在 Stage 4 直接放行；其余合法 ICMP 进入规则表（不带四层端口）。

Stage 2 在任何 socket 豁免和缓存查询之前检查活跃封禁。封禁按源地址跨协议生效。自动封禁写入通过单 IP 守卫串行化且只会延长已有期限；手动封禁可缩短期限或覆盖永久封禁。GC 清理会在守卫保护下再次复核截止时间；启动导入快照时先写入全新的 Map 再挂载程序，导入期间无需吊销活跃授权。

**为什么这些前置默认拦截几乎不误伤正常业务：**
* **丢弃全部分片 + 必须放行 PMTUD**：现代公网 TCP 与 QUIC 默认启用路径 MTU 发现（`DF=1`）避免中途分片，而非首片不含四层端口且常被用来绕过无状态过滤或制造重组 DoS。正因 Stage 1 丢弃全部分片，默认拒绝策略下**务必**放行 PMTUD ICMP（IPv4 `type 3, code 4` 需要分片；IPv6 `type 2` 包过大），否则会出现经典的 **MTU 黑洞**（能连上 SSH 但 `ls` 卡死、TLS 能握手但大图/大响应加载不动）。
* **伪造/放大源端口（`TCP_SYN_SPOOF_SPORTS` 与 `UDP_AMP_PRIV_SPORTS`）**：拦截源端口 `80`/`443` 等仅针对**纯 SYN**（不含 `ACK`），正常网站回包必带 `ACK`，服务器绝不会拿 80/443 主动向你发纯 SYN；拦截 UDP 源端口 `53`/`123` 仅针对**目标为非同端口的特权端口（`dport < 1024 && dport != sport`）**，本机主动查 DNS/NTP 发往 `42000–43999` 的回包以及对称 NTP `123→123` 均完全不受影响。

## TCP、UDP 与 ICMP 防护设计差异

由于三种协议在连接状态、四层端口与防伪造能力上存在本质差异，各自采用不同的防护粒度与设计策略：

| 维度 | TCP（有连接、可验证握手） | UDP（无连接、易伪造源 IP） | ICMP / ICMPv6（控制与诊断，无四层端口） |
|---|---|---|---|
| **Stage 4–6 前置过滤** | `TCP_JUNK_PORTS`、非法 flags、SYN+ACK 反射、`TCP_SYN_SPOOF_SPORTS`、纯 SYN 选项（MSS + 现代选项）与 TFO 校验 | `UDP_JUNK_PORTS`、`UDP_AMP_SPORTS` / `UDP_AMP_PRIV_SPORTS`（反射放大源端口）、UDP 443 QUIC v1/v2 与 UDP 51820 WireGuard 首部粗筛 | Stage 4 边界校验、NDP（`ENABLE_NDP_FILTER`：放行合法 RA/NS/NA、丢弃非本机 NS）、**全局非 NDP ICMP 双桶独立限速**（各 `200 PPS`：**Echo/普通类** `ICMP_ECHO_RL` 与 **Error/PMTUD 类** `ICMP_ERR_RL`（v4 `type 3/11/12`、v6 `type 1–4`）分离计桶，防止 Ping 洪水饿死 PMTUD） |
| **单 IP / 握手限速** | 纯 SYN（全局 2k PPS + 单 IP 冷 15 / 热 40 / 撤盾 200 PPS） | 仅 **QUIC Initial**（`>=1200 B`）与 TCP 纯 SYN 共享同一套全局/单 IP 握手限速 | Stage 7 独立 `ENABLE_ICMP_IP_RL`（单 IP 默认 `20 PPS`，`ICMP_IP_BLOCK_TIME = 0` 只丢不封，豁免 NDP 与显式 `src_ip` 白名单） |
| **入站缓存与 IP 护盾** | 建连后签发 `map_allow`（5 元组）**+ `map_allow_ip` 入站 IP 护盾**（放宽 SYN 放行上限 15→40 PPS 并豁免 `HALF_SYN`/孤儿计分；不豁免 `PORT_SCAN`/`JUNK_PORTS`/畸形包/空连） | 开放端口仅签发 `map_allow`（5 元组）+ `udp_id` 失效令牌，**永不签发全局 IP 护盾** | **永不进缓存、永不签发 IP 护盾**（无四层端口，且缓存会绕过 `ICMP_IP_RL` 及按 `type/code` 区分的规则如拒 ping + 放 PMTUD） |
| **出站旁路** | 已建立/TIME_WAIT 查 4 元组 socket，授予 **300s `outbound` IP 护盾** | **Connected UDP**：300s `outbound` 护盾；**Unconnected UDP（`[unconn]`）**：**不授护盾**，走独立 Tier 1/2 限速 | **不走** TCP/UDP 出站旁路；白名单模式下需在末尾 DROP 前显式放行 PMTUD（v4 `type 3 code 4`、v6 `type 2`） |
| **`sock_ops` 与 socket 校验** | `sock_ops`（半连接退分、空连/444 计分、出站护盾预热）+ `bpf_skc_lookup_tcp`（孤儿 ACK 预算与 SYN Cookie） | 无 `sock_ops`；`bpf_sk_lookup_udp` 判断本机监听存在性（未监听端口喂给 `PORT_SCAN`） | **不适用**（无传输层 socket 或端口，不参与 `PORT_SCAN`） |
| **跨协议共享防护** | 与 UDP 共享 Stage 2 `map_block`、跨协议 `PORT_SCAN`（最近 2 端口）、综合 `map_abuse` | 同左；任何封禁同时吊销 TCP 入站护盾与 UDP `udp_id` | 共享 Stage 2 `map_block`（已封源 IP 的 ICMP 直接丢弃）与 Stage 7 规则（`icmp_type`/`icmp_code` 双栈共用数值，需用 `dst_ip`/`dst_ip6` 拆分） |

## TCP 握手策略

纯 SYN 指 `SYN=1` 且 `ACK`/`RST`/`FIN` 均为 0。Stage 5 按以下顺序校验纯 SYN 与 AccECN / SYN+ACK 回包：

| 校验项 | 触发条件 | 处置 / 计分 |
|---|---|---|
| **零窗口 / 伪造源端口** | 纯 SYN 且 `window == 0` 或 `sport` 命中 `TCP_SYN_SPOOF_SPORTS` | 丢弃（`TCP_BAD_SYN`）+ 立即垃圾端口封禁（受信源/不可封禁源豁免） |
| **MSS 与选项帧校验** | 缺失 MSS、选项长度畸形、携带 SACK 数据块，或 `MSS < 256` B（正常公网 MSS 通常为 `1220–1460` B） | 丢弃（`TCP_BAD_SYN`）+ `+3` 异常分 |
| **现代 TCP 选项要求** | 默认开启 `ENABLE_TCP_SYN_MODERN_OPTS` 且除 MSS 外缺失 WScale / SACK-Permitted / Timestamps / 合法 TFO 之一 | 丢弃（`TCP_BAD_SYN`）+ `+3` 异常分（其余格式合规的未知选项直接跳过） |
| **纯 SYN 携带载荷** | 纯 SYN 带载荷但无合法 TFO Cookie（仅 Cookie 请求不允许带数据；Cookie 合法性由内核协议栈验证） | 丢弃（`TCP_SYN_DATA`）+ `+3` 异常分 |
| **SYN+ACK 反射 / 非法 AE+ECE** | `SYN+ACK` 目的端口不在 `OUTBOUND_PORT_MIN..MAX`，或 `AE=1 && ECE=1` | 只丢不封（`TCP_SYNACK_REFLECT` / `TCP_BAD_CWR`） |
| **需 socket 校验的 AccECN `SYN+ACK`** | 出站端口段内带 `CWR` 或 `AE` 的 `SYN+ACK` | `SYN_SENT` 放行并刷新出站护盾；`ESTABLISHED` 放行重传但不刷新护盾/不记日志；其他状态在规则前丢弃 |

#### TCP 扫描与滥用覆盖盘点

| TCP 扫描 / 滥用手法 | 常见工具 / 特征 | 防御机制 |
|---|---|---|
| **畸形 Flags 扫描**（NULL / FIN / Xmas / SYN+FIN / SYN+RST） | `nmap -sN/-sF/-sX` | **Stage 5 直接丢弃**（`TCP_SYN_COMBO`、`TCP_NULL_SCAN`、`TCP_STEALTH_SCAN`、`TCP_BAD_FLAGS`） |
| **原始套接字 / 畸形 SYN 扫描**（缺 MSS/现代选项、`MSS<256`、伪造源端口） | `masscan`、`zmap`、`hping3`、僵尸网络 | **Stage 5** — 记 `+3` 异常分（伪造源端口直接走垃圾端口封禁） |
| **SYN 半连接隐蔽扫描**（只发 SYN 不完成握手） | `nmap -sS` | **Stage 5/7 + `sock_ops`** — 垃圾端口 1 包封；关闭端口进 `PORT_SCAN`；开放缓存端口记 `+2` `HALF_SYN`（3s 冷却） |
| **全连接空扫 / 端口探活**（建连后 0 字节断开） | `nmap -sT`、存活探测 | **`sock_ops`** — `ENABLE_ABUSE_EMPTY_CONN`（`rx==0`）记 `+2`（2s 冷却）并自动升级封禁 |
| **ACK / Window 扫描与孤儿洪水** | `nmap -sA/-sW/-sM`、伪造 ACK/RST 洪水 | **Stage 7** — `bpf_skc_lookup_tcp`（100 PPS 全局 ACK 预算；超预算及非 ACK 孤儿包直接丢弃，非临时端口记 `+2` 分） |
| **SYN+ACK 反射与 SYN 洪水** | 反射 SYN+ACK、异常 AccECN、SYN Flood | **Stage 5 + 7** — 拦截非 `42000-43999` 全部 SYN+ACK；全局 2k + 单 IP 15/40/200 PPS + SYN Cookie 感知 |
| **非法 SNI / WAF / `return 444` 拒连** | 扫证书、扫恶意 Host | **`sock_ops`** — `ENABLE_ABUSE_EMPTY_CONN`（`acked <= 16 B`）自动提权至 Stage 2 `map_block` |
| **L7 密码爆破 / 慢速应用层滥用**（握手合法且正常回包 `>16 B`） | SSH 爆破、HTTP 404 扫目录、Slowloris | **L7 边界** — 由 `sshd`/NGINX + `Fail2Ban`/`CrowdSec` 通过 `return 444`、`iptables DROP`（触发 `HALF_SYN` 提权）或 `xdpfw-add -m 2` 下沉封禁 |

## UDP 443 与 QUIC 粗筛

默认开启 `ENABLE_QUIC_PREFILTER`，在 Stage 6（**早于出站旁路、缓存和规则白名单**）检查 `QUIC_UDP_PORTS`（默认 UDP 443）首部。如果 443 端口复用给了 WireGuard / Hysteria2 / TUIC 等非标准 QUIC 协议，请在 [`src/common/config.h`](../../src/common/config.h) 中关闭 `ENABLE_QUIC_PREFILTER` 或修改 `QUIC_UDP_PORTS`；关闭 `ENABLE_UDP_JUNK_FILTER` 时也必须一并关闭 `ENABLE_QUIC_PREFILTER`。

校验依据 RFC 9000 / RFC 9287 的协议物理下限：
* **短首部（1-RTT）**：UDP 负载至少 **18 字节**（`1B` 标志头 + `≥1B` 包号 + `16B` AEAD 认证标签，合法加密 QUIC 包无法更短）。
* **长首部**：仅接受 QUIC v1/v2；源/目的连接 ID（SCID/DCID）长度上限 **20 字节**（RFC 9000 规定）；拒绝 **Retry** 包（Retry 仅由服务端发往客户端，客户端不会向服务端发送）；允许 **QUIC bit grease**（RFC 9287 中现代浏览器为防中间盒僵化随机翻转固定位的行为，放行避免误杀）。
* **Initial 包**：UDP 负载至少 **1,200 字节**（RFC 9000 强制客户端填充以防止 UDP 放大攻击并探测路径 MTU；后续 Initial 允许较短的服务端签发 DCID），与 TCP 纯 SYN 共享全局与单 IP 握手限速，且不命中、不写入入站五元组缓存。

## UDP 51820 与 WireGuard 粗筛

默认开启 `ENABLE_WG_PREFILTER`，在 Stage 6（**早于出站旁路、缓存和规则白名单**）对 `WG_UDP_PORTS`（默认 UDP `51820`）做轻量 WireGuard 首部粗筛：
* 放行标准消息类型与长度：Type `1` 握手发起（`148 B`）、Type `2` 握手响应（`92 B`）、Type `3` Cookie 回复（`64 B`）、Type `4` 数据/保活包（`≥ 32 B`）。
* **刻意不校验保留 3 字节（`payload[1..3]`）**，因此 Linux 内核 WireGuard、`wireguard-go`、Cloudflare WARP（复用保留字节存 `client_id`）、`xray-core`、`sing-box`、`mihomo` 均可正常通过。
* 非法探测（如 0 字节或随机 UDP 盲扫）直接按 `WG_INVALID` 丢弃并记 **`+3` 异常分**，即使本机未跑 WireGuard 也能提前封禁单端口扫 51820 的扫描器。若在 `51820` 上跑 AmneziaWG 混淆版或其他 UDP 服务，请在 [`src/common/config.h`](../../src/common/config.h) 中注释 `ENABLE_WG_PREFILTER` 或修改 `WG_UDP_PORTS`。

#### 为什么 Stage 6 只默认对 QUIC（443）与 WireGuard（51820）做协议粗筛？

| 公网高频被扫 UDP 端口 | 当前处理方式 | 为什么不做默认协议粗筛？ |
|---|---|---|
| **161 (SNMP)、1900 (SSDP)、5060 (SIP)、389 (CLDAP)、11211 (Memcached)、137–138、111、1434、5353、5683、623、19、69、27015** | **Stage 6 `UDP_JUNK_PORTS`**（默认 `UDP_JUNK_BLOCK_TIME=0` 只丢不封；设为 `> 0` 可 1 包直封） | 已在 Stage 6 直接无条件丢弃，比协议解析更狠、开销更低 |
| **443 (QUIC) 与 51820 (WireGuard)** | **Stage 6 `ENABLE_QUIC_PREFILTER` / `ENABLE_WG_PREFILTER`** | 端口与协议强绑定、无状态首部特征极强，拦截收益高且误伤极低 |
| **53 (DNS) 与 123 (NTP)** | 源端口反射在 `UDP_AMP_PRIV_SPORTS`（针对非同端口的 `dport < 1024`）；目的端口交由 Stage 7 | 扫描器常发合法标准查询（`ANY .`、NTP `monlist`）会绕过首部校验，且个人 VPS 常在 UDP 53 挂隧道；若不开公网 DNS/NTP，可将 `53`/`123` 直接加进自己的 `UDP_JUNK_PORTS` 或 Stage 7 DROP 更彻底（不影响本机出站查 DNS/同步 NTP，回包走 `42000-43999`） |
| **500 / 4500 (IKE) 与 1194 (OpenVPN)** | 交由 Stage 7（`PORT_SCAN`） | IKE 扫描器发合法 ISAKMP 头（且 Stage 3 已拦 ESP）；现代 OpenVPN `tls-crypt` 全加密首部，无状态粗筛会误杀正常客户端 |

## ICMP / ICMPv6 防护策略

Stage 4（严格无状态校验 + 全局双桶限速）配合 Stage 7（单 IP 限速 + 动态规则）覆盖常见 ICMP 扫描与攻击手法，同时保护 PMTUD 不被饿死：

| ICMP 扫描 / 攻击手法 | 常见工具 / 特征 | 防御机制 |
|---|---|---|
| **非标准类型存活探测**（Timestamp `13`、Address Mask `17`、Info `15`、Redirect `5`） | `nmap -PP` / `-PM` 绕过简单禁 Ping 规则 | **Stage 4 直接丢弃** — 严格 RFC 白名单（IPv4 仅放 `0/8/3/11/12`；IPv6 仅放合法 NDP `134–136`、`1–4`、`128/129`），其余一律 `ICMP*_INVALID` |
| **ICMP OS 指纹识别** | `nmap -O`、`Sing`（Echo 带 `code != 0` 或 IPv4 选项） | **Stage 4 直接丢弃** — 拒绝 IPv4 选项（`ihl != 5`），且强制 Echo `code == 0` |
| **Ping Sweep（批量扫存活）** | `nmap -PE`、`fping` | **Stage 7 按需隐身** — 在 ICMP 放行规则前加一条 `icmp_type = 8, icmp_code = 0`（IPv6 为 `128`）的 `block_time = 0` DROP 即可拒 Ping 且保留 PMTUD |
| **Ping 洪水 / Ping of Death** | 高频 Echo 洪泛、超长分片 ICMP | **Stage 1 + 4 + 7 联合防护** — Stage 1 丢弃全部分片；Stage 4 全局 Echo 独立桶（200 PPS `ICMP_ECHO_RL`）绝不饿死 Error/PMTUD 桶（`ICMP_ERR_RL`）；Stage 7 单 IP 20 PPS（默认只丢不封） |
| **Smurf 广播/组播放大** | 伪造源 IP 向广播/组播发 Echo | **Stage 1 + 4 直接丢弃** — 由 bogon、组播/广播及 `my_ips` 校验拦截 |
| **伪造 ICMP 错误拆链 / 假 PMTUD** | 伪造 `type 3/11` 掐断连接或恶意压低 MTU | **Stage 4 + 7 深度校验** — 剥开内嵌原包校验源 IP == 本机目的 IP、协议为 TCP/UDP/ICMP（ICMPv6 另含分片头 `44`）且端口非零 + Error 桶 200 PPS + 单 IP 20 PPS 限速 |

## 共享握手限速（TCP SYN + QUIC Initial）

默认构建下，纯 TCP SYN 与 QUIC Initial 跨目的端口共享每秒计数器，均在 Stage 7 放行路径上（显式 `src_ip` 白名单豁免与 DROP 规则之后）执行，防止发往关闭端口的洪水锁死白名单管理 SSH。全局超过 2,000 PPS 直接丢弃不封禁；其下按单源 IP 限速：

| 检查时的来源状态 | 仅丢包 | 尝试封禁 300 秒 |
|---|---|---|
| 无有效 IP 护盾 | 16–40 PPS | > 40 PPS |
| 持有有效 IP 护盾 | 41–200 PPS | > 200 PPS（无视护盾强制封禁） |

例如，单个无护盾源在同一窗口内发送 10 个纯 SYN 和 6 个 QUIC Initial 就会超过 15 PPS 上限；其他策略仍可按各自条件丢弃或封禁来源。开启 `ENABLE_PERCPU_LRU` 时，握手、全局/单 IP ICMP、孤儿 TCP ACK 预算、Stage 7 `map_ip_stats`/`map_flow_stats` 及未连接 UDP 单 IP/单端口限速计数均按 CPU 独立统计（全局上限等效乘以核数）；端口扫描与异常积分仍跨核共享。

## 限速规则与缓存流量

### 各类流量的限速生效范围总表

（注：XDP 仅处理网卡入站方向，不拦截本机出方向发包。）

| 流量类型 | 是否受 Stage 7 `ip_*` / `flow_*` 规则约束？ | 实际走的限速路径 |
|---|---|---|
| **显式 `src_ip`/`src_ip6` 白名单**（排在限速 DROP 之前） | **否** | 首条命中即放行，豁免后续 Stage 7 限速规则 |
| **入站未缓存流量** | **是（每包生效）** | 直接在 Stage 7 匹配 `flow_pps`/`flow_bps`/`ip_pps`/`ip_bps` 规则 |
| **入站已缓存流量**（`allow_time > 0`） | **仅在超过 `ALLOW_CACHE_MAX_*` 后生效** | 不超过软阈值（默认单流 `20,000 PPS / 100 Mbps`，单 IP `30,000 PPS / 200 Mbps`）时走 `ALLOW_CACHE` 跳过；超限后逐出缓存并回落 Stage 7 重扫（且单 IP 超出 `ALLOW_CACHE_MAX_IP_*` 会同步撤销非白名单源的入站护盾） |
| **出站 TCP 与已连接 UDP 回包** | **否（完全豁免）** | Fast Path 直接 `ALLOW_OUTBOUND` 放行，不更新入站速率表，也不进入 Stage 7 |
| **出站未连接 UDP 回包（`[unconn]`）** | **独立的 `OUTBOUND_UDP_UNCONN_*` 限速** | 在 Tier 1 限额内（默认单流 100 Mbps / 单 IP 120 Mbps / 单端口 240 Mbps）走 `ALLOW_OUTBOUND_UNCONN` 快速放行；端口超限直接丢弃，单源或单流超限时仅回落 Stage 7 检查显式 `src_ip` ALLOW 豁免，未豁免则软丢（Tier 1）或尝试 Tier 2 封禁（单 IP 200 Mbps） |

### 缓存软阈值与规则排序原则

* **1 秒窗口与帧长**：速率窗口为 1 秒（含当前包），BPS 计入完整 XDP 帧长（含报头，`bpf_xdp_get_buff_len(ctx)`）。
* **高速下载与 NAT 余量**：默认缓存软上限为单流 `20,000 PPS / 100 Mbps`、单 IP `30,000 PPS / 200 Mbps`。注意客户端高速下载（VPS → 客户端）时虽然入站 BPS 很低，但 1 Gbps 下载回传的密集 TCP ACK 仍可达约 `20,000–40,000 PPS`，设置 `ALLOW_CACHE_MAX_*_PPS` 和自定义 `flow_pps`/`ip_pps` 规则时需为此留出余量；已验证的出站 TCP 与已连接 UDP 回包完全绕过入站计数。
* **严格大于（`>`）与包含大于等于（`>=`）**：刚好等于 `ALLOW_CACHE_MAX_*` 时缓存命中仍跳过 Stage 7 规则，仅严格超过（`>`）非零软上限时才逐出缓存并触发重扫（设为 `0` 关闭该维度检查）；规则条件采用大于等于（`>=`）匹配。若想让某条自定义限速规则（如 50 Mbps）对缓存流生效，必须把对应的 `ALLOW_CACHE_MAX_*` 调到比它更低，或给重叠的 ALLOW 规则设 `allow_time = 0`。
* **推荐规则顺序**：**显式 `src_ip` 白名单 → 速率 DROP 规则 → 业务端口 ALLOW 规则（`allow_time = 300`）→ PMTUD ICMP 规则 → 末尾默认拒绝（推荐 `block_time = 0`）**。同一条规则内多条件按 **AND** 组合，**OR** 请拆成多条规则；建议先设 `block_time = 0` 观察再开启自动封禁（即使单流限速 DROP，只要 `block_time > 0` 首次命中也会封禁整个源 IP）。

### 未连接出站 UDP（`[unconn]`）双窗口确认机制

命中条件为本地目的端口落在 `OUTBOUND_PORT_MIN..MAX`（默认 `42000–43999`）且内核存在对应的未 `connect()` UDP socket（`BPF_TCP_CLOSE`），**有意不授予 IP 护盾**。请将 UDP 监听服务移出该区间。

| 防护层 | 默认阈值 | 超限行为 | 说明 |
|---|---|---|---|
| **单本地端口总桶** | `24,000 PPS` / `240 Mbps` | 在单源计数前直接丢弃（`UDP_UNCONN_PORT`） | 防止伪造源洪水打穿共享端口；端口饱和时连同显式源白名单一并丢弃 |
| **Tier 1 软限速** | 单流 `10k PPS / 100 Mbps`；单 IP `12k PPS / 120 Mbps` | 延迟至 Stage 7 检查显式 `src_ip` ALLOW 豁免；未豁免则只丢不封（`UDP_UNCONN_SOFT`） | 被 Tier 1 丢弃的包仍计入 Tier 2 单 IP 封禁阈值 |
| **Tier 2 双窗口硬封禁** | 单 IP `20,000 PPS` / `200 Mbps` | 首次超硬限只丢不封（保留授权）；下一个 1 秒窗口且间隔 ≥ `1,000 ms` 再次超硬限才封禁 `300 s`（`UDP_UNCONN_HARD`） | 安静窗口或空闲窗口打断确认；每核构建需两次确认落在同核，但触发的封禁全局跨核跨协议生效 |

可在 `src/common/config.h` 中调整 `OUTBOUND_UDP_UNCONN_CONFIRM_MS`（`1–1000`），或将 `OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS` 设为 `1`（即时封禁）、`OUTBOUND_UDP_UNCONN_BLOCK_TIME` 设为 `0`（只丢不封，修改需重编重启）。确认历史为瞬态，独立于重载与封禁快照；`xdpfw-del -m 2` 手动解封会跨核清理该源的未连接 UDP 计数。

## 封禁生命周期、异常积分与统计口径

综合异常积分（`map_abuse`）独立于端口扫描表（`map_port_scan`），按源 IP 跨协议与端口自首个计分包起在固定时间窗口内累计（默认 `balanced` 下 60 秒满 10 分尝试封禁 1,800 秒），支持在 `xdpfw.conf` 中通过 `abuse_profile` 热切换档位：

| `abuse_profile` | 积分阈值 | 时间窗口 | 封禁时长 |
|---|---:|---:|---:|
| `relaxed`（宽松） | 14 | 60 s | 600 s（10 分钟） |
| `balanced`（均衡，默认） | 10 | 60 s | 1,800 s（30 分钟） |
| `strict`（严格） | 6 | 120 s | 3,600 s（1 小时） |

热切换 `abuse_profile` 保留已有封禁。当向更严格档位切换（阈值下调，如 `relaxed`/`balanced` → `strict`）时，loader 会在规则提交成功后、下发新阈值前先清空 `map_abuse`/`map_abuse6`，避免存量低分来源瞬间被误封；保持或放宽阈值时则保留存量积分与旧窗口（例如 `strict` 切回 `relaxed` 沿用 120s 窗口）。在启用异常积分（`ENABLE_ABUSE_STRIKES`）且对应封禁开启时，新档位也会同步决定后续 `PORT_SCAN` 与 `JUNK` 封禁时长。

### 计分与屏蔽/豁免总表

| 计分项 | 分值 / 触发条件 | 冷却与退分 | 豁免（不计分 / 屏蔽策略） |
|---|---|---|---|
| **畸形协议包**（Stage 5/6：非法/无选项 SYN、无 Cookie SYN+Data、非法 QUIC/WG） | `+3` | 无冷却 / 不退分 | 不可封禁源与受信源 `map_trusted_ip*`（**不豁免入站/出站 IP 护盾**；违规单包本身仍丢弃） |
| **被丢弃孤儿 TCP**（Stage 7 非出站端口，不适用或超过全局 ACK 预算时） | `+2` | 无冷却 / 不退分 | 不可封禁源、有效 IP 护盾、显式 `src_ip` 白名单、预算内放行的 ACK |
| **半连接纯 SYN**（Stage 7 监听端口 + 命中缓存 ALLOW 且未超限） | `+2` | 3s 冷却 / `PASSIVE_ESTABLISHED_CB` 最多退 `2` | 不可封禁源、有效 IP 护盾、显式 `src_ip` 白名单、`allow_time = 0`、`sock_ops` 未激活 |
| **空连 / 拒握断开**（`sock_ops` `BPF_TCP_CLOSE`：`rx==0` 或 `acked<=16`） | `+2` | 2s 冷却 / 正常交互断开最多退 `2`；达阈值撤 `inbound` 护盾与 `udp_id` | 不可封禁源与受信源 `map_trusted_ip*`（**不豁免 IP 护盾**）；显式 `src_ip` 白名单进 Stage 7 亦原子退清全部待退空连分 |
| **端口扫描 `PORT_SCAN`**（独立 LRU：600s 内 ≥ 3 个不同的可计分目的端口，记最近 2 端口） | `3` 次即封 | 不退分；单端口或双端口交替不涨分 | 不可封禁源、出站端口 `42000-43999`（放行路径纯 SYN 除外）、显式 `src_ip` 白名单、带 `src_ip`/速率/`block_time > 0` 的 DROP（**不豁免 IP 护盾**） |

### `sock_ops` 回调机制

* **被动握手退分（`BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB`）**：内核完成三次握手后最多退还 `2` 分（1 次待退 SYN 积分；IPv4-mapped IPv6 对端记入 IPv4 积分表），保持畸形/孤儿分、计分窗口与 SYN 冷却不变，且永不借此授予流缓存或 IP 护盾。在 `src/common/config.h` 中将 `ABUSE_WEIGHT_HALF_SYN` 设为 `0` 仅关闭半连接计分，不影响其余 `sock_ops` 功能。
* **空连 / 拒握断连检测（`BPF_SOCK_OPS_STATE_CB` → `BPF_TCP_CLOSE`）**：对 `bytes_received == 0` 或 `bytes_acked <= 16`（`ABUSE_EMPTY_CONN_MAX_ACKED`，如 NGINX `return 444` 或 TLS Alert 拒握）的被动关闭每 2 秒最多记 `+2` 分；正常收发断开最多退还 `2` 分。达阈值时原子吊销 `inbound` 护盾与 `udp_id`，由下一个 XDP 包落盘封禁。
  * **为什么是 `≤ 16` 字节（以及为什么几乎无误伤）**：`bytes_acked` 统计的是服务端发出并被客户端 ACK 确认的纯 TCP 载荷字节数（不含 IP/TCP 报头和 SYN/FIN）。静默掐断（如 NGINX `return 444`）为 **0 字节**，TLS 致命告警拒握（如 `ssl_reject_handshake` / SNI 不匹配）在网络上仅 **7 字节**（`1B` 类型 `0x15` + `2B` 版本 + `2B` 长度 + `2B` 告警码）。相比之下，正常应用层协议的最短合法回包都远超 16 字节：HTTP/1.1（`HTTP/1.1 204 No Content\r\n\r\n`）至少 **27 字节**（带常见响应头通常 >100 字节），TLS `ServerHello` 单独就 **90–150+ 字节**（含证书 1–4 KB），SSH Banner 约 **25–40 字节**，SMTP/IMAP/FTP 欢迎语约 **20–50 字节**；叠加 2 秒冷却与正常断连退 2 分机制，常规业务几乎不会误伤。唯一需注意的例外是整条连接仅回复 `≤ 16` 字节的自研极简 TCP 探活（如只回 `OK\n` / `PONG\r\n`），可把探测源加入显式 `src_ip` 白名单、将 `ABUSE_EMPTY_CONN_MAX_ACKED` 设为 `0`（仅统计零接收断连），或将 `ABUSE_WEIGHT_EMPTY_CONN` 设为 `0`（关闭空连计分）。
* **主动出站护盾预热（`BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB`）**：本机主动建连成功时顺手刷新对端 `outbound` 护盾。

异常积分不逐点打日志，每个包仅对应一个最终判决（例如在默认 `balanced` 档位下，来自可计分新源在同一窗口内的 4 个非法 QUIC 包，前 3 个在 UDP 层记 `QUIC_INVALID`，第 4 个成功升级封禁时在 FILTER 层记 `ABUSE_STRIKE`；写入失败则进入 250 ms 退避记 `ABUSE_STRIKE_FAILED`）。

### `block_time` / `allow_time` 交互矩阵

下表的 ALLOW 行描述普通服务规则。显式源 ALLOW（IPv4 前缀长度大于零或指定 IPv6 源，且无速率条件）在 Stage 7.5 提前返回，跳过 socket 校验并保留 NORMAL，满足其余缓存条件即可尝试写入。

| 规则与参数 | 缓存与护盾行为 | 触发 / 跳过的自动防护 |
|---|---|---|
| **DROP + `block_time > 0`** | 直接写 `map_block`/`map_block6` 封 `block_time` 秒（无视入站护盾，仅在未超缓存限的出站端口豁免 `outbound` 护盾） | **跳过 `PORT_SCAN`**；首次封禁时立即写日志 |
| **DROP + `block_time = 0`** | 只丢包，不直接封禁 | **喂给 `PORT_SCAN`**（前提：无 `src_ip`、无速率条件、有 L4 端口、非出站端口 `OUTBOUND_PORT_MIN..MAX`）；`log = true` 自动每规则每秒最多抽样 1 条 |
| **ALLOW + `allow_time > 0`**（TCP/UDP） | 已建立 TCP 签发 `map_allow` + `map_allow_ip` 入站护盾；开放 UDP 只签发 `map_allow` + `udp_id`（不签发 IP 护盾） | 启用监听端口 `HALF_SYN` 计分；缓存命中跳过 Stage 7 规则直至超过 `ALLOW_CACHE_MAX_*`；活跃入站护盾放宽 SYN 放行上限（15→40 PPS）并豁免 `HALF_SYN`/孤儿计分（空连满阈值会撤盾），**不豁免** `PORT_SCAN`、`JUNK_PORTS` 与 Stage 5/6 畸形包计分；未监听端口不缓存且仍计入 `PORT_SCAN` |
| **ALLOW + `allow_time = 0`** | 不签发 `map_allow` 和入站护盾 | 跳过 `HALF_SYN` 计分；每包执行 Stage 7 限速规则；仍排空 `sock_ops` 待落盘封禁并检查未监听端口 `PORT_SCAN` |

显式 `src_ip`/`src_ip6` ALLOW 规则（无速率条件，无论 `allow_time` 或是否限定端口）均跳过 Stage 7 全局与单 IP 握手限速、单 IP ICMP 限速、`PORT_SCAN`、`HALF_SYN` 与孤儿计分，并原子退清空连分；同时 loader/CLI 会将这些活跃的显式源 ALLOW 前缀（跳过死规则并尊重前序无条件源 `DROP` 覆盖）同步至只读表 `map_trusted_ip`（IPv4 LPM 树）/ `map_trusted_ip6`（IPv6 哈希），在异常/扫描计分入口（`abuse_score4/6`、`abuse_empty_conn_impl`、`port_scan_strike4/6`）、`block_src{4,6}_with_log()` 自动封禁慢路径以及通用动态 `DROP`（`block_time > 0` 且未指定 `src_ip`/`src_ip6`）中直接豁免——即使触发 Stage 5/6 前置过滤或通用限速/兜底 DROP，违规单包仍会被丢弃，但受信管理源绝不会被累计异常分或自动写入封禁表（显式指定 `src_ip`/`src_ip6` 的 DROP 规则仍按配置封禁）。

### 端口扫描策略与封禁并发控制

默认端口扫描策略在 600 秒窗口内检测到可封禁源 IP 访问 3 个不同的可计分目的端口时忽略双盾并尝试封禁 1,800 秒（随 `abuse_profile` 联动）。计数器仅记录最近 2 个计分端口，因此重复访问单个端口或在 2 个端口间交替不会触发封禁；ALLOW 路径上探测未监听端口也会计分，且 TCP 与 UDP 共享同一目的端口历史。扫描封禁在 FILTER 层使用 `PORT_SCAN` / `PORT_SCAN_FAILED`（写入失败同样进入 250 ms 退避）。

端口扫描表与综合异常积分表按协议族分属独立 LRU Map：LRU 淘汰可能丢弃未达阈值的中间分；多核并发计分可能存在轻微竞态；成功升级封禁时会清空自身积分。普通规则重载不重置积分表（仅 `abuse_profile` 阈值收紧时清空 `map_abuse`/`map_abuse6`），封禁快照也不持久化未达阈值的积分。

命中活跃封禁的报文在规则表之前直接丢弃且不刷新截止时间。并发自动封禁请求只保留更长的截止时间或已有永久封禁，而手动封禁可缩短或覆盖二者；封禁过期后，在 GC 清理旧条目之前新的违规即可开启下一轮封禁。

`map_ban_guard` 串行化单 IP 封禁写入并在释放守卫前同步吊销 UDP 准入令牌与入站/出站 IP 护盾；对于带正 `block_time` 的动态 DROP、极端握手速率及已确认的未连接 UDP 滥用，即使持锁写封禁表失败仍会吊销护盾与授权（未连接 UDP 只要 claim 仍匹配即可重试），而抢锁失败的写入者绝不撤盾。

### 统计口径说明

累计模式日志包含启动时从快照恢复的条目。例如 `Bans (total) total=160 restored=128 applied=32 cancelled=2` 表示启动恢复 128 条加上本次运行成功写入自动封禁 32 次。`total` 计入新增与续期，不随过期或手动解封减少，因此不代表当前活跃封禁数。

* `Logs dropped`：仅统计 256 KiB ringbuf 预留失败，不含主动抽样节流，随累计/增量模式切换。
* `restored`：启动时从快照成功导入的 IPv4 与 IPv6 封禁总数（含手动封禁）。
* `total`：等于 `restored + applied`（不含运行期手动 CLI 封禁、豁免、写入失败或取消请求；不随过期/解封减少，不代表当前活跃封禁数）。增量模式（`stats_per_second = true`）下 `Auto bans (delta)` 仅报告采样周期内的 `applied` / `cancelled` 增量。
* `applied`：统计自动新增封禁与延长封禁期限的成功写入次数（并发请求已被现有期限覆盖时仅计丢包、不重复写封禁或事件）。
* `cancelled`：未连接出站 UDP 在持有守卫复验时被取消的封禁请求数。
* `busy` / `full` / `error`：分别统计单 IP 守卫竞争、Map 容量/分配不足及其他 BPF 写入错误。

## 核心数据面工程设计

* **双 Bank 无锁原子翻代与防跨代混读（`map_filters` / `map_policy`）**：`map_filters` 与 `map_filter_stats` 均采用 `2 * MAX_FILTERS` 双 bank 布局，且 `map_filters` 和 `map_policy` 标记为 `BPF_F_RDONLY_PROG`（XDP 只读）。热重载或 CLI 改规则时，用户态先写入非活跃 bank 并清零对应统计，最后单次原子递增 `map_policy`（`generation`）切流；XDP 在规则扫描**前后两次核对 `policy_generation()`**，若中途翻代则绝不混用新旧规则，也不签发脏缓存。
* **`O(1)` 瞬时吊销全流缓存与防 ABA 令牌（`map_ban_guard` / `udp_id` / `ALLOW_GENERATION_BUSY`）**：`map_ban_guard` 故意采用非 LRU 的普通 `BPF_MAP_TYPE_HASH`，保证单 IP 封禁写锁永不被 LRU 驱逐；UDP 缓存绑定 64 位单调递增的 `udp_id` 令牌防止同一代内 ABA 复用，TCP 缓存以 `ALLOW_GENERATION_BUSY` 哨兵 + acquire/release 语义原子发布。封禁触发时，`revoke_banned_peer()` 只需 O(1) 删除 `map_allow_ip`/`map_allow_ip6` 对应表项并将该来源记录中的 `udp_id` 字段置零（默认共享计数构建位于 `map_ip_stats`/`map_ip6_stats` 内，开启 `ENABLE_PERCPU_LRU` 时位于独立 `map_udp_id`/`map_udp_id6` 中），该 IP 的全部已缓存 5 元组瞬间失效，无需扫描 `map_allow`。
* **ICMP/ICMPv6 错误报文“内嵌原包”深度防伪与 OS 指纹拦截**：Stage 4 除严格 RFC Type/Code 白名单（拦截 Echo `code != 0` 的 Nmap/Sing OS 指纹探测及 Smurf 组播/广播目标）外，还会**剥开所有 ICMP 错误报文内嵌的原始 IP/L4 头**（v4 `type 3/11/12`、v6 `type 1–4`），校验内嵌源地址必须等于外层本机目的地址、内嵌协议仅限 TCP/UDP/ICMP（ICMPv6 额外允许 IPv6 Fragment Header `44`）且四层端口非零（IPv4 仅在无 IP 选项 `ihl == 5` 时校验内层端口），直接阻断伪造 ICMP 拆链与假 PMTUD 攻击。
* **`.rodata.cfg` JIT 常量折叠与热端口快路径**：最多 4 个本机 IPv4/IPv6 与 ARP/NDP 开关冻结在 `.rodata.cfg`，在 BPF JIT 期常量折叠实现 **0 次 map lookup**（超 4 个地址才回落只读溢出表）；`HOT_TCP_PORTS`（80/443/8443）与 `HOT_UDP_PORTS`（443/8443）短路跳过 `JUNK_PORTS` 查表；`is_udp_amp_port()` 编译期折叠最大端口上界，高于上界直接跳过 out-of-line 查表。
* **无 Conntrack 的 SYN Cookie 感知与“延后授信”**：SYN 洪水触发内核 SYN Cookie 时，XDP 看到的第三次握手 ACK 对应的内核 socket 仍是 `BPF_TCP_LISTEN`。防火墙调用 `bpf_tcp_check_syncookie()` 放行合法 Cookie ACK，但**刻意不在此时签发 `map_allow` 或入站护盾**，必须等到后续 ACK 观测到 `BPF_TCP_ESTABLISHED` 才授信，防止未建连伪造包骗盾。
* **双栈 IPv4-mapped IPv6（`::ffff:a.b.c.d`）跨栈归并与 `xdp_frags` 真实帧长**：IPv4 客户端访问双栈 `[::]` 监听端口时，`sock_ops` 自动剥离 `::ffff:` 前缀归并到 IPv4 的 `map_abuse`/`map_allow_ip`，避免绕过联动；字节统计统一使用 `bpf_xdp_get_buff_len(ctx)` 兼容多页非线性 `xdp_frags`。

## Map 容量与 BPF 实现细节

### Map 容量与 `MEM_TIER`

默认使用共享计数器并在部署主机上实测。每核速率 Map（`ENABLE_PERCPU_LRU`）会按可能 CPU 核数倍增内存占用并改变限速语义；实际内核占用可在 `/proc/<loader-pid>/fdinfo` 中按唯一 Map ID 汇总 `memlock` 核查。通过 `make MEM_TIER=auto|1g|2g|4g|high`（本机内存 ≤ 1.5 GiB 自动选 `1g`）控制整体 LRU 容量，并可通过 `block_max_entries` / `block6_max_entries` 单独微调封禁表容量；调小容量会导致活跃条目提前被 LRU 淘汰。关闭 `ENABLE_ALLOW_CACHE` 时，五元组缓存表仍保留 1 槽以兼容 CLI，IP 护盾表容量不变。（本文仅介绍核心架构 Map，完整 Map 清单见 [`src/xdp/utils/maps.h`](../../src/xdp/utils/maps.h) 与 [`docs/zh-CN/codebase.md`](./codebase.md)。）

### XDP 挂载模式

默认按 `DRV/native` → `SKB/generic` 顺序尝试；`--skb` 强制通用模式；`--offload` 按硬件卸载 → DRV → SKB 顺序尝试。`strict_attach = true` 要求每张目标网卡均挂载成功，但仍允许模式回退；自动回退到 SKB 时会通过 `log_msg()` 记录具体失败原因（errno），并记住每张网卡的实际挂载模式用于卸载。

### BPF 循环选型

[`Makefile`](../../Makefile) 要求构建主机内核 ≥ 5.18（`BPF_CPU=v4` 要求 Linux 6.6+）；指令集与规则循环方式是相互独立的构建选项：

| 目标内核 | 规则循环构建配置 |
| --- | --- |
| 6.6+ 且支持内核 BTF | 默认 `BPF_CPU=v4` + `USE_BPF_FOR`。 |
| 6.4–6.5 且支持内核 BTF | 传 `BPF_CPU=v3`，保留 `USE_BPF_FOR`。 |
| 5.18–6.3 或无 `/sys/kernel/btf/vmlinux` | 在 [`src/common/config.h`](../../src/common/config.h) 中注释 `USE_BPF_FOR`，保留 `USE_NEW_LOOP`（使用 `bpf_loop()`），低于 6.6 传 `BPF_CPU=v3`。 |

Clang 21+ 编译 v4 可能生成原生 acquire/release 指令（`Makefile` 在 Linux `< 6.15` 上默认拦截 `Clang >= 21` + `BPF_CPU=v4`）；若目标内核/JIT 不支持，可在 `src/common/config.h` 中开启 `DISABLE_BPF_ACQ_REL` 或改用 `BPF_CPU=v3`。

当两个宏同时定义时，`bpf_for` 优先；两者都关闭时退回普通有界循环。纯 SYN 选项解析器也独立使用 `bpf_loop()`，不受规则扫描循环选项影响；请在实际部署内核上验证构建产物。

只有进入规则扫描的报文才承担逐条扫描开销：Stage 2 会先拦截源封禁与可选 IPv4 静态拒绝，已验证的出站 TCP / 已连接 UDP 回包以及命中的入站缓存都会跳过规则扫描。其余流量在命中首条规则、首个空槽位或到达 `MAX_FILTERS` 时停止；调整高频规则顺序时需注意保持优先级语义。

### 过滤事件与 LibBPF 日志

默认构建通过 256 KiB ringbuf 上报事件。每条规则的 `log` 字段仅控制自身事件；端口扫描、异常积分、垃圾端口等独立防护即使所有规则均关闭 `log` 仍会正常上报封禁事件。

* 缓存命中跳过规则日志；新签发的 TCP 缓存准入可立即记录，其余符合条件的 ALLOW（含 UDP 缓存填充）按每规则槽位每秒最多抽样 1 条。
* 软丢弃（`block_time = 0`）、带护盾丢弃及不可封禁源/`map_trusted_ip*` 受信源丢弃共享每规则槽位每秒 1 条抽样（跨 IPv4/IPv6）；封禁写入失败有独立的每秒 1 条窗口；出站旁路日志独立使用 `map_outbound_log`/`map_outbound_log6`。
* 已被更长封禁覆盖的重复触发不会重复打事件；主动抽样不会增加 `Logs dropped`。
* 正常停服或启动回滚时，loader 会先卸载 XDP 再排空队列中的残余事件（上限 4,096 条）；强杀（`SIGKILL`/OOM）可能丢失尚未刷盘的缓冲事件。
* 事件日志没有全局总速率上限，繁忙主机请监控磁盘占用；编译期在 `src/common/config.h` 中注释 `ENABLE_FILTER_LOGGING` 可彻底关闭事件日志。
* 以 `-v 5` 及以上级别启动守护进程可在加载挂载阶段输出 LibBPF 诊断日志。
