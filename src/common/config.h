#pragma once

// Enables dynamic filters. / 启用动态规则表。
// ENABLE_ALLOW_CACHE, ENABLE_OUTBOUND_BYPASS and ENABLE_TCP_INBOUND_SOCK_CHECK require this option.
// ENABLE_ALLOW_CACHE、ENABLE_OUTBOUND_BYPASS 与 ENABLE_TCP_INBOUND_SOCK_CHECK 依赖此项。
#define ENABLE_FILTERS

// Enables Stage 2 static IPv4/IPv6 CIDR range drop maps (empty tries add minimal lookup overhead; capacity scales with MEM_TIER below).
// 启用 Stage 2 静态 IPv4/IPv6 CIDR 拦截表（空表查表开销极低，按实际条数动态分配内存；容量随 MEM_TIER 分级见下方）。
#define ENABLE_IP_RANGE_DROP

// Maximum dynamic filters (decrease if BPF program size/verifier limits are hit).
// 最大动态规则条数（若遇 BPF 程序过大或 verifier 受限可调小）。
#define MAX_FILTERS 1000

// Max per-rule entries shown inline for FILTER_ALLOW / FILTER_DROP in [STATS] (0 = off, 1..MAX_FILTERS).
// [STATS] 中 FILTER_ALLOW / FILTER_DROP 内联展开的单规则 Top N 上限（按命中降序；0 = 关闭）。
#ifndef STATS_FILTER_TOP_N
#define STATS_FILTER_TOP_N 8
#endif

// Count packets dropped by an existing ban under DROP_BLOCK_MAP. / 将命中封禁表的丢包计入 DROP_BLOCK_MAP。
#define DO_STATS_ON_BLOCK_MAP

// Count packets dropped by IPv4/IPv6 range drop maps. / 将命中静态 IPv4/IPv6 网段表的丢包计入统计。
#define DO_STATS_ON_IP_RANGE_DROP_MAP

// Restrict single-family address rules to that IP family. / 单地址族规则仅匹配对应协议族（双栈规则各自匹配）。
#define ALLOW_SINGLE_IP_V4_V6

// Enable ring-buffer event logging for rules, built-in bans and outbound logs (stats counters are independent).
// 启用 ringbuf 事件日志（规则、内置封禁与出站日志；统计计数独立不受影响）。
#define ENABLE_FILTER_LOGGING

// Maximum interfaces the firewall can attach to. / 防火墙最多同时挂载的网卡数量。
#define MAX_INTERFACES 6

// Enable source IP rate accounting (required by ENABLE_ALLOW_CACHE). / 启用源 IP 速率统计（ENABLE_ALLOW_CACHE 依赖）。
#define ENABLE_RL_IP

// Enable source flow rate accounting (required by ENABLE_ALLOW_CACHE). / 启用单流速率统计（ENABLE_ALLOW_CACHE 依赖）。
#define ENABLE_RL_FLOW

// BPF LRU map capacity tier (auto-set by Makefile from host RAM, or override via `make MEM_TIER=1g|2g|4g|high`).
// BPF LRU Map 容量档位（由 Makefile 根据本机内存自动传入，亦可 `make MEM_TIER=1g|2g|4g|high` 手动指定）：
// Per-map capacities below; total kernel memlock also depends on block capacity overrides, features and CPU count.
// 各档主表容量见下方 MAX_RL_IP / MAX_RL_FLOW / MAX_ALLOW / MAX_BLOCK / MAX_IP_RANGES（实际内存还受辅助表与核数影响）。
#ifndef XDPFW_MEM_TIER
#define XDPFW_MEM_TIER 1
#endif

#if XDPFW_MEM_TIER == 1
#define MAX_RL_IP     16384
#define MAX_RL_FLOW   16384
#define MAX_ALLOW     16384
#ifndef MAX_BLOCK
#define MAX_BLOCK     65536
#endif
#ifndef MAX_IP_RANGES
#define MAX_IP_RANGES 16384
#endif
#elif XDPFW_MEM_TIER == 2
#define MAX_RL_IP     32768
#define MAX_RL_FLOW   32768
#define MAX_ALLOW     32768
#ifndef MAX_BLOCK
#define MAX_BLOCK     131072
#endif
#ifndef MAX_IP_RANGES
#define MAX_IP_RANGES 32768
#endif
#elif XDPFW_MEM_TIER == 3
#define MAX_RL_IP     65536
#define MAX_RL_FLOW   65536
#define MAX_ALLOW     65535
#ifndef MAX_BLOCK
#define MAX_BLOCK     262144
#endif
#ifndef MAX_IP_RANGES
#define MAX_IP_RANGES 65536
#endif
#else
#define MAX_RL_IP     100000
#define MAX_RL_FLOW   100000
#define MAX_ALLOW     65535
#ifndef MAX_BLOCK
#define MAX_BLOCK     524288
#endif
#ifndef MAX_IP_RANGES
#define MAX_IP_RANGES 131072
#endif
#endif

// Use per-CPU rate-limit maps (default is shared). Cross-CPU traffic can sum above thresholds and memory scales with possible_cpus.
// 默认共享限速计数；开启后 IP/流/未连接 UDP/SYN/ICMP 限速按核独立计数（内存随 possible_cpus 增加）。
// Grants, bans, scan strikes, abuse scores and outbound log dedup remain shared. / 授权、封禁、扫描、异常积分与日志去重仍共享。
// #define ENABLE_PERCPU_LRU

// Enables IPv6 filtering. / 启用 IPv6 过滤。
#define ENABLE_IPV6

// Aggregate IPv6 handshake RL, ICMP RL, port-scan, and abuse/escalation tracking by /64 prefix
// (8-byte u64 key) to prevent /64 suffix rotation; comment out to fall back to per-/128 (u128).
// 默认按 IPv6 /64 前缀（8 字节 u64 键）聚合握手限速、ICMP 限速、端口扫描与异常积分/阶梯，
// 防止同 /64 内轮换后缀绕过；注释掉即可回退为按单个 /128（u128）独立追踪。
#define ENABLE_IPV6_PREFIX64_TRACKING

// Use BPF open-coded iterator bpf_for() (Linux 6.4+) for Stage 7 rule loop; comment out to fall back to bpf_loop().
// 启用 Linux 6.4+ 的 bpf_for() 规则循环（免去回调开销）；旧内核请注释以回退到 USE_NEW_LOOP（bpf_loop）。
#define USE_BPF_FOR

// Use bpf_loop() for Stage 7 when USE_BPF_FOR is disabled (pure SYN option parser uses bpf_loop() independently).
// 关闭 USE_BPF_FOR 时使用 bpf_loop() 遍历规则（纯 SYN 选项解析器独立使用 bpf_loop）。
#define USE_NEW_LOOP

// Multi-program XDP chaining options (1 = enable, 0 = disable). / 多 XDP 程序链式挂载配置（1 = 启用，0 = 关闭）。
#define XDP_MULTIPROG_ENABLED 1
#define XDP_MULTIPROG_PRIORITY 10
#define XDP_MULTIPROG_ACTION XDP_PASS

// Enable ARP filtering (drops ARP not targeting local my_ips; also gates Stage 4 ICMPv4 RFC checks).
// 启用 ARP 过滤（丢弃非发给本机 my_ips 的 ARP 包；关闭同时会跳过 Stage 4 ICMPv4 RFC 校验）。
#define ENABLE_ARP_FILTER
#define MAX_MY_IPS 32

// Enable NDP filtering (drops NDP NS not targeting local my_ip6s; also gates Stage 4 ICMPv6 RFC checks).
// 启用 NDP 过滤（丢弃非发给本机 my_ip6s 的 NDP NS；关闭同时会跳过 Stage 4 ICMPv6 RFC 校验）。
#define ENABLE_NDP_FILTER
#define MAX_MY_IP6S 32

// Freeze local address switches and first RODATA_MAX_MY_IP* entries in .rodata.cfg at load time (overflow falls back to map_my_ip*).
// 加载时将开关和前 RODATA_MAX_MY_IP* 个本机地址冻结于 .rodata.cfg（超出部分回退查表；修改 my_ips/my_ip6s 需重启）。
#define ENABLE_RODATA_MY_IP
#define RODATA_MAX_MY_IPS   4
#define RODATA_MAX_MY_IP6S  4

// Filter common VPS TCP/UDP junk & scan traffic in Stage 5/6. / 在 Stage 5/6 过滤常见的 VPS TCP/UDP 垃圾与扫描流量。
#define ENABLE_TCP_JUNK_FILTER
// Require at least one modern TCP option (WScale / SACK_PERM / Timestamps / TFO) besides MSS on pure SYNs.
// 要求入站纯 SYN 除 MSS 外至少携带一种现代 TCP 选项（WScale / SACK_PERM / Timestamps / TFO）；兼容极老嵌入式栈可注释。
#define ENABLE_TCP_SYN_MODERN_OPTS
#define ENABLE_UDP_JUNK_FILTER

// Coarse QUIC header prefilter on QUIC_UDP_PORTS (runs before outbound bypass, cache and Stage 7 rules).
// 对指定 UDP 目的端口做 QUIC 首部粗筛（先于出站旁路、缓存和规则；检查长度/版本/CID/Initial >=1200B，Initial 与 SYN 共用单 IP 限速）。
#define ENABLE_QUIC_PREFILTER
#ifdef ENABLE_QUIC_PREFILTER
#define QUIC_UDP_PORTS(F, ...) \
    F(443, __VA_ARGS__)
#endif

// Coarse WireGuard prefilter on WG_UDP_PORTS (runs before outbound bypass, cache and Stage 7 rules).
// Checks message type (1..4) and wire length (148 / 92 / 64 / >=32 B) while leaving reserved bytes 1..3 unchecked
// so kernel WG, wireguard-go, WARP, Xray, sing-box, and mihomo all pass. Comment out if running AmneziaWG or non-WG UDP on 51820.
// 对指定 UDP 目的端口做 WireGuard 首部粗筛（检查类型 1..4 与长度 148/92/64/>=32B，不强检保留字节以兼容 WARP/Xray/mihomo；若在 51820 跑 AmneziaWG 或其他 UDP 服务请注释）。
#define ENABLE_WG_PREFILTER
#ifdef ENABLE_WG_PREFILTER
#define WG_UDP_PORTS(F, ...) \
    F(51820, __VA_ARGS__)
#endif

// Stage 7 after DROP and explicit source ALLOW: TCP and UDP have separate global budgets and share per-source limits.
// Stage 7 在 DROP 与显式源 ALLOW 之后对纯 SYN 和 UDP 握手分别执行全局限速，共用来源限速。
#define TCP_SYN_IP_COLD_MAX_PPS      15    // Unshielded soft cap (PPS), 0 = hard cap only / 无护盾软上限（PPS），0 = 仅用硬上限
#define TCP_SYN_IP_MAX_PPS           40    // Non-exempt hard cap (PPS), 0 = off / 非豁免来源硬上限（PPS），0 = 关闭单 IP 限速
#define TCP_SYN_IP_SHIELD_REVOKE_PPS 200   // Shield-override cap (PPS), 0 = off / 忽略护盾强制封禁阈值（PPS），0 = 不忽略
#define TCP_SYN_IP_BLOCK_TIME        300   // Per-IP ban duration (s), 0 = drop only / 单 IP 超限封禁秒数，0 = 只丢不封
#define TCP_SYN_IP_RL_MAX            16384 // Per-family handshake RL LRU capacity / 每个地址族的握手限速 LRU 容量
#define TCP_SYN_GLOBAL_MAX_PPS       1500  // Global pure SYN cap (PPS), 0 = off / 纯 SYN 全局上限（PPS），0 = 关闭
// Shared QUIC Initial and WireGuard Type 1 global cap (0 = off; omitted defaults to TCP_SYN_GLOBAL_MAX_PPS).
// QUIC Initial 和 WireGuard Type 1 共用全局上限（0 = 关闭；省略时默认沿用 TCP_SYN_GLOBAL_MAX_PPS）。
#ifndef QUIC_INITIAL_GLOBAL_MAX_PPS
#define QUIC_INITIAL_GLOBAL_MAX_PPS  500
#endif

// Inbound TCP socket state check & cache admission in Stage 7 (disable or allowlist if using DNAT/REDIRECT/Docker bridge;
// note: non-host containers are also subject to Stage 5 OUTBOUND_PORT_MIN..MAX SYN+ACK checks and PORT_SCAN).
// 入站 TCP socket 状态检查与缓存授权（XDP 早于 PREROUTING，DNAT/REDIRECT/Docker bridge 转发请配白名单或关闭此项；
// 注意：非 host 网络容器的主动出站仍受 Stage 5 OUTBOUND_PORT_MIN..MAX 的 SYN+ACK 约束及 PORT_SCAN 检查）。
#define ENABLE_TCP_INBOUND_SOCK_CHECK
#define TCP_NO_SOCK_PASS_MAX_PPS 100       // Global orphan ACK pass budget for kernel RST (PPS), 0 = drop all / 孤儿 ACK 透传内核回 RST 全局上限，0 = 全丢

// Standalone ICMP/ICMPv6 rate limits (non-NDP only; 0 disables each limit).
// 全局 ICMP / ICMPv6 独立限速（仅作用于非 NDP 报文，豁免 NDP 134/135/136；阈值设为 0 即关闭）：
#define ICMP_IP_MAX_PPS          20        // Per-IP cap (PPS), 0 = off / 单 IP 上限（PPS），0 = 关闭
#define ICMP_IP_BLOCK_TIME       0         // Per-IP ban duration (s), 0 = drop only / 单 IP 超限封禁秒数（默认 0 = 只丢不封）
#define ICMP_IP_RL_MAX           4096      // Per-IP ICMP RL LRU capacity / 单 IP ICMP 限速 LRU 容量
#define ICMP_GLOBAL_MAX_PPS      200       // Per-family Echo/Error global ICMP cap (PPS each), 0 = off / 按协议族 Echo/Error 各自全局 ICMP 上限（PPS），0 = 关闭

#if defined(ENABLE_UDP_JUNK_FILTER) || defined(ENABLE_TCP_JUNK_FILTER)
// Direct ban duration for TCP junk ports (s, 0 = drop only; follows abuse_profile when ENABLE_ABUSE_STRIKES is on).
// TCP 垃圾端口封禁秒数（0 = 只丢弃；开启 ENABLE_ABUSE_STRIKES 时实际封禁时长随 abuse_profile 联动）。
#define JUNK_FILTER_BLOCK_TIME 1800

// Direct ban duration for single-packet UDP junk (s, 0 = drop only by default).
// Default 0 avoids spoofed single-packet UDP floods filling small LRU ban tables; set > 0 to ban (follows abuse_profile).
// 单包 UDP 垃圾端口封禁秒数（默认 0 = 只丢不写封禁表，防止伪造源 IP 冲刷小内存 LRU 封禁表；设 > 0 则启用封禁并随 abuse_profile 联动）。
#define UDP_JUNK_BLOCK_TIME 0

// Hot service destination ports short-circuiting Stage 5/6 junk-port checks (must not overlap JUNK_PORTS).
// 高频核心业务目的端口短路：跳过 Stage 5/6 垃圾目的端口列表检查，不可与下方 JUNK_PORTS 重叠。
#define HOT_TCP_PORTS(F, ...) \
    F(80, __VA_ARGS__) \
    F(443, __VA_ARGS__) \
    F(8443, __VA_ARGS__)
#define HOT_UDP_PORTS(F, ...) \
    F(443, __VA_ARGS__) \
    F(8443, __VA_ARGS__)

// High-risk amplification source ports targeting privileged dst ports < 1024 (drop only; leave empty to disable).
// 反射放大高危源端口（针对非同端口特权目的端口 < 1024，只丢不封；留空可关闭）。
#define UDP_AMP_PRIV_SPORTS(F, ...) \
    F(53,  __VA_ARGS__) /* DNS amplification */ \
    F(123, __VA_ARGS__) /* NTP monlist amplification */
#endif

// Single source of truth for Stage 5/6 static port lists (shared by XDP and compile-time/audit checks).
// Stage 5/6 静态端口列表单一数据源（供运行时匹配与编译期/审计冲突校验共同引用）。
#define TCP_SYN_SPOOF_SPORTS(PORT, RANGE) \
    RANGE(20, 23) PORT(25) PORT(53) PORT(80) PORT(110) PORT(123) PORT(143) PORT(443)

#define TCP_JUNK_PORTS(PORT, RANGE) \
    PORT(20)             /* FTP data */ \
    PORT(21)             /* FTP control */ \
    PORT(23)             /* Telnet — Mirai */ \
    PORT(81)             /* Webcam/Web admin */ \
    RANGE(135, 139)      /* MS-RPC/NetBIOS */ \
    PORT(445)            /* SMB */ \
    PORT(593)            /* MS-RPC HTTP */ \
    PORT(631)            /* IPP/CUPS */ \
    PORT(2323)           /* Telnet alt */ \
    PORT(2375)           /* Docker API */ \
    PORT(3306)           /* MySQL */ \
    PORT(3389)           /* RDP */ \
    PORT(3418)           /* IoT M2M */ \
    PORT(5357)           /* WSD */ \
    PORT(5358)           /* WSD Secure */ \
    PORT(5432)           /* PostgreSQL */ \
    PORT(5555)           /* Android ADB */ \
    PORT(7547)           /* TR-069 CWMP */ \
    PORT(7680)           /* Windows Delivery Optimization */ \
    PORT(8291)           /* MikroTik WinBox */ \
    PORT(8728)           /* MikroTik API */ \
    PORT(8888)           /* Web admin scan */ \
    PORT(9200)           /* Elasticsearch */ \
    PORT(10250)          /* Kubernetes kubelet */ \
    PORT(37215)          /* Huawei router scan */ \
    RANGE(49664, 49670)  /* WinRPC dynamic range */ \
    PORT(52869)          /* Realtek SDK scan */ \
    PORT(53413)          /* Netis backdoor scan */ \
    PORT(55552)          /* Mirai variant */

// Shared UDP junk/amplification ports (source-port hit drops only; destination-port hit follows junk ban policy).
// 双向共用的 UDP 高危端口（源端口命中只丢包，目的端口命中走垃圾端口封禁策略）。
#define UDP_JUNK_SHARED_PORTS(PORT, RANGE) \
    PORT(17)             /* QOTD */ \
    PORT(19)             /* Chargen */ \
    PORT(69)             /* TFTP */ \
    PORT(111)            /* rpcbind/Portmapper */ \
    RANGE(137, 138)      /* NetBIOS */ \
    PORT(161)            /* SNMP */ \
    PORT(389)            /* CLDAP */ \
    PORT(520)            /* RIP */ \
    PORT(623)            /* IPMI */ \
    PORT(1434)           /* MS-SQL Browser */ \
    PORT(1900)           /* UPnP/SSDP */ \
    PORT(5353)           /* mDNS */ \
    PORT(5355)           /* LLMNR */ \
    PORT(5683)           /* CoAP/LwM2M */ \
    PORT(11211)          /* Memcached */

#define UDP_AMP_SPORTS(PORT, RANGE) \
    UDP_JUNK_SHARED_PORTS(PORT, RANGE) \
    PORT(68)             /* DHCP client */ \
    PORT(3702)           /* WS-Discovery */

#define UDP_JUNK_PORTS(PORT, RANGE) \
    UDP_JUNK_SHARED_PORTS(PORT, RANGE) \
    PORT(67)             /* DHCP server */ \
    PORT(1968)           /* Cisco SLA / scan */ \
    PORT(3418)           /* IoT M2M */ \
    PORT(4466)           /* Common scan port */ \
    PORT(5060)           /* SIP */ \
    PORT(17185)          /* VxWorks WDB / IoT worm */ \
    PORT(21027)          /* Syncthing */ \
    PORT(27015)          /* Steam/Source Engine query */ \
    PORT(33445)          /* Tox / common scan */ \
    PORT(53413)          /* Netis */ \
    PORT(64738)          /* Mumble */

// 5-tuple allow cache: valid hits skip Stage 7 rules; exceeding any nonzero soft cap forces a rescan (no direct ban).
// 五元组放行缓存：有效命中跳过规则扫描；严格超过任一非零软阈值时重扫规则（不直接封禁）。
#define ENABLE_ALLOW_CACHE
#ifdef ENABLE_ALLOW_CACHE
#define ALLOW_CACHE_MAX_FLOW_PPS 20000       // Per-flow PPS ceiling, 0 = off / 单流 PPS 阈值，0 = 不检查
#define ALLOW_CACHE_MAX_FLOW_BPS 12500000    // Per-flow BPS ceiling (~100 Mbps) / 单流 BPS 阈值（~100 Mbps）
#define ALLOW_CACHE_MAX_IP_PPS   30000       // Per-IP total PPS ceiling / 单 IP 总 PPS 阈值
#define ALLOW_CACHE_MAX_IP_BPS   25000000    // Per-IP total BPS ceiling (~200 Mbps) / 单 IP 总 BPS 阈值（~200 Mbps）
#endif

// Fast-path replies for host-initiated outbound TCP (incl. TIME_WAIT) and connected UDP without conntrack.
// 自动放行本机主动发起的已建立出站回包（TCP 含 TIME_WAIT + Connected UDP，不依赖 conntrack；监听端口应避开此区间）。
#define ENABLE_OUTBOUND_BYPASS
#ifdef ENABLE_OUTBOUND_BYPASS
#ifndef OUTBOUND_PORT_MIN
#define OUTBOUND_PORT_MIN 42000
#endif
#ifndef OUTBOUND_PORT_MAX
#define OUTBOUND_PORT_MAX 43999
#endif
// Startup sysctl checks for tcp_timestamps / tcp_tw_reuse (-1 skips the check). / 启动时校验 sysctl（-1 跳过）。
#define OUTBOUND_TCP_TIMESTAMPS 1
#define OUTBOUND_TCP_TW_REUSE   1

// Outbound IP shield TTL granted on verified outbound bypass hit (s, 0 = off). / 出站旁路命中授予的对端 IP 护盾秒数（0 = 关闭）。
#define OUTBOUND_BYPASS_ALLOW_IP_TIME 300

// Two-tier rate limits for unconnected outbound UDP (BPF_TCP_CLOSE) on ephemeral ports (all 0 disables bypass).
// 未 connect() 的本地临时端口 UDP 两级限速（全 0 禁用）：Tier 1 超限只丢不封，Tier 2 按单 IP 封禁并吊销护盾。
#define OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS 10000     // Tier 1 per-flow soft PPS, 0 = off / Tier 1 单流软限速 PPS
#define OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS 12500000  // Tier 1 per-flow soft BPS (~100 Mbps) / Tier 1 单流软限速 BPS（~100 Mbps）
#define OUTBOUND_UDP_UNCONN_MAX_IP_PPS   12000     // Tier 1 per-IP soft PPS (recommend <= PORT/2) / Tier 1 单 IP 软限速 PPS
#define OUTBOUND_UDP_UNCONN_MAX_IP_BPS   15000000  // Tier 1 per-IP soft BPS (~120 Mbps) / Tier 1 单 IP 软限速 BPS（~120 Mbps）
#define OUTBOUND_UDP_UNCONN_IP_RL_MAX    4096      // Per-IP unconnected UDP RL LRU capacity / 单 IP 未连接 UDP 限速 LRU 容量
#define OUTBOUND_UDP_UNCONN_PORT_MAX_PPS 24000     // Per-local-port total PPS cap, 0 = off / 单本地端口总 PPS 上限
#define OUTBOUND_UDP_UNCONN_PORT_MAX_BPS 30000000  // Per-local-port total BPS cap (~240 Mbps) / 单本地端口总 BPS 上限（~240 Mbps）
#define OUTBOUND_UDP_UNCONN_BLOCK_IP_PPS 20000     // Tier 2 per-IP ban PPS, 0 = off / Tier 2 单 IP 硬拉黑 PPS
#define OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS 25000000  // Tier 2 per-IP ban BPS (~200 Mbps) / Tier 2 单 IP 硬拉黑 BPS（~200 Mbps）
#define OUTBOUND_UDP_UNCONN_BLOCK_TIME   300       // Tier 2 ban duration (s), 0 = drop only / Tier 2 硬拉黑封禁秒数，0 = 只丢不封
#ifndef OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS
#define OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS 2        // 1 = immediate ban, 2 = two-window confirmation / 1 = 立即封，2 = 双窗口确认
#endif
#ifndef OUTBOUND_UDP_UNCONN_CONFIRM_MS
#define OUTBOUND_UDP_UNCONN_CONFIRM_MS 1000        // Min separation for 2-window confirm (1..1000 ms) / 双窗口确认最小间隔（ms）
#endif

// Log outbound bypass hits (TCP: 1s per-tuple; Connected UDP: sliding idle; Unconnected UDP: 1s per local endpoint).
// 记录出站旁路命中日志（TCP 五元组 1s 去重；Connected UDP 空闲去重；Unconnected UDP 本地端点 1s 去重）。
#define ENABLE_OUTBOUND_BYPASS_LOG
#ifdef ENABLE_OUTBOUND_BYPASS_LOG
#define OUTBOUND_BYPASS_LOG_MAX           4096     // Outbound log dedup LRU capacity / 出站日志去重 LRU 容量
#define OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME 60       // Connected UDP idle timeout (s) / Connected UDP 空闲超时秒数
#endif
#endif

// Cross-protocol port-scan strike counter (0 disables at build time). Tracks last 2 distinct eligible
// dst ports (non-outbound, plus pure TCP SYNs to outbound ports; exact for strikes <= 3). Docker bridge / DNAT setups forwarding >=3 ports should set this to 0 too.
// 跨端口扫描计分（设为 0 关闭；仅记忆最近 2 个不同可计分目的端口，含非出站端口及命中出站端口的纯 TCP SYN，适合阈值 <= 3；Docker bridge / DNAT 转发多端口时需连同入站 socket 检查一并关闭）。
#define PORT_SCAN_STRIKES    3     // Distinct ports in window to trigger ban (>= 2, 0 = off) / 触发封禁的不同端口数
#define PORT_SCAN_WINDOW_SEC 600   // Strike window (s) / 统计时间窗口（秒）
#define PORT_SCAN_BLOCK_TIME 1800  // Fallback ban duration (s; follows abuse_profile when ENABLE_ABUSE_STRIKES is on) / 封禁秒数（随 abuse_profile 联动）
#define PORT_SCAN_RL_MAX     4096  // Per-family scan LRU capacity / 每个地址族的扫描计数 LRU 容量

// Default abuse scoring preset (`make ABUSE_PROFILE=relaxed|balanced|strict`, or override macros below):
// 慢路径异常积分预设档位（支持 `make ABUSE_PROFILE=relaxed|balanced|strict` 或运行时 xdpfw.conf 热切）：
//   1 = relaxed  (14 pts /  60s /  600s ban — CGNAT / observation / 宽松：适合多用户 CGNAT 或初期观察)
//   2 = balanced (10 pts /  60s / 1800s ban — default / 均衡：默认，5 次空连/拒握或 4 次畸形即封)
//   3 = strict   ( 6 pts / 120s / 3600s ban — single-user VPS / 严格：个人独享强拦截，3 次空连/拒握或 2 次畸形即封)
#ifndef ABUSE_PROFILE
#define ABUSE_PROFILE 2
#endif
#if ABUSE_PROFILE == 1
#define ABUSE_DEFAULT_THRESHOLD  14
#define ABUSE_DEFAULT_WINDOW_SEC 60
#define ABUSE_DEFAULT_BLOCK_TIME 600
#define ABUSE_DEFAULT_ESCALATE_MAX_LEVEL   4   // 10m -> 20m -> 40m -> 80m -> 2.7h (cap 6h, -1 lvl / 12h quiet)
#define ABUSE_DEFAULT_ESCALATE_SHIFT       1
#define ABUSE_DEFAULT_ESCALATE_DECAY_HOURS 12
#define ABUSE_DEFAULT_ESCALATE_MAX_HOURS   6
#elif ABUSE_PROFILE == 2
#define ABUSE_DEFAULT_THRESHOLD  10
#define ABUSE_DEFAULT_WINDOW_SEC 60
#define ABUSE_DEFAULT_BLOCK_TIME 1800
#define ABUSE_DEFAULT_ESCALATE_MAX_LEVEL   4   // 30m -> 2h -> 8h -> 32h -> 3d (cap 72h, -1 lvl / 24h quiet)
#define ABUSE_DEFAULT_ESCALATE_SHIFT       2
#define ABUSE_DEFAULT_ESCALATE_DECAY_HOURS 24
#define ABUSE_DEFAULT_ESCALATE_MAX_HOURS   72
#elif ABUSE_PROFILE == 3
#define ABUSE_DEFAULT_THRESHOLD  6
#define ABUSE_DEFAULT_WINDOW_SEC 120
#define ABUSE_DEFAULT_BLOCK_TIME 3600
#define ABUSE_DEFAULT_ESCALATE_MAX_LEVEL   4   // 1h -> 4h -> 16h -> 64h -> 7d (cap 168h, -1 lvl / 24h quiet)
#define ABUSE_DEFAULT_ESCALATE_SHIFT       2
#define ABUSE_DEFAULT_ESCALATE_DECAY_HOURS 24
#define ABUSE_DEFAULT_ESCALATE_MAX_HOURS   168
#else
#error "ABUSE_PROFILE must be 1 (relaxed), 2 (balanced), or 3 (strict)"
#endif

// Escalating automatic ban duration with lazy step-wise decay (set MAX_LEVEL to 0 to disable).
// 惯犯自动封禁阶梯递增与安静期惰性递减（将 MAX_LEVEL 设为 0 可关闭；随 abuse_profile 热切换）。
#ifndef BAN_ESCALATE_MAX_LEVEL
#define BAN_ESCALATE_MAX_LEVEL   ABUSE_DEFAULT_ESCALATE_MAX_LEVEL
#endif
#ifndef BAN_ESCALATE_SHIFT
#define BAN_ESCALATE_SHIFT       ABUSE_DEFAULT_ESCALATE_SHIFT
#endif
#ifndef BAN_ESCALATE_DECAY_HOURS
#define BAN_ESCALATE_DECAY_HOURS ABUSE_DEFAULT_ESCALATE_DECAY_HOURS
#endif
#ifndef BAN_ESCALATE_MAX_HOURS
#define BAN_ESCALATE_MAX_HOURS   ABUSE_DEFAULT_ESCALATE_MAX_HOURS
#endif

// Composite abuse strike counter (ABUSE_STRIKE_THRESHOLD = 0 disables at build time).
// 慢路径异常行为综合积分（畸形包 +3、被丢弃孤儿 TCP +2、监听端口纯 SYN +2/3s 冷却、sock_ops 空连/拒握 +2/2s 冷却）：
#ifndef ABUSE_STRIKE_THRESHOLD
#define ABUSE_STRIKE_THRESHOLD   ABUSE_DEFAULT_THRESHOLD   // Ban threshold (>= 2, 0 = off) / 窗口内触发封禁的积分阈值
#endif
#ifndef ABUSE_STRIKE_WINDOW_SEC
#define ABUSE_STRIKE_WINDOW_SEC  ABUSE_DEFAULT_WINDOW_SEC  // Scoring window (s) / 统计时间窗口（秒）
#endif
#ifndef ABUSE_STRIKE_BLOCK_TIME
#define ABUSE_STRIKE_BLOCK_TIME  ABUSE_DEFAULT_BLOCK_TIME  // Ban duration (s) / 触发封禁秒数
#endif
#define ABUSE_STRIKE_RL_MAX      8192  // Per-family abuse LRU capacity / 每个地址族的异常积分 LRU 容量
#define ABUSE_WEIGHT_MALFORMED   3
#define ABUSE_WEIGHT_ORPHAN      2
#ifndef ABUSE_WEIGHT_HALF_SYN
#define ABUSE_WEIGHT_HALF_SYN    2     // 0 disables half-SYN scoring only (keeps empty-conn & outbound warm-up) / 0 = 仅关闭半连接计分
#endif
#ifndef ABUSE_WEIGHT_EMPTY_CONN
#define ABUSE_WEIGHT_EMPTY_CONN  2     // 0 disables sock_ops empty/short-reply close scoring / 0 = 关闭 sock_ops 空连/拒握检测
#endif
#ifndef ABUSE_EMPTY_CONN_MAX_ACKED
#define ABUSE_EMPTY_CONN_MAX_ACKED 16  // Server acked bytes <= this counts as reject/444 close (0 = zero-rx only) / <= 此回包字节数视为拒握/444 断开
#endif

// Disable Clang 21+ BPF v4 native acquire/release atomics for kernels/JITs that do not support them.
// 关闭 Clang 21+ BPF v4 原生 acquire/release 原子指令（目标内核/JIT 不支持时启用，或改用 BPF_CPU=v3）。
// #define DISABLE_BPF_ACQ_REL

#include <common/config_check.h>
