#pragma once

// Enables dynamic filters.
// Disable this for better performance if you only plan on adding entries to the block and drop maps.
#define ENABLE_FILTERS

// Enables IPv4 range drop map.
// Disable this if you don't plan on adding IPv4 ranges to the drop map as it will increase performance.
//#define ENABLE_IP_RANGE_DROP

// The maximum IP ranges supported in the IP range drop map.
#define MAX_IP_RANGES 4096

// The maximum amount of filters allowed.
// Decrease this value if you receive errors related to the BPF program being too large.
#define MAX_FILTERS 1000

// Feel free to comment this out if you don't want the `blocked` entry on the stats map to be incremented every single time a packet is dropped from the source IP being on the blocked map.
// Commenting this line out should increase performance when blocking malicious traffic.
#define DO_STATS_ON_BLOCK_MAP

// Similar to DO_STATS_ON_BLOCK_MAP, but for IPv4 range drop map.
// #define DO_STATS_ON_IP_RANGE_DROP_MAP

// When this is defined, a check will occur inside the IPv4 and IPv6 filters.
// For IPv6 packets, if no IPv6 source/destination IP addresses are set, but there is an IPv4 address, it will ignore the filter.
// The same goes for IPv4, if there is no IPv4 source/destination IP addresses set, if an IPv6 address is set, it will ignore the filter.
#define ALLOW_SINGLE_IP_V4_V6

// Enables filter logging through XDP.
// If performance is a concern, it is best to disable this feature by commenting out the below line with //.
#define ENABLE_FILTER_LOGGING

// Maximum interfaces the firewall can attach to.
#define MAX_INTERFACES 6

// NOTE - If you're receiving a high volume of spoofed packets, it is recommended you disable rate limiting below.
// This is because the PPS/BPS counters are updated for every packet and with a spoofed attack, the LRU map will recycle a lot of entries resulting in additional load on the CPU.
// Enable source IP rate limiting.
#define ENABLE_RL_IP

// Enable source flow rate limiting.
#define ENABLE_RL_FLOW

// BPF LRU Map 容量档位（由 Makefile 根据本机内存自动传入 XDPFW_MEM_TIER，亦可 `make MEM_TIER=1g|2g|4g|high` 手动指定）：
//   以下为默认开启 IPv6 且关闭 ENABLE_PERCPU_LRU 时的全套锁定内核内存估算（含辅助限速/日志/扫描 LRU）：
//   1 (<=1.5G, 512M–1G 小鸡): 16384 主表（锁定内核内存 ~25 MB，更利于 L3 Cache 命中）
//   2 (<=3G,   2G VPS):       32768 主表（~45 MB）
//   3 (<=6G,   4G VPS):       65536 / 65535 主表（~85 MB）
//   4 (>6G,    8G+ 机器默认): 100000 / 65535 主表（~120 MB）
#ifndef XDPFW_MEM_TIER
#define XDPFW_MEM_TIER 4
#endif

#if XDPFW_MEM_TIER == 1
#define MAX_RL_IP   16384
#define MAX_RL_FLOW 16384
#define MAX_BLOCK   16384
#define MAX_ALLOW   16384
#elif XDPFW_MEM_TIER == 2
#define MAX_RL_IP   32768
#define MAX_RL_FLOW 32768
#define MAX_BLOCK   32768
#define MAX_ALLOW   32768
#elif XDPFW_MEM_TIER == 3
#define MAX_RL_IP   65536
#define MAX_RL_FLOW 65536
#define MAX_BLOCK   65536
#define MAX_ALLOW   65535
#else
// Maximum entries in source IP rate limit map.
#define MAX_RL_IP 100000

// Maximum entries in source flow rate limit map.
#define MAX_RL_FLOW 100000

// Maximum entries in block map.
#define MAX_BLOCK 100000

// Maximum entries in allow map.
#define MAX_ALLOW 65535
#endif

// 多核无锁 LRU 优化（默认关闭；1G 及以下网口/小内存/单队列个人 VPS 建议保持关闭，
// 仅在 10G+ 多队列高并发机器上按需开启）：
//   - map_ip_stats / map_flow_stats / map_udp_unconn_ip_stats / map_syn_rl / map_icmp_rl（及 v6 版）
//     使用 BPF_MAP_TYPE_LRU_PERCPU_HASH + BPF_F_NO_COMMON_LRU，
//     map_outbound_udp_port_stats / map_syn_global_rl / map_icmp_global_rl / map_tcp_no_sock_global_rl
//     切换为 BPF_MAP_TYPE_PERCPU_ARRAY，计数改用普通自增，消除多核 RSS 下的 Cache Line Bouncing 和每包 LOCK XADD；
//   - map_allow / map_allow_ip / map_outbound_log / map_port_scan（及 v6 版）附加 BPF_F_NO_COMMON_LRU，
//     每核维护独立 LRU 淘汰队列，消除随机源 IP 洪水时的全局 LRU 锁争用。
// 注意：开启后各限速统计表（ip/flow/udp_unconn_ip/syn/icmp，v4/v6）按 possible_cpus 分配 per-CPU value（每核约增 ~10+ MB 锁定内存），
//       BPF_F_NO_COMMON_LRU 也会将各表容量按 possible_cpus 静态切分（不可跨核借用），
//       且单 IP 跨多核分散流量时 ip_pps/ip_bps 为单核口径。注释掉即使用全局共享 LRU。
// #define ENABLE_PERCPU_LRU

// Enables IPv6.
// If you're not using IPv6, this will speed up performance of the XDP program.
#define ENABLE_IPV6

// If enabled, uses BPF open-coded numeric iterator bpf_for() (Linux 6.4+) for the Stage 7 rule loop,
// avoiding bpf_loop() callback indirection overhead. Comment out to fall back to USE_NEW_LOOP (bpf_loop).
#define USE_BPF_FOR

// If enabled, uses a newer bpf_loop() function when choosing a source port for a new connection.
// This allows for a much higher source port range. However, it requires a more recent kernel.
#define USE_NEW_LOOP

// Whether to enable chaining multiple XDP programs with this tool (1 = enable. 0 = disable).
#define XDP_MULTIPROG_ENABLED 1

// The XDP program's run priority (used for running multiple XDP programs together).
#define XDP_MULTIPROG_PRIORITY 10

// The action that indicates it should go onto the next program (default XDP_PASS).
#define XDP_MULTIPROG_ACTION XDP_PASS

// 启用 ARP 过滤（丢弃非发给本机 IP 的 ARP 包）。
// 如果不需要可以注释掉这一行。
#define ENABLE_ARP_FILTER
// 最多可以定义的 IP 数
#define MAX_MY_IPS 32

// Enables NDP filtering.
// Drops NDP NS whose target address does not match configured IPv6 addresses.
#define ENABLE_NDP_FILTER
#if defined(ENABLE_NDP_FILTER) && !defined(ENABLE_IPV6)
#error "ENABLE_NDP_FILTER requires ENABLE_IPV6"
#endif
// 最多可以定义的 IP6 数
#define MAX_MY_IP6S 32

// 将 arp_enabled / ndp_enabled 及前 RODATA_MAX_MY_IPS(4) 个本机 IPv4/IPv6 放入只读 .rodata.cfg 段：
// 内核加载时冻结为常量并由 JIT 直接折叠为寄存器立即数，每包 Stage 1 立省 2 次 Map Lookup；
// 若配置的本机 IP 超过 4 个，自动回退到 map_my_ip / map_my_ip6 哈希表。
// 注意：开启后 my_ips / my_ip6s 在程序加载时冻结，修改后需重启 xdpfw 生效（注释掉可恢复热重载）。
#define ENABLE_RODATA_MY_IP
#define RODATA_MAX_MY_IPS   4
#define RODATA_MAX_MY_IP6S  4
#if RODATA_MAX_MY_IPS < 1 || RODATA_MAX_MY_IP6S < 1
#error "RODATA_MAX_MY_IPS and RODATA_MAX_MY_IP6S must be >= 1"
#endif

// 过滤常见的 VPS TCP 垃圾流量
#define ENABLE_TCP_JUNK_FILTER
// 过滤常见的 VPS UDP 垃圾流量
#define ENABLE_UDP_JUNK_FILTER

// 入站纯 SYN 独立限速（仅统计 syn && !ack，不受已建立连接 ACK/数据流干扰；对已建立连接零开销）：
//   - 全局总桶（TCP_SYN_GLOBAL_MAX_PPS）位于 Stage 5 前置，超限仅丢弃不拉黑，防随机源 IP SYN Flood；
//   - 单 IP 双档限速位于 Stage 7 放行分支，自动豁免显式 src_ip/src_ip6 白名单规则：
//     * 陌生 IP（不在 map_allow_ip 中）：超过 TCP_SYN_IP_COLD_MAX_PPS（默认 15 PPS）且 <= MAX_PPS 时只丢不封
//       （压制半开扫描同时避免冷启动并发误封），超过 TCP_SYN_IP_MAX_PPS（默认 40 PPS）再拉黑；
//     * 已知对端/NAT（在 map_allow_ip 中）：放宽至 TCP_SYN_IP_MAX_PPS（默认 40 PPS），超限保留护盾只丢不封，
//       仅超过 TCP_SYN_IP_SHIELD_REVOKE_PPS（默认 200 PPS）才吊销护盾并拉黑；
//   - 对应阈值设为 0 即编译期关闭该项（TCP_SYN_IP_COLD_MAX_PPS 设为 0 则统一使用 TCP_SYN_IP_MAX_PPS）。
#define TCP_SYN_IP_COLD_MAX_PPS      15  // 陌生 IP（无 map_allow_ip）纯 SYN 上限（PPS），0 = 复用 MAX_PPS
#define TCP_SYN_IP_MAX_PPS           40  // 已知对端/NAT（有 map_allow_ip）纯 SYN 上限（PPS），0 = 关闭
#define TCP_SYN_IP_SHIELD_REVOKE_PPS 200 // 带 map_allow_ip 护盾单 IP 纯 SYN 吊销护盾阈值（PPS），0 = 不吊销
#define TCP_SYN_IP_BLOCK_TIME        300 // 单 IP 纯 SYN 超限封禁秒数，0 = 只丢不封
#define TCP_SYN_IP_RL_MAX            16384 // 单 IP 纯 SYN 限速 LRU 容量（v4/v6 各 ~0.8–1.0 MB）
#define TCP_SYN_GLOBAL_MAX_PPS       2000  // 全局纯 SYN 总上限（PPS），0 = 关闭
#if TCP_SYN_IP_COLD_MAX_PPS < 0 || TCP_SYN_IP_MAX_PPS < 0 || TCP_SYN_IP_SHIELD_REVOKE_PPS < 0 || TCP_SYN_IP_BLOCK_TIME < 0 || TCP_SYN_IP_BLOCK_TIME > 16777215 || TCP_SYN_GLOBAL_MAX_PPS < 0 || TCP_SYN_IP_RL_MAX < 1
#error "TCP_SYN_* settings out of range (TCP_SYN_IP_BLOCK_TIME 0..16777215, TCP_SYN_IP_RL_MAX >= 1)"
#endif
#if TCP_SYN_IP_COLD_MAX_PPS > 0 && TCP_SYN_IP_MAX_PPS > 0 && TCP_SYN_IP_COLD_MAX_PPS > TCP_SYN_IP_MAX_PPS
#error "TCP_SYN_IP_COLD_MAX_PPS must be 0 or <= TCP_SYN_IP_MAX_PPS"
#endif
#if TCP_SYN_IP_SHIELD_REVOKE_PPS > 0 && TCP_SYN_IP_MAX_PPS > 0 && TCP_SYN_IP_SHIELD_REVOKE_PPS < TCP_SYN_IP_MAX_PPS
#error "TCP_SYN_IP_SHIELD_REVOKE_PPS must be 0 or >= TCP_SYN_IP_MAX_PPS"
#endif
#if TCP_SYN_IP_MAX_PPS > 0
#ifndef ENABLE_TCP_JUNK_FILTER
#error "TCP_SYN_IP_MAX_PPS > 0 requires ENABLE_TCP_JUNK_FILTER"
#endif
#define ENABLE_TCP_SYN_IP_RL
#endif
#if TCP_SYN_GLOBAL_MAX_PPS > 0
#ifndef ENABLE_TCP_JUNK_FILTER
#error "TCP_SYN_GLOBAL_MAX_PPS > 0 requires ENABLE_TCP_JUNK_FILTER"
#endif
#define ENABLE_TCP_SYN_GLOBAL_RL
#endif

// 入站 TCP 的 socket 状态检查与缓存授权。只在 Stage 7 规则允许或默认放行的路径上执行。
//   - 显式来源 ALLOW（IPv4 前缀长度 > 0 或指定 IPv6 地址）沿用原有豁免，跳过入站 socket 检查。
//     出站临时端口仍由出站旁路处理。普通缓存命中时不重复查 socket，超速时撤销缓存和共享护盾并重走规则。
//   - 纯 SYN 不走缓存，通过规则和 SYN 限速后清除同五元组的旧缓存，保留其他流共用的 IP 护盾。
//   - 普通入站 TCP 仅在看到 ESTABLISHED 且 ACK 置位、无 SYN/FIN/RST 时允许新建缓存和 IP 护盾。
//     仍需命中 allow_time > 0 的规则且未超速。半连接、有效的 SYN Cookie ACK 和关闭中的连接交由协议栈处理。
//   - 仅命中 LISTEN 或查不到 socket 时，孤儿 RST（含 RST+ACK）和 SYN+ACK 直接丢弃，
//     孤儿 ACK 共用 TCP_NO_SOCK_PASS_MAX_PPS 额度，均不授予缓存或护盾。无监听端口先记扫描次数。
//     未匹配出站连接的临时端口免记扫描次数，仍执行 TCP 孤儿包检查。
//   - XDP 早于 PREROUTING。DNAT、REDIRECT 或 Docker bridge 转发可能查不到实际服务 socket，
//     请为可信来源配置显式白名单，或关闭此检查并评估 PORT_SCAN_STRIKES 的影响。
#define ENABLE_TCP_INBOUND_SOCK_CHECK
#define TCP_NO_SOCK_PASS_MAX_PPS 100     // 孤儿 ACK 透传内核回 RST 全局上限（PPS），0 = 严格全丢
#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && !defined(ENABLE_FILTERS)
#error "ENABLE_TCP_INBOUND_SOCK_CHECK requires ENABLE_FILTERS"
#endif
#if TCP_NO_SOCK_PASS_MAX_PPS < 0
#error "TCP_NO_SOCK_PASS_MAX_PPS must be >= 0"
#endif

// 全局 ICMP / ICMPv6 独立限速（仅作用于非 NDP 报文，豁免 NDP 134 RA / 135 NS / 136 NA）：
//   - 全局总桶（ICMP_GLOBAL_MAX_PPS）位于 Stage 4 前置，超限仅丢弃不拉黑，防伪造源 ICMP Flood；
//   - 单 IP 限速（ICMP_IP_MAX_PPS）位于 Stage 7 放行分支，自动豁免显式 src_ip/src_ip6 白名单规则，
//     超限丢弃并可选拉黑（ICMP_IP_BLOCK_TIME 秒，0 = 只丢不封）；
//   - 对应阈值设为 0 即编译期关闭该项。
#define ICMP_IP_MAX_PPS          20      // 单 IP ICMP/ICMPv6 上限（PPS），0 = 关闭
#define ICMP_IP_BLOCK_TIME       0       // 单 IP ICMP 超限封禁秒数（默认 0 = 只丢不封，避免 PMTUD/中间路由器突发误封）
#define ICMP_IP_RL_MAX           4096    // 单 IP ICMP 限速 LRU 容量（v4/v6 各 ~0.2 MB）
#define ICMP_GLOBAL_MAX_PPS      200     // 全局 ICMP/ICMPv6 总上限（PPS），0 = 关闭
#if ICMP_IP_MAX_PPS < 0 || ICMP_IP_BLOCK_TIME < 0 || ICMP_IP_BLOCK_TIME > 16777215 || ICMP_GLOBAL_MAX_PPS < 0 || ICMP_IP_RL_MAX < 1
#error "ICMP_* settings out of range (ICMP_IP_BLOCK_TIME 0..16777215, ICMP_IP_RL_MAX >= 1)"
#endif
#if ICMP_IP_MAX_PPS > 0
#ifndef ENABLE_ARP_FILTER
#error "ICMP_IP_MAX_PPS > 0 requires ENABLE_ARP_FILTER for IPv4 ICMPv4 prefilter"
#endif
#if defined(ENABLE_IPV6) && !defined(ENABLE_NDP_FILTER)
#error "ICMP_IP_MAX_PPS > 0 with ENABLE_IPV6 requires ENABLE_NDP_FILTER so IPv6 ICMPv6 is not silently bypassed"
#endif
#define ENABLE_ICMP_IP_RL
#endif
#if ICMP_GLOBAL_MAX_PPS > 0
#ifndef ENABLE_ARP_FILTER
#error "ICMP_GLOBAL_MAX_PPS > 0 requires ENABLE_ARP_FILTER for IPv4 ICMPv4 prefilter"
#endif
#if defined(ENABLE_IPV6) && !defined(ENABLE_NDP_FILTER)
#error "ICMP_GLOBAL_MAX_PPS > 0 with ENABLE_IPV6 requires ENABLE_NDP_FILTER so IPv6 ICMPv6 is not silently bypassed"
#endif
#define ENABLE_ICMP_GLOBAL_RL
#endif

#if defined(ENABLE_UDP_JUNK_FILTER) || defined(ENABLE_TCP_JUNK_FILTER)
#define JUNK_FILTER_BLOCK_TIME 900     // 扫描 junk 端口后封禁秒数，0 = 不封只丢
#if JUNK_FILTER_BLOCK_TIME < 0 || JUNK_FILTER_BLOCK_TIME > 16777215
#error "JUNK_FILTER_BLOCK_TIME must be 0..16777215"
#endif
// 高频核心业务目的端口短路：命中后直接跳过 Stage 5 Step 0b / Stage 6 Step E 的 ~30 个垃圾端口判断与子函数调用
// 注意：此处端口不可与下方 TCP_JUNK_PORTS / UDP_JUNK_PORTS 重叠；留空（#define HOT_TCP_PORTS(F, ...)）可关闭短路
#define HOT_TCP_PORTS(F, ...) \
    F(80, __VA_ARGS__) \
    F(443, __VA_ARGS__) \
    F(8443, __VA_ARGS__)
#define HOT_UDP_PORTS(F, ...) \
    F(443, __VA_ARGS__) \
    F(8443, __VA_ARGS__)
#define HOT_PORT_MATCH(p, dport) ((dport) == (p)) ||
#define IS_HOT_TCP_PORT(dport)   (HOT_TCP_PORTS(HOT_PORT_MATCH, dport) 0)
#define IS_HOT_UDP_PORT(dport)   (HOT_UDP_PORTS(HOT_PORT_MATCH, dport) 0)
// 反射放大高危源端口（针对非同端口的特权目的端口 < 1024，避免误伤本机 DNS/NTP 等出站回包）：
// 命中 (sport == p && dport < 1024 && dport != p) 时按 UDP_AMP_SPORT 只丢不封；留空可关闭。
#define UDP_AMP_PRIV_SPORTS(F, ...) \
    F(53,  __VA_ARGS__) /* DNS amplification */ \
    F(123, __VA_ARGS__) /* NTP monlist amplification */
#define UDP_AMP_PRIV_MATCH(p, sport, dport) (((sport) == (p)) && ((dport) < 1024) && ((dport) != (p))) ||
#define IS_UDP_AMP_PRIV_SPORT(sport, dport) (UDP_AMP_PRIV_SPORTS(UDP_AMP_PRIV_MATCH, sport, dport) 0)
#endif

// Stage 5/6 垃圾目的端口单一数据源（供运行时匹配与编译期 OUTBOUND_PORT 冲突校验共同引用）
// Suspicious source ports on a pure SYN, independent of destination policy.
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

// 两个方向共用的端口只定义一次。仅源端口命中时只丢包，目的端口另走封禁策略。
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

#define HOT_PORT_NEQ(hp, jp)               ((hp) != (jp)) &&
#define HOT_PORT_OUTSIDE_RANGE(hp, lo, hi) (((hp) < (lo)) || ((hp) > (hi))) &&

#define HOT_ASSERT_NO_TCP_JUNK_PORT(p) \
    _Static_assert(HOT_TCP_PORTS(HOT_PORT_NEQ, p) 1, \
                   "HOT_TCP_PORTS must not overlap TCP junk port " #p);
#define HOT_ASSERT_NO_TCP_JUNK_RANGE(lo, hi) \
    _Static_assert(HOT_TCP_PORTS(HOT_PORT_OUTSIDE_RANGE, lo, hi) 1, \
                   "HOT_TCP_PORTS must not overlap TCP junk port range " #lo ".." #hi);
#ifdef ENABLE_TCP_JUNK_FILTER
TCP_JUNK_PORTS(HOT_ASSERT_NO_TCP_JUNK_PORT, HOT_ASSERT_NO_TCP_JUNK_RANGE)
#endif

#define HOT_ASSERT_NO_UDP_JUNK_PORT(p) \
    _Static_assert(HOT_UDP_PORTS(HOT_PORT_NEQ, p) 1, \
                   "HOT_UDP_PORTS must not overlap UDP junk port " #p);
#define HOT_ASSERT_NO_UDP_JUNK_RANGE(lo, hi) \
    _Static_assert(HOT_UDP_PORTS(HOT_PORT_OUTSIDE_RANGE, lo, hi) 1, \
                   "HOT_UDP_PORTS must not overlap UDP junk port range " #lo ".." #hi);
#ifdef ENABLE_UDP_JUNK_FILTER
UDP_JUNK_PORTS(HOT_ASSERT_NO_UDP_JUNK_PORT, HOT_ASSERT_NO_UDP_JUNK_RANGE)
#endif

// 有效五元组缓存命中后跳过规则扫描。动态规则表切换时，旧五元组和规则授予的护盾按代失效。
// TCP 五元组还需匹配当前入站护盾的 admission_id。续期沿用原值，重新授权会换号。
// ALLOW_CACHE_MAX_* 是软阈值。超速时重新扫描规则，降速后才可重新缓存。
#define ENABLE_ALLOW_CACHE

#ifdef ENABLE_ALLOW_CACHE
#ifndef ENABLE_FILTERS
#error "ENABLE_ALLOW_CACHE requires ENABLE_FILTERS (needs L4 header parsing: tcph/udph/src_port)"
#endif
#ifndef ENABLE_RL_FLOW
#error "ENABLE_ALLOW_CACHE requires ENABLE_RL_FLOW (needs rate guard: flow_pps/flow_bps)"
#endif
#ifndef ENABLE_RL_IP
#error "ENABLE_ALLOW_CACHE requires ENABLE_RL_IP (needs IP-level rate guard: ip_pps/ip_bps)"
#endif
#define ALLOW_CACHE_MAX_FLOW_PPS 20000       // 单流 PPS 阈值，0 = 不检查
#define ALLOW_CACHE_MAX_FLOW_BPS 12500000    // 单流 BPS 阈值（~100Mbps）
#define ALLOW_CACHE_MAX_IP_PPS   30000       // 单 IP 总 PPS 阈值
#define ALLOW_CACHE_MAX_IP_BPS   25000000    // 单 IP 总 BPS 阈值（~200Mbps）
#if (ALLOW_CACHE_MAX_FLOW_PPS < 0 || ALLOW_CACHE_MAX_FLOW_BPS < 0 || \
     ALLOW_CACHE_MAX_IP_PPS < 0   || ALLOW_CACHE_MAX_IP_BPS < 0)
#error "ALLOW_CACHE_MAX_* rate limits must be >= 0"
#endif
#endif

// 自动放行本机主动发起的已建立出站连接回包（TCP 含 TIME_WAIT + Connected UDP，不依赖 conntrack）
// 注意：
//   1. 请确保本机对外监听服务端口不落在 [OUTBOUND_PORT_MIN, OUTBOUND_PORT_MAX] 范围内；
//   2. 该范围与 tcp_timestamps / tcp_tw_reuse 需写入 /etc/sysctl.d/ 持久化，否则重启后校验失败无法启动；
//   3. 已建立/半关闭 TCP 及 connected UDP 免入站限速直接放行并刷新对端 IP 护盾；
//      未 connect() 的本地临时端口 UDP（BPF_TCP_CLOSE）在配置了独立限速阈值时按
//      OUTBOUND_UDP_UNCONN_*（单流/单 IP + 本地端口总桶）有界放行且不授予 IP 护盾；
//   4. Stage 1 直接丢弃 IPv4 分片和带 Fragment 头的 IPv6 报文（含原子分片），白名单和出站旁路均不例外。
#define ENABLE_OUTBOUND_BYPASS

#ifdef ENABLE_OUTBOUND_BYPASS
#ifndef ENABLE_FILTERS
#error "ENABLE_OUTBOUND_BYPASS requires ENABLE_FILTERS (needs L4 header parsing: tcph/udph)"
#endif
// 允许在编译时通过 `make OUTBOUND_PORT_MIN=38000 OUTBOUND_PORT_MAX=42999` 覆写，或直接修改下方默认值；
// OUTBOUND_UDP_UNCONN_PORT_BUCKETS 会自动按范围长度向上取整到 2 的幂（建议控制在 2000–4096 以内以兼顾桶内存与缓存命中）。
#ifndef OUTBOUND_PORT_MIN
#define OUTBOUND_PORT_MIN 42000
#endif
#ifndef OUTBOUND_PORT_MAX
#define OUTBOUND_PORT_MAX 43999
#endif
#if OUTBOUND_PORT_MIN < 1024 || OUTBOUND_PORT_MAX > 65535 || OUTBOUND_PORT_MIN > OUTBOUND_PORT_MAX
#error "OUTBOUND_PORT_MIN/OUTBOUND_PORT_MAX must satisfy 1024 <= MIN <= MAX <= 65535"
#endif
#define IS_OUTBOUND_PORT(dport) ((dport) >= OUTBOUND_PORT_MIN && (dport) <= OUTBOUND_PORT_MAX)
// 启动时校验系统 sysctl tcp_timestamps / tcp_tw_reuse（防止小端口范围下 TIME_WAIT 耗尽可用端口）
// Linux 中 tcp_tw_reuse=2 仅对 loopback 生效，外网出站需为 1；设为 -1 可跳过对应启动校验
#define OUTBOUND_TCP_TIMESTAMPS 1
#define OUTBOUND_TCP_TW_REUSE   1
#if OUTBOUND_TCP_TIMESTAMPS < -1 || OUTBOUND_TCP_TIMESTAMPS > 2
#error "OUTBOUND_TCP_TIMESTAMPS must be -1 (skip) or 0..2"
#endif
#if OUTBOUND_TCP_TW_REUSE < -1 || OUTBOUND_TCP_TW_REUSE > 2
#error "OUTBOUND_TCP_TW_REUSE must be -1 (skip) or 0..2"
#endif
#define JUNK_ASSERT_NO_OUTBOUND_OVERLAP_PORT(p) \
    _Static_assert((p) < OUTBOUND_PORT_MIN || (p) > OUTBOUND_PORT_MAX, \
                   "OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX must not overlap junk port " #p);
#define JUNK_ASSERT_NO_OUTBOUND_OVERLAP_RANGE(lo, hi) \
    _Static_assert((hi) < OUTBOUND_PORT_MIN || (lo) > OUTBOUND_PORT_MAX, \
                   "OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX must not overlap junk port range " #lo ".." #hi);
#ifdef ENABLE_TCP_JUNK_FILTER
TCP_JUNK_PORTS(JUNK_ASSERT_NO_OUTBOUND_OVERLAP_PORT, JUNK_ASSERT_NO_OUTBOUND_OVERLAP_RANGE)
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
UDP_JUNK_PORTS(JUNK_ASSERT_NO_OUTBOUND_OVERLAP_PORT, JUNK_ASSERT_NO_OUTBOUND_OVERLAP_RANGE)
#endif
// 出站旁路命中后将对端 IP 写入 map_allow_ip/map_allow_ip6 的护盾时长（秒，0 = 关闭）：
// 防止下载/同步途中因偶发异常包触发 Stage 5/6 junk_block_src，或因连接关闭后的滞后在途包
// 落入 Stage 7 动态规则（rule.block_time > 0）将合法对端拉黑进 map_block；
// 仅写单 IP 护盾（不写 5 元组 map_allow，不放行其他端口规则，也不豁免非出站服务端口的动态拉黑），
// 活跃期间每半个 TTL 滑动续期一次。出站护盾有独立有效期，不受动态规则重载影响。
// 成功的动态封禁和手动封禁撤销两种授权。开启入站 TCP 检查时，仅已建立连接及显式来源白名单
// 可通过 TCP 规则获得入站护盾。入站 UDP 仅写五元组缓存。
// Stage 7 入站软超限仅撤销入站授权（含新五元组、纯 SYN 和 ICMP），显式来源 ALLOW 保持优先。
// 有效出站护盾继续豁免未监听端口及通用软丢弃的扫描记分。超速的临时端口滞后回包仍可能命中动态封禁。
#define OUTBOUND_BYPASS_ALLOW_IP_TIME 300
#if OUTBOUND_BYPASS_ALLOW_IP_TIME < 0
#error "OUTBOUND_BYPASS_ALLOW_IP_TIME must be >= 0"
#endif
#if OUTBOUND_BYPASS_ALLOW_IP_TIME > 0
#define ENABLE_OUTBOUND_ALLOW_IP_SHIELD
#endif
// 未 connect() 的本地临时端口 UDP（BPF_TCP_CLOSE，如代理 UDP relay / QUIC / DNS）两级有界限速阈值：
//   - 全部设为 0 则编译期直接禁用未连接 UDP 放行（防止误配为无限速放行）；
//   - Tier 1（MAX_FLOW_* / MAX_IP_*）超限只丢不封，不扣端口桶；Tier 2（BLOCK_IP_*）按单 IP 封禁并吊销护盾。
//     两档超限都允许先匹配显式来源 ALLOW。端口桶已饱和时直接丢弃，不再检查白名单。
//   - 单 IP 计数包含 Tier 1 丢弃的包。默认要求相邻两个计数窗口均硬超限，且达到最小确认间隔。
//   - 仅跑 DNS/NTP/STUN 时可收紧为 FLOW 1000/1MB、IP 2000/2MB、PORT 4000/4MB、BLOCK_IP 5000/5MB；
//   - PORT_* 为按本地目标端口（dport & (BUCKETS - 1)，按范围长度自动向上取整为 2 的幂，默认 2048 桶 / 48KB 零碰撞）统计的总上限，用于防御随机源 IP 泛洪；
//   - 未连接 UDP 有意不授予 map_allow_ip 护盾：若 xdpfw.conf 末尾为带 block_time > 0 的默认 DROP 规则，
//     建议在其前一行加 { action = 0, udp_enabled = true, udp_dport = "42000-43999", block_time = 0 } 防止滞后包误封。
#define OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS 10000     // Tier 1 单流软限速 PPS（超限只丢不封，~100 Mbps @1250B），0 = 不检查
#define OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS 12500000  // Tier 1 单流软限速 BPS（~100 Mbps，超限只丢不封），0 = 不检查
#define OUTBOUND_UDP_UNCONN_MAX_IP_PPS   12000     // Tier 1 单 IP 独立软限速 PPS（建议 <= PORT/2，~120 Mbps @1250B），0 = 不检查
#define OUTBOUND_UDP_UNCONN_MAX_IP_BPS   15000000  // Tier 1 单 IP 独立软限速 BPS（~120 Mbps，建议 <= PORT/2，超限只丢不封），0 = 不检查
#define OUTBOUND_UDP_UNCONN_IP_RL_MAX    4096      // 单 IP 未连接 UDP 独立限速 LRU 容量（v4/v6 合计 ~0.8 MB）
#define OUTBOUND_UDP_UNCONN_PORT_MAX_PPS 24000     // 单本地端口总 PPS 上限（防随机源 IP 泛洪，~240 Mbps @1250B），0 = 不检查
#define OUTBOUND_UDP_UNCONN_PORT_MAX_BPS 30000000  // 单本地端口总 BPS 上限（~240 Mbps），0 = 不检查
#define OUTBOUND_UDP_UNCONN_BLOCK_IP_PPS 20000     // Tier 2 单 IP 硬拉黑 PPS（~200 Mbps @1250B，吊销护盾并封禁），0 = 不按 PPS 拉黑
#define OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS 25000000  // Tier 2 单 IP 硬拉黑 BPS（~200 Mbps，吊销护盾并封禁），0 = 不按 BPS 拉黑
#define OUTBOUND_UDP_UNCONN_BLOCK_TIME   300       // Tier 2 硬拉黑封禁秒数，0 = 全局只丢不封
#ifndef OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS
#define OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS 2 // 1 = 立即封禁，2 = 相邻窗口确认
#endif
#ifndef OUTBOUND_UDP_UNCONN_CONFIRM_MS
#define OUTBOUND_UDP_UNCONN_CONFIRM_MS 1000 // 首次硬超限至下一窗口确认的最小间隔，不改变 PPS/BPS 的一秒口径
#endif
#if OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS != 1 && OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS != 2
#error "OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS must be 1 or 2"
#endif
#if OUTBOUND_UDP_UNCONN_CONFIRM_MS < 1 || OUTBOUND_UDP_UNCONN_CONFIRM_MS > 1000
#error "OUTBOUND_UDP_UNCONN_CONFIRM_MS must be 1..1000"
#endif
#if (OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS < 0 || OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS < 0 || \
     OUTBOUND_UDP_UNCONN_MAX_IP_PPS < 0   || OUTBOUND_UDP_UNCONN_MAX_IP_BPS < 0   || \
     OUTBOUND_UDP_UNCONN_IP_RL_MAX < 1    || \
     OUTBOUND_UDP_UNCONN_PORT_MAX_PPS < 0 || OUTBOUND_UDP_UNCONN_PORT_MAX_BPS < 0 || \
     OUTBOUND_UDP_UNCONN_BLOCK_IP_PPS < 0 || OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS < 0 || \
     OUTBOUND_UDP_UNCONN_BLOCK_TIME < 0   || OUTBOUND_UDP_UNCONN_BLOCK_TIME > 16777215)
#error "OUTBOUND_UDP_UNCONN_* settings out of range (IP_RL_MAX >= 1, BLOCK_TIME 0..16777215)"
#endif
#if (OUTBOUND_UDP_UNCONN_MAX_IP_PPS > 0 && OUTBOUND_UDP_UNCONN_PORT_MAX_PPS > 0 && \
     OUTBOUND_UDP_UNCONN_MAX_IP_PPS >= OUTBOUND_UDP_UNCONN_PORT_MAX_PPS)
#error "OUTBOUND_UDP_UNCONN_MAX_IP_PPS must be < OUTBOUND_UDP_UNCONN_PORT_MAX_PPS so single-IP abusers are caught before port saturation"
#endif
#if (OUTBOUND_UDP_UNCONN_MAX_IP_BPS > 0 && OUTBOUND_UDP_UNCONN_PORT_MAX_BPS > 0 && \
     OUTBOUND_UDP_UNCONN_MAX_IP_BPS >= OUTBOUND_UDP_UNCONN_PORT_MAX_BPS)
#error "OUTBOUND_UDP_UNCONN_MAX_IP_BPS must be < OUTBOUND_UDP_UNCONN_PORT_MAX_BPS so single-IP abusers are caught before port saturation"
#endif
#if (OUTBOUND_UDP_UNCONN_BLOCK_IP_PPS > 0 && OUTBOUND_UDP_UNCONN_MAX_IP_PPS > 0 && \
     OUTBOUND_UDP_UNCONN_BLOCK_IP_PPS < OUTBOUND_UDP_UNCONN_MAX_IP_PPS)
#error "OUTBOUND_UDP_UNCONN_BLOCK_IP_PPS must be 0 or >= OUTBOUND_UDP_UNCONN_MAX_IP_PPS"
#endif
#if (OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS > 0 && OUTBOUND_UDP_UNCONN_MAX_IP_BPS > 0 && \
     OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS < OUTBOUND_UDP_UNCONN_MAX_IP_BPS)
#error "OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS must be 0 or >= OUTBOUND_UDP_UNCONN_MAX_IP_BPS"
#endif
#if (OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS > 0 || OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS > 0 || \
     OUTBOUND_UDP_UNCONN_MAX_IP_PPS > 0   || OUTBOUND_UDP_UNCONN_MAX_IP_BPS > 0   || \
     OUTBOUND_UDP_UNCONN_PORT_MAX_PPS > 0 || OUTBOUND_UDP_UNCONN_PORT_MAX_BPS > 0)
#define ENABLE_OUTBOUND_UDP_UNCONN
#if (OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS > 0 || OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS > 0) && !defined(ENABLE_RL_FLOW)
#error "OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS/BPS > 0 requires ENABLE_RL_FLOW"
#endif
#if (OUTBOUND_UDP_UNCONN_BLOCK_TIME > 0) && (OUTBOUND_UDP_UNCONN_BLOCK_IP_PPS > 0 || OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS > 0)
#define ENABLE_OUTBOUND_UDP_UNCONN_BLOCK
#if OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS == 2
#define ENABLE_UDP_UNCONN_CONFIRM
#endif
#endif
#if OUTBOUND_UDP_UNCONN_MAX_IP_PPS > 0 || OUTBOUND_UDP_UNCONN_MAX_IP_BPS > 0 || defined(ENABLE_OUTBOUND_UDP_UNCONN_BLOCK)
#define ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
#endif
#if OUTBOUND_UDP_UNCONN_PORT_MAX_PPS > 0 || OUTBOUND_UDP_UNCONN_PORT_MAX_BPS > 0
#define ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
#ifndef OUTBOUND_UDP_UNCONN_PORT_BUCKETS
#define OUTBOUND_PORT_COUNT (OUTBOUND_PORT_MAX - OUTBOUND_PORT_MIN + 1)
#if OUTBOUND_PORT_COUNT <= 256
#define OUTBOUND_UDP_UNCONN_PORT_BUCKETS 256
#elif OUTBOUND_PORT_COUNT <= 512
#define OUTBOUND_UDP_UNCONN_PORT_BUCKETS 512
#elif OUTBOUND_PORT_COUNT <= 1024
#define OUTBOUND_UDP_UNCONN_PORT_BUCKETS 1024
#elif OUTBOUND_PORT_COUNT <= 2048
#define OUTBOUND_UDP_UNCONN_PORT_BUCKETS 2048
#elif OUTBOUND_PORT_COUNT <= 4096
#define OUTBOUND_UDP_UNCONN_PORT_BUCKETS 4096
#elif OUTBOUND_PORT_COUNT <= 8192
#define OUTBOUND_UDP_UNCONN_PORT_BUCKETS 8192
#elif OUTBOUND_PORT_COUNT <= 16384
#define OUTBOUND_UDP_UNCONN_PORT_BUCKETS 16384
#elif OUTBOUND_PORT_COUNT <= 32768
#define OUTBOUND_UDP_UNCONN_PORT_BUCKETS 32768
#else
#define OUTBOUND_UDP_UNCONN_PORT_BUCKETS 65536
#endif
#endif
#if (OUTBOUND_UDP_UNCONN_PORT_BUCKETS < 1) || ((OUTBOUND_UDP_UNCONN_PORT_BUCKETS & (OUTBOUND_UDP_UNCONN_PORT_BUCKETS - 1)) != 0)
#error "OUTBOUND_UDP_UNCONN_PORT_BUCKETS must be a positive power of two"
#endif
#if (OUTBOUND_PORT_MAX - OUTBOUND_PORT_MIN + 1) > OUTBOUND_UDP_UNCONN_PORT_BUCKETS
#error "OUTBOUND_UDP_UNCONN_PORT_BUCKETS must be >= (OUTBOUND_PORT_MAX - OUTBOUND_PORT_MIN + 1)"
#endif
#endif
#endif
// 记录出站旁路命中日志：
//   - TCP：仅在 SYN_SENT 收到 SYN+ACK 首包时记 1 条
//   - Connected UDP：按 5 元组通过 LRU 日志去重缓存（滑动空闲超时），活跃流仅记 1 条
//   - Unconnected UDP：按本地端点 (dst_ip, dst_port, UDP) 去重，防止单 IP 扫源端口或随机源 IP 泛洪打爆日志；
//     触发的首包日志仍如实记录真实 src_ip:src_port
#define ENABLE_OUTBOUND_BYPASS_LOG
#ifdef ENABLE_OUTBOUND_BYPASS_LOG
#define OUTBOUND_BYPASS_LOG_MAX           4096 // 出站日志去重缓存容量（LRU）
#define OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME 60   // UDP 流空闲超时秒数（活跃期间滑动续期不重复打日志）
#if OUTBOUND_BYPASS_LOG_MAX < 1
#error "OUTBOUND_BYPASS_LOG_MAX must be >= 1"
#endif
#if OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME < 1
#error "OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME must be >= 1"
#endif
#endif
#else
#define IS_OUTBOUND_PORT(dport) 0
#endif

// 跨端口“踩雷计数”（Port-Scan Strike Counter，默认开启；设为 0 即编译期关闭）：
//   - 覆盖两条非白名单慢路径（热路径零开销，均豁免显式 src_ip 白名单、map_allow_ip 护盾、出站临时端口与非可拉黑源 IP）：
//     1. Stage 7 命中通用 block_time == 0 的软丢弃 DROP 规则（非显式 src_ip、非限速条件且非出站临时端口的软丢弃兜底规则；
//        若配置了按包特征过滤的 block_time == 0 细粒度软丢弃规则，跨端口命中同样会计入）；
//     2. Stage 7 命中宽泛 ALLOW 规则或默认 PASS，但宿主机无对应监听 socket（sk == NULL）的未开放 TCP/UDP 端口：
//        禁止写入 map_allow / map_allow_ip。未封禁时，纯 SYN 和 UDP 记 PASS_CLOSED_PORT，
//        开启入站 TCP 检查后，孤儿包按检查结果记 PASS_TCP_ORPHAN_ACK 或 DROP_TCP_NO_SOCK；
//   - 单/双端口滞后重传或输错端口反复命中（A->A 或 A->B->A）时 strikes 不递增（永远只丢/透传不封）；
//   - 在 PORT_SCAN_WINDOW_SEC 秒固定窗口内连续撞击 >= PORT_SCAN_STRIKES 个不同目的端口，判定为低速跨端口扫描，
//     成功写入 map_block 后封禁 PORT_SCAN_BLOCK_TIME 秒并记 DROP_PORT_SCAN，写入失败时丢包并记 DROP_PORT_SCAN_FAILED。
//   - 注意：依赖 ENABLE_OUTBOUND_BYPASS 约束本机出站临时端口范围（关闭出站旁路时自动禁用，避免误封滞后出站回包），
//     且路径 2 假设服务运行在宿主机本地（无 PREROUTING DNAT / Docker bridge 转发）。
#define PORT_SCAN_STRIKES    3     // 触发封禁的不同目的端口踩雷次数（>= 2 启用，0 = 关闭）
#define PORT_SCAN_WINDOW_SEC 60    // 踩雷统计时间窗口（秒）
#define PORT_SCAN_BLOCK_TIME 900   // 命中跨端口扫描后的封禁秒数（默认 15 分钟，与 JUNK_FILTER_BLOCK_TIME 对齐）
#define PORT_SCAN_RL_MAX     4096  // 踩雷状态 LRU 容量（v4/v6 合计 ~0.4 MB）
#if PORT_SCAN_STRIKES < 0 || PORT_SCAN_STRIKES == 1 || PORT_SCAN_STRIKES > 255 || \
    PORT_SCAN_WINDOW_SEC < 1 || PORT_SCAN_BLOCK_TIME < 1 || PORT_SCAN_BLOCK_TIME > 16777215 || \
    PORT_SCAN_RL_MAX < 1
#error "PORT_SCAN_* settings out of range (STRIKES 0 or 2..255, WINDOW >= 1, BLOCK_TIME 1..16777215, RL_MAX >= 1)"
#endif
#if defined(ENABLE_FILTERS) && defined(ENABLE_OUTBOUND_BYPASS) && (PORT_SCAN_STRIKES >= 2)
#define ENABLE_PORT_SCAN_STRIKES
#endif
