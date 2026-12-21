#pragma once

// Enables dynamic filters.
// ENABLE_ALLOW_CACHE, ENABLE_OUTBOUND_BYPASS and ENABLE_TCP_INBOUND_SOCK_CHECK require this option.
#define ENABLE_FILTERS

// Enables IPv4 range drop map.
// Disable this if you don't plan on adding IPv4 ranges to the drop map as it will increase performance.
//#define ENABLE_IP_RANGE_DROP

// The maximum IP ranges supported in the IP range drop map.
#define MAX_IP_RANGES 4096

// The maximum amount of filters allowed.
// Decrease this value if you receive errors related to the BPF program being too large.
#define MAX_FILTERS 1000

// Count packets dropped by an existing ban under DROP_BLOCK_MAP.
#define DO_STATS_ON_BLOCK_MAP

// Similar to DO_STATS_ON_BLOCK_MAP, but for IPv4 range drop map.
// #define DO_STATS_ON_IP_RANGE_DROP_MAP

// Restrict single-family address rules to that IP family. Dual-stack rules use the addresses for the packet family.
#define ALLOW_SINGLE_IP_V4_V6

// With ENABLE_FILTERS, enable ring buffer events for rules, built-in bans
// and optional outbound logs. Packet and ban counters are independent.
#define ENABLE_FILTER_LOGGING

// Maximum interfaces the firewall can attach to.
#define MAX_INTERFACES 6

// Enable source IP accounting. Outbound bypass can skip inbound counters.
// ENABLE_ALLOW_CACHE requires both source IP and flow accounting.
#define ENABLE_RL_IP

// Enable source flow rate limiting.
#define ENABLE_RL_FLOW

// BPF LRU Map 容量档位（由 Makefile 根据本机内存自动传入 XDPFW_MEM_TIER，亦可 `make MEM_TIER=1g|2g|4g|high` 手动指定）：
// 各档主表容量见下方 MAX_RL_IP / MAX_RL_FLOW / MAX_BLOCK / MAX_ALLOW，按单张表计算。
// 实际内存还取决于封禁表容量覆盖值、启用的功能、辅助表和 CPU 数量。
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

// 默认共享限速计数。开启后，IP、流、未连接 UDP、SYN/QUIC Initial、ICMP 等限速按 CPU 计数，
// 包括相应的端口桶和全局桶。跨核流量可能合计超过配置阈值，内存随 possible_cpus 增加。
// BPF_F_NO_COMMON_LRU 仅用于按核限速表以消除淘汰锁竞争；放行授权、封禁、扫描次数、异常积分与日志去重表仍共享容量与淘汰队列。
// #define ENABLE_PERCPU_LRU

// Enables IPv6.
// Disable only if IPv6 filtering is unnecessary.
#define ENABLE_IPV6

// If enabled, uses BPF open-coded numeric iterator bpf_for() (Linux 6.4+) for the Stage 7 rule loop,
// avoiding bpf_loop() callback indirection overhead. Comment out to fall back to USE_NEW_LOOP (bpf_loop).
#define USE_BPF_FOR

// Use bpf_loop() for Stage 7 when USE_BPF_FOR is disabled.
// The pure SYN option parser uses bpf_loop() independently.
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

// 加载时将开关和每个地址族的前 RODATA_MAX_MY_IPS / RODATA_MAX_MY_IP6S 个地址写入 .rodata.cfg。
// 列表超过对应容量时，内联地址未命中再查 map_my_ip / map_my_ip6。
// 启用后修改 my_ips / my_ip6s 需重启，包括超出只读段容量的地址。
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

// 对指定 UDP 目的端口做 QUIC 首部粗筛，先于出站旁路、缓存和规则：
//   - 检查 UDP 负载首部（长度至少 18B、长首部版本、Retry、CID 长度、Initial 至少 1200B）。失败丢弃，开启异常积分时可累计封禁。
//   - QUIC Initial 复用纯 SYN 建连限速（全局桶 + 单 IP 冷/热双档限速），不命中也不写入入站五元组缓存。
#define ENABLE_QUIC_PREFILTER
#ifdef ENABLE_QUIC_PREFILTER
#ifndef ENABLE_UDP_JUNK_FILTER
#error "ENABLE_QUIC_PREFILTER requires ENABLE_UDP_JUNK_FILTER"
#endif
#define QUIC_UDP_PORTS(F, ...) \
    F(443, __VA_ARGS__)
#define QUIC_PORT_MATCH(p, dport) ((dport) == (p)) ||
#define IS_QUIC_UDP_PORT(dport)   (QUIC_UDP_PORTS(QUIC_PORT_MATCH, dport) 0)
#endif

// 入站纯 SYN（SYN 置位且 ACK、RST、FIN 均未置位）与启用的 QUIC Initial 共享建连限速：
//   - 全局总桶（TCP_SYN_GLOBAL_MAX_PPS）位于 Stage 5/6 前置，超限仅丢弃不拉黑，防随机源 IP SYN Flood；
//   - 单 IP 双档限速位于 Stage 7 放行分支，自动豁免显式 src_ip/src_ip6 白名单规则：
//     * 陌生 IP（无有效护盾）：超过 TCP_SYN_IP_COLD_MAX_PPS（默认 15 PPS）且 <= MAX_PPS 时只丢不封
//       （压制半开扫描同时避免冷启动并发误封），超过 TCP_SYN_IP_MAX_PPS（默认 40 PPS）再拉黑；
//     * 已知对端/NAT（有有效护盾）：放宽至 TCP_SYN_IP_MAX_PPS（默认 40 PPS），超限保留护盾只丢不封，
//       仅超过 TCP_SYN_IP_SHIELD_REVOKE_PPS（默认 200 PPS）才吊销护盾并拉黑；
//   - 对应阈值设为 0 即编译期关闭该项（TCP_SYN_IP_COLD_MAX_PPS 设为 0 则统一使用 TCP_SYN_IP_MAX_PPS）。
#define TCP_SYN_IP_COLD_MAX_PPS      15  // 无有效护盾时的握手软上限（PPS），0 = 仅用硬上限
#define TCP_SYN_IP_MAX_PPS           40  // 所有非豁免来源的握手硬上限（PPS），0 = 关闭单 IP 限速
#define TCP_SYN_IP_SHIELD_REVOKE_PPS 200 // 握手超限时忽略护盾的阈值（PPS），0 = 不忽略
#define TCP_SYN_IP_BLOCK_TIME        300 // 单 IP 握手超限封禁秒数，0 = 只丢不封
#define TCP_SYN_IP_RL_MAX            16384 // 每个地址族的握手限速 LRU 容量
#define TCP_SYN_GLOBAL_MAX_PPS       2000  // 全局共享握手上限（PPS），0 = 关闭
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
//     出站临时端口仍由出站旁路处理。有效缓存命中时跳过入站 socket 检查。单流软超限使该流重走规则，IP 软超限还会撤销非豁免的入站授权。
//   - 纯 SYN 不走缓存，通过规则和 SYN 限速后清除同五元组的旧缓存，保留其他流共用的 IP 护盾。
//   - 普通入站 TCP 仅在看到 ESTABLISHED 且 ACK 置位、无 SYN/FIN/RST 时允许新建缓存和 IP 护盾。
//     仍需命中 allow_time > 0 的规则且未超速。半连接、有效的 SYN Cookie ACK 和关闭中的连接交由协议栈处理。
//   - 仅命中 LISTEN 或查不到 socket 时，孤儿 RST（含 RST+ACK）和 SYN+ACK 直接丢弃，
//     孤儿 ACK 共用 TCP_NO_SOCK_PASS_MAX_PPS 额度，均不授予缓存或护盾。无监听端口先记扫描次数。
//     未匹配出站连接的临时端口免记扫描次数和孤儿包积分，仍执行 TCP 孤儿包检查。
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
//   - 错误报文和非错误报文分别计数（各用 ICMP_GLOBAL_MAX_PPS）位于 Stage 4 前置，超限仅丢弃不拉黑，防伪造源 ICMP Flood；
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
#define JUNK_FILTER_BLOCK_TIME 900     // TCP/UDP 前置过滤直接封禁秒数，0 = 只丢弃，不影响独立异常积分
#if JUNK_FILTER_BLOCK_TIME < 0 || JUNK_FILTER_BLOCK_TIME > 16777215
#error "JUNK_FILTER_BLOCK_TIME must be 0..16777215"
#endif
// 高频核心业务目的端口短路：仅跳过 Stage 5/6 的垃圾目的端口列表检查，仍需通过组播、广播和零端口检查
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
// TCP 五元组校验入站护盾的 admission_id，UDP 校验独立授权编号且不授予 IP 护盾。
// 严格超过任一启用的 ALLOW_CACHE_MAX_* 软阈值时重扫规则。软超限本身不触发封禁。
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
#ifdef ENABLE_QUIC_PREFILTER
#define QUIC_ASSERT_NO_OUTBOUND_OVERLAP_PORT(p, ...) \
    _Static_assert((p) < OUTBOUND_PORT_MIN || (p) > OUTBOUND_PORT_MAX, \
                   "OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX must not overlap QUIC UDP port " #p);
QUIC_UDP_PORTS(QUIC_ASSERT_NO_OUTBOUND_OVERLAP_PORT, 0)
#endif
// 出站旁路命中后将对端 IP 写入 map_allow_ip/map_allow_ip6 的护盾时长（秒，0 = 关闭）：
// 防止下载/同步途中因偶发异常包触发 Stage 5/6 junk_block_src，或因连接关闭后的滞后在途包
// 落入 Stage 7 动态规则（rule.block_time > 0）将合法对端拉黑进 map_block；
// 仅写单 IP 护盾（不写 5 元组 map_allow，不放行其他端口规则，也不豁免非出站服务端口的动态拉黑），
// 活跃期间每半个 TTL 滑动续期一次。出站护盾有独立有效期，不受动态规则重载影响。
// 成功的动态封禁和手动封禁撤销两种授权。开启入站 TCP 检查时，仅已建立连接及显式来源白名单
// 可通过 TCP 规则获得入站护盾。入站 UDP 仅写五元组缓存。
// Stage 7 入站 IP 软超限仅撤销入站授权（含新五元组、纯 SYN 和 ICMP），显式来源 ALLOW 保持优先。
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
//   - TCP：仅 SYN_SENT 收到 SYN+ACK 时尝试记录，按五元组去重 1 秒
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
//   - 覆盖两条非白名单慢路径（热路径零开销，均豁免显式来源 ALLOW、有效 IP 护盾、出站临时端口与非可拉黑源 IP）：
//     1. Stage 7 命中通用 block_time == 0 的软丢弃 DROP 规则（非显式 src_ip、非限速条件且非出站临时端口的软丢弃兜底规则；
//        若配置了按包特征过滤的 block_time == 0 细粒度软丢弃规则，跨端口命中同样会计入）；
//     2. Stage 7 命中宽泛 ALLOW 规则或默认 PASS，但宿主机无对应监听 socket（sk == NULL）的未开放 TCP/UDP 端口：
//        禁止写入 map_allow / map_allow_ip。未封禁时，纯 SYN 和 UDP 记 PASS_CLOSED_PORT，
//        开启入站 TCP 检查后，孤儿包按检查结果记 PASS_TCP_ORPHAN_ACK 或 DROP_TCP_NO_SOCK；
// TCP/UDP 共享固定窗口，只对最近两次计分的目的端口去重。默认第 3 个不同端口触发，调高阈值后按计分次数判断。
// 达到阈值后不再去重，封禁失败后 250 毫秒内继续丢包，之后可重试。
//     成功写入 map_block 后封禁 PORT_SCAN_BLOCK_TIME 秒并记 DROP_PORT_SCAN，写入失败时丢包并记 DROP_PORT_SCAN_FAILED。
//   - 注意：依赖 ENABLE_OUTBOUND_BYPASS 约束本机出站临时端口范围（关闭出站旁路时自动禁用，避免误封滞后出站回包），
//     且路径 2 假设服务运行在宿主机本地（无 PREROUTING DNAT / Docker bridge 转发）。
#define PORT_SCAN_STRIKES    3     // 固定窗口内触发封禁的计分次数（>= 2 启用，0 = 关闭）
#define PORT_SCAN_WINDOW_SEC 600   // 踩雷统计时间窗口（秒，10 分钟内跨端口跳跃扫描触发）
#define PORT_SCAN_BLOCK_TIME 900   // 命中跨端口扫描后的封禁秒数（默认 15 分钟，与 JUNK_FILTER_BLOCK_TIME 对齐）
#define PORT_SCAN_RL_MAX     4096  // 每个地址族的扫描计数 LRU 容量
#if PORT_SCAN_STRIKES < 0 || PORT_SCAN_STRIKES == 1 || PORT_SCAN_STRIKES > 255 || \
    PORT_SCAN_WINDOW_SEC < 1 || PORT_SCAN_BLOCK_TIME < 1 || PORT_SCAN_BLOCK_TIME > 16777215 || \
    PORT_SCAN_RL_MAX < 1
#error "PORT_SCAN_* settings out of range (STRIKES 0 or 2..255, WINDOW >= 1, BLOCK_TIME 1..16777215, RL_MAX >= 1)"
#endif
#if defined(ENABLE_FILTERS) && defined(ENABLE_OUTBOUND_BYPASS) && (PORT_SCAN_STRIKES >= 2)
#define ENABLE_PORT_SCAN_STRIKES
#endif

// 慢路径异常行为综合积分（Abuse Strike Counter，默认开启；阈值设为 0 即编译期关闭）：
//   - 按来源 IP 跨 TCP/UDP 和端口累计。不可封禁来源及有效 IP 护盾豁免计分。
//   - 显式来源 ALLOW 仅豁免 Stage 7 计分，无法跳过 Stage 5/6 前置检查。
//     1. 畸形协议包（QUIC_INVALID、无选项/畸形 SYN Options、无 TFO 的 SYN+Data）：+3 分（60s 内 4 次触发封禁）；
//     2. 通过前置检查且目的端口不在出站范围内的孤儿 TCP 包（先计分再判断 ACK 放行额度）：+2 分（60s 内 5 次触发封禁）；
//     3. 命中监听 socket 且规则允许缓存、未超缓存软限制的纯 SYN：+2 分（每来源每秒至多一次，依赖入站 TCP 检查与 ALLOW_CACHE）。无护盾不等于握手失败。
//   - 两种计分独立。异常积分达标后尝试封禁，失败及 250 ms 退避期间的相关丢包计入 ABUSE_STRIKE_FAILED。
#define ABUSE_STRIKE_THRESHOLD   10    // 窗口内触发封禁的积分阈值（>= 2 启用，0 = 关闭）
#define ABUSE_STRIKE_WINDOW_SEC  60    // 统计时间窗口（秒）
#define ABUSE_STRIKE_BLOCK_TIME  900   // 触发封禁秒数（默认 15 分钟）
#define ABUSE_STRIKE_RL_MAX      4096  // 每个地址族的异常积分 LRU 容量
#define ABUSE_WEIGHT_MALFORMED   3
#define ABUSE_WEIGHT_ORPHAN      2
#define ABUSE_WEIGHT_HALF_SYN    2
#if ABUSE_STRIKE_THRESHOLD < 0 || ABUSE_STRIKE_THRESHOLD == 1 || ABUSE_STRIKE_THRESHOLD > 65535 || \
    ABUSE_STRIKE_WINDOW_SEC < 1 || ABUSE_STRIKE_BLOCK_TIME < 1 || ABUSE_STRIKE_BLOCK_TIME > 16777215 || \
    ABUSE_STRIKE_RL_MAX < 1
#error "ABUSE_STRIKE_* settings out of range (THRESHOLD 0 or 2..65535, WINDOW >= 1, BLOCK_TIME 1..16777215, RL_MAX >= 1)"
#endif
#if ABUSE_STRIKE_THRESHOLD >= 2
#define ENABLE_ABUSE_STRIKES
#endif
