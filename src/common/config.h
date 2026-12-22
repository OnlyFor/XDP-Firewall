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

// Maximum per-rule entries expanded inline for FILTER_ALLOW / FILTER_DROP in [STATS]
// (sorted by hit count descending; 0 disables inline per-rule breakdown, 1..MAX_FILTERS).
#ifndef STATS_FILTER_TOP_N
#define STATS_FILTER_TOP_N 8
#endif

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
#define MAX_RL_IP   100000
#define MAX_RL_FLOW 100000
#define MAX_BLOCK   100000
#define MAX_ALLOW   65535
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
#define XDP_MULTIPROG_PRIORITY 10
#define XDP_MULTIPROG_ACTION XDP_PASS

// 启用 ARP 过滤（丢弃非发给本机 IP 的 ARP 包）。
#define ENABLE_ARP_FILTER
#define MAX_MY_IPS 32

// Enables NDP filtering (drops NDP NS whose target address does not match configured IPv6 addresses).
#define ENABLE_NDP_FILTER
#define MAX_MY_IP6S 32

// 加载时将开关和每个地址族的前 RODATA_MAX_MY_IPS / RODATA_MAX_MY_IP6S 个地址写入 .rodata.cfg。
// 列表超过对应容量时，内联地址未命中再查 map_my_ip / map_my_ip6。
// 启用后修改 my_ips / my_ip6s 需重启，包括超出只读段容量的地址。
#define ENABLE_RODATA_MY_IP
#define RODATA_MAX_MY_IPS   4
#define RODATA_MAX_MY_IP6S  4

// 过滤常见的 VPS TCP / UDP 垃圾流量
#define ENABLE_TCP_JUNK_FILTER
// 要求入站纯 SYN 除 MSS 外至少携带一种现代 TCP 选项（WScale / SACK_PERM / Timestamps），
// 可拦截仅带单一 MSS 的无状态扫描器（如 nmap -sS 默认包）；若需兼容极老嵌入式栈可注释此项。
#define ENABLE_TCP_SYN_MODERN_OPTS
#define ENABLE_UDP_JUNK_FILTER

// 对指定 UDP 目的端口做 QUIC 首部粗筛，先于出站旁路、缓存和规则：
//   - 检查 UDP 负载首部（长度至少 18B、长首部版本、Retry、CID 长度、Initial 至少 1200B）。失败丢弃，开启异常积分时可累计封禁。
//   - QUIC Initial 复用纯 SYN 建连限速（全局桶 + 单 IP 冷/热双档限速），不命中也不写入入站五元组缓存。
#define ENABLE_QUIC_PREFILTER
#ifdef ENABLE_QUIC_PREFILTER
#define QUIC_UDP_PORTS(F, ...) \
    F(443, __VA_ARGS__)
#endif

// 入站纯 SYN 与启用的 QUIC Initial 共享建连限速（阈值设为 0 即关闭对应项）：
//   - 全局总桶位于 Stage 5/6 前置，超限只丢不封；单 IP 双档限速位于 Stage 7 放行分支，豁免显式 src_ip/src_ip6 白名单。
#define TCP_SYN_IP_COLD_MAX_PPS      15    // 无有效护盾时的握手软上限（PPS），0 = 仅用硬上限
#define TCP_SYN_IP_MAX_PPS           40    // 所有非豁免来源的握手硬上限（PPS），0 = 关闭单 IP 限速
#define TCP_SYN_IP_SHIELD_REVOKE_PPS 200   // 握手超限时忽略护盾的阈值（PPS），0 = 不忽略
#define TCP_SYN_IP_BLOCK_TIME        300   // 单 IP 握手超限封禁秒数，0 = 只丢不封
#define TCP_SYN_IP_RL_MAX            16384 // 每个地址族的握手限速 LRU 容量
#define TCP_SYN_GLOBAL_MAX_PPS       2000  // 全局共享握手上限（PPS），0 = 关闭

// 入站 TCP 的 socket 状态检查与缓存授权（仅在 Stage 7 允许/默认放行路径上执行）。
// XDP 早于 PREROUTING，DNAT/REDIRECT/Docker bridge 转发可能查不到宿主 socket，请配置显式白名单或关闭此项。
#define ENABLE_TCP_INBOUND_SOCK_CHECK
#define TCP_NO_SOCK_PASS_MAX_PPS 100       // 孤儿 ACK 透传内核回 RST 全局上限（PPS），0 = 严格全丢

// 全局 ICMP / ICMPv6 独立限速（仅作用于非 NDP 报文，豁免 NDP 134/135/136；阈值设为 0 即关闭）：
#define ICMP_IP_MAX_PPS          20        // 单 IP ICMP/ICMPv6 上限（PPS），0 = 关闭
#define ICMP_IP_BLOCK_TIME       0         // 单 IP ICMP 超限封禁秒数（默认 0 = 只丢不封）
#define ICMP_IP_RL_MAX           4096      // 单 IP ICMP 限速 LRU 容量
#define ICMP_GLOBAL_MAX_PPS      200       // 全局 ICMP/ICMPv6 总上限（PPS），0 = 关闭

#if defined(ENABLE_UDP_JUNK_FILTER) || defined(ENABLE_TCP_JUNK_FILTER)
#define JUNK_FILTER_BLOCK_TIME 1800        // TCP/UDP 前置过滤直接封禁秒数，0 = 只丢弃（开启 ENABLE_ABUSE_STRIKES 时实际封禁时长随 abuse_profile 联动）

// 高频核心业务目的端口短路：跳过 Stage 5/6 垃圾目的端口列表检查，不可与下方 JUNK_PORTS 重叠
#define HOT_TCP_PORTS(F, ...) \
    F(80, __VA_ARGS__) \
    F(443, __VA_ARGS__) \
    F(8443, __VA_ARGS__)
#define HOT_UDP_PORTS(F, ...) \
    F(443, __VA_ARGS__) \
    F(8443, __VA_ARGS__)

// 反射放大高危源端口（针对非同端口特权目的端口 < 1024，只丢不封；留空可关闭）
#define UDP_AMP_PRIV_SPORTS(F, ...) \
    F(53,  __VA_ARGS__) /* DNS amplification */ \
    F(123, __VA_ARGS__) /* NTP monlist amplification */
#endif

// Stage 5/6 垃圾目的端口单一数据源（供运行时匹配与编译期端口冲突校验共同引用）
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

// 两个方向共用的 UDP 端口只定义一次。仅源端口命中时只丢包，目的端口另走封禁策略。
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

// 有效五元组缓存命中后跳过规则扫描；严格超过任一启用的 ALLOW_CACHE_MAX_* 软阈值时重扫规则（不直接封禁）。
#define ENABLE_ALLOW_CACHE
#ifdef ENABLE_ALLOW_CACHE
#define ALLOW_CACHE_MAX_FLOW_PPS 20000       // 单流 PPS 阈值，0 = 不检查
#define ALLOW_CACHE_MAX_FLOW_BPS 12500000    // 单流 BPS 阈值（~100Mbps）
#define ALLOW_CACHE_MAX_IP_PPS   30000       // 单 IP 总 PPS 阈值
#define ALLOW_CACHE_MAX_IP_BPS   25000000    // 单 IP 总 BPS 阈值（~200Mbps）
#endif

// 自动放行本机主动发起的已建立出站连接回包（TCP 含 TIME_WAIT + Connected UDP，不依赖 conntrack）。
// 确保本机对外监听服务端口不落在 [OUTBOUND_PORT_MIN, OUTBOUND_PORT_MAX] 内，且 sysctl 已持久化。
#define ENABLE_OUTBOUND_BYPASS
#ifdef ENABLE_OUTBOUND_BYPASS
#ifndef OUTBOUND_PORT_MIN
#define OUTBOUND_PORT_MIN 42000
#endif
#ifndef OUTBOUND_PORT_MAX
#define OUTBOUND_PORT_MAX 43999
#endif
// 启动时校验系统 sysctl tcp_timestamps / tcp_tw_reuse（设为 -1 可跳过对应校验）
#define OUTBOUND_TCP_TIMESTAMPS 1
#define OUTBOUND_TCP_TW_REUSE   1

// 出站旁路命中后授予对端 IP 的护盾时长（秒，0 = 关闭）
#define OUTBOUND_BYPASS_ALLOW_IP_TIME 300

// 未 connect() 的本地临时端口 UDP（BPF_TCP_CLOSE）两级有界限速阈值（全 0 则禁用未连接 UDP 放行）：
// Tier 1（MAX_FLOW_* / MAX_IP_*）超限只丢不封；Tier 2（BLOCK_IP_*）按单 IP 封禁并吊销护盾。
#define OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS 10000     // Tier 1 单流软限速 PPS，0 = 不检查
#define OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS 12500000  // Tier 1 单流软限速 BPS（~100 Mbps），0 = 不检查
#define OUTBOUND_UDP_UNCONN_MAX_IP_PPS   12000     // Tier 1 单 IP 软限速 PPS（建议 <= PORT/2），0 = 不检查
#define OUTBOUND_UDP_UNCONN_MAX_IP_BPS   15000000  // Tier 1 单 IP 软限速 BPS（~120 Mbps），0 = 不检查
#define OUTBOUND_UDP_UNCONN_IP_RL_MAX    4096      // 单 IP 未连接 UDP 独立限速 LRU 容量
#define OUTBOUND_UDP_UNCONN_PORT_MAX_PPS 24000     // 单本地端口总 PPS 上限，0 = 不检查
#define OUTBOUND_UDP_UNCONN_PORT_MAX_BPS 30000000  // 单本地端口总 BPS 上限（~240 Mbps），0 = 不检查
#define OUTBOUND_UDP_UNCONN_BLOCK_IP_PPS 20000     // Tier 2 单 IP 硬拉黑 PPS，0 = 不按 PPS 拉黑
#define OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS 25000000  // Tier 2 单 IP 硬拉黑 BPS（~200 Mbps），0 = 不按 BPS 拉黑
#define OUTBOUND_UDP_UNCONN_BLOCK_TIME   300       // Tier 2 硬拉黑封禁秒数，0 = 全局只丢不封
#ifndef OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS
#define OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS 2        // 1 = 立即封禁，2 = 相邻窗口确认
#endif
#ifndef OUTBOUND_UDP_UNCONN_CONFIRM_MS
#define OUTBOUND_UDP_UNCONN_CONFIRM_MS 1000        // 相邻窗口确认最小间隔（1..1000 ms）
#endif

// 记录出站旁路命中日志（TCP 按五元组 1s 去重；Connected UDP 滑动空闲去重；Unconnected UDP 按本地端点 1s 固定去重）
#define ENABLE_OUTBOUND_BYPASS_LOG
#ifdef ENABLE_OUTBOUND_BYPASS_LOG
#define OUTBOUND_BYPASS_LOG_MAX           4096     // 出站日志去重缓存容量（LRU）
#define OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME 60       // Connected UDP 流空闲超时秒数
#endif
#endif

// 跨端口“踩雷计数”（Port-Scan Strike Counter；设为 0 即编译期关闭）：
// 覆盖 block_time == 0 通用软丢弃规则及未监听 TCP/UDP 端口（豁免白名单、护盾、出站临时端口）。
#define PORT_SCAN_STRIKES    3     // 固定窗口内触发封禁的计分次数（>= 2 启用，0 = 关闭）
#define PORT_SCAN_WINDOW_SEC 600   // 统计时间窗口（秒）
#define PORT_SCAN_BLOCK_TIME 1800  // 触发封禁秒数（开启 ENABLE_ABUSE_STRIKES 时实际封禁时长随 abuse_profile 联动）
#define PORT_SCAN_RL_MAX     4096  // 每个地址族的扫描计数 LRU 容量

// 慢路径异常行为综合积分预设档位（可通过 `make ABUSE_PROFILE=relaxed|balanced|strict` 覆盖，或单独覆写下方各宏）：
//   1 = relaxed  (宽松: 阈值 14 / 60s / 封 600s，适合多用户 CGNAT 或初期观察)
//   2 = balanced (均衡: 阈值 10 / 60s / 封 1800s，默认，5 次空连/拒握或 4 次畸形即封)
//   3 = strict   (严格: 阈值  6 / 120s / 封 3600s，个人独享强拦截，3 次空连/拒握或 2 次畸形即封)
#ifndef ABUSE_PROFILE
#define ABUSE_PROFILE 2
#endif
#if ABUSE_PROFILE == 1
#define ABUSE_DEFAULT_THRESHOLD  14
#define ABUSE_DEFAULT_WINDOW_SEC 60
#define ABUSE_DEFAULT_BLOCK_TIME 600
#elif ABUSE_PROFILE == 2
#define ABUSE_DEFAULT_THRESHOLD  10
#define ABUSE_DEFAULT_WINDOW_SEC 60
#define ABUSE_DEFAULT_BLOCK_TIME 1800
#elif ABUSE_PROFILE == 3
#define ABUSE_DEFAULT_THRESHOLD  6
#define ABUSE_DEFAULT_WINDOW_SEC 120
#define ABUSE_DEFAULT_BLOCK_TIME 3600
#else
#error "ABUSE_PROFILE must be 1 (relaxed), 2 (balanced), or 3 (strict)"
#endif

// 慢路径异常行为综合积分（Abuse Strike Counter；ABUSE_STRIKE_THRESHOLD 设为 0 即编译期关闭）：
// 累计畸形协议包（+3）、被丢弃的孤儿 TCP 包（+2）、未护盾监听端口纯 SYN（+2，3s 冷却）及 sock_ops 空连/拒握（+2）。
#ifndef ABUSE_STRIKE_THRESHOLD
#define ABUSE_STRIKE_THRESHOLD   ABUSE_DEFAULT_THRESHOLD   // 窗口内触发封禁的积分阈值（>= 2 启用，0 = 关闭）
#endif
#ifndef ABUSE_STRIKE_WINDOW_SEC
#define ABUSE_STRIKE_WINDOW_SEC  ABUSE_DEFAULT_WINDOW_SEC  // 统计时间窗口（秒）
#endif
#ifndef ABUSE_STRIKE_BLOCK_TIME
#define ABUSE_STRIKE_BLOCK_TIME  ABUSE_DEFAULT_BLOCK_TIME  // 触发封禁秒数
#endif
#define ABUSE_STRIKE_RL_MAX      8192  // 每个地址族的异常积分 LRU 容量
#define ABUSE_WEIGHT_MALFORMED   3
#define ABUSE_WEIGHT_ORPHAN      2
#ifndef ABUSE_WEIGHT_HALF_SYN
#define ABUSE_WEIGHT_HALF_SYN    2     // 0 = 仅关闭半连接计分（不影响空连检测与出站护盾预热；如 HTTP/3 竞速敏感场景）
#endif
#ifndef ABUSE_WEIGHT_EMPTY_CONN
#define ABUSE_WEIGHT_EMPTY_CONN  2     // 0 = 关闭 sock_ops 空连/拒握检测（0 字节或短回包断开加分，正常交互退还）
#endif
#ifndef ABUSE_EMPTY_CONN_MAX_ACKED
#define ABUSE_EMPTY_CONN_MAX_ACKED 16  // <= 此回包字节数视为拒握/444 异常断开（如 7B TLS Alert / 0B HTTP 444），0 = 仅检测 0 字节请求
#endif

#include <common/config_check.h>
