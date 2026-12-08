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
// #define DO_STATS_ON_BLOCK_MAP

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

// Maximum entries in source IP rate limit map.
#define MAX_RL_IP 100000

// Maximum entries in source flow rate limit map.
#define MAX_RL_FLOW 100000

// Maximum entries in block map.
#define MAX_BLOCK 100000

// Maximum entries in allow map.
#define MAX_ALLOW 65535

// Enables IPv6.
// If you're not using IPv6, this will speed up performance of the XDP program.
#define ENABLE_IPV6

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
// Drops NDP NS/NA whose target address does not match configured IPv6 addresses.
#define ENABLE_NDP_FILTER
// 最多可以定义的 IP6 数
#define MAX_MY_IP6S 32

// 过滤常见的 VPS TCP 垃圾流量
#define ENABLE_TCP_JUNK_FILTER
// 过滤常见的 VPS UDP 垃圾流量
#define ENABLE_UDP_JUNK_FILTER

#if defined(ENABLE_UDP_JUNK_FILTER) || defined(ENABLE_TCP_JUNK_FILTER)
#define JUNK_FILTER_BLOCK_TIME 900     // 扫描 junk 端口后封禁秒数，0 = 不封只丢
#endif

// 新增 allow 缓存提升性能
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
#define ALLOW_CACHE_MAX_FLOW_PPS 50000       // 单流 PPS 阈值，阈值，0 = 不检查
#define ALLOW_CACHE_MAX_FLOW_BPS 50000000    // 单流 BPS 阈值
#define ALLOW_CACHE_MAX_IP_PPS   80000       // 单 IP 总 PPS 阈值
#define ALLOW_CACHE_MAX_IP_BPS   62500000    // 单 IP 总 BPS 阈值（~500Mbps）
#endif

// 自动放行本机主动发起的已建立出站连接回包（TCP 含 TIME_WAIT + Connected UDP，不依赖 conntrack）
// 注意：请确保本机对外监听服务端口不落在 [OUTBOUND_PORT_MIN, OUTBOUND_PORT_MAX] 范围内，
// 且该范围与 sysctl net.ipv4.ip_local_port_range 保持一致，同时避免与 Stage 5/6 junk 端口重叠。
#define ENABLE_OUTBOUND_BYPASS

#ifdef ENABLE_OUTBOUND_BYPASS
#ifndef ENABLE_FILTERS
#error "ENABLE_OUTBOUND_BYPASS requires ENABLE_FILTERS (needs L4 header parsing: tcph/udph)"
#endif
#define OUTBOUND_PORT_MIN 40000
#define OUTBOUND_PORT_MAX 41999
#if OUTBOUND_PORT_MIN < 1 || OUTBOUND_PORT_MAX > 65535 || OUTBOUND_PORT_MIN > OUTBOUND_PORT_MAX
#error "OUTBOUND_PORT_MIN/OUTBOUND_PORT_MAX must satisfy 1 <= MIN <= MAX <= 65535"
#endif
// 出站旁路兜底限速阈值（防止被利用或伪造四元组绕过限速打满协议栈；0 = 不检查）
#define OUTBOUND_BYPASS_MAX_FLOW_PPS 100000   // 单流 PPS 阈值
#define OUTBOUND_BYPASS_MAX_FLOW_BPS 0        // 单流 BPS 阈值（0 = 不限速，避免影响高速下载）
#define OUTBOUND_BYPASS_MAX_IP_PPS   150000   // 单 IP 总 PPS 阈值
#define OUTBOUND_BYPASS_MAX_IP_BPS   0        // 单 IP 总 BPS 阈值（0 = 不限速）
#if (OUTBOUND_BYPASS_MAX_FLOW_PPS > 0 || OUTBOUND_BYPASS_MAX_FLOW_BPS > 0) && !defined(ENABLE_RL_FLOW)
#error "OUTBOUND_BYPASS_MAX_FLOW_PPS/BPS > 0 requires ENABLE_RL_FLOW"
#endif
#if (OUTBOUND_BYPASS_MAX_IP_PPS > 0 || OUTBOUND_BYPASS_MAX_IP_BPS > 0) && !defined(ENABLE_RL_IP)
#error "OUTBOUND_BYPASS_MAX_IP_PPS/BPS > 0 requires ENABLE_RL_IP"
#endif
// 记录出站旁路命中日志（TCP 仅在 SYN_SENT 收到 SYN+ACK 且 flow_pps == 1 时记 1 条；UDP 仅在 flow_pps == 1 时每秒最多记 1 条，防刷屏）
#define ENABLE_OUTBOUND_BYPASS_LOG
#define OUTBOUND_BYPASS_LOG_ID (-100)
#endif
