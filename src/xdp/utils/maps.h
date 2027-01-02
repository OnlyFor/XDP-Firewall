#pragma once

#include <common/all.h>
#include <linux/bpf.h>

#ifdef __LIBXDP_STATIC__
#include <bpf_helpers.h>
#else
#include <bpf/bpf_helpers.h>
#endif

#ifdef ENABLE_PERCPU_LRU
#define XDP_LRU_FLAGS         __uint(map_flags, BPF_F_NO_COMMON_LRU);
#define XDP_RL_LRU_MAP_TYPE   BPF_MAP_TYPE_LRU_PERCPU_HASH
#else
#define XDP_LRU_FLAGS
#define XDP_RL_LRU_MAP_TYPE   BPF_MAP_TYPE_LRU_HASH
#endif

#ifdef ENABLE_RODATA_MY_IP
#ifndef XDP_RODATA_CFG_CUSTOM
const volatile xdp_rodata_cfg_t xdp_rodata_cfg SEC(".rodata.cfg") = {0};
#endif
#endif

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, stats_t);
} map_stats SEC(".maps");

// One shared LRU per family, even with CPU-local rate limiting. A guard
// must never be evicted while its owner is publishing or removing a ban.
#define DECLARE_BLOCK_MAPS(suffix, addr) \
struct { \
    __uint(type, BPF_MAP_TYPE_LRU_HASH); \
    __uint(max_entries, MAX_BLOCK); \
    __type(key, addr); \
    __type(value, u64); \
} map_block##suffix SEC(".maps"); \
struct { \
    __uint(type, BPF_MAP_TYPE_HASH); \
    __uint(max_entries, MAX_BAN_GUARDS); \
    __type(key, addr); \
    __type(value, u32); \
} map_ban_guard##suffix SEC(".maps")
DECLARE_BLOCK_MAPS(, u32);
#ifdef ENABLE_IPV6
DECLARE_BLOCK_MAPS(6, u128);
#endif
#undef DECLARE_BLOCK_MAPS

// Policy maps are writable by the loader and CLI, read-only to BPF.
#ifdef ENABLE_IP_RANGE_DROP
struct
{
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, MAX_IP_RANGES);
    __uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG);
    __type(key, lpm_trie_key_t);
    __type(value, u64);
} map_range_drop SEC(".maps");

#ifdef ENABLE_IPV6
struct
{
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, MAX_IP_RANGES);
    __uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG);
    __type(key, lpm_trie_key6_t);
    __type(value, u64);
} map_range_drop6 SEC(".maps");
#endif
#endif

#ifdef ENABLE_FILTERS
#ifdef ENABLE_RL_IP
struct
{
    __uint(type, XDP_RL_LRU_MAP_TYPE);
    __uint(max_entries, MAX_RL_IP);
    XDP_LRU_FLAGS
    __type(key, u32);
    __type(value, ip_stats_t);
} map_ip_stats SEC(".maps");

#ifdef ENABLE_IPV6
struct
{
    __uint(type, XDP_RL_LRU_MAP_TYPE);
    __uint(max_entries, MAX_RL_IP);
    XDP_LRU_FLAGS
    __type(key, u128);
    __type(value, ip_stats_t);
} map_ip6_stats SEC(".maps");
#endif
#endif

#ifdef ENABLE_ALLOW_CACHE
#ifdef ENABLE_PERCPU_LRU
// Shared values, including when rate counters are private to each CPU.
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_ALLOW);
    __type(key, u32);
    __type(value, udp_admission_t);
} map_udp_id SEC(".maps");
#ifdef ENABLE_IPV6
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_ALLOW);
    __type(key, u128);
    __type(value, udp_admission_t);
} map_udp_id6 SEC(".maps");
#endif
#else
#define map_udp_id map_ip_stats
#define map_udp_id6 map_ip6_stats
#endif
#endif

#ifdef ENABLE_RL_FLOW
struct
{
    __uint(type, XDP_RL_LRU_MAP_TYPE);
    __uint(max_entries, MAX_RL_FLOW);
    XDP_LRU_FLAGS
    __type(key, flow_t);
    __type(value, cl_stats_t);
} map_flow_stats SEC(".maps");

#ifdef ENABLE_IPV6
struct
{
    __uint(type, XDP_RL_LRU_MAP_TYPE);
    __uint(max_entries, MAX_RL_FLOW);
    XDP_LRU_FLAGS
    __type(key, flow6_t);
    __type(value, cl_stats_t);
} map_flow6_stats SEC(".maps");
#endif
#endif

#ifdef ENABLE_OUTBOUND_BYPASS
// Live active opens only. Never evict a long-lived connection to admit a new one.
// IPv4 keys have a zero tail (valid IPv6 tuples have nonzero trailing ports).
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, OUTBOUND_TCP_PEER_MAX);
    __type(key, struct bpf_sock_tuple);
    __type(value, u64);
} map_outbound_tcp_peer SEC(".maps");

// Dual-bank dual-stack service port bitmaps, synchronized with map_policy generation.
// Slots 0..1 = UDP banks 0/1; slots 2..3 = TCP banks 0/1.
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(max_entries, 4);
    __type(key, u32);
    __type(value, service_ports_t);
} map_service_ports SEC(".maps");
#endif

#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
#ifdef ENABLE_UDP_SOCKET_ID
// Sticky RX-first fingerprints survive peer eviction and die with the socket.
struct
{
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, u64);
} map_udp_passive SEC(".maps");
#endif
// Shared across CPUs and independent of policy generations.
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, OUTBOUND_UDP_PEER_MAX);
    __type(key, outbound_udp_key_t);
    __type(value, outbound_udp_val_t);
} map_outbound_udp_peer SEC(".maps");

// Zero until all UDP links are pinned. Socket identity uses the rounded-up
// monotonic activation second, while compatibility mode uses 1.
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} map_udp_egress_active SEC(".maps");
#endif

struct
{
    // Both banks are read-only in XDP. Only userspace writes the inactive bank.
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(max_entries, 2 * MAX_FILTERS);
    __type(key, u32);
    __type(value, filter_t);
} map_filters SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} map_policy SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2 * MAX_FILTERS);
    __type(key, u32);
    __type(value, filter_stats_t);
} map_filter_stats SEC(".maps");

// Explicit rate-free src_ip / src_ip6 ALLOW prefixes extracted from live filters; read-only in BPF.
// Checked on abuse/scan strike entry, in the auto-ban slow path (block_src{4,6}_with_log),
// and on generic dynamic DROPs (!rule->has_src_ip) so trusted management sources are never auto-banned.
struct
{
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG);
    __uint(max_entries, MAX_FILTERS);
    __type(key, lpm_trie_key_t);
    __type(value, u8);
} map_trusted_ip SEC(".maps");

#ifdef ENABLE_IPV6
struct
{
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG);
    __uint(max_entries, MAX_FILTERS);
    __type(key, lpm_trie_key6_t);
    __type(value, u8);
} map_trusted_ip6 SEC(".maps");
#endif

#ifdef ENABLE_FILTER_LOGGING
struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18);
} map_filter_log SEC(".maps");

#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, OUTBOUND_BYPASS_LOG_MAX);
    __type(key, allow_key4_t);
    __type(value, u64);
} map_outbound_log SEC(".maps");

#ifdef ENABLE_IPV6
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, OUTBOUND_BYPASS_LOG_MAX);
    __type(key, allow_key6_t);
    __type(value, u64);
} map_outbound_log6 SEC(".maps");
#endif
#endif
#endif
#endif

#ifdef ENABLE_TCP_SYN_IP_RL
struct
{
    __uint(type, XDP_RL_LRU_MAP_TYPE);
    __uint(max_entries, TCP_SYN_IP_RL_MAX);
    XDP_LRU_FLAGS
    __type(key, u32);
    __type(value, pps_rl_stats_t);
} map_syn_rl SEC(".maps");

#ifdef ENABLE_IPV6
struct
{
    __uint(type, XDP_RL_LRU_MAP_TYPE);
    __uint(max_entries, TCP_SYN_IP_RL_MAX);
    XDP_LRU_FLAGS
    __type(key, ipv6_track_key_t);
    __type(value, pps_rl_stats_t);
} map_syn_rl6 SEC(".maps");
#endif
#endif

#ifdef ENABLE_IPV6
#define GLOBAL_RL_BUCKETS 4
#else
#define GLOBAL_RL_BUCKETS 2
#endif

#ifdef ENABLE_HANDSHAKE_GLOBAL_RL
#ifdef ENABLE_PERCPU_LRU
struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, GLOBAL_RL_BUCKETS);
    __type(key, u32);
    __type(value, pps_rl_stats_t);
} map_syn_global_rl SEC(".maps");
#else
// [0]=v4 SYN, [1]=v4 QUIC, [2]=v6 SYN, [3]=v6 QUIC.
static pps_rl_stats_t syn_global_rl_state[GLOBAL_RL_BUCKETS] __attribute__((aligned(64)));
#endif
#endif

#ifdef ENABLE_ICMP_IP_RL
#ifdef ENABLE_ARP_FILTER
struct
{
    __uint(type, XDP_RL_LRU_MAP_TYPE);
    __uint(max_entries, ICMP_IP_RL_MAX);
    XDP_LRU_FLAGS
    __type(key, u32);
    __type(value, pps_rl_stats_t);
} map_icmp_rl SEC(".maps");
#endif

#if defined(ENABLE_IPV6) && defined(ENABLE_NDP_FILTER)
struct
{
    __uint(type, XDP_RL_LRU_MAP_TYPE);
    __uint(max_entries, ICMP_IP_RL_MAX);
    XDP_LRU_FLAGS
    __type(key, ipv6_track_key_t);
    __type(value, pps_rl_stats_t);
} map_icmp_rl6 SEC(".maps");
#endif
#endif

#ifdef ENABLE_ICMP_GLOBAL_RL
#ifdef ENABLE_PERCPU_LRU
struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, GLOBAL_RL_BUCKETS);
    __type(key, u32);
    __type(value, pps_rl_stats_t);
} map_icmp_global_rl SEC(".maps");
#else
// [0]=v4 Echo, [1]=v4 Error/PMTUD, [2]=v6 Echo, [3]=v6 Error/PMTUD.
static pps_rl_stats_t icmp_global_rl_state[GLOBAL_RL_BUCKETS] __attribute__((aligned(64)));
#endif
#endif

#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0)
#ifdef ENABLE_PERCPU_LRU
struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, pps_rl_stats_t);
} map_tcp_no_sock_global_rl SEC(".maps");
#else
static pps_rl_stats_t tcp_no_sock_global_rl_state __attribute__((aligned(64)));
#endif
#endif

#ifdef ENABLE_PORT_SCAN_STRIKES
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, PORT_SCAN_RL_MAX);
    __type(key, u32);
    __type(value, port_scan_state_t);
} map_port_scan SEC(".maps");

#ifdef ENABLE_IPV6
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, PORT_SCAN_RL_MAX);
    __type(key, ipv6_track_key_t);
    __type(value, port_scan_state_t);
} map_port_scan6 SEC(".maps");
#endif
#endif

#ifdef ENABLE_ABUSE_STRIKES
// Version the private config map so mixed loaders/objects reject the old 40-byte layout.
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, abuse_cfg_t);
} map_abuse_cfg2 SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, ABUSE_STRIKE_RL_MAX);
    __type(key, u32);
    __type(value, abuse_state_t);
} map_abuse SEC(".maps");

#ifdef ENABLE_IPV6
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, ABUSE_STRIKE_RL_MAX);
    __type(key, ipv6_track_key_t);
    __type(value, abuse_state_t);
} map_abuse6 SEC(".maps");
#endif
#endif

#if defined(ENABLE_ABUSE_EMPTY_CONN) || defined(ENABLE_UDP_SOCKET_ID)
// STATE_CB flags can outlive a program restart. Only score our own passive opens,
// and disambiguate naturally completed UDP_RX_PENDING buckets on UDP sockets.
struct
{
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, u32);
} map_passive_open SEC(".maps");
#endif

#ifdef ENABLE_SOCKOPS
// Loader network namespace cookie, published only after pinning the link.
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} map_sockops_active SEC(".maps");
#endif

#ifdef ENABLE_ALLOW_CACHE
// Dual-bank per-protocol cache eviction thresholds, synchronized with map_policy.
// Slots 0..1 = UDP banks 0/1; slots 2..3 = TCP banks 0/1.
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(max_entries, 4);
    __type(key, u32);
    __type(value, cache_caps_t);
} map_cache_caps SEC(".maps");
#endif

// Keep the flow pins and key/value ABI for CLI maintenance even when
// tuple caching is compiled out. IP shields still serve independent users.
#ifdef ENABLE_ALLOW_CACHE
#define ALLOW_FLOW_CAPACITY MAX_ALLOW
#else
#define ALLOW_FLOW_CAPACITY 1
#endif

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, ALLOW_FLOW_CAPACITY);
    __type(key, allow_key4_t);
    __type(value, allow_value_t);
} map_allow SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_ALLOW);
    __type(key, u32);
    __type(value, shield_value_t);
} map_allow_ip SEC(".maps");

#ifdef ENABLE_ARP_FILTER
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} map_arp_enabled SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(max_entries, MAX_MY_IPS);
    __type(key, u32);
    __type(value, u8);
} map_my_ip SEC(".maps");
#endif

#ifdef ENABLE_IPV6

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, ALLOW_FLOW_CAPACITY);
    __type(key, allow_key6_t);
    __type(value, allow_value_t);
} map_allow6 SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_ALLOW);
    __type(key, u128);
    __type(value, shield_value_t);
} map_allow_ip6 SEC(".maps");

#ifdef ENABLE_NDP_FILTER
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} map_ndp_enabled SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(max_entries, MAX_MY_IP6S);
    __type(key, u128);
    __type(value, u8);
} map_my_ip6 SEC(".maps");
#endif

#endif
