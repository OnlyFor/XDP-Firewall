#pragma once

#include <common/all.h>

#include <xdp/utils/helpers.h>

#include <xdp/utils/maps.h>

#ifdef ENABLE_FILTERS
static __always_inline int rl_exceeds(u64 pps, u64 bps, u64 max_pps, u64 max_bps);
static __always_inline int update_ip_stats(u64 *pps, u64 *bps, u32 ip, u16 pkt_len, u64 now);
static __always_inline int update_ip6_stats(u64 *pps, u64 *bps, const u128 *ip, u16 pkt_len, u64 now);
static __always_inline int update_flow_stats(u64 *pps, u64 *bps, u32 ip, u16 src_port, u16 dst_port, u8 protocol, u16 pkt_len, u64 now);
static __always_inline int update_flow6_stats(u64 *pps, u64 *bps, const u128 *ip, u16 src_port, u16 dst_port, u8 protocol, u16 pkt_len, u64 now);
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
static __always_inline int update_outbound_udp_ip_stats(u64 *pps, u64 *bps, u32 ip, u16 pkt_len, u64 now);
#ifdef ENABLE_IPV6
static __always_inline int update_outbound_udp_ip6_stats(u64 *pps, u64 *bps, const u128 *ip, u16 pkt_len, u64 now);
#endif
#endif
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
static __always_inline cl_stats_t *outbound_udp_port_stats_get(u16 dport_host);
static __always_inline int outbound_udp_port_is_saturated(const cl_stats_t *stats, u64 now);
static __always_inline int outbound_udp_port_commit(cl_stats_t *stats, u16 pkt_len, u64 now);
#endif
#endif

// The source file is included directly below instead of compiled and linked as an object because when linking, there is no guarantee the compiler will inline the function (which is crucial for performance).
// I'd prefer not to include the function logic inside of the header file.
// More Info: https://stackoverflow.com/questions/24289599/always-inline-does-not-work-when-function-is-implemented-in-different-file
#include "rl.c"