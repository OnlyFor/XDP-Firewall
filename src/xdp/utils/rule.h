#pragma once

#include <common/all.h>

#include <xdp/utils/logging.h>

#include <xdp/utils/maps.h>

#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>

struct rule_ctx
{
    // Keep the callback result fields together, ahead of rates and packet pointers.
    u32 matched_id;
    u16 allow_time;
    u16 pkt_len;
    u32 block_time;
    // The bank offset is either zero or MAX_FILTERS. Keep slot arithmetic 32-bit.
#if MAX_FILTERS <= 65535
    u16 bank;
#else
    u32 bank;
#endif
    u8 matched;
    u8 action;
    u8 has_src_ip;
    u8 has_rl;
#ifdef ENABLE_FILTER_LOGGING
    u8 log;
#endif

    u64 ip_pps;
    u64 ip_bps;

    u64 flow_pps;
    u64 flow_bps;

    struct iphdr* iph;
    struct ipv6hdr* iph6;

    struct tcphdr* tcph;
    struct udphdr* udph;
    const u8 *icmp; // Both ICMP headers start with type and code.
} typedef rule_ctx_t;

#ifdef ENABLE_FILTERS
// Keep action last to limit verifier work. Both call sites must pass a stable pointer.
#define RULE_IS_EXPLICIT_SRC_ALLOW(rule) ((rule)->matched && (rule)->has_src_ip && !(rule)->has_rl && (rule)->action)

static __always_inline long process_rule(u32 idx, void* data);
#endif

// The source file is included directly below instead of compiled and linked as an object because when linking, there is no guarantee the compiler will inline the function (which is crucial for performance).
// I'd prefer not to include the function logic inside of the header file.
// More Info: https://stackoverflow.com/questions/24289599/always-inline-does-not-work-when-function-is-implemented-in-different-file
#include "rule.c"
