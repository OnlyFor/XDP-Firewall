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
    u32 bank;
    u8 matched;
    u8 action;
    u8 has_src_ip;
    u8 has_rl;
    u16 allow_time;
    u16 pkt_len;
    u32 block_time;

    u64 ip_pps;
    u64 ip_bps;

    u64 flow_pps;
    u64 flow_bps;

    u32 matched_id;
#ifdef ENABLE_FILTER_LOGGING
    u8 log;
#endif

    struct iphdr* iph;
    struct ipv6hdr* iph6;

    struct tcphdr* tcph;
    struct udphdr* udph;
    const u8 *icmp; // Both ICMP headers start with type and code.
} typedef rule_ctx_t;

#ifdef ENABLE_FILTERS
// Preserve short-circuit branches at both call sites. Pass a stable rule pointer.
#define RULE_IS_EXPLICIT_SRC_ALLOW(rule) ((rule)->matched && (rule)->action && (rule)->has_src_ip && !(rule)->has_rl)

static __always_inline long process_rule(u32 idx, void* data);
#endif

// The source file is included directly below instead of compiled and linked as an object because when linking, there is no guarantee the compiler will inline the function (which is crucial for performance).
// I'd prefer not to include the function logic inside of the header file.
// More Info: https://stackoverflow.com/questions/24289599/always-inline-does-not-work-when-function-is-implemented-in-different-file
#include "rule.c"
