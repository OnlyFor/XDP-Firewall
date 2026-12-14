#pragma once

#include <common/all.h>

#include <linux/bpf.h>

#include <xdp/xdp_helpers.h>
#include <xdp/prog_dispatcher.h>

#ifdef __LIBXDP_STATIC__
#include <bpf_helpers.h>
#else
#include <bpf/bpf_helpers.h>
#endif

#include <xdp/utils/maps.h>

#ifdef ENABLE_ARP_FILTER
static __always_inline int is_arp_filter_enabled(void)
{
#ifdef ENABLE_RODATA_MY_IP
    if (xdp_rodata_cfg.my_ip_overflow)
    {
        u32 zero = 0;
        u32 *arp_enabled = bpf_map_lookup_elem(&map_arp_enabled, &zero);
        return (arp_enabled && *arp_enabled);
    }
    return xdp_rodata_cfg.arp_enabled != 0;
#else
    u32 zero = 0;
    u32 *arp_enabled = bpf_map_lookup_elem(&map_arp_enabled, &zero);
    return (arp_enabled && *arp_enabled);
#endif
}

static __always_inline int is_my_ip4(u32 ip)
{
#ifdef ENABLE_RODATA_MY_IP
#pragma unroll
    for (u32 i = 0; i < RODATA_MAX_MY_IPS; i++)
    {
        if (xdp_rodata_cfg.my_ip_cnt > i && ip == xdp_rodata_cfg.my_ips[i])
            return 1;
    }
    if (xdp_rodata_cfg.my_ip_overflow)
        return bpf_map_lookup_elem(&map_my_ip, &ip) != NULL;
    return 0;
#else
    return bpf_map_lookup_elem(&map_my_ip, &ip) != NULL;
#endif
}
#endif

#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
static __always_inline int is_ndp_filter_enabled(void)
{
#ifdef ENABLE_RODATA_MY_IP
    if (xdp_rodata_cfg.my_ip6_overflow)
    {
        u32 zero = 0;
        u32 *ndp_enabled = bpf_map_lookup_elem(&map_ndp_enabled, &zero);
        return (ndp_enabled && *ndp_enabled);
    }
    return xdp_rodata_cfg.ndp_enabled != 0;
#else
    u32 zero = 0;
    u32 *ndp_enabled = bpf_map_lookup_elem(&map_ndp_enabled, &zero);
    return (ndp_enabled && *ndp_enabled);
#endif
}

static __always_inline int is_my_ip6(const void *ip6_ptr)
{
#ifdef ENABLE_RODATA_MY_IP
    xdp_rodata_ip6_t ip6;
    __builtin_memcpy(&ip6, ip6_ptr, sizeof(ip6));
#pragma unroll
    for (u32 i = 0; i < RODATA_MAX_MY_IP6S; i++)
    {
        if (xdp_rodata_cfg.my_ip6_cnt > i &&
            ip6.lo == xdp_rodata_cfg.my_ip6s[i].lo &&
            ip6.hi == xdp_rodata_cfg.my_ip6s[i].hi)
            return 1;
    }
    if (xdp_rodata_cfg.my_ip6_overflow)
        return bpf_map_lookup_elem(&map_my_ip6, &ip6) != NULL;
    return 0;
#else
    return bpf_map_lookup_elem(&map_my_ip6, ip6_ptr) != NULL;
#endif
}
#endif

#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)

#ifndef __noinline
#define __noinline __attribute__((noinline))
#endif

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define htons(x) ((__be16)___constant_swab16((x)))
#define ntohs(x) ((__be16)___constant_swab16((x)))
#define htonl(x) ((__be32)___constant_swab32((x)))
#define ntohl(x) ((__be32)___constant_swab32((x)))
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define htons(x) (x)
#define ntohs(x) (x)
#define htonl(x) (x)
#define ntohl(x) (x)
#endif

#ifndef memcpy
#define memcpy(dest, src, n) __builtin_memcpy((dest), (src), (n))
#endif

static __always_inline int is_ip_in_range(u32 src_ip, u32 net_ip, u8 cidr);

#ifdef ENABLE_IP_RANGE_DROP
static __always_inline int check_ip_range_drop(u32 ip);
#endif

// The source file is included directly below instead of compiled and linked as an object because when linking, there is no guarantee the compiler will inline the function (which is crucial for performance).
// I'd prefer not to include the function logic inside of the header file.
// More Info: https://stackoverflow.com/questions/24289599/always-inline-does-not-work-when-function-is-implemented-in-different-file
#include "helpers.c"

// 前置 Junk 过滤器拉黑原因码统一复用 common/reasons.h 中的 xdp_reason_t（日志事件中以负数 filter_id = -(int)reason 传递）
#if defined(ENABLE_UDP_JUNK_FILTER) || defined(ENABLE_TCP_JUNK_FILTER)
#if JUNK_FILTER_BLOCK_TIME > 0
static __always_inline void junk_block_src(struct iphdr* iph, struct ipv6hdr* iph6, u128* src_ip6, u64 now, u8 protocol, u16 sport, u16 dport, xdp_reason_t reason)
{
    int did_block = 0;

    if (iph)
    {
        u8 src_msb = *((u8 *)&iph->saddr);

        int is_private = (src_msb == 10) ||                                              // 10/8
                         (src_msb == 100 && (*((u8 *)&iph->saddr + 1) >= 64) && (*((u8 *)&iph->saddr + 1) <= 127)) ||  // 100.64/10 CGNAT
                         (src_msb == 127) ||                                              // 127/8
                         (src_msb == 169 && (*((u8 *)&iph->saddr + 1) == 254)) ||        // 169.254/16 link-local/metadata
                         (src_msb == 172 && (*((u8 *)&iph->saddr + 1) >= 16) && (*((u8 *)&iph->saddr + 1) <= 31)) ||  // 172.16/12
                         (src_msb == 192 && (*((u8 *)&iph->saddr + 1) == 168));          // 192.168/16

        if (!is_private && src_msb < 224 && iph->saddr != 0)
        {
#if defined(ENABLE_ARP_FILTER)
            if (!is_my_ip4(iph->saddr))
#endif
            {
                u64 *allow_exp = bpf_map_lookup_elem(&map_allow_ip, &iph->saddr);
                if (!allow_exp || *allow_exp <= now)
                {
                    // u32 saddr_b;
                    // __builtin_memcpy(&saddr_b, &iph->saddr, sizeof(saddr_b));  // ← 栈上拷贝
                    u64 expire = now + (JUNK_FILTER_BLOCK_TIME * NANO_TO_SEC);
                    // bpf_map_update_elem(&map_block, &saddr_b, &expire, BPF_ANY);  // ← 用栈变量
                    if (bpf_map_update_elem(&map_block, &iph->saddr, &expire, BPF_ANY) == 0)
                    {
                        did_block = 1;
                    }
                }
            }
        }
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        u8 s6_msb = iph6->saddr.in6_u.u6_addr8[0];

        if (s6_msb != 0 && s6_msb < 0xfc)
        {
#if defined(ENABLE_NDP_FILTER)
            if (!is_my_ip6(src_ip6))
#endif
            {
                u64 *allow_exp6 = bpf_map_lookup_elem(&map_allow_ip6, src_ip6);
                if (!allow_exp6 || *allow_exp6 <= now)
                {
                    u64 expire = now + (JUNK_FILTER_BLOCK_TIME * NANO_TO_SEC);
                    if (bpf_map_update_elem(&map_block6, src_ip6, &expire, BPF_ANY) == 0)  // src_ip6 已是栈变量，OK
                    {
                        did_block = 1;
                    }
                }
            }
        }
    }
#endif

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
    if (did_block)
    {
        filter_log_event_t *e = bpf_ringbuf_reserve(&map_filter_log, sizeof(*e), 0);
        if (e)
        {
            e->ts = now;
            e->filter_id = -(int)reason;
            e->src_port = htons(sport);
            e->dst_port = htons(dport);
            e->ip_pps = 0;
            e->ip_bps = 0;
            e->flow_pps = 0;
            e->flow_bps = 0;

            e->protocol = protocol;

            if (iph)
            {
                e->src_ip = iph->saddr;
                e->dst_ip = iph->daddr;
                e->src_ip6[0] = 0;
                e->src_ip6[1] = 0;
                e->src_ip6[2] = 0;
                e->src_ip6[3] = 0;
                e->dst_ip6[0] = 0;
                e->dst_ip6[1] = 0;
                e->dst_ip6[2] = 0;
                e->dst_ip6[3] = 0;
                e->length = (int)ntohs(iph->tot_len) + 14;
            }
#ifdef ENABLE_IPV6
            else if (iph6)
            {
                e->src_ip = 0;
                e->dst_ip = 0;
                __builtin_memcpy(e->src_ip6, iph6->saddr.in6_u.u6_addr32, sizeof(e->src_ip6));
                __builtin_memcpy(e->dst_ip6, iph6->daddr.in6_u.u6_addr32, sizeof(e->dst_ip6));
                e->length = (int)ntohs(iph6->payload_len) + 54;
            }
#endif
            bpf_ringbuf_submit(e, 0);
        }
    }
#endif
}
#endif
#endif

#ifdef ENABLE_OUTBOUND_BYPASS
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#define OUTBOUND_MATCH_NONE    0
#define OUTBOUND_MATCH_TCP     1
#define OUTBOUND_MATCH_TCP_NEW 2
#define OUTBOUND_MATCH_UDP     3

#define OUTBOUND_LOOKUP_UDP         0
#define OUTBOUND_LOOKUP_TCP         1
#define OUTBOUND_LOOKUP_TCP_SYN_ACK 2

static __always_inline int classify_outbound_tcp_state(u32 state, int is_syn_ack)
{
    if (state == BPF_TCP_SYN_SENT)
    {
        return is_syn_ack ? OUTBOUND_MATCH_TCP_NEW : OUTBOUND_MATCH_TCP;
    }

    // Active & closing TCP socket states for outbound connections
    // (includes TIME_WAIT for late FIN/ACK retransmissions; excludes LISTEN / SYN_RECV / NEW_SYN_RECV / CLOSE).
    if (state == BPF_TCP_ESTABLISHED ||
        state == BPF_TCP_FIN_WAIT1   ||
        state == BPF_TCP_FIN_WAIT2   ||
        state == BPF_TCP_CLOSE_WAIT  ||
        state == BPF_TCP_CLOSING     ||
        state == BPF_TCP_LAST_ACK    ||
        state == BPF_TCP_TIME_WAIT)
    {
        return OUTBOUND_MATCH_TCP;
    }

    return OUTBOUND_MATCH_NONE;
}

static __noinline int lookup_outbound_sk4(
    struct xdp_md *ctx,
    u32 saddr,
    u32 daddr,
    u32 ports,
    u32 mode)
{
    struct bpf_sock_tuple tuple = {0};
    tuple.ipv4.saddr = saddr;
    tuple.ipv4.daddr = daddr;
    tuple.ipv4.sport = (u16)(ports & 0xFFFF);
    tuple.ipv4.dport = (u16)(ports >> 16);

    struct bpf_sock *sk = (mode == OUTBOUND_LOOKUP_UDP)
        ? bpf_sk_lookup_udp(ctx, &tuple, sizeof(tuple.ipv4), (u64)BPF_F_CURRENT_NETNS, 0)
        : bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv4), (u64)BPF_F_CURRENT_NETNS, 0);

    if (!sk)
    {
        return OUTBOUND_MATCH_NONE;
    }

    u32 state = sk->state;
    bpf_sk_release(sk);

    if (mode == OUTBOUND_LOOKUP_UDP)
    {
        // UDP: only allow connected sockets bound to an exact 4-tuple (never unconnected BPF_TCP_CLOSE).
        return (state == BPF_TCP_ESTABLISHED) ? OUTBOUND_MATCH_UDP : OUTBOUND_MATCH_NONE;
    }

    return classify_outbound_tcp_state(state, mode == OUTBOUND_LOOKUP_TCP_SYN_ACK);
}

#ifdef ENABLE_IPV6
static __noinline int lookup_outbound_sk6(
    struct xdp_md *ctx,
    const u128 *saddr,
    const u128 *daddr,
    u32 ports,
    u32 mode)
{
    struct bpf_sock_tuple tuple = {0};
    memcpy(tuple.ipv6.saddr, saddr, sizeof(tuple.ipv6.saddr));
    memcpy(tuple.ipv6.daddr, daddr, sizeof(tuple.ipv6.daddr));
    tuple.ipv6.sport = (u16)(ports & 0xFFFF);
    tuple.ipv6.dport = (u16)(ports >> 16);

    struct bpf_sock *sk = (mode == OUTBOUND_LOOKUP_UDP)
        ? bpf_sk_lookup_udp(ctx, &tuple, sizeof(tuple.ipv6), (u64)BPF_F_CURRENT_NETNS, 0)
        : bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv6), (u64)BPF_F_CURRENT_NETNS, 0);

    if (!sk)
    {
        return OUTBOUND_MATCH_NONE;
    }

    u32 state = sk->state;
    bpf_sk_release(sk);

    if (mode == OUTBOUND_LOOKUP_UDP)
    {
        // UDP: only allow connected sockets bound to an exact 4-tuple (never unconnected BPF_TCP_CLOSE).
        return (state == BPF_TCP_ESTABLISHED) ? OUTBOUND_MATCH_UDP : OUTBOUND_MATCH_NONE;
    }

    return classify_outbound_tcp_state(state, mode == OUTBOUND_LOOKUP_TCP_SYN_ACK);
}
#endif

/**
 * Checks whether an incoming TCP or connected UDP packet belongs to a locally
 * initiated outbound socket in the current network namespace.
 *
 * Uses bpf_skc_lookup_tcp() for TCP so late retransmitted FIN/ACK packets during
 * TIME_WAIT are also matched cleanly instead of falling through to drop/block rules.
 * Uses bpf_sk_lookup_udp() for connected UDP sockets (there is no skc variant for UDP).
 *
 * Only inspects packets targeting the configured ephemeral port range so normal
 * inbound service traffic (e.g. 22/80/443) incurs zero socket-lookup overhead.
 * The actual socket lookups run in __noinline subprograms to keep xdp_prog_main's
 * stack frame well below the 512-byte combined BPF verifier limit.
 *
 * @return OUTBOUND_MATCH_TCP_NEW for TCP SYN_SENT SYN+ACK reply, OUTBOUND_MATCH_TCP for other
 *         active/closing TCP outbound states, OUTBOUND_MATCH_UDP for connected UDP, or
 *         OUTBOUND_MATCH_NONE otherwise.
 */
static __always_inline int is_local_outbound_flow(
    struct xdp_md *ctx,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    struct tcphdr *tcph,
    struct udphdr *udph)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif

    u16 sport = 0;
    u16 dport = 0;
    u32 mode = 0;

    if (tcph)
    {
        sport = tcph->source;
        dport = tcph->dest;
        mode = (tcph->syn && tcph->ack) ? OUTBOUND_LOOKUP_TCP_SYN_ACK : OUTBOUND_LOOKUP_TCP;
    }
    else if (udph)
    {
        sport = udph->source;
        dport = udph->dest;
        mode = OUTBOUND_LOOKUP_UDP;
    }
    else
    {
        return OUTBOUND_MATCH_NONE;
    }

    // Fast path: reject non-ephemeral destination ports inline with zero subprog call overhead.
    u16 dport_host = ntohs(dport);
    if (dport_host < OUTBOUND_PORT_MIN || dport_host > OUTBOUND_PORT_MAX)
    {
        return OUTBOUND_MATCH_NONE;
    }

    u32 ports = ((u32)dport << 16) | (u32)sport;

    if (iph)
    {
        return lookup_outbound_sk4(ctx, iph->saddr, iph->daddr, ports, mode);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        return lookup_outbound_sk6(ctx, src_ip6, dst_ip6, ports, mode);
    }
#endif

    return OUTBOUND_MATCH_NONE;
}

#if OUTBOUND_BYPASS_ALLOW_IP_TIME > 0
static __noinline void outbound_allow_ip_touch4(u32 src_ip, u64 now)
{
    u64 ttl_ns = (u64)OUTBOUND_BYPASS_ALLOW_IP_TIME * NANO_TO_SEC;
    u64 expire = now + ttl_ns;
    u64 *old_exp = bpf_map_lookup_elem(&map_allow_ip, &src_ip);

    if (!old_exp)
    {
        bpf_map_update_elem(&map_allow_ip, &src_ip, &expire, BPF_ANY);
    }
    else if (*old_exp < now + (ttl_ns >> 1))
    {
        *old_exp = expire;
    }
}

#ifdef ENABLE_IPV6
static __noinline void outbound_allow_ip_touch6(const u128 *src_ip6, u64 now)
{
    u64 ttl_ns = (u64)OUTBOUND_BYPASS_ALLOW_IP_TIME * NANO_TO_SEC;
    u64 expire = now + ttl_ns;
    u128 key6 = 0;
    memcpy(&key6, src_ip6, sizeof(key6));
    u64 *old_exp = bpf_map_lookup_elem(&map_allow_ip6, &key6);

    if (!old_exp)
    {
        bpf_map_update_elem(&map_allow_ip6, &key6, &expire, BPF_ANY);
    }
    else if (*old_exp < now + (ttl_ns >> 1))
    {
        *old_exp = expire;
    }
}
#endif

static __always_inline void outbound_allow_ip_touch(
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    u64 now)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
#endif

    if (iph)
    {
        outbound_allow_ip_touch4(iph->saddr, now);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        outbound_allow_ip_touch6(src_ip6, now);
    }
#endif
}
#endif

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
static __always_inline int outbound_log_check_exp(u64 *exp, u64 now, u64 ttl_ns, int slide)
{
    u64 new_exp = now + ttl_ns;

    if (*exp <= now)
    {
        *exp = new_exp;
        return 1;
    }

    // Slide the expiry window at most once per half-TTL to keep active flows read-only.
    if (slide && *exp < now + (ttl_ns >> 1))
    {
        *exp = new_exp;
    }

    return 0;
}

static __noinline int outbound_log_cache_check4(
    u32 src_ip,
    u32 dst_ip,
    u64 ports_proto,
    u64 now)
{
    u8 protocol = (u8)(ports_proto >> 32);
    int slide = (protocol == IPPROTO_UDP);
    u64 ttl_ns = slide ? ((u64)OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME * NANO_TO_SEC) : NANO_TO_SEC;
    u64 new_exp = now + ttl_ns;

    allow_key4_t key = {0};
    key.src_ip   = src_ip;
    key.dst_ip   = dst_ip;
    key.src_port = (u16)(ports_proto & 0xFFFF);
    key.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    key.protocol = protocol;

    u64 *exp = bpf_map_lookup_elem(&map_outbound_log, &key);
    if (!exp)
    {
        return bpf_map_update_elem(&map_outbound_log, &key, &new_exp, BPF_NOEXIST) == 0;
    }
    return outbound_log_check_exp(exp, now, ttl_ns, slide);
}

#ifdef ENABLE_IPV6
static __noinline int outbound_log_cache_check6(
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u64 ports_proto,
    u64 now)
{
    u8 protocol = (u8)(ports_proto >> 32);
    int slide = (protocol == IPPROTO_UDP);
    u64 ttl_ns = slide ? ((u64)OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME * NANO_TO_SEC) : NANO_TO_SEC;
    u64 new_exp = now + ttl_ns;

    allow_key6_t key6 = {0};
    memcpy(&key6.src_ip6, src_ip6, sizeof(key6.src_ip6));
    memcpy(&key6.dst_ip6, dst_ip6, sizeof(key6.dst_ip6));
    key6.src_port = (u16)(ports_proto & 0xFFFF);
    key6.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    key6.protocol = protocol;

    u64 *exp6 = bpf_map_lookup_elem(&map_outbound_log6, &key6);
    if (!exp6)
    {
        return bpf_map_update_elem(&map_outbound_log6, &key6, &new_exp, BPF_NOEXIST) == 0;
    }
    return outbound_log_check_exp(exp6, now, ttl_ns, slide);
}
#endif

static __always_inline int outbound_log_cache_check(
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u16 src_port,
    u16 dst_port,
    u8 protocol,
    u64 now)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif
    u64 ports_proto = ((u64)protocol << 32) | ((u64)dst_port << 16) | (u64)src_port;

    if (iph)
    {
        return outbound_log_cache_check4(iph->saddr, iph->daddr, ports_proto, now);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        return outbound_log_cache_check6(src_ip6, dst_ip6, ports_proto, now);
    }
#endif

    return 0;
}

/**
 * Decides whether a matched outbound bypass packet should emit a log event.
 *
 * - TCP SYN_SENT SYN+ACK: logs once per handshake (throttled via flow_pps == 1, or a 1s
 *   cache window when ENABLE_RL_FLOW is disabled).
 * - Connected UDP: logs once on the first packet of a flow and silently slides the idle
 *   deadline while traffic continues, logging again only after idle expiration or LRU eviction.
 */
static __always_inline int should_log_outbound_flow(
    int outbound_match,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u16 src_port,
    u16 dst_port,
    u8 protocol,
    u64 now,
    u64 flow_pps)
{
#ifndef ENABLE_RL_FLOW
    (void)flow_pps;
#endif

    if (outbound_match == OUTBOUND_MATCH_TCP_NEW)
    {
#ifdef ENABLE_RL_FLOW
        return flow_pps == 1;
#else
        return outbound_log_cache_check(iph, iph6, src_ip6, dst_ip6, src_port, dst_port,
                                        protocol, now);
#endif
    }

    if (outbound_match == OUTBOUND_MATCH_UDP)
    {
        return outbound_log_cache_check(iph, iph6, src_ip6, dst_ip6, src_port, dst_port,
                                        protocol, now);
    }

    return 0;
}
#endif
#endif
