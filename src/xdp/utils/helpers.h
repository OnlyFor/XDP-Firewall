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

#if defined(USE_BPF_FOR) && defined(__bpf__) && !defined(__BPF_FUNC_MAPPER_APPLY)
// Bundled xdp-tools UAPI <linux/bpf.h> predates Linux 6.4 open-coded iterators.
struct bpf_iter_num {
    __u64 __opaque[1];
} __attribute__((aligned(8)));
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

#if defined(ENABLE_TCP_JUNK_FILTER) || defined(ENABLE_UDP_JUNK_FILTER)
#define JUNK_MATCH_PORT(p)       (dport == (p)) ||
#define JUNK_MATCH_RANGE(lo, hi) (dport >= (lo) && dport <= (hi)) ||
#endif

#ifdef ENABLE_TCP_JUNK_FILTER
#include <linux/tcp.h>

static __noinline int is_tcp_junk_port(u16 dport)
{
    return (TCP_JUNK_PORTS(JUNK_MATCH_PORT, JUNK_MATCH_RANGE) 0);
}

struct tfo_scan_ctx
{
    const u8 *options;
    const void *data_end;
    u32 opt_len;
    u32 pos;
    int found;
};

#ifdef USE_BPF_FOR
static __always_inline long scan_tfo_option(u32 index, void *data)
#else
static long scan_tfo_option(u32 index, void *data)
#endif
{
    struct tfo_scan_ctx *scan = data;
    u32 pos = scan->pos;
    u32 opt_len = scan->opt_len;

    // A cookie-bearing option needs at least six bytes in the TCP header.
    if (pos > 34 || pos + 6 > opt_len)
    {
        return 1;
    }

    const u8 *p = scan->options + pos;
    if ((const void *)(p + 2) > scan->data_end)
    {
        return 1;
    }

    u8 kind = p[0];
    if (kind == 0) // EOL
    {
        return 1;
    }
    if (kind == 1) // NOP
    {
        scan->pos = pos + 1;
        return 0;
    }

    u32 len = p[1];
    if (len < 2 || len > 40 || pos + len > opt_len)
    {
        return 1;
    }

    // RFC 7413: Kind=34, even length 6..18 for a nonempty cookie.
    if (kind == 34 && len >= 6 && len <= 18 && !(len & 1))
    {
        scan->found = 1;
        return 1;
    }

    // Legacy experimental TFO: Kind=254, ExID=0xF989, even length 8..20.
    if (kind == 254 && len >= 8 && len <= 20 && !(len & 1) &&
        (const void *)(p + 4) <= scan->data_end && p[2] == 0xF9 && p[3] == 0x89)
    {
        scan->found = 1;
        return 1;
    }

    scan->pos = pos + len;
    return 0;
}

// Scan only SYNs carrying data. The kernel TCP stack authenticates the cookie.
static __always_inline int tcp_has_tfo_cookie(struct tcphdr *tcph, void *data_end)
{
    if (tcph->doff < 7)
    {
        return 0;
    }

    u32 opt_len = (u32)(tcph->doff - 5) * 4;
    if (opt_len > 40)
    {
        return 0;
    }

    struct tfo_scan_ctx scan = {
        .options = (const u8 *)(tcph + 1),
        .data_end = data_end,
        .opt_len = opt_len,
    };

    // A 6-byte option in a 40-byte options area can start at offsets 0 through 34.
#ifdef USE_BPF_FOR
    int i;
    bpf_for(i, 0, 35)
    {
        if (scan_tfo_option((u32)i, &scan))
        {
            break;
        }
    }
#else
    // Use a helper callback to avoid expanding the packet-dependent loop in the verifier.
    bpf_loop(35, scan_tfo_option, &scan, 0);
#endif
    return scan.found;
}
#endif

#ifdef ENABLE_UDP_JUNK_FILTER
static __noinline int is_udp_junk_port(u16 dport)
{
    return (UDP_JUNK_PORTS(JUNK_MATCH_PORT, JUNK_MATCH_RANGE) 0);
}
#endif

// 前置过滤器拉黑原因码统一复用 common/reasons.h 中的 xdp_reason_t（日志事件中以负数 filter_id = -(int)reason 传递）
// 慢路径使用 __noinline 拆分为 IPv4/IPv6 子程序，避免在 Stage 5/6/7 展开 ~18 次导致主栈深和指令数膨胀。
#if (defined(ENABLE_UDP_JUNK_FILTER) || defined(ENABLE_TCP_JUNK_FILTER)) && (JUNK_FILTER_BLOCK_TIME > 0) || \
    (defined(ENABLE_TCP_SYN_IP_RL) && (TCP_SYN_IP_BLOCK_TIME > 0)) || \
    (defined(ENABLE_ICMP_IP_RL) && (ICMP_IP_BLOCK_TIME > 0)) || \
    (defined(ENABLE_OUTBOUND_UDP_UNCONN) && (OUTBOUND_UDP_UNCONN_BLOCK_TIME > 0))
static __noinline void block_src4_with_log(
    u64 addrs,
    u64 now,
    u64 ports_proto_len,
    u64 ip_pps,
    u64 block_sec_reason)
{
    u32 saddr = (u32)(addrs & 0xFFFFFFFFULL);
    u32 daddr = (u32)(addrs >> 32);
    u16 sport = (u16)(ports_proto_len & 0xFFFFULL);
    u16 dport = (u16)((ports_proto_len >> 16) & 0xFFFFULL);
    u8 protocol = (u8)((ports_proto_len >> 32) & 0xFFULL);
    u16 pkt_len = (u16)((ports_proto_len >> 40) & 0xFFFFULL);
    u64 block_sec = (u64)(u32)(block_sec_reason & 0xFFFFFFFFULL);
    u32 reason = (u32)(block_sec_reason >> 32);

    u8 src_msb = *((u8 *)&saddr);
    u8 src_b1  = *((u8 *)&saddr + 1);
    int is_private = (src_msb == 10) ||                                      // 10/8
                     (src_msb == 100 && src_b1 >= 64 && src_b1 <= 127) ||    // 100.64/10 CGNAT
                     (src_msb == 127) ||                                     // 127/8
                     (src_msb == 169 && src_b1 == 254) ||                    // 169.254/16 link-local/metadata
                     (src_msb == 172 && src_b1 >= 16 && src_b1 <= 31) ||     // 172.16/12
                     (src_msb == 192 && src_b1 == 168);                      // 192.168/16

    if (is_private || src_msb >= 224 || saddr == 0)
    {
        return;
    }
#if defined(ENABLE_ARP_FILTER)
    if (is_my_ip4(saddr))
    {
        return;
    }
#endif
    u64 *allow_exp = bpf_map_lookup_elem(&map_allow_ip, &saddr);
    if (allow_exp && *allow_exp > now)
    {
        return;
    }

    u64 expire = now + (block_sec * NANO_TO_SEC);
    if (bpf_map_update_elem(&map_block, &saddr, &expire, BPF_ANY) != 0)
    {
        return;
    }

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
    filter_log_event_t *e = bpf_ringbuf_reserve(&map_filter_log, sizeof(*e), 0);
    if (e)
    {
        e->ts = now;
        e->filter_id = -(int)reason;
        e->src_port = htons(sport);
        e->dst_port = htons(dport);
        e->ip_pps = ip_pps;
        e->ip_bps = 0;
        e->flow_pps = 0;
        e->flow_bps = 0;
        e->protocol = protocol;
        e->flags = 0;
        e->src_ip = saddr;
        e->dst_ip = daddr;
        e->src_ip6[0] = 0;
        e->src_ip6[1] = 0;
        e->src_ip6[2] = 0;
        e->src_ip6[3] = 0;
        e->dst_ip6[0] = 0;
        e->dst_ip6[1] = 0;
        e->dst_ip6[2] = 0;
        e->dst_ip6[3] = 0;
        e->length = (int)pkt_len;
        bpf_ringbuf_submit(e, 0);
    }
#else
    (void)daddr;
    (void)sport;
    (void)dport;
    (void)protocol;
    (void)pkt_len;
    (void)ip_pps;
    (void)reason;
#endif
}

#ifdef ENABLE_IPV6
static __noinline void block_src6_with_log(
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u64 now,
    u64 ports_proto_len,
    u64 pps_sec_reason)
{
    u128 s6 = 0;
    memcpy(&s6, src_ip6, sizeof(s6));
    u8 s6_msb = *((u8 *)&s6);
    if (s6_msb == 0 || s6_msb >= 0xfc)
    {
        return;
    }
#if defined(ENABLE_NDP_FILTER)
    if (is_my_ip6(&s6))
    {
        return;
    }
#endif
    u64 *allow_exp6 = bpf_map_lookup_elem(&map_allow_ip6, &s6);
    if (allow_exp6 && *allow_exp6 > now)
    {
        return;
    }

    u64 block_sec = (u64)(pps_sec_reason & 0xFFFFFFULL);
    u64 expire = now + (block_sec * NANO_TO_SEC);
    if (bpf_map_update_elem(&map_block6, &s6, &expire, BPF_ANY) != 0)
    {
        return;
    }

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
    u16 sport = (u16)(ports_proto_len & 0xFFFFULL);
    u16 dport = (u16)((ports_proto_len >> 16) & 0xFFFFULL);
    u8 protocol = (u8)((ports_proto_len >> 32) & 0xFFULL);
    u16 pkt_len = (u16)((ports_proto_len >> 40) & 0xFFFFULL);
    u32 reason = (u32)((pps_sec_reason >> 24) & 0xFFULL);
    u64 ip_pps = (u64)(u32)(pps_sec_reason >> 32);

    filter_log_event_t *e = bpf_ringbuf_reserve(&map_filter_log, sizeof(*e), 0);
    if (e)
    {
        e->ts = now;
        e->filter_id = -(int)reason;
        e->src_port = htons(sport);
        e->dst_port = htons(dport);
        e->ip_pps = ip_pps;
        e->ip_bps = 0;
        e->flow_pps = 0;
        e->flow_bps = 0;
        e->protocol = protocol;
        e->flags = 0;
        e->src_ip = 0;
        e->dst_ip = 0;
        memcpy(e->src_ip6, &s6, sizeof(e->src_ip6));
        memcpy(e->dst_ip6, dst_ip6, sizeof(e->dst_ip6));
        e->length = (int)pkt_len;
        bpf_ringbuf_submit(e, 0);
    }
#else
    (void)dst_ip6;
    (void)ports_proto_len;
#endif
}
#endif

static __always_inline void block_src_with_log(
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u64 now,
    u8 protocol,
    u16 sport,
    u16 dport,
    u64 ip_pps,
    u64 block_sec,
    xdp_reason_t reason)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif
    if (iph)
    {
        u32 full_len = (u32)ntohs(iph->tot_len) + 14U;
        u16 pkt_len = (full_len > 65535U) ? 65535U : (u16)full_len;
        u64 addrs = ((u64)iph->daddr << 32) | (u64)iph->saddr;
        u64 ports_proto_len = ((u64)pkt_len << 40) | ((u64)protocol << 32) |
                              ((u64)dport << 16) | (u64)sport;
        u64 block_sec_reason = ((u64)(u32)reason << 32) | (u64)(u32)block_sec;
        block_src4_with_log(addrs, now, ports_proto_len, ip_pps, block_sec_reason);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        _Static_assert(XDP_REASON_MAX <= 255, "XDP_REASON_MAX must fit in 8 bits for block_src6_with_log");
        u32 full_len = (u32)ntohs(iph6->payload_len) + 54U;
        u16 pkt_len = (full_len > 65535U) ? 65535U : (u16)full_len;
        u64 ports_proto_len = ((u64)pkt_len << 40) | ((u64)protocol << 32) |
                              ((u64)dport << 16) | (u64)sport;
        u32 pps32 = (ip_pps > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (u32)ip_pps;
        u32 sec24 = (block_sec > 0xFFFFFFULL) ? 0xFFFFFFU : (u32)block_sec;
        u64 pps_sec_reason = ((u64)pps32 << 32) | ((u64)(u8)reason << 24) | (u64)sec24;
        block_src6_with_log(src_ip6, dst_ip6, now, ports_proto_len, pps_sec_reason);
    }
#endif
}
#endif

#if defined(ENABLE_UDP_JUNK_FILTER) || defined(ENABLE_TCP_JUNK_FILTER)
#if JUNK_FILTER_BLOCK_TIME > 0
static __always_inline void junk_block_src(struct iphdr* iph, struct ipv6hdr* iph6, const u128* src_ip6, const u128* dst_ip6, u64 now, u8 protocol, u16 sport, u16 dport, xdp_reason_t reason)
{
    block_src_with_log(iph, iph6, src_ip6, dst_ip6, now, protocol, sport, dport, 0, JUNK_FILTER_BLOCK_TIME, reason);
}
#endif
#endif

#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_TCP_SYN_GLOBAL_RL) || \
    defined(ENABLE_ICMP_IP_RL) || defined(ENABLE_ICMP_GLOBAL_RL) || \
    (defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0))
static __always_inline u64 pps_rl_bump(pps_rl_stats_t *st, u64 now)
{
    if (now > st->next_update)
    {
        st->pps = 1;
        st->next_update = now + NANO_TO_SEC;
        return 1;
    }
#ifdef ENABLE_PERCPU_LRU
    st->pps++;
    return st->pps;
#else
    return __sync_add_and_fetch(&st->pps, 1);
#endif
}
#endif

#ifdef ENABLE_TCP_SYN_IP_RL
static __noinline u64 syn_ip_rl_check4(u32 src_ip, u64 now)
{
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_syn_rl, &src_ip);
    if (st)
    {
        return pps_rl_bump(st, now);
    }

    pps_rl_stats_t init = { .pps = 1, .next_update = now + NANO_TO_SEC };
    bpf_map_update_elem(&map_syn_rl, &src_ip, &init, BPF_ANY);
    return 1;
}

#ifdef ENABLE_IPV6
static __noinline u64 syn_ip_rl_check6(const u128 *src_ip6, u64 now)
{
    u128 key6 = 0;
    memcpy(&key6, src_ip6, sizeof(key6));
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_syn_rl6, &key6);
    if (st)
    {
        return pps_rl_bump(st, now);
    }

    pps_rl_stats_t init = { .pps = 1, .next_update = now + NANO_TO_SEC };
    bpf_map_update_elem(&map_syn_rl6, &key6, &init, BPF_ANY);
    return 1;
}
#endif
#endif

#ifdef ENABLE_TCP_SYN_GLOBAL_RL
static __noinline u64 syn_global_rl_check(u64 now)
{
#ifdef ENABLE_PERCPU_LRU
    u32 zero = 0;
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_syn_global_rl, &zero);
    if (!st)
    {
        return 0;
    }
#else
    pps_rl_stats_t *st = &syn_global_rl_state;
#endif
    // Read-only saturation short-circuit: once over cap in this 1s window, avoid LOCK XADD bouncing.
    if (now <= st->next_update && st->pps > TCP_SYN_GLOBAL_MAX_PPS)
    {
        return st->pps;
    }
    return pps_rl_bump(st, now);
}
#endif

#ifdef ENABLE_ICMP_IP_RL
#ifdef ENABLE_ARP_FILTER
static __noinline u64 icmp_ip_rl_check4(u32 src_ip, u64 now)
{
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_icmp_rl, &src_ip);
    if (st)
    {
        return pps_rl_bump(st, now);
    }

    pps_rl_stats_t init = { .pps = 1, .next_update = now + NANO_TO_SEC };
    bpf_map_update_elem(&map_icmp_rl, &src_ip, &init, BPF_ANY);
    return 1;
}
#endif

#if defined(ENABLE_IPV6) && defined(ENABLE_NDP_FILTER)
static __noinline u64 icmp_ip_rl_check6(const u128 *src_ip6, u64 now)
{
    u128 key6 = 0;
    memcpy(&key6, src_ip6, sizeof(key6));
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_icmp_rl6, &key6);
    if (st)
    {
        return pps_rl_bump(st, now);
    }

    pps_rl_stats_t init = { .pps = 1, .next_update = now + NANO_TO_SEC };
    bpf_map_update_elem(&map_icmp_rl6, &key6, &init, BPF_ANY);
    return 1;
}
#endif
#endif

#ifdef ENABLE_ICMP_GLOBAL_RL
static __noinline u64 icmp_global_rl_check(u64 now)
{
#ifdef ENABLE_PERCPU_LRU
    u32 zero = 0;
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_icmp_global_rl, &zero);
    if (!st)
    {
        return 0;
    }
#else
    pps_rl_stats_t *st = &icmp_global_rl_state;
#endif
    // Read-only saturation short-circuit: once over cap in this 1s window, avoid LOCK XADD bouncing.
    if (now <= st->next_update && st->pps > ICMP_GLOBAL_MAX_PPS)
    {
        return st->pps;
    }
    return pps_rl_bump(st, now);
}
#endif

#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>

#define INBOUND_TCP_OK          0
#define INBOUND_TCP_ORPHAN_DROP 1
#define INBOUND_TCP_ORPHAN_ACK  2

#if TCP_NO_SOCK_PASS_MAX_PPS > 0
static __noinline u64 tcp_no_sock_global_rl_check(u64 now)
{
#ifdef ENABLE_PERCPU_LRU
    u32 zero = 0;
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_tcp_no_sock_global_rl, &zero);
    if (!st)
    {
        return 0;
    }
#else
    pps_rl_stats_t *st = &tcp_no_sock_global_rl_state;
#endif
    if (now <= st->next_update && st->pps > TCP_NO_SOCK_PASS_MAX_PPS)
    {
        return st->pps;
    }
    return pps_rl_bump(st, now);
}
#endif

static __noinline int is_orphan_inbound_tcp4(struct xdp_md *ctx, u32 l4_offset)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    if (unlikely(l4_offset > sizeof(struct ethhdr) + 60))
    {
        return INBOUND_TCP_OK;
    }

    struct iphdr *iph = data + sizeof(struct ethhdr);
    struct tcphdr *tcph = data + l4_offset;
    if (unlikely((void *)(iph + 1) > data_end || (void *)(tcph + 1) > data_end))
    {
        return INBOUND_TCP_OK;
    }

    struct bpf_sock_tuple tuple = {0};
    tuple.ipv4.saddr = iph->saddr;
    tuple.ipv4.daddr = iph->daddr;
    tuple.ipv4.sport = tcph->source;
    tuple.ipv4.dport = tcph->dest;

    struct bpf_sock *sk = bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv4), (u64)BPF_F_CURRENT_NETNS, 0);
    if (!sk)
    {
        return INBOUND_TCP_OK;
    }

    int ret = INBOUND_TCP_OK;
    if (sk->state == BPF_TCP_LISTEN)
    {
        if (tcph->ack && !tcph->syn && !tcph->rst)
        {
            if (!tcph->fin && iph->ihl == 5 &&
                bpf_tcp_check_syncookie(sk, iph, sizeof(*iph), tcph, sizeof(*tcph)) == 0)
            {
                ret = INBOUND_TCP_OK;
            }
            else
            {
                ret = INBOUND_TCP_ORPHAN_ACK;
            }
        }
        else
        {
            ret = INBOUND_TCP_ORPHAN_DROP;
        }
    }

    bpf_sk_release(sk);
    return ret;
}

#ifdef ENABLE_IPV6
static __noinline int is_orphan_inbound_tcp6(struct xdp_md *ctx, u32 l4_offset)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    if (unlikely(l4_offset > sizeof(struct ethhdr) + 60))
    {
        return INBOUND_TCP_OK;
    }

    struct ipv6hdr *iph6 = data + sizeof(struct ethhdr);
    struct tcphdr *tcph = data + l4_offset;
    if (unlikely((void *)(iph6 + 1) > data_end || (void *)(tcph + 1) > data_end))
    {
        return INBOUND_TCP_OK;
    }

    struct bpf_sock_tuple tuple = {0};
    memcpy(tuple.ipv6.saddr, iph6->saddr.in6_u.u6_addr32, sizeof(tuple.ipv6.saddr));
    memcpy(tuple.ipv6.daddr, iph6->daddr.in6_u.u6_addr32, sizeof(tuple.ipv6.daddr));
    tuple.ipv6.sport = tcph->source;
    tuple.ipv6.dport = tcph->dest;

    struct bpf_sock *sk = bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv6), (u64)BPF_F_CURRENT_NETNS, 0);
    if (!sk)
    {
        return INBOUND_TCP_OK;
    }

    int ret = INBOUND_TCP_OK;
    if (sk->state == BPF_TCP_LISTEN)
    {
        if (tcph->ack && !tcph->syn && !tcph->rst)
        {
            if (!tcph->fin &&
                bpf_tcp_check_syncookie(sk, iph6, sizeof(*iph6), tcph, sizeof(*tcph)) == 0)
            {
                ret = INBOUND_TCP_OK;
            }
            else
            {
                ret = INBOUND_TCP_ORPHAN_ACK;
            }
        }
        else
        {
            ret = INBOUND_TCP_ORPHAN_DROP;
        }
    }

    bpf_sk_release(sk);
    return ret;
}
#endif

static __always_inline int is_orphan_inbound_tcp(
    struct xdp_md *ctx,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    u32 l4_offset)
{
#ifndef ENABLE_IPV6
    (void)iph6;
#endif
    if (iph)
    {
        return is_orphan_inbound_tcp4(ctx, l4_offset);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        return is_orphan_inbound_tcp6(ctx, l4_offset);
    }
#endif
    return INBOUND_TCP_OK;
}
#endif

#ifdef ENABLE_OUTBOUND_BYPASS
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#define OUTBOUND_MATCH_NONE       0
#define OUTBOUND_MATCH_TCP        1
#define OUTBOUND_MATCH_TCP_NEW    2
#define OUTBOUND_MATCH_UDP        3
#define OUTBOUND_MATCH_UDP_UNCONN 4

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
        // Connected UDP matches exact 4-tuple (full bypass + IP shield).
        if (state == BPF_TCP_ESTABLISHED)
        {
            return OUTBOUND_MATCH_UDP;
        }
#ifdef ENABLE_OUTBOUND_UDP_UNCONN
        // Unconnected local ephemeral UDP socket (BPF_TCP_CLOSE): allow only under the
        // dedicated OUTBOUND_UDP_UNCONN_* rate guards and without granting an IP shield.
        if (state == BPF_TCP_CLOSE)
        {
            return OUTBOUND_MATCH_UDP_UNCONN;
        }
#endif
        return OUTBOUND_MATCH_NONE;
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
        // Connected UDP matches exact 4-tuple (full bypass + IP shield).
        if (state == BPF_TCP_ESTABLISHED)
        {
            return OUTBOUND_MATCH_UDP;
        }
#ifdef ENABLE_OUTBOUND_UDP_UNCONN
        // Unconnected local ephemeral UDP socket (BPF_TCP_CLOSE): allow only under the
        // dedicated OUTBOUND_UDP_UNCONN_* rate guards and without granting an IP shield.
        if (state == BPF_TCP_CLOSE)
        {
            return OUTBOUND_MATCH_UDP_UNCONN;
        }
#endif
        return OUTBOUND_MATCH_NONE;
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
    if (!IS_OUTBOUND_PORT(dport_host))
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

#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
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
 * - TCP SYN_SENT SYN+ACK: logs once per handshake (throttled via a 1s cache window).
 * - Connected UDP: logs once per 5-tuple and silently slides the idle deadline while traffic
 *   continues, logging again only after idle expiration or LRU eviction.
 * - Unconnected UDP: deduplicates by local endpoint (0, dst_ip, 0, dst_port, UDP) so neither
 *   a single-IP src_port sweep nor a spoofed-source flood can thrash map_outbound_log or
 *   flood the ringbuf; the emitted event still reports the real src_ip:src_port.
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
    u64 now)
{
    if (outbound_match == OUTBOUND_MATCH_TCP_NEW ||
        outbound_match == OUTBOUND_MATCH_UDP)
    {
        return outbound_log_cache_check(iph, iph6, src_ip6, dst_ip6, src_port, dst_port,
                                        protocol, now);
    }

    if (outbound_match == OUTBOUND_MATCH_UDP_UNCONN)
    {
        u64 ports_proto = ((u64)protocol << 32) | ((u64)dst_port << 16);

        if (iph)
        {
            return outbound_log_cache_check4(0, iph->daddr, ports_proto, now);
        }
#ifdef ENABLE_IPV6
        else if (iph6)
        {
            u128 zero_ip6 = 0;
            return outbound_log_cache_check6(&zero_ip6, dst_ip6, ports_proto, now);
        }
#endif
    }

    return 0;
}
#endif
#endif

#ifdef ENABLE_ALLOW_CACHE
// Note: map_allow_ip / map_allow_ip6 are intentionally shared with outbound_allow_ip_touch.
// On inbound over_rate (both allow-cache eviction here and Stage 7 shield checks) we delete
// map_allow_ip so an idle/past outbound peer flooding inbound loses its shield immediately;
// an unblocked active outbound flow self-heals on its next return packet without extra map overhead.
static __noinline int allow_cache_check4(u32 src_ip, u32 dst_ip, u64 ports_proto, u64 now, int over_rate)
{
    allow_key4_t akey = {0};
    akey.src_ip   = src_ip;
    akey.dst_ip   = dst_ip;
    akey.src_port = (u16)(ports_proto & 0xFFFF);
    akey.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey.protocol = (u8)(ports_proto >> 32);

    u64 *allowed = bpf_map_lookup_elem(&map_allow, &akey);
    if (allowed && *allowed > now)
    {
        if (over_rate)
        {
            bpf_map_delete_elem(&map_allow, &akey);
            bpf_map_delete_elem(&map_allow_ip, &src_ip);
            return 0;
        }
        return 1;
    }

    return 0;
}

static __noinline void allow_cache_insert4(u32 src_ip, u32 dst_ip, u64 ports_proto, u64 expire)
{
    allow_key4_t akey = {0};
    akey.src_ip   = src_ip;
    akey.dst_ip   = dst_ip;
    akey.src_port = (u16)(ports_proto & 0xFFFF);
    akey.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey.protocol = (u8)(ports_proto >> 32);

    bpf_map_update_elem(&map_allow, &akey, &expire, BPF_ANY);

    u64 *old_ip_exp = bpf_map_lookup_elem(&map_allow_ip, &src_ip);
    if (!old_ip_exp || expire > *old_ip_exp)
    {
        bpf_map_update_elem(&map_allow_ip, &src_ip, &expire, BPF_ANY);
    }
}

#ifdef ENABLE_IPV6
static __noinline int allow_cache_check6(const u128 *src_ip6, const u128 *dst_ip6, u64 ports_proto, u64 now, int over_rate)
{
    allow_key6_t akey6 = {0};
    memcpy(&akey6.src_ip6, src_ip6, sizeof(akey6.src_ip6));
    memcpy(&akey6.dst_ip6, dst_ip6, sizeof(akey6.dst_ip6));
    akey6.src_port = (u16)(ports_proto & 0xFFFF);
    akey6.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey6.protocol = (u8)(ports_proto >> 32);

    u64 *allowed6 = bpf_map_lookup_elem(&map_allow6, &akey6);
    if (allowed6 && *allowed6 > now)
    {
        if (over_rate)
        {
            bpf_map_delete_elem(&map_allow6, &akey6);
            bpf_map_delete_elem(&map_allow_ip6, &akey6.src_ip6);
            return 0;
        }
        return 1;
    }

    return 0;
}

static __noinline void allow_cache_insert6(const u128 *src_ip6, const u128 *dst_ip6, u64 ports_proto, u64 expire)
{
    allow_key6_t akey6 = {0};
    memcpy(&akey6.src_ip6, src_ip6, sizeof(akey6.src_ip6));
    memcpy(&akey6.dst_ip6, dst_ip6, sizeof(akey6.dst_ip6));
    akey6.src_port = (u16)(ports_proto & 0xFFFF);
    akey6.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey6.protocol = (u8)(ports_proto >> 32);

    bpf_map_update_elem(&map_allow6, &akey6, &expire, BPF_ANY);

    u64 *old_ip6_exp = bpf_map_lookup_elem(&map_allow_ip6, &akey6.src_ip6);
    if (!old_ip6_exp || expire > *old_ip6_exp)
    {
        bpf_map_update_elem(&map_allow_ip6, &akey6.src_ip6, &expire, BPF_ANY);
    }
}
#endif
#endif
