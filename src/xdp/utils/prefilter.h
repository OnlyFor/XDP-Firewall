#pragma once

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/in.h>

#include <common/all.h>
#include <xdp/utils/stats.h>
#include <xdp/utils/helpers.h>
#include <xdp/utils/maps.h>

#ifdef ENABLE_ARP_FILTER
// Define minimal ARP structures locally to avoid pulling <linux/if_arp.h> (arpreq depends on <sys/socket.h>, unavailable under -target bpf).
#define ARPHRD_ETHER 1

// The 14-byte Ethernet header preserves 16-bit alignment for native halfword loads.
struct arphdr {
    __be16 ar_hrd;
    __be16 ar_pro;
    u8      ar_hln;
    u8      ar_pln;
    __be16 ar_op;
};
_Static_assert(sizeof(struct arphdr) == 8 && __builtin_offsetof(struct arphdr, ar_op) == 6,
               "ARP header must match the wire layout");
_Static_assert(_Alignof(struct arphdr) == 2 && sizeof(struct ethhdr) % _Alignof(struct arphdr) == 0,
               "ARP header must remain halfword-aligned after Ethernet");
#endif

// =========================================================================
// Stage 0: ARP Pre-Filter
// =========================================================================
static __always_inline int prefilter_arp(void *data, void *data_end, stats_t *stats)
{
#ifdef ENABLE_ARP_FILTER
    struct arphdr *arp = data + sizeof(struct ethhdr);

    // Ethernet ARP = arphdr(8) + SHA(6) + SPA(4) + THA(6) + TPA(4) = 28 bytes.
    if (unlikely((void *)arp + sizeof(struct arphdr) + 2 * ETH_ALEN + 2 * 4 > data_end))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_ARP_INVALID);
    }

    // Strict RFC 826 sanity: Ethernet(1), IPv4(0x0800), hln=6, pln=4, op in {1, 2}.
    u16 op = arp->ar_op;
    if (unlikely(arp->ar_hrd != htons(ARPHRD_ETHER) ||
                    arp->ar_pro != htons(ETH_P_IP) ||
                    arp->ar_hln != ETH_ALEN ||
                    arp->ar_pln != 4 ||
                    (op != htons(1) && op != htons(2))))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_ARP_INVALID);
    }

    // Check if ARP filter is enabled (my_ips_cnt > 0).
    if (is_arp_filter_enabled())
    {
        // Sender IP (SPA): offset 14B; Target IP (TPA): offset 24B.
        // Both sit at even offsets from the 2-byte aligned Ethernet/ARP header,
        // so hinting 2-byte alignment lets LLVM emit two halfword loads instead of four byte loads.
        // 1. Target IP must be one of our own IPs.
        u32 ar_tip;
        __builtin_memcpy(&ar_tip, __builtin_assume_aligned((u8 *)arp + 24, 2), sizeof(ar_tip));
        if (!is_my_ip4(ar_tip))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_ARP_FILTER);
        }

        // 2. Anti-ARP-Spoofing: external host must never claim our own IP as Sender IP.
        u32 ar_sip;
        __builtin_memcpy(&ar_sip, __builtin_assume_aligned((u8 *)arp + 14, 2), sizeof(ar_sip));
        if (unlikely(is_my_ip4(ar_sip)))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_ARP_FILTER);
        }
    }
#else
    (void)data;
    (void)data_end;
#endif
    return pass_with_reason(stats, XDP_REASON_ALLOW_ARP);
}

// =========================================================================
// Stage 2: Block Map & IP Range Drop (Checked BEFORE L4 Protocol Filter!)
// =========================================================================
static __always_inline int prefilter_block_map(
    stats_t *stats,
    struct iphdr *iph,
    const u128 *src_ip6,
    u64 now)
{
#ifndef ENABLE_IPV6
    (void)src_ip6;
#endif
    u64 *blocked = NULL;

    if (iph)
    {
        blocked = bpf_map_lookup_elem(&map_block, &iph->saddr);
    }
#ifdef ENABLE_IPV6
    else
    {
        blocked = bpf_map_lookup_elem(&map_block6, src_ip6);
    }
#endif

    if (block_active(blocked, now))
    {
#ifdef DO_STATS_ON_BLOCK_MAP
        inc_pkt_stats(stats, XDP_REASON_DROP_BLOCK_MAP);
#endif
        return XDP_DROP;
    }

#ifdef ENABLE_IP_RANGE_DROP
    int range_hit = 0;
    if (iph)
    {
        range_hit = check_ip_range_drop(iph->saddr, now);
    }
#ifdef ENABLE_IPV6
    else
    {
        range_hit = check_ip6_range_drop(src_ip6, now);
    }
#endif
    if (range_hit)
    {
#ifdef DO_STATS_ON_IP_RANGE_DROP_MAP
        inc_pkt_stats(stats, XDP_REASON_DROP_IP_RANGE);
#endif
        return XDP_DROP;
    }
#endif

    return XDP_CONTINUE;
}

#if defined(ENABLE_ARP_FILTER) || defined(ENABLE_NDP_FILTER) || defined(ENABLE_TCP_JUNK_FILTER) || defined(ENABLE_UDP_JUNK_FILTER)
static __always_inline int is_mcast_or_bcast_dst(struct iphdr *iph, struct ipv6hdr *iph6)
{
#ifndef ENABLE_IPV6
    (void)iph6;
#endif
    if (iph)
    {
        // 224.0.0.0/4 multicast: MSB byte in [0xE0, 0xEF]; 255.255.255.255 limited broadcast.
        u8 msb = *((u8 *)&iph->daddr);
        return (msb >= 0xE0 && msb <= 0xEF) || (iph->daddr == 0xFFFFFFFF);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        return (iph6->daddr.in6_u.u6_addr8[0] == 0xff);
    }
#endif
    return 0;
}
#endif

// =========================================================================
// Stage 4: ICMPv4 & ICMPv6 / NDP Pre-Filters
// =========================================================================
#ifdef ENABLE_ARP_FILTER
static __always_inline int prefilter_icmp4(
    stats_t *stats,
    struct iphdr *iph,
    struct icmphdr *icmph_j,
    void *data_end,
    u16 l4_len,
    u64 now)
{
#if !defined(ENABLE_ICMP_GLOBAL_RL) && !defined(ENABLE_ICMP_IP_RL)
    (void)now;
#endif
    // Local policy drops ICMPv4 packets carrying IPv4 Options (ihl > 5), matching TCP/UDP.
    // Also drop multicast/broadcast destinations (Smurf amplification, RFC 2644)
    // in case map_arp_enabled (my_ips) is not configured in xdpfw.conf.
    if (unlikely(iph->ihl != 5 || is_mcast_or_bcast_dst(iph, NULL)))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_ICMP4_INVALID);
    }

    u8 type = icmph_j->type;
    u8 code = icmph_j->code;

    // Strict RFC whitelist for ICMPv4 types & codes:
    //   - Type 0/8 (Echo Reply/Request): code MUST be 0 (non-zero = Nmap/Sing OS probe)
    //   - Type 3   (Dest Unreachable):   code 0..15 (includes Code 4 PMTUD)
    //   - Type 11  (Time Exceeded):      code 0..1
    //   - Type 12  (Parameter Problem):  code 0..2
    int valid_icmp4 =
        ((type == 0 || type == 8) && code == 0) ||
        (type == 3  && code <= 15) ||
        (type == 11 && code <= 1)  ||
        (type == 12 && code <= 2);

    if (unlikely(!valid_icmp4))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_ICMP4_INVALID);
    }

    // ICMPv4 errors quote the entire IPv4 header (including options) and
    // at least eight data bytes. Ignore Ethernet padding beyond tot_len.
    if (type == 3 || type == 11 || type == 12)
    {
        struct iphdr *inner_iph = (struct iphdr *)(icmph_j + 1);

        if (unlikely(l4_len < 36 ||
                        (void *)icmph_j + 36 > data_end ||
                        inner_iph->version != 4 ||
                        inner_iph->ihl < 5 ||
                        l4_len < sizeof(*icmph_j) + inner_iph->ihl * 4U + 8U ||
                        inner_iph->saddr != iph->daddr ||
                        (inner_iph->protocol != IPPROTO_TCP &&
                        inner_iph->protocol != IPPROTO_UDP &&
                        inner_iph->protocol != IPPROTO_ICMP)))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_ICMP4_INVALID);
        }

        if (inner_iph->ihl == 5 &&
            (inner_iph->protocol == IPPROTO_TCP || inner_iph->protocol == IPPROTO_UDP))
        {
            const u16 *inner_ports = (const u16 *)(inner_iph + 1);
            if (unlikely(!inner_ports[0] || !inner_ports[1]))
            {
                return drop_with_reason(stats, XDP_REASON_DROP_ICMP4_INVALID);
            }
        }
    }

#if defined(ENABLE_ICMP_IP_RL) || defined(ENABLE_ICMP_GLOBAL_RL)
#ifdef ENABLE_FILTERS
    if (!is_trusted_src4(iph->saddr))
#endif
    {
#ifdef ENABLE_ICMP_IP_RL
        u64 icmp_pps = icmp_ip_rl_check4(iph->saddr, now);
        if (unlikely(icmp_pps > ICMP_IP_MAX_PPS))
        {
#if ICMP_IP_BLOCK_TIME > 0
            block_src_with_log_ex(iph, NULL, NULL, NULL, now, IPPROTO_ICMP, 0, 0,
                                  icmp_pps, ICMP_IP_BLOCK_TIME, XDP_REASON_DROP_ICMP_IP_RL, BAN_DEFAULT);
#endif
            return drop_with_reason(stats, XDP_REASON_DROP_ICMP_IP_RL);
        }
#endif
#ifdef ENABLE_ICMP_GLOBAL_RL
        int is_icmp4_err = (type == 3 || type == 11 || type == 12);
        if (unlikely(icmp_global_rl_check(now, is_icmp4_err ? 1 : 0) > ICMP_GLOBAL_MAX_PPS))
        {
            return drop_with_reason(stats, is_icmp4_err ? XDP_REASON_DROP_ICMP_ERR_RL : XDP_REASON_DROP_ICMP_ECHO_RL);
        }
#endif
    }
#endif
    return XDP_CONTINUE;
}
#endif

#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
// =========================================================================
// Stage 1 (IPv6): On-link NDP Pre-Filter (134 RA, 135 NS, 136 NA)
// =========================================================================
// Mirrors Stage 0 prefilter_arp(): runs before Stage 2 map_block6/map_range_drop6
// and ktime lookup so neighbor discovery is immune to L3 bans/ranges and off-host
// NS broadcasts drop without map lookups. Non-NDP ICMPv6 returns -1 to continue.
static __noinline int prefilter_ndp(
    struct xdp_md *ctx,
    stats_t *stats,
    u16 l4_len)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ipv6hdr *iph6 = data + sizeof(struct ethhdr);
    struct icmp6hdr *icmp6_hdr = (struct icmp6hdr *)(iph6 + 1);
    if (unlikely(l4_len < sizeof(*icmp6_hdr) || (void *)(icmp6_hdr + 1) > data_end))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_ICMP6_INVALID);
    }

    u8 type = icmp6_hdr->icmp6_type;
    if (type != 134 && type != 135 && type != 136)
    {
        return -1;
    }

    // RFC 4861: hop_limit MUST be 255 and code MUST be 0.
    if (unlikely(iph6->hop_limit != 255 || icmp6_hdr->icmp6_code != 0))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_NDP_INVALID);
    }

    if (type == 134)
    {
        // RFC 4861 §4.2: 16-byte RA header and a link-local source (fe80::/10).
        u16 prefix = iph6->saddr.in6_u.u6_addr16[0];
        if (unlikely(l4_len < 16 || (void *)icmp6_hdr + 16 > data_end ||
                     (prefix & htons(0xffc0)) != htons(0xfe80)))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_NDP_INVALID);
        }
    }
    else
    {
        // RFC 4861 §7.1.2: NA (136) must not use unspecified source address ::.
        const u32 *src = iph6->saddr.in6_u.u6_addr32;
        if (unlikely(l4_len < 24 || (void *)icmp6_hdr + 24 > data_end ||
                     (type == 136 && !(src[0] | src[1] | src[2] | src[3]))))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_NDP_INVALID);
        }

        // my_ip6 must contain fe80::
        // Note: VPS host/client deployment only filters NS target against my_ip6;
        // ARP-style sender anti-spoofing on NA/NS is intentionally omitted to save
        // overhead and avoid virtual-bridge/DAD false positives.
        if (type == 135 && is_ndp_filter_enabled())
        {
            u128 target;
            memcpy(&target, icmp6_hdr + 1, sizeof(target));
            if (!is_my_ip6(&target))
            {
                return drop_with_reason(stats, XDP_REASON_DROP_NDP_FILTER);
            }
        }
    }

    return pass_with_reason(stats, XDP_REASON_ALLOW_NDP);
}

static __always_inline int prefilter_icmp6(
    stats_t *stats,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    struct icmp6hdr *icmp6_hdr,
    void *data_end,
    u16 l4_len,
    u64 now)
{
#if !defined(ENABLE_ICMP_GLOBAL_RL) && !defined(ENABLE_ICMP_IP_RL)
    (void)now;
#endif
    u8 type = icmp6_hdr->icmp6_type;
    u8 code = icmp6_hdr->icmp6_code;

    // Non-NDP ICMPv6 (Errors 1..4 & Echo 128/129); on-link NDP (134..136) is handled in Stage 1.
    int valid_icmp6 =
        ((type == 128 || type == 129 || type == 2) && code == 0) ||
        (type == 1 && code <= 6) ||
        (type == 3 && code <= 1) ||
        (type == 4 && code <= 2);

    if (unlikely(!valid_icmp6 || *src_ip6 == 0 ||
                    iph6->daddr.in6_u.u6_addr8[0] == 0xff))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_ICMP6_INVALID);
    }

    if (is_ndp_filter_enabled() && !is_my_ip6(dst_ip6))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_L3_NOT_MY_IP);
    }

    // RFC 4443 §2.4(c): ICMPv6 Error (Type 1..4) must carry >= 48B
    // (8B icmp6hdr + 40B inner ipv6hdr), inner saddr must match dst_ip6,
    // and inner nexthdr must be TCP/UDP/ICMPv6/FragHdr (44).
    if (type <= 4)
    {
        struct ipv6hdr *inner_iph6 = (struct ipv6hdr *)(icmp6_hdr + 1);

        if (unlikely(l4_len < 48 ||
                        (void *)icmp6_hdr + 48 > data_end ||
                        inner_iph6->version != 6 ||
                        (__builtin_memcmp(&inner_iph6->saddr, dst_ip6, sizeof(*dst_ip6)) != 0) ||
                        (inner_iph6->nexthdr != IPPROTO_TCP &&
                         inner_iph6->nexthdr != IPPROTO_UDP &&
                         inner_iph6->nexthdr != IPPROTO_ICMPV6 &&
                         inner_iph6->nexthdr != 44)))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_ICMP6_INVALID);
        }

        if (inner_iph6->nexthdr == IPPROTO_TCP || inner_iph6->nexthdr == IPPROTO_UDP)
        {
            const u16 *inner_ports = (const u16 *)(inner_iph6 + 1);
            if (unlikely(l4_len < 52 || (void *)icmp6_hdr + 52 > data_end ||
                         !inner_ports[0] || !inner_ports[1]))
            {
                return drop_with_reason(stats, XDP_REASON_DROP_ICMP6_INVALID);
            }
        }
    }

    // Rate-limit non-NDP ICMPv6 (Case A NDP 134/135/136 is intentionally exempt).
    // Check trusted sources first, then per-IP before global so a single sender cannot starve PMTUD.
#if defined(ENABLE_ICMP_IP_RL) || defined(ENABLE_ICMP_GLOBAL_RL)
#ifdef ENABLE_FILTERS
    if (!is_trusted_src6(src_ip6))
#endif
    {
#ifdef ENABLE_ICMP_IP_RL
        u64 icmp_pps = icmp_ip_rl_check6(src_ip6, now);
        if (unlikely(icmp_pps > ICMP_IP_MAX_PPS))
        {
#if ICMP_IP_BLOCK_TIME > 0
            block_src_with_log_ex(NULL, iph6, src_ip6, dst_ip6, now, IPPROTO_ICMPV6, 0, 0,
                                  icmp_pps, ICMP_IP_BLOCK_TIME, XDP_REASON_DROP_ICMP_IP_RL, BAN_DEFAULT);
#endif
            return drop_with_reason(stats, XDP_REASON_DROP_ICMP_IP_RL);
        }
#endif
#ifdef ENABLE_ICMP_GLOBAL_RL
        int is_icmp6_err = (type <= 4);
        if (unlikely(icmp_global_rl_check(now, is_icmp6_err ? 3 : 2) > ICMP_GLOBAL_MAX_PPS))
        {
            return drop_with_reason(stats, is_icmp6_err ? XDP_REASON_DROP_ICMP_ERR_RL : XDP_REASON_DROP_ICMP_ECHO_RL);
        }
#endif
    }
#endif
    return XDP_CONTINUE;
}
#endif

#if defined(ENABLE_TCP_JUNK_FILTER) || defined(ENABLE_UDP_JUNK_FILTER)
// After header validation, classify the destination before ports. Both
// protocols use the same ban policy even when several checks match.
static __always_inline xdp_reason_t transport_drop_reason(struct iphdr *iph, struct ipv6hdr *iph6,
                                                         u16 sport, u16 dport, u8 protocol)
{
    if (is_mcast_or_bcast_dst(iph, iph6))
        return protocol == IPPROTO_TCP ? XDP_REASON_DROP_TCP_MCAST_DST : XDP_REASON_DROP_UDP_MCAST_DST;
    if (!sport || !dport)
        return protocol == IPPROTO_TCP ? XDP_REASON_DROP_TCP_PORT0 : XDP_REASON_DROP_UDP_PORT0;
    return XDP_REASON_NONE;
}
#endif

// =========================================================================
// Stage 5: TCP Pre-Filter
// =========================================================================
#ifdef ENABLE_TCP_JUNK_FILTER
#define TCP_SYN_OPTS_INVALID (-1)
#define TCP_SYN_OPTS_OK        0
#define TCP_SYN_OPTS_TFO       1

struct syn_opt_scan_ctx
{
    const u8 *options;
    const void *data_end;
    u32 opt_len;
    u32 pos;
    // Keep as separate u8 flags (not a RMW bitmask) to shrink ctx to 32 B
    // while avoiding bpf_loop verifier state explosion.
    u8 has_mss;
    u8 has_modern;
    u8 has_tfo;
    u8 invalid;
};

static long scan_syn_option(u32 index, void *data)
{
    (void)index;
    struct syn_opt_scan_ctx *scan = data;
    u32 pos = scan->pos;
    u32 opt_len = scan->opt_len;

    if (pos >= opt_len || pos >= 40)
    {
        return 1;
    }
    // Keep the register added to scan->options explicitly bounded for Linux 5.18-5.19 verifiers
    // (which predate 6.0's find_equal_scalars() register-bound propagation).
    barrier_var(pos);
    pos &= 0x3F;

    const u8 *p = scan->options + pos;
    if ((const void *)(p + 1) > scan->data_end)
    {
        scan->invalid = 1;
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

    if (pos + 2 > opt_len || (const void *)(p + 2) > scan->data_end)
    {
        scan->invalid = 1;
        return 1;
    }

    u32 len = p[1];
    if (len < 2 || len > 40 || pos + len > opt_len)
    {
        scan->invalid = 1;
        return 1;
    }

    // Validate fixed-length standard options (RFC 9293 §3.1, RFC 7323, RFC 2018)
    // and reject SACK data blocks on a pure SYN. Ignore unknown option kinds.
    if (kind == 2) // MSS
    {
        if (len != 4 || (const void *)(p + 4) > scan->data_end ||
            (((u16)p[2] << 8) | p[3]) < 256)
        {
            scan->invalid = 1;
            return 1;
        }
        scan->has_mss = 1;
    }
    else if (kind == 3) // Window Scale
    {
        if (len != 3)
        {
            scan->invalid = 1;
            return 1;
        }
        scan->has_modern = 1;
    }
    else if (kind == 4) // SACK-Permitted
    {
        if (len != 2)
        {
            scan->invalid = 1;
            return 1;
        }
        scan->has_modern = 1;
    }
    else if (kind == 5) // SACK data blocks are invalid on a pure SYN
    {
        scan->invalid = 1;
        return 1;
    }
    else if (kind == 8) // Timestamps (allow any TSecr to avoid middlebox false positives)
    {
        if (len != 10)
        {
            scan->invalid = 1;
            return 1;
        }
        scan->has_modern = 1;
    }
    else if (kind == 34) // RFC 7413: len 2 (cookie request) or even 6..18 (cookie)
    {
        if (len >= 6 && len <= 18 && !(len & 1))
        {
            scan->has_tfo = 1;
            scan->has_modern = 1;
        }
        else if (len == 2)
        {
            scan->has_modern = 1;
        }
        else
        {
            scan->invalid = 1;
            return 1;
        }
    }
    else if (kind == 254) // Legacy experimental TFO: Kind=254, ExID=0xF989, even length 8..20
    {
        if (len >= 8 && len <= 20 && !(len & 1) &&
            (const void *)(p + 4) <= scan->data_end && p[2] == 0xF9 && p[3] == 0x89)
        {
            scan->has_tfo = 1;
            scan->has_modern = 1;
        }
    }

    scan->pos = pos + len;
    return 0;
}

// Validate pure-SYN TCP options and detect a Fast Open cookie in one pass.
// The kernel TCP stack authenticates the cookie.
static __noinline int tcp_inspect_syn_options(struct tcphdr *tcph, void *data_end)
{
    if (tcph->doff <= 5)
    {
        return TCP_SYN_OPTS_INVALID;
    }

    u32 opt_len = (u32)(tcph->doff - 5) * 4;
    if (opt_len > 40)
    {
        return TCP_SYN_OPTS_INVALID;
    }

    struct syn_opt_scan_ctx scan = {
        .options = (const u8 *)(tcph + 1),
        .data_end = data_end,
        .opt_len = opt_len,
    };

    // Use a helper callback to avoid expanding the packet-dependent loop in the verifier.
    // A 40-byte TCP options area holds at most 40 single-byte NOP options.
    bpf_loop(40, scan_syn_option, &scan, 0);
    if (scan.invalid || !scan.has_mss)
    {
        return TCP_SYN_OPTS_INVALID;
    }
#ifdef ENABLE_TCP_SYN_MODERN_OPTS
    if (!scan.has_modern)
    {
        return TCP_SYN_OPTS_INVALID;
    }
#endif
    return scan.has_tfo ? TCP_SYN_OPTS_TFO : TCP_SYN_OPTS_OK;
}

static __always_inline int prefilter_tcp_junk(
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    struct tcphdr *tcph_j,
    void *data_end,
    u16 l4_len,
    u64 now)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#elif JUNK_FILTER_BLOCK_TIME == 0 && !defined(ENABLE_ABUSE_STRIKES)
    (void)src_ip6;
    (void)dst_ip6;
#endif
#if JUNK_FILTER_BLOCK_TIME == 0 && !defined(ENABLE_ABUSE_STRIKES)
    (void)now;
#endif
    // Local policy drops TCP packets carrying IPv4 Options (ihl > 5).
    if (unlikely(iph && iph->ihl != 5))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_TCP_MALFORMED);
    }

    u16 dport = ntohs(tcph_j->dest);
    u16 sport = ntohs(tcph_j->source);

    xdp_reason_t reason = transport_drop_reason(iph, iph6, sport, dport, IPPROTO_TCP);
    if (reason != XDP_REASON_NONE)
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, reason);
#endif
        return drop_with_reason(stats, reason);
    }

    // ---- Junk destination ports ----
    // Skip this port check for SYN+ACK. Flag conflicts still take precedence over reflection checks.
    if (unlikely(TCP_JUNK_DST(sport, dport, tcph_j->syn && tcph_j->ack)))
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_JUNK_PORT);
#endif
        return drop_with_reason(stats, XDP_REASON_DROP_TCP_JUNK_PORT);
    }

    // ---- Step 1: Illegal SYN flag combos & SYN+ACK reflection ----
    if (TCP_SYN_CONFLICT(tcph_j))
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_SYN_COMBO);
#endif
        return drop_with_reason(stats, XDP_REASON_DROP_TCP_SYN_COMBO);
    }

    // SYN+ACK reflection: drop ONLY (do not ban innocent reflector IPs).
    // With ENABLE_OUTBOUND_BYPASS, host outbound TCP ephemeral ports are constrained to
    // OUTBOUND_PORT_MIN..MAX, so any SYN+ACK outside that range is reflection noise.
    // Note: if Docker bridge / SNAT containers initiating outbound TCP are added later,
    // either run containers with --network host or narrow this back to (dport < 1024 && dport != 53).
    // Stage 7 src_ip whitelists run after Stage 5 and cannot exempt this check.
    if (tcph_j->syn && tcph_j->ack && TCP_SYNACK_REFLECTION(dport))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_TCP_SYNACK_REF);
    }

    // RFC 9768 Table 2: AccECN SYN+ACK uses ACE 010, 011, 100 or 110.
    // Other AE/CWR replies are drop-only. Stage 7 checks socket state for valid replies.
#ifdef ENABLE_OUTBOUND_BYPASS
    if (tcph_j->syn && tcph_j->ack && tcp_ae(tcph_j) && tcph_j->ece)
#else
    if (TCP_SYNACK_NEEDS_SOCKET(tcph_j))
#endif
    {
        return drop_with_reason(stats, XDP_REASON_DROP_TCP_BAD_CWR);
    }
    if (TCP_BAD_SYN_CWR(tcph_j))
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_BAD_CWR);
#endif
        return drop_with_reason(stats, XDP_REASON_DROP_TCP_BAD_CWR);
    }

    // ---- Step 2: Pure SYN checks ----
    if (tcp_is_pure_syn(tcph_j))
    {
        if (tcph_j->window == 0 || is_spoofed_syn_port(sport))
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_BAD_SYN);
#endif
            return drop_with_reason(stats, XDP_REASON_DROP_TCP_BAD_SYN);
        }

        // Drop optionless pure SYNs, malformed SYN options, and SYN+Data without a TFO cookie
        // without an immediate ban; repeated untrusted probes escalate via abuse strikes (ignore_shield=1).
        xdp_reason_t syn_bad = XDP_REASON_NONE;
        int syn_opts = tcp_inspect_syn_options(tcph_j, data_end);
        if (unlikely(syn_opts < 0))
        {
            syn_bad = XDP_REASON_DROP_TCP_BAD_SYN;
        }
        else
        {
            u16 tcp_payload = l4_len - (u16)(tcph_j->doff * 4);
            if (unlikely(tcp_payload > 0 && syn_opts != TCP_SYN_OPTS_TFO))
            {
                syn_bad = XDP_REASON_DROP_TCP_SYN_DATA;
            }
        }
        if (unlikely(syn_bad != XDP_REASON_NONE))
        {
#if defined(ENABLE_ABUSE_STRIKES) && (ABUSE_WEIGHT_MALFORMED > 0)
            if (abuse_drop(stats, iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport,
                           ABUSE_WEIGHT_MALFORMED, 0, 1))
                return XDP_DROP;
#endif
            return drop_with_reason(stats, syn_bad);
        }
    }

    // ---- Step 3: NULL scan (SYN, ACK, FIN, RST, PSH and URG clear regardless of ECN bits) ----
    if (TCP_NULL_SCAN(tcph_j))
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_NULL_SCAN);
#endif
        return drop_with_reason(stats, XDP_REASON_DROP_TCP_NULL_SCAN);
    }

    // ---- Step 4: Stealth scan (FIN/PSH/URG without SYN, ACK or RST) ----
    if (TCP_STEALTH_SCAN(tcph_j))
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_STEALTH);
#endif
        return drop_with_reason(stats, XDP_REASON_DROP_TCP_STEALTH);
    }

    // ---- Step 5: RST combined with FIN/URG, FIN+URG, or URG=1 with urg_ptr==0 ----
    if (TCP_TERMINAL_CONFLICT(tcph_j) || (tcph_j->urg && tcph_j->urg_ptr == 0))
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_BAD_FLAGS);
#endif
        return drop_with_reason(stats, XDP_REASON_DROP_TCP_BAD_FLAGS);
    }

    return XDP_CONTINUE;
}
#endif

// =========================================================================
// Stage 6: UDP Pre-Filter
// =========================================================================
#ifdef ENABLE_UDP_JUNK_FILTER
// Skip the out-of-line table lookup above the highest configured source
// port. Clang folds these comparisons into one constant bound.
static __always_inline int is_udp_amp_port(u16 port, u16 dest)
{
#define AMP_ABOVE(p, ...) (port > (p)) &&
#define AMP_ABOVE_RANGE(lo, hi) AMP_ABOVE(hi)
    int above = UDP_AMP_SPORTS(AMP_ABOVE, AMP_ABOVE_RANGE)
                UDP_AMP_PRIV_SPORTS(AMP_ABOVE) 1;
#undef AMP_ABOVE_RANGE
#undef AMP_ABOVE
    return !above && match_udp_amp_port(port, dest);
}

static __always_inline int prefilter_udp_junk(
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    struct udphdr *udph_j,
    void *data_end,
    int *handshake_proto,
    u64 now)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#elif UDP_JUNK_BLOCK_TIME == 0 && !((defined(ENABLE_QUIC_PREFILTER) || defined(ENABLE_WG_PREFILTER)) && defined(ENABLE_ABUSE_STRIKES))
    (void)src_ip6;
    (void)dst_ip6;
#endif
#if !defined(ENABLE_QUIC_PREFILTER) && !defined(ENABLE_WG_PREFILTER)
    (void)data_end;
#endif
#if !defined(ENABLE_QUIC_PREFILTER) && !defined(ENABLE_WG_PREFILTER)
    (void)handshake_proto;
#endif
#if UDP_JUNK_BLOCK_TIME == 0 && !((defined(ENABLE_QUIC_PREFILTER) || defined(ENABLE_WG_PREFILTER)) && defined(ENABLE_ABUSE_STRIKES))
    (void)now;
#endif
    // Local policy drops UDP packets carrying IPv4 Options (ihl > 5).
    if (unlikely(iph && iph->ihl != 5))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_UDP_MALFORMED);
    }

    u16 dport = ntohs(udph_j->dest);
    u16 sport = ntohs(udph_j->source);

    int is_bcast_dhcp = (iph && is_bcast_dhcp_reply(iph->daddr, sport, dport));
    xdp_reason_t reason = is_bcast_dhcp ? XDP_REASON_NONE
                                        : transport_drop_reason(iph, iph6, sport, dport, IPPROTO_UDP);
    if (reason != XDP_REASON_NONE)
    {
#if UDP_JUNK_BLOCK_TIME > 0
        udp_junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_UDP, sport, dport, reason);
#endif
        return drop_with_reason(stats, reason);
    }

    // ---- UDP checksum mandatory on IPv6 (RFC 8200 §8.1) ----
    if (iph6 && udph_j->check == 0)
    {
#if UDP_JUNK_BLOCK_TIME > 0
        udp_junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_UDP, sport, dport, XDP_REASON_DROP_UDP_V6_ZCSUM);
#endif
        return drop_with_reason(stats, XDP_REASON_DROP_UDP_V6_ZCSUM);
    }

    // ---- UDP Reflection / Amplification Source Ports (sport) ----
    if (is_udp_amp_port(sport, dport))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_UDP_AMP_SPORT);
    }

    // ---- Junk destination ports (dport) ----
    if (unlikely(UDP_JUNK_DST(sport, dport)))
    {
#if UDP_JUNK_BLOCK_TIME > 0
        udp_junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_UDP, sport, dport, XDP_REASON_DROP_UDP_JUNK_PORT);
#endif
        return drop_with_reason(stats, XDP_REASON_DROP_UDP_JUNK_PORT);
    }

#ifdef ENABLE_QUIC_PREFILTER
    if (IS_QUIC_UDP_PORT(dport))
    {
        u16 udp_payload = ntohs(udph_j->len) - (u16)sizeof(*udph_j);
        const u8 *q = (const u8 *)(udph_j + 1);
        // Cheap local size floor, not a complete QUIC packet validation.
        if (unlikely(udp_payload < 18 || (const void *)(q + 1) > data_end))
        {
            goto quic_invalid;
        }
        u8 b0 = q[0];
        if (b0 & 0x80) // Long Header
        {
            // RFC 9287 allows greasing the QUIC bit on long headers too.
            if (unlikely((const void *)(q + 7) > data_end))
            {
                goto quic_invalid;
            }
            u32 ver = ((u32)q[1] << 24) | ((u32)q[2] << 16) | ((u32)q[3] << 8) | q[4];
            u8 ltype = (b0 >> 4) & 3;
            int is_v1 = (ver == 0x00000001U);
            int is_v2 = (ver == 0x6b3343cfU);
            // Drop non-v1/v2 versions and server-only Retry packets (v1 type 3 / v2 type 0).
            if (unlikely((!is_v1 && !is_v2) || (is_v1 && ltype == 3) || (is_v2 && ltype == 0)))
            {
                goto quic_invalid;
            }
            u8 dcid_len = q[5];
            if (unlikely(dcid_len > 20 || 7U + dcid_len > udp_payload))
            {
                goto quic_invalid;
            }
            barrier_var(dcid_len);
            const u8 *scid_p = q + 6 + dcid_len;
            if (unlikely((const void *)(scid_p + 1) > data_end))
            {
                goto quic_invalid;
            }
            u8 scid_len = *scid_p;
            if (unlikely(scid_len > 20 || (u16)(7U + dcid_len + scid_len) > udp_payload))
            {
                goto quic_invalid;
            }
            int is_initial = (is_v1 && ltype == 0) || (is_v2 && ltype == 1);
            if (is_initial)
            {
                // RFC 9000 §§7.2, 14.1: only the first client-chosen DCID needs
                // eight bytes. Later Initials can use a shorter server-issued CID.
                if (unlikely(udp_payload < 1200))
                {
                    goto quic_invalid;
                }
                *handshake_proto = IPPROTO_UDP;
            }
        }
        // Short Header (1-RTT): only enforce >=18B minimum so RFC 9287 QUIC Bit Grease stays valid.
        return XDP_CONTINUE;

quic_invalid:
#if defined(ENABLE_ABUSE_STRIKES) && (ABUSE_WEIGHT_MALFORMED > 0)
        if (abuse_drop(stats, iph, iph6, src_ip6, dst_ip6, now, IPPROTO_UDP, sport, dport,
                       ABUSE_WEIGHT_MALFORMED, 0, 1))
            return XDP_DROP;
#endif
        return drop_with_reason(stats, XDP_REASON_DROP_UDP_QUIC_INVALID);
    }
#endif

#ifdef ENABLE_WG_PREFILTER
    if (IS_WG_UDP_PORT(dport))
    {
        u16 udp_payload = ntohs(udph_j->len) - (u16)sizeof(*udph_j);
        const u8 *w = (const u8 *)(udph_j + 1);
        // Standard WireGuard + WARP/Xray/sing-box/mihomo (reserved bytes 1..3 unchecked):
        //   1 = Handshake Initiation (148 B), 2 = Handshake Response (92 B),
        //   3 = Cookie Reply (64 B), 4 = Transport Data / Keepalive (>= 32 B).
        if (unlikely(udp_payload < 32 || (const void *)(w + 1) > data_end))
        {
            goto wg_invalid;
        }
        u8 wtype = w[0];
        int wg_ok = (wtype == 1 && udp_payload == 148) ||
                    (wtype == 2 && udp_payload == 92) ||
                    (wtype == 3 && udp_payload == 64) ||
                    (wtype == 4);
        if (unlikely(!wg_ok))
        {
wg_invalid:
#if defined(ENABLE_ABUSE_STRIKES) && (ABUSE_WEIGHT_MALFORMED > 0)
            if (abuse_drop(stats, iph, iph6, src_ip6, dst_ip6, now, IPPROTO_UDP, sport, dport,
                           ABUSE_WEIGHT_MALFORMED, 0, 1))
                return XDP_DROP;
#endif
            return drop_with_reason(stats, XDP_REASON_DROP_UDP_WG_INVALID);
        }
        // Handshake Initiation (Type 1) triggers asymmetric crypto; subject it to UDP
        // handshake rate limits and keep it out of allow_cache like QUIC Initial.
        if (wtype == 1) *handshake_proto = IPPROTO_UDP;
    }
#endif

    return XDP_CONTINUE;
}
#endif
