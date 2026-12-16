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
// 手动定义 ARP 相关内容，避免引入 <linux/if_arp.h> 中依赖 struct sockaddr 的 arpreq 结构体
// （BPF 编译环境没有 <sys/socket.h>，直接 include 整个头文件会报错）。
// linux/if_arp.h doesn't compile under -target bpf, define locally.
#define ARPHRD_ETHER 1

struct arphdr {
    __be16 ar_hrd;
    __be16 ar_pro;
    u8      ar_hln;
    u8      ar_pln;
    __be16 ar_op;
} __attribute__((packed));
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
        inc_pkt_stats(stats, XDP_REASON_DROP_ARP_INVALID);
        return XDP_DROP;
    }

    // Strict RFC 826 sanity: Ethernet(1), IPv4(0x0800), hln=6, pln=4, op in {1, 2}.
    u16 op = arp->ar_op;
    if (unlikely(arp->ar_hrd != htons(ARPHRD_ETHER) ||
                    arp->ar_pro != htons(ETH_P_IP) ||
                    arp->ar_hln != ETH_ALEN ||
                    arp->ar_pln != 4 ||
                    (op != htons(1) && op != htons(2))))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_ARP_INVALID);
        return XDP_DROP;
    }

    // Check if ARP filter is enabled (my_ips_cnt > 0).
    if (is_arp_filter_enabled())
    {
        // Sender IP (SPA): offset 14B; Target IP (TPA): offset 24B.
        // 1. Target IP must be one of our own IPs.
        u32 ar_tip;
        __builtin_memcpy(&ar_tip, (u8 *)arp + 24, sizeof(ar_tip));
        if (!is_my_ip4(ar_tip))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_ARP_FILTER);
            return XDP_DROP;
        }

        // 2. Anti-ARP-Spoofing: external host must never claim our own IP as Sender IP.
        u32 ar_sip;
        __builtin_memcpy(&ar_sip, (u8 *)arp + 14, sizeof(ar_sip));
        if (unlikely(is_my_ip4(ar_sip)))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_ARP_FILTER);
            return XDP_DROP;
        }
    }

    inc_pkt_stats(stats, XDP_REASON_ALLOW_ARP);
    return XDP_PASS;
#else
    (void)data;
    (void)data_end;
    inc_pkt_stats(stats, XDP_REASON_ALLOW_ARP);
    return XDP_PASS;
#endif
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

    if (blocked != NULL)
    {
        if (*blocked > 0 && now > *blocked)
        {
            // Remove expired element from map.
            if (iph)
            {
                bpf_map_delete_elem(&map_block, &iph->saddr);
            }
#ifdef ENABLE_IPV6
            else
            {
                bpf_map_delete_elem(&map_block6, src_ip6);
            }
#endif
        }
        else
        {
#ifdef DO_STATS_ON_BLOCK_MAP
            inc_pkt_stats(stats, XDP_REASON_DROP_BLOCK_MAP);
#endif
            return XDP_DROP;
        }
    }

#ifdef ENABLE_IP_RANGE_DROP
    if (iph && check_ip_range_drop(iph->saddr))
    {
#ifdef DO_STATS_ON_IP_RANGE_DROP_MAP
        inc_pkt_stats(stats, XDP_REASON_DROP_IP_RANGE);
#endif
        return XDP_DROP;
    }
#endif

    return XDP_CONTINUE;
}

#if defined(ENABLE_ARP_FILTER) || defined(ENABLE_TCP_JUNK_FILTER) || defined(ENABLE_UDP_JUNK_FILTER)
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
    void *l4_hdr,
    void *data_end,
    u16 l4_len,
    u64 now,
    int *is_non_ndp_icmp)
{
#ifndef ENABLE_ICMP_GLOBAL_RL
    (void)now;
#endif
#ifndef ENABLE_ICMP_IP_RL
    (void)is_non_ndp_icmp;
#endif
    // Fallback multicast/broadcast destination drop (Smurf amplification, RFC 2644)
    // in case map_arp_enabled (my_ips) is not configured in xdpfw.conf.
    if (unlikely(is_mcast_or_bcast_dst(iph, NULL)))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_ICMP4_INVALID);
        return XDP_DROP;
    }

    struct icmphdr *icmph_j = l4_hdr;

    if (unlikely(l4_len < sizeof(struct icmphdr) || (void *)icmph_j + sizeof(struct icmphdr) > data_end))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_ICMP4_INVALID);
        return XDP_DROP;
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
        inc_pkt_stats(stats, XDP_REASON_DROP_ICMP4_INVALID);
        return XDP_DROP;
    }

    // ICMPv4 Error (Type 3, 11, 12): >= 36B, and inner offending iphdr must match our IP.
    if (type == 3 || type == 11 || type == 12)
    {
        struct iphdr *inner_iph = (struct iphdr *)(icmph_j + 1);

        if (unlikely(l4_len < 36 ||
                        (void *)icmph_j + 36 > data_end ||
                        inner_iph->version != 4 ||
                        inner_iph->ihl < 5 ||
                        inner_iph->saddr != iph->daddr ||
                        (inner_iph->protocol != IPPROTO_TCP &&
                        inner_iph->protocol != IPPROTO_UDP &&
                        inner_iph->protocol != IPPROTO_ICMP)))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_ICMP4_INVALID);
            return XDP_DROP;
        }
    }

#ifdef ENABLE_ICMP_GLOBAL_RL
    int is_icmp4_err = (type == 3 || type == 11 || type == 12);
    if (unlikely(icmp_global_rl_check(now, is_icmp4_err) > ICMP_GLOBAL_MAX_PPS))
    {
        inc_pkt_stats(stats, is_icmp4_err ? XDP_REASON_DROP_ICMP_ERR_RL : XDP_REASON_DROP_ICMP_ECHO_RL);
        return XDP_DROP;
    }
#endif
#ifdef ENABLE_ICMP_IP_RL
    *is_non_ndp_icmp = 1;
#endif
    return XDP_CONTINUE;
}
#endif

#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
static __always_inline int prefilter_icmp6(
    stats_t *stats,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    void *l4_hdr,
    void *data_end,
    u16 l4_len,
    u64 now,
    int *is_non_ndp_icmp)
{
#ifndef ENABLE_ICMP_GLOBAL_RL
    (void)now;
#endif
#ifndef ENABLE_ICMP_IP_RL
    (void)is_non_ndp_icmp;
#endif
    struct icmp6hdr *icmp6_hdr = l4_hdr;

    if (unlikely(l4_len < sizeof(struct icmp6hdr) || (void *)icmp6_hdr + sizeof(struct icmp6hdr) > data_end))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_ICMP6_INVALID);
        return XDP_DROP;
    }

    u8 type = icmp6_hdr->icmp6_type;
    u8 code = icmp6_hdr->icmp6_code;

    // ---- Case A: On-link NDP (134 RA, 135 NS, 136 NA) ----
    // Mirrors prefilter_arp(): drop malformed or non-my-IP NDP here and immediately
    // XDP_PASS valid NDP (counted as ALLOW_NDP) so Stage 7 drop/block rules cannot
    // break IPv6 neighbor discovery or leak valid NDP into PASS_DEFAULT.
    if (type == 134 || type == 135 || type == 136)
    {
        // RFC 4861: hop_limit MUST be 255 and code MUST be 0.
        if (unlikely(iph6->hop_limit != 255 || code != 0))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_NDP_INVALID);
            return XDP_DROP;
        }

        if (type == 134)
        {
            u8 s0 = iph6->saddr.in6_u.u6_addr8[0];
            u8 s1 = iph6->saddr.in6_u.u6_addr8[1];
            // RFC 4861 §4.2: Router Advertisement fixed header is 16 bytes.
            if (unlikely(l4_len < 16 || (void *)icmp6_hdr + 16 > data_end || s0 != 0xfe || (s1 & 0xc0) != 0x80))
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_NDP_INVALID);
                return XDP_DROP;
            }
        }
        else
        {
            // RFC 4861 §7.1.2: NA (136) must not use unspecified source address ::.
            if (unlikely(l4_len < 24 || (void *)icmp6_hdr + 24 > data_end || (type == 136 && *src_ip6 == 0)))
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_NDP_INVALID);
                return XDP_DROP;
            }

            // my_ip6 must contain fe80::
            // Note: VPS host/client deployment only filters NS target against my_ip6;
            // ARP-style sender anti-spoofing on NA/NS is intentionally omitted to save
            // overhead and avoid virtual-bridge/DAD false positives.
            if (type == 135 && is_ndp_filter_enabled())
            {
                if (!is_my_ip6((u8 *)icmp6_hdr + 8))
                {
                    inc_pkt_stats(stats, XDP_REASON_DROP_NDP_FILTER);
                    return XDP_DROP;
                }
            }
        }

        inc_pkt_stats(stats, XDP_REASON_ALLOW_NDP);
        return XDP_PASS;
    }

    // ---- Case B: Non-NDP ICMPv6 (Errors 1..4 & Echo 128/129) ----
    int valid_icmp6 =
        ((type == 128 || type == 129 || type == 2) && code == 0) ||
        (type == 1 && code <= 6) ||
        (type == 3 && code <= 1) ||
        (type == 4 && code <= 2);

    if (unlikely(!valid_icmp6 || *src_ip6 == 0 ||
                    iph6->daddr.in6_u.u6_addr8[0] == 0xff))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_ICMP6_INVALID);
        return XDP_DROP;
    }

    if (is_ndp_filter_enabled() && !is_my_ip6(dst_ip6))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_L3_NOT_MY_IP);
        return XDP_DROP;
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
            inc_pkt_stats(stats, XDP_REASON_DROP_ICMP6_INVALID);
            return XDP_DROP;
        }
    }

    // Global rate-limit non-NDP ICMPv6 (Case A NDP 134/135/136 is intentionally exempt).
    // Per-IP ICMP rate limiting runs after Stage 7 so explicit src_ip6 whitelists are exempt.
#ifdef ENABLE_ICMP_GLOBAL_RL
    int is_icmp6_err = (type <= 4);
    if (unlikely(icmp_global_rl_check(now, is_icmp6_err) > ICMP_GLOBAL_MAX_PPS))
    {
        inc_pkt_stats(stats, is_icmp6_err ? XDP_REASON_DROP_ICMP_ERR_RL : XDP_REASON_DROP_ICMP_ECHO_RL);
        return XDP_DROP;
    }
#endif
#ifdef ENABLE_ICMP_IP_RL
    *is_non_ndp_icmp = 1;
#endif
    return XDP_CONTINUE;
}
#endif

// =========================================================================
// Stage 5: TCP Stateless Pre-Filter
// =========================================================================
#ifdef ENABLE_TCP_JUNK_FILTER
static __always_inline int prefilter_tcp_junk(
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    void *l4_hdr,
    void *data_end,
    u16 l4_len,
    u64 now,
    int *is_pure_syn,
    u16 *syn_sport,
    u16 *syn_dport)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#elif JUNK_FILTER_BLOCK_TIME == 0
    (void)src_ip6;
    (void)dst_ip6;
#endif
#if JUNK_FILTER_BLOCK_TIME == 0 && !defined(ENABLE_TCP_SYN_GLOBAL_RL)
    (void)now;
#endif
#ifndef ENABLE_TCP_SYN_IP_RL
    (void)is_pure_syn;
    (void)syn_sport;
    (void)syn_dport;
#endif
    // RFC 7126: Drop TCP packets carrying IPv4 Options (ihl > 5).
    if (unlikely(iph && iph->ihl != 5))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_MALFORMED);
        return XDP_DROP;
    }

    struct tcphdr *tcph_j = l4_hdr;

    // Guard Clause: TCP packet MUST contain full 20B header AND full options (doff * 4).
    if (unlikely((void *)tcph_j + sizeof(struct tcphdr) > data_end ||
                    tcph_j->doff < 5 ||
                    (void *)tcph_j + (tcph_j->doff * 4) > data_end))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_MALFORMED);
        return XDP_DROP;
    }

    // Validate L3/L4 header-field consistency: TCP header (doff * 4) must not
    // exceed the L3 payload length declared by IPv4 tot_len or IPv6 payload_len.
    if (unlikely((u16)(tcph_j->doff * 4) > l4_len))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_MALFORMED);
        return XDP_DROP;
    }

    u16 dport = ntohs(tcph_j->dest);
    u16 sport = ntohs(tcph_j->source);

    // ---- Step 0a: TCP port 0 — IANA reserved ----
    if (tcph_j->source == 0 || tcph_j->dest == 0)
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_PORT0);
#endif
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_PORT0);
        return XDP_DROP;
    }

    // ---- Step 0b: Junk destination ports ----
#ifdef ENABLE_OUTBOUND_BYPASS
    if (unlikely(!IS_HOT_TCP_PORT(dport) && !IS_OUTBOUND_PORT(dport) && is_tcp_junk_port(dport)))
#else
    if (unlikely(!IS_HOT_TCP_PORT(dport) && sport != 53 && is_tcp_junk_port(dport)))
#endif
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_JUNK_PORT);
#endif
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_JUNK_PORT);
        return XDP_DROP;
    }

    // ---- Step 0c: Multicast/broadcast destination (invalid for TCP) ----
    if (is_mcast_or_bcast_dst(iph, iph6))
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_MCAST_DST);
#endif
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_MCAST_DST);
        return XDP_DROP;
    }

    // ---- Step 1: Illegal SYN flag combos & SYN+ACK reflection ----
    if (tcph_j->syn && (tcph_j->fin || tcph_j->rst || tcph_j->urg))
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_SYN_COMBO);
#endif
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_SYN_COMBO);
        return XDP_DROP;
    }

    // SYN+ACK reflection: drop ONLY (do not ban innocent reflector IPs).
    // With ENABLE_OUTBOUND_BYPASS, host outbound TCP ephemeral ports are constrained to
    // OUTBOUND_PORT_MIN..MAX, so any SYN+ACK outside that range is reflection noise.
    // Note: if Docker bridge / SNAT containers initiating outbound TCP are added later,
    // either run containers with --network host or narrow this back to (dport < 1024 && dport != 53).
    // Stage 7 src_ip whitelists run after Stage 5 and cannot exempt this check.
#ifdef ENABLE_OUTBOUND_BYPASS
    if (tcph_j->syn && tcph_j->ack && !IS_OUTBOUND_PORT(dport))
#else
    if (tcph_j->syn && tcph_j->ack && dport < 1024 && dport != 53)
#endif
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_SYNACK_REF);
        return XDP_DROP;
    }

    // ---- Step 2: Illegal pure SYN (doff < 6, window == 0, spoofed sport, or non-TFO data) ----
    if (tcph_j->syn && !tcph_j->ack)
    {
        int spoofed_syn_sport = (
            sport == 20 || sport == 21 || sport == 22  || sport == 23  ||
            sport == 25 || sport == 53 || sport == 80  || sport == 110 ||
            sport == 123 || sport == 143 || sport == 443
        );

        if (tcph_j->doff < 6 || tcph_j->window == 0 || spoofed_syn_sport)
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_BAD_SYN);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_BAD_SYN);
            return XDP_DROP;
        }

        u16 tcp_payload = l4_len - (u16)(tcph_j->doff * 4);
        if (unlikely(tcp_payload > 0 && !tcp_has_tfo_cookie(tcph_j, data_end)))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_SYN_DATA);
            return XDP_DROP;
        }

        // Global pure-SYN flood cap runs in Stage 5 before inbound LRU/filter work.
        // Per-IP pure-SYN rate limiting runs after Stage 7 so explicit src_ip whitelists are exempt.
#ifdef ENABLE_TCP_SYN_GLOBAL_RL
        if (unlikely(syn_global_rl_check(now) > TCP_SYN_GLOBAL_MAX_PPS))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_SYN_GLOBAL_RL);
            return XDP_DROP;
        }
#endif
#ifdef ENABLE_TCP_SYN_IP_RL
        *is_pure_syn = 1;
        *syn_sport = sport;
        *syn_dport = dport;
#endif
    }

    // ---- Step 3: NULL scan (all 6 flags clear) ----
    if (!tcph_j->syn && !tcph_j->ack && !tcph_j->fin &&
        !tcph_j->rst && !tcph_j->psh && !tcph_j->urg)
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_NULL_SCAN);
#endif
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_NULL_SCAN);
        return XDP_DROP;
    }

    // ---- Step 4: Stealth scan (FIN/PSH/URG without SYN or ACK) ----
    if (!tcph_j->syn && !tcph_j->ack && !tcph_j->rst &&
        (tcph_j->fin || tcph_j->psh || tcph_j->urg))
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_STEALTH);
#endif
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_STEALTH);
        return XDP_DROP;
    }

    // ---- Step 5a: RST combined with FIN/URG, FIN+URG, or URG=1 with urg_ptr==0 ----
    if ((tcph_j->rst && (tcph_j->fin || tcph_j->urg)) ||
        (tcph_j->fin && tcph_j->urg) ||
        (tcph_j->urg && tcph_j->urg_ptr == 0))
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_BAD_FLAGS);
#endif
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_BAD_FLAGS);
        return XDP_DROP;
    }

    // ---- Step 5b: Illegal CWR on handshake packets (RFC 3168 §6.1.1) ----
    // Pure SYN may set CWR only with ECE=1; SYN+ACK must never set CWR=1.
    if (tcph_j->syn && tcph_j->cwr && (tcph_j->ack || !tcph_j->ece))
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_BAD_CWR);
#endif
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_BAD_CWR);
        return XDP_DROP;
    }

    return XDP_CONTINUE;
}
#endif

// =========================================================================
// Stage 6: UDP Stateless Pre-Filter (Covers Both First & Non-First Fragments)
// =========================================================================
#ifdef ENABLE_UDP_JUNK_FILTER
static __always_inline int prefilter_udp_junk(
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    void *l4_hdr,
    void *data_end,
    u16 l4_len,
    int is_frag_pkt,
    int is_nonfirst_frag,
    u64 now)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#elif JUNK_FILTER_BLOCK_TIME == 0
    (void)src_ip6;
    (void)dst_ip6;
#endif
#if JUNK_FILTER_BLOCK_TIME == 0
    (void)now;
#endif
    // ---- L3-level UDP checks (apply to ALL fragments, including is_nonfirst_frag == 1) ----
    // 1. RFC 7126: Drop UDP packets carrying IPv4 Options (ihl > 5).
    if (unlikely(iph && iph->ihl != 5))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_UDP_MALFORMED);
        return XDP_DROP;
    }

    // 2. Multicast/broadcast destination check (fallback when my_ips/my_ip6s is not configured).
    if (is_mcast_or_bcast_dst(iph, iph6))
    {
#if JUNK_FILTER_BLOCK_TIME > 0
        junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_UDP, 0, 0, XDP_REASON_DROP_UDP_MCAST_DST);
#endif
        inc_pkt_stats(stats, XDP_REASON_DROP_UDP_MCAST_DST);
        return XDP_DROP;
    }

    // ---- L4-level UDP header checks (for unfragmented & first fragments) ----
    if (!is_nonfirst_frag)
    {
        struct udphdr *udph_j = l4_hdr;

        if (unlikely(l4_len < sizeof(struct udphdr) || (void *)udph_j + sizeof(struct udphdr) > data_end))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_UDP_MALFORMED);
            return XDP_DROP;
        }

        u16 udp_len = ntohs(udph_j->len);
        if (unlikely(udp_len < 8 ||
                        (!is_frag_pkt && udp_len > l4_len) ||
                        (is_frag_pkt  && udp_len <= l4_len)))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_UDP_MALFORMED);
            return XDP_DROP;
        }

        u16 dport = ntohs(udph_j->dest);
        u16 sport = ntohs(udph_j->source);

        // ---- Step B: Port 0 is never valid ----
        if (dport == 0 || sport == 0)
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_UDP, sport, dport, XDP_REASON_DROP_UDP_PORT0);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_UDP_PORT0);
            return XDP_DROP;
        }

        // ---- Step C: UDP checksum mandatory on IPv6 (RFC 8200 §8.1) ----
        if (iph6 && udph_j->check == 0)
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_UDP, sport, dport, XDP_REASON_DROP_UDP_V6_ZCSUM);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_UDP_V6_ZCSUM);
            return XDP_DROP;
        }

        // ---- Step D: UDP Reflection / Amplification Source Ports (sport) ----
        int amp_sport = (
            sport == 17    ||                  // QOTD (~100x amp)
            sport == 19    ||                  // Chargen (~358x amp)
            sport == 68    ||                  // DHCP client
            sport == 69    ||                  // TFTP
            sport == 111   ||                  // rpcbind/Portmapper
            (sport >= 137 && sport <= 138) ||  // NetBIOS
            sport == 161   ||                  // SNMP
            sport == 389   ||                  // CLDAP (~56-70x amp)
            sport == 520   ||                  // RIP
            sport == 623   ||                  // IPMI
            sport == 1434  ||                  // MS-SQL Browser
            sport == 1900  ||                  // UPnP/SSDP
            sport == 3702  ||                  // WS-Discovery
            sport == 5353  ||                  // mDNS
            sport == 5355  ||                  // LLMNR
            sport == 5683  ||                  // CoAP
            sport == 11211 ||                  // Memcached (~50000x amp)
            IS_UDP_AMP_PRIV_SPORT(sport, dport) || // DNS/NTP amp to non-matching privileged ports
            0);

        if (amp_sport)
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_UDP_AMP_SPORT);
            return XDP_DROP;
        }

        // ---- Step E: Junk destination ports (dport) ----
#ifdef ENABLE_OUTBOUND_BYPASS
        if (unlikely(!IS_HOT_UDP_PORT(dport) && !IS_OUTBOUND_PORT(dport) && is_udp_junk_port(dport)))
#else
        if (unlikely(!IS_HOT_UDP_PORT(dport) && sport != 53 && is_udp_junk_port(dport)))
#endif
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_UDP, sport, dport, XDP_REASON_DROP_UDP_JUNK_PORT);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_UDP_JUNK_PORT);
            return XDP_DROP;
        }
    }

    return XDP_CONTINUE;
}
#endif
