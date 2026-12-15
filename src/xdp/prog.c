#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/in.h>
#include <stdatomic.h>

#include <common/all.h>

#include <xdp/utils/rl.h>
#include <xdp/utils/rule.h>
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

#ifdef ENABLE_IPV6
// UAPI <linux/ipv6.h> does not expose struct frag_hdr (it lives in kernel-internal
// <net/ipv6.h>), so define it locally here with standard kernel field names.
struct frag_hdr {
    u8     nexthdr;
    u8     reserved;
    __be16 frag_off;
    __be32 identification;
} __attribute__((packed));
#endif

struct
{
    __uint(priority, 10);
    __uint(XDP_PASS, 1);
} XDP_RUN_CONFIG(xdp_prog_main);

#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_ICMP_IP_RL)
static __always_inline int check_per_ip_syn_icmp_rl(
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u64 now,
    u8 protocol,
    int is_pure_syn,
    u16 syn_sport,
    u16 syn_dport,
    int is_non_ndp_icmp)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif
#ifndef ENABLE_TCP_SYN_IP_RL
    (void)is_pure_syn;
    (void)syn_sport;
    (void)syn_dport;
#else
    if (unlikely(is_pure_syn))
    {
        u64 syn_pps = 0;
        if (iph)
        {
            syn_pps = syn_ip_rl_check4(iph->saddr, now);
        }
#ifdef ENABLE_IPV6
        else if (iph6)
        {
            syn_pps = syn_ip_rl_check6(src_ip6, now);
        }
#endif
        if (unlikely(syn_pps > TCP_SYN_IP_MAX_PPS))
        {
#if TCP_SYN_IP_BLOCK_TIME > 0
            block_src_with_log(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, syn_sport, syn_dport,
                               syn_pps, TCP_SYN_IP_BLOCK_TIME, XDP_REASON_DROP_TCP_SYN_IP_RL);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_SYN_IP_RL);
            return 1;
        }
    }
#endif
#ifndef ENABLE_ICMP_IP_RL
    (void)protocol;
    (void)is_non_ndp_icmp;
#else
    if (unlikely(is_non_ndp_icmp))
    {
        u64 icmp_pps = 0;
#ifdef ENABLE_ARP_FILTER
        if (iph)
        {
            icmp_pps = icmp_ip_rl_check4(iph->saddr, now);
        }
#endif
#if defined(ENABLE_IPV6) && defined(ENABLE_NDP_FILTER)
        if (iph6)
        {
            icmp_pps = icmp_ip_rl_check6(src_ip6, now);
        }
#endif
        if (unlikely(icmp_pps > ICMP_IP_MAX_PPS))
        {
#if ICMP_IP_BLOCK_TIME > 0
            block_src_with_log(iph, iph6, src_ip6, dst_ip6, now, protocol, 0, 0,
                               icmp_pps, ICMP_IP_BLOCK_TIME, XDP_REASON_DROP_ICMP_IP_RL);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_ICMP_IP_RL);
            return 1;
        }
    }
#endif
    return 0;
}
#endif

SEC("xdp_prog")
int xdp_prog_main(struct xdp_md *ctx)
{
    // Initialize data.
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // Retrieve stats map value.
    u32 key = 0;
    stats_t* stats = bpf_map_lookup_elem(&map_stats, &key);

    // Scan ethernet header.
    struct ethhdr *eth = data;

    // Check if the ethernet header is valid.
    if (unlikely(eth + 1 > (struct ethhdr *)data_end))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_L2_MALFORMED);

        return XDP_DROP;
    }


#ifdef ENABLE_ARP_FILTER
    // ARP filter: strictly validate Ethernet/IPv4 ARP and only allow ARP targeting our IP.
    if (eth->h_proto == htons(ETH_P_ARP))
    {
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

        // Valid ARP packet — return XDP_PASS here so the L2 check below can
        // safely drop all non-IPv4 / non-IPv6 L2 junk frames.
        inc_pkt_stats(stats, XDP_REASON_ALLOW_ARP);
        return XDP_PASS;
    }
#else
    if (eth->h_proto == htons(ETH_P_ARP))
    {
        inc_pkt_stats(stats, XDP_REASON_ALLOW_ARP);
        return XDP_PASS;
    }
#endif

    // Check Ethernet protocol: drop all remaining non-IPv4 / non-IPv6 L2 noise
    // (STP BPDUs, LLDP, CDP, Loopback keepalive, etc.).
#ifdef ENABLE_IPV6
    if (unlikely(eth->h_proto != htons(ETH_P_IP) && eth->h_proto != htons(ETH_P_IPV6)))
#else
    if (unlikely(eth->h_proto != htons(ETH_P_IP)))
#endif
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_L2_PROTO);
        return XDP_DROP;
    }

    // Initialize IP headers and unified fragmentation / L4 tracking variables.
    // Declared unconditionally so downstream expressions compile cleanly
    // regardless of whether ENABLE_IPV6 is enabled or disabled.
    struct iphdr *iph = NULL;
    struct ipv6hdr *iph6 = NULL;
    u128 src_ip6 = 0;
    u128 dst_ip6 = 0;

    int   is_nonfirst_frag = 0;    // 1 if UDP non-first fragment (offset > 0)
    int   is_frag_pkt      = 0;    // 1 if multi-part UDP fragment (offset > 0 or MF/M == 1)
    u8    protocol         = 0;
    u32   l4_offset        = 0;
    u16   l4_len           = 0;
#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_ALLOW_CACHE) || defined(ENABLE_TCP_INBOUND_SOCK_CHECK)
    int   is_pure_syn      = 0;
#endif
#ifdef ENABLE_TCP_SYN_IP_RL
    u16   syn_sport        = 0;
    u16   syn_dport        = 0;
#endif
#ifdef ENABLE_ICMP_IP_RL
    int   is_non_ndp_icmp  = 0;
#endif

    // Total Ethernet frame length across linear + paged xdp_frags (Linux 5.18+).
    u64 buff_len = bpf_xdp_get_buff_len(ctx);

    // =========================================================================
    // Stage 1: L3 Header Parsing, Sanity, Fragment Integrity & "Not-My-IP" Filter
    // =========================================================================
    if (eth->h_proto == htons(ETH_P_IP))
    {
        iph = data + sizeof(struct ethhdr);

        if (unlikely(iph + 1 > (struct iphdr *)data_end))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_L3_MALFORMED);
            return XDP_DROP;
        }

        u16 tot_len = ntohs(iph->tot_len);
        u16 ihl_len = iph->ihl * 4;
        u8  s_msb   = *((u8 *)&iph->saddr);
        u8  d_msb   = *((u8 *)&iph->daddr);
        u16 frag_off = ntohs(iph->frag_off);

        // 1. Version == 4; ihl >= 20B; tot_len >= ihl_len; frame not truncated;
        // 2. Bogon saddr (0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/3) or loopback daddr;
        // 3. LAND attack (saddr == daddr) or cross-protocol IPPROTO_ICMPV6 (58);
        // 4. RFC 3514: Reserved bit (0x8000 "Evil Bit") in frag_off MUST be 0.
        if (unlikely(iph->version != 4 ||
                        iph->ihl < 5 ||
                        iph->ttl == 0 ||
                        tot_len < ihl_len ||
                        (u64)sizeof(struct ethhdr) + tot_len > buff_len ||
                        (void *)iph + ihl_len > data_end ||
                        s_msb == 0 || s_msb == 127 || d_msb == 127 || s_msb >= 0xE0 ||
                        iph->saddr == iph->daddr ||
                        iph->protocol == IPPROTO_ICMPV6 ||
                        (frag_off & 0x8000)))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_L3_MALFORMED);
            return XDP_DROP;
        }

        protocol = iph->protocol;
        l4_offset = sizeof(struct ethhdr) + ihl_len;
        l4_len = tot_len - ihl_len;

        // ---- IPv4 Fragmentation Integrity Pre-Filter ----
        // On a modern public VPS, TCP always uses PMTUD (DF=1) and ICMP never
        // legitimately fragments; only large UDP (e.g. DNSSEC) can legitimately fragment.
        // Dropping non-UDP fragments here also prevents TCP/ICMP non-first fragments
        // from bypassing protocol-specific rules in ENABLE_FILTERS (where tcph/icmph == NULL).
        if (unlikely(frag_off & 0x3FFF))
        {
            u16 offset_bytes = (frag_off & 0x1FFF) * 8;
            int mf           = (frag_off & 0x2000) != 0;

            // Drop 100% illegal or non-UDP IPv4 fragments:
            //   1. Non-UDP protocol fragmented (blocks TCP Rose/Teardrop & ICMP Ping-of-Death floods);
            //   2. DF (0x4000) set simultaneously with MF or offset > 0;
            //   3. Empty fragment (l4_len == 0);
            //   4. Non-last fragment (MF == 1) whose L3 payload length is not a multiple of 8B;
            //   5. Reassembly overflow > 65535B (offset_bytes + tot_len > 65535);
            //   6. Tiny first fragment (offset_bytes == 0 && l4_len < 256: minimum internet
            //      reassembly MTU is 576B, so a real first fragment is never < 256B);
            //   7. Tiny/overlapping non-first fragment (offset_bytes > 0 && offset_bytes < 256).
            if (unlikely(protocol != IPPROTO_UDP ||
                            (frag_off & 0x4000) ||
                            l4_len == 0 ||
                            (mf && (l4_len & 7)) ||
                            ((u32)offset_bytes + tot_len > 65535) ||
                            (offset_bytes == 0 && l4_len < 256) ||
                            (offset_bytes > 0 && offset_bytes < 256)))
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_L3_FRAG);
                return XDP_DROP;
            }

            is_nonfirst_frag = (offset_bytes > 0);
            is_frag_pkt      = 1;
        }

#ifdef ENABLE_ARP_FILTER
        // ---- Global IPv4 Destination Filter (Covers TCP / UDP / ICMP) ----
        // Drops host-bridge unknown-unicast flooded packets not addressed to our IP.
        if (is_arp_filter_enabled())
        {
            if (!is_my_ip4(iph->daddr))
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_L3_NOT_MY_IP);
                return XDP_DROP;
            }
        }
#endif
    }
#ifdef ENABLE_IPV6
    else
    {
        iph6 = data + sizeof(struct ethhdr);

        if (unlikely(iph6 + 1 > (struct ipv6hdr *)data_end))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_L3_MALFORMED);
            return XDP_DROP;
        }

        memcpy(&src_ip6, iph6->saddr.in6_u.u6_addr32, sizeof(src_ip6));
        memcpy(&dst_ip6, iph6->daddr.in6_u.u6_addr32, sizeof(dst_ip6));    // ← 新增

        u16 plen   = ntohs(iph6->payload_len);
        u8  s6_msb = iph6->saddr.in6_u.u6_addr8[0];

        // Validate outer IPv6 header BEFORE inspecting extension headers so
        // full-frame length (linear + paged frags) is guaranteed to cover payload_len.
        if (unlikely(iph6->version != 6 ||
                        (u64)sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + plen > buff_len ||
                        s6_msb == 0xff ||
                        (__builtin_memcmp(&src_ip6, &dst_ip6, sizeof(src_ip6)) == 0)))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_L3_MALFORMED);
            return XDP_DROP;
        }

        protocol = iph6->nexthdr;
        l4_offset = sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
        l4_len = plen;

        // ---- Unwrap & Validate 8-byte IPv6 Fragment Header (nexthdr == 44) ----
        // Note: Only unwraps when Fragment Header (44) is the first header.
        // Packets starting with Hop-by-Hop (0), Routing (43), or DestOpts (60)
        // intentionally fail-closed at Stage 3 (RFC 9098).
        if (unlikely(protocol == 44))
        {
            struct frag_hdr *fhdr = (void *)(iph6 + 1);

            // Check (fhdr + 1) <= data_end for verifier safety, and plen > 8 so
            // `plen - 8` below cannot underflow u16 if ipv6hdr->payload_len lied.
            if (unlikely((void *)(fhdr + 1) > data_end || plen <= sizeof(struct frag_hdr)))
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_L3_FRAG);
                return XDP_DROP;
            }

            u16 f_off        = ntohs(fhdr->frag_off);
            u16 offset_bytes = (f_off & 0xFFF8);
            u16 frag_plen    = plen - sizeof(struct frag_hdr);
            int mf6          = (f_off & 0x0001) != 0;

            // RFC 8200: Reserved fields (fhdr->reserved and bits 0x0006) MUST be 0.
            if (unlikely(fhdr->reserved != 0 || (f_off & 0x0006)))
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_L3_FRAG);
                return XDP_DROP;
            }

            // Advance past the Fragment Header without changing the packet.
            protocol = fhdr->nexthdr;
            l4_offset += sizeof(struct frag_hdr);
            l4_len = frag_plen;

            // RFC 6946: If offset == 0 && M == 0 ("Atomic Fragment", e.g. from NAT64/SIIT),
            // the L4 offset already skips the 8B frag_hdr above. Keep is_frag_pkt = 0 and
            // process it as a normal unfragmented packet (zero false positives, zero bypass!).
            // For real multi-part fragments (offset_bytes > 0 || mf6), enforce fragment integrity:
            if (offset_bytes > 0 || mf6)
            {
                // 1. Only UDP may legitimately use multi-part IPv6 fragmentation (blocks TCP & ICMPv6/NDP frags);
                // 2. Non-last fragment (M == 1) payload length must be a multiple of 8B;
                // 3. Reassembly overflow > 65535B (offset_bytes + 40 + frag_plen > 65535);
                // 4. Tiny first fragment (offset_bytes == 0 && frag_plen < 256, RFC 7112);
                // 5. Tiny/overlapping non-first fragment (offset_bytes > 0 && offset_bytes < 256).
                if (unlikely(protocol != IPPROTO_UDP ||
                                (mf6 && (frag_plen & 7)) ||
                                // ((u32)offset_bytes + 40 + frag_plen > 65535) ||
                                ((u32)offset_bytes + frag_plen > 65535) ||
                                (offset_bytes == 0 && frag_plen < 256) ||
                                (offset_bytes > 0 && offset_bytes < 256)))
                {
                    inc_pkt_stats(stats, XDP_REASON_DROP_L3_FRAG);
                    return XDP_DROP;
                }

                is_nonfirst_frag = (offset_bytes > 0);
                is_frag_pkt      = 1;
            }
        }

        // Validate unwrapped inner protocol & unspecified source address (::).
        if (unlikely((src_ip6 == 0 && protocol != IPPROTO_ICMPV6) ||
                        protocol == IPPROTO_ICMP ||
                        protocol == 59))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_L3_MALFORMED);
            return XDP_DROP;
        }

#ifdef ENABLE_NDP_FILTER
        // ---- Global IPv6 Destination Filter (Covers TCP / UDP / Non-ICMPv6) ----
        // For TCP, UDP, and all non-ICMPv6 protocols, dst_ip6 MUST be either:
        //   - One of our configured global IPv6 addresses in map_my_ip6, OR
        //   - A link-local address (fe80::/10).
        // Note: IPPROTO_ICMPV6 is intentionally skipped here and checked inside
        // ENABLE_NDP_FILTER below, because NDP (134 RA / 135 NS / 136 NA) uses
        // multicast (ff02::) as outer dst_ip6 and carries the target IP inside the payload.
        if (protocol != IPPROTO_ICMPV6)
        {
            // my_ip6 must contains fe80:
            // u8 d0 = iph6->daddr.in6_u.u6_addr8[0];
            // u8 d1 = iph6->daddr.in6_u.u6_addr8[1];
            // int is_link_local_dst = (d0 == 0xfe && (d1 & 0xc0) == 0x80);
            // if (!is_link_local_dst)
            {
                if (is_ndp_filter_enabled() && !is_my_ip6(&dst_ip6))
                {
                    inc_pkt_stats(stats, XDP_REASON_DROP_L3_NOT_MY_IP);
                    return XDP_DROP;
                }
            }
        }
#endif
    }
#endif

    // Derive L4 from the packet base on both IP paths. The verifier can track
    // this pointer even after it loses the relationship between family and protocol.
    if (unlikely(l4_offset > sizeof(struct ethhdr) + 60)) // Maximum IPv4 header length.
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_L3_MALFORMED);
        return XDP_DROP;
    }
    void *l4_hdr = data + l4_offset;

    // Keep the null checks on the parsed pointers themselves. Clang can otherwise
    // replace them with EtherType tests that the verifier cannot relate to a
    // packet pointer after the IPv4 and IPv6 paths join.
    barrier_var(iph);
#ifdef ENABLE_IPV6
    barrier_var(iph6);
#endif

    // Retrieve coarse nanoseconds since system boot as timestamp.
    u64 now = bpf_ktime_get_coarse_ns();

    // Check block map.
    // =========================================================================
    // Stage 2: Block Map & IP Range Drop (Checked BEFORE L4 Protocol Filter!)
    // Placed before protocol filtering so banned IPs cannot bypass the block
    // map by sending GRE, IPIP, SCTP, IGMP, or IPv6 extension-header packets.
    // =========================================================================
    u64 *blocked = NULL;

    if (iph)
    {
        blocked = bpf_map_lookup_elem(&map_block, &iph->saddr);
    }
#ifdef ENABLE_IPV6
    else
    {
        blocked = bpf_map_lookup_elem(&map_block6, &src_ip6);
    }
#endif

    if (blocked != NULL)
    {
        if (*blocked > 0 && now > *blocked)
        {
            // Remove element from map.
            if (iph)
            {
                bpf_map_delete_elem(&map_block, &iph->saddr);
            }
#ifdef ENABLE_IPV6
            else
            {
                bpf_map_delete_elem(&map_block6, &src_ip6);
            }
#endif
        }
        else
        {
#ifdef DO_STATS_ON_BLOCK_MAP
            // Increase blocked stats entry.
            inc_pkt_stats(stats, XDP_REASON_DROP_BLOCK_MAP);
#endif

            // They're still blocked. Drop the packet.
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

    // =========================================================================
    // Stage 3: Pure L3 Protocol Whitelist (TCP / UDP / ICMP / ICMPv6 only)
    // =========================================================================
    if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP &&
        protocol != IPPROTO_ICMP && protocol != IPPROTO_ICMPV6)
    {
        // // Drop known invalid/scan/flood L3 protocols on a public VPS:
        // //   - IPv4 protocol 0 (zero-init flood), 2 (IGMP), 88 (EIGRP), 89 (OSPF),
        // //     103 (PIM), 112 (VRRP), 144..255 (IANA unassigned/experimental/reserved)
        // //   - IPv6 nexthdr 0 (Hop-by-Hop DoS), 43 (Routing Header), 144..255
        // if ((iph && (iph->protocol == 0 || iph->protocol == 2 ||
        //                 iph->protocol == 88 || iph->protocol == 89 ||
        //                 iph->protocol == 103 || iph->protocol == 112 ||
        //                 iph->protocol >= 144)) ||
        //     (iph6 && (iph6->nexthdr == 0 || iph6->nexthdr == 43 ||
        //                 iph6->nexthdr >= 144)))
        // {
        //     inc_pkt_stats(stats, STATS_TYPE_DROPPED);
        //     return XDP_DROP;
        // }
        // inc_pkt_stats(stats, STATS_TYPE_PASSED);
        // return XDP_PASS;
        inc_pkt_stats(stats, XDP_REASON_DROP_L3_PROTO);
        return XDP_DROP;
    }

    // =========================================================================
    // Stage 4: ICMPv4 & ICMPv6 / NDP Pre-Filters
    // Note: Stage 1 already dropped all multi-part fragmented ICMP/ICMPv6 packets,
    // so every ICMP/ICMPv6 packet reaching Stage 4 is guaranteed unfragmented!
    // =========================================================================
#ifdef ENABLE_ARP_FILTER
    // IPv4 ICMP pre-filter:
    // Note: dst_ip ownership (map_my_ip), bogon saddr, and LAND attack were ALREADY
    // verified in Stage 1 above, so no duplicate map_my_ip lookup is needed here!
    if (iph && protocol == IPPROTO_ICMP)
    {
        u8 d_msb = *((u8 *)&iph->daddr);

        // Fallback multicast/broadcast destination drop (Smurf amplification, RFC 2644)
        // in case map_arp_enabled (my_ips) is not configured in xdpfw.conf.
        if (unlikely((d_msb >= 0xE0 && d_msb <= 0xEF) || iph->daddr == 0xFFFFFFFF))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_ICMP4_INVALID);
            return XDP_DROP;
        }

        struct icmphdr *icmph_j = l4_hdr;

        if (unlikely((void *)icmph_j + sizeof(struct icmphdr) > data_end))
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
        // Drops Timestamp (13/14), Info (15/16), Address Mask (17/18), Redirect (5), Source Quench (4)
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

            if (unlikely((void *)icmph_j + 36 > data_end ||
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
        if (unlikely(icmp_global_rl_check(now) > ICMP_GLOBAL_MAX_PPS))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_ICMP_GLOBAL_RL);
            return XDP_DROP;
        }
#endif
#ifdef ENABLE_ICMP_IP_RL
        is_non_ndp_icmp = 1;
#endif
    }
#endif

#ifdef ENABLE_NDP_FILTER
    // IPv6 ICMPv6 & NDP pre-filter:
    // Because Stage 1 skipped IPPROTO_ICMPV6, we validate NDP target (Case A)
    // and non-NDP outer dst_ip6 (Case B) against map_my_ip6 here.
    if (iph6 && protocol == IPPROTO_ICMPV6)
    {
        struct icmp6hdr *icmp6_hdr = l4_hdr;

        if (unlikely((void *)icmp6_hdr + sizeof(struct icmp6hdr) > data_end))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_ICMP6_INVALID);
            return XDP_DROP;
        }

        u8 type = icmp6_hdr->icmp6_type;
        u8 code = icmp6_hdr->icmp6_code;

        // ---- Case A: On-link NDP (134 RA, 135 NS, 136 NA) ----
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
                if (unlikely(s0 != 0xfe || (s1 & 0xc0) != 0x80))
                {
                    inc_pkt_stats(stats, XDP_REASON_DROP_NDP_INVALID);
                    return XDP_DROP;
                }
            }
            else
            {
                if (unlikely((void *)icmp6_hdr + 24 > data_end))
                {
                    inc_pkt_stats(stats, XDP_REASON_DROP_NDP_INVALID);
                    return XDP_DROP;
                }

                // my_ip6 must contains fe80:
                if (type == 135 && is_ndp_filter_enabled())
                {
                    if (!is_my_ip6((u8 *)icmp6_hdr + 8))
                    {
                        inc_pkt_stats(stats, XDP_REASON_DROP_NDP_INVALID);
                        return XDP_DROP;
                    }
                }
            }
        }
        // ---- Case B: Non-NDP ICMPv6 (Errors 1..4 & Echo 128/129) ----
        else
        {
            int valid_icmp6 =
                ((type == 128 || type == 129 || type == 2) && code == 0) ||
                (type == 1 && code <= 6) ||
                (type == 3 && code <= 1) ||
                (type == 4 && code <= 2);

            if (unlikely(!valid_icmp6 || src_ip6 == 0 ||
                            iph6->daddr.in6_u.u6_addr8[0] == 0xff))
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_ICMP6_INVALID);
                return XDP_DROP;
            }

            // my_ip6 must contains fe80:
            // u8 d0 = iph6->daddr.in6_u.u6_addr8[0];
            // u8 d1 = iph6->daddr.in6_u.u6_addr8[1];
            // if (!(d0 == 0xfe && (d1 & 0xc0) == 0x80))
            {
                if (is_ndp_filter_enabled() && !is_my_ip6(&dst_ip6))
                {
                    inc_pkt_stats(stats, XDP_REASON_DROP_L3_NOT_MY_IP);
                    return XDP_DROP;
                }
            }

            // RFC 4443 §2.4(c): ICMPv6 Error (Type 1..4) must carry >= 48B
            // (8B icmp6hdr + 40B inner ipv6hdr), and inner saddr must match dst_ip6.
            if (type <= 4)
            {
                struct ipv6hdr *inner_iph6 = (struct ipv6hdr *)(icmp6_hdr + 1);

                if (unlikely((void *)icmp6_hdr + 48 > data_end ||
                                inner_iph6->version != 6 ||
                                (__builtin_memcmp(&inner_iph6->saddr, &dst_ip6, sizeof(dst_ip6)) != 0)))
                {
                    inc_pkt_stats(stats, XDP_REASON_DROP_ICMP6_INVALID);
                    return XDP_DROP;
                }
            }

            // Global rate-limit non-NDP ICMPv6 (Case A NDP 134/135/136 is intentionally exempt).
            // Per-IP ICMP rate limiting runs after Stage 7 so explicit src_ip6 whitelists are exempt.
#ifdef ENABLE_ICMP_GLOBAL_RL
            if (unlikely(icmp_global_rl_check(now) > ICMP_GLOBAL_MAX_PPS))
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_ICMP_GLOBAL_RL);
                return XDP_DROP;
            }
#endif
#ifdef ENABLE_ICMP_IP_RL
            is_non_ndp_icmp = 1;
#endif
        }
    }
#endif

    // =========================================================================
    // Stage 5: TCP Stateless Pre-Filter
    // Note: Stage 1 already dropped all multi-part fragmented TCP packets,
    // so every TCP packet reaching Stage 5 is guaranteed unfragmented!
    // =========================================================================
#ifdef ENABLE_TCP_JUNK_FILTER
    if (protocol == IPPROTO_TCP)
    {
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
            junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_PORT0);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_PORT0);
            return XDP_DROP;
        }

        // ---- Step 0b: Junk destination ports ----
        // 端口表定义于 common/config.h；若未通过 ENABLE_OUTBOUND_BYPASS 限定 ip_local_port_range，注意使用 ip_local_reserved_ports 避开高端口
        // 编译期已通过 _Static_assert 保证 HOT_TCP_PORTS 与 OUTBOUND_PORT_MIN..MAX 均不与 TCP_JUNK_PORTS 重叠，直接短路避免子函数调用。
        if (unlikely(!IS_HOT_TCP_PORT(dport) && !IS_OUTBOUND_PORT(dport) && sport != 53 && is_tcp_junk_port(dport)))
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_JUNK_PORT);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_JUNK_PORT);
            return XDP_DROP;
        }

        // ---- Step 0c: Multicast/broadcast destination (invalid for TCP) ----
        int junk_dst = 0;
        if (iph)
        {
            u8 msb = *((u8 *)&iph->daddr);
            junk_dst = (msb >= 0xE0 && msb <= 0xEF) || (iph->daddr == 0xFFFFFFFF);
        }
#ifdef ENABLE_IPV6
        else if (iph6)
        {
            junk_dst = (iph6->daddr.in6_u.u6_addr8[0] == 0xff);
        }
#endif
        if (junk_dst)
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_MCAST_DST);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_MCAST_DST);
            return XDP_DROP;
        }

        // ---- Step 1: Illegal SYN flag combos & SYN+ACK reflection to privileged ports ----
        if (tcph_j->syn && (tcph_j->fin || tcph_j->rst || tcph_j->urg))
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_SYN_COMBO);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_SYN_COMBO);
            return XDP_DROP;
        }

        // SYN+ACK reflection to privileged ports: drop ONLY (do not ban innocent reflector IPs).
        if (tcph_j->syn && tcph_j->ack && dport < 1024 && dport != 53)
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_SYNACK_REF);
            return XDP_DROP;
        }

        // ---- Step 2: Illegal pure SYN (doff < 6, window == 0, spoofed sport, or non-TFO data) ----
        // (fin/rst/urg are already guaranteed 0 here because Step 1 ran first.)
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
                junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_BAD_SYN);
#endif
                inc_pkt_stats(stats, XDP_REASON_DROP_TCP_BAD_SYN);
                return XDP_DROP;
            }

            u16 tcp_payload = l4_len - (u16)(tcph_j->doff * 4);
            if (unlikely(tcp_payload > 0 && !tcp_has_tfo_cookie(tcph_j, data_end)))
            {
                // RFC 7413 §4.1 & §4.2.2: Pure SYN with payload must carry a syntactically valid
                // TFO Cookie option (frame integrity/MTU bound is already enforced by Stage 1
                // buff_len + NIC MTU, so both 1500B and Jumbo-Frame TFO work without magic caps).
                // Drop ONLY this packet without source-IP ban to preserve plain-SYN fallback.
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
            is_pure_syn = 1;
            syn_sport = sport;
            syn_dport = dport;
#endif
        }

        // ---- Step 3: NULL scan (all 6 flags clear) ----
        if (!tcph_j->syn && !tcph_j->ack && !tcph_j->fin &&
            !tcph_j->rst && !tcph_j->psh && !tcph_j->urg)
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_NULL_SCAN);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_NULL_SCAN);
            return XDP_DROP;
        }

        // ---- Step 4: Stealth scan (FIN/PSH/URG without SYN or ACK) ----
        if (!tcph_j->syn && !tcph_j->ack && !tcph_j->rst &&
            (tcph_j->fin || tcph_j->psh || tcph_j->urg))
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_STEALTH);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_STEALTH);
            return XDP_DROP;
        }

        // ---- Step 5a: RST combined with FIN/PSH/URG, or URG=1 with urg_ptr==0 ----
        // if ((tcph_j->rst && (tcph_j->fin || tcph_j->psh || tcph_j->urg)) ||
        if ((tcph_j->rst && (tcph_j->fin || tcph_j->urg)) ||
            (tcph_j->fin && tcph_j->urg) ||
            (tcph_j->urg && tcph_j->urg_ptr == 0))
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_BAD_FLAGS);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_BAD_FLAGS);
            return XDP_DROP;
        }

        // ---- Step 5b: Illegal CWR on handshake packets (RFC 3168 §6.1.1) ----
        // if (tcph_j->syn && tcph_j->cwr && (tcph_j->ack || !tcph_j->ece))
        if (tcph_j->syn && tcph_j->cwr && (!tcph_j->ack && !tcph_j->ece))
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_TCP, sport, dport, XDP_REASON_DROP_TCP_BAD_CWR);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_BAD_CWR);
            return XDP_DROP;
        }
    }
#endif

    // =========================================================================
    // Stage 6: UDP Stateless Pre-Filter (Covers Both First & Non-First Fragments!)
    // =========================================================================
#ifdef ENABLE_UDP_JUNK_FILTER
    if (protocol == IPPROTO_UDP)
    {
        // ---- L3-level UDP checks (apply to ALL fragments, including is_nonfirst_frag == 1) ----
        // 1. RFC 7126: Drop UDP packets carrying IPv4 Options (ihl > 5).
        if (unlikely(iph && iph->ihl != 5))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_UDP_MALFORMED);
            return XDP_DROP;
        }

        // 2. Multicast/broadcast destination check (with loopback exemption).
        int junk_dst = 0;
        if (iph)
        {
            // 224.0.0.0/4 multicast: MSB byte in [0xE0, 0xEF].
            // 255.255.255.255 limited broadcast: all-ones (same in any byte order).
            u8 msb = *((u8 *)&iph->daddr);
            junk_dst = (msb >= 0xE0 && msb <= 0xEF) || (iph->daddr == 0xFFFFFFFF);
        }
#ifdef ENABLE_IPV6
        else if (iph6)
        {
            junk_dst = (iph6->daddr.in6_u.u6_addr8[0] == 0xff);
        }
#endif
        if (junk_dst)
        {
#if defined(ENABLE_ARP_FILTER) || defined(ENABLE_NDP_FILTER)
            int is_loopback = 0;

#ifdef ENABLE_ARP_FILTER
            if (iph)
            {
                is_loopback = is_my_ip4(iph->saddr);
            }
#endif
#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
            if (iph6)
            {
                is_loopback = is_my_ip6(&src_ip6);
            }
#endif
            if (!is_loopback)
            {
#if JUNK_FILTER_BLOCK_TIME > 0
                junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_UDP, 0, 0, XDP_REASON_DROP_UDP_MCAST_DST);
#endif
                inc_pkt_stats(stats, XDP_REASON_DROP_UDP_MCAST_DST);
                return XDP_DROP;
            }
#else
            inc_pkt_stats(stats, XDP_REASON_DROP_UDP_MCAST_DST);
            return XDP_DROP;
#endif
        }

        // ---- L4-level UDP header checks (for unfragmented & first fragments) ----
        if (!is_nonfirst_frag)
        {
            struct udphdr *udph_j = l4_hdr;

            // RFC 7112 / Guard Clause: first/unfragmented UDP packet must contain full 8B UDP header.
            if (unlikely((void *)udph_j + sizeof(struct udphdr) > data_end))
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_UDP_MALFORMED);
                return XDP_DROP;
            }

            // ---- Step A: UDP length field sanity (Both sides of is_frag_pkt closed!) ----
            //   - Unfragmented (!is_frag_pkt): udp_len must not exceed l4_len.
            //   - First fragment (is_frag_pkt, MF=1): total udp_len MUST exceed first
            //     fragment's l4_len (otherwise MF=1 is a lie / fake fragmentation attack!).
            u16 udp_len = ntohs(udph_j->len);
            // 1. udp_len 必须 >= 8；
            // 2. 非分片包 udp_len 不能超过 IP 头声明的 l4_len；首片包 udp_len 必须大于首片 l4_len。
            // （Stage 1 已通过 bpf_xdp_get_buff_len 校验全帧含分页真实长度，兼容非线性分页/GRO。）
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
                junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_UDP, sport, dport, XDP_REASON_DROP_UDP_PORT0);
#endif
                inc_pkt_stats(stats, XDP_REASON_DROP_UDP_PORT0);
                return XDP_DROP;
            }

            // ---- Step C: UDP checksum mandatory on IPv6 (RFC 8200 §8.1) ----
            if (iph6 && udph_j->check == 0)
            {
#if JUNK_FILTER_BLOCK_TIME > 0
                junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_UDP, sport, dport, XDP_REASON_DROP_UDP_V6_ZCSUM);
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
                (sport == 53 && dport < 1024 && dport != 53) || // DNS amp to non-DNS privileged ports
                // (sport == 53 && dport < 1024) ||      // DNS amplification to non-ephemeral port
                0);

            if (amp_sport)
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_UDP_AMP_SPORT);
                return XDP_DROP;
            }

            // ---- Step E: Junk destination ports (dport) ----
            // 端口表定义于 common/config.h；若未通过 ENABLE_OUTBOUND_BYPASS 限定 ip_local_port_range，注意使用 ip_local_reserved_ports 避开高端口
            // 编译期已通过 _Static_assert 保证 HOT_UDP_PORTS 与 OUTBOUND_PORT_MIN..MAX 均不与 UDP_JUNK_PORTS 重叠，直接短路避免子函数调用。
            if (unlikely(!IS_HOT_UDP_PORT(dport) && !IS_OUTBOUND_PORT(dport) && sport != 53 && is_udp_junk_port(dport)))
            {
#if JUNK_FILTER_BLOCK_TIME > 0
                junk_block_src(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_UDP, sport, dport, XDP_REASON_DROP_UDP_JUNK_PORT);
#endif
                inc_pkt_stats(stats, XDP_REASON_DROP_UDP_JUNK_PORT);
                return XDP_DROP;
            }
        }
    }
#endif

#ifdef ENABLE_FILTERS
    // use XDP_DROP before
    // // Block lists apply to all IP protocols; dynamic filters parse only these.
    // if ((iph && iph->protocol != IPPROTO_UDP && iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_ICMP) || (iph6 && iph6->nexthdr != IPPROTO_UDP && iph6->nexthdr != IPPROTO_TCP && iph6->nexthdr != IPPROTO_ICMPV6))
    // {
    //     inc_pkt_stats(stats, STATS_TYPE_PASSED);
    //     return XDP_PASS;
    // }

    // Retrieve total packet length (including paged xdp_frags, clamped to u16).
    u16 pkt_len = (buff_len > 65535) ? 65535 : (u16)buff_len;

    // Parse layer-4 headers and determine source port and protocol.
    struct tcphdr *tcph = NULL;
    struct udphdr *udph = NULL;
    struct icmphdr *icmph = NULL;

    struct icmp6hdr *icmp6h = NULL;

    u16 src_port = 0;
    u16 dst_port = 0;
#if defined(ENABLE_ALLOW_CACHE) || defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD)
    int has_l4_ports = 0;
#endif

    // Non-first UDP fragments have no transport header. IP rules still run.
    if (!is_nonfirst_frag)
    {
        switch (protocol)
        {
            case IPPROTO_TCP:
                tcph = l4_hdr;
                if (unlikely((void *)(tcph + 1) > data_end ||
                             tcph->doff < 5 ||
                             (void *)tcph + (tcph->doff * 4) > data_end))
                {
                    inc_pkt_stats(stats, XDP_REASON_DROP_TCP_MALFORMED);
                    return XDP_DROP;
                }

                src_port = tcph->source;
                dst_port = tcph->dest;
#if defined(ENABLE_ALLOW_CACHE) || defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD)
                has_l4_ports = 1;
#endif
#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_ALLOW_CACHE) || defined(ENABLE_TCP_INBOUND_SOCK_CHECK)
                is_pure_syn = (tcph->syn && !tcph->ack);
#endif
                break;

            case IPPROTO_UDP:
                udph = l4_hdr;
                if (unlikely((void *)(udph + 1) > data_end))
                {
                    inc_pkt_stats(stats, XDP_REASON_DROP_UDP_MALFORMED);
                    return XDP_DROP;
                }

                src_port = udph->source;
                dst_port = udph->dest;
#if defined(ENABLE_ALLOW_CACHE) || defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD)
                has_l4_ports = 1;
#endif
                break;

            case IPPROTO_ICMP:
                icmph = l4_hdr;
                if (unlikely((void *)(icmph + 1) > data_end))
                {
                    inc_pkt_stats(stats, XDP_REASON_DROP_ICMP4_INVALID);
                    return XDP_DROP;
                }
                break;

#ifdef ENABLE_IPV6
            case IPPROTO_ICMPV6:
                icmp6h = l4_hdr;
                if (unlikely((void *)(icmp6h + 1) > data_end))
                {
                    inc_pkt_stats(stats, XDP_REASON_DROP_ICMP6_INVALID);
                    return XDP_DROP;
                }
                break;
#endif
        }
    }

#if defined(ENABLE_ALLOW_CACHE) || defined(ENABLE_OUTBOUND_BYPASS)
    // Outbound socket lookup and allow cache use these nullable pointers directly, including after helpers.
    barrier_var(tcph);
    barrier_var(udph);
#endif

#ifdef ENABLE_OUTBOUND_BYPASS
    // Deliberately placed ahead of inbound PPS/BPS accounting so return traffic of locally
    // initiated sockets skips rate-limit map atomics and never pollutes inbound counters.
    // Unconnected ephemeral UDP sockets (OUTBOUND_MATCH_UDP_UNCONN) do NOT early-bypass here:
    // they fall through to inbound rate accounting and are allowed below only while within
    // dedicated OUTBOUND_UDP_UNCONN_* thresholds (and without granting a map_allow_ip shield).
    // Non-matching packets targeting OUTBOUND_PORT_MIN..MAX still fall through to rate-limiting
    // and dynamic filters (and Stage 2 map_block still takes precedence over outbound bypass).
    int outbound_match = is_local_outbound_flow(ctx, iph, iph6, &src_ip6, &dst_ip6, tcph, udph);
    if (outbound_match && outbound_match != OUTBOUND_MATCH_UDP_UNCONN)
    {
#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
        outbound_allow_ip_touch(iph, iph6, &src_ip6, now);
#endif
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        if (should_log_outbound_flow(outbound_match, iph, iph6, &src_ip6, &dst_ip6,
                                     src_port, dst_port, protocol, now))
        {
            // Outbound bypass is not rate-accounted; rate fields are intentionally 0.
            log_filter_msg(iph, iph6, src_port, dst_port, protocol, now,
                           0, 0, 0, 0, pkt_len, OUTBOUND_BYPASS_LOG_ID, 0);
        }
#endif
        inc_pkt_stats(stats, XDP_REASON_ALLOW_OUTBOUND);
        return XDP_PASS;
    }
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
    // Enforce the per-local-port total cap BEFORE inbound IP/flow LRU updates so a
    // spoofed-source flood targeting an open unconnected UDP port is dropped directly
    // without churning map_ip_stats/map_flow_stats/map_block or failing open without Stage 7 rules.
    if (outbound_match == OUTBOUND_MATCH_UDP_UNCONN)
    {
        u64 port_pps = 0;
        u64 port_bps = 0;
        update_outbound_udp_port_stats(&port_pps, &port_bps, ntohs(dst_port), pkt_len, now);
        if ((OUTBOUND_UDP_UNCONN_PORT_MAX_PPS > 0 && port_pps > OUTBOUND_UDP_UNCONN_PORT_MAX_PPS) ||
            (OUTBOUND_UDP_UNCONN_PORT_MAX_BPS > 0 && port_bps > OUTBOUND_UDP_UNCONN_PORT_MAX_BPS))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_UDP_UNCONN_RL);
            return XDP_DROP;
        }
    }
#endif
#endif

    // Update client stats (PPS/BPS) for external inbound traffic only.
    u64 ip_pps = 0;
    u64 ip_bps = 0;

    u64 flow_pps = 0;
    u64 flow_bps = 0;

#if defined(ENABLE_RL_IP) || defined(ENABLE_RL_FLOW)
    if (iph)
    {
#ifdef ENABLE_RL_IP
        update_ip_stats(&ip_pps, &ip_bps, iph->saddr, pkt_len, now);
#endif

#ifdef ENABLE_RL_FLOW
        update_flow_stats(&flow_pps, &flow_bps, iph->saddr, src_port, dst_port, protocol, pkt_len, now);
#endif
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
#ifdef ENABLE_RL_IP
        update_ip6_stats(&ip_pps, &ip_bps, &src_ip6, pkt_len, now);
#endif

#ifdef ENABLE_RL_FLOW
        update_flow6_stats(&flow_pps, &flow_bps, &src_ip6, src_port, dst_port, protocol, pkt_len, now);
#endif
    }
#endif
#endif

#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    // Bounded pass for unconnected local ephemeral UDP sockets (BPF_TCP_CLOSE):
    // drops directly on dedicated per-flow/per-IP excess (fail-closed even without a Stage 7
    // catch-all DROP rule, and avoids shielded log amplification), and never grants map_allow_ip.
    if (outbound_match == OUTBOUND_MATCH_UDP_UNCONN)
    {
        int unconn_over_rate = 0;

#if defined(ENABLE_RL_FLOW) && (OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS > 0 || OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS > 0)
        if ((OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS > 0 && flow_pps > OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS) ||
            (OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS > 0 && flow_bps > OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS))
        {
            unconn_over_rate = 1;
        }
#endif
#if defined(ENABLE_RL_IP) && (OUTBOUND_UDP_UNCONN_MAX_IP_PPS > 0 || OUTBOUND_UDP_UNCONN_MAX_IP_BPS > 0)
        if ((OUTBOUND_UDP_UNCONN_MAX_IP_PPS > 0 && ip_pps > OUTBOUND_UDP_UNCONN_MAX_IP_PPS) ||
            (OUTBOUND_UDP_UNCONN_MAX_IP_BPS > 0 && ip_bps > OUTBOUND_UDP_UNCONN_MAX_IP_BPS))
        {
            unconn_over_rate = 1;
        }
#endif

        if (unlikely(unconn_over_rate))
        {
            // Block single-IP abusers into map_block (honoring map_allow_ip shield and private/own
            // IP checks) so Stage 2 silences them before they can saturate the shared per-port bucket.
#if OUTBOUND_UDP_UNCONN_BLOCK_TIME > 0
            block_src_with_log(iph, iph6, &src_ip6, &dst_ip6, now, IPPROTO_UDP,
                               ntohs(src_port), ntohs(dst_port), ip_pps,
                               OUTBOUND_UDP_UNCONN_BLOCK_TIME, XDP_REASON_DROP_UDP_UNCONN_RL);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_UDP_UNCONN_RL);
            return XDP_DROP;
        }

#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        if (should_log_outbound_flow(outbound_match, iph, iph6, &src_ip6, &dst_ip6,
                                     src_port, dst_port, protocol, now))
        {
            log_filter_msg(iph, iph6, src_port, dst_port, protocol, now,
                           ip_pps, ip_bps, flow_pps, flow_bps, pkt_len,
                           OUTBOUND_BYPASS_LOG_ID, FILTER_LOG_FLAG_OUTBOUND_UNCONN);
        }
#endif
        inc_pkt_stats(stats, XDP_REASON_ALLOW_OUTBOUND);
        return XDP_PASS;
    }
#endif

#ifdef ENABLE_ALLOW_CACHE
    int allow_over_rate = 0;

#ifdef ENABLE_RL_FLOW
    if ((ALLOW_CACHE_MAX_FLOW_PPS > 0 && flow_pps > ALLOW_CACHE_MAX_FLOW_PPS) ||
        (ALLOW_CACHE_MAX_FLOW_BPS > 0 && flow_bps > ALLOW_CACHE_MAX_FLOW_BPS))
    {
        allow_over_rate = 1;
    }
#endif
#ifdef ENABLE_RL_IP
    if ((ALLOW_CACHE_MAX_IP_PPS > 0 && ip_pps > ALLOW_CACHE_MAX_IP_PPS) ||
        (ALLOW_CACHE_MAX_IP_BPS > 0 && ip_bps > ALLOW_CACHE_MAX_IP_BPS))
    {
        allow_over_rate = 1;
    }
#endif

    // Check allow cache — skip filter loop if this flow was recently allowed.
    // Never match pure TCP SYN (uncompleted 3-way handshake) against allow_cache so a single
    // IP cannot replay a cached 5-tuple SYN to bypass Stage 7 per-IP SYN rate limiting.
    // Use scalar has_l4_ports instead of (tcph || udph) so Clang never emits a
    // forbidden bitwise OR on packet pointer registers.
    if (has_l4_ports && !is_pure_syn)
    {
        u64 ports_proto = ((u64)protocol << 32) | ((u64)dst_port << 16) | (u64)src_port;
        int cache_hit = 0;

        if (iph)
        {
            cache_hit = allow_cache_check4(iph->saddr, iph->daddr, ports_proto, now, allow_over_rate);
        }
#ifdef ENABLE_IPV6
        else if (iph6)
        {
            cache_hit = allow_cache_check6(&src_ip6, &dst_ip6, ports_proto, now, allow_over_rate);
        }
#endif

        if (cache_hit)
        {
            inc_pkt_stats(stats, XDP_REASON_ALLOW_CACHE);
            return XDP_PASS;
        }
    }
#endif

    // Create rule context.
    rule_ctx_t rule = {0};
    rule.flow_pps = flow_pps;
    rule.flow_bps = flow_bps;
    rule.ip_pps = ip_pps;
    rule.ip_bps = ip_bps;
    rule.pkt_len = pkt_len;

    rule.iph = iph;

    rule.tcph = tcph;
    rule.udph = udph;
    rule.icmph = icmph;

    rule.iph6 = iph6;
    rule.icmph6 = icmp6h;

#ifdef USE_BPF_FOR
    int i;
    bpf_for(i, 0, MAX_FILTERS)
    {
        if (process_rule((u32)i, &rule))
        {
            break;
        }
    }
#elif defined(USE_NEW_LOOP)
    bpf_loop(MAX_FILTERS, process_rule, &rule, 0);
#else
#pragma unroll 30
    for (int i = 0; i < MAX_FILTERS; i++)
    {
        if (process_rule(i, &rule))
        {
            break;
        }
    }
#endif

    if (rule.matched)
    {
        goto matched;
    }
#endif

#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_ICMP_IP_RL)
    if (check_per_ip_syn_icmp_rl(stats, iph, iph6, &src_ip6, &dst_ip6, now, protocol,
#ifdef ENABLE_TCP_SYN_IP_RL
                                 is_pure_syn, syn_sport, syn_dport,
#else
                                 0, 0, 0,
#endif
#ifdef ENABLE_ICMP_IP_RL
                                 is_non_ndp_icmp
#else
                                 0
#endif
                                 ))
    {
        return XDP_DROP;
    }
#endif

#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
    if (tcph && !is_pure_syn && !IS_OUTBOUND_PORT(ntohs(dst_port)) &&
        is_orphan_inbound_tcp(ctx, iph, iph6, l4_offset))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_TCP_NO_SOCK);
        return XDP_DROP;
    }
#endif

    inc_pkt_stats(stats, XDP_REASON_PASS_DEFAULT);

    return XDP_PASS;

#ifdef ENABLE_FILTERS
matched:
    if (rule.action == 0)
    {
        int shielded = 0;

        // Before dropping, update the block map.
        if (rule.block_time > 0)
        {
#if defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD) || defined(ENABLE_ALLOW_CACHE)
            // Outbound ephemeral ports (OUTBOUND_PORT_MIN..MAX) have no local listening service,
            // and non-first UDP fragments carry no L4 header. If the source IP is within its
            // map_allow_ip shield window and within the allow-cache rate guard, drop the
            // stray/post-close packet without banning the peer; if over-rate, revoke the shield
            // and fall through to normal blocking.
            if ((has_l4_ports && IS_OUTBOUND_PORT(ntohs(dst_port))) || is_nonfirst_frag)
            {
#ifdef ENABLE_ALLOW_CACHE
                if (allow_over_rate)
                {
                    if (iph)
                    {
                        bpf_map_delete_elem(&map_allow_ip, &iph->saddr);
                    }
#ifdef ENABLE_IPV6
                    else if (iph6)
                    {
                        bpf_map_delete_elem(&map_allow_ip6, &src_ip6);
                    }
#endif
                }
                else
#endif
                if (iph)
                {
                    u64 *allow_exp = bpf_map_lookup_elem(&map_allow_ip, &iph->saddr);
                    shielded = (allow_exp && *allow_exp > now);
                }
#ifdef ENABLE_IPV6
                else if (iph6)
                {
                    u64 *allow_exp6 = bpf_map_lookup_elem(&map_allow_ip6, &src_ip6);
                    shielded = (allow_exp6 && *allow_exp6 > now);
                }
#endif
            }
#endif
            if (!shielded)
            {
                u64 new_time = now + (rule.block_time * NANO_TO_SEC);

                if (iph)
                {
                    bpf_map_update_elem(&map_block, &iph->saddr, &new_time, BPF_ANY);
                }
#ifdef ENABLE_IPV6
                else if (iph6)
                {
                    bpf_map_update_elem(&map_block6, &src_ip6, &new_time, BPF_ANY);
                }
#endif
            }
        }

#ifdef ENABLE_FILTER_LOGGING
        if (rule.log > 0)
        {
            int should_log = 1;
            if (shielded)
            {
                // Throttle shielded drop logs per (src_ip, dst_ip, 0, 0, protocol) via map_outbound_log
                // so a shielded peer scanning ports or varying src_port uses at most 1 slot and never
                // collides with real outbound 5-tuple or unconnected-UDP local-endpoint keys.
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
                should_log = outbound_log_cache_check(iph, iph6, &src_ip6, &dst_ip6,
                                                      0, 0, protocol, now);
#else
                should_log = 0;
#endif
            }
            if (should_log)
            {
                log_filter_msg(iph, iph6, src_port, dst_port, protocol, now,
                               ip_pps, ip_bps, flow_pps, flow_bps, pkt_len,
                               (int)rule.matched_id,
                               shielded ? FILTER_LOG_FLAG_BLOCK_SHIELDED : 0);
            }
        }
#endif

        inc_pkt_stats(stats, XDP_REASON_DROP_FILTER);

        return XDP_DROP;
    }
    else
    {
        // Per-IP pure-SYN and ICMP rate limits apply to public allow rules (no explicit src_ip/src_ip6),
        // while explicit source-IP whitelist rules bypass them so trusted peers are never blocked.
#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_ICMP_IP_RL)
        if (!rule.has_src_ip &&
            check_per_ip_syn_icmp_rl(stats, iph, iph6, &src_ip6, &dst_ip6, now, protocol,
#ifdef ENABLE_TCP_SYN_IP_RL
                                     is_pure_syn, syn_sport, syn_dport,
#else
                                     0, 0, 0,
#endif
#ifdef ENABLE_ICMP_IP_RL
                                     is_non_ndp_icmp
#else
                                     0
#endif
                                     ))
        {
            return XDP_DROP;
        }
#endif

#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
        // Drop orphan non-SYN TCP packets targeting a local LISTEN socket (no matching 4-tuple
        // socket and invalid SYN cookie) before logging, allow_cache insertion, or kernel pass.
        if (tcph && !is_pure_syn && !IS_OUTBOUND_PORT(ntohs(dst_port)) &&
            is_orphan_inbound_tcp(ctx, iph, iph6, l4_offset))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_NO_SOCK);
            return XDP_DROP;
        }
#endif

#ifdef ENABLE_FILTER_LOGGING
        if (rule.log > 0)
        {
            log_filter_msg(iph, iph6, src_port, dst_port, protocol, now,
                           ip_pps, ip_bps, flow_pps, flow_bps, pkt_len,
                           (int)rule.matched_id, 0);
        }
#endif
#ifdef ENABLE_ALLOW_CACHE
        // Cache this flow (5-tuple) to skip filter loop on future packets.
        // Never insert on pure TCP SYN: require at least a non-SYN packet (e.g. handshake ACK)
        // so unverified/spoofed SYNs cannot populate map_allow or mint a map_allow_ip shield.
        if (rule.allow_time > 0 && has_l4_ports && !is_pure_syn && !allow_over_rate)
        {
            u64 expire = now + (rule.allow_time * NANO_TO_SEC);
            u64 ports_proto = ((u64)protocol << 32) | ((u64)dst_port << 16) | (u64)src_port;

            if (iph)
            {
                allow_cache_insert4(iph->saddr, iph->daddr, ports_proto, expire);
            }
#ifdef ENABLE_IPV6
            else if (iph6)
            {
                allow_cache_insert6(&src_ip6, &dst_ip6, ports_proto, expire);
            }
#endif
        }
#endif

        inc_pkt_stats(stats, XDP_REASON_ALLOW_FILTER);
    }

    return XDP_PASS;
#endif
}

char _license[] SEC("license") = "GPL";

__uint(xsk_prog_version, XDP_DISPATCHER_VERSION) SEC(XDP_METADATA_SECTION);
