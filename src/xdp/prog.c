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

#ifdef ENABLE_TCP_JUNK_FILTER
// Scan TCP options (max 40B) for the presence and RFC 7413 format of a TFO Cookie option.
// Note: Only checks syntactic presence and format (Kind/Length); cryptographic authenticity
// and expiration of the cookie are still verified by the kernel TCP stack.
// Used ONLY on pure SYN packets carrying payload (tcp_payload > 0).
static __always_inline int tcp_has_tfo_cookie(struct tcphdr *tcph, void *data_end)
{
    if (tcph->doff < 7) // Min TFO cookie option is 6B -> padded to >= 8B (doff >= 7)
    {
        return 0;
    }

    u32 opt_len = (u32)(tcph->doff - 5) * 4;
    if (opt_len > 40)
    {
        return 0;
    }

    const u8 *opt = (const u8 *)(tcph + 1);
    u32 pos = 0;
    // doff >= 7 guarantees opt_len >= 8, so last_start is in [2, 34].
    // Min RFC 7413 TFO Cookie option is 6B (legacy ExID option is 8B), so no valid
    // TFO cookie can start past (opt_len - 6); 35 iterations covers offsets 0..34.
    u32 last_start = opt_len - 6;

#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int i = 0; i < 35; i++)
    {
        if (pos > last_start)
        {
            break;
        }

        // Mask bounds pos to [0, 63] so the BPF verifier keeps a tight scalar range under -O3.
        // pos <= opt_len - 6 guarantees at least 6 bytes remain in the options area, so a single
        // p + 2 check covers both Kind (p[0]) and Length (p[1]) without ever reading payload.
        const u8 *p = opt + (pos & 0x3f);
        if ((const void *)(p + 2) > data_end)
        {
            return 0;
        }

        u8 kind = p[0];
        if (kind == 0) // EOL
        {
            break;
        }
        if (kind == 1) // NOP
        {
            pos += 1;
            continue;
        }

        u32 len = p[1];
        if (len < 2 || len > 40 || pos + len > opt_len)
        {
            return 0; // Malformed TCP option
        }

        // RFC 7413 §4.1: Kind=34 (0x22), Len=6..18 even (4..16B cookie; Len=2 is empty request, no data allowed)
        if (kind == 34 && len >= 6 && len <= 18 && !(len & 1))
        {
            return 1;
        }

        // Legacy experimental TFO (RFC 7413 Appendix): Kind=254, ExID=0xF989, Len=8..20 even
        if (kind == 254 && len >= 8 && len <= 20 && !(len & 1))
        {
            if ((const void *)(p + 4) <= data_end && p[2] == 0xF9 && p[3] == 0x89)
            {
                return 1;
            }
        }

        pos += len;
    }

    return 0;
}
#endif

struct
{
    __uint(priority, 10);
    __uint(XDP_PASS, 1);
} XDP_RUN_CONFIG(xdp_prog_main);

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
        inc_pkt_stats(stats, STATS_TYPE_DROPPED);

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
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        // Check if ARP filter is enabled (my_ips_cnt > 0).
        u32 zero = 0;
        u32 *arp_enabled = bpf_map_lookup_elem(&map_arp_enabled, &zero);

        if (arp_enabled && *arp_enabled)
        {
            // Sender IP (SPA): offset 14B; Target IP (TPA): offset 24B.
            // 1. Target IP must be one of our own IPs in map_my_ip.
            // if (!bpf_map_lookup_elem(&map_my_ip, &ar_tip))
            if (!bpf_map_lookup_elem(&map_my_ip, (u8 *)arp + 24))
            {
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }

            // 2. Anti-ARP-Spoofing: external host must never claim our own IP as Sender IP.
            // if (unlikely(bpf_map_lookup_elem(&map_my_ip, &ar_sip) != NULL))
            if (unlikely(bpf_map_lookup_elem(&map_my_ip, (u8 *)arp + 14) != NULL))
            {
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }
        }

        // Valid ARP packet — return XDP_PASS here so the L2 check below can
        // safely drop all non-IPv4 / non-IPv6 L2 junk frames.
        inc_pkt_stats(stats, STATS_TYPE_ALLOWED);
        return XDP_PASS;
    }
#else
    if (eth->h_proto == htons(ETH_P_ARP))
    {
        inc_pkt_stats(stats, STATS_TYPE_ALLOWED);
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
        inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
    u8    nexthdr6         = 0;    // Effective IPv6 L4 protocol (unwrapped if nexthdr == 44)
    void *l4_hdr6          = NULL; // Effective IPv6 L4 header pointer (+40B normal, +48B if frag_hdr)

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
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        // ---- IPv4 Fragmentation Integrity Pre-Filter ----
        // On a modern public VPS, TCP always uses PMTUD (DF=1) and ICMP never
        // legitimately fragments; only large UDP (e.g. DNSSEC) can legitimately fragment.
        // Dropping non-UDP fragments here also prevents TCP/ICMP non-first fragments
        // from bypassing protocol-specific rules in ENABLE_FILTERS (where tcph/icmph == NULL).
        if (unlikely(frag_off & 0x3FFF))
        {
            u16 offset_bytes = (frag_off & 0x1FFF) * 8;
            u16 l3_plen      = tot_len - ihl_len;
            int mf           = (frag_off & 0x2000) != 0;

            // Drop 100% illegal or non-UDP IPv4 fragments:
            //   1. Non-UDP protocol fragmented (blocks TCP Rose/Teardrop & ICMP Ping-of-Death floods);
            //   2. DF (0x4000) set simultaneously with MF or offset > 0;
            //   3. Empty fragment (l3_plen == 0);
            //   4. Non-last fragment (MF == 1) whose L3 payload length is not a multiple of 8B;
            //   5. Reassembly overflow > 65535B (offset_bytes + tot_len > 65535);
            //   6. Tiny first fragment (offset_bytes == 0 && l3_plen < 256: minimum internet
            //      reassembly MTU is 576B, so a real first fragment is never < 256B);
            //   7. Tiny/overlapping non-first fragment (offset_bytes > 0 && offset_bytes < 256).
            if (unlikely(iph->protocol != IPPROTO_UDP ||
                            (frag_off & 0x4000) ||
                            l3_plen == 0 ||
                            (mf && (l3_plen & 7)) ||
                            ((u32)offset_bytes + tot_len > 65535) ||
                            (offset_bytes == 0 && l3_plen < 256) ||
                            (offset_bytes > 0 && offset_bytes < 256)))
            {
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }

            is_nonfirst_frag = (offset_bytes > 0);
            is_frag_pkt      = 1;
        }

#ifdef ENABLE_ARP_FILTER
        // ---- Global IPv4 Destination Filter (Covers TCP / UDP / ICMP) ----
        // Drops host-bridge unknown-unicast flooded packets not addressed to our IP.
        u32 zero = 0;
        u32 *arp_enabled = bpf_map_lookup_elem(&map_arp_enabled, &zero);

        if (arp_enabled && *arp_enabled)
        {
            // u32 daddr_check;
            // __builtin_memcpy(&daddr_check, &iph->daddr, sizeof(daddr_check));

            // if (!bpf_map_lookup_elem(&map_my_ip, &daddr_check))
            if (!bpf_map_lookup_elem(&map_my_ip, &iph->daddr))
            {
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        nexthdr6 = iph6->nexthdr;
        l4_hdr6  = (void *)iph6 + sizeof(struct ipv6hdr);

        // ---- Unwrap & Validate 8-byte IPv6 Fragment Header (nexthdr == 44) ----
        // Note: Only unwraps when Fragment Header (44) is the first header.
        // Packets starting with Hop-by-Hop (0), Routing (43), or DestOpts (60)
        // intentionally fail-closed at Stage 3 (RFC 9098).
        if (unlikely(nexthdr6 == 44))
        {
            struct frag_hdr *fhdr = l4_hdr6;

            // Check (fhdr + 1) <= data_end for verifier safety, and plen > 8 so
            // `plen - 8` below cannot underflow u16 if ipv6hdr->payload_len lied.
            if (unlikely((void *)(fhdr + 1) > data_end || plen <= sizeof(struct frag_hdr)))
            {
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }

            u16 f_off        = ntohs(fhdr->frag_off);
            u16 offset_bytes = (f_off & 0xFFF8);
            u16 frag_plen    = plen - sizeof(struct frag_hdr);
            int mf6          = (f_off & 0x0001) != 0;

            // RFC 8200: Reserved fields (fhdr->reserved and bits 0x0006) MUST be 0.
            if (unlikely(fhdr->reserved != 0 || (f_off & 0x0006)))
            {
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }

            // Unwrap the 8-byte Fragment Header so downstream L4 filters inspect the inner header.
            nexthdr6 = fhdr->nexthdr;
            l4_hdr6 += sizeof(struct frag_hdr);

            // RFC 6946: If offset == 0 && M == 0 ("Atomic Fragment", e.g. from NAT64/SIIT),
            // we have already stripped the 8B frag_hdr above — keep is_frag_pkt = 0 and
            // process it as a normal unfragmented packet (zero false positives, zero bypass!).
            // For real multi-part fragments (offset_bytes > 0 || mf6), enforce fragment integrity:
            if (offset_bytes > 0 || mf6)
            {
                // 1. Only UDP may legitimately use multi-part IPv6 fragmentation (blocks TCP & ICMPv6/NDP frags);
                // 2. Non-last fragment (M == 1) payload length must be a multiple of 8B;
                // 3. Reassembly overflow > 65535B (offset_bytes + 40 + frag_plen > 65535);
                // 4. Tiny first fragment (offset_bytes == 0 && frag_plen < 256, RFC 7112);
                // 5. Tiny/overlapping non-first fragment (offset_bytes > 0 && offset_bytes < 256).
                if (unlikely(nexthdr6 != IPPROTO_UDP ||
                                (mf6 && (frag_plen & 7)) ||
                                // ((u32)offset_bytes + 40 + frag_plen > 65535) ||
                                ((u32)offset_bytes + frag_plen > 65535) ||
                                (offset_bytes == 0 && frag_plen < 256) ||
                                (offset_bytes > 0 && offset_bytes < 256)))
                {
                    inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                    return XDP_DROP;
                }

                is_nonfirst_frag = (offset_bytes > 0);
                is_frag_pkt      = 1;
            }
        }

        // Validate unwrapped inner protocol & unspecified source address (::).
        if (unlikely((src_ip6 == 0 && nexthdr6 != IPPROTO_ICMPV6) ||
                        nexthdr6 == IPPROTO_ICMP ||
                        nexthdr6 == 59))
        {
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
        if (nexthdr6 != IPPROTO_ICMPV6)
        {
            // my_ip6 must contains fe80:
            // u8 d0 = iph6->daddr.in6_u.u6_addr8[0];
            // u8 d1 = iph6->daddr.in6_u.u6_addr8[1];
            // int is_link_local_dst = (d0 == 0xfe && (d1 & 0xc0) == 0x80);
            // if (!is_link_local_dst)
            {
                u32 zero = 0;
                u32 *ndp_enabled = bpf_map_lookup_elem(&map_ndp_enabled, &zero);

                if (ndp_enabled && *ndp_enabled &&
                    !bpf_map_lookup_elem(&map_my_ip6, &dst_ip6))
                {
                    inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                    return XDP_DROP;
                }
            }
        }
#endif
    }
#endif

    // Retrieve nanoseconds since system boot as timestamp.
    u64 now = bpf_ktime_get_ns();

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
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
#endif

            // They're still blocked. Drop the packet.
            return XDP_DROP;
        }
    }

#ifdef ENABLE_IP_RANGE_DROP
    if (iph && check_ip_range_drop(iph->saddr))
    {
#ifdef DO_STATS_ON_IP_RANGE_DROP_MAP
        inc_pkt_stats(stats, STATS_TYPE_DROPPED);
#endif

        return XDP_DROP;
    }
#endif

    // =========================================================================
    // Stage 3: Pure L3 Protocol Whitelist (TCP / UDP / ICMP / ICMPv6 only)
    // =========================================================================
    if ((iph && iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP &&
            iph->protocol != IPPROTO_ICMP) ||
        (iph6 && nexthdr6 != IPPROTO_TCP && nexthdr6 != IPPROTO_UDP &&
            nexthdr6 != IPPROTO_ICMPV6))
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
        inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
    if (iph && iph->protocol == IPPROTO_ICMP)
    {
        u8 d_msb = *((u8 *)&iph->daddr);

        // Fallback multicast/broadcast destination drop (Smurf amplification, RFC 2644)
        // in case map_arp_enabled (my_ips) is not configured in xdpfw.conf.
        if (unlikely((d_msb >= 0xE0 && d_msb <= 0xEF) || iph->daddr == 0xFFFFFFFF))
        {
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        struct icmphdr *icmph_j = (void *)iph + (iph->ihl * 4);

        if (unlikely((void *)icmph_j + sizeof(struct icmphdr) > data_end))
        {
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }
        }
    }
#endif

#ifdef ENABLE_NDP_FILTER
    // IPv6 ICMPv6 & NDP pre-filter:
    // Because Stage 1 skipped IPPROTO_ICMPV6, we validate NDP target (Case A)
    // and non-NDP outer dst_ip6 (Case B) against map_my_ip6 here.
    if (iph6 && nexthdr6 == IPPROTO_ICMPV6)
    {
        struct icmp6hdr *icmp6_hdr = l4_hdr6;

        if (unlikely((void *)icmp6_hdr + sizeof(struct icmp6hdr) > data_end))
        {
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }

            if (type == 134)
            {
                u8 s0 = iph6->saddr.in6_u.u6_addr8[0];
                u8 s1 = iph6->saddr.in6_u.u6_addr8[1];
                if (unlikely(s0 != 0xfe || (s1 & 0xc0) != 0x80))
                {
                    inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                    return XDP_DROP;
                }
            }
            else
            {
                if (unlikely((void *)icmp6_hdr + 24 > data_end))
                {
                    inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                    return XDP_DROP;
                }

                u32 zero = 0;
                u32 *ndp_enabled = bpf_map_lookup_elem(&map_ndp_enabled, &zero);

                // my_ip6 must contains fe80:
                // if (ndp_enabled && *ndp_enabled)
                if (type == 135 && ndp_enabled && *ndp_enabled)
                {
                    // u128 ndp_target;
                    // __builtin_memcpy(&ndp_target, (u8 *)icmp6_hdr + 8, sizeof(ndp_target));

                    /// if (!bpf_map_lookup_elem(&map_my_ip6, &ndp_target))
                    if (!bpf_map_lookup_elem(&map_my_ip6, (u8 *)icmp6_hdr + 8))
                    {
                        inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }

            // my_ip6 must contains fe80:
            // u8 d0 = iph6->daddr.in6_u.u6_addr8[0];
            // u8 d1 = iph6->daddr.in6_u.u6_addr8[1];
            // if (!(d0 == 0xfe && (d1 & 0xc0) == 0x80))
            {
                u32 zero = 0;
                u32 *ndp_enabled = bpf_map_lookup_elem(&map_ndp_enabled, &zero);

                if (ndp_enabled && *ndp_enabled &&
                    !bpf_map_lookup_elem(&map_my_ip6, &dst_ip6))
                {
                    inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
                    inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                    return XDP_DROP;
                }
            }
        }
    }
#endif

    // =========================================================================
    // Stage 5: TCP Stateless Pre-Filter
    // Note: Stage 1 already dropped all multi-part fragmented TCP packets,
    // so every TCP packet reaching Stage 5 is guaranteed unfragmented!
    // =========================================================================
#ifdef ENABLE_TCP_JUNK_FILTER
    if ((iph && iph->protocol == IPPROTO_TCP) ||
        (iph6 && nexthdr6 == IPPROTO_TCP))
    {
        // RFC 7126: Drop TCP packets carrying IPv4 Options (ihl > 5).
        if (unlikely(iph && iph->ihl != 5))
        {
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        struct tcphdr *tcph_j = iph
            ? (void *)iph + sizeof(struct iphdr)
            : l4_hdr6;

        // Guard Clause: TCP packet MUST contain full 20B header AND full options (doff * 4).
        if (unlikely((void *)tcph_j + sizeof(struct tcphdr) > data_end ||
                        tcph_j->doff < 5 ||
                        (void *)tcph_j + (tcph_j->doff * 4) > data_end))
        {
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        // Validate L3/L4 header-field consistency: TCP header (doff * 4) must not
        // exceed the L3 payload length declared by IPv4 tot_len or IPv6 payload_len.
        u16 tcp_l3_len = 0;

        if (iph)
        {
            tcp_l3_len = ntohs(iph->tot_len) - sizeof(struct iphdr);
        }
#ifdef ENABLE_IPV6
        else if (iph6)
        {
            u16 ext_len = (u16)((void *)l4_hdr6 - (void *)(iph6 + 1));
            tcp_l3_len = ntohs(iph6->payload_len) - ext_len;
        }
#endif
        if (unlikely((u16)(tcph_j->doff * 4) > tcp_l3_len))
        {
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        u16 dport = ntohs(tcph_j->dest);
        u16 sport = ntohs(tcph_j->source);

        // ---- Step 0a: TCP port 0 — IANA reserved ----
        if (tcph_j->source == 0 || tcph_j->dest == 0)
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_TCP, sport, dport, JUNK_REASON_TCP_PORT0);
#endif
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        // ---- Step 0b: Junk destination ports ----
        // 注意本机 net.ipv4.ip_local_reserved_ports 需要预留高端口
        int junk_port = (
            dport == 20    ||                  // FTP data
            dport == 21    ||                  // FTP control
            dport == 631   ||                  // IPP/CUPS
            dport == 3418  ||                  // IoT M2M
            dport == 23    ||                  // Telnet — Mirai
            dport == 2323  ||                  // Telnet alt
            dport == 7547  ||                  // TR-069 CWMP
            dport == 8291  ||                  // MikroTik WinBox
            dport == 8728  ||                  // MikroTik API
            dport == 5555  ||                  // Android ADB
            dport == 2375  ||                  // Docker API
            dport == 9200  ||                  // Elasticsearch
            dport == 37215 ||                  // Huawei router scan
            dport == 53413 ||                  // Netis backdoor scan
            dport == 52869 ||                  // Realtek SDK scan
            dport == 55552 ||                  // Mirai variant
            dport == 81    ||                  // Webcam/Web admin
            dport == 8888  ||                  // Web admin scan
            dport == 10250 ||                  // Kubernetes kubelet
            (dport >= 135 && dport <= 139) ||  // MS-RPC/NetBIOS
            dport == 445   ||                  // SMB
            dport == 593   ||                  // MS-RPC HTTP
            dport == 7680  ||                  // Windows Delivery Optimization
            dport == 5357  ||                  // WSD
            dport == 5358  ||                  // WSD Secure
            (dport >= 49664 && dport <= 49670) || // WinRPC dynamic range
            dport == 3306  ||                  // MySQL
            dport == 5432  ||                  // PostgreSQL
            dport == 3389  ||                  // RDP
            0);

        if (junk_port)
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_TCP, sport, dport, JUNK_REASON_TCP_JUNK_PORT);
#endif
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
            junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_TCP, sport, dport, JUNK_REASON_TCP_MCAST_DST);
#endif
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        // ---- Step 1: Illegal SYN flag combos & SYN+ACK reflection to privileged ports ----
        if (tcph_j->syn && (tcph_j->fin || tcph_j->rst || tcph_j->urg))
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_TCP, sport, dport, JUNK_REASON_TCP_SYN_COMBO);
#endif
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        // SYN+ACK reflection to privileged ports: drop ONLY (do not ban innocent reflector IPs).
        if (tcph_j->syn && tcph_j->ack && dport < 1024 && dport != 53)
        {
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
                junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_TCP, sport, dport, JUNK_REASON_TCP_BAD_SYN);
#endif
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }

            u16 tcp_payload = tcp_l3_len - (u16)(tcph_j->doff * 4);
            if (unlikely(tcp_payload > 0 && !tcp_has_tfo_cookie(tcph_j, data_end)))
            {
                // RFC 7413 §4.1 & §4.2.2: Pure SYN with payload must carry a syntactically valid
                // TFO Cookie option (frame integrity/MTU bound is already enforced by Stage 1
                // buff_len + NIC MTU, so both 1500B and Jumbo-Frame TFO work without magic caps).
                // Drop ONLY this packet without source-IP ban to preserve plain-SYN fallback.
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }
        }

        // ---- Step 3: NULL scan (all 6 flags clear) ----
        if (!tcph_j->syn && !tcph_j->ack && !tcph_j->fin &&
            !tcph_j->rst && !tcph_j->psh && !tcph_j->urg)
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_TCP, sport, dport, JUNK_REASON_TCP_NULL_SCAN);
#endif
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        // ---- Step 4: Stealth scan (FIN/PSH/URG without SYN or ACK) ----
        if (!tcph_j->syn && !tcph_j->ack && !tcph_j->rst &&
            (tcph_j->fin || tcph_j->psh || tcph_j->urg))
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_TCP, sport, dport, JUNK_REASON_TCP_STEALTH_SCAN);
#endif
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        // ---- Step 5a: RST combined with FIN/PSH/URG, or URG=1 with urg_ptr==0 ----
        // if ((tcph_j->rst && (tcph_j->fin || tcph_j->psh || tcph_j->urg)) ||
        if ((tcph_j->rst && (tcph_j->fin || tcph_j->urg)) ||
            (tcph_j->fin && tcph_j->urg) ||
            (tcph_j->urg && tcph_j->urg_ptr == 0))
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_TCP, sport, dport, JUNK_REASON_TCP_BAD_FLAGS);
#endif
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }

        // ---- Step 5b: Illegal CWR on handshake packets (RFC 3168 §6.1.1) ----
        // if (tcph_j->syn && tcph_j->cwr && (tcph_j->ack || !tcph_j->ece))
        if (tcph_j->syn && tcph_j->cwr && (!tcph_j->ack && !tcph_j->ece))
        {
#if JUNK_FILTER_BLOCK_TIME > 0
            junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_TCP, sport, dport, JUNK_REASON_TCP_BAD_CWR);
#endif
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
        }
    }
#endif

    // =========================================================================
    // Stage 6: UDP Stateless Pre-Filter (Covers Both First & Non-First Fragments!)
    // =========================================================================
#ifdef ENABLE_UDP_JUNK_FILTER
    if ((iph && iph->protocol == IPPROTO_UDP) ||
        (iph6 && nexthdr6 == IPPROTO_UDP))
    {
        // ---- L3-level UDP checks (apply to ALL fragments, including is_nonfirst_frag == 1) ----
        // 1. RFC 7126: Drop UDP packets carrying IPv4 Options (ihl > 5).
        if (unlikely(iph && iph->ihl != 5))
        {
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
                // u32 saddr;
                // __builtin_memcpy(&saddr, &iph->saddr, sizeof(saddr));
                // u8 *local = bpf_map_lookup_elem(&map_my_ip, &saddr);
                u8 *local = bpf_map_lookup_elem(&map_my_ip, &iph->saddr);
                is_loopback = (local != NULL);
            }
#endif
#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
            else if (iph6)
            {
                u8 *local6 = bpf_map_lookup_elem(&map_my_ip6, &src_ip6);
                is_loopback = (local6 != NULL);
            }
#endif
            if (!is_loopback)
            {
#if JUNK_FILTER_BLOCK_TIME > 0
                junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_UDP, 0, 0, JUNK_REASON_UDP_MCAST_DST);
#endif
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }
#else
            inc_pkt_stats(stats, STATS_TYPE_DROPPED);
            return XDP_DROP;
#endif
        }

        // ---- L4-level UDP header checks (for unfragmented & first fragments) ----
        if (!is_nonfirst_frag)
        {
            struct udphdr *udph_j = iph
                ? (void *)iph + sizeof(struct iphdr)
                : l4_hdr6;

            // RFC 7112 / Guard Clause: first/unfragmented UDP packet must contain full 8B UDP header.
            if (unlikely((void *)udph_j + sizeof(struct udphdr) > data_end))
            {
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }

            // ---- Step A: UDP length field sanity (Both sides of is_frag_pkt closed!) ----
            //   - Unfragmented (!is_frag_pkt): udp_len must not exceed l3_len.
            //   - First fragment (is_frag_pkt, MF=1): total udp_len MUST exceed first
            //     fragment's l3_len (otherwise MF=1 is a lie / fake fragmentation attack!).
            u16 udp_len = ntohs(udph_j->len);
            u16 l3_len  = 0;

            if (iph)
            {
                l3_len = ntohs(iph->tot_len) - sizeof(struct iphdr);
            }
#ifdef ENABLE_IPV6
            else if (iph6)
            {
                u16 ext_len = (u16)((void *)l4_hdr6 - (void *)(iph6 + 1));
                l3_len = ntohs(iph6->payload_len) - ext_len;
            }
#endif
            // 1. udp_len 必须 >= 8；
            // 2. 非分片包 udp_len 不能超过 IP 头声明的 l3_len；首片包 udp_len 必须大于首片 l3_len。
            // （Stage 1 已通过 bpf_xdp_get_buff_len 校验全帧含分页真实长度，兼容非线性分页/GRO。）
            if (unlikely(udp_len < 8 ||
                            (!is_frag_pkt && udp_len > l3_len) ||
                            (is_frag_pkt  && udp_len <= l3_len)))
            {
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }

            u16 dport = ntohs(udph_j->dest);
            u16 sport = ntohs(udph_j->source);

            // ---- Step B: Port 0 is never valid ----
            if (dport == 0 || sport == 0)
            {
#if JUNK_FILTER_BLOCK_TIME > 0
                junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_UDP, sport, dport, JUNK_REASON_UDP_PORT0);
#endif
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }

            // ---- Step C: UDP checksum mandatory on IPv6 (RFC 8200 §8.1) ----
            if (iph6 && udph_j->check == 0)
            {
#if JUNK_FILTER_BLOCK_TIME > 0
                junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_UDP, sport, dport, JUNK_REASON_UDP_V6_ZERO_CSUM);
#endif
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                return XDP_DROP;
            }

            // ---- Step E: Junk destination ports (dport) ----
            // 注意本机 net.ipv4.ip_local_reserved_ports 需要预留高端口
            int junk_port = (
                dport == 3418  ||                  // IoT M2M
                dport == 1434  ||                  // MS-SQL Browser
                dport == 623   ||                  // IPMI
                dport == 520   ||                  // RIP
                dport == 53413 ||                  // Netis
                dport == 17185 ||                  // VxWorks WDB / IoT worm
                dport == 27015 ||                  // Steam/Source Engine query
                dport == 64738 ||                  // Mumble
                dport == 5353  ||                  // mDNS
                dport == 1900  ||                  // UPnP/SSDP
                dport == 5355  ||                  // LLMNR
                dport == 5060  ||                  // SIP
                dport == 161   ||                  // SNMP
                dport == 389   ||                  // CLDAP
                dport == 17    ||                  // QOTD
                dport == 5683  ||                  // CoAP/LwM2M
                dport == 69    ||                  // TFTP
                dport == 19    ||                  // chargen
                dport == 111   ||                  // rpcbind/Portmapper
                (dport >= 137 && dport <= 138) ||  // NetBIOS
                dport == 67    ||                  // DHCP server
                dport == 21027 ||                  // Syncthing
                dport == 1968  ||                  // Cisco SLA / scan
                dport == 4466  ||                  // Common scan port
                dport == 33445 ||                  // Tailscale
                dport == 11211 ||                  // memcached
                0);

            if (junk_port && sport != 53)
            {
#if JUNK_FILTER_BLOCK_TIME > 0
                junk_block_src(iph, iph6, &src_ip6, now, IPPROTO_UDP, sport, dport, JUNK_REASON_UDP_JUNK_PORT);
#endif
                inc_pkt_stats(stats, STATS_TYPE_DROPPED);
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

#ifdef ENABLE_FILTER_LOGGING
    u16 dst_port = 0;
#endif

    u8 protocol = 0;

if (iph)
{
    protocol = iph->protocol;

    // Only parse L4 headers on first fragment or unfragmented packets (is_nonfirst_frag == 0).
    // Non-first UDP fragments keep udph == NULL so payload bytes are never misread as ports,
    // while IP-level rate limiting (update_ip_stats) and IP rules still execute below!
    if (!is_nonfirst_frag)
    {

        switch (iph->protocol)
        {
            case IPPROTO_TCP:
                // Scan TCP header.
                tcph = (void *)iph + (iph->ihl * 4);

                // Check TCP header.
                if (unlikely(tcph + 1 > (struct tcphdr *)data_end ||
                                tcph->doff < 5 ||
                                (void *)tcph + (tcph->doff * 4) > data_end))
                {
                    inc_pkt_stats(stats, STATS_TYPE_DROPPED);

                    return XDP_DROP;
                }

                src_port = tcph->source;

#ifdef ENABLE_FILTER_LOGGING
                dst_port = tcph->dest;
#endif

                break;

            case IPPROTO_UDP:
                // Scan UDP header.
                udph = (void *)iph + (iph->ihl * 4);

                // Check UDP header.
                if (unlikely(udph + 1 > (struct udphdr *)data_end))
                {
                    inc_pkt_stats(stats, STATS_TYPE_DROPPED);

                    return XDP_DROP;
                }

                src_port = udph->source;

#ifdef ENABLE_FILTER_LOGGING
                dst_port = udph->dest;
#endif

                break;

            case IPPROTO_ICMP:
                // Scan ICMP header.
                icmph = (void *)iph + (iph->ihl * 4);

                // Check ICMP header.
                if (unlikely(icmph + 1 > (struct icmphdr *)data_end))
                {
                    inc_pkt_stats(stats, STATS_TYPE_DROPPED);

                    return XDP_DROP;
                }

                break;
        }
    }
}
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        // Use unwrapped nexthdr6 and l4_hdr6 (supports IPv6 Fragment Header 44 seamlessly).
        protocol = nexthdr6;

        if (!is_nonfirst_frag)
        {
            switch (nexthdr6)
            {
                case IPPROTO_TCP:
                    // Scan TCP header.
                    tcph = l4_hdr6;

                    // Check TCP header.
                    if (unlikely(tcph + 1 > (struct tcphdr *)data_end ||
                                 tcph->doff < 5 ||
                                 (void *)tcph + (tcph->doff * 4) > data_end))
                    {
                        inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                        return XDP_DROP;
                    }

                    src_port = tcph->source;
#ifdef ENABLE_FILTER_LOGGING
                    dst_port = tcph->dest;
#endif
                    break;

                case IPPROTO_UDP:
                    // Scan UDP header.
                    udph = l4_hdr6;

                    // Check UDP header.
                    if (unlikely(udph + 1 > (struct udphdr *)data_end))
                    {
                        inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                        return XDP_DROP;
                    }

                    src_port = udph->source;
#ifdef ENABLE_FILTER_LOGGING
                    dst_port = udph->dest;
#endif
                    break;

                case IPPROTO_ICMPV6:
                    // Scan ICMPv6 header.
                    icmp6h = l4_hdr6;

                    // Check ICMPv6 header.
                    if (unlikely(icmp6h + 1 > (struct icmp6hdr *)data_end))
                    {
                        inc_pkt_stats(stats, STATS_TYPE_DROPPED);
                        return XDP_DROP;
                    }

                    break;
            }
        }
    }
#endif

#ifdef ENABLE_FILTERS
    // Update client stats (PPS/BPS).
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
        update_flow_stats(&flow_pps, &flow_bps, iph->saddr, src_port, protocol, pkt_len, now);
#endif
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
#ifdef ENABLE_RL_IP
        update_ip6_stats(&ip_pps, &ip_bps, &src_ip6, pkt_len, now);
#endif

#ifdef ENABLE_RL_FLOW
        update_flow6_stats(&flow_pps, &flow_bps, &src_ip6, src_port, protocol, pkt_len, now);
#endif
    }
#endif
#endif
#endif

#ifdef ENABLE_ALLOW_CACHE
    // Check allow cache — skip filter loop if this flow was recently allowed.
    // Requires L4 headers parsed above (tcph/udph from ENABLE_FILTERS block).
    if (protocol == IPPROTO_TCP || protocol == IPPROTO_UDP)
    {
        u16 sport, dport;
        u8 proto;
        int has_l4 = 0;

        if (tcph)
        {
            sport = tcph->source;
            dport = tcph->dest;
            proto = IPPROTO_TCP;
            has_l4 = 1;
        }
        else if (udph)
        {
            sport = udph->source;
            dport = udph->dest;
            proto = IPPROTO_UDP;
            has_l4 = 1;
        }

        if (has_l4)
        {
            if (iph)
            {
                allow_key4_t akey = {0};
                akey.src_ip   = iph->saddr;
                akey.dst_ip   = iph->daddr;
                akey.src_port = sport;
                akey.dst_port = dport;
                akey.protocol = proto;

                u64 *allowed = bpf_map_lookup_elem(&map_allow, &akey);

                if (allowed && *allowed > now)
                {
                    int over_rate = 0;

#ifdef ENABLE_RL_FLOW
                    if ((ALLOW_CACHE_MAX_FLOW_PPS > 0 && flow_pps > ALLOW_CACHE_MAX_FLOW_PPS) ||
                        (ALLOW_CACHE_MAX_FLOW_BPS > 0 && flow_bps > ALLOW_CACHE_MAX_FLOW_BPS))
                    {
                        over_rate = 1;
                    }
#endif
#ifdef ENABLE_RL_IP
                    if ((ALLOW_CACHE_MAX_IP_PPS > 0 && ip_pps > ALLOW_CACHE_MAX_IP_PPS) ||
                        (ALLOW_CACHE_MAX_IP_BPS > 0 && ip_bps > ALLOW_CACHE_MAX_IP_BPS))
                    {
                        over_rate = 1;
                    }
#endif
                    if (over_rate)
                    {
                        bpf_map_delete_elem(&map_allow, &akey);
                        bpf_map_delete_elem(&map_allow_ip, &iph->saddr);
                    }
                    else
                    {
                        inc_pkt_stats(stats, STATS_TYPE_ALLOWED);
                        return XDP_PASS;
                    }
                }
            }
#ifdef ENABLE_IPV6
            else if (iph6)
            {
                allow_key6_t akey6 = {0};
                akey6.src_ip6   = src_ip6;
                akey6.dst_ip6   = dst_ip6;
                akey6.src_port  = sport;
                akey6.dst_port  = dport;
                akey6.protocol  = proto;

                u64 *allowed6 = bpf_map_lookup_elem(&map_allow6, &akey6);

                if (allowed6 && *allowed6 > now)
                {
                    int over_rate = 0;

#ifdef ENABLE_RL_FLOW
                    if ((ALLOW_CACHE_MAX_FLOW_PPS > 0 && flow_pps > ALLOW_CACHE_MAX_FLOW_PPS) ||
                        (ALLOW_CACHE_MAX_FLOW_BPS > 0 && flow_bps > ALLOW_CACHE_MAX_FLOW_BPS))
                    {
                        over_rate = 1;
                    }
#endif
#ifdef ENABLE_RL_IP
                    if ((ALLOW_CACHE_MAX_IP_PPS > 0 && ip_pps > ALLOW_CACHE_MAX_IP_PPS) ||
                        (ALLOW_CACHE_MAX_IP_BPS > 0 && ip_bps > ALLOW_CACHE_MAX_IP_BPS))
                    {
                        over_rate = 1;
                    }
#endif
                    if (over_rate)
                    {
                        bpf_map_delete_elem(&map_allow6, &akey6);
                        bpf_map_delete_elem(&map_allow_ip6, &src_ip6);
                    }
                    else
                    {
                        inc_pkt_stats(stats, STATS_TYPE_ALLOWED);
                        return XDP_PASS;
                    }
                }
            }
#endif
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

#ifdef ENABLE_FILTER_LOGGING
    rule.now = now;
    rule.protocol = protocol;
    rule.src_port = src_port;
    rule.dst_port = dst_port;
#endif

    rule.iph = iph;

    rule.tcph = tcph;
    rule.udph = udph;
    rule.icmph = icmph;

    rule.iph6 = iph6;
    rule.icmph6 = icmp6h;

#ifdef USE_NEW_LOOP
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

    inc_pkt_stats(stats, STATS_TYPE_PASSED);

    return XDP_PASS;

#ifdef ENABLE_FILTERS
matched:
    if (rule.action == 0)
    {
        // Before dropping, update the block map.
        if (rule.block_time > 0)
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

        inc_pkt_stats(stats, STATS_TYPE_DROPPED);

        return XDP_DROP;
    }
    else
    {
#ifdef ENABLE_ALLOW_CACHE
        // Cache this flow (5-tuple) to skip filter loop on future packets.
        if (rule.allow_time > 0 && (protocol == IPPROTO_TCP || protocol == IPPROTO_UDP))
        {
            u16 sport, dport;
            u8 proto;
            int has_l4 = 0;

            if (tcph)
            {
                sport = tcph->source;
                dport = tcph->dest;
                proto = IPPROTO_TCP;
                has_l4 = 1;
            }
            else if (udph)
            {
                sport = udph->source;
                dport = udph->dest;
                proto = IPPROTO_UDP;
                has_l4 = 1;
            }

            if (has_l4)
            {
                int over_rate = 0;

#ifdef ENABLE_RL_FLOW
                if ((ALLOW_CACHE_MAX_FLOW_PPS > 0 && flow_pps > ALLOW_CACHE_MAX_FLOW_PPS) ||
                    (ALLOW_CACHE_MAX_FLOW_BPS > 0 && flow_bps > ALLOW_CACHE_MAX_FLOW_BPS))
                {
                    over_rate = 1;
                }
#endif
#ifdef ENABLE_RL_IP
                if ((ALLOW_CACHE_MAX_IP_PPS > 0 && ip_pps > ALLOW_CACHE_MAX_IP_PPS) ||
                    (ALLOW_CACHE_MAX_IP_BPS > 0 && ip_bps > ALLOW_CACHE_MAX_IP_BPS))
                {
                    over_rate = 1;
                }
#endif
                if (!over_rate)
                {
                    u64 expire = now + (rule.allow_time * NANO_TO_SEC);

                    if (iph)
                    {
                        allow_key4_t akey = {0};
                        akey.src_ip   = iph->saddr;
                        akey.dst_ip   = iph->daddr;
                        akey.src_port = sport;
                        akey.dst_port = dport;
                        akey.protocol = proto;

                        bpf_map_update_elem(&map_allow, &akey, &expire, BPF_ANY);

                        u64 *old_ip_exp = bpf_map_lookup_elem(&map_allow_ip, &iph->saddr);
                        if (!old_ip_exp || expire > *old_ip_exp)
                        {
                            bpf_map_update_elem(&map_allow_ip, &iph->saddr, &expire, BPF_ANY);
                        }
                    }
#ifdef ENABLE_IPV6
                    else if (iph6)
                    {
                        allow_key6_t akey6 = {0};
                        akey6.src_ip6  = src_ip6;
                        akey6.dst_ip6  = dst_ip6;
                        akey6.src_port = sport;
                        akey6.dst_port = dport;
                        akey6.protocol = proto;

                        bpf_map_update_elem(&map_allow6, &akey6, &expire, BPF_ANY);

                        u64 *old_ip6_exp = bpf_map_lookup_elem(&map_allow_ip6, &src_ip6);
                        if (!old_ip6_exp || expire > *old_ip6_exp)
                        {
                            bpf_map_update_elem(&map_allow_ip6, &src_ip6, &expire, BPF_ANY);
                        }
                    }
#endif
                }
            }
        }
#endif

        inc_pkt_stats(stats, STATS_TYPE_ALLOWED);
    }

    return XDP_PASS;
#endif
}

char _license[] SEC("license") = "GPL";

__uint(xsk_prog_version, XDP_DISPATCHER_VERSION) SEC(XDP_METADATA_SECTION);
