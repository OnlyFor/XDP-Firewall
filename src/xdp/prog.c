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
#include <xdp/utils/prefilter.h>
#include <xdp/utils/stage7.h>

struct
{
    __uint(priority, XDP_MULTIPROG_PRIORITY);
    __uint(XDP_MULTIPROG_ACTION, XDP_MULTIPROG_ENABLED);
} XDP_RUN_CONFIG(xdp_prog_main);

#ifdef ENABLE_FILTERS
// A global call keeps prefilter scalar states from multiplying across the rule loop.
__noinline u64 stage7_l4_meta(u64 meta, u8 handshake_proto)
{
    return meta | ((u64)handshake_proto << 40);
}
#endif

static __always_inline int xdp_prog_eval(struct xdp_md *ctx, stats_t *stats, u64 buff_len)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // =========================================================================
    // Stage 0: Ethernet Header & ARP Pre-Filter
    // =========================================================================
    struct ethhdr *eth = data;
    if (unlikely(eth + 1 > (struct ethhdr *)data_end))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_L2_MALFORMED);
    }

    if (eth->h_proto == htons(ETH_P_ARP))
    {
        return prefilter_arp(data, data_end, stats);
    }

    // Drop all remaining non-IPv4 / non-IPv6 L2 noise (STP, LLDP, CDP, etc.).
#ifdef ENABLE_IPV6
    if (unlikely(eth->h_proto != htons(ETH_P_IP) && eth->h_proto != htons(ETH_P_IPV6)))
#else
    if (unlikely(eth->h_proto != htons(ETH_P_IP)))
#endif
    {
        return drop_with_reason(stats, XDP_REASON_DROP_L2_PROTO);
    }

    struct iphdr *iph = NULL;
    struct ipv6hdr *iph6 = NULL;
    u128 src_ip6 = 0;
    u128 dst_ip6 = 0;

    u8    protocol         = 0;
    u32   l4_offset        = 0;
    u16   l4_len           = 0;
    // Pure SYN, QUIC Initial and WireGuard Type 1 skip the cache as handshakes.
    // Keep one tag live across rule evaluation and decode it for the guards.
    int   handshake_proto  = 0;
    u16   src_port         = 0;
    u16   dst_port         = 0;

    // =========================================================================
    // Stage 1: L3 Header Parsing, Sanity, Fragment Rejection & "Not-My-IP" Filter
    // =========================================================================
    if (eth->h_proto == htons(ETH_P_IP))
    {
        iph = data + sizeof(struct ethhdr);
        if (unlikely(iph + 1 > (struct iphdr *)data_end))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_L3_MALFORMED);
        }

        u16 tot_len = ntohs(iph->tot_len);
        u16 ihl_len = iph->ihl * 4;
        u8  s_msb   = *((u8 *)&iph->saddr);
        u8  d_msb   = *((u8 *)&iph->daddr);
        __be16 frag_off = iph->frag_off;

        // 1. IPv4 with nonzero TTL, IHL >= 5 words and a complete header and payload.
        // 2. Bogon saddr/daddr (0.0.0.0/8, 127.0.0.0/8, multicast/reserved saddr >= 224.0.0.0);
        // 3. LAND attack (saddr == daddr) or cross-protocol IPPROTO_ICMPV6 (58);
        // 4. RFC 791 requires the reserved flag (0x8000) in frag_off to be zero.
        if (unlikely(iph->version != 4 ||
                        iph->ihl < 5 ||
                        iph->ttl == 0 ||
                        tot_len < ihl_len ||
                        (u64)sizeof(struct ethhdr) + tot_len > buff_len ||
                        (void *)iph + ihl_len > data_end ||
                        IPV4_STAGE1_BOGON(s_msb, 32, d_msb, 32) ||
                        iph->saddr == iph->daddr ||
                        iph->protocol == IPPROTO_ICMPV6 ||
                        (frag_off & htons(0x8000))))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_L3_MALFORMED);
        }

        protocol = iph->protocol;
        l4_offset = sizeof(struct ethhdr) + ihl_len;
        l4_len = tot_len - ihl_len;

        // Reject MF or a nonzero offset before any rule, cache, or ban. DF alone is fine.
        if (unlikely(frag_off & htons(0x3FFF)))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_L3_FRAG);
        }

#ifdef ENABLE_ARP_FILTER
        if (is_arp_filter_enabled() && !is_my_ip4(iph->daddr))
        {
            // Allow limited-broadcast DHCPv4 server replies (UDP 67 -> 68) through Stage 1
            // so DHCP renewal works; static-IP hosts can drop UDP 67->68 in Stage 7 rules.
            int is_bcast_dhcp = 0;
            if (protocol == IPPROTO_UDP && iph->ihl == 5 && l4_len >= sizeof(struct udphdr))
            {
                struct udphdr *dh = (struct udphdr *)(iph + 1);
                if ((void *)(dh + 1) <= data_end &&
                    is_bcast_dhcp_reply(iph->daddr, ntohs(dh->source), ntohs(dh->dest)))
                {
                    is_bcast_dhcp = 1;
                }
            }
            if (!is_bcast_dhcp)
            {
                return drop_with_reason(stats, is_mcast_or_bcast_dst(iph, NULL)
                                            ? XDP_REASON_DROP_L3_MCAST_BCAST
                                            : XDP_REASON_DROP_L3_NOT_MY_IP);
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
            return drop_with_reason(stats, XDP_REASON_DROP_L3_MALFORMED);
        }

        memcpy(&src_ip6, iph6->saddr.in6_u.u6_addr32, sizeof(src_ip6));
        memcpy(&dst_ip6, iph6->daddr.in6_u.u6_addr32, sizeof(dst_ip6));

        u16 plen   = ntohs(iph6->payload_len);
        u8  s6_msb = iph6->saddr.in6_u.u6_addr8[0];
        // Test the high half in 32-bit words. Unspecified source :: is allowed
        // only for ICMPv6 (DAD), while IPPROTO_FRAGMENT keeps its DROP_L3_FRAG precedence.
        const u32 *s = iph6->saddr.in6_u.u6_addr32;
        const u32 *d = iph6->daddr.in6_u.u6_addr32;
        int is_special_v6 = 0;
        if (unlikely(!(s[0] | s[1])))
        {
            u8 nh = iph6->nexthdr;
            if ((s[2] == 0 && (s[3] == htonl(1) ||
                               (s[3] == 0 && nh != IPPROTO_ICMPV6 && nh != IPPROTO_FRAGMENT))) ||
                s[2] == htonl(0x0000ffff))
                is_special_v6 = 1;
        }
        if (unlikely(!(d[0] | d[1])))
        {
            if (is_ipv6_unspec_or_loopback(d) || d[2] == htonl(0x0000ffff))
                is_special_v6 = 1;
        }

        if (unlikely(iph6->version != 6 ||
                        iph6->hop_limit == 0 ||
                        (u64)sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + plen > buff_len ||
                        s6_msb == 0xff ||
                        is_special_v6 ||
                        src_ip6 == dst_ip6))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_L3_MALFORMED);
        }

        protocol = iph6->nexthdr;
        l4_offset = sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
        l4_len = plen;

        // Reject the Fragment header uniformly, including atomic fragments.
        if (unlikely(protocol == IPPROTO_FRAGMENT))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_L3_FRAG);
        }

        if (unlikely(protocol == IPPROTO_ICMP || protocol == 59))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_L3_MALFORMED);
        }

#ifdef ENABLE_NDP_FILTER
        // On-link NDP (134 RA / 135 NS / 136 NA) runs here before Stage 2 bans/ranges,
        // mirroring Stage 0 ARP; non-NDP ICMPv6 continues to Stage 2 and Stage 4.
        if (protocol == IPPROTO_ICMPV6)
        {
            int ndp_rc = prefilter_ndp(ctx, stats, l4_len);
            if (ndp_rc >= 0)
            {
                return ndp_rc;
            }
        }
        else if (is_ndp_filter_enabled())
        {
            // Short-circuit non-ICMPv6 multicast (ff00::/8) before scanning my_ip6s.
            if (unlikely(iph6->daddr.in6_u.u6_addr8[0] == 0xff))
            {
                return drop_with_reason(stats, XDP_REASON_DROP_L3_MCAST_BCAST);
            }
            if (!is_my_ip6(&dst_ip6))
            {
                return drop_with_reason(stats, XDP_REASON_DROP_L3_NOT_MY_IP);
            }
        }
#endif
    }
#endif

    // Derive L4 from packet base so the verifier tracks bounds after IPv4/IPv6 paths join.
    if (unlikely(l4_offset > sizeof(struct ethhdr) + 60))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_L3_MALFORMED);
    }
    void *l4_hdr = data + l4_offset;

    barrier_var(iph);
#ifdef ENABLE_IPV6
    barrier_var(iph6);
#endif

    u64 now = bpf_ktime_get_coarse_ns();

    // =========================================================================
    // Validate protocol and transport headers before classifying local replies.
    // =========================================================================
    if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP &&
        protocol != IPPROTO_ICMP && protocol != IPPROTO_ICMPV6)
    {
        return drop_with_reason(stats, XDP_REASON_DROP_L3_PROTO);
    }

    // =========================================================================
    // Decode TCP/UDP once for both the outbound and inbound paths.
    const u8 *icmp_header __attribute__((unused)) = NULL;
    struct tcphdr *tcph = NULL;
    struct udphdr *udph = NULL;
    int has_l4_ports = 0;

    // TCP header and option bounds.
    if (protocol == IPPROTO_TCP)
    {
        tcph = l4_hdr;
        if (unlikely(l4_len < sizeof(*tcph) || (void *)(tcph + 1) > data_end ||
                     tcph->doff < 5 || tcph->doff * 4 > l4_len ||
                     (void *)tcph + tcph->doff * 4 > data_end))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_TCP_MALFORMED);
        }
        src_port = tcph->source;
        dst_port = tcph->dest;
        has_l4_ports = 1;
        handshake_proto = tcp_is_pure_syn(tcph) ? IPPROTO_TCP : 0;
    }
    // UDP datagram bounds.
    else if (protocol == IPPROTO_UDP)
    {
        udph = l4_hdr;
        if (unlikely(l4_len < sizeof(*udph) || (void *)(udph + 1) > data_end ||
                     ntohs(udph->len) < sizeof(*udph) || ntohs(udph->len) > l4_len))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_UDP_MALFORMED);
        }
        src_port = udph->source;
        dst_port = udph->dest;
        has_l4_ports = 1;
    }
#ifdef ENABLE_FILTERS
    u16 pkt_len = (buff_len > 65535) ? 65535 : (u16)buff_len;
#endif
#ifdef ENABLE_OUTBOUND_BYPASS
    // Only verified replies skip inbound policy. Keep transport bounds and
    // invalid handshake checks ahead of any trust or logging side effects.
    int outbound_match = is_local_outbound_flow(ctx, iph, iph6, &src_ip6, &dst_ip6, tcph, udph, src_port, dst_port);
    // A lost final ACK can cause a SYN+ACK retransmission on an ESTABLISHED socket.
    // Let TCP validate it without refreshing trust or logging another handshake.
    if (unlikely(outbound_match == OUTBOUND_MATCH_TCP_SYN_ACK_ESTABLISHED))
    {
        return pass_with_reason(stats, XDP_REASON_ALLOW_OUTBOUND);
    }
    if (outbound_match == OUTBOUND_MATCH_TCP || outbound_match == OUTBOUND_MATCH_TCP_NEW ||
        outbound_match == OUTBOUND_MATCH_UDP)
    {
#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
        outbound_allow_ip_touch(iph, iph6, &src_ip6, now);
#endif
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        if (should_log_outbound_flow(outbound_match, iph, iph6, &src_ip6, &dst_ip6,
                                     src_port, dst_port, protocol, now))
        {
            log_filter_msg(iph, iph6, src_port, dst_port, protocol, now,
                           0, 0, 0, 0, pkt_len, OUTBOUND_BYPASS_LOG_ID, 0, 0);
        }
#endif
        return pass_with_reason(stats, XDP_REASON_ALLOW_OUTBOUND);
    }
#ifdef ENABLE_OUTBOUND_UDP_UNCONN
    if (outbound_match == OUTBOUND_MATCH_UDP_UNCONN)
    {
        return handle_outbound_udp_unconn(stats, iph, iph6, &src_ip6, &dst_ip6,
                                          src_port, dst_port, protocol, pkt_len, now);
    }
#endif
#endif

#ifdef ENABLE_FILTERS
    // Keep one scalar live across Stage 7 helper calls. Without the compiler
    // barrier LLVM can undo the packing and spill each field separately.
    u64 l4_meta = pack_ports_proto(src_port, dst_port, protocol) |
                  ((u64)has_l4_ports << 48);
#ifdef ENABLE_OUTBOUND_BYPASS
    // Bits 49..50 carry the socket result through the inbound guard.
    l4_meta |= (u64)((outbound_match >> 3) & 3) << 49;
#endif
    barrier_var(l4_meta);
#endif

    // Inbound only: block maps, ranges and protocol policy.
    // =========================================================================
    int stage_rc = prefilter_block_map(stats, iph, &src_ip6, now);
    if (unlikely(stage_rc >= 0))
    {
        return stage_rc;
    }

#ifdef ENABLE_TCP_JUNK_FILTER
    if (tcph)
    {
        stage_rc = prefilter_tcp_junk(stats, iph, iph6, &src_ip6, &dst_ip6, tcph, data_end, l4_len, now);
        if (unlikely(stage_rc >= 0)) return stage_rc;
    }
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
    if (udph)
    {
        stage_rc = prefilter_udp_junk(stats, iph, iph6, &src_ip6, &dst_ip6, udph, data_end, &handshake_proto, now);
        if (unlikely(stage_rc >= 0)) return stage_rc;
    }
#endif
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_TCP_JUNK_FILTER)
    // A valid local SYN+ACK already returned above.
    if (unlikely(tcph && tcph->syn && tcph->ack))
        return drop_with_reason(stats, TCP_SYNACK_NEEDS_SOCKET(tcph)
                                    ? XDP_REASON_DROP_TCP_BAD_CWR
                                    : XDP_REASON_DROP_TCP_SYNACK_REF);
#endif
    // Stage 4A: ICMPv4 Pre-Filter. Forward only the pointer whose bounds were checked here.
    if (iph && protocol == IPPROTO_ICMP)
    {
        struct icmphdr *icmp = l4_hdr;
        if (unlikely(l4_len < sizeof(*icmp) || (void *)(icmp + 1) > data_end))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_ICMP4_INVALID);
        }
#ifdef ENABLE_ARP_FILTER
        stage_rc = prefilter_icmp4(stats, iph, icmp, data_end, l4_len, now);
        if (unlikely(stage_rc >= 0)) return stage_rc;
#endif
        icmp_header = l4_hdr;
        barrier_var(icmp_header);
    }
#ifdef ENABLE_IPV6
    // Stage 4B: Non-NDP ICMPv6 Pre-Filter (on-link NDP already returned in Stage 1).
    else if (iph6 && protocol == IPPROTO_ICMPV6)
    {
        struct icmp6hdr *icmp6 = l4_hdr;
        if (unlikely(l4_len < sizeof(*icmp6) || (void *)(icmp6 + 1) > data_end))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_ICMP6_INVALID);
        }
#ifdef ENABLE_NDP_FILTER
        stage_rc = prefilter_icmp6(stats, iph6, &src_ip6, &dst_ip6, icmp6, data_end, l4_len, now);
        if (unlikely(stage_rc >= 0)) return stage_rc;
#endif
        icmp_header = l4_hdr;
        barrier_var(icmp_header);
    }
#endif

    // =========================================================================
    // Stage 7: Rate Accounting, Allow Cache & Dynamic Filters
    // =========================================================================
#ifdef ENABLE_FILTERS
    int allow_over_rate = 0;
#ifdef ENABLE_ALLOW_CACHE
    int allow_ip_over_rate = 0;
#endif
    u64 udp_id __attribute__((unused)) = 0;

#if defined(ENABLE_ALLOW_CACHE) || defined(ENABLE_OUTBOUND_BYPASS)
    barrier_var(tcph);
    barrier_var(udph);
#endif

#if defined(USE_NEW_LOOP) && !defined(USE_BPF_FOR)
    // Fill the rule callback slots directly to limit spills.
    rule_ctx_t rule;
#endif

    l4_meta = stage7_l4_meta(l4_meta, handshake_proto);
    barrier_var(l4_meta);
    src_port = (u16)l4_meta;
    dst_port = (u16)(l4_meta >> 16);
    protocol = (u8)(l4_meta >> 32);
    handshake_proto = (u8)(l4_meta >> 40);
    has_l4_ports = (l4_meta >> 48) & 1;

    // Update client stats (PPS/BPS) for external inbound traffic only.
    u64 ip_pps = 0;
    u64 ip_bps = 0;
    u64 flow_pps = 0;
    u64 flow_bps = 0;

#if defined(ENABLE_RL_IP) || defined(ENABLE_RL_FLOW)
    if (iph)
    {
#ifdef ENABLE_RL_IP
        udp_id = update_ip_stats(&map_ip_stats, &iph->saddr, pkt_len, now, &ip_pps, &ip_bps, protocol);
#endif
#ifdef ENABLE_RL_FLOW
        update_flow_stats(&flow_pps, &flow_bps, iph->saddr, src_port, dst_port, protocol, pkt_len, now);
#endif
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
#ifdef ENABLE_RL_IP
        udp_id = update_ip_stats(&map_ip6_stats, &src_ip6, pkt_len, now, &ip_pps, &ip_bps, protocol);
#endif
#ifdef ENABLE_RL_FLOW
        update_flow6_stats(&flow_pps, &flow_bps, &src_ip6, src_port, dst_port, protocol, pkt_len, now);
#endif
    }
#endif
#endif

#ifdef ENABLE_ALLOW_CACHE
#ifdef ENABLE_RL_FLOW
    if (cache_flow_over_limit(flow_pps, flow_bps))
    {
        allow_over_rate = 1;
    }
#endif
#ifdef ENABLE_RL_IP
    if (cache_ip_over_limit(ip_pps, ip_bps))
    {
        allow_over_rate = 1;
        allow_ip_over_rate = 1;
    }
#endif

#ifdef ENABLE_PERCPU_LRU
    // Rate counters are CPU-local. Only non-handshake inbound UDP needs the shared token.
    if (protocol == IPPROTO_UDP && !handshake_proto && !allow_over_rate)
    {
        udp_admission_t *source = NULL;
        if (iph) source = bpf_map_lookup_elem(&map_udp_id, &iph->saddr);
#ifdef ENABLE_IPV6
        else if (iph6) source = bpf_map_lookup_elem(&map_udp_id6, &src_ip6);
#endif
        if (source) udp_id = *(const volatile u64 *)&source->udp_id;
    }
#endif
    // UDP without an admission token cannot hit. UDP handshakes skip the allow
    // cache like a pure SYN so handshake floods cannot bypass rate limits or churn LRU.
    if (has_l4_ports && !handshake_proto && (protocol != IPPROTO_UDP || udp_id || allow_over_rate))
    {
        u64 ports_proto = pack_ports_proto(src_port, dst_port, protocol);
        enum allow_cache_mode mode = allow_over_rate ? ALLOW_CACHE_OVER_RATE : ALLOW_CACHE_LOOKUP;
        int cache_hit = 0;

        if (iph)
        {
            cache_hit = allow_cache_check4(iph->saddr, iph->daddr, cache_request(ports_proto, mode), now, udp_id);
        }
#ifdef ENABLE_IPV6
        else if (iph6)
        {
            cache_hit = allow_cache_check6(&src_ip6, &dst_ip6, cache_request(ports_proto, mode), now, udp_id);
        }
#endif

        if (cache_hit)
        {
            return pass_with_reason(stats, XDP_REASON_ALLOW_CACHE);
        }
    }
#endif
#if defined(USE_NEW_LOOP) && !defined(USE_BPF_FOR)
    rule.ip_pps = ip_pps;
    rule.ip_bps = ip_bps;
    rule.flow_pps = flow_pps;
    rule.flow_bps = flow_bps;
#endif

    u32 generation = policy_generation();
#if defined(USE_NEW_LOOP) && !defined(USE_BPF_FOR)
    // Only initialize match results once we actually need a rule scan.
    rule = (rule_ctx_t){
        .bank = (generation & 1) * MAX_FILTERS,
        .ip_pps = rule.ip_pps, .ip_bps = rule.ip_bps,
        .flow_pps = rule.flow_pps, .flow_bps = rule.flow_bps,
    };
#else
    rule_ctx_t rule = {0};
    rule.bank = (generation & 1) * MAX_FILTERS;
    rule.flow_pps = flow_pps;
    rule.flow_bps = flow_bps;
    rule.ip_pps = ip_pps;
    rule.ip_bps = ip_bps;
#endif
    rule.pkt_len = pkt_len;
    rule.iph = iph;
    rule.tcph = tcph;
    rule.udph = udph;
    rule.iph6 = iph6;
    rule.icmp = icmp_header;

#ifdef USE_BPF_FOR
    // Keep the bank offset in a register before entering the iterator.
    barrier_var(rule.bank);
    int i;
    bpf_for(i, 0, MAX_FILTERS)
    {
        if (process_rule((u32)i, &rule))
        {
            break;
        }
    }
#elif defined(USE_NEW_LOOP)
    // Keep only packed L4 metadata live across the rule callback.
    barrier_var(l4_meta);
    bpf_loop(MAX_FILTERS, process_rule, &rule, 0);
    // Reload the unchanged pointers instead of spilling duplicate copies
    // across the callback. The inline rule loop needs no such reload.
    iph = rule.iph;
    iph6 = rule.iph6;
    tcph = rule.tcph;
    barrier_var(l4_meta);
    src_port = (u16)l4_meta;
    dst_port = (u16)(l4_meta >> 16);
    protocol = (u8)(l4_meta >> 32);
    has_l4_ports = (l4_meta >> 48) & 1;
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

    if (unlikely(generation != policy_generation()))
    {
        // Never act on a mixture of rules from different generations.
        return drop_with_reason(stats, XDP_REASON_DROP_POLICY_SWITCH);
    }

    int explicit_src_allow = RULE_IS_EXPLICIT_SRC_ALLOW(&rule);
#ifdef ENABLE_ALLOW_CACHE
    // Covers cache misses, new tuples and traffic without ports (e.g. ICMP).
    // Keep explicit source ALLOW priority and revoke only the inbound shield on
    // IP-level soft rate-limit excess, leaving single-flow excess to evict only its tuple.
    if (unlikely(allow_ip_over_rate) && !explicit_src_allow)
    {
        revoke_inbound_allow_shield(iph, iph6, &src_ip6);
    }
#endif

    if (rule.matched && !rule.action)
    {
        return handle_filter_drop(ctx, tcph, stats, iph, iph6, &src_ip6, &dst_ip6,
                                  src_port, dst_port, protocol, now,
                                  l4_meta, allow_over_rate, generation, &rule);
    }

    // Reuse the same packed value across the rule loop.
    barrier_var(l4_meta);
    src_port = (u16)l4_meta;
    dst_port = (u16)(l4_meta >> 16);
    protocol = (u8)(l4_meta >> 32);
    handshake_proto = (u8)(l4_meta >> 40);
    has_l4_ports = (l4_meta >> 48) & 1;
    int sock_state = (int)((l4_meta >> 49) & 3);
#else
    int explicit_src_allow = 0;
    int sock_state = 0;
#endif

    // Default PASS and uncached ALLOW cannot issue a shield even for successful connections.
    u16 eligible_allow_ttl = 0;
#if defined(ENABLE_ABUSE_STRIKES) && defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_TCP_INBOUND_SOCK_CHECK)
    eligible_allow_ttl = allow_over_rate ? 0 : rule.allow_time;
#endif
    int guard_mode = ALLOW_GUARD_NORMAL;
    stage_rc = check_allow_guards(ctx, stats, iph, iph6, &src_ip6, &dst_ip6, now,
                                  protocol, tcph, has_l4_ports, src_port, dst_port,
                                  handshake_proto == IPPROTO_TCP, handshake_proto == IPPROTO_UDP,
                                  explicit_src_allow, eligible_allow_ttl, sock_state, &guard_mode);
    if (unlikely(stage_rc >= 0))
    {
        return stage_rc;
    }

#ifdef ENABLE_FILTERS
    if (rule.matched)
    {
        int cached = 0;
#ifdef ENABLE_ALLOW_CACHE
        int will_cache = (rule.allow_time > 0 && has_l4_ports && !handshake_proto &&
                            !allow_over_rate && guard_mode == ALLOW_GUARD_NORMAL);
        if (will_cache && likely(generation == policy_generation()))
        {
            allow_value_t entry = {.expires = now + rule.allow_time * NANO_TO_SEC,
                                    .generation = generation, .admission_id = udp_id};
            u64 ports_proto = pack_ports_proto(src_port, dst_port, protocol);

            if (iph)
            {
                cached = allow_cache_insert4(iph->saddr, iph->daddr, ports_proto, now, &entry);
            }
#ifdef ENABLE_IPV6
            else if (iph6)
            {
                cached = allow_cache_insert6(&src_ip6, &dst_ip6, ports_proto, now, &entry);
            }
#endif
        }
#endif
#ifdef ENABLE_FILTER_LOGGING
        if (rule.log > 0 &&
            (guard_mode == ALLOW_GUARD_NORMAL || guard_mode == ALLOW_GUARD_PASS_ONLY) &&
            ((cached && protocol == IPPROTO_TCP) || sample_allow_log(rule.matched_id, now)))
        {
            // Unpack the tuple only when this ALLOW will be logged.
            barrier_var(l4_meta);
            log_filter_msg(iph, iph6, (u16)l4_meta, (u16)(l4_meta >> 16), (u8)(l4_meta >> 32), now,
                            rule.ip_pps, rule.ip_bps, rule.flow_pps, rule.flow_bps, rule.pkt_len,
                            (int)rule.matched_id, FILTER_LOG_FLAG_RULE_SNAPSHOT | FILTER_LOG_FLAG_RULE_ALLOW,
                            cached ? rule.allow_time : 0);
        }
#else
        (void)cached;
#endif
    }
#endif

    if (unlikely(guard_mode == ALLOW_GUARD_ORPHAN_ACK))
        return pass_with_reason(stats, XDP_REASON_PASS_TCP_ORPHAN_ACK);
    if (unlikely(guard_mode == ALLOW_GUARD_NO_LISTENER))
        return pass_with_reason(stats, XDP_REASON_PASS_CLOSED_PORT);
#ifdef ENABLE_FILTERS
    if (rule.matched)
    {
        count_filter_stat(rule.bank + rule.matched_id, 1);
        return pass_with_reason(stats, XDP_REASON_ALLOW_FILTER);
    }
#endif
    if (protocol == IPPROTO_TCP)
        return pass_with_reason(stats, XDP_REASON_PASS_DEFAULT_TCP);
    if (protocol == IPPROTO_UDP)
        return pass_with_reason(stats, XDP_REASON_PASS_DEFAULT_UDP);
    return pass_with_reason(stats, XDP_REASON_PASS_DEFAULT_ICMP);
}

SEC("xdp_prog")
int xdp_prog_main(struct xdp_md *ctx)
{
    u32 key = 0;
    stats_t *stats = bpf_map_lookup_elem(&map_stats, &key);
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    u16 eth_proto = (data + sizeof(struct ethhdr) <= data_end)
                        ? ((struct ethhdr *)data)->h_proto
                        : 0;
    // Total Ethernet frame length across linear + paged xdp_frags (Linux 5.18+).
    u64 buff_len = bpf_xdp_get_buff_len(ctx);
    int action = xdp_prog_eval(ctx, stats, buff_len);
    if (stats)
    {
        if (action == XDP_DROP)
        {
            stats->drop_bytes += buff_len;
            if (eth_proto == htons(ETH_P_IP)) stats->v4_drop++;
#ifdef ENABLE_IPV6
            else if (eth_proto == htons(ETH_P_IPV6)) stats->v6_drop++;
#endif
        }
        else
        {
            stats->pass_bytes += buff_len;
            if (eth_proto == htons(ETH_P_IP)) stats->v4_pass++;
#ifdef ENABLE_IPV6
            else if (eth_proto == htons(ETH_P_IPV6)) stats->v6_pass++;
#endif
        }
    }
    return action;
}

#ifdef ENABLE_SOCKOPS
#ifdef ENABLE_ABUSE_EMPTY_CONN
static __always_inline int sockops_had_real_exchange(const struct bpf_sock_ops *skops)
{
    if (skops->bytes_received == 0) return 0;
#if ABUSE_EMPTY_CONN_MAX_ACKED > 0
    if (skops->bytes_acked <= (u64)ABUSE_EMPTY_CONN_MAX_ACKED) return 0;
#endif
    return 1;
}
#endif

enum sockops_event
{
    SOCKOPS_EVENT_NONE = 0,
    SOCKOPS_EVENT_PASSIVE_ESTAB = 1,
    SOCKOPS_EVENT_ACTIVE_ESTAB = 2,
    SOCKOPS_EVENT_CLOSE = 3,
};

#ifdef ENABLE_OUTBOUND_BYPASS
static __always_inline int track_tcp_open(struct bpf_sock_ops *skops, int is_v6, const void *remote,
                                          enum sockops_event event)
{
    (void)is_v6;
    // Loopback/unspecified TCP never traverses NIC XDP; skip peer table and STATE_CB overhead.
#ifdef ENABLE_IPV6
    if (is_v6 ? is_ipv6_unspec_or_loopback((const u32 *)remote) : is_ipv4_unspec_or_loopback(*(const u32 *)remote))
        return 0;
#else
    if (is_ipv4_unspec_or_loopback(*(const u32 *)remote))
        return 0;
#endif
    struct bpf_sock_tuple tuple = {0};
    u16 sport = htons((u16)ntohl(skops->remote_port));
    u16 dport = htons((u16)skops->local_port);
#ifdef ENABLE_IPV6
    if (is_v6)
        init_sock_tuple6(&tuple, remote, skops->local_ip6, sport, dport);
    else
#endif
    {
        // Keep ctx loads at fixed offsets for the verifier (including mapped IPv4).
        u32 local = *(const volatile u32 *)&skops->local_ip4;
        if (skops->family == 10) local = *(const volatile u32 *)&skops->local_ip6[3];
        init_sock_tuple4(&tuple, *(const u32 *)remote, local, sport, dport);
    }

    if (event == SOCKOPS_EVENT_PASSIVE_ESTAB)
    {
        bpf_map_delete_elem(&map_outbound_tcp_peer, &tuple);
        return 0;
    }
    if (event == SOCKOPS_EVENT_CLOSE)
    {
        u64 *owner = bpf_map_lookup_elem(&map_outbound_tcp_peer, &tuple);
        if (!owner) return 0;
        // A delayed close must not retire a newer active open or score it as empty.
        if (*owner == bpf_get_socket_cookie(skops)) bpf_map_delete_elem(&map_outbound_tcp_peer, &tuple);
        return 1;
    }
    u64 cookie = bpf_get_socket_cookie(skops);
    if (cookie && !bpf_map_update_elem(&map_outbound_tcp_peer, &tuple, &cookie, BPF_ANY) &&
        bpf_sock_ops_cb_flags_set(skops, skops->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_STATE_CB_FLAG))
        bpf_map_delete_elem(&map_outbound_tcp_peer, &tuple);
    return 0;
}
#endif

static __always_inline void sockops_handle_peer(struct bpf_sock_ops *skops, int is_v6, const void *key,
                                                enum sockops_event event)
{
    (void)skops;
    (void)is_v6;
    (void)key;
#ifdef ENABLE_OUTBOUND_BYPASS
    if (track_tcp_open(skops, is_v6, key, event)) return;
#endif
    // Ban exemptions do not determine whether a private upstream is an active open.
#ifdef ENABLE_IPV6
    if (is_v6 ? is_non_blockable_src6(key) : is_non_blockable_src4(*(const u32 *)key)) return;
#else
    if (is_non_blockable_src4(*(const u32 *)key)) return;
#endif
    if (event == SOCKOPS_EVENT_PASSIVE_ESTAB)
    {
#ifdef ENABLE_ABUSE_EMPTY_CONN
        struct bpf_sock *sk = skops->sk;
        if (sk && bpf_sk_storage_get(&map_passive_open, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE))
            bpf_sock_ops_cb_flags_set(skops, skops->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_STATE_CB_FLAG);
#endif
#ifdef ENABLE_ABUSE_HALF_SYN
#ifdef ENABLE_IPV6
        abuse_refund_syn_impl(is_v6 ? (void *)&map_abuse6 : (void *)&map_abuse, key);
#else
        abuse_refund_syn_impl(&map_abuse, key);
#endif
#endif
    }
#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
    else if (event == SOCKOPS_EVENT_ACTIVE_ESTAB)
    {
#ifdef ENABLE_IPV6
        touch_outbound_shield(is_v6 ? (void *)&map_allow_ip6 : (void *)&map_allow_ip,
                              is_v6 ? (void *)&map_block6 : (void *)&map_block,
                              key, bpf_ktime_get_coarse_ns());
#else
        touch_outbound_shield(&map_allow_ip, &map_block, key, bpf_ktime_get_coarse_ns());
#endif
    }
#endif
#ifdef ENABLE_ABUSE_EMPTY_CONN
    else if (event == SOCKOPS_EVENT_CLOSE)
    {
        struct bpf_sock *sk = skops->sk;
        if (!sk || !bpf_sk_storage_get(&map_passive_open, sk, NULL, 0)) return;
#ifdef ENABLE_IPV6
        abuse_empty_conn_impl(is_v6 ? (void *)&map_abuse6 : (void *)&map_abuse,
                              is_v6 ? (void *)&map_allow_ip6 : (void *)&map_allow_ip,
                              key, sockops_had_real_exchange(skops));
#else
        abuse_empty_conn_impl(&map_abuse, &map_allow_ip, key, sockops_had_real_exchange(skops));
#endif
    }
#endif
}

SEC("sockops")
int xdpfw_sockops(struct bpf_sock_ops *skops)
{
    enum sockops_event event = SOCKOPS_EVENT_NONE;
    if (skops->op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB)
    {
        event = SOCKOPS_EVENT_PASSIVE_ESTAB;
    }
#ifdef ENABLE_OUTBOUND_BYPASS
    if (skops->op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB)
    {
        event = SOCKOPS_EVENT_ACTIVE_ESTAB;
    }
#endif
#if defined(ENABLE_ABUSE_EMPTY_CONN) || defined(ENABLE_OUTBOUND_BYPASS)
    if (skops->op == BPF_SOCK_OPS_STATE_CB && skops->args[1] == BPF_TCP_CLOSE)
    {
        event = SOCKOPS_EVENT_CLOSE;
    }
#endif
    if (event == SOCKOPS_EVENT_NONE)
    {
        return 1;
    }

    // Root cgroup callbacks also cover sockets in container network namespaces.
    u64 ns = sockops_netns();
    if (!ns || ns != bpf_get_netns_cookie(skops)) return 1;

#if !defined(ENABLE_ABUSE_HALF_SYN) && !defined(ENABLE_ABUSE_EMPTY_CONN) && !defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD)
    // Peer-only builds otherwise lack a recorded map ID for crash cleanup.
    u32 zero = 0;
    if (!bpf_map_lookup_elem(&map_stats, &zero)) return 1;
#endif
    u32 saddr = 0;
    int has_v4 = 0;

    if (skops->family == 2) // AF_INET
    {
        // Keep both IPv4 loads at fixed ctx offsets, even in IPv4-only builds.
        saddr = *(const volatile u32 *)&skops->remote_ip4;
        has_v4 = 1;
    }
    else if (skops->family == 10) // AF_INET6 (including dual-stack ::ffff:a.b.c.d)
    {
        u32 w0 = skops->remote_ip6[0];
        u32 w1 = skops->remote_ip6[1];
        u32 w2 = skops->remote_ip6[2];
        u32 w3 = *(const volatile u32 *)&skops->remote_ip6[3];
        if (w0 == 0 && w1 == 0 && w2 == htonl(0x0000FFFFU))
        {
            saddr = w3;
            has_v4 = 1;
        }
#ifdef ENABLE_IPV6
        else
        {
            u32 words[4] = {w0, w1, w2, w3};
            u128 src_ip6;
            __builtin_memcpy(&src_ip6, words, sizeof(src_ip6));
            sockops_handle_peer(skops, 1, &src_ip6, event);
            return 1;
        }
#endif
    }

    if (has_v4)
    {
        sockops_handle_peer(skops, 0, &saddr, event);
    }
    return 1;
}
#endif

#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
// Returns: 1 = external UDP 4-tuple parsed; 0 = intentionally ignored
// (loopback/unspec/multicast/broadcast, port 0, non-UDP, or IPv6 in v4-only);
// -1 = unparseable external packet (truncated, IP options/fragment, IPv6 exthdr).
static __always_inline int udp_skb_key(struct __sk_buff *skb, outbound_udp_key_t *key, int tx)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if (data + 1 > data_end)
    {
        return -1;
    }

    u8 ver = *(u8 *)data >> 4;
    if (ver == 4)
    {
        struct iphdr *iph = data;
        if ((void *)(iph + 1) > data_end) return -1;
        if (iph->protocol != IPPROTO_UDP) return 0;
        // Skip loopback (127/8), unspecified (0/8), and multicast/reserved/broadcast (224/3)
        // endpoints before option/fragment checks: they never traverse NIC XDP and must not
        // pollute the peer LRU or poison a shared socket's passive mask on RX.
        u8 s0 = *((u8 *)&iph->saddr);
        u8 d0 = *((u8 *)&iph->daddr);
        if (IPV4_STAGE1_BOGON(d0, 32, s0, 32))
            return 0;
        if (iph->ihl != 5 || (iph->frag_off & htons(0x3FFF)))
            return -1;
        struct udphdr *udph = (void *)(iph + 1);
        if ((void *)(udph + 1) > data_end) return -1;
        key->local[0] = tx ? iph->saddr : iph->daddr;
        key->remote[0] = tx ? iph->daddr : iph->saddr;
        key->local_port = tx ? udph->source : udph->dest;
        key->remote_port = tx ? udph->dest : udph->source;
        key->family = 4;
    }
#ifdef ENABLE_IPV6
    else if (ver == 6)
    {
        struct ipv6hdr *iph6 = data;
        if ((void *)(iph6 + 1) > data_end) return -1;
        // Skip multicast (ff00::/8) and loopback/unspecified (::, ::1) endpoints.
        if (iph6->daddr.s6_addr[0] == 0xFFU ||
            is_ipv6_unspec_or_loopback(iph6->daddr.s6_addr32) ||
            is_ipv6_unspec_or_loopback(iph6->saddr.s6_addr32))
            return 0;
        if (iph6->nexthdr != IPPROTO_UDP) return -1;
        struct udphdr *udph = (void *)(iph6 + 1);
        if ((void *)(udph + 1) > data_end) return -1;
        __builtin_memcpy(key->local, tx ? &iph6->saddr : &iph6->daddr, 16);
        __builtin_memcpy(key->remote, tx ? &iph6->daddr : &iph6->saddr, 16);
        key->local_port = tx ? udph->source : udph->dest;
        key->remote_port = tx ? udph->dest : udph->source;
        key->family = 6;
    }
#else
    else if (ver == 6)
    {
        return 0;
    }
#endif
    else
    {
        return -1;
    }

    return (key->local_port && key->remote_port) ? 1 : 0;
}

#ifdef ENABLE_UDP_SOCKET_ID
SEC("cgroup/sock_create")
int xdpfw_udp_new(struct bpf_sock *sk)
{
    // Track new sockets from birth. map_stats identifies this link to crash cleanup.
    u32 zero = 0;
    if (sk->protocol == IPPROTO_UDP && udp_egress_active() && bpf_map_lookup_elem(&map_stats, &zero))
        bpf_sk_storage_get(&map_udp_passive, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
    return 1;
}

// Both bits may be real legacy peers. Never clear either on enrollment.
#define UDP_RX_TAG (1ULL << 63)
#define UDP_RX_PENDING (UDP_RX_TAG | 1ULL)

// Collisions only deny new grants. Wildcard servers may reply from another local IP.
static __always_inline u64 udp_rx_bit(const outbound_udp_key_t *key)
{
    u32 h = key->remote_port;
    for (int i = 0; i < 4; i++) h ^= key->remote[i];
    return 1ULL << ((h * 0x9e3779b1U) >> 26);
}

// Read folded history from older builds, but write raw bits for rollback.
static __always_inline int udp_passive(u64 mask, const outbound_udp_key_t *key)
{
    u64 bit = udp_rx_bit(key);
    return (mask & (bit == UDP_RX_TAG ? UDP_RX_PENDING : bit)) != 0;
}

static __always_inline int udp_cold_eligible(struct bpf_sock *sk, const outbound_udp_key_t *key, u64 now, u32 since)
{
    if (!OUTBOUND_UDP_COLD_SEC || !key->cookie) return 0;
    if (since <= 1 || since == ~0U) return 0;
    if (now >= ((u64)since + OUTBOUND_UDP_COLD_SEC) * NANO_TO_SEC && !UDP_SOCKET_UNBOUND_PORT(sk))
        return 0;
    return !is_service_port(0, key->family == 6, ntohs(key->local_port));
}

SEC("cgroup_skb/ingress")
int xdpfw_udp_rx(struct __sk_buff *skb)
{
    struct bpf_sock *sk = skb->sk;
    if (!sk || !(sk = bpf_sk_fullsock(sk)) || sk->protocol != IPPROTO_UDP) return 1;
    // Stay dormant until the UDP hook set (and XDP on cold start) is armed.
    u32 since = udp_egress_active();
    if (!since) return 1;
    u64 *seen = bpf_sk_storage_get(&map_udp_passive, sk, NULL, 0);
    if (seen && *seen == ~0ULL) return 1;

    outbound_udp_key_t key = {0};
    int parsed = udp_skb_key(skb, &key, 0);
    if (parsed <= 0)
    {
        if (parsed < 0)
        {
            // Unparseable external UDP (options/fragments/IPv6 exthdr/truncated): fail closed.
            // A concurrent creator can win and return storage without our initial mask.
            u64 deny = ~0ULL;
            if (!seen) seen = bpf_sk_storage_get(&map_udp_passive, sk, &deny, BPF_SK_STORAGE_GET_F_CREATE);
            if (seen && *seen != deny) __sync_fetch_and_or(seen, deny);
        }
        return 1;
    }
    u64 bit = udp_rx_bit(&key);
    if (seen && (*seen & bit)) return 1;
    key.cookie = bpf_get_socket_cookie(skb);
    if (!seen)
    {
        // An inbound request after expiry must not turn a server reply into
        // a new outbound grant on a socket predating this attachment.
        outbound_udp_val_t *old = bpf_map_lookup_elem(&map_outbound_udp_peer, &key);
        u64 now = bpf_ktime_get_coarse_ns();
        if (old)
        {
            u64 expiry = *(volatile u64 *)&old->expiry;
            if (expiry >= now) return 1;
            if (expiry) __sync_val_compare_and_swap(&old->expiry, expiry, 0);
        }
        // Recording a passive peer alone must not confer enrollment.
        u64 initial = bit;
        if (!udp_cold_eligible(sk, &key, now, since)) initial |= UDP_RX_PENDING;
        seen = bpf_sk_storage_get(&map_udp_passive, sk, &initial, BPF_SK_STORAGE_GET_F_CREATE);
        if (!seen) return 1;
    }
    if (!(*seen & bit) && !outbound_udp_peer_valid(&key, bpf_ktime_get_coarse_ns()))
    {
        // Only the RX that completes the pair can prove it was not a cold tag.
        // TCP and UDP sockets never share a storage entry. Lost proof fails closed.
        u64 prior = __sync_fetch_and_or(seen, bit);
        if ((bit & UDP_RX_PENDING) && (prior & UDP_RX_PENDING) == (UDP_RX_PENDING ^ bit))
            bpf_sk_storage_get(&map_passive_open, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
    }
    return 1;
}
#endif

SEC("cgroup_skb/egress")
int xdpfw_udp_tx(struct __sk_buff *skb)
{
    struct bpf_sock *sk = skb->sk;
    if (!sk) return 1;
#ifdef ENABLE_UDP_SOCKET_ID
    if (!(sk = bpf_sk_fullsock(sk)) || sk->protocol != IPPROTO_UDP) return 1;
#else
    if (sk->state != BPF_TCP_CLOSE) return 1;
#endif
    // Stay inactive until all UDP hooks are pinned (and stop immediately on detach).
    u32 since = udp_egress_active();
    if (!since) return 1;
    outbound_udp_key_t key = {0};
    if (udp_skb_key(skb, &key, 1) <= 0) return 1;
#ifdef ENABLE_UDP_SOCKET_ID
    key.cookie = bpf_get_socket_cookie(skb);
    if (!key.cookie) return 1;
#else
    u32 zero = 0;
    u32 *gen_ptr = bpf_map_lookup_elem(&map_policy, &zero);
    if (!gen_ptr)
    {
        return 1;
    }
    u32 gen = *gen_ptr;
    if (is_service_port_bank(0, key.family == 6, ntohs(key.local_port), gen))
    {
        return 1;
    }

#endif
    u64 now = bpf_ktime_get_coarse_ns();
    u64 ttl_ns = (u64)OUTBOUND_UDP_PEER_TTL_SEC * NANO_TO_SEC;
    u64 new_exp = now + ttl_ns;

    outbound_udp_val_t *cur = bpf_map_lookup_elem(&map_outbound_udp_peer, &key);
    if (cur)
    {
        u64 expiry = *(volatile u64 *)&cur->expiry;
        if (expiry > now + (ttl_ns >> 1)) return 1;
#ifdef ENABLE_UDP_SOCKET_ID
        if (expiry < now)
        {
            if (!expiry) return 1;
            u64 *seen = bpf_sk_storage_get(&map_udp_passive, sk, NULL, 0);
            if (seen)
            {
                if (udp_passive(*seen, &key)) return 1;
            }
            else
            {
                // Only resume a legacy grant live at hook activation.
                if (since <= 1 || expiry < (u64)since * NANO_TO_SEC) return 1;
            }
        }
#endif
        __sync_val_compare_and_swap(&cur->expiry, expiry, new_exp);
        return 1;
    }
#ifdef ENABLE_UDP_SOCKET_ID
    u64 *seen = bpf_sk_storage_get(&map_udp_passive, sk, NULL, 0);
    if (seen && udp_passive(*seen, &key)) return 1;
    int pending = seen && (*seen & UDP_RX_PENDING) == UDP_RX_PENDING;
    if (pending && bpf_sk_storage_get(&map_passive_open, sk, NULL, 0)) pending = 0;
    if (!seen || pending)
    {
        if (!udp_cold_eligible(sk, &key, now, since)) return 1;
        if (!seen) seen = bpf_sk_storage_get(&map_udp_passive, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
        if (!seen || udp_passive(*(volatile u64 *)seen, &key)) return 1;
    }
#endif
    outbound_udp_val_t val = {.expiry = new_exp};
    bpf_map_update_elem(&map_outbound_udp_peer, &key, &val, BPF_NOEXIST);
    return 1;
}
#endif

// Retain enum xdp_reason in BPF BTF for runtime diagnostics (0 runtime overhead).
enum xdp_reason xdp_reason_btf_anchor SEC(".bss") __attribute__((used));

char _license[] SEC("license") = "GPL";

__uint(xsk_prog_version, XDP_DISPATCHER_VERSION) SEC(XDP_METADATA_SECTION);
