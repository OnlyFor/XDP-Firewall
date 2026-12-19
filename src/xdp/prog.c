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

SEC("xdp_prog")
int xdp_prog_main(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    u32 key = 0;
    stats_t *stats = bpf_map_lookup_elem(&map_stats, &key);

    // =========================================================================
    // Stage 0: Ethernet Header & ARP Pre-Filter
    // =========================================================================
    struct ethhdr *eth = data;
    if (unlikely(eth + 1 > (struct ethhdr *)data_end))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_L2_MALFORMED);
        return XDP_DROP;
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
        inc_pkt_stats(stats, XDP_REASON_DROP_L2_PROTO);
        return XDP_DROP;
    }

    struct iphdr *iph = NULL;
    struct ipv6hdr *iph6 = NULL;
    u128 src_ip6 = 0;
    u128 dst_ip6 = 0;

    u8    protocol         = 0;
    u32   l4_offset        = 0;
    u16   l4_len           = 0;
    int   is_pure_syn      = 0;
    u16   src_port         = 0;
    u16   dst_port         = 0;
    int   is_non_ndp_icmp  = 0;

    // Total Ethernet frame length across linear + paged xdp_frags (Linux 5.18+).
    u64 buff_len = bpf_xdp_get_buff_len(ctx);

    // =========================================================================
    // Stage 1: L3 Header Parsing, Sanity, Fragment Rejection & "Not-My-IP" Filter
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
        // 2. Bogon saddr/daddr (0.0.0.0/8, 127.0.0.0/8, multicast/reserved saddr >= 224.0.0.0);
        // 3. LAND attack (saddr == daddr) or cross-protocol IPPROTO_ICMPV6 (58);
        // 4. RFC 3514: Reserved bit (0x8000 "Evil Bit") in frag_off MUST be 0.
        if (unlikely(iph->version != 4 ||
                        iph->ihl < 5 ||
                        iph->ttl == 0 ||
                        tot_len < ihl_len ||
                        (u64)sizeof(struct ethhdr) + tot_len > buff_len ||
                        (void *)iph + ihl_len > data_end ||
                        s_msb == 0 || d_msb == 0 || s_msb == 127 || d_msb == 127 || s_msb >= 0xE0 ||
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

        // Reject MF or a nonzero offset before any rule, cache, or ban. DF alone is fine.
        if (unlikely(frag_off & 0x3FFF))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_L3_FRAG);
            return XDP_DROP;
        }

#ifdef ENABLE_ARP_FILTER
        if (is_arp_filter_enabled() && !is_my_ip4(iph->daddr))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_L3_NOT_MY_IP);
            return XDP_DROP;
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
        memcpy(&dst_ip6, iph6->daddr.in6_u.u6_addr32, sizeof(dst_ip6));

        u16 plen   = ntohs(iph6->payload_len);
        u8  s6_msb = iph6->saddr.in6_u.u6_addr8[0];
        int is_loopback_v6 =
            (iph6->saddr.in6_u.u6_addr32[0] == 0 && iph6->saddr.in6_u.u6_addr32[1] == 0 &&
             iph6->saddr.in6_u.u6_addr32[2] == 0 && iph6->saddr.in6_u.u6_addr32[3] == htonl(1)) ||
            (iph6->daddr.in6_u.u6_addr32[0] == 0 && iph6->daddr.in6_u.u6_addr32[1] == 0 &&
             iph6->daddr.in6_u.u6_addr32[2] == 0 && iph6->daddr.in6_u.u6_addr32[3] == htonl(1));

        if (unlikely(iph6->version != 6 ||
                        iph6->hop_limit == 0 ||
                        (u64)sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + plen > buff_len ||
                        s6_msb == 0xff ||
                        dst_ip6 == 0 ||
                        is_loopback_v6 ||
                        (__builtin_memcmp(&src_ip6, &dst_ip6, sizeof(src_ip6)) == 0)))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_L3_MALFORMED);
            return XDP_DROP;
        }

        protocol = iph6->nexthdr;
        l4_offset = sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
        l4_len = plen;

        // Reject the Fragment header uniformly, including atomic fragments.
        if (unlikely(protocol == IPPROTO_FRAGMENT))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_L3_FRAG);
            return XDP_DROP;
        }

        if (unlikely((src_ip6 == 0 && protocol != IPPROTO_ICMPV6) ||
                        protocol == IPPROTO_ICMP ||
                        protocol == 59))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_L3_MALFORMED);
            return XDP_DROP;
        }

#ifdef ENABLE_NDP_FILTER
        // IPPROTO_ICMPV6 is validated in Stage 4 (NDP uses multicast outer dst_ip6).
        if (protocol != IPPROTO_ICMPV6 && is_ndp_filter_enabled() && !is_my_ip6(&dst_ip6))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_L3_NOT_MY_IP);
            return XDP_DROP;
        }
#endif
    }
#endif

    // Derive L4 from packet base so the verifier tracks bounds after IPv4/IPv6 paths join.
    if (unlikely(l4_offset > sizeof(struct ethhdr) + 60))
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_L3_MALFORMED);
        return XDP_DROP;
    }
    void *l4_hdr = data + l4_offset;

    barrier_var(iph);
#ifdef ENABLE_IPV6
    barrier_var(iph6);
#endif

    u64 now = bpf_ktime_get_coarse_ns();

    // =========================================================================
    // Stage 2: Block Map & IP Range Drop
    // =========================================================================
    int stage_rc = prefilter_block_map(stats, iph, &src_ip6, now);
    if (unlikely(stage_rc >= 0))
    {
        return stage_rc;
    }

    // =========================================================================
    // Stage 3: Pure L3 Protocol Whitelist (TCP / UDP / ICMP / ICMPv6 only)
    // =========================================================================
    if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP &&
        protocol != IPPROTO_ICMP && protocol != IPPROTO_ICMPV6)
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_L3_PROTO);
        return XDP_DROP;
    }

    // =========================================================================
    // Stage 4: ICMPv4 & ICMPv6 / NDP Pre-Filters
    // =========================================================================
#ifdef ENABLE_ARP_FILTER
    if (iph && protocol == IPPROTO_ICMP)
    {
        stage_rc = prefilter_icmp4(stats, iph, l4_hdr, data_end, l4_len, now, &is_non_ndp_icmp);
        if (unlikely(stage_rc >= 0))
        {
            return stage_rc;
        }
    }
#endif
#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
    if (iph6 && protocol == IPPROTO_ICMPV6)
    {
        stage_rc = prefilter_icmp6(stats, iph6, &src_ip6, &dst_ip6, l4_hdr, data_end, l4_len, now, &is_non_ndp_icmp);
        if (unlikely(stage_rc >= 0))
        {
            return stage_rc;
        }
    }
#endif

    // =========================================================================
    // Stage 5: TCP Stateless Pre-Filter
    // =========================================================================
#ifdef ENABLE_TCP_JUNK_FILTER
    if (protocol == IPPROTO_TCP)
    {
        stage_rc = prefilter_tcp_junk(stats, iph, iph6, &src_ip6, &dst_ip6, l4_hdr, data_end,
                                      l4_len, now, &is_pure_syn, &src_port, &dst_port);
        if (unlikely(stage_rc >= 0))
        {
            return stage_rc;
        }
    }
#endif

    // =========================================================================
    // Stage 6: UDP Stateless Pre-Filter
    // =========================================================================
    // Validate the datagram independently of the optional port and address policy.
    if (protocol == IPPROTO_UDP)
    {
        struct udphdr *udp = l4_hdr;
        if (unlikely(l4_len < sizeof(*udp) || (void *)(udp + 1) > data_end ||
                     ntohs(udp->len) < sizeof(*udp) || ntohs(udp->len) > l4_len))
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_UDP_MALFORMED);
            return XDP_DROP;
        }
#ifdef ENABLE_UDP_JUNK_FILTER
        stage_rc = prefilter_udp_junk(stats, iph, iph6, &src_ip6, &dst_ip6, udp, now);
        if (unlikely(stage_rc >= 0)) return stage_rc;
#endif
    }

    // =========================================================================
    // Stage 7: Outbound Bypass, Rate Accounting, Allow Cache & Dynamic Filters
    // =========================================================================
    int has_l4_ports = 0;
    struct tcphdr *tcph = NULL;

#ifdef ENABLE_FILTERS
    int allow_over_rate = 0;
#ifdef ENABLE_ALLOW_CACHE
    int allow_ip_over_rate = 0;
#endif
    u64 udp_id __attribute__((unused)) = 0;
    u16 pkt_len = (buff_len > 65535) ? 65535 : (u16)buff_len;

    struct udphdr *udph = NULL;
    struct icmphdr *icmph = NULL;
    struct icmp6hdr *icmp6h = NULL;

    switch (protocol)
    {
        case IPPROTO_TCP:
            tcph = l4_hdr;
            if (unlikely(l4_len < sizeof(*tcph) ||
                         (void *)(tcph + 1) > data_end ||
                         tcph->doff < 5 ||
                         (u16)(tcph->doff * 4) > l4_len ||
                         (void *)tcph + (tcph->doff * 4) > data_end))
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_TCP_MALFORMED);
                return XDP_DROP;
            }
            src_port = tcph->source;
            dst_port = tcph->dest;
            has_l4_ports = 1;
            is_pure_syn = tcp_is_pure_syn(tcph);
            break;

        case IPPROTO_UDP:
            udph = l4_hdr;
            src_port = udph->source;
            dst_port = udph->dest;
            has_l4_ports = 1;
            break;

        case IPPROTO_ICMP:
            icmph = l4_hdr;
            if (unlikely(l4_len < sizeof(*icmph) || (void *)(icmph + 1) > data_end))
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_ICMP4_INVALID);
                return XDP_DROP;
            }
            break;

#ifdef ENABLE_IPV6
        case IPPROTO_ICMPV6:
            icmp6h = l4_hdr;
            if (unlikely(l4_len < sizeof(*icmp6h) || (void *)(icmp6h + 1) > data_end))
            {
                inc_pkt_stats(stats, XDP_REASON_DROP_ICMP6_INVALID);
                return XDP_DROP;
            }
            break;
#endif
    }

#if defined(ENABLE_ALLOW_CACHE) || defined(ENABLE_OUTBOUND_BYPASS)
    barrier_var(tcph);
    barrier_var(udph);
#endif

    // Update client stats (PPS/BPS) for external inbound traffic only.
    u64 ip_pps = 0;
    u64 ip_bps = 0;
    u64 flow_pps = 0;
    u64 flow_bps = 0;

#ifdef ENABLE_OUTBOUND_BYPASS
    int outbound_match = is_local_outbound_flow(ctx, iph, iph6, &src_ip6, &dst_ip6, tcph, udph);
#ifdef ENABLE_TCP_JUNK_FILTER
    // Reject before shield updates, logging, cache lookup or rule evaluation.
    if (unlikely(tcph && tcph->syn && tcph->ack && (tcph->cwr || tcp_ae(tcph))))
    {
        // A lost final ACK can cause a retransmission. Let TCP validate it
        // without refreshing trust or logging another handshake.
        if (outbound_match == OUTBOUND_MATCH_TCP_SYN_ACK_ESTABLISHED)
        {
            inc_pkt_stats(stats, XDP_REASON_ALLOW_OUTBOUND);
            return XDP_PASS;
        }
        if (outbound_match != OUTBOUND_MATCH_TCP_NEW)
        {
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_BAD_CWR);
            return XDP_DROP;
        }
    }
#endif
    if (outbound_match && outbound_match != OUTBOUND_MATCH_UDP_UNCONN)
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
        inc_pkt_stats(stats, XDP_REASON_ALLOW_OUTBOUND);
        return XDP_PASS;
    }
#ifdef ENABLE_OUTBOUND_UDP_UNCONN
    int unconn_rl_defer = 0;
    if (outbound_match == OUTBOUND_MATCH_UDP_UNCONN)
    {
        int unconn_res = handle_outbound_udp_unconn(stats, iph, iph6, &src_ip6, &dst_ip6,
                                                    src_port, dst_port, protocol, pkt_len, now,
                                                    &ip_pps, &ip_bps, &flow_pps, &flow_bps);
        if (likely(unconn_res >= 0))
        {
            return unconn_res;
        }
        unconn_rl_defer = unconn_res;
    }
#endif
#endif

#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    if (likely(!unconn_rl_defer))
    {
#endif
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
    if (rl_exceeds(flow_pps, flow_bps, ALLOW_CACHE_MAX_FLOW_PPS, ALLOW_CACHE_MAX_FLOW_BPS))
    {
        allow_over_rate = 1;
    }
#endif
#ifdef ENABLE_RL_IP
    if (rl_exceeds(ip_pps, ip_bps, ALLOW_CACHE_MAX_IP_PPS, ALLOW_CACHE_MAX_IP_BPS))
    {
        allow_over_rate = 1;
        allow_ip_over_rate = 1;
    }
#endif

#ifdef ENABLE_PERCPU_LRU
    // Rate counters are CPU-local. Only inbound UDP needs the shared token.
    if (protocol == IPPROTO_UDP && !allow_over_rate)
    {
        udp_admission_t *source = NULL;
        if (iph) source = bpf_map_lookup_elem(&map_udp_id, &iph->saddr);
#ifdef ENABLE_IPV6
        else if (iph6) source = bpf_map_lookup_elem(&map_udp_id6, &src_ip6);
#endif
        if (source) udp_id = *(const volatile u64 *)&source->udp_id;
    }
#endif
    // UDP without an admission token cannot hit. Over-rate packets must
    // still evict a previously cached tuple, even without a token snapshot.
    if (has_l4_ports && !is_pure_syn && (protocol != IPPROTO_UDP || udp_id || allow_over_rate))
    {
        u64 ports_proto = ((u64)protocol << 32) | ((u64)dst_port << 16) | (u64)src_port;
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
            inc_pkt_stats(stats, XDP_REASON_ALLOW_CACHE);
            return XDP_PASS;
        }
    }
#endif
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    }
#endif

    u32 generation = policy_generation();
    rule_ctx_t rule = {0};
    rule.bank = (generation & 1) * MAX_FILTERS;
    // Reuse these fields after matching. Keeping separate copies live
    // across the bpf_loop callback can exceed the BPF stack limit.
    rule.flow_pps = flow_pps;
    rule.flow_bps = flow_bps;
    rule.ip_pps = ip_pps;
    rule.ip_bps = ip_bps;
    rule.pkt_len = pkt_len;
    rule.iph = iph;
    rule.tcph = tcph;
    rule.udph = udph;
    rule.iph6 = iph6;
    rule.icmp = icmph ? (const u8 *)icmph : (const u8 *)icmp6h;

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
    // Reload the unchanged pointers instead of spilling duplicate copies
    // across the callback. The inline rule loop needs no such reload.
    iph = rule.iph;
    iph6 = rule.iph6;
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
        inc_pkt_stats(stats, XDP_REASON_DROP_POLICY_SWITCH);
        return XDP_DROP;
    }

#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    if (unlikely(unconn_rl_defer))
    {
        return finish_outbound_udp_unconn_defer(stats, iph, iph6, &src_ip6, &dst_ip6,
                                                src_port, dst_port, now,
                                                rule.ip_pps ? rule.ip_pps : rule.flow_pps,
                                                unconn_rl_defer, &rule);
    }
#endif

#ifdef ENABLE_ALLOW_CACHE
    // Covers cache misses, new tuples and traffic without ports (e.g. ICMP).
    // Keep explicit source ALLOW priority and revoke only the inbound shield on
    // IP-level soft rate-limit excess, leaving single-flow excess to evict only its tuple.
    if (unlikely(allow_ip_over_rate) && !(rule.matched && rule.action && rule.has_src_ip))
    {
        revoke_inbound_allow_shield(iph, iph6, &src_ip6);
    }
#endif

    if (rule.matched)
    {
        if (rule.action == 0)
        {
            return handle_filter_drop(stats, iph, iph6, &src_ip6, &dst_ip6,
                                      src_port, dst_port, protocol, now,
                                      has_l4_ports, allow_over_rate, &rule);
        }

        int guard_mode = ALLOW_GUARD_NORMAL;
        stage_rc = check_allow_guards(ctx, stats, iph, iph6, &src_ip6, &dst_ip6, l4_offset, now,
                                      protocol, tcph, has_l4_ports, src_port, dst_port,
                                      is_pure_syn, is_non_ndp_icmp,
                                      rule.has_src_ip, &guard_mode);
        if (unlikely(stage_rc >= 0))
        {
            return stage_rc;
        }

        int cached = 0;
#ifdef ENABLE_ALLOW_CACHE
        int will_cache = (rule.allow_time > 0 && has_l4_ports && !is_pure_syn &&
                            !allow_over_rate && guard_mode == ALLOW_GUARD_NORMAL);
        if (will_cache && likely(generation == policy_generation()))
        {
            allow_value_t entry = {.expires = now + rule.allow_time * NANO_TO_SEC,
                                    .generation = generation, .admission_id = udp_id};
            u64 ports_proto = ((u64)protocol << 32) | ((u64)dst_port << 16) | (u64)src_port;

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
            log_filter_msg(iph, iph6, src_port, dst_port, protocol, now,
                            rule.ip_pps, rule.ip_bps, rule.flow_pps, rule.flow_bps, rule.pkt_len,
                            (int)rule.matched_id, FILTER_LOG_FLAG_RULE_SNAPSHOT | FILTER_LOG_FLAG_RULE_ALLOW,
                            cached ? rule.allow_time : 0);
        }
#else
        (void)cached;
#endif

        if (unlikely(guard_mode == ALLOW_GUARD_ORPHAN_ACK))
        {
            inc_pkt_stats(stats, XDP_REASON_PASS_TCP_ORPHAN_ACK);
        }
        else if (unlikely(guard_mode == ALLOW_GUARD_NO_LISTENER))
        {
            inc_pkt_stats(stats, XDP_REASON_PASS_CLOSED_PORT);
        }
        else
        {
            inc_pkt_stats(stats, XDP_REASON_ALLOW_FILTER);
        }
        return XDP_PASS;
    }
#endif

    int default_guard = ALLOW_GUARD_NORMAL;
    stage_rc = check_allow_guards(ctx, stats, iph, iph6, &src_ip6, &dst_ip6, l4_offset, now,
                                  protocol, tcph, has_l4_ports, src_port, dst_port,
                                  is_pure_syn, is_non_ndp_icmp,
                                  0, &default_guard);
    if (unlikely(stage_rc >= 0))
    {
        return stage_rc;
    }

    if (unlikely(default_guard == ALLOW_GUARD_ORPHAN_ACK))
    {
        inc_pkt_stats(stats, XDP_REASON_PASS_TCP_ORPHAN_ACK);
    }
    else if (unlikely(default_guard == ALLOW_GUARD_NO_LISTENER))
    {
        inc_pkt_stats(stats, XDP_REASON_PASS_CLOSED_PORT);
    }
    else if (protocol == IPPROTO_TCP)
    {
        inc_pkt_stats(stats, XDP_REASON_PASS_DEFAULT_TCP);
    }
    else if (protocol == IPPROTO_UDP)
    {
        inc_pkt_stats(stats, XDP_REASON_PASS_DEFAULT_UDP);
    }
    else
    {
        inc_pkt_stats(stats, XDP_REASON_PASS_DEFAULT_ICMP);
    }
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";

__uint(xsk_prog_version, XDP_DISPATCHER_VERSION) SEC(XDP_METADATA_SECTION);
