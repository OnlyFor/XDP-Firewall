// Outbound bypass, allow cache, IP shield, UDP admission/confirmation, block merge, and rate rollover tests.
#include "packets_harness.h"

static void test_tuple_keys(void)
{
    u16 sport = htons(0x1234), dport = htons(0xabcd);
    u64 packed = pack_ports_proto(sport, dport, IPPROTO_UDP);
    assert((u32)packed == pack_ports(sport, dport));
    assert((packed >> 32) == IPPROTO_UDP);

    // Cache operations travel in the upper bits and must never enter map keys.
    packed |= 0xffffffULL << 40;
    allow_key4_t key4, expected4 = {.src_ip = htonl(0xc0000201), .dst_ip = htonl(0xc6336402),
                                   .src_port = sport, .dst_port = dport, .protocol = IPPROTO_UDP};
    memset(&key4, 0xff, sizeof(key4));
    init_allow_key4(&key4, expected4.src_ip, expected4.dst_ip, packed);
    assert(!memcmp(&key4, &expected4, sizeof(key4)));
#ifdef ENABLE_IPV6
    allow_key6_t key6, expected6 = {.src_ip6 = ((u128)1 << 96) | 2, .dst_ip6 = ((u128)3 << 96) | 4,
                                   .src_port = sport, .dst_port = dport, .protocol = IPPROTO_UDP};
    memset(&key6, 0xff, sizeof(key6));
    init_allow_key6(&key6, &expected6.src_ip6, &expected6.dst_ip6, packed);
    assert(!memcmp(&key6, &expected6, sizeof(key6)));
#endif
}


#ifdef ENABLE_OUTBOUND_BYPASS
#ifdef ENABLE_TCP_JUNK_FILTER
static void test_accecn(void *packet, size_t len, struct tcphdr *tcp)
{
    const struct tcphdr saved = *tcp;
    int blocks = mock_block_updates;
    u64 allowed = counters.cnt[XDP_REASON_ALLOW_OUTBOUND];
    u64 rejected = counters.cnt[XDP_REASON_DROP_TCP_BAD_CWR];
    const u32 closing[] = {BPF_TCP_FIN_WAIT1, BPF_TCP_FIN_WAIT2, BPF_TCP_CLOSE_WAIT,
                           BPF_TCP_CLOSING, BPF_TCP_LAST_ACK, BPF_TCP_TIME_WAIT};
    tcp->syn = tcp->ack = 1;
    for (int ace = 2; ace <= 7; ace++)
    {
        ((u8 *)tcp)[12] = (tcp->doff << 4) | (ace >> 2);
        tcp->cwr = (ace >> 1) & 1;
        tcp->ece = ace & 1;
        int valid = ace != 5 && ace != 7;
        int lookups = mock_lookup_calls, releases = mock_sock_releases;
        mock_sock.state = BPF_TCP_SYN_SENT;
        assert(run(packet, len) == (valid ? XDP_PASS : XDP_DROP));
        assert(mock_lookup_calls == lookups + valid && mock_sock_releases == releases + valid);
        mock_reset_allow_ip();
        int logs = mock_log_submits, shields = mock_shield_lookups;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(run(packet, len) == (valid ? XDP_PASS : XDP_DROP));
        assert(mock_shield_lookups == shields);
        assert(mock_lookup_calls == lookups + 2 * valid && mock_sock_releases == releases + 2 * valid);
        for (size_t i = 0; i < sizeof(closing) / sizeof(*closing); i++)
        {
            mock_sock.state = closing[i];
            assert(run(packet, len) == XDP_DROP);
        }
        assert(mock_log_submits == logs && !mock_allow_ip[0].used && !mock_allow[0].used);
#ifdef ENABLE_IPV6
        assert(!mock_allow_ip6[0].used && !mock_allow6[0].used);
#endif
        mock_has_sock = 0;
        assert(run(packet, len) == XDP_DROP);
        mock_has_sock = 1;
    }
    assert(counters.cnt[XDP_REASON_ALLOW_OUTBOUND] == allowed + 8);
    assert(counters.cnt[XDP_REASON_DROP_TCP_BAD_CWR] == rejected + 10 + 6 * (sizeof(closing) / sizeof(*closing)));
    // Both ordinary and classic ECN fallback replies still use the existing path.
    *tcp = saved;
    tcp->syn = tcp->ack = 1;
    mock_sock.state = BPF_TCP_SYN_SENT;
    assert(run(packet, len) == XDP_PASS);
    tcp->ece = 1;
    assert(run(packet, len) == XDP_PASS);
    assert(counters.cnt[XDP_REASON_ALLOW_OUTBOUND] == allowed + 10);
    assert(mock_block_updates == blocks);
    *tcp = saved;
}
#endif

static void test_outbound_bypass(void)
{
    // Outbound bypass regression tests (TCP via bpf_skc_lookup_tcp including TIME_WAIT,
    // connected UDP via bpf_sk_lookup_udp, port-range fast path, IPv6, rate-limit bypass, and allow-IP shield).
    _Alignas(8) unsigned char ob_storage[130] = {0};
    unsigned char *ob_pkt = ob_storage + 2;
    struct ethhdr *ob_eth = (void *)ob_pkt;
    struct iphdr *ob_ip = (void *)(ob_eth + 1);
    struct tcphdr *ob_tcp = (void *)(ob_ip + 1);
    size_t tcp4_len = sizeof(*ob_eth) + sizeof(*ob_ip) + sizeof(*ob_tcp);

    // Configure a catch-all drop filter so only outbound bypass can return XDP_PASS.
    blocked = 0;
    mock_time_ns = NANO_TO_SEC;
    mock_reset_allow_ip();
#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    mock_reset_ob_log();
#endif
    filter = (filter_t){.set = 1, .action = 0};

    ob_eth->h_proto = htons(ETH_P_IP);
    ob_ip->version = 4;
    ob_ip->ihl = 5;
    ob_ip->ttl = 64;
    ob_ip->tot_len = htons((u16)(sizeof(*ob_ip) + sizeof(*ob_tcp)));
    ob_ip->protocol = IPPROTO_TCP;
    ob_ip->saddr = htonl(0x01010101); // 1.1.1.1 (remote)
    ob_ip->daddr = htonl(0xcb007101); // 203.0.113.1 (local)
    ob_tcp->source = htons(443);
    ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
    ob_tcp->doff = 5;
    ob_tcp->ack = 1;

#ifdef ENABLE_IP_RANGE_DROP
    // A live prefix deny takes precedence over even an established outbound socket.
    {
        u64 range = 0;
        mock_range = &range;
        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        int before = mock_lookup_calls, shields = mock_shield_lookups;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP && mock_lookup_calls == before);
        assert(mock_shield_lookups == shields);
        mock_range = NULL;
    }
#endif
    // Allowed TCP outbound states (including TIME_WAIT) must pass and release sk.
    const u32 tcp_allow_states[] = {
        BPF_TCP_ESTABLISHED,
        BPF_TCP_SYN_SENT,
        BPF_TCP_FIN_WAIT1,
        BPF_TCP_FIN_WAIT2,
        BPF_TCP_CLOSE_WAIT,
        BPF_TCP_CLOSING,
        BPF_TCP_LAST_ACK,
        BPF_TCP_TIME_WAIT,
    };
    mock_has_sock = 1;
    for (size_t i = 0; i < sizeof(tcp_allow_states) / sizeof(tcp_allow_states[0]); i++)
    {
        int prev_lookups = mock_lookup_calls;
        int prev_releases = mock_sock_releases;
        int prev_logs = mock_log_submits;
        u64 prev_ob_cnt = counters.cnt[XDP_REASON_ALLOW_OUTBOUND];
        mock_sock.state = tcp_allow_states[i];
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_OUTBOUND] == prev_ob_cnt + 1);
        assert(mock_lookup_calls == prev_lookups + 1);
        assert(mock_sock_releases == prev_releases + 1);
        assert(mock_last_lookup_is_tcp == 1);
        assert(mock_last_tuple_size == sizeof(mock_last_tuple.ipv4));
        assert(mock_last_tuple.ipv4.saddr == ob_ip->saddr);
        assert(mock_last_tuple.ipv4.daddr == ob_ip->daddr);
        assert(mock_last_tuple.ipv4.sport == ob_tcp->source);
        assert(mock_last_tuple.ipv4.dport == ob_tcp->dest);
        assert(mock_last_netns == (u64)BPF_F_CURRENT_NETNS);
        assert(mock_last_flags == 0);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        // Pure ACK (non-SYN+ACK) packets never trigger outbound bypass logging, even in SYN_SENT.
        assert(mock_log_submits == prev_logs);
#else
        (void)prev_logs;
#endif
    }

    // TCP SYN_SENT with SYN+ACK logs once per 1s cache window and is throttled on duplicates.
    ob_tcp->syn = 1;
    ob_tcp->ack = 1;
    mock_sock.state = BPF_TCP_SYN_SENT;
    {
        int prev_releases = mock_sock_releases;
        int prev_logs = mock_log_submits;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(mock_sock_releases == prev_releases + 1);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.filter_id == OUTBOUND_BYPASS_LOG_ID);
        assert(mock_log_event.src_ip == ob_ip->saddr);
        assert(mock_log_event.dst_ip == ob_ip->daddr);
        assert(mock_log_event.src_port == ob_tcp->source);
        assert(mock_log_event.dst_port == ob_tcp->dest);
        assert(mock_log_event.protocol == IPPROTO_TCP);

        // Cache throttles duplicate SYN+ACK within 1s, then allows again after 1s.
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(mock_log_submits == prev_logs);
        mock_time_ns += 2 * NANO_TO_SEC;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(mock_log_submits == prev_logs + 1);
#else
        (void)prev_logs;
#endif
    }
#ifdef ENABLE_TCP_JUNK_FILTER
    test_accecn(ob_pkt, tcp4_len, ob_tcp);
    // Even an explicit allow cannot turn a stray handshake into a trusted reply.
    mock_reset_allow_ip();
    filter = (filter_t){.set = 1, .action = 1, .allow_time = 60,
                        .ip = {.do_src_ip = 1, .src_ip = ob_ip->saddr, .src_cidr = 32}};
    mock_has_sock = 0;
    ob_tcp->cwr = 1;
    assert(run(ob_pkt, tcp4_len) == XDP_DROP);
    assert(!mock_allow_ip[0].used && !mock_allow[0].used);
    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_SYN_SENT;
    assert(run(ob_pkt, tcp4_len) == XDP_PASS);
    assert(!mock_allow[0].used);
#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
    assert(mock_allow_ip[0].used && mock_allow_ip[0].val.outbound_expires > mock_time_ns);
    assert(!mock_allow_ip[0].val.inbound.admission_id);
#endif
    ob_tcp->cwr = 0;
    filter = (filter_t){.set = 1, .action = 0};
#endif
    ob_tcp->syn = 0;

    // Disallowed TCP states must fall through to drop filter and still release sk.
    const u32 tcp_deny_states[] = {
        BPF_TCP_LISTEN,
        BPF_TCP_SYN_RECV,
        BPF_TCP_NEW_SYN_RECV,
        BPF_TCP_CLOSE,
    };
    for (size_t i = 0; i < sizeof(tcp_deny_states) / sizeof(tcp_deny_states[0]); i++)
    {
        int prev_releases = mock_sock_releases;
        mock_sock.state = tcp_deny_states[i];
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_sock_releases == prev_releases + 1);
    }

    // Upper boundary port is accepted; out-of-range ports skip lookup completely.
    mock_sock.state = BPF_TCP_ESTABLISHED;
    ob_tcp->dest = htons(OUTBOUND_PORT_MAX);
    assert(run(ob_pkt, tcp4_len) == XDP_PASS);

    int prev_lookups = mock_lookup_calls;
    u16 below_min = OUTBOUND_PORT_MIN - 1;
#ifdef ENABLE_TCP_JUNK_FILTER
    while (below_min > 1 && is_tcp_junk_port(below_min))
    {
        below_min--;
    }
#endif
    ob_tcp->dest = htons(below_min);
    assert(run(ob_pkt, tcp4_len) == XDP_DROP);
    assert(mock_lookup_calls == prev_lookups);

#if OUTBOUND_PORT_MAX < 65535
    u16 above_max = OUTBOUND_PORT_MAX + 1;
#ifdef ENABLE_TCP_JUNK_FILTER
    while (above_max < 65535 && is_tcp_junk_port(above_max))
    {
        above_max++;
    }
#endif
    ob_tcp->dest = htons(above_max);
    assert(run(ob_pkt, tcp4_len) == XDP_DROP);
    assert(mock_lookup_calls == prev_lookups);
#endif

    // No matching socket -> drop without calling bpf_sk_release.
    ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
    mock_has_sock = 0;
    int prev_releases = mock_sock_releases;
    assert(run(ob_pkt, tcp4_len) == XDP_DROP);
    assert(mock_sock_releases == prev_releases);

#if defined(ENABLE_RL_FLOW) || defined(ENABLE_RL_IP)
    // Outbound bypass runs BEFORE rate-limit maps: high-rate local outbound traffic is never
    // throttled and never increments or pollutes inbound ip/flow PPS/BPS counters.
    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_ESTABLISHED;
#ifdef ENABLE_RL_FLOW
    mock_use_flow_stats = 1;
    mock_flow_stats.pps = 1000000;
    mock_flow_stats.bps = 1000000000ULL;
    mock_flow_stats.next_update = mock_now() + NANO_TO_SEC;
#endif
#ifdef ENABLE_RL_IP
    mock_use_ip_stats = 1;
    mock_ip_stats.pps = 1000000;
    mock_ip_stats.bps = 1000000000ULL;
    mock_ip_stats.next_update = mock_now() + NANO_TO_SEC;
#endif
    assert(run(ob_pkt, tcp4_len) == XDP_PASS);
#ifdef ENABLE_RL_FLOW
    assert(mock_flow_stats.pps == 1000000);
    assert(mock_flow_stats.bps == 1000000000ULL);
    mock_use_flow_stats = 0;
#endif
#ifdef ENABLE_RL_IP
    assert(mock_ip_stats.pps == 1000000);
    assert(mock_ip_stats.bps == 1000000000ULL);
    mock_use_ip_stats = 0;
#endif

    // Non-outbound inbound traffic still enters rate-limit maps normally.
    mock_has_sock = 0;
#ifdef ENABLE_RL_FLOW
    mock_use_flow_stats = 1;
    mock_flow_stats.pps = 10;
    mock_flow_stats.bps = 1000;
    mock_flow_stats.next_update = mock_now() + NANO_TO_SEC;
    assert(run(ob_pkt, tcp4_len) == XDP_DROP);
    assert(mock_flow_stats.pps == 11);
    assert(mock_last_flow_key.ip == ob_ip->saddr);
    assert(mock_last_flow_key.src_port == ob_tcp->source);
    assert(mock_last_flow_key.dst_port == ob_tcp->dest);
    assert(mock_last_flow_key.protocol == IPPROTO_TCP);
    mock_use_flow_stats = 0;
#endif
#endif

    // Connected UDP passes (BPF_TCP_ESTABLISHED); unconnected UDP drops (BPF_TCP_CLOSE).
    struct udphdr *ob_udp = (void *)(ob_ip + 1);
    size_t udp4_len = sizeof(*ob_eth) + sizeof(*ob_ip) + sizeof(*ob_udp);
    memset(ob_udp, 0, sizeof(*ob_udp));
    ob_ip->tot_len = htons((u16)(sizeof(*ob_ip) + sizeof(*ob_udp)));
    ob_ip->protocol = IPPROTO_UDP;
    ob_udp->source = htons(53);
    ob_udp->dest = htons(OUTBOUND_PORT_MIN);
    ob_udp->len = htons(sizeof(*ob_udp));

    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_ESTABLISHED;
    prev_releases = mock_sock_releases;
    int prev_logs = mock_log_submits;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_last_lookup_is_tcp == 0);
    assert(mock_sock_releases == prev_releases + 1);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    // First packet of a connected UDP flow logs once.
    assert(mock_log_submits == prev_logs + 1);
    assert(mock_log_event.filter_id == OUTBOUND_BYPASS_LOG_ID);
    assert(mock_log_event.protocol == IPPROTO_UDP);

    // Subsequent packets stay silent across 1s flow_pps resets while within idle window.
    prev_logs = mock_log_submits;
    mock_time_ns += 2 * NANO_TO_SEC;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_log_submits == prev_logs);

    // Activity past half the idle TTL slides the expiry forward without re-logging.
    u64 udp_idle_ns = (u64)OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME * NANO_TO_SEC;
    mock_time_ns += (udp_idle_ns / 2) + NANO_TO_SEC;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_log_submits == prev_logs);

    // Past the original deadline (but still within the slid deadline) remains silent.
    mock_time_ns += (udp_idle_ns / 2) + NANO_TO_SEC;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_log_submits == prev_logs);

    // Once idle for >= OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME, a new packet logs once again.
    mock_time_ns += udp_idle_ns + NANO_TO_SEC;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_log_submits == prev_logs + 1);

#if OUTBOUND_PORT_MAX > OUTBOUND_PORT_MIN
    // A second connected UDP flow on another local port logs independently.
    prev_logs = mock_log_submits;
    ob_udp->dest = htons(OUTBOUND_PORT_MIN + 1);
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_log_submits == prev_logs + 1);
    ob_udp->dest = htons(OUTBOUND_PORT_MIN);
#endif
#else
    (void)prev_logs;
#endif

    mock_sock.state = BPF_TCP_CLOSE;
    prev_releases = mock_sock_releases;
#ifdef ENABLE_OUTBOUND_UDP_UNCONN
    // Port range is checked before lookup even with a matching unconnected socket.
    ob_udp->dest = htons(OUTBOUND_PORT_MIN - 1);
    assert(is_local_outbound_flow(NULL, ob_ip, NULL, NULL, NULL, NULL, ob_udp, ob_udp->source, ob_udp->dest) == OUTBOUND_MATCH_NONE);
    assert(mock_sock_releases == prev_releases);
    ob_udp->dest = htons(OUTBOUND_PORT_MIN);
    // Unconnected ephemeral UDP (BPF_TCP_CLOSE): passes within dedicated OUTBOUND_UDP_UNCONN_*
    // limits, is rate-accounted, does NOT grant map_allow_ip shield, and flags log as unconn.
    mock_reset_allow_ip();
    mock_reset_ob_log();
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
    mock_reset_udp_port_stats();
#endif
    prev_logs = mock_log_submits;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_sock_releases == prev_releases + 1);
    assert(lookup(&map_allow_ip, &ob_ip->saddr) == NULL);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    assert(mock_log_submits == prev_logs + 1);
    assert((mock_log_event.flags & FILTER_LOG_FLAG_OUTBOUND_UNCONN) != 0);
    assert(mock_log_event.src_ip == ob_ip->saddr);
    assert(mock_log_event.src_port == ob_udp->source);
    // Unconnected UDP logs deduplicate by local endpoint (0, dst_ip, 0, dst_port, UDP):
    // varying src_port or src_ip to the same local port must NOT emit extra logs,
    // while a different local port still logs once.
    {
        u16 saved_sport = ob_udp->source;
        u32 saved_saddr_log = ob_ip->saddr;
        ob_udp->source = htons(5354);
        assert(run(ob_pkt, udp4_len) == XDP_PASS);
        assert(mock_log_submits == prev_logs + 1);
        ob_ip->saddr = htonl(0xc6336477);
        ob_udp->source = htons(5356);
        assert(run(ob_pkt, udp4_len) == XDP_PASS);
        assert(mock_log_submits == prev_logs + 1);
        ob_udp->dest = htons(OUTBOUND_PORT_MIN + 1);
        assert(run(ob_pkt, udp4_len) == XDP_PASS);
        assert(mock_log_submits == prev_logs + 2);
        assert(mock_log_event.src_ip == ob_ip->saddr);
        assert(mock_log_event.src_port == ob_udp->source);
        ob_udp->dest = htons(OUTBOUND_PORT_MIN);
        ob_udp->source = saved_sport;
        ob_ip->saddr = saved_saddr_log;
    }
#endif
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
    // High inbound map_ip_stats (e.g. 450 Mbps / 50k PPS on inbound 443) must NOT cross-talk
    // with unconnected outbound UDP, because unconnected UDP tracks per-IP stats separately.
#ifdef ENABLE_RL_IP
    mock_use_ip_stats = 1;
    mock_ip_stats.pps = 50000;
    mock_ip_stats.bps = 56000000;
    mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    mock_use_ip_stats = 0;
#endif
#if OUTBOUND_UDP_UNCONN_MAX_IP_BPS > 0
    // Tier 1 (soft limit): over dedicated OUTBOUND_UDP_UNCONN_MAX_IP_BPS but below Tier 2
    // BLOCK_IP_BPS -> drop-only (fail-closed even without a Stage 7 DROP rule), does NOT ban,
    // does NOT revoke map_allow_ip, and does NOT charge the shared per-port bucket.
    filter_t saved_unconn_f = filter;
    filter = (filter_t){0}; // no Stage 7 DROP rule at all -> must still fail-closed!
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
    u32 unconn_port_bkt = OUTBOUND_PORT_MIN & (OUTBOUND_UDP_UNCONN_PORT_BUCKETS - 1);
    u64 pre_port_pps = OUTBOUND_UDP_UNCONN_PORT_MAX_PPS > 0 ? OUTBOUND_UDP_UNCONN_PORT_MAX_PPS : 1;
    u64 pre_port_bps = OUTBOUND_UDP_UNCONN_PORT_MAX_BPS;
    mock_outbound_udp_port_stats[unconn_port_bkt].pps = pre_port_pps;
    mock_outbound_udp_port_stats[unconn_port_bkt].bps = pre_port_bps;
    mock_outbound_udp_port_stats[unconn_port_bkt].next_update = mock_time_ns + NANO_TO_SEC;
#endif
    mock_use_udp_unconn_ip_stats = 1;
    mock_udp_unconn_ip_stats.pps = 1;
    mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_MAX_IP_BPS;
    mock_udp_unconn_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
    int prev_blocks_u4 = mock_block_updates;
    prev_logs = mock_log_submits;
    u64 prev_u4_soft = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_SOFT];
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    mock_use_udp_unconn_ip_stats = 0;
    filter = saved_unconn_f;
    assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_SOFT] == prev_u4_soft + 1);
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
    // Tier-1 dropped packet must not charge or saturate the shared port bucket.
    assert(mock_outbound_udp_port_stats[unconn_port_bkt].pps == pre_port_pps);
    assert(mock_outbound_udp_port_stats[unconn_port_bkt].bps == pre_port_bps);
    mock_reset_udp_port_stats();
#endif
#if defined(ENABLE_OUTBOUND_UDP_UNCONN_BLOCK) && (OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS == 0 || OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS > OUTBOUND_UDP_UNCONN_MAX_IP_BPS + 64)
    assert(mock_block_updates == prev_blocks_u4);
#ifdef ENABLE_FILTER_LOGGING
    assert(mock_log_submits == prev_logs);
#endif
#endif

#if defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD) && defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_OUTBOUND_UDP_UNCONN_BLOCK) && (OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS > 0)
    // Explicit src_ip ALLOW whitelist MUST exempt trusted peers even above Tier-2 BLOCK_IP_BPS
    // (passes without banning or revoking map_allow_ip).
    u64 dual_exp = mock_time_ns + (u64)OUTBOUND_BYPASS_ALLOW_IP_TIME * NANO_TO_SEC;
    assert(update(&map_allow_ip, &ob_ip->saddr, &(shield_value_t){.inbound = {.expires = dual_exp, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
    filter_t saved_wl_f = filter;
    filter = (filter_t){0};
    filter.set = 1;
    filter.enabled = 1;
    filter.action = 1;
    filter.ip.do_src_ip = 1;
    filter.ip.src_ip = ob_ip->saddr;
    filter.ip.src_cidr = 32;
    mock_use_udp_unconn_ip_stats = 1;
    mock_udp_unconn_ip_stats.pps = 1;
    mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS;
    mock_udp_unconn_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
    prev_blocks_u4 = mock_block_updates;
    u64 prev_unconn_allow = counters.cnt[XDP_REASON_ALLOW_OUTBOUND_UNCONN];
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(counters.cnt[XDP_REASON_ALLOW_OUTBOUND_UNCONN] == prev_unconn_allow + 1);
    assert(mock_block_updates == prev_blocks_u4);
    assert(lookup(&map_allow_ip, &ob_ip->saddr) != NULL);
    filter = saved_wl_f;

    // Non-whitelisted shielded peer exceeding Tier-2 (> OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS)
    // revokes map_allow_ip and bans into map_block so a flooder is silenced at Stage 2.
    filter.block_time = 60;
#if OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS > OUTBOUND_UDP_UNCONN_MAX_IP_BPS
    // Exactly at the hard limit is still Tier 1. Even this dropped packet
    // counts toward the next packet's ban in the same window.
    mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS - udp4_len;
    assert(run(ob_pkt, udp4_len) == XDP_DROP && mock_block_updates == prev_blocks_u4);
    assert(mock_udp_unconn_ip_stats.bps == OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS);
    assert(lookup(&map_allow_ip, &ob_ip->saddr));
#endif
#ifdef ENABLE_UDP_UNCONN_CONFIRM
    assert(!(u32)mock_unconn_entry.hard_history); // whitelist and Tier 1 did not arm
    replace_unconn_during_scan = 1;
    assert(run(ob_pkt, udp4_len) == XDP_DROP && !replace_unconn_during_scan);
    assert(!(u32)mock_unconn_entry.hard_history && mock_block_updates == prev_blocks_u4);
    mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS;
    assert(run(ob_pkt, udp4_len) == XDP_DROP && mock_block_updates == prev_blocks_u4);
    assert((u32)mock_unconn_entry.hard_history == NANO_TO_SEC + 1);
    assert(run(ob_pkt, udp4_len) == XDP_DROP && mock_block_updates == prev_blocks_u4);
    assert(lookup(&map_allow_ip, &ob_ip->saddr));
    mock_time_ns = mock_udp_unconn_ip_stats.next_update + 1;
    assert(run(ob_pkt, udp4_len) == XDP_PASS); // actual window rollover
    mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS;
#endif
    u64 failed_before = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD_FAILED];
    u64 applied_before = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD];
    mock_block_failure = 1;
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD_FAILED] == failed_before + 1);
    assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD] == applied_before);
    assert(!lookup(&map_allow_ip, &ob_ip->saddr));
    mock_block_failure = 0;
    assert(!update(&map_allow_ip, &ob_ip->saddr, &(shield_value_t){.outbound_expires = dual_exp}, BPF_ANY));
    mock_udp_unconn_ip_stats.pps = 1;
    mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS;
    mock_udp_unconn_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
    prev_blocks_u4 = mock_block_updates;
    prev_logs = mock_log_submits;
    u64 prev_u4_hard = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD];
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    mock_use_udp_unconn_ip_stats = 0;
    filter.block_time = 0;
    assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD] == prev_u4_hard + 1);
    assert(mock_block_updates == prev_blocks_u4 + 1);
#ifdef ENABLE_UDP_UNCONN_CONFIRM
    assert(mock_unconn_entry.hard_history & UDP_CLAIMED);
    mock_unconn_entry = (udp_unconn_stats_t){0};
#endif
#ifdef ENABLE_FILTER_LOGGING
    assert(mock_log_submits == prev_logs + 1);
    assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_UDP_UNCONN_HARD);
#endif
    assert(lookup(&map_allow_ip, &ob_ip->saddr) == NULL);
    mock_reset_allow_ip();
#endif
#endif
#endif
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
    // Spoofed/multi-source flood targeting a single open local UDP port:
    // 1) Boundary commit (pps == PORT_MAX_PPS): Step 3 drops without emitting an OUTBOUND pass log
    //    or polluting map_block;
    // 2) Already-saturated bucket (pps > PORT_MAX_PPS): Step 1 short-circuits O(1) before LRU
    //    per-IP accounting (leaving mock_udp_unconn_ip_stats untouched) and without colliding with
    //    OUTBOUND_PORT_MIN + 1024 (2048 buckets cover all 2000 ports).
    mock_reset_udp_port_stats();
    u32 port_bucket = OUTBOUND_PORT_MIN & (OUTBOUND_UDP_UNCONN_PORT_BUCKETS - 1);
    mock_outbound_udp_port_stats[port_bucket].pps = OUTBOUND_UDP_UNCONN_PORT_MAX_PPS > 0 ? OUTBOUND_UDP_UNCONN_PORT_MAX_PPS : 1;
    mock_outbound_udp_port_stats[port_bucket].bps = OUTBOUND_UDP_UNCONN_PORT_MAX_BPS;
    mock_outbound_udp_port_stats[port_bucket].next_update = mock_time_ns + NANO_TO_SEC;
    u32 saved_saddr = ob_ip->saddr;
    filter_t saved_port_f = filter;
    filter = (filter_t){0};
    ob_ip->saddr = htonl(0xc63364aa); // fresh spoofed src IP (ip_pps = 1)
    u64 prev_port_rl = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_PORT];
    int prev_port_blocks = mock_block_updates;
#ifdef ENABLE_FILTER_LOGGING
    int prev_port_logs = mock_log_submits;
#endif
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_PORT] == prev_port_rl + 1);
    assert(mock_block_updates == prev_port_blocks);
#ifdef ENABLE_FILTER_LOGGING
    assert(mock_log_submits == prev_port_logs);
#endif
    // Bucket is now saturated (> PORT_MAX_PPS/BPS): next packet must short-circuit in Step 1
    // before touching per-IP LRU stats.
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
    mock_use_udp_unconn_ip_stats = 1;
    mock_udp_unconn_ip_stats.pps = 7;
    mock_udp_unconn_ip_stats.bps = 700;
    mock_udp_unconn_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
#endif
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_PORT] == prev_port_rl + 2);
    assert(mock_block_updates == prev_port_blocks);
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
    assert(mock_udp_unconn_ip_stats.pps == 7);
    assert(mock_udp_unconn_ip_stats.bps == 700);
    mock_use_udp_unconn_ip_stats = 0;
#endif
    ob_udp->dest = htons(OUTBOUND_PORT_MIN + 1);
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
#if (OUTBOUND_PORT_MIN + 1024) <= OUTBOUND_PORT_MAX
    ob_udp->dest = htons(OUTBOUND_PORT_MIN + 1024);
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
#endif
    ob_udp->dest = htons(OUTBOUND_PORT_MIN);
    ob_ip->saddr = saved_saddr;
    filter = saved_port_f;
    mock_reset_udp_port_stats();
#endif
    // Non-ESTABLISHED/non-CLOSE socket states still fall through to drop.
    mock_sock.state = BPF_TCP_LISTEN;
    prev_releases = mock_sock_releases;
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    assert(mock_sock_releases == prev_releases + 1);
#else
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    assert(mock_sock_releases == prev_releases + 1);
#endif

#ifdef ENABLE_IPV6
    // IPv6 TCP TIME_WAIT & connected UDP outbound replies.
    memset(ob_pkt, 0, sizeof(ob_storage) - 2);
    struct ipv6hdr *ob_ip6 = (void *)(ob_eth + 1);
    struct tcphdr *ob_tcp6 = (void *)(ob_ip6 + 1);
    size_t tcp6_len = sizeof(*ob_eth) + sizeof(*ob_ip6) + sizeof(*ob_tcp6);
    ob_eth->h_proto = htons(ETH_P_IPV6);
    ob_ip6->version = 6;
    ob_ip6->payload_len = htons(sizeof(*ob_tcp6));
    ob_ip6->nexthdr = IPPROTO_TCP;
    ob_ip6->hop_limit = 64;
    ob_ip6->saddr.s6_addr[0] = 0x20;
    ob_ip6->saddr.s6_addr[15] = 1;
    ob_ip6->daddr.s6_addr[0] = 0x20;
    ob_ip6->daddr.s6_addr[15] = 2;
    ob_tcp6->source = htons(443);
    ob_tcp6->dest = htons(OUTBOUND_PORT_MIN);
    ob_tcp6->doff = 5;
    ob_tcp6->ack = 1;

    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_TIME_WAIT;
    prev_releases = mock_sock_releases;
#ifdef ENABLE_RL_FLOW
    mock_last_flow6_key = (flow6_t){0};
#endif
    assert(run(ob_pkt, tcp6_len) == XDP_PASS);
    assert(mock_last_lookup_is_tcp == 1);
    assert(mock_last_tuple_size == sizeof(mock_last_tuple.ipv6));
    assert(memcmp(mock_last_tuple.ipv6.saddr, &ob_ip6->saddr, 16) == 0);
    assert(memcmp(mock_last_tuple.ipv6.daddr, &ob_ip6->daddr, 16) == 0);
    assert(mock_last_tuple.ipv6.sport == ob_tcp6->source);
    assert(mock_last_tuple.ipv6.dport == ob_tcp6->dest);
    assert(mock_sock_releases == prev_releases + 1);
#ifdef ENABLE_RL_FLOW
    // IPv6 outbound bypass skips flow rate-limit maps.
    assert(mock_last_flow6_key.protocol == 0);
#endif

#ifdef ENABLE_TCP_JUNK_FILTER
    test_accecn(ob_pkt, tcp6_len, ob_tcp6);
#endif
    struct udphdr *ob_udp6 = (void *)(ob_ip6 + 1);
    size_t udp6_len = sizeof(*ob_eth) + sizeof(*ob_ip6) + sizeof(*ob_udp6);
    memset(ob_udp6, 0, sizeof(*ob_udp6));
    ob_ip6->payload_len = htons(sizeof(*ob_udp6));
    ob_ip6->nexthdr = IPPROTO_UDP;
    ob_udp6->source = htons(53);
    ob_udp6->dest = htons(OUTBOUND_PORT_MIN);
    ob_udp6->len = htons(sizeof(*ob_udp6));
    ob_udp6->check = htons(0x1234); // RFC 8200: IPv6 UDP checksum must be non-zero.

    mock_sock.state = BPF_TCP_ESTABLISHED;
    prev_releases = mock_sock_releases;
    prev_logs = mock_log_submits;
    assert(run(ob_pkt, udp6_len) == XDP_PASS);
    assert(mock_last_lookup_is_tcp == 0);
    assert(mock_last_tuple_size == sizeof(mock_last_tuple.ipv6));
    assert(mock_sock_releases == prev_releases + 1);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    assert(mock_log_submits == prev_logs + 1);
    mock_time_ns += 2 * NANO_TO_SEC;
    assert(run(ob_pkt, udp6_len) == XDP_PASS);
    assert(mock_log_submits == prev_logs + 1);
#endif

    mock_sock.state = BPF_TCP_CLOSE;
    prev_releases = mock_sock_releases;
#ifdef ENABLE_OUTBOUND_UDP_UNCONN
    // IPv6 unconnected ephemeral UDP (BPF_TCP_CLOSE): passes within dedicated limits, updates
    // flow6 stats, does NOT grant map_allow_ip6 shield, and drops when over IP/port rate.
    {
        u8 saved_s6_last = ob_ip6->saddr.s6_addr[15];
        ob_ip6->saddr.s6_addr[15] = 0x99;
        mock_reset_ob_log();
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
        mock_reset_udp_port_stats();
#endif
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, udp6_len) == XDP_PASS);
        assert(mock_sock_releases == prev_releases + 1);
        u128 ob_s6_unconn = 0;
        memcpy(&ob_s6_unconn, &ob_ip6->saddr, sizeof(ob_s6_unconn));
        assert(lookup(&map_allow_ip6, &ob_s6_unconn) == NULL);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        assert(mock_log_submits == prev_logs + 1);
        assert((mock_log_event.flags & FILTER_LOG_FLAG_OUTBOUND_UNCONN) != 0);
        assert(memcmp(mock_log_event.src_ip6, &ob_ip6->saddr, 16) == 0);
        assert(mock_log_event.src_port == ob_udp6->source);
#endif
#ifdef ENABLE_RL_FLOW
        assert(memcmp(&mock_last_flow6_key.ip, &ob_ip6->saddr, 16) == 0);
        assert(mock_last_flow6_key.src_port == ob_udp6->source);
        assert(mock_last_flow6_key.dst_port == ob_udp6->dest);
        assert(mock_last_flow6_key.protocol == IPPROTO_UDP);
#endif
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        // IPv6 unconnected UDP logs also deduplicate by local endpoint (::, dst_ip6, 0, dst_port, UDP).
        {
            u16 saved_sport6 = ob_udp6->source;
            u8 saved_s6_cur = ob_ip6->saddr.s6_addr[15];
            ob_udp6->source = htons(5354);
            assert(run(ob_pkt, udp6_len) == XDP_PASS);
            assert(mock_log_submits == prev_logs + 1);
            ob_ip6->saddr.s6_addr[15] = 0xaa;
            ob_udp6->source = htons(5356);
            assert(run(ob_pkt, udp6_len) == XDP_PASS);
            assert(mock_log_submits == prev_logs + 1);
            ob_udp6->dest = htons(OUTBOUND_PORT_MIN + 1);
            assert(run(ob_pkt, udp6_len) == XDP_PASS);
            assert(mock_log_submits == prev_logs + 2);
            assert(memcmp(mock_log_event.src_ip6, &ob_ip6->saddr, 16) == 0);
            assert(mock_log_event.src_port == ob_udp6->source);
            ob_udp6->dest = htons(OUTBOUND_PORT_MIN);
            ob_udp6->source = saved_sport6;
            ob_ip6->saddr.s6_addr[15] = saved_s6_cur;
        }
#endif
#if defined(ENABLE_OUTBOUND_UDP_UNCONN_IP_RL) && (OUTBOUND_UDP_UNCONN_MAX_IP_BPS > 0)
        // IPv6 Tier 1 soft drop (no ban) and Tier 2 hard ban.
        filter.block_time = 60;
        mock_use_udp_unconn_ip_stats = 1;
        mock_udp_unconn_ip_stats.pps = 1;
        mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_MAX_IP_BPS;
        mock_udp_unconn_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        int prev_blocks_u6 = mock_block_updates;
        u64 prev_u6_soft = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_SOFT];
        assert(run(ob_pkt, udp6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_SOFT] == prev_u6_soft + 1);
#if defined(ENABLE_OUTBOUND_UDP_UNCONN_BLOCK) && (OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS == 0 || OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS > OUTBOUND_UDP_UNCONN_MAX_IP_BPS + 80)
        assert(mock_block_updates == prev_blocks_u6);
#endif
#if defined(ENABLE_OUTBOUND_UDP_UNCONN_BLOCK) && (OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS > 0)
        u64 prev_u6_hard = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD];
        mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS;
#ifdef ENABLE_UDP_UNCONN_CONFIRM
        assert(run(ob_pkt, udp6_len) == XDP_DROP && mock_block_updates == prev_blocks_u6);
        mock_time_ns = mock_udp_unconn_ip_stats.next_update + 1;
        assert(run(ob_pkt, udp6_len) == XDP_PASS);
        mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS;
#endif
        assert(run(ob_pkt, udp6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD] == prev_u6_hard + 1);
        assert(mock_block_updates == prev_blocks_u6 + 1);
#endif
        mock_use_udp_unconn_ip_stats = 0;
        filter.block_time = 0;
#endif
        ob_ip6->saddr.s6_addr[15] = saved_s6_last;
    }
#else
    assert(run(ob_pkt, udp6_len) == XDP_DROP);
    assert(mock_sock_releases == prev_releases + 1);
#ifdef ENABLE_RL_FLOW
    assert(memcmp(&mock_last_flow6_key.ip, &ob_ip6->saddr, 16) == 0);
    assert(mock_last_flow6_key.src_port == ob_udp6->source);
    assert(mock_last_flow6_key.dst_port == ob_udp6->dest);
    assert(mock_last_flow6_key.protocol == IPPROTO_UDP);
#endif
#endif

#if defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD) && defined(ENABLE_TCP_JUNK_FILTER)
    // Verify IPv6 outbound bypass populates map_allow_ip6, and that an active outbound shield
    // protects the peer from spoofed junk_block_src bans (drop-only) while inbound-only does not.
    {
        shield_value_t *exp6 = lookup(&map_allow_ip6, &ob_ip6->saddr);
        assert(exp6 != NULL && exp6->outbound_expires > mock_time_ns);
        memset(ob_tcp6, 0, sizeof(*ob_tcp6));
        ob_ip6->payload_len = htons(sizeof(*ob_tcp6));
        ob_ip6->nexthdr = IPPROTO_TCP;
        ob_tcp6->source = htons(443);
        ob_tcp6->dest = htons(37215); // TCP junk port
        ob_tcp6->doff = 5;
        ob_tcp6->ack = 1;
        int prev_blocks = mock_block_updates;
        assert(run(ob_pkt, tcp6_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks);
        // Once outbound expires, inbound-only shield does NOT prevent junk_block_src from banning.
        exp6->outbound_expires = 0;
        exp6->inbound = (allow_value_t){.expires = mock_time_ns + NANO_TO_SEC * 60, .generation = mock_generation, .admission_id = 7};
        assert(run(ob_pkt, tcp6_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks + 1);
    }
#endif
#endif

#if defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD) && defined(ENABLE_TCP_JUNK_FILTER)
    // Verify IPv4 outbound bypass populates map_allow_ip, stays read-only within half-TTL,
    // slides TTL past half-window, does not shorten a longer existing TTL, does NOT shield peer
    // from junk_block_src on non-outbound ports, and restores map_allow_ip after inbound eviction.
    {
        mock_reset_allow_ip();
        memset(ob_pkt, 0, sizeof(ob_storage) - 2);
        ob_eth->h_proto = htons(ETH_P_IP);
        ob_ip->version = 4;
        ob_ip->ihl = 5;
        ob_ip->ttl = 64;
        ob_ip->tot_len = htons((u16)(sizeof(*ob_ip) + sizeof(*ob_tcp)));
        ob_ip->protocol = IPPROTO_TCP;
        ob_ip->saddr = htonl(0x01010101);
        ob_ip->daddr = htonl(0xcb007101);
        ob_tcp->source = htons(443);
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
        ob_tcp->doff = 5;
        ob_tcp->ack = 1;

        u64 allow_ttl_ns = (u64)OUTBOUND_BYPASS_ALLOW_IP_TIME * NANO_TO_SEC;
        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        blocked = 1;
        expires = mock_time_ns;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        expires--;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        blocked = 0;

        shield_value_t *exp4 = lookup(&map_allow_ip, &ob_ip->saddr);
        u64 initial_exp = mock_time_ns + allow_ttl_ns;
        assert(exp4 != NULL && exp4->outbound_expires == initial_exp);

#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && defined(ENABLE_ALLOW_CACHE)
        // The same peer now opens an inbound connection. Its outbound shield
        // cannot authorize the pending tuple, and the pending ACK cannot extend it.
        filter_t saved_filter = filter;
        filter = (filter_t){.set = 1, .action = 1, .allow_time = 65535};
        ob_tcp->source = htons(54321);
        ob_tcp->dest = htons(443);
        mock_sock.state = BPF_TCP_NEW_SYN_RECV;
        int before_lookup = mock_lookup_calls;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS && mock_lookup_calls == before_lookup + 1);
        assert(!mock_allow[0].used && exp4->outbound_expires == initial_exp);
        filter = saved_filter;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        ob_tcp->source = htons(443);
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
#endif

        // Within half-TTL, subsequent outbound traffic keeps the entry read-only.
        mock_time_ns += allow_ttl_ns / 4;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(exp4->outbound_expires == initial_exp);

        // Slide expiry forward past half-TTL on subsequent outbound traffic.
        mock_time_ns = initial_exp - (allow_ttl_ns / 2) + NANO_TO_SEC;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(exp4->outbound_expires == mock_time_ns + allow_ttl_ns);

        // Existing longer TTL (e.g. from a filter allow_time) must not be shortened.
        u64 long_exp = mock_time_ns + allow_ttl_ns * 5;
        exp4->inbound = (allow_value_t){.expires = long_exp, .generation = mock_generation, .admission_id = 42};
        u64 outbound_exp = exp4->outbound_expires;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(exp4->outbound_expires == outbound_exp && exp4->inbound.expires == long_exp);
        assert(shield_valid(exp4, outbound_exp));
        mock_generation++;
        assert(shield_valid(exp4, outbound_exp - 1) && !shield_valid(exp4, outbound_exp));

        // Active outbound shield protects against spoofed junk_block_src bans (drop-only),
        // while an inbound-only shield does not.
        ob_tcp->dest = htons(37215);
        int prev_blocks = mock_block_updates;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks);
        exp4->outbound_expires = 0;
        exp4->inbound.generation = mock_generation;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks + 1);
        mock_time_ns = long_exp + NANO_TO_SEC;

#if defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_RL_IP) && (ALLOW_CACHE_MAX_IP_BPS > 0)
        // Soft eviction removes the tuple and clears only the inbound grant.
        allow_key4_t in_key = {0};
        in_key.src_ip   = ob_ip->saddr;
        in_key.dst_ip   = ob_ip->daddr;
        in_key.src_port = htons(54321);
        in_key.dst_port = htons(443);
        in_key.protocol = IPPROTO_TCP;
        u64 in_exp = mock_time_ns + allow_ttl_ns;
        assert(update(&map_allow, &in_key, &(allow_value_t){.expires = in_exp, .generation = mock_generation, .admission_id = 42}, BPF_ANY) == 0);
        assert(update(&map_allow_ip, &ob_ip->saddr, &(shield_value_t){.inbound = {.expires = in_exp, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
        ob_tcp->source = htons(54321);
        ob_tcp->dest = htons(443);
        mock_use_ip_stats = 1;
        mock_ip_stats.pps = 1;
        mock_ip_stats.bps = ALLOW_CACHE_MAX_IP_BPS;
        mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        mock_use_ip_stats = 0;
        assert(lookup(&map_allow, &in_key) == NULL);
        assert(!shield_valid(lookup(&map_allow_ip, &ob_ip->saddr), mock_time_ns));
        // Subsequent outbound return traffic immediately restores the IP shield.
        ob_tcp->source = htons(443);
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        exp4 = lookup(&map_allow_ip, &ob_ip->saddr);
        assert(exp4 != NULL && exp4->outbound_expires == mock_time_ns + allow_ttl_ns);
#endif
    }
#endif

#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
    // Verify Stage 7 filter drop (rule.block_time > 0) respects map_allow_ip ONLY for
    // outbound ephemeral ports:
    //   1. Shielded peer's post-close TCP packet to OUTBOUND_PORT_MIN is dropped WITHOUT blocking;
    //   2. Same shielded peer's packet to a service port (443) IS still blocked normally;
    //   3. Unshielded scanner probing OUTBOUND_PORT_MIN IS still blocked normally;
    //   4. An over-rate peer loses the shield even on an outbound port.
    //   5. IPv6 mirrors the same behavior with map_allow_ip6.
    {
        mock_reset_allow_ip();
        filter = (filter_t){.set = 1, .log = 1, .action = 0, .block_time = 60};
        memset(ob_pkt, 0, sizeof(ob_storage) - 2);
        ob_eth->h_proto = htons(ETH_P_IP);
        ob_ip->version = 4;
        ob_ip->ihl = 5;
        ob_ip->ttl = 64;
        ob_ip->tot_len = htons((u16)(sizeof(*ob_ip) + sizeof(*ob_tcp)));
        ob_ip->protocol = IPPROTO_TCP;
        ob_ip->saddr = htonl(0x01010101);
        ob_ip->daddr = htonl(0xcb007101);
        ob_tcp->source = htons(443);
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
        ob_tcp->doff = 5;
        ob_tcp->ack = 1;

        // Populate IPv4 outbound shield via an active outbound packet.
        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);

        mock_generation++; // A new rule table must not remove a socket-derived grant.
        // 1. Socket closes (mock_has_sock = 0): late in-flight packet to OUTBOUND_PORT_MIN
        //    drops via filter, does NOT insert the shielded peer into map_block, flags the log event,
        //    and throttles immediate duplicate shielded logs via sample_drop_log without touching map_outbound_log.
        mock_reset_ob_log();
        mock_has_sock = 0;
        int prev_blocks = mock_block_updates;
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.filter_id == 0);
        assert(mock_log_event.rule_time == 60);
        assert(mock_log_event.flags & FILTER_LOG_FLAG_RULE_SNAPSHOT);
        assert(!(mock_log_event.flags & FILTER_LOG_FLAG_RULE_ALLOW));
        assert((mock_log_event.flags & FILTER_LOG_FLAG_BLOCK_SHIELDED) != 0);
        // Immediate second shielded stray packet (even with different sport/dport) is throttled
        // per rule slot without evicting entries from map_outbound_log.
        ob_tcp->source = htons(54321);
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN + 1);
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks);
        assert(mock_log_submits == prev_logs + 1);
#ifdef ENABLE_OUTBOUND_BYPASS_LOG
        assert(!mock_ob_log[0].used);
#endif
        ob_tcp->source = htons(443);
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
#endif

        // 2. Only the soft drop preserves the shield. A failed guarded write revokes it.
        ob_tcp->dest = htons(443);
        filter.block_time = 0;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP && mock_block_updates == prev_blocks);
        assert(lookup(&map_allow_ip, &ob_ip->saddr));
#ifdef ENABLE_FILTER_LOGGING
        // The shielded drop already used this rule's soft-drop sample.
        assert(mock_log_submits == prev_logs + 1);
#endif
        filter.block_time = 60;
        mock_block_failure = 1;
        u64 failures = counters.cnt[XDP_REASON_DROP_FILTER_BLOCK_FAILED];
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_FILTER_BLOCK_FAILED] == failures + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 2);
        assert(mock_log_event.flags == (FILTER_LOG_FLAG_RULE_SNAPSHOT | FILTER_LOG_FLAG_BLOCK_FAILED));
#endif
        mock_block_failure = 0;
        assert(!lookup(&map_allow_ip, &ob_ip->saddr));
        assert(!update(&map_allow_ip, &ob_ip->saddr,
                       &(shield_value_t){.outbound_expires = mock_time_ns + 120 * NANO_TO_SEC}, BPF_ANY));
        prev_blocks = mock_block_updates;
        // A successful ban must retire the old shield even if its TTL exceeds the ban.
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.flags == FILTER_LOG_FLAG_RULE_SNAPSHOT);
#endif

        assert(!lookup(&map_allow_ip, &ob_ip->saddr));

        // 3. Unshielded IP probing OUTBOUND_PORT_MIN MUST still be blocked (unshielded log).
        ob_ip->saddr = htonl(0xc6336409); // 198.51.100.9 (not in map_allow_ip)
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
        prev_blocks = mock_block_updates;
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.flags == FILTER_LOG_FLAG_RULE_SNAPSHOT);
#endif

#if defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_RL_IP) && (ALLOW_CACHE_MAX_IP_BPS > 0)
        // 4. A fresh outbound connection restores the shield. Over-rate late replies revoke it.
        ob_ip->saddr = htonl(0x01010101);
        mock_has_sock = 1;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(lookup(&map_allow_ip, &ob_ip->saddr));
        mock_has_sock = 0;
        mock_use_ip_stats = 1;
        mock_ip_stats.pps = 1;
        mock_ip_stats.bps = ALLOW_CACHE_MAX_IP_BPS;
        mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        prev_blocks = mock_block_updates;
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        mock_use_ip_stats = 0;
        assert(mock_block_updates == prev_blocks + 1);
        assert(lookup(&map_allow_ip, &ob_ip->saddr) == NULL);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.flags == FILTER_LOG_FLAG_RULE_SNAPSHOT);
#endif
#endif

#ifdef ENABLE_IPV6
        // 5. IPv6 shielded peer: post-close OUTBOUND_PORT_MIN drops without blocking,
        //    while service port 443 still blocks into map_block6.
        memset(ob_pkt, 0, sizeof(ob_storage) - 2);
        struct ipv6hdr *sh_ip6 = (void *)(ob_eth + 1);
        struct tcphdr *sh_tcp6 = (void *)(sh_ip6 + 1);
        size_t sh_tcp6_len = sizeof(*ob_eth) + sizeof(*sh_ip6) + sizeof(*sh_tcp6);
        ob_eth->h_proto = htons(ETH_P_IPV6);
        sh_ip6->version = 6;
        sh_ip6->payload_len = htons(sizeof(*sh_tcp6));
        sh_ip6->nexthdr = IPPROTO_TCP;
        sh_ip6->hop_limit = 64;
        sh_ip6->saddr.s6_addr[0] = 0x20;
        sh_ip6->saddr.s6_addr[15] = 0x55;
        sh_ip6->daddr.s6_addr[0] = 0x20;
        sh_ip6->daddr.s6_addr[15] = 0x02;
        sh_tcp6->source = htons(443);
        sh_tcp6->dest = htons(OUTBOUND_PORT_MIN);
        sh_tcp6->doff = 5;
        sh_tcp6->ack = 1;

        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(run(ob_pkt, sh_tcp6_len) == XDP_PASS);
        mock_generation++;

        mock_has_sock = 0;
        prev_blocks = mock_block_updates;
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, sh_tcp6_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks);
#ifdef ENABLE_FILTER_LOGGING
        // Shielded drop logs use sample_drop_log(), sharing the rule slot across families.
        assert(mock_log_submits == prev_logs);
        mock_time_ns += NANO_TO_SEC;
        assert(run(ob_pkt, sh_tcp6_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks);
        assert(mock_log_submits == prev_logs + 1);
        assert((mock_log_event.flags & FILTER_LOG_FLAG_BLOCK_SHIELDED) != 0);
#ifdef ENABLE_OUTBOUND_BYPASS_LOG
        assert(!mock_ob_log6[0].used);
#endif
#endif

        u128 sh_s6 = 0;
        memcpy(&sh_s6, &sh_ip6->saddr, sizeof(sh_s6));
        assert(lookup(&map_allow_ip6, &sh_s6));
        sh_tcp6->dest = htons(443);
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, sh_tcp6_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.flags == FILTER_LOG_FLAG_RULE_SNAPSHOT);
#endif

        assert(!lookup(&map_allow_ip6, &sh_s6));
#if defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_RL_IP) && (ALLOW_CACHE_MAX_IP_BPS > 0)
        // 5b. Repeat with a fresh IPv6 outbound shield.
        sh_tcp6->dest = htons(OUTBOUND_PORT_MIN);
        mock_has_sock = 1;
        assert(run(ob_pkt, sh_tcp6_len) == XDP_PASS);
        assert(lookup(&map_allow_ip6, &sh_s6));
        mock_has_sock = 0;
        mock_use_ip_stats = 1;
        mock_ip_stats.pps = 1;
        mock_ip_stats.bps = ALLOW_CACHE_MAX_IP_BPS;
        mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        prev_blocks = mock_block_updates;
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, sh_tcp6_len) == XDP_DROP);
        mock_use_ip_stats = 0;
        assert(mock_block_updates == prev_blocks + 1);
        assert(lookup(&map_allow_ip6, &sh_s6) == NULL);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.flags == FILTER_LOG_FLAG_RULE_SNAPSHOT);
#endif
#endif
#endif
    }
#endif

    mock_reset_allow_ip();
    mock_has_sock = 0;
    filter = (filter_t){0};
}
#endif

#ifdef ENABLE_UDP_JUNK_FILTER
static void check_udp_mcast_log(struct ethhdr *eth, struct udphdr *udp)
{
    *udp = (struct udphdr){.source = htons(53001), .dest = htons(5353),
                           .len = htons(sizeof(*udp)), .check = htons(1)};
    u64 drops = counters.cnt[XDP_REASON_DROP_UDP_MCAST_DST];
    int logs = mock_log_submits;
    assert(run(eth, (u8 *)(udp + 1) - (u8 *)eth) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_UDP_MCAST_DST] == drops + 1);
#if UDP_JUNK_BLOCK_TIME > 0 && defined(ENABLE_FILTER_LOGGING)
    assert(mock_log_submits == logs + 1);
    assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_UDP_MCAST_DST);
    assert(mock_log_event.protocol == IPPROTO_UDP);
    assert(mock_log_event.src_port == udp->source && mock_log_event.dst_port == udp->dest);
#else
    assert(mock_log_submits == logs);
#endif
}

static void test_udp_mcast_logs(void)
{
    _Alignas(8) u8 storage[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr)] = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    eth->h_proto = htons(ETH_P_IP);
    struct iphdr *ip = (void *)(eth + 1);
    *ip = (struct iphdr){.version = 4, .ihl = 5, .ttl = 64, .protocol = IPPROTO_UDP,
                         .tot_len = htons(sizeof(*ip) + sizeof(struct udphdr)),
                         .saddr = htonl(0xc0000201), .daddr = htonl(0xe00000fb)};
    check_udp_mcast_log(eth, (void *)(ip + 1));
    ip->saddr = htonl(0xc0000202);
    ip->daddr = htonl(0xffffffff);
    check_udp_mcast_log(eth, (void *)(ip + 1));
#ifdef ENABLE_IPV6
    eth->h_proto = htons(ETH_P_IPV6);
    struct ipv6hdr *ip6 = (void *)(eth + 1);
    *ip6 = (struct ipv6hdr){.version = 6, .hop_limit = 64, .nexthdr = IPPROTO_UDP,
                            .payload_len = htons(sizeof(struct udphdr))};
    ip6->saddr.s6_addr[0] = 0x20;
    ip6->daddr.s6_addr[0] = 0xff;
    ip6->daddr.s6_addr[1] = 2;
    ip6->daddr.s6_addr[15] = 0xfb;
    check_udp_mcast_log(eth, (void *)(ip6 + 1));
#endif
}
#endif

#if defined(ENABLE_TCP_JUNK_FILTER) && defined(ENABLE_UDP_JUNK_FILTER)
static void test_transport_drop_order(void)
{
    _Alignas(8) u8 storage[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr)] = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    struct iphdr *ip = (void *)(eth + 1);
    eth->h_proto = htons(ETH_P_IP);
    for (int tcp = 0; tcp <= 1; tcp++)
    {
        u16 len = tcp ? sizeof(struct tcphdr) : sizeof(struct udphdr);
        *ip = (struct iphdr){.version = 4, .ihl = 5, .ttl = 64, .protocol = tcp ? IPPROTO_TCP : IPPROTO_UDP,
                             .tot_len = htons(sizeof(*ip) + len), .saddr = htonl(0xc0000205)};
        size_t frame = sizeof(*eth) + sizeof(*ip) + len;
        // Both packets start with a zero source port and a junk destination port.
        if (tcp)
            *(struct tcphdr *)(ip + 1) = (struct tcphdr){.dest = htons(37215), .doff = 5, .ack = 1};
        else
            *(struct udphdr *)(ip + 1) = (struct udphdr){.dest = htons(53413), .len = htons(len)};
        xdp_reason_t mcast = tcp ? XDP_REASON_DROP_TCP_MCAST_DST : XDP_REASON_DROP_UDP_MCAST_DST;
        xdp_reason_t zero = tcp ? XDP_REASON_DROP_TCP_PORT0 : XDP_REASON_DROP_UDP_PORT0;
        u64 before = counters.cnt[mcast];
        ip->daddr = htonl(0xe00000fb);
        assert(run(eth, frame) == XDP_DROP && counters.cnt[mcast] == before + 1);
        before = counters.cnt[zero];
        ip->daddr = htonl(0xcb007101);
        assert(run(eth, frame) == XDP_DROP && counters.cnt[zero] == before + 1);
    }
}
#endif

static void test_fragments_and_lengths(void)
{
    // A valid-sized first fragment and a late fragment must both stop before
    // socket lookup, filter logging, cache admission, or a catch-all ban.
    _Alignas(8) unsigned char storage[2 + sizeof(struct ethhdr) + 40 + 8 + 256] = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    struct iphdr *ip = (void *)(eth + 1);
    *eth = (struct ethhdr){.h_proto = htons(ETH_P_IP)};
    *ip = (struct iphdr){.version = 4, .ihl = 5, .ttl = 64, .protocol = IPPROTO_UDP,
                         .saddr = htonl(0xc0000201), .daddr = htonl(0xcb007101),
                         .tot_len = htons(sizeof(*ip) + 256)};
    struct udphdr *udp = (void *)(ip + 1);
    *udp = (struct udphdr){.source = htons(53000), .dest = htons(443), .len = htons(512), .check = htons(1)};
    filter = (filter_t){.set = 1, .log = 1, .block_time = 120};
    int rules = mock_filter_lookups, socks = mock_lookup_calls, bans = mock_block_updates, logs = mock_log_submits;
    u64 drops = counters.cnt[XDP_REASON_DROP_L3_FRAG];
    ip->frag_off = htons(0x2000);
    assert(run(eth, sizeof(*eth) + sizeof(*ip) + 256) == XDP_DROP);
    ip->frag_off = htons(32);
    assert(run(eth, sizeof(*eth) + sizeof(*ip) + 256) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_L3_FRAG] == drops + 2);
    // A shielded peer gets the same early drop and keeps its existing shield.
    u64 expiry = mock_time_ns + NANO_TO_SEC;
    assert(update(&map_allow_ip, &ip->saddr, &(shield_value_t){.inbound = {.expires = expiry, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
    assert(run(eth, sizeof(*eth) + sizeof(*ip) + 256) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_L3_FRAG] == drops + 3);
    assert(lookup(&map_allow_ip, &ip->saddr));
    mock_reset_allow_ip();

    // Frame padding cannot complete a TCP header outside the IP payload.
    ip->frag_off = 0;
    ip->protocol = IPPROTO_TCP;
    struct tcphdr *tcp = (void *)(ip + 1);
    *tcp = (struct tcphdr){.source = htons(53000), .dest = htons(443), .ack = 1, .doff = 5};
    u64 bad_tcp = counters.cnt[XDP_REASON_DROP_TCP_MALFORMED];
    ip->tot_len = htons(sizeof(*ip) + sizeof(*tcp) - 1);
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    ip->tot_len = htons(sizeof(*ip) + sizeof(*tcp));
    tcp->doff = 4;
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    tcp->doff = 6;
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_TCP_MALFORMED] == bad_tcp + 3);

    ip->protocol = IPPROTO_ICMP;
    ip->tot_len = htons(sizeof(*ip) + sizeof(struct icmphdr) - 1);
    u64 bad_icmp = counters.cnt[XDP_REASON_DROP_ICMP4_INVALID];
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_ICMP4_INVALID] == bad_icmp + 1);
#ifdef ENABLE_IPV6
    struct ipv6hdr *ip6 = (void *)(eth + 1);
    eth->h_proto = htons(ETH_P_IPV6);
    *ip6 = (struct ipv6hdr){.version = 6, .hop_limit = 64, .nexthdr = IPPROTO_FRAGMENT, .payload_len = htons(264)};
    ip6->saddr.s6_addr[0] = ip6->daddr.s6_addr[0] = 0x20;
    ip6->saddr.s6_addr[15] = 1;
    ip6->daddr.s6_addr[15] = 2;
    unsigned char *frag = (void *)(ip6 + 1);
    frag[0] = IPPROTO_UDP;
    struct udphdr *udp6 = (void *)(frag + 8);
    *udp6 = (struct udphdr){.source = htons(53000), .dest = htons(443), .len = htons(512), .check = htons(1)};
    filter.action = 1;
    filter.allow_time = 60;
    frag[3] = 1; // M flag
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    frag[3] = 0;
    frag[2] = 1; // Offset 256
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    frag[2] = 0; // Atomic fragment
    udp6->len = htons(256);
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_L3_FRAG] == drops + 6);

    ip6->nexthdr = IPPROTO_UDP;
    ip6->payload_len = htons(sizeof(*udp6));
    udp6 = (void *)(ip6 + 1);
    *udp6 = (struct udphdr){.source = htons(53000), .dest = htons(443), .check = htons(1)};
    u64 bad_udp6 = counters.cnt[XDP_REASON_DROP_UDP_MALFORMED];
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    udp6->len = htons(sizeof(*udp6) + 1);
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_UDP_MALFORMED] == bad_udp6 + 2);
    ip6->nexthdr = IPPROTO_TCP;
    ip6->payload_len = htons(sizeof(*tcp));
    tcp = (void *)(ip6 + 1);
    *tcp = (struct tcphdr){.source = htons(53000), .dest = htons(443), .ack = 1, .doff = 6};
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_TCP_MALFORMED] == bad_tcp + 4);
    ip6->nexthdr = IPPROTO_ICMPV6;
    ip6->payload_len = htons(sizeof(struct icmp6hdr) - 1);
    u64 bad_icmp6 = counters.cnt[XDP_REASON_DROP_ICMP6_INVALID];
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_ICMP6_INVALID] == bad_icmp6 + 1);
#endif
    assert(mock_filter_lookups == rules && mock_lookup_calls == socks);
    assert(mock_block_updates == bans && mock_log_submits == logs);
    filter = (filter_t){0};
}

#ifdef ENABLE_ALLOW_CACHE
static void test_udp_admission(void)
{
    _Alignas(8) unsigned char storage[66] = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    struct iphdr *ip = (void *)(eth + 1);
    struct udphdr *udp = (void *)(ip + 1);
    eth->h_proto = htons(ETH_P_IP);
    ip->version = 4;
    ip->ihl = 5;
    ip->ttl = 64;
    ip->protocol = IPPROTO_UDP;
    ip->tot_len = htons(50);
    ip->saddr = htonl(0xc63364fe);
    ip->daddr = htonl(0xcb007101);
    udp->source = htons(51111);
    udp->dest = htons(443);
    udp->len = htons(30);
    mock_reset_allow_ip();
    memset(udp_sources, 0, sizeof(udp_sources));
    mock_use_ip_stats = blocked = mock_has_sock = 0;
    mock_time_ns += 2 * NANO_TO_SEC;
    filter = (filter_t){.set = 1, .action = 1, .allow_time = 60,
        .ip = {.do_src_ip = 1, .src_ip = ip->saddr, .src_cidr = 32},
        .udp = {.enabled = 1, .do_dport_max = 1, .dport_max = 443}};
    fallback = (filter_t){.set = 1, .block_time = 1};
    // A failed allocation only skips caching, including for explicit ALLOW.
    int tuples = mock_tuple_lookups;
    fail_udp_insert = 1;
    assert(run(eth, 64) == XDP_PASS && !mock_allow[0].used);
    fail_udp_insert = 0;
    assert(run(eth, 64) == XDP_PASS && mock_allow[0].used);
    assert(mock_tuple_lookups == tuples);
    udp_admission_t *source = udp_source(&map_udp_id, &ip->saddr, 0);
    assert(source && source->udp_id && !mock_allow_ip[0].used);
    u64 first = source->udp_id;
    assert(first == mock_allow[0].val.admission_id);
    int rules = mock_filter_lookups;
    int lookups = udp_lookups;
#ifdef ENABLE_IP_RANGE_DROP
    // A temporary /0 blocks a cached explicit allow without invalidating it.
    u64 all_sources = mock_time_ns + 60ULL * NANO_TO_SEC;
    mock_range = &all_sources;
    assert(run(eth, 64) == XDP_DROP && udp_lookups == lookups && mock_allow[0].used);
    mock_range = NULL;
#endif
    mock_time_ns += 2 * NANO_TO_SEC;
#ifdef ENABLE_PERCPU_LRU
    mock_use_ip_stats = 1;
    mock_ip_stats = (cl_stats_t){0};
#endif
    assert(run(eth, 64) == XDP_PASS && mock_filter_lookups == rules);
    assert(mock_tuple_lookups == tuples + 1);
    assert(udp_lookups == lookups + 1 && source->udp_id == first);
    udp->source = htons(51112);
    assert(run(eth, 64) == XDP_PASS && mock_allow[1].val.admission_id == first);
    udp->dest = htons(8443);
    fallback.block_time = 0;
    assert(run(eth, 64) == XDP_DROP && source->udp_id == first);
    fallback.block_time = 1;
    mock_block_failure = 1;
    assert(run(eth, 64) == XDP_DROP && !source->udp_id);
    mock_block_failure = 0;
    source->udp_id = first; // Exercise successful retirement independently.
    assert(run(eth, 64) == XDP_DROP && !source->udp_id);
#ifndef ENABLE_PERCPU_LRU
    assert(source->rate.pps == 5 && source->rate.bps == 5 * 64);
#endif
    udp->dest = htons(443);
    expires = mock_time_ns + NANO_TO_SEC;
    blocked = 1;
    assert(run(eth, 64) == XDP_DROP);
    assert(!bind_udp_admission(&map_udp_id, &map_block, &ip->saddr, first, mock_time_ns));
    mock_time_ns += 2 * NANO_TO_SEC;
    // Stage 2 and the UDP refill must both ignore a retained expired ban.
    rules = mock_filter_lookups;
    assert(run(eth, 64) == XDP_PASS && mock_filter_lookups > rules);
    blocked = 0;
    u64 second = source->udp_id;
    assert(second && second != first && mock_allow[1].val.admission_id == second);
    // A delayed lookup from before the ban cannot erase the replacement tuple.
    allow_key4_t *fresh = &mock_allow[1].key;
    assert(!check_cached_tuple(&map_allow, &map_allow_ip, fresh, &ip->saddr,
                               IPPROTO_UDP, ALLOW_CACHE_LOOKUP, mock_time_ns, first));
    assert(check_cached_tuple(&map_allow, &map_allow_ip, fresh, &ip->saddr,
                              IPPROTO_UDP, ALLOW_CACHE_LOOKUP, mock_time_ns, second));
    // A late writer with the old snapshot cannot adopt the replacement ID.
    assert(!bind_udp_admission(&map_udp_id, &map_block, &ip->saddr, 0, mock_time_ns));
    assert(source->udp_id == second);
    udp->source = htons(51111);
    u64 ports = ((u64)IPPROTO_UDP << 32) | ((u64)udp->dest << 16) | udp->source;
    allow_value_t late = mock_allow[0].val;
    allow_cache_insert4(ip->saddr, ip->daddr, ports, mock_time_ns, &late);
    rules = mock_filter_lookups;
    assert(run(eth, 64) == XDP_PASS && mock_filter_lookups > rules);
    assert(mock_allow[0].val.admission_id == second && !mock_allow_ip[0].used);
    rules = mock_filter_lookups;
    assert(run(eth, 64) == XDP_PASS && mock_filter_lookups == rules);
    memset(udp_sources, 0, sizeof(udp_sources));
    assert(run(eth, 64) == XDP_PASS && mock_filter_lookups > rules);
    assert(mock_allow[0].val.admission_id && mock_allow[0].val.admission_id != second);
    mock_generation++;
    filter.action = 0;
    assert(run(eth, 64) == XDP_DROP);
    mock_use_ip_stats = 0;
    filter = fallback = (filter_t){0};
    mock_reset_allow_ip();
}
#endif

static void test_rule_and_ban_helpers(void)
{
    for (int bits = 0; bits < 8; bits++)
    {
        rule_ctx_t rule = {.matched = bits & 1, .action = bits & 2, .has_src_ip = bits & 4};
        assert(RULE_IS_EXPLICIT_SRC_ALLOW(&rule) == (bits == 7));
    }

    assert(BLOCK_RESULT_IS_APPLIED(BLOCK_APPLIED));
    assert(BLOCK_RESULT_IS_APPLIED(BLOCK_ALREADY_APPLIED));
    assert(!BLOCK_RESULT_IS_APPLIED(BLOCK_FAILED));
    assert(!BLOCK_RESULT_IS_APPLIED(BLOCK_SHIELDED));
    assert(!BLOCK_RESULT_IS_APPLIED(BLOCK_NON_BLOCKABLE));
    assert(!BLOCK_RESULT_IS_APPLIED(BLOCK_CANCELLED));

#ifdef ENABLE_ABUSE_STRIKES
    struct iphdr ip = {.saddr = 0x11223344, .daddr = 0x55667788, .tot_len = htons(60)};
    assert(ban_frame_len4(&ip) == 74);
    ip.tot_len = htons(65535);
    assert(ban_frame_len4(&ip) == 65535);
    assert(pack_ban_addrs4(&ip) == 0x5566778811223344ULL);
    assert(PACK_BAN_PACKET(0x1234, 0xabcd, IPPROTO_UDP, 0x5678, BAN_IGNORE_SHIELD | BAN_REVOKE_ON_FAILURE)
           == 0x03567811abcd1234ULL);
    xdp_reason_t reason = XDP_REASON_DROP_ABUSE_STRIKE;
    assert(pack_ban_reason4(reason, 0x100000001ULL) == ((u64)reason << 32 | 1));
#ifdef ENABLE_IPV6
    struct ipv6hdr ip6 = {.payload_len = htons(60)};
    assert(ban_frame_len6(&ip6) == 114);
    ip6.payload_len = htons(65535);
    assert(ban_frame_len6(&ip6) == 65535);
    assert(BAN_SEC24(0xfffffeU) == 0xfffffeU);
    assert(BAN_SEC24(0x1000000U) == 0xffffffU);
    assert(BAN_SEC24(0x100000001ULL) == 0xffffffU);
    assert(pack_ban_reason6(reason, 0x123456, 0x89abcdef) ==
           (0x89abcdef00123456ULL | ((u64)reason << 24)));
#endif
#endif
}

static void test_block_merge(void)
{
    u32 ip = 1;
    blocked = 1;
    expires = 0;
    assert(block_active(&expires, 100));
    u64 applied = counters.ban_applied;
    assert(ban_source4(ip, 40, 0, 0) == BLOCK_ALREADY_APPLIED && !expires);
    assert(counters.ban_applied == applied);
    // Another CPU installed a sufficient ban after Stage 2. Still count the
    // dropped packet, without emitting another log or counting another ban.
    int logs = mock_log_submits;
    u64 drops = counters.cnt[XDP_REASON_DROP_FILTER];
    struct iphdr peer = {.saddr = htonl(0xc6336401)};
    rule_ctx_t rule = {.block_time = 1};
#ifdef ENABLE_FILTER_LOGGING
    rule.log = 1;
#endif
    assert(handle_filter_drop(&counters, &peer, NULL, NULL, NULL, 0, 0,
                              IPPROTO_ICMP, 100, 0, 0, &rule) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_FILTER] == drops + 1);
    assert(mock_log_submits == logs && counters.ban_applied == applied);
    expires = 80;
    assert(!update(&map_allow_ip, &ip, &(shield_value_t){.outbound_expires = 120}, BPF_ANY));
#ifdef ENABLE_ALLOW_CACHE
    udp_source(&map_udp_id, &ip, 1)->udp_id = 47;
#endif
    assert(ban_source4(ip, 60, 0, 0) == BLOCK_ALREADY_APPLIED && expires == 80);
    assert(!guard_held && lookup(&map_allow_ip, &ip));
#ifdef ENABLE_ALLOW_CACHE
    assert(udp_source(&map_udp_id, &ip, 0)->udp_id == 47);
#endif
    assert(block_active(&expires, 80) && !block_active(&expires, 81));
    guard_attempts = 0;
    u64 busy_before = counters.ban_busy;
    guard_busy = BAN_GUARD_RETRIES;
    guard_owner = BAN_GUARD_MANUAL;
    assert(ban_source4(ip, 120, 0, 0) == BLOCK_FAILED && expires == 80);
    assert(guard_attempts == 1 && counters.ban_busy == busy_before + 1);
    guard_owner = BAN_GUARD_GC;
    guard_attempts = 0;
    guard_busy = 2;
    assert(ban_source4(ip, 120, 0, 0) == BLOCK_FAILED && expires == 80);
    assert(guard_attempts == 1 && counters.ban_busy == busy_before + 2);
    expires = 120;
    guard_attempts = 0;
    guard_owner = BAN_GUARD_XDP;
    // The owning writer retires the grants. A waiter must not do so
    // outside the guard, even if it observes a sufficient deadline.
    assert(!update(&map_allow_ip, &ip, &(shield_value_t){.outbound_expires = 160}, BPF_ANY));
    assert(ban_source4(ip, 120, 0, 0) == BLOCK_ALREADY_APPLIED && guard_attempts == 1);
    assert(lookup(&map_allow_ip, &ip));
    guard_attempts = 0;
    check_retirement = 1;
    assert(ban_source4(ip, 125, 0, 0) == BLOCK_APPLIED && guard_attempts == 3);
    assert(!lookup(&map_allow_ip, &ip));
    assert(!guard_held && !check_retirement);
    assert(counters.ban_applied == applied + 1); // only the extension
    guard_busy = 0;
#ifdef ENABLE_IPV6
    u128 ip6 = 1;
    assert(ban_source6(&ip6, 100, 0, 0) == BLOCK_ALREADY_APPLIED && expires == 125);
    assert(ban_source6(&ip6, 160, 0, 0) == BLOCK_APPLIED && expires == 160);
#endif
    blocked = expires = 0;
    // Ignoring a shield does not imply revocation on a failed write.
    struct iphdr hdr = {.saddr = htonl(0xc6336401)};
    assert(!update(&map_allow_ip, &hdr.saddr, &(shield_value_t){.outbound_expires = 200}, BPF_ANY));
    stats_t snapshot = counters;
    mock_block_failure = 1;
    assert(block_src_with_log_ex(&hdr, NULL, NULL, NULL, 100, IPPROTO_TCP, 1, 2, 0, 60,
                                 XDP_REASON_DROP_TCP_SYN_IP_RL, BAN_REVOKE_ON_FAILURE) == BLOCK_SHIELDED);
    assert(!memcmp(&counters, &snapshot, sizeof(snapshot)));
    assert(block_src_with_log_ex(&hdr, NULL, NULL, NULL, 100, IPPROTO_TCP, 1, 2, 0, 60,
                                 XDP_REASON_DROP_TCP_SYN_IP_RL, BAN_IGNORE_SHIELD) == BLOCK_FAILED);
    snapshot.ban_full++; // IPv4 mock returns -E2BIG.
    assert(!memcmp(&counters, &snapshot, sizeof(snapshot)));
#ifdef ENABLE_IPV6
    assert(ban_source6(&ip6, 200, 0, 100) == BLOCK_FAILED);
    snapshot.ban_error++; // IPv6 mock returns -EPERM.
    assert(!memcmp(&counters, &snapshot, sizeof(snapshot)));
#endif
    assert(lookup(&map_allow_ip, &hdr.saddr));
    assert(!del_elem(&map_allow_ip, &hdr.saddr));
    mock_block_failure = 0;
#ifdef ENABLE_ALLOW_CACHE
    int before = policy_reads;
    assert(!allow_cache_check4(ip, ip, 0, 1, 0));
#ifdef ENABLE_IPV6
    assert(!allow_cache_check6(&ip6, &ip6, 0, 1, 0));
#endif
    assert(policy_reads == before);
#endif
}

#ifdef ENABLE_UDP_UNCONN_CONFIRM
static void test_udp_confirmation(void)
{
    const u64 end = 5 * NANO_TO_SEC, wait = OUTBOUND_UDP_UNCONN_CONFIRM_MS * 1000000ULL;
    udp_unconn_stats_t ip = {.rate.next_update = end};
    u64 bps;
    assert(!claim_udp_ban(NULL, end));
    assert(!claim_udp_ban(&ip, end)); // very late first strike
    assert(!claim_udp_ban(&ip, end) && (u32)ip.hard_history == 1);
    assert(!claim_udp_ban(&ip, end + 1)); // expired snapshot
    rl_window_bump_with_history(&ip.rate.next_update, &ip.rate.pps, &ip.rate.bps, end + 1, 60, &bps, &ip);
    assert(!claim_udp_ban(&ip, end)); // delayed old packet
    assert(!claim_udp_ban(&ip, end + wait - 1)); // cross-boundary burst
    assert(claim_udp_ban(&ip, end + wait));
    assert(!claim_udp_ban(&ip, end + wait)); // only one winner
    assert(!claim_udp_ban(&ip, end + NANO_TO_SEC));
    ip.rate.next_update = RL_WINDOW_BUSY;
    assert(!claim_udp_ban(&ip, end));

    // An early strike in window two is too soon to confirm window one,
    // but must qualify as the first strike for window three.
    ip = (udp_unconn_stats_t){.rate.next_update = end};
    assert(!claim_udp_ban(&ip, end));
    rl_window_bump_with_history(&ip.rate.next_update, &ip.rate.pps, &ip.rate.bps, end + 1, 60, &bps, &ip);
    assert(!claim_udp_ban(&ip, end + 2));
    u64 early = ip.hard_history;
    assert(!claim_udp_ban(&ip, end + 3) && ip.hard_history == early);
    rl_window_bump_with_history(&ip.rate.next_update, &ip.rate.pps, &ip.rate.bps, end + NANO_TO_SEC + 2, 60, &bps, &ip);
    assert(claim_udp_ban(&ip, end + NANO_TO_SEC + 2));

    // Reproduce an old failed writer resuming after four real rollovers.
    // The epoch and the age of the preceding strike both repeat.
    u32 key = 42;
    mock_use_udp_unconn_ip_stats = 1;
    udp_unconn_stats_t *live = &mock_unconn_entry;
    *live = (udp_unconn_stats_t){.rate.next_update = end};
    assert(!claim_udp_ban(live, end - NANO_TO_SEC));
    u64 first_time = end + 1, first_record = 0, latest = 0;
    for (int i = 0; i <= 4; i++)
    {
        u64 start = live->rate.next_update + 1;
        rl_window_bump_with_history(&live->rate.next_update, &live->rate.pps,
                                    &live->rate.bps, start, 60, &bps, live);
        if (i == 0) first_record = claim_udp_ban(live, start);
        if (i == 3) assert(!claim_udp_ban(live, start));
        if (i == 4) latest = claim_udp_ban(live, start);
    }
    assert(first_record && latest == first_record);
    u64 claimed = live->hard_history;
    rollback_udp_ban(&map_udp_unconn_ip_stats, &key, first_time, first_record);
    assert(live->hard_history == claimed);
    u64 current = live->rate.next_update - NANO_TO_SEC;
    rollback_udp_ban(&map_udp_unconn_ip_stats, &key, current, latest);
    assert(live->hard_history == latest && claim_udp_ban(live, current));

    // Unblock deleted the entry just before the writer acquired ban_guard.
    int writes = mock_block_updates;
    u8 flags = BAN_IGNORE_SHIELD | BAN_REVOKE_ON_FAILURE | BAN_CHECK_UDP_CLAIM;
    u64 cancelled = counters.ban_cancelled;
    reset_on_guard = 1;
    assert(ban_source4(key, current + NANO_TO_SEC, flags, current) == BLOCK_CANCELLED);
    assert(!reset_on_guard && mock_block_updates == writes);
    assert(counters.ban_cancelled == cancelled + 1);
    rollback_udp_ban(&map_udp_unconn_ip_stats, &key, current, latest);
    assert(!live->hard_history);

    // The manual writer can still hold the guard after resetting the record.
    // A stale forced ban must not revoke a newly issued shield on contention.
    assert(!update(&map_allow_ip, &key, &(shield_value_t){.outbound_expires = current + NANO_TO_SEC}, BPF_ANY));
    guard_attempts = 0;
    u64 busy_before = counters.ban_busy;
    guard_busy = 1;
    guard_owner = BAN_GUARD_MANUAL;
    assert(ban_source4(key, current + NANO_TO_SEC, flags, current) == BLOCK_FAILED);
    assert(counters.ban_busy == busy_before + 1 && guard_attempts == 1);
    assert(lookup(&map_allow_ip, &key) && mock_block_updates == writes);
    assert(counters.ban_cancelled == cancelled + 1);
    assert(!del_elem(&map_allow_ip, &key));
    guard_busy = guard_attempts = guard_owner = 0;
    mock_use_udp_unconn_ip_stats = 0;

    // A quiet window or a full idle gap breaks adjacency.
    ip = (udp_unconn_stats_t){.rate.next_update = end, .hard_history = 1};
    rl_window_bump_with_history(&ip.rate.next_update, &ip.rate.pps, &ip.rate.bps, end + NANO_TO_SEC, 60, &bps, &ip);
    assert(!claim_udp_ban(&ip, end + NANO_TO_SEC));
    for (int i = 0; i < 2; i++)
        rl_window_bump_with_history(&ip.rate.next_update, &ip.rate.pps, &ip.rate.bps, ip.rate.next_update + 1, 60, &bps, &ip);
    assert(!claim_udp_ban(&ip, ip.rate.next_update));
}
#endif

static void test_rate_rollover(void)
{
    cl_stats_t rate = {.pps = 70, .bps = 9000, .next_update = 100};
    u64 bps;
    assert(rl_window_bump(&rate.next_update, &rate.pps, &rate.bps, 100, 60, &bps) == 71);
    assert(bps == 9060 && rate.next_update == 100);
    assert(rl_window_bump(&rate.next_update, &rate.pps, &rate.bps, 101, 80, &bps) == 1);
    assert(rate.pps == 1 && bps == 80 && rate.bps == 80 && rate.next_update == 101 + NANO_TO_SEC);
    pps_rl_stats_t bucket = {.pps = 99, .next_update = 100};
    assert(rl_window_bump(&bucket.next_update, &bucket.pps, NULL, 101, 0, NULL) == 1);
    assert(bucket.pps == 1 && bucket.next_update == 101 + NANO_TO_SEC);
#ifndef ENABLE_PERCPU_LRU
    // Simulate arrival while another CPU owns rollover. The old totals
    // must neither trigger a drop nor be overwritten by the contender.
    rate = (cl_stats_t){.pps = 70, .bps = 9000, .next_update = RL_WINDOW_BUSY};
    assert(rl_window_bump(&rate.next_update, &rate.pps, &rate.bps, 101, 80, &bps) == 1);
    assert(bps == 80 && rate.pps == 71 && rate.bps == 9080 && rate.next_update == RL_WINDOW_BUSY);
#if defined(ENABLE_HANDSHAKE_GLOBAL_RL) || defined(ENABLE_ICMP_GLOBAL_RL)
    bucket = (pps_rl_stats_t){.pps = 99, .next_update = RL_WINDOW_BUSY};
    assert(pps_rl_global_check(&bucket, 10, 101) == 1 && bucket.pps == 100);
#endif
#endif
}


int main(void)
{
    test_tuple_keys();
    test_rate_rollover();
#ifdef ENABLE_UDP_UNCONN_CONFIRM
    test_udp_confirmation();
#endif
    test_rule_and_ban_helpers();
    test_block_merge();
    test_fragments_and_lengths();
#if defined(ENABLE_TCP_JUNK_FILTER) && defined(ENABLE_UDP_JUNK_FILTER)
    test_transport_drop_order();
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
    test_udp_mcast_logs();
#endif
#ifdef ENABLE_OUTBOUND_BYPASS
    test_outbound_bypass();
#endif
#ifdef ENABLE_ALLOW_CACHE
    test_udp_admission();
#endif
    puts("Outbound/cache packet regression tests passed.");
    return 0;
}
