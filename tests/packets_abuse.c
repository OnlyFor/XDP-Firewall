// Stage 1 IPv6 parity, blocklist guardrails, QUIC prefilter, port-scan strikes, and abuse/sock_ops refund tests.
#include "packets_harness.h"

int main(void)
{
    // Stage 1 IPv6 L3 parity (hop_limit == 0, loopback ::1) and Stage 7 blocklist guardrails
    // (private/link-local/ULA sources are dropped by rule, never inserted into map_block/map_block6).
    {
        filter = (filter_t){.set = 1, .log = 1, .action = 0, .block_time = 120, .config_idx = 1};
        mock_reset_ob_log();

        // 1) IPv4 private/metadata source (169.254.169.254) hitting Stage 7 DROP+block_time:
        //    dropped as DROP_FILTER, NOT written to map_block, flagged BLOCK_SKIPPED and log-throttled.
        _Alignas(8) unsigned char priv4_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr)] = {0};
        unsigned char *priv4_pkt = priv4_buf + 2;
        struct ethhdr *p4_eth = (void *)priv4_pkt;
        struct iphdr *p4_ip = (void *)(p4_eth + 1);
        struct udphdr *p4_udp = (void *)(p4_ip + 1);
        size_t p4_len = sizeof(*p4_eth) + sizeof(*p4_ip) + sizeof(*p4_udp);
        p4_eth->h_proto = htons(ETH_P_IP);
        p4_ip->version = 4;
        p4_ip->ihl = 5;
        p4_ip->ttl = 64;
        p4_ip->tot_len = htons(sizeof(*p4_ip) + sizeof(*p4_udp));
        p4_ip->protocol = IPPROTO_UDP;
        p4_ip->saddr = htonl(0xA9FEA9FEu); // 169.254.169.254
        p4_ip->daddr = htonl(0xCB007101u); // 203.0.113.1
        p4_udp->source = htons(12345);
        p4_udp->dest = htons(8080);
        p4_udp->len = htons(sizeof(*p4_udp));
        int prev_blk = mock_block_updates;
        u64 prev_flt = counters.cnt[XDP_REASON_DROP_FILTER];
#ifdef ENABLE_FILTER_LOGGING
        int prev_priv_logs = mock_log_submits;
#endif
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_FILTER] == prev_flt + 1);
        assert(mock_block_updates == prev_blk);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_priv_logs + 1);
        assert((mock_log_event.flags & FILTER_LOG_FLAG_BLOCK_SKIPPED) != 0);
        // Second immediate packet from same non-blockable source is throttled.
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(mock_log_submits == prev_priv_logs + 1);
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        assert(!mock_ob_log[0].used);
#endif
#endif

#ifdef ENABLE_UDP_JUNK_FILTER
        // 1b) UDP_AMP_PRIV_SPORTS (NTP sport=123): drops to privileged dport=443 without banning,
        //     but does NOT drop symmetric dport=123 or ephemeral return port.
        filter = (filter_t){0};
        p4_ip->saddr = htonl(0xC6336455u); // 198.51.100.85
        p4_udp->source = htons(123);
        p4_udp->dest = htons(443);
        prev_blk = mock_block_updates;
        u64 prev_amp = counters.cnt[XDP_REASON_DROP_UDP_AMP_SPORT];
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_UDP_AMP_SPORT] == prev_amp + 1);
        assert(mock_block_updates == prev_blk);
        p4_udp->dest = htons(123);
        assert(run(priv4_pkt, p4_len) == XDP_PASS);
#ifdef ENABLE_OUTBOUND_BYPASS
        p4_udp->dest = htons(42000);
#else
        p4_udp->dest = htons(42000);
#endif
        assert(run(priv4_pkt, p4_len) == XDP_PASS);
        filter = (filter_t){.set = 1, .action = 0, .block_time = 120};
#endif

#ifdef ENABLE_IPV6
        _Alignas(8) unsigned char v6chk_buf[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr)] = {0};
        unsigned char *v6chk_pkt = v6chk_buf + 2;
        struct ethhdr *v6_eth = (void *)v6chk_pkt;
        struct ipv6hdr *v6_ip = (void *)(v6_eth + 1);
        struct udphdr *v6_udp = (void *)(v6_ip + 1);
        size_t v6_len = sizeof(*v6_eth) + sizeof(*v6_ip) + sizeof(*v6_udp);
        v6_eth->h_proto = htons(ETH_P_IPV6);
        v6_ip->version = 6;
        v6_ip->payload_len = htons(sizeof(*v6_udp));
        v6_ip->nexthdr = IPPROTO_UDP;
        v6_ip->hop_limit = 64;
        v6_ip->saddr.s6_addr[0] = 0xfc; // fc00::2 (ULA)
        v6_ip->saddr.s6_addr[15] = 0x02;
        v6_ip->daddr.s6_addr[0] = 0x20;
        v6_ip->daddr.s6_addr[1] = 0x01;
        v6_ip->daddr.s6_addr[15] = 0x01;
        v6_udp->source = htons(12345);
        v6_udp->dest = htons(8080);
        v6_udp->len = htons(sizeof(*v6_udp));
        v6_udp->check = htons(0x1234);

        // 2) IPv6 ULA source (fc00::2) hitting Stage 7 DROP+block_time: dropped, NOT written to map_block6.
        prev_blk = mock_block_updates;
        prev_flt = counters.cnt[XDP_REASON_DROP_FILTER];
        assert(run(v6chk_pkt, v6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_FILTER] == prev_flt + 1);
        assert(mock_block_updates == prev_blk);

        // 3) IPv6 hop_limit == 0 -> DROP_L3_MALFORMED.
        u64 prev_l3m = counters.cnt[XDP_REASON_DROP_L3_MALFORMED];
        v6_ip->hop_limit = 0;
        assert(run(v6chk_pkt, v6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_l3m + 1);
        v6_ip->hop_limit = 64;

        // 4) IPv6 loopback ::1 as saddr or daddr, and unspecified :: as daddr -> DROP_L3_MALFORMED.
        memset(&v6_ip->saddr, 0, sizeof(v6_ip->saddr));
        v6_ip->saddr.s6_addr[15] = 0x01; // ::1
        assert(run(v6chk_pkt, v6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_l3m + 2);
        v6_ip->saddr.s6_addr[0] = 0x20;
        memset(&v6_ip->daddr, 0, sizeof(v6_ip->daddr));
        v6_ip->daddr.s6_addr[15] = 0x01; // ::1
        assert(run(v6chk_pkt, v6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_l3m + 3);
        v6_ip->daddr.s6_addr[15] = 0x00; // ::
        assert(run(v6chk_pkt, v6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_l3m + 4);
#endif

        // 5) IPv4 0.0.0.0/8 destination -> DROP_L3_MALFORMED.
        u64 prev_l3m4 = counters.cnt[XDP_REASON_DROP_L3_MALFORMED];
        p4_ip->daddr = htonl(0x00000001u);
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_l3m4 + 1);
        p4_ip->daddr = htonl(0xCB007101u);

#if defined(ENABLE_TCP_JUNK_FILTER) && defined(ENABLE_OUTBOUND_BYPASS)
        // 6) High-port SYN+ACK reflection (!IS_OUTBOUND_PORT) drops in Stage 5 without banning;
        //    SYN+ACK with CWR=1 on outbound port drops as DROP_TCP_BAD_CWR;
        //    sport=53 to TCP junk port (3306) no longer bypasses Stage 5 junk filter.
        _Alignas(8) unsigned char tcp4_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr)] = {0};
        unsigned char *t4_pkt = tcp4_buf + 2;
        struct ethhdr *t4_eth = (void *)t4_pkt;
        struct iphdr *t4_ip = (void *)(t4_eth + 1);
        struct tcphdr *t4_tcp = (void *)(t4_ip + 1);
        size_t t4_len = sizeof(*t4_eth) + sizeof(*t4_ip) + sizeof(*t4_tcp);
        t4_eth->h_proto = htons(ETH_P_IP);
        t4_ip->version = 4;
        t4_ip->ihl = 5;
        t4_ip->ttl = 64;
        t4_ip->tot_len = htons(sizeof(*t4_ip) + sizeof(*t4_tcp));
        t4_ip->protocol = IPPROTO_TCP;
        t4_ip->saddr = htonl(0xC6336466u);
        t4_ip->daddr = htonl(0xCB007101u);
        t4_tcp->doff = 5;
        t4_tcp->source = htons(443);
        t4_tcp->dest = htons(8443); // non-outbound high port
        t4_tcp->syn = 1;
        t4_tcp->ack = 1;
        t4_tcp->window = htons(1024);
        prev_blk = mock_block_updates;
        u64 prev_synack_ref = counters.cnt[XDP_REASON_DROP_TCP_SYNACK_REF];
        assert(run(t4_pkt, t4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_SYNACK_REF] == prev_synack_ref + 1);
        assert(mock_block_updates == prev_blk);

        // SYN+ACK with CWR=1 targeting outbound port -> DROP_TCP_BAD_CWR.
        t4_tcp->dest = htons(42000);
        t4_tcp->cwr = 1;
        u64 prev_cwr = counters.cnt[XDP_REASON_DROP_TCP_BAD_CWR];
        assert(run(t4_pkt, t4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_BAD_CWR] == prev_cwr + 1);

        assert(mock_block_updates == prev_blk);

        // No options alone must not ban, even on a service port.
        t4_tcp->dest = htons(443);
        t4_tcp->source = htons(50123);
        t4_tcp->cwr = t4_tcp->ack = 0;
        u64 bad_syn = counters.cnt[XDP_REASON_DROP_TCP_BAD_SYN];
        assert(run(t4_pkt, t4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_BAD_SYN] == bad_syn + 1);
        assert(mock_block_updates == prev_blk);
        t4_tcp->ack = 1;

        // sport=53 SYN targeting junk port 3306 -> DROP_TCP_JUNK_PORT.
        t4_tcp->syn = 1;
        t4_tcp->ack = 0;
        t4_tcp->cwr = 0;
        t4_tcp->source = htons(53);
        t4_tcp->dest = htons(3306);
        u64 prev_tj = counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT];
        assert(run(t4_pkt, t4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT] == prev_tj + 1);
#endif

#ifdef ENABLE_PORT_SCAN_STRIKES
        // 7) Port-scan strike counter on soft-drop (block_time == 0) rule:
        //    - Replies to live non-service sockets without direction evidence stay drop-only;
        //    - Repeated hits to the SAME port or alternating 2 ports (A -> B -> A) stay drop-only;
        //    - Shielded peer hitting distinct ports stays drop-only;
        //    - Unshielded scanner probing >= PORT_SCAN_STRIKES distinct non-ephemeral ports bans with DROP_PORT_SCAN.
        mock_reset_port_scan();
        mock_reset_allow_ip();
        filter = (filter_t){.set = 1, .log = 0, .action = 0, .block_time = 0};
        p4_ip->saddr = htonl(0xC6336477u); // 198.51.100.119
        p4_ip->daddr = htonl(0xCB007101u);
        p4_udp->source = htons(55555);
        prev_blk = mock_block_updates;
        u64 prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];

#ifdef ENABLE_OUTBOUND_BYPASS
        mock_reset_service_ports();
        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_CLOSE;
        for (int k = 0; k < PORT_SCAN_STRIKES; k++)
        {
            p4_udp->dest = htons(31000 + k);
            int calls = mock_lookup_calls;
            assert(run(priv4_pkt, p4_len) == XDP_DROP);
            assert(mock_lookup_calls == calls + 1);
            assert(!lookup(&map_port_scan, &p4_ip->saddr));
        }
        mock_set_service_port(0, 0, ntohs(p4_udp->dest));
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(lookup(&map_port_scan, &p4_ip->saddr));
        mock_reset_service_ports();
        mock_reset_port_scan();
        mock_has_sock = 0;
#endif

        // Outbound-shielded peer's late non-SYN TCP replies across distinct ports do not trigger PORT_SCAN.
        {
            u32 saved_t4_saddr = t4_ip->saddr;
            u16 saved_t4_dport = t4_tcp->dest;
            u8 saved_syn = t4_tcp->syn, saved_ack = t4_tcp->ack;
            t4_ip->saddr = p4_ip->saddr;
            t4_tcp->syn = 0;
            t4_tcp->ack = 1;
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_TCP_INBOUND_SOCK_CHECK)
            mock_has_sock = 1;
            mock_sock.state = BPF_TCP_ESTABLISHED;
            t4_tcp->dest = htons(31000);
            assert(run(t4_pkt, t4_len) == XDP_DROP);
            assert(!lookup(&map_port_scan, &t4_ip->saddr));
            mock_has_sock = 0;
            assert(run(t4_pkt, t4_len) == XDP_DROP);
            assert(lookup(&map_port_scan, &t4_ip->saddr));
            mock_reset_port_scan();
#endif
            u64 ob_exp = mock_time_ns + 60 * NANO_TO_SEC;
            assert(update(&map_allow_ip, &t4_ip->saddr, &(shield_value_t){.outbound_expires = ob_exp}, BPF_ANY) == 0);
            for (int k = 0; k < PORT_SCAN_STRIKES + 1; k++)
            {
                t4_tcp->dest = htons((u16)(42100 + k));
                assert(run(t4_pkt, t4_len) == XDP_DROP);
            }
            assert(mock_block_updates == prev_blk);
            assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);
            mock_reset_allow_ip();
            mock_reset_port_scan();
            t4_ip->saddr = saved_t4_saddr;
            t4_tcp->dest = saved_t4_dport;
            t4_tcp->syn = saved_syn;
            t4_tcp->ack = saved_ack;
        }

        // Two-port alternation (8080 -> 8081 -> 8080 -> 8081) must NOT trigger PORT_SCAN_STRIKES=3.
        for (int k = 0; k < 4; k++)
        {
            p4_udp->dest = htons((u16)(8080 + (k & 1)));
            assert(run(priv4_pkt, p4_len) == XDP_DROP);
        }
        assert(mock_block_updates == prev_blk);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);

        // Outbound-shielded peer hitting distinct non-ephemeral ports stays drop-only (no PORT_SCAN ban)
        // so spoofed UDP/TCP probes cannot sever active outbound peers.
        {
            u32 saved_saddr = p4_ip->saddr;
            p4_ip->saddr = htonl(0xC6336477u);
            mock_reset_port_scan();
            u64 ps_shield_exp = mock_time_ns + 60 * NANO_TO_SEC;
            assert(update(&map_allow_ip, &p4_ip->saddr, &(shield_value_t){.outbound_expires = ps_shield_exp}, BPF_ANY) == 0);
            for (int k = 0; k < PORT_SCAN_STRIKES; k++)
            {
                p4_udp->dest = htons((u16)(8100 + k));
                assert(run(priv4_pkt, p4_len) == XDP_DROP);
            }
            assert(mock_block_updates == prev_blk);
            assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);
            // A 4th probe within 250ms must NOT misreport DROP_PORT_SCAN_FAILED (entry was reset on BLOCK_SHIELDED).
            u64 prev_ps_fail = counters.cnt[XDP_REASON_DROP_PORT_SCAN_FAILED];
            p4_udp->dest = htons(8199);
            assert(run(priv4_pkt, p4_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN_FAILED] == prev_ps_fail);
            p4_ip->saddr = saved_saddr;
            mock_reset_allow_ip();
        }

        // Inbound-only shielded peer MUST NOT bypass PORT_SCAN (1 handshake != full-host scan immunity).
        {
            u32 saved_saddr = p4_ip->saddr;
            u64 ps_shield_exp = mock_time_ns + 60 * NANO_TO_SEC;
            p4_ip->saddr = htonl(0xC6336478u);
            mock_reset_port_scan();
            assert(update(&map_allow_ip, &p4_ip->saddr, &(shield_value_t){.inbound = {.expires = ps_shield_exp, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
            for (int k = 0; k < PORT_SCAN_STRIKES; k++)
            {
                p4_udp->dest = htons((u16)(8150 + k));
                assert(run(priv4_pkt, p4_len) == XDP_DROP);
            }
            assert(mock_block_updates == prev_blk + 1);
            assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps + 1);
            prev_blk = mock_block_updates;
            prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
            p4_ip->saddr = saved_saddr;
            mock_reset_allow_ip();
        }

        // Unshielded scanner sweeping distinct non-ephemeral ports escalates on strike PORT_SCAN_STRIKES.
        mock_reset_port_scan();
#ifdef ENABLE_FILTER_LOGGING
        int prev_ps_logs = mock_log_submits;
#endif
        for (int k = 0; k < PORT_SCAN_STRIKES - 1; k++)
        {
            p4_udp->dest = htons((u16)(8200 + k));
            assert(run(priv4_pkt, p4_len) == XDP_DROP);
        }
        assert(mock_block_updates == prev_blk);
        p4_udp->dest = htons((u16)(8200 + PORT_SCAN_STRIKES - 1));
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blk + 1);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_ps_logs + 1);
        assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_PORT_SCAN);
        assert(mock_log_event.ip_pps == PORT_SCAN_STRIKES);
#endif
        mock_reset_port_scan();

        // 8) Broad ALLOW rule (allow_time > 0, e.g. allow all traffic to host IP) targeting CLOSED
        //    ports (mock_has_sock = 0):
        //    - Strikes 1..(N-1) pass as PASS_CLOSED_PORT and MUST NOT mint map_allow / map_allow_ip;
        //    - Strike N escalates to XDP_DROP + map_block ban + DROP_PORT_SCAN;
        //    - Open port (mock_has_sock = 1) passes as ALLOW_FILTER and populates allow_cache normally.
        filter = (filter_t){.set = 1, .log = 0, .action = 1, .allow_time = 60};
        p4_ip->saddr = htonl(0xC6336488u); // 198.51.100.136
        p4_ip->daddr = htonl(0xCB007101u);
        p4_udp->source = htons(55556);
        mock_has_sock = 0;
        mock_reset_allow_ip();
        prev_blk = mock_block_updates;
        prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        u64 prev_closed = counters.cnt[XDP_REASON_PASS_CLOSED_PORT];
        for (int k = 0; k < PORT_SCAN_STRIKES - 1; k++)
        {
            p4_udp->dest = htons((u16)(10001 + k));
            assert(run(priv4_pkt, p4_len) == XDP_PASS);
            assert(counters.cnt[XDP_REASON_PASS_CLOSED_PORT] == prev_closed + (u64)(k + 1));
#ifdef ENABLE_ALLOW_CACHE
            assert(lookup(&map_allow_ip, &p4_ip->saddr) == NULL);
#endif
        }
        assert(mock_block_updates == prev_blk);
        p4_udp->dest = htons((u16)(10001 + PORT_SCAN_STRIKES - 1));
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blk + 1);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps + 1);

        // Open UDP listener (mock_has_sock = 1, BPF_TCP_CLOSE) passes as ALLOW_FILTER and populates 5-tuple map_allow,
        // but MUST NOT mint a global map_allow_ip shield (stateless UDP cannot prove a handshake).
        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_CLOSE;
        p4_udp->dest = htons(8443);
        filter.log = 1;
        filter.config_idx = 17;
        u64 prev_flt_allow = counters.cnt[XDP_REASON_ALLOW_FILTER];
        u64 prev_cache_allow = counters.cnt[XDP_REASON_ALLOW_CACHE];
        assert(run(priv4_pkt, p4_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_FILTER] == prev_flt_allow + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_event.filter_id == 17);
#ifdef ENABLE_ALLOW_CACHE
        assert(mock_log_event.rule_time == 60);
#else
        assert(mock_log_event.rule_time == 0);
#endif
        assert(mock_log_event.flags == (FILTER_LOG_FLAG_RULE_SNAPSHOT | FILTER_LOG_FLAG_RULE_ALLOW));
#endif
#ifdef ENABLE_ALLOW_CACHE
        assert(lookup(&map_allow_ip, &p4_ip->saddr) == NULL);
        // Second packet on the same 5-tuple still hits map_allow fast path.
        assert(run(priv4_pkt, p4_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_CACHE] == prev_cache_allow + 1);
        assert(lookup(&map_allow_ip, &p4_ip->saddr) == NULL);
#else
        (void)prev_cache_allow;
#endif
        mock_sock.state = BPF_TCP_ESTABLISHED;
        mock_has_sock = 0;
        mock_reset_allow_ip();
        mock_reset_port_scan();

        // 9) Broad ALLOW rule (allow_time > 0, log = 1) targeting un-socketed outbound ephemeral
        //    ports (42000..MAX): UDP no longer has an ephemeral port-range exemption,
        //    so unsolicited probes to closed UDP ports in 42000..MAX now strike PORT_SCAN.
        filter = (filter_t){.set = 1, .log = 1, .action = 1, .allow_time = 60};
        p4_ip->saddr = htonl(0xC6336489u); // 198.51.100.137
        p4_ip->daddr = htonl(0xCB007101u);
        p4_udp->source = htons(55557);
        mock_has_sock = 0;
        mock_reset_allow_ip();
        mock_reset_port_scan();
        prev_blk = mock_block_updates;
        prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        prev_closed = counters.cnt[XDP_REASON_PASS_CLOSED_PORT];
        for (int k = 0; k < PORT_SCAN_STRIKES - 1; k++)
        {
            p4_udp->dest = htons((u16)(42000 + 200 + k));
            assert(run(priv4_pkt, p4_len) == XDP_PASS);
            assert(counters.cnt[XDP_REASON_PASS_CLOSED_PORT] == prev_closed + (u64)(k + 1));
#ifdef ENABLE_ALLOW_CACHE
            assert(lookup(&map_allow_ip, &p4_ip->saddr) == NULL);
#endif
        }
        p4_udp->dest = htons((u16)(42000 + 200 + PORT_SCAN_STRIKES - 1));
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blk + 1);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps + 1);

        // 10) Explicit src_ip soft-drop rule (action = 0, block_time = 0) across distinct ports
        //     must remain drop-only and NOT escalate to a PORT_SCAN ban.
        p4_ip->saddr = htonl(0xC633648Au); // 198.51.100.138
        filter = (filter_t){.set = 1, .log = 0, .action = 0, .block_time = 0, .ip.do_src_ip = 1, .ip.src_ip = p4_ip->saddr, .ip.src_cidr = 32};
        mock_reset_allow_ip();
        mock_reset_port_scan();
        prev_blk = mock_block_updates;
        prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        for (int k = 0; k < PORT_SCAN_STRIKES + 1; k++)
        {
            p4_udp->dest = htons((u16)(8300 + k));
            assert(run(priv4_pkt, p4_len) == XDP_DROP);
        }
        assert(mock_block_updates == prev_blk);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);
        mock_reset_port_scan();

#ifdef ENABLE_RL_IP
        // 10b) Rate-limited soft-drop rule (action = 0, block_time = 0, do_ip_pps = 1) across
        //      distinct ports must remain drop-only and NOT escalate to a PORT_SCAN ban.
        p4_ip->saddr = htonl(0xC633648Cu); // 198.51.100.140
        filter = (filter_t){.set = 1, .log = 0, .action = 0, .block_time = 0, .do_ip_pps = 1, .ip_pps = 1};
        mock_reset_allow_ip();
        mock_reset_port_scan();
        prev_blk = mock_block_updates;
        prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        for (int k = 0; k < PORT_SCAN_STRIKES + 1; k++)
        {
            p4_udp->dest = htons((u16)(8400 + k));
            assert(run(priv4_pkt, p4_len) == XDP_DROP);
        }
        assert(mock_block_updates == prev_blk);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);
        mock_reset_port_scan();
#endif

#if defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_RL_IP) && (ALLOW_CACHE_MAX_IP_BPS > 0)
        // 10c) Shielded source exceeding ALLOW_CACHE_MAX_IP_BPS while probing closed ports under
        //      a broad ALLOW rule must revoke map_allow_ip and escalate to a PORT_SCAN ban.
        p4_ip->saddr = htonl(0xC633648Du); // 198.51.100.141
        filter = (filter_t){.set = 1, .log = 0, .action = 1, .allow_time = 60};
        mock_has_sock = 0;
        mock_reset_allow_ip();
        mock_reset_port_scan();
        u64 shield_exp = mock_time_ns + 60ULL * NANO_TO_SEC;
        assert(bpf_map_update_elem(&map_allow_ip, &p4_ip->saddr, &(shield_value_t){.inbound = {.expires = shield_exp, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
        mock_use_ip_stats = 1;
        mock_ip_stats.pps = 1;
        mock_ip_stats.bps = ALLOW_CACHE_MAX_IP_BPS;
        mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        prev_blk = mock_block_updates;
        prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        for (int k = 0; k < PORT_SCAN_STRIKES - 1; k++)
        {
            p4_udp->dest = htons((u16)(11000 + k));
            assert(run(priv4_pkt, p4_len) == XDP_PASS);
            assert(!shield_valid(lookup(&map_allow_ip, &p4_ip->saddr), mock_time_ns));
        }
        p4_udp->dest = htons((u16)(11000 + PORT_SCAN_STRIKES - 1));
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        mock_use_ip_stats = 0;
        assert(mock_block_updates == prev_blk + 1);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps + 1);
        mock_reset_port_scan();

        // 10d) Over-rate revocation clears inbound shield while preserving an active outbound_expires.
        p4_ip->saddr = htonl(0xC633648Eu); // 198.51.100.142
        mock_reset_allow_ip();
        mock_reset_port_scan();
        u64 ob_exp = mock_time_ns + 60ULL * NANO_TO_SEC;
        assert(bpf_map_update_elem(&map_allow_ip, &p4_ip->saddr,
                &(shield_value_t){.inbound = {.expires = shield_exp, .generation = mock_generation, .admission_id = 42},
                                    .outbound_expires = ob_exp}, BPF_ANY) == 0);
        mock_use_ip_stats = 1;
        mock_ip_stats.pps = 1;
        mock_ip_stats.bps = ALLOW_CACHE_MAX_IP_BPS;
        mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        prev_blk = mock_block_updates;
        // Single over-rate DROP packet revokes inbound shield while preserving outbound_expires
        // (and still records a PORT_SCAN strike without banning on strike 1).
        filter.action = 0;
        filter.block_time = 0;
        p4_udp->dest = htons(11200);
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blk && counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);
        mock_use_ip_stats = 0;
        shield_value_t *kept = lookup(&map_allow_ip, &p4_ip->saddr);
        assert(kept != NULL && kept->inbound.expires == 0 && kept->outbound_expires == ob_exp);
        assert(lookup(&map_port_scan, &p4_ip->saddr) != NULL);
        mock_reset_port_scan();

        // A failed PORT_SCAN ban drops the triggering packet without reporting a successful block
        // once the outbound shield is no longer active.
        kept->outbound_expires = 0;
        filter.action = 1;
        mock_block_failure = 1;
        u64 prev_failed = counters.cnt[XDP_REASON_DROP_PORT_SCAN_FAILED];
        for (int k = 0; k < PORT_SCAN_STRIKES; k++)
        {
            p4_udp->dest = htons(11400 + k);
            assert(run(priv4_pkt, p4_len) == (k + 1 == PORT_SCAN_STRIKES ? XDP_DROP : XDP_PASS));
        }
        mock_block_failure = 0;
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN_FAILED] == prev_failed + 1);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);
        int attempts = mock_block_updates;
        assert(run(priv4_pkt, p4_len) == XDP_DROP && mock_block_updates == attempts);
        mock_time_ns += NANO_TO_SEC / 4;
        assert(run(priv4_pkt, p4_len) == XDP_DROP && mock_block_updates == attempts + 1);
        assert(!lookup(&map_port_scan, &p4_ip->saddr));
        mock_reset_port_scan();

#endif
#endif

#ifdef ENABLE_ARP_FILTER
        // 11) Padded 60-byte Ethernet frame carrying IPv4 tot_len = 24 (l4_len = 4 < 8B icmphdr)
        //     must be rejected as DROP_ICMP4_INVALID even though data_end covers 60 bytes.
        {
            _Alignas(8) u8 pad_storage[62] = {0};
            u8 *pad_icmp4 = pad_storage + 2;
            struct ethhdr *pe = (struct ethhdr *)pad_icmp4;
            struct iphdr *pi = (struct iphdr *)(pe + 1);
            pe->h_proto = htons(ETH_P_IP);
            pi->version = 4;
            pi->ihl = 5;
            pi->ttl = 64;
            pi->tot_len = htons(24); // 20B IPv4 + 4B truncated ICMPv4 (rest is L2 padding)
            pi->protocol = IPPROTO_ICMP;
            pi->saddr = htonl(0xC633648Bu);
            pi->daddr = htonl(0xCB007101u);
            u64 prev_icmp4_inv = counters.cnt[XDP_REASON_DROP_ICMP4_INVALID];
            assert(run(pad_icmp4, 60) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ICMP4_INVALID] == prev_icmp4_inv + 1);
        }
        // 11b) ICMPv4 carrying outer IPv4 options (ihl=6) must be dropped as DROP_ICMP4_INVALID.
        {
            _Alignas(8) u8 opt_storage[2 + sizeof(struct ethhdr) + 24 + sizeof(struct icmphdr)] = {0};
            u8 *opt_icmp4 = opt_storage + 2;
            struct ethhdr *oe = (struct ethhdr *)opt_icmp4;
            struct iphdr *oi = (struct iphdr *)(oe + 1);
            struct icmphdr *oc = (struct icmphdr *)((u8 *)oi + 24);
            oe->h_proto = htons(ETH_P_IP);
            oi->version = 4;
            oi->ihl = 6;
            oi->ttl = 64;
            oi->tot_len = htons(24 + sizeof(*oc));
            oi->protocol = IPPROTO_ICMP;
            oi->saddr = htonl(0xC633648Cu);
            oi->daddr = htonl(0xCB007101u);
            oc->type = 8;
            oc->code = 0;
            u64 prev_icmp4_inv = counters.cnt[XDP_REASON_DROP_ICMP4_INVALID];
            assert(run(opt_icmp4, sizeof(*oe) + 24 + sizeof(*oc)) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ICMP4_INVALID] == prev_icmp4_inv + 1);
        }
#endif
#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
        // 11c) ICMPv6 Packet Too Big (Type 2) with zero quoted TCP ports must drop as DROP_ICMP6_INVALID.
        {
            _Alignas(8) u8 ptb_storage[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + 56] = {0};
            u8 *ptb = ptb_storage + 2;
            struct ethhdr *e6 = (struct ethhdr *)ptb;
            struct ipv6hdr *ip6 = (struct ipv6hdr *)(e6 + 1);
            struct icmp6hdr *ic6 = (struct icmp6hdr *)(ip6 + 1);
            struct ipv6hdr *in6 = (struct ipv6hdr *)(ic6 + 1);
            u16 *in6_ports = (u16 *)(in6 + 1);
            e6->h_proto = htons(ETH_P_IPV6);
            ip6->version = 6;
            ip6->hop_limit = 64;
            ip6->nexthdr = IPPROTO_ICMPV6;
            ip6->payload_len = htons(56);
            ip6->saddr.in6_u.u6_addr32[0] = htonl(0x20010db8u);
            ip6->saddr.in6_u.u6_addr32[3] = htonl(0x00000088u);
            ip6->daddr.in6_u.u6_addr32[0] = htonl(0x20010db8u);
            ip6->daddr.in6_u.u6_addr32[3] = htonl(0x00000001u);
            ic6->icmp6_type = 2;
            ic6->icmp6_code = 0;
            in6->version = 6;
            in6->saddr = ip6->daddr;
            in6->nexthdr = IPPROTO_TCP;
            size_t ptb_len = sizeof(*e6) + sizeof(*ip6) + 56;
            u64 prev_icmp6_inv = counters.cnt[XDP_REASON_DROP_ICMP6_INVALID];
            assert(run(ptb, ptb_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ICMP6_INVALID] == prev_icmp6_inv + 1);
            in6_ports[0] = htons(443);
            in6_ports[1] = htons(54321);
            filter = (filter_t){.set = 1, .action = 1};
            assert(run(ptb, ptb_len) == XDP_PASS);
        }
#endif

#ifdef ENABLE_TCP_JUNK_FILTER
        // 12) Pure-SYN TCP options validation (RFC 9293 §3.1) + TFO compatibility:
        //     malformed option lengths/bounds or disallowed SYN SACK blocks drop as DROP_TCP_BAD_SYN
        //     without an immediate ban, while unknown option kinds and valid TFO cookies pass.
        {
            u32 syn_src = htonl(0xC6336499u);
            u32 syn_dst = htonl(0xCB007101u);
            filter = (filter_t){.set = 1, .action = 1};
            mock_has_sock = 1;
            mock_sock.state = BPF_TCP_LISTEN;

            struct {
                const u8 opts[24];
                u8 doff;
                u8 payload_len;
                int expect_verdict;
                xdp_reason_t expect_reason;
            } cases[] = {
                // Valid MSS(1460) + SACK_PERM + TS(nonzero TSecr allowed) + NOP + WScale + unknown(kind=253,len=4)
                { { 2,4,5,180, 4,2, 8,10,0,0,0,1,0,0,0,9, 1, 3,3,7, 253,4,0,0 }, 11, 0, XDP_PASS, XDP_REASON_ALLOW_FILTER },
                // Valid TFO cookie request (kind=34, len=2) without payload
                { { 2,4,5,180, 34,2, 1, 0 }, 7, 0, XDP_PASS, XDP_REASON_ALLOW_FILTER },
                // Valid TFO cookie (kind=34, len=10) with SYN payload
                { { 2,4,5,180, 34,10,1,2,3,4,5,6,7,8, 1, 1 }, 9, 4, XDP_PASS, XDP_REASON_ALLOW_FILTER },
                // Valid SYN options with payload but no TFO cookie -> DROP_TCP_SYN_DATA
                { { 2,4,5,180, 4,2, 1, 1 }, 7, 4, XDP_DROP, XDP_REASON_DROP_TCP_SYN_DATA },
                // Option length < 2 (len=0) -> DROP_TCP_BAD_SYN
                { { 2,0,5,180 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Option length < 2 (len=1) -> DROP_TCP_BAD_SYN
                { { 30,1,0,0 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Option length overruns TCP header (pos+len > opt_len) -> DROP_TCP_BAD_SYN
                { { 2,4,5,180, 8,10,0,0 }, 7, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Truncated 1-byte option header at end of options -> DROP_TCP_BAD_SYN
                { { 1,1,1,2 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Wrong MSS length (len=3) -> DROP_TCP_BAD_SYN
                { { 2,3,5,0 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Tiny MSS (< 256) -> DROP_TCP_BAD_SYN
                { { 2,4,0,64 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Wrong Window Scale length (len=4) -> DROP_TCP_BAD_SYN
                { { 3,4,7,0 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Wrong SACK-Permitted length (len=4) -> DROP_TCP_BAD_SYN
                { { 4,4,0,0 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // SACK data block (kind=5) on pure SYN -> DROP_TCP_BAD_SYN
                { { 5,10,0,0,0,1,0,0,0,2, 1, 1 }, 8, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Wrong Timestamps length (len=8) -> DROP_TCP_BAD_SYN
                { { 8,8,0,0,0,1,0,0 }, 7, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Invalid TFO length (len=4) -> DROP_TCP_BAD_SYN
                { { 34,4,1,2 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // NOP-only options (missing MSS) -> DROP_TCP_BAD_SYN
                { { 1,1,1,1 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
#ifdef ENABLE_TCP_SYN_MODERN_OPTS
                // Single MSS without any modern option (e.g. nmap -sS default) -> DROP_TCP_BAD_SYN
                { { 2,4,5,180 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
#endif
                // Invalid TFO odd length (len=7) -> DROP_TCP_BAD_SYN
                { { 34,7,1,2,3,4,5, 0 }, 7, 4, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
            };

            for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++)
            {
                _Alignas(8) u8 buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + 64] = {0};
                u8 *pkt = buf + 2;
                struct ethhdr *e = (struct ethhdr *)pkt;
                struct iphdr *ip = (struct iphdr *)(e + 1);
                struct tcphdr *t = (struct tcphdr *)(ip + 1);
                size_t tcp_len = (size_t)cases[ci].doff * 4;
                size_t opt_len = tcp_len - sizeof(*t);
                size_t total_len = sizeof(*e) + sizeof(*ip) + tcp_len + cases[ci].payload_len;
                e->h_proto = htons(ETH_P_IP);
                ip->version = 4;
                ip->ihl = 5;
                ip->ttl = 64;
                ip->tot_len = htons((u16)(sizeof(*ip) + tcp_len + cases[ci].payload_len));
                ip->protocol = IPPROTO_TCP;
                ip->saddr = syn_src;
                ip->daddr = syn_dst;
                t->source = htons(54321);
                t->dest = htons(443);
                t->doff = cases[ci].doff;
                t->syn = 1;
                t->window = htons(65535);
                memcpy((u8 *)(t + 1), cases[ci].opts, opt_len);
                u64 prev_reason = counters.cnt[cases[ci].expect_reason];
                int prev_blocks = mock_block_updates;
#ifdef ENABLE_ABUSE_STRIKES
                mock_reset_abuse();
#endif
                assert(run(pkt, total_len) == cases[ci].expect_verdict);
                assert(counters.cnt[cases[ci].expect_reason] == prev_reason + 1);
                assert(mock_block_updates == prev_blocks); // First strike in an empty window.
                mock_time_ns += NANO_TO_SEC; // keep SYN rate-limit windows fresh
            }
            mock_has_sock = 0;
        }
#endif

#ifdef ENABLE_QUIC_PREFILTER
        // 13) QUIC v1/v2 prefilter on UDP 443 + handshake rate limits & cache skip:
        {
            u32 q_src = htonl(0xC63364AAu);
            u32 q_dst = htonl(0xCB007101u);
            filter = (filter_t){.set = 1, .action = 1, .allow_time = 60,
                                .udp = {.enabled = 1, .do_dport_min = 1, .dport_min = 443,
                                        .do_dport_max = 1, .dport_max = 443}};
            mock_has_sock = 1;
            mock_sock.state = BPF_TCP_CLOSE;
            mock_reset_allow_ip();
            mock_reset_syn_icmp_rl();

            _Alignas(8) u8 qbuf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + 1220] = {0};
            u8 *qpkt = qbuf + 2;
            struct ethhdr *qe = (struct ethhdr *)qpkt;
            struct iphdr *qip = (struct iphdr *)(qe + 1);
            struct udphdr *qudp = (struct udphdr *)(qip + 1);
            u8 *qpay = (u8 *)(qudp + 1);
            qe->h_proto = htons(ETH_P_IP);
            qip->version = 4;
            qip->ihl = 5;
            qip->ttl = 64;
            qip->protocol = IPPROTO_UDP;
            qip->saddr = q_src;
            qip->daddr = q_dst;
            qudp->source = htons(54321);
            qudp->dest = htons(443);

            // Helper lambda-style macro to size and run UDP 443 packet.
            #define RUN_QUIC(paylen) ({ \
                qip->tot_len = htons((u16)(sizeof(*qip) + sizeof(*qudp) + (paylen))); \
                qudp->len = htons((u16)(sizeof(*qudp) + (paylen))); \
                run(qpkt, sizeof(*qe) + sizeof(*qip) + sizeof(*qudp) + (paylen)); \
            })

            // a) Short non-QUIC payload (<18B) -> DROP_UDP_QUIC_INVALID (drop-only)
            memset(qpay, 0, 1220);
            qpay[0] = 0x40;
            u64 qinv = counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID];
            int qblks = mock_block_updates;
            assert(RUN_QUIC(17) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 1);
            assert(mock_block_updates == qblks);

            // b) Long Header with unknown version (0xdeadbeef) -> DROP_UDP_QUIC_INVALID
#ifdef ENABLE_ABUSE_STRIKES
            mock_reset_abuse();
#endif
            qpay[0] = 0xC0; qpay[1] = 0xde; qpay[2] = 0xad; qpay[3] = 0xbe; qpay[4] = 0xef;
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 2);

            // c) Long Header v1 Retry (type=3, 0xF0) from client -> DROP_UDP_QUIC_INVALID
            qpay[0] = 0xF0; qpay[1] = 0; qpay[2] = 0; qpay[3] = 0; qpay[4] = 1; qpay[5] = 8; qpay[14] = 8;
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 3);

            // d) QUIC v1 Initial < 1200B -> DROP_UDP_QUIC_INVALID
            qpay[0] = 0xC0; qpay[1] = 0; qpay[2] = 0; qpay[3] = 0; qpay[4] = 1; qpay[5] = 8; qpay[14] = 8;
            assert(RUN_QUIC(1199) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 4);

            // e) Reject oversized DCIDs before following the length field.
#ifdef ENABLE_ABUSE_STRIKES
            mock_reset_abuse();
#endif
            qpay[5] = 21;
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 5);

            // f) QUIC v1 Initial with SCID > 20 -> DROP_UDP_QUIC_INVALID
            qpay[5] = 8; qpay[14] = 21;
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 6);

            // g) Valid QUIC v1 Initial (>=1200B, DCID=8, SCID=8) passes, does NOT populate map_allow
            qpay[5] = 8; qpay[14] = 8;
            allow_key4_t qkey = {.src_ip = q_src, .dst_ip = q_dst,
                                 .src_port = qudp->source, .dst_port = qudp->dest, .protocol = IPPROTO_UDP};
            assert(RUN_QUIC(1200) == XDP_PASS);
            assert(!lookup(&map_allow, &qkey));

            // A subsequent Initial can carry a short server-issued DCID or
            // a greased QUIC bit. Both still bypass the tuple cache.
            qpay[5] = 4; qpay[10] = 8;
            assert(RUN_QUIC(1200) == XDP_PASS && !lookup(&map_allow, &qkey));
            qpay[0] = 0x80; qpay[5] = 8;
            assert(RUN_QUIC(1200) == XDP_PASS && !lookup(&map_allow, &qkey));
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 6);

            // h) Valid QUIC v2 Initial (version 0x6b3343cf, type=1 -> 0xD0) passes, does NOT populate map_allow
            qpay[0] = 0xD0; qpay[1] = 0x6b; qpay[2] = 0x33; qpay[3] = 0x43; qpay[4] = 0xcf;
            qpay[5] = 8; qpay[14] = 8;
            assert(RUN_QUIC(1200) == XDP_PASS);
            assert(!lookup(&map_allow, &qkey));

            // i) Short header at the local 18B floor with a greased QUIC bit passes & populates map_allow
            memset(qpay, 0, 32);
            qpay[0] = 0x00; // Short header, Fixed Bit = 0 (greased)
            assert(RUN_QUIC(18) == XDP_PASS);
            assert(lookup(&map_allow, &qkey) != NULL);

            // j) Subsequent QUIC v1 Initial skips the warm cache and consumes only its own global budget.
            qpay[0] = 0xC0; qpay[1] = 0; qpay[2] = 0; qpay[3] = 0; qpay[4] = 1; qpay[5] = 8; qpay[14] = 8;
#ifdef ENABLE_HANDSHAKE_GLOBAL_RL
            mock_reset_syn_icmp_rl();
            mock_syn_global_rl[0] = (pps_rl_stats_t){.pps = TCP_SYN_GLOBAL_MAX_PPS, .next_update = mock_time_ns + NANO_TO_SEC};
#ifdef ENABLE_IPV6
            // Saturating IPv6 SYN/QUIC buckets [2]/[3] must not starve IPv4 QUIC [1].
            mock_syn_global_rl[2] = (pps_rl_stats_t){.pps = TCP_SYN_GLOBAL_MAX_PPS + 10, .next_update = mock_time_ns + NANO_TO_SEC};
            mock_syn_global_rl[3] = (pps_rl_stats_t){.pps = QUIC_INITIAL_GLOBAL_MAX_PPS + 10, .next_update = mock_time_ns + NANO_TO_SEC};
#endif
#ifdef ENABLE_QUIC_GLOBAL_RL
            mock_syn_global_rl[1] = (pps_rl_stats_t){.pps = QUIC_INITIAL_GLOBAL_MAX_PPS - 1, .next_update = mock_time_ns + NANO_TO_SEC};
#endif
            assert(RUN_QUIC(1200) == XDP_PASS);
            assert(mock_syn_global_rl[0].pps == TCP_SYN_GLOBAL_MAX_PPS);
#ifdef ENABLE_QUIC_GLOBAL_RL
            assert(mock_syn_global_rl[1].pps == QUIC_INITIAL_GLOBAL_MAX_PPS);
            u64 qgrl = counters.cnt[XDP_REASON_DROP_UDP_QUIC_GLOBAL_RL];
            int blocks = mock_block_updates;
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_GLOBAL_RL] == qgrl + 1);
            assert(mock_block_updates == blocks);
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(mock_syn_global_rl[1].pps == QUIC_INITIAL_GLOBAL_MAX_PPS + 1);
#ifdef ENABLE_TCP_SYN_IP_RL
            pps_rl_stats_t *shared = lookup(&map_syn_rl, &q_src);
            // Per-source handshake RL runs before global RL so senders still accumulate toward per-IP ban.
            assert(shared && shared->pps == 3);
#endif
            mock_time_ns += NANO_TO_SEC + 1;
            assert(RUN_QUIC(1200) == XDP_PASS);
            assert(mock_syn_global_rl[1].pps == 1);
#else
            assert(!mock_syn_global_rl[1].pps);
#endif
#endif
#ifdef ENABLE_TCP_SYN_IP_RL
            // Cold-start soft drop when unshielded (> TCP_SYN_IP_COLD_MAX_PPS)
            mock_time_ns += 2 * NANO_TO_SEC;
            u64 qsoft = counters.cnt[XDP_REASON_DROP_UDP_QUIC_IP_SOFT];
            u64 qhard = counters.cnt[XDP_REASON_DROP_UDP_QUIC_IP_RL];
            // A TCP SYN and subsequent Initials use the same source window.
            assert(check_handshake_rl(&counters, qip, NULL, NULL, NULL, mock_time_ns,
                                      IPPROTO_TCP, 1, 0, 54321, 443) == XDP_CONTINUE);
            for (int k = 1; k < TCP_SYN_IP_COLD_MAX_PPS; k++) assert(RUN_QUIC(1200) == XDP_PASS);
            u64 qg_before_soft = mock_syn_global_rl[1].pps;
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_IP_SOFT] == qsoft + 1);
            // Per-IP drop must NOT consume the shared global QUIC bucket.
            assert(mock_syn_global_rl[1].pps == qg_before_soft);
            // Hard limit (> TCP_SYN_IP_MAX_PPS) drops with DROP_UDP_QUIC_IP_RL and bans
            int qblks_before = mock_block_updates;
            for (int k = TCP_SYN_IP_COLD_MAX_PPS + 1; k < TCP_SYN_IP_MAX_PPS; k++) assert(RUN_QUIC(1200) == XDP_DROP);
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_IP_RL] == qhard + 1);
#if TCP_SYN_IP_BLOCK_TIME > 0
            assert(mock_block_updates == qblks_before + 1);
#ifdef ENABLE_FILTER_LOGGING
            assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_UDP_QUIC_IP_RL);
            assert(mock_log_event.ip_pps == TCP_SYN_IP_MAX_PPS + 1);
            assert(mock_log_event.src_port == qudp->source && mock_log_event.dst_port == qudp->dest);
#endif
#endif
#endif
            #undef RUN_QUIC
            mock_has_sock = 0;
        }
#endif

#ifdef ENABLE_WG_PREFILTER
        // 13b) WireGuard prefilter on UDP 51820 (types 1..4 + lengths, reserved bytes unchecked for WARP/Xray/mihomo):
        {
            _Alignas(8) u8 wbuf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + 256] = {0};
            u8 *wpkt = wbuf + 2;
            struct ethhdr *weth = (struct ethhdr *)wpkt;
            struct iphdr *wiph = (struct iphdr *)(weth + 1);
            struct udphdr *wudp = (struct udphdr *)(wiph + 1);
            u8 *wpay = (u8 *)(wudp + 1);
            u32 wg_src = htonl(0xC63364A5u);
            u32 wg_dst = htonl(0xCB007101u);
            weth->h_proto = htons(ETH_P_IP);
            wiph->version = 4;
            wiph->ihl = 5;
            wiph->ttl = 64;
            wiph->protocol = IPPROTO_UDP;
            wiph->saddr = wg_src;
            wiph->daddr = wg_dst;
            wudp->source = htons(51234);
            wudp->dest = htons(51820);
            filter = (filter_t){.set = 1, .action = 1, .allow_time = 60};
            mock_has_sock = 1;
            mock_sock.state = BPF_TCP_CLOSE;
            mock_time_ns += 2 * NANO_TO_SEC;

            #define RUN_WG(paylen) ({ \
                wiph->tot_len = htons((u16)(sizeof(*wiph) + sizeof(*wudp) + (paylen))); \
                wudp->len = htons((u16)(sizeof(*wudp) + (paylen))); \
                run(wpkt, sizeof(*weth) + sizeof(*wiph) + sizeof(*wudp) + (paylen)); \
            })

            // a) Valid WireGuard packets with non-zero reserved bytes (WARP/Xray/mihomo) all pass
            memset(wpay, 0, 200);
            wpay[0] = 1; wpay[1] = 0x12; wpay[2] = 0x34; wpay[3] = 0x56;
            assert(RUN_WG(148) == XDP_PASS); // Handshake Initiation (148 B)
            wpay[0] = 2;
            assert(RUN_WG(92) == XDP_PASS);  // Handshake Response (92 B)
            wpay[0] = 3;
            assert(RUN_WG(64) == XDP_PASS);  // Cookie Reply (64 B)
            wpay[0] = 4;
            assert(RUN_WG(32) == XDP_PASS);  // Keepalive (32 B)
            assert(RUN_WG(85) == XDP_PASS);  // Transport Data (>=32 B, unpadded tolerated)

            // b) Invalid probes from a fresh unshielded source drop with DROP_UDP_WG_INVALID and score +3 abuse
            wg_src = htonl(0xC63364A6u);
            wiph->saddr = wg_src;
            u64 winv = counters.cnt[XDP_REASON_DROP_UDP_WG_INVALID];
            int wblks = mock_block_updates;
            memset(wpay, 0, 200);
            assert(RUN_WG(0) == XDP_DROP);   // 0-byte UDP probe
            wpay[0] = 1;
            assert(RUN_WG(31) == XDP_DROP);  // < 32 B floor
            assert(RUN_WG(147) == XDP_DROP); // wrong length for type 1
            assert(counters.cnt[XDP_REASON_DROP_UDP_WG_INVALID] == winv + 3 && mock_block_updates == wblks);
#ifdef ENABLE_ABUSE_STRIKES
            // 4th invalid probe (4 * 3 = 12 >= 10 balanced threshold) escalates to DROP_ABUSE_STRIKE & bans
            wpay[0] = 5; // invalid type byte
            u64 ab_before = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            assert(RUN_WG(148) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_before + 1 && mock_block_updates == wblks + 1);
#endif
            #undef RUN_WG
            mock_has_sock = 0;
        }
#endif

#ifdef ENABLE_ABUSE_STRIKES
        // 14) Slow-path cumulative abuse strike escalation:
        //     malformed QUIC, orphan TCP, listener SYNs across 3s cooldowns,
        //     mixed scores, passive refunds and shield exemptions.
        {
            u32 ab_src = htonl(0xC63364B0u);
            u32 ab_dst = htonl(0xCB007101u);
            filter = (filter_t){.set = 1, .action = 1, .allow_time = 60};
            mock_has_sock = 1;
            mock_sock.state = BPF_TCP_LISTEN;
            mock_reset_allow_ip();
            mock_reset_abuse();
            mock_time_ns += 10 * NANO_TO_SEC;

            // a) Malformed QUIC UDP 443: 3 drops as QUIC_INVALID, 4th escalates to DROP_ABUSE_STRIKE + ban
#ifdef ENABLE_QUIC_PREFILTER
            _Alignas(8) u8 badq_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + 8] = {0};
            u8 *badq = badq_buf + 2;
            struct ethhdr *bqe = (struct ethhdr *)badq;
            struct iphdr *bqi = (struct iphdr *)(bqe + 1);
            struct udphdr *bqu = (struct udphdr *)(bqi + 1);
            bqe->h_proto = htons(ETH_P_IP);
            bqi->version = 4; bqi->ihl = 5; bqi->ttl = 64; bqi->protocol = IPPROTO_UDP;
            bqi->tot_len = htons(sizeof(*bqi) + sizeof(*bqu) + 8);
            bqi->saddr = ab_src; bqi->daddr = ab_dst;
            bqu->source = htons(54321); bqu->dest = htons(443);
            bqu->len = htons(sizeof(*bqu) + 8);
            size_t badq_len = sizeof(*bqe) + sizeof(*bqi) + sizeof(*bqu) + 8;

            u64 ab_cnt = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            int ab_blks = mock_block_updates;
            int ab_logs = mock_log_submits;
            u64 invalid_before = counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID];
            for (int k = 0; k < 3; k++) assert(run(badq, badq_len) == XDP_DROP);
            assert(mock_log_submits == ab_logs);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt && mock_block_updates == ab_blks);
            assert(run(badq, badq_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt + 1 && mock_block_updates == ab_blks + 1);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == invalid_before + 3);
#ifdef ENABLE_FILTER_LOGGING
            assert(mock_log_submits == ab_logs + 1);
            assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_ABUSE_STRIKE);
            assert(mock_log_event.protocol == IPPROTO_UDP && mock_log_event.ip_pps == 12);
            assert(mock_log_event.src_port == bqu->source && mock_log_event.dst_port == bqu->dest);
#endif
            abuse_state_t *st_quic = lookup(&map_abuse, &ab_src);
            assert(!st_quic || !st_quic->tally);
            // Active outbound shield protects against spoofed Stage 5/6 malformed scoring (drop-only),
            // whereas an inbound-only shield does NOT exempt malformed scoring.
            assert(!bpf_map_update_elem(&map_allow_ip, &ab_src,
                   &(shield_value_t){.outbound_expires = mock_time_ns + NANO_TO_SEC}, BPF_ANY));
            assert(run(badq, badq_len) == XDP_DROP);
            abuse_state_t *st_ob_q = lookup(&map_abuse, &ab_src);
            assert(!st_ob_q || !abuse_points(st_ob_q));
            assert(!bpf_map_update_elem(&map_allow_ip, &ab_src,
                   &(shield_value_t){.inbound = {.expires = mock_time_ns + NANO_TO_SEC, .generation = mock_generation, .admission_id = 7}}, BPF_ANY));
            assert(run(badq, badq_len) == XDP_DROP);
            st_ob_q = lookup(&map_abuse, &ab_src);
            assert(st_ob_q && abuse_points(st_ob_q) == ABUSE_WEIGHT_MALFORMED);
            mock_reset_abuse();
            mock_reset_allow_ip();
#endif

            // b) Orphan TCP RST on listening port 443: 4 drops as DROP_TCP_NO_SOCK, 5th escalates to DROP_ABUSE_STRIKE
#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
            mock_reset_abuse();
            _Alignas(8) u8 ort_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + 32] = {0};
            u8 *ort = ort_buf + 2;
            struct ethhdr *oe = (struct ethhdr *)ort;
            struct iphdr *oi = (struct iphdr *)(oe + 1);
            struct tcphdr *ot = (struct tcphdr *)(oi + 1);
            oe->h_proto = htons(ETH_P_IP);
            oi->version = 4; oi->ihl = 5; oi->ttl = 64; oi->protocol = IPPROTO_TCP;
            oi->tot_len = htons(sizeof(*oi) + 28);
            oi->saddr = ab_src; oi->daddr = ab_dst;
            ot->source = htons(55000); ot->dest = htons(443); ot->doff = 7; ot->rst = 1; ot->window = htons(65535);
            static const u8 ort_syn_opts[8] = {2, 4, 5, 180, 4, 2, 1, 1};
            memcpy((u8 *)(ot + 1), ort_syn_opts, sizeof(ort_syn_opts));
            size_t ort_len = sizeof(*oe) + sizeof(*oi) + 28;

#ifdef ENABLE_QUIC_PREFILTER
            // Mixed UDP/TCP strikes, failed ban, cooldown and retry.
            int before_mix = mock_block_updates;
            int mix_logs = mock_log_submits;
            u64 failures = counters.ban_busy + counters.ban_full + counters.ban_error;
            u64 failed_mix = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE_FAILED];
            assert(run(badq, badq_len) == XDP_DROP);
            assert(run(badq, badq_len) == XDP_DROP);
            assert(run(ort, ort_len) == XDP_DROP && mock_block_updates == before_mix);
            mock_block_failure = 1;
            assert(run(ort, ort_len) == XDP_DROP && mock_block_updates == before_mix + 1);
            mock_block_failure = 0;
            assert(run(ort, ort_len) == XDP_DROP && mock_block_updates == before_mix + 1);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE_FAILED] == failed_mix + 2);
            assert(counters.ban_busy + counters.ban_full + counters.ban_error == failures + 1);
            assert(mock_log_submits == mix_logs);
            mock_time_ns += NANO_TO_SEC / 4;
            assert(run(ort, ort_len) == XDP_DROP && mock_block_updates == before_mix + 2);
#ifdef ENABLE_FILTER_LOGGING
            assert(mock_log_submits == mix_logs + 1);
            assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_ABUSE_STRIKE);
            assert(mock_log_event.protocol == IPPROTO_TCP && mock_log_event.ip_pps == 10);
            assert(mock_log_event.src_port == ot->source && mock_log_event.dst_port == ot->dest);
#endif
            abuse_state_t *st_tcp = lookup(&map_abuse, &ab_src);
            assert(!st_tcp || !st_tcp->tally);
#endif
            u64 ab_cnt2 = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            int ab_blks2 = mock_block_updates;
            for (int k = 0; k < 4; k++) assert(run(ort, ort_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt2 && mock_block_updates == ab_blks2);
            assert(run(ort, ort_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt2 + 1 && mock_block_updates == ab_blks2 + 1);
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
            // Passed orphan ACKs within the RST budget must not accumulate abuse strikes.
            mock_reset_abuse();
            mock_reset_syn_icmp_rl();
            ot->rst = 0; ot->ack = 1;
            for (int k = 0; k < 6; k++) assert(run(ort, ort_len) == XDP_PASS);
            assert(!lookup(&map_abuse, &ab_src));
            ot->ack = 0; ot->rst = 1;
#endif

#ifdef ENABLE_ABUSE_HALF_SYN
            // c) Count one SYN per cooldown until the configured threshold.
            mock_reset_abuse();
            mock_time_ns += 2 * NANO_TO_SEC;
            ot->rst = 0; ot->syn = 1;
            // Closed ports use scan strikes. Listener SYN scoring requires
            // a cacheable ALLOW, even though the SYN itself is never cached.
            for (int i = 0; i < 6; i++)
            {
                mock_time_ns += 2 * NANO_TO_SEC;
                mock_has_sock = i != 0;
                mock_sock.state = i == 1 ? BPF_TCP_ESTABLISHED : BPF_TCP_LISTEN;
                filter.set = i != 2;
                filter.allow_time = i < 3 ? 60 : 0;
                assert(run(ort, ort_len) == XDP_PASS);
                assert(!lookup(&map_abuse, &ab_src));
            }
            filter.allow_time = 60;
            mock_time_ns += 2 * NANO_TO_SEC;
            u64 ab_cnt3 = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            int ab_blks3 = mock_block_updates;
            for (int k = 0; k < 6; k++) assert(run(ort, ort_len) == XDP_PASS);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt3 && mock_block_updates == ab_blks3);
            // Simulate a packet timestamped just before another CPU scored the SYN.
            assert(!abuse_strike_update(&map_abuse, &ab_src, (1U << 16) | ABUSE_WEIGHT_HALF_SYN, mock_time_ns - 1));
            assert(abuse_points(lookup(&map_abuse, &ab_src)) == ABUSE_WEIGHT_HALF_SYN);
            int syn_steps = (ABUSE_STRIKE_THRESHOLD + ABUSE_WEIGHT_HALF_SYN - 1) / ABUSE_WEIGHT_HALF_SYN;
            for (int k = 1; k < syn_steps - 1; k++)
            {
                mock_time_ns += 3ULL * NANO_TO_SEC + 1000;
                assert(run(ort, ort_len) == XDP_PASS);
            }
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt3 && mock_block_updates == ab_blks3);
            mock_time_ns += 3ULL * NANO_TO_SEC + 1000;
            assert(run(ort, ort_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt3 + 1 && mock_block_updates == ab_blks3 + 1);
            // Degraded mode: if sock_ops failed to attach (map_sockops_active == 0),
            // half-SYN scoring must be skipped completely so add-only bans cannot occur.
            mock_reset_abuse();
            mock_sockops_active = 0;
            mock_time_ns += 4ULL * NANO_TO_SEC;
            assert(run(ort, ort_len) == XDP_PASS);
            assert(!lookup(&map_abuse, &ab_src));
            mock_sockops_active = 1;
            // e) sock_ops BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB refunds up to two pending strikes
            //    atomically (covering SYN retransmissions, Chrome idle preconnects, and dual-stack
            //    ::ffff:a.b.c.d sockets) without laundering malformed/orphan scores.
            mock_reset_abuse();
            mock_reset_allow_ip();
            u64 ab_cnt_probe = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            int ab_blks_probe = mock_block_updates;
            // Stack 3 unrefunded SYNs across distinct 3s cooldown windows (e.g. SYN retransmissions).
            for (int k = 0; k < 3; k++)
            {
                mock_time_ns += 3ULL * NANO_TO_SEC + 1000;
                ot->source = htons((u16)(41000 + k));
                mock_sock.state = BPF_TCP_LISTEN;
                ot->syn = 1; ot->ack = 0; ot->fin = 0; ot->rst = 0;
                assert(run(ort, ort_len) == XDP_PASS);
            }
            abuse_state_t *st_so = lookup(&map_abuse, &ab_src);
            assert(st_so && abuse_points(st_so) == 3 * ABUSE_WEIGHT_HALF_SYN &&
                   abuse_pending_syn(st_so) == 3 * ABUSE_WEIGHT_HALF_SYN);
            // Non-passive op (outbound ACTIVE_ESTABLISHED) must not refund half-SYN points,
            // and when ENABLE_OUTBOUND_ALLOW_IP_SHIELD is on it warms the outbound IP shield
            // while requesting close notification for tuple cleanup.
            struct bpf_sock_ops skops = {0};
            skops.op = BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB;
            skops.family = 2; // AF_INET
            skops.remote_ip4 = ab_src;
            assert(xdpfw_sockops(&skops) == 1);
            assert(abuse_points(st_so) == 3 * ABUSE_WEIGHT_HALF_SYN);
#ifdef ENABLE_OUTBOUND_BYPASS
            assert(skops.bpf_sock_ops_cb_flags & BPF_SOCK_OPS_STATE_CB_FLAG);
            skops.op = BPF_SOCK_OPS_STATE_CB;
            skops.args[1] = BPF_TCP_CLOSE;
            assert(xdpfw_sockops(&skops) == 1 && !mock_tcp_owner);
            assert(abuse_points(st_so) == 3 * ABUSE_WEIGHT_HALF_SYN);
#endif
#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
            shield_value_t *warmed = lookup(&map_allow_ip, &ab_src);
            assert(warmed && warmed->outbound_expires == mock_time_ns + (u64)OUTBOUND_BYPASS_ALLOW_IP_TIME * NANO_TO_SEC);
            mock_reset_allow_ip();
#endif
            // A single passive handshake refunds at most ABUSE_WEIGHT_HALF_SYN (2 of 6 points),
            // preventing a single handshake from laundering multiple half-open probes.
            skops.op = BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB;
            assert(xdpfw_sockops(&skops) == 1);
            assert(abuse_points(st_so) == 2 * ABUSE_WEIGHT_HALF_SYN &&
                   abuse_pending_syn(st_so) == 2 * ABUSE_WEIGHT_HALF_SYN &&
                   st_so->last_syn_ts == mock_time_ns);
            // Two more handshakes via dual-stack AF_INET6 (::ffff:a.b.c.d) clear the remaining 4 points.
            struct bpf_sock_ops skops_mapped = {0};
            skops_mapped.op = BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB;
            skops_mapped.family = 10; // AF_INET6
            skops_mapped.remote_ip6[2] = htonl(0x0000FFFFU);
            skops_mapped.remote_ip6[3] = ab_src;
            assert(xdpfw_sockops(&skops_mapped) == 1);
            assert(abuse_points(st_so) == ABUSE_WEIGHT_HALF_SYN);
            assert(xdpfw_sockops(&skops_mapped) == 1);
            assert(st_so->tally == 0 && st_so->last_syn_ts == mock_time_ns);
            // Cooldown preserved: SYN within 3s after refund does not score.
            mock_time_ns += 2ULL * NANO_TO_SEC;
            ot->source = htons(41099);
            assert(run(ort, ort_len) == XDP_PASS);
            assert(st_so->tally == 0);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt_probe &&
                   mock_block_updates == ab_blks_probe);
            // Loopback addresses (127.0.0.1, ::ffff:127.0.0.1, ::1) exit early cleanly.
            struct bpf_sock_ops skops_lo = {0};
            skops_lo.op = BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB;
            skops_lo.family = 2;
            skops_lo.remote_ip4 = htonl(0x7F000001U);
            assert(xdpfw_sockops(&skops_lo) == 1);
            skops_mapped.remote_ip6[3] = htonl(0x7F000001U);
            assert(xdpfw_sockops(&skops_mapped) == 1);
            // f) Mixed malformed (+3) + SYN (+2) = 5; repeated PASSIVE_ESTABLISHED callbacks
            //    refund only the pending half-SYN (+2 -> 3) and never launder malformed points.
            mock_reset_abuse();
            mock_time_ns += 4ULL * NANO_TO_SEC;
            assert(!abuse_strike_update(&map_abuse, &ab_src, ABUSE_WEIGHT_MALFORMED, mock_time_ns));
            mock_sock.state = BPF_TCP_LISTEN;
            ot->syn = 1; ot->ack = 0; ot->fin = 0; ot->rst = 0;
            assert(run(ort, ort_len) == XDP_PASS);
            abuse_state_t *st_mix = lookup(&map_abuse, &ab_src);
            assert(st_mix && abuse_points(st_mix) == ABUSE_WEIGHT_MALFORMED + ABUSE_WEIGHT_HALF_SYN &&
                   abuse_pending_syn(st_mix) == ABUSE_WEIGHT_HALF_SYN);
            // A policy switch between SYN and handshake completion must not
            // strand the score or issue a grant under the new policy.
            mock_generation++;
            u64 window_end = st_mix->expire;
            assert(xdpfw_sockops(&skops) == 1);
            assert(xdpfw_sockops(&skops) == 1);
            assert(xdpfw_sockops(&skops) == 1);
            assert(abuse_points(st_mix) == ABUSE_WEIGHT_MALFORMED && abuse_pending_syn(st_mix) == 0);
            assert(st_mix->expire == window_end && st_mix->last_syn_ts == mock_time_ns);
            assert(!mock_allow[0].used && !mock_allow_ip[0].used);
            // An unblock can remove the score before a late callback arrives.
            mock_reset_abuse();
            assert(xdpfw_sockops(&skops) == 1 && !lookup(&map_abuse, &ab_src));
#ifdef ENABLE_IPV6
            // g) Native IPv6 PASSIVE_ESTABLISHED_CB refunds map_abuse6.
            u32 ab6_words[4] = {htonl(0x20010db8U), 0, 0, htonl(0x00000099U)};
            u128 ab6_src = 0;
            memcpy(&ab6_src, ab6_words, sizeof(ab6_src));
            ipv6_track_key_t ab6_tkey = ipv6_track_key(&ab6_src);
            assert(!abuse_strike_update(&map_abuse6, &ab6_src, (1U << 16) | ABUSE_WEIGHT_HALF_SYN, mock_time_ns));
            abuse_state_t *st6 = lookup(&map_abuse6, &ab6_tkey);
            assert(st6 && abuse_points(st6) == ABUSE_WEIGHT_HALF_SYN &&
                   abuse_pending_syn(st6) == ABUSE_WEIGHT_HALF_SYN);
            struct bpf_sock_ops skops6 = {0};
            skops6.op = BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB;
            skops6.family = 10; // AF_INET6
            memcpy(skops6.remote_ip6, ab6_words, sizeof(ab6_words));
            assert(xdpfw_sockops(&skops6) == 1);
            assert(st6->tally == 0);
#endif
#ifdef ENABLE_ABUSE_EMPTY_CONN
            // h) Empty 0-byte TCP_CLOSE detection in sock_ops:
            //    - PASSIVE_ESTABLISHED_CB enables BPF_SOCK_OPS_STATE_CB_FLAG.
            //    - Non-CLOSE state transitions are ignored.
            //    - Empty or short exchanges add pending_empty points even with an outbound shield.
            //    - Real exchanges refund up to ABUSE_WEIGHT_EMPTY_CONN pending points.
            //    - At threshold, revoke inbound trust and UDP admission. A subsequent
            //      eligible XDP packet can install the ban.
            mock_reset_abuse();
            mock_reset_allow_ip();
            struct bpf_sock_ops sk_emp = {0};
            sk_emp.sk = &mock_sock;
            sk_emp.op = BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB;
            sk_emp.family = 2;
            sk_emp.remote_ip4 = ab_src;
            assert(xdpfw_sockops(&sk_emp) == 1);
            assert((sk_emp.bpf_sock_ops_cb_flags & BPF_SOCK_OPS_STATE_CB_FLAG) != 0);

            sk_emp.op = BPF_SOCK_OPS_STATE_CB;
            sk_emp.args[0] = BPF_TCP_ESTABLISHED;
            sk_emp.args[1] = BPF_TCP_CLOSE;
            mock_passive = NULL; // A restart loses the passive marker, not the socket's callback flag.
            assert(xdpfw_sockops(&sk_emp) == 1 && !lookup(&map_abuse, &ab_src));
            mock_passive = sk_emp.sk;
            sk_emp.args[1] = BPF_TCP_CLOSE_WAIT;
            sk_emp.bytes_received = 0;
            assert(xdpfw_sockops(&sk_emp) == 1 && !lookup(&map_abuse, &ab_src));

            // Mixed malformed (+3) + 2 empty/reject closes (+4) = 7; real exchange refunds only empty (+4 -> 3).
            // Parallel empty closes within the 2s cooldown coalesce into a single strike (browser preconnect safety).
            assert(!abuse_strike_update(&map_abuse, &ab_src, ABUSE_WEIGHT_MALFORMED, mock_time_ns));
            sk_emp.args[1] = BPF_TCP_CLOSE;
            sk_emp.bytes_received = 0;
            sk_emp.bytes_acked = 0;
            assert(xdpfw_sockops(&sk_emp) == 1);
            // Burst within 2s cooldown must not add another strike.
            assert(xdpfw_sockops(&sk_emp) == 1);
            assert(xdpfw_sockops(&sk_emp) == 1);
            abuse_state_t *st_emp = lookup(&map_abuse, &ab_src);
            assert(st_emp && abuse_points(st_emp) == ABUSE_WEIGHT_MALFORMED + ABUSE_WEIGHT_EMPTY_CONN);
            mock_time_ns += 2ULL * NANO_TO_SEC + 1000;
#if ABUSE_EMPTY_CONN_MAX_ACKED > 0
            // Simulate Nginx ssl_reject_handshake (ClientHello received, 7-byte TLS Alert acked)
            // and HTTP 444 (request received, 0 bytes acked).
            sk_emp.bytes_received = 256;
            sk_emp.bytes_acked = 7;
            assert(xdpfw_sockops(&sk_emp) == 1);
#else
            assert(xdpfw_sockops(&sk_emp) == 1);
#endif
            assert(st_emp && abuse_points(st_emp) == ABUSE_WEIGHT_MALFORMED + 2 * ABUSE_WEIGHT_EMPTY_CONN &&
                   (u16)(st_emp->tally >> 32) == 2 * ABUSE_WEIGHT_EMPTY_CONN);
            sk_emp.bytes_received = 128;
            sk_emp.bytes_acked = 256;
            assert(xdpfw_sockops(&sk_emp) == 1);
            assert(abuse_points(st_emp) == ABUSE_WEIGHT_MALFORMED + ABUSE_WEIGHT_EMPTY_CONN &&
                   (u16)(st_emp->tally >> 32) == ABUSE_WEIGHT_EMPTY_CONN);
            assert(xdpfw_sockops(&sk_emp) == 1);
            assert(abuse_points(st_emp) == ABUSE_WEIGHT_MALFORMED && (u16)(st_emp->tally >> 32) == 0);
            sk_emp.bytes_acked = 0;

            // Outbound-shielded peer is NOT exempt from passive inbound empty-close scoring.
            mock_reset_abuse();
            mock_reset_allow_ip();
            shield_value_t ob_sh = {.outbound_expires = mock_time_ns + 60ULL * NANO_TO_SEC};
            assert(update(&map_allow_ip, &ab_src, &ob_sh, BPF_ANY) == 0);
            sk_emp.bytes_received = 0;
            assert(xdpfw_sockops(&sk_emp) == 1);
            abuse_state_t *st_ob_emp = lookup(&map_abuse, &ab_src);
            assert(st_ob_emp && abuse_points(st_ob_emp) == ABUSE_WEIGHT_EMPTY_CONN);

            // Pure empty-conn scanner (even with inbound shield & cached UDP admission) hits threshold
            // -> revokes inbound shield and UDP udp_id -> next ACK bans immediately.
            mock_reset_abuse();
            mock_reset_allow_ip();
            shield_value_t ib_sh = {.inbound = {.expires = mock_time_ns + 60ULL * NANO_TO_SEC, .generation = mock_generation, .admission_id = 42}};
            assert(update(&map_allow_ip, &ab_src, &ib_sh, BPF_ANY) == 0);
#ifdef ENABLE_ALLOW_CACHE
            udp_admission_t udp_adm = {.udp_id = 77};
            assert(update(&map_udp_id, &ab_src, &udp_adm, BPF_ANY) == 0);
#endif
            for (int k = 0; k < 5; k++)
            {
                mock_time_ns += 2ULL * NANO_TO_SEC + 1000;
                assert(xdpfw_sockops(&sk_emp) == 1);
            }
            // An extra empty close arriving after threshold must NOT arm retry_left_ms
            // before XDP drains the pending ban.
            assert(xdpfw_sockops(&sk_emp) == 1);
            abuse_state_t *st_reentry = lookup(&map_abuse, &ab_src);
            assert(st_reentry && st_reentry->retry_left_ms == 0);
            assert((st_reentry->tally >> 48) == BAN_IGNORE_SHIELD);
            shield_value_t *sh_after = lookup(&map_allow_ip, &ab_src);
            assert(sh_after && sh_after->inbound.expires == 0);
#ifdef ENABLE_ALLOW_CACHE
            udp_admission_t *udp_after = lookup(&map_udp_id, &ab_src);
            assert(udp_after && udp_after->udp_id == 0);
#endif
            // Concurrent ESTABLISHED ACK must NOT re-mint the inbound shield; it lands the ban immediately.
#ifdef ENABLE_OUTBOUND_BYPASS
            mock_set_service_port(1, 0, 443);
            mock_set_service_port(1, 1, 443);
#endif
            u64 emp_ban_before = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            int emp_blk_before = mock_block_updates;
            mock_sock.state = BPF_TCP_ESTABLISHED;
            ot->syn = 0; ot->ack = 1; ot->fin = 0; ot->rst = 0;
            assert(run(ort, ort_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == emp_ban_before + 1);
            assert(mock_block_updates == emp_blk_before + 1);
            assert(sh_after->inbound.expires == 0);
            mock_reset_abuse();

            // Dynamic abuse_profile = "strict" (threshold=6, window=120s, block=3600s) + allow_time == 0:
            // 3 empty closes spaced past the 2s cooldown trigger ban on the next SYN even when eligible_allow_ttl == 0.
            mock_abuse_cfg = (abuse_cfg_t){.threshold = 6, .window_sec = 120, .block_time = 3600};
            mock_reset_allow_ip();
            assert(update(&map_allow_ip, &ab_src, &ib_sh, BPF_ANY) == 0);
            for (int k = 0; k < 3; k++)
            {
                mock_time_ns += 2ULL * NANO_TO_SEC + 1000;
                assert(xdpfw_sockops(&sk_emp) == 1);
            }
            sh_after = lookup(&map_allow_ip, &ab_src);
            assert(sh_after && sh_after->inbound.expires == 0);
            u16 saved_allow_time = filter.allow_time;
            filter.allow_time = 0;
            emp_ban_before = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            emp_blk_before = mock_block_updates;
            mock_sock.state = BPF_TCP_LISTEN;
            ot->syn = 1; ot->ack = 0; ot->fin = 0; ot->rst = 0;
            assert(run(ort, ort_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == emp_ban_before + 1);
            assert(mock_block_updates == emp_blk_before + 1);
            filter.allow_time = saved_allow_time;
            mock_abuse_cfg = (abuse_cfg_t){0};
            mock_reset_abuse();

            // Explicit src_ip allowlist clears any sock_ops empty-conn score upon entering Stage 7,
            // preventing stale threshold entries from repeatedly revoking shields or banning in Stage 5/6.
            mock_time_ns += 3601ULL * NANO_TO_SEC;
            mock_reset_allow_ip();
            for (int k = 0; k < 5; k++)
            {
                mock_time_ns += 2ULL * NANO_TO_SEC + 1000;
                assert(xdpfw_sockops(&sk_emp) == 1);
            }
            assert(lookup(&map_abuse, &ab_src) != NULL);
            filter.ip.do_src_ip = 1;
            filter.ip.src_ip = ab_src;
            filter.ip.src_cidr = 32;
            emp_ban_before = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            emp_blk_before = mock_block_updates;
            mock_sock.state = BPF_TCP_LISTEN;
            ot->syn = 1; ot->ack = 0; ot->fin = 0; ot->rst = 0;
            assert(run(ort, ort_len) == XDP_PASS);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == emp_ban_before);
            assert(mock_block_updates == emp_blk_before);
            st_emp = lookup(&map_abuse, &ab_src);
            assert(st_emp && (st_emp->tally & 0xffffffffffffULL) == 0);

            // The same IP can have other traffic outside this allow rule.
            assert(!abuse_strike_update(&map_abuse, &ab_src, ABUSE_WEIGHT_MALFORMED, mock_time_ns));
            assert(!abuse_strike_update(&map_abuse, &ab_src, (1U << 16) | ABUSE_WEIGHT_HALF_SYN, mock_time_ns));
            mock_time_ns += 3ULL * NANO_TO_SEC;
            assert(xdpfw_sockops(&sk_emp) == 1 && (u16)(st_emp->tally >> 32) == ABUSE_WEIGHT_EMPTY_CONN);
            assert(run(ort, ort_len) == XDP_PASS);
            st_emp = lookup(&map_abuse, &ab_src);
            assert(st_emp && abuse_points(st_emp) == ABUSE_WEIGHT_MALFORMED + ABUSE_WEIGHT_HALF_SYN);
            assert(abuse_pending_syn(st_emp) == ABUSE_WEIGHT_HALF_SYN && !(u16)(st_emp->tally >> 32));
            abuse_refund_syn_impl(&map_abuse, &ab_src);
            assert(abuse_points(st_emp) == ABUSE_WEIGHT_MALFORMED);
            // Refunds preserve the flags. The next positive event replaces them.
            assert((st_emp->tally >> 48) == BAN_IGNORE_SHIELD);
            assert(!abuse_score4(ab_src, ABUSE_IGNORE_INBOUND | 1, mock_time_ns));
            assert((st_emp->tally >> 48) == BAN_IGNORE_INBOUND);
            filter.ip.do_src_ip = 0;
            filter.ip.src_ip = 0;
            filter.ip.src_cidr = 0;
            mock_reset_abuse();
#endif
#elif defined(ENABLE_ALLOW_CACHE)
            // Weight zero leaves orphan/malformed scoring active without a callback.
            mock_reset_abuse();
            mock_reset_allow_ip();
            mock_sock.state = BPF_TCP_LISTEN;
            ot->rst = 0; ot->syn = 1;
            assert(run(ort, ort_len) == XDP_PASS && !lookup(&map_abuse, &ab_src));
#endif
            ot->source = htons(40000);
            mock_sock.state = BPF_TCP_LISTEN;
            ot->syn = 1; ot->ack = 0; ot->fin = 0; ot->rst = 0;
#ifdef ENABLE_TCP_JUNK_FILTER
            // d) Mixed optionless pure SYN (doff=5) + non-TFO SYN+Data share the +3 malformed score:
            //    2x optionless SYN (+6) + 1x SYN+Data (+3) = 9 (drop-only), 2nd SYN+Data (+3 = 12) bans.
            mock_reset_abuse();
            mock_time_ns += 2 * NANO_TO_SEC;
            ot->rst = 0; ot->syn = 1; ot->doff = 5;
            oi->tot_len = htons(sizeof(*oi) + 20);
            size_t optless_len = sizeof(*oe) + sizeof(*oi) + 20;
            u64 ab_cnt4 = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            int ab_blks4 = mock_block_updates;
            assert(run(ort, optless_len) == XDP_DROP);
            assert(run(ort, optless_len) == XDP_DROP);
            // Switch to doff=7 (valid MSS+SACK_PERM options) + 4B payload without TFO cookie.
            ot->doff = 7;
            oi->tot_len = htons(sizeof(*oi) + 32);
            size_t syndata_len = sizeof(*oe) + sizeof(*oi) + 32;
            assert(run(ort, syndata_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt4 && mock_block_updates == ab_blks4);
            assert(run(ort, syndata_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt4 + 1 && mock_block_updates == ab_blks4 + 1);
#endif
#endif
            mock_reset_abuse();
            mock_has_sock = 0;
        }
#endif

#ifdef ENABLE_ABUSE_STRIKES
        // 15) Trusted source (map_trusted_ip) must never score in abuse_score4 / sock_ops empty_conn
        //     or port_scan_strike4, and stale saturated entries must not trap it in a 250ms drop loop.
        {
            u32 tr_src = htonl(0xC63364C1u);
            u32 tr_dst = htonl(0xCB007101u);
            lpm_trie_key_t tk = {.prefix_len = 32, .data = tr_src};
            mock_reset_trusted_ips();
            mock_trusted_ip[0] = (typeof(mock_trusted_ip[0])){.used = 1, .key = tk, .val = 1};
            mock_reset_allow_ip();
            mock_reset_abuse();
            mock_time_ns += 10ULL * NANO_TO_SEC;

            // a) Trusted source hitting malformed QUIC drops without scoring or banning.
#ifdef ENABLE_QUIC_PREFILTER
            _Alignas(8) u8 tq_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + 8] = {0};
            u8 *tq = tq_buf + 2;
            struct ethhdr *tqe = (struct ethhdr *)tq;
            struct iphdr *tqi = (struct iphdr *)(tqe + 1);
            struct udphdr *tqu = (struct udphdr *)(tqi + 1);
            tqe->h_proto = htons(ETH_P_IP);
            tqi->version = 4; tqi->ihl = 5; tqi->ttl = 64; tqi->protocol = IPPROTO_UDP;
            tqi->tot_len = htons(sizeof(*tqi) + sizeof(*tqu) + 8);
            tqi->saddr = tr_src; tqi->daddr = tr_dst;
            tqu->source = htons(54321); tqu->dest = htons(443);
            tqu->len = htons(sizeof(*tqu) + 8);
            size_t tq_len = sizeof(*tqe) + sizeof(*tqi) + sizeof(*tqu) + 8;

            u64 ab_fail_before = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE_FAILED];
            int blk_before = mock_block_updates;
            for (int k = 0; k < 6; k++) assert(run(tq, tq_len) == XDP_DROP);
            assert(!lookup(&map_abuse, &tr_src));
            assert(mock_block_updates == blk_before);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE_FAILED] == ab_fail_before);
#endif

            // b) sock_ops empty closes from trusted source never score or revoke inbound shield.
#ifdef ENABLE_ABUSE_EMPTY_CONN
            assert(!bpf_map_update_elem(&map_allow_ip, &tr_src,
                   &(shield_value_t){.inbound = {.expires = mock_time_ns + 60ULL * NANO_TO_SEC, .generation = 1}}, BPF_ANY));
            struct bpf_sock_ops sk_tr = {
                .op = BPF_SOCK_OPS_STATE_CB,
                .family = 2,
                .sk = &mock_sock,
                .remote_ip4 = tr_src,
                .args = { BPF_TCP_ESTABLISHED, BPF_TCP_CLOSE },
                .bytes_received = 0,
                .bytes_acked = 0,
                .is_fullsock = 1,
            };
            sk_tr.op = BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB;
            assert(xdpfw_sockops(&sk_tr) == 1);
            sk_tr.op = BPF_SOCK_OPS_STATE_CB;
            for (int k = 0; k < 6; k++)
            {
                mock_time_ns += 2ULL * NANO_TO_SEC + 1000;
                assert(xdpfw_sockops(&sk_tr) == 1);
            }
            assert(!lookup(&map_abuse, &tr_src));
            shield_value_t *tr_sh = lookup(&map_allow_ip, &tr_src);
            assert(tr_sh && tr_sh->inbound.expires > mock_time_ns);
#endif

            // c) Trusted source probing 4 closed ports never triggers PORT_SCAN or 250ms retry loop.
#ifdef ENABLE_PORT_SCAN_STRIKES
            _Alignas(8) u8 ts_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr) + 8] = {0};
            u8 *ts = ts_buf + 2;
            struct ethhdr *tse = (struct ethhdr *)ts;
            struct iphdr *tsi = (struct iphdr *)(tse + 1);
            struct tcphdr *tst = (struct tcphdr *)(tsi + 1);
            tse->h_proto = htons(ETH_P_IP);
            tsi->version = 4; tsi->ihl = 5; tsi->ttl = 64; tsi->protocol = IPPROTO_TCP;
            tsi->tot_len = htons(sizeof(*tsi) + 28);
            tsi->saddr = tr_src; tsi->daddr = tr_dst;
            tst->source = htons(55001); tst->doff = 7; tst->syn = 1; tst->window = htons(65535);
            static const u8 tr_syn_opts[8] = {2, 4, 5, 180, 4, 2, 1, 1};
            memcpy((u8 *)(tst + 1), tr_syn_opts, sizeof(tr_syn_opts));
            size_t ts_len = sizeof(*tse) + sizeof(*tsi) + 28;

            filter = (filter_t){.set = 1, .action = 0, .block_time = 0};
            mock_has_sock = 0;
            u64 ps_before = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
            u64 psf_before = counters.cnt[XDP_REASON_DROP_PORT_SCAN_FAILED];
            int ps_blk_before = mock_block_updates;
            for (u16 p = 9001; p <= 9005; p++)
            {
                tst->dest = htons(p);
                assert(run(ts, ts_len) == XDP_DROP);
            }
            assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == ps_before);
            assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN_FAILED] == psf_before);
            assert(mock_block_updates == ps_blk_before);
#endif

            // d) RULE_IS_EXPLICIT_SRC_ALLOW requires !has_rl.
            rule_ctx_t rc_check = {.matched = 1, .action = 1, .has_src_ip = 1, .has_rl = 0};
            assert(RULE_IS_EXPLICIT_SRC_ALLOW(&rc_check));
            rc_check.has_rl = 1;
            assert(!RULE_IS_EXPLICIT_SRC_ALLOW(&rc_check));

            // e) Generic dynamic DROP (block_time > 0, no src_ip) drops trusted source without banning,
            //    while an explicit src_ip DROP still bans as configured.
#ifdef ENABLE_PORT_SCAN_STRIKES
            filter = (filter_t){.set = 1, .action = 0, .block_time = 60};
            tst->dest = htons(443);
            int fd_blk_before = mock_block_updates;
            assert(run(ts, ts_len) == XDP_DROP);
            assert(mock_block_updates == fd_blk_before);
            filter.ip.do_src_ip = 1;
            filter.ip.src_ip = tr_src;
            filter.ip.src_cidr = 32;
            assert(run(ts, ts_len) == XDP_DROP);
            assert(mock_block_updates == fd_blk_before + 1);
#endif

            mock_reset_trusted_ips();
            mock_reset_abuse();
            mock_reset_allow_ip();
            mock_has_sock = 0;
        }
#endif

        filter = (filter_t){0};
    }

#ifdef ENABLE_ABUSE_STRIKES
    // Escalating automatic ban duration with lazy step-wise decay (balanced: 30m -> 2h -> 8h -> 32h -> 3d, -1 lvl / 24h quiet).
    {
        abuse_cfg_t saved_acfg = mock_abuse_cfg;
        mock_abuse_cfg = (abuse_cfg_t){
            .threshold = 10, .window_sec = 60, .block_time = 1800,
            .escalate_cfg = ABUSE_ESCALATE_PACK(4, 2, 24, 72),
        };
        mock_reset_abuse();
        mock_reset_allow_ip();
        mock_reset_trusted_ips();
        u32 esc_src = htonl(0xCB007155U); // 203.0.113.85
        u32 esc_dst = htonl(0xC6336401U);
        u64 addrs = (u64)esc_src | ((u64)esc_dst << 32);
        u64 pkt_meta = PACK_BAN_PACKET(44444, 22, IPPROTO_TCP, 60, BAN_IGNORE_SHIELD);
        u64 reason_base = pack_ban_reason4(XDP_REASON_DROP_PORT_SCAN, 1800);
        // A failed ban keeps its original shield policy, including mode 0.
        for (int mode = 0; mode <= 1; mode++)
        {
            struct iphdr ip = {.saddr = esc_src, .daddr = esc_dst, .tot_len = htons(40)};
            int writes = mock_block_updates;
            mock_block_failure = 1;
            assert(abuse_drop(NULL, &ip, NULL, NULL, NULL, mock_time_ns, IPPROTO_TCP,
                              44444, 22, 10, !mode, mode));
            mock_block_failure = 0;
            assert(mock_block_updates == writes + 1);
            abuse_state_t *st = lookup(&map_abuse, &esc_src);
            assert(st && abuse_points(st) == 10);
            u32 mark = st->retry_left_ms;
            shield_value_t grant = {0};
            u64 until = mock_time_ns + NANO_TO_SEC;
            if (mode) grant.outbound_expires = until;
            else grant.inbound = (allow_value_t){.expires = until, .generation = mock_generation, .admission_id = 1};
            assert(!update(&map_allow_ip, &esc_src, &grant, BPF_ANY));
            assert(!abuse_score4(esc_src, ABUSE_IGNORE_SHIELD, mock_time_ns + 1));
            assert(!abuse_score4(esc_src, ABUSE_IGNORE_SHIELD, until - 1));
            assert(!abuse_score4(esc_src, ABUSE_IGNORE_INBOUND | 3, until - 1));
            assert(st->retry_left_ms == mark);
            int retry = abuse_score4(esc_src, ABUSE_IGNORE_SHIELD, until);
            assert(retry == (int)(ABUSE_RETRY | ((mode ? BAN_IGNORE_INBOUND : 0) << 16) | 10));
            // A shield renewed between scoring and the final write must still win.
            if (mode) grant.outbound_expires += NANO_TO_SEC;
            else grant.inbound.expires += NANO_TO_SEC;
            assert(!update(&map_allow_ip, &esc_src, &grant, BPF_ANY));
            assert(!abuse_ban4(addrs, until, pkt_meta, retry));
            assert(mock_block_updates == writes + 1);
            assert(abuse_ban4(addrs, until + NANO_TO_SEC, pkt_meta, retry) == 1);
            assert(mock_block_updates == writes + 2);
            mock_reset_abuse();
            mock_reset_allow_ip();
        }

        const u64 expected_secs[5] = {1800, 7200, 28800, 115200, 259200};

        // A fractional millisecond rounds the backoff up, never down.
        u64 start = 10000ULL * NANO_TO_SEC;
        u64 trigger = start + 500000ULL;
        assert(!abuse_strike_update(&map_abuse, &esc_src, 3, start));
        assert(abuse_strike_update(&map_abuse, &esc_src, 7, trigger) == 10);
        assert(abuse_strike_update(&map_abuse, &esc_src, 1, trigger + 250499999ULL) == -1);
        assert(abuse_strike_update(&map_abuse, &esc_src, 1, trigger + 250500000ULL) == (ABUSE_RETRY | 10));
        mock_reset_abuse();

        // Zero-weight drains never create or extend a window. Only a new
        // sub-threshold strike in the second half moves the deadline.
        assert(!abuse_strike_update(&map_abuse, &esc_src, 0, start));
        assert(!lookup(&map_abuse, &esc_src));
        assert(!abuse_strike_update(&map_abuse, &esc_src, 1, start));
        abuse_state_t *window = lookup(&map_abuse, &esc_src);
        u64 end = start + 60 * NANO_TO_SEC;
        assert(window && window->expire == end);
        assert(!abuse_strike_update(&map_abuse, &esc_src, 1, start + 30 * NANO_TO_SEC));
        assert(window->expire == end);
        assert(!abuse_strike_update(&map_abuse, &esc_src, 0, end - 1));
        assert(window->expire == end);
        assert(!abuse_strike_update(&map_abuse, &esc_src, 1, end));
        assert(window->expire == end + 30 * NANO_TO_SEC);
        assert(abuse_strike_update(&map_abuse, &esc_src, 7, end + 1) == 10);
        assert(window->expire == end + 30 * NANO_TO_SEC);
        assert(!abuse_strike_update(&map_abuse, &esc_src, 0, window->expire + 1));
        assert(window->expire == end + 30 * NANO_TO_SEC && (u16)window->tally == 10);
        mock_reset_abuse();

        // Largest supported window, first strike already at threshold.
        mock_abuse_cfg.window_sec = 4294967;
        assert(abuse_strike_update(&map_abuse, &esc_src, 10, start) == 10);
        assert(abuse_strike_update(&map_abuse, &esc_src, 1, start + 249999999ULL) == -1);
        assert(abuse_strike_update(&map_abuse, &esc_src, 1, start + 250000000ULL) == (ABUSE_RETRY | 10));
        mock_abuse_cfg.window_sec = 60;
        mock_reset_abuse();

        mock_time_ns = start;
        blocked = 1;
        for (int step = 0; step < 5; step++)
        {
            expires = 1;
            // Alternate triggers to exercise the shared history through abuse_ban_finish().
            if (step & 1)
            {
                assert(abuse_strike_update(&map_abuse, &esc_src, 10, mock_time_ns) == 10);
                assert(abuse_ban4(addrs, mock_time_ns, pkt_meta, 10) == 1);
                abuse_state_t *st = lookup(&map_abuse, &esc_src);
                assert(st && !st->expire && !st->tally);
            }
            else assert(block_src4_with_log(addrs, mock_time_ns, pkt_meta, 0, reason_base) == BLOCK_APPLIED);
            assert(expires == mock_time_ns + expected_secs[step] * NANO_TO_SEC);
#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
            assert(mock_log_event.rule_time == expected_secs[step]);
#endif
            // Advance just past ban expiry (0 quiet decay steps).
            mock_time_ns = expires + 60ULL * NANO_TO_SEC;
        }

        // Window-expired abuse_strike_update must preserve ban escalation history.
        abuse_state_t *st_before = lookup(&map_abuse, &esc_src);
        assert(st_before && (st_before->ban_hist & 15U) == 4);
        u32 saved_hist = st_before->ban_hist;
        assert(abuse_strike_update(&map_abuse, &esc_src, 3U, mock_time_ns) == 0);
        abuse_state_t *st_after = lookup(&map_abuse, &esc_src);
        assert(st_after && st_after->ban_hist == saved_hist);

        // Near the old half-window, at wrap, and after repeated wraps.
        const u64 ages[] = {0, 143, 144, 288, 432, 575, 576, 2047, 2048, 4095, 4096, 4097, 8192, 90000};
        for (int i = 0; i < (int)(sizeof(ages) / sizeof(ages[0])); ++i)
        {
            u64 elapsed = ages[i];
            u64 at = expires + elapsed * ABUSE_BAN_TICK_NS;
            u64 expected = expected_secs[elapsed >= 576 ? 0 : 4 - elapsed / 144];
            assert((u32)ban_escalate_compute(&map_abuse, &esc_src, at, 1800) == expected);
        }
        assert((u32)ban_escalate_compute(&map_abuse, &esc_src, expires - ABUSE_BAN_TICK_NS, 1800) == 259200);
        assert((u32)ban_escalate_compute(&map_abuse, &esc_src, ~0ULL, 1800) == 1800);

        // 24h quiet after expiry decays level by 1 (4 -> 3 => 32h = 115200s).
        mock_time_ns = expires + 24ULL * 3600ULL * NANO_TO_SEC + 600ULL * NANO_TO_SEC;
        expires = 1;
        assert(block_src4_with_log(addrs, mock_time_ns, pkt_meta, 0, reason_base) == BLOCK_APPLIED);
        assert(expires == mock_time_ns + 115200ULL * NANO_TO_SEC);

        // 96h+ quiet after expiry decays level all the way back to 0 (30m = 1800s).
        mock_time_ns = expires + 100ULL * 3600ULL * NANO_TO_SEC;
        expires = 1;
        assert(block_src4_with_log(addrs, mock_time_ns, pkt_meta, 0, reason_base) == BLOCK_APPLIED);
        assert(expires == mock_time_ns + 1800ULL * NANO_TO_SEC);

        // Clearing map_abuse (as manual unblock xdpfw-del -m 2 does) resets level to 0 immediately.
        mock_reset_abuse();
        mock_time_ns = expires + 60ULL * NANO_TO_SEC;
        expires = 1;
        assert(block_src4_with_log(addrs, mock_time_ns, pkt_meta, 0, reason_base) == BLOCK_APPLIED);
        assert(expires == mock_time_ns + 1800ULL * NANO_TO_SEC);

        // A zero profile cap still respects the 24-bit block time limit.
        mock_abuse_cfg.escalate_cfg = ABUSE_ESCALATE_PACK(4, 15, 24, 0);
        assert((u32)ban_escalate_compute(&map_abuse, &esc_src, expires, 1800) == XDP_MAX_BLOCK_TIME);

#ifdef ENABLE_IPV6
        mock_abuse_cfg.escalate_cfg = ABUSE_ESCALATE_PACK(4, 2, 24, 72);
        u32 words[4] = {htonl(0x20010db8U), 0, 0, htonl(85)};
        u128 src6, dst6;
        memcpy(&src6, words, sizeof(src6));
        words[3] = htonl(86);
        memcpy(&dst6, words, sizeof(dst6));
        for (int step = 0; step < 2; step++)
        {
            mock_time_ns = expires + NANO_TO_SEC;
            assert(abuse_strike_update(&map_abuse6, &src6, 10, mock_time_ns) == 10);
            assert(abuse_ban6(&src6, &dst6, mock_time_ns, pkt_meta, 10) == 1);
            assert(expires == mock_time_ns + expected_secs[step] * NANO_TO_SEC);
        }
        // Verify /64 prefix aggregation vs /128 per-host isolation across distinct suffixes.
        {
            u32 peer_a_w[4] = {htonl(0x20010db8U), htonl(0xabcd0001U), 0, htonl(1)};
            u32 peer_b_w[4] = {htonl(0x20010db8U), htonl(0xabcd0001U), 0, htonl(2)};
            u128 peer_a, peer_b;
            memcpy(&peer_a, peer_a_w, sizeof(peer_a));
            memcpy(&peer_b, peer_b_w, sizeof(peer_b));
            mock_reset_abuse();
            mock_reset_port_scan();
            mock_reset_syn_icmp_rl();
            assert(abuse_score6(&peer_a, ABUSE_IGNORE_INBOUND | 6, mock_time_ns) == 0);
            int rc_b = abuse_score6(&peer_b, ABUSE_IGNORE_INBOUND | 6, mock_time_ns);
#ifdef ENABLE_IPV6_PREFIX64_TRACKING
            assert(rc_b == 12); // Shared /64 prefix reaches balanced threshold (10) across suffixes
            assert(syn_ip_rl_check6(&peer_a, mock_time_ns) == 1);
            assert(syn_ip_rl_check6(&peer_b, mock_time_ns) == 2);
            assert(port_scan_strike6(&peer_a, 10001, mock_time_ns) == 0);
            assert(port_scan_strike6(&peer_b, 10002, mock_time_ns) == 0);
            assert(port_scan_strike6(&peer_a, 10003, mock_time_ns) == 1);
#else
            assert(rc_b == 0); // Independent /128 tracking
            assert(syn_ip_rl_check6(&peer_a, mock_time_ns) == 1);
            assert(syn_ip_rl_check6(&peer_b, mock_time_ns) == 1);
#endif
        }
#endif

        // max_level = 0 disables escalation cleanly.
        mock_abuse_cfg = (abuse_cfg_t){.threshold = 10, .window_sec = 60, .block_time = 1800, .escalate_cfg = 0};
        mock_time_ns = expires + 60ULL * NANO_TO_SEC;
        expires = 1;
        assert(block_src4_with_log(addrs, mock_time_ns, pkt_meta, 0, reason_base) == BLOCK_APPLIED);
        assert(expires == mock_time_ns + 1800ULL * NANO_TO_SEC);
        mock_abuse_cfg = saved_acfg;
        blocked = 0;
        expires = 0;
        mock_reset_abuse();
    }
#endif

#if defined(ENABLE_WG_PREFILTER) && defined(ENABLE_TCP_SYN_IP_RL) && (TCP_SYN_IP_COLD_MAX_PPS > 0)
    // WireGuard Type 1 (148 B Handshake Initiation) must be gated by the UDP handshake
    // rate limiter (just like QUIC Initial) and never populate allow_cache.
    {
        mock_reset_allow_ip();
        mock_reset_syn_icmp_rl();
        filter_t wg_allow = {0};
        wg_allow.set = 1;
        wg_allow.action = 1;
        wg_allow.allow_time = 60;
        wg_allow.udp.enabled = 1;
        wg_allow.udp.do_dport_min = wg_allow.udp.do_dport_max = 1;
        wg_allow.udp.dport_min = 51820;
        wg_allow.udp.dport_max = 51820;
        assert(update(&map_filters, &(u32){0}, &wg_allow, BPF_ANY) == 0);
        assert(update(&map_filters, &(u32){1}, &(filter_t){0}, BPF_ANY) == 0);

        _Alignas(8) u8 wg_storage[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + 148] = {0};
        u8 *wg_buf = wg_storage + 2;
        size_t wg_len = sizeof(wg_storage) - 2;
        struct ethhdr *weth = (struct ethhdr *)wg_buf;
        struct iphdr *wip = (struct iphdr *)(weth + 1);
        struct udphdr *wudp = (struct udphdr *)(wip + 1);
        u8 *wpay = (u8 *)(wudp + 1);
        weth->h_proto = htons(ETH_P_IP);
        wip->version = 4;
        wip->ihl = 5;
        wip->ttl = 64;
        wip->protocol = IPPROTO_UDP;
        wip->tot_len = htons(sizeof(*wip) + sizeof(*wudp) + 148);
        wip->saddr = htonl(0xCB007199u);
        wip->daddr = htonl(0xC6336401u);
        wudp->source = htons(51820);
        wudp->dest = htons(51820);
        wudp->len = htons(sizeof(*wudp) + 148);
        wpay[0] = 1; // WireGuard Handshake Initiation

        mock_time_ns += 5 * NANO_TO_SEC;
        u64 prev_soft = counters.cnt[XDP_REASON_DROP_UDP_QUIC_IP_SOFT];
        for (int i = 0; i < TCP_SYN_IP_COLD_MAX_PPS; i++)
            assert(run(wg_buf, wg_len) == XDP_PASS);
#ifdef ENABLE_ALLOW_CACHE
        assert(!mock_allow[0].used);
#endif
#ifdef ENABLE_QUIC_GLOBAL_RL
        assert(mock_syn_global_rl[1].pps == TCP_SYN_IP_COLD_MAX_PPS);
        assert(!mock_syn_global_rl[0].pps);
#endif
        // Next WG Type 1 packet in the same 1s window must trip per-IP handshake soft limit.
        assert(run(wg_buf, wg_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_IP_SOFT] == prev_soft + 1);
    }
#endif

    puts("Abuse/QUIC/scan packet regression tests passed.");
    return 0;
}
