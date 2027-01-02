// Stage 0-6 prefilter, L2/ARP, L3/NDP/rodata, ICMP, TCP/UDP junk, SYN/ICMP rate-limit, and rule-scan tests.
#include "packets_harness.h"

int main(void)
{
#ifdef ENABLE_UDP_JUNK_FILTER
    // The fast path must agree with the full tables for every source port.
    for (unsigned int port = 0; port <= 0xffff; port++)
    {
        assert(is_udp_amp_port(port, 443) == match_udp_amp_port(port, 443));
        assert(is_udp_amp_port(port, 5000) == match_udp_amp_port(port, 5000));
        assert(is_udp_amp_port(port, port) == match_udp_amp_port(port, port));
    }
    assert(is_udp_amp_port(137, 443) && is_udp_junk_port(138));
    assert(is_udp_amp_port(68, 443) && !is_udp_junk_port(68));
    assert(!is_udp_amp_port(67, 443) && is_udp_junk_port(67));
    assert(is_udp_amp_port(3702, 443) && !is_udp_junk_port(3702));
    assert(!is_udp_amp_port(1968, 443) && is_udp_junk_port(1968));
    assert(is_udp_amp_port(53, 443) && !is_udp_amp_port(53, 53) && !is_udp_amp_port(53, 5000));
#endif
    // Ethernet's 14-byte header needs two bytes of headroom for aligned IP/L4.
    _Alignas(8) unsigned char storage[130] = {0};
    unsigned char *packet = storage + 2;
    const size_t packet_len = sizeof(storage) - 2;
    struct ethhdr *eth = (void *)packet;
#ifdef ENABLE_IPV6
    struct ipv6hdr *ip6 = (void *)(eth + 1);
    struct icmp6hdr *icmp6 = (void *)(ip6 + 1);
    eth->h_proto = htons(ETH_P_IPV6);
    ip6->version = 6;
    ip6->payload_len = htons(sizeof(*icmp6));
    ip6->nexthdr = IPPROTO_ICMPV6;
    ip6->hop_limit = 64;
    ip6->saddr.s6_addr[0] = 0x20;
    ip6->saddr.s6_addr[15] = 1;
    ip6->daddr.s6_addr[0] = 0x20;
    ip6->daddr.s6_addr[15] = 0xfe;
    icmp6->icmp6_type = 128;
    filter.set = 1;
    filter.icmp.enabled = 1;
    filter.icmp.do_type = 1;
    filter.icmp.type = 128;
    assert(run(packet, sizeof(*eth) + sizeof(*ip6) + sizeof(*icmp6)) == XDP_DROP);
    // ICMP type/code numbers are shared. A destination selects one address family.
#ifdef ALLOW_SINGLE_IP_V4_V6
    struct iphdr v4 = {.daddr = htonl(0xcb007101)};
    struct icmphdr icmp4 = {.type = 3};
    rule_ctx_t v4_ctx = {.iph = &v4, .icmp = (const u8 *)&icmp4};
    rule_ctx_t v6_ctx = {.iph6 = ip6, .icmp = (const u8 *)icmp6};
    filter.icmp.type = icmp6->icmp6_type = 3;
    filter.icmp.do_code = 1;
    filter.icmp.code = icmp4.code = 4;
    assert(process_rule(0, &v4_ctx) && !process_rule(0, &v6_ctx));
    filter.icmp.code = icmp6->icmp6_code;
    assert(process_rule(0, &v6_ctx) && !process_rule(0, &v4_ctx));
    assert(!process_rule(0, &(rule_ctx_t){.iph = &v4}));
    filter.icmp.do_code = 0;
    filter.ip_version = 4;
    filter.ip.do_dst_ip = 1;
    filter.ip.dst_ip = v4.daddr;
    filter.ip.dst_cidr = 32;
    assert(process_rule(0, &v4_ctx) && !process_rule(0, &v6_ctx));
    filter.ip.do_dst_ip = 0;
    filter.ip_version = 6;
    filter.ip.do_dst_ip6 = 1;
    memcpy(filter.ip.dst_ip6, &ip6->daddr, 16);
    ipv6_fill_mask(filter.ip.dst_ip6_mask, 128);
    filter.ip.dst_ip6_cidr = 128;
    assert(process_rule(0, &v6_ctx) && !process_rule(0, &v4_ctx));
    filter.ip_version = 0;
    filter.ip.do_dst_ip = filter.ip.do_src_ip = filter.ip.do_src_ip6 = 1;
    filter.ip.src_cidr = 32;
    filter.ip.src_ip = v4.saddr;
    memcpy(filter.ip.src_ip6, &ip6->saddr, 16);
    ipv6_fill_mask(filter.ip.src_ip6_mask, 128);
    filter.ip.src_ip6_cidr = 128;
    assert(process_rule(0, &v4_ctx) && v4_ctx.has_src_ip);
    assert(process_rule(0, &v6_ctx) && v6_ctx.has_src_ip);
    // /64 CIDR matches differing host suffix while ::/0 clears has_src_ip.
    ipv6_fill_mask(filter.ip.src_ip6_mask, 64);
    filter.ip.src_ip6_cidr = 64;
    filter.ip.src_ip6[3] ^= 0xff;
    assert(process_rule(0, &v6_ctx) && v6_ctx.has_src_ip);
    ipv6_fill_mask(filter.ip.src_ip6_mask, 0);
    filter.ip.src_ip6_cidr = 0;
    assert(process_rule(0, &v6_ctx) && !v6_ctx.has_src_ip);
    ipv6_fill_mask(filter.ip.src_ip6_mask, 128);
    filter.ip.src_ip6_cidr = 128;
    filter.ip.src_ip ^= 1;
    filter.ip.src_ip6[0] ^= 1;
    assert(!process_rule(0, &v4_ctx) && !process_rule(0, &v6_ctx));
    filter.ip.do_dst_ip = filter.ip.do_src_ip = filter.ip.do_src_ip6 = 0;
    filter.ip.do_dst_ip6 = 0;
    filter.icmp.type = icmp6->icmp6_type = 128;
#endif
    // Both nibbles of Traffic Class matter, the high flow-label nibble does not.
    filter.ip.do_tos = 1;
    filter.ip.tos = 0xab;
    ip6->priority = 0xa;
    ip6->flow_lbl[0] = 0xbf;
    assert(run(packet, packet_len) == XDP_DROP);
    filter.ip.tos = 0xaa;
    assert(run(packet, packet_len) == XDP_PASS);
    filter.ip.tos = 0x0b;
    assert(run(packet, packet_len) == XDP_PASS);
    filter.ip.do_tos = 0;
    filter.icmp.type = 129;
    assert(run(packet, sizeof(*eth) + sizeof(*ip6) + sizeof(*icmp6)) == XDP_PASS);
    filter.icmp.enabled = 0;
    filter.ip.do_src_ip6 = 1;
    memcpy(filter.ip.src_ip6, &ip6->saddr, 16);
    ipv6_fill_mask(filter.ip.src_ip6_mask, 128);
    filter.ip.src_ip6_cidr = 128;
    assert(run(packet, packet_len) == XDP_DROP);
    ip6->saddr.s6_addr[15] = 2;
    assert(run(packet, packet_len) == XDP_PASS);
    // Explicit :: must not become a wildcard.
    memset(filter.ip.src_ip6, 0, 16);
    assert(run(packet, packet_len) == XDP_PASS);
    memset(&ip6->saddr, 0, 16);
    assert(run(packet, packet_len) == XDP_DROP);
    assert(run(packet, sizeof(*eth) + sizeof(*ip6)) == XDP_DROP);
    filter.set = 0;
    // Stage 3 drops non-TCP/UDP/ICMP/ICMPv6 protocols (including GRE) whether blocked or not.
    blocked = 1;
    ip6->nexthdr = IPPROTO_GRE;
    assert(run(packet, packet_len) == XDP_DROP);
    blocked = 0;
    assert(run(packet, packet_len) == XDP_DROP);
    ip6->nexthdr = IPPROTO_ICMPV6;
    ip6->saddr.s6_addr[15] = 1;
    memcpy(&blocked_ip6, &ip6->saddr, sizeof(blocked_ip6));
    check_block_key = 1;
    assert(run(packet, packet_len) == XDP_DROP);
    ip6->saddr.s6_addr[15] = 2;
    assert(run(packet, packet_len) == XDP_PASS);
    check_block_key = 0;
#endif

    memset(packet, 0, packet_len);
    eth->h_proto = htons(ETH_P_IP);
    struct iphdr *ip = (void *)(eth + 1);
    struct udphdr *udp = (void *)(ip + 1);
    size_t udp4_len = sizeof(*eth) + sizeof(*ip) + sizeof(*udp);
    ip->version = 4;
    ip->ihl = 4;
    ip->ttl = 64;
    ip->tot_len = htons((u16)(sizeof(*ip) + sizeof(*udp)));
    ip->protocol = IPPROTO_UDP;
    ip->saddr = htonl(0xc0000201);
    ip->daddr = htonl(0xcb007101);
    udp->source = htons(12345);
    udp->dest = htons(54321);
    udp->len = htons(sizeof(*udp));
    u64 prev_l3_mal = counters.cnt[XDP_REASON_DROP_L3_MALFORMED];
    assert(run(packet, udp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_l3_mal + 1);
    ip->ihl = 5;
    ip->frag_off = htons(0x4000); // DF alone is not fragmentation.
    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_CLOSE;
    // UDP length is structural even with the optional junk policy disabled.
    u64 malformed = counters.cnt[XDP_REASON_DROP_UDP_MALFORMED];
    int udp_rules = mock_filter_lookups, udp_socks = mock_lookup_calls, udp_bans = mock_block_updates;
    udp->len = htons(sizeof(*udp) - 1);
    assert(run(packet, udp4_len) == XDP_DROP);
    udp->len = htons(sizeof(*udp) + 1);
    assert(run(packet, udp4_len + 1) == XDP_DROP); // Padding isn't part of the IP payload.
    assert(counters.cnt[XDP_REASON_DROP_UDP_MALFORMED] == malformed + 2);
    assert(udp_rules == mock_filter_lookups && udp_socks == mock_lookup_calls && udp_bans == mock_block_updates);
    udp->len = htons(sizeof(*udp));
    u64 prev_pass = counters.cnt[XDP_REASON_PASS_DEFAULT_UDP];
    assert(run(packet, udp4_len) == XDP_PASS);
    assert(counters.cnt[XDP_REASON_PASS_DEFAULT_UDP] == prev_pass + 1);
    mock_sock.state = BPF_TCP_ESTABLISHED;
    mock_has_sock = 0;
#ifdef ENABLE_UDP_JUNK_FILTER
    // Shared UDP_JUNK_PORTS table drops configured junk destination ports.
    udp->dest = htons(27015);
    u64 prev_udp_junk = counters.cnt[XDP_REASON_DROP_UDP_JUNK_PORT];
    assert(run(packet, udp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_UDP_JUNK_PORT] == prev_udp_junk + 1);
#if UDP_JUNK_BLOCK_TIME > 0 && defined(ENABLE_FILTER_LOGGING)
    assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_UDP_JUNK_PORT);
#endif
    // Hot UDP service ports short-circuit junk-port checks cleanly.
#ifndef ENABLE_QUIC_PREFILTER
    udp->dest = htons(443);
    assert(run(packet, udp4_len) == XDP_PASS);
#else
    udp->dest = htons(443);
    assert(run(packet, udp4_len) == XDP_DROP); // Empty UDP payload rejected by QUIC prefilter
#endif
    udp->dest = htons(8443);
    assert(run(packet, udp4_len) == XDP_PASS);
    udp->dest = htons(54321);
#endif
#ifdef ENABLE_TCP_JUNK_FILTER
    // Shared TCP_JUNK_PORTS table drops both single junk ports and junk ranges.
    struct tcphdr *tcp = (void *)(ip + 1);
    size_t tcp4_len = sizeof(*eth) + sizeof(*ip) + sizeof(*tcp);
    memset(tcp, 0, sizeof(*tcp));
    ip->tot_len = htons((u16)(sizeof(*ip) + sizeof(*tcp)));
    ip->protocol = IPPROTO_TCP;
    tcp->source = htons(12345);
    tcp->doff = 5;
    tcp->syn = 1;
    tcp->dest = htons(37215);
    u64 prev_tcp_junk = counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT];
    assert(run(packet, tcp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT] == prev_tcp_junk + 1);
#if JUNK_FILTER_BLOCK_TIME > 0 && defined(ENABLE_FILTER_LOGGING)
    assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_TCP_JUNK_PORT);
#endif
    tcp->dest = htons(49665);
    assert(run(packet, tcp4_len) == XDP_DROP);
    // Hot TCP service ports short-circuit junk-port checks cleanly.
    tcp->syn = 0;
    tcp->ack = 1;
    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_ESTABLISHED;
    tcp->dest = htons(80);
    assert(run(packet, tcp4_len) == XDP_PASS);
    tcp->dest = htons(443);
    assert(run(packet, tcp4_len) == XDP_PASS);
    tcp->dest = htons(8443);
    assert(run(packet, tcp4_len) == XDP_PASS);
    mock_has_sock = 0;
    mock_reset_allow_ip();
#ifdef ENABLE_PORT_SCAN_STRIKES
    mock_reset_port_scan();
#endif
#ifdef ENABLE_OUTBOUND_BYPASS
    // With ENABLE_OUTBOUND_BYPASS, sport==53 SYN no longer bypasses Step 0b junk-port drop;
    // spoofed pure SYN with sport==53 to a non-junk port is still dropped by Step 2.
    tcp->syn = 1;
    tcp->ack = 0;
    tcp->source = htons(53);
    tcp->dest = htons(37215);
    assert(run(packet, tcp4_len) == XDP_DROP);
    tcp->syn = 0;
    tcp->ack = 1;
    tcp->dest = htons(54321);
#else
    // Without ENABLE_OUTBOUND_BYPASS, TCP sport==53 ACK replies bypass Step 0b junk-port drop.
    tcp->source = htons(53);
    tcp->dest = htons(37215);
    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_ESTABLISHED;
    assert(run(packet, tcp4_len) == XDP_PASS);
    mock_has_sock = 0;
#endif
    tcp->ack = 0;
    tcp->syn = 1;
    tcp->window = htons(65535);
    u64 prev_bad_syn = counters.cnt[XDP_REASON_DROP_TCP_BAD_SYN];
    assert(run(packet, tcp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_TCP_BAD_SYN] == prev_bad_syn + 1);
#if JUNK_FILTER_BLOCK_TIME > 0 && defined(ENABLE_FILTER_LOGGING)
    assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_TCP_BAD_SYN);
#endif
    tcp->syn = 0;
    tcp->ack = 1;
    tcp->source = htons(12345);
    tcp->dest = htons(54321);
    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_ESTABLISHED;
    assert(run(packet, tcp4_len) == XDP_PASS);
    mock_has_sock = 0;
    ip->tot_len = htons((u16)(sizeof(*ip) + sizeof(*udp)));
    ip->protocol = IPPROTO_UDP;
    memset(udp, 0, sizeof(*udp));
    udp->source = htons(12345);
    udp->dest = htons(54321);
    udp->len = htons(sizeof(*udp));
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
    mock_reset_port_scan();
#endif
    filter = (filter_t){.set = 1};
    filter.ip.do_src_ip = 1;
    filter.ip.src_ip = htonl(0xc0000202);
    filter.ip.src_cidr = 32;
    ip->saddr = htonl(0xc0000201);
    assert(run(packet, udp4_len) == XDP_PASS);
    ip->saddr = htonl(0xc0000202);
    u64 prev_filter_drop = counters.cnt[XDP_REASON_DROP_FILTER];
    assert(run(packet, udp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_FILTER] == prev_filter_drop + 1);
    filter.ip.src_ip = 0;
    filter.ip.src_cidr = 0;
    ip->saddr = htonl(0xc0000201);
    assert(run(packet, udp4_len) == XDP_DROP);
    // Flip each address bit to check network byte order and the prefix boundary.
    for (unsigned prefix = 0; prefix <= 32; prefix++)
    {
        u32 net = htonl(0xc0000201U);
        for (unsigned bit = 0; bit < 32; bit++)
            assert(is_ip_in_range(net ^ htonl(1U << bit), net, prefix) == (bit < 32 - prefix));
    }
    assert(is_ip_in_range(0, 0, 0));
    assert(!is_ip_in_range(0, 0, 33));
#ifdef ENABLE_RODATA_MY_IP
    {
        memset(&xdp_rodata_cfg, 0, sizeof(xdp_rodata_cfg));
        filter.set = 0;
        blocked = 0;
#ifdef ENABLE_ARP_FILTER
        // Configure 4 IPv4 addresses in .rodata.cfg without overflow.
        xdp_rodata_cfg.arp_enabled = 1;
        xdp_rodata_cfg.my_ip_cnt = RODATA_MAX_MY_IPS;
        xdp_rodata_cfg.my_ip_overflow = 0;
        for (u32 i = 0; i < RODATA_MAX_MY_IPS; i++)
        {
            xdp_rodata_cfg.my_ips[i] = htonl(0xcb007101u + i);
        }

        // Raw wire bytes exercise the ARP layout independently of struct arphdr.
        _Alignas(2) u8 arp[42] = {
            [12] = 0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1,
            [28] = 192, 0, 2, 1, [38] = 203, 0, 113, 1
        };
        assert(run(arp, sizeof(arp)) == XDP_PASS);
        arp[21] = 2;
        assert(run(arp, sizeof(arp)) == XDP_PASS);
        u64 invalid = counters.cnt[XDP_REASON_DROP_ARP_INVALID];
        assert(run(arp, sizeof(arp) - 1) == XDP_DROP);
        arp[21] = 3;
        assert(run(arp, sizeof(arp)) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_ARP_INVALID] == invalid + 2);
        arp[21] = 1;
        arp[41] = 0x99;
        u64 filtered = counters.cnt[XDP_REASON_DROP_ARP_FILTER];
        assert(run(arp, sizeof(arp)) == XDP_DROP);
        arp[41] = 1;
        memcpy(arp + 28, arp + 38, 4);
        assert(run(arp, sizeof(arp)) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_ARP_FILTER] == filtered + 2);

        ip->saddr = htonl(0xc0000201);
        ip->daddr = xdp_rodata_cfg.my_ips[0];
        assert(run(packet, udp4_len) == XDP_PASS);
        ip->daddr = xdp_rodata_cfg.my_ips[RODATA_MAX_MY_IPS - 1];
        assert(run(packet, udp4_len) == XDP_PASS);
        // Unlisted IPv4 destination is dropped when overflow is 0.
        ip->daddr = htonl(0xcb007199);
        assert(run(packet, udp4_len) == XDP_DROP);

        // Overflow (> RODATA_MAX_MY_IPS) gates on map_arp_enabled until map_my_ip is populated,
        // then falls back to map_my_ip instead of dropping.
        mock_my_ip_enabled = 1;
        mock_my_ip_entry = htonl(0xcb007199);
        assert(run(packet, udp4_len) == XDP_DROP); // overflow flag still 0
        xdp_rodata_cfg.my_ip_overflow = 1;
        mock_arp_enabled_val = 0;
        ip->daddr = htonl(0xcb00719a);
        assert(run(packet, udp4_len) == XDP_PASS); // startup window before map_arp_enabled=1
        mock_arp_enabled_val = 1;
        ip->daddr = htonl(0xcb007199);
        assert(run(packet, udp4_len) == XDP_PASS); // fallback hits map_my_ip
        ip->daddr = htonl(0xcb00719a);
        assert(run(packet, udp4_len) == XDP_DROP); // not in rodata nor map_my_ip
        mock_arp_enabled_val = 0;
        mock_my_ip_enabled = 0;
#endif
#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
        size_t v6pkt_len = sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr);
        u8 v6pkt_buf[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr)] __attribute__((aligned(4))) = {0};
        u8 *v6pkt = v6pkt_buf + 2;
        struct ethhdr *eth6 = (void *)v6pkt;
        struct ipv6hdr *iph6_t = (void *)(eth6 + 1);
        struct udphdr *udph6_t = (void *)(iph6_t + 1);
        eth6->h_proto = htons(ETH_P_IPV6);
        iph6_t->version = 6;
        iph6_t->payload_len = htons(sizeof(*udph6_t));
        iph6_t->nexthdr = IPPROTO_UDP;
        iph6_t->hop_limit = 64;
        iph6_t->saddr.s6_addr[0] = 0x20;
        iph6_t->saddr.s6_addr[1] = 0x01;
        iph6_t->saddr.s6_addr[15] = 0x10;
        udph6_t->source = htons(12345);
        udph6_t->dest = htons(54321);
        udph6_t->len = htons(sizeof(*udph6_t));
        udph6_t->check = htons(0x1234);

        xdp_rodata_cfg.ndp_enabled = 1;
        xdp_rodata_cfg.my_ip6_cnt = RODATA_MAX_MY_IP6S;
        xdp_rodata_cfg.my_ip6_overflow = 0;
        for (u32 i = 0; i < RODATA_MAX_MY_IP6S; i++)
        {
            u8 addr[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (u8)(1 + i)};
            memcpy(&xdp_rodata_cfg.my_ip6s[i], addr, sizeof(addr));
        }

        // Hits rodata IPv6 slots (first and last).
        memcpy(&iph6_t->daddr, &xdp_rodata_cfg.my_ip6s[0], 16);
        assert(run(v6pkt, v6pkt_len) == XDP_PASS);
        memcpy(&iph6_t->daddr, &xdp_rodata_cfg.my_ip6s[RODATA_MAX_MY_IP6S - 1], 16);
        assert(run(v6pkt, v6pkt_len) == XDP_PASS);

        // Overflow (> RODATA_MAX_MY_IP6S) gates on map_ndp_enabled until map_my_ip6 is populated,
        // then falls back to map_my_ip6 instead of dropping.
        u8 extra_v6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99};
        memcpy(&iph6_t->daddr, extra_v6, 16);
        memcpy(&mock_my_ip6_entry, extra_v6, 16);
        mock_my_ip6_enabled = 1;
        assert(run(v6pkt, v6pkt_len) == XDP_DROP); // overflow flag still 0
        xdp_rodata_cfg.my_ip6_overflow = 1;
        mock_ndp_enabled_val = 0;
        iph6_t->daddr.s6_addr[15] = 0x9a;
        assert(run(v6pkt, v6pkt_len) == XDP_PASS); // startup window before map_ndp_enabled=1
        mock_ndp_enabled_val = 1;
        memcpy(&iph6_t->daddr, extra_v6, 16);
        assert(run(v6pkt, v6pkt_len) == XDP_PASS); // fallback hits map_my_ip6
        iph6_t->daddr.s6_addr[15] = 0x9a;
        assert(run(v6pkt, v6pkt_len) == XDP_DROP); // not in rodata nor map_my_ip6
        mock_ndp_enabled_val = 0;
        mock_my_ip6_enabled = 0;
#endif
        memset(&xdp_rodata_cfg, 0, sizeof(xdp_rodata_cfg));
    }
#endif
    // Dedicated pre-filter pure-SYN and ICMP/ICMPv6 rate limit regression tests.
    {
        mock_reset_allow_ip();
        mock_reset_syn_icmp_rl();
        filter = (filter_t){0};
        mock_time_ns = 100 * NANO_TO_SEC;

#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_TCP_SYN_GLOBAL_RL)
        // Build a valid pure SYN packet (doff=7 with MSS+SACK_PERM, window=65535, sport=54321, dport=443).
        _Alignas(8) unsigned char syn_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + 28] = {0};
        unsigned char *syn_pkt = syn_buf + 2;
        struct ethhdr *s_eth = (void *)syn_pkt;
        struct iphdr *s_ip = (void *)(s_eth + 1);
        struct tcphdr *s_tcp = (void *)(s_ip + 1);
        size_t syn_len = sizeof(*s_eth) + sizeof(*s_ip) + 28;
        s_eth->h_proto = htons(ETH_P_IP);
        s_ip->version = 4;
        s_ip->ihl = 5;
        s_ip->ttl = 64;
        s_ip->tot_len = htons((u16)(sizeof(*s_ip) + 28));
        s_ip->protocol = IPPROTO_TCP;
        s_ip->saddr = htonl(0xc6336421); // 198.51.100.33
        s_ip->daddr = htonl(0xcb007101);
        s_tcp->source = htons(54321);
        s_tcp->dest = htons(443);
        s_tcp->doff = 7;
        s_tcp->syn = 1;
        s_tcp->window = htons(65535);
        static const u8 syn_modern_opts[8] = {2, 4, 5, 180, 4, 2, 1, 1};
        memcpy((u8 *)(s_tcp + 1), syn_modern_opts, sizeof(syn_modern_opts));

#ifdef ENABLE_TCP_SYN_IP_RL
        // 1. High established ACK rate (ip_pps = 5000) must NOT trip pure-SYN IP rate limit!
        //    Also verify pure SYN matching an allow_time > 0 rule does NOT populate map_allow
        //    or map_allow_ip (prevents Path A fixed-sport bypass and Path B shield minting).
        filter = (filter_t){.set = 1, .action = 1, .allow_time = 60, .tcp = {.enabled = 1, .do_dport_min = 1, .dport_min = 443, .do_dport_max = 1, .dport_max = 443}};
        mock_use_ip_stats = 1;
        mock_ip_stats.pps = 5000;
        mock_ip_stats.bps = 5000000;
        mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        assert(run(syn_pkt, syn_len) == XDP_PASS);
        mock_use_ip_stats = 0;
#ifdef ENABLE_ALLOW_CACHE
        assert(lookup(&map_allow_ip, &s_ip->saddr) == NULL);
        allow_key4_t syn_akey = {
            .src_ip = s_ip->saddr,
            .dst_ip = s_ip->daddr,
            .src_port = s_tcp->source,
            .dst_port = s_tcp->dest,
            .protocol = IPPROTO_TCP,
        };
        assert(lookup(&map_allow, &syn_akey) == NULL);
#endif

        // 2. Public allow rule (no src_ip): exceeding TCP_SYN_IP_MAX_PPS drops with
        //    DROP_TCP_SYN_IP_RL, blocks (not shielded by prior SYN), and logs syn_pps,
        //    even if the same 5-tuple was already in map_allow!
#ifdef ENABLE_ALLOW_CACHE
        u64 fake_allow_exp = mock_time_ns + 60 * NANO_TO_SEC;
        assert(update(&map_allow, &syn_akey, &(allow_value_t){.expires = fake_allow_exp, .generation = mock_generation, .admission_id = 42}, BPF_ANY) == 0);
#endif
        pps_rl_stats_t *syn_st = lookup(&map_syn_rl, &s_ip->saddr);
        assert(syn_st != NULL);
        syn_st->pps = TCP_SYN_IP_MAX_PPS;
        int prev_blocks = mock_block_updates;
        int prev_logs = mock_log_submits;
        u64 prev_syn_ip_cnt = counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_RL];
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_RL] == prev_syn_ip_cnt + 1);
#if TCP_SYN_IP_BLOCK_TIME > 0
        assert(mock_block_updates == prev_blocks + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_TCP_SYN_IP_RL);
        assert(mock_log_event.ip_pps == TCP_SYN_IP_MAX_PPS + 1);
        assert(mock_log_event.src_port == s_tcp->source && mock_log_event.dst_port == s_tcp->dest);
#endif
#endif
        mock_reset_allow_ip();
#if (TCP_SYN_IP_COLD_MAX_PPS > 0) && (TCP_SYN_IP_COLD_MAX_PPS < TCP_SYN_IP_MAX_PPS)
        // 2-cold. Cold-IP dual-tier SYN RL: unshielded stranger exceeding TCP_SYN_IP_COLD_MAX_PPS
        //         (but <= TCP_SYN_IP_MAX_PPS) is drop-only (no false ban on cold-start burst),
        //         while a shielded peer (in map_allow_ip) passes up to TCP_SYN_IP_MAX_PPS.
        syn_st->pps = TCP_SYN_IP_COLD_MAX_PPS;
        prev_blocks = mock_block_updates;
        u64 prev_syn_soft_cnt = counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_SOFT];
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_SOFT] == prev_syn_soft_cnt + 1);
        assert(mock_block_updates == prev_blocks);
        u64 warm_exp = mock_time_ns + 60 * NANO_TO_SEC;
        assert(update(&map_allow_ip, &s_ip->saddr, &(shield_value_t){.inbound = {.expires = warm_exp, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
        syn_st->pps = TCP_SYN_IP_COLD_MAX_PPS;
        assert(run(syn_pkt, syn_len) == XDP_PASS);
        mock_reset_allow_ip();
#endif
#if defined(ENABLE_ALLOW_CACHE) && (TCP_SYN_IP_BLOCK_TIME > 0) && (TCP_SYN_IP_SHIELD_REVOKE_PPS > TCP_SYN_IP_MAX_PPS)
        // 2a. Two-tier shield handling for per-IP pure-SYN RL:
        //     - Moderate burst (TCP_SYN_IP_MAX_PPS..SHIELD_REVOKE_PPS): drop excess SYN, keep shield;
        //     - Blatant flood (> SHIELD_REVOKE_PPS): revoke shield and ban into map_block.
        u64 syn_shield_exp = mock_time_ns + 60 * NANO_TO_SEC;
        assert(update(&map_allow_ip, &s_ip->saddr, &(shield_value_t){.inbound = {.expires = syn_shield_exp, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
        syn_st->pps = TCP_SYN_IP_MAX_PPS;
        prev_blocks = mock_block_updates;
        u64 shield_soft = counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_SOFT];
        u64 shield_hard = counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_RL];
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_SOFT] == shield_soft + 1);
        assert(counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_RL] == shield_hard);
        assert(mock_block_updates == prev_blocks);
        assert(lookup(&map_allow_ip, &s_ip->saddr) != NULL);

        syn_st->pps = TCP_SYN_IP_SHIELD_REVOKE_PPS;
        mock_block_failure = 1;
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(!lookup(&map_allow_ip, &s_ip->saddr));
        assert(counters.ban_full);
        mock_block_failure = 0;
        prev_blocks = mock_block_updates;
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks + 1);
        assert(lookup(&map_allow_ip, &s_ip->saddr) == NULL);
#endif
        // 2b. Explicit src_ip whitelist rule MUST exempt the peer from per-IP pure-SYN RL.
        filter = (filter_t){.set = 1, .action = 1, .ip = {.do_src_ip = 1, .src_ip = s_ip->saddr, .src_cidr = 32}};
        syn_st->pps = TCP_SYN_IP_MAX_PPS + 100;
        prev_blocks = mock_block_updates;
        assert(run(syn_pkt, syn_len) == XDP_PASS);
        assert(mock_block_updates == prev_blocks);
        filter = (filter_t){0};
#endif

#ifdef ENABLE_TCP_SYN_GLOBAL_RL
        // 3. Spoofed-source SYN flood hitting TCP_SYN_GLOBAL_MAX_PPS drops WITHOUT banning.
        mock_reset_syn_icmp_rl();
        s_ip->saddr = htonl(0xc6336422);
#ifdef ENABLE_QUIC_GLOBAL_RL
        mock_syn_global_rl[1] = (pps_rl_stats_t){.pps = QUIC_INITIAL_GLOBAL_MAX_PPS, .next_update = mock_time_ns + NANO_TO_SEC};
#endif
        mock_syn_global_rl[0] = (pps_rl_stats_t){.pps = TCP_SYN_GLOBAL_MAX_PPS - 1, .next_update = mock_time_ns + NANO_TO_SEC};
        assert(run(syn_pkt, syn_len) == XDP_PASS);
        assert(mock_syn_global_rl[0].pps == TCP_SYN_GLOBAL_MAX_PPS);
        int prev_g_blocks = mock_block_updates;
        u64 prev_syn_g_cnt = counters.cnt[XDP_REASON_DROP_TCP_SYN_GLOBAL_RL];
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_SYN_GLOBAL_RL] == prev_syn_g_cnt + 1);
        assert(mock_block_updates == prev_g_blocks);
        // Once saturated (> TCP_SYN_GLOBAL_MAX_PPS), subsequent drops stay read-only (no further increment).
        u64 sat_syn_pps = mock_syn_global_rl[0].pps;
        assert(sat_syn_pps == TCP_SYN_GLOBAL_MAX_PPS + 1);
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(mock_syn_global_rl[0].pps == sat_syn_pps);
#endif
#endif

#if defined(ENABLE_ICMP_IP_RL) || defined(ENABLE_ICMP_GLOBAL_RL)
        // Build a valid ICMPv4 Echo Request (type=8, code=0).
        mock_reset_syn_icmp_rl();
        _Alignas(8) unsigned char ic_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct icmphdr)] = {0};
        unsigned char *ic_pkt = ic_buf + 2;
        struct ethhdr *ic_eth = (void *)ic_pkt;
        struct iphdr *ic_ip = (void *)(ic_eth + 1);
        struct icmphdr *ic_h = (void *)(ic_ip + 1);
        size_t ic_len = sizeof(*ic_eth) + sizeof(*ic_ip) + sizeof(*ic_h);
        ic_eth->h_proto = htons(ETH_P_IP);
        ic_ip->version = 4;
        ic_ip->ihl = 5;
        ic_ip->ttl = 64;
        ic_ip->tot_len = htons((u16)(sizeof(*ic_ip) + sizeof(*ic_h)));
        ic_ip->protocol = IPPROTO_ICMP;
        ic_ip->saddr = htonl(0xc6336431);
        ic_ip->daddr = htonl(0xcb007101);
        ic_h->type = 8;
        ic_h->code = 0;

#ifdef ENABLE_ICMP_IP_RL
        assert(run(ic_pkt, ic_len) == XDP_PASS);
        pps_rl_stats_t *ic_st = lookup(&map_icmp_rl, &ic_ip->saddr);
        assert(ic_st != NULL);
        ic_st->pps = ICMP_IP_MAX_PPS;
        int prev_ic_blocks = mock_block_updates;
        int prev_ic_logs = mock_log_submits;
        u64 prev_ic_cnt = counters.cnt[XDP_REASON_DROP_ICMP_IP_RL];
#ifdef ENABLE_ICMP_GLOBAL_RL
        u64 prev_ic_global = mock_icmp_global_rl[0].pps;
#endif
        assert(run(ic_pkt, ic_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_ICMP_IP_RL] == prev_ic_cnt + 1);
#ifdef ENABLE_ICMP_GLOBAL_RL
        // Per-IP ICMP drop must happen BEFORE global bucket so one sender cannot starve global ICMP.
        assert(mock_icmp_global_rl[0].pps == prev_ic_global);
#endif
#if ICMP_IP_BLOCK_TIME > 0
        assert(mock_block_updates == prev_ic_blocks + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_ic_logs + 1);
        assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_ICMP_IP_RL);
        assert(mock_log_event.ip_pps == ICMP_IP_MAX_PPS + 1);
#endif
#else
        assert(mock_block_updates == prev_ic_blocks);
        (void)prev_ic_logs;
#endif
        // Trusted source (map_trusted_ip) MUST exempt the peer from Stage 4 per-IP & global ICMP RL
        // without consuming the global ICMP bucket.
        mock_reset_trusted_ips();
        mock_trusted_ip[0] = (typeof(mock_trusted_ip[0])){
            .used = 1, .key = {.prefix_len = 32, .data = ic_ip->saddr}, .val = 1};
        ic_st->pps = ICMP_IP_MAX_PPS + 100;
        prev_ic_blocks = mock_block_updates;
        assert(run(ic_pkt, ic_len) == XDP_PASS);
        assert(mock_block_updates == prev_ic_blocks);
        assert(ic_st->pps == ICMP_IP_MAX_PPS + 100);
#ifdef ENABLE_ICMP_GLOBAL_RL
        assert(mock_icmp_global_rl[0].pps == prev_ic_global);
#endif
        mock_reset_trusted_ips();
#endif

#ifdef ENABLE_ICMP_GLOBAL_RL
        mock_reset_syn_icmp_rl();
        mock_icmp_global_rl[0].pps = ICMP_GLOBAL_MAX_PPS;
        mock_icmp_global_rl[0].next_update = mock_time_ns + NANO_TO_SEC;
        ic_ip->saddr = htonl(0xc6336432);
        int prev_icg_blocks = mock_block_updates;
        u64 prev_icg_cnt = counters.cnt[XDP_REASON_DROP_ICMP_ECHO_RL];
        assert(run(ic_pkt, ic_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_ICMP_ECHO_RL] == prev_icg_cnt + 1);
        assert(mock_block_updates == prev_icg_blocks);
        // Once saturated (> ICMP_GLOBAL_MAX_PPS), subsequent drops stay read-only (no further increment).
        u64 sat_ic_pps = mock_icmp_global_rl[0].pps;
        assert(sat_ic_pps == ICMP_GLOBAL_MAX_PPS + 1);
        assert(run(ic_pkt, ic_len) == XDP_DROP);
        assert(mock_icmp_global_rl[0].pps == sat_ic_pps);
#ifdef ENABLE_FILTERS
        // Trusted source (map_trusted_ip) bypasses Stage 4 global ICMP rate-limit drops during floods.
        {
            mock_reset_trusted_ips();
            mock_trusted_ip[0] = (typeof(mock_trusted_ip[0])){
                .used = 1, .key = {.prefix_len = 32, .data = ic_ip->saddr}, .val = 1};
            assert(run(ic_pkt, ic_len) == XDP_PASS);
            mock_reset_trusted_ips();
        }
#endif

        // Saturated ICMP Echo bucket [0] MUST NOT starve IPv4 PMTUD (Type 3 Code 4, bucket [1])!
        {
            _Alignas(8) unsigned char pmtud_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + 40] = {0};
            unsigned char *pmtud_pkt = pmtud_buf + 2;
            struct ethhdr *pm_eth = (void *)pmtud_pkt;
            struct iphdr *pm_ip = (void *)(pm_eth + 1);
            struct icmphdr *pm_ic = (void *)(pm_ip + 1);
            struct iphdr *pm_inner = (void *)(pm_ic + 1);
            size_t pm_len = sizeof(*pm_eth) + sizeof(*pm_ip) + 36;
            pm_eth->h_proto = htons(ETH_P_IP);
            pm_ip->version = 4;
            pm_ip->ihl = 5;
            pm_ip->ttl = 64;
            pm_ip->protocol = IPPROTO_ICMP;
            pm_ip->tot_len = htons(sizeof(*pm_ip) + 36);
            pm_ip->saddr = htonl(0xc6336433);
            pm_ip->daddr = htonl(0xcb007101);
            pm_ic->type = 3;
            pm_ic->code = 4;
            pm_inner->version = 4;
            pm_inner->ihl = 5;
            pm_inner->saddr = pm_ip->daddr;
            pm_inner->protocol = IPPROTO_TCP;
            u16 *pm_ports = (u16 *)(pm_inner + 1);
            // Zero quoted TCP ports must be rejected as DROP_ICMP4_INVALID.
            {
                u64 inv0 = counters.cnt[XDP_REASON_DROP_ICMP4_INVALID];
                assert(run(pmtud_pkt, pm_len) == XDP_DROP);
                assert(counters.cnt[XDP_REASON_DROP_ICMP4_INVALID] == inv0 + 1);
            }
            pm_ports[0] = htons(443);
            pm_ports[1] = htons(54321);
            assert(run(pmtud_pkt, pm_len) == XDP_PASS);
            assert(mock_icmp_global_rl[1].pps == 1);
            // The quoted IPv4 options cannot replace the first eight data bytes.
            pm_inner->ihl = 6;
            u64 invalid = counters.cnt[XDP_REASON_DROP_ICMP4_INVALID];
            assert(run(pmtud_pkt, pm_len + 4) == XDP_DROP); // padding beyond outer tot_len
            assert(counters.cnt[XDP_REASON_DROP_ICMP4_INVALID] == invalid + 1);
            assert(mock_icmp_global_rl[1].pps == 1);
            pm_ip->tot_len = htons(sizeof(*pm_ip) + 40);
            pm_len += 4;
            assert(run(pmtud_pkt, pm_len) == XDP_PASS);
            // Saturating ICMP Error bucket [1] drops with DROP_ICMP_ERR_RL.
            mock_icmp_global_rl[1].pps = ICMP_GLOBAL_MAX_PPS;
            u64 prev_ic_err = counters.cnt[XDP_REASON_DROP_ICMP_ERR_RL];
            assert(run(pmtud_pkt, pm_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ICMP_ERR_RL] == prev_ic_err + 1);
        }

#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
        // NDP (ICMPv6 Type 135 NS) MUST be exempt even when global ICMP bucket is full!
        _Alignas(8) unsigned char ndp_buf[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + 24] = {0};
        unsigned char *ndp_pkt = ndp_buf + 2;
        struct ethhdr *ndp_eth = (void *)ndp_pkt;
        struct ipv6hdr *ndp_ip6 = (void *)(ndp_eth + 1);
        struct icmp6hdr *ndp_h = (void *)(ndp_ip6 + 1);
        size_t ndp_len = sizeof(*ndp_eth) + sizeof(*ndp_ip6) + 24;
        ndp_eth->h_proto = htons(ETH_P_IPV6);
        ndp_ip6->version = 6;
        ndp_ip6->payload_len = htons(24);
        ndp_ip6->nexthdr = IPPROTO_ICMPV6;
        ndp_ip6->hop_limit = 255;
        ndp_ip6->saddr.s6_addr[0] = 0xfe;
        ndp_ip6->saddr.s6_addr[1] = 0x80;
        ndp_ip6->saddr.s6_addr[15] = 0x01;
        ndp_ip6->daddr.s6_addr[0] = 0xff;
        ndp_ip6->daddr.s6_addr[1] = 0x02;
        ndp_ip6->daddr.s6_addr[15] = 0x02;
        ndp_h->icmp6_type = 135;
        ndp_h->icmp6_code = 0;
        assert(run(ndp_pkt, ndp_len) == XDP_PASS);
#endif
#endif
        mock_reset_syn_icmp_rl();
#endif
    }

#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
    {
        // Inbound non-SYN TCP socket validation + SYN cookie synergy (IPv4 & IPv6).
        filter = (filter_t){.set = 1, .action = 1, .allow_time = 60,
                            .tcp = {.enabled = 1, .do_dport_min = 1, .dport_min = 443,
                                    .do_dport_max = 1, .dport_max = 443}};
        mock_reset_allow_ip();
        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_LISTEN;
        mock_syncookie_ret = -1;
        mock_syncookie_calls = 0;
#ifdef ENABLE_OUTBOUND_BYPASS
        mock_set_service_port(1, 0, 80);
        mock_set_service_port(1, 0, 443);
        mock_set_service_port(1, 0, 8443);
        mock_set_service_port(1, 1, 80);
        mock_set_service_port(1, 1, 443);
        mock_set_service_port(1, 1, 8443);
#endif

        _Alignas(8) unsigned char ack_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr) + 8] = {0};
        unsigned char *ack_pkt = ack_buf + 2;
        struct ethhdr *ack_eth = (void *)ack_pkt;
        struct iphdr *ack_ip = (void *)(ack_eth + 1);
        struct tcphdr *ack_tcp = (void *)(ack_ip + 1);
        size_t ack_len = sizeof(*ack_eth) + sizeof(*ack_ip) + sizeof(*ack_tcp);

        ack_eth->h_proto = htons(ETH_P_IP);
        ack_ip->version = 4;
        ack_ip->ihl = 5;
        ack_ip->ttl = 64;
        ack_ip->protocol = IPPROTO_TCP;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + sizeof(*ack_tcp));
        ack_ip->saddr = htonl(0xc6336455);
        ack_ip->daddr = htonl(0xcb007101);
        ack_tcp->source = htons(54321);
        ack_tcp->dest = htons(443);
        ack_tcp->doff = 5;
        ack_tcp->ack = 1;
        ack_tcp->window = htons(1024);

        // A non-minimal IPv4 header shifts the ports and precludes the cookie helper.
        _Alignas(8) unsigned char options_buf[sizeof(ack_buf)];
        memcpy(options_buf, ack_buf, sizeof(ack_buf));
        struct iphdr *options_ip = (void *)(options_buf + 2 + sizeof(*ack_eth));
        options_ip->ihl = 6;
        options_ip->tot_len = htons(24 + sizeof(*ack_tcp));
        memset(options_ip + 1, 1, 4); // Four NOPs.
        memcpy((u8 *)options_ip + 24, ack_tcp, sizeof(*ack_tcp));
        int lookups_before_options = mock_lookup_calls;
#ifdef ENABLE_TCP_JUNK_FILTER
        assert(run(options_buf + 2, ack_len + 4) == XDP_DROP);
        assert(mock_lookup_calls == lookups_before_options && mock_syncookie_calls == 0);
#else
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        memset(&mock_tcp_no_sock_global_rl, 0, sizeof(mock_tcp_no_sock_global_rl));
        assert(run(options_buf + 2, ack_len + 4) == XDP_PASS);
#else
        assert(run(options_buf + 2, ack_len + 4) == XDP_DROP);
#endif
        assert(mock_lookup_calls == lookups_before_options + 1 && mock_syncookie_calls == 0);
        assert(mock_last_tuple.ipv4.sport == ack_tcp->source && mock_last_tuple.ipv4.dport == ack_tcp->dest);
#endif

        // 1. Small-volume orphan ACK/PSH+ACK to LISTEN socket:
        //    - When TCP_NO_SOCK_PASS_MAX_PPS > 0: PASS to kernel for 1-RTT RST, but NEVER populate allow_cache!
        //    - When TCP_NO_SOCK_PASS_MAX_PPS == 0: DROP immediately (TCP_NO_SOCK).
        u64 prev_nosock = counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK];
        int prev_releases = mock_sock_releases;
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        memset(&mock_tcp_no_sock_global_rl, 0, sizeof(mock_tcp_no_sock_global_rl));
        ack_tcp->psh = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK] == prev_nosock);
        assert(mock_syncookie_calls == 1);
        assert(mock_sock_releases == prev_releases + 1);
        assert(lookup(&map_allow_ip, &ack_ip->saddr) == NULL);

        // Once global orphan ACK budget is exhausted, further orphan ACKs are dropped (read-only saturation).
        mock_tcp_no_sock_global_rl.pps = TCP_NO_SOCK_PASS_MAX_PPS;
        mock_tcp_no_sock_global_rl.next_update = mock_time_ns + NANO_TO_SEC;
        assert(run(ack_pkt, ack_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK] == prev_nosock + 1);
        assert(lookup(&map_allow_ip, &ack_ip->saddr) == NULL);
        u64 sat_nosock_pps = mock_tcp_no_sock_global_rl.pps;
        assert(sat_nosock_pps == TCP_NO_SOCK_PASS_MAX_PPS + 1);
        assert(run(ack_pkt, ack_len) == XDP_DROP);
        assert(mock_tcp_no_sock_global_rl.pps == sat_nosock_pps);

        // Explicit src_ip whitelist rule MUST skip inbound socket check completely (passes ACK and
        // RST without calling bpf_skc_lookup_tcp, and populates allow_cache — e.g. for PREROUTING REDIRECT).
        filter.ip.do_src_ip = 1;
        filter.ip.src_ip = ack_ip->saddr;
        filter.ip.src_cidr = 32;
        int rel_before_wl = mock_sock_releases;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(mock_sock_releases == rel_before_wl);
#ifdef ENABLE_ALLOW_CACHE
        assert(lookup(&map_allow_ip, &ack_ip->saddr) != NULL);
#else
        assert(lookup(&map_allow_ip, &ack_ip->saddr) == NULL);
#endif
        mock_reset_allow_ip();
        ack_tcp->psh = 0;
        ack_tcp->ack = 0;
        ack_tcp->rst = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(mock_sock_releases == rel_before_wl);
        mock_reset_allow_ip();
        ack_tcp->rst = 0;
        ack_tcp->ack = 1;
        filter.ip.do_src_ip = 0;
        filter.ip.src_ip = 0;
        filter.ip.src_cidr = 0;
#else
        assert(run(ack_pkt, ack_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK] == prev_nosock + 1);
        assert(mock_syncookie_calls == 1);
        assert(mock_sock_releases == prev_releases + 1);
        assert(lookup(&map_allow_ip, &ack_ip->saddr) == NULL);
#endif

        // 2. Orphan RST to LISTEN socket -> ALWAYS DROP without calling bpf_tcp_check_syncookie.
        ack_tcp->ack = 0;
        ack_tcp->rst = 1;
        int sc_before_rst = mock_syncookie_calls;
        prev_nosock = counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK];
        assert(run(ack_pkt, ack_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK] == prev_nosock + 1);
        assert(mock_syncookie_calls == sc_before_rst);

        // A valid SYN cookie and half-open sockets may pass, without either cache.
        filter.log = 1;
#ifdef ENABLE_FILTER_LOGGING
        int before_logs = mock_log_submits;
#endif
        u64 before_filter = counters.cnt[XDP_REASON_ALLOW_FILTER];
        ack_tcp->rst = 0;
        ack_tcp->ack = 1;
        mock_syncookie_ret = 0;
        int sc_before_valid = mock_syncookie_calls;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(mock_syncookie_calls == sc_before_valid + 1);
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);
        assert(counters.cnt[XDP_REASON_ALLOW_FILTER] == before_filter + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == before_logs + 1);
        assert(mock_log_event.flags == (FILTER_LOG_FLAG_RULE_SNAPSHOT | FILTER_LOG_FLAG_RULE_ALLOW));
#endif
        // A port-only rule or a catch-all IPv4 /0 is not a source whitelist.
        filter.ip.do_src_ip = 1;
        filter.ip.src_cidr = 0;
        const int pass_only[] = {BPF_TCP_NEW_SYN_RECV, BPF_TCP_SYN_RECV, BPF_TCP_TIME_WAIT,
                           BPF_TCP_FIN_WAIT1, BPF_TCP_FIN_WAIT2, BPF_TCP_CLOSE_WAIT,
                           BPF_TCP_LAST_ACK, BPF_TCP_CLOSING, BPF_TCP_CLOSE, BPF_TCP_SYN_SENT};
        mock_syncookie_ret = -1;
        for (size_t i = 0; i < sizeof(pass_only) / sizeof(pass_only[0]); i++)
        {
            prev_releases = mock_sock_releases;
            mock_sock.state = pass_only[i];
            assert(run(ack_pkt, ack_len) == XDP_PASS);
            assert(!mock_allow[0].used && !mock_allow_ip[0].used);
            assert(mock_sock_releases == prev_releases + 1);
        }
        filter.ip.do_src_ip = 0;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        ack_tcp->rst = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);
        ack_tcp->rst = 0;
        ack_tcp->fin = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);
        ack_tcp->fin = 0;
        fallback = (filter_t){.set = 1, .action = 0, .block_time = 2, .config_idx = 1};
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(mock_syncookie_calls == sc_before_valid + 1);
        int prev_lookups = mock_lookup_calls;
#ifdef ENABLE_ALLOW_CACHE
        assert(mock_allow[0].used && mock_allow_ip[0].used);
        int prev_rules = mock_filter_lookups;
        u64 prev_hits = counters.cnt[XDP_REASON_ALLOW_CACHE];
        // Even after the socket closes, a healthy cache hit skips rules and socket checks.
        mock_has_sock = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        mock_has_sock = 1;
        assert(mock_lookup_calls == prev_lookups && mock_filter_lookups == prev_rules);
        assert(counters.cnt[XDP_REASON_ALLOW_CACHE] == prev_hits + 1);

        // Same policy, two connections. Re-admission after a short ban must
        // never restore the unexpired tuple of the previous grant.
        u64 first_id = mock_allow[0].val.admission_id;
        assert(first_id && mock_allow_ip[0].val.inbound.admission_id == first_id);
        // A grant in transition cannot serve hits or accept another writer.
        // A shorter TTL on a second connection cannot shorten the grant.
        allow_value_t shorter = mock_allow[0].val;
        shorter.expires--;
        shorter.admission_id = 0;
        u64 saved_expiry = mock_allow_ip[0].val.inbound.expires;
        assert(touch_inbound_shield(&map_allow_ip, &ack_ip->saddr, mock_time_ns, &shorter, 0) == first_id);
        assert(mock_allow_ip[0].val.inbound.expires == saved_expiry);
        mock_allow_ip[0].val.inbound.generation = ALLOW_GENERATION_BUSY;
        assert(!tcp_grant_matches_gen(&mock_allow[0].val, &mock_allow_ip[0].val, mock_time_ns, mock_generation));
        assert(!touch_inbound_shield(&map_allow_ip, &ack_ip->saddr, mock_time_ns, &shorter, 0));
        mock_allow_ip[0].val.inbound.generation = mock_generation;
        mock_allow_ip[0].val.inbound.admission_id = 0;
        assert(!tcp_grant_matches_gen(&mock_allow[0].val, &mock_allow_ip[0].val, mock_time_ns, mock_generation));
        assert(!shield_valid(&mock_allow_ip[0].val, mock_time_ns));
        mock_allow_ip[0].val.inbound.admission_id = first_id;
        int bans_before = mock_block_updates;
        ack_tcp->source = htons(54322);
        ack_tcp->dest = htons(8443);
        assert(run(ack_pkt, ack_len) == XDP_DROP && mock_block_updates == bans_before + 1);
        assert(!mock_allow_ip[0].used && mock_allow[0].used);
        blocked = 1;
        expires = mock_time_ns + 2 * NANO_TO_SEC;
        ack_tcp->dest = htons(443);
        ack_tcp->source = htons(54321);
        assert(run(ack_pkt, ack_len) == XDP_DROP);
        mock_time_ns += 3 * NANO_TO_SEC;
        ack_tcp->source = htons(54323);
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        blocked = 0; // TCP re-admission succeeded with the expired key still present.
        u64 second_id = mock_allow_ip[0].val.inbound.admission_id;
        assert(second_id && first_id != second_id);
        ack_tcp->source = htons(54321);
        mock_has_sock = 0;
        prev_hits = counters.cnt[XDP_REASON_ALLOW_CACHE];
        prev_rules = mock_filter_lookups;
        prev_lookups = mock_lookup_calls;
        (void)run(ack_pkt, ack_len);
        assert(counters.cnt[XDP_REASON_ALLOW_CACHE] == prev_hits && !mock_allow[0].used);
        assert(mock_filter_lookups > prev_rules && mock_lookup_calls > prev_lookups);
        mock_has_sock = 1;
        mock_time_ns += NANO_TO_SEC;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(mock_allow[0].val.admission_id == second_id);
        assert(mock_allow_ip[0].val.inbound.expires == mock_allow[0].val.expires);
        fallback = (filter_t){0};

        // Simulate a switch while reading an old bank. Even a matched
        // blocking rule must cause no persistent side effects in this case.
        mock_generation++;
        switch_during_scan = 1;
        filter.action = 0;
        u16 saved_block_time = filter.block_time;
        filter.block_time = 60;
        int saved_blocks = mock_block_updates;
        u64 switched = counters.cnt[XDP_REASON_DROP_POLICY_SWITCH];
        assert(run(ack_pkt, ack_len) == XDP_DROP && !switch_during_scan);
        assert(counters.cnt[XDP_REASON_DROP_POLICY_SWITCH] == switched + 1);
        assert(mock_block_updates == saved_blocks);
        filter.block_time = saved_block_time;

        // Publishing a DROP retires the cached tuple and shield logically, without a sweep.
        mock_generation++;
        filter.action = 0;
        assert(!has_allow_ip_shield(ack_ip, NULL, NULL, mock_time_ns));
        assert(run(ack_pkt, ack_len) == XDP_DROP);
        filter.action = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(mock_allow[0].val.generation == mock_generation);
        assert(mock_allow[0].val.admission_id != second_id);
        assert(mock_allow[0].val.admission_id == mock_allow_ip[0].val.inbound.admission_id);
        assert(mock_allow_ip[0].val.inbound.generation == mock_generation);
#ifndef ENABLE_TCP_JUNK_FILTER
        ack_tcp->ack = 0;
        ack_tcp->syn = ack_tcp->rst = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_allow[0].used);
        ack_tcp->rst = 0;
        ack_tcp->fin = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_allow[0].used);
        ack_tcp->syn = ack_tcp->fin = 0;
        ack_tcp->ack = 1;
#endif

        // A new SYN on the same tuple must not let its handshake ACK inherit
        // an old fast path. Keep the shared shield and unrelated flows intact.
        allow_key4_t old_key = mock_allow[0].key, other_key = old_key;
        other_key.src_port = htons(54320);
        u64 old_exp = mock_allow[0].val.expires;
        assert(update(&map_allow, &other_key, &mock_allow[0].val, BPF_ANY) == 0);
        static const u8 ack_syn_opts[8] = {2, 4, 5, 180, 4, 2, 1, 1};
        memcpy((u8 *)(ack_tcp + 1), ack_syn_opts, sizeof(ack_syn_opts));
        mock_sock.state = BPF_TCP_LISTEN;
        ack_tcp->syn = 1;
        ack_tcp->ack = 0;
        ack_tcp->doff = 7;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + 28);
        assert(run(ack_pkt, ack_len + 8) == XDP_PASS);
        assert(lookup(&map_allow, &old_key) == NULL);
        assert(lookup(&map_allow, &other_key) != NULL);
        assert(mock_allow_ip[0].used && mock_allow_ip[0].val.inbound.expires == old_exp);

        // An explicit source ALLOW skips the socket check, but must also retire the old tuple.
        assert(update(&map_allow, &old_key, lookup(&map_allow, &other_key), BPF_ANY) == 0);
        filter.ip.do_src_ip = 1;
        filter.ip.src_ip = ack_ip->saddr;
        filter.ip.src_cidr = 32;
        prev_lookups = mock_lookup_calls;
        assert(run(ack_pkt, ack_len + 8) == XDP_PASS && mock_lookup_calls == prev_lookups);
        assert(!lookup(&map_allow, &old_key) && lookup(&map_allow, &other_key));
        assert(mock_allow_ip[0].used && mock_allow_ip[0].val.inbound.expires == old_exp);
        filter.ip.do_src_ip = 0;
        ack_tcp->syn = 0;
        ack_tcp->ack = 1;
        ack_tcp->doff = 5;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + sizeof(*ack_tcp));
        mock_sock.state = BPF_TCP_NEW_SYN_RECV;
        prev_lookups = mock_lookup_calls;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_lookup_calls == prev_lookups + 1);
        assert(lookup(&map_allow, &old_key) == NULL);
        assert(mock_allow_ip[0].used && mock_allow_ip[0].val.inbound.expires == old_exp);
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(run(ack_pkt, ack_len) == XDP_PASS && lookup(&map_allow, &old_key));

#if ALLOW_CACHE_MAX_FLOW_BPS > 0 && ALLOW_CACHE_MAX_IP_BPS > 0
        // Equality still hits. Flow excess evicts only this tuple, whereas
        // source excess retires the inbound grant (tested below for PPS).
        mock_use_flow_stats = mock_use_ip_stats = 1;
        mock_flow_stats = (cl_stats_t){.bps = ALLOW_CACHE_MAX_FLOW_BPS - ack_len, .next_update = mock_time_ns + NANO_TO_SEC};
        mock_ip_stats = (cl_stats_t){.bps = ALLOW_CACHE_MAX_IP_BPS - ack_len, .next_update = mock_time_ns + NANO_TO_SEC};
        prev_rules = mock_filter_lookups;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_filter_lookups == prev_rules);
        mock_use_ip_stats = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_filter_lookups > prev_rules);
        assert(!lookup(&map_allow, &old_key) && mock_allow_ip[0].val.inbound.expires);
        mock_use_flow_stats = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS && lookup(&map_allow, &old_key));
#endif
#if ALLOW_CACHE_MAX_FLOW_PPS > 0
        // Exactly at the limit is a hit. Above it, re-scan even when an ALLOW
        // rule still matches, keeping the shared grant and unrelated tuple.
        mock_use_flow_stats = 1;
        mock_flow_stats = (cl_stats_t){.pps = ALLOW_CACHE_MAX_FLOW_PPS - 1, .next_update = mock_time_ns + NANO_TO_SEC};
        prev_rules = mock_filter_lookups;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_filter_lookups == prev_rules);
        assert(mock_flow_stats.pps == ALLOW_CACHE_MAX_FLOW_PPS);
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_filter_lookups > prev_rules);
        assert(!lookup(&map_allow, &old_key) && mock_allow_ip[0].val.inbound.expires);
        mock_flow_stats = (cl_stats_t){0};
        mock_sock.state = BPF_TCP_SYN_RECV;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(!lookup(&map_allow, &old_key) && mock_allow_ip[0].val.inbound.expires);
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(lookup(&map_allow, &old_key) && mock_allow_ip[0].val.inbound.expires);
        allow_value_t *other = lookup(&map_allow, &other_key);
        assert(other && other->admission_id == mock_allow_ip[0].val.inbound.admission_id);
        u64 old_ports = ((u64)other_key.protocol << 32) | ((u64)other_key.dst_port << 16) | other_key.src_port;
        assert(allow_cache_check4(other_key.src_ip, other_key.dst_ip, cache_request(old_ports, ALLOW_CACHE_LOOKUP), mock_time_ns, 0));
        assert(lookup(&map_allow, &other_key));
        mock_use_flow_stats = 0;
#if ALLOW_CACHE_MAX_IP_PPS > 0
        // Source-wide pressure retires both connections. Re-admission
        // under the same policy must not validate the previous sibling.
        u64 shared_id = other->admission_id;
        mock_use_ip_stats = 1;
        mock_ip_stats = (cl_stats_t){.pps = ALLOW_CACHE_MAX_IP_PPS, .next_update = mock_time_ns + NANO_TO_SEC};
        assert(run(ack_pkt, ack_len) == XDP_PASS && !mock_allow_ip[0].val.inbound.expires);
        mock_use_ip_stats = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_allow_ip[0].val.inbound.expires);
        assert(shared_id != mock_allow_ip[0].val.inbound.admission_id);
        assert(!allow_cache_check4(other_key.src_ip, other_key.dst_ip, cache_request(old_ports, ALLOW_CACHE_LOOKUP), mock_time_ns, 0));
#endif
#endif
#if ALLOW_CACHE_MAX_FLOW_BPS > 0
        // Rate DROP before service ALLOW. Cache a fresh tuple under this
        // policy, then reach the inclusive hard threshold in one packet.
        mock_generation++;
        fallback = filter;
        filter = (filter_t){.set = 1, .block_time = 120, .do_flow_bps = 1,
                            .flow_bps = 2ULL * ALLOW_CACHE_MAX_FLOW_BPS};
        assert(run(ack_pkt, ack_len) == XDP_PASS && lookup(&map_allow, &old_key));
        mock_use_flow_stats = 1;
        mock_flow_stats = (cl_stats_t){.bps = filter.flow_bps - ack_len, .next_update = mock_time_ns + NANO_TO_SEC};
        saved_blocks = mock_block_updates;
        assert(run(ack_pkt, ack_len) == XDP_DROP && mock_block_updates == saved_blocks + 1);
        assert(!lookup(&map_allow, &old_key) && !mock_allow_ip[0].used);
        mock_use_flow_stats = 0;
        filter = fallback;
        fallback = (filter_t){0};
#endif
#else
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_lookup_calls == prev_lookups + 1);
#endif
#if defined(ENABLE_ALLOW_CACHE) && ALLOW_CACHE_MAX_IP_PPS > 0
        // A different tuple can exceed the source budget without a cache hit.
        mock_time_ns += 2 * NANO_TO_SEC;
        mock_reset_allow_ip();
        mock_use_ip_stats = 1;
        mock_ip_stats = (cl_stats_t){.pps = ALLOW_CACHE_MAX_IP_PPS, .next_update = mock_time_ns + NANO_TO_SEC};
        shield_value_t trust = {.inbound = {.expires = mock_time_ns + NANO_TO_SEC, .generation = mock_generation, .admission_id = 42}};
        assert(!update(&map_allow_ip, &ack_ip->saddr, &trust, BPF_ANY));
        filter.ip.do_src_ip = 1;
        filter.ip.src_cidr = 32;
        filter.ip.src_ip = ack_ip->saddr;
        filter.allow_time = 0;
#ifdef ENABLE_FILTER_LOGGING
        int sampled = mock_log_submits;
#endif
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_allow_ip[0].val.inbound.expires);
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_allow_ip[0].val.inbound.expires);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == sampled + 1);
#endif
        filter.allow_time = 60;
        filter.ip.do_src_ip = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(!mock_allow_ip[0].val.inbound.expires && !mock_allow[0].used);
        assert(!update(&map_allow_ip, &ack_ip->saddr, &trust, BPF_ANY));
        struct tcphdr saved = *ack_tcp;
        ack_tcp->ack = 0;
        ack_tcp->syn = 1;
        ack_tcp->doff = 7;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + 28);
        mock_sock.state = BPF_TCP_LISTEN;
#ifdef ENABLE_ABUSE_STRIKES
        mock_reset_abuse();
#endif
        assert(run(ack_pkt, ack_len + 8) == XDP_PASS && !mock_allow_ip[0].val.inbound.expires);
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(!update(&map_allow_ip, &ack_ip->saddr, &trust, BPF_ANY));
        struct icmphdr *echo = (void *)ack_tcp;
        *echo = (struct icmphdr){.type = ICMP_ECHO};
        ack_ip->protocol = IPPROTO_ICMP;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + sizeof(*echo));
        assert(run(ack_pkt, sizeof(*ack_eth) + sizeof(*ack_ip) + sizeof(*echo)) == XDP_PASS);
        assert(!mock_allow_ip[0].val.inbound.expires);
        *ack_tcp = saved;
        ack_ip->protocol = IPPROTO_TCP;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + sizeof(*ack_tcp));
        mock_use_ip_stats = 0;
#endif
        // An established socket alone does not authorize either map.
        mock_reset_allow_ip();
        filter.allow_time = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);
        filter.allow_time = 60;
        filter.set = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);
        filter.set = 1;

        // A closed service port shares the exhausted LISTEN budget.
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        mock_tcp_no_sock_global_rl.pps = TCP_NO_SOCK_PASS_MAX_PPS;
        mock_tcp_no_sock_global_rl.next_update = mock_time_ns + NANO_TO_SEC;
#endif
        mock_reset_allow_ip();
        mock_has_sock = 0;
    mock_reset_allow_ip();
#ifdef ENABLE_PORT_SCAN_STRIKES
        mock_reset_port_scan();
#endif
        prev_nosock = counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK];
        assert(run(ack_pkt, ack_len) == XDP_DROP);
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        mock_tcp_no_sock_global_rl.pps = 0;
#endif
        ack_tcp->rst = 1;
        assert(run(ack_pkt, ack_len) == XDP_DROP); // RST+ACK
        ack_tcp->ack = 0;
        assert(run(ack_pkt, ack_len) == XDP_DROP); // RST
        assert(counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK] == prev_nosock + 3);
        ack_tcp->rst = 0;
        ack_tcp->syn = 1;
        ack_tcp->doff = 7;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + 28);
        assert(run(ack_pkt, ack_len + 8) == XDP_PASS);
        ack_tcp->syn = 0;
        ack_tcp->ack = 1;
        ack_tcp->doff = 5;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + 20);
        filter.set = 0; // Default PASS also enforces the orphan policy.
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        assert(mock_tcp_no_sock_global_rl.pps == 0);
        mock_tcp_no_sock_global_rl.pps = TCP_NO_SOCK_PASS_MAX_PPS - 1;
        mock_tcp_no_sock_global_rl.next_update = mock_time_ns + NANO_TO_SEC;
        u64 orphan_pass = counters.cnt[XDP_REASON_PASS_TCP_ORPHAN_ACK];
#ifdef ENABLE_ABUSE_STRIKES
        mock_reset_abuse();
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
        // UDP on the same closed port must leave the final TCP ACK grant intact.
        _Alignas(8) unsigned char closed_udp[sizeof(ack_buf) + 18] = {0};
        memcpy(closed_udp, ack_buf, sizeof(ack_buf));
        struct iphdr *udp_ip = (void *)(closed_udp + 2 + sizeof(*ack_eth));
        struct udphdr *udp = (void *)(udp_ip + 1);
        udp_ip->protocol = IPPROTO_UDP;
        udp_ip->tot_len = htons(sizeof(*udp_ip) + sizeof(*udp) + 18);
        *udp = (struct udphdr){.source = ack_tcp->source, .dest = ack_tcp->dest, .len = htons(sizeof(*udp) + 18)};
        u64 closed_before = counters.cnt[XDP_REASON_PASS_CLOSED_PORT];
        assert(run(closed_udp + 2, sizeof(*ack_eth) + sizeof(*udp_ip) + sizeof(*udp) + 18) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_PASS_CLOSED_PORT] == closed_before + 1);
        assert(mock_tcp_no_sock_global_rl.pps == TCP_NO_SOCK_PASS_MAX_PPS - 1);
#endif
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_PASS_TCP_ORPHAN_ACK] == orphan_pass + 1);
#endif
        assert(run(ack_pkt, ack_len) == XDP_DROP);
#ifdef ENABLE_OUTBOUND_BYPASS
        ack_tcp->dest = htons(42000);
        prev_lookups = mock_lookup_calls;
        assert(run(ack_pkt, ack_len) == XDP_DROP && mock_lookup_calls == prev_lookups + 1);
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
        // A ban on the Nth distinct port wins even when every ACK is over budget.
        mock_reset_port_scan();
        u64 scans = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        for (int k = 0; k < PORT_SCAN_STRIKES; k++)
        {
            ack_tcp->dest = htons(10001 + k);
            assert(run(ack_pkt, ack_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == scans + (k + 1 == PORT_SCAN_STRIKES));
        }
        mock_reset_port_scan();
#endif
        ack_tcp->dest = htons(443);
        filter.set = 1;
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);

#ifdef ENABLE_IPV6
        _Alignas(8) unsigned char ack6_buf[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct tcphdr) + 8] = {0};
        unsigned char *ack6_pkt = ack6_buf + 2;
        struct ethhdr *ack6_eth = (void *)ack6_pkt;
        struct ipv6hdr *ack6_ip = (void *)(ack6_eth + 1);
        struct tcphdr *ack6_tcp = (void *)(ack6_ip + 1);
        size_t ack6_len = sizeof(*ack6_eth) + sizeof(*ack6_ip) + sizeof(*ack6_tcp);

        ack6_eth->h_proto = htons(ETH_P_IPV6);
        ack6_ip->version = 6;
        ack6_ip->payload_len = htons(sizeof(*ack6_tcp));
        ack6_ip->nexthdr = IPPROTO_TCP;
        ack6_ip->hop_limit = 64;
        ack6_ip->saddr.s6_addr[0] = 0x20;
        ack6_ip->saddr.s6_addr[1] = 0x01;
        ack6_ip->saddr.s6_addr[15] = 0x55;
        ack6_ip->daddr.s6_addr[0] = 0x20;
        ack6_ip->daddr.s6_addr[1] = 0x01;
        ack6_ip->daddr.s6_addr[15] = 0x01;
        ack6_tcp->source = htons(54322);
        ack6_tcp->dest = htons(443);
        ack6_tcp->doff = 5;
        ack6_tcp->ack = 1;
        ack6_tcp->window = htons(1024);

        mock_reset_allow_ip();
        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_LISTEN;
        mock_syncookie_ret = -1;
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        memset(&mock_tcp_no_sock_global_rl, 0, sizeof(mock_tcp_no_sock_global_rl));
        assert(run(ack6_pkt, ack6_len) == XDP_PASS);
        u128 ack6_src = 0;
        memcpy(&ack6_src, &ack6_ip->saddr, sizeof(ack6_src));
        assert(lookup(&map_allow_ip6, &ack6_src) == NULL);

        mock_tcp_no_sock_global_rl.pps = TCP_NO_SOCK_PASS_MAX_PPS;
        mock_tcp_no_sock_global_rl.next_update = mock_time_ns + NANO_TO_SEC;
#endif
        prev_nosock = counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK];
        assert(run(ack6_pkt, ack6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK] == prev_nosock + 1);

        mock_syncookie_ret = 0;
        assert(run(ack6_pkt, ack6_len) == XDP_PASS);
        assert(!mock_allow6[0].used && !mock_allow_ip6[0].used);
        mock_sock.state = BPF_TCP_NEW_SYN_RECV;
        assert(run(ack6_pkt, ack6_len) == XDP_PASS);
        assert(!mock_allow6[0].used && !mock_allow_ip6[0].used);
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(run(ack6_pkt, ack6_len) == XDP_PASS);
#ifdef ENABLE_ALLOW_CACHE
        assert(mock_allow6[0].used && mock_allow_ip6[0].used);
        // Same-tick LRU removal and replacement must not reuse the old ID.
        u64 old_id6 = mock_allow6[0].val.admission_id;
        assert(old_id6 && !del_elem(&map_allow_ip6, &ack6_ip->saddr));
        u16 port6 = ack6_tcp->source;
        ack6_tcp->source = htons(54319);
        assert(run(ack6_pkt, ack6_len) == XDP_PASS);
        assert(mock_allow_ip6[0].val.inbound.admission_id != old_id6);
        ack6_tcp->source = port6;
        prev_lookups = mock_lookup_calls;
        assert(run(ack6_pkt, ack6_len) == XDP_PASS && mock_lookup_calls > prev_lookups);
        assert(mock_allow6[0].val.admission_id == mock_allow_ip6[0].val.inbound.admission_id);
        static const u8 ack6_syn_opts[8] = {2, 4, 5, 180, 4, 2, 1, 1};
        memcpy((u8 *)(ack6_tcp + 1), ack6_syn_opts, sizeof(ack6_syn_opts));
        mock_sock.state = BPF_TCP_LISTEN;
        ack6_tcp->syn = 1;
        ack6_tcp->ack = 0;
        ack6_tcp->doff = 7;
        ack6_ip->payload_len = htons(28);
        assert(run(ack6_pkt, ack6_len + 8) == XDP_PASS);
        assert(!mock_allow6[0].used && mock_allow_ip6[0].used);
#ifdef ENABLE_ABUSE_HALF_SYN
        // Closing IPv6 states stay pass-only; sock_ops PASSIVE_ESTABLISHED_CB refunds map_abuse6.
        mock_reset_allow_ip();
        mock_reset_abuse();
        assert(run(ack6_pkt, ack6_len + 8) == XDP_PASS);
        ipv6_track_key_t pending6_key = ipv6_track_key(&ack6_ip->saddr);
        abuse_state_t *pending6 = lookup(&map_abuse6, &pending6_key);
        assert(pending6 && abuse_points(pending6) == ABUSE_WEIGHT_HALF_SYN);
        mock_sock.state = BPF_TCP_FIN_WAIT1;
        ack6_tcp->syn = 0;
        ack6_tcp->ack = 1;
        assert(run(ack6_pkt, ack6_len + 8) == XDP_PASS);
        assert(!mock_allow6[0].used && !mock_allow_ip6[0].used);
        struct bpf_sock_ops skops6_close = {0};
        skops6_close.op = BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB;
        skops6_close.family = 10; // AF_INET6
        memcpy(skops6_close.remote_ip6, &ack6_ip->saddr, sizeof(ack6_ip->saddr));
        assert(xdpfw_sockops(&skops6_close) == 1);
        assert(!pending6->tally);
        mock_sock.state = BPF_TCP_LISTEN;
#endif
        ack6_tcp->syn = 0;
        ack6_tcp->ack = 1;
        ack6_tcp->doff = 5;
        ack6_ip->payload_len = htons(sizeof(*ack6_tcp));
#else
        assert(!mock_allow6[0].used && !mock_allow_ip6[0].used);
#endif
        mock_reset_allow_ip();
        mock_has_sock = 0;
        assert(run(ack6_pkt, ack6_len) == XDP_DROP);
        assert(!mock_allow6[0].used && !mock_allow_ip6[0].used);
        filter.ip.do_src_ip6 = 1;
        memcpy(filter.ip.src_ip6, &ack6_ip->saddr, sizeof(filter.ip.src_ip6));
        ipv6_fill_mask(filter.ip.src_ip6_mask, 128);
        filter.ip.src_ip6_cidr = 128;
        prev_lookups = mock_lookup_calls;
        assert(run(ack6_pkt, ack6_len) == XDP_PASS && mock_lookup_calls == prev_lookups);
#ifdef ENABLE_ALLOW_CACHE
        assert(mock_allow6[0].used && mock_allow_ip6[0].used);
#else
        assert(!mock_allow6[0].used && !mock_allow_ip6[0].used);
#endif
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        memset(&mock_tcp_no_sock_global_rl, 0, sizeof(mock_tcp_no_sock_global_rl));
#endif
#endif

        mock_has_sock = 0;
        mock_syncookie_ret = -1;
        mock_reset_allow_ip();
        filter = (filter_t){0};
    }
#endif

#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
    {
        // Stage 1 NDP parity with ARP: valid NDP (134 RA / 135 NS for my_ip6 / 136 NA)
        // immediately XDP_PASSes with ALLOW_NDP (immune to Stage 7 catch-all DROP/ban),
        // non-my-IP NS drops with DROP_NDP_FILTER, and malformed NDP drops with DROP_NDP_INVALID.
        xdp_rodata_cfg_t saved_rodata = xdp_rodata_cfg;
        memset(&xdp_rodata_cfg, 0, sizeof(xdp_rodata_cfg));
        xdp_rodata_cfg.ndp_enabled = 1;
        xdp_rodata_cfg.my_ip6_cnt = 1;
        unsigned char my_v6[16] = {0};
        my_v6[0] = 0x20;
        my_v6[1] = 0x01;
        my_v6[15] = 0x01;
        memcpy(&xdp_rodata_cfg.my_ip6s[0], my_v6, sizeof(my_v6));

        // Catch-all Stage 7 DROP + block_time > 0 rule must NOT catch or ban valid NDP.
        filter = (filter_t){.set = 1, .action = 0, .block_time = 120};
        int prev_block_updates = mock_block_updates;

        // Keep the NS target 4-byte aligned but off an 8-byte boundary.
        _Alignas(16) unsigned char ndp_buf[6 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + 24] = {0};
        unsigned char *ndp_pkt = ndp_buf + 6;
        struct ethhdr *ndp_eth = (void *)ndp_pkt;
        struct ipv6hdr *ndp_ip6 = (void *)(ndp_eth + 1);
        struct icmp6hdr *ndp_h = (void *)(ndp_ip6 + 1);
        size_t ndp_len = sizeof(*ndp_eth) + sizeof(*ndp_ip6) + 24;

        ndp_eth->h_proto = htons(ETH_P_IPV6);
        ndp_ip6->version = 6;
        ndp_ip6->payload_len = htons(24);
        ndp_ip6->nexthdr = IPPROTO_ICMPV6;
        ndp_ip6->hop_limit = 255;
        ndp_ip6->saddr.s6_addr[0] = 0xfe;
        ndp_ip6->saddr.s6_addr[1] = 0x80;
        ndp_ip6->saddr.s6_addr[15] = 0x01;
        ndp_ip6->daddr.s6_addr[0] = 0xff;
        ndp_ip6->daddr.s6_addr[1] = 0x02;
        ndp_ip6->daddr.s6_addr[15] = 0x01;

        // 1) NS (135) targeting my_ip6 -> XDP_PASS + ALLOW_NDP (not PASS_DEFAULT_ICMP / DROP_FILTER).
        ndp_h->icmp6_type = 135;
        ndp_h->icmp6_code = 0;
        memcpy((unsigned char *)ndp_h + 8, my_v6, sizeof(my_v6));
        u64 prev_allow_ndp = counters.cnt[XDP_REASON_ALLOW_NDP];
        u64 prev_pass_def = counters.cnt[XDP_REASON_PASS_DEFAULT_ICMP];
        u64 prev_drop_flt = counters.cnt[XDP_REASON_DROP_FILTER];
        assert(run(ndp_pkt, ndp_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_NDP] == prev_allow_ndp + 1);
        assert(counters.cnt[XDP_REASON_PASS_DEFAULT_ICMP] == prev_pass_def);
        assert(counters.cnt[XDP_REASON_DROP_FILTER] == prev_drop_flt);
        assert(mock_block_updates == prev_block_updates);

        // 2) NS (135) targeting another host's IPv6 -> XDP_DROP + DROP_NDP_FILTER.
        unsigned char other_v6[16] = {0};
        other_v6[0] = 0x20;
        other_v6[1] = 0x01;
        other_v6[15] = 0x99;
        memcpy((unsigned char *)ndp_h + 8, other_v6, sizeof(other_v6));
        u64 prev_ndp_flt = counters.cnt[XDP_REASON_DROP_NDP_FILTER];
        u64 prev_ndp_inv = counters.cnt[XDP_REASON_DROP_NDP_INVALID];
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_NDP_FILTER] == prev_ndp_flt + 1);
        assert(counters.cnt[XDP_REASON_DROP_NDP_INVALID] == prev_ndp_inv);

        // 3) Malformed NDP (hop_limit != 255) -> XDP_DROP + DROP_NDP_INVALID.
        ndp_ip6->hop_limit = 64;
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_NDP_INVALID] == prev_ndp_inv + 1);
        ndp_ip6->hop_limit = 255;

        // 4) Valid RA (134) and NA (136) -> XDP_PASS + ALLOW_NDP;
        //    truncated RA (< 16B) and NA with unspecified :: source -> DROP_NDP_INVALID.
        ndp_h->icmp6_type = 134;
        assert(run(ndp_pkt, ndp_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_NDP] == prev_allow_ndp + 2);
        ndp_ip6->payload_len = htons(12);
        assert(run(ndp_pkt, sizeof(*ndp_eth) + sizeof(*ndp_ip6) + 12) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_NDP_INVALID] == prev_ndp_inv + 2);
        ndp_ip6->payload_len = htons(24);
        // Check both edges of fe80::/10 and a matching second byte under another prefix.
        ndp_ip6->saddr.s6_addr[1] = 0xbf;
        assert(run(ndp_pkt, ndp_len) == XDP_PASS);
        ndp_ip6->saddr.s6_addr[1] = 0xc0;
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        ndp_ip6->saddr.s6_addr[1] = 0x7f;
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        ndp_ip6->saddr.s6_addr[1] = 0x80;
        ndp_ip6->saddr.s6_addr[0] = 0xfd;
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_ALLOW_NDP] == prev_allow_ndp + 3);
        assert(counters.cnt[XDP_REASON_DROP_NDP_INVALID] == prev_ndp_inv + 5);
        ndp_ip6->saddr.s6_addr[0] = 0xfe;
        ndp_h->icmp6_type = 136;
        assert(run(ndp_pkt, ndp_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_NDP] == prev_allow_ndp + 4);
        memset(&ndp_ip6->saddr, 0, sizeof(ndp_ip6->saddr));
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_NDP_INVALID] == prev_ndp_inv + 6);

        // Each 32-bit word alone makes the NA source nonzero.
        for (int i = 0; i < 4; i++)
        {
            ndp_ip6->saddr.s6_addr32[i] = htonl(2);
            assert(run(ndp_pkt, ndp_len) == XDP_PASS);
            ndp_ip6->saddr.s6_addr32[i] = 0;
        }

        assert(counters.cnt[XDP_REASON_ALLOW_NDP] == prev_allow_ndp + 8);
        // When rodata overflows, match the full NS target against the fallback map.
        ndp_h->icmp6_type = 135;
        xdp_rodata_cfg.my_ip6_overflow = 1;
        mock_ndp_enabled_val = mock_my_ip6_enabled = 1;
        memcpy(&mock_my_ip6_entry, other_v6, sizeof(other_v6));
        assert(run(ndp_pkt, ndp_len) == XDP_PASS);
        ndp_pkt[ndp_len - 1] ^= 1;
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_NDP_FILTER] == prev_ndp_flt + 2);
        ndp_ip6->payload_len = htons(23);
        assert(run(ndp_pkt, ndp_len - 1) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_NDP_INVALID] == prev_ndp_inv + 7);
        mock_ndp_enabled_val = mock_my_ip6_enabled = 0;

        // 5) Stage 1 NDP runs before Stage 2 map_block6 / map_range_drop6 (mirroring Stage 0 ARP):
        //    valid NS targeting my_ip6 still passes even when blocked/range-dropped, while
        //    non-NDP ICMPv6 (Echo 128) continues to Stage 2 and drops as BLOCK_MAP / IP_RANGE.
        ndp_ip6->payload_len = htons(24);
        ndp_pkt[ndp_len - 1] ^= 1;
        memcpy(ndp_pkt + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + 8, my_v6, sizeof(my_v6));
        xdp_rodata_cfg.my_ip6_overflow = 0;
        u64 range6_val = 0;
        mock_range6 = &range6_val;
        blocked = 1;
        expires = mock_time_ns + 60ULL * NANO_TO_SEC;
        ndp_h->icmp6_type = 135;
        assert(run(ndp_pkt, ndp_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_NDP] == prev_allow_ndp + 10);
        u64 prev_blk_ndp = counters.cnt[XDP_REASON_DROP_BLOCK_MAP];
        ndp_h->icmp6_type = 128;
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_BLOCK_MAP] == prev_blk_ndp + 1);
        blocked = 0;
        // Permanent (0) and active (> now) IPv6 range drop entries drop as IP_RANGE; expired entries pass Stage 2.
        u64 prev_range6 = counters.cnt[XDP_REASON_DROP_IP_RANGE];
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_IP_RANGE] == prev_range6 + 1);
        range6_val = mock_time_ns + 60ULL * NANO_TO_SEC;
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_IP_RANGE] == prev_range6 + 2);
        range6_val = mock_time_ns - 1;
        u64 prev_icmp6_inv = counters.cnt[XDP_REASON_DROP_ICMP6_INVALID];
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_IP_RANGE] == prev_range6 + 2);
        assert(counters.cnt[XDP_REASON_DROP_ICMP6_INVALID] == prev_icmp6_inv + 1);
        mock_range6 = NULL;

        filter = (filter_t){0};
        xdp_rodata_cfg = saved_rodata;
    }
#endif

    // Broadcast DHCPv4 server reply (UDP 67 -> 68 to 255.255.255.255) passes Stage 1 & Stage 6;
    // other broadcast UDP still drops in Stage 1 (with ARP filter) or Stage 6 (without ARP filter).
    {
        xdp_rodata_cfg_t saved_rodata = xdp_rodata_cfg;
        _Alignas(8) u8 dbuf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + 32] = {0};
        u8 *dpkt = dbuf + 2;
        struct ethhdr *de = (struct ethhdr *)dpkt;
        struct iphdr *dip = (struct iphdr *)(de + 1);
        struct udphdr *dudp = (struct udphdr *)(dip + 1);
        size_t dlen = sizeof(*de) + sizeof(*dip) + sizeof(*dudp) + 32;
        de->h_proto = htons(ETH_P_IP);
        dip->version = 4;
        dip->ihl = 5;
        dip->ttl = 64;
        dip->tot_len = htons((u16)(sizeof(*dip) + sizeof(*dudp) + 32));
        dip->protocol = IPPROTO_UDP;
        dip->saddr = htonl(0xC6336401u);
        dip->daddr = 0xFFFFFFFFU;
        dudp->source = htons(67);
        dudp->dest = htons(68);
        dudp->len = htons((u16)(sizeof(*dudp) + 32));
        filter = (filter_t){.set = 1, .action = 1};
        xdp_rodata_cfg.arp_enabled = 1;
        xdp_rodata_cfg.my_ip_cnt = 1;
        xdp_rodata_cfg.my_ips[0] = htonl(0xCB007101u);

        int bblks = mock_block_updates;
        assert(run(dpkt, dlen) == XDP_PASS);
        assert(mock_block_updates == bblks);

        // Non-DHCP broadcast UDP drops as L3_MCAST_BCAST when ARP filter is enabled.
        dudp->source = htons(12345);
        dudp->dest = htons(54321);
        u64 prev_l3_mcast = counters.cnt[XDP_REASON_DROP_L3_MCAST_BCAST];
        assert(run(dpkt, dlen) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MCAST_BCAST] == prev_l3_mcast + 1);

        // Foreign unicast IPv4 drops as L3_NOT_MY_IP when ARP filter is enabled.
        dip->daddr = htonl(0xCB007102u);
        u64 prev_not_my = counters.cnt[XDP_REASON_DROP_L3_NOT_MY_IP];
        assert(run(dpkt, dlen) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_NOT_MY_IP] == prev_not_my + 1);
        dip->daddr = 0xFFFFFFFFU;

        // Without ARP filter, non-DHCP broadcast drops in Stage 6 as UDP_MCAST_DST.
        xdp_rodata_cfg.arp_enabled = 0;
        u64 prev_mcast = counters.cnt[XDP_REASON_DROP_UDP_MCAST_DST];
        assert(run(dpkt, dlen) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_UDP_MCAST_DST] == prev_mcast + 1);

        filter = (filter_t){0};
        xdp_rodata_cfg = saved_rodata;
    }

#ifdef ENABLE_IPV6
    // Stage 1 rejects mapped addresses and special destinations before fragments.
    {
        _Alignas(8) u8 m6buf[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr)] = {0};
        u8 *m6pkt = m6buf + 2;
        struct ethhdr *me = (struct ethhdr *)m6pkt;
        struct ipv6hdr *mip6 = (struct ipv6hdr *)(me + 1);
        struct udphdr *mudp = (struct udphdr *)(mip6 + 1);
        size_t m6len = sizeof(*me) + sizeof(*mip6) + sizeof(*mudp);
        me->h_proto = htons(ETH_P_IPV6);
        mip6->version = 6;
        mip6->hop_limit = 64;
        mip6->payload_len = htons(sizeof(*mudp));
        mip6->nexthdr = IPPROTO_UDP;
        mip6->saddr.in6_u.u6_addr32[2] = htonl(0x0000ffffu);
        mip6->saddr.in6_u.u6_addr32[3] = htonl(0xC6336401u);
        mip6->daddr.in6_u.u6_addr32[0] = htonl(0x20010db8u);
        mip6->daddr.in6_u.u6_addr32[3] = htonl(1);
        mudp->source = htons(12345);
        mudp->dest = htons(54321);
        mudp->len = htons(sizeof(*mudp));
        filter = (filter_t){.set = 1, .action = 1};
        u64 prev_mal = counters.cnt[XDP_REASON_DROP_L3_MALFORMED];
        assert(run(m6pkt, m6len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_mal + 1);

        mip6->nexthdr = IPPROTO_FRAGMENT;
        struct in6_addr mapped = mip6->saddr;
        mip6->saddr = mip6->daddr;
        mip6->daddr = mapped;
        assert(run(m6pkt, m6len) == XDP_DROP);
        memset(&mip6->daddr, 0, sizeof(mip6->daddr));
        assert(run(m6pkt, m6len) == XDP_DROP); // ::
        mip6->daddr.s6_addr32[3] = htonl(1);
        assert(run(m6pkt, m6len) == XDP_DROP); // ::1
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_mal + 4);

        // ::2 and an address with only the second word set must reach the fragment check.
        u64 prev_frag = counters.cnt[XDP_REASON_DROP_L3_FRAG];
        mip6->daddr.s6_addr32[3] = htonl(2);
        assert(run(m6pkt, m6len) == XDP_DROP);
        mip6->daddr.s6_addr32[3] = 0;
        mip6->daddr.s6_addr32[1] = htonl(1);
        assert(run(m6pkt, m6len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_FRAG] == prev_frag + 2);

        // Unspecified source :: drops as L3_FRAG for Fragment headers and L3_MALFORMED for UDP.
        memset(&mip6->saddr, 0, sizeof(mip6->saddr));
        mip6->nexthdr = IPPROTO_FRAGMENT;
        assert(run(m6pkt, m6len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_FRAG] == prev_frag + 3);
        mip6->nexthdr = IPPROTO_UDP;
        assert(run(m6pkt, m6len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_mal + 5);
        filter = (filter_t){0};
    }
#endif

#if defined(ENABLE_UDP_JUNK_FILTER) && defined(ENABLE_WG_PREFILTER)
    // WireGuard prefilter on UDP 51820: accepts valid type 1..4 lengths (including non-zero
    // reserved bytes for WARP/Xray/mihomo) and drops malformed types or lengths as WG_INVALID.
    {
        _Alignas(8) u8 wbuf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + 160] = {0};
        u8 *wpkt = wbuf + 2;
        struct ethhdr *we = (struct ethhdr *)wpkt;
        struct iphdr *wip = (struct iphdr *)(we + 1);
        struct udphdr *wudp = (struct udphdr *)(wip + 1);
        u8 *wpay = (u8 *)(wudp + 1);
        we->h_proto = htons(ETH_P_IP);
        wip->version = 4;
        wip->ihl = 5;
        wip->ttl = 64;
        wip->protocol = IPPROTO_UDP;
        wip->saddr = htonl(0xC6336421u);
        wip->daddr = htonl(0xCB007101u);
        wudp->source = htons(51820);
        wudp->dest = htons(51820);
        filter = (filter_t){.set = 1, .action = 1};

        static const struct { u8 type; u8 rsv; u16 pay_len; int pass; } wg_cases[] = {
            {1, 0x00, 148, 1}, // Handshake Initiation (standard)
            {1, 0x5a, 148, 1}, // Handshake Initiation (non-zero reserved bytes: WARP/Xray/mihomo)
            {2, 0x00,  92, 1}, // Handshake Response
            {3, 0x00,  64, 1}, // Cookie Reply
            {4, 0x00,  32, 1}, // Transport Data (keepalive)
            {4, 0x7f,  96, 1}, // Transport Data (payload)
            {0, 0x00, 148, 0}, // Invalid type 0
            {5, 0x00, 148, 0}, // Invalid type 5
            {1, 0x00, 147, 0}, // Wrong length for type 1
            {2, 0x00,  96, 0}, // Wrong length for type 2
            {3, 0x00,  63, 0}, // Wrong length for type 3
            {4, 0x00,  31, 0}, // Short transport data
        };
        for (size_t i = 0; i < sizeof(wg_cases) / sizeof(*wg_cases); i++)
        {
            memset(wpay, 0, 160);
            wpay[0] = wg_cases[i].type;
            wpay[1] = wg_cases[i].rsv;
            wip->tot_len = htons((u16)(sizeof(*wip) + sizeof(*wudp) + wg_cases[i].pay_len));
            wudp->len = htons((u16)(sizeof(*wudp) + wg_cases[i].pay_len));
            size_t wlen = sizeof(*we) + sizeof(*wip) + sizeof(*wudp) + wg_cases[i].pay_len;
            u64 prev_wg = counters.cnt[XDP_REASON_DROP_UDP_WG_INVALID];
            int verdict = run(wpkt, wlen);
            if (wg_cases[i].pass)
            {
                assert(verdict == XDP_PASS);
            }
            else
            {
                assert(verdict == XDP_DROP);
                assert(counters.cnt[XDP_REASON_DROP_UDP_WG_INVALID] == prev_wg + 1);
                // Reset source IP so abuse escalation does not interfere with later subcases.
                wip->saddr = htonl(0xC6336421u + (u32)i + 1);
            }
        }
        filter = (filter_t){0};
    }
#endif

#if defined(ENABLE_FILTERS) && defined(ENABLE_TCP_JUNK_FILTER) && (JUNK_FILTER_BLOCK_TIME > 0)
    // Explicit trusted sources (map_trusted_ip / map_trusted_ip6) must still have Stage 5
    // junk packets dropped, but must never be auto-banned in map_block / map_block6.
    // A more-specific /32 DROP override (val = 0) inside a trusted /24 CIDR must still be banned.
    {
        mock_reset_trusted_ips();
        // Trust 198.51.100.0/24 (val = 1), but explicitly drop 198.51.100.5/32 (val = 0).
        mock_trusted_ip[0] = (typeof(mock_trusted_ip[0])){
            .used = 1, .key = {.prefix_len = 24, .data = htonl(0xC6336400u)}, .val = 1};
        mock_trusted_ip[1] = (typeof(mock_trusted_ip[1])){
            .used = 1, .key = {.prefix_len = 32, .data = htonl(0xC6336405u)}, .val = 0};

        _Alignas(4) u8 jp_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr)] = {0};
        u8 *jp = jp_buf + 2;
        size_t jp_len = sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr);
        struct ethhdr *je = (void *)jp;
        struct iphdr *jip = (void *)(je + 1);
        struct tcphdr *jt = (void *)(jip + 1);
        je->h_proto = htons(ETH_P_IP);
        jip->version = 4;
        jip->ihl = 5;
        jip->ttl = 64;
        jip->protocol = IPPROTO_TCP;
        jip->daddr = htonl(0xCB007101u);
        jip->tot_len = htons(sizeof(*jip) + sizeof(*jt));
        jt->source = htons(54321);
        jt->dest = htons(23); // TCP_JUNK_PORTS
        jt->doff = 5;
        jt->syn = 1;
        jt->window = htons(65535);

        // Trusted .10: dropped as TCP_JUNK_PORT, never banned.
        jip->saddr = htonl(0xC633640Au);
        int prev_bans = mock_block_updates;
        u64 prev_junk = counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT];
        assert(run(jp, jp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT] == prev_junk + 1);
        assert(mock_block_updates == prev_bans);

        // Overridden .5 (/32 val=0 inside /24 val=1): dropped AND banned.
        jip->saddr = htonl(0xC6336405u);
        assert(run(jp, jp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT] == prev_junk + 2);
        assert(mock_block_updates == prev_bans + 1);

#ifdef ENABLE_IPV6
        u8 t6_bytes[16] = {0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0x10};
        lpm_trie_key6_t tk6 = {.prefix_len = 64};
        memcpy(tk6.data, t6_bytes, sizeof(tk6.data));
        ipv6_mask_prefix(tk6.data, 64);
        mock_trusted_ip6[0] = (typeof(mock_trusted_ip6[0])){.used = 1, .key = tk6, .val = 1};

        _Alignas(4) u8 jp6_buf[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct tcphdr)] = {0};
        u8 *jp6 = jp6_buf + 2;
        size_t jp6_len = sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct tcphdr);
        struct ethhdr *je6 = (void *)jp6;
        struct ipv6hdr *jip6 = (void *)(je6 + 1);
        struct tcphdr *jt6 = (void *)(jip6 + 1);
        je6->h_proto = htons(ETH_P_IPV6);
        jip6->version = 6;
        jip6->hop_limit = 64;
        jip6->nexthdr = IPPROTO_TCP;
        jip6->payload_len = htons(sizeof(*jt6));
        memcpy(&jip6->saddr, t6_bytes, 16);
        jip6->daddr.in6_u.u6_addr8[0] = 0x20;
        jip6->daddr.in6_u.u6_addr8[1] = 0x01;
        jip6->daddr.in6_u.u6_addr8[2] = 0x0d;
        jip6->daddr.in6_u.u6_addr8[3] = 0xb8;
        jip6->daddr.in6_u.u6_addr8[15] = 0x01;
        jt6->source = htons(54321);
        jt6->dest = htons(23);
        jt6->doff = 5;
        jt6->syn = 1;
        jt6->window = htons(65535);

        prev_bans = mock_block_updates;
        prev_junk = counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT];
        assert(run(jp6, jp6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT] == prev_junk + 1);
        assert(mock_block_updates == prev_bans);
#endif
        mock_reset_trusted_ips();
    }
#endif

    puts("Prefilter packet regression tests passed.");
    return 0;
}
