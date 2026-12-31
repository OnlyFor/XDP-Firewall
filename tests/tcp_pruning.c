// Reuse the packet harness with its own fresh maps and clock.
#include "packets_harness.h"

int compile_tcp_case(unsigned code, filter_t *out);

// Reachability depends on the flags, not the rule. Probe once per wire
// combination. Use valid MSS and SACK-Permitted options in both probes.
static const u8 tcp_options[] = {2, 4, 5, 180, 4, 2, 0, 0};
enum { TCP_LEN = sizeof(struct tcphdr) + sizeof(tcp_options) };
static void probe_tcp(int v6, u16 port, int reachable[256])
{
    _Alignas(8) u8 storage[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + TCP_LEN] = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    struct tcphdr *tcp;
    if (v6)
    {
        struct ipv6hdr *ip = (void *)(eth + 1);
        eth->h_proto = htons(ETH_P_IPV6);
        *ip = (struct ipv6hdr){.version = 6, .hop_limit = 64, .nexthdr = IPPROTO_TCP, .payload_len = htons(TCP_LEN)};
        ip->saddr.s6_addr[0] = ip->daddr.s6_addr[0] = 0x20;
        ip->saddr.s6_addr[15] = 1;
        ip->daddr.s6_addr[15] = 2;
        tcp = (void *)(ip + 1);
    }
    else
    {
        struct iphdr *ip = (void *)(eth + 1);
        eth->h_proto = htons(ETH_P_IP);
        *ip = (struct iphdr){.version = 4, .ihl = 5, .ttl = 64, .protocol = IPPROTO_TCP,
                             .tot_len = htons(sizeof(*ip) + TCP_LEN),
                             .saddr = htonl(0xc0000201), .daddr = htonl(0xcb007101)};
        tcp = (void *)(ip + 1);
    }
    *tcp = (struct tcphdr){.source = htons(53001), .dest = htons(port), .window = htons(4096),
                           .doff = TCP_LEN / 4, .urg_ptr = htons(1)};
    memcpy(tcp + 1, tcp_options, sizeof(tcp_options));
    for (int flags = 0; flags < 512; flags++)
    {
        ((u8 *)tcp)[12] = ((TCP_LEN / 4) << 4) | (flags >> 8); // AE is not a rule field.
        ((u8 *)tcp)[13] = (u8)flags;
        blocked = 0;
        mock_time_ns += 2 * NANO_TO_SEC;
        int before = mock_filter_lookups;
        run(eth, (u8 *)tcp + TCP_LEN - (u8 *)eth);
        reachable[flags & 255] |= mock_filter_lookups != before;
    }
}

int compile_port_case(int tcp, char *source, char *dest, int syn, int ack, filter_t *out);

// Compare an explicit source ALLOW followed by DROP with the policy
// actually retained by the loader. Age out strikes and invalidate caches
// between runs so the second packet cannot inherit the first verdict.
static int port_verdict(int tcp, u16 sport, u16 dport, int flags)
{
    _Alignas(8) u8 storage[80] = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    struct iphdr *ip = (void *)(eth + 1);
    // Include enough payload to pass the independent QUIC short-header floor.
    u16 len = sizeof(*ip) + (tcp ? TCP_LEN : sizeof(struct udphdr) + 18);
    eth->h_proto = htons(ETH_P_IP);
    *ip = (struct iphdr){.version = 4, .ihl = 5, .ttl = 64, .tot_len = htons(len),
                         .protocol = tcp ? IPPROTO_TCP : IPPROTO_UDP,
                         .saddr = htonl(0xc633640a), .daddr = htonl(0xcb007101)};
    if (tcp)
    {
        struct tcphdr *th = (void *)(ip + 1);
        *th = (struct tcphdr){.source = htons(sport), .dest = htons(dport), .doff = TCP_LEN / 4,
                              .window = htons(4096), .seq = htonl(1), .ack_seq = htonl(2)};
        memcpy(th + 1, tcp_options, sizeof(tcp_options));
        ((u8 *)th)[13] = flags;
    }
    else
    {
        struct udphdr *uh = (void *)(ip + 1);
        *uh = (struct udphdr){.source = htons(sport), .dest = htons(dport), .len = htons(len - sizeof(*ip))};
    }
    blocked = 0;
    mock_generation++;
    mock_time_ns += 1000ULL * NANO_TO_SEC;
    return run(eth, sizeof(*eth) + len);
}

static void check_ports(int tcp, char *source, char *dest, int syn, int ack,
                        u16 sport, u16 dport, int expect_dead, int expect_pass)
{
    filter_t raw;
    int dead = compile_port_case(tcp, source, dest, syn, ack, &raw);
    assert(dead == expect_dead);
    fallback = (filter_t){.set = 1, .enabled = 1, .action = 0, .config_idx = 1};
    for (int flags = 0; flags < (tcp ? 256 : 1); flags++)
    {
        filter = raw;
        int before = port_verdict(tcp, sport, dport, flags);
        filter = dead ? fallback : raw;
        int after = port_verdict(tcp, sport, dport, flags);
        assert(before == after);
        if ((!tcp || flags == 0x12) && (before == XDP_PASS) != expect_pass)
            fprintf(stderr, "tcp=%d %u -> %u syn=%d ack=%d expected pass=%d\n", tcp, sport, dport, syn, ack, expect_pass);
        if (!tcp || flags == 0x12) assert((before == XDP_PASS) == expect_pass);
    }
}

static void test_port_pruning(void)
{
    int tcp_junk = 0, udp_junk = 0, bypass = 0;
#ifdef ENABLE_TCP_JUNK_FILTER
    tcp_junk = 1;
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
    udp_junk = 1;
#endif
#ifdef ENABLE_OUTBOUND_BYPASS
    bypass = 1;
#endif
    for (int syn = -1; syn <= 1; syn++)
    {
        for (int ack = -1; ack <= 1; ack++)
        {
            int synack = syn != 0 && ack != 0;
            // ACK without SYN reaches the scan even on a junk destination.
            int ack_only = syn != 1 && ack != 0;
            check_ports(1, "55000", "37215", syn, ack, 55000, 37215,
                        tcp_junk && !ack_only && (bypass || !synack), synack && !(tcp_junk && bypass));
            check_ports(1, "55000", "23", syn, ack, 55000, 23, tcp_junk && !ack_only, synack && !tcp_junk);
        }
    }
    check_ports(1, "52-54", "37215", -1, -1, 53, 37215, 0, !(tcp_junk && bypass));
    check_ports(1, NULL, "23", -1, -1, 53, 23, 0, !tcp_junk);
    check_ports(1, "55000", "49664-49670", -1, -1, 55000, 49670, 0, !(tcp_junk && bypass));
    check_ports(1, NULL, "443", 1, 1, 55000, 443, tcp_junk, !tcp_junk);
    check_ports(1, NULL, "53", 1, 1, 55000, 53, tcp_junk && bypass, !(tcp_junk && bypass));
    check_ports(0, "53", "443", -1, -1, 53, 443, udp_junk, !udp_junk);
    check_ports(0, "123", "443", -1, -1, 123, 443, udp_junk, !udp_junk);
    check_ports(0, "53", "53", -1, -1, 53, 53, 0, 1);
    check_ports(0, "53", "52-54", -1, -1, 53, 53, 0, 1);
    check_ports(0, "53", "54-1023", -1, -1, 53, 1023, udp_junk, !udp_junk);
    check_ports(0, "53", "1023-1024", -1, -1, 53, 1024, 0, 1);
    check_ports(0, "52-54", "443", -1, -1, 54, 443, 0, 1);
    check_ports(0, "53", NULL, -1, -1, 53, 5000, 0, 1);
    check_ports(0, "1900", NULL, -1, -1, 1900, 5000, udp_junk, !udp_junk);
    check_ports(0, "52-54", "5060", -1, -1, 53, 5060, udp_junk, !udp_junk);
    check_ports(0, "55000", "5060", -1, -1, 55000, 5060, udp_junk, !udp_junk);
}

int main(void)
{
    int reachable[256] = {0};
    probe_tcp(0, 443, reachable);
#ifdef ENABLE_OUTBOUND_BYPASS
    u16 port = 42000;
#else
    u16 port = 8443;
#endif
    probe_tcp(0, port, reachable);
#ifdef ENABLE_IPV6
    int v6[256] = {0};
    probe_tcp(1, 443, v6);
    probe_tcp(1, port, v6);
    assert(!memcmp(reachable, v6, sizeof(v6)));
#endif

    // An omitted flag places no constraint on either wire value.
    struct iphdr ip = {.version = 4, .ttl = 64};
    struct tcphdr tcp = {0};
    fallback = (filter_t){.set = 1, .action = 1, .config_idx = 1};
    int pruned = 0;
    for (unsigned code = 0; code < 6561; code++) // 3^8
    {
        int dead = compile_tcp_case(code, &filter);
        unsigned mask = 0, value = 0, digits = code;
        for (int bit = 0; bit < 8; bit++, digits /= 3)
        {
            if (digits % 3) mask |= 1U << bit;
            if (digits % 3 == 2) value |= 1U << bit;
        }
        int live = 0;
        for (unsigned flags = 0; flags < 256; flags++)
        {
            ((u8 *)&tcp)[13] = flags;
            rule_ctx_t ctx = {.iph = &ip, .tcph = &tcp};
            process_rule(0, &ctx);
            assert(ctx.matched == ((flags & mask) == value));
            if (!reachable[flags]) continue;
            live |= ctx.matched;
            // The raw rule drops, and the next rule allows. Skipping this
            // rule must preserve the first matching action on every path.
            if (!ctx.matched) process_rule(1, &ctx);
            assert(ctx.matched);
            if (dead) assert(ctx.action == fallback.action);
        }
        pruned += dead;
        if (dead != !live)
        {
            fprintf(stderr, "TCP ternary rule %u: mask=%02x value=%02x dead=%d reachable=%d\n",
                    code, mask, value, dead, live);
            assert(dead == !live);
        }
    }
    // Pin the independently verified baseline as well as comparing both
    // implementations. A shared predicate change can affect both at once.
#ifdef ENABLE_TCP_JUNK_FILTER
#ifdef ENABLE_OUTBOUND_BYPASS
    assert(pruned == 3489);
#else
    assert(pruned == 3345);
#endif
#else
    assert(pruned == 0);
#endif
    test_port_pruning();
    printf("TCP/UDP ports and TCP pruning: 6561 rules x 256 flag combinations, %d pruned.\n", pruned);
}
