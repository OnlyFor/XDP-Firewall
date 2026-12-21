// Reuse the packet harness with its own fresh maps and clock.
#define main packet_tests_main
#include "packets.c"
#undef main

int compile_tcp_case(unsigned code, filter_t *out);

// Reachability depends on the flags, not the rule. Probe once per wire
// combination. A nonempty TCP option area allows legitimate pure SYNs.
static void probe_tcp(int v6, u16 port, int reachable[256])
{
    _Alignas(8) u8 storage[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + 24] = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    struct tcphdr *tcp;
    if (v6)
    {
        struct ipv6hdr *ip = (void *)(eth + 1);
        eth->h_proto = htons(ETH_P_IPV6);
        *ip = (struct ipv6hdr){.version = 6, .hop_limit = 64, .nexthdr = IPPROTO_TCP, .payload_len = htons(24)};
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
                             .tot_len = htons(sizeof(*ip) + 24),
                             .saddr = htonl(0xc0000201), .daddr = htonl(0xcb007101)};
        tcp = (void *)(ip + 1);
    }
    *tcp = (struct tcphdr){.source = htons(53001), .dest = htons(port), .window = htons(4096),
                           .doff = 6, .urg_ptr = htons(1)};
    for (int flags = 0; flags < 512; flags++)
    {
        ((u8 *)tcp)[12] = (6 << 4) | (flags >> 8); // AE is not a rule field.
        ((u8 *)tcp)[13] = (u8)flags;
        blocked = 0;
        mock_time_ns += 2 * NANO_TO_SEC;
        int before = mock_filter_lookups;
        run(eth, (u8 *)tcp + 24 - (u8 *)eth);
        reachable[flags & 255] |= mock_filter_lookups != before;
    }
}

int main(void)
{
    int reachable[256] = {0};
    probe_tcp(0, 443, reachable);
#ifdef ENABLE_OUTBOUND_BYPASS
    u16 port = OUTBOUND_PORT_MIN;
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
    assert(pruned == 3345);
#else
    assert(pruned == 0);
#endif
    printf("TCP pruning: 6561 rules x 256 flag combinations, %d pruned.\n", pruned);
}
