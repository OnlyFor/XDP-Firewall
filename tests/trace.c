#include <assert.h>
#include <string.h>
#include <trace/trace_types.h>
#define TRACE_CAPTURE
static int trace_prefix_lookup(const trace_prefix_t *key);
#define main trace_main
#include "../src/trace/prog.c"
#undef main

// Reference lookup for the two endpoint checks in the capture probe.
static struct trace_ips filters;
static int trace_prefix_lookup(const trace_prefix_t *key)
{
    for (u32 i = 0; i < filters.count; i++)
    {
        const trace_prefix_t *p = &filters.keys[i];
        if (p->family != key->family || p->prefix_len > key->prefix_len) continue;
        u32 bits = p->prefix_len - 32;
        const u8 *a = (const u8 *)p->ip, *b = (const u8 *)key->ip;
        u32 bit = 0;
        while (bit < bits && !((a[bit / 8] ^ b[bit / 8]) & (0x80U >> (bit % 8)))) bit++;
        if (bit == bits) return 1;
    }
    return 0;
}

static void check_trace_prefixes(void)
{
    // Exercise every mask boundary against the first bit outside the prefix.
    for (int v6 = 0; v6 <= 1; v6++)
        for (int bits = 0; bits <= (v6 ? 128 : 32); bits++)
        {
            trace_cfg_t single = {0};
            char cidr[64];
            snprintf(cidr, sizeof(cidr), "%s/%d", v6 ? "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" : "255.255.255.255", bits);
            filters.count = 0;
            assert(!parse_trace_ip(&single, &filters, cidr));
            u8 addr[16];
            memset(addr, 255, sizeof(addr));
            if (bits < (v6 ? 128 : 32)) addr[bits / 8] ^= 0x80U >> (bits % 8);
            assert(trace_endpoint(&single, single.families, addr));
            if (!bits) continue;
            addr[(bits - 1) / 8] ^= 0x80U >> ((bits - 1) % 8);
            assert(!trace_endpoint(&single, single.families, addr));
        }
    filters.count = 0;
    trace_cfg_t cfg = {0};
    assert(!parse_trace_ip(&cfg, &filters, "162.159.197.2/24,2001:db8::7/127"));
    assert(!cfg.multi && filters.count == 2);
    u32 a = inet_addr("162.159.197.255"), b = inet_addr("162.159.196.255");
    struct in6_addr c, d;
    assert(inet_pton(AF_INET6, "2001:db8::6", &c) && inet_pton(AF_INET6, "2001:db8::8", &d));
    for (int multi = 0; multi <= 1; multi++)
    {
        assert(trace_endpoints(&cfg, TRACE_IPV4, &b, &a));
        assert(!trace_endpoints(&cfg, TRACE_IPV4, &b, &b));
        assert(trace_endpoints(&cfg, TRACE_IPV6, &c, &d));
        assert(!trace_endpoints(&cfg, TRACE_IPV6, &d, &d));
        if (!multi)
            assert(!parse_trace_ip(&cfg, &filters, "::ffff:20.27.177.116/120,2001:db9::/32,162.159.197.0/25"));
    }
    assert(cfg.multi == (TRACE_IPV4 | TRACE_IPV6));
    assert(filters.keys[2].prefix_len == 32 + 24 && filters.keys[2].ip[0] == inet_addr("20.27.177.0"));
    assert(!parse_trace_ip(&cfg, &filters, "::ffff:0.0.0.0/96"));
    assert(trace_endpoints(&cfg, TRACE_IPV4, &b, &b));
    assert(!trace_endpoints(&cfg, TRACE_IPV6, &d, &d));
    assert(!parse_trace_ip(&cfg, &filters, "::/0"));
    assert(trace_endpoints(&cfg, TRACE_IPV6, &d, &d));
    while (filters.count < TRACE_IP_MAX) assert(!parse_trace_ip(&cfg, &filters, "::1"));
    assert(parse_trace_ip(&cfg, &filters, "192.0.2.1"));
    filters.count = 0;
}

// Simulate a partial kernel walk after one compatible candidate.
static int end_error, second_error, multi;
int bpf_prog_get_next_id(u32 start, u32 *next)
{
    if (!start || (start == 1 && (second_error || multi))) { *next = start + 1; return 0; }
    errno = end_error;
    return -1;
}

int bpf_prog_get_fd_by_id(u32 id)
{
    if (id == 2 && !multi) { errno = second_error; return -1; }
    assert(id == 1 || (id == 2 && multi));
    return dup(STDOUT_FILENO);
}
int bpf_map_get_fd_by_id(u32 id) { assert(id == 2); return dup(STDOUT_FILENO); }

int bpf_obj_get_info_by_fd(int fd, void *data, u32 *len)
{
    assert(fd >= 0);
    if (*len == sizeof(struct bpf_prog_info))
    {
        struct bpf_prog_info *prog = data;
        prog->type = BPF_PROG_TYPE_EXT;
        strcpy(prog->name, "xdp_prog_main");
        if (fd == 100)
        {
            prog->nr_map_ids = 2;
            if (prog->map_ids) memcpy((void *)(uintptr_t)prog->map_ids, (u32[]){101,102}, 2*sizeof(u32));
            return 0;
        }
        prog->nr_map_ids = 1;
        if (prog->map_ids) *(u32 *)(uintptr_t)prog->map_ids = 2;
    }
    else
    {
        assert(*len == sizeof(struct bpf_map_info));
        struct bpf_map_info *map = data;
        map->id = fd;
        strcpy(map->name, "map_stats");
        map->type = BPF_MAP_TYPE_PERCPU_ARRAY;
        map->max_entries = 1;
        map->key_size = sizeof(u32);
        map->value_size = sizeof(stats_t);
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--test-paths"))
    {
        for (u32 i = 1; i < XDP_REASON_MAX; i++)
            printf("%u %s %s\n", i, reason_display_names[i], path_names[classify_reason_id(i)]);
        return 0;
    }
    if (argc > 1) return trace_main(argc, argv);
    check_trace_prefixes();
    int prog, stats;
    u32 id;
    assert(shares_peer_maps(100, 101, 102));
    assert(!shares_peer_maps(100, 103, 102) && !shares_peer_maps(100, 101, 104));
    multi = 1;
    end_error = ENOENT;
    assert(find_live_xdp_prog(0, &prog, &stats, &id) < 0);
    assert(!find_live_xdp_prog(2, &prog, &stats, &id) && id == 2);
    close(prog);
    close(stats);
    multi = 0;
    end_error = EIO;
    assert(find_live_xdp_prog(0, &prog, &stats, &id) < 0);
    assert(close(prog) < 0 && errno == EBADF);
    assert(close(stats) < 0 && errno == EBADF);
    end_error = ENOENT;
    second_error = EPERM;
    assert(find_live_xdp_prog(0, &prog, &stats, &id) < 0);
    assert(!find_live_xdp_prog(1, &prog, &stats, &id) && id == 1);
    close(prog);
    close(stats);
    second_error = ENOENT; // Unloaded before open.
    assert(find_live_xdp_prog(2, &prog, &stats, &id) < 0);
    assert(!find_live_xdp_prog(0, &prog, &stats, &id) && id == 1);
    close(prog);
    close(stats);
    assert(reason_id("QUIC_INVALID") == XDP_REASON_DROP_UDP_QUIC_INVALID);
    assert(classify_reason_id(XDP_REASON_DROP_UDP_UNCONN_SOFT) == PATH_SLOW);
    assert(classify_reason_id(XDP_REASON_ALLOW_OUTBOUND_UNCONN) == PATH_FAST);
    assert(reason_id("xdp_reason_allow_outbound") == XDP_REASON_ALLOW_OUTBOUND);
    assert(reason_id("UNCOUNTED") == 0);
    trace_reason_t r = {.count = 2, .min_ns = 1, .max_ns = 2000000, .hist = {1, [15] = 1}};
    assert(hist_percentile_ns(&r, .95) >= 1048576);
    print_hist("ALL", &r);

    // Sparse CPU IDs and unequal sample counts require weighted means across reasons.
    trace_reason_t bins[3] = {{.count=1, .total_ns=1000}, {0}, {.count=2, .total_ns=2000}};
    cpu_totals_t cpus[3] = {0};
    trace_reason_t first = {0}, second = {0}, plain = {0};
    merge_cpus(&first, bins, 3, cpus);
    merge_cpus(&plain, bins, 3, NULL);
    assert(first.count == plain.count && first.total_ns == plain.total_ns);
    bins[0] = (trace_reason_t){.count=3, .total_ns=9000};
    bins[2] = (trace_reason_t){0};
    merge_cpus(&second, bins, 3, cpus);
    assert(!cpus[1].count && cpus[2].count == 2);
    assert(cpus[0].count + cpus[2].count == first.count + second.count);
    assert(cpus[0].total_ns + cpus[2].total_ns == first.total_ns + second.total_ns);
    print_cpus(cpus, 3, first.count + second.count, .001);

    u8 tcp[54] = {[12]=8, [14]=0x45, [17]=40, [23]=6,
                  [26]=192, [28]=2, [29]=1, [30]=192, [32]=2, [33]=2,
                  [34]=1, [35]=187, [37]=80, [47]=0x12};
    trace_cfg_t v4 = {0}, mapped = {0}, v6 = {0};
    assert(!parse_trace_ip(&v4, &filters, "192.0.2.1") && !parse_trace_ip(&mapped, &filters, "::ffff:192.0.2.2"));
    assert(!parse_trace_ip(&v6, &filters, "::2"));
    assert(trace_packet_matches(&v4, tcp, sizeof(tcp)));
    assert(!parse_trace_ip(&v4, &filters, "192.0.2.2/32"));
    assert(trace_packet_matches(&v4, tcp, sizeof(tcp)));
    assert(trace_packet_matches(&mapped, tcp, sizeof(tcp)));
    assert(!trace_packet_matches(&v6, tcp, sizeof(tcp)));
    u8 tags[62] = {[12]=0x88, [13]=0xa8, [16]=0x81};
    memcpy(tags + 20, tcp + 12, sizeof(tcp) - 12);
    for (u32 n = 0; n < 42; n++) assert(!trace_packet_matches(&v4, tags, n));
    assert(trace_packet_matches(&v4, tags, sizeof(tags)));
    u8 arp[42] = {[12]=8, [13]=6, [16]=8, [18]=6, [19]=4, [38]=192, [40]=2, [41]=1};
    assert(trace_packet_matches(&v4, arp, sizeof(arp)));
    assert(!trace_packet_matches(&mapped, arp, sizeof(arp)));
    print_packet(tcp, sizeof(tcp));
    putchar('\n');
    tcp[20] = 0x20;
    print_packet(tcp, sizeof(tcp));
    putchar('\n');
    tcp[20] = 0;
    print_packet(tcp, 37);
    putchar('\n');
    tcp[46] = 0x60;
    print_packet(tcp, sizeof(tcp));
    putchar('\n');
    print_packet(tcp, 19);
    putchar('\n');
    u8 udp[70] = {[12]=0x86, [13]=0xdd, [14]=0x60, [19]=16, [20]=44,
                  [37]=1, [53]=2, [54]=17, [63]=53, [64]=4, [65]=210};
    assert(trace_packet_matches(&v6, udp, sizeof(udp)));
    assert(!trace_packet_matches(&v6, udp, 53));
    assert(!trace_packet_matches(&v4, udp, sizeof(udp)));
    print_packet(udp, sizeof(udp));
    putchar('\n');
    print_packet(udp, 60);
    putchar('\n');
    udp[57] = 1;
    print_packet(udp, sizeof(udp));
    putchar('\n');
    udp[57] = 8;
    print_packet(udp, sizeof(udp));
    putchar('\n');
    struct capture cap = {.limit = 1, .deadline = monotonic_sec() + 5};
    trace_pkt_event_t ev = {.action = XDP_DROP, .reason = XDP_REASON_DROP_L2_PROTO};
    assert(receive_packet(&cap, &ev, sizeof(ev) - 1) == -EINVAL);
    ev.cap_len = TRACE_CAP_BYTES + 1;
    assert(receive_packet(&cap, &ev, sizeof(ev)) == -EINVAL);
    ev.cap_len = 0;
    ev.mode = OUTBOUND_LOOKUP_TCP;
    ev.match = OUTBOUND_MATCH_TCP_NO_OWNER;
    assert(!strcmp(tcp_result(OUTBOUND_MATCH_NO_SOCK), "no-socket"));
    assert(!strcmp(tcp_result(OUTBOUND_MATCH_TCP_NEW), "syn-sent"));
    assert(!strcmp(tcp_result(OUTBOUND_MATCH_NONE), "state-or-hook"));
    assert(receive_packet(&cap, &ev, sizeof(ev)) == -ECANCELED && cap.seen == 1);
    trace_peer_event_t peer = {.op = BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB, .cookie = 23, .owner = 23};
    peer.key.ipv4 = (typeof(peer.key.ipv4)){inet_addr("192.0.2.1"), inet_addr("192.0.2.2"), htons(443), htons(80)};
    cap.limit = 3;
    assert(!receive_packet(&cap, &peer, sizeof(peer)));
    peer.op = BPF_SOCK_OPS_STATE_CB;
    peer.old = BPF_TCP_ESTABLISHED;
    peer.new_state = BPF_TCP_CLOSE;
    peer.owner = 0;
    assert(receive_packet(&cap, &peer, sizeof(peer)) == -ECANCELED && cap.seen == 3);
    cap.deadline = 0;
    assert(receive_packet(&cap, &ev, sizeof(ev)) == -ECANCELED && cap.seen == 3);
    return 0;
}
