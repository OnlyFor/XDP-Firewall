// Exercise the loader's actual banks through BPF_PROG_TEST_RUN. No attachment or pins.
#include <assert.h>
#include <netinet/in.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#define main loader_main
#include <loader/prog.c>
#undef main

#if defined(ENABLE_TCP_SYN_IP_RL) && defined(ENABLE_ICMP_IP_RL)
// A shared BPF subprogram must update only the selected family and protocol.
static u64 rate_count(struct xdp_program *prog, const char *name, const void *key)
{
    struct bpf_map *map = bpf_object__find_map_by_name(get_bpf_obj(prog), name);
    assert(map && bpf_map__value_size(map) == sizeof(pps_rl_stats_t));
    int n = bpf_map__type(map) == BPF_MAP_TYPE_LRU_PERCPU_HASH ? libbpf_num_possible_cpus() : 1;
    assert(n > 0);
    pps_rl_stats_t *rates = calloc(n, sizeof(*rates));
    assert(rates);
    int err = bpf_map__lookup_elem(map, key, bpf_map__key_size(map), rates, n * sizeof(*rates), 0);
    assert(!err || err == -ENOENT);
    u64 count = 0;
    for (int i = 0; i < n; i++) count += rates[i].pps;
    free(rates);
    return count;
}

static void check_rate_maps(struct xdp_program *prog, int fd, int v6)
{
    unsigned char storage[80] __attribute__((aligned(4))) = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    struct iphdr *ip = (void *)(eth + 1);
    struct ipv6hdr *ip6 = (void *)(eth + 1);
    void *key, *l4;
    if (v6)
    {
        eth->h_proto = htons(ETH_P_IPV6);
        *ip6 = (struct ipv6hdr){.version = 6, .hop_limit = 64, .payload_len = htons(8), .nexthdr = IPPROTO_ICMPV6};
        assert(inet_pton(AF_INET6, "2001:db8:1::123", &ip6->saddr) == 1);
        assert(inet_pton(AF_INET6, "2001:db8:2::123", &ip6->daddr) == 1);
        key = &ip6->saddr;
        l4 = ip6 + 1;
    }
    else
    {
        eth->h_proto = htons(ETH_P_IP);
        *ip = (struct iphdr){.version = 4, .ihl = 5, .ttl = 64, .tot_len = htons(28),
                             .protocol = IPPROTO_ICMP, .saddr = inet_addr("192.0.2.13"),
                             .daddr = inet_addr("198.51.100.5")};
        key = &ip->saddr;
        l4 = ip + 1;
    }
    const char *echo = v6 ? "map_icmp_rl6" : "map_icmp_rl";
    const char *syn = v6 ? "map_syn_rl6" : "map_syn_rl";
    struct bpf_test_run_opts run = {.sz = sizeof(run), .data_in = eth, .data_size_in = sizeof(storage) - 2};
    *(u8 *)l4 = v6 ? 128 : 8;
    assert(!bpf_prog_test_run_opts(fd, &run) && run.retval == XDP_PASS);
    assert(rate_count(prog, echo, key) == 1 && rate_count(prog, syn, key) == 0);

    if (v6) { ip6->nexthdr = IPPROTO_TCP; ip6->payload_len = htons(24); }
    else { ip->protocol = IPPROTO_TCP; ip->tot_len = htons(44); }
    *(struct tcphdr *)l4 = (struct tcphdr){.source = htons(53000), .dest = htons(443),
                                         .doff = 6, .syn = 1, .window = htons(4096)};
    assert(!bpf_prog_test_run_opts(fd, &run) && run.retval == XDP_PASS);
    assert(rate_count(prog, echo, key) == 1 && rate_count(prog, syn, key) == 1);
}
#endif

int main(int argc, char **argv)
{
    assert(argc == 2);
    struct xdp_program *prog = load_bpf_obj(argv[1]);
    assert(prog);
    struct bpf_object *obj = get_bpf_obj(prog);
    // Cache-disabled builds keep the CLI ABI without allocating full tuple LRUs.
#ifdef ENABLE_ALLOW_CACHE
    const u32 tuples = MAX_ALLOW;
#else
    const u32 tuples = 1;
#endif
    assert(bpf_map__max_entries(bpf_object__find_map_by_name(obj, "map_allow")) == tuples);
    assert(bpf_map__max_entries(bpf_object__find_map_by_name(obj, "map_allow_ip")) == MAX_ALLOW);
#ifdef ENABLE_IPV6
    assert(bpf_map__max_entries(bpf_object__find_map_by_name(obj, "map_allow6")) == tuples);
    assert(bpf_map__max_entries(bpf_object__find_map_by_name(obj, "map_allow_ip6")) == MAX_ALLOW);
#endif
    static config__t cfg;
    set_cfg_defaults(&cfg);
    cfg.filters_cnt = 1;
    filter_rule_cfg_t *rule = cfg.filters;
    rule->set = rule->icmp.enabled = 1;
    rule->action = rule->block_time = 0;
    policy_maps_t maps = {0};
    assert(!prepare_policy(prog, &maps, &cfg));
    assert(!apply_policy(&maps, &cfg, NULL));
    struct bpf_program *p = bpf_object__find_program_by_name(obj, "xdp_prog_main");
    assert(p && !bpf_program__set_type(p, BPF_PROG_TYPE_XDP));
    assert(!bpf_program__set_flags(p, BPF_F_XDP_HAS_FRAGS));
    assert(!bpf_object__load(obj));

    // Keep the IPv4 header aligned after the 14-byte Ethernet header.
    unsigned char storage[66] __attribute__((aligned(4))) = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    eth->h_proto = htons(ETH_P_IP);
    struct iphdr *ip = (void *)(eth + 1);
    *ip = (struct iphdr){.version = 4, .ihl = 5, .ttl = 64, .tot_len = htons(28),
                         .protocol = IPPROTO_ICMP, .saddr = inet_addr("192.0.2.12"),
                         .daddr = inet_addr("198.51.100.5")};
    *(u8 *)(ip + 1) = 8; // Echo request
    for (int i = 0; i < 4; i++)
    {
        rule->action = i % 2;
        assert(!apply_policy(&maps, &cfg, &cfg));
        u32 zero = 0, generation;
        assert(!bpf_map_lookup_elem(maps.policy, &zero, &generation));
        assert(generation == (u32)i + 1); // First reload is a no-op.
        struct bpf_test_run_opts run = {.sz = sizeof(run), .data_in = eth, .data_size_in = 64};
        assert(!bpf_prog_test_run_opts(bpf_program__fd(p), &run));
        assert(run.retval == (rule->action ? XDP_PASS : XDP_DROP));
    }
#if defined(ENABLE_TCP_SYN_IP_RL) && defined(ENABLE_ICMP_IP_RL)
    check_rate_maps(prog, bpf_program__fd(p), 0);
#ifdef ENABLE_IPV6
    check_rate_maps(prog, bpf_program__fd(p), 1);
#endif
#endif
#ifdef ENABLE_IPV6
    // Stage 1 rejects ::1, but the IPv4 half of this DROP must still run.
    rule->action = 0;
    rule->ip.src_ip = strdup("192.0.2.12");
    rule->ip.src_ip6 = strdup("::1");
    assert(rule->ip.src_ip && rule->ip.src_ip6 && !apply_policy(&maps, &cfg, &cfg));
    struct bpf_test_run_opts dual = {.sz = sizeof(dual), .data_in = eth, .data_size_in = 64};
    assert(!bpf_prog_test_run_opts(bpf_program__fd(p), &dual) && dual.retval == XDP_DROP);
    free(rule->ip.src_ip);
    free(rule->ip.src_ip6);
    rule->ip.src_ip = rule->ip.src_ip6 = NULL;
    rule->action = 1;
#endif
    // A TCP rule can ban a source with an existing UDP tuple. The block
    // must take priority over that tuple and invalidate its admission ID.
    cfg.filters_cnt = 2;
    rule->icmp.enabled = 0;
    rule->udp.enabled = 1;
    rule->ip.src_ip = strdup("192.0.2.12");
    assert(rule->ip.src_ip);
#ifdef ENABLE_ALLOW_CACHE
    rule->allow_time = 60;
#endif
    rule[1].set = rule[1].tcp.enabled = 1;
    rule[1].action = 0;
    rule[1].block_time = 60;
    assert(!apply_policy(&maps, &cfg, &cfg));
    struct bpf_test_run_opts run = {.sz = sizeof(run), .data_in = eth, .data_size_in = 64};
    struct udphdr udp = {.source = htons(53000), .dest = htons(443), .len = htons(8)};
    ip->protocol = IPPROTO_UDP;
    memcpy(ip + 1, &udp, sizeof(udp));
    int fd = bpf_program__fd(p);
    assert(!bpf_prog_test_run_opts(fd, &run) && run.retval == XDP_PASS);
#ifdef ENABLE_ALLOW_CACHE
    int admissions = get_map_fd(prog, UDP_ADMISSION_MAP4);
    udp_admission_t source;
    assert(!bpf_map_lookup_elem(admissions, &ip->saddr, &source) && source.udp_id);
    u64 original = source.udp_id;
#endif
    struct tcphdr tcp = {.source = htons(53000), .dest = htons(443), .ack = 1, .doff = 5};
    ip->protocol = IPPROTO_TCP;
    ip->tot_len = htons(sizeof(*ip) + sizeof(tcp));
    memcpy(ip + 1, &tcp, sizeof(tcp));
    assert(!bpf_prog_test_run_opts(fd, &run) && run.retval == XDP_DROP);
    u64 until;
    assert(!bpf_map_lookup_elem(maps.block[0], &ip->saddr, &until) && until);
#ifdef ENABLE_ALLOW_CACHE
    assert(!bpf_map_lookup_elem(admissions, &ip->saddr, &source) && !source.udp_id);
#endif
    ip->protocol = IPPROTO_UDP;
    ip->tot_len = htons(sizeof(*ip) + sizeof(udp));
    memcpy(ip + 1, &udp, sizeof(udp));
    assert(!bpf_prog_test_run_opts(fd, &run) && run.retval == XDP_DROP);
    // Remove only the test object's entry, without opening live CLI pins.
    assert(!bpf_map_delete_elem(maps.block[0], &ip->saddr));
    assert(!bpf_prog_test_run_opts(fd, &run) && run.retval == XDP_PASS);
#ifdef ENABLE_ALLOW_CACHE
    assert(!bpf_map_lookup_elem(admissions, &ip->saddr, &source));
    assert(source.udp_id && source.udp_id != original);
#endif
    xdp_program__close(prog);
    free_cfg(&cfg);
    puts("Kernel policy publication tests passed.");
}
