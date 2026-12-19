// Exercise the loader's actual banks through BPF_PROG_TEST_RUN. No attachment or pins.
#include <assert.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#define main loader_main
#include <loader/prog.c>
#undef main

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
    xdp_program__close(prog);
    free_cfg(&cfg);
    puts("Kernel policy publication tests passed.");
}
