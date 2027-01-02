// Exercise the loader's actual banks through BPF_PROG_TEST_RUN. No attachment or pins.
#include <assert.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <common/ip_policy.h>
#define main loader_main
#include <loader/prog.c>
#undef main
#include <loader/utils/service.c>

// Exercise the CLI's real pin validation and publication without touching bpffs.
// Only path resolution is replaced. Reopen the private kernel maps by ID.
static struct xdp_program *cli_prog;
int bpf_obj_get(const char *path)
{
    const char prefix[] = XDP_MAP_PIN_DIR "/";
    assert(cli_prog && !strncmp(path, prefix, sizeof(prefix) - 1));
    const char *name = path + sizeof(prefix) - 1;
    size_t i = 0;
    while (i < PIN_COUNT && strcmp(name, pins[i])) i++;
    assert(i < PIN_COUNT);
    struct bpf_map *map = pin_source(get_bpf_obj(cli_prog), name);
    assert(map);
    int fd = bpf_map__fd(map);
    assert(fd >= 0);
    return bpf_map_get_fd_by_id(map_id(fd));
}

static struct bpf_program *load_and_check_policy(struct bpf_object *obj)
{
    struct bpf_program *p = bpf_object__find_program_by_name(obj, "xdp_prog_main");
    assert(p && !bpf_program__set_type(p, BPF_PROG_TYPE_XDP));
    assert(!bpf_program__set_flags(p, BPF_F_XDP_HAS_FRAGS));
    assert(!bpf_object__load(obj));

    struct bpf_map *map;
    bpf_object__for_each_map(map, obj)
    {
        const char *name = bpf_map__name(map);
        if (strncmp(name, "map_", 4)) continue; // Exclude libbpf's internal data sections.
        int policy = !strcmp(name, "map_filters") || !strcmp(name, "map_policy") ||
                     !strcmp(name, "map_service_ports") || !strcmp(name, "map_cache_caps") || !strcmp(name, "map_udp_egress_active") ||
                     !strcmp(name, "map_arp_enabled") || !strcmp(name, "map_ndp_enabled") ||
                     !strcmp(name, "map_my_ip") || !strcmp(name, "map_my_ip6") ||
                     !strcmp(name, "map_trusted_ip") || !strcmp(name, "map_trusted_ip6") ||
                     !strcmp(name, "map_range_drop") || !strcmp(name, "map_range_drop6") ||
                     !strcmp(name, "map_sockops_active") ||
                     !strcmp(name, "map_abuse_cfg2");
        struct bpf_map_info info = {0};
        u32 size = sizeof(info);
        assert(!bpf_obj_get_info_by_fd(bpf_map__fd(map), &info, &size));
        assert(!!(info.map_flags & BPF_F_RDONLY_PROG) == policy);
        if (policy) assert(!(info.map_flags & (BPF_F_RDONLY | BPF_F_WRONLY | BPF_F_WRONLY_PROG)));
        if (info.type == BPF_MAP_TYPE_LPM_TRIE) assert(info.map_flags & BPF_F_NO_PREALLOC);
    }
    return p;
}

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
    unsigned char storage[88] __attribute__((aligned(4))) = {0};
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

    if (v6) { ip6->nexthdr = IPPROTO_TCP; ip6->payload_len = htons(28); }
    else { ip->protocol = IPPROTO_TCP; ip->tot_len = htons(48); }
    *(struct tcphdr *)l4 = (struct tcphdr){.source = htons(53000), .dest = htons(443),
                                         .doff = 7, .syn = 1, .window = htons(4096)};
    static const u8 syn_opts[8] = {2, 4, 5, 180, 4, 2, 1, 1};
    memcpy((u8 *)l4 + sizeof(struct tcphdr), syn_opts, sizeof(syn_opts));
    assert(!bpf_prog_test_run_opts(fd, &run) && run.retval == XDP_PASS);
    assert(rate_count(prog, echo, key) == 1 && rate_count(prog, syn, key) == 1);
}
#endif

#ifdef ENABLE_FILTER_LOGGING
static int check_rule_log(void *ctx, void *data, size_t size)
{
    const filter_log_event_t *e = data;
    int *logs = ctx;
    assert(size == sizeof(*e) && e->src_port == htons(53000));
    if (*logs == 0)
    {
        assert(e->filter_id == 1 && e->protocol == IPPROTO_UDP && e->dst_port == htons(8443));
        assert(e->flags == (FILTER_LOG_FLAG_RULE_SNAPSHOT | FILTER_LOG_FLAG_RULE_ALLOW));
#ifdef ENABLE_ALLOW_CACHE
        assert(e->rule_time == 60);
#else
        assert(e->rule_time == 0);
#endif
    }
    else
    {
        assert(e->filter_id == 3 && e->protocol == IPPROTO_TCP && e->dst_port == htons(443));
        assert(e->flags == FILTER_LOG_FLAG_RULE_SNAPSHOT && e->rule_time == 60);
    }
    (*logs)++;
    return 0;
}
#endif

static stats_t totals(int fd)
{
    int n = libbpf_num_possible_cpus();
    assert(n > 0);
    stats_t *values = calloc(n, sizeof(*values)), sum = {0};
    u32 zero = 0;
    assert(values && !bpf_map_lookup_elem(fd, &zero, values));
    for (int i = 0; i < n; i++)
    {
        for (int r = 0; r < XDP_REASON_MAX; r++) sum.cnt[r] += values[i].cnt[r];
        sum.ban_applied += values[i].ban_applied;
        sum.ban_cancelled += values[i].ban_cancelled;
        sum.ban_error += values[i].ban_error;
        sum.ban_busy += values[i].ban_busy;
        sum.ban_full += values[i].ban_full;
    }
    free(values);
    return sum;
}

// Manual decisions, snapshot import and GC must not inflate XDP ban counters.
static void check_ban_lifecycle(struct xdp_program *prog, policy_maps_t *m)
{
    stats_t before = totals(m->stats);
    char path[] = "/tmp/xdpfw-policy-XXXXXX";
    assert(mkdtemp(path));
    int dir = open(path, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    assert(dir >= 0);
    int restored[2] = {-1, -1};
    u32 capacity[2] = {8, 8}, counts[2];
    for (int v6 = 0; v6 < 2; v6++)
    {
        if (m->block[v6] < 0) continue;
        peer_maps_t peer = {.block = m->block[v6], .guard = m->guard[v6], .v6 = v6,
                            .shield = get_map_fd(prog, PEER_PIN(allow_ip, v6)), .flows = -1, .udp = -1};
#ifdef ENABLE_ALLOW_CACHE
        peer.udp = get_map_fd(prog, v6 ? UDP_ADMISSION_MAP6 : UDP_ADMISSION_MAP4);
        assert(peer.udp >= 0);
#endif
        u128 ip = 0, other = 0;
        assert(inet_pton(v6 ? AF_INET6 : AF_INET, v6 ? "2001:db8::21" : "192.0.2.21", &ip) == 1);
        assert(inet_pton(v6 ? AF_INET6 : AF_INET, v6 ? "2001:db8:0:1::22" : "192.0.2.22", &other) == 1);
        u64 until;
        cli_prog = prog;
        u32 owner = BAN_GUARD_XDP;
        assert(!bpf_map_update_elem(peer.guard, &ip, &owner, BPF_NOEXIST));
        assert(set_manual_block(&peer, &ip, 60) < 0 && errno == EBUSY);
        assert(bpf_map_lookup_elem(peer.block, &ip, &until) == -ENOENT);
        assert(!bpf_map_delete_elem(peer.guard, &ip));
        assert(!set_manual_block(&peer, &ip, 0));
        assert(!bpf_map_lookup_elem(peer.block, &ip, &until) && !until);
        assert(!set_manual_block(&peer, &ip, 5400));
        assert(!bpf_map_lookup_elem(peer.block, &ip, &until) && until > get_boot_nano_time());
        assert(!set_manual_block(&peer, &other, 0));
        // A manual ban can coexist with both partial strike histories.
#ifdef ENABLE_ABUSE_STRIKES
        int abuse = get_map_fd(prog, PEER_PIN(abuse, v6));
        // A restored 90-minute deadline seeds level 1 without charging any points.
        abuse_cfg_t balanced = abuse_cfg_for_profile(2);
        seed_escalated_levels_from_blocks(m, &balanced);
        abuse_state_t score;
        assert(!bpf_map_lookup_elem(abuse, &ip, &score));
        assert(score.ban_hist == abuse_pack_ban_hist(1, abuse_time_tick(until)));
        assert(!score.tally && !score.expire && !score.retry_left_ms);
        score.tally = 9;
        score.expire = until;
        assert(!bpf_map_update_elem(abuse, &ip, &score, BPF_ANY));
        assert(!bpf_map_update_elem(abuse, &other, &score, BPF_ANY));
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
        int scan = get_map_fd(prog, PEER_PIN(port_scan, v6));
        port_scan_state_t history = {.tally = port_scan_pack(2, 80, 443), .expire = until};
        assert(!bpf_map_update_elem(scan, &ip, &history, BPF_ANY));
        assert(!bpf_map_update_elem(scan, &other, &history, BPF_ANY));
#endif
        assert(clear_manual_block(&peer, &ip) == 1);
        cli_prog = NULL;
#ifdef ENABLE_ABUSE_STRIKES
        assert(bpf_map_lookup_elem(abuse, &ip, &score) == -ENOENT);
        assert(!bpf_map_lookup_elem(abuse, &other, &score) && abuse_points(&score) == 9);
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
        assert(bpf_map_lookup_elem(scan, &ip, &history) == -ENOENT);
        assert(!bpf_map_lookup_elem(scan, &other, &history) && port_scan_strikes(&history) == 2);
#endif
        assert(!bpf_map_update_elem(peer.block, &ip, &until, BPF_NOEXIST));
        // Interrupted userspace guard and an expired ban sharing the same key.
        owner = BAN_GUARD_MANUAL;
        assert(!bpf_map_update_elem(peer.guard, &ip, &owner, BPF_NOEXIST));
        block_gc_t gc = {0};
        assert(!collect_blocks(peer.block, peer.guard, v6, until, &gc, NULL));
        assert(gc.recovered == 1 && gc.active == 2 && gc.permanent == 1 && !gc.deleted);
        gc = (block_gc_t){0};
        assert(!collect_blocks(peer.block, peer.guard, v6, until + 1, &gc, NULL));
        assert(gc.active == 1 && gc.permanent == 1 && gc.deleted == 1);
        assert(bpf_map_lookup_elem(peer.block, &ip, &until) == -ENOENT);
        restored[v6] = bpf_map_create(BPF_MAP_TYPE_LRU_HASH, "restore", v6 ? 16 : 4, 8, capacity[v6], NULL);
        assert(restored[v6] >= 0);
    }
    assert(!save_blocks(dir, 2, m->block));
    assert(!restore_blocks(dir, 2, restored, capacity, counts));
    for (int v6 = 0; v6 < 2; v6++)
    {
        if (restored[v6] < 0) continue;
        u128 ip = 0;
        u64 until;
        assert(inet_pton(v6 ? AF_INET6 : AF_INET, v6 ? "2001:db8:0:1::22" : "192.0.2.22", &ip) == 1);
        assert(counts[v6] == 1 && !bpf_map_lookup_elem(restored[v6], &ip, &until) && !until);
        close(restored[v6]);
    }
    assert(!discard_blocks(dir));
    close(dir);
    assert(!rmdir(path));
    stats_t after = totals(m->stats);
    assert(!memcmp(&before, &after, sizeof(before)));
}

static stats_t exercise(const char *path, int prune)
{
    struct xdp_program *prog = load_bpf_obj(path);
    assert(prog);
    struct bpf_object *obj = get_bpf_obj(prog);
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    struct bpf_map *gate = bpf_object__find_map_by_name(obj, "map_udp_egress_active");
    struct bpf_program *tx = bpf_object__find_program_by_name(obj, "xdpfw_udp_tx");
    assert(tx && gate && !bpf_map__set_max_entries(gate, 2));
    assert(!outbound_object_matches(obj));
    assert(!bpf_map__set_max_entries(gate, 1));
    assert(!bpf_program__set_autoload(tx, false) && outbound_object_matches(obj));
    assert(!bpf_program__set_autoload(tx, true));
#endif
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
    config__t cfg = {0};
    set_cfg_defaults(&cfg);
    cfg.filters_cnt = 1;
    filter_rule_cfg_t *rule = cfg.filters;
    rule->set = rule->icmp.enabled = 1;
    rule->action = rule->block_time = 0;
    policy_maps_t maps = {0};
    assert(!prepare_policy(prog, &maps, &cfg));
    assert(!apply_policy(&maps, &cfg, NULL));
    struct bpf_program *p = load_and_check_policy(obj);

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
        if (i == 2)
        {
            // Publish a DROP via the CLI, then let the next reload replace it.
            cli_prog = prog;
            assert(!update_pinned_filters(&cfg));
            cli_prog = NULL;
        }
        else assert(!apply_policy(&maps, &cfg, &cfg));
        u32 zero = 0, generation;
        assert(!bpf_map_lookup_elem(maps.policy, &zero, &generation));
        assert(generation == (u32)i + 1); // First reload is a no-op.
        struct bpf_test_run_opts run = {.sz = sizeof(run), .data_in = eth, .data_size_in = 64};
        assert(!bpf_prog_test_run_opts(bpf_program__fd(p), &run));
        assert(run.retval == (rule->action ? XDP_PASS : XDP_DROP));
    }
#ifdef ENABLE_IP_RANGE_DROP
    cli_prog = prog;
    int ranges = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_range_drop");
    cli_prog = NULL;
    assert(ranges >= 0);
    struct bpf_test_run_opts probe = {.sz = sizeof(probe), .data_in = eth, .data_size_in = 64};
    assert(!add_range_drop(ranges, ip->saddr, 24));
    assert(!bpf_prog_test_run_opts(bpf_program__fd(p), &probe) && probe.retval == XDP_DROP);
    // Verify active temporary deadline drops and expired deadline passes in real kernel LPM trie.
    lpm_key_any_t rkey = {.v4 = {.prefix_len = 24, .data = ip->saddr & ipv4_mask_be(24)}};
    u64 now_ns = get_boot_nano_time();
    assert(now_ns > 1 && !edit_range_drop_key_exp(ranges, &rkey, now_ns + 60ULL * NANO_TO_SEC));
    assert(!bpf_prog_test_run_opts(bpf_program__fd(p), &probe) && probe.retval == XDP_DROP);
    assert(!edit_range_drop_key_exp(ranges, &rkey, 1));
    assert(!bpf_prog_test_run_opts(bpf_program__fd(p), &probe) && probe.retval == XDP_PASS);
    assert(!delete_range_drop(ranges, ip->saddr, 24));
    assert(!bpf_prog_test_run_opts(bpf_program__fd(p), &probe) && probe.retval == XDP_PASS);
    close(ranges);
#endif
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
    assert(rule->ip.src_ip && rule->ip.src_ip6);
    cfg.filters_cnt = 4;
    rule[1].set = rule[1].icmp.enabled = 1;
    rule[1].action = 1;
    rule[1].ip.src_ip = strdup("192.0.2.12");
    rule[1].ip.src_ip6 = strdup("::1");
    rule[2].set = rule[2].icmp.enabled = 1;
    rule[2].action = rule[2].block_time = 0;
    rule[2].ip.src_ip = strdup("127.0.0.1");
    rule[2].ip.src_ip6 = strdup("2001:db8::12");
    rule[2].icmp.type = 128;
    rule[3].set = rule[3].icmp.enabled = 1;
    rule[3].action = 1;
    if (prune) assert(!apply_policy(&maps, &cfg, &cfg));
    else assert(!update_filters(maps.filters, maps.policy, &cfg));
    struct bpf_test_run_opts dual = {.sz = sizeof(dual), .data_in = eth, .data_size_in = 64};
    assert(!bpf_prog_test_run_opts(bpf_program__fd(p), &dual) && dual.retval == XDP_DROP);
    unsigned char buf6[66] __attribute__((aligned(4))) = {0};
    struct ethhdr *eth6 = (void *)(buf6 + 2);
    eth6->h_proto = htons(ETH_P_IPV6);
    struct ipv6hdr *ip6 = (void *)(eth6 + 1);
    *ip6 = (struct ipv6hdr){.version = 6, .hop_limit = 64, .payload_len = htons(8), .nexthdr = IPPROTO_ICMPV6};
    assert(inet_pton(AF_INET6, "2001:db8::12", &ip6->saddr) == 1);
    assert(inet_pton(AF_INET6, "2001:db8::15", &ip6->daddr) == 1);
    *(u8 *)(ip6 + 1) = 128;
    dual.data_in = eth6;
    assert(!bpf_prog_test_run_opts(bpf_program__fd(p), &dual) && dual.retval == XDP_DROP);
    assert(inet_pton(AF_INET6, "2001:db8::13", &ip6->saddr) == 1);
    assert(!bpf_prog_test_run_opts(bpf_program__fd(p), &dual) && dual.retval == XDP_PASS);
    free_cfg(&cfg);
    set_cfg_defaults(&cfg);
#endif
    // A TCP rule can ban a source with an existing UDP tuple. The block
    // must take priority over that tuple and invalidate its admission ID.
    // A dead dual-stack prefix, a live ALLOW, a narrower shadowed DROP,
    // an ACK ban and a live fallback. The ban must retain config index 3.
    cfg.filters_cnt = 5;
    rule->set = 1;
    rule->ip.src_ip = strdup("127.0.0.1");
#ifdef ENABLE_IPV6
    rule->ip.src_ip6 = strdup("::1");
#endif
    rule->icmp.enabled = 0;
    rule->action = 0;
    rule++;
    rule->set = rule->action = 1;
    // Keep the empty UDP probe outside the QUIC-only service port.
    rule->udp.dport = strdup("8442-8444");
    rule->udp.enabled = 1;
    rule->ip.src_ip = strdup("192.0.2.12");
    assert(rule->ip.src_ip);
#ifdef ENABLE_ALLOW_CACHE
    rule->allow_time = 60;
#endif
    rule[1].set = rule[1].udp.enabled = 1;
    rule[1].ip.src_ip = strdup("192.0.2.12/32");
    rule[1].udp.dport = strdup("8443");
    rule[1].action = 0;
    rule[2].set = rule[2].tcp.enabled = rule[2].tcp.ack = 1;
    rule[2].action = 0;
    rule[2].block_time = 60;
    // The UDP ALLOW grants cross-port trust. Only a source-specific DROP may ban it.
    rule[2].ip.src_ip = strdup("192.0.2.12");
    rule[3].set = rule[3].action = rule[3].tcp.enabled = 1;
#ifdef ENABLE_FILTER_LOGGING
    rule->log = rule[2].log = 1;
    int logs = 0;
    struct ring_buffer *events = ring_buffer__new(get_map_fd(prog, "map_filter_log"), check_rule_log, &logs, NULL);
    assert(events);
#endif
    if (prune) assert(!apply_policy(&maps, &cfg, &cfg));
    else assert(!update_filters(maps.filters, maps.policy, &cfg));
    u32 zero = 0, generation;
    assert(!bpf_map_lookup_elem(maps.policy, &zero, &generation));
    u32 base = (generation & 1) * MAX_FILTERS;
    const u32 kept[] = {1, 3, 4};
    for (u32 i = 0; i <= (prune ? 3 : 5); i++)
    {
        filter_t f;
        u32 slot = base + i;
        assert(!bpf_map_lookup_elem(maps.filters, &slot, &f));
        if (i == (prune ? 3 : 5)) assert(!f.set);
        else assert(f.set && f.config_idx == (prune ? kept[i] : i));
    }
    struct bpf_test_run_opts run = {.sz = sizeof(run), .data_in = eth, .data_size_in = 64};
    struct udphdr udp = {.source = htons(53000), .dest = htons(8443), .len = htons(8)};
    ip->protocol = IPPROTO_UDP;
    memcpy(ip + 1, &udp, sizeof(udp));
    int fd = bpf_program__fd(p);
    assert(!bpf_prog_test_run_opts(fd, &run) && run.retval == XDP_PASS);
#ifdef ENABLE_ALLOW_CACHE
    int admissions = get_map_fd(prog, UDP_ADMISSION_MAP4);
    udp_admission_t source;
    assert(!bpf_map_lookup_elem(admissions, &ip->saddr, &source) && source.udp_id);
    u64 original = source.udp_id;
    assert(!bpf_prog_test_run_opts(fd, &run) && run.retval == XDP_PASS);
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
#ifdef ENABLE_FILTER_LOGGING
    // The cache hit and block-map hit must not duplicate the two rule snapshots.
    assert(ring_buffer__consume(events) == 2 && logs == 2);
    ring_buffer__free(events);
#endif
    // Remove only the test object's entry, without opening live CLI pins.
    assert(!bpf_map_delete_elem(maps.block[0], &ip->saddr));
    assert(!bpf_prog_test_run_opts(fd, &run) && run.retval == XDP_PASS);
#ifdef ENABLE_ALLOW_CACHE
    assert(!bpf_map_lookup_elem(admissions, &ip->saddr, &source));
    assert(source.udp_id && source.udp_id != original);
#endif
    stats_t result = totals(maps.stats);
#ifdef ENABLE_ALLOW_CACHE
    assert(result.cnt[XDP_REASON_ALLOW_CACHE] == 1);
#endif
    assert(result.ban_applied == 1 && !result.ban_busy && !result.ban_full &&
           !result.ban_error && !result.ban_cancelled);
#ifdef DO_STATS_ON_BLOCK_MAP
    assert(result.cnt[XDP_REASON_DROP_BLOCK_MAP] == 1);
#endif
    check_ban_lifecycle(prog, &maps);
    xdp_program__close(prog);
    free_cfg(&cfg);
    return result;
}

#if defined(ENABLE_IP_RANGE_DROP) && defined(ENABLE_ARP_FILTER) && defined(ENABLE_NDP_FILTER) && !defined(ENABLE_RODATA_MY_IP)
static void check_side_maps(policy_maps_t *m, int published)
{
    u32 zero = 0, generation, enabled;
    assert(!bpf_map_lookup_elem(m->policy, &zero, &generation) && generation == (u32)published);
    assert(!bpf_map_lookup_elem(m->arp, &zero, &enabled) && enabled == (u32)published);
    assert(!bpf_map_lookup_elem(m->ndp, &zero, &enabled) && enabled == (u32)published);
    u32 addr = inet_addr("198.51.100.5");
    struct in6_addr addr6;
    assert(inet_pton(AF_INET6, "2001:db8::5", &addr6) == 1);
    u8 value;
    assert(bpf_map_lookup_elem(m->my_ip, &addr, &value) == (published ? 0 : -ENOENT));
    assert(bpf_map_lookup_elem(m->my_ip6, &addr6, &value) == (published ? 0 : -ENOENT));
    lpm_trie_key_t key = {.prefix_len = 32, .data = inet_addr("203.0.113.4")};
    lpm_key_any_t key6;
    int v6;
    assert(!parse_drop_range_key("2001:db8::/64", &v6, &key6));
    assert(has_exact_range_drop(m->ranges6, &key6, v6) == !published);
    assert(!parse_drop_range_key("2001:db8:1::/64", &v6, &key6));
    assert(has_exact_range_drop(m->ranges6, &key6, v6) == published);
    u64 range;
    assert(bpf_map_lookup_elem(m->ranges, &key, &range) == (published ? 0 : -ENOENT));
    key.data = inet_addr("192.0.2.4");
    assert(bpf_map_lookup_elem(m->ranges, &key, &range) == (published ? -ENOENT : 0));
}

static enum cfg_save_result fail_rename(const char *path, cfg_save_staged_t *staged)
{
    // Remove only the staged file to force the actual rename to fail.
    assert(!unlink(staged->temp));
    return commit_cli_cfg(path, staged);
}

static void check_family_trust(struct xdp_program *prog, policy_maps_t *m)
{
    static config__t cfg;
    set_cfg_defaults(&cfg);
    cfg.filters_cnt = 3;
    filter_rule_cfg_t *drop = cfg.filters, *allow = drop + 2; // Leave a sparse CLI slot.
    drop->set = allow->set = drop->tcp.enabled = allow->tcp.enabled = 1;
    drop->action = 0;
    drop->ip.src_ip = "192.0.2.0/24";
    allow->ip.src_ip = "192.0.2.8";
    allow->ip.src_ip6 = "2001:db8::8";
    lpm_trie_key_t k4 = {.prefix_len = 32, .data = inet_addr(allow->ip.src_ip)};
    lpm_trie_key6_t k6 = {.prefix_len = 128};
    assert(inet_pton(AF_INET6, allow->ip.src_ip6, k6.data) == 1);
    u8 val;
    cli_prog = prog;
    assert(!update_pinned_filters(&cfg));
    assert(bpf_map_lookup_elem(m->trusted[0], &k4, &val) == -ENOENT);
    assert(!bpf_map_lookup_elem(m->trusted[1], &k6, &val) && val == 1);
    drop->set = 0;
    assert(!update_pinned_filters(&cfg));
    assert(!bpf_map_lookup_elem(m->trusted[0], &k4, &val) && val == 1);
    allow->ip.max_len = 73;
    assert(!update_pinned_filters(&cfg));
    assert(!bpf_map_lookup_elem(m->trusted[0], &k4, &val) && val == 1);
    assert(bpf_map_lookup_elem(m->trusted[1], &k6, &val) == -ENOENT);

    // The old bank contains an ephemeral rule that is absent from disk.
    char path[] = "/tmp/xdpfw-trust-XXXXXX";
    int file = mkstemp(path);
    assert(file >= 0);
    close(file);
    u32 gen, restored;
    assert(!bpf_map_lookup_elem(m->policy, &(u32){0}, &gen));
    drop->set = 1;
    allow->ip.max_len = 74;
    assert(publish_cli_filters_impl(path, 1, &cfg, 1, prepare_cli_cfg, fail_rename));
    assert(!unlink(path));
    assert(!bpf_map_lookup_elem(m->policy, &(u32){0}, &restored) && restored == gen + 2);
    assert(!bpf_map_lookup_elem(m->trusted[0], &k4, &val) && val == 1);
    assert(bpf_map_lookup_elem(m->trusted[1], &k6, &val) == -ENOENT);

    // A writer can disappear before commit or rollback. Even a no-op publication
    // must reconcile the live tries without advancing the policy generation.
    pid_t writer = fork();
    assert(writer >= 0);
    if (!writer)
    {
        trust_update_t pending = {0};
        assert(!stage_trust(m->trusted, &cfg, NULL, &pending));
        _exit(0);
    }
    int status;
    assert(waitpid(writer, &status, 0) == writer && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!bpf_map_lookup_elem(m->trusted[1], &k6, &val) && val == 1);
    drop->set = 0;
    allow->ip.max_len = 73;
    assert(!update_pinned_filters(&cfg));
    assert(!bpf_map_lookup_elem(m->policy, &(u32){0}, &gen) && gen == restored);
    assert(!bpf_map_lookup_elem(m->trusted[0], &k4, &val) && val == 1);
    assert(bpf_map_lookup_elem(m->trusted[1], &k6, &val) == -ENOENT);
    cli_prog = NULL;
}

static void check_full_trust(policy_maps_t *m)
{
    static config__t cfg;
    set_cfg_defaults(&cfg);
    cfg.filters_cnt = MAX_FILTERS;
    u8 live[MAX_FILTERS];
    memset(live, RULE_V4 | RULE_V6, sizeof(live));
    trust_update_t trust = {0};
    for (int pass = 0; pass < 2; pass++)
    {
        for (int i = 0; i < MAX_FILTERS; i++)
        {
            filter_rule_cfg_t *f = &cfg.filters[i];
            set_filter_defaults(f);
            f->set = 1;
            char ip[INET6_ADDRSTRLEN];
            struct in_addr a = {.s_addr = htonl(0x0a000001 + pass * MAX_FILTERS + i)};
            assert(inet_ntop(AF_INET, &a, ip, sizeof(ip)));
            f->ip.src_ip = strdup(ip);
            snprintf(ip, sizeof(ip), "2001:db8:%x::%x", pass, i + 1);
            f->ip.src_ip6 = strdup(ip);
            assert(f->ip.src_ip && f->ip.src_ip6);
        }
        assert(!stage_trust(m->trusted, &cfg, live, &trust));
        assert(!finish_trust(&trust, pass)); // Roll back a completely disjoint replacement.
    }
    for (int i = 0; i < MAX_FILTERS; i++)
    {
        lpm_trie_key_t k4 = {.prefix_len = 32, .data = htonl(0x0a000001 + i)};
        lpm_trie_key6_t k6 = {.prefix_len = 128};
        char ip[INET6_ADDRSTRLEN];
        snprintf(ip, sizeof(ip), "2001:db8:0::%x", i + 1);
        assert(inet_pton(AF_INET6, ip, k6.data) == 1);
        u8 val;
        assert(!bpf_map_lookup_elem(m->trusted[0], &k4, &val) && val == 1);
        assert(!bpf_map_lookup_elem(m->trusted[1], &k6, &val) && val == 1);
    }
    free_cfg(&cfg);
}

#ifdef ENABLE_OUTBOUND_BYPASS
static void check_service_banks(policy_maps_t *m)
{
    config__t cfg = {0};
    set_cfg_defaults(&cfg);
    cfg.filters_cnt = 3;
    filter_rule_cfg_t *allow = &cfg.filters[1], *drop = &cfg.filters[2];
    allow->set = allow->action = allow->udp.enabled = 1;
    allow->udp.dport = strdup("8443");
    allow->ip.max_len = 50; // IPv4 UDP fits, IPv6 UDP does not.
    drop->set = 1;
    drop->action = drop->block_time = 0;
    drop->flow_pps = 0;

    filter_update_t t;
    assert(!stage_filters_ex(m->filters, m->policy, m->svc_ports, m->cache_caps, &cfg, 1, &t));
    assert(t.changed && t.live[1] == RULE_V4);
    u32 bank = (t.generation + 1) & 1;
    service_ports_t svc;
    assert(!bpf_map_lookup_elem(m->svc_ports, &bank, &svc));
    assert(svc.word[0][8443 / 64] == (1ULL << (8443 % 64)));
    assert(!svc.word[1][8443 / 64]);
    bank |= 2;
    assert(!bpf_map_lookup_elem(m->svc_ports, &bank, &svc));
    assert(!svc.word[0][8443 / 64] && !svc.word[1][8443 / 64]);
    assert(!commit_filters(m->policy, &t));
    assert(!rollback_filters(m->policy, &t));
    free_cfg(&cfg);
}
#endif

static void check_rollback(const char *path)
{
    struct xdp_program *prog = load_bpf_obj(path);
    policy_maps_t m = {0};
    config__t old = {0}, next = {0};
    set_cfg_defaults(&old);
    set_cfg_defaults(&next);
    assert(prog && !prepare_policy(prog, &m, &old));
#ifdef ENABLE_SOCKOPS
    struct bpf_object *early = load_early_hooks(get_bpf_obj(prog), path);
    assert(early && bpf_object__find_program_by_name(early, "xdpfw_sockops"));
    assert(bpf_program__fd(bpf_object__find_program_by_name(early, "xdp_prog_main")) < 0);
    struct bpf_map *shared;
    bpf_object__for_each_map(shared, early)
    {
        if (bpf_map__is_internal(shared)) continue;
        u32 id = map_id(bpf_map__fd(shared));
        assert(id && id == map_id(get_map_fd(prog, bpf_map__name(shared))));
    }
    bpf_object__close(early);
#endif
    load_and_check_policy(get_bpf_obj(prog));
#ifdef ENABLE_UDP_SOCKET_ID
    int peers = get_map_fd(prog, "map_outbound_udp_peer");
    outbound_udp_key_t peer_key = {.family = 4, .cookie = 1};
    outbound_udp_val_t val = {0};
    assert(!has_live_udp_peers(prog));
    assert(!bpf_map_update_elem(peers, &peer_key, &val, BPF_ANY));
    peer_key.cookie++;
    val.expiry = get_boot_nano_time() - 1;
    assert(!bpf_map_update_elem(peers, &peer_key, &val, BPF_ANY));
    assert(!has_live_udp_peers(prog));
    val.expiry += 60ULL * NANO_TO_SEC;
    assert(!bpf_map_update_elem(peers, &peer_key, &val, BPF_ANY));
    assert(has_live_udp_peers(prog));
    assert(!bpf_map_delete_elem(peers, &peer_key));
    peer_key.cookie--;
    assert(!bpf_map_delete_elem(peers, &peer_key));
#endif
#ifdef ENABLE_SOCKOPS
    // Only the loader's attach/detach path owns this flag. Simulate activation
    // on private maps and verify that policy rollback and publication leave it alone.
    int active_fd = get_map_fd(prog, "map_sockops_active");
    u32 zero = 0;
    u64 one = 1, active;
    assert(!bpf_map_lookup_elem(active_fd, &zero, &active) && !active);
    assert(!bpf_map_update_elem(active_fd, &zero, &one, BPF_ANY));
#endif
#ifdef ENABLE_OUTBOUND_BYPASS
    int tcp_fd = get_map_fd(prog, "map_outbound_tcp_peer");
    struct bpf_sock_tuple tuple = {.ipv4 = {inet_addr("192.0.2.1"), inet_addr("203.0.113.1"),
                                            htons(443), htons(56746)}};
    u64 owner = 42;
    assert(!bpf_map_update_elem(tcp_fd, &tuple, &owner, BPF_ANY));
#endif
    // Unsaved CLI prefix, deliberately absent from the old file.
    assert(!add_range_drop(m.ranges, inet_addr("192.0.2.0"), 24));
    lpm_key_any_t key;
    int v6;
    assert(!parse_drop_range_key("192.0.2.5/24", &v6, &key));
    assert(has_exact_range_drop(m.ranges, &key, v6) == 1);
    assert(!parse_drop_range_key("192.0.2.5/32", &v6, &key));
    assert(!has_exact_range_drop(m.ranges, &key, v6));
    assert(!parse_drop_range_key("2001:db8::5/64", &v6, &key));
    assert(!edit_range_drop_key(m.ranges6, &key, 1));
    assert(has_exact_range_drop(m.ranges6, &key, v6) == 1);
    assert(!parse_drop_range_key("2001:db8::5/128", &v6, &key));
    assert(!has_exact_range_drop(m.ranges6, &key, v6));
    assert(!edit_config_range(&next, "2001:db8:1::/64", 1));
    assert(!edit_config_range(&next, "203.0.113.0/24", 1));
    next.my_ips[next.my_ips_cnt++] = strdup("198.51.100.5");
    next.my_ip6s[next.my_ip6s_cnt++] = strdup("2001:db8::5");
    next.filters_cnt = 1;
    next.filters[0].set = next.filters[0].udp.enabled = 1;
#ifdef POLICY_LOCK_PATH
    // Kill a writer after staging. A competing writer must be excluded
    // until exit and must be able to reuse the incomplete bank afterwards.
    int ready[2];
    assert(!pipe(ready));
    pid_t child = fork();
    assert(child >= 0);
    if (!child)
    {
        close(ready[0]);
        filter_update_t staged;
        assert(lock_policy() >= 0);
        next.filters[0].action = 0;
        assert(!stage_filters_ex(m.filters, m.policy, m.svc_ports, m.cache_caps, &next, 1, &staged) && staged.changed);
        assert(write(ready[1], "x", 1) == 1);
        alarm(10);
        pause();
        _exit(1);
    }
    close(ready[1]);
    char token;
    assert(read(ready[0], &token, 1) == 1);
    close(ready[0]);
    assert(try_lock_policy() < 0 && errno == EWOULDBLOCK);
    check_side_maps(&m, 0);
    int status;
    assert(!kill(child, SIGKILL) && waitpid(child, &status, 0) == child);
    assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    int lock = try_lock_policy();
    assert(lock >= 0);
    check_side_maps(&m, 0);
#endif
    int *targets[] = {&m.filters, &m.my_ip6, &m.ranges, &m.ranges6, &m.policy};
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++)
    {
        // A read-only FD permits snapshots but forces the actual write to fail.
        struct bpf_get_fd_by_id_opts opts = {.sz = sizeof(opts), .open_flags = BPF_F_RDONLY};
        int original = *targets[i];
        *targets[i] = bpf_map_get_fd_by_id_opts(map_id(original), &opts);
        assert(*targets[i] >= 0);
        assert(apply_policy(&m, &next, &old) != 0);
        close(*targets[i]);
        *targets[i] = original;
        check_side_maps(&m, 0);
#ifdef ENABLE_OUTBOUND_BYPASS
        assert(!bpf_map_lookup_elem(tcp_fd, &tuple, &owner) && owner == 42);
#endif
#ifdef ENABLE_SOCKOPS
        assert(!bpf_map_lookup_elem(active_fd, &zero, &active) && active == 1);
#endif
    }
    assert(!apply_policy(&m, &next, &old));
    check_side_maps(&m, 1);
    // Reconcile a partially modified live policy even if the bank already
    // matches the file. The selector and cache generation must stay put.
    assert(!sync_local_ips(m.my_ip, m.arp, AF_INET, NULL, 0));
    assert(!add_range_drop(m.ranges, inet_addr("192.0.2.0"), 24));
    assert(!delete_range_drop(m.ranges, inet_addr("203.0.113.0"), 24));
    assert(!apply_policy(&m, &next, &next));
    check_side_maps(&m, 1);
#ifdef ENABLE_OUTBOUND_BYPASS
    assert(!bpf_map_lookup_elem(tcp_fd, &tuple, &owner) && owner == 42);
#endif
#ifdef ENABLE_SOCKOPS
    assert(!bpf_map_lookup_elem(active_fd, &zero, &active) && active == 1);
#endif
#ifdef ENABLE_ABUSE_STRIKES
    // Tightening must not publish a lower threshold if score reset failed.
    next.abuse_profile = 2;
    assert(!apply_policy(&m, &next, &next));
    // The loader's old config does not contain this live-only deny override.
    lpm_trie_key_t child_key = {.prefix_len = 32, .data = inet_addr("192.0.2.9")};
    u8 trust_val;
    assert(!bpf_map_update_elem(m.trusted[0], &child_key, &(u8){0}, BPF_ANY));
    struct bpf_get_fd_by_id_opts rd = {.sz = sizeof(rd), .open_flags = BPF_F_RDONLY};
    int original6 = m.trusted[1];
    m.trusted[1] = bpf_map_get_fd_by_id_opts(map_id(original6), &rd);
    assert(m.trusted[1] >= 0);
    config__t both = next;
    both.filters[0].ip.src_ip = "192.0.2.9";
    both.filters[0].ip.src_ip6 = "2001:db8::9";
    assert(apply_policy(&m, &both, &next) == RELOAD_ROLLED_BACK);
    assert(!bpf_map_lookup_elem(m.trusted[0], &child_key, &trust_val) && !trust_val);
    close(m.trusted[1]);
    m.trusted[1] = original6;
    config__t strict = next;
    strict.abuse_profile = 3;
    u32 peer = inet_addr("192.0.2.9");
    abuse_state_t before = {.ban_hist = 17, .tally = 9, .expire = UINT64_MAX}, after;
    assert(!bpf_map_update_elem(m.abuse[0], &peer, &before, BPF_ANY));
    int writable = m.abuse[0];
    struct bpf_get_fd_by_id_opts ro = {.sz = sizeof(ro), .open_flags = BPF_F_RDONLY};
    m.abuse[0] = bpf_map_get_fd_by_id_opts(map_id(writable), &ro);
    assert(m.abuse[0] >= 0);
    // Force a bank flip before the late failure. The failed generation must stay retired.
    u32 before_gen, gen;
    assert(!bpf_map_lookup_elem(m.policy, &(u32){0}, &before_gen));
    strict.filters[0].ip.max_ttl = 64;
    assert(apply_policy(&m, &strict, &next) == RELOAD_ROLLED_BACK);
    assert(!bpf_map_lookup_elem(m.policy, &(u32){0}, &gen) && gen == before_gen + 2);
    assert(!bpf_map_lookup_elem(m.trusted[0], &child_key, &trust_val) && !trust_val);
    close(m.abuse[0]);
    m.abuse[0] = writable;
    abuse_cfg_t live;
    assert(!bpf_map_lookup_elem(m.abuse_cfg, &(u32){0}, &live) && live.threshold == 10);
    assert(!bpf_map_lookup_elem(writable, &peer, &after) && after.tally == 9);
    strict.filters[0].ip.max_ttl = 65;
    assert(!apply_policy(&m, &strict, &next));
    assert(!bpf_map_lookup_elem(m.policy, &(u32){0}, &gen) && gen == before_gen + 3);
    assert(!bpf_map_lookup_elem(m.abuse_cfg, &(u32){0}, &live) && live.threshold == 6);
    assert(!bpf_map_lookup_elem(writable, &peer, &after));
    assert(after.ban_hist == before.ban_hist && !after.tally && !after.expire);
#endif
    // A full trie must reject new prefixes until a temporary slot expires.
    assert(!delete_range_drop(m.ranges, inet_addr("203.0.113.0"), 24));
    lpm_key_any_t host = {.v4.prefix_len = 32};
    for (u32 i = 0; i < MAX_IP_RANGES; i++)
    {
        host.v4.data = htonl(i);
        assert(!edit_range_drop_key_exp(m.ranges, &host, UINT64_MAX));
    }
    range_delta_t delta = {0};
    assert(update_range_drops(m.ranges, &next, &delta));
    assert(!edit_range_drop_key_exp(m.ranges, &host, 1));
    assert(!update_range_drops(m.ranges, &next, &delta) && delta.active == MAX_IP_RANGES);
    assert(!has_exact_range_drop(m.ranges, &host, 0));
    assert(!finish_range_drops(m.ranges, &delta, 1));
    u64 restored;
    assert(!bpf_map_lookup_elem(m.ranges, &host, &restored) && restored == 1);
    assert(!parse_drop_range_key("203.0.113.0/24", &v6, &key));
    assert(!has_exact_range_drop(m.ranges, &key, 0));
#ifdef ENABLE_ABUSE_STRIKES
    // Only the last two keys have long bans. They share a /64 and the same level.
    u32 entries = 2 * ABUSE_STRIKE_RL_MAX + 2;
    if (entries <= m.capacity[1])
    {
        struct in6_addr addr, prev;
        assert(inet_pton(AF_INET6, "2001:db8::", &addr) == 1);
        for (u32 i = 0; i < entries; i++)
        {
            memcpy(&addr.s6_addr[12], &i, sizeof(i));
            assert(!bpf_map_update_elem(m.block[1], &addr, &(u64){0}, BPF_NOEXIST));
        }
        assert(!bpf_map_get_next_key(m.block[1], NULL, &addr));
        for (u32 i = 1; i < entries; i++)
        {
            prev = addr;
            assert(!bpf_map_get_next_key(m.block[1], &prev, &addr));
        }
        u64 early = get_boot_nano_time() + 3600 * NANO_TO_SEC, late = early + 1200 * NANO_TO_SEC;
        assert(!bpf_map_update_elem(m.block[1], &prev, &early, BPF_EXIST));
        assert(!bpf_map_update_elem(m.block[1], &addr, &late, BPF_EXIST));
        abuse_cfg_t balanced = abuse_cfg_for_profile(2);
        seed_escalated_levels_from_blocks(&m, &balanced);
        abuse_state_t st;
        assert(!bpf_map_lookup_elem(m.abuse[1], &addr, &st));
        assert(st.ban_hist == abuse_pack_ban_hist(1, abuse_time_tick(late)));
        assert(!bpf_map_lookup_elem(m.abuse[1], &prev, &st));
        u64 expected = sizeof(ipv6_track_key_t) == 8 ? late : early;
        assert(st.ban_hist == abuse_pack_ban_hist(1, abuse_time_tick(expected)));
    }
#endif
    check_family_trust(prog, &m);
    check_full_trust(&m);
#ifdef ENABLE_OUTBOUND_BYPASS
    check_service_banks(&m);
#endif
    xdp_program__close(prog);
    free_cfg(&next);
    free_cfg(&old);
#ifdef POLICY_LOCK_PATH
    close(lock);
#endif
}
#endif

#ifdef ENABLE_OUTBOUND_BYPASS
#ifdef ENABLE_UDP_SOCKET_ID
static void check_udp_resize(const char *path, u32 capacity)
{
    struct xdp_program *prog = load_bpf_obj(path);
    assert(prog);
    const char *name = peer_maps[UDP_PEERS];
    struct bpf_map *map = bpf_object__find_map_by_name(get_bpf_obj(prog), name);
    assert(map && !bpf_map__set_max_entries(map, capacity));
    outbound_udp_key_t key = {.local_port = htons(42000), .remote_port = htons(443), .cookie = 42};
    u64 until = get_boot_nano_time() + 30ULL * NANO_TO_SEC;
    int old = bpf_map_create(BPF_MAP_TYPE_LRU_HASH, name, sizeof(key), sizeof(until), 8, NULL);
    assert(old >= 0 && peer_slot(prog, old) == UDP_PEERS);
    for (int i = 0; i < 4; i++)
    {
        key.family = i & 1 ? 6 : 4;
        key.remote[0] = i + 1;
        u64 expiry = i < 2 ? until : i - 2;
        assert(!bpf_map_update_elem(old, &key, &expiry, BPF_ANY));
    }
    assert(restore_peer_fd(prog, old, UDP_PEERS));
    int fresh = bpf_map__fd(map);
    assert(map_id(fresh) && map_id(fresh) != map_id(old));
    unsigned found = 0;
    for (int i = 0; i < 4; i++)
    {
        key.family = i & 1 ? 6 : 4;
        key.remote[0] = i + 1;
        u64 expiry;
        if (bpf_map_lookup_elem(fresh, &key, &expiry)) { assert(errno == ENOENT); continue; }
        assert(i < 2 && expiry == until);
        found++;
        key.cookie++;
        assert(bpf_map_lookup_elem(fresh, &key, &expiry) && errno == ENOENT);
        key.cookie--;
    }
    assert(found == (capacity < 2 ? capacity : 2));
    close(old);
    xdp_program__close(prog);
}
#endif

static void check_tcp_restart(void)
{
    int listener = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(addr);
    assert(!bind(listener, (void *)&addr, len) && !listen(listener, 1));
    assert(!getsockname(listener, (void *)&addr, &len) && !connect(client, (void *)&addr, len));
    int accepted = accept(listener, NULL, NULL);
    assert(accepted >= 0);
    struct bpf_sock_tuple key;
    memset(&key, 0, sizeof(key));
    key.ipv4.saddr = key.ipv4.daddr = addr.sin_addr.s_addr;
    key.ipv4.sport = addr.sin_port;
    assert(!getsockname(client, (void *)&addr, &len));
    key.ipv4.dport = addr.sin_port;
    u64 owner, stored;
    len = sizeof(owner);
    assert(!getsockopt(client, SOL_SOCKET, SO_COOKIE, &owner, &len));
    int old = bpf_map_create(BPF_MAP_TYPE_HASH, NULL, sizeof(key), sizeof(owner), 4, NULL);
    int fresh = bpf_map_create(BPF_MAP_TYPE_HASH, NULL, sizeof(key), sizeof(owner), 4, NULL);
    assert(old >= 0 && fresh >= 0);
    stored = owner + 1;
    assert(!bpf_map_update_elem(old, &key, &stored, BPF_ANY));
    assert(restore_tcp_family(old, fresh, AF_INET) == 0);
    assert(!bpf_map_update_elem(old, &key, &owner, BPF_ANY));
    assert(restore_tcp_family(old, fresh, AF_INET) == 1);
    assert(!bpf_map_lookup_elem(fresh, &key, &stored) && stored == owner);
    struct bpf_sock_tuple stale = key;
    stale.ipv4.sport = 0;
    assert(!bpf_map_update_elem(old, &stale, &owner, BPF_ANY));
    assert(!prune_tcp_peers(old, fresh, 4));
    assert(bpf_map_lookup_elem(old, &stale, &stored) && errno == ENOENT);
    assert(!bpf_map_lookup_elem(old, &key, &stored) && stored == owner);
    close(fresh);
    close(old);
    close(client);
    close(accepted);
    close(listener);
}
#endif

int main(int argc, char **argv)
{
#ifdef ENABLE_OUTBOUND_BYPASS
    check_tcp_restart();
#endif
    assert(argc == 2);
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_UDP_SOCKET_ID)
    check_udp_resize(argv[1], 1);
    check_udp_resize(argv[1], 16);
#endif
#if defined(ENABLE_IP_RANGE_DROP) && defined(ENABLE_ARP_FILTER) && defined(ENABLE_NDP_FILTER) && !defined(ENABLE_RODATA_MY_IP)
    check_rollback(argv[1]);
#endif
    // Each run uses fresh maps, including rate windows and admissions.
    stats_t raw = exercise(argv[1], 0);
    stats_t pruned = exercise(argv[1], 1);
    assert(!memcmp(&raw, &pruned, sizeof(raw)));
    puts("Kernel policy publication tests passed.");
}
