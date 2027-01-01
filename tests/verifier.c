// Exercise the kernel verifier only. No interfaces, pins or live maps are used.
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <string.h>

#ifdef ENABLE_RODATA_MY_IP
#ifdef VERIFY_CONFIG
// Use the same address validation, link-local discovery and packing as startup.
#define main loader_main
#include <loader/prog.c>
#undef main

static int configured_addresses(xdp_rodata_cfg_t *rodata)
{
    config__t cfg = {0};
    my_ip_snapshot_t snap;
    const char *path = getenv("VERIFIER_CONFIG");
    int failed = !path || !*path || load_cfg(&cfg, path, 1, NULL);
    free(cfg.log_file);
    cfg.log_file = NULL;
    if (!failed) failed = prepare_local_ips(&cfg, NULL);
    if (!failed) build_rodata_cfg(&cfg, rodata, &snap, 0);
    free_cfg(&cfg);
    return failed;
}
#else
static void sample_addresses(xdp_rodata_cfg_t *cfg, unsigned n, unsigned n6)
{
    (void)cfg; (void)n; (void)n6;
#ifdef ENABLE_ARP_FILTER
    cfg->arp_enabled = n != 0;
    cfg->my_ip_cnt = n < RODATA_MAX_MY_IPS ? n : RODATA_MAX_MY_IPS;
    for (unsigned i = 0; i < cfg->my_ip_cnt; i++)
        cfg->my_ips[i] = htonl(0xc0000201U + i);
    cfg->my_ip_overflow = n > RODATA_MAX_MY_IPS && MAX_MY_IPS > RODATA_MAX_MY_IPS;
#endif
#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
    cfg->ndp_enabled = n6 != 0;
    cfg->my_ip6_cnt = n6 < RODATA_MAX_MY_IP6S ? n6 : RODATA_MAX_MY_IP6S;
    for (unsigned i = 0; i < cfg->my_ip6_cnt; i++)
    {
        cfg->my_ip6s[i].lo = htobe64(0x20010db800000000ULL);
        cfg->my_ip6s[i].hi = htobe64(i + 1);
    }
    cfg->my_ip6_overflow = n6 > RODATA_MAX_MY_IP6S && MAX_MY_IP6S > RODATA_MAX_MY_IP6S;
#endif
}
#endif
#endif

enum { VERIFIER_STATS = 4, BPF_STACK_LIMIT = 512 };

// The '+' list contains individual frames, including siblings. Only the
// kernel's 'max' accounts for call paths and per-frame alignment.
static void print_stack(const char *log, const char *prefix)
{
    const char *line = strstr(log, "stack depth ");
    unsigned int main_depth, peak;
    if (!line || sscanf(line, "stack depth %u", &main_depth) != 1)
    {
        printf(" %sstack=unavailable", prefix);
        return;
    }
    printf(" %smain_frame=%uB", prefix, main_depth);
    const char *end = strchr(line, '\n');
    const char *max = strstr(line, " max ");
    if (max && (!end || max < end) && sscanf(max, " max %u", &peak) == 1 &&
        peak >= main_depth && peak <= BPF_STACK_LIMIT)
        printf(" %sstack=%u/%uB (%uB left)", prefix, peak, BPF_STACK_LIMIT, BPF_STACK_LIMIT - peak);
    else
        printf(" %sstack_peak=unavailable", prefix);
}

static int verify(const char *path, const void *initial, size_t len)
{
    struct bpf_object *obj = bpf_object__open_file(path, NULL);
    if (libbpf_get_error(obj)) return 1;
    if (initial)
    {
        struct bpf_map *map = bpf_object__find_map_by_name(obj, ".rodata.cfg");
        if (!map || bpf_map__set_initial_value(map, initial, len))
        {
            fprintf(stderr, "[FAIL] %s incompatible .rodata.cfg\n", path);
            bpf_object__close(obj);
            return 1;
        }
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "xdp_prog_main");
    struct {
        const char *name, *prefix;
        struct bpf_program *prog;
        char log[16384];
    } hooks[] = {
        {"xdpfw_sockops", "sockops_", NULL, {0}},
        {"xdpfw_udp_tx", "udp_tx_", NULL, {0}},
        {"xdpfw_udp_rx", "udp_rx_", NULL, {0}},
        {"xdpfw_udp_new", "udp_new_", NULL, {0}},
    };
    const size_t count = sizeof(hooks) / sizeof(*hooks);
    struct bpf_prog_info info = {0};
    __u32 size = sizeof(info);
    char log[65536] = {0};
    int failed = !prog || bpf_program__set_log_buf(prog, log, sizeof(log)) ||
                 bpf_program__set_log_level(prog, VERIFIER_STATS) ||
                 bpf_program__set_type(prog, BPF_PROG_TYPE_XDP) ||
                 bpf_program__set_flags(prog, BPF_F_XDP_HAS_FRAGS);
    for (size_t i = 0; !failed && i < count; i++)
    {
        struct bpf_program *p = bpf_object__find_program_by_name(obj, hooks[i].name);
        hooks[i].prog = p;
        if (p) failed = bpf_program__set_log_buf(p, hooks[i].log, sizeof(hooks[i].log)) ||
                        bpf_program__set_log_level(p, VERIFIER_STATS);
    }
    failed = failed || bpf_object__load(obj) ||
                 bpf_obj_get_info_by_fd(bpf_program__fd(prog), &info, &size);
    if (failed)
    {
        fputs(log, stderr);
        for (size_t i = 0; i < count; i++) fputs(hooks[i].log, stderr);
        fprintf(stderr, "[FAIL] %s could not be loaded or inspected\n", path);
    }
    else
    {
        printf("[OK] %s", path);
        if (info.verified_insns)
            printf(" verified_insns=%u (%.2f%% left against 1M)",
                   info.verified_insns, 100.0 - info.verified_insns / 10000.0);
        else
            printf(" verifier count unavailable");
        // Translated BPF slots and native code size describe the loaded
        // program. verified_insns above counts work done by the verifier.
        if (info.xlated_prog_len)
            printf(" xlated_slots=%u", (unsigned)(info.xlated_prog_len / sizeof(struct bpf_insn)));
        if (info.jited_prog_len)
            printf(" jit_bytes=%u", info.jited_prog_len);
        print_stack(log, "");
        for (size_t i = 0; i < count; i++)
        {
            if (!hooks[i].prog) continue;
            struct bpf_prog_info hook_info = {0};
            __u32 len = sizeof(hook_info);
            if (!bpf_obj_get_info_by_fd(bpf_program__fd(hooks[i].prog), &hook_info, &len))
                printf(" %sinsns=%u", hooks[i].prefix, hook_info.verified_insns);
            print_stack(hooks[i].log, hooks[i].prefix);
        }
        putchar('\n');
    }
    bpf_object__close(obj);
    return failed;
}

int main(int argc, char **argv)
{
    int failed = argc < 2;
#ifdef ENABLE_RODATA_MY_IP
#ifdef VERIFY_CONFIG
    xdp_rodata_cfg_t profiles[1] = {0};
    if (configured_addresses(profiles)) return 1;
    printf("Address configuration: %s\n", getenv("VERIFIER_CONFIG"));
#else
    xdp_rodata_cfg_t profiles[6] = {0};
    sample_addresses(&profiles[1], 1, 1);
    sample_addresses(&profiles[2], 2, 2);
    sample_addresses(&profiles[3], RODATA_MAX_MY_IPS, RODATA_MAX_MY_IP6S);
    sample_addresses(&profiles[4], 2, ~0U);
    sample_addresses(&profiles[5], ~0U, ~0U);
    puts("Synthetic address profiles (set VERIFIER_CONFIG to check the startup configuration)");
#endif
    for (size_t j = 0; j < sizeof(profiles) / sizeof(*profiles); j++)
    {
        xdp_rodata_cfg_t *c = &profiles[j];
        printf(".rodata.cfg v4=%u%s v6=%u%s\n", c->my_ip_cnt, c->my_ip_overflow ? "+map" : "",
               c->my_ip6_cnt, c->my_ip6_overflow ? "+map" : "");
        fflush(stdout);
        for (int i = 1; i < argc; i++) failed |= verify(argv[i], c, sizeof(*c));
    }
#else
    for (int i = 1; i < argc; i++) failed |= verify(argv[i], NULL, 0);
#endif
    return failed;
}
