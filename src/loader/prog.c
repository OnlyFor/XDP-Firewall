#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>

#include <signal.h>

#include <sys/resource.h>
#include <sys/sysinfo.h>
#include <sys/stat.h>

#include <net/if.h>

#include <loader/utils/cli.h>
#include <loader/utils/config.h>
#include <loader/utils/xdp.h>
#include <loader/utils/logging.h>
#include <loader/utils/stats.h>
#include <loader/utils/helpers.h>

volatile sig_atomic_t cont = 1;
int doing_stats = 0;

/**
 * Unpins required BPF maps from file system.
 *
 * @param cfg A pointer to the config structure.
 * @param obj A pointer to the BPF object.
 * @param ignore_errors Whether to ignore errors.
 */
static void unpin_needed_maps(config__t* cfg, struct bpf_object* obj, int ignore_errors)
{
    int ret;

    // Unpin stats map.
    if ((ret = unpin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_stats")) != 0)
    {
        if (!ignore_errors)
        {
            log_msg(cfg, 1, 0, "[WARNING] Failed to un-pin BPF map 'map_stats' from file system (%d).", ret);
        }
    }

    // Unpin block map.
    if ((ret = unpin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_block")) != 0)
    {
        if (!ignore_errors)
        {
            log_msg(cfg, 1, 0, "[WARNING] Failed to un-pin BPF map 'map_block' from file system (%d).", ret);
        }
    }
    // Unpin allow cache map.
    if ((ret = unpin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_allow")) != 0)
    {
        if (!ignore_errors)
        {
            log_msg(cfg, 1, 0, "[WARNING] Failed to un-pin BPF map 'map_allow' from file system (%d).", ret);
        }
    }
    // Unpin allow cache map.
    if ((ret = unpin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_allow_ip")) != 0)
    {
        if (!ignore_errors)
        {
            log_msg(cfg, 1, 0, "[WARNING] Failed to un-pin BPF map 'map_allow_ip' from file system (%d).", ret);
        }
    }
#ifdef ENABLE_IPV6
    // Unpin block (IPv6) map.
    if ((ret = unpin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_block6")) != 0)
    {
        if (!ignore_errors)
        {
            log_msg(cfg, 1, 0, "[WARNING] Failed to un-pin BPF map 'map_block6' from file system (%d).", ret);
        }
    }
    // Unpin allow cache (IPv6) map.
    if ((ret = unpin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_allow6")) != 0)
    {
        if (!ignore_errors)
        {
            log_msg(cfg, 1, 0, "[WARNING] Failed to un-pin BPF map 'map_allow6' from file system (%d).", ret);
        }
    }
    // Unpin allow cache (IPv6) map.
    if ((ret = unpin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_allow_ip6")) != 0)
    {
        if (!ignore_errors)
        {
            log_msg(cfg, 1, 0, "[WARNING] Failed to un-pin BPF map 'map_allow_ip6' from file system (%d).", ret);
        }
    }
#endif

#ifdef ENABLE_IP_RANGE_DROP
    // Unpin IPv4 range drop map.
    if ((ret = unpin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_range_drop")) != 0)
    {
        if (!ignore_errors)
        {
            log_msg(cfg, 1, 0, "[WARNING] Failed to un-pin BPF map 'map_range_drop' from file system (%d).", ret);
        }
    }
#endif

#ifdef ENABLE_FILTERS
    // Unpin filters map.
    if ((ret = unpin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_filters")) != 0)
    {
        if (!ignore_errors)
        {
            log_msg(cfg, 1, 0, "[WARNING] Failed to un-pin BPF map 'map_filters' from file system (%d).", ret);
        }
    }

#ifdef ENABLE_FILTER_LOGGING
    // Unpin filters log map.
    if ((ret = unpin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_filter_log")) != 0)
    {
        if (!ignore_errors)
        {
            log_msg(cfg, 1, 0, "[WARNING] Failed to un-pin BPF map 'map_filter_log' from file system (%d).", ret);
        }
    }
#endif
#endif
}

#ifdef ENABLE_RODATA_MY_IP
typedef struct
{
    u32 v4_cnt;
    u32 v4[MAX_MY_IPS];
    u32 v6_cnt;
    xdp_rodata_ip6_t v6[MAX_MY_IP6S];
} my_ip_snapshot_t;

static int cmp_u32(const void *a, const void *b)
{
    u32 va = *(const u32 *)a;
    u32 vb = *(const u32 *)b;
    return (va > vb) - (va < vb);
}

static int cmp_ip6(const void *a, const void *b)
{
    return memcmp(a, b, sizeof(xdp_rodata_ip6_t));
}

static void build_rodata_cfg(config__t *cfg, xdp_rodata_cfg_t *rodata, my_ip_snapshot_t *snap, int log_errors)
{
    memset(rodata, 0, sizeof(*rodata));
    memset(snap, 0, sizeof(*snap));

#ifdef ENABLE_ARP_FILTER
    for (int i = 0; i < cfg->my_ips_cnt; i++)
    {
        struct in_addr addr4;
        if (inet_pton(AF_INET, cfg->my_ips[i], &addr4) != 1)
        {
            if (log_errors)
            {
                log_msg(cfg, 0, 1, "[ERROR] Invalid IPv4 address '%s' in 'my_ips'.", cfg->my_ips[i]);
            }
            continue;
        }

        int dup = 0;
        for (u32 j = 0; j < snap->v4_cnt; j++)
        {
            if (snap->v4[j] == addr4.s_addr)
            {
                dup = 1;
                break;
            }
        }
        if (dup)
        {
            continue;
        }

        if (snap->v4_cnt < MAX_MY_IPS)
        {
            snap->v4[snap->v4_cnt++] = addr4.s_addr;
        }

        if (rodata->my_ip_cnt < RODATA_MAX_MY_IPS)
        {
            rodata->my_ips[rodata->my_ip_cnt++] = addr4.s_addr;
        }
        else
        {
            rodata->my_ip_overflow = 1;
        }
    }
    if (snap->v4_cnt > 1)
    {
        qsort(snap->v4, snap->v4_cnt, sizeof(snap->v4[0]), cmp_u32);
    }
    rodata->arp_enabled = (rodata->my_ip_cnt > 0) ? 1 : 0;
    if (log_errors && cfg->my_ips_cnt > 0 && rodata->my_ip_cnt == 0)
    {
        log_msg(cfg, 0, 1, "[WARNING] No valid IPv4 addresses in 'my_ips'; ARP/IPv4 destination filter will be disabled.");
    }
#endif

#ifdef ENABLE_NDP_FILTER
    for (int i = 0; i < cfg->my_ip6s_cnt; i++)
    {
        struct in6_addr addr6;
        if (inet_pton(AF_INET6, cfg->my_ip6s[i], &addr6) != 1)
        {
            if (log_errors)
            {
                log_msg(cfg, 0, 1, "[ERROR] Invalid IPv6 address '%s' in 'my_ip6s'.", cfg->my_ip6s[i]);
            }
            continue;
        }

        int dup = 0;
        for (u32 j = 0; j < snap->v6_cnt; j++)
        {
            if (memcmp(&snap->v6[j], addr6.s6_addr, sizeof(xdp_rodata_ip6_t)) == 0)
            {
                dup = 1;
                break;
            }
        }
        if (dup)
        {
            continue;
        }

        if (snap->v6_cnt < MAX_MY_IP6S)
        {
            memcpy(&snap->v6[snap->v6_cnt++], addr6.s6_addr, sizeof(xdp_rodata_ip6_t));
        }

        if (rodata->my_ip6_cnt < RODATA_MAX_MY_IP6S)
        {
            memcpy(&rodata->my_ip6s[rodata->my_ip6_cnt++], addr6.s6_addr, sizeof(xdp_rodata_ip6_t));
        }
        else
        {
            rodata->my_ip6_overflow = 1;
        }
    }
    if (snap->v6_cnt > 1)
    {
        qsort(snap->v6, snap->v6_cnt, sizeof(snap->v6[0]), cmp_ip6);
    }
    rodata->ndp_enabled = (rodata->my_ip6_cnt > 0) ? 1 : 0;
    if (log_errors && cfg->my_ip6s_cnt > 0 && rodata->my_ip6_cnt == 0)
    {
        log_msg(cfg, 0, 1, "[WARNING] No valid IPv6 addresses in 'my_ip6s'; NDP/IPv6 destination filter will be disabled.");
    }
#endif
}
#endif

static void detach_attached_interfaces(config__t *cfg, struct xdp_program *prog, const int if_idx[MAX_INTERFACES], int skb, int offload)
{
    for (int i = 0; i < MAX_INTERFACES; i++)
    {
        if (if_idx[i] <= 0)
        {
            continue;
        }

        char* mode_used = NULL;

        if (attach_xdp(prog, &mode_used, if_idx[i], 1, skb, offload))
        {
            log_msg(cfg, 0, 0, "[WARNING] Failed to detach XDP program from interface index %d.", if_idx[i]);
        }
    }
}

int main(int argc, char *argv[])
{
    int ret;

    // Use full 64 KB buffering for non-TTY stdout (e.g. systemd StandardOutput=append:...)
    // so ringbuf event logs batch-flush together with [STATS] every stdout_update_time,
    // while interactive TTY stays line-buffered.
    if (isatty(STDOUT_FILENO))
    {
        setvbuf(stdout, NULL, _IOLBF, 0);
    }
    else
    {
        setvbuf(stdout, NULL, _IOFBF, 65536);
    }

    // Parse the command line.
    cli_t cli = {0};
    cli.cfg_file = CONFIG_DEFAULT_PATH;
    cli.verbose = -1;
    cli.pin_maps = -1;
    cli.update_time = -1;
    cli.no_stats = -1;
    cli.stats_per_second = -1;
    cli.stdout_update_time = -1;

    parse_cli(&cli, argc, argv);

    // Check for help.
    if (cli.help)
    {
        print_help_menu();

        return EXIT_SUCCESS;
    }

    // Initialize config.
    config__t cfg = {0};

    // Create overrides for config and set arguments from CLI.
    config_overrides_t cfg_overrides = {0};
    cfg_overrides.verbose = cli.verbose;
    cfg_overrides.log_file = cli.log_file;
    cfg_overrides.interface = cli.interface;
    cfg_overrides.pin_maps = cli.pin_maps;
    cfg_overrides.update_time = cli.update_time;
    cfg_overrides.no_stats = cli.no_stats;
    cfg_overrides.stats_per_second = cli.stats_per_second;
    cfg_overrides.stdout_update_time = cli.stdout_update_time;

    // Load config.
    if ((ret = load_cfg(&cfg, cli.cfg_file, 1, &cfg_overrides)) != 0)
    {
        fprintf(stderr, "[ERROR] Failed to load config from file system (%s)(%d).\n", cli.cfg_file, ret);

        return EXIT_FAILURE;
    }

    // Check for list option.
    if (cli.list)
    {
        print_cfg(&cfg);
        free_cfg(&cfg);

        return EXIT_SUCCESS;
    }

    // Sync cached log sink after config load.
    log_sync_sink(cfg.log_file);

    // Print tool info.
    if (cfg.verbose > 0)
    {
        print_tool_info();
    }

    // Check first interface.
    if (!cfg.interfaces[0])
    {
        log_msg(&cfg, 0, 1, "[ERROR] No interface(s) specified in config or CLI override.");
        log_close();
        free_cfg(&cfg);

        return EXIT_FAILURE;
    }

#ifdef ENABLE_OUTBOUND_BYPASS
    {
        u16 sys_port_min = 0;
        u16 sys_port_max = 0;

        if (read_local_port_range(LOCAL_PORT_RANGE_PROC_PATH, &sys_port_min, &sys_port_max) != 0)
        {
            log_msg(&cfg, 0, 1, "[ERROR] Failed to read '%s' for ENABLE_OUTBOUND_BYPASS verification.", LOCAL_PORT_RANGE_PROC_PATH);
            log_close();
            free_cfg(&cfg);
            return EXIT_FAILURE;
        }

        if (sys_port_min != OUTBOUND_PORT_MIN || sys_port_max != OUTBOUND_PORT_MAX)
        {
            log_msg(&cfg, 0, 1, "[ERROR] Sysctl net.ipv4.ip_local_port_range (%u %u) does not match compiled OUTBOUND_PORT_MIN/MAX (%d %d). Run: sysctl -w net.ipv4.ip_local_port_range=\"%d %d\"",
                    sys_port_min, sys_port_max, OUTBOUND_PORT_MIN, OUTBOUND_PORT_MAX, OUTBOUND_PORT_MIN, OUTBOUND_PORT_MAX);
            log_close();
            free_cfg(&cfg);
            return EXIT_FAILURE;
        }

#if OUTBOUND_TCP_TIMESTAMPS >= 0
        int sys_tcp_timestamps = -1;
        if (read_sysctl_int(TCP_TIMESTAMPS_PROC_PATH, &sys_tcp_timestamps) != 0)
        {
            log_msg(&cfg, 0, 1, "[ERROR] Failed to read '%s' for ENABLE_OUTBOUND_BYPASS verification.", TCP_TIMESTAMPS_PROC_PATH);
            log_close();
            free_cfg(&cfg);
            return EXIT_FAILURE;
        }

        if (sys_tcp_timestamps != OUTBOUND_TCP_TIMESTAMPS)
        {
            log_msg(&cfg, 0, 1, "[ERROR] Sysctl net.ipv4.tcp_timestamps (%d) does not match compiled OUTBOUND_TCP_TIMESTAMPS (%d). Run: sysctl -w net.ipv4.tcp_timestamps=%d",
                    sys_tcp_timestamps, OUTBOUND_TCP_TIMESTAMPS, OUTBOUND_TCP_TIMESTAMPS);
            log_close();
            free_cfg(&cfg);
            return EXIT_FAILURE;
        }
#endif

#if OUTBOUND_TCP_TW_REUSE >= 0
        int sys_tcp_tw_reuse = -1;
        if (read_sysctl_int(TCP_TW_REUSE_PROC_PATH, &sys_tcp_tw_reuse) != 0)
        {
            log_msg(&cfg, 0, 1, "[ERROR] Failed to read '%s' for ENABLE_OUTBOUND_BYPASS verification.", TCP_TW_REUSE_PROC_PATH);
            log_close();
            free_cfg(&cfg);
            return EXIT_FAILURE;
        }

        if (sys_tcp_tw_reuse != OUTBOUND_TCP_TW_REUSE)
        {
            log_msg(&cfg, 0, 1, "[ERROR] Sysctl net.ipv4.tcp_tw_reuse (%d) does not match compiled OUTBOUND_TCP_TW_REUSE (%d). Run: sysctl -w net.ipv4.tcp_tw_reuse=%d",
                    sys_tcp_tw_reuse, OUTBOUND_TCP_TW_REUSE, OUTBOUND_TCP_TW_REUSE);
            log_close();
            free_cfg(&cfg);
            return EXIT_FAILURE;
        }
#endif
    }
#endif

    log_msg(&cfg, 2, 0, "Raising RLimit...");

    // Raise RLimit.
    struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };

    if (setrlimit(RLIMIT_MEMLOCK, &rl))
    {
        log_msg(&cfg, 0, 1, "[ERROR] Failed to raise rlimit. Please make sure this program is ran as root!");
        log_close();
        free_cfg(&cfg);

        return EXIT_FAILURE;
    }

    log_msg(&cfg, 2, 0, "Loading XDP/BPF program at '%s'...", XDP_OBJ_PATH);

    // Determine custom LibBPF log level.
    int silent = 1;

    if (cfg.verbose > 4)
    {
        silent = 0;
    }

    set_libbpf_log_mode(silent);

    // Load BPF object.
    struct xdp_program *prog = load_bpf_obj(XDP_OBJ_PATH);

    if (prog == NULL)
    {
        log_msg(&cfg, 0, 1, "[ERROR] Failed to load eBPF object file. Object path => %s.", XDP_OBJ_PATH);
        log_close();
        free_cfg(&cfg);

        return EXIT_FAILURE;
    }

    // Verify map_stats ABI matches compiled stats_t before attaching to interfaces.
    {
        struct bpf_object *obj = get_bpf_obj(prog);
        struct bpf_map *stats_map = obj ? bpf_object__find_map_by_name(obj, "map_stats") : NULL;
        if (!stats_map)
        {
            log_msg(&cfg, 0, 1, "[ERROR] Failed to find 'map_stats' BPF map.");
            xdp_program__close(prog);
            log_close();
            free_cfg(&cfg);
            return EXIT_FAILURE;
        }
        if (bpf_map__value_size(stats_map) != sizeof(stats_t))
        {
            log_msg(&cfg, 0, 1, "[ERROR] 'map_stats' value size mismatch (BPF=%u, userspace=%zu); rebuild/reinstall xdpfw and xdp_prog.o together.",
                    bpf_map__value_size(stats_map), sizeof(stats_t));
            xdp_program__close(prog);
            log_close();
            free_cfg(&cfg);
            return EXIT_FAILURE;
        }
    }

#ifdef ENABLE_RODATA_MY_IP
    xdp_rodata_cfg_t rodata_initial = {0};
    my_ip_snapshot_t ip_snap_initial = {0};
    {
        struct bpf_object *obj = get_bpf_obj(prog);
        struct bpf_map *rodata_map = obj ? bpf_object__find_map_by_name(obj, ".rodata.cfg") : NULL;

        if (!rodata_map)
        {
            log_msg(&cfg, 0, 1, "[ERROR] Failed to find '.rodata.cfg' BPF map.");
            xdp_program__close(prog);
            log_close();
            free_cfg(&cfg);

            return EXIT_FAILURE;
        }

        build_rodata_cfg(&cfg, &rodata_initial, &ip_snap_initial, 1);

        if ((ret = bpf_map__set_initial_value(rodata_map, &rodata_initial, sizeof(rodata_initial))) != 0)
        {
            log_msg(&cfg, 0, 1, "[ERROR] Failed to set '.rodata.cfg' initial value (%d).", ret);
            xdp_program__close(prog);
            log_close();
            free_cfg(&cfg);

            return EXIT_FAILURE;
        }

        log_msg(&cfg, 2, 0, "Populated '.rodata.cfg' (v4=%u%s, v6=%u%s).",
                rodata_initial.my_ip_cnt, rodata_initial.my_ip_overflow ? "+map" : "",
                rodata_initial.my_ip6_cnt, rodata_initial.my_ip6_overflow ? "+map" : "");
    }
#endif

    int if_idx[MAX_INTERFACES] = {0};
    int attach_success = 0;

    // Attach XDP program to interface(s).
    for (int i = 0; i < cfg.interfaces_cnt; i++)
    {
        const char* interface = cfg.interfaces[i];

        if (!interface)
        {
            continue;
        }

        log_msg(&cfg, 4, 0, "Retrieving interface index for '%s'...", interface);

        // Get interface index.
        unsigned int idx = if_nametoindex(interface);

        if (idx == 0 || idx > (unsigned int)INT_MAX)
        {
            log_msg(&cfg, 0, 1, "[WARNING] Failed to retrieve index of network interface '%s'.", interface);

            continue;
        }
        if_idx[i] = (int)idx;

        log_msg(&cfg, 3, 0, "Interface index for '%s' => %d.", interface, if_idx[i]);

        log_msg(&cfg, 2, 0, "Attaching XDP program to interface '%s'...", interface);

        // Attach XDP program.
        char* mode_used = NULL;

        if ((ret = attach_xdp(prog, &mode_used, if_idx[i], 0, cli.skb, cli.offload)) != 0)
        {
            log_msg(&cfg, 0, 1, "[WARNING] Failed to attach XDP program to interface '%s' using available modes (%d).", interface, ret);
            if_idx[i] = 0;

            continue;
        }

        if (mode_used != NULL)
        {
            log_msg(&cfg, 1, 0, "Attached XDP program to interface '%s' using mode '%s'...", interface, mode_used);
        }

        if (!attach_success)
        {
            attach_success = 1;
        }
    }

    if (!attach_success)
    {
        log_msg(&cfg, 0, 1, "[ERROR] Failed to attach XDP program to any configured interfaces.");
        xdp_program__close(prog);
        log_close();
        free_cfg(&cfg);

        return EXIT_FAILURE;
    }

    log_msg(&cfg, 2, 0, "Retrieving BPF map FDs...");

    // Retrieve BPF maps.
    int map_stats = get_map_fd(prog, "map_stats");

    if (map_stats < 0)
    {
        log_msg(&cfg, 0, 1, "[ERROR] Failed to find 'map_stats' BPF map.");
        detach_attached_interfaces(&cfg, prog, if_idx, cli.skb, cli.offload);
        xdp_program__close(prog);
        log_close();
        free_cfg(&cfg);

        return EXIT_FAILURE;
    }

#ifdef ENABLE_FILTERS
    int map_filters = get_map_fd(prog, "map_filters");

    // Check for valid maps.
    if (map_filters < 0)
    {
        log_msg(&cfg, 0, 1, "[ERROR] Failed to find 'map_filters' BPF map.");
        detach_attached_interfaces(&cfg, prog, if_idx, cli.skb, cli.offload);
        xdp_program__close(prog);
        log_close();
        free_cfg(&cfg);

        return EXIT_FAILURE;
    }

    log_msg(&cfg, 3, 0, "map_filters FD => %d.", map_filters);

#ifdef ENABLE_FILTER_LOGGING
    int map_filter_log = get_map_fd(prog, "map_filter_log");

    struct ring_buffer* rb = NULL;

    if (map_filter_log < 0)
    {
        log_msg(&cfg, 1, 0, "[WARNING] Failed to find 'map_filter_log' BPF map. Filter logging will be disabled...");
    }
    else
    {
        log_msg(&cfg, 3, 0, "map_filter_log FD => %d.", map_filter_log);

        rb = ring_buffer__new(map_filter_log, hdl_filters_rb_event, &cfg, NULL);
    }
#endif
#endif

#ifdef ENABLE_ARP_FILTER
    int map_my_ip = get_map_fd(prog, "map_my_ip");
    int map_arp_enabled = get_map_fd(prog, "map_arp_enabled");
#endif

#ifdef ENABLE_NDP_FILTER
    int map_ndp_enabled = get_map_fd(prog, "map_ndp_enabled");
    int map_my_ip6 = get_map_fd(prog, "map_my_ip6");
#endif

#ifdef ENABLE_IP_RANGE_DROP
    int map_range_drop = get_map_fd(prog, "map_range_drop");

    if (map_range_drop < 0)
    {
        log_msg(&cfg, 1, 0, "[WARNING] Failed to find 'map_range_drop' BPF map. IP range drops will be disabled...");
    }
    else
    {
        log_msg(&cfg, 3, 0, "map_range_drop FD => %d.", map_range_drop);
    }
#endif

    log_msg(&cfg, 3, 0, "map_stats FD => %d.", map_stats);

    // Pin BPF maps to file system if we need to.
    const int pin_maps = cfg.pin_maps;
    if (pin_maps)
    {
        log_msg(&cfg, 2, 0, "Pinning BPF maps...");

        struct bpf_object* obj = get_bpf_obj(prog);

        // There are times where the BPF maps from the last run weren't cleaned up properly.
        // So it's best to attempt to unpin the maps before pinning while ignoring errors.
        unpin_needed_maps(&cfg, obj, 1);

        // Pin the stats map.
        if ((ret = pin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_stats")) != 0)
        {
            log_msg(&cfg, 1, 0, "[WARNING] Failed to pin 'map_stats' to file system (%d)...", ret);
        }
        else
        {
            log_msg(&cfg, 3, 0, "BPF map 'map_stats' pinned to '%s/map_stats'.", XDP_MAP_PIN_DIR);
        }

        // Pin the block maps.
        if ((ret = pin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_block")) != 0)
        {
            log_msg(&cfg, 1, 0, "[WARNING] Failed to pin 'map_block' to file system (%d)...", ret);
        }
        else
        {
            log_msg(&cfg, 3, 0, "BPF map 'map_block' pinned to '%s/map_block'.", XDP_MAP_PIN_DIR);
        }
        // Pin the allow cache maps.
        if ((ret = pin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_allow")) != 0)
        {
            log_msg(&cfg, 1, 0, "[WARNING] Failed to pin 'map_allow' to file system (%d)...", ret);
        }
        else
        {
            log_msg(&cfg, 3, 0, "BPF map 'map_allow' pinned to '%s/map_allow'.", XDP_MAP_PIN_DIR);
        }
        // Pin the allow cache maps.
        if ((ret = pin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_allow_ip")) != 0)
        {
            log_msg(&cfg, 1, 0, "[WARNING] Failed to pin 'map_allow_ip' to file system (%d)...", ret);
        }
        else
        {
            log_msg(&cfg, 3, 0, "BPF map 'map_allow_ip' pinned to '%s/map_allow_ip'.", XDP_MAP_PIN_DIR);
        }
#ifdef ENABLE_IPV6
        if ((ret = pin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_block6")) != 0)
        {
            log_msg(&cfg, 1, 0, "[WARNING] Failed to pin 'map_block6' to file system (%d)...", ret);
        }
        else
        {
            log_msg(&cfg, 3, 0, "BPF map 'map_block6' pinned to '%s/map_block6'.", XDP_MAP_PIN_DIR);
        }
        if ((ret = pin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_allow6")) != 0)
        {
            log_msg(&cfg, 1, 0, "[WARNING] Failed to pin 'map_allow6' to file system (%d)...", ret);
        }
        else
        {
            log_msg(&cfg, 3, 0, "BPF map 'map_allow6' pinned to '%s/map_allow6'.", XDP_MAP_PIN_DIR);
        }
        if ((ret = pin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_allow_ip6")) != 0)
        {
            log_msg(&cfg, 1, 0, "[WARNING] Failed to pin 'map_allow_ip6' to file system (%d)...", ret);
        }
        else
        {
            log_msg(&cfg, 3, 0, "BPF map 'map_allow_ip6' pinned to '%s/map_allow_ip6'.", XDP_MAP_PIN_DIR);
        }
#endif

#ifdef ENABLE_IP_RANGE_DROP
        // Pin the IPv4 range drop map.
        if ((ret = pin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_range_drop")) != 0)
        {
            log_msg(&cfg, 1, 0, "[WARNING] Failed to pin 'map_range_drop' to file system (%d)...", ret);
        }
        else
        {
            log_msg(&cfg, 3, 0, "BPF map 'map_range_drop' pinned to '%s/map_range_drop'.", XDP_MAP_PIN_DIR);
        }
#endif

#ifdef ENABLE_FILTERS
        // Pin the filters map.
        if ((ret = pin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_filters")) != 0)
        {
            log_msg(&cfg, 1, 0, "[WARNING] Failed to pin 'map_filters' to file system (%d)...", ret);
        }
        else
        {
            log_msg(&cfg, 3, 0, "BPF map 'map_filters' pinned to '%s/map_filters'.", XDP_MAP_PIN_DIR);
        }

#ifdef ENABLE_FILTER_LOGGING
        // Pin the filters log map.
        if ((ret = pin_bpf_map(obj, XDP_MAP_PIN_DIR, "map_filter_log")) != 0)
        {
            log_msg(&cfg, 1, 0, "[WARNING] Failed to pin 'map_filter_log' to file system (%d)...", ret);
        }
        else
        {
            log_msg(&cfg, 3, 0, "BPF map 'map_filter_log' pinned to '%s/map_filter_log'.", XDP_MAP_PIN_DIR);
        }
#endif
#endif
    }

#ifdef ENABLE_FILTERS
    log_msg(&cfg, 2, 0, "Updating filters...");

    // Update filters.
    if (update_filters(map_filters, &cfg) != 0)
    {
        log_msg(&cfg, 0, 1, "[ERROR] Failed to populate filter map.");
    }
#endif

#ifdef ENABLE_ARP_FILTER
//     if (map_my_ip > -1 && cfg.my_ip)
//     {
//         u32 key = 0;
//         u32 val = inet_addr(cfg.my_ip);
//         bpf_map_update_elem(map_my_ip, &key, &val, BPF_ANY);
//     }
    if (map_arp_enabled > -1 && map_my_ip > -1)
    {
        int written = 0;

        for (int i = 0; i < cfg.my_ips_cnt; i++)
        {
            struct in_addr addr4;
            if (inet_pton(AF_INET, cfg.my_ips[i], &addr4) != 1)
            {
                continue;
            }
            u32 ip = addr4.s_addr;
            u8 val = 1;
            if (bpf_map_update_elem(map_my_ip, &ip, &val, BPF_ANY) == 0)
            {
                written++;
            }
        }
        u32 zero = 0;
        u32 enabled = (written > 0) ? 1 : 0;
        bpf_map_update_elem(map_arp_enabled, &zero, &enabled, BPF_ANY);
    }
#endif

#ifdef ENABLE_NDP_FILTER
    if (map_ndp_enabled > -1 && map_my_ip6 > -1)
    {
        int written = 0;

        for (int i = 0; i < cfg.my_ip6s_cnt; i++)
        {
            struct in6_addr addr6;

            if (inet_pton(AF_INET6, cfg.my_ip6s[i], &addr6) == 1)
            {
                u8 val = 1;

                if (bpf_map_update_elem(map_my_ip6, addr6.s6_addr, &val, BPF_ANY) == 0)
                {
                    written++;
                }
            }
        }

        u32 zero = 0;
        u32 enabled = (written > 0) ? 1 : 0;
        bpf_map_update_elem(map_ndp_enabled, &zero, &enabled, BPF_ANY);
    }
#endif

#ifdef ENABLE_IP_RANGE_DROP
    if (map_range_drop > -1)
    {
        log_msg(&cfg, 2, 0, "Updating IP drop ranges...");

        // Update IP range drops.
        if (update_range_drops(map_range_drop, &cfg) != 0)
        {
            log_msg(&cfg, 0, 1, "[ERROR] Failed to populate IP range drop map.");
        }
    }
#endif

    // Signal.
    signal(SIGINT, hdl_signal);
    signal(SIGTERM, hdl_signal);

    // Receive CPU count for stats map parsing.
    int cpus = libbpf_num_possible_cpus();

    log_msg(&cfg, 4, 0, "Retrieved %d CPUs on host.", cpus);

    u64 start_ms = get_monotonic_ms();
    int has_end_time = (cli.time > 0);
    u64 end_time_ms = has_end_time ? (start_ms + (u64)cli.time * 1000ULL) : 0;

    // Create last updated variables.
    u64 last_update_check_ms = start_ms;
    time_t last_config_check = time(NULL);

    struct stat conf_stat;

    // Check if we're doing stats.
    if (!cfg.no_stats)
    {
        doing_stats = 1;
    }

    int has_stats_tick = 0;
    u64 last_stats_ms = 0;

    while (cont)
    {
        u64 now_ms = get_monotonic_ms();

        // Check if we should end the program.
        if (has_end_time && now_ms >= end_time_ms)
        {
            break;
        }

        // Check for auto-update.
        if (cfg.update_time > 0 && (now_ms - last_update_check_ms) >= (u64)cfg.update_time * 1000ULL)
        {
            log_msg(&cfg, 6, 0, "Checking for config updates...");

            // Check if config file have been modified
            if (stat(cli.cfg_file, &conf_stat) == 0 && conf_stat.st_mtime > last_config_check) {
                log_msg(&cfg, 3, 0, "Config file change detected during update. Attempting to reload config...");

                // Reload config.
                int prev_update_time = cfg.update_time;
                char* prev_log_file = cfg.log_file ? strdup(cfg.log_file) : NULL;
                if ((ret = load_cfg(&cfg, cli.cfg_file, 1, &cfg_overrides)) != 0)
                {
                    log_msg(&cfg, 1, 0, "[WARNING] Failed to load config after update check (%d)...", ret);
                }
                else
                {
                    int reload_ok = 1;
                    int log_file_changed = !((prev_log_file == NULL && cfg.log_file == NULL) ||
                                             (prev_log_file != NULL && cfg.log_file != NULL &&
                                              strcmp(prev_log_file, cfg.log_file) == 0));

                    log_sync_sink(cfg.log_file);
                    if (log_file_changed)
                    {
                        reset_stats_log_state();
                    }

                    // Make sure we set doing_stats properly.
                    if (!cfg.no_stats && !doing_stats)
                    {
                        doing_stats = 1;
                    }
                    else if (cfg.no_stats && doing_stats)
                    {
                        if (isatty(STDOUT_FILENO))
                        {
                            printf("\r\033[K");
                            fflush(stdout);
                        }
                        doing_stats = 0;
                        reset_stats_state();
                    }

#ifdef ENABLE_FILTERS
                    // Update filters.
                    if (update_filters(map_filters, &cfg) != 0)
                    {
                        log_msg(&cfg, 0, 1, "[ERROR] Failed to update filter map.");
                        reload_ok = 0;
                    }
#endif

#ifdef ENABLE_RODATA_MY_IP
                    {
                        xdp_rodata_cfg_t rodata_new = {0};
                        my_ip_snapshot_t ip_snap_new = {0};
                        build_rodata_cfg(&cfg, &rodata_new, &ip_snap_new, 0);
                        if (memcmp(&ip_snap_new, &ip_snap_initial, sizeof(ip_snap_new)) != 0)
                        {
                            log_msg(&cfg, 1, 0, "[WARNING] 'my_ips'/'my_ip6s' changed while frozen in .rodata.cfg; restart xdpfw to apply.");
                        }
                    }
#else
#ifdef ENABLE_ARP_FILTER
                    if (map_arp_enabled > -1 && map_my_ip > -1)
                    {
                        int written = 0;
                        int arp_ok = 1;
                        for (int i = 0; i < cfg.my_ips_cnt; i++)
                        {
                            struct in_addr addr4;
                            if (inet_pton(AF_INET, cfg.my_ips[i], &addr4) != 1)
                            {
                                log_msg(&cfg, 0, 1, "[ERROR] Invalid IPv4 address '%s' in 'my_ips'.", cfg.my_ips[i]);
                                arp_ok = 0;
                                reload_ok = 0;
                                continue;
                            }
                            u32 ip = addr4.s_addr;
                            u8 val = 1;
                            if (bpf_map_update_elem(map_my_ip, &ip, &val, BPF_ANY) == 0)
                            {
                                written++;
                            }
                            else
                            {
                                log_msg(&cfg, 0, 1, "[ERROR] Failed to update 'map_my_ip' entry '%s'.", cfg.my_ips[i]);
                                arp_ok = 0;
                                reload_ok = 0;
                            }
                        }
                        // Only update map_arp_enabled when all configured entries succeeded
                        // (so an empty list disables it, while errors preserve the previous flag).
                        if (arp_ok)
                        {
                            u32 zero = 0;
                            u32 enabled = (written > 0) ? 1 : 0;
                            if (bpf_map_update_elem(map_arp_enabled, &zero, &enabled, BPF_ANY) != 0)
                            {
                                log_msg(&cfg, 0, 1, "[ERROR] Failed to update 'map_arp_enabled'.");
                                reload_ok = 0;
                            }
                        }
                    }
#endif

#ifdef ENABLE_NDP_FILTER
                    if (map_ndp_enabled > -1 && map_my_ip6 > -1)
                    {
                        int written = 0;
                        int ndp_ok = 1;
                        for (int i = 0; i < cfg.my_ip6s_cnt; i++)
                        {
                            struct in6_addr addr6;
                            if (inet_pton(AF_INET6, cfg.my_ip6s[i], &addr6) != 1)
                            {
                                log_msg(&cfg, 0, 1, "[ERROR] Invalid IPv6 address '%s' in 'my_ip6s'.", cfg.my_ip6s[i]);
                                ndp_ok = 0;
                                reload_ok = 0;
                                continue;
                            }
                            u8 val = 1;
                            if (bpf_map_update_elem(map_my_ip6, addr6.s6_addr, &val, BPF_ANY) == 0)
                            {
                                written++;
                            }
                            else
                            {
                                log_msg(&cfg, 0, 1, "[ERROR] Failed to update 'map_my_ip6' entry '%s'.", cfg.my_ip6s[i]);
                                ndp_ok = 0;
                                reload_ok = 0;
                            }
                        }
                        if (ndp_ok)
                        {
                            u32 zero = 0;
                            u32 enabled = (written > 0) ? 1 : 0;
                            if (bpf_map_update_elem(map_ndp_enabled, &zero, &enabled, BPF_ANY) != 0)
                            {
                                log_msg(&cfg, 0, 1, "[ERROR] Failed to update 'map_ndp_enabled'.");
                                reload_ok = 0;
                            }
                        }
                    }
#endif
#endif

#ifdef ENABLE_IP_RANGE_DROP
                    if (map_range_drop > -1)
                    {
                        if (update_range_drops(map_range_drop, &cfg) != 0)
                        {
                            log_msg(&cfg, 0, 1, "[ERROR] Failed to update IP range drop map.");
                            reload_ok = 0;
                        }
                    }
#endif

                    // Update last check timer and log success only when all map updates succeeded.
                    if (reload_ok)
                    {
                        log_msg(&cfg, 4, 0, "Config reloaded successfully...");
                        last_config_check = conf_stat.st_mtime;
                    }
                    else
                    {
                        // Keep the last known-good polling interval so retries still run even if the failed config set update_time=0.
                        cfg.update_time = prev_update_time;
                    }

                }
                free(prev_log_file);

            }

            // Update last updated variable.
            last_update_check_ms = get_monotonic_ms();
            now_ms = last_update_check_ms;
        }

        // Flush buffered event logs and calculate/display stats on the unified stdout_update_time
        // interval while continuing to drain the kernel ringbuf promptly (prevents ringbuf overflow).
        int wait_ms = 500;
        u64 interval_ms = (u64)cfg.stdout_update_time;

        if (!has_stats_tick || (now_ms - last_stats_ms) >= interval_ms)
        {
            if (!cfg.no_stats)
            {
                if (calc_stats(map_stats, cpus, cfg.stats_per_second, cfg.log_file))
                {
                    log_msg(&cfg, 1, 0, "[WARNING] Failed to calculate packet stats. Stats map FD => %d...", map_stats);
                }
            }
            log_flush();
            now_ms = get_monotonic_ms();
            last_stats_ms = now_ms;
            has_stats_tick = 1;
        }

        u64 elapsed_ms = now_ms - last_stats_ms;
        u64 rem_ms = (elapsed_ms < interval_ms) ? (interval_ms - elapsed_ms) : 0;
        if (rem_ms < (u64)wait_ms)
        {
            wait_ms = (int)rem_ms;
        }

        if (has_end_time)
        {
            u64 rem_end_ms = (end_time_ms > now_ms) ? (end_time_ms - now_ms) : 0;
            if (rem_end_ms == 0)
            {
                break;
            }
            if (rem_end_ms < (u64)wait_ms)
            {
                wait_ms = (int)rem_end_ms;
            }
        }
        if (wait_ms < 1)
        {
            wait_ms = 1;
        }

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
        if (rb)
        {
            int poll_ret = poll_filters_rb(rb, wait_ms);
            if (poll_ret < 0 && poll_ret != -EINTR)
            {
                usleep(RB_TIMEOUT * 1000);
            }
        }
        else
        {
            usleep((unsigned int)wait_ms * 1000U);
        }
#else
        usleep((unsigned int)wait_ms * 1000U);
#endif
    }

    if (doing_stats && isatty(STDOUT_FILENO))
    {
        fprintf(stdout, "\n");
    }
    doing_stats = 0;

    log_msg(&cfg, 2, 0, "Cleaning up...");

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
    if (rb)
    {
        ring_buffer__free(rb);
    }
#endif

    // Detach XDP program from interfaces.
    detach_attached_interfaces(&cfg, prog, if_idx, cli.skb, cli.offload);

    // Unpin maps from file system.
    if (pin_maps)
    {
        log_msg(&cfg, 2, 0, "Un-pinning BPF maps from file system...");

        struct bpf_object* obj = get_bpf_obj(prog);

        unpin_needed_maps(&cfg, obj, 0);
    }

    // Lastly, close the XDP program.
    xdp_program__close(prog);

    log_msg(&cfg, 1, 0, "Exiting.");
    log_close();
    free_cfg(&cfg);

    // Exit program successfully.
    return EXIT_SUCCESS;
}
