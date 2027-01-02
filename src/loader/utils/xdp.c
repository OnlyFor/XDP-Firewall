#include <loader/utils/audit.h>
#include <loader/utils/ranges.h>
#include <loader/utils/blocks.h>
#include <loader/utils/xdp.h>
#include <unistd.h>

// Store IPv4 in the first four bytes and zero the tail for comparisons.
typedef struct { unsigned char bytes[16]; } local_ip_t;

static int local_ip_index(const local_ip_t *ips, int count, const local_ip_t *key)
{
    for (int i = 0; i < count; i++)
    {
        if (memcmp(&ips[i], key, sizeof(*key)) == 0)
        {
            return i;
        }
    }
    return -1;
}

// Retry a transient rollback failure once while the writer still owns
// the exact live delta. A later reload cannot reconstruct unsaved entries.
static int transient_map_error(void)
{
    return errno == EINTR || errno == EAGAIN || errno == EBUSY || errno == ENOMEM;
}

static int undo_insert(int fd, const void *key)
{
    int ret = bpf_map_delete_elem(fd, key);
    if (ret && transient_map_error()) ret = bpf_map_delete_elem(fd, key);
    return ret && errno != ENOENT;
}

static int undo_update(int fd, const void *key, const void *value)
{
    int ret = bpf_map_update_elem(fd, key, value, BPF_ANY);
    if (ret && transient_map_error()) ret = bpf_map_update_elem(fd, key, value, BPF_ANY);
    return ret;
}

// Reconcile one loader-owned hash with the complete configured set. Snapshot
// before deleting: get_next_key restarts at the first key if its cursor vanished.
int sync_local_ips(int map_fd, int enabled_fd, int family, char *const *ips, int count)
{
    const int capacity = family == AF_INET ? MAX_MY_IPS : MAX_MY_IP6S;
    local_ip_t missing[capacity], stale[capacity];
    int nadd = 0, ndel = 0, size = 0;
    u32 zero = 0, old_enabled, enabled = count > 0;
    u8 present = 1;

    if ((family != AF_INET && family != AF_INET6) || count < 0 || count > capacity || (count && !ips))
    {
        return -EINVAL;
    }
    for (int i = 0; i < count; i++)
    {
        local_ip_t ip = {0};
        if (!ips[i] || inet_pton(family, ips[i], ip.bytes) != 1)
        {
            return -EINVAL;
        }
        if (local_ip_index(missing, nadd, &ip) < 0)
        {
            missing[nadd++] = ip;
        }
    }

    if (bpf_map_lookup_elem(enabled_fd, &zero, &old_enabled) != 0)
    {
        return -errno;
    }
    local_ip_t prev, key = {0};
    while (bpf_map_get_next_key(map_fd, size ? &prev : NULL, &key) == 0)
    {
        if (++size > capacity)
        {
            return -EOVERFLOW;
        }
        prev = key;
        int idx = local_ip_index(missing, nadd, &key);
        if (idx >= 0)
        {
            missing[idx] = missing[--nadd];
        }
        else
        {
            stale[ndel++] = key;
        }
    }
    if (errno != ENOENT)
    {
        return -errno;
    }

    // Disable before clearing. Otherwise add first, making room one key at a
    // time only if the hash is full. Never remove a retained address.
    if (!enabled && old_enabled && bpf_map_update_elem(enabled_fd, &zero, &enabled, BPF_ANY) != 0)
    {
        return -errno;
    }
    int added = 0, removed = 0;
    while (added < nadd || removed < ndel)
    {
        if (added < nadd && size < capacity)
        {
            if (bpf_map_update_elem(map_fd, &missing[added], &present, BPF_NOEXIST) != 0)
            {
                goto rollback;
            }
            added++;
            size++;
        }
        else
        {
            if (bpf_map_delete_elem(map_fd, &stale[removed]) != 0)
            {
                goto rollback;
            }
            removed++;
            size--;
        }
    }
    if (enabled && !old_enabled && bpf_map_update_elem(enabled_fd, &zero, &enabled, BPF_ANY) != 0)
    {
        goto rollback;
    }
    return 0;

rollback:
    // Best effort. A later reload always reads the actual keys again.
    {
        int error = -errno;
        while (added > 0)
        {
            if (undo_insert(map_fd, &missing[--added]) != 0)
            {
                error = -EUCLEAN;
            }
        }
        while (removed > 0)
        {
            if (undo_update(map_fd, &stale[--removed], &present) != 0)
            {
                error = -EUCLEAN;
            }
        }
        if (!enabled && old_enabled && undo_update(enabled_fd, &zero, &old_enabled) != 0)
        {
            error = -EUCLEAN;
        }
        return error;
    }
}

/**
 * Finds a BPF map's FD.
 *
 * @param prog A pointer to the XDP program structure.
 * @param mapname The name of the map to retrieve.
 *
 * @return The map's FD.
 */
int get_map_fd(struct xdp_program *prog, const char *map_name)
{
    int fd = -1;

    struct bpf_object *obj = xdp_program__bpf_obj(prog);

    if (obj == NULL)
    {
        fprintf(stderr, "Error finding BPF object from XDP program.\n");

        goto out;
    }

    struct bpf_map *map = bpf_object__find_map_by_name(obj, map_name);

    if (!map)
    {
        fprintf(stderr, "Error finding eBPF map: %s\n", map_name);

        goto out;
    }

    fd = bpf_map__fd(map);

    out:
        return fd;
}

/**
 * Custom print function for LibBPF that doesn't print anything (silent mode).
 *
 * @param level The current LibBPF log level.
 * @param format The message format.
 * @param args Format arguments for the message.
 *
 * @return 0 to suppress output.
 */
static int libbpf_warn_only(enum libbpf_print_level level, const char *format, va_list args)
{
    if (level > LIBBPF_WARN)
        return 0;
    return vfprintf(stderr, format, args);
}

/**
 * Sets custom LibBPF log mode.
 *
 * @param silent If 1, suppresses LIBBPF_INFO/DEBUG while keeping LIBBPF_WARN.
 *
 * @return void
 */
void set_libbpf_log_mode(int silent)
{
    if (silent)
    {
        libbpf_set_print(libbpf_warn_only);
    }
}

/**
 * Loads a BPF object file.
 *
 * @param file_name The path to the BPF object file.
 *
 * @return XDP program structure (pointer) or NULL.
 */
struct xdp_program *load_bpf_obj(const char *file_name)
{
    struct xdp_program *prog = xdp_program__open_file(file_name, "xdp_prog", NULL);

    if (!prog || libxdp_get_error(prog))
    {
        // The main function handles this error.
        return NULL;
    }

    int err = xdp_program__set_xdp_frags_support(prog, true);
    if (err)
    {
        fprintf(stderr, "[WARNING] Failed to enable XDP frags support (%d); continuing without frags.\n", err);
    }

    return prog;
}

/**
 * Retrieves BPF object from XDP program.
 *
 * @param prog A pointer to the XDP program.
 *
 * @return The BPF object.
 */
struct bpf_object* get_bpf_obj(struct xdp_program* prog)
{
    return xdp_program__bpf_obj(prog);
}

/**
 * Attempts to attach or detach (progfd = -1) a BPF/XDP program to an interface.
 *
 * @param prog A pointer to the XDP program structure.
 * @param mode_used The mode being used.
 * @param ifidx The index to the interface to attach to.
 * @param detach If above 0, attempts to detach XDP program.
 * @param force_skb If set, forces the XDP program to run in SKB mode.
 * @param force_offload Try hardware offload first, then native and generic mode.
 *
 * @return 0 on success and 1 on error.
 */
int attach_xdp(struct xdp_program *prog, char** mode, int ifidx, int detach, int force_skb, int force_offload, int *fallback_err)
{
    if (fallback_err) *fallback_err = 0;
    // Before attaching, set chaining options.
    xdp_program__set_run_prio(prog, XDP_MULTIPROG_PRIORITY);
    xdp_program__set_chain_call_enabled(prog, XDP_MULTIPROG_ACTION, XDP_MULTIPROG_ENABLED);

    u32 attach_mode = XDP_MODE_NATIVE;

    *mode = "DRV/native";

    if (force_offload)
    {
        *mode = "HW/offload";

        attach_mode = XDP_MODE_HW;
    }
    else if (force_skb)
    {
        *mode = "SKB/generic";

        attach_mode = XDP_MODE_SKB;
    }

    int exit = 0;
    int last_err = 0;

    while (!exit)
    {
        // Try loading program with current mode.
        int err;

        if (detach)
        {
            err = xdp_program__detach(prog, ifidx, attach_mode, 0);
        }
        else
        {
            err = xdp_program__attach(prog, ifidx, attach_mode, 0);
        }

        if (err)
        {
            last_err = err;
            if (detach)
            {
                *mode = NULL;
                return err;
            }

            // Decrease mode.
            switch (attach_mode)
            {
                case XDP_MODE_HW:
                    attach_mode = XDP_MODE_NATIVE;
                    *mode = "DRV/native";

                    break;

                case XDP_MODE_NATIVE:
                    attach_mode = XDP_MODE_SKB;
                    *mode = "SKB/generic";

                    break;

                case XDP_MODE_SKB:
                    // Exit loop.
                    exit = 1;

                    *mode = NULL;

                    break;
            }

            if (*mode && fallback_err)
            {
                *fallback_err = err;
            }

            // Retry.
            continue;
        }

        // Success, so break current loop.
        break;
    }

    // If exit is set to 1 or *mode is NULL, it indicates full failure.
    if (exit || *mode == NULL)
    {
        return last_err ? last_err : EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}

// libxdp chooses EXT vs XDP and the dispatcher target at attach time. Create
// the policy maps first and hand their initialized FDs back to libbpf.
int prepare_map(struct xdp_program *prog, const char *name, enum bpf_map_type type,
                u32 key_size, u32 value_size, u32 capacity)
{
    struct bpf_map *map = bpf_object__find_map_by_name(get_bpf_obj(prog), name);
    if (!map || bpf_map__type(map) != type || bpf_map__key_size(map) != key_size ||
        bpf_map__value_size(map) != value_size || bpf_map__max_entries(map) != capacity)
    {
        fprintf(stderr, "Missing or incompatible BPF map '%s'. Rebuild the loader and XDP object together.\n", name);
        return -1;
    }
    struct bpf_map_create_opts opts = {.sz = sizeof(opts), .map_flags = bpf_map__map_flags(map)};
    int fd = bpf_map_create(type, name, key_size, value_size, capacity, &opts);
    if (fd < 0)
    {
        fprintf(stderr, "Cannot create %s: %s\n", name, strerror(errno));
        return -1;
    }
    int err = bpf_map__reuse_fd(map, fd);
    close(fd);
    return err ? -1 : bpf_map__fd(map);
}

static int compile_filter(filter_rule_cfg_t *filter_cfg, int config_idx, filter_t *out)
{
    if (validate_filter(filter_cfg) != 0)
    {
        return -1;
    }
    filter_t filter;
    memset(&filter, 0, sizeof(filter));
    filter.action = 1;
    filter.block_time = 0;
    filter.allow_time = 0;

    filter.set = filter_cfg->set;
    filter.config_idx = config_idx;

    if (!filter_cfg->enabled)
    {
        return 0;
    }

    if (filter_cfg->enabled > -1)
    {
        filter.enabled = filter_cfg->enabled;
    }

    if (filter_cfg->log > -1)
    {
        filter.log = filter_cfg->log;
    }

    if (filter_cfg->action > -1)
    {
        filter.action = filter_cfg->action;
    }

    if (filter_cfg->block_time > -1)
    {
        filter.block_time = filter_cfg->block_time;
    }

    if (filter_cfg->allow_time > 0)
    {
        filter.allow_time = filter_cfg->allow_time;
    }

#ifdef ENABLE_RL_IP
    if (filter_cfg->ip_pps > -1)
    {
        filter.do_ip_pps = 1;

        filter.ip_pps = (u64) filter_cfg->ip_pps;
    }

    if (filter_cfg->ip_bps > -1)
    {
        filter.do_ip_bps = 1;

        filter.ip_bps = (u64) filter_cfg->ip_bps;
    }
#endif

#ifdef ENABLE_RL_FLOW
    if (filter_cfg->flow_pps > -1)
    {
        filter.do_flow_pps = 1;

        filter.flow_pps = (u64) filter_cfg->flow_pps;
    }

    if (filter_cfg->flow_bps > -1)
    {
        filter.do_flow_bps = 1;

        filter.flow_bps = (u64) filter_cfg->flow_bps;
    }
#endif

    if (filter_cfg->ip.src_ip)
    {
        ip_range_t ip_range = parse_ip_range(filter_cfg->ip.src_ip);
        if (!ip_range.success)
        {
            return -1;
        }

        filter.ip.do_src_ip = 1;
        filter.ip.src_ip = ip_range.ip;
        filter.ip.src_cidr = ip_range.cidr;
    }

    if (filter_cfg->ip.dst_ip)
    {
        ip_range_t ip_range = parse_ip_range(filter_cfg->ip.dst_ip);
        if (!ip_range.success)
        {
            return -1;
        }

        filter.ip.do_dst_ip = 1;
        filter.ip.dst_ip = ip_range.ip;
        filter.ip.dst_cidr = ip_range.cidr;
    }

#ifdef ENABLE_IPV6
    if (filter_cfg->ip.src_ip6)
    {
        ip6_range_t r6 = parse_ip6_range(filter_cfg->ip.src_ip6);
        if (!r6.success)
        {
            return -1;
        }
        ipv6_mask_prefix(r6.ip, r6.cidr);
        filter.ip.do_src_ip6 = 1;
        memcpy(filter.ip.src_ip6, r6.ip, sizeof(filter.ip.src_ip6));
        ipv6_fill_mask(filter.ip.src_ip6_mask, r6.cidr);
        filter.ip.src_ip6_cidr = r6.cidr;
    }

    if (filter_cfg->ip.dst_ip6)
    {
        ip6_range_t r6 = parse_ip6_range(filter_cfg->ip.dst_ip6);
        if (!r6.success)
        {
            return -1;
        }
        ipv6_mask_prefix(r6.ip, r6.cidr);
        filter.ip.do_dst_ip6 = 1;
        memcpy(filter.ip.dst_ip6, r6.ip, sizeof(filter.ip.dst_ip6));
        ipv6_fill_mask(filter.ip.dst_ip6_mask, r6.cidr);
        filter.ip.dst_ip6_cidr = r6.cidr;
    }
#endif

#if defined(ENABLE_IPV6) && defined(ALLOW_SINGLE_IP_V4_V6)
    filter.ip_version = filter_ip_version(filter_cfg);
#endif

    if (filter_cfg->ip.min_ttl > -1)
    {
        filter.ip.do_min_ttl = 1;

        filter.ip.min_ttl = filter_cfg->ip.min_ttl;
    }

    if (filter_cfg->ip.max_ttl > -1)
    {
        filter.ip.do_max_ttl = 1;

        filter.ip.max_ttl = filter_cfg->ip.max_ttl;
    }

    if (filter_cfg->ip.min_len > -1)
    {
        filter.ip.do_min_len = 1;

        filter.ip.min_len = filter_cfg->ip.min_len;
    }

    if (filter_cfg->ip.max_len > -1)
    {
        filter.ip.do_max_len = 1;

        filter.ip.max_len = filter_cfg->ip.max_len;
    }

    if (filter_cfg->ip.tos > -1)
    {
        filter.ip.do_tos = 1;

        filter.ip.tos = filter_cfg->ip.tos;
    }

    if (filter_cfg->tcp.enabled > -1)
    {
        filter.tcp.enabled = filter_cfg->tcp.enabled;
    }

    port_range_t tcp_src_port_range = parse_port_range(filter_cfg->tcp.sport);
    if (filter_cfg->tcp.sport && !tcp_src_port_range.success)
    {
        return -1;
    }

    if (tcp_src_port_range.success)
    {
        filter.tcp.do_sport_min = 1;
        filter.tcp.do_sport_max = 1;

        filter.tcp.sport_min = tcp_src_port_range.min;
        filter.tcp.sport_max = tcp_src_port_range.max;
    }

    port_range_t tcp_dst_port_range = parse_port_range(filter_cfg->tcp.dport);
    if (filter_cfg->tcp.dport && !tcp_dst_port_range.success)
    {
        return -1;
    }

    if (tcp_dst_port_range.success)
    {
        filter.tcp.do_dport_min = 1;
        filter.tcp.do_dport_max = 1;

        filter.tcp.dport_min = tcp_dst_port_range.min;
        filter.tcp.dport_max = tcp_dst_port_range.max;
    }

    if (filter_cfg->tcp.urg > -1)
    {
        filter.tcp.do_urg = 1;

        filter.tcp.urg = filter_cfg->tcp.urg;
    }

    if (filter_cfg->tcp.ack > -1)
    {
        filter.tcp.do_ack = 1;

        filter.tcp.ack = filter_cfg->tcp.ack;
    }

    if (filter_cfg->tcp.rst > -1)
    {
        filter.tcp.do_rst = 1;

        filter.tcp.rst = filter_cfg->tcp.rst;
    }

    if (filter_cfg->tcp.psh > -1)
    {
        filter.tcp.do_psh = 1;

        filter.tcp.psh = filter_cfg->tcp.psh;
    }

    if (filter_cfg->tcp.syn > -1)
    {
        filter.tcp.do_syn = 1;

        filter.tcp.syn = filter_cfg->tcp.syn;
    }

    if (filter_cfg->tcp.fin > -1)
    {
        filter.tcp.do_fin = 1;

        filter.tcp.fin = filter_cfg->tcp.fin;
    }

    if (filter_cfg->tcp.ece > -1)
    {
        filter.tcp.do_ece = 1;

        filter.tcp.ece = filter_cfg->tcp.ece;
    }

    if (filter_cfg->tcp.cwr > -1)
    {
        filter.tcp.do_cwr = 1;

        filter.tcp.cwr = filter_cfg->tcp.cwr;
    }

    if (filter_cfg->udp.enabled > -1)
    {
        filter.udp.enabled = filter_cfg->udp.enabled;
    }

    port_range_t udp_src_port_range = parse_port_range(filter_cfg->udp.sport);
    if (filter_cfg->udp.sport && !udp_src_port_range.success)
    {
        return -1;
    }

    if (udp_src_port_range.success)
    {
        filter.udp.do_sport_min = 1;
        filter.udp.do_sport_max = 1;

        filter.udp.sport_min = udp_src_port_range.min;
        filter.udp.sport_max = udp_src_port_range.max;
    }

    port_range_t udp_dst_port_range = parse_port_range(filter_cfg->udp.dport);
    if (filter_cfg->udp.dport && !udp_dst_port_range.success)
    {
        return -1;
    }

    if (udp_dst_port_range.success)
    {
        filter.udp.do_dport_min = 1;
        filter.udp.do_dport_max = 1;

        filter.udp.dport_min = udp_dst_port_range.min;
        filter.udp.dport_max = udp_dst_port_range.max;
    }

    if (filter_cfg->icmp.enabled > -1)
    {
        filter.icmp.enabled = filter_cfg->icmp.enabled;
    }

    if (filter_cfg->icmp.code > -1)
    {
        filter.icmp.do_code = 1;

        filter.icmp.code = filter_cfg->icmp.code;
    }

    if (filter_cfg->icmp.type > -1)
    {
        filter.icmp.do_type = 1;

        filter.icmp.type = filter_cfg->icmp.type;
    }

    memcpy(out, &filter, sizeof(*out));
    return 0;
}

static void build_proto_service_ports(const config__t *cfg, const filter_t *rules, u32 count,
                                      const u8 *live, int is_tcp, service_ports_t *out)
{
    memset(out, 0, sizeof(*out));
    int has_catchall_drop[2] = {0, 0};

    // Parse configured my_ips/my_ip6s so unconditional dst_ip/dst_ip6 DROP rules
    // covering every configured local address are recognized as catch-all DROPs.
    u32 local_v4[MAX_MY_IPS];
    u8 v4_covered[MAX_MY_IPS] = {0};
    int n_v4 = 0;
    if (cfg)
    {
        for (int k = 0; k < cfg->my_ips_cnt && k < MAX_MY_IPS; k++)
        {
            struct in_addr a;
            if (cfg->my_ips[k] && inet_pton(AF_INET, cfg->my_ips[k], &a) == 1)
                local_v4[n_v4++] = a.s_addr;
        }
    }
#ifdef ENABLE_IPV6
    u32 local_v6[MAX_MY_IP6S][4];
    u8 v6_covered[MAX_MY_IP6S] = {0};
    int n_v6 = 0;
    if (cfg)
    {
        for (int k = 0; k < cfg->my_ip6s_cnt && k < MAX_MY_IP6S; k++)
        {
            struct in6_addr a6;
            if (cfg->my_ip6s[k] && inet_pton(AF_INET6, cfg->my_ip6s[k], &a6) == 1)
            {
                memcpy(local_v6[n_v6], &a6, 16);
                n_v6++;
            }
        }
    }
#endif

    for (u32 i = 0; i < count; i++)
    {
        const filter_t *r = &rules[i];
        if (!r->set || !r->enabled) continue;
        if (r->icmp.enabled) continue;
        if (is_tcp ? r->udp.enabled : r->tcp.enabled) continue;

        // A retained dual-stack rule can be dead in just one family.
        u8 mask = live ? live[r->config_idx] : (RULE_V4 | RULE_V6);
        int fam[2] = {mask & RULE_V4, mask & RULE_V6};
#ifndef ENABLE_IPV6
        fam[1] = 0;
#else
#ifdef ALLOW_SINGLE_IP_V4_V6
        if (r->ip_version == 4) fam[1] = 0;
        else if (r->ip_version == 6) fam[0] = 0;
#endif
#endif

        if (r->action == 0)
        {
            int common_uncond = !r->ip.do_min_ttl && !r->ip.do_max_ttl &&
                                !r->ip.do_min_len && !r->ip.do_max_len && !r->ip.do_tos;
#ifdef ENABLE_RL_IP
            common_uncond = common_uncond && !(r->do_ip_pps && r->ip_pps) && !(r->do_ip_bps && r->ip_bps);
#endif
#ifdef ENABLE_RL_FLOW
            common_uncond = common_uncond && !(r->do_flow_pps && r->flow_pps) && !(r->do_flow_bps && r->flow_bps);
#endif
            // Stage 5/6 reject port zero only with the corresponding filter.
            u16 first_port = 0;
#ifdef ENABLE_TCP_JUNK_FILTER
            if (is_tcp) first_port = 1;
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
            if (!is_tcp) first_port = 1;
#endif
            int proto_all = 0;
            if (is_tcp)
            {
                int no_flags = !r->tcp.do_urg && !r->tcp.do_ack && !r->tcp.do_rst &&
                               !r->tcp.do_psh && !r->tcp.do_syn && !r->tcp.do_fin &&
                               !r->tcp.do_ece && !r->tcp.do_cwr;
                proto_all = !r->tcp.enabled ||
                            (no_flags && (!r->tcp.do_sport_min || r->tcp.sport_min <= first_port) &&
                             (!r->tcp.do_sport_max || r->tcp.sport_max == 65535) &&
                             (!r->tcp.do_dport_min || r->tcp.dport_min <= first_port) &&
                             (!r->tcp.do_dport_max || r->tcp.dport_max == 65535));
            }
            else
            {
                proto_all = !r->udp.enabled ||
                            ((!r->udp.do_sport_min || r->udp.sport_min <= first_port) &&
                             (!r->udp.do_sport_max || r->udp.sport_max == 65535) &&
                             (!r->udp.do_dport_min || r->udp.dport_min <= first_port) &&
                             (!r->udp.do_dport_max || r->udp.dport_max == 65535));
            }
            if (common_uncond && proto_all)
            {
                if (fam[0] && (!r->ip.do_src_ip || r->ip.src_cidr == 0))
                {
                    if (!r->ip.do_dst_ip || r->ip.dst_cidr == 0)
                    {
                        has_catchall_drop[0] = 1;
                    }
                    else if (n_v4 > 0)
                    {
                        int all_cov = 1;
                        for (int k = 0; k < n_v4; k++)
                        {
                            if (!v4_covered[k] && is_ip_in_range(local_v4[k], r->ip.dst_ip, r->ip.dst_cidr))
                                v4_covered[k] = 1;
                            if (!v4_covered[k]) all_cov = 0;
                        }
                        if (all_cov) has_catchall_drop[0] = 1;
                    }
                }
#ifdef ENABLE_IPV6
                if (fam[1] && (!r->ip.do_src_ip6 || r->ip.src_ip6_cidr == 0))
                {
                    if (!r->ip.do_dst_ip6 || r->ip.dst_ip6_cidr == 0)
                    {
                        has_catchall_drop[1] = 1;
                    }
                    else if (n_v6 > 0)
                    {
                        u32 mask[4];
                        ipv6_fill_mask(mask, r->ip.dst_ip6_cidr);
                        int all_cov = 1;
                        for (int k = 0; k < n_v6; k++)
                        {
                            if (!v6_covered[k] && match_ip6_masked(local_v6[k], r->ip.dst_ip6, mask))
                                v6_covered[k] = 1;
                            if (!v6_covered[k]) all_cov = 0;
                        }
                        if (all_cov) has_catchall_drop[1] = 1;
                    }
                }
#endif
            }
            continue;
        }

        // ALLOW rule applicable to this protocol (explicit protocol or protocol-agnostic L4).
        int has_dport = is_tcp ? (r->tcp.enabled && (r->tcp.do_dport_min || r->tcp.do_dport_max))
                               : (r->udp.enabled && (r->udp.do_dport_min || r->udp.do_dport_max));
        u32 lo = 0, hi = 65535;
        if (has_dport)
        {
            if (is_tcp)
            {
                lo = r->tcp.do_dport_min ? r->tcp.dport_min : 0;
                hi = r->tcp.do_dport_max ? r->tcp.dport_max : 65535;
            }
            else
            {
                lo = r->udp.do_dport_min ? r->udp.dport_min : 0;
                hi = r->udp.do_dport_max ? r->udp.dport_max : 65535;
            }
            if (lo > hi) continue;
        }

        for (int f = 0; f < 2; f++)
        {
            if (!fam[f] || has_catchall_drop[f]) continue;
            if (!has_dport)
            {
                // A source-scoped admin/management ALLOW (e.g. src_ip = 1.2.3.4/32 without dport)
                // does not open all ports to the internet; only unscoped wide ALLOWs exclude all ports.
                int has_src_scope = (f == 0) ? (r->ip.do_src_ip && r->ip.src_cidr > 0)
#ifdef ENABLE_IPV6
                                             : (r->ip.do_src_ip6 && r->ip.src_ip6_cidr > 0);
#else
                                             : 0;
#endif
                if (!has_src_scope)
                    memset(out->word[f], 0xFF, sizeof(out->word[f]));
            }
            else if (lo == 0 && hi == 65535)
            {
                memset(out->word[f], 0xFF, sizeof(out->word[f]));
            }
            else
            {
                for (u32 p = lo; p <= hi; p++)
                    out->word[f][p >> 6] |= (1ULL << (p & 63));
            }
        }
    }

    // Without a catch-all DROP in a family, default PASS accepts unsolicited
    // traffic on any port; conservatively exclude all ports in that family.
    for (int f = 0; f < 2; f++)
    {
#ifndef ENABLE_IPV6
        if (f) break;
#endif
        if (!has_catchall_drop[f])
            memset(out->word[f], 0xFF, sizeof(out->word[f]));
    }
}

void build_service_ports_cfg(const config__t *cfg, const filter_t *rules, u32 count,
                             service_ports_t *udp_out, service_ports_t *tcp_out)
{
    if (udp_out) build_proto_service_ports(cfg, rules, count, NULL, 0, udp_out);
    if (tcp_out) build_proto_service_ports(cfg, rules, count, NULL, 1, tcp_out);
}

void build_service_ports(const filter_t *rules, u32 count, service_ports_t *udp_out, service_ports_t *tcp_out)
{
    build_service_ports_cfg(NULL, rules, count, udp_out, tcp_out);
}

#ifdef ENABLE_ALLOW_CACHE
static u64 min_cache_evict_threshold(u64 compile_cap, u64 rule_min)
{
    // Compile-time caps evict strictly (> cap == >= cap + 1); rules match inclusively (>= rule_min).
    u64 evict = (compile_cap > 0 && compile_cap < UINT64_MAX) ? (compile_cap + 1) : 0;
    if (rule_min > 0 && (!evict || rule_min < evict))
        evict = rule_min;
    return evict;
}
#endif

static void build_proto_cache_caps(const filter_t *rules, u32 count, int is_tcp, cache_caps_t *out)
{
#ifdef ENABLE_ALLOW_CACHE
    u64 min_flow_pps = 0, min_flow_bps = 0, min_ip_pps = 0, min_ip_bps = 0;
    for (u32 i = 0; i < count; i++)
    {
        const filter_t *r = &rules[i];
        if (!r->set || !r->enabled || r->action != 0) continue;
        if (r->icmp.enabled) continue;
        if (is_tcp ? r->udp.enabled : r->tcp.enabled) continue;
#ifdef ENABLE_RL_FLOW
        if (r->do_flow_pps && r->flow_pps > 0 && (!min_flow_pps || r->flow_pps < min_flow_pps))
            min_flow_pps = r->flow_pps;
        if (r->do_flow_bps && r->flow_bps > 0 && (!min_flow_bps || r->flow_bps < min_flow_bps))
            min_flow_bps = r->flow_bps;
#endif
#ifdef ENABLE_RL_IP
        if (r->do_ip_pps && r->ip_pps > 0 && (!min_ip_pps || r->ip_pps < min_ip_pps))
            min_ip_pps = r->ip_pps;
        if (r->do_ip_bps && r->ip_bps > 0 && (!min_ip_bps || r->ip_bps < min_ip_bps))
            min_ip_bps = r->ip_bps;
#endif
    }
    out->flow_pps = min_cache_evict_threshold(ALLOW_CACHE_MAX_FLOW_PPS, min_flow_pps);
    out->flow_bps = min_cache_evict_threshold(ALLOW_CACHE_MAX_FLOW_BPS, min_flow_bps);
    out->ip_pps   = min_cache_evict_threshold(ALLOW_CACHE_MAX_IP_PPS, min_ip_pps);
    out->ip_bps   = min_cache_evict_threshold(ALLOW_CACHE_MAX_IP_BPS, min_ip_bps);
#else
    (void)rules; (void)count; (void)is_tcp;
    memset(out, 0, sizeof(*out));
#endif
}

int stage_filters_ex(int map_filters, int map_policy, int map_svc, int map_caps, config__t *cfg, int prune_dead, filter_update_t *update)
{
    u32 zero = 0, generation;
    if (bpf_map_lookup_elem(map_policy, &zero, &generation) != 0) return -1;
    *update = (filter_update_t){.generation = generation};
    filter_t *next = calloc(MAX_FILTERS, sizeof(*next));
    service_ports_t *udp_svc = NULL, *tcp_svc = NULL, *live_svc = NULL;
    if (!next) return -1;
    int ret = -1;
    u32 count = 0;
    for (int i = 0; i < MAX_FILTERS; i++)
    {
        filter_rule_cfg_t *rule = &cfg->filters[i];
        if (!rule->set || !rule->enabled) continue;
        if (compile_filter(rule, i, &next[count]) != 0)
        {
            fprintf(stderr, "Invalid filter #%d.\n", i + 1);
            goto done;
        }
        count++;
    }

    // Validate every rule before pruning. Reuse the audit decisions so the
    // quadratic shadow check only runs once per candidate policy.
    audit_filter_families(cfg, prune_dead ? update->live : NULL);
    if (prune_dead)
    {
        u32 kept = 0;
        for (u32 i = 0; i < count; i++)
        {
            if (!update->live[next[i].config_idx]) continue;
            if (kept != i) memcpy(&next[kept], &next[i], sizeof(*next));
            kept++;
        }
        count = kept;
    }
    u32 rule_count = count;
    if (count < MAX_FILTERS) memset(&next[count++], 0, sizeof(*next));

    if (map_svc >= 0)
    {
        udp_svc = calloc(1, sizeof(*udp_svc));
        tcp_svc = calloc(1, sizeof(*tcp_svc));
        live_svc = calloc(1, sizeof(*live_svc));
        if (!udp_svc || !tcp_svc || !live_svc) goto done;
        const u8 *live = prune_dead ? update->live : NULL;
        build_proto_service_ports(cfg, next, rule_count, live, 0, udp_svc);
        build_proto_service_ports(cfg, next, rule_count, live, 1, tcp_svc);
    }
    cache_caps_t udp_caps = {0}, tcp_caps = {0};
    if (map_caps >= 0)
    {
        build_proto_cache_caps(next, rule_count, 0, &udp_caps);
        build_proto_cache_caps(next, rule_count, 1, &tcp_caps);
    }

    u32 active_bank = generation & 1;
    u32 active = active_bank * MAX_FILTERS;
    for (u32 i = 0; i < count; i++)
    {
        filter_t live;
        u32 slot = active + i;
        if (bpf_map_lookup_elem(map_filters, &slot, &live) != 0) goto done;
        if (memcmp(&live, &next[i], sizeof(live)) != 0) goto stage;
    }
    if (map_svc >= 0)
    {
        u32 udp_slot = active_bank;
        u32 tcp_slot = 2U | active_bank;
        if (bpf_map_lookup_elem(map_svc, &udp_slot, live_svc) != 0) goto done;
        if (memcmp(live_svc, udp_svc, sizeof(*udp_svc)) != 0) goto stage;
        if (bpf_map_lookup_elem(map_svc, &tcp_slot, live_svc) != 0) goto done;
        if (memcmp(live_svc, tcp_svc, sizeof(*tcp_svc)) != 0) goto stage;
    }
    if (map_caps >= 0)
    {
        cache_caps_t live_caps;
        u32 udp_slot = active_bank;
        u32 tcp_slot = 2U | active_bank;
        if (bpf_map_lookup_elem(map_caps, &udp_slot, &live_caps) != 0) goto done;
        if (memcmp(&live_caps, &udp_caps, sizeof(udp_caps)) != 0) goto stage;
        if (bpf_map_lookup_elem(map_caps, &tcp_slot, &live_caps) != 0) goto done;
        if (memcmp(&live_caps, &tcp_caps, sizeof(tcp_caps)) != 0) goto stage;
    }
    ret = 0; // Log, stats and other unrelated edits must not evict healthy caches.
    goto done;

stage:
    generation++;
    u32 next_bank = generation & 1;
    for (u32 i = 0; i < count; i++)
    {
        u32 slot = next_bank * MAX_FILTERS + i;
        if (bpf_map_update_elem(map_filters, &slot, &next[i], BPF_ANY) != 0) goto done;
    }
    if (map_svc >= 0)
    {
        u32 udp_slot = next_bank;
        u32 tcp_slot = 2U | next_bank;
        if (bpf_map_update_elem(map_svc, &udp_slot, udp_svc, BPF_ANY) != 0) goto done;
        if (bpf_map_update_elem(map_svc, &tcp_slot, tcp_svc, BPF_ANY) != 0) goto done;
    }
    if (map_caps >= 0)
    {
        u32 udp_slot = next_bank;
        u32 tcp_slot = 2U | next_bank;
        if (bpf_map_update_elem(map_caps, &udp_slot, &udp_caps, BPF_ANY) != 0) goto done;
        if (bpf_map_update_elem(map_caps, &tcp_slot, &tcp_caps, BPF_ANY) != 0) goto done;
    }
    update->changed = 1;
    ret = 0;
done:
    free(live_svc);
    free(tcp_svc);
    free(udp_svc);
    free(next);
    return ret;
}

int stage_filters(int map_filters, int map_policy, config__t *cfg, int prune_dead, filter_update_t *update)
{
    return stage_filters_ex(map_filters, map_policy, -1, -1, cfg, prune_dead, update);
}

int clear_filter_stats_bank(int map_filter_stats, u32 next_generation)
{
    if (map_filter_stats < 0) return 0;
    int cpus = libbpf_num_possible_cpus();
    if (cpus < 1) return -1;
    filter_stats_t *zeros = calloc((size_t)cpus, sizeof(*zeros));
    if (!zeros) return -1;
    u32 base = (next_generation & 1) * MAX_FILTERS;
    int ret = 0;
    for (u32 i = 0; i < MAX_FILTERS; i++)
    {
        u32 slot = base + i;
        if (bpf_map_update_elem(map_filter_stats, &slot, zeros, BPF_ANY) != 0)
        {
            ret = -1;
            break;
        }
    }
    free(zeros);
    return ret;
}

static int switch_filters(int policy, u32 expected, int changed)
{
    // The lock serializes writers. A stale candidate must never flip the
    // selector back, even if its filter contents originally compared equal.
    u32 zero = 0, generation;
    if (bpf_map_lookup_elem(policy, &zero, &generation)) return -1;
    if (generation != expected)
    {
        errno = ESTALE;
        return -1;
    }
    if (!changed) return 0;
    generation++;
    if (bpf_map_update_elem(policy, &zero, &generation, BPF_ANY)) return -1;
    usleep(1000);
    return 0;
}

int commit_filters(int policy, const filter_update_t *update)
{
    return switch_filters(policy, update->generation, update->changed);
}

// The previous bank is intact. Advance again to retire the failed generation.
int rollback_filters(int policy, const filter_update_t *update)
{
    return switch_filters(policy, update->generation + 1, 1);
}

static int update_filters_impl(int filters, int policy, config__t *cfg, int prune_dead)
{
    filter_update_t update;
    if (stage_filters(filters, policy, cfg, prune_dead, &update)) return -1;
    return commit_filters(policy, &update);
}

int update_filters(int map_filters, int map_policy, config__t *cfg)
{
    return update_filters_impl(map_filters, map_policy, cfg, 0);
}

int update_filters_pruned(int map_filters, int map_policy, config__t *cfg)
{
    return update_filters_impl(map_filters, map_policy, cfg, 1);
}

// Called under the policy writer lock. An unreadable bank is not proof
// that it is safe to replace a live policy with an implicit empty list.
int live_filters_required(int filters, int policy)
{
    u32 zero = 0, current;
    filter_t first;
    if (filters < 0 || policy < 0 || bpf_map_lookup_elem(policy, &zero, &current)) return 1;
    u32 slot = (current & 1) * MAX_FILTERS;
    return bpf_map_lookup_elem(filters, &slot, &first) || first.set;
}

int load_cli_cfg(config__t *cfg, const char *path)
{
    int ret = load_cfg(cfg, path, 1, NULL);
#ifdef ENABLE_FILTERS
    if (!ret && !cfg->filters_present)
    {
        int filters = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_filters");
        int policy = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_policy");
        ret = live_filters_required(filters, policy);
        if (filters >= 0) close(filters);
        if (policy >= 0) close(policy);
        if (ret)
        {
            fprintf(stderr, "Missing filters in configuration. Use filters = () to clear the table explicitly.\n");
            free_cfg(cfg);
        }
    }
#endif
    return ret;
}

int publish_cli_filters_impl(const char *cfg_file, int save, config__t *cfg,
                             int index_1based,
                             enum cfg_save_result (*prepare_fn)(config__t *, const char *, cfg_save_staged_t *),
                             enum cfg_save_result (*commit_fn)(const char *, cfg_save_staged_t *))
{
    // Stage config on disk before touching live pinned maps so disk-full
    // or permission errors abort cleanly without mutating kernel state.
    cfg_save_staged_t staged_cfg = {0};
    if (save && prepare_fn(cfg, cfg_file, &staged_cfg) != CFG_SAVED)
    {
        return -1;
    }

    if (index_1based > 0)
        fprintf(stdout, "Updating filters (index %d)...\n", index_1based);
    else if (index_1based == 0)
        fprintf(stdout, "Updating filters...\n");

    int filters = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_filters");
    int policy = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_policy");
    int svc_fd = -1;
    int caps_fd = -1;
    int trusted[2] = {-1, -1};
    trust_update_t trust = {0};
    filter_update_t update;
    int ret = -1, rollback = 1;
    if (filters < 0 || policy < 0)
    {
        fprintf(stderr, "Failed to open pinned filter table or policy selector.\n");
        goto out;
    }
    // The selector publishes rule, service-port and cache-cap banks together.
    svc_fd = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_service_ports");
#ifdef ENABLE_OUTBOUND_BYPASS
    if (svc_fd < 0)
#else
    if (svc_fd >= 0 || errno != ENOENT)
#endif
    {
        fprintf(stderr, "Incompatible service-port map: %s. Check loader and CLI builds.\n",
                svc_fd < 0 ? strerror(errno) : "unexpected map_service_ports");
        goto out;
    }
    caps_fd = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_cache_caps");
#ifdef ENABLE_ALLOW_CACHE
    if (caps_fd < 0)
#else
    if (caps_fd >= 0 || errno != ENOENT)
#endif
    {
        fprintf(stderr, "Incompatible cache-caps map: %s. Check loader and CLI builds.\n",
                caps_fd < 0 ? strerror(errno) : "unexpected map_cache_caps");
        goto out;
    }
    for (int v6 = 0; v6 < 2; v6++)
    {
#ifndef ENABLE_IPV6
        if (v6) break;
#endif
        const char *name = PEER_PIN(trusted_ip, v6);
        trusted[v6] = get_map_fd_pin(XDP_MAP_PIN_DIR, name);
        if (trusted[v6] < 0)
        {
            fprintf(stderr, "Failed to open required %s: %s.\n", name, strerror(errno));
            goto out;
        }
    }
    if (stage_filters_ex(filters, policy, svc_fd, caps_fd, cfg, 1, &update))
    {
        fprintf(stderr, "Failed to stage the new filter table.\n");
        goto out;
    }
    if (update.changed)
    {
        errno = 0;
        int fstats = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_filter_stats");
        if (fstats >= 0)
        {
            if (clear_filter_stats_bank(fstats, update.generation + 1) != 0)
            {
                fprintf(stderr, "Failed to clear inactive filter stats bank.\n");
                close(fstats);
                goto out;
            }
            close(fstats);
        }
        else if (errno && errno != ENOENT)
        {
            fprintf(stderr, "Failed to open pinned map_filter_stats: %s.\n", strerror(errno));
            goto out;
        }
    }
    int rc = stage_trust(trusted, cfg, update.live, &trust);
    if (rc)
    {
        fprintf(stderr, "Failed to sync pinned trusted source maps: %s.\n", strerror(-rc));
        goto out;
    }
    if (commit_filters(policy, &update))
    {
        fprintf(stderr, "Failed to commit the new filter table.\n");
        goto out;
    }
    rollback = 0;
    if (save)
    {
        enum cfg_save_result result = commit_fn(cfg_file, &staged_cfg);
        if (result == CFG_SAVE_FAILED)
        {
            // Restore the live bank, which may include unsaved CLI edits.
            rollback = !update.changed || !rollback_filters(policy, &update);
            if (!rollback) fprintf(stderr, "[WARNING] Failed to restore live filters after config save failure.\n");
            goto out;
        }
        // Rename succeeded even if the directory sync failed. Keep the new maps.
        if (result != CFG_SAVED) goto out;
    }
    ret = 0;
out:
    if (finish_trust(&trust, rollback))
        fprintf(stderr, "[WARNING] Incomplete rollback of pinned trusted source maps.\n");
    if (ret) abort_cfg_save(&staged_cfg);
    else if (!update.changed) printf("Live filters unchanged (generation %u).\n", update.generation);
    for (int i = 0; i < 2; i++)
        if (trusted[i] >= 0) close(trusted[i]);
    if (caps_fd >= 0) close(caps_fd);
    if (svc_fd >= 0) close(svc_fd);
    if (filters >= 0) close(filters);
    if (policy >= 0) close(policy);
    return ret;
}

int update_pinned_filters(config__t *cfg)
{
    return publish_cli_filters(NULL, 0, cfg, -1);
}

/**
 * Pins a BPF map to the file system.
 *
 * @param map The live map to pin.
 * @param pin_dir The pin directory.
 * @param map_name The map name.
 *
 * @return 0 on success or value of bpf_map__pin() on error.
 */
int pin_bpf_map(struct bpf_map* map, const char* pin_dir, const char* map_name)
{
    char full_path[255];
    snprintf(full_path, sizeof(full_path), "%s/%s", pin_dir, map_name);

    return bpf_map__pin(map, full_path);
}

/**
 * Retrieves a map FD on the file system (pinned).
 *
 * @param pin_dir The pin directory.
 * @param map_name The map name.
 *
 * @return The map FD or -1 on error.
 */
int get_map_fd_pin(const char* pin_dir, const char* map_name)
{
    return get_map_fd_pin_capacity(pin_dir, map_name, NULL);
}

int get_map_fd_pin_capacity(const char *pin_dir, const char *map_name, u32 *capacity)
{
    char full_path[255];
    snprintf(full_path, sizeof(full_path), "%s/%s", pin_dir, map_name);

    int fd = bpf_obj_get(full_path);
    if (fd < 0) return fd;

    // A mismatched pinned value size can overrun userspace buffers.
    struct bpf_map_info info = {0};
    u32 size = sizeof(info);
    if (bpf_obj_get_info_by_fd(fd, &info, &size) != 0) goto invalid;
    if (!strcmp(map_name, "map_filters"))
    {
        if (info.type != BPF_MAP_TYPE_ARRAY || info.key_size != sizeof(u32) ||
            info.value_size != sizeof(filter_t) || info.max_entries != 2 * MAX_FILTERS) goto invalid;
    }
    else if (!strcmp(map_name, "map_policy"))
    {
        if (info.type != BPF_MAP_TYPE_ARRAY || info.key_size != sizeof(u32) ||
            info.value_size != sizeof(u32) || info.max_entries != 1) goto invalid;
    }
    else if (!strcmp(map_name, "map_filter_stats"))
    {
        if (info.type != BPF_MAP_TYPE_PERCPU_ARRAY || info.key_size != sizeof(u32) ||
            info.value_size != sizeof(filter_stats_t) || info.max_entries != 2 * MAX_FILTERS) goto invalid;
    }
    else if (IS_PEER_PIN(map_name, udp_id))
    {
        u32 key = !strcmp(map_name, PEER_PIN(udp_id, 1)) ? sizeof(u128) : sizeof(u32);
        if (info.type != BPF_MAP_TYPE_LRU_HASH || info.key_size != key ||
            info.value_size != sizeof(udp_admission_t)) goto invalid;
    }
    else if (IS_PEER_PIN(map_name, abuse) || IS_PEER_PIN(map_name, port_scan))
    {
        u32 key = map_name[strlen(map_name)-1] == '6' ? sizeof(ipv6_track_key_t) : sizeof(u32);
        u32 value = IS_PEER_PIN(map_name, abuse) ? sizeof(abuse_state_t) : sizeof(port_scan_state_t);
        if (info.type != BPF_MAP_TYPE_LRU_HASH || info.key_size != key || info.value_size != value) goto invalid;
    }
    else if (!strcmp(map_name, "map_service_ports"))
    {
        if (info.type != BPF_MAP_TYPE_ARRAY || info.key_size != sizeof(u32) ||
            info.value_size != sizeof(service_ports_t) || info.max_entries != 4) goto invalid;
    }
    else if (!strcmp(map_name, "map_cache_caps"))
    {
        if (info.type != BPF_MAP_TYPE_ARRAY || info.key_size != sizeof(u32) ||
            info.value_size != sizeof(cache_caps_t) || info.max_entries != 4) goto invalid;
    }
    else if (!strcmp(map_name, "map_outbound_udp_peer"))
    {
        if (info.type != BPF_MAP_TYPE_LRU_HASH || info.key_size != sizeof(outbound_udp_key_t) ||
            info.value_size != sizeof(outbound_udp_val_t)) goto invalid;
    }
    else if (!strcmp(map_name, PEER_PIN(range_drop, 0)))
    {
        if (info.type != BPF_MAP_TYPE_LPM_TRIE || info.key_size != sizeof(lpm_trie_key_t) ||
            info.value_size != sizeof(u64)) goto invalid;
    }
    else if (!strcmp(map_name, PEER_PIN(range_drop, 1)))
    {
        if (info.type != BPF_MAP_TYPE_LPM_TRIE || info.key_size != sizeof(lpm_trie_key6_t) ||
            info.value_size != sizeof(u64)) goto invalid;
    }
    else if (IS_PEER_PIN(map_name, trusted_ip))
    {
        u32 key = !strcmp(map_name, PEER_PIN(trusted_ip, 0)) ? sizeof(lpm_trie_key_t) : sizeof(lpm_trie_key6_t);
        if (info.type != BPF_MAP_TYPE_LPM_TRIE || info.key_size != key ||
            info.value_size != sizeof(u8) || info.max_entries != MAX_FILTERS) goto invalid;
    }
    else if (IS_PEER_PIN(map_name, block) || IS_PEER_PIN(map_name, ban_guard))
    {
        u32 key = map_name[strlen(map_name)-1] == '6' ? sizeof(u128) : sizeof(u32);
        int block = IS_PEER_PIN(map_name, block);
        if (info.type != (block ? BPF_MAP_TYPE_LRU_HASH : BPF_MAP_TYPE_HASH) ||
            info.key_size != key || info.value_size != (block ? sizeof(u64) : sizeof(u32))) goto invalid;
    }
    else if (IS_PEER_PIN(map_name, allow) || IS_PEER_PIN(map_name, allow_ip))
    {
        u32 key = map_name[strlen(map_name)-1] == '6' ? sizeof(u128) : sizeof(u32);
        if (!strcmp(map_name, PEER_PIN(allow, 0))) key = sizeof(allow_key4_t);
#ifdef ENABLE_IPV6
        if (!strcmp(map_name, PEER_PIN(allow, 1))) key = sizeof(allow_key6_t);
#endif
        u32 value = IS_PEER_PIN(map_name, allow_ip) ? sizeof(shield_value_t) :
                    sizeof(allow_value_t);
        if (info.type != BPF_MAP_TYPE_LRU_HASH || info.key_size != key || info.value_size != value) goto invalid;
    }
    if (capacity)
    {
        if (!info.max_entries) goto invalid;
        *capacity = info.max_entries;
    }
    return fd;

invalid:
    fprintf(stderr, "Cannot verify pinned BPF map '%s'. Check the installed versions.\n", map_name);
    close(fd);
    errno = EINVAL;
    return -1;
}

void close_peer_maps(peer_maps_t *m)
{
    if (m->udp >= 0) close(m->udp);
    if (m->flows >= 0) close(m->flows);
    if (m->shield >= 0) close(m->shield);
    if (m->guard >= 0) close(m->guard);
    if (m->block >= 0) close(m->block);
}

int open_peer_maps(peer_maps_t *m, int v6, int with_flows)
{
    *m = (peer_maps_t){.v6 = v6, .block = -1, .guard = -1, .shield = -1, .flows = -1, .udp = -1};
    if ((m->block = get_map_fd_pin(XDP_MAP_PIN_DIR, PEER_PIN(block, v6))) < 0 ||
        (m->guard = get_map_fd_pin(XDP_MAP_PIN_DIR, PEER_PIN(ban_guard, v6))) < 0 ||
        (m->shield = get_map_fd_pin(XDP_MAP_PIN_DIR, PEER_PIN(allow_ip, v6))) < 0 ||
        (with_flows && (m->flows = get_map_fd_pin(XDP_MAP_PIN_DIR, PEER_PIN(allow, v6))) < 0))
        goto fail;
#ifdef ENABLE_ALLOW_CACHE
    if ((m->udp = get_map_fd_pin(XDP_MAP_PIN_DIR, PEER_PIN(udp_id, v6))) < 0)
        goto fail;
#endif
    return 0;
fail:
    {
        int saved_errno = errno;
        close_peer_maps(m);
        errno = saved_errno;
        return -1;
    }
}

static int reap_ban_guards(int guard, block_gc_t *gc)
{
    u128 cur = 0, next = 0;
    int found = bpf_map_get_next_key(guard, NULL, &cur);
    if (found && errno != ENOENT) return -1;
    for (int i = 0; !found && i < 2 * MAX_BAN_GUARDS; i++)
    {
        found = bpf_map_get_next_key(guard, &cur, &next);
        if (found && errno != ENOENT) return -1;
        u32 owner;
        if (bpf_map_lookup_elem(guard, &cur, &owner))
        {
            if (errno != ENOENT) return -1;
        }
        else if (owner == BAN_GUARD_GC || owner == BAN_GUARD_MANUAL)
        {
            if (bpf_map_delete_elem(guard, &cur) && errno != ENOENT) return -1;
            gc->recovered++;
        }
        cur = next;
    }
    return 0;
}

// All userspace owners hold the same flock, so any pre-existing userspace
// marker is orphaned. An XDP owner must always release its own marker.
static int acquire_ban_guard(int guard, const void *ip, u32 owner)
{
    int reaped = 0;
    for (int i = 0; i < BAN_GUARD_RETRIES; i++)
    {
        if (!bpf_map_update_elem(guard, ip, &owner, BPF_NOEXIST)) return 1;
        if (errno == E2BIG || errno == ENOSPC)
        {
            int err = errno;
            if (!reaped)
            {
                block_gc_t gc = {0};
                reaped = 1;
                if (!reap_ban_guards(guard, &gc) && gc.recovered) continue;
            }
            if (owner == BAN_GUARD_GC) break;
            if (i + 1 < BAN_GUARD_RETRIES)
            {
                usleep(50);
                continue;
            }
            errno = err;
            return -1;
        }
        if (errno != EEXIST) return -1;
        u32 held;
        if (bpf_map_lookup_elem(guard, ip, &held))
        {
            if (errno != ENOENT) return -1;
            continue;
        }
        if (held == BAN_GUARD_GC || held == BAN_GUARD_MANUAL)
            return bpf_map_update_elem(guard, ip, &owner, BPF_EXIST) ? -1 : 1;
        if (owner == BAN_GUARD_GC) break;
        // The CLI can yield briefly to an in-flight XDP writer.
        if (i + 1 < BAN_GUARD_RETRIES) usleep(50);
    }
    errno = EBUSY;
    return 0;
}

static int delete_matching_block(int block, const void *ip, u64 expected)
{
    int ret = 0;
    u64 current;
    if (bpf_map_lookup_elem(block, ip, &current))
    {
        if (errno != ENOENT) ret = -1;
    }
    else if (current == expected)
    {
        if (!bpf_map_delete_elem(block, ip)) ret = 1;
        else if (errno != ENOENT) ret = -1; // LRU eviction during the comparison
    }
    return ret;
}

static int remove_expired_block(int block, int guard, const void *ip, u64 expected)
{
    int acquired = acquire_ban_guard(guard, ip, BAN_GUARD_GC);
    if (acquired != 1) return acquired;
    int ret = delete_matching_block(block, ip, expected);
    return bpf_map_delete_elem(guard, ip) ? -1 : ret;
}

static int revoke_peer_grants(const peer_maps_t *m, const void *ip, int revoke_udp, int best_effort)
{
    int failed = 0;
#ifdef ENABLE_ALLOW_CACHE
    if (revoke_udp && revoke_blocked_udp(m->udp, ip))
    {
        if (!best_effort) return -1;
        failed = 1;
    }
#else
    (void)revoke_udp;
#endif
    if (bpf_map_delete_elem(m->shield, ip) && errno != ENOENT)
    {
        if (!best_effort) return -1;
        failed = 1;
    }
    return failed ? -1 : 0;
}

#if defined(ENABLE_ABUSE_STRIKES) || defined(ENABLE_PORT_SCAN_STRIKES)
// History pins may be absent on older loaders. Try each independently
// while the guard and ban still hold, without blocking emergency removal.
static void reset_peer_history(const char *name, const void *ip, const char *op)
{
    int fd = get_map_fd_pin(XDP_MAP_PIN_DIR, name);
    if (fd < 0 || (bpf_map_delete_elem(fd, ip) && errno != ENOENT))
        fprintf(stderr, "[WARNING] Could not reset %s during %s: %s.\n", name, op, strerror(errno));
    if (fd >= 0) close(fd);
}
static void reset_peer_histories(const peer_maps_t *m, const void *ip, const char *op)
{
    ipv6_track_key_t tkey6 = 0;
    const void *tkey = ip;
    if (m->v6)
    {
        u128 ip6;
        memcpy(&ip6, ip, sizeof(ip6));
        tkey6 = ipv6_track_key(&ip6);
        tkey = &tkey6;
    }
#ifdef ENABLE_ABUSE_STRIKES
    reset_peer_history(PEER_PIN(abuse, m->v6), tkey, op);
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
    reset_peer_history(PEER_PIN(port_scan, m->v6), tkey, op);
#endif
}
#endif

// TCP and UDP tuples require a matching nonzero admission ID. Re-admission
// allocates a fresh ID, so unblocking never needs to walk the tuple LRU.
// Hold the manual marker across grant revocation, including the first
// lookup. An LRU eviction cannot be followed by a same-key reinsert until
// we release the marker, even if a replacement would have the same TTL.
int clear_manual_block(const peer_maps_t *m, const void *ip)
{
    if (acquire_ban_guard(m->guard, ip, BAN_GUARD_MANUAL) != 1) return -1;
    u64 until;
    int ret = -1;
    if (!bpf_map_lookup_elem(m->block, ip, &until))
    {
        u64 now = get_boot_nano_time();
        if (now && (!ban_in_force(until, now) || !revoke_peer_grants(m, ip, 1, 0)))
        {
#if defined(ENABLE_ABUSE_STRIKES) || defined(ENABLE_PORT_SCAN_STRIKES)
            reset_peer_histories(m, ip, "unblock");
#endif
            ret = delete_matching_block(m->block, ip, until);
        }
    }
    return bpf_map_delete_elem(m->guard, ip) ? -1 : ret;
}

// LRU hash batch cursors identify buckets, so removing an expired key does not
// restart the walk. ENOENT can carry a nonempty final batch.
int read_block_batch(int block, u32 cursor, block_batch_t *batch)
{
    batch->count = BLOCK_BATCH_SIZE;
    batch->next = 0;
    if (bpf_map_lookup_batch(block, cursor ? &cursor : NULL, &batch->next,
                             &batch->keys, batch->deadlines, &batch->count, NULL))
    {
        if (errno != ENOENT) return -1;
        batch->next = 0;
        return 0;
    }
    if (!batch->count || batch->next <= cursor)
    {
        errno = EIO;
        return -1;
    }
    return 1;
}

// The daemon needs exact keys for confirmation. CLI ranking keeps its compact permanence flags.
static __always_inline int collect_batch(int block, int guard, int v6, u64 now, block_gc_t *gc,
                                         u32 *prefixes4, block_prefix6_entry_t *prefixes6, u8 *addresses)
{
    // Reap first: even a guard table exhausted by interrupted operators
    // must be recoverable before trying to lock an expired block.
    if (!now || (!gc->cursor && reap_ban_guards(guard, gc))) return -1;
    block_batch_t batch;
    int more = read_block_batch(block, gc->cursor, &batch);
    if (more < 0) return -1;
    for (u32 i = 0; i < batch.count; i++)
    {
        u64 until = batch.deadlines[i];
        if (ban_in_force(until, now))
        {
            if (gc->active < gc->capacity)
            {
                if (addresses)
                {
                    size_t size = v6 ? sizeof(u128) : sizeof(u32);
                    memcpy(addresses + gc->active * size, (u8 *)&batch.keys + i * size, size);
                }
                else if (!v6 && prefixes4)
                    prefixes4[gc->active] = (ntohl(batch.keys.v4[i]) & 0xffffff00u) | !until;
                else if (v6 && prefixes6)
                {
                    memcpy(prefixes6[gc->active].prefix, &batch.keys.v6[i], sizeof(prefixes6[gc->active].prefix));
                    prefixes6[gc->active].permanent = !until;
                }
            }
            gc->active++;
            if (!until) gc->permanent++;
            continue;
        }
        const void *key = v6 ? (const void *)&batch.keys.v6[i] : (const void *)&batch.keys.v4[i];
        int removed = remove_expired_block(block, guard, key, until);
        if (removed < 0) return -1;
        if (removed) gc->deleted++;
        else gc->skipped++;
    }
    gc->cursor = batch.next;
    return more;
}

int collect_block_batch(int block, int guard, int v6, u64 now, block_gc_t *gc)
{
    return collect_batch(block, guard, v6, now, gc, NULL, NULL, NULL);
}

int collect_block_batch_sample(int block, int guard, int v6, u64 now, block_gc_t *gc, void *addresses)
{
    return collect_batch(block, guard, v6, now, gc, NULL, NULL, addresses);
}

// A manual sweep must terminate even while new entries are inserted.
// The kernel returns whole buckets in increasing order, never a restarted key walk.
int collect_blocks(int block, int guard, int v6, u64 now, block_gc_t *gc, block_prefix_sample_t *sample)
{
    struct bpf_map_info info = {0};
    u32 len = sizeof(info);
    if (!now || bpf_obj_get_info_by_fd(block, &info, &len) || !info.max_entries) return -1;
    gc->capacity = info.max_entries;
    if (sample) *sample = (block_prefix_sample_t){0};
    // Allocation failure or a moving LRU must never abort the cleanup itself.
    u32 *prefixes4 = sample && !v6 ? calloc(gc->capacity, sizeof(*prefixes4)) : NULL;
    block_prefix6_entry_t *prefixes6 = sample && v6 ? calloc(gc->capacity, sizeof(*prefixes6)) : NULL;
    for (u64 i = 0; i <= info.max_entries; i++)
    {
        int more = collect_batch(block, guard, v6, now, gc, prefixes4, prefixes6, NULL);
        if (more < 0) break;
        if (more) continue;
        // Under churn a sweep can see more keys than fit simultaneously.
        // Never present a truncated first slice as the top prefixes.
        if (prefixes4 && gc->active <= gc->capacity)
            *sample = (block_prefix_sample_t){.entries = prefixes4, .count = (u32)gc->active};
        else free(prefixes4);
        if (prefixes6 && gc->active <= gc->capacity)
            *sample = (block_prefix_sample_t){.entries6 = prefixes6, .count = (u32)gc->active};
        else free(prefixes6);
        return 0;
    }
    free(prefixes4);
    free(prefixes6);
    return -1;
}

// Only CLI durations are relative. Snapshot and map values are already
// absolute CLOCK_MONOTONIC_COARSE deadlines and must never be rebased.
static int manual_deadline(u64 now, u64 seconds, u64 *until)
{
    if (!now || seconds > (~0ULL - now) / NANO_TO_SEC)
    {
        errno = EOVERFLOW;
        return -1;
    }
    *until = seconds ? now + seconds * NANO_TO_SEC : 0;
    return 0;
}

// Recompute a relative TTL after any recovery pass. The explicit operator
// can replace a permanent or longer ban, unlike an automatic writer.
int set_manual_block(const peer_maps_t *m, const void *ip, u64 seconds)
{
    for (int attempt = 0; attempt < 2; attempt++)
    {
        if (acquire_ban_guard(m->guard, ip, BAN_GUARD_MANUAL) != 1) return -1;
        u64 now = get_boot_nano_time();
        u64 until;
        int ret = manual_deadline(now, seconds, &until);
        if (!ret) ret = bpf_map_update_elem(m->block, ip, &until, BPF_ANY);
        int saved = errno;
        int revoked = !ret ? revoke_peer_grants(m, ip, 1, 1) : 0;
#if defined(ENABLE_ABUSE_STRIKES) || defined(ENABLE_PORT_SCAN_STRIKES)
        if (!ret) reset_peer_histories(m, ip, "ban");
#endif
        if (bpf_map_delete_elem(m->guard, ip))
        {
            perror("Cannot release manual ban guard");
            if (ret) errno = saved;
            return ret ? -1 : 1;
        }
        errno = saved;
        if (!ret) return revoked ? 1 : 0;
        if (attempt || (saved != E2BIG && saved != ENOSPC)) return ret;
        block_gc_t gc = {0};
        if (collect_blocks(m->block, m->guard, m->v6, now, &gc, NULL)) return -1;
    }
    return -1;
}

int retire_peer(const peer_maps_t *m, const void *ip, int revoke_udp, int best_effort, u64 *removed)
{
    int ret = revoke_peer_grants(m, ip, revoke_udp, best_effort);
    if (ret && !best_effort) return ret;
    if (m->flows >= 0 && evict_allow_flows(m->flows, m->v6, ip, removed)) return -1;
    return ret;
}

// Called only after installing the block. Stage 2 then prevents new
// accounting for this source. Preserve the rate window and never recreate
// an LRU entry that disappeared between lookup and update.
int revoke_blocked_udp(int fd, const void *ip)
{
    udp_admission_t source;
    if (bpf_map_lookup_elem(fd, ip, &source)) return errno == ENOENT ? 0 : -1;
    if (!source.udp_id) return 0;
    source.udp_id = 0;
#if defined(ENABLE_ALLOW_CACHE) && !defined(ENABLE_PERCPU_LRU)
    // A whole-value replacement must not strand a transient XDP marker.
    // The previous window has already expired when a rollover is claimed.
    if (source.rate.next_update == RL_WINDOW_BUSY) source.rate = (cl_stats_t){0};
#endif
    if (bpf_map_update_elem(fd, ip, &source, BPF_EXIST)) return errno == ENOENT ? 0 : -1;
    return 0;
}

int evict_allow_flows(int fd, int v6, const void *ip, u64 *removed)
{
    struct bpf_map_info info = {0};
    u32 len = sizeof(info);
    if (fd < 0 || bpf_obj_get_info_by_fd(fd, &info, &len) || !info.max_entries)
    {
        return -1;
    }

    union {
        allow_key4_t v4;
#ifdef ENABLE_IPV6
        allow_key6_t v6;
#endif
    } cur = {0}, next = {0};

    u64 remaining = (u64)info.max_entries * 2;
    size_t ip_len = v6 ? sizeof(u128) : sizeof(u32);
    int found = bpf_map_get_next_key(fd, NULL, &cur);
    if (found && errno != ENOENT) return -1;

    while (!found)
    {
        if (!remaining--) return -1;
        found = bpf_map_get_next_key(fd, &cur, &next);
        if (found && errno != ENOENT) return -1;

        if (!memcmp(&cur, ip, ip_len))
        {
            if (!bpf_map_delete_elem(fd, &cur))
            {
                if (removed) (*removed)++;
            }
            else if (errno != ENOENT) return -1;
        }
        cur = next;
    }
    return 0;
}

/**
 * Deletes an IPv4 range from the drop map.
 *
 * @param map_range_drop The IPv4 range drop map's FD.
 * @param net The network IP.
 * @param cidr The network's CIDR.
 *
 * @return 0 on success or error value of bpf_map_delete_elem().
 */
int delete_range_drop(int map_range_drop, u32 net, u8 cidr)
{
    if (cidr > 32)
    {
        return -1;
    }
    u32 bit_mask = ipv4_mask_be(cidr);
    u32 start = net & bit_mask;

    lpm_trie_key_t key = {0};
    key.prefix_len = cidr;
    key.data = start;

    return bpf_map_delete_elem(map_range_drop, &key);
}

/**
 * Adds an IPv4 range to the drop map.
 *
 * @param map_range_drop The IPv4 range drop map's FD.
 * @param net The network IP.
 * @param cidr The network's CIDR.
 *
 * @return 0 on success or error value of bpf_map_update_elem().
 */
int add_range_drop(int map_range_drop, u32 net, u8 cidr)
{
    if (cidr > 32)
    {
        return -1;
    }
    u32 bit_mask = ipv4_mask_be(cidr);
    u32 start = net & bit_mask;

    lpm_trie_key_t key = {0};
    key.prefix_len = cidr;
    key.data = start;

    u64 val = 0;

    return bpf_map_update_elem(map_range_drop, &key, &val, BPF_ANY);
}

int delete_range6_drop(int map_range_drop6, const u8 net[16], u8 cidr)
{
    if (!net || cidr > 128)
    {
        return -1;
    }
    lpm_trie_key6_t key = {.prefix_len = cidr};
    memcpy(key.data, net, sizeof(key.data));
    ipv6_mask_prefix(key.data, cidr);

    return bpf_map_delete_elem(map_range_drop6, &key);
}

int add_range6_drop(int map_range_drop6, const u8 net[16], u8 cidr)
{
    if (!net || cidr > 128)
    {
        return -1;
    }
    lpm_trie_key6_t key = {.prefix_len = cidr};
    memcpy(key.data, net, sizeof(key.data));
    ipv6_mask_prefix(key.data, cidr);

    u64 val = 0;
    return bpf_map_update_elem(map_range_drop6, &key, &val, BPF_ANY);
}

int parse_drop_range_key(const char *text, int *is_v6, lpm_key_any_t *out)
{
    if (!text || !is_v6 || !out) return -1;
    memset(out, 0, sizeof(*out));
    int v6 = (strchr(text, ':') != NULL);
    *is_v6 = v6;
    if (v6)
    {
#ifdef ENABLE_IPV6
        ip6_range_t r6 = parse_ip6_range(text);
        if (!r6.success) return -1;
        out->v6.prefix_len = r6.cidr;
        memcpy(out->v6.data, r6.ip, sizeof(out->v6.data));
        ipv6_mask_prefix(out->v6.data, r6.cidr);
        return 0;
#else
        return -EAFNOSUPPORT;
#endif
    }
    ip_range_t r4 = parse_ip_range(text);
    if (!r4.success) return -1;
    out->v4.prefix_len = r4.cidr;
    out->v4.data = r4.ip & ipv4_mask_be(r4.cidr);
    return 0;
}

int format_lpm_cidr(const lpm_key_any_t *key, int v6, char *buf, size_t len)
{
    if (!key || !buf || !len) return -1;
    char ip_buf[INET6_ADDRSTRLEN];
    const void *addr = v6 ? (const void *)key->v6.data : (const void *)&key->v4.data;
    u32 plen = v6 ? key->v6.prefix_len : key->v4.prefix_len;
    if (!inet_ntop(v6 ? AF_INET6 : AF_INET, addr, ip_buf, sizeof(ip_buf))) return -1;
    int n = snprintf(buf, len, "%s/%u", ip_buf, plen);
    return (n < 0 || (size_t)n >= len) ? -1 : 0;
}

// LPM lookup can return an ancestor. Only an exact key matches the requested prefix.
int lookup_exact_range_drop(int fd, const lpm_key_any_t *key, int v6, u64 *val_out)
{
    u64 value = 0;
    if (bpf_map_lookup_elem(fd, key, &value))
        return errno == ENOENT ? 0 : -errno;

    size_t size = v6 ? sizeof(key->v6) : sizeof(key->v4);
    lpm_key_any_t prev, cur;
    for (int i = 0; i <= MAX_IP_RANGES; i++)
    {
        if (bpf_map_get_next_key(fd, i ? &prev : NULL, &cur))
            return errno == ENOENT ? 0 : -errno;
        if (!memcmp(&cur, key, size))
        {
            if (val_out) *val_out = value;
            return 1;
        }
        prev = cur;
    }
    return -EAGAIN;
}

int has_exact_range_drop(int fd, const lpm_key_any_t *key, int v6)
{
    return lookup_exact_range_drop(fd, key, v6, NULL);
}

// O(1) LPM check: returns 1 if key is already permanently blocked (exact or ancestor with val == 0).
// Under our invariant (no temporary child under a permanent parent), a single LPM lookup suffices.
int range_drop_covered_by_permanent(int fd, const lpm_key_any_t *key, int v6)
{
    (void)v6;
    if (fd < 0 || !key) return -EINVAL;
    u64 val = 0;
    if (bpf_map_lookup_elem(fd, key, &val) != 0)
        return errno == ENOENT ? 0 : -errno;
    return val == 0 ? 1 : 0;
}

int edit_range_drop_key_exp(int fd, const lpm_key_any_t *key, u64 expires)
{
    if (!key) return -1;
    return bpf_map_update_elem(fd, key, &expires, BPF_ANY);
}

int edit_range_drop_key(int fd, const lpm_key_any_t *key, int add)
{
    if (!key) return -1;
    if (add) return edit_range_drop_key_exp(fd, key, 0);
    return bpf_map_delete_elem(fd, key);
}

// Collect expired keys in a read-only pass first so LPM trie iteration never
// restarts or miscounts gc->active / gc->permanent due to mid-walk deletions.
int sweep_range_drops(int fd, int v6, u64 now, range_gc_t *gc)
{
    (void)v6;
    if (fd < 0) return 0;
    if (gc) *gc = (range_gc_t){0};
    lpm_key_any_t prev, cur;
    int has_prev = 0;
    lpm_key_any_t *expired = NULL;
    size_t nexp = 0, cap = 0;
    for (int i = 0; i <= MAX_IP_RANGES; i++)
    {
        if (bpf_map_get_next_key(fd, has_prev ? &prev : NULL, &cur) != 0)
        {
            if (errno == ENOENT) break;
            free(expired);
            return -1;
        }
        prev = cur;
        has_prev = 1;
        u64 val = 0;
        if (bpf_map_lookup_elem(fd, &cur, &val) != 0)
        {
            if (errno == ENOENT) continue;
            free(expired);
            return -1;
        }
        if (val == 0)
        {
            if (gc) { gc->active++; gc->permanent++; }
        }
        else if (now > val)
        {
            if (nexp == cap)
            {
                size_t next_cap = cap ? cap * 2 : 16;
                lpm_key_any_t *grown = realloc(expired, next_cap * sizeof(*expired));
                if (!grown)
                {
                    free(expired);
                    return -1;
                }
                expired = grown;
                cap = next_cap;
            }
            expired[nexp++] = cur;
        }
        else
        {
            if (gc) gc->active++;
        }
    }
    for (size_t i = 0; i < nexp; i++)
    {
        if (bpf_map_delete_elem(fd, &expired[i]) == 0)
        {
            if (gc) gc->deleted++;
        }
        else if (errno != ENOENT)
        {
            free(expired);
            return -1;
        }
    }
    free(expired);
    return 0;
}

static int finish_lpm_ranges(int fd, void **added_ptr, int *nadded,
                             void **removed_ptr, u64 **removed_vals_ptr, int *nremoved,
                             void **promoted_ptr, u64 **promoted_vals_ptr, int *npromoted,
                             size_t key_size, int rollback)
{
    int ret = 0;
    u8 *added = *added_ptr;
    u8 *removed = *removed_ptr;
    u64 *removed_vals = *removed_vals_ptr;
    u8 *promoted = *promoted_ptr;
    u64 *promoted_vals = *promoted_vals_ptr;
    if (rollback)
    {
        while (*nadded)
            if (undo_insert(fd, added + (size_t)(--(*nadded)) * key_size)) ret = -EIO;
        while (*npromoted)
        {
            int idx = --(*npromoted);
            const void *k = promoted + (size_t)idx * key_size;
            u64 v = promoted_vals[idx];
            int err = bpf_map_update_elem(fd, k, &v, BPF_ANY);
            if (err && transient_map_error()) err = bpf_map_update_elem(fd, k, &v, BPF_ANY);
            if (err) ret = -EIO;
        }
        while (*nremoved)
        {
            int idx = --(*nremoved);
            const void *k = removed + (size_t)idx * key_size;
            u64 v = removed_vals[idx];
            int err = bpf_map_update_elem(fd, k, &v, BPF_ANY);
            if (err && transient_map_error()) err = bpf_map_update_elem(fd, k, &v, BPF_ANY);
            if (err) ret = -EIO;
        }
    }
    free(added);
    free(removed);
    free(removed_vals);
    free(promoted);
    free(promoted_vals);
    *added_ptr = NULL;
    *removed_ptr = NULL;
    *removed_vals_ptr = NULL;
    *promoted_ptr = NULL;
    *promoted_vals_ptr = NULL;
    *nadded = 0;
    *nremoved = 0;
    *npromoted = 0;
    return ret;
}

static int update_lpm_ranges(int fd, int v6, config__t *cfg, u32 *active,
                             void **added_ptr, int *nadded,
                             void **removed_ptr, u64 **removed_vals_ptr, int *nremoved,
                             void **promoted_ptr, u64 **promoted_vals_ptr, int *npromoted)
{
    size_t key_size = v6 ? sizeof(lpm_trie_key6_t) : sizeof(lpm_trie_key_t);
    int (*cmp_fn)(const void *, const void *) = v6 ? range6_cmp : range4_cmp;
    u8 *old = calloc(MAX_IP_RANGES, key_size);
    u64 *old_vals = calloc(MAX_IP_RANGES, sizeof(u64));
    u8 *want = calloc(MAX_IP_RANGES, key_size);
    u8 *is_new = calloc(MAX_IP_RANGES, 1);
    u8 *promoted = calloc(MAX_IP_RANGES, key_size);
    u64 *promoted_vals = calloc(MAX_IP_RANGES, sizeof(u64));
    int nold = 0, nwant = 0;
    *added_ptr = want;
    *removed_ptr = old;
    *removed_vals_ptr = old_vals;
    *promoted_ptr = promoted;
    *promoted_vals_ptr = promoted_vals;
    *nadded = 0;
    *nremoved = 0;
    *npromoted = 0;
    if (!old || !old_vals || !want || !is_new || !promoted || !promoted_vals) goto rollback;

    for (int i = 0; cfg->drop_ranges && i < cfg->drop_ranges_cnt; i++)
    {
        if (!cfg->drop_ranges[i]) continue;
        int entry_v6 = (strchr(cfg->drop_ranges[i], ':') != NULL);
        if (entry_v6 != v6) continue;
        lpm_key_any_t parsed;
        int parsed_v6 = 0;
        if (parse_drop_range_key(cfg->drop_ranges[i], &parsed_v6, &parsed) != 0) goto rollback;
        if (nwant >= MAX_IP_RANGES) goto rollback;
        memcpy(want + (size_t)nwant * key_size, &parsed, key_size);
        nwant++;
    }

    lpm_key_any_t key = {0};
    errno = 0;
    while (bpf_map_get_next_key(fd, nold ? old + (size_t)(nold - 1) * key_size : NULL, &key) == 0)
    {
        if (nold >= MAX_IP_RANGES) goto rollback;
        memcpy(old + (size_t)nold * key_size, &key, key_size);
        nold++;
    }
    if (errno != ENOENT) goto rollback;
    qsort(old, nold, key_size, cmp_fn);
    qsort(want, nwant, key_size, cmp_fn);

    // Deduplicate sorted static prefixes in place.
    int uwant = 0;
    for (int k = 0; k < nwant; k++)
    {
        if (uwant == 0 || cmp_fn(want + (size_t)(uwant - 1) * key_size, want + (size_t)k * key_size) != 0)
        {
            if (uwant != k) memcpy(want + (size_t)uwant * key_size, want + (size_t)k * key_size, key_size);
            uwant++;
        }
    }
    nwant = uwant;

    // Fetch exact values for sorted old keys. Skip concurrently vanished keys (ENOENT);
    // abort reload on unexpected lookup errors so active temporary entries are never mistaken for static.
    int uold = 0;
    for (int k = 0; k < nold; k++)
    {
        u64 val = 0;
        if (bpf_map_lookup_elem(fd, old + (size_t)k * key_size, &val) != 0)
        {
            if (errno == ENOENT) continue;
            goto rollback;
        }
        if (uold != k) memcpy(old + (size_t)uold * key_size, old + (size_t)k * key_size, key_size);
        old_vals[uold++] = val;
    }
    nold = uold;

    // Compact differences:
    // - Static permanent entries (val == 0) not in want are removed.
    // - Preserve uncovered temporaries, reclaiming expired slots only if needed.
    // - Temporary entries (val > 0) now in want are promoted to permanent (val = 0).
    // - Entries in want not in old are added as permanent (val = 0).
    u64 now = get_boot_nano_time();
    *active = nwant; // Deduplicated permanent entries plus surviving live temporaries.
    int i = 0, j = 0, remove = 0, add = 0, promote = 0;
    int expired_start = nold;
    // Descendants are contiguous. Keep the outermost permanent prefix across nested keys.
    const void *cover = NULL;
    while (i < nold || j < nwant)
    {
        int cmp = i == nold ? 1 : j == nwant ? -1 : cmp_fn(old + (size_t)i * key_size, want + (size_t)j * key_size);
        if (cmp >= 0)
        {
            const void *next = want + (size_t)j * key_size;
            if (!cover || !lpm_prefix_covers(cover, next, v6)) cover = next;
        }
        if (cmp < 0)
        {
            int should_remove = !old_vals[i] || (cover && lpm_prefix_covers(cover, old + (size_t)i * key_size, v6));
            if (should_remove)
            {
                if (remove != i) memcpy(old + (size_t)remove * key_size, old + (size_t)i * key_size, key_size);
                old_vals[remove] = old_vals[i];
                remove++;
            }
            else if (ban_in_force(old_vals[i], now)) (*active)++;
            else
            {
                // Expired and promoted keys are disjoint. Share the rollback buffer.
                expired_start--;
                memcpy(promoted + (size_t)expired_start * key_size, old + (size_t)i * key_size, key_size);
                promoted_vals[expired_start] = old_vals[i];
            }
            i++;
        }
        else if (cmp > 0)
        {
            is_new[j++] = 1;
        }
        else
        {
            if (old_vals[i] > 0)
            {
                memcpy(promoted + (size_t)promote * key_size, old + (size_t)i * key_size, key_size);
                promoted_vals[promote] = old_vals[i];
                promote++;
            }
            i++;
            j++;
        }
    }

    // Keep all parents available for coverage checks until the merge is complete.
    for (int k = 0; k < nwant; k++)
    {
        if (!is_new[k]) continue;
        if (add != k) memcpy(want + (size_t)add * key_size, want + (size_t)k * key_size, key_size);
        add++;
    }
    while (nold - remove + add > MAX_IP_RANGES)
    {
        if (expired_start == nold) goto rollback;
        memcpy(old + (size_t)remove * key_size, promoted + (size_t)expired_start * key_size, key_size);
        old_vals[remove++] = promoted_vals[expired_start++];
    }
    free(is_new);
    is_new = NULL;

    u64 zero = 0;
    for (int p = 0; p < promote; p++)
    {
        if (bpf_map_update_elem(fd, promoted + (size_t)p * key_size, &zero, BPF_ANY)) goto rollback;
        (*npromoted)++;
    }
    while (*nadded < add || *nremoved < remove)
    {
        if (*nadded < add && nold + *nadded - *nremoved < MAX_IP_RANGES)
        {
            if (bpf_map_update_elem(fd, want + (size_t)(*nadded) * key_size, &zero, BPF_ANY)) goto rollback;
            (*nadded)++;
        }
        else
        {
            if (bpf_map_delete_elem(fd, old + (size_t)(*nremoved) * key_size)) goto rollback;
            (*nremoved)++;
        }
    }
    if (!*nadded && !*nremoved && !*npromoted)
        finish_lpm_ranges(fd, added_ptr, nadded, removed_ptr, removed_vals_ptr, nremoved,
                          promoted_ptr, promoted_vals_ptr, npromoted, key_size, 0);
    return 0;

rollback:
    free(is_new);
    if (finish_lpm_ranges(fd, added_ptr, nadded, removed_ptr, removed_vals_ptr, nremoved,
                          promoted_ptr, promoted_vals_ptr, npromoted, key_size, 1))
        return -EUCLEAN;
    return -1;
}

// Keep the live delta until the filter selector has been published. A failed
// publication must restore even temporary CIDRs added by the CLI without -s.
int finish_range_drops(int fd, range_delta_t *delta, int rollback)
{
    void *a = delta->added, *r = delta->removed, *p = delta->promoted;
    int rc = finish_lpm_ranges(fd, &a, &delta->nadded, &r, &delta->removed_vals, &delta->nremoved,
                               &p, &delta->promoted_vals, &delta->npromoted, sizeof(lpm_trie_key_t), rollback);
    delta->added = a;
    delta->removed = r;
    delta->promoted = p;
    return rc;
}

int update_range_drops(int fd, config__t *cfg, range_delta_t *delta)
{
    void *a = NULL, *r = NULL, *p = NULL;
    int rc = update_lpm_ranges(fd, 0, cfg, &delta->active, &a, &delta->nadded, &r, &delta->removed_vals, &delta->nremoved,
                               &p, &delta->promoted_vals, &delta->npromoted);
    delta->added = a;
    delta->removed = r;
    delta->promoted = p;
    return rc;
}

int finish_range6_drops(int fd, range6_delta_t *delta, int rollback)
{
    void *a = delta->added, *r = delta->removed, *p = delta->promoted;
    int rc = finish_lpm_ranges(fd, &a, &delta->nadded, &r, &delta->removed_vals, &delta->nremoved,
                               &p, &delta->promoted_vals, &delta->npromoted, sizeof(lpm_trie_key6_t), rollback);
    delta->added = a;
    delta->removed = r;
    delta->promoted = p;
    return rc;
}

int update_range6_drops(int fd, config__t *cfg, range6_delta_t *delta)
{
    void *a = NULL, *r = NULL, *p = NULL;
    int rc = update_lpm_ranges(fd, 1, cfg, &delta->active, &a, &delta->nadded, &r, &delta->removed_vals, &delta->nremoved,
                               &p, &delta->promoted_vals, &delta->npromoted);
    delta->added = a;
    delta->removed = r;
    delta->promoted = p;
    return rc;
}

static int filter_cfg_is_uncond_src_drop(const filter_rule_cfg_t *f)
{
    return f->action == 0 && !filter_has_rate_cond(f) &&
           !f->ip.dst_ip && !f->ip.dst_ip6 &&
           f->ip.min_ttl < 0 && f->ip.max_ttl < 0 &&
           f->ip.min_len < 0 && f->ip.max_len < 0 && f->ip.tos < 0 &&
           f->tcp.enabled != 1 && f->udp.enabled != 1 && f->icmp.enabled != 1;
}

typedef struct
{
    lpm_key_any_t key;
    u8 before, after, present;
} trust_entry_t;

struct trust_delta
{
    int fd, wanted, total, space;
    int written, removed;
    // Desired prefixes followed by stale ones. A disjoint replacement needs both sets.
    trust_entry_t entries[2 * MAX_FILTERS];
};

static int trusted_key_find(const trust_entry_t *entries, int count, const lpm_key_any_t *k, size_t key_size)
{
    for (int i = 0; i < count; i++)
    {
        if (memcmp(&entries[i].key, k, key_size) == 0)
            return i;
    }
    return -1;
}

static int trusted_key_covered_by_drop(const trust_entry_t *entries, int count,
                                       const lpm_key_any_t *k, int v6)
{
    for (int i = 0; i < count; i++)
    {
        if (entries[i].after != 0) continue;
        if (!v6)
        {
            if (entries[i].key.v4.prefix_len <= k->v4.prefix_len &&
                (k->v4.data & ipv4_mask_be((u8)entries[i].key.v4.prefix_len)) == entries[i].key.v4.data)
                return 1;
        }
        else if (entries[i].key.v6.prefix_len <= k->v6.prefix_len)
        {
            u8 masked[16];
            memcpy(masked, k->v6.data, sizeof(masked));
            ipv6_mask_prefix(masked, (u8)entries[i].key.v6.prefix_len);
            if (memcmp(masked, entries[i].key.v6.data, sizeof(masked)) == 0)
                return 1;
        }
    }
    return 0;
}

static int prepare_trust(struct trust_delta *d, int v6, const config__t *cfg, const u8 *live)
{
    size_t key_size = v6 ? sizeof(lpm_trie_key6_t) : sizeof(lpm_trie_key_t);
    trust_entry_t *entries = d->entries;
    int nwant = 0;
    for (int i = 0; i < MAX_FILTERS; i++)
    {
        const filter_rule_cfg_t *f = &cfg->filters[i];
        const char *src_str = v6 ? f->ip.src_ip6 : f->ip.src_ip;
        if (!f->set || !f->enabled || !src_str) continue;
        if (live ? !(live[i] & (v6 ? RULE_V6 : RULE_V4)) : audit_rule_is_dead_for_family(cfg, i, v6)) continue;
        lpm_key_any_t k;
        int parsed_v6 = 0;
        if (parse_drop_range_key(src_str, &parsed_v6, &k) != 0 || parsed_v6 != v6) continue;
        if ((v6 ? k.v6.prefix_len : k.v4.prefix_len) == 0) continue;
        if (trusted_key_find(entries, nwant, &k, key_size) >= 0) continue;
        if (f->action == 1 && !filter_has_rate_cond(f))
        {
            if (trusted_key_covered_by_drop(entries, nwant, &k, v6)) continue;
            entries[nwant++] = (trust_entry_t){.key = k, .after = 1};
        }
        else if (filter_cfg_is_uncond_src_drop(f))
        {
            entries[nwant++] = (trust_entry_t){.key = k};
        }
    }

    // Enumerate exact keys under the writer lock. A direct LPM lookup of a
    // desired key could return an ancestor, including a zero-valued override.
    d->wanted = d->total = nwant;
    d->space = MAX_FILTERS;
    lpm_key_any_t prev, key = {0};
    while (bpf_map_get_next_key(d->fd, d->space == MAX_FILTERS ? NULL : &prev, &key) == 0)
    {
        if (!d->space) return -EOVERFLOW;
        d->space--;
        prev = key;
        int i = trusted_key_find(entries, nwant, &key, key_size);
        if (i < 0)
        {
            i = d->total++;
            entries[i].key = key;
        }
        if (bpf_map_lookup_elem(d->fd, &key, &entries[i].before)) return -errno;
        entries[i].present = 1;
    }
    return errno == ENOENT ? 0 : -errno;
}

static int remove_stale_trust(struct trust_delta *d)
{
    int i = d->wanted + d->removed;
    if (i >= d->total) return -ENOSPC;
    if (bpf_map_delete_elem(d->fd, &d->entries[i].key)) return -errno;
    d->removed++;
    d->space++;
    return 0;
}

static int apply_trust(struct trust_delta *d)
{
    for (; d->written < d->wanted; d->written++)
    {
        trust_entry_t *e = &d->entries[d->written];
        if (e->present && e->before == e->after) continue;
        // At capacity, release just one obsolete slot before each insertion.
        if (!e->present && !d->space)
        {
            int ret = remove_stale_trust(d);
            if (ret) return ret;
        }
        if (bpf_map_update_elem(d->fd, &e->key, &e->after, BPF_ANY)) return -errno;
        if (!e->present) d->space--;
    }
    while (d->wanted + d->removed < d->total)
    {
        int ret = remove_stale_trust(d);
        if (ret) return ret;
    }
    return 0;
}

int stage_trust(const int fds[2], const config__t *cfg, const u8 *live, trust_update_t *update)
{
    // Finish both snapshots before touching either live trie.
    for (int v6 = 0; v6 < 2; v6++)
    {
        if (fds[v6] < 0) continue;
        struct trust_delta *d = calloc(1, sizeof(*d));
        if (!d) return -ENOMEM;
        update->family[v6] = d;
        d->fd = fds[v6];
        int ret = prepare_trust(d, v6, cfg, live);
        if (ret) return ret;
    }
    for (int v6 = 0; v6 < 2; v6++)
    {
        if (!update->family[v6]) continue;
        int ret = apply_trust(update->family[v6]);
        if (ret) return ret;
    }
    return 0;
}

int finish_trust(trust_update_t *update, int rollback)
{
    int ret = 0;
    for (int v6 = 1; v6 >= 0; v6--)
    {
        struct trust_delta *d = update->family[v6];
        if (!d) continue;
        if (rollback)
        {
            // Undo successful writes first to make room for all removed keys.
            while (d->written)
            {
                trust_entry_t *e = &d->entries[--d->written];
                if (e->present && e->before == e->after) continue;
                if (e->present ? undo_update(d->fd, &e->key, &e->before) : undo_insert(d->fd, &e->key))
                    ret = -EUCLEAN;
            }
            while (d->removed)
            {
                trust_entry_t *e = &d->entries[d->wanted + --d->removed];
                if (undo_update(d->fd, &e->key, &e->before)) ret = -EUCLEAN;
            }
        }
        free(d);
        update->family[v6] = NULL;
    }
    return ret;
}

static int address4_cmp(const void *a, const void *b)
{
    return memcmp(a, b, sizeof(u32));
}

static int address6_cmp(const void *a, const void *b)
{
    return memcmp(a, b, sizeof(u128));
}

typedef struct
{
    lpm_key_any_t key;
    u32 first, active, released;
    u16 required; // Up to 2 * 256 with an inbound shield.
    u8 vetoed, installed;
} subnet_cand_t;

// Grouping preserves address order. Compare only the network-order /24 or /64.
static subnet_cand_t *find_subnet(subnet_cand_t *cands, size_t count, int v6, const void *ip)
{
    size_t lo = 0, hi = count;
    // A short linear tail also handles the usual small GC batches.
    while (hi - lo > 32)
    {
        size_t mid = lo + (hi - lo) / 2;
        subnet_cand_t *c = &cands[mid];
        int cmp = v6 ? memcmp(ip, c->key.v6.data, 8) : memcmp(ip, &c->key.v4.data, 3);
        if (!cmp) return c;
        if (cmp < 0) hi = mid;
        else lo = mid + 1;
    }
    for (; lo < hi; lo++)
    {
        subnet_cand_t *c = &cands[lo];
        if (v6 ? !memcmp(ip, c->key.v6.data, 8) : !memcmp(ip, &c->key.v4.data, 3)) return c;
    }
    return NULL;
}

static int remove_covered_block(int block_fd, int guard_fd, const void *ip, u64 subnet_deadline, u32 *errors)
{
    int acquired = acquire_ban_guard(guard_fd, ip, BAN_GUARD_GC);
    if (acquired < 0) (*errors)++;
    if (acquired <= 0) return 0;
    u64 cur_until = 0;
    int removed = 0;
    if (bpf_map_lookup_elem(block_fd, ip, &cur_until))
    {
        if (errno != ENOENT) (*errors)++;
    }
    else if (cur_until > 0 && cur_until <= subnet_deadline)
    {
        if (bpf_map_delete_elem(block_fd, ip) == 0)
            removed = 1;
        else if (errno != ENOENT)
            (*errors)++;
    }
    if (bpf_map_delete_elem(guard_fd, ip) != 0 && errno != ENOENT)
        (*errors)++;
    return removed;
}

// A GC pass spans multiple batches. Confirm distinct sampled keys immediately
// before writing, stopping once the threshold is met or no longer reachable.
static int confirm_subnet(int fd, const subnet_cand_t *c, const u8 *ips, size_t size)
{
    u64 now = get_boot_nano_time();
    if (!now) return -1;
    u32 need = c->required;
    const u8 *ip = ips + (size_t)c->first * size;
    for (u32 left = c->active; left >= need; left--, ip += size)
    {
        if (left != c->active && !memcmp(ip, ip - size, size)) continue;
        u64 until;
        if (bpf_map_lookup_elem(fd, ip, &until))
        {
            if (errno != ENOENT) return -1;
            continue;
        }
        if (ban_in_force(until, now) && --need == 0) return 1;
    }
    return 0;
}

int apply_auto_subnet_bans(int v6, range_store_t *store, int trusted_fd, int shield_fd,
                           int block_fd, int guard_fd, int policy_fd,
                           const config__t *cfg, void *addresses, u32 count,
                           u64 now, subnet_ban_event_t *events, int max_events,
                           subnet_ban_stats_t *stats_out)
{
    int ranges_fd = store->maps[v6];
    subnet_ban_stats_t stats = {0};
    if (stats_out) *stats_out = stats;

    subnet_ban_cfg_t sb = effective_subnet_ban_cfg(cfg);
    int threshold = v6 ? sb.threshold6 : sb.threshold;
    if (ranges_fd < 0 || !addresses || !now || threshold <= 0 ||
        sb.block_time == 0 || count < (u32)threshold) return 0;
    if (shield_fd < 0 || block_fd < 0)
    {
        if (stats_out) stats_out->guard_errors++;
        return 0;
    }

    // Network byte order groups both families and puts duplicate keys together.
    u8 *ips = addresses;
    size_t size = v6 ? sizeof(u128) : sizeof(u32);
    size_t prefix_len = v6 ? 8 : 3;
    qsort(ips, count, size, v6 ? address6_cmp : address4_cmp);
    subnet_cand_t *cands = NULL;
    size_t ncands = 0, cap = 0;
    for (u32 i = 0; i < count; )
    {
        const u8 *prefix = ips + (size_t)i * size;
        u32 j = i + 1;
        while (j < count && !memcmp(prefix, ips + (size_t)j * size, prefix_len)) j++;
        if (j - i >= (u32)threshold)
        {
            if (ncands == cap)
            {
                size_t next_cap = cap ? cap * 2 : 16;
                subnet_cand_t *grown = realloc(cands, next_cap * sizeof(*cands));
                if (!grown) goto nomem;
                cands = grown;
                cap = next_cap;
            }
            subnet_cand_t cand = {.first = i, .active = j - i, .required = threshold};
            if (v6)
            {
                cand.key.v6.prefix_len = 64;
                memcpy(cand.key.v6.data, prefix, 8);
            }
            else
            {
                cand.key.v4.prefix_len = 24;
                memcpy(&cand.key.v4.data, prefix, 3);
            }
            cands[ncands++] = cand;
        }
        i = j;
    }
    if (!ncands) return 0;

    // Pre-parse local my_ips / my_ip6s for Guardrail 2.
    u32 my_v4[MAX_MY_IPS];
    u8 my_v6[MAX_MY_IP6S][8];
    int nmy = 0;
    if (cfg && !v6)
    {
        for (int i = 0; i < cfg->my_ips_cnt && nmy < MAX_MY_IPS; i++)
        {
            struct in_addr a;
            if (cfg->my_ips[i] && inet_pton(AF_INET, cfg->my_ips[i], &a) == 1)
                my_v4[nmy++] = a.s_addr & ipv4_mask_be(24);
        }
    }
    else if (cfg && v6)
    {
#ifdef ENABLE_IPV6
        for (int i = 0; i < cfg->my_ip6s_cnt && nmy < MAX_MY_IP6S; i++)
        {
            struct in6_addr a6;
            if (cfg->my_ip6s[i] && inet_pton(AF_INET6, cfg->my_ip6s[i], &a6) == 1)
                memcpy(my_v6[nmy++], a6.s6_addr, 8);
        }
#endif
    }

    // Guardrail 1 (non-blockable / private / CGNAT / ULA / link-local) & Guardrail 2 (local host IPs).
    size_t surviving = ncands;
    for (size_t i = 0; i < ncands; i++)
    {
        int non_blockable;
        if (!v6)
        {
            u32 ph = ntohl(cands[i].key.v4.data);
            non_blockable = is_non_blockable_ipv4_octets((u8)(ph >> 24), (u8)(ph >> 16));
        }
        else
        {
            non_blockable = is_non_blockable_ipv6_msb(cands[i].key.v6.data[0]);
        }
        if (non_blockable)
        {
            cands[i].vetoed = 1;
            stats.vetoed++;
            surviving--;
            continue;
        }
        for (int m = 0; m < nmy; m++)
        {
            int match = v6 ? (memcmp(cands[i].key.v6.data, my_v6[m], 8) == 0)
                           : (cands[i].key.v4.data == my_v4[m]);
            if (match)
            {
                cands[i].vetoed = 1;
                stats.vetoed++;
                surviving--;
                break;
            }
        }
    }

    // Guardrail 3: bidirectional overlap with map_trusted_ip{,6}.
    if (surviving && trusted_fd >= 0)
    {
        struct bpf_map_info info = {0};
        u32 ilen = sizeof(info);
        u64 limit = (!bpf_obj_get_info_by_fd(trusted_fd, &info, &ilen) && info.max_entries)
                        ? (u64)info.max_entries * 2 : (u64)MAX_FILTERS * 2;
        lpm_key_any_t prev = {0}, cur = {0};
        int has_prev = 0, walk_err = 1;
        for (u64 step = 0; step < limit; step++)
        {
            if (bpf_map_get_next_key(trusted_fd, has_prev ? &prev : NULL, &cur) != 0)
            {
                walk_err = errno != ENOENT;
                break;
            }
            prev = cur;
            has_prev = 1;
            u8 val = 0;
            if (bpf_map_lookup_elem(trusted_fd, &cur, &val) != 0)
            {
                if (errno == ENOENT) continue;
                break;
            }
            if (!val) continue;
            for (size_t i = 0; i < ncands; i++)
            {
                if (cands[i].vetoed) continue;
                if (lpm_prefix_covers(&cur, &cands[i].key, v6) ||
                    lpm_prefix_covers(&cands[i].key, &cur, v6))
                {
                    cands[i].vetoed = 1;
                    stats.vetoed++;
                    surviving--;
                }
            }
            if (!surviving) break;
        }
        // Fail-safe: if trusted map walk errored, veto remaining candidates.
        if (walk_err && surviving)
        {
            stats.guard_errors++;
            for (size_t i = 0; i < ncands; i++)
            {
                if (!cands[i].vetoed) { cands[i].vetoed = 1; stats.vetoed++; surviving--; }
            }
        }
    }

    // Guardrail 4: active shields in map_allow_ip{,6} inside the prefix.
    if (surviving)
    {
        struct bpf_map_info info = {0};
        u32 ilen = sizeof(info);
        u64 limit = bpf_obj_get_info_by_fd(shield_fd, &info, &ilen) ? 0 : (u64)info.max_entries * 2;
        // A failed generation read is not generation zero. Treat it like an
        // incomplete shield walk. IPv6 only checks outbound expiry.
        u32 zero = 0, policy_gen = 0;
        if (!v6 && (policy_fd < 0 || bpf_map_lookup_elem(policy_fd, &zero, &policy_gen))) limit = 0;
        // Churn can restart get_next_key. Only ENOENT proves the walk finished.
        int walk_err = 1;
        union { u32 v4; u8 v6[16]; } prev_ip = {0}, cur_ip = {0};
        int has_prev = 0;
        for (u64 step = 0; step < limit; step++)
        {
            if (bpf_map_get_next_key(shield_fd, has_prev ? (const void *)&prev_ip : NULL, &cur_ip) != 0)
            {
                walk_err = errno != ENOENT;
                break;
            }
            prev_ip = cur_ip;
            has_prev = 1;
            subnet_cand_t *c = find_subnet(cands, ncands, v6, &cur_ip);
            if (!c || c->vetoed) continue;
            shield_value_t sv = {0};
            if (bpf_map_lookup_elem(shield_fd, &cur_ip, &sv) == 0)
            {
                // Outbound shields always veto. Inbound shields double the IPv4 /24
                // threshold only when valid for the current policy generation (not IPv6 /64).
                if (sv.outbound_expires <= now)
                {
                    if (!v6 && sv.inbound.expires > now && sv.inbound.admission_id &&
                        sv.inbound.generation == policy_gen)
                        c->required = threshold * 2;
                    if (c->active >= c->required) continue;
                }
            }
            else if (errno == ENOENT) continue;
            else stats.guard_errors++;
            c->vetoed = 1;
            stats.vetoed++;
            surviving--;
            if (!surviving) break;
        }
        if (walk_err && surviving)
        {
            stats.guard_errors++;
            for (size_t i = 0; i < ncands; i++)
            {
                if (!cands[i].vetoed) { cands[i].vetoed = 1; stats.vetoed++; surviving--; }
            }
        }
    }

    // Stage distinct candidates once, including those hidden by a temporary parent.
    range_tx_t *tx = NULL;
    int nevents = 0, ret = 0;
    u64 deadline = 0;
    if (surviving && manual_deadline(now, sb.block_time, &deadline) != 0)
        ret = -EOVERFLOW;

    u64 half_ns = (u64)sb.block_time * NANO_TO_SEC / 2;
    stats.unattempted = surviving;
    for (size_t i = 0; !ret && surviving && i < ncands; i++)
    {
        if (cands[i].vetoed) continue;

        stats.unattempted--;
        if (!tx && (ret = begin_ranges(store, &tx))) break;
        int covered = range_drop_covered_by_permanent(ranges_fd, &cands[i].key, v6);
        if (covered < 0) { ret = covered; break; }
        u64 exact = range_deadline(tx, &cands[i].key, v6);
        if (covered || (exact > now && exact - now >= half_ns))
        {
            stats.skipped++;
            continue;
        }

        int confirmed = confirm_subnet(block_fd, &cands[i], ips, size);
        if (confirmed <= 0)
        {
            if (confirmed < 0) stats.guard_errors++;
            stats.vetoed++;
            continue;
        }
        int rc = stage_range(tx, &cands[i].key, v6, deadline, NULL);
        if (rc == 1)
        {
            stats.installed++;
            if (!exact) stats.added++;
            cands[i].installed = 1;
        }
        else if (rc == 0)
        {
            stats.skipped++;
        }
        else
        {
            ret = rc;
            break;
        }
    }

    // A capacity rejection can still commit the preceding candidates. A failed
    // publication or incomplete projection must never release individual bans.
    if (stats.installed)
    {
        u32 active[2];
        int rc = commit_ranges(tx, active);
        if (rc)
        {
            stats.installed = stats.added = 0;
            for (size_t i = 0; i < ncands; i++) cands[i].installed = 0;
            ret = rc;
        }
        else stats.visible = active[v6];
    }
    free_ranges(tx);

    // Release redundant temporary single-IP bans in map_block{,6} now fully covered
    // by any installed range ban(s), even if a later candidate failed.
    // Permanent bans (until == 0) and longer manual bans (until > deadline) are preserved untouched.
    if (stats.installed > 0 && block_fd >= 0 && guard_fd < 0)
        stats.release_errors++;
    else if (stats.installed > 0 && block_fd >= 0 && guard_fd >= 0)
    {
        struct bpf_map_info info = {0};
        u32 ilen = sizeof(info);
        u64 max_batches = (!bpf_obj_get_info_by_fd(block_fd, &info, &ilen) && info.max_entries)
                              ? (u64)info.max_entries + 1 : 1024;
        u32 cursor = 0;
        for (u64 step = 0; step < max_batches; step++)
        {
            block_batch_t batch;
            int more = read_block_batch(block_fd, cursor, &batch);
            if (more < 0) { stats.release_errors++; break; }
            for (u32 j = 0; j < batch.count; j++)
            {
                u64 until = batch.deadlines[j];
                if (!until || until > deadline) continue;
                const void *ip = v6 ? (const void *)&batch.keys.v6[j] : (const void *)&batch.keys.v4[j];
                subnet_cand_t *c = find_subnet(cands, ncands, v6, ip);
                if (!c || !c->installed) continue;
                if (remove_covered_block(block_fd, guard_fd, ip, deadline, &stats.release_errors))
                {
                    c->released++;
                    stats.released++;
                }
            }
            if (!more) break;
            if (step + 1 == max_batches) stats.release_errors++;
            cursor = batch.next;
        }
    }

    for (size_t i = 0; i < ncands; i++)
    {
        if (!cands[i].installed) continue;
        if (events && nevents < max_events)
        {
            events[nevents++] = (subnet_ban_event_t){
                .key = cands[i].key,
                .v6 = v6,
                .active = cands[i].active,
                .released = cands[i].released,
                .block_time = sb.block_time,
            };
        }
    }

    stats.error = ret;
    free(cands);
    if (stats_out) *stats_out = stats;
    // Preserve the event count and historical full-map return contract.
    if (ret == -ENOSPC || ret == -E2BIG) ret = 0;
    return nevents > 0 ? nevents : ret;

nomem:
    free(cands);
    if (stats_out) stats_out->error = -ENOMEM;
    return -ENOMEM;
}
