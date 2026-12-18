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
            if (bpf_map_delete_elem(map_fd, &missing[--added]) != 0)
            {
                error = -EIO;
            }
        }
        while (removed > 0)
        {
            if (bpf_map_update_elem(map_fd, &stale[--removed], &present, BPF_ANY) != 0)
            {
                error = -EIO;
            }
        }
        if (!enabled && old_enabled && bpf_map_update_elem(enabled_fd, &zero, &old_enabled, BPF_ANY) != 0)
        {
            error = -EIO;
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
 * @return void
 */
static int libbpf_silent(enum libbpf_print_level level, const char *format, va_list args)
{
    return 0;
}

/**
 * Sets custom LibBPF log mode.
 *
 * @param silent If 1, disables LibBPF logging entirely.
 *
 * @return void
 */
void set_libbpf_log_mode(int silent)
{
    if (silent)
    {
        libbpf_set_print(libbpf_silent);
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
 * @param force_offload If set, forces the XDP program to run in offload mode.
 *
 * @return 0 on success and 1 on error.
 */
int attach_xdp(struct xdp_program *prog, char** mode, int ifidx, int detach, int force_skb, int force_offload)
{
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

            // Retry.
            continue;
        }

        // Success, so break current loop.
        break;
    }

    // If exit is set to 1 or smode is NULL, it indicates full failure.
    if (exit || *mode == NULL)
    {
        return EXIT_FAILURE;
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
    filter.block_time = 1;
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
        struct in6_addr in;


        if (inet_pton(AF_INET6, filter_cfg->ip.src_ip6, &in) != 1)
        {
            return -1;
        }
        filter.ip.do_src_ip6 = 1;
        memcpy(filter.ip.src_ip6, &in, sizeof(filter.ip.src_ip6));
    }

    if (filter_cfg->ip.dst_ip6)
    {
        struct in6_addr in;

        if (inet_pton(AF_INET6, filter_cfg->ip.dst_ip6, &in) != 1)
        {
            return -1;
        }
        filter.ip.do_dst_ip6 = 1;
        memcpy(filter.ip.dst_ip6, &in, sizeof(filter.ip.dst_ip6));
    }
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

// Writers hold the policy lock. A failed write can only dirty the inactive
// bank. Its complete prefix and sentinel are rewritten before publication.
int update_filters(int map_filters, int map_policy, config__t *cfg)
{
    u32 zero = 0, generation;
    if (bpf_map_lookup_elem(map_policy, &zero, &generation) != 0) return -1;
    filter_t *next = calloc(MAX_FILTERS, sizeof(*next));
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
    if (count < MAX_FILTERS) count++; // include the first unset slot
    u32 active = (generation & 1) * MAX_FILTERS;
    for (u32 i = 0; i < count; i++)
    {
        filter_t live;
        u32 slot = active + i;
        if (bpf_map_lookup_elem(map_filters, &slot, &live) != 0) goto done;
        if (memcmp(&live, &next[i], sizeof(live)) != 0) goto publish;
    }
    ret = 0; // Log, stats and other unrelated edits must not evict healthy caches.
    goto done;

publish:
    generation++;
    for (u32 i = 0; i < count; i++)
    {
        u32 slot = (generation & 1) * MAX_FILTERS + i;
        if (bpf_map_update_elem(map_filters, &slot, &next[i], BPF_ANY) != 0) goto done;
    }
    ret = bpf_map_update_elem(map_policy, &zero, &generation, BPF_ANY);
done:
    free(next);
    return ret;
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

int update_pinned_filters(config__t *cfg)
{
    int filters = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_filters");
    int policy = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_policy");
    int ret = (filters < 0 || policy < 0) ? -1 : update_filters(filters, policy, cfg);
    if (ret) fprintf(stderr, "Failed to publish the new filter table.\n");
    if (filters >= 0) close(filters);
    if (policy >= 0) close(policy);
    return ret;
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
    else if (!strcmp(map_name, "map_udp_id") || !strcmp(map_name, "map_udp_id6"))
    {
        u32 key = !strcmp(map_name, "map_udp_id6") ? sizeof(u128) : sizeof(u32);
        if (info.type != BPF_MAP_TYPE_LRU_HASH || info.key_size != key ||
            info.value_size != sizeof(udp_admission_t)) goto invalid;
    }
    else if (!strcmp(map_name, "map_range_drop"))
    {
        if (info.type != BPF_MAP_TYPE_LPM_TRIE || info.key_size != sizeof(lpm_trie_key_t) ||
            info.value_size != sizeof(u64)) goto invalid;
    }
    else if (!strncmp(map_name, "map_allow", 9) || !strncmp(map_name, "map_block", 9))
    {
        u32 key = map_name[strlen(map_name)-1] == '6' ? sizeof(u128) : sizeof(u32);
        if (!strcmp(map_name, "map_allow")) key = sizeof(allow_key4_t);
#ifdef ENABLE_IPV6
        if (!strcmp(map_name, "map_allow6")) key = sizeof(allow_key6_t);
#endif
        u32 value = !strncmp(map_name, "map_allow_ip", 12) ? sizeof(shield_value_t) :
                    !strncmp(map_name, "map_allow", 9) ? sizeof(allow_value_t) : sizeof(u64);
        if (info.type != BPF_MAP_TYPE_LRU_HASH || info.key_size != key || info.value_size != value) goto invalid;
    }
    return fd;

invalid:
    fprintf(stderr, "Cannot verify pinned BPF map '%s'. Check the installed versions.\n", map_name);
    close(fd);
    errno = EINVAL;
    return -1;
}

/**
 * Deletes IPv4 address from block map.
 *
 * @param map_block The block map's FD.
 * @param ip The IP address to remove.
 *
 * @return 0 on success or error value of bpf_map_delete_elem().
 */
int delete_block(int map_block, u32 ip)
{
    return bpf_map_delete_elem(map_block, &ip);
}

/**
 * Adds an IPv4 address to the block map.
 *
 * @param map_block The block map's FD.
 * @param ip The IP address to add.
 * @param expires When the block expires (nanoseconds since system boot).
 *
 * @return 0 on success or error value of bpf_map_update_elem().
 */
int add_block(int map_block, u32 ip, u64 expires)
{
    return bpf_map_update_elem(map_block, &ip, &expires, BPF_ANY);
}

/**
 * Deletes IPv6 address from block map.
 *
 * @param map_block6 The block map's FD.
 * @param ip The IP address to remove.
 *
 * @return 0 on success or error value of bpf_map_delete_elem().
 */
int delete_block6(int map_block6, u128 ip)
{
    return bpf_map_delete_elem(map_block6, &ip);
}

/**
 * Adds an IPv6 address to the block map.
 *
 * @param map_block6 The block map's FD.
 * @param ip The IP address to add.
 * @param expires When the block expires (nanoseconds since system boot).
 *
 * @return 0 on success or error value of bpf_map_update_elem().
 */
int add_block6(int map_block6, u128 ip, u64 expires)
{
    return bpf_map_update_elem(map_block6, &ip, &expires, BPF_ANY);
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
    u32 bit_mask = cidr ? htonl(0xFFFFFFFFu << (32 - cidr)) : 0;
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
    u32 bit_mask = cidr ? htonl(0xFFFFFFFFu << (32 - cidr)) : 0;
    u32 start = net & bit_mask;

    lpm_trie_key_t key = {0};
    key.prefix_len = cidr;
    key.data = start;

    u64 val = ( (u64)bit_mask << 32 ) | start;

    return bpf_map_update_elem(map_range_drop, &key, &val, BPF_ANY);
}

// Compare exact canonical keys. LPM lookup alone could match a parent prefix.
static int range_cmp(const void *a, const void *b)
{
    return memcmp(a, b, sizeof(lpm_trie_key_t));
}

// Keep the live delta until the filter selector has been published. A failed
// publication must restore even temporary CIDRs added by the CLI without -s.
int finish_range_drops(int fd, range_delta_t *delta, int rollback)
{
    int ret = 0;
    if (rollback)
    {
        while (delta->nadded)
            if (bpf_map_delete_elem(fd, &delta->added[--delta->nadded])) ret = -EIO;
        while (delta->nremoved)
        {
            lpm_trie_key_t key = delta->removed[--delta->nremoved];
            if (add_range_drop(fd, key.data, key.prefix_len)) ret = -EIO;
        }
    }
    free(delta->added);
    free(delta->removed);
    *delta = (range_delta_t){0};
    return ret;
}

int update_range_drops(int fd, config__t *cfg, range_delta_t *delta)
{
    lpm_trie_key_t *old = calloc(MAX_IP_RANGES, sizeof(*old));
    lpm_trie_key_t *want = calloc(MAX_IP_RANGES, sizeof(*want));
    int nold = 0, nwant = 0;
    *delta = (range_delta_t){.added = want, .removed = old};
    if (!old || !want) goto rollback;
    for (int i = 0; i < MAX_IP_RANGES; i++)
    {
        if (!cfg->drop_ranges[i]) continue;
        ip_range_t r = parse_ip_range(cfg->drop_ranges[i]);
        if (!r.success) goto rollback;
        u32 mask = r.cidr ? htonl(~0u << (32 - r.cidr)) : 0;
        want[nwant++] = (lpm_trie_key_t){.prefix_len = r.cidr, .data = r.ip & mask};
    }
    lpm_trie_key_t key;
    while (bpf_map_get_next_key(fd, nold ? &old[nold - 1] : NULL, &key) == 0)
    {
        if (nold >= MAX_IP_RANGES) goto rollback;
        old[nold++] = key;
    }
    if (errno != ENOENT) goto rollback;
    qsort(old, nold, sizeof(key), range_cmp);
    qsort(want, nwant, sizeof(key), range_cmp);
    // Compact the differences in place, never touching a retained prefix.
    int i = 0, j = 0, remove = 0, add = 0;
    while (i < nold || j < nwant)
    {
        int cmp = i == nold ? 1 : j == nwant ? -1 : range_cmp(&old[i], &want[j]);
        if (cmp < 0) old[remove++] = old[i];
        if (cmp > 0) want[add++] = want[j];
        if (cmp <= 0) i++;
        if (cmp >= 0)
        {
            key = want[j++];
            while (j < nwant && !range_cmp(&want[j], &key)) j++;
        }
    }
    while (delta->nadded < add || delta->nremoved < remove)
    {
        if (delta->nadded < add && nold + delta->nadded - delta->nremoved < MAX_IP_RANGES)
        {
            key = want[delta->nadded];
            if (add_range_drop(fd, key.data, key.prefix_len)) goto rollback;
            delta->nadded++;
        }
        else
        {
            if (bpf_map_delete_elem(fd, &old[delta->nremoved])) goto rollback;
            delta->nremoved++;
        }
    }
    if (!delta->nadded && !delta->nremoved) finish_range_drops(fd, delta, 0);
    return 0;

rollback:
    if (finish_range_drops(fd, delta, 1))
        fprintf(stderr, "Incomplete IPv4 range rollback.\n");
    return -1;
}
