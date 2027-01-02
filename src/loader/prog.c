#include <common/ip_policy.h>
#include <loader/utils/audit.h>
#include <ifaddrs.h>
#include <sysexits.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif

#include <signal.h>

#include <sys/resource.h>
#include <sys/sysinfo.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <linux/magic.h>

#include <net/if.h>
#ifndef SO_NETNS_COOKIE
#define SO_NETNS_COOKIE 71
#endif

#include <loader/utils/cli.h>
#include <loader/utils/service.h>
#include <loader/utils/blocks.h>
#include <loader/utils/config.h>
#include <loader/utils/xdp.h>
#include <loader/utils/logging.h>
#include <loader/utils/stats.h>
#include <loader/utils/helpers.h>

static volatile sig_atomic_t reload_req = 0;

static inline void trim_userspace_heap(void)
{
#ifdef __GLIBC__
    malloc_trim(0);
#endif
}

static void hdl_sighup(int sig)
{
    (void)sig;
    reload_req = 1;
}

static void daemon_audit_logger(const config__t *cfg, int is_warn, const char *msg)
{
    log_msg((config__t *)cfg, is_warn ? 0 : 1, is_warn, "[%s] [audit] %s",
            is_warn ? "WARNING" : "INFO", msg);
}

static int should_sync_local_ips(const config__t *old)
{
#ifdef ENABLE_RODATA_MY_IP
    return !old;
#else
    (void)old;
    return 1;
#endif
}

static int check_address_list(config__t *cfg, const char *name, char **ips, int count,
                              const u8 *found, int applying)
{
    int matches = 0;
    for (int i = 0; i < count; i++)
    {
        if (found[i]) matches++;
        else log_msg(cfg, 0, 1, "[WARNING] %s address '%s' is absent from the target interfaces.", name, ips[i]);
    }
    if (!count || matches || !applying) return 0;
    log_msg(cfg, 0, 1, "[ERROR] No configured address in %s matches a target interface. Refusing to apply the destination filter.", name);
    return -1;
}

static int check_startup_interfaces(config__t *cfg)
{
    int valid = 0;
    for (int i = 0; i < cfg->interfaces_cnt; i++)
    {
        const char *name = cfg->interfaces[i];
        if (name && *name && strlen(name) < IFNAMSIZ) valid++;
        else if (cfg->strict_attach)
        {
            log_msg(cfg, 0, 1, "[ERROR] Empty or overlong interface name at position %d.", i + 1);
            return EXIT_FAILURE;
        }
    }
    if (!valid)
    {
        log_msg(cfg, 0, 1, "[ERROR] No valid interface specified in config or CLI override.");
        return EXIT_FAILURE;
    }
    // A required NIC may carry the only matching address. Check before
    // rejecting a mismatch on another NIC, then resolve again at attach.
    if (cfg->strict_attach && (cfg->my_ips_cnt || cfg->my_ip6s_cnt))
    {
        for (int i = 0; i < cfg->interfaces_cnt; i++)
        {
            if (if_nametoindex(cfg->interfaces[i])) continue;
            log_msg(cfg, 0, 1, "[ERROR] Cannot resolve required interface '%s'.", cfg->interfaces[i]);
            return EX_TEMPFAIL;
        }
    }
    return EXIT_SUCCESS;
}

static int prepare_local_ips(config__t *dst, const config__t *old)
{
    const config__t *iface_src = old ? old : dst;
    int applying = should_sync_local_ips(old);
    // Only explicit addresses count toward the safety check, never auto-added fe80:: addresses.
    const int configured6 = dst->my_ip6s_cnt;
    if (!dst->my_ips_cnt && !configured6) return 0;
    u8 found4[MAX_MY_IPS] = {0}, found6[MAX_MY_IP6S] = {0};
    int full = 0, seen4 = 0, seen6 = 0;
    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0)
    {
        log_msg(dst, 0, 1, "[ERROR] Cannot enumerate interface addresses: %s.", strerror(errno));
        return -1;
    }
    int err = 0;

    for (struct ifaddrs *ifa = ifaddr; ifa; ifa = ifa->ifa_next)
    {
        if (!address_on_target(iface_src, ifa)) continue;

        if (ifa->ifa_addr->sa_family == AF_INET)
        {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            // 169.254/16 can precede DHCP. Count explicit matches even then.
            if ((ntohl(sin->sin_addr.s_addr) >> 16) != 0xa9fe) seen4 = 1;
            for (int i = 0; i < dst->my_ips_cnt; i++)
            {
                struct in_addr ip;
                if (inet_pton(AF_INET, dst->my_ips[i], &ip) == 1 && ip.s_addr == sin->sin_addr.s_addr)
                    found4[i] = 1;
            }
            continue;
        }
        if (!configured6 || ifa->ifa_addr->sa_family != AF_INET6) continue;
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
        int link_local = IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr);
        if (!link_local) seen6 = 1;
        int dup = 0;
        for (int i = 0; i < dst->my_ip6s_cnt; i++)
        {
            struct in6_addr existing;
            if (inet_pton(AF_INET6, dst->my_ip6s[i], &existing) == 1 &&
                IN6_ARE_ADDR_EQUAL(&existing, &sin6->sin6_addr))
            {
                if (i < configured6) found6[i] = 1;
                dup = 1;
            }
        }
        if (dup || full || !link_local) continue;

        if (dst->my_ip6s_cnt >= MAX_MY_IP6S)
        {
            log_msg(dst, 0, 1, "[WARNING] my_ip6s is full (%d). Cannot add link-local IPv6 on '%s'.",
                    MAX_MY_IP6S, ifa->ifa_name);
            full = 1;
            continue;
        }
        char ip_str[INET6_ADDRSTRLEN];
        char *copy;
        if (!inet_ntop(AF_INET6, &sin6->sin6_addr, ip_str, sizeof(ip_str)) || !(copy = strdup(ip_str)))
        {
            log_msg(dst, 0, 1, "[ERROR] Cannot copy link-local IPv6 on '%s': %s.", ifa->ifa_name, strerror(errno));
            err = -1;
            break;
        }

        dst->my_ip6s[dst->my_ip6s_cnt++] = copy;
        log_msg(dst, 2, 0, "Auto-added link-local IPv6 '%s' from interface '%s' to my_ip6s.",
                ip_str, ifa->ifa_name);
    }

    freeifaddrs(ifaddr);
    if (err) return err;
    int v4 = check_address_list(dst, "my_ips", dst->my_ips, dst->my_ips_cnt, found4, applying);
    int v6 = check_address_list(dst, "my_ip6s", dst->my_ip6s, configured6, found6, applying);
    // DHCP/SLAAC may still be starting. Never sleep under the policy lock.
    // An address already present but different is a configuration error.
    if ((v4 && seen4) || (v6 && seen6)) return EXIT_FAILURE;
    return v4 || v6 ? EX_TEMPFAIL : EXIT_SUCCESS;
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

enum
{
    ATTACHED_MODE_AUTO = 0,
    ATTACHED_MODE_HW,
    ATTACHED_MODE_NATIVE,
    ATTACHED_MODE_SKB
};

static int attached_mode[MAX_INTERFACES] = {0};

static int mode_name_to_id(const char *mode)
{
    if (!mode) return ATTACHED_MODE_AUTO;
    if (strcmp(mode, "SKB/generic") == 0) return ATTACHED_MODE_SKB;
    if (strcmp(mode, "DRV/native") == 0) return ATTACHED_MODE_NATIVE;
    if (strcmp(mode, "HW/offload") == 0) return ATTACHED_MODE_HW;
    return ATTACHED_MODE_AUTO;
}

static int detach_attached_interfaces(config__t *cfg, struct xdp_program *prog, const int if_idx[MAX_INTERFACES], int skb, int offload)
{
    int ret = 0;
    for (int i = 0; i < MAX_INTERFACES; i++)
    {
        if (if_idx[i] <= 0)
        {
            continue;
        }

        char* mode_used = NULL;
        int d_skb = skb, d_offload = offload;
        if (attached_mode[i] == ATTACHED_MODE_SKB) { d_skb = 1; d_offload = 0; }
        else if (attached_mode[i] == ATTACHED_MODE_NATIVE) { d_skb = 0; d_offload = 0; }
        else if (attached_mode[i] == ATTACHED_MODE_HW) { d_skb = 0; d_offload = 1; }

        int err = attach_xdp(prog, &mode_used, if_idx[i], 1, d_skb, d_offload, NULL);
        if (err)
        {
            ret = -1;
            log_msg(cfg, 0, 1, "[ERROR] Failed to detach XDP program from interface index %d (%s).",
                    if_idx[i], strerror(err < 0 ? -err : err));
        }
        attached_mode[i] = ATTACHED_MODE_AUTO;
    }
    return ret;
}

enum { ATTACH_ROLLBACK_FAILED = -2 };

static int attach_interfaces(config__t *cfg, struct xdp_program *prog, int stats,
                             int attached[MAX_INTERFACES], int skb, int offload)
{
    // Resolve the full list before attaching. Several names can refer to one NIC.
    int targets[MAX_INTERFACES] = {0};
    int count = 0, resolved = 0, unresolved = 0;
    for (int i = 0; i < cfg->interfaces_cnt; i++)
    {
        const char *name = cfg->interfaces[i];
        unsigned int idx = name ? if_nametoindex(name) : 0;
        if (!idx || idx > INT_MAX)
        {
            log_msg(cfg, 0, 1, "[%s] Cannot resolve interface '%s'.",
                    cfg->strict_attach ? "ERROR" : "WARNING", name ?: "");
            if (cfg->strict_attach) return EX_TEMPFAIL;
            unresolved++;
            continue;
        }
        resolved++;
        int j = 0;
        while (j < i && targets[j] != (int)idx) j++;
        if (j == i) targets[i] = (int)idx;
    }
    if (!resolved)
    {
        log_msg(cfg, 0, 1, "[ERROR] Failed to attach XDP program to any configured interfaces.");
        return unresolved ? EX_TEMPFAIL : EXIT_FAILURE;
    }

    memset(attached_mode, 0, sizeof(attached_mode));
    // Record all targets for crash recovery, but roll back only known successes.
    if (record_service(get_bpf_obj(prog), stats, targets))
    {
        log_msg(cfg, 0, 1, "[ERROR] Cannot record service ownership. No interface was attached.");
        return -1;
    }
    for (int i = 0; cont && i < cfg->interfaces_cnt; i++)
    {
        if (!targets[i]) continue;
        const char *name = cfg->interfaces[i];
        char *mode = NULL;
        int fallback_err = 0;
        log_msg(cfg, 2, 0, "Attaching XDP program to interface '%s' (index %d)...", name, targets[i]);
        int err = attach_xdp(prog, &mode, targets[i], 0, skb, offload, &fallback_err);
        if (err)
        {
            log_msg(cfg, 0, 1, "[%s] Failed to attach XDP program to interface '%s' using available modes (%s).",
                    cfg->strict_attach ? "ERROR" : "WARNING", name, strerror(err < 0 ? -err : err));
            if (cfg->strict_attach) goto rollback;
            continue;
        }
        attached[i] = targets[i];
        attached_mode[i] = mode_name_to_id(mode);
        count++;
        if (mode)
        {
            if (!skb && attached_mode[i] == ATTACHED_MODE_SKB)
            {
                if (fallback_err)
                    log_msg(cfg, 0, 1, "[WARNING] Attached XDP program to interface '%s' in fallback 'SKB/generic' mode (native DRV mode failed: %s).",
                            name, strerror(fallback_err < 0 ? -fallback_err : fallback_err));
                else
                    log_msg(cfg, 0, 1, "[WARNING] Attached XDP program to interface '%s' in fallback 'SKB/generic' mode (native DRV mode unavailable).", name);
            }
            else if (offload && attached_mode[i] == ATTACHED_MODE_NATIVE && fallback_err)
            {
                log_msg(cfg, 0, 1, "[WARNING] Attached XDP program to interface '%s' in fallback 'DRV/native' mode (HW offload failed: %s).",
                        name, strerror(fallback_err < 0 ? -fallback_err : fallback_err));
            }
            else
            {
                log_msg(cfg, 1, 0, "Attached XDP program to interface '%s' using mode '%s'.", name, mode);
            }
        }
    }
    if (!cont && cfg->strict_attach) goto rollback;
    if (count) return 0;
    log_msg(cfg, 0, 1, "[ERROR] Failed to attach XDP program to any configured interfaces.");
    return -1;

rollback:
    log_msg(cfg, 0, 1, "[ERROR] Strict attachment incomplete. Rolling back %d attachment(s).", count);
    return detach_attached_interfaces(cfg, prog, attached, skb, offload) ? ATTACH_ROLLBACK_FAILED : -1;
}

typedef struct
{
    int stats, filter_stats, filters, policy, svc_ports, cache_caps, ranges, ranges6, abuse_cfg;
    int abuse[2];
    int trusted[2];
    int block[2], guard[2];
    u32 capacity[2], ranges_active[2];
    int my_ip, arp, my_ip6, ndp;
    void (*pre_commit_rollup)(void *ctx);
    void *rollup_ctx;
} policy_maps_t;

// A disabled loader must never leave a bypass-capable object with empty
// service banks. Check object features even when cgroup autoload is disabled.
static int outbound_object_matches(struct bpf_object *obj)
{
#ifdef ENABLE_OUTBOUND_BYPASS
    struct bpf_map *tcp = bpf_object__find_map_by_name(obj, "map_outbound_tcp_peer");
    if (!tcp || bpf_map__type(tcp) != BPF_MAP_TYPE_HASH ||
        bpf_map__key_size(tcp) != sizeof(struct bpf_sock_tuple) || bpf_map__value_size(tcp) != sizeof(u64) ||
        !bpf_object__find_map_by_name(obj, "map_service_ports")) return 0;
#else
    if (bpf_object__find_map_by_name(obj, "map_service_ports") ||
        bpf_object__find_map_by_name(obj, "map_outbound_tcp_peer")) return 0;
#endif
#ifdef ENABLE_SOCKOPS
    struct bpf_map *ns = bpf_object__find_map_by_name(obj, "map_sockops_active");
    if (!ns || bpf_map__type(ns) != BPF_MAP_TYPE_ARRAY || bpf_map__key_size(ns) != sizeof(u32) ||
        bpf_map__value_size(ns) != sizeof(u64) || bpf_map__max_entries(ns) != 1) return 0;
#endif
    for (size_t i = 0; i < sizeof(udp_hooks) / sizeof(*udp_hooks); i++)
    {
        int expected = 0;
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
        expected = i < UDP_HOOK_COUNT;
#endif
        if (!!bpf_object__find_program_by_name(obj, udp_hooks[i].name) != expected) return 0;
    }
    struct bpf_map *gate = bpf_object__find_map_by_name(obj, "map_udp_egress_active");
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    return gate && bpf_map__type(gate) == BPF_MAP_TYPE_ARRAY &&
           bpf_map__max_entries(gate) == 1 && bpf_map__key_size(gate) == sizeof(u32) &&
           bpf_map__value_size(gate) == sizeof(u32);
#else
    return !gate && !bpf_object__find_map_by_name(obj, "map_outbound_udp_peer");
#endif
}

static int prepare_policy(struct xdp_program *prog, policy_maps_t *m, const config__t *cfg)
{
    // The selector and filter bank may still match when the shield ABI changes.
    struct bpf_object *obj = get_bpf_obj(prog);
    if (!outbound_object_matches(obj))
    {
        fprintf(stderr, "Incompatible outbound bypass features. Rebuild the loader and XDP object together.\n");
        return -1;
    }
    static const struct { const char *name; u32 key, value; } caches[] = {
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
        {"map_outbound_udp_peer", sizeof(outbound_udp_key_t), sizeof(outbound_udp_val_t)},
#endif
#ifdef ENABLE_ALLOW_CACHE
        {UDP_ADMISSION_MAP4, sizeof(u32), sizeof(udp_admission_t)},
#ifdef ENABLE_IPV6
        {UDP_ADMISSION_MAP6, sizeof(u128), sizeof(udp_admission_t)},
#endif
#endif
        {PEER_PIN(allow, 0), sizeof(allow_key4_t), sizeof(allow_value_t)},
        {PEER_PIN(allow_ip, 0), sizeof(u32), sizeof(shield_value_t)},
#ifdef ENABLE_IPV6
        {PEER_PIN(allow, 1), sizeof(allow_key6_t), sizeof(allow_value_t)},
        {PEER_PIN(allow_ip, 1), sizeof(u128), sizeof(shield_value_t)},
#endif
    };
    for (size_t i = 0; i < sizeof(caches) / sizeof(*caches); i++)
    {
        struct bpf_map *map = bpf_object__find_map_by_name(obj, caches[i].name);
        if (!map || bpf_map__type(map) != BPF_MAP_TYPE_LRU_HASH ||
            bpf_map__key_size(map) != caches[i].key || bpf_map__value_size(map) != caches[i].value)
        {
            fprintf(stderr, "Incompatible '%s'. Rebuild the loader and XDP object together.\n", caches[i].name);
            return -1;
        }
    }
    m->capacity[0] = cfg->block_max_entries ?: MAX_BLOCK;
    m->capacity[1] = cfg->block6_max_entries ?: MAX_BLOCK;
    for (int family = 0; family < 2; family++)
    {
#ifndef ENABLE_IPV6
        if (family) { m->block[family] = -1; break; }
#endif
        const char *name = PEER_PIN(block, family);
        u32 key_size = family ? sizeof(u128) : sizeof(u32);
        struct bpf_map *map = bpf_object__find_map_by_name(obj, name);
        if (!map || bpf_map__set_max_entries(map, m->capacity[family])) return -1;
        m->block[family] = prepare_map(prog, name, BPF_MAP_TYPE_LRU_HASH, key_size, sizeof(u64), m->capacity[family]);
        m->guard[family] = prepare_map(prog, PEER_PIN(ban_guard, family),
                                      BPF_MAP_TYPE_HASH, key_size, sizeof(u32), MAX_BAN_GUARDS);
        if (m->block[family] < 0 || m->guard[family] < 0) return -1;
    }
    m->stats = prepare_map(prog, "map_stats", BPF_MAP_TYPE_PERCPU_ARRAY, sizeof(u32), sizeof(stats_t), 1);
    if (m->stats < 0) return -1;
    m->filter_stats = -1;
    m->policy = -1;
    m->svc_ports = -1;
    m->cache_caps = -1;
    m->trusted[0] = -1;
    m->trusted[1] = -1;
#ifdef ENABLE_FILTERS
    m->filters = prepare_map(prog, "map_filters", BPF_MAP_TYPE_ARRAY, sizeof(u32), sizeof(filter_t), 2 * MAX_FILTERS);
    m->policy = prepare_map(prog, "map_policy", BPF_MAP_TYPE_ARRAY, sizeof(u32), sizeof(u32), 1);
    m->filter_stats = prepare_map(prog, "map_filter_stats", BPF_MAP_TYPE_PERCPU_ARRAY, sizeof(u32), sizeof(filter_stats_t), 2 * MAX_FILTERS);
    m->trusted[0] = prepare_map(prog, PEER_PIN(trusted_ip, 0), BPF_MAP_TYPE_LPM_TRIE, sizeof(lpm_trie_key_t), sizeof(u8), MAX_FILTERS);
    if (m->filters < 0 || m->policy < 0 || m->filter_stats < 0 || m->trusted[0] < 0) return -1;
#ifdef ENABLE_OUTBOUND_BYPASS
    m->svc_ports = prepare_map(prog, "map_service_ports", BPF_MAP_TYPE_ARRAY, sizeof(u32), sizeof(service_ports_t), 4);
    if (m->svc_ports < 0) return -1;
#endif
#ifdef ENABLE_ALLOW_CACHE
    m->cache_caps = prepare_map(prog, "map_cache_caps", BPF_MAP_TYPE_ARRAY, sizeof(u32), sizeof(cache_caps_t), 4);
    if (m->cache_caps < 0) return -1;
#else
    if (bpf_object__find_map_by_name(get_bpf_obj(prog), "map_cache_caps")) return -1;
#endif
#ifdef ENABLE_IPV6
    m->trusted[1] = prepare_map(prog, PEER_PIN(trusted_ip, 1), BPF_MAP_TYPE_LPM_TRIE, sizeof(lpm_trie_key6_t), sizeof(u8), MAX_FILTERS);
    if (m->trusted[1] < 0) return -1;
#endif
#else
    if (bpf_object__find_map_by_name(get_bpf_obj(prog), "map_filters")) return -1;
    if (bpf_object__find_map_by_name(get_bpf_obj(prog), "map_filter_stats")) return -1;
    if (bpf_object__find_map_by_name(get_bpf_obj(prog), PEER_PIN(trusted_ip, 0))) return -1;
#endif
    m->ranges = -1;
    m->ranges6 = -1;
#ifdef ENABLE_IP_RANGE_DROP
    m->ranges = prepare_map(prog, PEER_PIN(range_drop, 0), BPF_MAP_TYPE_LPM_TRIE, sizeof(lpm_trie_key_t), sizeof(u64), MAX_IP_RANGES);
    if (m->ranges < 0) return -1;
#ifdef ENABLE_IPV6
    m->ranges6 = prepare_map(prog, PEER_PIN(range_drop, 1), BPF_MAP_TYPE_LPM_TRIE, sizeof(lpm_trie_key6_t), sizeof(u64), MAX_IP_RANGES);
    if (m->ranges6 < 0) return -1;
#endif
#endif
#ifdef ENABLE_ARP_FILTER
    m->my_ip = prepare_map(prog, "map_my_ip", BPF_MAP_TYPE_HASH, sizeof(u32), sizeof(u8), MAX_MY_IPS);
    m->arp = prepare_map(prog, "map_arp_enabled", BPF_MAP_TYPE_ARRAY, sizeof(u32), sizeof(u32), 1);
    if (m->my_ip < 0 || m->arp < 0) return -1;
#endif
#ifdef ENABLE_NDP_FILTER
    m->my_ip6 = prepare_map(prog, "map_my_ip6", BPF_MAP_TYPE_HASH, sizeof(u128), sizeof(u8), MAX_MY_IP6S);
    m->ndp = prepare_map(prog, "map_ndp_enabled", BPF_MAP_TYPE_ARRAY, sizeof(u32), sizeof(u32), 1);
    if (m->my_ip6 < 0 || m->ndp < 0) return -1;
#endif
    m->abuse_cfg = -1;
    m->abuse[0] = -1;
    m->abuse[1] = -1;
#ifdef ENABLE_ABUSE_STRIKES
    m->abuse_cfg = prepare_map(prog, "map_abuse_cfg2", BPF_MAP_TYPE_ARRAY, sizeof(u32), sizeof(abuse_cfg_t), 1);
    m->abuse[0] = prepare_map(prog, "map_abuse", BPF_MAP_TYPE_LRU_HASH, sizeof(u32), sizeof(abuse_state_t), ABUSE_STRIKE_RL_MAX);
    if (m->abuse_cfg < 0 || m->abuse[0] < 0) return -1;
#ifdef ENABLE_IPV6
    m->abuse[1] = prepare_map(prog, "map_abuse6", BPF_MAP_TYPE_LRU_HASH, sizeof(ipv6_track_key_t), sizeof(abuse_state_t), ABUSE_STRIKE_RL_MAX);
    if (m->abuse[1] < 0) return -1;
#endif
#else
    if (bpf_object__find_map_by_name(obj, "map_abuse")) return -1;
#endif
    return 0;
}

#ifdef ENABLE_ABUSE_STRIKES
static int clear_abuse_map(int fd, size_t key_size)
{
    if (fd < 0) return 0;
    unsigned char cur[sizeof(u128)], next[sizeof(u128)];
    if (key_size > sizeof(cur)) return -1;
    if (bpf_map_get_next_key(fd, NULL, cur)) return errno == ENOENT ? 0 : -1;
    for (u32 n = 0; n < (u32)ABUSE_STRIKE_RL_MAX * 2; n++)
    {
        int last = bpf_map_get_next_key(fd, cur, next);
        if (last && errno != ENOENT) return -1;
        abuse_state_t st;
        int rc = bpf_map_lookup_elem(fd, cur, &st);
        if (!rc)
        {
            // Reset scores and cooldowns, retaining only the escalation history.
            abuse_state_t kept = {.ban_hist = st.ban_hist};
            rc = st.ban_hist ? bpf_map_update_elem(fd, cur, &kept, BPF_EXIST)
                             : bpf_map_delete_elem(fd, cur);
        }
        // LRU eviction is harmless. Other failures must prevent threshold publication.
        if (rc && errno != ENOENT) return -1;
        if (last) return 0;
        memcpy(cur, next, key_size);
    }
    return -1;
}

// Reconstruct ban escalation levels into map_abuse* from restored long-lived
// bans so high-tier repeat offenders retain their level across daemon restarts
// without changing the block snapshot binary format.
static void seed_escalated_levels_from_blocks(const policy_maps_t *m, const abuse_cfg_t *acfg)
{
    u32 max_level = ABUSE_ESCALATE_MAX_LEVEL(*acfg);
    u32 shift = ABUSE_ESCALATE_SHIFT(*acfg);
    u64 base_sec = acfg->block_time;
    if (!max_level || !shift || !base_sec) return;

    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_COARSE, &ts) != 0) return;
    u64 now_ns = (u64)ts.tv_sec * 1000000000ULL + (u64)ts.tv_nsec;

    const size_t key_sizes[2] = {sizeof(u32), sizeof(u128)};
    for (int f = 0; f < 2; f++)
    {
        if (m->block[f] < 0 || m->abuse[f] < 0) continue;
        unsigned char cur[sizeof(u128)] = {0}, next[sizeof(u128)] = {0};
        // Before attachment the source is stable and can dwarf the history LRU.
        int has_key = (bpf_map_get_next_key(m->block[f], NULL, cur) == 0);
        for (u32 n = 0; has_key && n < m->capacity[f]; n++)
        {
            u64 expires = 0;
            if (bpf_map_lookup_elem(m->block[f], cur, &expires) == 0 && expires > now_ns)
            {
                u64 rem_sec = (expires - now_ns) / 1000000000ULL;
                if (rem_sec > base_sec)
                {
                    u8 level = 1;
                    while (level < max_level)
                    {
                        u32 shifts = (u32)level * shift;
                        u64 tier_sec = (shifts < 24U) ? (base_sec << shifts) : (u64)XDP_MAX_BLOCK_TIME;
                        if (rem_sec <= tier_sec) break;
                        level++;
                    }
                    u32 new_tick = abuse_time_tick(expires);
                    abuse_state_t st = {.ban_hist = abuse_pack_ban_hist(level, new_tick)};
                    // The history map reads only the leading bytes of the full address.
                    if (bpf_map_update_elem(m->abuse[f], cur, &st, BPF_NOEXIST) && errno == EEXIST)
                    {
                        abuse_state_t existing;
                        if (!bpf_map_lookup_elem(m->abuse[f], cur, &existing))
                        {
                            u8 cur_level = existing.ban_hist & 0xFU;
                            u32 cur_tick = existing.ban_hist >> 4;
                            if (level > cur_level || (level == cur_level && new_tick > cur_tick))
                            {
                                existing.ban_hist = st.ban_hist;
                                bpf_map_update_elem(m->abuse[f], cur, &existing, BPF_EXIST);
                            }
                        }
                    }
                }
            }
            if (bpf_map_get_next_key(m->block[f], cur, next) != 0) break;
            memcpy(cur, next, key_sizes[f]);
        }
    }
}
#endif

enum reload_result { RELOAD_OK, RELOAD_REJECTED, RELOAD_ROLLED_BACK, RELOAD_INCOMPLETE };

// Rollback covers policy maps, not counters or cleared abuse scores.
static enum reload_result apply_policy(policy_maps_t *m, config__t *next, config__t *old)
{
#ifdef ENABLE_FILTERS
    // Validation, auditing and all inactive bank writes must finish before
    // touching the live address and range maps. On reload, audit against the
    // live startup interfaces since interface edits do not take effect until restart.
    filter_update_t update;
    int stage_rc;
    if (old)
    {
        char *saved_ifs[MAX_INTERFACES];
        int saved_cnt = next->interfaces_cnt;
        memcpy(saved_ifs, next->interfaces, sizeof(saved_ifs));
        memcpy(next->interfaces, old->interfaces, sizeof(next->interfaces));
        next->interfaces_cnt = old->interfaces_cnt;
        char *saved_ips[MAX_MY_IPS];
        char *saved_ip6s[MAX_MY_IP6S];
        int saved_ips_cnt = next->my_ips_cnt;
        int saved_ip6s_cnt = next->my_ip6s_cnt;
        int frozen_ips = !should_sync_local_ips(old);
        if (frozen_ips)
        {
            memcpy(saved_ips, next->my_ips, sizeof(saved_ips));
            memcpy(saved_ip6s, next->my_ip6s, sizeof(saved_ip6s));
            memcpy(next->my_ips, old->my_ips, sizeof(next->my_ips));
            memcpy(next->my_ip6s, old->my_ip6s, sizeof(next->my_ip6s));
            next->my_ips_cnt = old->my_ips_cnt;
            next->my_ip6s_cnt = old->my_ip6s_cnt;
        }
        stage_rc = stage_filters_ex(m->filters, m->policy, m->svc_ports, m->cache_caps, next, 1, &update);
        memcpy(next->interfaces, saved_ifs, sizeof(saved_ifs));
        next->interfaces_cnt = saved_cnt;
        if (frozen_ips)
        {
            memcpy(next->my_ips, saved_ips, sizeof(saved_ips));
            memcpy(next->my_ip6s, saved_ip6s, sizeof(saved_ip6s));
            next->my_ips_cnt = saved_ips_cnt;
            next->my_ip6s_cnt = saved_ip6s_cnt;
        }
    }
    else
    {
        stage_rc = stage_filters_ex(m->filters, m->policy, m->svc_ports, m->cache_caps, next, 1, &update);
    }
    if (stage_rc) return RELOAD_REJECTED;
#endif
    int v4_done = 0, v6_done = 0;
#ifdef ENABLE_FILTERS
    int filters_committed = 0;
    trust_update_t trust = {0};
#endif
#ifdef ENABLE_IP_RANGE_DROP
    range_delta_t delta = {0};
#ifdef ENABLE_IPV6
    range6_delta_t delta6 = {0};
#endif
#endif
    int sync_rc = 0;
    int sync_ips = should_sync_local_ips(old);
#ifdef ENABLE_ARP_FILTER
    if (sync_ips)
    {
        sync_rc = sync_local_ips(m->my_ip, m->arp, AF_INET, next->my_ips, next->my_ips_cnt);
        if (sync_rc) goto failed;
        v4_done = 1;
    }
#endif
#ifdef ENABLE_NDP_FILTER
    if (sync_ips)
    {
        sync_rc = sync_local_ips(m->my_ip6, m->ndp, AF_INET6, next->my_ip6s, next->my_ip6s_cnt);
        if (sync_rc) goto failed;
        v6_done = 1;
    }
#endif
#ifdef ENABLE_IP_RANGE_DROP
    sync_rc = update_range_drops(m->ranges, next, &delta);
    if (sync_rc) goto failed;
#ifdef ENABLE_IPV6
    sync_rc = update_range6_drops(m->ranges6, next, &delta6);
    if (sync_rc) goto failed;
#endif
#endif
#ifdef ENABLE_FILTERS
    if (update.changed && m->filter_stats >= 0 && clear_filter_stats_bank(m->filter_stats, update.generation + 1)) goto failed;
    sync_rc = stage_trust(m->trusted, next, update.live, &trust);
    if (sync_rc) goto failed;
    if (old && update.changed && m->pre_commit_rollup)
        m->pre_commit_rollup(m->rollup_ctx);
    if (commit_filters(m->policy, &update)) goto failed;
    filters_committed = update.changed;
#endif
#ifdef ENABLE_ABUSE_STRIKES
    if (m->abuse_cfg >= 0)
    {
        u32 zero = 0;
        abuse_cfg_t acfg = abuse_cfg_for_profile(next->abuse_profile);
        if (old)
        {
            abuse_cfg_t old_acfg = abuse_cfg_for_profile(old->abuse_profile);
            if (acfg.threshold < old_acfg.threshold || acfg.window_sec > old_acfg.window_sec)
            {
                // Flush stale strike tallies only after filter commit succeeds and right
                // before lowering the ban threshold so peers below the old threshold are
                // not immediately banned on reload.
                if (clear_abuse_map(m->abuse[0], sizeof(u32)) ||
                    clear_abuse_map(m->abuse[1], sizeof(ipv6_track_key_t))) goto failed;
            }
        }
        if (bpf_map_update_elem(m->abuse_cfg, &zero, &acfg, BPF_ANY)) goto failed;
    }
#endif
#ifdef ENABLE_IP_RANGE_DROP
    m->ranges_active[0] = delta.active;
    finish_range_drops(m->ranges, &delta, 0);
#ifdef ENABLE_IPV6
    m->ranges_active[1] = delta6.active;
    finish_range6_drops(m->ranges6, &delta6, 0);
#endif
#endif
#ifdef ENABLE_FILTERS
    finish_trust(&trust, 0);
#endif
    return RELOAD_OK;

failed:
    {
        int err = sync_rc == -EUCLEAN;
#ifdef ENABLE_FILTERS
        int restore = !filters_committed || !rollback_filters(m->policy, &update);
        if (!restore) err = 1;
        else if (filters_committed) stats_filter_rollback(update.generation);
        err |= finish_trust(&trust, restore) != 0;
#endif
#ifdef ENABLE_IP_RANGE_DROP
#ifdef ENABLE_IPV6
        err |= finish_range6_drops(m->ranges6, &delta6, 1);
#endif
        err |= finish_range_drops(m->ranges, &delta, 1);
#endif
        if (!old) return RELOAD_REJECTED;
        if (v6_done) err |= sync_local_ips(m->my_ip6, m->ndp, AF_INET6, old->my_ip6s, old->my_ip6s_cnt);
        if (v4_done) err |= sync_local_ips(m->my_ip, m->arp, AF_INET, old->my_ips, old->my_ips_cnt);
        return err ? RELOAD_INCOMPLETE : RELOAD_ROLLED_BACK;
    }
}

static const char *reload_status(enum reload_result result)
{
    switch (result)
    {
        case RELOAD_OK: return "Active";
        case RELOAD_REJECTED: return "Config reload failed; previous policy retained";
        case RELOAD_ROLLED_BACK: return "Config reload failed; policy maps rolled back";
        default: return "Config reload failed; Incomplete policy rollback. Check live maps";
    }
}

static void reload_failed(config__t *cfg, enum reload_result result)
{
    log_msg(cfg, 0, 1, "[ERROR] %s. %s", reload_status(result),
            cfg->update_time ? "Will retry changed files at the next check." :
                               "Automatic reload is disabled. Send SIGHUP to retry.");
}

static int preserve_startup_settings(config__t *live, config__t *candidate)
{
    int stale = 0;
    if (candidate->block_max_entries != live->block_max_entries ||
        candidate->block6_max_entries != live->block6_max_entries)
    {
        log_msg(live, 0, 1, "[WARNING] Changed block map capacity requires a restart.");
        candidate->block_max_entries = live->block_max_entries;
        candidate->block6_max_entries = live->block6_max_entries;
        stale = 1;
    }
    if (candidate->preserve_blocks != live->preserve_blocks)
    {
        log_msg(live, 0, 1, "[WARNING] Changed preserve_blocks requires a restart.");
        candidate->preserve_blocks = live->preserve_blocks;
        stale = 1;
    }
    if (candidate->strict_attach != live->strict_attach)
    {
        log_msg(live, 0, 1, "[WARNING] Changed strict_attach requires a restart.");
        candidate->strict_attach = live->strict_attach;
        stale = 1;
    }
    if (candidate->pin_maps != live->pin_maps)
    {
        log_msg(live, 0, 1, "[WARNING] Changed pin_maps requires a restart. Keeping startup pin settings.");
        candidate->pin_maps = live->pin_maps;
        stale = 1;
    }
    int changed = candidate->interfaces_cnt != live->interfaces_cnt;
    for (int i = 0; !changed && i < live->interfaces_cnt; i++)
        changed = strcmp(live->interfaces[i], candidate->interfaces[i]) != 0;
    if (changed)
    {
        log_msg(live, 0, 1, "[WARNING] Changed interface list requires a restart. Keeping startup interfaces.");
        for (int i = 0; i < MAX_INTERFACES; i++)
        {
            free(candidate->interfaces[i]);
            candidate->interfaces[i] = live->interfaces[i];
            live->interfaces[i] = NULL;
        }
        candidate->interfaces_cnt = live->interfaces_cnt;
        stale = 1;
    }
#ifdef ENABLE_RODATA_MY_IP
    // Keep userspace my_ips/my_ip6s aligned with frozen .rodata.cfg across reloads.
    for (int i = 0; i < MAX_MY_IPS; i++)
    {
        free(candidate->my_ips[i]);
        candidate->my_ips[i] = live->my_ips[i];
        live->my_ips[i] = NULL;
    }
    candidate->my_ips_cnt = live->my_ips_cnt;
    for (int i = 0; i < MAX_MY_IP6S; i++)
    {
        free(candidate->my_ip6s[i]);
        candidate->my_ip6s[i] = live->my_ip6s[i];
        live->my_ip6s[i] = NULL;
    }
    candidate->my_ip6s_cnt = live->my_ip6s_cnt;
#endif
    return stale;
}

#ifdef ENABLE_SOCKOPS
// libxdp chooses XDP vs EXT at attach time. Load only the cgroup programs
// first and give both objects the same named maps, including restored peers.
static struct bpf_object *load_early_hooks(struct bpf_object *obj, const char *path)
{
    struct bpf_object *hooks = bpf_object__open_file(path, NULL);
    if (libbpf_get_error(hooks)) return NULL;
#ifdef ENABLE_RODATA_MY_IP
    // sock_ops must exclude the same local addresses as XDP.
    struct bpf_map *cfg = bpf_object__find_map_by_name(obj, ".rodata.cfg");
    struct bpf_map *dest = bpf_object__find_map_by_name(hooks, ".rodata.cfg");
    size_t size;
    const void *initial = cfg ? bpf_map__initial_value(cfg, &size) : NULL;
    if (!initial || !dest || bpf_map__set_initial_value(dest, initial, size)) goto fail;
#endif
    struct bpf_program *p;
    bpf_object__for_each_program(p, hooks)
    {
        struct bpf_program *main = bpf_object__find_program_by_name(obj, bpf_program__name(p));
        if (!main) goto fail;
        int xdp = !strcmp(bpf_program__name(p), "xdp_prog_main");
        if (bpf_program__set_autoload(p, !xdp && bpf_program__autoload(main)) ||
            (!xdp && bpf_program__set_autoload(main, false))) goto fail;
    }
    struct bpf_map *m;
    bpf_object__for_each_map(m, hooks)
    {
        if (bpf_map__is_internal(m)) continue;
        struct bpf_map *main = bpf_object__find_map_by_name(obj, bpf_map__name(m));
        if (!main) goto fail;
        int fd = bpf_map__fd(main);
        if (fd >= 0 && bpf_map__reuse_fd(m, fd)) goto fail;
    }
    if (bpf_object__load(hooks)) goto fail;
    bpf_object__for_each_map(m, obj)
    {
        if (bpf_map__is_internal(m) || bpf_map__fd(m) >= 0) continue;
        int fd = bpf_object__find_map_fd_by_name(hooks, bpf_map__name(m));
        if (fd < 0 || bpf_map__reuse_fd(m, fd)) goto fail;
    }
    return hooks;
fail:
    bpf_object__close(hooks);
    return NULL;
}
#endif

#if defined(ENABLE_SOCKOPS) || (defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN))
// A failed XDP load can close the main object's map FDs before rollback.
static int enable_hook_gate(int fd, const void *value)
{
    if (fd < 0) return -ENOENT;
    int gate = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    if (gate < 0) return -errno;
    u32 zero = 0;
    if (!bpf_map_update_elem(gate, &zero, value, BPF_ANY)) return gate;
    int err = -errno;
    close(gate);
    return err;
}

static int detach_cgroup_link(struct bpf_link *link, int active_fd, int detached, const char *label)
{
    if (!link) return 0;
    u64 zero = 0;
    int failed = (active_fd >= 0) ? (bpf_map_update_elem(active_fd, &zero, &zero, BPF_ANY) != 0) : 0;
    if (failed) fprintf(stderr, "Cannot disable %s active flag: %s\n", label, strerror(errno));
    if (active_fd >= 0) close(active_fd);
    // A remaining XDP attachment must keep its callback while active.
    if (detached || !failed)
    {
        int err = bpf_link__unpin(link);
        if (err && err != -ENOENT)
        {
            fprintf(stderr, "Cannot unpin %s link: %s\n", label, strerror(-err));
            failed = 1;
        }
    }
    if (bpf_link__destroy(link)) failed = 1;
    return failed;
}
#endif

#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
struct udp_links
{
    struct bpf_link *link[UDP_HOOK_COUNT];
    int gate, cleanup_failed;
};

static int detach_udp(struct udp_links *udp, int detached)
{
    int failed = detach_cgroup_link(udp->link[0], udp->gate, detached, udp_hooks[0].name);
    for (size_t i = 1; i < UDP_HOOK_COUNT; i++)
    {
        if (!detached && failed) bpf_link__destroy(udp->link[i]); // Leave the remaining pins live.
        else failed |= detach_cgroup_link(udp->link[i], -1, detached, udp_hooks[i].name);
    }
    // Preserve an earlier unpin failure for ExecStopPost even after links are destroyed.
    failed |= udp->cleanup_failed;
    *udp = (struct udp_links){.gate = -1, .cleanup_failed = failed};
    return failed;
}

static int has_live_udp_peers(struct xdp_program *prog)
{
#ifdef ENABLE_UDP_SOCKET_ID
    // A retained LRU can contain only expired grants or zeroed tombstones.
    // No hook is attached yet. Bound the walk even if another writer intervenes.
    struct bpf_map *map = bpf_object__find_map_by_name(get_bpf_obj(prog), "map_outbound_udp_peer");
    int fd = map ? bpf_map__fd(map) : -1;
    u64 now = get_boot_nano_time();
    if (fd < 0 || !now) return 0;
    outbound_udp_key_t key, next;
    const outbound_udp_key_t *prev = NULL;
    u32 left = bpf_map__max_entries(map);
    while (left-- && !bpf_map_get_next_key(fd, prev, &next))
    {
        outbound_udp_val_t val;
        if (next.cookie && !bpf_map_lookup_elem(fd, &next, &val) && val.expiry >= now) return 1;
        key = next;
        prev = &key;
    }
#else
    (void)prog; // Compatibility mode never restores UDP grants.
#endif
    return 0;
}

static int arm_udp_gate(config__t *cfg, struct xdp_program *prog, struct udp_links *udp)
{
    const char *step = "map_udp_egress_active";
    u32 active = 1;
#ifdef ENABLE_UDP_SOCKET_ID
    // Round up so a grant expired before hook activation cannot be revived.
    struct timespec ts;
    active = clock_gettime(CLOCK_MONOTONIC_COARSE, &ts) ? UINT32_MAX : (u32)ts.tv_sec + 1;
#endif
    int gate = enable_hook_gate(get_map_fd(prog, step), &active);
    if (gate >= 0)
    {
        udp->gate = gate;
        log_msg(cfg, 1, 0, "Attached and pinned %d UDP hook(s) to /sys/fs/cgroup.", UDP_HOOK_COUNT);
        return 0;
    }
    log_msg(cfg, 0, 1, "[WARNING] Cannot enable %s (%s); UDP peer bypass disabled.", step, strerror(-gate));
    return detach_udp(udp, 1);
}

static int attach_udp(config__t *cfg, struct xdp_program *prog, struct bpf_object *hooks, u32 id,
                      struct udp_links *udp, int arm_now)
{
    int fd = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int err = fd < 0 ? -errno : 0;
    const char *step = "cgroup";
    if (!err) (void)mkdir(XDP_MAP_PIN_DIR, 0755);
    for (size_t i = 0; !err && i < UDP_HOOK_COUNT; i++)
    {
        char path[PATH_MAX];
        step = udp_hooks[i].name;
        if (format_udp_pin(path, id, i)) { err = -EINVAL; break; }
        struct bpf_program *p = bpf_object__find_program_by_name(hooks, step);
        struct bpf_link *link = bpf_program__attach_cgroup(p, fd);
        err = libbpf_get_error(link);
        if (err) break;
        err = bpf_link__pin(link, path);
        if (err) bpf_link__destroy(link);
        else udp->link[i] = link;
    }
    if (fd >= 0) close(fd);
    if (!err)
        return arm_now ? arm_udp_gate(cfg, prog, udp) : 0;
    log_msg(cfg, 0, 1, "[WARNING] Cannot enable %s (%s); UDP peer bypass disabled.", step, strerror(-err));
    return detach_udp(udp, 1);
}
#endif

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
static void close_filter_log(struct ring_buffer *rb)
{
    if (!rb) return;
    // After detach the 256 KiB ring fits in this budget. Bound consumption
    // in case a failed detach leaves a producer running.
    ring_buffer__consume_n(rb, 32 * RB_POLL_BATCH);
    ring_buffer__free(rb);
    log_flush();
}
#endif

// Loader build settings are distinct from the runtime cgroup attachment.
static const char build_features[] =
#ifndef ENABLE_FILTERS
    "rules=off"
#elif defined(USE_BPF_FOR)
    "rules=bpf_for"
#elif defined(USE_NEW_LOOP)
    "rules=bpf_loop"
#else
    "rules=bounded"
#endif
#ifdef ENABLE_PERCPU_LRU
    " rates=per-cpu"
#else
    " rates=shared"
#endif
#ifdef ENABLE_IPV6
    " ipv6=on"
#else
    " ipv6=off"
#endif
#ifdef ENABLE_ALLOW_CACHE
    " cache=on"
#else
    " cache=off"
#endif
#ifdef ENABLE_OUTBOUND_BYPASS
    " outbound=on"
#ifdef ENABLE_UDP_SOCKET_ID
    " udp_identity=socket"
#endif
#else
    " outbound=off"
#endif
    ;

static void notify_active_status(int ready, enum reload_result result, int my_ips_stale, int startup_stale,
                                 int sockops_degraded, int udp_tx_degraded)
{
    char buf[256];
    const char *restart = (my_ips_stale && startup_stale) ? "restart required for my_ips/my_ip6s and startup settings"
                        : my_ips_stale ? "restart required for my_ips/my_ip6s"
                        : startup_stale ? "restart required for startup settings"
                        : NULL;
    const char *parts[3];
    int nparts = 0;
    if (sockops_degraded) parts[nparts++] = "sock_ops disabled";
    if (udp_tx_degraded) parts[nparts++] = "udp_egress disabled";
    if (restart) parts[nparts++] = restart;

    char details[192] = {0};
    size_t pos = 0;
    for (int i = 0; i < nparts && pos + 1 < sizeof(details); i++)
    {
        int w = snprintf(details + pos, sizeof(details) - pos, "%s%s", i ? "; " : "", parts[i]);
        if (w < 0) break;
        pos += ((size_t)w < sizeof(details) - pos) ? (size_t)w : (sizeof(details) - pos - 1);
    }

    const char *status = reload_status(result);
    snprintf(buf, sizeof(buf), "STATUS=%s%s%s%s%s", status,
             nparts ? " (" : "", details, nparts ? ")" : "", ready ? "\nREADY=1" : "");
    notify_service(buf);
}

typedef struct
{
    config__t *cfg;
    int state_dir;
    int map_stats;
    int filter_stats;
    int policy;
    int cpus;
    u64 active_bans;
    u64 ban_cap_total;
    u64 *last_rollup_ms;
} reload_rollup_ctx_t;

static void flush_rollup_before_commit(void *arg)
{
    reload_rollup_ctx_t *rc = (reload_rollup_ctx_t *)arg;
    if (!rc || rc->state_dir < 0 || rc->cfg->stats_rollup_interval <= 0) return;
    if (stats_rollup_flush(rc->state_dir, rc->map_stats, rc->filter_stats, rc->policy, rc->cpus,
                           rc->active_bans, rc->ban_cap_total, 1) == 0)
        *rc->last_rollup_ms = get_monotonic_ms();
    else
        log_msg(rc->cfg, 0, 1, "[WARNING] Failed to flush stats rollup before reload. A policy switch may lose per-rule deltas.");
}

#if defined(ENABLE_SOCKOPS) || (defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN))
static int probe_cgroup_prog_support(config__t *cfg, int audit_mode, int *notices,
                                     enum bpf_prog_type prog_type, const char *label, const char *desc)
{
    struct statfs cg_fs;
    int cg2 = (statfs("/sys/fs/cgroup", &cg_fs) == 0 && (unsigned long)cg_fs.f_type == CGROUP2_SUPER_MAGIC);
    int probed = 1;
    if (cg2 && (!audit_mode || geteuid() == 0))
    {
        probed = libbpf_probe_bpf_prog_type(prog_type, NULL);
    }
    if (cg2 && probed > 0)
    {
        return 1;
    }

    const char *reason = !cg2 ? "/sys/fs/cgroup is not cgroup2fs"
                              : "kernel does not support required cgroup BPF program type";
    if (audit_mode)
    {
        fprintf(stderr, "[INFO] [audit] %s; %s (%s) will run degraded.\n", reason, label, desc);
        if (notices) (*notices)++;
    }
    else
    {
        log_msg(cfg, 0, 1, "[WARNING] %s; skipping %s load (%s disabled).", reason, label, desc);
    }
    return 0;
}
#endif

int main(int argc, char *argv[])
{
    int ret;

    // systemd may send a reload while maps are still being prepared.
    struct sigaction sa = {.sa_handler = hdl_sighup, .sa_flags = SA_RESTART};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGHUP, &sa, NULL)) { perror("sigaction SIGHUP"); return EXIT_FAILURE; }
    sa.sa_handler = hdl_signal;
    sa.sa_flags = 0;
    if (sigaction(SIGINT, &sa, NULL) || sigaction(SIGTERM, &sa, NULL))
    {
        perror("sigaction shutdown");
        return EXIT_FAILURE;
    }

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

    // Recovery must also work when the config has been modified or removed.
    for (int i = 1; i < argc; i++)
    {
        if (!strcmp(argv[i], "--cleanup-service"))
        {
            if (argc != 2)
            {
                fprintf(stderr, "Error: --cleanup-service does not accept additional options.\n");
                return EXIT_FAILURE;
            }
            return cleanup_service();
        }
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

    if (cli.audit && (cli.list || cli.migrate_blocks))
        cli_invalid("--audit cannot be combined with --list or --migrate-blocks");
    if (cli.migrate_blocks && (cli.interface || cli.list))
        cli_invalid("--migrate-blocks cannot be combined with -i or -l");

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

    // Hold the writer lock from the initial snapshot through pinning.
    int read_only = cli.list || cli.audit;
    int lock = read_only ? -1 : lock_policy();
    if (!read_only && lock < 0) return EXIT_FAILURE;

    struct stat last_config, after;
    if (stat(cli.cfg_file, &last_config) ||
        load_cfg(&cfg, cli.cfg_file, 1, &cfg_overrides) ||
        stat(cli.cfg_file, &after) || !same_config_file(&last_config, &after))
    {
        fprintf(stderr, "[ERROR] Cannot read a stable configuration from %s.\n", cli.cfg_file);
        free_cfg(&cfg);

        return EXIT_FAILURE;
    }

    if (cli.migrate_blocks)
    {
        int result = migrate_blocks(cli.cfg_file, cfg.interfaces, cfg.interfaces_cnt, cfg.preserve_blocks);
        free_cfg(&cfg);
        close(lock);
        return result ? EXIT_FAILURE : EXIT_SUCCESS;
    }

    // Check for list option.
    if (cli.list)
    {
        print_cfg(&cfg);
        free_cfg(&cfg);

        return EXIT_SUCCESS;
    }

    if (cli.audit)
    {
        fprintf(stderr, "[INFO] [audit] Loader build: %s mem_tier=%d possible_cpus=%d\n",
                build_features, XDPFW_MEM_TIER, libbpf_num_possible_cpus());
        int warnings = audit_config(&cfg);
        int notices = 0;
        if (cfg.interfaces_cnt == 0)
        {
            fprintf(stderr, "[WARNING] [audit] No interface specified in config or CLI override.\n");
            warnings++;
        }
        for (int i = 0; i < cfg.interfaces_cnt; i++)
        {
            const char *name = cfg.interfaces[i];
            if (!name || !*name || strlen(name) >= IFNAMSIZ)
            {
                fprintf(stderr, "[WARNING] [audit] Empty or overlong interface name at position %d.\n", i + 1);
                warnings++;
            }
            else if (if_nametoindex(name) == 0)
            {
                fprintf(stderr, "[WARNING] [audit] Configured interface '%s' does not exist on this host.\n", name);
                warnings++;
            }
        }
#ifdef ENABLE_SOCKOPS
        probe_cgroup_prog_support(&cfg, 1, &notices, BPF_PROG_TYPE_SOCK_OPS, "sock_ops",
                                  "HALF_SYN refund, empty-close scoring, outbound TCP tracking");
#endif
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
        probe_cgroup_prog_support(&cfg, 1, &notices, BPF_PROG_TYPE_CGROUP_SKB, "udp_egress",
                                  "UDP peer bypass");
#ifdef ENABLE_UDP_SOCKET_ID
        probe_cgroup_prog_support(&cfg, 1, &notices, BPF_PROG_TYPE_CGROUP_SOCK, "udp_create",
                                  "UDP socket identity");
#endif
#endif
        if (access(XDP_OBJ_PATH, R_OK) != 0)
        {
            fprintf(stderr, "[INFO] [audit] XDP object '%s' is not readable yet (run 'make install' before starting xdpfw).\n",
                    XDP_OBJ_PATH);
            notices++;
        }
        if (warnings == 0)
        {
            if (notices > 0)
                printf("Audit passed with %d host prerequisite notice(s) (see [INFO] above).\n", notices);
            else
                printf("Audit passed: no issues found.\n");
        }
        free_cfg(&cfg);
        return warnings ? EXIT_FAILURE : EXIT_SUCCESS;
    }

    // Hold the separate pin-directory lock for the lifetime of this loader.
    int owner = cfg.pin_maps ? claim_pins() : -1;
    if (cfg.pin_maps && owner < 0)
    {
        fprintf(stderr, "[ERROR] Cannot claim the shared pin directory. Check for another running xdpfw with pin_maps enabled.\n");
        free_cfg(&cfg);
        return EXIT_FAILURE;
    }

    // Sync cached log sink after config load.
    log_sync_sink(cfg.log_file);
    audit_set_logger(daemon_audit_logger);

    // Print tool info.
    if (cfg.verbose > 0)
    {
        print_tool_info();
    }

    int interface_rc = check_startup_interfaces(&cfg);
    if (interface_rc)
    {
        log_close();
        free_cfg(&cfg);
        return interface_rc;
    }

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

    int address_rc = prepare_local_ips(&cfg, NULL);
    if (address_rc)
    {
        log_close();
        free_cfg(&cfg);
        return address_rc == EX_TEMPFAIL ? EX_TEMPFAIL : EXIT_FAILURE;
    }

    // Load BPF object.
    struct xdp_program *prog = load_bpf_obj(XDP_OBJ_PATH);

    if (prog == NULL)
    {
        log_msg(&cfg, 0, 1, "[ERROR] Failed to load eBPF object file. Object path => %s.", XDP_OBJ_PATH);
        log_close();
        free_cfg(&cfg);

        return EXIT_FAILURE;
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

#ifdef ENABLE_SOCKOPS
    int sockops_cg2_ok = 0;
    {
        struct bpf_program *sockops_prog = bpf_object__find_program_by_name(get_bpf_obj(prog), "xdpfw_sockops");
        if (sockops_prog)
        {
            if (probe_cgroup_prog_support(&cfg, 0, NULL, BPF_PROG_TYPE_SOCK_OPS, "sock_ops",
                                          "half-SYN, empty-conn, and outbound TCP tracking"))
            {
                sockops_cg2_ok = 1;
            }
            else
            {
                bpf_program__set_autoload(sockops_prog, false);
            }
        }
    }
#endif
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    int udp_tx_cg2_ok = probe_cgroup_prog_support(&cfg, 0, NULL, BPF_PROG_TYPE_CGROUP_SKB,
                                                  "udp_egress", "UDP peer bypass");
#ifdef ENABLE_UDP_SOCKET_ID
    udp_tx_cg2_ok &= probe_cgroup_prog_support(&cfg, 0, NULL, BPF_PROG_TYPE_CGROUP_SOCK,
                                              "udp_create", "UDP socket identity");
#endif
    if (!udp_tx_cg2_ok)
        for (size_t i = 0; i < UDP_HOOK_COUNT; i++)
        {
            struct bpf_program *p = bpf_object__find_program_by_name(get_bpf_obj(prog), udp_hooks[i].name);
            if (p) bpf_program__set_autoload(p, false);
        }
#endif

    policy_maps_t maps = {0};
    if (prepare_policy(prog, &maps, &cfg) || apply_policy(&maps, &cfg, NULL))
    {
        log_msg(&cfg, 0, 1, "[ERROR] Initial policy failed. No interface was attached.");
        xdp_program__close(prog);
        log_close();
        free_cfg(&cfg);
        return EXIT_FAILURE;
    }

    int peers_stored = restore_service_peers(prog);
    int state_dir;
    u32 restored[2];
    u32 restored_ranges[2] = {0};
    const int range_maps[2] = {maps.ranges, maps.ranges6};
    u64 instance = 0;
    if (open_block_state(cli.cfg_file, cfg.interfaces, cfg.interfaces_cnt,
                         cfg.preserve_blocks || cfg.stats_rollup_interval > 0, &state_dir, &instance) ||
        restore_blocks(state_dir, cfg.preserve_blocks, maps.block, maps.capacity, restored) ||
        restore_ranges(state_dir, cfg.preserve_blocks, range_maps, restored_ranges))
    {
        log_msg(&cfg, 0, 1, "[ERROR] Cannot open or restore block state. No interface was attached.");
        xdp_program__close(prog);
        log_close();
        free_cfg(&cfg);
        return EXIT_FAILURE;
    }

#ifdef ENABLE_IP_RANGE_DROP
    range_store_t ranges;
    if (init_range_store(&ranges, state_dir, cfg.preserve_blocks, range_maps))
    {
        log_msg(&cfg, 0, 1, "[ERROR] Cannot initialize temporary range state.");
        if (state_dir >= 0) close(state_dir);
        xdp_program__close(prog);
        log_close();
        free_cfg(&cfg);
        return EXIT_FAILURE;
    }
    u64 range_retry_ms = 0;
#endif
    const u64 restored_total = (u64)restored[0] + restored[1];
    if (restored_total)
    {
#ifdef ENABLE_ABUSE_STRIKES
        abuse_cfg_t acfg = abuse_cfg_for_profile(cfg.abuse_profile);
        seed_escalated_levels_from_blocks(&maps, &acfg);
#endif
        log_msg(&cfg, 1, 0, "Restored %u IPv4 and %u IPv6 block(s) from snapshot.", restored[0], restored[1]);
    }
    if ((u64)restored_ranges[0] + restored_ranges[1])
    {
        log_msg(&cfg, 1, 0, "Restored %u IPv4 and %u IPv6 temporary range drop(s) from snapshot.",
                restored_ranges[0], restored_ranges[1]);
    }

    int if_idx[MAX_INTERFACES] = {0};
    struct bpf_object *obj = get_bpf_obj(prog);
    int init_err = 0;
#ifdef ENABLE_SOCKOPS
    int need_hooks = sockops_cg2_ok;
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    need_hooks |= udp_tx_cg2_ok;
#endif
    struct bpf_object *hooks = need_hooks ? load_early_hooks(obj, XDP_OBJ_PATH) : NULL;
    // Record the shared maps before pinning any link. Interface targets follow.
    if (need_hooks && (!hooks || record_service(obj, maps.stats, if_idx)))
    {
        log_msg(&cfg, 0, 1, "[ERROR] Cannot prepare cgroup hooks before XDP attachment.");
        init_err = -1;
    }
    struct bpf_link *sockops_link = NULL;
    int sockops_active_fd = -1;
    if (!init_err && sockops_cg2_ok)
    {
        struct bpf_program *sockops_prog = bpf_object__find_program_by_name(hooks, "xdpfw_sockops");
        if (sockops_prog)
        {
            int cg_fd = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (cg_fd < 0)
            {
                log_msg(&cfg, 0, 1, "[WARNING] Cannot open /sys/fs/cgroup (%s); sock_ops features disabled.", strerror(errno));
            }
            else
            {
                struct bpf_link *link = bpf_program__attach_cgroup(sockops_prog, cg_fd);
                int attach_err = libbpf_get_error(link);
                close(cg_fd);
                if (attach_err)
                {
                    log_msg(&cfg, 0, 1, "[WARNING] Cannot attach sock_ops to /sys/fs/cgroup (%s); sock_ops features disabled.", strerror(-attach_err));
                }
                else
                {
                    // Pin the cgroup link independently of cfg.pin_maps so sock_ops stays alive
                    // across OOM/SIGKILL until XDP is detached. A pin failure leaves scoring off.
                    (void)mkdir(XDP_MAP_PIN_DIR, 0755);
                    char link_path[PATH_MAX];
                    if (format_sockops_pin(link_path, map_id(maps.stats)))
                    {
                        log_msg(&cfg, 0, 1, "[WARNING] Cannot determine sock_ops pin path; sock_ops features disabled.");
                        bpf_link__destroy(link);
                    }
                    else
                    {
                        int pin_err = bpf_link__pin(link, link_path);
                        if (pin_err)
                        {
                            log_msg(&cfg, 0, 1, "[WARNING] Cannot pin %s (%s); sock_ops features disabled.",
                                    link_path, strerror(-pin_err));
                            bpf_link__destroy(link);
                        }
                        else
                        {
                            u64 ns = 0;
                            socklen_t len = sizeof(ns);
                            int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                            if (fd >= 0)
                            {
                                if (getsockopt(fd, SOL_SOCKET, SO_NETNS_COOKIE, &ns, &len)) ns = 0;
                                close(fd);
                            }
                            int active_fd = ns ? enable_hook_gate(get_map_fd(prog, "map_sockops_active"), &ns) : -EINVAL;
                            if (active_fd < 0)
                            {
                                log_msg(&cfg, 0, 1, "[WARNING] Cannot enable map_sockops_active; sock_ops features disabled.");
                                bpf_link__unpin(link);
                                bpf_link__destroy(link);
                            }
                            else
                            {
                                sockops_link = link;
                                sockops_active_fd = active_fd;
                                log_msg(&cfg, 1, 0, "Attached and pinned sock_ops to /sys/fs/cgroup.");
                            }
                        }
                    }
                }
            }
        }
    }
#endif

#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    struct udp_links udp = {.gate = -1};
    // On cold start (no restored UDP peers), defer arming the UDP gate until after
    // XDP attaches so in-flight replies cannot poison map_udp_passive before XDP runs.
    int udp_arm_after_xdp = 0;
    if (!init_err && udp_tx_cg2_ok)
    {
        udp_arm_after_xdp = !has_live_udp_peers(prog);
        init_err = attach_udp(&cfg, prog, hooks, map_id(maps.stats), &udp, !udp_arm_after_xdp);
    }
#endif

#ifdef ENABLE_SOCKOPS
    bpf_object__close(hooks);
#endif
    int attach_rc = init_err ? -1 : attach_interfaces(&cfg, prog, maps.stats, if_idx, cli.skb, cli.offload);
    if (attach_rc)
    {
        int detached = attach_rc != ATTACH_ROLLBACK_FAILED;
        int failed = !detached;
#ifdef ENABLE_SOCKOPS
        failed |= detach_cgroup_link(sockops_link, sockops_active_fd, detached, "sock_ops");
#endif
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
        failed |= detach_udp(&udp, detached);
#endif
        if (!failed) clear_service();
        if (state_dir >= 0) close(state_dir);
        xdp_program__close(prog);
        log_close();
        free_cfg(&cfg);
        return attach_rc == EX_TEMPFAIL ? EX_TEMPFAIL : EXIT_FAILURE;
    }
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    if (udp_arm_after_xdp && udp.link[0])
        init_err = arm_udp_gate(&cfg, prog, &udp);
#endif
    init_err |= record_service(obj, maps.stats, if_idx);

    // Retrieve BPF maps.
    int map_stats = maps.stats;
#ifdef ENABLE_IP_RANGE_DROP
    int map_allow_ip[2] = {
        get_map_fd(prog, PEER_PIN(allow_ip, 0)),
#ifdef ENABLE_IPV6
        get_map_fd(prog, PEER_PIN(allow_ip, 1)),
#else
        -1,
#endif
    };
    void *sample_ips[2] = {0};
    for (int i = 0; i < 2; i++) maps.ranges_active[i] += restored_ranges[i];
#endif

#ifdef ENABLE_FILTERS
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
        if (!rb) log_msg(&cfg, 0, 1, "[WARNING] Cannot initialize filter logging: %s.", strerror(errno));
    }
#endif
#endif

    log_msg(&cfg, 3, 0, "map_stats FD => %d.", map_stats);

    // Pin CLI maps before publishing PIN_OWNER_PATH so checkpointing never sees an owner without pins.
    const int pin_maps = cfg.pin_maps;
    int pinned = 0;
    if (!init_err && pin_maps && cont)
    {
        log_msg(&cfg, 2, 0, "Pinning BPF maps...");
        if (pin_maps_for_cli(&cfg, obj) != 0) init_err = -1;
        else pinned = 1;
    }
    if (!init_err && cont &&
        ((owner >= 0 && publish_block_owner(owner, instance, cfg.preserve_blocks, maps.stats, maps.block)) ||
         (cfg.preserve_blocks ? (save_ranges(state_dir, cfg.preserve_blocks, range_maps) ||
                                 save_blocks(state_dir, cfg.preserve_blocks, maps.block))
                              : discard_blocks(state_dir))))
    {
        init_err = -1;
    }
    if (init_err)
    {
        log_msg(&cfg, 0, 1, "[ERROR] Cannot finalize service ownership, map pins or block state. Detaching.");
        int detached = !detach_attached_interfaces(&cfg, prog, if_idx, cli.skb, cli.offload);
#ifdef ENABLE_SOCKOPS
        int sockops_failed = detach_cgroup_link(sockops_link, sockops_active_fd, detached, "sock_ops");
#else
        int sockops_failed = 0;
#endif
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
        int udp_tx_failed = detach_udp(&udp, detached);
#else
        int udp_tx_failed = 0;
#endif
        int cleanup_failed = !detached || sockops_failed || udp_tx_failed;
        if (detached || !service_cleanup_pending())
        {
            if (owner >= 0 && ftruncate(owner, 0))
            {
                perror("Cannot clear block snapshot owner");
                cleanup_failed = 1;
            }
            if (pinned && unpin_maps(obj)) cleanup_failed = 1;
        }
#ifdef ENABLE_IP_RANGE_DROP
        close_range_store(&ranges, !cleanup_failed);
#endif
        if (!cleanup_failed) clear_service();
        if (state_dir >= 0) close(state_dir);
        if (owner >= 0) close(owner);
        close(lock);
#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
        close_filter_log(rb);
#endif
        xdp_program__close(prog);
        log_close();
        free_cfg(&cfg);
        return EXIT_FAILURE;
    }

    close(lock);
#ifdef ENABLE_SOCKOPS
    const int sockops_degraded = (sockops_link == NULL);
#ifdef ENABLE_OUTBOUND_BYPASS
    if (sockops_degraded)
        log_msg(&cfg, 0, 1, "[WARNING] No sock_ops: established outbound TCP replies follow inbound policy.");
#endif
    const char *sockops_status = sockops_degraded ? "unavailable" : "active";
#else
    const int sockops_degraded = 0;
    const char *sockops_status = "not-built";
#endif
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    const int udp_tx_degraded = (udp.link[0] == NULL);
    const char *udp_tx_status = udp_tx_degraded ? "unavailable" : "active";
#else
    const int udp_tx_degraded = 0;
    const char *udp_tx_status = "not-built";
#endif
    if (cont && !peers_stored) store_service_peers(obj);
    if (cont) notify_active_status(1, RELOAD_OK, 0, 0, sockops_degraded, udp_tx_degraded);
    trim_userspace_heap();

    // Receive CPU count for stats map parsing.
    int cpus = libbpf_num_possible_cpus();

    log_msg(&cfg, 1, 0, "Loader build: %s mem_tier=%d possible_cpus=%d | Startup: sock_ops=%s udp_egress=%s",
            build_features, XDPFW_MEM_TIER, cpus, sockops_status, udp_tx_status);

    u64 start_ms = get_monotonic_ms();
    int has_end_time = (cli.time > 0);
    u64 end_time_ms = has_end_time ? (start_ms + (u64)cli.time * 1000ULL) : 0;

    // Create last updated variables.
    u64 last_update_check_ms = start_ms;
    int my_ips_stale = 0;
    int startup_stale = 0;
    enum reload_result last_reload = RELOAD_OK;
    struct stat conf_stat;

    // Check if we're doing stats.
    if (!cfg.no_stats)
    {
        doing_stats = 1;
    }

    int has_stats_tick = 0;
    u64 last_stats_ms = 0;

    // Reclaim expired bans even without CLI pins or an external GC timer.
    // Bound work per tick and yield to CLI writers. Rest between full walks.
    block_gc_t gc[2] = {0};
    u64 last_active[2] = {restored[0], restored[1]};
    u64 ban_cap_total = (u64)maps.capacity[0] + (maps.block[1] >= 0 ? (u64)maps.capacity[1] : 0ULL);
    u64 last_checkpoint_ms = start_ms, checkpoint_retry_ms = 0;
    u64 last_rollup_ms = start_ms, rollup_retry_ms = 0;
    if (state_dir >= 0 && cfg.stats_rollup_interval > 0)
        stats_rollup_init(map_stats, maps.filter_stats, maps.policy, cpus);
#ifdef ENABLE_IP_RANGE_DROP
    stats_rollup_set_ranges_active(maps.ranges_active[0] + maps.ranges_active[1]);
#endif
    int pressure[2] = {0};
    u64 collect_at[2] = {0};
    for (int family = 0; family < 2; family++)
    {
        if (maps.block[family] < 0) continue;
        pressure[family] = block_gc_pressure(restored[family], maps.capacity[family], 0);
        collect_at[family] = start_ms + block_gc_initial_delay(pressure[family]);
    }
    while (cont)
    {
        u64 now_ms = get_monotonic_ms();
#ifdef ENABLE_IP_RANGE_DROP
        // A CLI can die after rename or between two LPM updates. Do not wait
        // for the next full GC or periodic checkpoint to repair the projection.
        if (now_ms >= range_retry_ms)
        {
            range_retry_ms = now_ms + 1000;
            if (!faccessat(ranges.dir, ranges.pending, F_OK, 0))
            {
                int writer = try_lock_policy();
                if (writer >= 0)
                {
                    u32 post_active[2] = {maps.ranges_active[0], maps.ranges_active[1]};
                    if (recover_ranges(&ranges, post_active))
                        log_msg(&cfg, 0, 1, "[WARNING] Temporary range recovery incomplete.");
                    else
                    {
                        maps.ranges_active[0] = post_active[0];
                        maps.ranges_active[1] = post_active[1];
                        stats_rollup_set_ranges_active(maps.ranges_active[0] + maps.ranges_active[1]);
                    }
                    close(writer);
                }
            }
        }
#endif
        for (int family = 0; family < 2; family++)
        {
            if (maps.block[family] < 0 || now_ms < collect_at[family]) continue;
            collect_at[family] = now_ms + (pressure[family] ? BLOCK_GC_BUSY_BATCH_MS : BLOCK_GC_BATCH_MS);
            int gc_lock = try_lock_policy();
            if (gc_lock < 0) continue;
            u64 gc_now = get_boot_nano_time();
#ifdef ENABLE_IP_RANGE_DROP
            int rfd = family ? maps.ranges6 : maps.ranges;
            subnet_ban_cfg_t sb_cfg = effective_subnet_ban_cfg(&cfg);
            if (!gc[family].cursor && rfd >= 0 && (family ? sb_cfg.threshold6 : sb_cfg.threshold) > 0)
            {
                gc[family].capacity = maps.capacity[family];
                sample_ips[family] = calloc(gc[family].capacity, family ? sizeof(u128) : sizeof(u32));
                if (!sample_ips[family])
                    log_msg(&cfg, 0, 1, "[WARNING] Failed to allocate IPv%d GC subnet-escalation sample buffer (%u entries); skipping escalation this round.",
                            family ? 6 : 4, gc[family].capacity);
            }
            int more = collect_block_batch_sample(maps.block[family], maps.guard[family], family,
                                                  gc_now, &gc[family], sample_ips[family]);
            subnet_ban_event_t sb_events[16];
            int sb_nevents = 0;
            subnet_ban_stats_t sb_stats = {0};
            if (more == 0 && gc_now && !recover_ranges(&ranges, NULL))
            {
                range_gc_t rgc = {0};
                if (rfd >= 0 && sweep_range_drops(rfd, family, gc_now, &rgc) == 0)
                    maps.ranges_active[family] = rgc.active;
                if (sample_ips[family] && gc[family].active <= gc[family].capacity)
                {
                    int n = apply_auto_subnet_bans(family, &ranges, maps.trusted[family], map_allow_ip[family],
                                                   maps.block[family], maps.guard[family], maps.policy,
                                                   &cfg, sample_ips[family], (u32)gc[family].active, gc_now,
                                                   sb_events, (int)(sizeof(sb_events) / sizeof(*sb_events)),
                                                   &sb_stats);
                    if (n > 0) sb_nevents = n;
                    if (sb_stats.installed) maps.ranges_active[family] = sb_stats.visible;
                    if (sb_stats.released > 0)
                        gc[family].active = gc[family].active > sb_stats.released
                                                ? gc[family].active - sb_stats.released : 0;
                    if (sb_stats.released && cfg.preserve_blocks == 2 &&
                        save_blocks(state_dir, cfg.preserve_blocks, maps.block))
                        log_msg(&cfg, 0, 1, "[WARNING] Cannot checkpoint subnet escalation.");
                }
                stats_rollup_set_ranges_active(maps.ranges_active[0] + maps.ranges_active[1]);
            }
            if (more <= 0)
            {
                free(sample_ips[family]);
                sample_ips[family] = NULL;
            }
#else
            int more = collect_block_batch(maps.block[family], maps.guard[family], family,
                                           gc_now, &gc[family]);
#endif
            close(gc_lock);
#ifdef ENABLE_IP_RANGE_DROP
            int full = sb_stats.error == -ENOSPC || sb_stats.error == -E2BIG;
            int failed = (sb_stats.error && !full) || sb_stats.guard_errors || sb_stats.release_errors;
            if (sb_stats.installed || full || failed)
                stats_rollup_add_subnet_bans(sb_stats.installed, full, failed);
            if (full || failed)
                log_msg(&cfg, 0, 1, "[WARNING] IPv%d subnet escalation incomplete: installed=%u skipped=%u vetoed=%u "
                        "full=%d install_errno=%d unattempted=%u guard_errors=%u release_errors=%u.",
                        family ? 6 : 4, sb_stats.installed, sb_stats.skipped, sb_stats.vetoed, full,
                        -sb_stats.error, sb_stats.unattempted, sb_stats.guard_errors, sb_stats.release_errors);
            for (int i = 0; i < sb_nevents; i++)
            {
                char cidr[INET6_ADDRSTRLEN + 5];
                if (format_lpm_cidr(&sb_events[i].key, sb_events[i].v6, cidr, sizeof(cidr)) == 0)
                {
                    if (!sb_events[i].v6)
                    {
                        double density = (double)sb_events[i].active * 100.0 / 256.0;
                        log_msg(&cfg, 0, 0, "[SUBNET_BAN] %s (active=%u, density=%.1f%%, released=%u) -> %us",
                                cidr, sb_events[i].active, density, sb_events[i].released, sb_events[i].block_time);
                    }
                    else
                    {
                        log_msg(&cfg, 0, 0, "[SUBNET_BAN] %s (active=%u, released=%u) -> %us",
                                cidr, sb_events[i].active, sb_events[i].released, sb_events[i].block_time);
                    }
                }
            }
            if (sb_stats.installed > (u32)sb_nevents)
            {
                log_msg(&cfg, 0, 0, "[SUBNET_BAN] +%u additional %s subnet(s) escalated in this GC round.",
                        sb_stats.installed - (u32)sb_nevents, family ? "/64" : "/24");
            }
#endif
            if (more <= 0)
            {
                if (more < 0) log_msg(&cfg, 0, 1, "[WARNING] Block GC failed for IPv%d.", family ? 6 : 4);
                else
                {
                    block_gc_t *sample = &gc[family];
                    last_active[family] = sample->active + sample->skipped;
                    // Batch walks are approximate under churn. Accelerate GC,
                    // but never refuse new bans based on a stale occupancy.
                    int level = block_gc_pressure(sample->active + sample->skipped,
                                                  maps.capacity[family], pressure[family]);
                    if (level != pressure[family] || sample->recovered || cfg.verbose >= 5)
                        log_msg(&cfg, 0, level > pressure[family],
                                "[BLOCK] IPv%d active ~%llu/%u, permanent %llu, expired removed %llu, busy/changed %llu, recovered guards %llu, pressure %d.",
                                family ? 6 : 4, sample->active, maps.capacity[family], sample->permanent,
                                sample->deleted, sample->skipped, sample->recovered, level);
                    pressure[family] = level;
                }
                gc[family] = (block_gc_t){0};
                u32 next_ms = !pressure[family] ? BLOCK_GC_IDLE_MS
                                            : (more < 0 ? BLOCK_GC_WARM_START_MS : BLOCK_GC_PRESSURE_MS);
                collect_at[family] = now_ms + next_ms;
            }
        }

        // Use the live interval so reloads take effect without resetting
        // the clock on unrelated changes. Back off on contention even
        // when a busy ring buffer wakes the loop continuously.
        if (cfg.preserve_blocks && cfg.block_snapshot_interval && now_ms >= checkpoint_retry_ms &&
            now_ms - last_checkpoint_ms >= (u64)cfg.block_snapshot_interval * 1000)
        {
            int writer = try_lock_policy();
            if (writer >= 0)
            {
                int save_rc = save_ranges(state_dir, cfg.preserve_blocks, range_maps) ||
                              save_blocks(state_dir, cfg.preserve_blocks, maps.block);
                close(writer);
                now_ms = get_monotonic_ms();
                if (save_rc)
                {
                    log_msg(&cfg, 0, 1, "[WARNING] Block checkpoint failed. Retrying in 30s.");
                    checkpoint_retry_ms = now_ms + 30000;
                }
                else
                {
                    last_checkpoint_ms = now_ms;
                }
            }
            else checkpoint_retry_ms = now_ms + 1000;
        }

        if (state_dir >= 0 && cfg.stats_rollup_interval > 0 && now_ms >= rollup_retry_ms &&
            now_ms - last_rollup_ms >= (u64)cfg.stats_rollup_interval * 1000ULL)
        {
            if (stats_rollup_flush(state_dir, map_stats, maps.filter_stats, maps.policy, cpus,
                                   last_active[0] + last_active[1], ban_cap_total, 0) != 0)
            {
                log_msg(&cfg, 0, 1, "[WARNING] Failed to append stats rollup to stats.log; retrying in 30s.");
                rollup_retry_ms = now_ms + 30000;
            }
            else
            {
                last_rollup_ms = now_ms;
            }
        }

        // Check if we should end the program.
        if (has_end_time && now_ms >= end_time_ms)
        {
            break;
        }

        // Check for auto-update.
        int manual_reload = reload_req;
        if (manual_reload)
        {
            reload_req = 0;
            struct timespec ts;
            if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0 && ts.tv_sec >= 0)
            {
                char msg[96];
                u64 usec = (u64)ts.tv_sec * 1000000ULL + (u64)ts.tv_nsec / 1000ULL;
                snprintf(msg, sizeof(msg), "RELOADING=1\nMONOTONIC_USEC=%llu", (unsigned long long)usec);
                notify_service(msg);
            }
            else
            {
                notify_service("RELOADING=1");
            }
        }
        if (manual_reload || (cfg.update_time > 0 && (now_ms - last_update_check_ms) >= (u64)cfg.update_time * 1000ULL))
        {
            log_msg(&cfg, 6, 0, "Checking for config updates...");

            // Re-stat after taking the lock so a waiting CLI writer cannot be overwritten.
            int stat_err = stat(cli.cfg_file, &conf_stat);
            int changed = manual_reload || (!stat_err && (!same_config_file(&conf_stat, &last_config) ||
                                                           ranges_file_changed(&cfg)));
            enum reload_result result = RELOAD_OK;
            if (stat_err || (changed && (lock = lock_policy()) < 0))
            {
                if (manual_reload) log_sync_sink(cfg.log_file);
                result = RELOAD_REJECTED;
            }
            else if (changed)
            {
                config__t candidate = {0};
#ifdef ENABLE_FILTERS
                // Include unsaved CLI additions even when the file started without filters.
                cfg_overrides.require_filters = cfg.filters_cnt || live_filters_required(maps.filters, maps.policy);
#endif
                int reload_err = stat(cli.cfg_file, &conf_stat) ||
                                 load_cfg(&candidate, cli.cfg_file, 1, &cfg_overrides) ||
                                 stat(cli.cfg_file, &after) || !same_config_file(&conf_stat, &after);
                if (!reload_err) reload_err = prepare_local_ips(&candidate, &cfg);
#ifdef ENABLE_IP_RANGE_DROP
                if (!reload_err) reload_err = prepare_static_ranges(&ranges, &candidate, NULL, 0);
#endif
                reload_rollup_ctx_t rollup_ctx = {
                    .cfg = &cfg,
                    .state_dir = state_dir,
                    .map_stats = map_stats,
                    .filter_stats = maps.filter_stats,
                    .policy = maps.policy,
                    .cpus = cpus,
                    .active_bans = last_active[0] + last_active[1],
                    .ban_cap_total = ban_cap_total,
                    .last_rollup_ms = &last_rollup_ms,
                };
                maps.pre_commit_rollup = flush_rollup_before_commit;
                maps.rollup_ctx = &rollup_ctx;
                result = reload_err ? RELOAD_REJECTED : apply_policy(&maps, &candidate, &cfg);
                maps.pre_commit_rollup = NULL;
                maps.rollup_ctx = NULL;
#ifdef ENABLE_IP_RANGE_DROP
                if (!reload_err && result != RELOAD_INCOMPLETE)
                {
                    u32 post_active[2] = {maps.ranges_active[0], maps.ranges_active[1]};
                    if (recover_ranges(&ranges, post_active))
                        log_msg(&cfg, 0, 1, "[WARNING] Cannot reconcile ranges after policy update.");
                    else
                    {
                        maps.ranges_active[0] = post_active[0];
                        maps.ranges_active[1] = post_active[1];
                        stats_rollup_set_ranges_active(maps.ranges_active[0] + maps.ranges_active[1]);
                    }
                }
#endif
                if (result != RELOAD_OK)
                {
                    if (manual_reload) log_sync_sink(cfg.log_file);
                    free_cfg(&candidate);
                }
                else
                {
#ifdef ENABLE_RODATA_MY_IP
                    xdp_rodata_cfg_t rodata_new = {0};
                    my_ip_snapshot_t ip_snap_new = {0};
                    build_rodata_cfg(&candidate, &rodata_new, &ip_snap_new, 1);
                    my_ips_stale = memcmp(&ip_snap_new, &ip_snap_initial, sizeof(ip_snap_new)) != 0;
                    if (my_ips_stale)
                        log_msg(&candidate, 0, 1, "[WARNING] 'my_ips'/'my_ip6s' changed while frozen in .rodata.cfg; live XDP still filters with startup addresses until xdpfw is restarted.");
#endif
                    if (!!cfg.log_file != !!candidate.log_file ||
                        (cfg.log_file && strcmp(cfg.log_file, candidate.log_file)))
                        reset_stats_log_state();
                    if (doing_stats && candidate.no_stats)
                    {
                        if (isatty(STDOUT_FILENO))
                        {
                            printf("\r\033[K");
                            fflush(stdout);
                        }
                        reset_stats_state();
                    }
                    startup_stale = preserve_startup_settings(&cfg, &candidate);
                    if (state_dir < 0 && candidate.stats_rollup_interval > 0)
                    {
                        log_msg(&candidate, 0, 1, "[WARNING] Enabling stats_rollup_interval without an open state directory requires a restart.");
                        candidate.stats_rollup_interval = 0;
                        startup_stale = 1;
                    }
                    else if (state_dir >= 0 && cfg.stats_rollup_interval == 0 && candidate.stats_rollup_interval > 0)
                    {
                        stats_rollup_init(map_stats, maps.filter_stats, maps.policy, cpus);
                        last_rollup_ms = get_monotonic_ms();
                    }
#ifdef ENABLE_IP_RANGE_DROP
                    stats_rollup_set_ranges_active(maps.ranges_active[0] + maps.ranges_active[1]);
#endif
                    free_cfg(&cfg);
                    cfg = candidate;
                    log_sync_sink(cfg.log_file);
                    doing_stats = !cfg.no_stats;
                    last_config = conf_stat;
#ifdef ENABLE_FILTERS
                    u32 zero = 0, current;
                    if (!bpf_map_lookup_elem(maps.policy, &zero, &current))
                        log_msg(&cfg, 1, 0, "Config reloaded successfully (generation %u).", current);
                    else
                        log_msg(&cfg, 0, 1, "[WARNING] Config reloaded but cannot read the active generation.");
#else
                    log_msg(&cfg, 1, 0, "Config reloaded successfully.");
#endif
                }
                close(lock);
                trim_userspace_heap();
            }

            // A subsequent validation failure cannot repair a partial rollback.
            if (changed || result != RELOAD_OK)
            {
                if (result != RELOAD_OK)
                {
                    if (last_reload == RELOAD_INCOMPLETE) result = RELOAD_INCOMPLETE;
                    reload_failed(&cfg, result);
                }
                if (manual_reload || result == RELOAD_OK || result != last_reload)
                    notify_active_status(manual_reload, result, my_ips_stale, startup_stale, sockops_degraded, udp_tx_degraded);
                last_reload = result;
            }

            // Update last updated variable.
            last_update_check_ms = get_monotonic_ms();
            now_ms = last_update_check_ms;
        }

        // Flush buffered event logs and calculate/display stats on the unified stdout_update_time
        // interval while continuing to drain the kernel ringbuf promptly (prevents ringbuf overflow).
        int wait_ms = 1000;
        for (int family = 0; family < 2; family++)
        {
            if (maps.block[family] < 0) continue;
            u64 delay = collect_at[family] > now_ms ? collect_at[family] - now_ms : 1;
            if (delay < (u64)wait_ms) wait_ms = (int)delay;
        }
        u64 interval_ms = (u64)cfg.stdout_update_time;

        if (!has_stats_tick || (now_ms - last_stats_ms) >= interval_ms)
        {
            if (!cfg.no_stats)
            {
                stats_runtime_t rt = {
                    .uptime_sec = (now_ms >= start_ms) ? ((now_ms - start_ms) / 1000ULL) : 0,
                    .has_uptime = 1,
                    .active_bans = last_active[0] + last_active[1],
                    .ban_capacity = ban_cap_total,
                    .has_active_bans = 1,
                };
                stats_set_runtime(&rt);
                if (calc_stats_with_filters(map_stats, maps.filter_stats, maps.policy, cpus, cfg.stats_per_second, cfg.log_file, restored_total))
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
#ifdef ENABLE_IP_RANGE_DROP
    free(sample_ips[0]);
    free(sample_ips[1]);
#endif

    if (doing_stats && isatty(STDOUT_FILENO))
    {
        fprintf(stdout, "\n");
    }
    doing_stats = 0;

    notify_service("STOPPING=1");
    log_msg(&cfg, 2, 0, "Cleaning up...");

    // Hold the writer lock through unpinning. Keep the pins and owner
    // available to ExecStopPost if shutdown is interrupted during save.
    int need_shutdown_lock = pinned || cfg.preserve_blocks
#ifdef ENABLE_SOCKOPS
        || sockops_link
#endif
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
        || udp.link[0]
#endif
        ;
    lock = need_shutdown_lock ? lock_policy() : -1;
    // Detach XDP program from interfaces before detaching cgroup helpers.
    int detached = !detach_attached_interfaces(&cfg, prog, if_idx, cli.skb, cli.offload);
#ifdef ENABLE_SOCKOPS
    int sockops_failed = detach_cgroup_link(sockops_link, sockops_active_fd, detached, "sock_ops");
#else
    int sockops_failed = 0;
#endif
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    int udp_tx_failed = detach_udp(&udp, detached);
#else
    int udp_tx_failed = 0;
#endif
    int save_failed = cfg.preserve_blocks &&
                      (lock < 0 || !detached ||
                       save_ranges(state_dir, cfg.preserve_blocks, range_maps) ||
                       save_blocks(state_dir, cfg.preserve_blocks, maps.block));
    if (save_failed)
        log_msg(&cfg, 0, 1, "[ERROR] Cannot save a consistent block snapshot. The previous snapshot may be stale.");
    if (state_dir >= 0 && cfg.stats_rollup_interval > 0)
    {
        if (stats_rollup_flush(state_dir, map_stats, maps.filter_stats, maps.policy, cpus,
                               last_active[0] + last_active[1], ban_cap_total, 1) != 0)
            log_msg(&cfg, 0, 1, "[WARNING] Failed to flush final stats rollup on shutdown.");
    }
    int cleanup_failed = !detached || sockops_failed || udp_tx_failed || save_failed || (pinned && lock < 0);
    // Keep pins for a partial detach even when snapshotting is disabled.
    if (pinned && lock >= 0 && !((!detached || save_failed) && service_cleanup_pending()))
    {
        log_msg(&cfg, 2, 0, "Un-pinning BPF maps from file system...");

        struct bpf_object* obj = get_bpf_obj(prog);

        if (ftruncate(owner, 0))
        {
            perror("Cannot clear block snapshot owner");
            cleanup_failed = 1;
        }
        if (unpin_maps(obj)) cleanup_failed = 1;
    }
#ifdef ENABLE_IP_RANGE_DROP
    close_range_store(&ranges, !cleanup_failed);
#endif
    if (!cleanup_failed) clear_service();

    if (state_dir >= 0) close(state_dir);

    if (owner >= 0) close(owner);
    if (lock >= 0) close(lock);

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
    close_filter_log(rb);
#endif

    // Lastly, close the XDP program.
    xdp_program__close(prog);

    log_msg(&cfg, 1, 0, "Exiting.");
    log_close();
    free_cfg(&cfg);

    return cleanup_failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
