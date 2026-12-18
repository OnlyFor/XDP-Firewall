#include <common/all.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <loader/utils/xdp.h>
#include <loader/utils/config.h>

#include <time.h>
#include <rule_del/utils/cli.h>

// These are required due to being extern with Loader.
// To Do: Figure out a way to not require the below without requiring separate object files.
volatile sig_atomic_t cont = 0;
int doing_stats = 0;

enum sweep_kind { BLOCKS, SHIELDS, FLOWS };
typedef union
{
    u128 ip;
    allow_key4_t v4;
#ifdef ENABLE_IPV6
    allow_key6_t v6;
#endif
} sweep_key_t;

static int stale_shield(const shield_value_t *peer, u64 now, u32 generation)
{
    return peer->outbound_expires <= now &&
           (!peer->inbound.admission_id || peer->inbound.expires <= now || peer->inbound.generation != generation);
}

// All four key formats begin with the source address. Prefetch before
// deletion and bound restarts if the LRU also evicts our next cursor.
static int sweep(int fd, const char *name, enum sweep_kind kind, int v6, int block,
                 int shield, int udp, u64 now, u32 generation)
{
#ifndef ENABLE_ALLOW_CACHE
    (void)udp;
#endif
    struct bpf_map_info info = {0};
    u32 len = sizeof(info);
    if (fd < 0 || bpf_obj_get_info_by_fd(fd, &info, &len) || !info.max_entries) return -1;
    u64 remaining = (u64)info.max_entries * 2;
    u64 active = 0, expired = 0, conflict = 0;
    sweep_key_t cur = {0}, next = {0};
    int found = bpf_map_get_next_key(fd, NULL, &cur);
    if (found && errno != ENOENT) return -1;
    while (!found)
    {
        if (!remaining--)
        {
            fprintf(stderr, "Incomplete sweep of %s due to concurrent eviction.\n", name);
            return -1;
        }
        found = bpf_map_get_next_key(fd, &cur, &next);
        if (found && errno != ENOENT) return -1;
        int stale = 0, remove = 0;
        union {
            u64 block_until;
            allow_value_t flow;
            shield_value_t shield;
        } entry = {0};
        if (bpf_map_lookup_elem(fd, &cur, &entry))
        {
            if (errno != ENOENT) return -1;
            cur = next;
            continue;
        }
        if (kind == BLOCKS)
        {
            stale = entry.block_until && now > entry.block_until;
        }
        else if (kind == SHIELDS && entry.shield.inbound.generation == ALLOW_GENERATION_BUSY)
        {
            // A writer is installing a replacement grant.
            active++;
            cur = next;
            continue;
        }
        else if (kind == SHIELDS ? stale_shield(&entry.shield, now, generation) :
                 now >= entry.flow.expires || entry.flow.generation != generation)
        {
            stale = 1;
        }
        else
        {
            int protocol = cur.v4.protocol;
#ifdef ENABLE_IPV6
            if (v6) protocol = cur.v6.protocol;
#endif
            u64 until;
            remove = !bpf_map_lookup_elem(block, &cur, &until) && (!until || until >= now);
#ifdef ENABLE_ALLOW_CACHE
            if (!remove && kind == FLOWS && protocol == IPPROTO_UDP)
            {
                udp_admission_t source;
                if (bpf_map_lookup_elem(udp, &cur, &source))
                {
                    if (errno != ENOENT) return -1;
                    remove = 1;
                }
                else remove = !source.udp_id || entry.flow.admission_id != source.udp_id;
            }
#endif
            if (!remove && kind == FLOWS && protocol == IPPROTO_TCP)
            {
                shield_value_t peer;
                if (bpf_map_lookup_elem(shield, &cur, &peer))
                {
                    if (errno != ENOENT) return -1;
                    remove = 1;
                }
                else remove = peer.inbound.generation != ALLOW_GENERATION_BUSY &&
                              (peer.inbound.expires <= now || peer.inbound.generation != generation ||
                               !entry.flow.admission_id || peer.inbound.admission_id != entry.flow.admission_id);
            }
        }
        if (remove || stale)
        {
            if (!bpf_map_delete_elem(fd, &cur))
            {
                if (stale) expired++;
                else conflict++;
            }
            else if (errno != ENOENT) return -1;
        }
        else active++;
        cur = next;
    }
    printf("  [%s] active: %llu | expired_del: %llu | %s: %llu\n", name, active, expired,
                kind == SHIELDS ? "blocked_del" : "orphan_del", conflict);
    return 0;
}

static int maintain_family(int v6, u64 now, u32 generation, const void *evict)
{
    const char *flow_name = v6 ? "map_allow6" : "map_allow";
    const char *shield_name = v6 ? "map_allow_ip6" : "map_allow_ip";
    const char *block_name = v6 ? "map_block6" : "map_block";
    int flows = get_map_fd_pin(XDP_MAP_PIN_DIR, flow_name);
    int shield = get_map_fd_pin(XDP_MAP_PIN_DIR, shield_name);
    int block = -1, udp = -1;
    int ret = -1;
    block = get_map_fd_pin(XDP_MAP_PIN_DIR, block_name);
    if (flows < 0 || shield < 0 || block < 0) goto out;
#ifdef ENABLE_ALLOW_CACHE
    udp = get_map_fd_pin(XDP_MAP_PIN_DIR, v6 ? "map_udp_id6" : "map_udp_id");
    if (udp < 0) goto out;
#endif
    if (evict)
    {
#ifdef ENABLE_ALLOW_CACHE
#ifdef ENABLE_PERCPU_LRU
        if (revoke_blocked_udp(udp, evict)) goto out;
#else
        u64 ban_exp = 0;
        if (bpf_map_lookup_elem(block, evict, &ban_exp))
        {
            if (errno != ENOENT) goto out;
        }
        else if ((!ban_exp || (now && ban_exp > now)) &&
                    revoke_blocked_udp(udp, evict))
        {
            goto out;
        }
#endif
#endif
        if (bpf_map_delete_elem(shield, evict) && errno != ENOENT) goto out;
        u64 removed = 0;
        ret = evict_allow_flows(flows, v6, evict, &removed);
        if (!ret) printf("Removed %llu flow(s) from %s.\n", removed, flow_name);
        goto out;
    }
    if (sweep(block, block_name, BLOCKS, v6, block, shield, udp, now, generation) ||
        sweep(shield, shield_name, SHIELDS, v6, block, shield, udp, now, generation)) goto out;
    ret = sweep(flows, flow_name, FLOWS, v6, block, shield, udp, now, generation);
out:
    if (udp >= 0) close(udp);
    if (block >= 0) close(block);
    if (shield >= 0) close(shield);
    if (flows >= 0) close(flows);
    return ret;
}

int main(int argc, char *argv[])
{
    int ret;

    // Parse command line.
    cli_t cli = {0};
    cli.cfg_file = CONFIG_DEFAULT_PATH;

    parse_cli(&cli, argc, argv);

    if (!cli.help)
    {
        printf("Parsed command line...\n");
    } else
    {
        printf("Usage: xdpfw-del [OPTIONS]\n\n");
        printf("OPTIONS:\n");
        printf("  -c, --cfg         The path to the config file (default /etc/xdpfw/xdpfw.conf).\n");
        printf("  -s, --save        Saves the new config to disk (modes 0 and 1).\n");
        printf("  -m, --mode        The mode to use (0 = filters, 1 = IPv4 range drop, 2 = IP block map, 3 = GC & stats all maps, 4 = IP allow map).\n");
        printf("  -i, --idx         The filters index to remove when using filters mode (0) (index starts from 1; retrieve index using xdpfw -l).\n");
        printf("  -d, --ip          IPv4 range (mode 1) or source IP (modes 2 and 4).\n");
        printf("  -v, --v6          Parse the source IP as IPv6 (modes 2 and 4).\n");

        return EXIT_SUCCESS;
    }

    // Check for config file path.
    if ((cli.save || cli.mode == 0) && (!cli.cfg_file || strlen(cli.cfg_file) < 1))
    {
        fprintf(stderr, "[ERROR] CFG file not specified or empty. This is required for current mode or options set.\n");

        return EXIT_FAILURE;
    }

    // Serialize the entire read/modify/publish/save transaction. Process exit closes the fd.
    // GC/eviction also open several related pins. Never mix two loader
    // instances or delete a replacement manual ban during a sweep.
    if (lock_policy() < 0) return EXIT_FAILURE;

    // Load config.
    config__t cfg = {0};

    if (cli.save || cli.mode == 0)
    {
        if ((ret = load_cfg(&cfg, cli.cfg_file, 1, NULL)) != 0)
        {
            fprintf(stderr, "[ERROR] Failed to load config at '%s' (%d)\n", cli.cfg_file, ret);

            return EXIT_FAILURE;
        }

        printf("Loaded config...\n");
    }

    // Handle filters mode.
    if (cli.mode == 0)
    {
        printf("Using filters mode (0)...\n");
        if (!cli.save)
            fprintf(stderr, "[WARNING] Without -s, mode 0 rebuilds live filters from '%s' and discards prior unsaved CLI edits.\n", cli.cfg_file);

        // Check index.
        if (cli.idx < 1 || cli.idx > MAX_FILTERS || !cfg.filters[cli.idx - 1].set)
        {
            fprintf(stderr, "Invalid filter index. Index must start from 1.\n");

            return EXIT_FAILURE;
        }

        int cfg_idx = cli.idx - 1;
        // A saved list closes the gap (including disabled rules). Match
        // its indices before publication so the next reload is a no-op.
        set_filter_defaults(&cfg.filters[cfg_idx]);
        if (cli.save)
        {
            cfg.filters_cnt--;
            memmove(&cfg.filters[cfg_idx], &cfg.filters[cfg_idx + 1],
                    (cfg.filters_cnt - cfg_idx) * sizeof(cfg.filters[0]));
            cfg.filters[cfg.filters_cnt] = (filter_rule_cfg_t){0};
        }

        // Update filters.
        fprintf(stdout, "Updating filters...\n");

        if (update_pinned_filters(&cfg) != 0)
        {
            return EXIT_FAILURE;
        }
    }
    // Handle IPv4 range drop mode.
    else if (cli.mode == 1)
    {
        printf("Using IPv4 range drop mode (1)...\n");

        // Make sure IP range is specified.
        if (!cli.ip)
        {
            fprintf(stderr, "No IP address or range specified. Please set an IP range using -d, --ip arguments.\n");

            return EXIT_FAILURE;
        }

        // Get range map.
        int map_range_drop = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_range_drop");

        if (map_range_drop < 0)
        {
            fprintf(stderr, "Failed to retrieve 'map_range_drop' BPF map FD.\n");

            return EXIT_FAILURE;
        }

        printf("Using 'map_range_drop' FD => %d.\n", map_range_drop);

        // Parse IP range.
        ip_range_t range = parse_ip_range(cli.ip);
        if (!range.success)
        {
            fprintf(stderr, "Invalid IPv4 range: %s\n", cli.ip);
            return EXIT_FAILURE;
        }

        // Attempt to delete range.
        if ((ret = delete_range_drop(map_range_drop, range.ip, range.cidr)) != 0)
        {
            fprintf(stderr, "Error deleting range from BPF map (%d).\n", ret);

            return EXIT_FAILURE;
        }

        printf("Removed IP range '%s'...\n", cli.ip);

        if (cli.save)
        {
            // Loop through IP drop ranges and unset if found.
            for (int i = 0; i < MAX_IP_RANGES; i++)
            {
                const char* cur_range = cfg.drop_ranges[i];

                if (!cur_range)
                {
                    continue;
                }

                ip_range_t configured = parse_ip_range(cur_range);
                u32 mask = range.cidr ? htonl(~0u << (32 - range.cidr)) : 0;
                if (!configured.success || configured.cidr != range.cidr ||
                    (configured.ip & mask) != (range.ip & mask))
                {
                    continue;
                }

                free((void*)cfg.drop_ranges[i]);
                cfg.drop_ranges[i] = NULL;
            }
        }
    }
    // Handle block map mode.
    else if (cli.mode == 2)
    {
        printf("Using source IP block mode (2)...\n");

        if (!cli.ip)
        {
            fprintf(stderr, "No source IP address specified. Please set an IP using -d, --ip arguments.\n");

            return EXIT_FAILURE;
        }


        unsigned char ip[16] = {0};
        if (inet_pton(cli.v6 ? AF_INET6 : AF_INET, cli.ip, ip) != 1)
        {
            fprintf(stderr, "Invalid IP address '%s'.\n", cli.ip);
            return EXIT_FAILURE;
        }

        // The writer lock does not stop XDP. Keep the block in force while
        // draining stale grants and tuples, including when a sweep fails.
        int block = get_map_fd_pin(XDP_MAP_PIN_DIR, cli.v6 ? "map_block6" : "map_block");
        u64 until;
        if (block < 0 || bpf_map_lookup_elem(block, ip, &until))
        {
            perror("Cannot find block");
            return EXIT_FAILURE;
        }
        u64 now = get_boot_nano_time();
        if (!now || maintain_family(cli.v6, now, 0, ip))
        {
            fprintf(stderr, "Could not evict allow cache. Block was not removed.\n");
            return EXIT_FAILURE;
        }
        // An expired entry may have been replaced during a long sweep.
        u64 current;
        if (bpf_map_lookup_elem(block, ip, &current) || current != until)
        {
            fprintf(stderr, "Block changed during cleanup. Skipping removal.\n");
            return EXIT_FAILURE;
        }
        if (bpf_map_delete_elem(block, ip))
        {
            perror("Cannot remove block");
            return EXIT_FAILURE;
        }
        printf("Deleted IP '%s'...\n", cli.ip);
    }
    else if (cli.mode == 3)
    {
        u32 generation = 0;
#ifdef ENABLE_FILTERS
        u32 zero = 0;
        int policy = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_policy");
        if (policy < 0 || bpf_map_lookup_elem(policy, &zero, &generation)) return EXIT_FAILURE;
#endif
        u64 now = get_boot_nano_time();
        if (!now || maintain_family(0, now, generation, NULL)) return EXIT_FAILURE;
#ifdef ENABLE_IPV6
        if (maintain_family(1, now, generation, NULL)) return EXIT_FAILURE;
#endif
    }
    else if (cli.mode == 4)
    {
        unsigned char ip[16] = {0};
        if (!cli.ip || inet_pton(cli.v6 ? AF_INET6 : AF_INET, cli.ip, ip) != 1)
        {
            fprintf(stderr, "Specify a valid IP address using -d.\n");
            return EXIT_FAILURE;
        }
        u64 now = get_boot_nano_time();
        if (!now || maintain_family(cli.v6, now, 0, ip)) return EXIT_FAILURE;
    }

    if (cli.save)
    {
        // Save config.
        printf("Saving config...\n");

        if ((ret = save_cfg(&cfg, cli.cfg_file)) != 0)
        {
            fprintf(stderr, "[ERROR] Live policy changed, but saving the configuration failed.\n");

            return EXIT_FAILURE;
        }
    }

    printf("Success! Exiting.\n");

    return EXIT_SUCCESS;
}
