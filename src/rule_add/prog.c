#include <common/all.h>

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <loader/utils/xdp.h>
#include <loader/utils/audit.h>
#include <loader/utils/blocks.h>
#include <loader/utils/config.h>

#include <rule_add/utils/cli.h>

int main(int argc, char *argv[])
{
    int ret;

    // Parse command line.
    cli_t cli = {0};
    cli.cfg_file = CONFIG_DEFAULT_PATH;

    // We need to set integers for dynamic filters to -1 since we consider -1 as 'unset'.
    cli.enabled = -1;
    cli.log = -1;

    cli.action = -1;
    cli.block_time = -1;
    cli.allow_time = -1;

    cli.ip_pps = -1;
    cli.ip_bps = -1;

    cli.flow_pps = -1;
    cli.flow_bps = -1;

    cli.min_ttl = -1;
    cli.max_ttl = -1;
    cli.min_len = -1;
    cli.max_len = -1;
    cli.tos = -1;

    cli.tcp_enabled = -1;
    cli.tcp_urg = -1;
    cli.tcp_ack = -1;
    cli.tcp_rst = -1;
    cli.tcp_psh = -1;
    cli.tcp_syn = -1;
    cli.tcp_fin = -1;
    cli.tcp_ece = -1;
    cli.tcp_cwr = -1;

    cli.udp_enabled = -1;

    cli.icmp_enabled = -1;
    cli.icmp_code = -1;
    cli.icmp_type = -1;

    parse_cli(&cli, argc, argv);

    if (!cli.help)
    {
        printf("Parsed command line...\n");
    }
    else
    {
        printf("Usage: xdpfw-add [OPTIONS]\n\n");

        printf("OPTIONS:\n");
        printf("  -c, --cfg         The path to the config file (default /etc/xdpfw/xdpfw.conf).\n");
        printf("  -s, --save        Saves the new config to disk (default in mode 0; optional in mode 1).\n");
        printf("  --ephemeral       Update live filters without saving to disk (mode 0 only; conflicts with -s).\n");
        printf("  -m, --mode        The mode to use (0 = filters, 1 = IP range drop, 2 = IP block map).\n");
        printf("  -i, --idx         Replace the entire rule at this 1-based index (mode 0, see xdpfw -l). Requires --action. Omitted fields use defaults.\n");
        printf("  --insert-before N Insert before existing rule N (mode 0, 1-based, conflicts with -i).\n");
        printf("  -d, --ip          The IP range or single IP to add (for modes 1 and 2).\n");
        printf("  -v, --v6          If set, parses IP address as IPv6 when adding to block map (for mode 2).\n");
        printf("  -e, --expires     Block duration in seconds (modes 1 and 2; omitted or 0 = indefinite; mode 1 conflicts with -s).\n");
        printf("  -h, --help        Prints this help message.\n\n");

        printf("Filter Mode Options:\n");
        printf("  --match-all       Explicitly create a rule with no match conditions.\n");
        printf("  --enabled         Enables or disables the dynamic filter.\n");
        printf("  --action          The action when a packet matches (0 = drop, 1 = allow).\n");
        printf("  --log             Enables or disables logging for this filter.\n");
        printf("  --block-time      How long to add the source IP to the block list for if matched and the action is drop (0 = no time).\n");
        printf("  --allow-time      Cache eligible flows for this many seconds on ALLOW (0 = no cache).\n\n");

        printf("  --sip             The source IPv4 address (with CIDR support).\n");
        printf("  --dip             The destination IPv4 address (with CIDR support).\n");
        printf("  --sip6            The source IPv6 address (with CIDR support).\n");
        printf("  --dip6            The destination IPv6 address (with CIDR support).\n");
        printf("  --min-ttl         The minimum IP TTL to match.\n");
        printf("  --max-ttl         The maximum IP TTL to match.\n");
        printf("  --min-len         The minimum packet length to match.\n");
        printf("  --max-len         The maximum packet length to match.\n");
        printf("  --tos             The IP Type of Service to match.\n\n");

        printf("  --ip-pps          The minimum IP-level packet rate (per second) to match.\n");
        printf("  --ip-bps          The minimum IP-level byte rate (per second) to match.\n");
        printf("  --flow-pps        The minimum flow-level packet rate (per second) to match.\n");
        printf("  --flow-bps        The minimum flow-level byte rate (per second) to match.\n\n");

        printf("  --tcp             Enable or disables matching on the TCP protocol.\n");
        printf("  --tsport          The TCP source port to match on.\n");
        printf("  --tdport          The TCP destination port to match on.\n");
        printf("  --urg             Enables or disables matching on TCP URG flag.\n");
        printf("  --ack             Enables or disables matching on TCP ACK flag.\n");
        printf("  --rst             Enables or disables matching on TCP RST flag.\n");
        printf("  --psh             Enables or disables matching on TCP PSH flag.\n");
        printf("  --syn             Enables or disables matching on TCP SYN flag.\n");
        printf("  --fin             Enables or disables matching on TCP FIN flag.\n");
        printf("  --ece             Enables or disables matching on TCP ECE flag.\n");
        printf("  --cwr             Enables or disables matching on TCP CWR flag.\n\n");

        printf("  --udp             Enable or disables matching on the UDP protocol.\n");
        printf("  --usport          The UDP source port to match on.\n");
        printf("  --udport          The UDP destination port to match on.\n\n");

        printf("  --icmp            Enable or disables matching on the ICMP protocol.\n");
        printf("  --code            The ICMP code to match on.\n");
        printf("  --type            The ICMP type to match on.\n");

        return EXIT_SUCCESS;
    }

    // Check for config file path.
    if ((cli.save || cli.mode == 0) && (!cli.cfg_file || strlen(cli.cfg_file) < 1))
    {
        fprintf(stderr, "[ERROR] CFG file not specified or empty. This is required for filters mode or when saving config.\n");

        return EXIT_FAILURE;
    }

    // Serialize the entire read/modify/publish/save transaction. Process exit closes the fd.
    if (cli.mode <= 2 && lock_policy() < 0) return EXIT_FAILURE;

    // Load config.
    config__t cfg = {0};

    if (cli.save || cli.mode == 0)
    {
        if ((ret = load_cli_cfg(&cfg, cli.cfg_file)) != 0)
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

        // Create new base filter and set its defaults.
        filter_rule_cfg_t new_filter = {0};
        set_filter_defaults(&new_filter);

        new_filter.set = 1;

        // Determine what index we'll be storing this filter at.
        int idx = -1;

        if (cli.insert_before)
        {
            if (cli.insert_before > cfg.filters_cnt || cfg.filters_cnt >= MAX_FILTERS)
            {
                fprintf(stderr, "Cannot insert before #%d. Need an existing index and a free slot (%d/%d used).\n",
                        cli.insert_before, cfg.filters_cnt, MAX_FILTERS);
                return EXIT_FAILURE;
            }
            idx = cli.insert_before - 1;
        }
        else if (cli.idx > 0)
        {
            idx = cli.idx - 1;
        }
        else
        {
            idx = get_next_filter_idx(&cfg);
        }

        if (idx < 0 || idx >= MAX_FILTERS)
        {
            fprintf(stderr, "Failed to retrieve filter next. Make sure you haven't exceeded the maximum filters allowed (%d).\n", MAX_FILTERS);

            return EXIT_FAILURE;
        }

        // Reject out-of-range -i in both live and saved modes so rule indices stay contiguous.
        if (idx > cfg.filters_cnt)
        {
            fprintf(stderr, "Filter index %d is out of range (valid: 1..%d).\n", idx + 1, cfg.filters_cnt + 1);
            return EXIT_FAILURE;
        }

        // Fill out new filter.
#define SET_OPT(dst, src) do { if ((src) > -1) (dst) = (src); } while (0)
#define SET_STR(dst, src) do { if (src) (dst) = (src); } while (0)
        SET_OPT(new_filter.enabled, cli.enabled);
        SET_OPT(new_filter.action, cli.action);
        SET_OPT(new_filter.log, cli.log);
        SET_OPT(new_filter.block_time, cli.block_time);
        SET_OPT(new_filter.allow_time, cli.allow_time);
        SET_STR(new_filter.ip.src_ip, cli.src_ip);
        SET_STR(new_filter.ip.dst_ip, cli.dst_ip);
        SET_STR(new_filter.ip.src_ip6, cli.src_ip6);
        SET_STR(new_filter.ip.dst_ip6, cli.dst_ip6);
        SET_OPT(new_filter.ip_pps, cli.ip_pps);
        SET_OPT(new_filter.ip_bps, cli.ip_bps);
        SET_OPT(new_filter.flow_pps, cli.flow_pps);
        SET_OPT(new_filter.flow_bps, cli.flow_bps);
        SET_OPT(new_filter.ip.min_ttl, cli.min_ttl);
        SET_OPT(new_filter.ip.max_ttl, cli.max_ttl);
        SET_OPT(new_filter.ip.min_len, cli.min_len);
        SET_OPT(new_filter.ip.max_len, cli.max_len);
        SET_OPT(new_filter.ip.tos, cli.tos);
        SET_OPT(new_filter.tcp.enabled, cli.tcp_enabled);
        SET_STR(new_filter.tcp.sport, cli.tcp_sport);
        SET_STR(new_filter.tcp.dport, cli.tcp_dport);
        SET_OPT(new_filter.tcp.urg, cli.tcp_urg);
        SET_OPT(new_filter.tcp.ack, cli.tcp_ack);
        SET_OPT(new_filter.tcp.rst, cli.tcp_rst);
        SET_OPT(new_filter.tcp.psh, cli.tcp_psh);
        SET_OPT(new_filter.tcp.syn, cli.tcp_syn);
        SET_OPT(new_filter.tcp.fin, cli.tcp_fin);
        SET_OPT(new_filter.tcp.ece, cli.tcp_ece);
        SET_OPT(new_filter.tcp.cwr, cli.tcp_cwr);
        SET_OPT(new_filter.udp.enabled, cli.udp_enabled);
        SET_STR(new_filter.udp.sport, cli.udp_sport);
        SET_STR(new_filter.udp.dport, cli.udp_dport);
        SET_OPT(new_filter.icmp.enabled, cli.icmp_enabled);
        SET_OPT(new_filter.icmp.code, cli.icmp_code);
        SET_OPT(new_filter.icmp.type, cli.icmp_type);
#undef SET_OPT
#undef SET_STR

        // Set filter at index.
        if (!valid_rule_times(new_filter.action, cli.block_time != -1, cli.allow_time != -1) ||
            validate_filter(&new_filter) != 0)
        {
            fprintf(stderr, "Invalid rule conditions or block/allow time for selected action.\n");
            return EXIT_FAILURE;
        }
        config__t prev_cfg = cfg;
        filter_rule_cfg_t replaced_filter = {0};
        int had_replaced = 0;
        if (cli.insert_before)
        {
            // Move ownership of the existing strings with their rules.
            memmove(&cfg.filters[idx + 1], &cfg.filters[idx],
                    (cfg.filters_cnt - idx) * sizeof(cfg.filters[0]));
            cfg.filters_cnt++;
        }
        else
        {
            // Defer freeing replaced strings until after save_cli_cfg() succeeds so
            // prev_cfg stays valid if we need to roll back live filters on save failure.
            replaced_filter = cfg.filters[idx];
            had_replaced = 1;
            memset(&cfg.filters[idx], 0, sizeof(cfg.filters[idx]));
        }
        cfg.filters[idx] = new_filter;
        if (cfg.filters_cnt <= idx)
        {
            cfg.filters_cnt = idx + 1;
        }

        // Only reject the edit itself. Older unreachable rules remain editable.
        const char *reason = NULL;
        if (audit_rule_is_dead(&cfg, idx, &reason))
        {
            if (had_replaced) set_filter_defaults(&replaced_filter);
            fprintf(stderr, "Filter #%d is unreachable (%s). No changes made. "
                    "Check prefilters and rule order with xdpfw --audit -c '%s'. "
                    "Use --insert-before N to precede an existing rule.\n", idx + 1, reason, cli.cfg_file);
            return EXIT_FAILURE;
        }

        if (!cli.save) warn_unsaved_filters(cli.cfg_file);
        int pub_rc = publish_cli_filters(cli.cfg_file, cli.save, &cfg, &prev_cfg, idx + 1);
        if (had_replaced) set_filter_defaults(&replaced_filter);
        if (pub_rc != 0) return EXIT_FAILURE;
        cli.save = 0;
    }
    // Handle IP range drop mode.
    else if (cli.mode == 1)
    {
        printf("Using IP range drop mode (1)...\n");

        // Make sure IP range is specified.
        if (!cli.ip)
        {
            fprintf(stderr, "No IP address or range specified. Please set an IP range using -d, --ip arguments.\n");

            return EXIT_FAILURE;
        }

        int is_v6 = 0;
        lpm_key_any_t range_key;
        int parse_rc = parse_drop_range_key(cli.ip, &is_v6, &range_key);
        if (parse_rc != 0)
        {
            fprintf(stderr, parse_rc == -EAFNOSUPPORT ? "IPv6 range drops require ENABLE_IPV6.\n"
                                                      : "Invalid IP range: %s\n", cli.ip);
            return EXIT_FAILURE;
        }

        const char *map_name = PEER_PIN(range_drop, is_v6);
        int map_range_drop = get_map_fd_pin(XDP_MAP_PIN_DIR, map_name);

        if (map_range_drop < 0)
        {
            fprintf(stderr, "Failed to retrieve '%s' BPF map FD.\n", map_name);

            return EXIT_FAILURE;
        }

        printf("Using '%s' FD => %d.\n", map_name, map_range_drop);

        audit_drop_range(cli.save ? &cfg : NULL, cli.ip);

        int previous_count = cfg.drop_ranges_cnt;
        if (cli.save && edit_config_range(&cfg, cli.ip, 1))
        {
            fprintf(stderr, "Cannot add IP range to config.\n");
            close(map_range_drop);
            return EXIT_FAILURE;
        }
        int had_save = cli.save;
        if (cli.save && cfg.drop_ranges_cnt == previous_count)
        {
            cli.save = 0;
        }

        cfg_save_staged_t staged_cfg = {0};
        if (cli.save && prepare_cli_cfg(&cfg, cli.cfg_file, &staged_cfg) != CFG_SAVED)
        {
            close(map_range_drop);
            return EXIT_FAILURE;
        }

        if (cli.expires > 0)
        {
            u64 now = get_boot_nano_time();
            if (!now)
            {
                close(map_range_drop);
                return EXIT_FAILURE;
            }
            u64 span = (u64)cli.expires > UINT64_MAX / 1000000000ULL
                ? UINT64_MAX - now : (u64)cli.expires * 1000000000ULL;
            u64 deadline = span > UINT64_MAX - now ? UINT64_MAX : now + span;
            int inst_rc = edit_pinned_range(map_range_drop, &range_key, is_v6, deadline, NULL);
            close(map_range_drop);
            if (inst_rc < 0)
            {
                fprintf(stderr, "Error adding temporary range to BPF map (%d).\n", inst_rc);
                return EXIT_FAILURE;
            }
            if (inst_rc == 0)
            {
                printf("Range '%s' is already covered by a permanent prefix; skipping temporary entry.\n", cli.ip);
                printf("Success! Exiting.\n");
                return EXIT_SUCCESS;
            }
            if (checkpoint_pins(0))
            {
                fprintf(stderr, "Temporary range added, but the persistent snapshot could not be refreshed.\n");
                return EXIT_FAILURE;
            }
            printf("Added temporary IP range '%s' for %lld seconds.\n", cli.ip, cli.expires);
            printf("Success! Exiting.\n");
            return EXIT_SUCCESS;
        }

        // Permanent range add (deadline == 0): saving an existing live-only prefix must
        // leave it intact on failure, while promoting an existing temporary prefix to 0.
        u64 old_val = 0;
        int existed = sync_pinned_ranges(map_range_drop, &range_key, is_v6);
        if (!existed) existed = lookup_exact_range_drop(map_range_drop, &range_key, is_v6, &old_val);
        int wrote_live = 0;
        if (existed >= 0 && (!existed || old_val != 0))
        {
            ret = edit_range_drop_key_exp(map_range_drop, &range_key, 0);
            if (ret != 0 && (ret == -ENOSPC || errno == ENOSPC))
            {
                // Reclaim only expired temporary keys awaiting GC (zero coverage gap).
                u64 now = get_boot_nano_time();
                range_gc_t rgc = {0};
                if (now && sweep_range_drops(map_range_drop, is_v6, now, &rgc) == 0 && rgc.deleted > 0)
                    ret = edit_range_drop_key_exp(map_range_drop, &range_key, 0);
                else
                    errno = ENOSPC;
            }
            if (ret == 0) wrote_live = 1;
        }
        if (existed < 0 || ((!existed || old_val != 0) && !wrote_live))
        {
            if (existed >= 0) sync_pinned_ranges(map_range_drop, NULL, is_v6);
            abort_cfg_save(&staged_cfg);
            fprintf(stderr, "Error checking or adding range to BPF map (%d).\n", existed < 0 ? existed : ret);
            close(map_range_drop);
            return EXIT_FAILURE;
        }

        if (!had_save)
        {
            fprintf(stderr, "[WARNING] Updated live ip_drop_ranges without -s/--save; "
                            "next reload or restart will restore entries from '%s'.\n", cli.cfg_file);
        }
        if (cli.save)
        {
            enum cfg_save_result save_rc = commit_cli_cfg(cli.cfg_file, &staged_cfg);
            if (save_rc != CFG_SAVED)
            {
                if (save_rc == CFG_SAVE_FAILED && wrote_live)
                {
                    int rb = existed ? edit_range_drop_key_exp(map_range_drop, &range_key, old_val)
                                     : edit_range_drop_key(map_range_drop, &range_key, 0);
                    if (rb == 0)
                    {
                        sync_pinned_ranges(map_range_drop, NULL, is_v6);
                        fprintf(stderr, "Rolled back live ip_drop_ranges change after config save failure.\n");
                    }
                    else
                        fprintf(stderr, "[WARNING] Failed to roll back live ip_drop_ranges change; live map differs from '%s'.\n", cli.cfg_file);
                }
                else if (save_rc == CFG_SAVE_FAILED)
                {
                    sync_pinned_ranges(map_range_drop, NULL, is_v6);
                }
                close(map_range_drop);
                return EXIT_FAILURE;
            }
            cli.save = 0;
        }
        int sync = sync_pinned_ranges(map_range_drop, NULL, is_v6);
        close(map_range_drop);
        if (sync || checkpoint_pins(0))
        {
            fprintf(stderr, "Range updated, but reconciliation or checkpoint failed.\n");
            return EXIT_FAILURE;
        }
        printf("Added IP range '%s' to IP range drop map...\n", cli.ip);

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
        peer_maps_t maps;
        if (open_peer_maps(&maps, cli.v6, 0))
        {
            int saved_errno = errno;
            perror("Cannot install block");
            if (saved_errno == ENOENT)
                fprintf(stderr, "Hint: ensure xdpfw is running with pin_maps = true.\n");
            return EXIT_FAILURE;
        }
        int status = set_manual_block(&maps, ip, cli.expires);
        close_peer_maps(&maps);
        if (status < 0)
        {
            perror("Cannot install block");
            return EXIT_FAILURE;
        }
        if (checkpoint_pins(0))
        {
            fprintf(stderr, "Live ban state changed, but the persistent snapshot could not be refreshed.\n");
            return EXIT_FAILURE;
        }
        if (status > 0)
        {
            fprintf(stderr, "Block installed but cleanup was incomplete.\n");
            return EXIT_FAILURE;
        }
        if (cli.expires) printf("Blocked %s for %lld seconds.\n", cli.ip, cli.expires);
        else printf("Blocked %s indefinitely.\n", cli.ip);
    }

    printf("Success! Exiting.\n");

    return EXIT_SUCCESS;
}
