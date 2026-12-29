#include <common/ip_policy.h>
#include <loader/utils/config.h>
#include <loader/utils/audit.h>
#include <common/rate_limits.h>
#include <fcntl.h>
#include <stddef.h>
#include <sys/stat.h>
#include <unistd.h>

int same_config_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

int ranges_file_changed(const config__t *cfg)
{
    struct stat current;
    return cfg->drop_ranges_file && *cfg->drop_ranges_file &&
           (stat(cfg->drop_ranges_file, &current) || !same_config_file(&cfg->drop_ranges_stat, &current));
}

static int ensure_drop_ranges_cap(config__t *cfg, int needed)
{
    if (needed <= cfg->drop_ranges_cap) return 0;
    if (needed > MAX_IP_RANGES) return -1;
    int cap = cfg->drop_ranges_cap ? cfg->drop_ranges_cap : 64;
    while (cap < needed)
    {
        if (cap >= MAX_IP_RANGES / 2)
        {
            cap = MAX_IP_RANGES;
            break;
        }
        cap *= 2;
    }
    char **grown = realloc(cfg->drop_ranges, (size_t)cap * sizeof(cfg->drop_ranges[0]));
    if (!grown) return -1;
    memset(grown + cfg->drop_ranges_cap, 0,
           (size_t)(cap - cfg->drop_ranges_cap) * sizeof(cfg->drop_ranges[0]));
    cfg->drop_ranges = grown;
    cfg->drop_ranges_cap = cap;
    return 0;
}

static void clear_drop_ranges(config__t *cfg)
{
    if (cfg->drop_ranges)
    {
        for (int i = 0; i < cfg->drop_ranges_cnt; i++)
        {
            free(cfg->drop_ranges[i]);
        }
        free(cfg->drop_ranges);
        cfg->drop_ranges = NULL;
    }
    cfg->drop_ranges_cap = 0;
    cfg->drop_ranges_inline_cnt = 0;
    cfg->drop_ranges_cnt = 0;
}

/**
 * Loads the config from the file system.
 *
 * @param cfg A pointer to the config structure.
 * @param cfg_file The path to the config file.
 * @param load_defaults Whether to load defaults or not.
 * @param overrides Overrides to use instead of config values.
 *
 * @return 0 on success or 1 on error.
 */
int load_cfg(config__t *cfg, const char* cfg_file, int load_defaults, config_overrides_t* overrides)
{
    int ret;
    config__t replacement = {0};
    config__t *target = load_defaults ? &replacement : cfg;

    if (load_defaults)
    {
        set_cfg_defaults(target);
        if (!target->log_file)
        {
            return EXIT_FAILURE;
        }
    }

    FILE *file = NULL;

    // Open config file.
    if ((ret = open_cfg(&file, cfg_file)) != 0 || file == NULL)
    {
        fprintf(stderr, "Error opening config file.\n");
        free_cfg(&replacement);
        return ret;
    }

    char* buffer = NULL;

    // Read config.
    if ((ret = read_cfg(file, &buffer)) != 0)
    {
        fprintf(stderr, "Error reading config file.\n");

        close_cfg(file);
        free_cfg(&replacement);

        return ret;
    }

    // Parse config.
    if ((ret = parse_cfg(target, buffer, overrides)) != 0)
    {
        fprintf(stderr, "Error parsing config file.\n");

        close_cfg(file);
        free(buffer);
        free_cfg(&replacement);

        return ret;
    }

    free(buffer);

    if ((ret = close_cfg(file)) != 0)
    {
        fprintf(stderr, "Error closing config file.\n");
        free_cfg(&replacement);

        return ret;
    }

    if (load_defaults)
    {
        free_cfg(cfg);
        *cfg = replacement;
    }
    return EXIT_SUCCESS;
}

/**
 * Opens the config file.
 *
 * @param file_name Path to config file.
 *
 * @return 0 on success or 1 on error.
 */
int open_cfg(FILE** file, const char *file_name)
{
    // Close any existing files.
    if (*file != NULL)
    {
        fclose(*file);

        *file = NULL;
    }

    *file = fopen(file_name, "r");

    if (*file == NULL)
    {
        return 1;
    }

    return 0;
}

/**
 * Close config file.
 *
 * @param file A pointer to the file to close.
 *
 * @return 0 on success or error value of fclose().
 */
int close_cfg(FILE* file)
{
    return fclose(file);
}

/**
 * Reads contents from the config file.
 *
 * @param file The file pointer.
 * @param buffer Receives the allocated contents. The caller frees the buffer on success.
 */
int read_cfg(FILE* file, char** buffer)
{
    if (fseek(file, 0, SEEK_END) != 0)
    {
        return 1;
    }
    long file_size = ftell(file);
    rewind(file);

    if (file_size <= 0)
    {
        return 1;
    }

    *buffer = malloc(file_size + 1);

    if (*buffer == NULL)
    {
        return 1;
    }

    size_t read = fread(*buffer, 1, file_size, file);
    if (read != (size_t)file_size || ferror(file) || memchr(*buffer, 0, read))
    {
        free(*buffer);
        *buffer = NULL;
        return 1;
    }
    (*buffer)[read] = '\0';

    return 0;
}

// Missing fields inherit defaults. A present field must never silently lose its constraint.
enum field_kind { FIELD_BOOL, FIELD_INT, FIELD_RATE, FIELD_STRING, FIELD_PORT };
static const struct
{
    const char *name;
    enum field_kind kind;
    size_t offset;
} rule_fields[] = {
    {"enabled", FIELD_BOOL, offsetof(filter_rule_cfg_t, enabled)},
    {"log", FIELD_BOOL, offsetof(filter_rule_cfg_t, log)},
    {"action", FIELD_INT, offsetof(filter_rule_cfg_t, action)},
    {"block_time", FIELD_INT, offsetof(filter_rule_cfg_t, block_time)},
    {"allow_time", FIELD_INT, offsetof(filter_rule_cfg_t, allow_time)},
    {"ip_pps", FIELD_RATE, offsetof(filter_rule_cfg_t, ip_pps)},
    {"ip_bps", FIELD_RATE, offsetof(filter_rule_cfg_t, ip_bps)},
    {"flow_pps", FIELD_RATE, offsetof(filter_rule_cfg_t, flow_pps)},
    {"flow_bps", FIELD_RATE, offsetof(filter_rule_cfg_t, flow_bps)},
    {"src_ip", FIELD_STRING, offsetof(filter_rule_cfg_t, ip.src_ip)},
    {"dst_ip", FIELD_STRING, offsetof(filter_rule_cfg_t, ip.dst_ip)},
    {"src_ip6", FIELD_STRING, offsetof(filter_rule_cfg_t, ip.src_ip6)},
    {"dst_ip6", FIELD_STRING, offsetof(filter_rule_cfg_t, ip.dst_ip6)},
    {"min_ttl", FIELD_INT, offsetof(filter_rule_cfg_t, ip.min_ttl)},
    {"max_ttl", FIELD_INT, offsetof(filter_rule_cfg_t, ip.max_ttl)},
    {"min_len", FIELD_INT, offsetof(filter_rule_cfg_t, ip.min_len)},
    {"max_len", FIELD_INT, offsetof(filter_rule_cfg_t, ip.max_len)},
    {"tos", FIELD_INT, offsetof(filter_rule_cfg_t, ip.tos)},
    {"tcp_enabled", FIELD_BOOL, offsetof(filter_rule_cfg_t, tcp.enabled)},
    {"tcp_sport", FIELD_PORT, offsetof(filter_rule_cfg_t, tcp.sport)},
    {"tcp_dport", FIELD_PORT, offsetof(filter_rule_cfg_t, tcp.dport)},
    {"tcp_urg", FIELD_BOOL, offsetof(filter_rule_cfg_t, tcp.urg)},
    {"tcp_ack", FIELD_BOOL, offsetof(filter_rule_cfg_t, tcp.ack)},
    {"tcp_rst", FIELD_BOOL, offsetof(filter_rule_cfg_t, tcp.rst)},
    {"tcp_psh", FIELD_BOOL, offsetof(filter_rule_cfg_t, tcp.psh)},
    {"tcp_syn", FIELD_BOOL, offsetof(filter_rule_cfg_t, tcp.syn)},
    {"tcp_fin", FIELD_BOOL, offsetof(filter_rule_cfg_t, tcp.fin)},
    {"tcp_ece", FIELD_BOOL, offsetof(filter_rule_cfg_t, tcp.ece)},
    {"tcp_cwr", FIELD_BOOL, offsetof(filter_rule_cfg_t, tcp.cwr)},
    {"udp_enabled", FIELD_BOOL, offsetof(filter_rule_cfg_t, udp.enabled)},
    {"udp_sport", FIELD_PORT, offsetof(filter_rule_cfg_t, udp.sport)},
    {"udp_dport", FIELD_PORT, offsetof(filter_rule_cfg_t, udp.dport)},
    {"icmp_enabled", FIELD_BOOL, offsetof(filter_rule_cfg_t, icmp.enabled)},
    {"icmp_code", FIELD_INT, offsetof(filter_rule_cfg_t, icmp.code)},
    {"icmp_type", FIELD_INT, offsetof(filter_rule_cfg_t, icmp.type)},
};

int valid_rule_times(int action, int has_block, int has_allow)
{
    return action == 0 ? !has_allow : !has_block;
}

static int read_filter(filter_rule_cfg_t *filter, config_setting_t *group, int index)
{
    for (int i = 0; i < config_setting_length(group); i++)
    {
        config_setting_t *item = config_setting_get_elem(group, i);
        const char *name = config_setting_name(item);
        int type = config_setting_type(item);
        size_t j;
        for (j = 0; j < sizeof(rule_fields) / sizeof(rule_fields[0]); j++)
        {
            if (!strcmp(name, rule_fields[j].name)) break;
        }
        if (j == sizeof(rule_fields) / sizeof(rule_fields[0]))
        {
            fprintf(stderr, "Unknown field '%s' in filter #%d.\n", name, index);
            return -1;
        }
        void *dst = (char *)filter + rule_fields[j].offset;
        enum field_kind kind = rule_fields[j].kind;
        if (kind == FIELD_BOOL && type == CONFIG_TYPE_BOOL)
        {
            *(int *)dst = config_setting_get_bool(item);
        }
        else if (kind == FIELD_INT && type == CONFIG_TYPE_INT)
        {
            *(int *)dst = config_setting_get_int(item);
        }
        else if (kind == FIELD_RATE && (type == CONFIG_TYPE_INT || type == CONFIG_TYPE_INT64))
        {
            *(s64 *)dst = type == CONFIG_TYPE_INT ? config_setting_get_int(item) : config_setting_get_int64(item);
        }
        else if ((kind == FIELD_PORT && type == CONFIG_TYPE_INT) ||
                 ((kind == FIELD_STRING || kind == FIELD_PORT) && type == CONFIG_TYPE_STRING))
        {
            char buf[16];
            const char *value;
            if (type == CONFIG_TYPE_INT)
            {
                snprintf(buf, sizeof(buf), "%d", config_setting_get_int(item));
                value = buf;
            }
            else
            {
                value = config_setting_get_string(item);
            }
            char *copy = value ? strdup(value) : NULL;
            if (!copy)
            {
                fprintf(stderr, "Cannot copy '%s' in filter #%d.\n", name, index);
                return -1;
            }
            free(*(char **)dst);
            *(char **)dst = copy;
        }
        else
        {
            fprintf(stderr, "Wrong type for '%s' in filter #%d.\n", name, index);
            return -1;
        }
    }
    int block_set = config_setting_get_member(group, "block_time") != NULL;
    int allow_set = config_setting_get_member(group, "allow_time") != NULL;
    if (!valid_rule_times(filter->action, block_set, allow_set))
    {
        fprintf(stderr, "Filter #%d requires block_time for DROP or allow_time for ALLOW, if specified.\n", index);
        return -1;
    }
    return 0;
}

// Zero means no family restriction. Keep the warning and compiled rule in sync.
int filter_ip_version(const filter_rule_cfg_t *f)
{
#if defined(ENABLE_IPV6) && defined(ALLOW_SINGLE_IP_V4_V6)
    int v4 = f->ip.src_ip || f->ip.dst_ip;
    int v6 = f->ip.src_ip6 || f->ip.dst_ip6;
    if (v4 != v6) return v4 ? 4 : 6;
#else
    (void)f;
#endif
    return 0;
}

#ifdef ENABLE_ALLOW_CACHE
// Rule thresholds are inclusive and ANDed. Treat unset (-1) thresholds
// as zero before comparing them with the unsigned packet counters.
int rule_exceeds_cache_limits(const filter_rule_cfg_t *f)
{
    return cache_flow_over_limit(f->flow_pps > 0 ? f->flow_pps : 0, f->flow_bps > 0 ? f->flow_bps : 0) ||
           cache_ip_over_limit(f->ip_pps > 0 ? f->ip_pps : 0, f->ip_bps > 0 ? f->ip_bps : 0);
}

static int cache_candidates(const filter_rule_cfg_t *f)
{
    if (!f->set || !f->enabled || rule_exceeds_cache_limits(f)) return 0;

    enum { TCP4 = 1, UDP4 = 2, TCP6 = 4, UDP6 = 8 };
    int family = filter_ip_version(f);
    int mask = family == 4 ? TCP4 | UDP4 : family == 6 ? TCP6 | UDP6 : TCP4 | UDP4 | TCP6 | UDP6;
    if (f->tcp.enabled == 1) return mask & (TCP4 | TCP6);
    if (f->udp.enabled == 1) return mask & (UDP4 | UDP6);
    return f->icmp.enabled == 1 ? 0 : mask;
}
#endif

// Check the complete candidate, including unsaved CLI edits. Address and
// port overlap is deliberately left to the operator.
int warn_cache_rate_conflicts(const config__t *cfg)
{
    int warnings = 0;
#ifdef ENABLE_ALLOW_CACHE
    int protocols = 0;
    for (int i = 0; i < cfg->filters_cnt; i++)
    {
        const filter_rule_cfg_t *f = &cfg->filters[i];
        if (f->action == 1 && f->allow_time > 0) protocols |= cache_candidates(f);
    }
    if (!protocols) return 0;
    for (int i = 0; i < cfg->filters_cnt; i++)
    {
        const filter_rule_cfg_t *f = &cfg->filters[i];
        if (f->action != 0 || !(protocols & cache_candidates(f))) continue;
        if (f->flow_pps < 0 && f->flow_bps < 0 && f->ip_pps < 0 && f->ip_bps < 0) continue;
        warnings++;
        audit_emit_warning(cfg, "Filter #%d rate DROP may be skipped on cache hits if it overlaps a cached ALLOW. "
                "Keep source exemptions first. For other traffic, put DROP before ALLOW and lower the relevant "
                "nonzero cache limit or disable caching on that ALLOW. Cache limits (0 = off): flow_pps=%lld flow_bps=%lld ip_pps=%lld ip_bps=%lld.",
                i + 1, (long long)ALLOW_CACHE_MAX_FLOW_PPS, (long long)ALLOW_CACHE_MAX_FLOW_BPS,
                (long long)ALLOW_CACHE_MAX_IP_PPS, (long long)ALLOW_CACHE_MAX_IP_BPS);
    }
#else
    (void)cfg;
#endif
    return warnings;
}

/**
 * Read the config file and stores values in config structure.
 *
 * @param cfg A pointer to the config structure.
 * @param data The config data.
 * @param overrides Overrides to use instead of config values.
 *
 * @return 0 on success or 1/-1 on error.
 */
int parse_cfg(config__t *cfg, const char* data, config_overrides_t* overrides)
{
    // Initialize config.
    config_t conf;
    config_setting_t *setting;

    config_init(&conf);

    // Attempt to read the config.
    if (config_read_string(&conf, data) == CONFIG_FALSE)
    {
        fprintf(stderr, "Error from LibConfig when reading file - %s (Line %d)\n", config_error_text(&conf), config_error_line(&conf));

        config_destroy(&conf);

        return EXIT_FAILURE;
    }

    config_setting_t *root = config_root_setting(&conf);
    setting = config_lookup(&conf, "filters");
    cfg->filters_present = setting != NULL;
    if (!config_setting_length(root) || (!setting && overrides && overrides->require_filters))
    {
        fprintf(stderr, "Incomplete configuration. Use filters = () to clear the rule table explicitly.\n");
        config_destroy(&conf);
        return EXIT_FAILURE;
    }
    if (setting && (!config_setting_is_list(setting) || config_setting_length(setting) > MAX_FILTERS))
    {
        fprintf(stderr, "Filters must be a list with at most %d entries.\n", MAX_FILTERS);
        config_destroy(&conf);
        return EXIT_FAILURE;
    }

    static const struct { const char *name; int type; } top_fields[] = {
        {"verbose", CONFIG_TYPE_INT}, {"log_file", CONFIG_TYPE_STRING},
        {"strict_attach", CONFIG_TYPE_BOOL},
        {"pin_maps", CONFIG_TYPE_BOOL}, {"update_time", CONFIG_TYPE_INT},
        {"no_stats", CONFIG_TYPE_BOOL}, {"stats_per_second", CONFIG_TYPE_BOOL},
        {"stdout_update_time", CONFIG_TYPE_INT},
        {"block_max_entries", CONFIG_TYPE_INT}, {"block6_max_entries", CONFIG_TYPE_INT},
        {"preserve_blocks", CONFIG_TYPE_INT},
        {"block_snapshot_interval", CONFIG_TYPE_INT},
        {"stats_rollup_interval", CONFIG_TYPE_INT},
        {"abuse_profile", CONFIG_TYPE_STRING},
        {"auto_subnet_ban_threshold", CONFIG_TYPE_INT},
        {"auto_subnet_ban_time", CONFIG_TYPE_INT},
        {"ip_drop_ranges_file", CONFIG_TYPE_STRING},
        // These aggregate settings have their own type and length checks below.
        {"interface", 0}, {"filters", 0}, {"my_ips", 0}, {"my_ip6s", 0}, {"ip_drop_ranges", 0},
    };
    for (int i = 0; i < config_setting_length(root); i++)
    {
        setting = config_setting_get_elem(root, i);
        const char *name = config_setting_name(setting);
        if (!name)
        {
            fprintf(stderr, "Unnamed top-level setting.\n");
            config_destroy(&conf);
            return EXIT_FAILURE;
        }
        size_t j, count = sizeof(top_fields) / sizeof(top_fields[0]);
        for (j = 0; j < count; j++)
            if (!strcmp(name, top_fields[j].name)) break;
        if (j == count || (top_fields[j].type && config_setting_type(setting) != top_fields[j].type))
        {
            fprintf(stderr, "%s setting '%s'.\n", j == count ? "Unknown" : "Wrong type for", name);
            config_destroy(&conf);
            return EXIT_FAILURE;
        }
    }

    int verbose;

    if (config_lookup_int(&conf, "verbose", &verbose) == CONFIG_TRUE || (overrides && overrides->verbose > -1))
    {
        if (overrides && overrides->verbose > -1)
        {
            cfg->verbose = overrides->verbose;
        }
        else
        {
            cfg->verbose = verbose;
        }
    }

    const char* log_file;

    if (config_lookup_string(&conf, "log_file", &log_file) == CONFIG_TRUE || (overrides && overrides->log_file != NULL))
    {
        // We must free previous value to prevent memory leak.
        if (cfg->log_file != NULL)
        {
            free(cfg->log_file);
            cfg->log_file = NULL;
        }

        if (overrides && overrides->log_file != NULL)
        {
            if (strlen(overrides->log_file) > 0)
            {
                if (!(cfg->log_file = strdup(overrides->log_file))) goto no_memory;

            }
            else
            {
                cfg->log_file = NULL;
            }
        }
        else
        {
            if (strlen(log_file) > 0)
            {
                if (!(cfg->log_file = strdup(log_file))) goto no_memory;
            }
            else
            {
                cfg->log_file = NULL;
            }
        }
    }

    // Get interface(s).
    config_setting_t* interfaces = config_lookup(&conf, "interface");

    if (interfaces)
    {
        if (config_setting_type(interfaces) != CONFIG_TYPE_STRING &&
            (!config_setting_is_list(interfaces) || config_setting_length(interfaces) > MAX_INTERFACES))
        {
            fprintf(stderr, "Invalid interface setting.\n");
            config_destroy(&conf);
            return EXIT_FAILURE;
        }
        for (int i = 0; i < MAX_INTERFACES; i++)
        {
            free(cfg->interfaces[i]);
            cfg->interfaces[i] = NULL;
        }
        cfg->interfaces_cnt = 0;
        if (overrides && overrides->interface)
        {
            if (!(cfg->interfaces[0] = strdup(overrides->interface))) goto no_memory;
            cfg->interfaces_cnt = 1;
        }
        else if (config_setting_is_list(interfaces))
        {
            for (int i = 0; i < config_setting_length(interfaces); i++)
            {
                if (i >= MAX_INTERFACES)
                {
                    break;
                }

                const char* interface = config_setting_get_string_elem(interfaces, i);

                if (!interface)
                {
                    fprintf(stderr, "Invalid interface at index #%d.\n", i + 1);
                    config_destroy(&conf);
                    return EXIT_FAILURE;
                }

                if (!(cfg->interfaces[cfg->interfaces_cnt] = strdup(interface))) goto no_memory;

                cfg->interfaces_cnt++;
            }
        }
        else
        {
            const char* interface;

            if (config_lookup_string(&conf, "interface", &interface) == CONFIG_TRUE)
            {
                if (cfg->interfaces[0])
                {
                    free(cfg->interfaces[0]);
                    cfg->interfaces[0] = NULL;
                }

                if (!(cfg->interfaces[0] = strdup(interface))) goto no_memory;

                cfg->interfaces_cnt = 1;
            }
        }
    }
    else if (overrides && overrides->interface)
    {
        if (cfg->interfaces[0])
        {
            free(cfg->interfaces[0]);
            cfg->interfaces[0] = NULL;
        }

        if (!(cfg->interfaces[0] = strdup(overrides->interface))) goto no_memory;
        cfg->interfaces_cnt = 1;
    }

    // Startup-only block map capacities.
    config_lookup_int(&conf, "block_max_entries", &cfg->block_max_entries);
    config_lookup_int(&conf, "block6_max_entries", &cfg->block6_max_entries);
    config_lookup_int(&conf, "preserve_blocks", &cfg->preserve_blocks);
    config_lookup_int(&conf, "block_snapshot_interval", &cfg->block_snapshot_interval);
    if (cfg->block_snapshot_interval < 0)
    {
        fprintf(stderr, "block_snapshot_interval must be nonnegative (seconds).\n");
        config_destroy(&conf);
        return EXIT_FAILURE;
    }
    config_lookup_int(&conf, "stats_rollup_interval", &cfg->stats_rollup_interval);
    if (cfg->stats_rollup_interval < 0 ||
        (cfg->stats_rollup_interval > 0 && cfg->stats_rollup_interval < 60))
    {
        fprintf(stderr, "stats_rollup_interval must be 0 (disabled) or >= 60 (seconds).\n");
        config_destroy(&conf);
        return EXIT_FAILURE;
    }
    config_lookup_int(&conf, "auto_subnet_ban_threshold", &cfg->auto_subnet_ban_threshold);
    if (cfg->auto_subnet_ban_threshold < -1 ||
        (cfg->auto_subnet_ban_threshold > 0 && cfg->auto_subnet_ban_threshold < 4) ||
        cfg->auto_subnet_ban_threshold > 256)
    {
        fprintf(stderr, "auto_subnet_ban_threshold must be -1 (auto), 0 (disabled), or 4..256.\n");
        config_destroy(&conf);
        return EXIT_FAILURE;
    }
    config_lookup_int(&conf, "auto_subnet_ban_time", &cfg->auto_subnet_ban_time);
    if (cfg->auto_subnet_ban_time < -1 ||
        (cfg->auto_subnet_ban_time > 0 && cfg->auto_subnet_ban_time < 60) ||
        cfg->auto_subnet_ban_time > 2592000)
    {
        fprintf(stderr, "auto_subnet_ban_time must be -1 (auto), 0 (disabled), or 60..2592000 (seconds).\n");
        config_destroy(&conf);
        return EXIT_FAILURE;
    }
    if (cfg->preserve_blocks < 0 || cfg->preserve_blocks > 2)
    {
        fprintf(stderr, "preserve_blocks must be 0, 1 or 2.\n");
        config_destroy(&conf);
        return EXIT_FAILURE;
    }
    if (cfg->block_max_entries < 0 || cfg->block6_max_entries < 0 ||
        cfg->block_max_entries > 1048576 || cfg->block6_max_entries > 1048576)
    {
        fprintf(stderr, "Block map capacities must be 0..1048576 (0 selects the memory tier).\n");
        config_destroy(&conf);
        return EXIT_FAILURE;
    }

    // Pin BPF maps.
    config_lookup_bool(&conf, "strict_attach", &cfg->strict_attach);

    const char *abuse_profile = NULL;
    if (config_lookup_string(&conf, "abuse_profile", &abuse_profile) == CONFIG_TRUE)
    {
        if (!strcmp(abuse_profile, "relaxed")) cfg->abuse_profile = 1;
        else if (!strcmp(abuse_profile, "balanced")) cfg->abuse_profile = 2;
        else if (!strcmp(abuse_profile, "strict")) cfg->abuse_profile = 3;
        else
        {
            fprintf(stderr, "Invalid abuse_profile '%s' (expected relaxed, balanced, or strict).\n", abuse_profile);
            config_destroy(&conf);
            return EXIT_FAILURE;
        }
#ifndef ENABLE_ABUSE_STRIKES
        fprintf(stderr, "[WARNING] 'abuse_profile' is set in config, but ENABLE_ABUSE_STRIKES is disabled in this build; ignoring.\n");
#endif
    }

    int pin_maps;

    if (config_lookup_bool(&conf, "pin_maps", &pin_maps) == CONFIG_TRUE || (overrides && overrides->pin_maps > -1))
    {
        if (overrides && overrides->pin_maps > -1)
        {
            cfg->pin_maps = overrides->pin_maps;
        }
        else
        {
            cfg->pin_maps = pin_maps;
        }
    }

    // Get auto update time.
    int update_time;

    if (config_lookup_int(&conf, "update_time", &update_time) == CONFIG_TRUE || (overrides && overrides->update_time > -1))
    {
        if (overrides && overrides->update_time > -1)
        {
            cfg->update_time = overrides->update_time;
        }
        else
        {
            cfg->update_time = update_time;
        }
    }

    // Get no stats.
    int no_stats;

    if (config_lookup_bool(&conf, "no_stats", &no_stats) == CONFIG_TRUE || (overrides && overrides->no_stats > -1))
    {
        if (overrides && overrides->no_stats > -1)
        {
            cfg->no_stats = overrides->no_stats;
        }
        else
        {
            cfg->no_stats = no_stats;
        }
    }

    // Stats per second.
    int stats_per_second;

    if (config_lookup_bool(&conf, "stats_per_second", &stats_per_second) == CONFIG_TRUE || (overrides && overrides->stats_per_second > -1))
    {
        if (overrides && overrides->stats_per_second > -1)
        {
            cfg->stats_per_second = overrides->stats_per_second;
        }
        else
        {
            cfg->stats_per_second = stats_per_second;
        }
    }

    // Get stdout update time.
    int stdout_update_time;

    if (config_lookup_int(&conf, "stdout_update_time", &stdout_update_time) == CONFIG_TRUE || (overrides && overrides->stdout_update_time > -1))
    {
        if (overrides && overrides->stdout_update_time > -1)
        {
            cfg->stdout_update_time = overrides->stdout_update_time;
        }
        else
        {
            cfg->stdout_update_time = stdout_update_time;
        }
    }

    setting = config_lookup(&conf, "my_ips");

    if (setting)
    {
        if (!config_setting_is_list(setting) || config_setting_length(setting) > MAX_MY_IPS)
        {
            fprintf(stderr, "my_ips must be a list with at most %d entries.\n", MAX_MY_IPS);
            config_destroy(&conf);
            return EXIT_FAILURE;
        }

        for (int i = 0; i < MAX_MY_IPS; i++)
        {
            free(cfg->my_ips[i]);
            cfg->my_ips[i] = NULL;
        }
        cfg->my_ips_cnt = 0;
        for (int i = 0; i < config_setting_length(setting); i++)
        {
            config_setting_t* elem = config_setting_get_elem(setting, i);
            const char* ip_str = (elem && config_setting_type(elem) == CONFIG_TYPE_STRING)
                ? config_setting_get_string(elem)
                : NULL;
            struct in_addr addr4;

            if (!ip_str || inet_pton(AF_INET, ip_str, &addr4) != 1)
            {
                fprintf(stderr, "Invalid IPv4 entry in my_ips at index #%d.\n", i + 1);
                config_destroy(&conf);
                return EXIT_FAILURE;
            }

            if (cfg->my_ips[cfg->my_ips_cnt])
            {
                free(cfg->my_ips[cfg->my_ips_cnt]);
            }
            if (!(cfg->my_ips[cfg->my_ips_cnt] = strdup(ip_str))) goto no_memory;
            cfg->my_ips_cnt++;
        }
    }

    setting = config_lookup(&conf, "my_ip6s");

    if (setting)
    {
        if (!config_setting_is_list(setting) || config_setting_length(setting) > MAX_MY_IP6S)
        {
            fprintf(stderr, "my_ip6s must be a list with at most %d entries.\n", MAX_MY_IP6S);
            config_destroy(&conf);
            return EXIT_FAILURE;
        }

        for (int i = 0; i < MAX_MY_IP6S; i++)
        {
            free(cfg->my_ip6s[i]);
            cfg->my_ip6s[i] = NULL;
        }
        cfg->my_ip6s_cnt = 0;
        for (int i = 0; i < config_setting_length(setting); i++)
        {
            config_setting_t* elem = config_setting_get_elem(setting, i);
            const char* ip6_str = (elem && config_setting_type(elem) == CONFIG_TYPE_STRING)
                ? config_setting_get_string(elem)
                : NULL;
            struct in6_addr addr6;

            if (!ip6_str || inet_pton(AF_INET6, ip6_str, &addr6) != 1)
            {
                fprintf(stderr, "Invalid IPv6 entry in my_ip6s at index #%d.\n", i + 1);
                config_destroy(&conf);
                return EXIT_FAILURE;
            }

            if (cfg->my_ip6s[cfg->my_ip6s_cnt])
            {
                free(cfg->my_ip6s[cfg->my_ip6s_cnt]);
            }
            if (!(cfg->my_ip6s[cfg->my_ip6s_cnt] = strdup(ip6_str))) goto no_memory;
            cfg->my_ip6s_cnt++;
        }
    }

    // Read filters.
    setting = config_lookup(&conf, "filters");

    if (setting && config_setting_is_list(setting))
    {
        cfg->filters_cnt = 0;
        for (int i = 0; i < MAX_FILTERS; i++)
        {
            set_filter_defaults(&cfg->filters[i]);
        }
        for (int i = 0; i < config_setting_length(setting); i++)
        {
            if (i >= MAX_FILTERS)
            {
                log_msg(cfg, 0, 1, "[WARNING] Exceeded maximum filters allowed (%d). Ignoring remaining rules...", MAX_FILTERS);
                break;
            }

            filter_rule_cfg_t* filter = &cfg->filters[i];

            config_setting_t* filter_cfg = config_setting_get_elem(setting, i);


            if (filter_cfg == NULL || config_setting_type(filter_cfg) != CONFIG_TYPE_GROUP)
            {
                fprintf(stderr, "Invalid filter at index #%d.\n", i + 1);
                config_destroy(&conf);
                return EXIT_FAILURE;
            }

            cfg->filters_cnt++;

            // Make sure filter is set.
            filter->set = 1;

            if (read_filter(filter, filter_cfg, i + 1) != 0)
            {
                config_destroy(&conf);
                return EXIT_FAILURE;
            }
        }
    }

    // Read IP range drops.
    setting = config_lookup(&conf, "ip_drop_ranges");
    if (setting && (!config_setting_is_list(setting) || config_setting_length(setting) > MAX_IP_RANGES))
    {
        fprintf(stderr, "Invalid ip_drop_ranges list. Maximum length is %d.\n", MAX_IP_RANGES);
        config_destroy(&conf);
        return EXIT_FAILURE;
    }

    if (setting && config_setting_is_list(setting))
    {
        clear_drop_ranges(cfg);
        int range_len = config_setting_length(setting);
        if (range_len > 0 && ensure_drop_ranges_cap(cfg, range_len) != 0) goto no_memory;
        for (int i = 0; i < range_len && i < MAX_IP_RANGES; i++)
        {
            const char* new_range = config_setting_get_string_elem(setting, i);

            if (!new_range)
            {
                fprintf(stderr, "Invalid ip_drop_ranges entry #%d.\n", i + 1);
                config_destroy(&conf);
                return EXIT_FAILURE;
            }

            if (!(cfg->drop_ranges[i] = strdup(new_range))) goto no_memory;

            cfg->drop_ranges_cnt++;
        }
        cfg->drop_ranges_inline_cnt = cfg->drop_ranges_cnt;
    }
    else if (cfg->drop_ranges_file)
    {
        // Overlay loads retain inline prefixes but replace the external suffix.
        while (cfg->drop_ranges_cnt > cfg->drop_ranges_inline_cnt)
            free(cfg->drop_ranges[--cfg->drop_ranges_cnt]);
    }

    const char* ranges_file = NULL;
    if (config_lookup_string(&conf, "ip_drop_ranges_file", &ranges_file) == CONFIG_TRUE)
    {
        free(cfg->drop_ranges_file);
        cfg->drop_ranges_file = NULL;
        if (ranges_file && *ranges_file)
        {
            if (!(cfg->drop_ranges_file = strdup(ranges_file))) goto no_memory;
        }
    }

    config_destroy(&conf);

    if (cfg->verbose < 0)
    {
        fprintf(stderr, "Invalid verbose level. verbose must be >= 0.\n");
        return EXIT_FAILURE;
    }
    if (cfg->update_time < 0 || cfg->stdout_update_time <= 0 || cfg->stdout_update_time > 3600000)
    {
        fprintf(stderr, "Invalid update interval. stdout_update_time must be 1..3600000 ms.\n");
        return EXIT_FAILURE;
    }
#ifndef ENABLE_IP_RANGE_DROP
    if (cfg->drop_ranges_cnt > 0 || (cfg->drop_ranges_file && *cfg->drop_ranges_file))
    {
        fprintf(stderr, "ip_drop_ranges / ip_drop_ranges_file requires ENABLE_IP_RANGE_DROP.\n");
        return EXIT_FAILURE;
    }
#endif
    if (cfg->drop_ranges_file && *cfg->drop_ranges_file)
    {
        FILE *rf = fopen(cfg->drop_ranges_file, "r");
        if (!rf)
        {
            fprintf(stderr, "Failed to open ip_drop_ranges_file '%s': %s\n",
                    cfg->drop_ranges_file, strerror(errno));
            return EXIT_FAILURE;
        }
        // Poll against the file we actually read, even if the path is replaced later.
        if (fstat(fileno(rf), &cfg->drop_ranges_stat))
        {
            fprintf(stderr, "Cannot stat ip_drop_ranges_file '%s': %s\n", cfg->drop_ranges_file, strerror(errno));
            fclose(rf);
            return EXIT_FAILURE;
        }
        char line[256];
        int lineno = 0;
        for (;;)
        {
            size_t len = 0;
            int ch;
            lineno++;
            while ((ch = getc_unlocked(rf)) != EOF && ch != '\n')
            {
                if (!ch || len == sizeof(line) - 2)
                {
                    fprintf(stderr, "NUL byte or oversized line at %s:%d\n", cfg->drop_ranges_file, lineno);
                    fclose(rf);
                    return EXIT_FAILURE;
                }
                line[len++] = (char)ch;
            }
            if (ch == EOF && !len) break;
            line[len] = '\0';
            char *hash = strchr(line, '#');
            if (hash) *hash = '\0';
            char *p = line;
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
            char *end = p + strlen(p);
            while (end > p && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n'))
                *--end = '\0';
            if (!*p) continue;
            if (!is_valid_drop_range(p))
            {
                fprintf(stderr, "Invalid IP drop range '%s' at %s:%d\n",
                        p, cfg->drop_ranges_file, lineno);
                fclose(rf);
                return EXIT_FAILURE;
            }
            if (cfg->drop_ranges_cnt >= MAX_IP_RANGES)
            {
                fprintf(stderr, "Combined ip_drop_ranges exceeds MAX_IP_RANGES (%d) at %s:%d\n",
                        MAX_IP_RANGES, cfg->drop_ranges_file, lineno);
                fclose(rf);
                return EXIT_FAILURE;
            }
            if (ensure_drop_ranges_cap(cfg, cfg->drop_ranges_cnt + 1) != 0 ||
                !(cfg->drop_ranges[cfg->drop_ranges_cnt] = strdup(p)))
            {
                fclose(rf);
                fprintf(stderr, "Out of memory reading configuration.\n");
                return EXIT_FAILURE;
            }
            cfg->drop_ranges_cnt++;
        }
        int rerr = ferror(rf);
        fclose(rf);
        if (rerr || ranges_file_changed(cfg))
        {
            fprintf(stderr, "Read error or concurrent change in ip_drop_ranges_file '%s'.\n", cfg->drop_ranges_file);
            return EXIT_FAILURE;
        }
    }
#ifndef ENABLE_ARP_FILTER
    if (cfg->my_ips_cnt > 0)
    {
        fprintf(stderr, "my_ips requires ENABLE_ARP_FILTER.\n");
        return EXIT_FAILURE;
    }
#endif
#if !defined(ENABLE_IPV6) || !defined(ENABLE_NDP_FILTER)
    if (cfg->my_ip6s_cnt > 0)
    {
        fprintf(stderr, "my_ip6s requires ENABLE_IPV6 and ENABLE_NDP_FILTER.\n");
        return EXIT_FAILURE;
    }
#endif
    for (int i = 0; i < cfg->filters_cnt; i++)
    {
        filter_rule_cfg_t *filter = &cfg->filters[i];
#ifndef ENABLE_FILTERS
        if (filter->enabled)
        {
            fprintf(stderr, "Enabled filter #%d requires ENABLE_FILTERS.\n", i + 1);
            return EXIT_FAILURE;
        }
#endif
        if (validate_filter(filter) != 0)
        {
            fprintf(stderr, "Invalid address, port, or scalar in filter #%d.\n", i + 1);
            return EXIT_FAILURE;
        }
    }
    for (int i = 0; i < cfg->drop_ranges_cnt; i++)
    {
        if (cfg->drop_ranges[i] && !is_valid_drop_range(cfg->drop_ranges[i]))
        {
            fprintf(stderr, "Invalid IP drop range: %s\n", cfg->drop_ranges[i]);
            return EXIT_FAILURE;
        }
    }
    return EXIT_SUCCESS;

no_memory:
    fprintf(stderr, "Out of memory reading configuration.\n");
    config_destroy(&conf);
    return EXIT_FAILURE;
}

int validate_filter(const filter_rule_cfg_t *filter)
{
#ifndef ENABLE_IPV6
    if (filter->ip.src_ip6 || filter->ip.dst_ip6) return EXIT_FAILURE;
#endif
#ifndef ENABLE_RL_IP
    if (filter->ip_pps >= 0 || filter->ip_bps >= 0) return EXIT_FAILURE;
#endif
#ifndef ENABLE_RL_FLOW
    if (filter->flow_pps >= 0 || filter->flow_bps >= 0) return EXIT_FAILURE;
#endif
#ifndef ENABLE_ALLOW_CACHE
    if (filter->allow_time > 0) return EXIT_FAILURE;
#endif
#ifdef ENABLE_IPV6
    // A missing counterpart would silently wildcard one direction in one family.
    if ((filter->ip.src_ip || filter->ip.dst_ip) && (filter->ip.src_ip6 || filter->ip.dst_ip6) &&
        (!!filter->ip.src_ip != !!filter->ip.src_ip6 || !!filter->ip.dst_ip != !!filter->ip.dst_ip6))
    {
        fprintf(stderr, "Asymmetric IPv4/IPv6 conditions. Split the rule by address family.\n");
        return EXIT_FAILURE;
    }
#endif
    // L4 subconditions are ignored by the matcher unless their protocol is enabled.
    if ((filter->tcp.enabled == 1) + (filter->udp.enabled == 1) + (filter->icmp.enabled == 1) > 1 ||
        (filter->tcp.enabled != 1 && (filter->tcp.sport || filter->tcp.dport ||
         filter->tcp.urg >= 0 || filter->tcp.ack >= 0 || filter->tcp.rst >= 0 || filter->tcp.psh >= 0 ||
         filter->tcp.syn >= 0 || filter->tcp.fin >= 0 || filter->tcp.ece >= 0 || filter->tcp.cwr >= 0)) ||
        (filter->udp.enabled != 1 && (filter->udp.sport || filter->udp.dport)) ||
        (filter->icmp.enabled != 1 && (filter->icmp.code >= 0 || filter->icmp.type >= 0)))
    {
        return EXIT_FAILURE;
    }
    if ((filter->ip.src_ip && !parse_ip_range(filter->ip.src_ip).success) ||
        (filter->ip.dst_ip && !parse_ip_range(filter->ip.dst_ip).success) ||
        (filter->ip.src_ip6 && !parse_ip6_range(filter->ip.src_ip6).success) ||
        (filter->ip.dst_ip6 && !parse_ip6_range(filter->ip.dst_ip6).success) ||
        (filter->tcp.sport && !parse_port_range(filter->tcp.sport).success) ||
        (filter->tcp.dport && !parse_port_range(filter->tcp.dport).success) ||
        (filter->udp.sport && !parse_port_range(filter->udp.sport).success) ||
        (filter->udp.dport && !parse_port_range(filter->udp.dport).success) ||
        filter->action < 0 || filter->action > 1 ||
        filter->enabled < -1 || filter->enabled > 1 ||
        filter->log < -1 || filter->log > 1 ||
        filter->tcp.enabled < -1 || filter->tcp.enabled > 1 ||
        filter->udp.enabled < -1 || filter->udp.enabled > 1 ||
        filter->icmp.enabled < -1 || filter->icmp.enabled > 1 ||
        filter->tcp.urg < -1 || filter->tcp.urg > 1 ||
        filter->tcp.ack < -1 || filter->tcp.ack > 1 ||
        filter->tcp.rst < -1 || filter->tcp.rst > 1 ||
        filter->tcp.psh < -1 || filter->tcp.psh > 1 ||
        filter->tcp.syn < -1 || filter->tcp.syn > 1 ||
        filter->tcp.fin < -1 || filter->tcp.fin > 1 ||
        filter->tcp.ece < -1 || filter->tcp.ece > 1 ||
        filter->tcp.cwr < -1 || filter->tcp.cwr > 1 ||
        filter->block_time < 0 || filter->block_time > XDP_MAX_BLOCK_TIME ||
        filter->allow_time < 0 || filter->allow_time > 65535 ||
        filter->ip_pps < -1 || filter->ip_bps < -1 ||
        filter->flow_pps < -1 || filter->flow_bps < -1 ||
        filter->ip.min_ttl < -1 || filter->ip.min_ttl > 255 ||
        filter->ip.max_ttl < -1 || filter->ip.max_ttl > 255 ||
        filter->ip.tos < -1 || filter->ip.tos > 255 ||
        filter->ip.min_len < -1 || filter->ip.min_len > 65535 ||
        filter->ip.max_len < -1 || filter->ip.max_len > 65535 ||
        filter->icmp.code < -1 || filter->icmp.code > 255 ||
        filter->icmp.type < -1 || filter->icmp.type > 255 ||
        (filter->ip.min_ttl > -1 && filter->ip.max_ttl > -1 && filter->ip.min_ttl > filter->ip.max_ttl) ||
        (filter->ip.min_len > -1 && filter->ip.max_len > -1 && filter->ip.min_len > filter->ip.max_len))
    {
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

static void write_filter(config_setting_t *filter_cfg, const filter_rule_cfg_t *filter)
{
    for (size_t j = 0; j < sizeof(rule_fields) / sizeof(rule_fields[0]); j++)
    {
        const char *name = rule_fields[j].name;
        const char *src = (const char *)filter + rule_fields[j].offset;
        switch (rule_fields[j].kind)
        {
            case FIELD_BOOL:
            {
                int val = *(const int *)src;
                if (val > -1)
                {
                    config_setting_t *s = config_setting_add(filter_cfg, name, CONFIG_TYPE_BOOL);
                    if (s) config_setting_set_bool(s, val);
                }
                break;
            }
            case FIELD_INT:
            {
                int val = *(const int *)src;
                if (rule_fields[j].offset == offsetof(filter_rule_cfg_t, block_time) && filter->action != 0)
                    break;
                if (rule_fields[j].offset == offsetof(filter_rule_cfg_t, allow_time) &&
                    (filter->action == 0 || val <= 0))
                    break;
                if (val > -1)
                {
                    config_setting_t *s = config_setting_add(filter_cfg, name, CONFIG_TYPE_INT);
                    if (s) config_setting_set_int(s, val);
                }
                break;
            }
            case FIELD_RATE:
            {
                s64 val = *(const s64 *)src;
                if (val > -1)
                {
                    config_setting_t *s = config_setting_add(filter_cfg, name, CONFIG_TYPE_INT64);
                    if (s) config_setting_set_int64(s, val);
                }
                break;
            }
            case FIELD_STRING:
            case FIELD_PORT:
            {
                const char *val = *(const char * const *)src;
                if (val)
                {
                    config_setting_t *s = config_setting_add(filter_cfg, name, CONFIG_TYPE_STRING);
                    if (s) config_setting_set_string(s, val);
                }
                break;
            }
        }
    }
}

/**
 * Saves config to file system.
 *
 * @param cfg A pointer to the config.
 * @param file_path The file path to store the config into.
 *
 * @return CFG_DIR_SYNC_FAILED means rename succeeded but durability is uncertain.
 */
enum cfg_save_result prepare_cfg_save(config__t* cfg, const char* file_path, cfg_save_staged_t* staged)
{
    memset(staged, 0, sizeof(*staged));
    config_t conf;
    config_setting_t *root, *setting;

    config_init(&conf);
    root = config_root_setting(&conf);

    // Add verbose.
    setting = config_setting_add(root, "verbose", CONFIG_TYPE_INT);
    config_setting_set_int(setting, cfg->verbose);

    // Add log file.
    setting = config_setting_add(root, "log_file", CONFIG_TYPE_STRING);
    config_setting_set_string(setting, cfg->log_file ? cfg->log_file : "");

    // Add interface(s).
    if (cfg->interfaces_cnt > 0)
    {
        if (cfg->interfaces_cnt > 1)
        {
            setting = config_setting_add(root, "interface", CONFIG_TYPE_LIST);

            for (int i = 0; i < cfg->interfaces_cnt; i++)
            {
                const char* interface = cfg->interfaces[i];

                if (!interface)
                {
                    fprintf(stderr, "Invalid interface at index #%d.\n", i + 1);
                    config_destroy(&conf);
                    return CFG_SAVE_FAILED;
                }

                config_setting_t* setting_interface = config_setting_add(setting, NULL, CONFIG_TYPE_STRING);
                config_setting_set_string(setting_interface, interface);
            }
        }
        else
        {
            const char* interface = cfg->interfaces[0];

            if (interface)
            {
                setting = config_setting_add(root, "interface", CONFIG_TYPE_STRING);
                config_setting_set_string(setting, interface);
            }
        }
    }

    // Add pin maps.
    setting = config_setting_add(root, "strict_attach", CONFIG_TYPE_BOOL);
    config_setting_set_bool(setting, cfg->strict_attach);

    setting = config_setting_add(root, "pin_maps", CONFIG_TYPE_BOOL);
    config_setting_set_bool(setting, cfg->pin_maps);
    setting = config_setting_add(root, "block_max_entries", CONFIG_TYPE_INT);
    config_setting_set_int(setting, cfg->block_max_entries);
    setting = config_setting_add(root, "block6_max_entries", CONFIG_TYPE_INT);
    config_setting_set_int(setting, cfg->block6_max_entries);
    setting = config_setting_add(root, "preserve_blocks", CONFIG_TYPE_INT);
    config_setting_set_int(setting, cfg->preserve_blocks);
    setting = config_setting_add(root, "block_snapshot_interval", CONFIG_TYPE_INT);
    config_setting_set_int(setting, cfg->block_snapshot_interval);
    if (cfg->stats_rollup_interval > 0)
    {
        setting = config_setting_add(root, "stats_rollup_interval", CONFIG_TYPE_INT);
        config_setting_set_int(setting, cfg->stats_rollup_interval);
    }
    if (abuse_profile_name(cfg->abuse_profile))
    {
        setting = config_setting_add(root, "abuse_profile", CONFIG_TYPE_STRING);
        config_setting_set_string(setting, abuse_profile_name(cfg->abuse_profile));
    }
    if (cfg->auto_subnet_ban_threshold >= 0)
    {
        setting = config_setting_add(root, "auto_subnet_ban_threshold", CONFIG_TYPE_INT);
        config_setting_set_int(setting, cfg->auto_subnet_ban_threshold);
    }
    if (cfg->auto_subnet_ban_time >= 0)
    {
        setting = config_setting_add(root, "auto_subnet_ban_time", CONFIG_TYPE_INT);
        config_setting_set_int(setting, cfg->auto_subnet_ban_time);
    }

    // Add update time.
    setting = config_setting_add(root, "update_time", CONFIG_TYPE_INT);
    config_setting_set_int(setting, cfg->update_time);

    // Add no stats.
    setting = config_setting_add(root, "no_stats", CONFIG_TYPE_BOOL);
    config_setting_set_bool(setting, cfg->no_stats);

    // Add stats per second.
    setting = config_setting_add(root, "stats_per_second", CONFIG_TYPE_BOOL);
    config_setting_set_bool(setting, cfg->stats_per_second);

    // Add stdout update time.
    setting = config_setting_add(root, "stdout_update_time", CONFIG_TYPE_INT);
    config_setting_set_int(setting, cfg->stdout_update_time);

    // Add my IPs (local addresses — ARP/NDP whitelist source).
    config_setting_t* my_ips = config_setting_add(root, "my_ips", CONFIG_TYPE_LIST);

    if (my_ips)
    {
        for (int i = 0; i < cfg->my_ips_cnt && i < MAX_MY_IPS; i++)
        {
            const char* ip = cfg->my_ips[i];

            if (ip)
            {
                config_setting_t* elem = config_setting_add(my_ips, NULL, CONFIG_TYPE_STRING);

                if (elem)
                {
                    config_setting_set_string(elem, ip);
                }
            }
        }
    }

    // Add my IPv6s.
    config_setting_t* my_ip6s = config_setting_add(root, "my_ip6s", CONFIG_TYPE_LIST);

    if (my_ip6s)
    {
        for (int i = 0; i < cfg->my_ip6s_cnt && i < MAX_MY_IP6S; i++)
        {
            const char* ip6 = cfg->my_ip6s[i];

            if (ip6)
            {
                config_setting_t* elem = config_setting_add(my_ip6s, NULL, CONFIG_TYPE_STRING);

                if (elem)
                {
                    config_setting_set_string(elem, ip6);
                }
            }
        }
    }

    // Add filters.
    config_setting_t* filters = config_setting_add(root, "filters", CONFIG_TYPE_LIST);

    if (filters)
    {
        for (int i = 0; i < MAX_FILTERS; i++)
        {
            filter_rule_cfg_t* filter = &cfg->filters[i];

            if (!filter->set)
            {
                continue;
            }

            config_setting_t* filter_cfg = config_setting_add(filters, NULL, CONFIG_TYPE_GROUP);

            if (filter_cfg)
            {
                write_filter(filter_cfg, filter);
            }
        }
    }

    // Never publish a partial deny list. Save only inline ip_drop_ranges so
    // external ip_drop_ranges_file entries do not get duplicated into xdpfw.conf.
    enum cfg_save_result result = CFG_SAVE_FAILED;
    if (cfg->drop_ranges_file && *cfg->drop_ranges_file)
    {
        setting = config_setting_add(root, "ip_drop_ranges_file", CONFIG_TYPE_STRING);
        if (!setting || !config_setting_set_string(setting, cfg->drop_ranges_file)) goto done;
    }
    config_setting_t* ip_drop_ranges = config_setting_add(root, "ip_drop_ranges", CONFIG_TYPE_LIST);
    if (!ip_drop_ranges) goto done;
    int save_range_limit = (cfg->drop_ranges_file && *cfg->drop_ranges_file)
                               ? cfg->drop_ranges_inline_cnt : cfg->drop_ranges_cnt;
    for (int i = 0; cfg->drop_ranges && i < save_range_limit && i < cfg->drop_ranges_cnt; i++)
    {
        const char* range = cfg->drop_ranges[i];
        if (!range) continue;
        config_setting_t* elem = config_setting_add(ip_drop_ranges, NULL, CONFIG_TYPE_STRING);
        if (!elem || !config_setting_set_string(elem, range)) goto done;
    }

    // Never truncate a live config. Stage a complete sibling file under
    // the writer lock, preserving symlinks and the target's owner and mode.
    struct stat st;
    if (!realpath(file_path, staged->target) || stat(staged->target, &st) || !S_ISREG(st.st_mode) ||
        snprintf(staged->temp, sizeof(staged->temp), "%s.XXXXXX", staged->target) >= (int)sizeof(staged->temp))
        goto done;
    int fd = mkstemp(staged->temp);
    if (fd < 0) goto done;
    FILE *file = fdopen(fd, "w");
    if (file)
    {
        config_write(&conf, file);
        int failed = ferror(file) || fflush(file) || fchown(fd, st.st_uid, st.st_gid) ||
                     fchmod(fd, st.st_mode & 0777) || fsync(fd);
        if (fclose(file)) failed = 1;
        if (!failed)
        {
            staged->active = 1;
            result = CFG_SAVED;
        }
    }
    else close(fd);
    if (result == CFG_SAVE_FAILED) unlink(staged->temp);
done:
    config_destroy(&conf);
    return result;
}

void abort_cfg_save(cfg_save_staged_t *staged)
{
    if (!staged || !staged->active) return;
    unlink(staged->temp);
    staged->active = 0;
}

enum cfg_save_result commit_cfg_save(cfg_save_staged_t *staged)
{
    if (!staged || !staged->active) return CFG_SAVE_FAILED;
    enum cfg_save_result result = CFG_SAVE_FAILED;
    if (!rename(staged->temp, staged->target))
    {
        // The new file is visible. Never unlink the old temporary name
        // or suggest replaying the edit if syncing the directory fails.
        staged->active = 0;
        result = CFG_DIR_SYNC_FAILED;
        char dir_path[PATH_MAX];
        snprintf(dir_path, sizeof(dir_path), "%s", staged->target);
        const char *dir = ".";
        char *slash = strrchr(dir_path, '/');
        if (slash)
        {
            if (slash == dir_path) dir_path[1] = '\0';
            else *slash = '\0';
            dir = dir_path;
        }
        int dir_fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dir_fd >= 0)
        {
            if (!fsync(dir_fd)) result = CFG_SAVED;
            close(dir_fd);
        }
    }
    else
    {
        abort_cfg_save(staged);
    }
    return result;
}

enum cfg_save_result save_cfg(config__t* cfg, const char* file_path)
{
    cfg_save_staged_t staged;
    if (prepare_cfg_save(cfg, file_path, &staged) != CFG_SAVED) return CFG_SAVE_FAILED;
    return commit_cfg_save(&staged);
}

enum cfg_save_result prepare_cli_cfg(config__t *cfg, const char *path, cfg_save_staged_t *staged)
{
    enum cfg_save_result result = prepare_cfg_save(cfg, path, staged);
    if (result != CFG_SAVED)
        fprintf(stderr, "[ERROR] Failed to stage '%s'.\n", path);
    return result;
}

enum cfg_save_result commit_cli_cfg(const char *path, cfg_save_staged_t *staged)
{
    printf("Saving config...\n");
    enum cfg_save_result result = commit_cfg_save(staged);
    if (result == CFG_DIR_SYNC_FAILED)
        fprintf(stderr, "[ERROR] Live policy and '%s' updated, but directory sync failed. "
                        "Durability is uncertain. Check the file before retrying.\n", path);
    else if (result == CFG_SAVE_FAILED)
        fprintf(stderr, "[ERROR] Failed to replace '%s'.\n", path);
    return result;
}

enum cfg_save_result save_cli_cfg(config__t *cfg, const char *path)
{
    cfg_save_staged_t staged;
    if (prepare_cli_cfg(cfg, path, &staged) != CFG_SAVED) return CFG_SAVE_FAILED;
    return commit_cli_cfg(path, &staged);
}

/**
 * Sets the default values for a filter.
 *
 * @param filter A pointer to the filter.
 *
 * @return void
 */
void set_filter_defaults(filter_rule_cfg_t* filter)
{
    filter->set = 0;
    filter->enabled = 1;

    filter->log = 0;

    filter->action = 1;
    filter->block_time = 0;
    filter->allow_time = 0;

    filter->ip_pps = -1;
    filter->ip_bps = -1;
    filter->flow_pps = -1;
    filter->flow_bps = -1;

    if (filter->ip.src_ip)
    {
        free(filter->ip.src_ip);

        filter->ip.src_ip = NULL;
    }

    if (filter->ip.dst_ip)
    {
        free(filter->ip.dst_ip);

        filter->ip.dst_ip = NULL;
    }

    if (filter->ip.src_ip6)
    {
        free(filter->ip.src_ip6);

        filter->ip.src_ip6 = NULL;
    }

    if (filter->ip.dst_ip6)
    {
        free(filter->ip.dst_ip6);

        filter->ip.dst_ip6 = NULL;
    }

    filter->ip.min_ttl = -1;
    filter->ip.max_ttl = -1;

    filter->ip.min_len = -1;
    filter->ip.max_len = -1;

    filter->ip.tos = -1;

    filter->tcp.enabled = -1;

    if (filter->tcp.sport)
    {
        free(filter->tcp.sport);

        filter->tcp.sport = NULL;
    }

    if (filter->tcp.dport)
    {
        free(filter->tcp.dport);

        filter->tcp.dport = NULL;
    }

    filter->tcp.urg = -1;
    filter->tcp.ack = -1;
    filter->tcp.rst = -1;
    filter->tcp.psh = -1;
    filter->tcp.syn = -1;
    filter->tcp.fin = -1;
    filter->tcp.ece = -1;
    filter->tcp.cwr = -1;

    filter->udp.enabled = -1;

    if (filter->udp.sport)
    {
        free(filter->udp.sport);

        filter->udp.sport = NULL;
    }

    if (filter->udp.dport)
    {
        free(filter->udp.dport);

        filter->udp.dport = NULL;
    }

    filter->icmp.enabled = -1;
    filter->icmp.code = -1;
    filter->icmp.type = -1;
}

/**
 * Sets the config structure's default values.
 *
 * @param cfg A pointer to the config structure.
 *
 * @return void
 */
const char *abuse_profile_name(int profile)
{
    switch (profile)
    {
        case 1: return "relaxed";
        case 2: return "balanced";
        case 3: return "strict";
        default: return NULL;
    }
}

abuse_cfg_t abuse_cfg_for_profile(int profile)
{
    switch (profile)
    {
        case 1: return (abuse_cfg_t){
            .threshold = 14, .window_sec = 60, .block_time = 600,
            .escalate_cfg = ABUSE_ESCALATE_PACK(4, 1, 12, 6),
        };
        case 2: return (abuse_cfg_t){
            .threshold = 10, .window_sec = 60, .block_time = 1800,
            .escalate_cfg = ABUSE_ESCALATE_PACK(4, 2, 24, 72),
        };
        case 3: return (abuse_cfg_t){
            .threshold = 6, .window_sec = 120, .block_time = 3600,
            .escalate_cfg = ABUSE_ESCALATE_PACK(4, 2, 24, 168),
        };
        default:
            return (abuse_cfg_t){
                .threshold = ABUSE_STRIKE_THRESHOLD,
                .window_sec = ABUSE_STRIKE_WINDOW_SEC,
                .block_time = ABUSE_STRIKE_BLOCK_TIME,
                .escalate_cfg = ABUSE_ESCALATE_PACK(BAN_ESCALATE_MAX_LEVEL, BAN_ESCALATE_SHIFT,
                                                    BAN_ESCALATE_DECAY_HOURS, BAN_ESCALATE_MAX_HOURS),
            };
    }
}

subnet_ban_cfg_t effective_subnet_ban_cfg(const config__t *cfg)
{
    int profile = (cfg && cfg->abuse_profile) ? cfg->abuse_profile : ABUSE_PROFILE;
    int threshold, threshold6;
    switch (profile)
    {
        case 1:  threshold = 24; threshold6 = 8; break;
        case 3:  threshold = 10; threshold6 = 3; break;
        default: threshold = 16; threshold6 = 4; break;
    }
    // Default to 2x the profile's single-IP escalation ceiling so absorbing
    // covered temporary single-IP bans never shortens any automatic ban.
    abuse_cfg_t acfg = abuse_cfg_for_profile(cfg ? cfg->abuse_profile : 0);
    u32 max_h = ABUSE_ESCALATE_MAX_HOURS(acfg);
    u64 auto_sec = max_h ? (u64)max_h * 7200ULL : 172800ULL;
    if (auto_sec < 60ULL) auto_sec = 60ULL;
    if (auto_sec > 2592000ULL) auto_sec = 2592000ULL;

    subnet_ban_cfg_t out = {.threshold = threshold, .threshold6 = threshold6, .block_time = (u32)auto_sec};
    if (!cfg) return out;
    if (cfg->auto_subnet_ban_threshold == 0 || cfg->auto_subnet_ban_time == 0)
        return (subnet_ban_cfg_t){0, 0, 0};
    if (cfg->auto_subnet_ban_threshold > 0)
        out.threshold = out.threshold6 = cfg->auto_subnet_ban_threshold;
    if (cfg->auto_subnet_ban_time > 0) out.block_time = (u32)cfg->auto_subnet_ban_time;
    return out;
}

void set_cfg_defaults(config__t* cfg)
{
    cfg->verbose = 2;
    cfg->update_time = 0;
    cfg->strict_attach = 0;
    cfg->pin_maps = 1;
    cfg->block_max_entries = cfg->block6_max_entries = 0;
    cfg->preserve_blocks = 0;
    cfg->block_snapshot_interval = 600;
    cfg->stats_rollup_interval = 0;
    cfg->abuse_profile = 0;
    cfg->auto_subnet_ban_threshold = -1;
    cfg->auto_subnet_ban_time = -1;
    cfg->no_stats = 0;
    cfg->stats_per_second = 0;
    cfg->stdout_update_time = 10000;

    cfg->my_ips_cnt = 0;

    for (int i = 0; i < MAX_MY_IPS; i++)
    {
        if (cfg->my_ips[i])
        {
            free(cfg->my_ips[i]);
            cfg->my_ips[i] = NULL;
        }
    }

    cfg->my_ip6s_cnt = 0;

    for (int i = 0; i < MAX_MY_IP6S; i++)
    {
        if (cfg->my_ip6s[i])
        {
            free(cfg->my_ip6s[i]);
            cfg->my_ip6s[i] = NULL;
        }
    }

    if (cfg->log_file)
    {
        free(cfg->log_file);

        cfg->log_file = NULL;
    }

    cfg->log_file = strdup("/var/log/xdpfw.log");

    cfg->interfaces_cnt = 0;

    for (int i = 0; i < MAX_INTERFACES; i++)
    {
        char* interface = cfg->interfaces[i];

        if (!interface)
        {
            continue;
        }

        free(interface);

        cfg->interfaces[i] = NULL;
    }

    cfg->filters_cnt = 0;

    for (int i = 0; i < MAX_FILTERS; i++)
    {
        filter_rule_cfg_t* filter = &cfg->filters[i];

        set_filter_defaults(filter);
    }

    free(cfg->drop_ranges_file);
    cfg->drop_ranges_file = NULL;
    clear_drop_ranges(cfg);
}

void free_cfg(config__t *cfg)
{
    free(cfg->log_file);
    free(cfg->drop_ranges_file);
    for (int i = 0; i < MAX_INTERFACES; i++)
    {
        free(cfg->interfaces[i]);
    }
    for (int i = 0; i < MAX_MY_IPS; i++)
    {
        free(cfg->my_ips[i]);
    }
    for (int i = 0; i < MAX_MY_IP6S; i++)
    {
        free(cfg->my_ip6s[i]);
    }
    for (int i = 0; i < MAX_FILTERS; i++)
    {
        set_filter_defaults(&cfg->filters[i]);
    }
    clear_drop_ranges(cfg);
    memset(cfg, 0, sizeof(*cfg));
}

/**
 * Prints a filter rule.
 *
 * @param filter A pointer to the filter rule.
 * @param idx The current index.
 *
 * @return void
 */
void print_filter(filter_rule_cfg_t* filter, int idx)
{
    printf("\tFilter #%d\n", idx);
    printf("\t\tEnabled => %d\n", filter->enabled);
    printf("\t\tLog => %d\n\n", filter->log);

    printf("\t\tAction => %d (0 = Block, 1 = Allow)\n", filter->action);
    printf("\t\tBlock Time => %d\n\n", filter->block_time);
    printf("\t\tAllow Time => %d\n\n", filter->allow_time);

    printf("\t\tIP PPS => %lld\n", filter->ip_pps);
    printf("\t\tIP BPS => %lld\n", filter->ip_bps);

    printf("\t\tFlow PPS => %lld\n", filter->flow_pps);
    printf("\t\tFlow BPS => %lld\n", filter->flow_bps);

    printf("\t\tMin Packet Length => %d\n", filter->ip.min_len);
    printf("\t\tMax Packet Length => %d\n\n", filter->ip.max_len);

    // IP Options.
    const char* src_ip = "N/A";

    if (filter->ip.src_ip)
    {
        src_ip = filter->ip.src_ip;
    }

    const char* dst_ip = "N/A";

    if (filter->ip.dst_ip)
    {
        dst_ip = filter->ip.dst_ip;
    }

    const char* src_ip6 = "N/A";

    if (filter->ip.src_ip6)
    {
        src_ip6 = filter->ip.src_ip6;
    }

    const char* dst_ip6 = "N/A";

    if (filter->ip.dst_ip6)
    {
        dst_ip6 = filter->ip.dst_ip6;
    }

    printf("\t\tIP Options\n");

    printf("\t\t\tSource IPv4 => %s\n", src_ip);
    printf("\t\t\tDestination IPv4 => %s\n", dst_ip);
    printf("\t\t\tSource IPv6 => %s\n", src_ip6);
    printf("\t\t\tDestination IPv6 => %s\n", dst_ip6);

    printf("\t\t\tMin TTL => %d\n", filter->ip.min_ttl);
    printf("\t\t\tMax TTL => %d\n", filter->ip.max_ttl);

    printf("\t\t\tTOS => %d\n\n", filter->ip.tos);

    // TCP Options.
    const char* tcp_sport = "N/A";

    if (filter->tcp.sport)
    {
        tcp_sport = filter->tcp.sport;
    }

    const char* tcp_dport = "N/A";

    if (filter->tcp.dport)
    {
        tcp_dport = filter->tcp.dport;
    }

    printf("\t\tTCP Options\n");

    printf("\t\t\tTCP Enabled => %d\n", filter->tcp.enabled);
    printf("\t\t\tTCP Source Port => %s\n", tcp_sport);
    printf("\t\t\tTCP Destination Port => %s\n", tcp_dport);
    printf("\t\t\tTCP URG Flag => %d\n", filter->tcp.urg);
    printf("\t\t\tTCP ACK Flag => %d\n", filter->tcp.ack);
    printf("\t\t\tTCP RST Flag => %d\n", filter->tcp.rst);
    printf("\t\t\tTCP PSH Flag => %d\n", filter->tcp.psh);
    printf("\t\t\tTCP SYN Flag => %d\n", filter->tcp.syn);
    printf("\t\t\tTCP FIN Flag => %d\n", filter->tcp.fin);
    printf("\t\t\tTCP ECE Flag => %d\n", filter->tcp.ece);
    printf("\t\t\tTCP CWR Flag => %d\n\n", filter->tcp.cwr);

    // UDP Options.
    const char* udp_sport = "N/A";

    if (filter->udp.sport)
    {
        udp_sport = filter->udp.sport;
    }

    const char* udp_dport = "N/A";

    if (filter->udp.dport)
    {
        udp_dport = filter->udp.dport;
    }

    printf("\t\tUDP Options\n");

    printf("\t\t\tUDP Enabled => %d\n", filter->udp.enabled);
    printf("\t\t\tUDP Source Port => %s\n", udp_sport);
    printf("\t\t\tUDP Destination Port => %s\n\n", udp_dport);

    // ICMP Options.
    printf("\t\tICMP Options\n");

    printf("\t\t\tICMP Enabled => %d\n", filter->icmp.enabled);
    printf("\t\t\tICMP Code => %d\n", filter->icmp.code);
    printf("\t\t\tICMP Type => %d\n", filter->icmp.type);
}

/**
 * Prints config settings.
 *
 * @param cfg A pointer to the config structure.
 *
 * @return void
 */
void print_cfg(config__t* cfg)
{
    audit_config(cfg);
    const char* log_file = "N/A";

    if (cfg->log_file != NULL)
    {
        log_file = cfg->log_file;
    }

    printf("Printing config...\n");
    printf("General Settings\n");
    printf("\tVerbose => %d\n", cfg->verbose);
    printf("\tLog File => %s\n", log_file);
    printf("\tStrict Attach => %d\n", cfg->strict_attach);
    printf("\tPin BPF Maps => %d\n", cfg->pin_maps);
    printf("\tBlock capacity (IPv4 / IPv6) => %d / %d\n",
           cfg->block_max_entries ?: MAX_BLOCK, cfg->block6_max_entries ?: MAX_BLOCK);
    printf("\tPreserve Blocks => %d\n", cfg->preserve_blocks);
    printf("\tBlock Snapshot Interval (s) => %d\n", cfg->block_snapshot_interval);
    printf("\tStats Rollup Interval (s) => %d\n", cfg->stats_rollup_interval);
    {
#ifdef ENABLE_IP_RANGE_DROP
        subnet_ban_cfg_t sb = effective_subnet_ban_cfg(cfg);
        if (sb.threshold > 0)
#ifdef ENABLE_IPV6
            printf("\tAuto Subnet Ban (/24, /64) => threshold=%d/%d, time=%us\n",
                   sb.threshold, sb.threshold6, sb.block_time);
#else
            printf("\tAuto Subnet Ban (/24) => threshold=%d, time=%us\n", sb.threshold, sb.block_time);
#endif
        else
            printf("\tAuto Subnet Ban => disabled\n");
#else
        printf("\tAuto Subnet Ban => unavailable (ENABLE_IP_RANGE_DROP disabled)\n");
#endif
    }
    {
        const char *ap_name = abuse_profile_name(cfg->abuse_profile);
        const char *def_name = abuse_profile_name(ABUSE_PROFILE);
        abuse_cfg_t ap_cfg = abuse_cfg_for_profile(cfg->abuse_profile);
        printf("\tAbuse Profile => %s%s (threshold=%u, window=%us, block=%us)\n",
               ap_name ? ap_name : (def_name ? def_name : "custom"),
               ap_name ? "" : " (default)",
               ap_cfg.threshold, ap_cfg.window_sec, ap_cfg.block_time);
    }
    printf("\tUpdate Time => %d\n", cfg->update_time);
    printf("\tNo Stats => %d\n", cfg->no_stats);
    printf("\tStats Per Second => %d\n", cfg->stats_per_second);
    printf("\tStdout Update Time => %d\n\n", cfg->stdout_update_time);

    printf("Interfaces\n");

    if (cfg->interfaces_cnt > 0)
    {
        for (int i = 0; i < cfg->interfaces_cnt; i++)
        {
            const char* interface = cfg->interfaces[i];

            if (!interface)
            {
                continue;
            }

            printf("\t- %s\n", interface);
        }

        printf("\n");
    }
    else
    {
        printf("\t- None\n\n");
    }

    printf("My IPs (IPv4)\n");

    if (cfg->my_ips_cnt > 0)
    {
        for (int i = 0; i < cfg->my_ips_cnt; i++)
            if (cfg->my_ips[i]) printf("\t- %s\n", cfg->my_ips[i]);
        printf("\n");
    }
    else printf("\t- None\n\n");

    printf("My IPs (IPv6)\n");

    if (cfg->my_ip6s_cnt > 0)
    {
        for (int i = 0; i < cfg->my_ip6s_cnt; i++)
            if (cfg->my_ip6s[i]) printf("\t- %s\n", cfg->my_ip6s[i]);
        printf("\n");
    }
    else printf("\t- None\n\n");

    printf("Filters\n");

    if (cfg->filters_cnt > 0)
    {
        for (int i = 0; i < cfg->filters_cnt; i++)
        {
            filter_rule_cfg_t *filter = &cfg->filters[i];

            if (!filter->set)
            {
                break;
            }

            print_filter(filter, i + 1);

            printf("\n\n");
        }

        printf("\n");
    }
    else
    {
        printf("\t- None\n\n");
    }

    if (cfg->drop_ranges_file && *cfg->drop_ranges_file)
    {
        printf("IP Drop Ranges File => %s\n", cfg->drop_ranges_file);
    }

    printf("IP Drop Ranges\n");

    if (cfg->drop_ranges_cnt > 0)
    {
        for (int i = 0; i < cfg->drop_ranges_cnt; i++)
        {
            const char* range = cfg->drop_ranges[i];

            if (!range)
            {
                continue;
            }

            printf("\t- %s\n", range);
        }
    }
    else
    {
        printf("\t- None\n");
    }
}

/**
 * Retrieves next available filter index.
 *
 * @param cfg A pointer to the config structure.
 *
 * @return The next available index or -1 if there are no available indexes.
 */
int get_next_filter_idx(config__t* cfg)
{
    for (int i = 0; i < MAX_FILTERS; i++)
    {
        filter_rule_cfg_t* filter = &cfg->filters[i];

        if (filter->set)
        {
            continue;
        }

        return i;
    }

    return -1;
}

// CLI edits start from the packed list loaded from disk. Compare network
// prefixes so host bits and equivalent spellings do not create duplicates.
int edit_config_range(config__t *cfg, const char *text, int add)
{
    if (!text) return -1;
    int is_v6 = (strchr(text, ':') != NULL);
    ip_range_t range4 = {0};
    u32 mask4 = 0;
#ifdef ENABLE_IPV6
    ip6_range_t range6 = {0};
    if (is_v6)
    {
        range6 = parse_ip6_range(text);
        if (!range6.success) return -1;
        ipv6_mask_prefix(range6.ip, range6.cidr);
    }
    else
#else
    if (is_v6) return -1;
#endif
    {
        range4 = parse_ip_range(text);
        if (!range4.success) return -1;
        mask4 = ipv4_mask_be(range4.cidr);
    }

    int has_file = (cfg->drop_ranges_file && *cfg->drop_ranges_file);
    int inline_cnt = has_file ? cfg->drop_ranges_inline_cnt : cfg->drop_ranges_cnt;
    int ext_cnt = cfg->drop_ranges_cnt - inline_cnt;
    int kept = 0;
    for (int i = 0; i < inline_cnt; i++)
    {
        char *entry = cfg->drop_ranges[i];
        int matched = 0;
        if (entry && ((strchr(entry, ':') != NULL) == is_v6))
        {
#ifdef ENABLE_IPV6
            if (is_v6)
            {
                ip6_range_t cur6 = parse_ip6_range(entry);
                if (cur6.success && cur6.cidr == range6.cidr)
                {
                    ipv6_mask_prefix(cur6.ip, cur6.cidr);
                    if (memcmp(cur6.ip, range6.ip, sizeof(cur6.ip)) == 0) matched = 1;
                }
            }
            else
#endif
            {
                ip_range_t cur4 = parse_ip_range(entry);
                if (cur4.success && cur4.cidr == range4.cidr &&
                    (cur4.ip & mask4) == (range4.ip & mask4))
                {
                    matched = 1;
                }
            }
        }
        if (matched)
        {
            if (add) return 0;
            free(entry);
            continue;
        }
        cfg->drop_ranges[kept++] = entry;
    }
    if (add)
    {
        if (kept + ext_cnt >= MAX_IP_RANGES) return -1;
        if (ensure_drop_ranges_cap(cfg, kept + ext_cnt + 1) != 0) return -1;
        char *dup = strdup(text);
        if (!dup) return -1;
        if (ext_cnt > 0)
            memmove(&cfg->drop_ranges[kept + 1], &cfg->drop_ranges[inline_cnt],
                    (size_t)ext_cnt * sizeof(cfg->drop_ranges[0]));
        cfg->drop_ranges[kept++] = dup;
    }
    else if (ext_cnt > 0 && kept != inline_cnt)
    {
        memmove(&cfg->drop_ranges[kept], &cfg->drop_ranges[inline_cnt],
                (size_t)ext_cnt * sizeof(cfg->drop_ranges[0]));
    }
    int total = kept + ext_cnt;
    for (int i = total; i < cfg->drop_ranges_cnt; i++) cfg->drop_ranges[i] = NULL;
    cfg->drop_ranges_inline_cnt = kept;
    cfg->drop_ranges_cnt = total;
    return 0;
}

void warn_unsaved_filters(const char *path)
{
    fprintf(stderr, "[WARNING] With --ephemeral, mode 0 rebuilds live filters from '%s' without saving and discards prior unsaved CLI edits. "
                    "A successful reload, including one triggered by editing unrelated settings, replaces unsaved rules.\n", path);
}
