#pragma once

#include <common/all.h>

#include <stdio.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <limits.h>
#include <libconfig.h>
#include <string.h>

#include <arpa/inet.h>
#include <ifaddrs.h>

#include <loader/utils/helpers.h>

#define CONFIG_DEFAULT_PATH "/etc/xdpfw/xdpfw.conf"

struct filter_rule_ip_opts
{
    char* src_ip;
    char* dst_ip;

    char* src_ip6;
    char* dst_ip6;

    int min_ttl;
    int max_ttl;

    int min_len;
    int max_len;

    int tos;
} typedef filter_rule_ip_opts_t;

struct filter_rule_filter_tcp
{
    int enabled;

    char* sport;
    char* dport;

    int urg;
    int ack;
    int rst;
    int psh;
    int syn;
    int fin;
    int ece;
    int cwr;
} typedef filter_rule_filter_tcp_t;

struct filter_rule_filter_udp
{
    int enabled;

    char* sport;
    char* dport;
} typedef filter_rule_filter_udp_t;

struct filter_rule_filter_icmp
{
    int enabled;

    int code;
    int type;
} typedef filter_rule_filter_icmp_t;

struct filter_rule_cfg
{
    int set;
    int log;
    int enabled;

    int action;
    int block_time;

    int allow_time;          // Eligible TCP/UDP cache lifetime in seconds (0 disables caching).

    s64 ip_pps;
    s64 ip_bps;

    s64 flow_pps;
    s64 flow_bps;

    filter_rule_ip_opts_t ip;

    filter_rule_filter_tcp_t tcp;
    filter_rule_filter_udp_t udp;
    filter_rule_filter_icmp_t icmp;
} typedef filter_rule_cfg_t;

struct config
{
    int verbose;
    char *log_file;
    int strict_attach;
    unsigned int pin_maps : 1;
    int update_time;
    int block_max_entries, block6_max_entries;
    int preserve_blocks;
    int block_snapshot_interval;
    int stats_rollup_interval;
    int abuse_profile; // 0 = compile-time default, 1 = relaxed, 2 = balanced, 3 = strict
    int auto_subnet_ban_threshold; // -1 = profile auto, 0 = off, 4..256 = IPv4 /24 active bans
    int auto_subnet_ban_time;      // -1 = profile auto, 0 = off, 60..2592000 = seconds
    unsigned int no_stats : 1;
    unsigned int stats_per_second : 1;
    int stdout_update_time;

    int interfaces_cnt;
    char* interfaces[MAX_INTERFACES];

    int my_ips_cnt;
    char* my_ips[MAX_MY_IPS];

    int my_ip6s_cnt;
    char* my_ip6s[MAX_MY_IP6S];

    int filters_present;
    int filters_cnt;
    filter_rule_cfg_t filters[MAX_FILTERS];

    char* drop_ranges_file;
    struct stat drop_ranges_stat;
    int drop_ranges_inline_cnt;
    int drop_ranges_cnt;
    int drop_ranges_cap;
    char** drop_ranges;
} typedef config__t; // config_t is taken by libconfig -.-

struct config_overrides
{
    int verbose;
    const char* log_file;
    const char* interface;
    int require_filters; // Preserve a live policy unless filters = () explicitly clears it.
    int pin_maps;
    int update_time;
    int no_stats;
    int stats_per_second;
    int stdout_update_time;
} typedef config_overrides_t;

// getifaddrs() can report an IPv4 address label (eth0:1) in place of
// the interface name. Only fold labels when checking local addresses.
static inline int address_on_target(const config__t *cfg, const struct ifaddrs *ifa)
{
    const char *name = ifa->ifa_name;
    if (!name || !ifa->ifa_addr) return 0;
    for (int i = 0; i < cfg->interfaces_cnt; i++)
    {
        const char *target = cfg->interfaces[i];
        if (!target || !*target) continue;
        size_t len = strlen(target);
        if (strncmp(target, name, len)) continue;
        if (!name[len]) return 1;
        if (ifa->ifa_addr->sa_family == AF_INET && name[len] == ':' && name[len + 1]) return 1;
    }
    return 0;
}

void set_cfg_defaults(config__t *cfg);
void free_cfg(config__t *cfg);
void set_filter_defaults(filter_rule_cfg_t* filter);

void print_cfg(config__t* cfg);
void print_filter(filter_rule_cfg_t* filter, int idx);

int load_cfg(config__t *cfg, const char* cfg_file, int load_defaults, config_overrides_t* overrides);
enum cfg_save_result { CFG_SAVED, CFG_SAVE_FAILED, CFG_DIR_SYNC_FAILED };
typedef struct
{
    char target[PATH_MAX];
    char temp[PATH_MAX];
    int active;
} cfg_save_staged_t;
enum cfg_save_result prepare_cfg_save(config__t *cfg, const char *file_path, cfg_save_staged_t *staged);
enum cfg_save_result commit_cfg_save(cfg_save_staged_t *staged);
void abort_cfg_save(cfg_save_staged_t *staged);
enum cfg_save_result save_cfg(config__t* cfg, const char* file_path);
enum cfg_save_result save_cli_cfg(config__t *cfg, const char *path);
enum cfg_save_result prepare_cli_cfg(config__t *cfg, const char *path, cfg_save_staged_t *staged);
enum cfg_save_result commit_cli_cfg(const char *path, cfg_save_staged_t *staged);

int same_config_file(const struct stat *a, const struct stat *b);
int ranges_file_changed(const config__t *cfg);
int open_cfg(FILE** file, const char *file_name);
int close_cfg(FILE* file);
int read_cfg(FILE* file, char** buffer);
int parse_cfg(config__t *cfg, const char* data, config_overrides_t* overrides);
int valid_rule_times(int action, int has_block, int has_allow);
int filter_ip_version(const filter_rule_cfg_t *filter);
static inline int filter_has_rate_cond(const filter_rule_cfg_t *f)
{
    return f->ip_pps > 0 || f->ip_bps > 0 || f->flow_pps > 0 || f->flow_bps > 0;
}
#ifdef ENABLE_ALLOW_CACHE
int rule_exceeds_cache_limits(const filter_rule_cfg_t *f);
#endif
int warn_cache_rate_conflicts(const config__t *cfg);
int validate_filter(const filter_rule_cfg_t *filter);

int get_next_filter_idx(config__t* cfg);
const char *abuse_profile_name(int profile);
abuse_cfg_t abuse_cfg_for_profile(int profile);

typedef struct
{
    int threshold;  // 0 = disabled, >= 4 = IPv4 /24 active single-IP ban count
    int threshold6; // 0 = disabled, >= 3 = IPv6 /64 active single-IPv6 ban count
    u32 block_time; // seconds
} subnet_ban_cfg_t;

subnet_ban_cfg_t effective_subnet_ban_cfg(const config__t *cfg);
int edit_config_range(config__t *cfg, const char *text, int add);
void warn_unsaved_filters(const char *path);

#include <loader/utils/logging.h>
