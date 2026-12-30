#pragma once

#include <xdp/libxdp.h>

#include <common/all.h>

#include <loader/utils/config.h>
#include <loader/utils/helpers.h>

#include <time.h>

typedef struct
{
    u64 uptime_sec;
    int has_uptime;
    u64 active_bans;
    u64 ban_capacity;
    int has_active_bans;
} stats_runtime_t;

void reset_stats_log_state(void);
void reset_stats_state(void);
void stats_filter_rollback(u32 previous);
void stats_set_runtime(const stats_runtime_t *rt);
int calc_stats(int map_stats, int cpus, int per_second, const char *log_file, u64 restored);
int calc_stats_with_filters(int map_stats, int map_filter_stats, int map_policy, int cpus, int per_second, const char *log_file, u64 restored);
void stats_rollup_reset(void);
void stats_rollup_set_ranges_active(u64 active_ranges);
void stats_rollup_add_subnet_bans(u64 count, int full, int failed);
int stats_rollup_init(int map_stats, int map_filter_stats, int map_policy, int cpus);
int stats_rollup_flush(int state_dir, int map_stats, int map_filter_stats, int map_policy, int cpus, u64 active_bans, u64 ban_capacity, int force);