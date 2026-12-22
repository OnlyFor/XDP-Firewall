#pragma once

#include <xdp/libxdp.h>

#include <common/all.h>

#include <loader/utils/config.h>
#include <loader/utils/helpers.h>

#include <time.h>

void reset_stats_log_state(void);
void reset_stats_state(void);
int calc_stats(int map_stats, int cpus, int per_second, const char *log_file, u64 restored);
int calc_stats_with_filters(int map_stats, int map_filter_stats, int map_policy, int cpus, int per_second, const char *log_file, u64 restored);