#include <loader/utils/stats.h>
#include <string.h>
#include <unistd.h>

static struct timespec last_update_time = {0};
static int has_last_sample = 0;
static u64 last_cnt[XDP_REASON_MAX] = {0};

/**
 * Calculates and displays packet counters/stats.
 *
 * @param map_stats The stats map BPF FD.
 * @param cpus The amount of CPUs the host has.
 * @param per_second Calculate packet counters per second (PPS).
 *
 * @return 0 on success or 1 on failure.
 */
int calc_stats(int map_stats, int cpus, int per_second)
{
    u32 key = 0;

    if (cpus < 1)
    {
        return EXIT_FAILURE;
    }
    stats_t *stats = malloc((size_t)cpus * sizeof(*stats));
    if (!stats)
    {
        return EXIT_FAILURE;
    }

    if (bpf_map_lookup_elem(map_stats, &key, stats) != 0)
    {
        free(stats);
        return EXIT_FAILURE;
    }

    u64 total[XDP_REASON_MAX] = {0};
    for (int i = 0; i < cpus; i++)
    {
        for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
        {
            total[r] += stats[i].cnt[r];
        }
    }
    free(stats);

    u64 val[XDP_REASON_MAX] = {0};
    if (per_second)
    {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);

        if (has_last_sample)
        {
            double elapsed_time = (now.tv_sec - last_update_time.tv_sec) +
                                  (now.tv_nsec - last_update_time.tv_nsec) / 1e9;

            if (elapsed_time > 0)
            {
                for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
                {
                    u64 delta = (total[r] >= last_cnt[r]) ? (total[r] - last_cnt[r]) : 0;
                    val[r] = (u64)((double)delta / elapsed_time);
                }
            }
        }

        memcpy(last_cnt, total, sizeof(last_cnt));
        last_update_time = now;
        has_last_sample = 1;
    }
    else
    {
        memcpy(val, total, sizeof(val));
    }

    u64 allowed_val = 0;
    u64 dropped_val = 0;
    u64 passed_val = 0;
    u64 layer_val[STAT_LAYER_MAX] = {0};

    for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
    {
        const xdp_reason_meta_t *meta = xdp_reason_get_meta(r);
        u64 v = val[r];

        switch (meta->cat)
        {
            case STAT_CAT_ALLOW:
                allowed_val += v;
                break;

            case STAT_CAT_DROP:
                dropped_val += v;
                break;

            case STAT_CAT_PASS:
                passed_val += v;
                break;

            default:
                break;
        }

        if (meta->layer > STAT_LAYER_NONE && meta->layer < STAT_LAYER_MAX)
        {
            layer_val[meta->layer] += v;
        }
    }

    char allowed_str[32];
    char dropped_str[32];
    char passed_str[32];

    if (per_second)
    {
        snprintf(allowed_str, sizeof(allowed_str), "%llu PPS", (unsigned long long)allowed_val);
        snprintf(dropped_str, sizeof(dropped_str), "%llu PPS", (unsigned long long)dropped_val);
        snprintf(passed_str, sizeof(passed_str), "%llu PPS", (unsigned long long)passed_val);
    }
    else
    {
        snprintf(allowed_str, sizeof(allowed_str), "%llu", (unsigned long long)allowed_val);
        snprintf(dropped_str, sizeof(dropped_str), "%llu", (unsigned long long)dropped_val);
        snprintf(passed_str, sizeof(passed_str), "%llu", (unsigned long long)passed_val);
    }

    int is_tty = isatty(STDOUT_FILENO);

    if (is_tty)
    {
        printf("\r\033[1;32mAllowed:\033[0m %s", allowed_str);
    }
    else
    {
        time_t now_wall = time(NULL);
        struct tm *tm_val = localtime(&now_wall);
        if (tm_val)
        {
            printf("[%02d-%02d-%02d %02d:%02d:%02d][STATS] Allowed: %s",
                   tm_val->tm_year % 100, tm_val->tm_mon + 1, tm_val->tm_mday,
                   tm_val->tm_hour, tm_val->tm_min, tm_val->tm_sec, allowed_str);
        }
        else
        {
            printf("[STATS] Allowed: %s", allowed_str);
        }
    }

    if (allowed_val > 0)
    {
        printf("(");
        int first = 1;
        for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
        {
            if (val[r] == 0)
            {
                continue;
            }
            const xdp_reason_meta_t *meta = xdp_reason_get_meta(r);
            if (meta->cat != STAT_CAT_ALLOW)
            {
                continue;
            }
            printf("%s%s:%llu", first ? "" : ",", meta->name, (unsigned long long)val[r]);
            first = 0;
        }
        printf(")");
    }

    if (is_tty)
    {
        printf("  |  \033[1;31mDropped:\033[0m %s  |  ", dropped_str);
        printf("\033[1;34mPassed:\033[0m %s", passed_str);
    }
    else
    {
        printf("  |  Dropped: %s  |  Passed: %s", dropped_str, passed_str);
    }

    if (dropped_val > 0)
    {
        if (is_tty)
        {
            printf("  |  \033[1;33mDrops:\033[0m");
        }
        else
        {
            printf("  |  Drops:");
        }
        for (int l = STAT_LAYER_BLOCK; l < STAT_LAYER_MAX; l++)
        {
            if (layer_val[l] == 0)
            {
                continue;
            }
            printf(" %s=%llu(", xdp_layer_name((stat_layer_t)l), (unsigned long long)layer_val[l]);
            int first = 1;
            for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
            {
                if (val[r] == 0)
                {
                    continue;
                }
                const xdp_reason_meta_t *meta = xdp_reason_get_meta(r);
                if (meta->cat != STAT_CAT_DROP || meta->layer != (stat_layer_t)l)
                {
                    continue;
                }
                printf("%s%s:%llu", first ? "" : ",", meta->name, (unsigned long long)val[r]);
                first = 0;
            }
            printf(")");
        }
    }

    printf("%s", is_tty ? "\033[K" : "\n");
    fflush(stdout);

    return EXIT_SUCCESS;
}
