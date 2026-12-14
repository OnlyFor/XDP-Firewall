#include <loader/utils/stats.h>
#include <stdarg.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static struct timespec last_update_time = {0};
static int has_last_sample = 0;
static u64 last_cnt[XDP_REASON_MAX] = {0};

static int has_last_printed = 0;
static int last_printed_per_second = -1;
static int last_printed_all_zero = 0;
static u64 last_printed_total[XDP_REASON_MAX] = {0};

typedef struct
{
    char buf[4096];
    size_t len;
    size_t safe_len;
    int vis_cols;
    int max_cols;
    int truncated;
} tty_line_t;

static inline u64 calc_pps(u64 delta, double elapsed)
{
    if (delta == 0 || elapsed <= 0.0)
    {
        return 0;
    }

    return (u64)((double)delta / elapsed + 0.5);
}

static int get_tty_max_cols(void)
{
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 1)
    {
        // Leave 1 column unused so the cursor never triggers terminal auto-wrap.
        return (int)ws.ws_col - 1;
    }

    return 79;
}

static void tty_line_init(tty_line_t *l, int max_cols)
{
    l->buf[0] = '\0';
    l->len = 0;
    l->safe_len = 0;
    l->vis_cols = 0;
    l->max_cols = (max_cols > 0) ? max_cols : 79;
    l->truncated = 0;
}

static void tty_append_ansi(tty_line_t *l, const char *seq)
{
    if (l->truncated)
    {
        return;
    }

    size_t slen = strlen(seq);
    if (l->len + slen + 16 >= sizeof(l->buf))
    {
        return;
    }

    memcpy(l->buf + l->len, seq, slen);
    l->len += slen;
    l->buf[l->len] = '\0';
    if (l->vis_cols <= l->max_cols - 3)
    {
        l->safe_len = l->len;
    }
}

static void tty_append_text(tty_line_t *l, const char *s)
{
    if (l->truncated)
    {
        return;
    }

    for (const char *p = s; *p != '\0'; p++)
    {
        if (l->vis_cols >= l->max_cols || l->len + 16 >= sizeof(l->buf))
        {
            if (l->max_cols >= 3)
            {
                l->len = l->safe_len;
                memcpy(l->buf + l->len, "\033[0m...", 7);
                l->len += 7;
                l->buf[l->len] = '\0';
            }
            l->truncated = 1;
            return;
        }

        l->buf[l->len++] = *p;
        l->buf[l->len] = '\0';
        l->vis_cols++;
        if (l->vis_cols <= l->max_cols - 3)
        {
            l->safe_len = l->len;
        }
    }
}

static void tty_append_fmt(tty_line_t *l, const char *fmt, ...)
{
    if (l->truncated)
    {
        return;
    }

    char tmp[128];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);

    tty_append_text(l, tmp);
}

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

    u64 raw[XDP_REASON_MAX] = {0};
    u64 val[XDP_REASON_MAX] = {0};
    double elapsed_time = 0.0;

    if (per_second)
    {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);

        if (has_last_sample)
        {
            elapsed_time = (now.tv_sec - last_update_time.tv_sec) +
                           (now.tv_nsec - last_update_time.tv_nsec) / 1e9;

            if (elapsed_time > 0.0)
            {
                for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
                {
                    raw[r] = (total[r] >= last_cnt[r]) ? (total[r] - last_cnt[r]) : 0;
                    val[r] = calc_pps(raw[r], elapsed_time);
                }
            }
        }

        memcpy(last_cnt, total, sizeof(last_cnt));
        last_update_time = now;
        has_last_sample = 1;
    }
    else
    {
        memcpy(raw, total, sizeof(raw));
        memcpy(val, total, sizeof(val));
    }

    u64 allowed_raw = 0;
    u64 dropped_raw = 0;
    u64 passed_raw = 0;
    u64 layer_raw[STAT_LAYER_MAX] = {0};

    for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
    {
        const xdp_reason_meta_t *meta = xdp_reason_get_meta(r);
        u64 v = raw[r];

        switch (meta->cat)
        {
            case STAT_CAT_ALLOW:
                allowed_raw += v;
                break;

            case STAT_CAT_DROP:
                dropped_raw += v;
                break;

            case STAT_CAT_PASS:
                passed_raw += v;
                break;

            default:
                break;
        }

        if (meta->layer > STAT_LAYER_NONE && meta->layer < STAT_LAYER_MAX)
        {
            layer_raw[meta->layer] += v;
        }
    }

    u64 allowed_val = per_second ? calc_pps(allowed_raw, elapsed_time) : allowed_raw;
    u64 dropped_val = per_second ? calc_pps(dropped_raw, elapsed_time) : dropped_raw;
    u64 passed_val = per_second ? calc_pps(passed_raw, elapsed_time) : passed_raw;
    u64 layer_val[STAT_LAYER_MAX] = {0};
    int has_allow_detail = 0;
    int has_drop_layer = 0;

    for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
    {
        if (val[r] > 0 && xdp_reason_get_meta(r)->cat == STAT_CAT_ALLOW)
        {
            has_allow_detail = 1;
            break;
        }
    }

    for (int l = STAT_LAYER_BLOCK; l < STAT_LAYER_MAX; l++)
    {
        layer_val[l] = per_second ? calc_pps(layer_raw[l], elapsed_time) : layer_raw[l];
        if (layer_val[l] > 0)
        {
            has_drop_layer = 1;
        }
    }

    int is_tty = isatty(STDOUT_FILENO);

    // Avoid spamming identical lines to non-TTY log files when traffic is idle/unchanged.
    if (!is_tty)
    {
        if (per_second)
        {
            int all_zero = (allowed_val == 0 && dropped_val == 0 && passed_val == 0);
            if (has_last_printed && last_printed_per_second == 1 && all_zero && last_printed_all_zero)
            {
                return EXIT_SUCCESS;
            }
            last_printed_all_zero = all_zero;
        }
        else
        {
            if (has_last_printed && last_printed_per_second == 0 &&
                memcmp(total, last_printed_total, sizeof(total)) == 0)
            {
                return EXIT_SUCCESS;
            }
        }
        memcpy(last_printed_total, total, sizeof(last_printed_total));
        last_printed_per_second = per_second;
        has_last_printed = 1;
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

    if (is_tty)
    {
        tty_line_t line;
        tty_line_init(&line, get_tty_max_cols());

        tty_append_ansi(&line, "\033[1;32m");
        tty_append_text(&line, "Allowed:");
        tty_append_ansi(&line, "\033[0m");
        tty_append_fmt(&line, " %s", allowed_str);

        if (allowed_val > 0 && has_allow_detail)
        {
            tty_append_text(&line, "(");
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
                tty_append_fmt(&line, "%s%s:%llu", first ? "" : ",", meta->name, (unsigned long long)val[r]);
                first = 0;
            }
            tty_append_text(&line, ")");
        }

        tty_append_text(&line, "  |  ");
        tty_append_ansi(&line, "\033[1;31m");
        tty_append_text(&line, "Dropped:");
        tty_append_ansi(&line, "\033[0m");
        tty_append_fmt(&line, " %s  |  ", dropped_str);
        tty_append_ansi(&line, "\033[1;34m");
        tty_append_text(&line, "Passed:");
        tty_append_ansi(&line, "\033[0m");
        tty_append_fmt(&line, " %s", passed_str);

        if (dropped_val > 0 && has_drop_layer)
        {
            tty_append_text(&line, "  |  ");
            tty_append_ansi(&line, "\033[1;33m");
            tty_append_text(&line, "Drops:");
            tty_append_ansi(&line, "\033[0m");

            for (int l = STAT_LAYER_BLOCK; l < STAT_LAYER_MAX; l++)
            {
                if (layer_val[l] == 0)
                {
                    continue;
                }

                int has_layer_detail = 0;
                for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
                {
                    if (val[r] > 0)
                    {
                        const xdp_reason_meta_t *meta = xdp_reason_get_meta(r);
                        if (meta->cat == STAT_CAT_DROP && meta->layer == (stat_layer_t)l)
                        {
                            has_layer_detail = 1;
                            break;
                        }
                    }
                }

                tty_append_fmt(&line, " %s=%llu", xdp_layer_name((stat_layer_t)l), (unsigned long long)layer_val[l]);
                if (has_layer_detail)
                {
                    tty_append_text(&line, "(");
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
                        tty_append_fmt(&line, "%s%s:%llu", first ? "" : ",", meta->name, (unsigned long long)val[r]);
                        first = 0;
                    }
                    tty_append_text(&line, ")");
                }
            }
        }

        printf("\r%s\033[K", line.buf);
        fflush(stdout);
        return EXIT_SUCCESS;
    }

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

    if (allowed_val > 0 && has_allow_detail)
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

    printf("  |  Dropped: %s  |  Passed: %s", dropped_str, passed_str);

    if (dropped_val > 0 && has_drop_layer)
    {
        printf("  |  Drops:");
        for (int l = STAT_LAYER_BLOCK; l < STAT_LAYER_MAX; l++)
        {
            if (layer_val[l] == 0)
            {
                continue;
            }

            int has_layer_detail = 0;
            for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
            {
                if (val[r] > 0)
                {
                    const xdp_reason_meta_t *meta = xdp_reason_get_meta(r);
                    if (meta->cat == STAT_CAT_DROP && meta->layer == (stat_layer_t)l)
                    {
                        has_layer_detail = 1;
                        break;
                    }
                }
            }

            printf(" %s=%llu", xdp_layer_name((stat_layer_t)l), (unsigned long long)layer_val[l]);
            if (has_layer_detail)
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
    }

    printf("\n");
    fflush(stdout);

    return EXIT_SUCCESS;
}
