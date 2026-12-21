#include <loader/utils/stats.h>
#include <loader/utils/logging.h>
#include <stdarg.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static struct timespec last_update_time = {0};
static int has_last_sample = 0;
static u64 last_cnt[XDP_REASON_MAX] = {0};
enum { BAN_BUSY, BAN_FULL, BAN_ERROR_COUNT, BAN_APPLIED, BAN_CANCELLED, LOG_DROPPED, BAN_COUNTERS };
static u64 last_ban[BAN_COUNTERS] = {0};

static int has_last_logged = 0;
static int last_logged_per_second = -1;
static int last_logged_all_zero = 0;
static u64 last_logged_ban[BAN_COUNTERS];
static u64 last_logged_total[XDP_REASON_MAX] = {0};

void reset_stats_log_state(void)
{
    has_last_logged = 0;
    last_logged_per_second = -1;
    last_logged_all_zero = 0;
}

void reset_stats_state(void)
{
    has_last_sample = 0;
    reset_stats_log_state();
}

static inline u64 calc_pps(u64 delta, double elapsed)
{
    if (delta == 0 || elapsed <= 0.0)
    {
        return 0;
    }

    return (u64)((double)delta / elapsed + 0.5);
}

static void format_stat_val(char *buf, size_t sz, u64 raw, u64 val, int per_second, const char *unit)
{
    if (per_second && raw > 0 && val == 0)
    {
        snprintf(buf, sz, "<1%s", unit);
        return;
    }

    snprintf(buf, sz, "%llu%s", (unsigned long long)val, unit);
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

static void print_tty_line(const char *s)
{
    int max_cols = get_tty_max_cols();
    int vis_cols = 0;
    const char *safe_end = s;
    const char *p = s;

    while (*p != '\0')
    {
        if (*p == '\033' && p[1] == '[')
        {
            p += 2;
            while (*p != '\0' && (*p < 0x40 || *p > 0x7E))
            {
                p++;
            }
            if (*p != '\0')
            {
                p++;
            }
            if (vis_cols <= max_cols - 3)
            {
                safe_end = p;
            }
            continue;
        }

        if (vis_cols >= max_cols)
        {
            if (max_cols >= 3)
            {
                printf("\r%.*s\033[0m...\033[K", (int)(safe_end - s), s);
            }
            else
            {
                printf("\r%.*s\033[0m\033[K", (int)(p - s), s);
            }
            fflush(stdout);
            return;
        }

        p++;
        vis_cols++;
        if (vis_cols <= max_cols - 3)
        {
            safe_end = p;
        }
    }

    printf("\r%s\033[K", s);
    fflush(stdout);
}

static void buf_appendf(char *buf, size_t sz, size_t *len, const char *fmt, ...)
{
    if (*len + 1 >= sz)
    {
        return;
    }

    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *len, sz - *len, fmt, ap);
    va_end(ap);

    if (n <= 0)
    {
        return;
    }

    if ((size_t)n >= sz - *len)
    {
        *len = sz - 1;
    }
    else
    {
        *len += (size_t)n;
    }
}

/**
 * Calculates and displays packet counters/stats.
 *
 * @param map_stats The stats map BPF FD.
 * @param cpus The amount of CPUs the host has.
 * @param per_second Calculate packet counters per second (PPS).
 * @param log_file Optional log file path to receive the same timestamped stats line.
 * @param restored Fixed count of IPv4 and IPv6 entries imported at startup.
 *
 * @return 0 on success or 1 on failure.
 */
int calc_stats(int map_stats, int cpus, int per_second, const char *log_file, u64 restored)
{
    u32 key = 0;

    if (cpus < 1)
    {
        return EXIT_FAILURE;
    }
    stats_t *stats = calloc((size_t)cpus, sizeof(*stats));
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
    u64 ban_total[BAN_COUNTERS] = {0};
    for (int i = 0; i < cpus; i++)
    {
        for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
        {
            total[r] += stats[i].cnt[r];
        }
        ban_total[BAN_BUSY] += stats[i].ban_busy;
        ban_total[BAN_FULL] += stats[i].ban_full;
        ban_total[BAN_ERROR_COUNT] += stats[i].ban_error;
        ban_total[BAN_APPLIED] += stats[i].ban_applied;
        ban_total[BAN_CANCELLED] += stats[i].ban_cancelled;
        ban_total[LOG_DROPPED] += stats[i].log_dropped;
    }
    free(stats);

    u64 raw[XDP_REASON_MAX] = {0};
    u64 val[XDP_REASON_MAX] = {0};
    double elapsed_time = 0.0;
    int is_baseline = 0;

    u64 ban_val[BAN_COUNTERS] = {0};

    if (per_second)
    {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);

        if (has_last_sample)
        {
            elapsed_time = (double)(now.tv_sec - last_update_time.tv_sec) +
                           (double)(now.tv_nsec - last_update_time.tv_nsec) / 1e9;

            if (elapsed_time > 0.0)
            {
                for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
                {
                    raw[r] = (total[r] >= last_cnt[r]) ? (total[r] - last_cnt[r]) : 0;
                    val[r] = calc_pps(raw[r], elapsed_time);
                }
                for (int b = 0; b < BAN_COUNTERS; b++)
                {
                    ban_val[b] = (ban_total[b] >= last_ban[b]) ? (ban_total[b] - last_ban[b]) : 0;
                }
            }
        }
        else
        {
            is_baseline = 1;
        }

        memcpy(last_cnt, total, sizeof(last_cnt));
        memcpy(last_ban, ban_total, sizeof(last_ban));
        last_update_time = now;
        has_last_sample = 1;
    }
    else
    {
        has_last_sample = 0;
        memcpy(raw, total, sizeof(raw));
        memcpy(val, total, sizeof(val));
        memcpy(ban_val, ban_total, sizeof(ban_val));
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

    char allow_detail[512] = "";
    size_t allow_len = 0;
    if (allowed_raw > 0)
    {
        int first = 1;
        for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
        {
            const xdp_reason_meta_t *meta = xdp_reason_get_meta(r);
            if (raw[r] == 0 || meta->cat != STAT_CAT_ALLOW)
            {
                continue;
            }
            char num[32];
            format_stat_val(num, sizeof(num), raw[r], val[r], per_second, "");
            buf_appendf(allow_detail, sizeof(allow_detail), &allow_len, "%s%s:%s",
                        first ? "(" : ",", meta->name, num);
            first = 0;
        }
        if (!first)
        {
            buf_appendf(allow_detail, sizeof(allow_detail), &allow_len, ")");
        }
    }

    char pass_detail[256] = "";
    size_t pass_len = 0;
    if (passed_raw > 0)
    {
        int first = 1;
        for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
        {
            const xdp_reason_meta_t *meta = xdp_reason_get_meta(r);
            if (raw[r] == 0 || meta->cat != STAT_CAT_PASS)
            {
                continue;
            }
            char num[32];
            format_stat_val(num, sizeof(num), raw[r], val[r], per_second, "");
            buf_appendf(pass_detail, sizeof(pass_detail), &pass_len, "%s%s:%s",
                        first ? "(" : ",", meta->name, num);
            first = 0;
        }
        if (!first)
        {
            buf_appendf(pass_detail, sizeof(pass_detail), &pass_len, ")");
        }
    }

    char drops_detail[2048] = "";
    size_t drops_len = 0;
    if (dropped_raw > 0)
    {
        for (int l = STAT_LAYER_BLOCK; l < STAT_LAYER_MAX; l++)
        {
            if (layer_raw[l] == 0)
            {
                continue;
            }
            u64 lv = per_second ? calc_pps(layer_raw[l], elapsed_time) : layer_raw[l];
            char lnum[32];
            format_stat_val(lnum, sizeof(lnum), layer_raw[l], lv, per_second, "");

            buf_appendf(drops_detail, sizeof(drops_detail), &drops_len, " %s=%s",
                        xdp_layer_name((stat_layer_t)l), lnum);

            int first = 1;
            for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
            {
                const xdp_reason_meta_t *meta = xdp_reason_get_meta(r);
                if (raw[r] == 0 || meta->cat != STAT_CAT_DROP || meta->layer != (stat_layer_t)l)
                {
                    continue;
                }
                char num[32];
                format_stat_val(num, sizeof(num), raw[r], val[r], per_second, "");
                buf_appendf(drops_detail, sizeof(drops_detail), &drops_len, "%s%s:%s",
                            first ? "(" : ",", meta->name, num);
                first = 0;
            }
            if (!first)
            {
                buf_appendf(drops_detail, sizeof(drops_detail), &drops_len, ")");
            }
        }
    }

    char allowed_str[32];
    char dropped_str[32];
    char passed_str[32];
    const char *unit = per_second ? " PPS" : "";
    format_stat_val(allowed_str, sizeof(allowed_str), allowed_raw, allowed_val, per_second, unit);
    format_stat_val(dropped_str, sizeof(dropped_str), dropped_raw, dropped_val, per_second, unit);
    format_stat_val(passed_str, sizeof(passed_str), passed_raw, passed_val, per_second, unit);

    char bans[320] = "";
    const char *period = per_second ? "delta" : "total";
    if (ban_val[BAN_BUSY] || ban_val[BAN_FULL] || ban_val[BAN_ERROR_COUNT])
        snprintf(bans, sizeof(bans), "  |  Ban failures (%s) busy=%llu full=%llu error=%llu",
                 period, ban_val[BAN_BUSY], ban_val[BAN_FULL], ban_val[BAN_ERROR_COUNT]);
    size_t used = strlen(bans);
    if (per_second)
    {
        if (ban_val[BAN_APPLIED] || ban_val[BAN_CANCELLED])
            snprintf(bans + used, sizeof(bans) - used, "  |  Auto bans (delta) applied=%llu cancelled=%llu",
                     ban_val[BAN_APPLIED], ban_val[BAN_CANCELLED]);
    }
    else if (restored || ban_val[BAN_APPLIED] || ban_val[BAN_CANCELLED])
    {
        snprintf(bans + used, sizeof(bans) - used,
                 "  |  Bans (total) total=%llu restored=%llu applied=%llu cancelled=%llu",
                 restored + ban_val[BAN_APPLIED], restored, ban_val[BAN_APPLIED], ban_val[BAN_CANCELLED]);
    }
    if (ban_val[LOG_DROPPED])
    {
        used = strlen(bans);
        snprintf(bans + used, sizeof(bans) - used, "  |  Logs dropped (%s)=%llu",
                 period, ban_val[LOG_DROPPED]);
    }
    int is_tty = isatty(STDOUT_FILENO);
    if (is_tty)
    {
        char tty_line[3072];
        snprintf(tty_line, sizeof(tty_line),
                 "\033[1;32mAllowed:\033[0m %s%s  |  \033[1;31mDropped:\033[0m %s  |  \033[1;34mPassed:\033[0m %s%s%s%s",
                 allowed_str, allow_detail, dropped_str, passed_str, pass_detail,
                 drops_detail[0] ? "  |  \033[1;33mDrops:\033[0m" : "", drops_detail);
        strncat(tty_line, bans, sizeof(tty_line) - strlen(tty_line) - 1);
        print_tty_line(tty_line);
    }

    // Emit timestamped plain-text stats to non-TTY stdout and/or log_file, skipping unchanged idle lines
    // and the synthetic baseline-only sample in per-second mode.
    int has_log_file = (log_file != NULL && log_file[0] != '\0');
    if ((!is_tty || has_log_file) && !is_baseline)
    {
        int skip = 0;
        if (per_second)
        {
            int all_zero = (allowed_raw == 0 && dropped_raw == 0 && passed_raw == 0 &&
                            !bans[0]);
            skip = (has_last_logged && last_logged_per_second == 1 && all_zero && last_logged_all_zero);
            if (!skip)
            {
                last_logged_all_zero = all_zero;
            }
        }
        else
        {
            skip = (has_last_logged && last_logged_per_second == 0 &&
                    memcmp(total, last_logged_total, sizeof(total)) == 0 &&
                    memcmp(ban_total, last_logged_ban, sizeof(ban_total)) == 0);
        }

        if (!skip)
        {
            memcpy(last_logged_total, total, sizeof(last_logged_total));
            memcpy(last_logged_ban, ban_total, sizeof(last_logged_ban));
            last_logged_per_second = per_second;
            has_last_logged = 1;

            char plain_line[3072];
            snprintf(plain_line, sizeof(plain_line),
                     "[STATS] Allowed: %s%s  |  Dropped: %s  |  Passed: %s%s%s%s",
                     allowed_str, allow_detail, dropped_str, passed_str, pass_detail,
                     drops_detail[0] ? "  |  Drops:" : "", drops_detail);

            strncat(plain_line, bans, sizeof(plain_line) - strlen(plain_line) - 1);
            log_write_line(is_tty ? NULL : stdout, !is_tty, has_log_file ? log_file : NULL, plain_line);
        }
    }

    return EXIT_SUCCESS;
}
