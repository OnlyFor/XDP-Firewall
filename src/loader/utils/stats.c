#include <loader/utils/stats.h>
#include <loader/utils/logging.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define STATS_FILTER_DETAIL_BUF ((size_t)(STATS_FILTER_TOP_N) * 28U + 16U)
#define STATS_ALLOW_DETAIL_BUF  (512U + STATS_FILTER_DETAIL_BUF)
#define STATS_DROPS_DETAIL_BUF  (2048U + STATS_FILTER_DETAIL_BUF)
#define STATS_LINE_BUF          (3072U + 2U * STATS_FILTER_DETAIL_BUF)

static struct timespec last_update_time = {0};
static int has_last_sample = 0;
static u64 last_cnt[XDP_REASON_MAX] = {0};
static int has_last_filter_sample = 0;
static u32 last_filter_gen = 0;
static u64 last_filter_allow[MAX_FILTERS] = {0};
static u64 last_filter_drop[MAX_FILTERS] = {0};
enum { BAN_BUSY, BAN_FULL, BAN_ERROR_COUNT, BAN_APPLIED, BAN_CANCELLED, LOG_DROPPED, BAN_COUNTERS };
static u64 last_ban[BAN_COUNTERS] = {0};
static u64 last_pass_bytes = 0;
static u64 last_drop_bytes = 0;
static u64 last_v4_pass = 0, last_v4_drop = 0;
static u64 last_v6_pass = 0, last_v6_drop = 0;

static int has_last_logged = 0;
static int last_logged_per_second = -1;
static int last_logged_all_zero = 0;
static u64 last_logged_ban[BAN_COUNTERS];
static u64 last_logged_total[XDP_REASON_MAX] = {0};
static u64 last_logged_pass_bytes = 0;
static u64 last_logged_drop_bytes = 0;
static u64 last_logged_v4_pass = 0, last_logged_v4_drop = 0;
static u64 last_logged_v6_pass = 0, last_logged_v6_drop = 0;
static int last_logged_has_gen = 0;
static u32 last_logged_gen = 0;

void reset_stats_log_state(void)
{
    has_last_logged = 0;
    last_logged_per_second = -1;
    last_logged_all_zero = 0;
    last_logged_has_gen = 0;
    last_logged_gen = 0;
}

void reset_stats_state(void)
{
    has_last_sample = 0;
    has_last_filter_sample = 0;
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

static void format_bytes_total(char *buf, size_t sz, u64 bytes)
{
    if (bytes < 1024ULL)
    {
        snprintf(buf, sz, "%llu B", (unsigned long long)bytes);
        return;
    }
    if (bytes < (1024ULL * 1024ULL))
    {
        snprintf(buf, sz, "%.1f KiB", (double)bytes / 1024.0);
        return;
    }
    if (bytes < (1024ULL * 1024ULL * 1024ULL))
    {
        snprintf(buf, sz, "%.1f MiB", (double)bytes / (1024.0 * 1024.0));
        return;
    }
    if (bytes < (1024ULL * 1024ULL * 1024ULL * 1024ULL))
    {
        snprintf(buf, sz, "%.2f GiB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
        return;
    }
    snprintf(buf, sz, "%.2f TiB", (double)bytes / (1024.0 * 1024.0 * 1024.0 * 1024.0));
}

static void format_bits_rate(char *buf, size_t sz, u64 delta_bytes, double elapsed)
{
    if (delta_bytes == 0 || elapsed <= 0.0)
    {
        snprintf(buf, sz, "0 bps");
        return;
    }
    double bps = ((double)delta_bytes * 8.0) / elapsed;
    if (bps < 1.0)
    {
        snprintf(buf, sz, "<1 bps");
        return;
    }
    if (bps < 1000.0)
    {
        snprintf(buf, sz, "%.0f bps", bps);
        return;
    }
    if (bps < 1e6)
    {
        snprintf(buf, sz, "%.1f Kbps", bps / 1e3);
        return;
    }
    if (bps < 1e9)
    {
        snprintf(buf, sz, "%.2f Mbps", bps / 1e6);
        return;
    }
    snprintf(buf, sz, "%.2f Gbps", bps / 1e9);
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

struct filter_stat_item
{
    u32 idx;
    u64 raw;
    u64 val;
};

static int cmp_filter_stat_item(const void *a, const void *b)
{
    const struct filter_stat_item *fa = a;
    const struct filter_stat_item *fb = b;
    if (fa->raw != fb->raw)
    {
        return (fa->raw < fb->raw) ? 1 : -1;
    }
    return (fa->idx > fb->idx) ? 1 : (fa->idx < fb->idx ? -1 : 0);
}

static void format_filter_breakdown(char *buf, size_t sz, const u64 *raw_rules, const u64 *val_rules, int per_second)
{
    buf[0] = '\0';
    if (STATS_FILTER_TOP_N <= 0)
    {
        return;
    }

    struct filter_stat_item items[MAX_FILTERS];
    int count = 0;

    for (u32 i = 0; i < MAX_FILTERS; i++)
    {
        if (raw_rules[i] == 0)
        {
            continue;
        }
        items[count].idx = i;
        items[count].raw = raw_rules[i];
        items[count].val = val_rules[i];
        count++;
    }
    if (count == 0)
    {
        return;
    }

    qsort(items, (size_t)count, sizeof(items[0]), cmp_filter_stat_item);

    size_t len = 0;
    int limit = count < STATS_FILTER_TOP_N ? count : STATS_FILTER_TOP_N;
    for (int i = 0; i < limit; i++)
    {
        char num[32];
        format_stat_val(num, sizeof(num), items[i].raw, items[i].val, per_second, "");
        buf_appendf(buf, sz, &len, "%s#%u:%s", i == 0 ? "[" : ",", items[i].idx + 1, num);
    }
    if (count > limit)
    {
        buf_appendf(buf, sz, &len, ",+%d", count - limit);
    }
    buf_appendf(buf, sz, &len, "]");
}

/**
 * Calculates and displays packet counters/stats.
 *
 * @param map_stats The stats map BPF FD.
 * @param map_filter_stats Optional per-rule stats map BPF FD (-1 to disable).
 * @param cpus The amount of CPUs the host has.
 * @param per_second Calculate packet counters per second (PPS).
 * @param log_file Optional log file path to receive the same timestamped stats line.
 * @param restored Fixed count of IPv4 and IPv6 entries imported at startup.
 *
 * @return 0 on success or 1 on failure.
 */
int calc_stats_with_filters(int map_stats, int map_filter_stats, int map_policy, int cpus, int per_second, const char *log_file, u64 restored)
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
    u64 pass_bytes_total = 0;
    u64 drop_bytes_total = 0;
    u64 v4_pass_total = 0, v4_drop_total = 0;
    u64 v6_pass_total = 0, v6_drop_total = 0;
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
        pass_bytes_total += stats[i].pass_bytes;
        drop_bytes_total += stats[i].drop_bytes;
        v4_pass_total += stats[i].v4_pass;
        v4_drop_total += stats[i].v4_drop;
#ifdef ENABLE_IPV6
        v6_pass_total += stats[i].v6_pass;
        v6_drop_total += stats[i].v6_drop;
#endif
    }
    free(stats);

    u64 raw[XDP_REASON_MAX] = {0};
    u64 val[XDP_REASON_MAX] = {0};
    double elapsed_time = 0.0;
    int is_baseline = 0;

    u64 ban_val[BAN_COUNTERS] = {0};
    u64 pass_bytes_raw = 0;
    u64 drop_bytes_raw = 0;
    u64 v4_pass_raw = 0, v4_drop_raw = 0;
    u64 v6_pass_raw = 0, v6_drop_raw = 0;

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
                pass_bytes_raw = (pass_bytes_total >= last_pass_bytes) ? (pass_bytes_total - last_pass_bytes) : 0;
                drop_bytes_raw = (drop_bytes_total >= last_drop_bytes) ? (drop_bytes_total - last_drop_bytes) : 0;
                v4_pass_raw = (v4_pass_total >= last_v4_pass) ? (v4_pass_total - last_v4_pass) : 0;
                v4_drop_raw = (v4_drop_total >= last_v4_drop) ? (v4_drop_total - last_v4_drop) : 0;
                v6_pass_raw = (v6_pass_total >= last_v6_pass) ? (v6_pass_total - last_v6_pass) : 0;
                v6_drop_raw = (v6_drop_total >= last_v6_drop) ? (v6_drop_total - last_v6_drop) : 0;
            }
        }
        else
        {
            is_baseline = 1;
        }

        memcpy(last_cnt, total, sizeof(last_cnt));
        memcpy(last_ban, ban_total, sizeof(last_ban));
        last_pass_bytes = pass_bytes_total;
        last_drop_bytes = drop_bytes_total;
        last_v4_pass = v4_pass_total;
        last_v4_drop = v4_drop_total;
        last_v6_pass = v6_pass_total;
        last_v6_drop = v6_drop_total;
        last_update_time = now;
        has_last_sample = 1;
    }
    else
    {
        has_last_sample = 0;
        has_last_filter_sample = 0;
        memcpy(raw, total, sizeof(raw));
        memcpy(val, total, sizeof(val));
        memcpy(ban_val, ban_total, sizeof(ban_val));
        pass_bytes_raw = pass_bytes_total;
        drop_bytes_raw = drop_bytes_total;
        v4_pass_raw = v4_pass_total;
        v4_drop_raw = v4_drop_total;
        v6_pass_raw = v6_pass_total;
        v6_drop_raw = v6_drop_total;
    }

    u32 cur_gen = 0;
    int has_cur_gen = 0;
    int policy_ok = 1;
    if (map_policy >= 0)
    {
        u32 zero = 0;
        if (bpf_map_lookup_elem(map_policy, &zero, &cur_gen) == 0)
        {
            has_cur_gen = 1;
        }
        else
        {
            policy_ok = 0;
        }
    }

    char allow_rules_detail[STATS_FILTER_DETAIL_BUF] = "";
    char drop_rules_detail[STATS_FILTER_DETAIL_BUF] = "";
    u64 filter_drop_raw = raw[XDP_REASON_DROP_FILTER] +
                          raw[XDP_REASON_DROP_FILTER_SHIELDED] +
                          raw[XDP_REASON_DROP_FILTER_BLOCK_FAILED];
    int need_filter_stats = (STATS_FILTER_TOP_N > 0) && (map_filter_stats >= 0) &&
                            (is_baseline || (per_second && !has_last_filter_sample) ||
                             raw[XDP_REASON_ALLOW_FILTER] > 0 || filter_drop_raw > 0);
    if (need_filter_stats)
    {
        u32 generation = cur_gen;
        filter_stats_t *fstats = policy_ok ? calloc((size_t)cpus, sizeof(*fstats)) : NULL;
        if (fstats)
        {
            u64 cur_allow[MAX_FILTERS] = {0};
            u64 cur_drop[MAX_FILTERS] = {0};
            u32 bank = (generation & 1) * MAX_FILTERS;
            int filter_ok = 1;
            for (u32 i = 0; i < MAX_FILTERS; i++)
            {
                u32 slot = bank + i;
                if (bpf_map_lookup_elem(map_filter_stats, &slot, fstats) != 0)
                {
                    filter_ok = 0;
                    break;
                }
                for (int c = 0; c < cpus; c++)
                {
                    cur_allow[i] += fstats[c].allow;
                    cur_drop[i] += fstats[c].drop;
                }
            }
            free(fstats);

            if (filter_ok && map_policy >= 0)
            {
                u32 zero = 0, gen_after = 0;
                if (bpf_map_lookup_elem(map_policy, &zero, &gen_after) != 0 || gen_after != generation)
                {
                    filter_ok = 0;
                }
            }

            if (filter_ok)
            {
                u64 raw_allow[MAX_FILTERS] = {0};
                u64 val_allow[MAX_FILTERS] = {0};
                u64 raw_drop[MAX_FILTERS] = {0};
                u64 val_drop[MAX_FILTERS] = {0};
                if (per_second)
                {
                    if (has_last_filter_sample && elapsed_time > 0.0)
                    {
                        int same_gen = (generation == last_filter_gen);
                        for (u32 i = 0; i < MAX_FILTERS; i++)
                        {
                            u64 prev_a = same_gen ? last_filter_allow[i] : 0;
                            u64 prev_d = same_gen ? last_filter_drop[i] : 0;
                            raw_allow[i] = (cur_allow[i] >= prev_a) ? (cur_allow[i] - prev_a) : 0;
                            val_allow[i] = calc_pps(raw_allow[i], elapsed_time);
                            raw_drop[i] = (cur_drop[i] >= prev_d) ? (cur_drop[i] - prev_d) : 0;
                            val_drop[i] = calc_pps(raw_drop[i], elapsed_time);
                        }
                    }
                    memcpy(last_filter_allow, cur_allow, sizeof(last_filter_allow));
                    memcpy(last_filter_drop, cur_drop, sizeof(last_filter_drop));
                    last_filter_gen = generation;
                    has_last_filter_sample = 1;
                }
                else
                {
                    memcpy(raw_allow, cur_allow, sizeof(raw_allow));
                    memcpy(val_allow, cur_allow, sizeof(val_allow));
                    memcpy(raw_drop, cur_drop, sizeof(raw_drop));
                    memcpy(val_drop, cur_drop, sizeof(val_drop));
                }

                if (raw[XDP_REASON_ALLOW_FILTER] > 0)
                {
                    format_filter_breakdown(allow_rules_detail, sizeof(allow_rules_detail), raw_allow, val_allow, per_second);
                }
                if (filter_drop_raw > 0)
                {
                    format_filter_breakdown(drop_rules_detail, sizeof(drop_rules_detail), raw_drop, val_drop, per_second);
                }
            }
        }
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

    char allow_detail[STATS_ALLOW_DETAIL_BUF] = "";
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
            buf_appendf(allow_detail, sizeof(allow_detail), &allow_len, "%s%s:%s%s",
                        first ? "(" : ",", meta->name, num,
                        (r == XDP_REASON_ALLOW_FILTER) ? allow_rules_detail : "");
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

    char drops_detail[STATS_DROPS_DETAIL_BUF] = "";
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

            int inline_on_drop_filter = (l == STAT_LAYER_FILTER &&
                                         raw[XDP_REASON_DROP_FILTER] > 0 &&
                                         raw[XDP_REASON_DROP_FILTER_SHIELDED] == 0 &&
                                         raw[XDP_REASON_DROP_FILTER_BLOCK_FAILED] == 0);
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
                buf_appendf(drops_detail, sizeof(drops_detail), &drops_len, "%s%s:%s%s",
                            first ? "(" : ",", meta->name, num,
                            (inline_on_drop_filter && r == XDP_REASON_DROP_FILTER) ? drop_rules_detail : "");
                first = 0;
            }
            if (!first)
            {
                buf_appendf(drops_detail, sizeof(drops_detail), &drops_len, ")");
            }
            if (l == STAT_LAYER_FILTER && !inline_on_drop_filter && drop_rules_detail[0])
            {
                buf_appendf(drops_detail, sizeof(drops_detail), &drops_len, "%s", drop_rules_detail);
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
    char rx_plain[96] = "";
    char rx_tty[128] = "";
    if (pass_bytes_raw > 0 || drop_bytes_raw > 0)
    {
        char pass_b[32], drop_b[32];
        if (per_second)
        {
            format_bits_rate(pass_b, sizeof(pass_b), pass_bytes_raw, elapsed_time);
            format_bits_rate(drop_b, sizeof(drop_b), drop_bytes_raw, elapsed_time);
        }
        else
        {
            format_bytes_total(pass_b, sizeof(pass_b), pass_bytes_raw);
            format_bytes_total(drop_b, sizeof(drop_b), drop_bytes_raw);
        }
        snprintf(rx_plain, sizeof(rx_plain), "  |  RX: pass=%s drop=%s", pass_b, drop_b);
        snprintf(rx_tty, sizeof(rx_tty), "  |  \033[1;36mRX:\033[0m pass=%s drop=%s", pass_b, drop_b);
    }

    char ip_plain[160] = "";
    char ip_tty[192] = "";
    if (v4_pass_raw > 0 || v4_drop_raw > 0 || v6_pass_raw > 0 || v6_drop_raw > 0)
    {
        const char *ip_unit = per_second ? "pps" : "";
        char ip_body[128] = "";
        size_t ip_len = 0;
        if (v4_pass_raw > 0 || v4_drop_raw > 0)
        {
            char p4[32], d4[32];
            format_stat_val(p4, sizeof(p4), v4_pass_raw,
                            per_second ? calc_pps(v4_pass_raw, elapsed_time) : v4_pass_raw, per_second, ip_unit);
            format_stat_val(d4, sizeof(d4), v4_drop_raw,
                            per_second ? calc_pps(v4_drop_raw, elapsed_time) : v4_drop_raw, per_second, ip_unit);
            buf_appendf(ip_body, sizeof(ip_body), &ip_len, " v4(pass=%s,drop=%s)", p4, d4);
        }
        if (v6_pass_raw > 0 || v6_drop_raw > 0)
        {
            char p6[32], d6[32];
            format_stat_val(p6, sizeof(p6), v6_pass_raw,
                            per_second ? calc_pps(v6_pass_raw, elapsed_time) : v6_pass_raw, per_second, ip_unit);
            format_stat_val(d6, sizeof(d6), v6_drop_raw,
                            per_second ? calc_pps(v6_drop_raw, elapsed_time) : v6_drop_raw, per_second, ip_unit);
            buf_appendf(ip_body, sizeof(ip_body), &ip_len, " v6(pass=%s,drop=%s)", p6, d6);
        }
        snprintf(ip_plain, sizeof(ip_plain), "  |  IP:%s", ip_body);
        snprintf(ip_tty, sizeof(ip_tty), "  |  \033[1;35mIP:\033[0m%s", ip_body);
    }

    int is_tty = isatty(STDOUT_FILENO);
    if (is_tty)
    {
        char tty_line[STATS_LINE_BUF];
        snprintf(tty_line, sizeof(tty_line),
                 "\033[1;32mAllowed:\033[0m %s%s  |  \033[1;31mDropped:\033[0m %s  |  \033[1;34mPassed:\033[0m %s%s%s%s%s%s",
                 allowed_str, allow_detail, dropped_str, passed_str, pass_detail,
                 rx_tty, ip_tty,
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
                            pass_bytes_raw == 0 && drop_bytes_raw == 0 &&
                            v4_pass_raw == 0 && v4_drop_raw == 0 &&
                            v6_pass_raw == 0 && v6_drop_raw == 0 && !bans[0]);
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
                    memcmp(ban_total, last_logged_ban, sizeof(ban_total)) == 0 &&
                    pass_bytes_total == last_logged_pass_bytes &&
                    drop_bytes_total == last_logged_drop_bytes &&
                    v4_pass_total == last_logged_v4_pass &&
                    v4_drop_total == last_logged_v4_drop &&
                    v6_pass_total == last_logged_v6_pass &&
                    v6_drop_total == last_logged_v6_drop &&
                    has_cur_gen == last_logged_has_gen &&
                    (!has_cur_gen || cur_gen == last_logged_gen));
        }

        if (!skip)
        {
            memcpy(last_logged_total, total, sizeof(last_logged_total));
            memcpy(last_logged_ban, ban_total, sizeof(last_logged_ban));
            last_logged_pass_bytes = pass_bytes_total;
            last_logged_drop_bytes = drop_bytes_total;
            last_logged_v4_pass = v4_pass_total;
            last_logged_v4_drop = v4_drop_total;
            last_logged_v6_pass = v6_pass_total;
            last_logged_v6_drop = v6_drop_total;
            last_logged_has_gen = has_cur_gen;
            last_logged_gen = cur_gen;
            last_logged_per_second = per_second;
            has_last_logged = 1;

            char plain_line[STATS_LINE_BUF];
            snprintf(plain_line, sizeof(plain_line),
                     "[STATS] Allowed: %s%s  |  Dropped: %s  |  Passed: %s%s%s%s%s%s",
                     allowed_str, allow_detail, dropped_str, passed_str, pass_detail,
                     rx_plain, ip_plain,
                     drops_detail[0] ? "  |  Drops:" : "", drops_detail);

            strncat(plain_line, bans, sizeof(plain_line) - strlen(plain_line) - 1);
            log_write_line(is_tty ? NULL : stdout, !is_tty, has_log_file ? log_file : NULL, plain_line);
        }
    }

    return EXIT_SUCCESS;
}

int calc_stats(int map_stats, int cpus, int per_second, const char *log_file, u64 restored)
{
    return calc_stats_with_filters(map_stats, -1, -1, cpus, per_second, log_file, restored);
}
