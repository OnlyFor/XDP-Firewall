#include <loader/utils/stats.h>
#include <loader/utils/logging.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define STATS_FILTER_DETAIL_BUF ((size_t)(STATS_FILTER_TOP_N) * 28U + 16U)
#define STATS_ALLOW_DETAIL_BUF  (512U + STATS_FILTER_DETAIL_BUF)
#define STATS_DROPS_DETAIL_BUF  (2048U + STATS_FILTER_DETAIL_BUF)
#define STATS_LINE_BUF          (3072U + 2U * STATS_FILTER_DETAIL_BUF)

// Fixed fields and list prefixes, then ",NAME:u64" and ",#u32:u64" at full width.
#define ROLLUP_REASON_SIZE(name, cat, layer, str, path, bg) + sizeof(str) + 21U
enum { ROLLUP_LINE_BUF = 864U + 2U * 33U * STATS_FILTER_TOP_N XDP_REASON_TABLE(ROLLUP_REASON_SIZE) };
#undef ROLLUP_REASON_SIZE

enum { BAN_BUSY, BAN_FULL, BAN_ERROR_COUNT, BAN_APPLIED, BAN_CANCELLED, LOG_DROPPED, BAN_COUNTERS };

typedef struct
{
    u64 cnt[XDP_REASON_MAX];
    u64 ban[BAN_COUNTERS];
    u64 pass_bytes;
    u64 drop_bytes;
    u64 v4_pass, v4_drop;
    u64 v6_pass, v6_drop;
    int has_gen;
    u32 gen;
    int has_filter;
    u32 filter_gen;
    u64 filter_allow[MAX_FILTERS];
    u64 filter_drop[MAX_FILTERS];
} stats_snapshot_t;

static struct timespec last_update_time = {0};
static int has_last_sample = 0;
static stats_snapshot_t last_sample = {0};

static int has_last_logged = 0;
static int last_logged_per_second = -1;
static int last_logged_all_zero = 0;
static stats_snapshot_t last_logged = {0};
static int last_logged_has_active = 0;
static u64 last_logged_active_bans = 0;
static stats_runtime_t stats_runtime = {0};

static int rollup_initialized = 0;
static u64 rollup_base_ms = 0;
static stats_snapshot_t rollup_base = {0};

// The restored bank retains its counters. Only carry baselines for that exact policy.
void stats_filter_rollback(u32 previous)
{
    if (last_sample.has_filter && last_sample.filter_gen == previous) last_sample.filter_gen += 2;
    if (rollup_base.has_filter && rollup_base.filter_gen == previous) rollup_base.filter_gen += 2;
}

void stats_set_runtime(const stats_runtime_t *rt)
{
    if (rt) stats_runtime = *rt;
    else stats_runtime = (stats_runtime_t){0};
}

void reset_stats_log_state(void)
{
    has_last_logged = 0;
    last_logged_per_second = -1;
    last_logged_all_zero = 0;
    memset(&last_logged, 0, sizeof(last_logged));
    last_logged_has_active = 0;
    last_logged_active_bans = 0;
}

void reset_stats_state(void)
{
    has_last_sample = 0;
    memset(&last_sample, 0, sizeof(last_sample));
    stats_runtime = (stats_runtime_t){0};
    reset_stats_log_state();
}

static u64 rollup_ranges_active = 0;
static u64 rollup_subnet_bans, rollup_subnet_full, rollup_subnet_error;

void stats_rollup_reset(void)
{
    rollup_initialized = 0;
    rollup_base_ms = 0;
    rollup_ranges_active = 0;
    rollup_subnet_bans = rollup_subnet_full = rollup_subnet_error = 0;
    memset(&rollup_base, 0, sizeof(rollup_base));
}

void stats_rollup_set_ranges_active(u64 active_ranges)
{
    rollup_ranges_active = active_ranges;
}

void stats_rollup_add_subnet_bans(u64 count, int full, int failed)
{
    rollup_subnet_bans += count;
    // Count affected family passes, not every candidate left behind.
    rollup_subnet_full += !!full;
    rollup_subnet_error += !!failed;
}

static inline u64 counter_delta(u64 cur, u64 prev)
{
    return cur >= prev ? cur - prev : 0;
}

// Counter reset (e.g. map recreated) restarts from zero, so the current value is the delta.
static inline u64 counter_delta_reset(u64 cur, u64 prev)
{
    return cur >= prev ? cur - prev : cur;
}

// Copies aggregate counters and policy generation; per-rule filter fields are left untouched.
static void snapshot_copy_counters(stats_snapshot_t *dst, const stats_snapshot_t *src)
{
    memcpy(dst->cnt, src->cnt, sizeof(dst->cnt));
    memcpy(dst->ban, src->ban, sizeof(dst->ban));
    dst->pass_bytes = src->pass_bytes;
    dst->drop_bytes = src->drop_bytes;
    dst->v4_pass = src->v4_pass;
    dst->v4_drop = src->v4_drop;
    dst->v6_pass = src->v6_pass;
    dst->v6_drop = src->v6_drop;
    dst->has_gen = src->has_gen;
    dst->gen = src->gen;
}

static int snapshot_counters_equal(const stats_snapshot_t *a, const stats_snapshot_t *b)
{
    return memcmp(a->cnt, b->cnt, sizeof(a->cnt)) == 0 &&
           memcmp(a->ban, b->ban, sizeof(a->ban)) == 0 &&
           a->pass_bytes == b->pass_bytes && a->drop_bytes == b->drop_bytes &&
           a->v4_pass == b->v4_pass && a->v4_drop == b->v4_drop &&
           a->v6_pass == b->v6_pass && a->v6_drop == b->v6_drop &&
           a->has_gen == b->has_gen && (!a->has_gen || a->gen == b->gen);
}

/**
 * Reads aggregate per-CPU counters and (optionally) the active policy generation.
 * Filter fields are cleared; use read_filter_snapshot() to fill them on demand.
 *
 * @return 0 on success, -1 if the stats map could not be read.
 */
static int read_stats_snapshot(int map_stats, int map_policy, int cpus, stats_snapshot_t *out)
{
    memset(out, 0, sizeof(*out));
    if (cpus < 1 || map_stats < 0) return -1;

    stats_t *stats = calloc((size_t)cpus, sizeof(*stats));
    if (!stats) return -1;

    u32 key = 0;
    if (bpf_map_lookup_elem(map_stats, &key, stats) != 0)
    {
        free(stats);
        return -1;
    }

    for (int i = 0; i < cpus; i++)
    {
        for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
            out->cnt[r] += stats[i].cnt[r];
        out->ban[BAN_BUSY] += stats[i].ban_busy;
        out->ban[BAN_FULL] += stats[i].ban_full;
        out->ban[BAN_ERROR_COUNT] += stats[i].ban_error;
        out->ban[BAN_APPLIED] += stats[i].ban_applied;
        out->ban[BAN_CANCELLED] += stats[i].ban_cancelled;
        out->ban[LOG_DROPPED] += stats[i].log_dropped;
        out->pass_bytes += stats[i].pass_bytes;
        out->drop_bytes += stats[i].drop_bytes;
        out->v4_pass += stats[i].v4_pass;
        out->v4_drop += stats[i].v4_drop;
#ifdef ENABLE_IPV6
        out->v6_pass += stats[i].v6_pass;
        out->v6_drop += stats[i].v6_drop;
#endif
    }
    free(stats);

    if (map_policy >= 0 && bpf_map_lookup_elem(map_policy, &key, &out->gen) == 0)
        out->has_gen = 1;
    else
        out->gen = 0;

    return 0;
}

/**
 * Reads per-rule allow/drop counters from the bank selected by snap->gen and
 * verifies the generation did not flip mid-read.
 *
 * @return 0 on success (snap->has_filter = 1), -1 otherwise (snap->has_filter = 0).
 */
static int read_filter_snapshot(int map_filter_stats, int map_policy, int cpus, stats_snapshot_t *snap)
{
    snap->has_filter = 0;
    snap->filter_gen = 0;
    memset(snap->filter_allow, 0, sizeof(snap->filter_allow));
    memset(snap->filter_drop, 0, sizeof(snap->filter_drop));

    if (map_filter_stats < 0 || cpus < 1) return -1;
    // A configured but unreadable policy map means the active bank is unknown.
    if (map_policy >= 0 && !snap->has_gen) return -1;

    filter_stats_t *fstats = calloc((size_t)cpus, sizeof(*fstats));
    if (!fstats) return -1;

    u32 generation = snap->gen;
    u32 bank = (generation & 1U) * MAX_FILTERS;
    for (u32 i = 0; i < MAX_FILTERS; i++)
    {
        u32 slot = bank + i;
        if (bpf_map_lookup_elem(map_filter_stats, &slot, fstats) != 0)
        {
            free(fstats);
            return -1;
        }
        for (int c = 0; c < cpus; c++)
        {
            snap->filter_allow[i] += fstats[c].allow;
            snap->filter_drop[i] += fstats[c].drop;
        }
    }
    free(fstats);

    if (map_policy >= 0)
    {
        u32 zero = 0, gen_after = 0;
        if (bpf_map_lookup_elem(map_policy, &zero, &gen_after) != 0 || gen_after != generation)
            return -1;
    }

    snap->has_filter = 1;
    snap->filter_gen = generation;
    return 0;
}

static void format_uptime(char *buf, size_t sz, u64 sec)
{
    if (sec < 60ULL)
        snprintf(buf, sz, "%llus", (unsigned long long)sec);
    else if (sec < 3600ULL)
        snprintf(buf, sz, "%llum%02llus", (unsigned long long)(sec / 60ULL), (unsigned long long)(sec % 60ULL));
    else if (sec < 86400ULL)
        snprintf(buf, sz, "%lluh%02llum", (unsigned long long)(sec / 3600ULL), (unsigned long long)((sec % 3600ULL) / 60ULL));
    else
        snprintf(buf, sz, "%llud%02lluh", (unsigned long long)(sec / 86400ULL), (unsigned long long)((sec % 86400ULL) / 3600ULL));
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
    stats_snapshot_t cur;
    if (read_stats_snapshot(map_stats, map_policy, cpus, &cur) != 0)
    {
        return EXIT_FAILURE;
    }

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
                    raw[r] = counter_delta(cur.cnt[r], last_sample.cnt[r]);
                    val[r] = calc_pps(raw[r], elapsed_time);
                }
                for (int b = 0; b < BAN_COUNTERS; b++)
                {
                    ban_val[b] = counter_delta(cur.ban[b], last_sample.ban[b]);
                }
                pass_bytes_raw = counter_delta(cur.pass_bytes, last_sample.pass_bytes);
                drop_bytes_raw = counter_delta(cur.drop_bytes, last_sample.drop_bytes);
                v4_pass_raw = counter_delta(cur.v4_pass, last_sample.v4_pass);
                v4_drop_raw = counter_delta(cur.v4_drop, last_sample.v4_drop);
                v6_pass_raw = counter_delta(cur.v6_pass, last_sample.v6_pass);
                v6_drop_raw = counter_delta(cur.v6_drop, last_sample.v6_drop);
            }
        }
        else
        {
            is_baseline = 1;
        }

        // Filter fields of last_sample are refreshed separately, only when per-rule stats are read.
        snapshot_copy_counters(&last_sample, &cur);
        last_update_time = now;
        has_last_sample = 1;
    }
    else
    {
        has_last_sample = 0;
        last_sample.has_filter = 0;
        memcpy(raw, cur.cnt, sizeof(raw));
        memcpy(val, cur.cnt, sizeof(val));
        memcpy(ban_val, cur.ban, sizeof(ban_val));
        pass_bytes_raw = cur.pass_bytes;
        drop_bytes_raw = cur.drop_bytes;
        v4_pass_raw = cur.v4_pass;
        v4_drop_raw = cur.v4_drop;
        v6_pass_raw = cur.v6_pass;
        v6_drop_raw = cur.v6_drop;
    }

    char allow_rules_detail[STATS_FILTER_DETAIL_BUF] = "";
    char drop_rules_detail[STATS_FILTER_DETAIL_BUF] = "";
    u64 filter_drop_raw = raw[XDP_REASON_DROP_FILTER] +
                          raw[XDP_REASON_DROP_FILTER_SHIELDED] +
                          raw[XDP_REASON_DROP_FILTER_BLOCK_FAILED];
    int need_filter_stats = (STATS_FILTER_TOP_N > 0) && (map_filter_stats >= 0) &&
                            (is_baseline || (per_second && !last_sample.has_filter) ||
                             raw[XDP_REASON_ALLOW_FILTER] > 0 || filter_drop_raw > 0);
    if (need_filter_stats && read_filter_snapshot(map_filter_stats, map_policy, cpus, &cur) == 0)
    {
        u64 raw_allow[MAX_FILTERS] = {0};
        u64 val_allow[MAX_FILTERS] = {0};
        u64 raw_drop[MAX_FILTERS] = {0};
        u64 val_drop[MAX_FILTERS] = {0};
        if (per_second)
        {
            if (last_sample.has_filter && elapsed_time > 0.0)
            {
                int same_gen = (cur.filter_gen == last_sample.filter_gen);
                for (u32 i = 0; i < MAX_FILTERS; i++)
                {
                    u64 prev_a = same_gen ? last_sample.filter_allow[i] : 0;
                    u64 prev_d = same_gen ? last_sample.filter_drop[i] : 0;
                    raw_allow[i] = counter_delta(cur.filter_allow[i], prev_a);
                    val_allow[i] = calc_pps(raw_allow[i], elapsed_time);
                    raw_drop[i] = counter_delta(cur.filter_drop[i], prev_d);
                    val_drop[i] = calc_pps(raw_drop[i], elapsed_time);
                }
            }
            memcpy(last_sample.filter_allow, cur.filter_allow, sizeof(last_sample.filter_allow));
            memcpy(last_sample.filter_drop, cur.filter_drop, sizeof(last_sample.filter_drop));
            last_sample.filter_gen = cur.filter_gen;
            last_sample.has_filter = 1;
        }
        else
        {
            memcpy(raw_allow, cur.filter_allow, sizeof(raw_allow));
            memcpy(val_allow, cur.filter_allow, sizeof(val_allow));
            memcpy(raw_drop, cur.filter_drop, sizeof(raw_drop));
            memcpy(val_drop, cur.filter_drop, sizeof(val_drop));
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
    else if (restored || ban_val[BAN_APPLIED] || ban_val[BAN_CANCELLED] ||
             (stats_runtime.has_active_bans && stats_runtime.active_bans))
    {
        if (stats_runtime.has_active_bans && stats_runtime.ban_capacity > 0)
        {
            double pct = (double)stats_runtime.active_bans * 100.0 / (double)stats_runtime.ban_capacity;
            snprintf(bans + used, sizeof(bans) - used,
                     "  |  Bans (total) active=%llu(%.1f%%) total=%llu restored=%llu applied=%llu cancelled=%llu",
                     (unsigned long long)stats_runtime.active_bans, pct,
                     restored + ban_val[BAN_APPLIED], restored, ban_val[BAN_APPLIED], ban_val[BAN_CANCELLED]);
        }
        else
        {
            snprintf(bans + used, sizeof(bans) - used,
                     "  |  Bans (total) total=%llu restored=%llu applied=%llu cancelled=%llu",
                     restored + ban_val[BAN_APPLIED], restored, ban_val[BAN_APPLIED], ban_val[BAN_CANCELLED]);
        }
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
        const char *ip_unit = per_second ? "PPS" : "";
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

    char up_prefix[40] = "";
    if (stats_runtime.has_uptime)
    {
        char up_str[24];
        format_uptime(up_str, sizeof(up_str), stats_runtime.uptime_sec);
        snprintf(up_prefix, sizeof(up_prefix), "up=%s  |  ", up_str);
    }

    int is_tty = isatty(STDOUT_FILENO);
    if (is_tty)
    {
        char tty_line[STATS_LINE_BUF];
        snprintf(tty_line, sizeof(tty_line),
                 "%s\033[1;32mAllowed:\033[0m %s%s  |  \033[1;31mDropped:\033[0m %s  |  \033[1;34mPassed:\033[0m %s%s%s%s%s%s",
                 up_prefix, allowed_str, allow_detail, dropped_str, passed_str, pass_detail,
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
                    snapshot_counters_equal(&cur, &last_logged) &&
                    stats_runtime.has_active_bans == last_logged_has_active &&
                    (!stats_runtime.has_active_bans || stats_runtime.active_bans == last_logged_active_bans));
        }

        if (!skip)
        {
            snapshot_copy_counters(&last_logged, &cur);
            last_logged_has_active = stats_runtime.has_active_bans;
            last_logged_active_bans = stats_runtime.active_bans;
            last_logged_per_second = per_second;
            has_last_logged = 1;

            char plain_line[STATS_LINE_BUF];
            snprintf(plain_line, sizeof(plain_line),
                     "[STATS] %sAllowed: %s%s  |  Dropped: %s  |  Passed: %s%s%s%s%s%s",
                     up_prefix, allowed_str, allow_detail, dropped_str, passed_str, pass_detail,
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

// =========================================================================
// Periodic delta rollup ledger (pure userspace, independent baseline)
// =========================================================================
static int read_rollup_snapshot(int map_stats, int map_filter_stats, int map_policy, int cpus, stats_snapshot_t *out)
{
    if (read_stats_snapshot(map_stats, map_policy, cpus, out) != 0) return -1;
#if defined(ENABLE_FILTERS) && (STATS_FILTER_TOP_N > 0)
    // Best effort: a failed or torn per-rule read leaves no reliable per-rule baseline.
    if (map_policy >= 0 && out->has_gen)
        (void)read_filter_snapshot(map_filter_stats, map_policy, cpus, out);
#else
    (void)map_filter_stats;
#endif
    return 0;
}

int stats_rollup_init(int map_stats, int map_filter_stats, int map_policy, int cpus)
{
    stats_rollup_reset();
    if (read_rollup_snapshot(map_stats, map_filter_stats, map_policy, cpus, &rollup_base) != 0)
        return -1;
    rollup_base_ms = get_monotonic_ms();
    rollup_initialized = 1;
    return 0;
}

#if defined(ENABLE_FILTERS) && (STATS_FILTER_TOP_N > 0)
static void append_rollup_top(char *line, size_t size, size_t *len, const char *label,
                              const u64 *current, const u64 *base)
{
    typedef struct { u32 id; u64 cnt; } top_rule_t;
    top_rule_t top[STATS_FILTER_TOP_N];
    int ntop = 0;
    for (u32 idx = 0; idx < MAX_FILTERS; idx++)
    {
        u64 base_v = base ? base[idx] : 0;
        u64 dv = counter_delta_reset(current[idx], base_v);
        if (dv == 0) continue;
        if (ntop == STATS_FILTER_TOP_N && dv <= top[STATS_FILTER_TOP_N - 1].cnt)
            continue;
        int pos = ntop < STATS_FILTER_TOP_N ? ntop++ : STATS_FILTER_TOP_N - 1;
        top[pos] = (top_rule_t){.id = idx + 1, .cnt = dv};
        while (pos > 0 && top[pos].cnt > top[pos - 1].cnt)
        {
            top_rule_t tmp = top[pos - 1];
            top[pos - 1] = top[pos];
            top[pos] = tmp;
            pos--;
        }
    }
    for (int i = 0; i < ntop; i++)
        buf_appendf(line, size, len, "%s#%u:%llu",
                    i ? "," : label, top[i].id, (unsigned long long)top[i].cnt);
}
#endif

int stats_rollup_flush(int state_dir, int map_stats, int map_filter_stats, int map_policy, int cpus,
                       u64 active_bans, u64 ban_capacity, int force)
{
    if (state_dir < 0 || map_stats < 0 || cpus < 1) return 0;

    stats_snapshot_t cur;
    if (read_rollup_snapshot(map_stats, map_filter_stats, map_policy, cpus, &cur) != 0)
        return -1;

    u64 now_ms = get_monotonic_ms();
    if (!rollup_initialized)
    {
        // Retry only the map baseline. GC may already have recorded independent events.
        rollup_base = cur;
        rollup_base_ms = now_ms;
        rollup_initialized = 1;
        force = 1; // Flush pending GC events now, outside the next timed window.
    }
    u64 dur_s = (now_ms >= rollup_base_ms) ? ((now_ms - rollup_base_ms) / 1000ULL) : 0;

    u64 d_cnt[XDP_REASON_MAX] = {0};
    u64 d_pass = 0, d_drop = 0;
    for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
    {
        d_cnt[r] = counter_delta_reset(cur.cnt[r], rollup_base.cnt[r]);
        const xdp_reason_meta_t *meta = xdp_reason_get_meta(r);
        if (meta->cat == STAT_CAT_DROP) d_drop += d_cnt[r];
        else if (meta->cat == STAT_CAT_ALLOW || meta->cat == STAT_CAT_PASS) d_pass += d_cnt[r];
    }
    u64 delta[BAN_COUNTERS];
    int has_events = rollup_subnet_bans || rollup_subnet_full || rollup_subnet_error;
    for (int i = 0; i < BAN_COUNTERS; i++)
    {
        delta[i] = counter_delta_reset(cur.ban[i], rollup_base.ban[i]);
        has_events |= delta[i] != 0;
    }
    u64 d_pb = counter_delta_reset(cur.pass_bytes, rollup_base.pass_bytes);
    u64 d_db = counter_delta_reset(cur.drop_bytes, rollup_base.drop_bytes);

    // EtherType counters include uncounted block hits and exclude non-IP frames.
    u64 v4_pass = counter_delta_reset(cur.v4_pass, rollup_base.v4_pass);
    u64 v4_drop = counter_delta_reset(cur.v4_drop, rollup_base.v4_drop);
    u64 v6_pass = counter_delta_reset(cur.v6_pass, rollup_base.v6_pass);
    u64 v6_drop = counter_delta_reset(cur.v6_drop, rollup_base.v6_drop);
    if (!dur_s && (!force || !(d_pass || d_drop || d_pb || d_db || v4_pass || v4_drop ||
                               v6_pass || v6_drop || has_events)))
    {
        // An empty forced window still provides a valid starting point for rule deltas.
        if (force && !rollup_base.has_filter && cur.has_filter)
            rollup_base = cur;
        return 0;
    }

    // Same "[YY-MM-DD HH:MM:SS]" local-time prefix as the main log so stats.log lines grep/merge alike.
    char ts[24];
    log_format_timestamp(time(NULL), ts, sizeof(ts));

    double cap_pct = ban_capacity > 0 ? ((double)active_bans * 100.0 / (double)ban_capacity) : 0.0;

    char line[ROLLUP_LINE_BUF];
    size_t len = 0;
    buf_appendf(line, sizeof(line), &len,
                "%s[ROLLUP] dur_s=%llu pass=%llu drop=%llu rx_pass_b=%llu rx_drop_b=%llu "
                "bans_active=%llu bans_applied=%llu ban_cap_pct=%.1f",
                ts, (unsigned long long)dur_s, (unsigned long long)d_pass, (unsigned long long)d_drop,
                (unsigned long long)d_pb, (unsigned long long)d_db,
                (unsigned long long)active_bans, (unsigned long long)delta[BAN_APPLIED], cap_pct);
    buf_appendf(line, sizeof(line), &len, " v4_pass=%llu v4_drop=%llu", v4_pass, v4_drop);
#ifdef ENABLE_IPV6
    buf_appendf(line, sizeof(line), &len, " v6_pass=%llu v6_drop=%llu", v6_pass, v6_drop);
#endif
    if (rollup_ranges_active > 0)
        buf_appendf(line, sizeof(line), &len, " ranges_active=%llu", (unsigned long long)rollup_ranges_active);
    if (rollup_subnet_bans > 0)
        buf_appendf(line, sizeof(line), &len, " subnet_bans=%llu", (unsigned long long)rollup_subnet_bans);
    if (rollup_subnet_full)
        buf_appendf(line, sizeof(line), &len, " subnet_full=%llu", (unsigned long long)rollup_subnet_full);
    if (rollup_subnet_error)
        buf_appendf(line, sizeof(line), &len, " subnet_error=%llu", (unsigned long long)rollup_subnet_error);
    if (cur.has_gen)
        buf_appendf(line, sizeof(line), &len, " policy_generation=%u", cur.gen);
    buf_appendf(line, sizeof(line), &len,
                " ban_busy=%llu ban_full=%llu ban_error=%llu ban_cancelled=%llu logs_dropped=%llu",
                (unsigned long long)delta[BAN_BUSY], (unsigned long long)delta[BAN_FULL],
                (unsigned long long)delta[BAN_ERROR_COUNT], (unsigned long long)delta[BAN_CANCELLED],
                (unsigned long long)delta[LOG_DROPPED]);

    static const char *const labels[] = {
        [STAT_CAT_ALLOW] = " allows=", [STAT_CAT_PASS] = " passes=", [STAT_CAT_DROP] = " drops="
    };
    for (stat_cat_t cat = STAT_CAT_ALLOW; cat <= STAT_CAT_DROP; cat++)
    {
        const char *sep = labels[cat];
        for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
        {
            if (!d_cnt[r]) continue;
            const xdp_reason_meta_t *meta = xdp_reason_get_meta(r);
            if (meta->cat != cat) continue;
            buf_appendf(line, sizeof(line), &len, "%s%s:%llu",
                        sep, meta->name, (unsigned long long)d_cnt[r]);
            sep = ",";
        }
    }

#if defined(ENABLE_FILTERS) && (STATS_FILTER_TOP_N > 0)
    // Both endpoints must be reliable. After a torn read, rebase without replaying old hits.
    if (cur.has_filter && rollup_base.has_filter)
    {
        int same = cur.filter_gen == rollup_base.filter_gen;
        append_rollup_top(line, sizeof(line), &len, " top_allow=", cur.filter_allow,
                          same ? rollup_base.filter_allow : NULL);
        append_rollup_top(line, sizeof(line), &len, " top_drop=", cur.filter_drop,
                          same ? rollup_base.filter_drop : NULL);
    }
#endif
    // Always terminate the record, even if the body was truncated.
    if (len + 1 >= sizeof(line)) len = sizeof(line) - 2;
    line[len++] = '\n';
    line[len] = '\0';

    int fd = openat(state_dir, "stats.log", O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    ssize_t wr = write(fd, line, len);
    int close_rc = close(fd);
    if (wr != (ssize_t)len || close_rc != 0) return -1;

    rollup_base_ms = now_ms;
    rollup_subnet_bans = rollup_subnet_full = rollup_subnet_error = 0;
    rollup_base = cur;
    return 0;
}
