// On-demand exact per-reason / per-path XDP latency profiler via fentry/fexit.
// Attaches to live xdp_prog_main without restarting xdpfw and detaches cleanly on exit.

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <common/all.h>
#include <trace/trace_types.h>

#ifdef __LIBXDP_STATIC__
#include <bpf.h>
#include <libbpf.h>
#else
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#endif

static volatile sig_atomic_t stop_trace = 0;

static void on_signal(int sig)
{
    (void)sig;
    stop_trace = 1;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: sudo %s [OPTIONS] [SECONDS]\n\n"
            "Attach temporary fentry/fexit probes to the live xdp_prog_main and measure\n"
            "exact per-path and per-reason packet latency (Avg, Min, P50, P95, P99, Max).\n"
            "Detaches automatically on exit or Ctrl-C, restoring zero timing overhead.\n\n"
            "Options:\n"
            "  -o, --obj <path>   Path to xdp_trace.o (default: ./build/xdp/xdp_trace.o or /etc/xdpfw/xdp_trace.o).\n"
            "  -p, --prog-id <id> Attach to a specific BPF program ID instead of auto-detecting xdp_prog_main.\n"
            "  -n, --top <N>      Max per-reason rows to display (default: 20, 0 = all).\n"
            "  -h, --help         Show this help message.\n",
            prog);
}

static int find_live_xdp_prog(u32 requested_id, int *prog_fd_out, int *stats_map_fd_out, u32 *prog_id_out)
{
    *prog_fd_out = -1;
    *stats_map_fd_out = -1;
    *prog_id_out = 0;

    u32 id = 0;
    while (1)
    {
        if (requested_id)
        {
            if (id) break;
            id = requested_id;
        }
        else if (bpf_prog_get_next_id(id, &id) != 0)
        {
            break;
        }

        int pfd = bpf_prog_get_fd_by_id(id);
        if (pfd < 0)
        {
            if (requested_id) break;
            continue;
        }

        struct bpf_prog_info info = {0};
        u32 info_len = sizeof(info);
        if (bpf_obj_get_info_by_fd(pfd, &info, &info_len) != 0)
        {
            close(pfd);
            continue;
        }

        if (!requested_id && strcmp(info.name, "xdp_prog_main") != 0)
        {
            close(pfd);
            continue;
        }

        u32 nr_maps = info.nr_map_ids;
        u32 *map_ids = nr_maps ? calloc(nr_maps, sizeof(u32)) : NULL;
        int stats_fd = -1;
        if (map_ids)
        {
            memset(&info, 0, sizeof(info));
            info.nr_map_ids = nr_maps;
            info.map_ids = (uintptr_t)map_ids;
            info_len = sizeof(info);
            if (bpf_obj_get_info_by_fd(pfd, &info, &info_len) == 0)
            {
                for (u32 i = 0; i < info.nr_map_ids; i++)
                {
                    int mfd = bpf_map_get_fd_by_id(map_ids[i]);
                    if (mfd < 0) continue;
                    struct bpf_map_info minfo = {0};
                    u32 mlen = sizeof(minfo);
                    if (bpf_obj_get_info_by_fd(mfd, &minfo, &mlen) == 0 &&
                        strcmp(minfo.name, "map_stats") == 0)
                    {
                        if (minfo.value_size != sizeof(stats_t))
                        {
                            fprintf(stderr,
                                    "[ERROR] Live map_stats value_size (%u B) != expected sizeof(stats_t) (%zu B).\n"
                                    "Rebuild and restart xdpfw with matching xdp_prog.o before running xdpfw-trace.\n",
                                    minfo.value_size, sizeof(stats_t));
                            close(mfd);
                            free(map_ids);
                            close(pfd);
                            return -2;
                        }
                        stats_fd = mfd;
                        break;
                    }
                    close(mfd);
                }
            }
            free(map_ids);
        }

        if (stats_fd >= 0)
        {
            *prog_fd_out = pfd;
            *stats_map_fd_out = stats_fd;
            *prog_id_out = id;
            return 0;
        }
        close(pfd);
    }

    return -1;
}

static const char *resolve_trace_obj(const char *override_path)
{
    if (override_path && *override_path) return override_path;
    if (access("build/xdp/xdp_trace.o", R_OK) == 0) return "build/xdp/xdp_trace.o";
    if (access("/etc/xdpfw/xdp_trace.o", R_OK) == 0) return "/etc/xdpfw/xdp_trace.o";
    return NULL;
}

enum path_bucket
{
    PATH_FAST = 0,
    PATH_EARLY = 1,
    PATH_STAGE7 = 2,
    PATH_SLOW = 3,
    PATH_UNCOUNTED = 4,
    PATH_MAX = 5
};

static const char *const reason_display_names[XDP_REASON_MAX] = {
    [XDP_REASON_NONE] = "UNCOUNTED",
#define TRACE_REASON_NAME(suffix, cat, layer, str) [XDP_REASON_##suffix] = str,
    XDP_REASON_TABLE(TRACE_REASON_NAME)
#undef TRACE_REASON_NAME
};

static const char *path_names[PATH_MAX] = {
    "Fast Path (bypass / cache)",
    "Early Drop (Stage 0-6 / block)",
    "Stage 7 (rule scan / pass)",
    "Slow Path (RL / ban escalation)",
    "Uncounted (stats disabled)",
};

static enum path_bucket classify_reason_id(u32 reason)
{
    if (reason == XDP_REASON_NONE || reason >= XDP_REASON_MAX) return PATH_UNCOUNTED;
    switch (reason)
    {
        case XDP_REASON_ALLOW_CACHE:
        case XDP_REASON_ALLOW_OUTBOUND:
        case XDP_REASON_ALLOW_OUTBOUND_UNCONN:
        case XDP_REASON_ALLOW_ARP:
        case XDP_REASON_ALLOW_NDP:
            return PATH_FAST;

        case XDP_REASON_ALLOW_FILTER:
        case XDP_REASON_PASS_TCP_ORPHAN_ACK:
        case XDP_REASON_PASS_CLOSED_PORT:
        case XDP_REASON_PASS_DEFAULT_TCP:
        case XDP_REASON_PASS_DEFAULT_UDP:
        case XDP_REASON_PASS_DEFAULT_ICMP:
        case XDP_REASON_DROP_FILTER:
        case XDP_REASON_DROP_FILTER_SHIELDED:
        case XDP_REASON_DROP_POLICY_SWITCH:
        case XDP_REASON_DROP_TCP_NO_SOCK:
        case XDP_REASON_DROP_UDP_UNCONN_SOFT:
            return PATH_STAGE7;

        case XDP_REASON_DROP_ICMP_IP_RL:
        case XDP_REASON_DROP_ICMP_ECHO_RL:
        case XDP_REASON_DROP_ICMP_ERR_RL:
        case XDP_REASON_DROP_TCP_SYN_IP_SOFT:
        case XDP_REASON_DROP_TCP_SYN_IP_RL:
        case XDP_REASON_DROP_TCP_SYN_GLOBAL_RL:
        case XDP_REASON_DROP_UDP_QUIC_GLOBAL_RL:
        case XDP_REASON_DROP_UDP_QUIC_IP_SOFT:
        case XDP_REASON_DROP_UDP_QUIC_IP_RL:
        case XDP_REASON_DROP_UDP_UNCONN_HARD:
        case XDP_REASON_DROP_UDP_UNCONN_HARD_FAILED:
        case XDP_REASON_DROP_PORT_SCAN:
        case XDP_REASON_DROP_PORT_SCAN_FAILED:
        case XDP_REASON_DROP_ABUSE_STRIKE:
        case XDP_REASON_DROP_ABUSE_STRIKE_FAILED:
        case XDP_REASON_DROP_FILTER_BLOCK_FAILED:
            return PATH_SLOW;

        default:
            return PATH_EARLY;
    }
}

static void merge_bin(trace_reason_t *dst, const trace_reason_t *src)
{
    if (!src->count) return;
    dst->count += src->count;
    dst->total_ns += src->total_ns;
    if (src->min_ns && (!dst->min_ns || src->min_ns < dst->min_ns)) dst->min_ns = src->min_ns;
    if (src->max_ns > dst->max_ns) dst->max_ns = src->max_ns;
    for (int b = 0; b < TRACE_HIST_BUCKETS; b++) dst->hist[b] += src->hist[b];
}

// Estimate percentile from log2 histogram buckets (midpoint of the matching bucket).
static u64 hist_percentile_ns(const trace_reason_t *r, double q)
{
    if (!r->count) return 0;
    u64 target = (u64)(r->count * q);
    if (target == 0) target = 1;
    u64 acc = 0;
    for (int b = 0; b < TRACE_HIST_BUCKETS; b++)
    {
        acc += r->hist[b];
        if (acc >= target)
        {
            u64 lo = (b == 0) ? 0ULL : (1ULL << (b + 5));
            u64 hi = (b == TRACE_HIST_BUCKETS - 1) ? r->max_ns : ((1ULL << (b + 6)) - 1ULL);
            u64 est = (lo + hi) / 2ULL;
            if (r->min_ns && est < r->min_ns) est = r->min_ns;
            if (r->max_ns && est > r->max_ns) est = r->max_ns;
            return est;
        }
    }
    return r->max_ns;
}

typedef struct
{
    u32 reason;
    trace_reason_t stats;
} reason_row_t;

static int cmp_reason_row(const void *a, const void *b)
{
    const reason_row_t *ra = a;
    const reason_row_t *rb = b;
    if (ra->stats.total_ns != rb->stats.total_ns)
        return ra->stats.total_ns < rb->stats.total_ns ? 1 : -1;
    if (ra->stats.count != rb->stats.count)
        return ra->stats.count < rb->stats.count ? 1 : -1;
    return (ra->reason > rb->reason) - (ra->reason < rb->reason);
}

static double monotonic_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv)
{
    int duration = 10;
    int top_n = 20;
    u32 req_prog_id = 0;
    const char *obj_override = NULL;

    for (int i = 1; i < argc; i++)
    {
        if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help"))
        {
            usage(argv[0]);
            return EXIT_SUCCESS;
        }
        else if ((!strcmp(argv[i], "-o") || !strcmp(argv[i], "--obj")) && i + 1 < argc)
        {
            obj_override = argv[++i];
        }
        else if ((!strcmp(argv[i], "-p") || !strcmp(argv[i], "--prog-id")) && i + 1 < argc)
        {
            char *end = NULL;
            unsigned long v = strtoul(argv[++i], &end, 10);
            if (!end || *end || v == 0 || v > UINT32_MAX)
            {
                fprintf(stderr, "[ERROR] Invalid --prog-id.\n");
                return EXIT_FAILURE;
            }
            req_prog_id = (u32)v;
        }
        else if ((!strcmp(argv[i], "-n") || !strcmp(argv[i], "--top")) && i + 1 < argc)
        {
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || *end || v < 0 || v > XDP_REASON_MAX)
            {
                fprintf(stderr, "[ERROR] Invalid --top.\n");
                return EXIT_FAILURE;
            }
            top_n = (int)v;
        }
        else if (argv[i][0] == '-')
        {
            fprintf(stderr, "[ERROR] Unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return EXIT_FAILURE;
        }
        else
        {
            char *end = NULL;
            long v = strtol(argv[i], &end, 10);
            if (!end || *end || v < 1 || v > 86400)
            {
                fprintf(stderr, "[ERROR] Duration must be 1..86400 seconds.\n");
                return EXIT_FAILURE;
            }
            duration = (int)v;
        }
    }

    if (geteuid() != 0)
    {
        fprintf(stderr, "[ERROR] xdpfw-trace requires root (CAP_BPF / CAP_SYS_ADMIN).\n");
        return EXIT_FAILURE;
    }

    const char *obj_path = resolve_trace_obj(obj_override);
    if (!obj_path)
    {
        fprintf(stderr, "[ERROR] Cannot find xdp_trace.o (tried build/xdp/xdp_trace.o and /etc/xdpfw/xdp_trace.o).\n");
        return EXIT_FAILURE;
    }

    int prog_fd = -1, stats_fd = -1;
    u32 prog_id = 0;
    int frc = find_live_xdp_prog(req_prog_id, &prog_fd, &stats_fd, &prog_id);
    if (frc != 0)
    {
        if (frc == -1)
            fprintf(stderr, "[ERROR] Could not find live xdp_prog_main with map_stats (is xdpfw running?).\n");
        return EXIT_FAILURE;
    }

    struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
    if (libbpf_get_error(obj))
    {
        fprintf(stderr, "[ERROR] Failed to open %s: %s\n", obj_path, strerror((int)-libbpf_get_error(obj)));
        close(stats_fd);
        close(prog_fd);
        return EXIT_FAILURE;
    }

    struct bpf_map *m_stats = bpf_object__find_map_by_name(obj, "map_stats");
    struct bpf_map *m_bins = bpf_object__find_map_by_name(obj, "map_trace_bins");
    struct bpf_program *p_enter = bpf_object__find_program_by_name(obj, "trace_xdp_enter");
    struct bpf_program *p_exit = bpf_object__find_program_by_name(obj, "trace_xdp_exit");
    if (!m_stats || !m_bins || !p_enter || !p_exit)
    {
        fprintf(stderr, "[ERROR] Invalid trace object %s (missing maps or fentry/fexit programs).\n", obj_path);
        bpf_object__close(obj);
        close(stats_fd);
        close(prog_fd);
        return EXIT_FAILURE;
    }

    if (bpf_map__reuse_fd(m_stats, stats_fd) != 0 ||
        bpf_program__set_attach_target(p_enter, prog_fd, "xdp_prog_main") != 0 ||
        bpf_program__set_attach_target(p_exit, prog_fd, "xdp_prog_main") != 0)
    {
        fprintf(stderr, "[ERROR] Failed to bind trace object to live xdp_prog_main (id=%u).\n", prog_id);
        bpf_object__close(obj);
        close(stats_fd);
        close(prog_fd);
        return EXIT_FAILURE;
    }

    int err = bpf_object__load(obj);
    if (err)
    {
        fprintf(stderr, "[ERROR] Failed to load %s (%d): %s\n", obj_path, err, strerror(-err));
        bpf_object__close(obj);
        close(stats_fd);
        close(prog_fd);
        return EXIT_FAILURE;
    }

    struct bpf_link *link_exit = bpf_program__attach_trace(p_exit);
    if (libbpf_get_error(link_exit))
    {
        fprintf(stderr, "[ERROR] Failed to attach fexit/xdp_prog_main: %s\n",
                strerror((int)-libbpf_get_error(link_exit)));
        bpf_object__close(obj);
        close(stats_fd);
        close(prog_fd);
        return EXIT_FAILURE;
    }

    struct bpf_link *link_enter = bpf_program__attach_trace(p_enter);
    if (libbpf_get_error(link_enter))
    {
        fprintf(stderr, "[ERROR] Failed to attach fentry/xdp_prog_main: %s\n",
                strerror((int)-libbpf_get_error(link_enter)));
        bpf_link__destroy(link_exit);
        bpf_object__close(obj);
        close(stats_fd);
        close(prog_fd);
        return EXIT_FAILURE;
    }

    struct sigaction sa = {0};
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    printf("Tracing live xdp_prog_main (id=%u) for %ds via fentry/fexit (Ctrl-C to stop early)...\n",
           prog_id, duration);
    fflush(stdout);

    double t0 = monotonic_sec();
    for (int s = 0; s < duration && !stop_trace; s++)
    {
        struct timespec req = {.tv_sec = 1, .tv_nsec = 0};
        nanosleep(&req, NULL);
    }
    double elapsed = monotonic_sec() - t0;
    if (elapsed < 1e-6) elapsed = 1e-6;

    // Detach probes immediately so xdp_prog_main returns to zero timing overhead.
    bpf_link__destroy(link_enter);
    bpf_link__destroy(link_exit);

    int ncpus = libbpf_num_possible_cpus();
    if (ncpus < 1) ncpus = 1;
    trace_reason_t *percpu = calloc((size_t)ncpus, sizeof(*percpu));
    trace_reason_t by_reason[XDP_REASON_MAX];
    trace_reason_t by_path[PATH_MAX];
    trace_reason_t grand = {0};
    memset(by_reason, 0, sizeof(by_reason));
    memset(by_path, 0, sizeof(by_path));

    int bins_fd = bpf_map__fd(m_bins);
    if (percpu)
    {
        for (u32 r = 0; r < XDP_REASON_MAX; r++)
        {
            if (bpf_map_lookup_elem(bins_fd, &r, percpu) != 0) continue;
            for (int c = 0; c < ncpus; c++)
            {
                merge_bin(&by_reason[r], &percpu[c]);
            }
            if (by_reason[r].count)
            {
                merge_bin(&by_path[classify_reason_id(r)], &by_reason[r]);
                merge_bin(&grand, &by_reason[r]);
            }
        }
        free(percpu);
    }

    bpf_object__close(obj);
    close(stats_fd);
    close(prog_fd);

    printf("\n=== XDP-Firewall Exact Per-Path Latency Report (%.2fs, %llu packets, %.1f PPS) ===\n",
           elapsed, (unsigned long long)grand.count, (double)grand.count / elapsed);
    if (!grand.count)
    {
        printf("No packets observed during tracing window.\n");
        return EXIT_SUCCESS;
    }

    double total_core_pct = ((double)grand.total_ns / (elapsed * 1e9)) * 100.0;
    printf("Overall: Avg %llu ns | Min %llu ns | P50 ~%llu ns | P95 ~%llu ns | P99 ~%llu ns | Max %llu ns | CPU %.3f%% (1 core)\n\n",
           (unsigned long long)(grand.total_ns / grand.count),
           (unsigned long long)grand.min_ns,
           (unsigned long long)hist_percentile_ns(&grand, 0.50),
           (unsigned long long)hist_percentile_ns(&grand, 0.95),
           (unsigned long long)hist_percentile_ns(&grand, 0.99),
           (unsigned long long)grand.max_ns,
           total_core_pct);

    printf("%-33s %9s %7s %8s %8s %8s %8s %9s\n",
           "Path", "Packets", "Share", "Avg", "P50", "P99", "Max", "CPU(1c)");
    printf("-----------------------------------------------------------------------------------------------------\n");
    for (int p = 0; p < PATH_MAX; p++)
    {
        const trace_reason_t *b = &by_path[p];
        if (!b->count && p == PATH_UNCOUNTED) continue;
        if (!b->count)
        {
            printf("%-33s %9d %6.1f%% %8s %8s %8s %8s %8.3f%%\n",
                   path_names[p], 0, 0.0, "-", "-", "-", "-", 0.0);
            continue;
        }
        double share = (double)b->count / (double)grand.count * 100.0;
        double core_pct = ((double)b->total_ns / (elapsed * 1e9)) * 100.0;
        printf("%-33s %9llu %6.1f%% %6llu ns %6llu ns %6llu ns %6llu ns %8.3f%%\n",
               path_names[p],
               (unsigned long long)b->count,
               share,
               (unsigned long long)(b->total_ns / b->count),
               (unsigned long long)hist_percentile_ns(b, 0.50),
               (unsigned long long)hist_percentile_ns(b, 0.99),
               (unsigned long long)b->max_ns,
               core_pct);
    }

    reason_row_t rows[XDP_REASON_MAX];
    int nrows = 0;
    for (u32 r = 0; r < XDP_REASON_MAX; r++)
    {
        if (by_reason[r].count)
        {
            rows[nrows].reason = r;
            rows[nrows].stats = by_reason[r];
            nrows++;
        }
    }
    if (nrows > 1) qsort(rows, (size_t)nrows, sizeof(*rows), cmp_reason_row);

    int show = (top_n > 0 && top_n < nrows) ? top_n : nrows;
    printf("\n=== Exact Per-Reason Breakdown (top %d of %d active reasons, sorted by total time) ===\n",
           show, nrows);
    printf("%-24s %9s %7s %8s %8s %8s %8s %8s %8s\n",
           "Reason", "Packets", "Time%", "Avg", "Min", "P50", "P95", "P99", "Max");
    printf("-----------------------------------------------------------------------------------------------------\n");
    for (int i = 0; i < show; i++)
    {
        u32 r = rows[i].reason;
        const trace_reason_t *b = &rows[i].stats;
        const char *rname = (r < XDP_REASON_MAX && reason_display_names[r]) ? reason_display_names[r] : "UNKNOWN";
        double tshare = grand.total_ns ? ((double)b->total_ns / (double)grand.total_ns * 100.0) : 0.0;
        printf("%-24s %9llu %6.1f%% %6llu ns %6llu ns %6llu ns %6llu ns %6llu ns %6llu ns\n",
               rname,
               (unsigned long long)b->count,
               tshare,
               (unsigned long long)(b->total_ns / b->count),
               (unsigned long long)b->min_ns,
               (unsigned long long)hist_percentile_ns(b, 0.50),
               (unsigned long long)hist_percentile_ns(b, 0.95),
               (unsigned long long)hist_percentile_ns(b, 0.99),
               (unsigned long long)b->max_ns);
    }

    printf("\nNote: measured via temporary fentry/fexit + bpf_ktime_get_ns() (~30-50 ns probe overhead during trace;\n"
           "      zero timing overhead once detached). P50/P95/P99 are log2-histogram estimates.\n");
    return EXIT_SUCCESS;
}
