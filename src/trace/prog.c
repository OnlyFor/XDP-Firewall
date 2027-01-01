// On-demand exact per-reason / per-path XDP latency profiler via fentry/fexit.
// Attaches to live xdp_prog_main without restarting xdpfw and detaches cleanly on exit.

#include <arpa/inet.h>
#include <linux/bpf.h>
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
#include <btf.h>
#else
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <bpf/btf.h>
#endif

static volatile sig_atomic_t stop_trace = 0;

static void on_signal(int sig)
{
    // A full output pipe can block stdio even after the last ring callback.
    if (sig == SIGALRM && stop_trace) _exit(EXIT_FAILURE);
    stop_trace = 1;
    alarm(1);
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: sudo %s [OPTIONS] [SECONDS]\n\n"
            "Attach temporary fentry/fexit probes to the live xdp_prog_main and measure\n"
            "exact per-path and per-reason packet latency (Avg, Min, P50, P95, P99, Max).\n"
            "Detaches automatically on exit or Ctrl-C, restoring zero timing overhead.\n\n"
            "Options:\n"
            "  -o, --obj <path>   Override xdp_trace.o or xdp_capture.o in build/xdp or /etc/xdpfw.\n"
            "  --btf <path>       Matching kernel BTF for packet capture (default: auto).\n"
            "  -p, --prog-id <id> Attach to a specific BPF program ID instead of auto-detecting xdp_prog_main.\n"
            "  --tcp-peer         Stream TCP lookup verdicts and sock_ops events (-n counts both).\n"
            "  --ip ADDR[/BITS]   Capture either endpoint. Repeat or comma-separate IPv4/IPv6 prefixes\n"
            "                     (up to %u entries). Timing stays global.\n"
            "  --drops            Stream XDP_DROP packet headers.\n"
            "  --reason NAME      Stream headers for one reason (e.g. TCP_BAD_SYN).\n"
            "  --per-cpu          Show packet and timing totals by active CPU.\n"
            "  --hist [NAME]      Print latency histogram for all packets or one reason.\n"
            "  -n N               Stop after N captures, or set --top without capture.\n"
            "  --top N            Summary rows (default 20, 0 = all). Capture defaults to 10s.\n"
            "  -h, --help         Show this help message.\n",
            prog, TRACE_IP_MAX);
}

enum { NO_STATS_MAP = -1, INCOMPATIBLE_MAP = -2, INSPECTION_FAILED = -3 };

static u32 *prog_map_ids(int pfd, u32 count)
{
    struct bpf_prog_info info = {.nr_map_ids = count};
    u32 len = sizeof(info);
    u32 *ids = calloc(count, sizeof(*ids));
    if (!ids) return NULL;
    info.map_ids = (uintptr_t)ids;
    if (!bpf_obj_get_info_by_fd(pfd, &info, &len) && info.nr_map_ids == count) return ids;
    free(ids);
    return NULL;
}

static int find_prog_map(int pfd, u32 count, const char *name, u32 type, u32 key, u32 value)
{
    if (!count) return NO_STATS_MAP;
    u32 *ids = prog_map_ids(pfd, count);
    if (!ids) return INSPECTION_FAILED;
    int result = NO_STATS_MAP;
    for (u32 i = 0; result == NO_STATS_MAP && i < count; i++)
    {
        int fd = bpf_map_get_fd_by_id(ids[i]);
        struct bpf_map_info map = {0};
        u32 len = sizeof(map);
        if (fd < 0 || bpf_obj_get_info_by_fd(fd, &map, &len))
            result = INSPECTION_FAILED;
        else if (!strncmp(map.name, name, BPF_OBJ_NAME_LEN - 1))
        {
            if (map.type == type && map.key_size == key && map.value_size == value &&
                (type == BPF_MAP_TYPE_HASH || map.max_entries == 1))
            {
                result = fd;
                break;
            }
            result = INCOMPATIBLE_MAP;
        }
        if (fd >= 0) close(fd);
    }
    free(ids);
    return result;
}

static int find_live_xdp_prog(u32 requested_id, int *prog_fd_out, int *stats_map_fd_out, u32 *prog_id_out)
{
    u32 id = requested_id, incompatible = 0;
    int matches = 0, incomplete = 0;
    do
    {
        if (!requested_id && bpf_prog_get_next_id(id, &id))
        {
            incomplete = errno != ENOENT;
            break;
        }
        int pfd = bpf_prog_get_fd_by_id(id);
        if (pfd < 0 && errno == ENOENT) continue; // Unloaded during enumeration.
        struct bpf_prog_info info = {0};
        u32 len = sizeof(info);
        int stats = NO_STATS_MAP;
        if (pfd < 0 || bpf_obj_get_info_by_fd(pfd, &info, &len))
            stats = INSPECTION_FAILED;
        else if ((info.type == BPF_PROG_TYPE_XDP || info.type == BPF_PROG_TYPE_EXT) &&
                 !strcmp(info.name, "xdp_prog_main"))
            stats = find_prog_map(pfd, info.nr_map_ids, "map_stats", BPF_MAP_TYPE_PERCPU_ARRAY, sizeof(u32), sizeof(stats_t));

        if (stats >= 0 && ++matches == 1)
        {
            *prog_fd_out = pfd;
            *stats_map_fd_out = stats;
            *prog_id_out = id;
            continue;
        }
        if (pfd >= 0) close(pfd);
        if (stats == INSPECTION_FAILED)
        {
            incomplete = 1;
            break;
        }
        if (stats == INCOMPATIBLE_MAP) incompatible = id;
        if (stats >= 0)
        {
            if (matches == 2)
                fprintf(stderr, "[ERROR] Multiple xdp_prog_main programs. Select --prog-id from: %u", *prog_id_out);
            fprintf(stderr, " %u", id);
            close(stats);
        }
    } while (!requested_id);

    // A partial walk cannot establish that the first candidate is unique.
    if (matches == 1 && !incomplete) return 0;
    if (matches)
    {
        close(*prog_fd_out);
        close(*stats_map_fd_out);
    }
    if (matches > 1) fputc('\n', stderr);
    if (incomplete)
        fprintf(stderr, "[ERROR] Could not inspect BPF programs completely. Check permissions or specify --prog-id.\n");
    else if (!matches && incompatible)
        fprintf(stderr, "[ERROR] Incompatible map_stats on program %u. Rebuild and restart xdpfw with matching xdp_prog.o.\n", incompatible);
    else if (!matches)
        fprintf(stderr, "[ERROR] Could not find live xdp_prog_main with map_stats (is xdpfw running?).\n");
    return -1;
}

static const char *resolve_trace_obj(int capture)
{
    const char *installed = capture ? "/etc/xdpfw/xdp_capture.o" : "/etc/xdpfw/xdp_trace.o";
    if (access(installed, R_OK) == 0) return installed;
    return capture ? "build/xdp/xdp_capture.o" : "build/xdp/xdp_trace.o";
}

enum path_bucket
{
#define TRACE_PATH_ID(id, label) PATH_##id,
    XDP_PATH_TABLE(TRACE_PATH_ID)
#undef TRACE_PATH_ID
    PATH_UNCOUNTED,
    PATH_MAX
};

static const char *const reason_display_names[XDP_REASON_MAX] = {
    [XDP_REASON_NONE] = "UNCOUNTED",
#define TRACE_REASON_NAME(suffix, cat, layer, str, path, bg) [XDP_REASON_##suffix] = str,
    XDP_REASON_TABLE(TRACE_REASON_NAME)
#undef TRACE_REASON_NAME
};

static const char *path_names[PATH_MAX] = {
#define TRACE_PATH_NAME(id, label) [PATH_##id] = label,
    XDP_PATH_TABLE(TRACE_PATH_NAME)
#undef TRACE_PATH_NAME
    [PATH_UNCOUNTED] = "Uncounted (stats disabled)",
};

static enum path_bucket classify_reason_id(u32 reason)
{
    static const enum path_bucket paths[XDP_REASON_MAX] = {
        [XDP_REASON_NONE] = PATH_UNCOUNTED,
#define TRACE_PATH(suffix, cat, layer, str, path, bg) [XDP_REASON_##suffix] = PATH_##path,
        XDP_REASON_TABLE(TRACE_PATH)
#undef TRACE_PATH
    };
    return reason < XDP_REASON_MAX ? paths[reason] : PATH_UNCOUNTED;
}

static void merge_bin(trace_reason_t *dst, const trace_reason_t *src)
{
    if (!src->count) return;
    if (!dst->count || src->min_ns < dst->min_ns) dst->min_ns = src->min_ns;
    dst->count += src->count;
    dst->total_ns += src->total_ns;
    if (src->max_ns > dst->max_ns) dst->max_ns = src->max_ns;
    for (int b = 0; b < TRACE_HIST_BUCKETS; b++) dst->hist[b] += src->hist[b];
}

// Estimate percentile from log2 histogram buckets (midpoint of the matching bucket).
static u64 hist_percentile_ns(const trace_reason_t *r, double q)
{
    if (!r->count) return 0;
    u64 target = (u64)(r->count * q);
    if (target < r->count * q) target++;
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
            if (est > r->max_ns) est = r->max_ns;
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

typedef struct { u64 count, total_ns; } cpu_totals_t;

static void merge_cpus(trace_reason_t *reason, const trace_reason_t *bins, int n, cpu_totals_t *cpus)
{
    for (int c = 0; c < n; c++)
    {
        merge_bin(reason, &bins[c]);
        if (cpus)
        {
            cpus[c].count += bins[c].count;
            cpus[c].total_ns += bins[c].total_ns;
        }
    }
}

#include "display.h"

// A pin name alone does not establish ownership after a stale or swapped pin.
static int shares_peer_maps(int xdp, int peer, int ns)
{
    struct bpf_map_info a = {0}, b = {0};
    struct bpf_prog_info pi = {0};
    u32 size = sizeof(pi);
    if (bpf_obj_get_info_by_fd(xdp, &pi, &size)) return 0;
    size = sizeof(a);
    if (bpf_obj_get_info_by_fd(peer, &a, &size)) return 0;
    size = sizeof(b);
    if (bpf_obj_get_info_by_fd(ns, &b, &size)) return 0;
    u32 *ids = prog_map_ids(xdp, pi.nr_map_ids);
    if (!ids) return 0;
    int found_peer = 0, found_ns = 0;
    for (u32 i = 0; i < pi.nr_map_ids; i++)
    {
        found_peer |= ids[i] == a.id;
        found_ns |= ids[i] == b.id;
    }
    free(ids);
    return found_peer && found_ns;
}

// Match the pinned sock_ops link to this instance, even with pin_maps=0.
static int bind_peer_events(struct bpf_object *obj, int xdp, int stats, trace_cfg_t *cfg)
{
    struct bpf_map_info mi = {0};
    struct bpf_link_info li = {0};
    struct bpf_prog_info pi = {0};
    u32 size = sizeof(mi), zero = 0;
    char path[96];
    if (bpf_obj_get_info_by_fd(stats, &mi, &size)) return -1;
    snprintf(path, sizeof(path), "%s_%u", SOCKOPS_LINK_PIN, mi.id);
    int link = bpf_obj_get(path);
    if (link < 0) return -1;
    size = sizeof(li);
    int err = bpf_obj_get_info_by_fd(link, &li, &size);
    close(link);
    if (err) return -1;

    int fd = bpf_prog_get_fd_by_id(li.prog_id);
    if (fd < 0) return -1;
    int peer = -1, ns = -1;
    size = sizeof(pi);
    int result = -1;
    if (bpf_obj_get_info_by_fd(fd, &pi, &size) || pi.type != BPF_PROG_TYPE_SOCK_OPS ||
        strcmp(pi.name, "xdpfw_sockops")) goto out;
    peer = find_prog_map(fd, pi.nr_map_ids, "map_outbound_tcp_peer", BPF_MAP_TYPE_HASH,
                         sizeof(struct bpf_sock_tuple), sizeof(u64));
    ns = find_prog_map(fd, pi.nr_map_ids, "map_sockops_active", BPF_MAP_TYPE_ARRAY, sizeof(u32), sizeof(u64));
    if (peer < 0 || ns < 0 || !shares_peer_maps(xdp, peer, ns) ||
        bpf_map_lookup_elem(ns, &zero, &cfg->netns) || !cfg->netns) goto out;
    struct bpf_map *m = bpf_object__find_map_by_name(obj, "map_outbound_tcp_peer");
    struct bpf_program *p = bpf_object__find_program_by_name(obj, "trace_peer_event");
    if (m && p && !bpf_program__set_attach_target(p, fd, "xdpfw_sockops") && !bpf_map__reuse_fd(m, peer))
        result = fd;
out:
    if (peer >= 0) close(peer);
    if (ns >= 0) close(ns);
    if (result < 0) close(fd);
    return result;
}

static const char *const probes[] = {"trace_tcp4", "trace_tcp6", "trace_peer_event"};

static int bind_tcp_probes(struct bpf_object *obj, int fd, int enabled)
{
    struct btf *btf = NULL;
    if (enabled)
    {
        struct bpf_prog_info info = {0};
        u32 size = sizeof(info);
        if (bpf_obj_get_info_by_fd(fd, &info, &size) || !info.btf_id) return -1;
        btf = btf__load_from_kernel_by_id(info.btf_id);
        if (libbpf_get_error(btf)) return -1;
    }
    int err = 0;
    for (int i = 0; i < 2 && !err; i++)
    {
        struct bpf_program *p = bpf_object__find_program_by_name(obj, probes[i]);
        const char *name = i ? "lookup_outbound_sk6" : "lookup_outbound_sk4";
        if (!p) err = enabled ? -1 : 0;
        else if (!enabled || (i && btf__find_by_name_kind(btf, name, BTF_KIND_FUNC) < 0))
            err = bpf_program__set_autoload(p, false);
        else err = bpf_program__set_attach_target(p, fd, name);
    }
    btf__free(btf);
    return err;
}

static int run_trace(struct bpf_object *obj, struct bpf_program *enter, struct bpf_program *exit_prog,
                     u32 id, int duration, const trace_cfg_t *cfg, unsigned limit, double *elapsed)
{
    struct capture cap = {.limit = limit};
    struct ring_buffer *rb = NULL;
    struct bpf_link *tcp[3] = {0};
    struct bpf_link *entry = NULL, *exit_link = NULL;
    u32 zero = 0;
    int err = 0;
    if (cfg->capture_mode)
    {
        signal(SIGPIPE, SIG_IGN);
        int fd = bpf_object__find_map_fd_by_name(obj, "map_trace_cfg");
        if (bpf_map_update_elem(fd, &zero, cfg, BPF_ANY)) return -errno;
        fd = bpf_object__find_map_fd_by_name(obj, "map_trace_rb");
        rb = ring_buffer__new(fd, receive_packet, &cap, NULL);
        if (!rb) return -errno;
    }

    struct sigaction sa = {.sa_handler = on_signal};
    sigaction(SIGALRM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    exit_link = bpf_program__attach_trace(exit_prog);
    err = libbpf_get_error(exit_link);
    if (err) { exit_link = NULL; goto out; }
    if (cfg->capture_mode == TRACE_CAP_TCP)
        for (int i = 0; i < 3; i++)
        {
            struct bpf_program *p = bpf_object__find_program_by_name(obj, probes[i]);
            if (!p || !bpf_program__autoload(p)) continue;
            tcp[i] = bpf_program__attach_trace(p);
            err = libbpf_get_error(tcp[i]);
            if (err)
            {
                tcp[i] = NULL;
                if (strcmp(probes[i], "trace_peer_event")) goto out;
                fprintf(stderr, "[WARNING] Cannot attach sock_ops probe (%d), tracing packet lookups only.\n", err);
                err = 0;
            }
        }
    entry = bpf_program__attach_trace(enter);
    err = libbpf_get_error(entry);
    if (err) { entry = NULL; goto out; }

    double start = monotonic_sec();
    cap.deadline = start + duration;
    alarm(duration);
    if (stop_trace) { alarm(1); err = -EINTR; goto out; }
    printf("Tracing xdp_prog_main (id=%u) for up to %ds (Ctrl-C to stop)...\n", id, duration);
    if (fflush(stdout) || ferror(stdout)) err = -EIO;
    while (!err && !stop_trace && monotonic_sec() < cap.deadline)
    {
        if (!rb) { sleep(1); continue; }
        int rc = ring_buffer__poll(rb, 100);
        if (rc == -ECANCELED || (rc == -EINTR && stop_trace)) break;
        if (rc < 0) { err = rc; break; }
        // One flush per batch keeps sparse streams live without a write per event.
        if (rc && fflush(stdout)) err = -EIO;
    }
    alarm(1);
    *elapsed = monotonic_sec() - start;
    if (*elapsed < 1e-6) *elapsed = 1e-6;
out:
    bpf_link__destroy(entry);
    for (int i = 0; i < 3; i++) bpf_link__destroy(tcp[i]);
    bpf_link__destroy(exit_link);
    ring_buffer__free(rb);
    if (!err && cfg->capture_mode)
    {
        // -n and interruption can end the last batch inside its callback.
        if (fflush(stdout) || ferror(stdout)) return -EIO;
        int fd = bpf_object__find_map_fd_by_name(obj, "map_trace_ts");
        int n = libbpf_num_possible_cpus();
        if (n < 1) return -EINVAL;
        trace_state_t *counts = calloc(n, sizeof(*counts));
        if (!counts) return -ENOMEM;
        if (bpf_map_lookup_elem(fd, &zero, counts)) err = -errno;
        u64 submitted = 0, full = 0, skipped = 0;
        for (int i = 0; i < n; i++)
        {
            submitted += counts[i].submitted;
            full += counts[i].full;
            skipped += counts[i].skipped;
        }
        free(counts);
        if (err) return err;
        printf("Captured %llu %s, reserve failures %llu, backoff skips %llu, unread at stop %llu.\n"
               "Latency includes all verdicts.\n", cap.seen,
               cfg->capture_mode == TRACE_CAP_TCP ? "events" : "packets", full, skipped,
               submitted > cap.seen ? submitted - cap.seen : 0);
    }
    return err;
}

struct trace_ips
{
    u32 count;
    trace_prefix_t keys[TRACE_IP_MAX];
};

static int parse_trace_ip(trace_cfg_t *cfg, struct trace_ips *ips, const char *arg)
{
    for (;;)
    {
        char addr[INET6_ADDRSTRLEN + 4];
        size_t n = strcspn(arg, ",");
        if (!n || n >= sizeof(addr) || ips->count == TRACE_IP_MAX) return -1;
        memcpy(addr, arg, n);
        addr[n] = 0;
        char *suffix = strchr(addr, '/');
        if (suffix) *suffix++ = 0;
        struct in6_addr a;
        trace_prefix_t key = {0};
        int v4 = inet_pton(AF_INET, addr, key.ip) == 1;
        if (!v4 && inet_pton(AF_INET6, addr, &a) != 1) return -1;
        u32 bits = v4 ? 32 : 128;
        if (suffix)
        {
            char *end;
            if (*suffix < '0' || *suffix > '9') return -1;
            unsigned long prefix = strtoul(suffix, &end, 10);
            if (*end || prefix > bits) return -1;
            bits = prefix;
        }
        // A mapped prefix must stay within ::ffff:0:0/96.
        if (!v4 && IN6_IS_ADDR_V4MAPPED(&a))
        {
            if (bits < 96) return -1;
            bits -= 96;
            memcpy(key.ip, a.s6_addr + 12, 4);
            v4 = 1;
        }
        key.family = v4 ? TRACE_IPV4 : TRACE_IPV6;
        key.prefix_len = 32 + bits;
        if (v4)
        {
            cfg->mask4 = ipv4_mask_be(bits);
            key.ip[0] &= cfg->mask4;
            cfg->ip4 = key.ip[0];
        }
        else
        {
            ipv6_mask_prefix(a.s6_addr, bits);
            memcpy(key.ip, &a, 16);
            memcpy(cfg->ip6, &a, 16);
            ipv6_fill_mask(cfg->mask6, bits);
        }
        // The second entry switches only its family to the trie, including the first key.
        cfg->multi |= cfg->families & key.family;
        cfg->families |= key.family;
        ips->keys[ips->count++] = key;
        if (!arg[n]) return 0;
        arg += n + 1;
    }
}

static int load_trace_ips(struct bpf_object *obj, const struct trace_ips *ips, u32 multi)
{
    if (!multi) return 0;
    int fd = bpf_object__find_map_fd_by_name(obj, "map_trace_ips");
    if (fd < 0) return fd;
    u8 one = 1;
    for (u32 i = 0; i < ips->count; i++)
        if ((ips->keys[i].family & multi) && bpf_map_update_elem(fd, &ips->keys[i], &one, BPF_ANY))
            return -errno;
    return 0;
}

int main(int argc, char **argv)
{
    int duration = 0, hist = -2;
    trace_cfg_t cfg = {0};
    struct trace_ips ips = {0};
    unsigned limit = 0;
    int limit_arg = 0, top_arg = 0;
    int top_n = 20, per_cpu = 0;
    u32 req_prog_id = 0;
    const char *obj_path = NULL;
    struct bpf_object_open_opts opts = {.sz = sizeof(opts)};

    for (int i = 1; i < argc; i++)
    {
        if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help"))
        {
            usage(argv[0]);
            return EXIT_SUCCESS;
        }
        else if ((!strcmp(argv[i], "-o") || !strcmp(argv[i], "--obj")) && i + 1 < argc)
        {
            obj_path = argv[++i];
        }
        else if (!strcmp(argv[i], "--ip"))
        {
            if (++i >= argc || parse_trace_ip(&cfg, &ips, argv[i])) goto invalid;
        }
        else if (!strcmp(argv[i], "--btf") && i + 1 < argc)
        {
            opts.btf_custom_path = argv[++i];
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
        else if (!strcmp(argv[i], "--tcp-peer") || !strcmp(argv[i], "--drops") || !strcmp(argv[i], "--reason"))
        {
            if (cfg.capture_mode) goto invalid;
            cfg.capture_mode = !strcmp(argv[i], "--tcp-peer") ? TRACE_CAP_TCP : TRACE_CAP_DROPS;
            if (!strcmp(argv[i], "--reason"))
            {
                if (++i >= argc) goto invalid;
                int r = reason_id(argv[i]);
                if (r < 0) goto invalid;
                cfg.capture_mode = TRACE_CAP_REASON;
                cfg.target_reason = r;
            }
        }
        else if (!strcmp(argv[i], "--per-cpu")) per_cpu = 1;
        else if (!strcmp(argv[i], "--hist"))
        {
            hist = -1;
            if (i + 1 < argc && argv[i+1][0] != '-' && !strchr("0123456789", argv[i+1][0]))
            {
                hist = reason_id(argv[++i]);
                if (hist < 0) goto invalid;
            }
        }
        else if ((!strcmp(argv[i], "-n") || !strcmp(argv[i], "--top")) && i + 1 < argc)
        {
            int top = !strcmp(argv[i], "--top");
            char *end;
            unsigned long v = strtoul(argv[++i], &end, 10);
            if (end == argv[i] || *end || argv[i][0] == '-' || v > UINT32_MAX) goto invalid;
            if (top && v > XDP_REASON_MAX) goto invalid;
            if (top) { top_n = (int)v; top_arg = i; }
            else { limit = v; limit_arg = i; }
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
            if (duration || !end || *end || v < 1 || v > 86400)
            {
                fprintf(stderr, "[ERROR] Duration must be 1..86400 seconds.\n");
                return EXIT_FAILURE;
            }
            duration = (int)v;
        }
    }

    if (!cfg.capture_mode && limit_arg)
    {
        if (limit > XDP_REASON_MAX) goto invalid;
        if (limit_arg > top_arg) top_n = (int)limit;
    }
    if (!duration) duration = 10;

    if (!cfg.capture_mode && (opts.btf_custom_path || cfg.families)) goto invalid;
    if (geteuid() != 0)
    {
        fprintf(stderr, "[ERROR] xdpfw-trace requires root (CAP_BPF / CAP_SYS_ADMIN).\n");
        return EXIT_FAILURE;
    }

    if (!obj_path) obj_path = resolve_trace_obj(cfg.capture_mode);

    int prog_fd = -1, stats_fd = -1;
    u32 prog_id = 0;
    if (find_live_xdp_prog(req_prog_id, &prog_fd, &stats_fd, &prog_id))
        return EXIT_FAILURE;

    int try_peer = cfg.capture_mode == TRACE_CAP_TCP;
    struct bpf_object *obj;
open_trace:
    obj = bpf_object__open_file(obj_path, &opts);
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
    struct bpf_map *config = bpf_object__find_map_by_name(obj, "map_trace_cfg");
    struct bpf_map *state = bpf_object__find_map_by_name(obj, "map_trace_ts");
    if (!m_stats || !m_bins || bpf_map__value_size(m_bins) != sizeof(trace_reason_t) ||
        !p_enter || !p_exit || !!cfg.capture_mode != !!config ||
        (config && (bpf_map__value_size(config) != sizeof(cfg) || !state ||
                    bpf_map__value_size(state) != sizeof(trace_state_t) ||
                    !bpf_object__find_map_by_name(obj, "map_trace_rb"))))
    {
        fprintf(stderr, "[ERROR] Incompatible %s, expected %s.\n", obj_path,
                cfg.capture_mode ? "xdp_capture.o" : "xdp_trace.o");
        bpf_object__close(obj);
        close(stats_fd);
        close(prog_fd);
        return EXIT_FAILURE;
    }

    if ((config && bind_tcp_probes(obj, prog_fd, cfg.capture_mode == TRACE_CAP_TCP)) ||
        bpf_map__reuse_fd(m_stats, stats_fd) != 0 ||
        bpf_program__set_attach_target(p_enter, prog_fd, "xdp_prog_main") != 0 ||
        bpf_program__set_attach_target(p_exit, prog_fd, "xdp_prog_main") != 0)
    {
        fprintf(stderr, "[ERROR] Failed to bind trace object to live xdp_prog_main (id=%u).\n", prog_id);
        bpf_object__close(obj);
        close(stats_fd);
        close(prog_fd);
        return EXIT_FAILURE;
    }

    int sockops = -1;
    if (config)
    {
        struct bpf_program *p = bpf_object__find_program_by_name(obj, "trace_peer_event");
        if (try_peer)
        {
            sockops = bind_peer_events(obj, prog_fd, stats_fd, &cfg);
            if (sockops < 0) fprintf(stderr, "[WARNING] sock_ops unavailable, tracing packet lookups only.\n");
        }
        if (sockops < 0 && p)
        {
            bpf_program__set_autoload(p, false);
            struct bpf_map *m = bpf_object__find_map_by_name(obj, "map_outbound_tcp_peer");
            if (m) bpf_map__set_autocreate(m, false);
        }
    }
    int err = bpf_object__load(obj);
    if (sockops >= 0)
    {
        close(sockops);
        if (err && err != -ESRCH && err != -ENOENT)
        {
            // libbpf cannot reload a failed object. Keep the selected XDP FDs.
            fprintf(stderr, "[WARNING] Load failed (%d), retrying without sock_ops events.\n", err);
            bpf_object__close(obj);
            try_peer = 0;
            cfg.netns = 0;
            goto open_trace;
        }
    }
    if (err)
    {
        fprintf(stderr, "[ERROR] Failed to load %s (%d): %s\n", obj_path, err, strerror(-err));
        if (cfg.capture_mode)
            fprintf(stderr, "Capture needs matching kernel BTF (see --btf). Try --hist for latency only.\n");
        bpf_object__close(obj);
        close(stats_fd);
        close(prog_fd);
        return EXIT_FAILURE;
    }

    double elapsed = 0;
    err = load_trace_ips(obj, &ips, cfg.multi);
    if (!err) err = run_trace(obj, p_enter, p_exit, prog_id, duration, &cfg, limit, &elapsed);
    trace_reason_t by_reason[XDP_REASON_MAX] = {0};
    trace_reason_t by_path[PATH_MAX] = {0};
    trace_reason_t grand = {0};
    int ncpus = libbpf_num_possible_cpus();
    trace_reason_t *percpu = ncpus > 0 ? calloc((size_t)ncpus, sizeof(*percpu)) : NULL;
    cpu_totals_t *cpus = per_cpu && percpu ? calloc((size_t)ncpus, sizeof(*cpus)) : NULL;
    if (!err && (!percpu || (per_cpu && !cpus))) err = -ENOMEM;
    for (u32 r = 0; !err && r < XDP_REASON_MAX; r++)
    {
        if (bpf_map_lookup_elem(bpf_map__fd(m_bins), &r, percpu))
        {
            err = -errno;
            break;
        }
        merge_cpus(&by_reason[r], percpu, ncpus, cpus);
        merge_bin(&by_path[classify_reason_id(r)], &by_reason[r]);
        merge_bin(&grand, &by_reason[r]);
    }
    free(percpu);
    bpf_object__close(obj);
    close(stats_fd);
    close(prog_fd);
    if (err)
    {
        free(cpus);
        fprintf(stderr, "[ERROR] Trace failed: %s\n", strerror(-err));
        return EXIT_FAILURE;
    }

    printf("\n=== XDP-Firewall Exact Per-Path Latency Report (%.2fs, %llu packets, %.1f PPS) ===\n",
           elapsed, (unsigned long long)grand.count, (double)grand.count / elapsed);
    if (!grand.count)
    {
        free(cpus);
        printf("No packets observed during tracing window.\n");
        return fflush(stdout) || ferror(stdout) ? EXIT_FAILURE : EXIT_SUCCESS;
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

    if (cpus) print_cpus(cpus, ncpus, grand.count, elapsed);
    free(cpus);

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
    printf("%-24s %9s %7s %8s %8s %8s %8s %8s %8s %7s\n",
           "Reason", "Packets", "Time%", "Avg", "Min", "P50", "P95", "P99", "Max", "Share");
    printf("-------------------------------------------------------------------------------------------------------------\n");
    for (int i = 0; i < show; i++)
    {
        u32 r = rows[i].reason;
        const trace_reason_t *b = &rows[i].stats;
        const char *rname = (r < XDP_REASON_MAX && reason_display_names[r]) ? reason_display_names[r] : "UNKNOWN";
        double tshare = grand.total_ns ? ((double)b->total_ns / (double)grand.total_ns * 100.0) : 0.0;
        printf("%-24s %9llu %6.1f%% %6llu ns %6llu ns %6llu ns %6llu ns %6llu ns %6llu ns %6.1f%%\n",
               rname,
               (unsigned long long)b->count,
               tshare,
               (unsigned long long)(b->total_ns / b->count),
               (unsigned long long)b->min_ns,
               (unsigned long long)hist_percentile_ns(b, 0.50),
               (unsigned long long)hist_percentile_ns(b, 0.95),
               (unsigned long long)hist_percentile_ns(b, 0.99),
               (unsigned long long)b->max_ns, 100.0 * b->count / grand.count);
    }

    if (hist != -2)
        print_hist(hist < 0 ? "ALL" : reason_display_names[hist], hist < 0 ? &grand : &by_reason[hist]);
    printf("\nNote: measured via temporary fentry/fexit + bpf_ktime_get_ns() (probe overhead varies;\n"
           "      zero timing overhead once detached). P50/P95/P99 are log2-histogram estimates.\n");
    return fflush(stdout) || ferror(stdout) ? EXIT_FAILURE : EXIT_SUCCESS;
invalid:
    fprintf(stderr, "[ERROR] Invalid arguments or reason name.\n");
    usage(argv[0]);
    return EXIT_FAILURE;
}
