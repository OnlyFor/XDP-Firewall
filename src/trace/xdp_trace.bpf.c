// On-demand fentry/fexit latency profiler for xdp_prog_main.
// Attached dynamically by xdpfw-trace and detached immediately on exit.

#include <common/all.h>
#include <linux/bpf.h>

#ifdef __LIBXDP_STATIC__
#include <bpf_helpers.h>
#else
#include <bpf/bpf_helpers.h>
#endif

#include <trace/trace_types.h>

// Rebound at load time via bpf_map__reuse_fd() to the live xdp_prog_main map_stats.
struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, stats_t);
} map_stats SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} map_trace_ts SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, XDP_REASON_MAX);
    __type(key, u32);
    __type(value, trace_reason_t);
} map_trace_bins SEC(".maps");

static __always_inline u32 trace_hist_bucket(u64 dt)
{
    if (dt < 64ULL) return 0;
    u64 v = dt >> 6; // v >= 1
    u32 b = 1;
    if (v >= (1ULL << 8)) { v >>= 8; b += 8; }
    if (v >= (1ULL << 4)) { v >>= 4; b += 4; }
    if (v >= (1ULL << 2)) { v >>= 2; b += 2; }
    if (v >= (1ULL << 1)) { b += 1; }
    return b >= TRACE_HIST_BUCKETS ? (TRACE_HIST_BUCKETS - 1) : b;
}

SEC("fentry/xdp_prog_main")
int trace_xdp_enter(void *ctx)
{
    (void)ctx;
    u32 zero = 0;
    stats_t *stats = bpf_map_lookup_elem(&map_stats, &zero);
    if (stats) stats->last_reason = 0;

    u64 *ts = bpf_map_lookup_elem(&map_trace_ts, &zero);
    if (ts) *ts = bpf_ktime_get_ns();
    return 0;
}

SEC("fexit/xdp_prog_main")
int trace_xdp_exit(void *ctx, int ret)
{
    (void)ctx;
    (void)ret;
    u64 now = bpf_ktime_get_ns();
    u32 zero = 0;

    u64 *ts = bpf_map_lookup_elem(&map_trace_ts, &zero);
    if (!ts) return 0;
    u64 t0 = *ts;
    *ts = 0;
    if (!t0 || now < t0) return 0;
    u64 dt = now - t0;

    u32 reason = 0;
    stats_t *stats = bpf_map_lookup_elem(&map_stats, &zero);
    if (stats)
    {
        u64 r = stats->last_reason;
        if (r > 0 && r < XDP_REASON_MAX) reason = (u32)r;
    }

    trace_reason_t *bin = bpf_map_lookup_elem(&map_trace_bins, &reason);
    if (!bin) return 0;

    bin->count++;
    bin->total_ns += dt;
    if (bin->min_ns == 0 || dt < bin->min_ns) bin->min_ns = dt;
    if (dt > bin->max_ns) bin->max_ns = dt;

    u32 b = trace_hist_bucket(dt);
    if (b < TRACE_HIST_BUCKETS) bin->hist[b]++;
    return 0;
}

char _license[] SEC("license") = "GPL";
