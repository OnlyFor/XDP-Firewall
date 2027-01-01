// On-demand fentry/fexit latency profiler and reason-aware packet tracer for xdp_prog_main.
// Attached dynamically by xdpfw-trace and detached immediately on exit.

#include <common/all.h>
#include <linux/bpf.h>

#ifdef __LIBXDP_STATIC__
#include <bpf_helpers.h>
#include <bpf_tracing.h>
#else
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#endif

#include <trace/trace_types.h>

// Minimal CO-RE mirror of kernel struct xdp_buff for fexit packet header capture.
struct xdp_buff
{
    void *data;
    void *data_end;
} __attribute__((preserve_access_index));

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
    __type(value, trace_state_t);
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

// libbpf checks CO-RE relocations for the whole object, even for disabled programs.
#ifdef TRACE_CAPTURE
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, trace_cfg_t);
} map_trace_cfg SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} map_trace_rb SEC(".maps");

// Both global lookup functions take (ctx, src, dst, ports, mode).
// Preserve the actual result, never re-run the lookup after the packet.
static __always_inline int trace_tcp_lookup(u64 *ctx)
{
    u32 mode = ctx[4], zero = 0;
    if (mode == OUTBOUND_LOOKUP_UDP) return 0;
    trace_state_t *ts = bpf_map_lookup_elem(&map_trace_ts, &zero);
    if (ts && ts->start)
    {
        ts->mode = mode;
        ts->match = ctx[5];
    }
    return 0;
}

SEC("fexit/lookup_outbound_sk4")
int trace_tcp4(u64 *ctx) { return trace_tcp_lookup(ctx); }

SEC("fexit/lookup_outbound_sk6")
int trace_tcp6(u64 *ctx) { return trace_tcp_lookup(ctx); }

static __always_inline void trace_emit_packet(struct xdp_buff *xdp, int ret, u32 reason, u64 dt,
                                               trace_state_t *state, u64 now)
{
    u32 zero = 0;
    trace_cfg_t *cfg = bpf_map_lookup_elem(&map_trace_cfg, &zero);
    if (!cfg || cfg->capture_mode == TRACE_CAP_NONE) return;

    if (cfg->capture_mode == TRACE_CAP_TCP && !state->mode) return;
    if (cfg->capture_mode == TRACE_CAP_DROPS && ret != XDP_DROP) return;
    if (cfg->capture_mode == TRACE_CAP_REASON && reason != cfg->target_reason) return;

    // A stalled reader must not force a shared ring reservation on every matching packet.
    if (now < state->retry_ns)
    {
        state->skipped++;
        return;
    }
    trace_pkt_event_t *ev = bpf_ringbuf_reserve(&map_trace_rb, sizeof(*ev), 0);
    if (!ev)
    {
        state->full++;
        state->retry_ns = now + 50000; // 50 us per CPU
        return;
    }

    ev->mode = state->mode;
    ev->match = state->match;
    ev->dt_ns = dt;
    ev->reason = reason;
    ev->action = (u32)ret;
    ev->pkt_len = 0;
    ev->cap_len = 0;

    void *data = xdp->data;
    u64 start = (u64)data, end = (u64)xdp->data_end;
    if (end > start)
    {
        u64 plen = end - start;
        ev->pkt_len = (u32)plen;
        u32 len = plen > TRACE_CAP_BYTES ? TRACE_CAP_BYTES : (u32)plen;
        if (len && len <= TRACE_CAP_BYTES && !bpf_probe_read_kernel(ev->pkt, len, data))
            ev->cap_len = len;
    }
    bpf_ringbuf_submit(ev, 0);
    state->submitted++;
}

#endif

SEC("fentry/xdp_prog_main")
int BPF_PROG(trace_xdp_enter, struct xdp_buff *xdp)
{
    (void)xdp;
    u32 zero = 0;
    stats_t *stats = bpf_map_lookup_elem(&map_stats, &zero);
    if (stats) stats->last_reason = 0;

    trace_state_t *ts = bpf_map_lookup_elem(&map_trace_ts, &zero);
    if (ts)
    {
#ifdef TRACE_CAPTURE
        ts->mode = ts->match = 0;
#endif
        ts->start = bpf_ktime_get_ns();
    }
    return 0;
}

SEC("fexit/xdp_prog_main")
int BPF_PROG(trace_xdp_exit, struct xdp_buff *xdp, int ret)
{
    u64 now = bpf_ktime_get_ns();
    u32 zero = 0;

    trace_state_t *ts = bpf_map_lookup_elem(&map_trace_ts, &zero);
    if (!ts) return 0;
    u64 t0 = ts->start;
    ts->start = 0;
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
    if (bin)
    {
        bin->count++;
        bin->total_ns += dt;
        if (bin->count == 1 || dt < bin->min_ns) bin->min_ns = dt;
        if (dt > bin->max_ns) bin->max_ns = dt;

        u32 b = trace_hist_bucket(dt);
        if (b < TRACE_HIST_BUCKETS) bin->hist[b]++;
    }

#ifdef TRACE_CAPTURE
    if (xdp) trace_emit_packet(xdp, ret, reason, dt, ts, now);
#endif
    return 0;
}

char _license[] SEC("license") = "GPL";
