// On-demand fentry/fexit latency profiler and reason-aware packet tracer for xdp_prog_main.
// Attached dynamically by xdpfw-trace and detached immediately on exit.

#include <common/all.h>
#include <linux/bpf.h>

#ifdef __LIBXDP_STATIC__
#include <bpf_helpers.h>
#include <bpf_endian.h>
#include <bpf_tracing.h>
#else
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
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
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, TRACE_IP_MAX);
    __type(key, trace_prefix_t);
    __type(value, u8);
} map_trace_ips SEC(".maps");

static __always_inline int trace_prefix_lookup(const trace_prefix_t *key)
{
    return bpf_map_lookup_elem(&map_trace_ips, key) != NULL;
}

#include "ip.h"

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

static __always_inline void *trace_reserve(trace_state_t *state, u64 now, u32 size)
{
    // A stalled reader must not force a shared ring reservation on every matching packet.
    if (now < state->retry_ns)
    {
        state->skipped++;
        return NULL;
    }
    void *ev = bpf_ringbuf_reserve(&map_trace_rb, size, 0);
    if (!ev)
    {
        state->full++;
        state->retry_ns = now + 50000; // 50 us per CPU
        return NULL;
    }

    return ev;
}

// Read the callback after xdpfw_sockops has handled it. Never infer a write
// from a SYN+ACK or from a delayed userspace map lookup.
struct net { u64 net_cookie; } __attribute__((preserve_access_index));
struct sock_common
{
    u32 skc_daddr, skc_rcv_saddr;
    u16 skc_dport, skc_num, skc_family;
    struct { struct net *net; } skc_net;
    struct { u32 addr[4]; } skc_v6_daddr, skc_v6_rcv_saddr;
    struct { s64 counter; } skc_cookie;
} __attribute__((preserve_access_index));
struct sock { struct sock_common __sk_common; } __attribute__((preserve_access_index));
struct bpf_sock_ops_kern
{
    struct sock *sk;
    u32 args[4];
    u8 op;
} __attribute__((preserve_access_index));

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, struct bpf_sock_tuple);
    __type(value, u64);
} map_outbound_tcp_peer SEC(".maps");

SEC("fexit/xdpfw_sockops")
int BPF_PROG(trace_peer_event, struct bpf_sock_ops_kern *ops)
{
    u32 op = ops->op;
    if (op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB && op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB &&
        op != BPF_SOCK_OPS_STATE_CB) return 0;
    u32 zero = 0;
    trace_cfg_t *cfg = bpf_map_lookup_elem(&map_trace_cfg, &zero);
    struct sock *sk = ops->sk;
    if (!cfg || !sk || !cfg->netns || sk->__sk_common.skc_net.net->net_cookie != cfg->netns) return 0;

    u64 now = bpf_ktime_get_ns();
    trace_state_t *ts = bpf_map_lookup_elem(&map_trace_ts, &zero);
    if (!ts) return 0;
    struct sock_common *s = &sk->__sk_common;
    if (s->skc_family != 2 && s->skc_family != 10) return 0;
    struct bpf_sock_tuple key = {};
    u16 local = bpf_htons(s->skc_num);
    if (s->skc_family == 2)
        key.ipv4 = (typeof(key.ipv4)){s->skc_daddr, s->skc_rcv_saddr, s->skc_dport, local};
    else
    {
        __builtin_memcpy(key.ipv6.saddr, &s->skc_v6_daddr, 16);
        __builtin_memcpy(key.ipv6.daddr, &s->skc_v6_rcv_saddr, 16);
        key.ipv6.sport = s->skc_dport;
        key.ipv6.dport = local;
        if (!key.ipv6.saddr[0] && !key.ipv6.saddr[1] && key.ipv6.saddr[2] == bpf_htonl(0xffff))
        {
            u32 a = key.ipv6.saddr[3], b = key.ipv6.daddr[3];
            __builtin_memset(&key, 0, sizeof(key));
            key.ipv4 = (typeof(key.ipv4)){a, b, s->skc_dport, local};
        }
    }

    if (cfg->families && !(key.ipv6.dport ?
            trace_endpoints(cfg, TRACE_IPV6, key.ipv6.saddr, key.ipv6.daddr) :
            trace_endpoints(cfg, TRACE_IPV4, &key.ipv4.saddr, &key.ipv4.daddr))) return 0;
    trace_peer_event_t *event = trace_reserve(ts, now, sizeof(*event));
    if (!event) return 0;
    u64 *owner = bpf_map_lookup_elem(&map_outbound_tcp_peer, &key);
    *event = (trace_peer_event_t){.now = now, .cookie = s->skc_cookie.counter, .owner = owner ? *owner : 0,
                                  .op = op, .key = key};
    if (op == BPF_SOCK_OPS_STATE_CB)
    {
        event->old = ops->args[0];
        event->new_state = ops->args[1];
    }
    bpf_ringbuf_submit(event, 0);
    ts->submitted++;
    return 0;
}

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

    // Filter before reservation so unrelated traffic cannot fill the ring or
    // consume the per-CPU backoff. Reuse the same bytes for the printed header.
    void *data = xdp->data;
    u64 start = (u64)data, end = (u64)xdp->data_end;
    u64 plen = end > start ? end - start : 0;
    u32 len = plen > TRACE_CAP_BYTES ? TRACE_CAP_BYTES : (u32)plen;
    u8 prefix[TRACE_CAP_BYTES] = {};
    int filter = cfg->families != 0;
    if (filter && (!len || len > TRACE_CAP_BYTES || bpf_probe_read_kernel(prefix, len, data) ||
                   !trace_packet_matches(cfg, prefix, len))) return;

    trace_pkt_event_t *ev = trace_reserve(state, now, sizeof(*ev));
    if (!ev) return;
    ev->now = now;
    ev->mode = state->mode;
    ev->match = state->match;
    ev->dt_ns = dt;
    ev->reason = reason;
    ev->action = (u32)ret;
    ev->pkt_len = (u32)plen;
    ev->cap_len = 0;
    if (filter)
    {
        __builtin_memcpy(ev->pkt, prefix, sizeof(prefix));
        ev->cap_len = len;
    }
    else if (len && len <= TRACE_CAP_BYTES && !bpf_probe_read_kernel(ev->pkt, len, data))
        ev->cap_len = len;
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
