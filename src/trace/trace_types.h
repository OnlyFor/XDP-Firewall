#pragma once

#include <common/int_types.h>
#include <linux/bpf.h>

#define TRACE_HIST_BUCKETS 16
#define TRACE_CAP_BYTES 96

enum trace_capture_mode
{
    TRACE_CAP_NONE = 0,
    TRACE_CAP_DROPS = 1,
    TRACE_CAP_REASON = 2,
    TRACE_CAP_TCP = 3,
};

typedef struct trace_cfg
{
    u32 capture_mode;
    u32 target_reason;
    u64 netns;
    u32 family;
    u32 ip[4];
} trace_cfg_t;

typedef struct trace_state
{
    u64 start;
    u64 retry_ns;
    u64 submitted;
    u64 full;
    u64 skipped;
    u32 mode;
    u32 match;
} trace_state_t;

typedef struct trace_reason
{
    u64 count;
    u64 total_ns;
    u64 min_ns;
    u64 max_ns;
    u64 hist[TRACE_HIST_BUCKETS];
} trace_reason_t;

typedef struct trace_peer_event
{
    u64 now, cookie, owner;
    u32 op, old, new_state;
    struct bpf_sock_tuple key;
} trace_peer_event_t;

typedef struct trace_pkt_event
{
    u64 now;
    u64 dt_ns;
    u32 reason;
    u32 action;
    u32 pkt_len;
    u32 cap_len;
    u32 mode;
    u32 match;
    u8 pkt[TRACE_CAP_BYTES];
} trace_pkt_event_t;

_Static_assert(sizeof(trace_peer_event_t) != sizeof(trace_pkt_event_t), "Ring records are distinguished by size");
