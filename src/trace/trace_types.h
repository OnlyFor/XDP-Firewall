#pragma once

#include <common/int_types.h>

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

typedef struct trace_pkt_event
{
    u64 dt_ns;
    u32 reason;
    u32 action;
    u32 pkt_len;
    u32 cap_len;
    u32 mode;
    u32 match;
    u8 pkt[TRACE_CAP_BYTES];
} trace_pkt_event_t;
