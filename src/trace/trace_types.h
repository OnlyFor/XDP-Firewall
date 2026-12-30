#pragma once

#include <common/int_types.h>

enum { TRACE_HIST_BUCKETS = 16 };

// Per-CPU latency accumulator per XDP reason (bucket 0: <64 ns, bucket k: [2^(k+5), 2^(k+6)) ns, bucket 15: >=1048576 ns).
typedef struct
{
    u64 count;
    u64 total_ns;
    u64 min_ns;
    u64 max_ns;
    u64 hist[TRACE_HIST_BUCKETS];
} trace_reason_t;
