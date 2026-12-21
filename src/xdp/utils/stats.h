#pragma once

#include <common/all.h>

#include <linux/bpf.h>

#include <xdp/xdp_helpers.h>
#include <xdp/prog_dispatcher.h>

static __always_inline int inc_pkt_stats(stats_t* stats, xdp_reason_t reason);

// Count final verdicts only. XDP_CONTINUE leaves the decision to a later stage.
static __always_inline int pass_with_reason(stats_t *stats, xdp_reason_t reason)
{
    inc_pkt_stats(stats, reason);
    return XDP_PASS;
}

// Only for paths that own the drop counter. Map hits can disable counting,
// and scan_drop() already accounts for its own verdict.
static __always_inline int drop_with_reason(stats_t *stats, xdp_reason_t reason)
{
    inc_pkt_stats(stats, reason);
    return XDP_DROP;
}

// The source file is included directly below instead of compiled and linked as an object because when linking, there is no guarantee the compiler will inline the function (which is crucial for performance).
// I'd prefer not to include the function logic inside of the header file.
// More Info: https://stackoverflow.com/questions/24289599/always-inline-does-not-work-when-function-is-implemented-in-different-file
#include "stats.c"