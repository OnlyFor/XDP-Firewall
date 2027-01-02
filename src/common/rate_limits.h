#pragma once

#include <common/config.h>
#include <common/int_types.h>

// A zero limit disables that dimension. Equality still permits a cache hit.
static __always_inline int rl_exceeds(u64 pps, u64 bps, u64 max_pps, u64 max_bps)
{
    return (max_pps > 0 && pps > max_pps) || (max_bps > 0 && bps > max_bps);
}

// Inclusive threshold check for dynamic cache_caps_t (0 disables that dimension).
static __always_inline int rl_reaches(u64 pps, u64 bps, u64 min_pps, u64 min_bps)
{
    return (min_pps > 0 && pps >= min_pps) || (min_bps > 0 && bps >= min_bps);
}

#ifdef ENABLE_ALLOW_CACHE
static __always_inline int cache_flow_over_limit(u64 pps, u64 bps)
{
    return rl_exceeds(pps, bps, ALLOW_CACHE_MAX_FLOW_PPS, ALLOW_CACHE_MAX_FLOW_BPS);
}

static __always_inline int cache_ip_over_limit(u64 pps, u64 bps)
{
    return rl_exceeds(pps, bps, ALLOW_CACHE_MAX_IP_PPS, ALLOW_CACHE_MAX_IP_BPS);
}
#endif
