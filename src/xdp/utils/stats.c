#include <xdp/utils/stats.h>

static __always_inline int inc_pkt_stats(stats_t* stats, xdp_reason_t reason)
{
    if (!stats || reason <= XDP_REASON_NONE || reason >= XDP_REASON_MAX)
    {
        return 1;
    }

    stats->cnt[reason]++;
    stats->last_reason = (u64)reason;

    return 0;
}