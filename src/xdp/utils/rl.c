#include <xdp/utils/rl.h>

#ifdef ENABLE_FILTERS

static __always_inline int rl_exceeds(u64 pps, u64 bps, u64 max_pps, u64 max_bps)
{
    return (max_pps > 0 && pps > max_pps) || (max_bps > 0 && bps > max_bps);
}

static __always_inline void rl_inc_stats(cl_stats_t *stats, u16 pkt_len, u64 *pps, u64 *bps)
{
#ifdef ENABLE_PERCPU_LRU
    // Per-CPU LRU map: each CPU owns its slot exclusively, no atomic LOCK XADD needed.
    stats->pps++;
    stats->bps += pkt_len;
    *pps = stats->pps;
    *bps = stats->bps;
#else
    // Shared LRU map: increment PPS and BPS atomically across CPUs.
    *pps = __sync_add_and_fetch(&stats->pps, 1);
    *bps = __sync_add_and_fetch(&stats->bps, pkt_len);
#endif
}

static __always_inline void rl_cl_stats_bump(cl_stats_t *stats, u16 pkt_len, u64 now, u64 *pps, u64 *bps)
{
    if (now > stats->next_update)
    {
        stats->pps = 1;
        stats->bps = pkt_len;
#ifdef ENABLE_PERCPU_LRU
        stats->next_update = now + NANO_TO_SEC;
#else
        __sync_lock_test_and_set(&stats->next_update, now + NANO_TO_SEC);
#endif
        *pps = 1;
        *bps = pkt_len;
    }
    else
    {
        rl_inc_stats(stats, pkt_len, pps, bps);
    }
}

#if defined(ENABLE_RL_IP) || defined(ENABLE_RL_FLOW) || defined(ENABLE_OUTBOUND_UDP_UNCONN_IP_RL)
static __always_inline int rl_cl_stats_lru_update(void *map, const void *key, u16 pkt_len, u64 now, u64 *pps, u64 *bps)
{
    cl_stats_t *stats = bpf_map_lookup_elem(map, key);

    if (stats)
    {
        rl_cl_stats_bump(stats, pkt_len, now, pps, bps);
    }
    else
    {
        cl_stats_t init = { .pps = 1, .bps = pkt_len, .next_update = now + NANO_TO_SEC };
        *pps = 1;
        *bps = pkt_len;
#ifdef ENABLE_PERCPU_LRU
        bpf_map_update_elem(map, key, &init, BPF_ANY);
#else
        if (bpf_map_update_elem(map, key, &init, BPF_NOEXIST) != 0)
        {
            stats = bpf_map_lookup_elem(map, key);
            if (stats) rl_cl_stats_bump(stats, pkt_len, now, pps, bps);
        }
#endif
    }

    return 0;
}
#endif

#ifdef ENABLE_RL_IP
static __always_inline int update_ip_stats(u64 *pps, u64 *bps, u32 ip, u16 pkt_len, u64 now)
{
    return rl_cl_stats_lru_update(&map_ip_stats, &ip, pkt_len, now, pps, bps);
}

#ifdef ENABLE_IPV6
static __always_inline int update_ip6_stats(u64 *pps, u64 *bps, const u128 *ip, u16 pkt_len, u64 now)
{
    return rl_cl_stats_lru_update(&map_ip6_stats, ip, pkt_len, now, pps, bps);
}
#endif
#endif

#ifdef ENABLE_RL_FLOW
static __always_inline int update_flow_stats(u64 *pps, u64 *bps, u32 ip, u16 src_port, u16 dst_port, u8 protocol, u16 pkt_len, u64 now)
{
    flow_t key = {0};
    key.ip = ip;
    key.src_port = src_port;
    key.dst_port = dst_port;
    key.protocol = protocol;

    return rl_cl_stats_lru_update(&map_flow_stats, &key, pkt_len, now, pps, bps);
}

#ifdef ENABLE_IPV6
static __always_inline int update_flow6_stats(u64 *pps, u64 *bps, const u128 *ip, u16 src_port, u16 dst_port, u8 protocol, u16 pkt_len, u64 now)
{
    flow6_t key = {0};
    key.ip = *ip;
    key.src_port = src_port;
    key.dst_port = dst_port;
    key.protocol = protocol;

    return rl_cl_stats_lru_update(&map_flow6_stats, &key, pkt_len, now, pps, bps);
}
#endif
#endif

#ifdef ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
static __always_inline int update_outbound_udp_ip_stats(u64 *pps, u64 *bps, u32 ip, u16 pkt_len, u64 now)
{
    return rl_cl_stats_lru_update(&map_udp_unconn_ip_stats, &ip, pkt_len, now, pps, bps);
}

#ifdef ENABLE_IPV6
static __always_inline int update_outbound_udp_ip6_stats(u64 *pps, u64 *bps, const u128 *ip, u16 pkt_len, u64 now)
{
    return rl_cl_stats_lru_update(&map_udp_unconn_ip6_stats, ip, pkt_len, now, pps, bps);
}
#endif
#endif

#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
static __always_inline cl_stats_t *outbound_udp_port_stats_get(u16 dport_host)
{
    u32 key = (u32)(dport_host & (OUTBOUND_UDP_UNCONN_PORT_BUCKETS - 1));
#ifdef ENABLE_PERCPU_LRU
    return bpf_map_lookup_elem(&map_outbound_udp_port_stats, &key);
#else
    return &outbound_udp_port_stats[key];
#endif
}

static __always_inline int outbound_udp_port_is_saturated(const cl_stats_t *stats, u64 now)
{
    if (!stats || now > *(const volatile u64 *)&stats->next_update)
    {
        return 0;
    }

    u64 pps = *(const volatile u64 *)&stats->pps;
    u64 bps = *(const volatile u64 *)&stats->bps;
    return rl_exceeds(pps, bps, OUTBOUND_UDP_UNCONN_PORT_MAX_PPS, OUTBOUND_UDP_UNCONN_PORT_MAX_BPS);
}

static __always_inline int outbound_udp_port_commit(cl_stats_t *stats, u16 pkt_len, u64 now)
{
    if (!stats)
    {
        return 0;
    }

    u64 pps = 0;
    u64 bps = 0;
    rl_cl_stats_bump(stats, pkt_len, now, &pps, &bps);

    return rl_exceeds(pps, bps, OUTBOUND_UDP_UNCONN_PORT_MAX_PPS, OUTBOUND_UDP_UNCONN_PORT_MAX_BPS);
}
#endif
#endif
