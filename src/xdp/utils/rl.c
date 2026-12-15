#include <xdp/utils/rl.h>

#ifdef ENABLE_FILTERS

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

#ifdef ENABLE_RL_IP
/**
 * Updates source IPv4 address stats.
 *
 * @param pps A pointer to the PPS integer.
 * @param bps A pointer to the BPS integer.
 * @param ip The client's source IP.
 * @param pkt_len The total packet length.
 * @param now The current time since boot in nanoseconds.alignas
 *
 * @return always 0
 */
static __always_inline int update_ip_stats(u64 *pps, u64 *bps, u32 ip, u16 pkt_len, u64 now)
{
    cl_stats_t* stats = bpf_map_lookup_elem(&map_ip_stats, &ip);

    if (stats)
    {
        // Check for next update.
        if (now > stats->next_update)
        {
            stats->pps = 1;
            stats->bps = pkt_len;
            stats->next_update = now + NANO_TO_SEC;
            *pps = 1;
            *bps = pkt_len;
        }
        else
        {
            rl_inc_stats(stats, pkt_len, pps, bps);
        }

        // *pps = stats->pps;
        // *bps = stats->bps;
    }
    else
    {
        // Create new entry.
        cl_stats_t new = {0};

        new.pps = 1;
        new.bps = pkt_len;
        new.next_update = now + NANO_TO_SEC;

        *pps = new.pps;
        *bps = new.bps;

        bpf_map_update_elem(&map_ip_stats, &ip, &new, BPF_ANY);
    }

    return 0;
}

#ifdef ENABLE_IPV6
/**
 * Updates source IPv6 address stats.
 *
 * @param pps A pointer to the PPS integer.
 * @param bps A pointer to the BPS integer.
 * @param ip The client's source IP.
 * @param pkt_len The total packet length.
 * @param now The current time since boot in nanoseconds.alignas
 *
 * @return always 0
 */
static __always_inline int update_ip6_stats(u64 *pps, u64 *bps, const u128 *ip, u16 pkt_len, u64 now)
{
    cl_stats_t* stats = bpf_map_lookup_elem(&map_ip6_stats, ip);

    if (stats)
    {
        // Check for next update.
        if (now > stats->next_update)
        {
            stats->pps = 1;
            stats->bps = pkt_len;
            stats->next_update = now + NANO_TO_SEC;
            *pps = 1;
            *bps = pkt_len;
        }
        else
        {
            rl_inc_stats(stats, pkt_len, pps, bps);
        }

        // *pps = stats->pps;
        // *bps = stats->bps;
    }
    else
    {
        // Create new entry.
        cl_stats_t new = {0};

        new.pps = 1;
        new.bps = pkt_len;
        new.next_update = now + NANO_TO_SEC;

        *pps = new.pps;
        *bps = new.bps;

        bpf_map_update_elem(&map_ip6_stats, ip, &new, BPF_ANY);
    }

    return 0;
}
#endif
#endif

#ifdef ENABLE_RL_FLOW
/**
 * Updates IPv4 flow stats.
 *
 * @param pps A pointer to the PPS integer.
 * @param bps A pointer to the BPS integer.
 * @param ip The client's source IP.
 * @param src_port The client's source port.
 * @param dst_port The destination port.
 * @param protocol The client's protocol.
 * @param pkt_len The total packet length.
 * @param now The current time since boot in nanoseconds.
 *
 * @return always 0
 */
static __always_inline int update_flow_stats(u64 *pps, u64 *bps, u32 ip, u16 src_port, u16 dst_port, u8 protocol, u16 pkt_len, u64 now)
{
    flow_t key = {0};
    key.ip = ip;
    key.src_port = src_port;
    key.dst_port = dst_port;
    key.protocol = protocol;

    cl_stats_t* stats = bpf_map_lookup_elem(&map_flow_stats, &key);

    if (stats)
    {
        // Check for next update.
        if (now > stats->next_update)
        {
            stats->pps = 1;
            stats->bps = pkt_len;
            stats->next_update = now + NANO_TO_SEC;
            *pps = 1;
            *bps = pkt_len;
        }
        else
        {
            rl_inc_stats(stats, pkt_len, pps, bps);
        }

        // *pps = stats->pps;
        // *bps = stats->bps;
    }
    else
    {
        // Create new entry.
        cl_stats_t new = {0};

        new.pps = 1;
        new.bps = pkt_len;
        new.next_update = now + NANO_TO_SEC;

        *pps = new.pps;
        *bps = new.bps;

        bpf_map_update_elem(&map_flow_stats, &key, &new, BPF_ANY);
    }

    return 0;
}

#ifdef ENABLE_IPV6
/**
 * Updates IPv6 flow stats.
 *
 * @param pps A pointer to the PPS integer.
 * @param bps A pointer to the BPS integer.
 * @param ip The client's source IP.
 * @param src_port The client's source port.
 * @param dst_port The destination port.
 * @param protocol The client's protocol.
 * @param pkt_len The total packet length.
 * @param now The current time since boot in nanoseconds.
 *
 * @return always 0
 */
static __always_inline int update_flow6_stats(u64 *pps, u64 *bps, const u128 *ip, u16 src_port, u16 dst_port, u8 protocol, u16 pkt_len, u64 now)
{
    flow6_t key = {0};
    key.ip = *ip;
    key.src_port = src_port;
    key.dst_port = dst_port;
    key.protocol = protocol;

    cl_stats_t* stats = bpf_map_lookup_elem(&map_flow6_stats, &key);

    if (stats)
    {
        // Check for next update.
        if (now > stats->next_update)
        {
            stats->pps = 1;
            stats->bps = pkt_len;
            stats->next_update = now + NANO_TO_SEC;
            *pps = 1;
            *bps = pkt_len;
        }
        else
        {
            rl_inc_stats(stats, pkt_len, pps, bps);
        }

        // *pps = stats->pps;
        // *bps = stats->bps;
    }
    else
    {
        // Create new entry.
        cl_stats_t new = {0};

        new.pps = 1;
        new.bps = pkt_len;
        new.next_update = now + NANO_TO_SEC;

        *pps = new.pps;
        *bps = new.bps;

        bpf_map_update_elem(&map_flow6_stats, &key, &new, BPF_ANY);
    }

    return 0;
}
#endif
#endif

#ifdef ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
static __always_inline int update_outbound_udp_ip_stats(u64 *pps, u64 *bps, u32 ip, u16 pkt_len, u64 now)
{
    cl_stats_t *stats = bpf_map_lookup_elem(&map_udp_unconn_ip_stats, &ip);

    if (stats)
    {
        if (now > stats->next_update)
        {
            stats->pps = 1;
            stats->bps = pkt_len;
            stats->next_update = now + NANO_TO_SEC;
            *pps = 1;
            *bps = pkt_len;
        }
        else
        {
            rl_inc_stats(stats, pkt_len, pps, bps);
        }
    }
    else
    {
        cl_stats_t init = { .pps = 1, .bps = pkt_len, .next_update = now + NANO_TO_SEC };
        *pps = 1;
        *bps = pkt_len;
        bpf_map_update_elem(&map_udp_unconn_ip_stats, &ip, &init, BPF_ANY);
    }

    return 0;
}

#ifdef ENABLE_IPV6
static __always_inline int update_outbound_udp_ip6_stats(u64 *pps, u64 *bps, const u128 *ip, u16 pkt_len, u64 now)
{
    cl_stats_t *stats = bpf_map_lookup_elem(&map_udp_unconn_ip6_stats, ip);

    if (stats)
    {
        if (now > stats->next_update)
        {
            stats->pps = 1;
            stats->bps = pkt_len;
            stats->next_update = now + NANO_TO_SEC;
            *pps = 1;
            *bps = pkt_len;
        }
        else
        {
            rl_inc_stats(stats, pkt_len, pps, bps);
        }
    }
    else
    {
        cl_stats_t init = { .pps = 1, .bps = pkt_len, .next_update = now + NANO_TO_SEC };
        *pps = 1;
        *bps = pkt_len;
        bpf_map_update_elem(&map_udp_unconn_ip6_stats, ip, &init, BPF_ANY);
    }

    return 0;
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
    if (!stats || now > stats->next_update)
    {
        return 0;
    }

    return (OUTBOUND_UDP_UNCONN_PORT_MAX_PPS > 0 && stats->pps > OUTBOUND_UDP_UNCONN_PORT_MAX_PPS) ||
           (OUTBOUND_UDP_UNCONN_PORT_MAX_BPS > 0 && stats->bps > OUTBOUND_UDP_UNCONN_PORT_MAX_BPS);
}

static __always_inline int outbound_udp_port_commit(cl_stats_t *stats, u16 pkt_len, u64 now)
{
    if (!stats)
    {
        return 0;
    }

    u64 pps = 0;
    u64 bps = 0;

    if (now > stats->next_update)
    {
        stats->pps = 1;
        stats->bps = pkt_len;
        stats->next_update = now + NANO_TO_SEC;
        pps = 1;
        bps = pkt_len;
    }
    else
    {
        rl_inc_stats(stats, pkt_len, &pps, &bps);
    }

    return (OUTBOUND_UDP_UNCONN_PORT_MAX_PPS > 0 && pps > OUTBOUND_UDP_UNCONN_PORT_MAX_PPS) ||
           (OUTBOUND_UDP_UNCONN_PORT_MAX_BPS > 0 && bps > OUTBOUND_UDP_UNCONN_PORT_MAX_BPS);
}
#endif
#endif
