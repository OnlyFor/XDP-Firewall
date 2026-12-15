#pragma once

#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_TCP_SYN_GLOBAL_RL) || \
    defined(ENABLE_ICMP_IP_RL) || defined(ENABLE_ICMP_GLOBAL_RL) || \
    (defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0))
static __always_inline u64 pps_rl_bump(pps_rl_stats_t *st, u64 now)
{
    if (now > st->next_update)
    {
        st->pps = 1;
        st->next_update = now + NANO_TO_SEC;
        return 1;
    }
#ifdef ENABLE_PERCPU_LRU
    st->pps++;
    return st->pps;
#else
    return __sync_add_and_fetch(&st->pps, 1);
#endif
}
#endif

#ifdef ENABLE_TCP_SYN_IP_RL
static __noinline u64 syn_ip_rl_check4(u32 src_ip, u64 now)
{
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_syn_rl, &src_ip);
    if (st)
    {
        return pps_rl_bump(st, now);
    }

    pps_rl_stats_t init = { .pps = 1, .next_update = now + NANO_TO_SEC };
    bpf_map_update_elem(&map_syn_rl, &src_ip, &init, BPF_ANY);
    return 1;
}

#ifdef ENABLE_IPV6
static __noinline u64 syn_ip_rl_check6(const u128 *src_ip6, u64 now)
{
    u128 key6 = 0;
    memcpy(&key6, src_ip6, sizeof(key6));
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_syn_rl6, &key6);
    if (st)
    {
        return pps_rl_bump(st, now);
    }

    pps_rl_stats_t init = { .pps = 1, .next_update = now + NANO_TO_SEC };
    bpf_map_update_elem(&map_syn_rl6, &key6, &init, BPF_ANY);
    return 1;
}
#endif
#endif

#ifdef ENABLE_TCP_SYN_GLOBAL_RL
static __noinline u64 syn_global_rl_check(u64 now)
{
#ifdef ENABLE_PERCPU_LRU
    u32 zero = 0;
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_syn_global_rl, &zero);
    if (!st)
    {
        return 0;
    }
#else
    pps_rl_stats_t *st = &syn_global_rl_state;
#endif
    // Read-only saturation short-circuit: once over cap in this 1s window, avoid LOCK XADD bouncing.
    if (now <= st->next_update && st->pps > TCP_SYN_GLOBAL_MAX_PPS)
    {
        return st->pps;
    }
    return pps_rl_bump(st, now);
}
#endif

#ifdef ENABLE_ICMP_IP_RL
#ifdef ENABLE_ARP_FILTER
static __noinline u64 icmp_ip_rl_check4(u32 src_ip, u64 now)
{
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_icmp_rl, &src_ip);
    if (st)
    {
        return pps_rl_bump(st, now);
    }

    pps_rl_stats_t init = { .pps = 1, .next_update = now + NANO_TO_SEC };
    bpf_map_update_elem(&map_icmp_rl, &src_ip, &init, BPF_ANY);
    return 1;
}
#endif

#if defined(ENABLE_IPV6) && defined(ENABLE_NDP_FILTER)
static __noinline u64 icmp_ip_rl_check6(const u128 *src_ip6, u64 now)
{
    u128 key6 = 0;
    memcpy(&key6, src_ip6, sizeof(key6));
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_icmp_rl6, &key6);
    if (st)
    {
        return pps_rl_bump(st, now);
    }

    pps_rl_stats_t init = { .pps = 1, .next_update = now + NANO_TO_SEC };
    bpf_map_update_elem(&map_icmp_rl6, &key6, &init, BPF_ANY);
    return 1;
}
#endif
#endif

#ifdef ENABLE_ICMP_GLOBAL_RL
static __noinline u64 icmp_global_rl_check(u64 now, int is_err)
{
    u32 idx = is_err ? 1U : 0U;
#ifdef ENABLE_PERCPU_LRU
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_icmp_global_rl, &idx);
    if (!st)
    {
        return 0;
    }
#else
    pps_rl_stats_t *st = &icmp_global_rl_state[idx];
#endif
    // Read-only saturation short-circuit: once over cap in this 1s window, avoid LOCK XADD bouncing.
    if (now <= st->next_update && st->pps > ICMP_GLOBAL_MAX_PPS)
    {
        return st->pps;
    }
    return pps_rl_bump(st, now);
}
#endif

#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0)
static __noinline u64 tcp_no_sock_global_rl_check(u64 now)
{
#ifdef ENABLE_PERCPU_LRU
    u32 zero = 0;
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_tcp_no_sock_global_rl, &zero);
    if (!st)
    {
        return 0;
    }
#else
    pps_rl_stats_t *st = &tcp_no_sock_global_rl_state;
#endif
    if (now <= st->next_update && st->pps > TCP_NO_SOCK_PASS_MAX_PPS)
    {
        return st->pps;
    }
    return pps_rl_bump(st, now);
}
#endif
