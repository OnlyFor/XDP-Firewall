#pragma once

// A negative signed deadline denotes a rollover. Saturation shortcuts must
// skip it as well, or old counts could trigger a ban in the new window.
static __always_inline int rl_window_elapsed(u64 now, u64 deadline)
{
    return (s64)now > (s64)deadline;
}

#ifdef ENABLE_UDP_UNCONN_CONFIRM
// One atomic word. Low 32 bits: ns from first excess to window end, plus
// one (zero = none, bit 31 = claimed). Upper 30 bits below the epoch:
// age of the previous excess at window start, plus one, capped at 1 s.
// Advance the epoch even across empty windows to reject racing old CASes.
#define UDP_CLAIMED (1ULL << 31)
#define UDP_AGE_MASK ((1ULL << 30) - 1)
#define UDP_EPOCH_STEP (1ULL << 62)

// A consumed window needs no offsets. Keep its epoch and use the other
// 61 free bits for the claiming packet's timestamp, not a repeating sentinel.
static __always_inline u64 udp_claim_token(u64 now)
{
    return (((now >> 31) & UDP_AGE_MASK) << 32) | UDP_CLAIMED | (now & (UDP_CLAIMED - 1));
}
#endif

// Only the rollover owner advances history before publishing the deadline.
static __always_inline void roll_udp_history(udp_unconn_stats_t *ip, u64 end, u64 now)
{
#ifdef ENABLE_UDP_UNCONN_CONFIRM
    if (!ip) return;
    u64 old = __sync_lock_test_and_set(&ip->hard_history, ~0ULL);
    u64 next = (old + UDP_EPOCH_STEP) & ~(UDP_EPOCH_STEP - 1);
    u32 first = (u32)old;
    if (first && !(first & UDP_CLAIMED) && now - end < NANO_TO_SEC)
    {
        u64 age = first + (now - end);
        if (age > NANO_TO_SEC + 1) age = NANO_TO_SEC + 1;
        next |= age << 32;
    }
    *(volatile u64 *)&ip->hard_history = next;
#else
    (void)ip; (void)end; (void)now;
#endif
}

// The optional byte counter is compiled out for PPS-only buckets. Only
// the rollover path needs a CAS. Publishing a new deadline and then storing
// 1 would overwrite increments by CPUs which already saw the new window.
static __always_inline u64 rl_window_bump_with_history(u64 *deadline, u64 *packets, u64 *bytes,
                                          u64 now, u16 len, u64 *bps, udp_unconn_stats_t *history)
{
#ifdef ENABLE_PERCPU_LRU
    if (now > *deadline)
    {
        roll_udp_history(history, *deadline, now);
        *deadline = now + NANO_TO_SEC;
        *packets = 1;
        if (bytes) *bps = *bytes = len;
        return 1;
    }
    if (bytes) *bps = (*bytes += len);
    return ++*packets;
#else
    u64 prev = *(const volatile u64 *)deadline;
    if (rl_window_elapsed(now, prev))
    {
        if (prev == RL_WINDOW_BUSY) goto rolling;
        // Retire only the counts observed before winning the window.
        // Competing increments after the snapshot survive either ordering.
        u64 old_pps = *(const volatile u64 *)packets;
        u64 old_bps = bytes ? *(const volatile u64 *)bytes : 0;
        u64 seen = __sync_val_compare_and_swap(deadline, prev, RL_WINDOW_BUSY);
        if (seen == prev)
        {
            u64 pps = __sync_add_and_fetch(packets, 1 - old_pps);
            if (bytes) *bps = __sync_add_and_fetch(bytes, (u64)len - old_bps);
            roll_udp_history(history, prev, now);
            xdp_store_rel_u64(deadline, now + NANO_TO_SEC);
            return pps;
        }
        if (seen == RL_WINDOW_BUSY) goto rolling;
    }
    u64 pps = __sync_add_and_fetch(packets, 1);
    if (bytes) *bps = __sync_add_and_fetch(bytes, len);
    return pps;

rolling:
    // Never spin on another CPU. Count this packet, but do not use the
    // previous window's partially retired totals to decide its verdict.
    __sync_fetch_and_add(packets, 1);
    if (bytes)
    {
        __sync_fetch_and_add(bytes, len);
        *bps = len;
    }
    return 1;
#endif
}

static __always_inline u64 rl_window_bump(u64 *deadline, u64 *packets, u64 *bytes,
                                          u64 now, u16 len, u64 *bps)
{
    return rl_window_bump_with_history(deadline, packets, bytes, now, len, bps, NULL);
}

#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_HANDSHAKE_GLOBAL_RL) || \
    defined(ENABLE_ICMP_IP_RL) || defined(ENABLE_ICMP_GLOBAL_RL) || \
    (defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0))
static __always_inline u64 pps_rl_bump(pps_rl_stats_t *st, u64 now)
{
    return rl_window_bump(&st->next_update, &st->pps, NULL, now, 0, NULL);
}
#endif

#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_ICMP_IP_RL)
// Reuse the LRU update for handshake and ICMP counters in both families.
// Each typed wrapper inlines into its caller. The two counters use separate maps.
static __noinline u64 pps_rl_lru_check(void *map, const void *key, u64 now)
{
    pps_rl_stats_t *st = bpf_map_lookup_elem(map, key);
    if (st)
    {
        return pps_rl_bump(st, now);
    }

    pps_rl_stats_t init = { .pps = 1, .next_update = now + NANO_TO_SEC };
#ifdef ENABLE_PERCPU_LRU
    bpf_map_update_elem(map, key, &init, BPF_ANY);
#else
    if (bpf_map_update_elem(map, key, &init, BPF_NOEXIST) != 0)
    {
        st = bpf_map_lookup_elem(map, key);
        if (st) return pps_rl_bump(st, now);
    }
#endif
    return 1;
}
#endif

#if defined(ENABLE_HANDSHAKE_GLOBAL_RL) || defined(ENABLE_ICMP_GLOBAL_RL) || \
    (defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0))
static __always_inline u64 pps_rl_global_check(pps_rl_stats_t *st, u64 max_pps, u64 now)
{
    if (!st)
    {
        return 0;
    }
    // Read-only saturation short-circuit: once over cap in this 1s window, avoid LOCK XADD bouncing.
    if (!rl_window_elapsed(now, *(const volatile u64 *)&st->next_update))
    {
        u64 pps = *(const volatile u64 *)&st->pps;
        if (pps > max_pps)
        {
            return pps;
        }
    }
    return pps_rl_bump(st, now);
}
#endif

#ifdef ENABLE_TCP_SYN_IP_RL
static __always_inline u64 syn_ip_rl_check4(u32 src_ip, u64 now)
{
    return pps_rl_lru_check(&map_syn_rl, &src_ip, now);
}

#ifdef ENABLE_IPV6
static __always_inline u64 syn_ip_rl_check6(const u128 *src_ip6, u64 now)
{
    // Prefix /64 occupies bytes 0..7 of src_ip6; map_syn_rl6 reads sizeof(ipv6_track_key_t) bytes.
    return pps_rl_lru_check(&map_syn_rl6, src_ip6, now);
}
#endif
#endif

#ifdef ENABLE_HANDSHAKE_GLOBAL_RL
// Return only the verdict. Bucket bits: bit 0 = UDP handshake, bit 1 = IPv6.
__noinline int syn_global_rl_check(u64 now, u64 bucket)
{
    u32 idx = (u32)(bucket & (GLOBAL_RL_BUCKETS - 1));
    u64 limit = (bucket & 1U) ? QUIC_INITIAL_GLOBAL_MAX_PPS : TCP_SYN_GLOBAL_MAX_PPS;
    if (!limit) return 0;
#ifdef ENABLE_PERCPU_LRU
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_syn_global_rl, &idx);
#else
    pps_rl_stats_t *st = &syn_global_rl_state[idx];
#endif
    return pps_rl_global_check(st, limit, now) > limit;
}
#endif

#ifdef ENABLE_ICMP_IP_RL
#ifdef ENABLE_ARP_FILTER
static __always_inline u64 icmp_ip_rl_check4(u32 src_ip, u64 now)
{
    return pps_rl_lru_check(&map_icmp_rl, &src_ip, now);
}
#endif

#if defined(ENABLE_IPV6) && defined(ENABLE_NDP_FILTER)
static __always_inline u64 icmp_ip_rl_check6(const u128 *src_ip6, u64 now)
{
    return pps_rl_lru_check(&map_icmp_rl6, src_ip6, now);
}
#endif
#endif

#ifdef ENABLE_ICMP_GLOBAL_RL
// Bucket bits: bit 0 = ICMP Error/PMTUD, bit 1 = IPv6.
__noinline u64 icmp_global_rl_check(u64 now, int bucket)
{
    u32 idx = (u32)(bucket & (GLOBAL_RL_BUCKETS - 1));
#ifdef ENABLE_PERCPU_LRU
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_icmp_global_rl, &idx);
#else
    pps_rl_stats_t *st = &icmp_global_rl_state[idx];
#endif
    return pps_rl_global_check(st, ICMP_GLOBAL_MAX_PPS, now);
}
#endif

#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0)
__noinline u64 tcp_no_sock_global_rl_check(u64 now)
{
#ifdef ENABLE_PERCPU_LRU
    u32 zero = 0;
    pps_rl_stats_t *st = bpf_map_lookup_elem(&map_tcp_no_sock_global_rl, &zero);
#else
    pps_rl_stats_t *st = &tcp_no_sock_global_rl_state;
#endif
    return pps_rl_global_check(st, TCP_NO_SOCK_PASS_MAX_PPS, now);
}
#endif
