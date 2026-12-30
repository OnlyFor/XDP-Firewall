#pragma once

#include <linux/errno.h>
#include <common/tcp_policy.h>

// Zero denotes a permanent ban. Expiry takes effect independently of GC.
static __always_inline int block_active(const volatile u64 *value, u64 now)
{
    if (!value) return 0;
    return ban_in_force(*value, now);
}

enum block_result { BLOCK_APPLIED, BLOCK_ALREADY_APPLIED, BLOCK_SHIELDED, BLOCK_NON_BLOCKABLE, BLOCK_FAILED, BLOCK_CANCELLED };

// Pass a saved result, never a call. Keep the two comparisons at the branch site.
// Both outcomes satisfy the request. Only BLOCK_APPLIED can emit a new event.
#define BLOCK_RESULT_IS_APPLIED(result) ((result) == BLOCK_APPLIED || (result) == BLOCK_ALREADY_APPLIED)

// Packed in the high byte of ports_proto_len for the logging helpers.
enum ban_flags {
    BAN_DEFAULT = 0,
    BAN_IGNORE_SHIELD = 1U << 0,
    BAN_REVOKE_ON_FAILURE = 1U << 1,
    BAN_CHECK_UDP_CLAIM = 1U << 2,
    BAN_IGNORE_INBOUND = 1U << 3,
};

static __always_inline int is_peer_ban_shielded(void *shield_map, const void *key, u64 now, u8 flags)
{
    if (flags & BAN_IGNORE_SHIELD) return 0;
    shield_value_t *peer = bpf_map_lookup_elem(shield_map, key);
    if (!peer) return 0;
    if (flags & BAN_IGNORE_INBOUND) return outbound_shield_valid(peer, now);
    return shield_valid(peer, now);
}

// Count automatic decisions separately from packet verdicts. Only new
// or extended bans count as applied. Sufficient deadlines skip the write.
static __always_inline enum block_result record_ban_result(enum block_result result, long err)
{
    u32 zero = 0;
    stats_t *stats = bpf_map_lookup_elem(&map_stats, &zero);
    if (stats)
    {
        if (result == BLOCK_APPLIED) stats->ban_applied++;
        else if (result == BLOCK_CANCELLED) stats->ban_cancelled++;
        else if (err == -EBUSY) stats->ban_busy++;
        else if (err == -E2BIG || err == -ENOSPC || err == -ENOMEM) stats->ban_full++;
        else stats->ban_error++;
    }
    return result;
}

// Only the guard owner may retire grants. A concurrent writer can observe
// an adequate deadline, but must leave cleanup to the original writer.
static __always_inline void revoke_banned_peer(void *map, const void *key)
{
#ifdef ENABLE_IPV6
    if (map == &map_block6)
    {
#ifdef ENABLE_ALLOW_CACHE
        revoke_udp_admission(&map_udp_id6, key);
#endif
        bpf_map_delete_elem(&map_allow_ip6, key);
        return;
    }
#else
    (void)map;
#endif
#ifdef ENABLE_ALLOW_CACHE
    revoke_udp_admission(&map_udp_id, key);
#endif
    bpf_map_delete_elem(&map_allow_ip, key);
}

// LRU can evict a key between a remover's comparison and deletion.
// Serialize even first insertion. Never mutate a possibly recycled LRU
// value through a stale pointer. Only the ban slow path takes this guard.
static __always_inline enum block_result install_auto_block(void *map, void *guards, const void *key,
                                                            u64 until, u8 flags, u64 now)
{
#ifndef ENABLE_UDP_UNCONN_CONFIRM
    (void)now;
#endif
    u32 owner = BAN_GUARD_XDP;
#pragma clang loop unroll(disable)
    for (int attempt = 0; attempt < BAN_GUARD_RETRIES; attempt++)
    {
        long err = bpf_map_update_elem(guards, key, &owner, BPF_NOEXIST);
        if (!err)
        {
#ifdef ENABLE_UDP_UNCONN_CONFIRM
            // A manual unblock or LRU eviction may have retired this claim.
            if (flags & BAN_CHECK_UDP_CLAIM)
            {
                udp_unconn_stats_t *ip;
#ifdef ENABLE_IPV6
                if (map == &map_block6) ip = bpf_map_lookup_elem(&map_udp_unconn_ip6_stats, key);
                else
#endif
                    ip = bpf_map_lookup_elem(&map_udp_unconn_ip_stats, key);
                if (!ip || (ip->hard_history & (UDP_EPOCH_STEP - 1)) != udp_claim_token(now))
                {
                    bpf_map_delete_elem(guards, key);
                    return record_ban_result(BLOCK_CANCELLED, 0);
                }
            }
#endif
            const volatile u64 *value = bpf_map_lookup_elem(map, key);
            u64 old = value ? *value : 0;
            int updated = (!value || (old && old < until));
            if (!updated)
            {
                bpf_map_delete_elem(guards, key);
                return BLOCK_ALREADY_APPLIED;
            }
            err = bpf_map_update_elem(map, key, &until, BPF_ANY);
            if (!err || (flags & BAN_REVOKE_ON_FAILURE)) revoke_banned_peer(map, key);
            bpf_map_delete_elem(guards, key);
            return record_ban_result(err ? BLOCK_FAILED : BLOCK_APPLIED, err);
        }
        if (err != -EEXIST) return record_ban_result(BLOCK_FAILED, err);
        const u32 *holder = bpf_map_lookup_elem(guards, key);
        if (holder && (*holder == BAN_GUARD_MANUAL || *holder == BAN_GUARD_GC)) break;
        // A concurrent XDP writer may already have satisfied this request.
        // Avoid competing for the guard again when its deadline suffices.
        if (holder && *holder == BAN_GUARD_XDP)
        {
            const volatile u64 *published = bpf_map_lookup_elem(map, key);
            if (published && ban_in_force(*published, until))
                return BLOCK_ALREADY_APPLIED;
        }
    }
    return record_ban_result(BLOCK_FAILED, -EBUSY);
}

#include <common/port_policy.h>

// Shared source-IP blocklist guardrails used by both prefilter bans (block_src*_with_log)
// and Stage 7 dynamic filter bans (handle_filter_drop): never ban private, link-local,
// CGNAT, multicast, unspecified, or local host addresses.
static __always_inline int is_non_blockable_src4(u32 saddr)
{
    u8 src_msb = *((u8 *)&saddr);
    u8 src_b1  = *((u8 *)&saddr + 1);
    if (is_non_blockable_ipv4_octets(src_msb, src_b1))
    {
        return 1;
    }
#if defined(ENABLE_ARP_FILTER)
    if (is_my_ip4(saddr))
    {
        return 1;
    }
#endif
    return 0;
}

#ifdef ENABLE_IPV6
// Share the unrolled local IPv6 comparisons across ban, strike and sock_ops paths.
// Global BPF subprogram so the verifier checks it once; splitting IPv4 increases peak stack on Clang 19.
__noinline int is_non_blockable_src6(const u128 *src_ip6)
{
    if (!src_ip6) return 1;
    u8 s6_msb = *((const u8 *)src_ip6);
    if (is_non_blockable_ipv6_msb(s6_msb))
    {
        return 1;
    }
#if defined(ENABLE_NDP_FILTER)
    if (is_my_ip6(src_ip6))
    {
        return 1;
    }
#endif
    return 0;
}
#endif

// Forced revocation on write failure requires ownership of the guard.
static __always_inline enum block_result ban_source4(u32 ip, u64 until, u8 flags, u64 now)
{
    return install_auto_block(&map_block, &map_ban_guard, &ip, until, flags, now);
}

#ifdef ENABLE_IPV6
static __always_inline enum block_result ban_source6(const u128 *ip, u64 until, u8 flags, u64 now)
{
    return install_auto_block(&map_block6, &map_ban_guard6, ip, until, flags, now);
}
#endif

#ifdef ENABLE_FILTERS
static __always_inline int is_trusted_src4(u32 saddr)
{
    const u8 *val = lpm4_lookup_u8(&map_trusted_ip, saddr);
    return val && *val != 0;
}
#ifdef ENABLE_IPV6
static __always_inline int is_trusted_src6_inline(const u128 *src_ip6)
{
    const u8 *val = lpm6_lookup_u8(&map_trusted_ip6, src_ip6);
    return val && *val != 0;
}

__noinline int is_trusted_src6(const u128 *src_ip6)
{
    if (!src_ip6) return 0;
    return is_trusted_src6_inline(src_ip6);
}
#endif
#endif

#ifdef ENABLE_ABUSE_STRIKES
static __always_inline abuse_cfg_t get_abuse_cfg(void)
{
    u32 zero = 0;
    const abuse_cfg_t *c = bpf_map_lookup_elem(&map_abuse_cfg2, &zero);
    if (c && c->threshold >= 2 && c->window_sec >= 1 && c->block_time >= 1)
        return *c;
    return (abuse_cfg_t){
        .threshold = ABUSE_STRIKE_THRESHOLD,
        .window_sec = ABUSE_STRIKE_WINDOW_SEC,
        .block_time = ABUSE_STRIKE_BLOCK_TIME,
        .escalate_cfg = ABUSE_ESCALATE_PACK(BAN_ESCALATE_MAX_LEVEL, BAN_ESCALATE_SHIFT,
                                            BAN_ESCALATE_DECAY_HOURS, BAN_ESCALATE_MAX_HOURS),
    };
}

// Compute escalated duration using the shared geometric ladder (base_sec << (level * shift))
// with lazy step-wise decay on quiet time since the previous ban's expiry.
// Returns (next_level << 32) | (u32)scaled_sec (no out-pointer stack slot).
// Static __noinline shares the ladder across IPv4/IPv6 without deepening the v6 call chain.
// Look up abuse_map first so r1/r2 are consumed before map_abuse_cfg2, avoiding arg spills.
static __noinline u64 ban_escalate_compute(
    void *abuse_map,
    const void *key,
    u64 now,
    u64 base_sec)
{
    if (!base_sec) return 0;
    abuse_state_t *st = bpf_map_lookup_elem(abuse_map, key);
    u32 hist = st ? *(volatile u32 *)&st->ban_hist : 0;

    u32 zero = 0;
    const abuse_cfg_t *c = bpf_map_lookup_elem(&map_abuse_cfg2, &zero);
    u32 ecfg = (c && c->threshold >= 2 && c->window_sec >= 1 && c->block_time >= 1)
        ? c->escalate_cfg
        : ABUSE_ESCALATE_PACK(BAN_ESCALATE_MAX_LEVEL, BAN_ESCALATE_SHIFT,
                              BAN_ESCALATE_DECAY_HOURS, BAN_ESCALATE_MAX_HOURS);
    u32 max_level = ecfg & 0xFU;
    u32 shift = (ecfg >> 4) & 0xFU;
    if (!max_level || !shift)
    {
        return (u32)base_sec;
    }

    u8 level = hist & 15U;
    if (level > 0)
    {
        u32 end_tick = hist >> 4;
        u32 now_tick = abuse_time_tick(now);
        u32 elapsed = now_tick > end_tick ? now_tick - end_tick : 0;
        u32 decay_ticks = ((ecfg >> 8) & 0xFFU) * 6U;
        if (decay_ticks)
        {
            u32 quiet_steps = (u32)elapsed / decay_ticks;
            level = (quiet_steps >= level) ? 0U : (u8)(level - quiet_steps);
        }
    }
    if (level > max_level) level = (u8)max_level;

    u32 max_sec = ((ecfg >> 16) & 0xFFFFU) * 3600U;
    if (!max_sec || max_sec > XDP_MAX_BLOCK_TIME) max_sec = XDP_MAX_BLOCK_TIME;
    u32 shifts = (u32)level * shift;
    u64 scaled = (shifts < 24U) ? (base_sec << shifts) : (u64)max_sec;
    if (scaled > (u64)max_sec) scaled = (u64)max_sec;
    if (scaled < base_sec) scaled = base_sec;
    u8 next_level = (level < max_level) ? (u8)(level + 1U) : (u8)max_level;
    return ((u64)next_level << 32) | (u32)scaled;
}

static const abuse_state_t zero_abuse_state = {0};

static __noinline void ban_escalate_commit(
    void *abuse_map,
    const void *key,
    u64 expire_ns,
    u8 next_level)
{
    if (!next_level) return;
    u32 hist = abuse_pack_ban_hist(next_level, abuse_time_tick(expire_ns));
    abuse_state_t *st = bpf_map_lookup_elem(abuse_map, key);
    if (!st)
    {
        bpf_map_update_elem(abuse_map, key, &zero_abuse_state, BPF_NOEXIST);
        st = bpf_map_lookup_elem(abuse_map, key);
        if (!st) return;
    }
    __sync_lock_test_and_set(&st->ban_hist, hist);
}
#endif

// Prefilter ban reasons reuse xdp_reason_t from common/reasons.h (passed as negative filter_id = -(int)reason in log events).
// Split slow paths into __noinline IPv4/IPv6 subprograms to avoid inlining ~18 times across Stage 5/6/7 and bloating stack/insns.
#if (defined(ENABLE_TCP_JUNK_FILTER) && (JUNK_FILTER_BLOCK_TIME > 0)) || \
    (defined(ENABLE_UDP_JUNK_FILTER) && (UDP_JUNK_BLOCK_TIME > 0)) || \
    (defined(ENABLE_TCP_SYN_IP_RL) && (TCP_SYN_IP_BLOCK_TIME > 0)) || \
    (defined(ENABLE_ICMP_IP_RL) && (ICMP_IP_BLOCK_TIME > 0)) || \
    (defined(ENABLE_OUTBOUND_UDP_UNCONN) && defined(ENABLE_OUTBOUND_UDP_UNCONN_BLOCK)) || \
    defined(ENABLE_PORT_SCAN_STRIKES) || defined(ENABLE_ABUSE_STRIKES)

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
static __always_inline void emit_auto_ban_log(
    u64 now, u32 reason, u16 sport, u16 dport, u8 protocol, u16 pkt_len,
    u64 ip_pps, u32 block_sec, u32 saddr, u32 daddr,
    const u128 *src_ip6, const u128 *dst_ip6)
{
    filter_log_event_t *e = bpf_ringbuf_reserve(&map_filter_log, sizeof(*e), 0);
    if (!e)
    {
        record_log_drop();
        return;
    }
    e->ts = now;
    e->filter_id = -(int)reason;
    e->src_port = htons(sport);
    e->dst_port = htons(dport);
    e->ip_pps = ip_pps;
    e->ip_bps = 0;
    e->flow_pps = 0;
    e->flow_bps = 0;
    e->protocol = protocol;
    e->flags = 0;
    e->rule_time = block_sec;
    if (src_ip6)
    {
        e->src_ip = 0;
        e->dst_ip = 0;
        memcpy(e->src_ip6, src_ip6, sizeof(e->src_ip6));
        memcpy(e->dst_ip6, dst_ip6, sizeof(e->dst_ip6));
    }
    else
    {
        e->src_ip = saddr;
        e->dst_ip = daddr;
        e->src_ip6[0] = 0;
        e->src_ip6[1] = 0;
        e->src_ip6[2] = 0;
        e->src_ip6[3] = 0;
        e->dst_ip6[0] = 0;
        e->dst_ip6[1] = 0;
        e->dst_ip6[2] = 0;
        e->dst_ip6[3] = 0;
    }
    e->length = (int)pkt_len;
    bpf_ringbuf_submit(e, 0);
}
#endif

// Without event logging LLVM can omit the unused PPS argument. Keep the
// function local then so the verifier checks only the arguments actually used.
#if !defined(ENABLE_FILTERS) || !defined(ENABLE_FILTER_LOGGING)
static
#endif
__noinline int block_src4_with_log(
    u64 addrs,
    u64 now,
    u64 ports_proto_len,
    u64 ip_pps,
    u64 block_sec_reason)
{
    u32 saddr = (u32)(addrs & 0xFFFFFFFFULL);
    u8 flags = ports_proto_len >> 56;
    u64 block_sec = (u64)(u32)(block_sec_reason & 0xFFFFFFFFULL);

    if (is_non_blockable_src4(saddr))
    {
        return BLOCK_NON_BLOCKABLE;
    }
#ifdef ENABLE_FILTERS
    if (is_trusted_src4(saddr))
    {
        return BLOCK_NON_BLOCKABLE;
    }
#endif
    if (is_peer_ban_shielded(&map_allow_ip, &saddr, now, flags))
    {
        return BLOCK_SHIELDED;
    }

#ifdef ENABLE_ABUSE_STRIKES
    u64 esc = ban_escalate_compute(&map_abuse, &saddr, now, block_sec);
    block_sec = (u32)esc;
    u8 next_level = (u8)(esc >> 32);
#endif
    u64 expire = now + (block_sec * NANO_TO_SEC);
    enum block_result result = ban_source4(saddr, expire, flags, now);
    if (result != BLOCK_APPLIED) return result;
#ifdef ENABLE_ABUSE_STRIKES
    ban_escalate_commit(&map_abuse, &saddr, expire, next_level);
#endif

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
    barrier_var(ports_proto_len);
    u32 daddr = (u32)(addrs >> 32);
    u16 sport = (u16)(ports_proto_len & 0xFFFFULL);
    u16 dport = (u16)((ports_proto_len >> 16) & 0xFFFFULL);
    u8 protocol = (u8)((ports_proto_len >> 32) & 0xFFULL);
    u16 pkt_len = (u16)((ports_proto_len >> 40) & 0xFFFFULL);
    u32 reason = (u32)(block_sec_reason >> 32);
    emit_auto_ban_log(now, reason, sport, dport, protocol, pkt_len, ip_pps,
                      (u32)block_sec, saddr, daddr, NULL, NULL);
#else
    (void)ip_pps;
#endif
    return BLOCK_APPLIED;
}

#ifdef ENABLE_IPV6
_Static_assert(XDP_REASON_MAX <= 0xFF, "XDP_REASON_MAX exceeds IPv6 8-bit packed reason");

#if !defined(ENABLE_FILTERS) || !defined(ENABLE_FILTER_LOGGING)
static
#endif
__noinline int block_src6_with_log(
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u64 now,
    u64 ports_proto_len,
    u64 pps_sec_reason)
{
    if (!src_ip6 || !dst_ip6) return BLOCK_FAILED;
    if (is_non_blockable_src6(src_ip6))
    {
        return BLOCK_NON_BLOCKABLE;
    }
#ifdef ENABLE_FILTERS
    if (is_trusted_src6_inline(src_ip6))
    {
        return BLOCK_NON_BLOCKABLE;
    }
#endif
    if (is_peer_ban_shielded(&map_allow_ip6, src_ip6, now, (u8)(ports_proto_len >> 56)))
    {
        return BLOCK_SHIELDED;
    }

    u64 block_sec = (u64)(pps_sec_reason & 0xFFFFFFULL);
#ifdef ENABLE_ABUSE_STRIKES
    // Bytes 0..sizeof(ipv6_track_key_t)-1 of src_ip6 hold the /64 (or /128) tracking key directly.
    u64 esc = ban_escalate_compute(&map_abuse6, src_ip6, now, block_sec);
    block_sec = (u32)esc;
    u8 next_level = (u8)(esc >> 32);
#endif
    barrier_var(ports_proto_len);
    u64 expire = now + (block_sec * NANO_TO_SEC);
    enum block_result result = ban_source6(src_ip6, expire, (u8)(ports_proto_len >> 56), now);
    if (result != BLOCK_APPLIED) return result;
#ifdef ENABLE_ABUSE_STRIKES
    ban_escalate_commit(&map_abuse6, src_ip6, expire, next_level);
#endif

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
    u16 sport = (u16)(ports_proto_len & 0xFFFFULL);
    u16 dport = (u16)((ports_proto_len >> 16) & 0xFFFFULL);
    u8 protocol = (u8)((ports_proto_len >> 32) & 0xFFULL);
    u16 pkt_len = (u16)((ports_proto_len >> 40) & 0xFFFFULL);
    u32 reason = (u32)((pps_sec_reason >> 24) & 0xFFULL);
    u64 ip_pps = (u64)(u32)(pps_sec_reason >> 32);

    emit_auto_ban_log(now, reason, sport, dport, protocol, pkt_len, ip_pps,
                      (u32)block_sec, 0, 0, src_ip6, dst_ip6);
#else
    (void)dst_ip6;
    (void)ports_proto_len;
#endif
    return BLOCK_APPLIED;
}
#endif

static __always_inline u16 ban_frame_len4(const struct iphdr *iph)
{
    u32 len = (u32)ntohs(iph->tot_len) + 14U;
    return len > 65535U ? 65535U : (u16)len;
}

#ifdef ENABLE_IPV6
static __always_inline u16 ban_frame_len6(const struct ipv6hdr *iph6)
{
    u32 len = (u32)ntohs(iph6->payload_len) + 54U;
    return len > 65535U ? 65535U : (u16)len;
}
#endif

// Match the five-argument block_src{4,6}_with_log ABI. Ban ports are in host order.
// Keep the shifts at the call site to preserve code generation without ENABLE_FILTERS.
#define PACK_BAN_PACKET(sport, dport, protocol, pkt_len, flags) \
    (((u64)(u8)(flags) << 56) | ((u64)(u16)(pkt_len) << 40) | pack_ports_proto(sport, dport, protocol))

static __always_inline u64 pack_ban_addrs4(const struct iphdr *iph)
{
    return ((u64)iph->daddr << 32) | (u64)iph->saddr;
}

static __always_inline u64 pack_ban_reason4(xdp_reason_t reason, u64 block_sec)
{
    return ((u64)(u32)reason << 32) | (u32)block_sec;
}

#ifdef ENABLE_IPV6
// Pass a stable value. Keep the native comparison width (u32 config or u64 request).
#define BAN_SEC24(sec) ((sec) > 0xFFFFFFU ? 0xFFFFFFU : (u32)(sec))

static __always_inline u64 pack_ban_reason6(xdp_reason_t reason, u32 sec24, u32 pps32)
{
    return ((u64)pps32 << 32) | ((u64)(u8)reason << 24) | sec24;
}
#endif

static __always_inline enum block_result block_src_with_log_ex(
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u64 now,
    u8 protocol,
    u16 sport,
    u16 dport,
    u64 ip_pps,
    u64 block_sec,
    xdp_reason_t reason,
    u8 flags)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif
    if (iph)
    {
        u16 pkt_len = ban_frame_len4(iph);
        u64 addrs = pack_ban_addrs4(iph);
        u64 ports_proto_len = PACK_BAN_PACKET(sport, dport, protocol, pkt_len, flags);
        u64 block_sec_reason = pack_ban_reason4(reason, block_sec);
        return block_src4_with_log(addrs, now, ports_proto_len, ip_pps, block_sec_reason);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        u16 pkt_len = ban_frame_len6(iph6);
        u64 ports_proto_len = PACK_BAN_PACKET(sport, dport, protocol, pkt_len, flags);
        u32 pps32 = ip_pps > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (u32)ip_pps;
        u64 pps_sec_reason = pack_ban_reason6(reason, BAN_SEC24(block_sec), pps32);
        return block_src6_with_log(src_ip6, dst_ip6, now, ports_proto_len, pps_sec_reason);
    }
#endif
    return BLOCK_NON_BLOCKABLE;
}
#endif

static __always_inline u32 get_scanner_block_time(u32 fallback_sec)
{
#ifdef ENABLE_ABUSE_STRIKES
    u32 zero = 0;
    const abuse_cfg_t *c = bpf_map_lookup_elem(&map_abuse_cfg2, &zero);
    if (c && c->block_time >= 1) return c->block_time;
#endif
    return fallback_sec;
}

#if defined(ENABLE_TCP_JUNK_FILTER) && (JUNK_FILTER_BLOCK_TIME > 0)
static __always_inline void junk_block_src(struct iphdr* iph, struct ipv6hdr* iph6, const u128* src_ip6, const u128* dst_ip6, u64 now, u8 protocol, u16 sport, u16 dport, xdp_reason_t reason)
{
    // Stage 5 junk/invalid-flag/spoofed-SYN packets ignore inbound shields but respect
    // active outbound shields so spoofed packets cannot sever live outbound peers.
    block_src_with_log_ex(iph, iph6, src_ip6, dst_ip6, now, protocol, sport, dport, 0,
                          get_scanner_block_time(JUNK_FILTER_BLOCK_TIME), reason, BAN_IGNORE_INBOUND);
}
#endif
#if defined(ENABLE_UDP_JUNK_FILTER) && (UDP_JUNK_BLOCK_TIME > 0)
static __always_inline void udp_junk_block_src(struct iphdr* iph, struct ipv6hdr* iph6, const u128* src_ip6, const u128* dst_ip6, u64 now, u8 protocol, u16 sport, u16 dport, xdp_reason_t reason)
{
    block_src_with_log_ex(iph, iph6, src_ip6, dst_ip6, now, protocol, sport, dport, 0,
                          get_scanner_block_time(UDP_JUNK_BLOCK_TIME), reason, BAN_IGNORE_INBOUND);
}
#endif

#ifdef ENABLE_ABUSE_STRIKES
// Only sock_ops passes kind 2. XDP carries a weight, a SYN bit and the ban flags.
#define ABUSE_IGNORE_INBOUND (BAN_IGNORE_INBOUND << 20)
#define ABUSE_IGNORE_SHIELD  (BAN_IGNORE_SHIELD << 20)
#define ABUSE_XDP_SCORE_MASK (0x1FFFFU | ABUSE_IGNORE_INBOUND | ABUSE_IGNORE_SHIELD)
#define ABUSE_NS_PER_MS 1000000ULL
#define ABUSE_RETRY (1U << 24)

// Use one lookup for both the incoming event and any pending retry.
// Return the set of flags that can override the strongest live shield.
static __always_inline u8 abuse_shield_overrides(void *map, const void *key, u64 now)
{
    void *shields = &map_allow_ip;
#ifdef ENABLE_IPV6
    if (map == &map_abuse6) shields = &map_allow_ip6;
#else
    (void)map;
#endif
    shield_value_t *peer = bpf_map_lookup_elem(shields, key);
    if (outbound_shield_valid(peer, now)) return BAN_IGNORE_SHIELD;
    if (inbound_shield_valid(peer, now)) return BAN_IGNORE_SHIELD | BAN_IGNORE_INBOUND;
    return 0;
}

// Score, refundable balances and the last scoring event's flags share one CAS.
static __always_inline int abuse_strike_update(void *map, const void *key, u32 weight_and_kind, u64 now)
{
    u16 weight = (u16)weight_and_kind;
    u32 kind = (weight_and_kind >> 16) & 3;
    int is_syn = (kind == 1U);
    int is_empty = (kind == 2U);
    u8 flags = (u8)(weight_and_kind >> 20);
    u8 overrides = 0;
    if (!is_empty)
    {
        overrides = abuse_shield_overrides(map, key, now);
        if (overrides && !(flags & overrides)) return 0;
    }

    abuse_cfg_t acfg = get_abuse_cfg();
    u16 threshold = acfg.threshold > 65535U ? 65535U : (u16)acfg.threshold;
    u64 win_ns = (u64)acfg.window_sec * NANO_TO_SEC;
    abuse_state_t *st = bpf_map_lookup_elem(map, key);
    u64 end = st ? st->expire : 0;
    u64 meta = (u64)flags << 48;
    if (st && now <= end)
    {
        u64 old = *(volatile u64 *)&st->tally;
        if ((u16)old >= threshold)
        {
            if (is_empty) return (u16)old;
            // A drain or a later strike must also respect the original shield policy.
            u8 saved = (u8)(old >> 48);
            if (!(saved & overrides) && overrides) return 0;
            u64 remaining = end - now;
            // Round the retry deadline up by <1 ms. The extra ms cancels the marker bias.
            u32 mark = st->retry_left_ms;
            if (mark && remaining + 251 * ABUSE_NS_PER_MS > (u64)mark * ABUSE_NS_PER_MS) return -1;
            st->retry_left_ms = remaining / ABUSE_NS_PER_MS + 1;
            return ABUSE_RETRY | ((u32)saved << 16) | (u16)old;
        }
        if (!weight) return 0;
        barrier_var(old); // Bound register spills across the scoring CAS loop.
        if (is_syn)
        {
            // 3s cooldown prevents normal TCP SYN exponential backoff (0s, 1s, 3s, 7s, 15s)
            // during brief return-path loss from reaching the ban threshold on a single flow.
            u64 last = *(volatile u64 *)&st->last_syn_ts;
            if ((last && now < last + 3ULL * NANO_TO_SEC) ||
                __sync_val_compare_and_swap(&st->last_syn_ts, last, now) != last)
                return 0;
        }
        else if (is_empty)
        {
            // 2s cooldown coalesces parallel browser speculative preconnect / HTTP/3 race closes.
            u64 last = *(volatile u64 *)&st->last_empty_ts;
            if ((last && now < last + 2ULL * NANO_TO_SEC) ||
                __sync_val_compare_and_swap(&st->last_empty_ts, last, now) != last)
                return 0;
        }
        // Retry once if a concurrent sock_ops refund or another scorer won.
#pragma unroll
        for (int i = 0; i < 2; i++)
        {
            u32 sum = (u16)old + (u32)weight;
            u16 points = sum > 65535U ? 65535U : (u16)sum;
            u32 pending_syn = (u16)(old >> 16) + (is_syn ? (u32)weight : 0U);
            u16 next_syn = pending_syn > 65535U ? 65535U : (u16)pending_syn;
            u32 pending_empty = (u16)(old >> 32) + (is_empty ? (u32)weight : 0U);
            u16 next_empty = pending_empty > 65535U ? 65535U : (u16)pending_empty;
            u64 next = ((u64)next_empty << 32) | ((u64)next_syn << 16) | points | meta;
            u64 seen = __sync_val_compare_and_swap(&st->tally, old, next);
            if (seen == old)
            {
                if (points < threshold)
                {
                    // Extend only the window we scored. A concurrent ban may
                    // already have cleared it, or a later strike extended it.
                    if (weight && end < now + (win_ns >> 1))
                        __sync_val_compare_and_swap(&st->expire, end, now + (win_ns >> 1));
                    return 0;
                }
                if (!is_empty) st->retry_left_ms = (end - now) / ABUSE_NS_PER_MS + 1;
                return points;
            }
            if ((u16)seen >= threshold) return is_empty ? (u16)seen : -1;
            old = seen;
        }
        return 0;
    }

    if (!weight) return 0;

    u64 init_tally = ((u64)(is_empty ? weight : 0U) << 32) |
                     ((u64)(is_syn ? weight : 0U) << 16) | weight;
    abuse_state_t init = {
        .expire = now + win_ns,
        .retry_left_ms = (!is_empty && weight >= threshold) ? win_ns / ABUSE_NS_PER_MS + 1 : 0,
        .ban_hist = st ? *(volatile u32 *)&st->ban_hist : 0,
        .last_syn_ts = is_syn ? now : 0,
        .last_empty_ts = is_empty ? now : 0,
        .tally = init_tally | meta,
    };
    // Use BPF_ANY on expired entries so the kernel swaps a fresh RCU node
    // instead of tearing fields concurrently read by sock_ops.
    bpf_map_update_elem(map, key, &init, st ? BPF_ANY : BPF_NOEXIST);
    return (weight >= threshold) ? (int)weight : 0;
}

// Scorers return zero to continue, a negative value during retry backoff,
// or the score in bits 0..15 plus saved flags in 16..23 on retry.
__noinline int abuse_score4(u32 saddr, u32 weight_and_syn, u64 now)
{
    if (is_non_blockable_src4(saddr)) return 0;
#ifdef ENABLE_FILTERS
    if (is_trusted_src4(saddr)) return 0;
#endif
    return abuse_strike_update(&map_abuse, &saddr, weight_and_syn & ABUSE_XDP_SCORE_MASK, now);
}

static __always_inline int abuse_ban_finish(void *map, const void *key, enum block_result result)
{
    if (result == BLOCK_SHIELDED) return 0;
    if (result == BLOCK_NON_BLOCKABLE)
    {
        bpf_map_delete_elem(map, key);
        return 0;
    }
    if (BLOCK_RESULT_IS_APPLIED(result))
    {
        // End the scoring window without erasing the shared ban ladder.
        abuse_state_t *st = bpf_map_lookup_elem(map, key);
        if (st && st->ban_hist)
        {
            st->expire = 0;
            __sync_lock_test_and_set(&st->tally, 0);
        }
        else if (st) bpf_map_delete_elem(map, key);
        return 1;
    }
    return -1;
}

// Keep the final shield recheck in block_src*_with_log, including saved mode 0.
static __always_inline u64 abuse_ban_packet(u64 packet, u32 score)
{
    if (score < ABUSE_RETRY) return packet;
    return (packet & 0x00FFFFFFFFFFFFFFULL) | ((u64)(score >> 16) << 56);
}

__noinline int abuse_ban4(u64 addrs, u64 now, u64 ports_proto_len, int score)
{
    u32 saddr = (u32)(addrs & 0xFFFFFFFFULL);
    ports_proto_len = abuse_ban_packet(ports_proto_len, score);
    score = (u16)score;
    u32 block_time = get_abuse_cfg().block_time;
    u64 block_sec_reason = pack_ban_reason4(XDP_REASON_DROP_ABUSE_STRIKE, block_time);
    enum block_result result = block_src4_with_log(addrs, now, ports_proto_len, (u64)score, block_sec_reason);
    return abuse_ban_finish(&map_abuse, &saddr, result);
}

#ifdef ENABLE_IPV6
__noinline int abuse_score6(const u128 *src_ip6, u32 weight_and_syn, u64 now)
{
    if (!src_ip6) return 0;
    if (is_non_blockable_src6(src_ip6)) return 0;
#ifdef ENABLE_FILTERS
    if (is_trusted_src6(src_ip6)) return 0;
#endif
    return abuse_strike_update(&map_abuse6, src_ip6, weight_and_syn & ABUSE_XDP_SCORE_MASK, now);
}

__noinline int abuse_ban6(const u128 *src_ip6, const u128 *dst_ip6, u64 now,
                          u64 ports_proto_len, int score)
{
    if (!src_ip6 || !dst_ip6) return -1;
    ports_proto_len = abuse_ban_packet(ports_proto_len, score);
    score = (u16)score;
    u32 block_time = get_abuse_cfg().block_time;
    u64 pps_sec_reason = pack_ban_reason6(XDP_REASON_DROP_ABUSE_STRIKE, BAN_SEC24(block_time), (u32)score);
    enum block_result result = block_src6_with_log(src_ip6, dst_ip6, now, ports_proto_len, pps_sec_reason);
    return abuse_ban_finish(&map_abuse6, src_ip6, result);
}
#endif

#ifdef ENABLE_ABUSE_HALF_SYN
static __always_inline int sockops_refund_active(void)
{
    u32 zero = 0;
    u32 *active = bpf_map_lookup_elem(&map_sockops_active, &zero);
    return active && *active != 0;
}

// Called from BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB once the kernel TCP stack
// validates the handshake ACK. Pending SYN points are shared by source IP,
// including across policy generations. Update both counters in one CAS,
// preserving non-SYN points, the original window and the SYN cooldown.
static __always_inline void abuse_refund_syn_impl(void *map, const void *key)
{
    abuse_state_t *st = bpf_map_lookup_elem(map, key);
    if (!st) return;
    u64 now = bpf_ktime_get_coarse_ns();
    if (now > *(volatile u64 *)&st->expire) return;
    u64 old = *(volatile u64 *)&st->tally;
#pragma unroll
    for (int i = 0; i < 4; i++)
    {
        u16 pending = (u16)(old >> 16);
        if (!pending) return;
        u16 cap = (u16)ABUSE_WEIGHT_HALF_SYN;
        u16 refund = pending > cap ? cap : pending;
        u16 score = (u16)old;
        u16 next_score = score > refund ? (u16)(score - refund) : 0;
        u16 next_pending = (u16)(pending - refund);
        u64 next = (old & 0xFFFFFFFF00000000ULL) | ((u64)next_pending << 16) | next_score;
        u64 seen = __sync_val_compare_and_swap(&st->tally, old, next);
        if (seen == old) return;
        old = seen;
    }
}
#endif

#ifdef ENABLE_ABUSE_EMPTY_CONN
// XDP may forgive all empty closes for a source ALLOW. Keep other strikes,
// outstanding SYN refunds and cooldowns intact across concurrent callbacks.
static __always_inline void abuse_refund_empty(abuse_state_t *st, u64 now, u16 cap)
{
    if (!st || now > *(volatile u64 *)&st->expire) return;
    u64 old = *(volatile u64 *)&st->tally;
#pragma unroll
    for (int i = 0; i < 4; i++)
    {
        u16 pending_empty = (u16)(old >> 32);
        if (!pending_empty) return;
        u16 refund = pending_empty > cap ? cap : pending_empty;
        u16 score = (u16)old;
        u16 next_score = score > refund ? (u16)(score - refund) : 0;
        u16 next_empty = (u16)(pending_empty - refund);
        u64 next = ((u64)next_empty << 32) | (old & 0xFFFF0000FFFF0000ULL) | next_score;
        u64 seen = __sync_val_compare_and_swap(&st->tally, old, next);
        if (seen == old) return;
        old = seen;
    }
}

// Called from BPF_SOCK_OPS_STATE_CB when a passive inbound TCP connection enters
// BPF_TCP_CLOSE. Empty or short exchanges score even with a live IP shield.
// At threshold, revoke inbound trust and UDP admission. A later eligible XDP
// packet can install the ban if the score still meets the threshold.
// Real exchanges refund only pending empty-connection points.
static __always_inline void abuse_empty_conn_impl(void *map, void *shield_map, const void *key, int had_data)
{
    u64 now = bpf_ktime_get_coarse_ns();
    if (had_data)
    {
        abuse_refund_empty(bpf_map_lookup_elem(map, key), now, ABUSE_WEIGHT_EMPTY_CONN);
        return;
    }
#ifdef ENABLE_FILTERS
#ifdef ENABLE_IPV6
    if (shield_map == &map_allow_ip6)
    {
        if (is_trusted_src6((const u128 *)key)) return;
    }
    else
#endif
    if (is_trusted_src4(*(const u32 *)key)) return;
#endif

    int score = abuse_strike_update(map, key, ABUSE_IGNORE_SHIELD | (2U << 16) | ABUSE_WEIGHT_EMPTY_CONN, now);
    if (score > 0)
    {
        shield_value_t *shield = bpf_map_lookup_elem(shield_map, key);
        if (shield) __sync_lock_test_and_set(&shield->inbound.expires, 0);
#ifdef ENABLE_ALLOW_CACHE
#ifdef ENABLE_IPV6
        if (shield_map == &map_allow_ip6) revoke_udp_admission(&map_udp_id6, key);
        else
#endif
        revoke_udp_admission(&map_udp_id, key);
#endif
    }
}

static __always_inline int abuse_pending_ban(struct iphdr *iph, struct ipv6hdr *iph6,
                                             const u128 *src_ip6, u64 now)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
#endif
    abuse_state_t *st = NULL;
    if (iph) st = bpf_map_lookup_elem(&map_abuse, &iph->saddr);
#ifdef ENABLE_IPV6
    else if (iph6) st = bpf_map_lookup_elem(&map_abuse6, src_ip6);
#endif
    if (!st || now > *(volatile u64 *)&st->expire) return 0;
    u32 threshold = get_abuse_cfg().threshold;
    return (u16)(*(volatile u64 *)&st->tally) >= threshold;
}
#endif

// Pack event fields only when a ban is due. The ban helpers recheck the
// shield and return zero if the caller should keep the original verdict.
// A nonzero return here owns the drop counter, including retry backoff.
// shield_mode: 0 = respect both shields, 1 = ignore inbound (respect outbound), 2 = ignore both.
static __always_inline int abuse_drop(stats_t *stats, struct iphdr *iph, struct ipv6hdr *iph6,
                                      const u128 *src_ip6, const u128 *dst_ip6, u64 now,
                                      u8 protocol, u16 sport_host, u16 dport_host,
                                      u16 weight, int is_syn, int shield_mode)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif
    u32 shield_bit = shield_mode >= 2 ? ABUSE_IGNORE_SHIELD :
                     shield_mode == 1 ? ABUSE_IGNORE_INBOUND : 0U;
    u8 ban_flag = shield_mode >= 2 ? BAN_IGNORE_SHIELD :
                  shield_mode == 1 ? BAN_IGNORE_INBOUND : BAN_DEFAULT;
    u32 packed = shield_bit | ((u32)(is_syn ? 1U : 0U) << 16) | weight;
    int rc = 0;
    if (iph)
    {
        rc = abuse_score4(iph->saddr, packed, now);
        if (rc > 0)
        {
            u16 pkt_len = ban_frame_len4(iph);
            u64 addrs = pack_ban_addrs4(iph);
            u64 ports_proto_len = PACK_BAN_PACKET(sport_host, dport_host, protocol, pkt_len, ban_flag);
            rc = abuse_ban4(addrs, now, ports_proto_len, rc);
        }
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        rc = abuse_score6(src_ip6, packed, now);
        if (rc > 0)
        {
            u16 pkt_len = ban_frame_len6(iph6);
            u64 ports_proto_len = PACK_BAN_PACKET(sport_host, dport_host, protocol, pkt_len, ban_flag);
            rc = abuse_ban6(src_ip6, dst_ip6, now, ports_proto_len, rc);
        }
    }
#endif
    if (!rc) return 0;
    if (stats)
    {
        xdp_reason_t reason = rc > 0 ? XDP_REASON_DROP_ABUSE_STRIKE : XDP_REASON_DROP_ABUSE_STRIKE_FAILED;
        stats->cnt[reason]++;
        stats->last_reason = (u64)reason;
    }
    return 1;
}
#endif
