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

// Packed in the high byte of ports_proto_len for the logging helpers.
enum ban_flags {
    BAN_DEFAULT = 0,
    BAN_IGNORE_SHIELD = 1U << 0,
    BAN_REVOKE_ON_FAILURE = 1U << 1,
    BAN_CHECK_UDP_CLAIM = 1U << 2,
};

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

#ifdef ENABLE_TCP_JUNK_FILTER
#include <linux/tcp.h>

#define TCP_SYN_OPTS_INVALID (-1)
#define TCP_SYN_OPTS_OK        0
#define TCP_SYN_OPTS_TFO       1

struct syn_opt_scan_ctx
{
    const u8 *options;
    const void *data_end;
    u32 opt_len;
    u32 pos;
    int has_mss;
    int has_modern;
    int has_tfo;
    int invalid;
};

static long scan_syn_option(u32 index, void *data)
{
    (void)index;
    struct syn_opt_scan_ctx *scan = data;
    u32 pos = scan->pos;
    u32 opt_len = scan->opt_len;

    if (pos >= opt_len || pos >= 40)
    {
        return 1;
    }
    // Keep the register added to scan->options explicitly bounded for Linux 5.18-5.19 verifiers
    // (which predate 6.0's find_equal_scalars() register-bound propagation).
    barrier_var(pos);
    pos &= 0x3F;

    const u8 *p = scan->options + pos;
    if ((const void *)(p + 1) > scan->data_end)
    {
        scan->invalid = 1;
        return 1;
    }

    u8 kind = p[0];
    if (kind == 0) // EOL
    {
        return 1;
    }
    if (kind == 1) // NOP
    {
        scan->pos = pos + 1;
        return 0;
    }

    if (pos + 2 > opt_len || (const void *)(p + 2) > scan->data_end)
    {
        scan->invalid = 1;
        return 1;
    }

    u32 len = p[1];
    if (len < 2 || len > 40 || pos + len > opt_len)
    {
        scan->invalid = 1;
        return 1;
    }

    // Validate fixed-length standard options (RFC 9293 §3.1, RFC 7323, RFC 2018)
    // and reject SACK data blocks on a pure SYN. Ignore unknown option kinds.
    if (kind == 2) // MSS
    {
        if (len != 4 || (const void *)(p + 4) > scan->data_end ||
            (((u16)p[2] << 8) | p[3]) < 256)
        {
            scan->invalid = 1;
            return 1;
        }
        scan->has_mss = 1;
    }
    else if (kind == 3) // Window Scale
    {
        if (len != 3)
        {
            scan->invalid = 1;
            return 1;
        }
        scan->has_modern = 1;
    }
    else if (kind == 4) // SACK-Permitted
    {
        if (len != 2)
        {
            scan->invalid = 1;
            return 1;
        }
        scan->has_modern = 1;
    }
    else if (kind == 5) // SACK data blocks are invalid on a pure SYN
    {
        scan->invalid = 1;
        return 1;
    }
    else if (kind == 8) // Timestamps (allow any TSecr to avoid middlebox false positives)
    {
        if (len != 10)
        {
            scan->invalid = 1;
            return 1;
        }
        scan->has_modern = 1;
    }
    else if (kind == 34) // RFC 7413: len 2 (cookie request) or even 6..18 (cookie)
    {
        if (len >= 6 && len <= 18 && !(len & 1))
        {
            scan->has_tfo = 1;
            scan->has_modern = 1;
        }
        else if (len == 2)
        {
            scan->has_modern = 1;
        }
        else
        {
            scan->invalid = 1;
            return 1;
        }
    }
    else if (kind == 254) // Legacy experimental TFO: Kind=254, ExID=0xF989, even length 8..20
    {
        if (len >= 8 && len <= 20 && !(len & 1) &&
            (const void *)(p + 4) <= scan->data_end && p[2] == 0xF9 && p[3] == 0x89)
        {
            scan->has_tfo = 1;
            scan->has_modern = 1;
        }
    }

    scan->pos = pos + len;
    return 0;
}

// Validate pure-SYN TCP options and detect a Fast Open cookie in one pass.
// The kernel TCP stack authenticates the cookie.
static __noinline int tcp_inspect_syn_options(struct tcphdr *tcph, void *data_end)
{
    if (tcph->doff <= 5)
    {
        return TCP_SYN_OPTS_OK;
    }

    u32 opt_len = (u32)(tcph->doff - 5) * 4;
    if (opt_len > 40)
    {
        return TCP_SYN_OPTS_INVALID;
    }

    struct syn_opt_scan_ctx scan = {
        .options = (const u8 *)(tcph + 1),
        .data_end = data_end,
        .opt_len = opt_len,
    };

    // Use a helper callback to avoid expanding the packet-dependent loop in the verifier.
    // A 40-byte TCP options area holds at most 40 single-byte NOP options.
    bpf_loop(40, scan_syn_option, &scan, 0);
    if (scan.invalid || !scan.has_mss)
    {
        return TCP_SYN_OPTS_INVALID;
    }
#ifdef ENABLE_TCP_SYN_MODERN_OPTS
    if (!scan.has_modern)
    {
        return TCP_SYN_OPTS_INVALID;
    }
#endif
    return scan.has_tfo ? TCP_SYN_OPTS_TFO : TCP_SYN_OPTS_OK;
}
#endif

#ifdef ENABLE_UDP_JUNK_FILTER
// Skip the out-of-line table lookup above the highest configured source
// port. Clang folds these comparisons into one constant bound.
static __always_inline int is_udp_amp_port(u16 port, u16 dest)
{
#define AMP_ABOVE(p, ...) (port > (p)) &&
#define AMP_ABOVE_RANGE(lo, hi) AMP_ABOVE(hi)
    int above = UDP_AMP_SPORTS(AMP_ABOVE, AMP_ABOVE_RANGE)
                UDP_AMP_PRIV_SPORTS(AMP_ABOVE) 1;
#undef AMP_ABOVE_RANGE
#undef AMP_ABOVE
    return !above && match_udp_amp_port(port, dest);
}

#endif

// Shared source-IP blocklist guardrails used by both prefilter bans (block_src*_with_log)
// and Stage 7 dynamic filter bans (handle_filter_drop): never ban private, link-local,
// CGNAT, multicast, unspecified, or local host addresses.
static __always_inline int is_non_blockable_src4(u32 saddr)
{
    u8 src_msb = *((u8 *)&saddr);
    u8 src_b1  = *((u8 *)&saddr + 1);
    int is_private = (src_msb == 10) ||                                      // 10/8
                     (src_msb == 100 && src_b1 >= 64 && src_b1 <= 127) ||    // 100.64/10 CGNAT
                     (src_msb == 127) ||                                     // 127/8
                     (src_msb == 169 && src_b1 == 254) ||                    // 169.254/16 link-local/metadata
                     (src_msb == 172 && src_b1 >= 16 && src_b1 <= 31) ||     // 172.16/12
                     (src_msb == 192 && src_b1 == 168);                      // 192.168/16

    if (is_private || src_msb >= 224 || saddr == 0)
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
// Share the unrolled local IPv6 comparisons across ban and strike paths.
// Splitting the IPv4 check as well increases peak stack on Clang 19.
static __noinline int is_non_blockable_src6(const u128 *src_ip6)
{
    u8 s6_msb = *((const u8 *)src_ip6);
    if (s6_msb == 0 || s6_msb >= 0xfc)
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

// Prefilter ban reasons reuse xdp_reason_t from common/reasons.h (passed as negative filter_id = -(int)reason in log events).
// Split slow paths into __noinline IPv4/IPv6 subprograms to avoid inlining ~18 times across Stage 5/6/7 and bloating stack/insns.
#if (defined(ENABLE_UDP_JUNK_FILTER) || defined(ENABLE_TCP_JUNK_FILTER)) && (JUNK_FILTER_BLOCK_TIME > 0) || \
    (defined(ENABLE_TCP_SYN_IP_RL) && (TCP_SYN_IP_BLOCK_TIME > 0)) || \
    (defined(ENABLE_ICMP_IP_RL) && (ICMP_IP_BLOCK_TIME > 0)) || \
    (defined(ENABLE_OUTBOUND_UDP_UNCONN) && defined(ENABLE_OUTBOUND_UDP_UNCONN_BLOCK)) || \
    defined(ENABLE_PORT_SCAN_STRIKES) || defined(ENABLE_ABUSE_STRIKES)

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
    u32 daddr = (u32)(addrs >> 32);
    u16 sport = (u16)(ports_proto_len & 0xFFFFULL);
    u16 dport = (u16)((ports_proto_len >> 16) & 0xFFFFULL);
    u8 protocol = (u8)((ports_proto_len >> 32) & 0xFFULL);
    u16 pkt_len = (u16)((ports_proto_len >> 40) & 0xFFFFULL);
    u8 flags = ports_proto_len >> 56;
    u64 block_sec = (u64)(u32)(block_sec_reason & 0xFFFFFFFFULL);
    u32 reason = (u32)(block_sec_reason >> 32);

    if (is_non_blockable_src4(saddr))
    {
        return BLOCK_NON_BLOCKABLE;
    }
    if (!(flags & BAN_IGNORE_SHIELD))
    {
        shield_value_t *allow_exp = bpf_map_lookup_elem(&map_allow_ip, &saddr);
        if (shield_valid(allow_exp, now))
        {
            return BLOCK_SHIELDED;
        }
    }

    u64 expire = now + (block_sec * NANO_TO_SEC);
    enum block_result result = ban_source4(saddr, expire, flags, now);
    if (result != BLOCK_APPLIED) return result;

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
    filter_log_event_t *e = bpf_ringbuf_reserve(&map_filter_log, sizeof(*e), 0);
    if (e)
    {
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
        e->rule_time = (u32)block_sec;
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
        e->length = (int)pkt_len;
        bpf_ringbuf_submit(e, 0);
    }
    else
    {
        record_log_drop();
    }
#else
    (void)daddr;
    (void)sport;
    (void)dport;
    (void)protocol;
    (void)pkt_len;
    (void)ip_pps;
    (void)reason;
#endif
    return BLOCK_APPLIED;
}

#ifdef ENABLE_IPV6
static __noinline enum block_result block_src6_with_log(
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u64 now,
    u64 ports_proto_len,
    u64 pps_sec_reason)
{
    if (is_non_blockable_src6(src_ip6))
    {
        return BLOCK_NON_BLOCKABLE;
    }
    u8 flags = ports_proto_len >> 56;
    if (!(flags & BAN_IGNORE_SHIELD))
    {
        shield_value_t *allow_exp6 = bpf_map_lookup_elem(&map_allow_ip6, src_ip6);
        if (shield_valid(allow_exp6, now))
        {
            return BLOCK_SHIELDED;
        }
    }

    u64 block_sec = (u64)(pps_sec_reason & 0xFFFFFFULL);
    u64 expire = now + (block_sec * NANO_TO_SEC);
    enum block_result result = ban_source6(src_ip6, expire, flags, now);
    if (result != BLOCK_APPLIED) return result;

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
    u16 sport = (u16)(ports_proto_len & 0xFFFFULL);
    u16 dport = (u16)((ports_proto_len >> 16) & 0xFFFFULL);
    u8 protocol = (u8)((ports_proto_len >> 32) & 0xFFULL);
    u16 pkt_len = (u16)((ports_proto_len >> 40) & 0xFFFFULL);
    u32 reason = (u32)((pps_sec_reason >> 24) & 0xFFULL);
    u64 ip_pps = (u64)(u32)(pps_sec_reason >> 32);

    filter_log_event_t *e = bpf_ringbuf_reserve(&map_filter_log, sizeof(*e), 0);
    if (e)
    {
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
        e->rule_time = (u32)block_sec;
        e->src_ip = 0;
        e->dst_ip = 0;
        memcpy(e->src_ip6, src_ip6, sizeof(e->src_ip6));
        memcpy(e->dst_ip6, dst_ip6, sizeof(e->dst_ip6));
        e->length = (int)pkt_len;
        bpf_ringbuf_submit(e, 0);
    }
    else
    {
        record_log_drop();
    }
#else
    (void)dst_ip6;
    (void)ports_proto_len;
#endif
    return BLOCK_APPLIED;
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
        u32 full_len = (u32)ntohs(iph->tot_len) + 14U;
        u16 pkt_len = (full_len > 65535U) ? 65535U : (u16)full_len;
        u64 addrs = ((u64)iph->daddr << 32) | (u64)iph->saddr;
        u64 ports_proto_len = ((u64)flags << 56) | ((u64)pkt_len << 40) | pack_ports_proto(sport, dport, protocol);
        u64 block_sec_reason = ((u64)(u32)reason << 32) | (u64)(u32)block_sec;
        return block_src4_with_log(addrs, now, ports_proto_len, ip_pps, block_sec_reason);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        _Static_assert(XDP_REASON_MAX <= 255, "XDP_REASON_MAX must fit in 8 bits for block_src6_with_log");
        u32 full_len = (u32)ntohs(iph6->payload_len) + 54U;
        u16 pkt_len = (full_len > 65535U) ? 65535U : (u16)full_len;
        u64 ports_proto_len = ((u64)flags << 56) | ((u64)pkt_len << 40) | pack_ports_proto(sport, dport, protocol);
        u32 pps32 = (ip_pps > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (u32)ip_pps;
        u32 sec24 = (block_sec > 0xFFFFFFULL) ? 0xFFFFFFU : (u32)block_sec;
        u64 pps_sec_reason = ((u64)pps32 << 32) | ((u64)(u8)reason << 24) | (u64)sec24;
        return block_src6_with_log(src_ip6, dst_ip6, now, ports_proto_len, pps_sec_reason);
    }
#endif
    return BLOCK_NON_BLOCKABLE;
}

static __always_inline enum block_result block_src_with_log(
    struct iphdr *iph, struct ipv6hdr *iph6, const u128 *src_ip6, const u128 *dst_ip6,
    u64 now, u8 protocol, u16 sport, u16 dport, u64 ip_pps, u64 block_sec, xdp_reason_t reason)
{
    return block_src_with_log_ex(iph, iph6, src_ip6, dst_ip6, now, protocol,
                          sport, dport, ip_pps, block_sec, reason, BAN_DEFAULT);
}
#endif

static __always_inline u32 get_scanner_block_time(u32 fallback_sec)
{
#ifdef ENABLE_ABUSE_STRIKES
    u32 zero = 0;
    const abuse_cfg_t *c = bpf_map_lookup_elem(&map_abuse_cfg, &zero);
    if (c && c->block_time >= 1) return c->block_time;
#endif
    return fallback_sec;
}

#if defined(ENABLE_UDP_JUNK_FILTER) || defined(ENABLE_TCP_JUNK_FILTER)
#if JUNK_FILTER_BLOCK_TIME > 0
static __always_inline void junk_block_src(struct iphdr* iph, struct ipv6hdr* iph6, const u128* src_ip6, const u128* dst_ip6, u64 now, u8 protocol, u16 sport, u16 dport, xdp_reason_t reason)
{
    block_src_with_log(iph, iph6, src_ip6, dst_ip6, now, protocol, sport, dport, 0, get_scanner_block_time(JUNK_FILTER_BLOCK_TIME), reason);
}
#endif
#endif

#ifdef ENABLE_ABUSE_STRIKES
// Inline the update into each family scorer to avoid a nested BPF call.
static __always_inline abuse_cfg_t get_abuse_cfg(void)
{
    u32 zero = 0;
    const abuse_cfg_t *c = bpf_map_lookup_elem(&map_abuse_cfg, &zero);
    if (c && c->threshold >= 2 && c->window_sec >= 1 && c->block_time >= 1)
        return *c;
    return (abuse_cfg_t){
        .threshold = ABUSE_STRIKE_THRESHOLD,
        .window_sec = ABUSE_STRIKE_WINDOW_SEC,
        .block_time = ABUSE_STRIKE_BLOCK_TIME,
    };
}

// Pack total score (bits 0..15), refundable half-SYN points (bits 16..31) and
// refundable empty-connection points (bits 32..47) in one u64 so XDP scoring
// and sock_ops callbacks stay atomic.
static __always_inline int abuse_strike_update(void *map, const void *key, u32 weight_and_kind, u64 now)
{
    abuse_cfg_t acfg = get_abuse_cfg();
    u16 threshold = acfg.threshold > 65535U ? 65535U : (u16)acfg.threshold;
    u16 weight = (u16)weight_and_kind;
    u32 kind = weight_and_kind >> 16;
    int is_syn = (kind == 1U);
    int is_empty = (kind == 2U);
    u64 win_ns = (u64)acfg.window_sec * NANO_TO_SEC;
    abuse_state_t *st = bpf_map_lookup_elem(map, key);
    if (st && now <= st->expire)
    {
        u64 old = *(volatile u64 *)&st->tally;
        if ((u16)old >= threshold)
        {
            if (is_empty) return (u16)old;
            if (now < st->retry_after) return -1;
            st->retry_after = now + NANO_TO_SEC / 4;
            return (u16)old;
        }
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
            u64 next = ((u64)next_empty << 32) | ((u64)next_syn << 16) | points;
            u64 seen = __sync_val_compare_and_swap(&st->tally, old, next);
            if (seen == old)
            {
                if (points < threshold) return 0;
                if (!is_empty) st->retry_after = now + NANO_TO_SEC / 4;
                return points;
            }
            if ((u16)seen >= threshold) return -1;
            old = seen;
        }
        return 0;
    }

    u64 init_tally = ((u64)(is_empty ? weight : 0U) << 32) |
                     ((u64)(is_syn ? weight : 0U) << 16) | weight;
    abuse_state_t init = {
        .expire = now + win_ns,
        .retry_after = (!is_empty && weight >= threshold) ? now + NANO_TO_SEC / 4 : 0,
        .last_syn_ts = is_syn ? now : 0,
        .last_empty_ts = is_empty ? now : 0,
        .tally = init_tally,
    };
    // Use BPF_ANY on expired entries so the kernel swaps a fresh RCU node
    // instead of tearing fields concurrently read by sock_ops.
    bpf_map_update_elem(map, key, &init, st ? BPF_ANY : BPF_NOEXIST);
    return (weight >= threshold) ? (int)weight : 0;
}

// Scorers return zero to continue, a negative value during retry backoff,
// or the positive score to report when attempting a ban.
static __noinline int abuse_score4(u32 saddr, u32 weight_and_syn, u64 now)
{
    if (is_non_blockable_src4(saddr)) return 0;
    shield_value_t *allow_exp = bpf_map_lookup_elem(&map_allow_ip, &saddr);
    if (shield_valid(allow_exp, now)) return 0;
    return abuse_strike_update(&map_abuse, &saddr, weight_and_syn, now);
}

static __noinline int abuse_ban4(u64 addrs, u64 now, u64 ports_proto_len, int score)
{
    u32 saddr = (u32)(addrs & 0xFFFFFFFFULL);
    u32 block_time = get_abuse_cfg().block_time;
    u64 block_sec_reason = ((u64)(u32)XDP_REASON_DROP_ABUSE_STRIKE << 32) | (u64)block_time;
    enum block_result result = block_src4_with_log(addrs, now, ports_proto_len, (u64)score, block_sec_reason);
    if (result == BLOCK_SHIELDED || result == BLOCK_NON_BLOCKABLE) return 0;
    if (result == BLOCK_APPLIED || result == BLOCK_ALREADY_APPLIED)
    {
        bpf_map_delete_elem(&map_abuse, &saddr);
        return 1;
    }
    return -1;
}

#ifdef ENABLE_IPV6
static __noinline int abuse_score6(const u128 *src_ip6, u32 weight_and_syn, u64 now)
{
    if (is_non_blockable_src6(src_ip6)) return 0;
    shield_value_t *allow_exp6 = bpf_map_lookup_elem(&map_allow_ip6, src_ip6);
    if (shield_valid(allow_exp6, now)) return 0;
    return abuse_strike_update(&map_abuse6, src_ip6, weight_and_syn, now);
}

static __noinline int abuse_ban6(const u128 *src_ip6, const u128 *dst_ip6, u64 now,
                                 u64 ports_proto_len, int score)
{
    u32 block_time = get_abuse_cfg().block_time;
    u32 sec24 = (block_time > 0xFFFFFFU) ? 0xFFFFFFU : block_time;
    u64 pps_sec_reason = ((u64)(u32)score << 32) | ((u64)(u8)XDP_REASON_DROP_ABUSE_STRIKE << 24) |
                         (u64)sec24;
    enum block_result result = block_src6_with_log(src_ip6, dst_ip6, now, ports_proto_len, pps_sec_reason);
    if (result == BLOCK_SHIELDED || result == BLOCK_NON_BLOCKABLE) return 0;
    if (result == BLOCK_APPLIED || result == BLOCK_ALREADY_APPLIED)
    {
        bpf_map_delete_elem(&map_abuse6, src_ip6);
        return 1;
    }
    return -1;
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
        u16 cap = (u16)(2U * ABUSE_WEIGHT_HALF_SYN);
        u16 refund = pending > cap ? cap : pending;
        u16 score = (u16)old;
        u16 next_score = score > refund ? (u16)(score - refund) : 0;
        u16 next_pending = (u16)(pending - refund);
        u64 next = (old & 0xFFFF00000000ULL) | ((u64)next_pending << 16) | next_score;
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
        u64 next = ((u64)next_empty << 32) | (old & 0xFFFF0000ULL) | next_score;
        u64 seen = __sync_val_compare_and_swap(&st->tally, old, next);
        if (seen == old) return;
        old = seen;
    }
}

// Called from BPF_SOCK_OPS_STATE_CB when a passive inbound TCP connection enters
// BPF_TCP_CLOSE. Zero-byte closes accumulate refundable empty-connection points
// (revoking any inbound IP shield once threshold is reached so the next XDP packet
// installs the ban); closes that received payload refund pending empty-conn points
// to protect shared CGNAT/browser preconnect peers without laundering malformed/orphan scores.
static __always_inline void abuse_empty_conn_impl(void *map, void *shield_map, const void *key, int had_data)
{
    u64 now = bpf_ktime_get_coarse_ns();
    shield_value_t *shield = bpf_map_lookup_elem(shield_map, key);
    if (shield && shield->outbound_expires && now <= shield->outbound_expires) return;

    if (had_data)
    {
        abuse_refund_empty(bpf_map_lookup_elem(map, key), now, 2U * ABUSE_WEIGHT_EMPTY_CONN);
        return;
    }

    int score = abuse_strike_update(map, key, (2U << 16) | ABUSE_WEIGHT_EMPTY_CONN, now);
    if (score > 0)
    {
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
static __always_inline int abuse_drop(stats_t *stats, struct iphdr *iph, struct ipv6hdr *iph6,
                                      const u128 *src_ip6, const u128 *dst_ip6, u64 now,
                                      u8 protocol, u16 sport_host, u16 dport_host, u16 weight, int is_syn)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif
    u32 packed = ((u32)(is_syn ? 1U : 0U) << 16) | weight;
    int rc = 0;
    if (iph)
    {
        rc = abuse_score4(iph->saddr, packed, now);
        if (rc > 0)
        {
            u32 full_len = (u32)ntohs(iph->tot_len) + 14U;
            u16 pkt_len = (full_len > 65535U) ? 65535U : (u16)full_len;
            u64 addrs = ((u64)iph->daddr << 32) | (u64)iph->saddr;
            u64 ports_proto_len = ((u64)pkt_len << 40) | pack_ports_proto(sport_host, dport_host, protocol);
            rc = abuse_ban4(addrs, now, ports_proto_len, rc);
        }
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        rc = abuse_score6(src_ip6, packed, now);
        if (rc > 0)
        {
            u32 full_len = (u32)ntohs(iph6->payload_len) + 54U;
            u16 pkt_len = (full_len > 65535U) ? 65535U : (u16)full_len;
            u64 ports_proto_len = ((u64)pkt_len << 40) | pack_ports_proto(sport_host, dport_host, protocol);
            rc = abuse_ban6(src_ip6, dst_ip6, now, ports_proto_len, rc);
        }
    }
#endif
    if (!rc) return 0;
    if (stats) stats->cnt[rc > 0 ? XDP_REASON_DROP_ABUSE_STRIKE : XDP_REASON_DROP_ABUSE_STRIKE_FAILED]++;
    return 1;
}
#endif
