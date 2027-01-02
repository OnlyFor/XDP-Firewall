#pragma once

#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/in.h>

#include <common/all.h>
#include <xdp/utils/rule.h>
#include <xdp/utils/stats.h>
#include <xdp/utils/helpers.h>
#include <xdp/utils/maps.h>

#ifdef ENABLE_ALLOW_CACHE
static __always_inline void revoke_inbound_allow_shield(
    struct iphdr *iph, struct ipv6hdr *iph6, const u128 *src_ip6)
{
    shield_value_t *peer = NULL;
    if (iph)
        peer = bpf_map_lookup_elem(&map_allow_ip, &iph->saddr);
#ifdef ENABLE_IPV6
    else if (iph6)
        peer = bpf_map_lookup_elem(&map_allow_ip6, src_ip6);
#else
    (void)iph6;
    (void)src_ip6;
#endif
    // Never delete the shared key here. Outbound may renew in parallel.
    if (peer && *(const volatile u64 *)&peer->inbound.expires)
        __sync_lock_test_and_set(&peer->inbound.expires, 0);
}
#endif

#ifdef ENABLE_PORT_SCAN_STRIKES
static __always_inline int port_scan_strike_update(void *map, const void *key, u16 dport_host, u64 now)
{
    u64 win_ns = (u64)PORT_SCAN_WINDOW_SEC * NANO_TO_SEC;
    port_scan_state_t *st = bpf_map_lookup_elem(map, key);
    if (st && now <= st->expire)
    {
        u64 old = *(volatile u64 *)&st->tally;
        // Saturation precedes deduplication. Keep dropping during a failed
        // ban's retry interval, even on repeated probes of the same port.
        if ((u8)old >= PORT_SCAN_STRIKES)
        {
            if (now < st->retry_after) return -1;
            st->retry_after = now + NANO_TO_SEC / 4;
            return 1;
        }
#pragma unroll
        for (int i = 0; i < 2; i++)
        {
            u8 strikes = (u8)old;
            u16 last_dport = (u16)(old >> 16);
            u16 prev_dport = (u16)(old >> 32);
            if (last_dport == dport_host || (prev_dport != 0 && prev_dport == dport_host))
            {
                return 0;
            }
            u8 next_strikes = strikes < 255 ? (u8)(strikes + 1) : 255;
            u64 next = port_scan_pack(next_strikes, dport_host, last_dport);
            u64 seen = __sync_val_compare_and_swap(&st->tally, old, next);
            if (seen == old)
            {
                if (next_strikes >= PORT_SCAN_STRIKES)
                {
                    st->retry_after = now + NANO_TO_SEC / 4;
                    return 1;
                }
                return 0;
            }
            if ((u8)seen >= PORT_SCAN_STRIKES) return -1;
            old = seen;
        }
        return 0;
    }

    port_scan_state_t init = {
        .expire = now + win_ns,
        .tally = port_scan_pack(1, dport_host, 0),
    };
    // Use BPF_ANY on expired entries so the kernel swaps a fresh RCU node
    // instead of tearing fields concurrently read on another CPU.
    bpf_map_update_elem(map, key, &init, st ? BPF_ANY : BPF_NOEXIST);
    return 0;
}

__noinline int port_scan_strike4(u32 src_ip, u16 dport_host, u64 now)
{
#ifdef ENABLE_FILTERS
    if (is_trusted_src4(src_ip)) return 0;
#endif
    return port_scan_strike_update(&map_port_scan, &src_ip, dport_host, now);
}

#ifdef ENABLE_IPV6
__noinline int port_scan_strike6(const u128 *src_ip6, u16 dport_host, u64 now)
{
    if (!src_ip6) return 0;
#ifdef ENABLE_FILTERS
    if (is_trusted_src6(src_ip6)) return 0;
#endif
    return port_scan_strike_update(&map_port_scan6, src_ip6, dport_host, now);
}
#endif

// Closed ports and generic soft drops ignore inbound shields while respecting active outbound
// shields (verified outbound replies already exit in Fast Path A/B; pure SYNs can never be
// outbound replies and therefore ignore outbound shields as well).
static __always_inline int scan_drop(stats_t *stats, struct iphdr *iph, struct ipv6hdr *iph6,
                                     const u128 *src_ip6, const u128 *dst_ip6, u64 now,
                                     u8 protocol, u16 src_port, u16 dst_port, int is_pure_syn)
{
    u16 port = ntohs(dst_port);
    int triggered = 0;
    if (iph && !is_non_blockable_src4(iph->saddr))
        triggered = port_scan_strike4(iph->saddr, port, now);
#ifdef ENABLE_IPV6
    else if (iph6 && !is_non_blockable_src6(src_ip6))
        triggered = port_scan_strike6(src_ip6, port, now);
#endif
    if (!triggered) return 0;
    if (triggered < 0)
    {
        inc_pkt_stats(stats, XDP_REASON_DROP_PORT_SCAN_FAILED);
        return 1;
    }
    u8 ban_flags = is_pure_syn ? BAN_IGNORE_SHIELD : BAN_IGNORE_INBOUND;
    enum block_result result = block_src_with_log_ex(iph, iph6, src_ip6, dst_ip6, now, protocol,
                                                     ntohs(src_port), port, PORT_SCAN_STRIKES,
                                                     get_scanner_block_time(PORT_SCAN_BLOCK_TIME),
                                                     XDP_REASON_DROP_PORT_SCAN, ban_flags);
    int applied = BLOCK_RESULT_IS_APPLIED(result);
    if (applied || result == BLOCK_NON_BLOCKABLE || result == BLOCK_SHIELDED)
    {
        if (iph) bpf_map_delete_elem(&map_port_scan, &iph->saddr);
#ifdef ENABLE_IPV6
        else if (iph6) bpf_map_delete_elem(&map_port_scan6, src_ip6);
#endif
    }
    if (result == BLOCK_NON_BLOCKABLE || result == BLOCK_SHIELDED) return 0;
    inc_pkt_stats(stats, applied ? XDP_REASON_DROP_PORT_SCAN : XDP_REASON_DROP_PORT_SCAN_FAILED);
    return 1;
}
#endif

#if defined(ENABLE_HANDSHAKE_GLOBAL_RL) || defined(ENABLE_TCP_SYN_IP_RL)
static __always_inline int check_handshake_rl(
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u64 now,
    u8 protocol,
    int is_pure_syn,
    int is_udp_handshake,
    u16 syn_sport,
    u16 syn_dport)
{
#ifndef ENABLE_TCP_SYN_IP_RL
    (void)iph;
#endif
#if !defined(ENABLE_IPV6) || !defined(ENABLE_TCP_SYN_IP_RL)
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#elif TCP_SYN_IP_BLOCK_TIME == 0
    (void)dst_ip6;
#endif
#if !defined(ENABLE_TCP_SYN_IP_RL) || (TCP_SYN_IP_BLOCK_TIME == 0)
    (void)protocol;
    (void)syn_sport;
    (void)syn_dport;
#endif
    if (unlikely(is_pure_syn || is_udp_handshake))
    {
#ifdef ENABLE_TCP_SYN_IP_RL
        // Enforce per-source handshake limits before the shared global bucket so a
        // handful of abusive sources get dropped/banned without starving global capacity.
        u64 syn_pps = 0;
        if (iph)
        {
            syn_pps = syn_ip_rl_check4(iph->saddr, now);
        }
#ifdef ENABLE_IPV6
        else if (iph6)
        {
            syn_pps = syn_ip_rl_check6(src_ip6, now);
        }
#endif
        xdp_reason_t hard_reason = is_udp_handshake ? XDP_REASON_DROP_UDP_QUIC_IP_RL : XDP_REASON_DROP_TCP_SYN_IP_RL;
        xdp_reason_t soft_reason = is_udp_handshake ? XDP_REASON_DROP_UDP_QUIC_IP_SOFT : XDP_REASON_DROP_TCP_SYN_IP_SOFT;
        if (unlikely(syn_pps > TCP_SYN_IP_MAX_PPS))
        {
            xdp_reason_t reason = hard_reason;
#if TCP_SYN_IP_BLOCK_TIME > 0
            u8 flags = TCP_SYN_IP_SHIELD_REVOKE_PPS > 0 && syn_pps > TCP_SYN_IP_SHIELD_REVOKE_PPS
                     ? BAN_IGNORE_SHIELD | BAN_REVOKE_ON_FAILURE : BAN_DEFAULT;
            enum block_result result = block_src_with_log_ex(iph, iph6, src_ip6, dst_ip6, now, protocol,
                                  syn_sport, syn_dport, syn_pps, TCP_SYN_IP_BLOCK_TIME,
                                  hard_reason, flags);
            if (result == BLOCK_SHIELDED || result == BLOCK_NON_BLOCKABLE)
            {
                reason = soft_reason;
            }
#endif
            return drop_with_reason(stats, reason);
        }
#if (TCP_SYN_IP_COLD_MAX_PPS > 0) && (TCP_SYN_IP_COLD_MAX_PPS < TCP_SYN_IP_MAX_PPS)
        // Unshielded cold-start bursts up to the hard limit are drop-only.
        if (unlikely(syn_pps > TCP_SYN_IP_COLD_MAX_PPS) && !has_allow_ip_shield(iph, iph6, src_ip6, now))
        {
            return drop_with_reason(stats, soft_reason);
        }
#endif
#endif
#ifdef ENABLE_HANDSHAKE_GLOBAL_RL
        // Evaluated after per-source limits so distributed low-rate floods are capped
        // without letting a few high-rate sources starve global budgets and evade bans.
        // Separate IPv4 and IPv6 buckets prevent IPv6 /64 rotation from starving IPv4.
        if (unlikely(syn_global_rl_check(now, (u64)is_udp_handshake + (iph6 ? 2ULL : 0ULL))))
        {
            return drop_with_reason(stats, is_udp_handshake
                                        ? XDP_REASON_DROP_UDP_QUIC_GLOBAL_RL
                                        : XDP_REASON_DROP_TCP_SYN_GLOBAL_RL);
        }
#endif
    }
    return XDP_CONTINUE;
}
#endif

#define ALLOW_GUARD_NORMAL      0
#define ALLOW_GUARD_ORPHAN_ACK  1
#define ALLOW_GUARD_NO_LISTENER 2
#define ALLOW_GUARD_PASS_ONLY   3 // Normal rule logging and stats, no new cache or shield.

#if defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_TCP_INBOUND_SOCK_CHECK)
static __always_inline void retire_syn_allow_cache(
    struct iphdr *iph, struct ipv6hdr *iph6, const u128 *src_ip6, const u128 *dst_ip6,
    u16 src_port, u16 dst_port, u64 now)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif
    u64 ports_proto = pack_ports_proto(src_port, dst_port, IPPROTO_TCP);
    if (iph)
        allow_cache_check4(iph->saddr, iph->daddr, cache_request(ports_proto, ALLOW_CACHE_NEW_SYN), now, 0);
#ifdef ENABLE_IPV6
    else if (iph6)
        allow_cache_check6(src_ip6, dst_ip6, cache_request(ports_proto, ALLOW_CACHE_NEW_SYN), now, 0);
#endif
}
#endif

// Stage 7 checks for ALLOW and default PASS. Explicit source ALLOW skips
// per-IP and global handshake limits, pending bans, socket checks and both strike counters.
// A pure SYN still retires a stale tuple when inbound TCP checks are enabled.
// Closed-port scan detection runs before orphan scoring and the ACK budget.
// Listener SYN scoring requires a cacheable rule and no cache rate excess.
static __always_inline int check_allow_guards(
    struct xdp_md *ctx,
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u64 now,
    u8 protocol,
    struct tcphdr *tcph,
    int has_l4_ports,
    u16 src_port,
    u16 dst_port,
    int is_pure_syn,
    int is_udp_handshake,
    int explicit_src_allow,
    u16 eligible_allow_ttl __attribute__((unused)),
    int sock_state,
    int *guard_mode)
{
#if !defined(ENABLE_PORT_SCAN_STRIKES) && !defined(ENABLE_TCP_INBOUND_SOCK_CHECK)
    (void)sock_state;
#endif
#if !defined(ENABLE_HANDSHAKE_GLOBAL_RL) && !defined(ENABLE_TCP_SYN_IP_RL)
    (void)is_udp_handshake;
#endif
#if !defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)tcph;
    (void)ctx;
#endif
#if !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)src_ip6;
    (void)dst_ip6;
    (void)protocol;
#endif
#if !defined(ENABLE_HANDSHAKE_GLOBAL_RL) && !defined(ENABLE_TCP_SYN_IP_RL) && !(defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0)) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)now;
#endif
#if !defined(ENABLE_HANDSHAKE_GLOBAL_RL) && !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)stats;
    (void)iph;
    (void)iph6;
#endif
#if !defined(ENABLE_OUTBOUND_BYPASS) && !defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)has_l4_ports;
#endif
#if !defined(ENABLE_OUTBOUND_BYPASS) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)dst_port;
#endif
#ifndef ENABLE_PORT_SCAN_STRIKES
    (void)src_port;
#endif
#if !defined(ENABLE_OUTBOUND_BYPASS) && !defined(ENABLE_PORT_SCAN_STRIKES) && (!defined(ENABLE_TCP_INBOUND_SOCK_CHECK) || (TCP_NO_SOCK_PASS_MAX_PPS == 0))
    (void)guard_mode;
#endif

    if (explicit_src_allow)
    {
#ifdef ENABLE_ABUSE_EMPTY_CONN
        // Clear any sock_ops empty-conn score for explicitly allowlisted sources so
        // TCP health probes or 444 closes cannot accumulate to a ban or keep revoking shields.
        if (iph) abuse_refund_empty(bpf_map_lookup_elem(&map_abuse, &iph->saddr), now, 65535U);
#ifdef ENABLE_IPV6
        else if (iph6) abuse_refund_empty(bpf_map_lookup_elem(&map_abuse6, src_ip6), now, 65535U);
#endif
#endif
#if defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_TCP_INBOUND_SOCK_CHECK)
        // Explicit source allows still retire stale TCP tuples on a new SYN.
        if (unlikely(is_pure_syn))
        {
            retire_syn_allow_cache(iph, iph6, src_ip6, dst_ip6, src_port, dst_port, now);
        }
#endif
        return XDP_CONTINUE;
    }

#if defined(ENABLE_HANDSHAKE_GLOBAL_RL) || defined(ENABLE_TCP_SYN_IP_RL)
    int rl_res = check_handshake_rl(stats, iph, iph6, src_ip6, dst_ip6, now, protocol,
                                    is_pure_syn, is_udp_handshake, ntohs(src_port), ntohs(dst_port));
    if (unlikely(rl_res >= 0))
    {
        return rl_res;
    }
#endif

#if defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_TCP_INBOUND_SOCK_CHECK)
    // A SYN never consumes a cache hit. Once it passes the rules and SYN
    // limits, retire any previous connection on this tuple before its ACK.
    // The IP shield may belong to other inbound flows or an outbound peer.
    if (unlikely(is_pure_syn))
    {
        retire_syn_allow_cache(iph, iph6, src_ip6, dst_ip6, src_port, dst_port, now);
    }
#endif

#ifdef ENABLE_ABUSE_EMPTY_CONN
    // Drain empty closes and failed bans before guards can renew inbound trust.
    // Mode 2 admits the drain. The saved flags still govern retries.
    if (unlikely(abuse_pending_ban(iph, iph6, src_ip6, now)) &&
        abuse_drop(stats, iph, iph6, src_ip6, dst_ip6, now, protocol,
                   has_l4_ports ? ntohs(src_port) : 0, has_l4_ports ? ntohs(dst_port) : 0, 0, 0, 2))
    {
        return XDP_DROP;
    }
#endif

#if defined(ENABLE_OUTBOUND_BYPASS) || defined(ENABLE_TCP_INBOUND_SOCK_CHECK) || defined(ENABLE_PORT_SCAN_STRIKES)
    if (has_l4_ports)
    {
#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) || defined(ENABLE_PORT_SCAN_STRIKES)
        int inbound_state = INBOUND_TCP_OK;
        if (tcph)
        {
#ifndef ENABLE_PORT_SCAN_STRIKES
            if (is_pure_syn && !eligible_allow_ttl)
            {
                if (guard_mode)
                {
                    *guard_mode = ALLOW_GUARD_PASS_ONLY;
                }
                return XDP_CONTINUE;
            }
#endif
            if (sock_state == LOOKUP_NO_SOCKET)
                inbound_state = INBOUND_TCP_NO_LISTENER;
            else
                inbound_state = lookup_inbound_tcp(ctx, iph, iph6, tcph);
#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
            if (inbound_state == INBOUND_TCP_ESTABLISHED)
            {
                return XDP_CONTINUE;
            }
            if (guard_mode)
            {
                *guard_mode = ALLOW_GUARD_PASS_ONLY;
            }
#endif
        }
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
        // With L4 ports and no TCP header, Stage 6 validated UDP.
        // Reuse the UDP socket lookup performed in Fast Path A when available
        // (sock_state: 0=unknown, 1=none, 2=present) to avoid a second lookup.
        int udp_no_sock = 0;
        if (!tcph)
        {
            if (sock_state == LOOKUP_NO_SOCKET)
                udp_no_sock = 1;
            else if (sock_state == 0)
                udp_no_sock = !has_inbound_udp_sock(ctx, iph, iph6, src_ip6, dst_ip6, src_port, dst_port);
        }
        if (unlikely(inbound_state == INBOUND_TCP_NO_LISTENER || udp_no_sock))
        {
            if (guard_mode)
            {
                *guard_mode = ALLOW_GUARD_NO_LISTENER;
            }
            if (scan_drop(stats, iph, iph6, src_ip6, dst_ip6, now, protocol, src_port, dst_port, is_pure_syn))
                return XDP_DROP;
        }
#endif
#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
        // A scan ban takes precedence. Only the TCP branch above sets NO_LISTENER,
        // so the validated header and Stage 5 SYN classification are available here.
        if (inbound_state == INBOUND_TCP_NO_LISTENER)
        {
            inbound_state = classify_orphan_tcp(tcph, is_pure_syn);
        }
        if (unlikely(inbound_state == INBOUND_TCP_ORPHAN_ACK || inbound_state == INBOUND_TCP_ORPHAN_DROP))
        {
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
            if (inbound_state == INBOUND_TCP_ORPHAN_ACK &&
                tcp_no_sock_global_rl_check(now) <= TCP_NO_SOCK_PASS_MAX_PPS)
            {
                if (guard_mode)
                {
                    *guard_mode = ALLOW_GUARD_ORPHAN_ACK;
                }
                return XDP_CONTINUE;
            }
#endif
#if defined(ENABLE_ABUSE_STRIKES) && (ABUSE_WEIGHT_ORPHAN > 0)
            if (abuse_drop(stats, iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP,
                           ntohs(src_port), ntohs(dst_port), ABUSE_WEIGHT_ORPHAN, 0, 1))
            {
                return XDP_DROP;
            }
#endif
            return drop_with_reason(stats, XDP_REASON_DROP_TCP_NO_SOCK);
        }
#ifdef ENABLE_ABUSE_HALF_SYN
        // A missing shield is only a heuristic. Never score a closed port as a listener,
        // and require the sock_ops passive-established refund callback to be attached.
        if (unlikely(inbound_state == INBOUND_TCP_LISTEN_SYN && eligible_allow_ttl && sockops_netns()) &&
            abuse_drop(stats, iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP,
                       ntohs(src_port), ntohs(dst_port), ABUSE_WEIGHT_HALF_SYN, 1, 0))
        {
            return XDP_DROP;
        }
#endif
#endif
    }
#endif

    return XDP_CONTINUE;
}

#if defined(ENABLE_FILTERS) && defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
// Bounded pass for TX-recorded unconnected outbound UDP flows (BPF_TCP_CLOSE):
//   - Optional per-flow soft rate cap reusing map_flow_stats* (drop only, no ban);
//   - Never grants map_allow_ip.
static __always_inline int handle_outbound_udp_unconn(
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u16 src_port,
    u16 dst_port,
    u8 protocol,
    u16 pkt_len,
    u64 now)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#elif !defined(ENABLE_FILTER_LOGGING) || !defined(ENABLE_OUTBOUND_BYPASS_LOG)
    (void)dst_ip6;
#endif
#if !defined(ENABLE_OUTBOUND_UDP_UNCONN_FLOW_RL) && (!defined(ENABLE_FILTER_LOGGING) || !defined(ENABLE_OUTBOUND_BYPASS_LOG))
    (void)iph;
    (void)src_port;
    (void)dst_port;
    (void)now;
#endif
    u64 unconn_flow_pps = 0;
    u64 unconn_flow_bps = 0;

#ifdef ENABLE_OUTBOUND_UDP_UNCONN_FLOW_RL
    if (iph)
    {
        update_flow_stats(&unconn_flow_pps, &unconn_flow_bps, iph->saddr, src_port, dst_port, protocol, pkt_len, now);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        update_flow6_stats(&unconn_flow_pps, &unconn_flow_bps, src_ip6, src_port, dst_port, protocol, pkt_len, now);
    }
#endif
    if (unlikely(rl_exceeds(unconn_flow_pps, unconn_flow_bps,
                            OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS, OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS)))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_UDP_UNCONN_SOFT);
    }
#else
    (void)unconn_flow_pps;
    (void)unconn_flow_bps;
#endif

#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    if (should_log_outbound_flow(OUTBOUND_MATCH_UDP_UNCONN, iph, iph6, src_ip6, dst_ip6,
                                 src_port, dst_port, protocol, now))
    {
        log_filter_msg(iph, iph6, src_port, dst_port, protocol, now,
                       0, 0, unconn_flow_pps, unconn_flow_bps, pkt_len,
                       OUTBOUND_BYPASS_LOG_ID, FILTER_LOG_FLAG_OUTBOUND_UNCONN, 0);
    }
#else
    (void)protocol;
    (void)pkt_len;
#endif
    return pass_with_reason(stats, XDP_REASON_ALLOW_OUTBOUND_UNCONN);
}
#endif

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
static __always_inline int sample_log_slot(u64 *slot, u64 now)
{
    u64 last = *(const volatile u64 *)slot;
    return last <= now && __sync_val_compare_and_swap(slot, last, now + NANO_TO_SEC) == last;
}

// Only successful TCP cache fills bypass sampling for eligible rule logs.
// All other ALLOW events share one sample per second per rule slot.
static __always_inline int sample_allow_log(u32 rule, u64 now)
{
    static u64 next_log[MAX_FILTERS];
    if (rule >= MAX_FILTERS) return 0;
    return sample_log_slot(&next_log[rule], now);
}

static __always_inline int sample_drop_log(u32 rule, int failed, u64 now)
{
    static u64 next_log[2][MAX_FILTERS];
    if (rule >= MAX_FILTERS) return 0;
    return sample_log_slot(&next_log[failed ? 1 : 0][rule], now);
}
#endif

#ifdef ENABLE_FILTERS
static __always_inline void count_filter_stat(u32 rule_id, int is_allow)
{
    filter_stats_t *fs = bpf_map_lookup_elem(&map_filter_stats, &rule_id);
    if (!fs) return;
    if (is_allow) fs->allow++;
    else fs->drop++;
}

static __always_inline int handle_filter_drop(
    struct xdp_md *ctx, struct tcphdr *tcph,
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u16 src_port,
    u16 dst_port,
    u8 protocol,
    u64 now,
    u64 l4_meta,
    int allow_over_rate,
    u32 policy_gen,
    const rule_ctx_t *rule)
{
    (void)ctx;
    (void)tcph;
    int has_l4_ports = (l4_meta >> 48) & 1;
    int is_pure_syn = (u8)(l4_meta >> 40) == IPPROTO_TCP;
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#elif !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)dst_ip6;
#endif
#if !defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD) || !defined(ENABLE_ALLOW_CACHE)
    (void)allow_over_rate;
#endif
#ifndef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
    (void)is_pure_syn;
    (void)policy_gen;
#endif
#if !defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)has_l4_ports;
#endif
#if !defined(ENABLE_FILTER_LOGGING) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)src_port;
    (void)dst_port;
    (void)protocol;
#endif
    int shielded = 0;
    int block_skipped = 0;
    int block_failed = 0;
    int block_already = 0;

    // Before dropping, update the block map.
    if (rule->block_time > 0)
    {
#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
        // Late non-SYN replies to non-service ports from peers with an active outbound IP shield avoid a ban.
        int is_svc_port = 0;
        if (protocol == IPPROTO_TCP || protocol == IPPROTO_UDP)
        {
            int is_v6 = 0;
#ifdef ENABLE_IPV6
            is_v6 = (iph6 != NULL);
#endif
            is_svc_port = is_service_port_bank(protocol == IPPROTO_TCP, is_v6, ntohs(dst_port), policy_gen);
        }
        if (has_l4_ports && !is_pure_syn && !is_svc_port)
        {
#ifdef ENABLE_ALLOW_CACHE
            if (!allow_over_rate)
#endif
            {
                shielded = has_outbound_ip_shield(iph, iph6, src_ip6, now);
            }
        }
#endif
        if (!shielded)
        {
            u64 new_time = now + ((u64)rule->block_time * NANO_TO_SEC);
            enum block_result result = BLOCK_NON_BLOCKABLE;
            if (iph && !is_non_blockable_src4(iph->saddr) &&
                (rule->has_src_ip || !is_trusted_src4(iph->saddr)))
                result = ban_source4(iph->saddr, new_time, BAN_REVOKE_ON_FAILURE, now);
#ifdef ENABLE_IPV6
            else if (iph6 && !is_non_blockable_src6(src_ip6) &&
                     (rule->has_src_ip || !is_trusted_src6(src_ip6)))
                result = ban_source6(src_ip6, new_time, BAN_REVOKE_ON_FAILURE, now);
#endif
            block_skipped = result == BLOCK_NON_BLOCKABLE;
            block_failed = result == BLOCK_FAILED;
            block_already = result == BLOCK_ALREADY_APPLIED;
        }
    }
#ifdef ENABLE_PORT_SCAN_STRIKES
    else if (!rule->has_src_ip && !rule->has_rl && has_l4_ports)
    {
        // A live socket alone cannot authorize a reply after restart.
        // Keep the DROP but avoid scoring non-service socket traffic as scans.
        int score = 1;
#ifdef ENABLE_OUTBOUND_BYPASS
        u32 lookup = (l4_meta >> 49) & 3;
        if (lookup == LOOKUP_UDP_NO_GRANT)
            score = is_service_port_bank(0, iph6 != NULL, ntohs(dst_port), policy_gen);
#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
        else if (lookup == LOOKUP_TCP_NO_OWNER && tcph && tcph->ack && !tcph->syn && !tcph->rst && !tcph->fin &&
                 !is_service_port_bank(1, iph6 != NULL, ntohs(dst_port), policy_gen))
            score = lookup_inbound_tcp(ctx, iph, iph6, tcph) != INBOUND_TCP_ESTABLISHED;
#endif
#endif
        if (score && scan_drop(stats, iph, iph6, src_ip6, dst_ip6, now, protocol, src_port, dst_port, is_pure_syn))
            return XDP_DROP;
    }
#endif

#ifdef ENABLE_FILTER_LOGGING
    if (rule->log > 0 && !block_already)
    {
        int should_log = 1;
        if (shielded || block_skipped || block_failed || !rule->block_time)
        {
            // Keep map_outbound_log dedicated to outbound bypass deduplication.
            // Throttle non-banned drop logs per rule slot via sample_drop_log().
            should_log = sample_drop_log(rule->matched_id, block_failed, now);
        }
        if (should_log)
        {
            u8 log_flags = shielded ? FILTER_LOG_FLAG_BLOCK_SHIELDED
                         : block_failed ? FILTER_LOG_FLAG_BLOCK_FAILED
                         : (block_skipped ? FILTER_LOG_FLAG_BLOCK_SKIPPED : 0);
            if (!rule->block_time)
                log_flags |= ((l4_meta >> 49) & 3) << FILTER_LOG_LOOKUP_SHIFT;
            log_filter_msg(iph, iph6, src_port, dst_port, protocol, now,
                           rule->ip_pps, rule->ip_bps, rule->flow_pps, rule->flow_bps, rule->pkt_len,
                           (int)rule->matched_id, log_flags | FILTER_LOG_FLAG_RULE_SNAPSHOT, rule->block_time);
        }
    }
#else
    (void)block_skipped;
    (void)block_already;
#endif

    count_filter_stat(rule->bank + rule->matched_id, 0);
    return drop_with_reason(stats, shielded ? XDP_REASON_DROP_FILTER_SHIELDED :
                                   block_failed ? XDP_REASON_DROP_FILTER_BLOCK_FAILED : XDP_REASON_DROP_FILTER);
}
#endif
