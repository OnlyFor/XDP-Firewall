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

// Closed ports and generic soft drops intentionally ignore both inbound and outbound IP shields
// (outbound replies are already exempt via OUTBOUND_PORT_MIN..MAX, so a peer scanning >=3
// non-outbound ports is always banned unless non-blockable or explicitly allowlisted).
static __always_inline int scan_drop(stats_t *stats, struct iphdr *iph, struct ipv6hdr *iph6,
                                     const u128 *src_ip6, const u128 *dst_ip6, u64 now,
                                     u8 protocol, u16 src_port, u16 dst_port)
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
    enum block_result result = block_src_with_log_ex(iph, iph6, src_ip6, dst_ip6, now, protocol,
                                                     ntohs(src_port), port, PORT_SCAN_STRIKES,
                                                     get_scanner_block_time(PORT_SCAN_BLOCK_TIME),
                                                     XDP_REASON_DROP_PORT_SCAN, BAN_IGNORE_SHIELD);
    int applied = BLOCK_RESULT_IS_APPLIED(result);
    if (applied || result == BLOCK_NON_BLOCKABLE)
    {
        if (iph) bpf_map_delete_elem(&map_port_scan, &iph->saddr);
#ifdef ENABLE_IPV6
        else if (iph6) bpf_map_delete_elem(&map_port_scan6, src_ip6);
#endif
    }
    if (result == BLOCK_NON_BLOCKABLE) return 0;
    inc_pkt_stats(stats, applied ? XDP_REASON_DROP_PORT_SCAN : XDP_REASON_DROP_PORT_SCAN_FAILED);
    return 1;
}
#endif

#if defined(ENABLE_HANDSHAKE_GLOBAL_RL) || defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_ICMP_IP_RL)
static __always_inline int check_handshake_icmp_rl(
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u64 now,
    u8 protocol,
    int is_pure_syn,
    int is_quic_initial,
    u16 syn_sport,
    u16 syn_dport,
    int is_non_ndp_icmp)
{
#if !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_ICMP_IP_RL)
    (void)iph;
#endif
#if !defined(ENABLE_IPV6) || (!defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_ICMP_IP_RL))
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#elif !(defined(ENABLE_TCP_SYN_IP_RL) && (TCP_SYN_IP_BLOCK_TIME > 0)) && \
      !(defined(ENABLE_ICMP_IP_RL) && (ICMP_IP_BLOCK_TIME > 0))
    (void)dst_ip6;
#endif
#if !defined(ENABLE_TCP_SYN_IP_RL) || (TCP_SYN_IP_BLOCK_TIME == 0)
    (void)syn_sport;
    (void)syn_dport;
#endif
#if !defined(ENABLE_HANDSHAKE_GLOBAL_RL) && !defined(ENABLE_TCP_SYN_IP_RL)
    (void)is_pure_syn;
    (void)is_quic_initial;
#else
    if (unlikely(is_pure_syn || is_quic_initial))
    {
#ifdef ENABLE_HANDSHAKE_GLOBAL_RL
        // Evaluated in Stage 7 after explicit src_ip ALLOW exemption and DROP rules
        // so floods to closed ports cannot starve whitelisted management traffic.
        // Separate IPv4 and IPv6 buckets prevent IPv6 /64 rotation from starving IPv4.
        u64 syn_bucket = (is_quic_initial ? 1ULL : 0ULL) | (iph6 ? 2ULL : 0ULL);
        if (unlikely(syn_global_rl_check(now, syn_bucket)))
        {
            return drop_with_reason(stats, is_quic_initial
                                        ? XDP_REASON_DROP_UDP_QUIC_GLOBAL_RL
                                        : XDP_REASON_DROP_TCP_SYN_GLOBAL_RL);
        }
#endif
#ifdef ENABLE_TCP_SYN_IP_RL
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
        xdp_reason_t hard_reason = is_quic_initial ? XDP_REASON_DROP_UDP_QUIC_IP_RL : XDP_REASON_DROP_TCP_SYN_IP_RL;
        xdp_reason_t soft_reason = is_quic_initial ? XDP_REASON_DROP_UDP_QUIC_IP_SOFT : XDP_REASON_DROP_TCP_SYN_IP_SOFT;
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
    }
#endif
#if (!defined(ENABLE_ICMP_IP_RL) || (ICMP_IP_BLOCK_TIME == 0)) && (!defined(ENABLE_TCP_SYN_IP_RL) || (TCP_SYN_IP_BLOCK_TIME == 0))
    (void)protocol;
#endif
#ifndef ENABLE_ICMP_IP_RL
    (void)is_non_ndp_icmp;
#else
    if (unlikely(is_non_ndp_icmp))
    {
        u64 icmp_pps = 0;
#ifdef ENABLE_ARP_FILTER
        if (iph)
        {
            icmp_pps = icmp_ip_rl_check4(iph->saddr, now);
        }
#endif
#if defined(ENABLE_IPV6) && defined(ENABLE_NDP_FILTER)
        if (iph6)
        {
            icmp_pps = icmp_ip_rl_check6(src_ip6, now);
        }
#endif
        if (unlikely(icmp_pps > ICMP_IP_MAX_PPS))
        {
#if ICMP_IP_BLOCK_TIME > 0
            block_src_with_log_ex(iph, iph6, src_ip6, dst_ip6, now, protocol, 0, 0,
                                  icmp_pps, ICMP_IP_BLOCK_TIME, XDP_REASON_DROP_ICMP_IP_RL, BAN_DEFAULT);
#endif
            return drop_with_reason(stats, XDP_REASON_DROP_ICMP_IP_RL);
        }
    }
#endif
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
// global and per-IP handshake limits, per-IP ICMP limits, pending bans,
// socket checks and both strike counters.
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
    int is_quic_initial,
    int is_non_ndp_icmp,
    int explicit_src_allow,
    u16 eligible_allow_ttl __attribute__((unused)),
    int *guard_mode)
{
#if !defined(ENABLE_HANDSHAKE_GLOBAL_RL) && !defined(ENABLE_TCP_SYN_IP_RL)
    (void)is_quic_initial;
#endif
#if !defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)tcph;
    (void)ctx;
#endif
#if !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_ICMP_IP_RL) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)src_ip6;
    (void)dst_ip6;
    (void)protocol;
#endif
#if !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_ICMP_IP_RL)
    (void)is_non_ndp_icmp;
#endif
#if !defined(ENABLE_HANDSHAKE_GLOBAL_RL) && !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_ICMP_IP_RL) && !(defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0)) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)now;
#endif
#if !defined(ENABLE_HANDSHAKE_GLOBAL_RL) && !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_ICMP_IP_RL) && !defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && !defined(ENABLE_PORT_SCAN_STRIKES)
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

#if defined(ENABLE_HANDSHAKE_GLOBAL_RL) || defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_ICMP_IP_RL)
    int rl_res = check_handshake_icmp_rl(stats, iph, iph6, src_ip6, dst_ip6, now, protocol,
                                         is_pure_syn, is_quic_initial, ntohs(src_port), ntohs(dst_port), is_non_ndp_icmp);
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
    // Drain any pending abuse ban armed by sock_ops (e.g. empty/444 closes) before
    // any guard path (TCP, UDP/QUIC, or ICMP/ICMPv6) can continue or re-mint an inbound shield.
    if (unlikely(abuse_pending_ban(iph, iph6, src_ip6, now)) &&
        abuse_drop(stats, iph, iph6, src_ip6, dst_ip6, now, protocol,
                   has_l4_ports ? ntohs(src_port) : 0, has_l4_ports ? ntohs(dst_port) : 0, 0, 0, 1))
    {
        return XDP_DROP;
    }
#endif

#if defined(ENABLE_OUTBOUND_BYPASS) || defined(ENABLE_TCP_INBOUND_SOCK_CHECK) || defined(ENABLE_PORT_SCAN_STRIKES)
    if (has_l4_ports)
    {
#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) || defined(ENABLE_PORT_SCAN_STRIKES)
        int inbound_state = INBOUND_TCP_OK;
#endif
        // Active outbound sockets already passed. Late replies are exempt from
        // scan strikes, but unmatched TCP still shares the orphan ACK budget.
        int ephemeral = IS_OUTBOUND_PORT(ntohs(dst_port));
        if (ephemeral)
        {
            if (guard_mode)
            {
                *guard_mode = ALLOW_GUARD_NO_LISTENER;
            }
#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) || defined(ENABLE_PORT_SCAN_STRIKES)
            if (tcph)
            {
                inbound_state = INBOUND_TCP_NO_LISTENER;
            }
#endif
        }
#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) || defined(ENABLE_PORT_SCAN_STRIKES)
        else if (tcph)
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
        // Outbound ephemeral ports exempt late non-SYN TCP/UDP replies from scan strikes,
        // but inbound pure TCP SYNs to ephemeral ports are never valid outbound replies.
        if ((!ephemeral || is_pure_syn) && unlikely(inbound_state == INBOUND_TCP_NO_LISTENER ||
                                                    (!tcph && !has_inbound_udp_sock(ctx, iph, iph6, src_ip6, dst_ip6,
                                                                                   src_port, dst_port))))
        {
            if (guard_mode)
            {
                *guard_mode = ALLOW_GUARD_NO_LISTENER;
            }
            if (scan_drop(stats, iph, iph6, src_ip6, dst_ip6, now, protocol, src_port, dst_port))
                return XDP_DROP;
        }
#endif
#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
        // A scan ban takes precedence. Only the TCP branches above set NO_LISTENER,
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
            if (!ephemeral && abuse_drop(stats, iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP,
                                         ntohs(src_port), ntohs(dst_port), ABUSE_WEIGHT_ORPHAN, 0, 0))
            {
                return XDP_DROP;
            }
#endif
            return drop_with_reason(stats, XDP_REASON_DROP_TCP_NO_SOCK);
        }
#ifdef ENABLE_ABUSE_HALF_SYN
        // A missing shield is only a heuristic. Never score a closed port as a listener,
        // and require the sock_ops passive-established refund callback to be attached.
        if (unlikely(inbound_state == INBOUND_TCP_LISTEN_SYN && eligible_allow_ttl && sockops_refund_active()) &&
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
#define UNCONN_UDP_RL_DEFER_SOFT (-1)
#define UNCONN_UDP_RL_DEFER_HARD (-2)

#ifdef ENABLE_OUTBOUND_UDP_UNCONN_BLOCK
static __always_inline int udp_hard_exceeded(u64 pps, u64 bps)
{
    return rl_exceeds(pps, bps, OUTBOUND_UDP_UNCONN_BLOCK_IP_PPS, OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS);
}
#endif

// Bounded pass for unconnected local ephemeral UDP sockets (BPF_TCP_CLOSE):
//   1. Read-only port-bucket saturation short-circuit (O(1) drop on spoofed-source floods before LRU
//      and the rule scan). An already saturated port also drops explicit source ALLOW traffic.
//   2. Dedicated per-IP LRU stats (isolated from inbound map_ip_stats) + per-flow stats:
//      on Tier-1/Tier-2 excess, defers to Stage 7 rule loop (without charging the port bucket) so
//      explicit src_ip/src_ip6 ALLOW whitelists are exempt, while non-whitelisted traffic fails closed;
//   3. Commit to shared per-port bucket only for packets passing per-flow/per-IP checks;
//   4. Never grants map_allow_ip.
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
    u64 now,
    u64 *out_ip_pps,
    u64 *out_ip_bps,
    u64 *out_flow_pps,
    u64 *out_flow_bps)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#elif !defined(ENABLE_FILTER_LOGGING) || !defined(ENABLE_OUTBOUND_BYPASS) || !defined(ENABLE_OUTBOUND_BYPASS_LOG)
    (void)dst_ip6;
#endif
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
    cl_stats_t *port_stats = outbound_udp_port_stats_get(ntohs(dst_port));
    if (unlikely(outbound_udp_port_is_saturated(port_stats, now)))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_UDP_UNCONN_PORT);
    }
#endif

    u64 unconn_ip_pps = 0;
    u64 unconn_ip_bps = 0;
    u64 unconn_flow_pps = 0;
    u64 unconn_flow_bps = 0;
    int unconn_over_rate = 0;

#ifdef ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
    if (iph)
    {
        update_outbound_udp_ip_stats(&unconn_ip_pps, &unconn_ip_bps, iph->saddr, pkt_len, now);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        update_outbound_udp_ip6_stats(&unconn_ip_pps, &unconn_ip_bps, src_ip6, pkt_len, now);
    }
#endif
    if (rl_exceeds(unconn_ip_pps, unconn_ip_bps, OUTBOUND_UDP_UNCONN_MAX_IP_PPS, OUTBOUND_UDP_UNCONN_MAX_IP_BPS))
    {
        unconn_over_rate = 1;
    }
#endif
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_BLOCK
    int unconn_hard_abuse = udp_hard_exceeded(unconn_ip_pps, unconn_ip_bps);
    if (unlikely(unconn_hard_abuse))
    {
        unconn_over_rate = 1;
    }
#endif

#if defined(ENABLE_RL_FLOW) && (OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS > 0 || OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS > 0)
    // Skip shared map_flow_stats updates once per-IP limits are already exceeded so a single-IP
    // random-src_port flood cannot pollute the shared flow LRU during Tier-1 drops.
    if (likely(!unconn_over_rate))
    {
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
        if (rl_exceeds(unconn_flow_pps, unconn_flow_bps, OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS, OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS))
        {
            unconn_over_rate = 1;
        }
    }
#endif

    if (unlikely(unconn_over_rate))
    {
        // Slow path: defer to Stage 7 rule loop so explicit src_ip/src_ip6 ALLOW rules are exempt.
        *out_ip_pps = unconn_ip_pps;
        *out_ip_bps = unconn_ip_bps;
        *out_flow_pps = unconn_flow_pps;
        *out_flow_bps = unconn_flow_bps;
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_BLOCK
        if (unlikely(unconn_hard_abuse))
        {
            return UNCONN_UDP_RL_DEFER_HARD;
        }
#endif
        return UNCONN_UDP_RL_DEFER_SOFT;
    }

#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
    if (unlikely(outbound_udp_port_commit(port_stats, pkt_len, now)))
    {
        return drop_with_reason(stats, XDP_REASON_DROP_UDP_UNCONN_PORT);
    }
#endif

#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    if (should_log_outbound_flow(OUTBOUND_MATCH_UDP_UNCONN, iph, iph6, src_ip6, dst_ip6,
                                 src_port, dst_port, protocol, now))
    {
        log_filter_msg(iph, iph6, src_port, dst_port, protocol, now,
                       unconn_ip_pps, unconn_ip_bps, unconn_flow_pps, unconn_flow_bps, pkt_len,
                       OUTBOUND_BYPASS_LOG_ID, FILTER_LOG_FLAG_OUTBOUND_UNCONN, 0);
    }
#else
    (void)protocol;
    (void)pkt_len;
#endif
    return pass_with_reason(stats, XDP_REASON_ALLOW_OUTBOUND_UNCONN);
}

#ifdef ENABLE_UDP_UNCONN_CONFIRM
// Call only after the explicit source exemption and policy check. The first
// excess in this window must survive even when it is too early to confirm.
static __noinline u64 claim_udp_ban(udp_unconn_stats_t *ip, u64 now)
{
    if (!ip) return 0;
    u64 end = *(volatile u64 *)&ip->rate.next_update;
    u64 left = end - now;
    if (left > NANO_TO_SEC) return 0; // busy, expired or not yet started
    u64 old = *(volatile u64 *)&ip->hard_history;
    if (old & UDP_CLAIMED) return 0;
    u64 age = (old >> 32) & UDP_AGE_MASK;
    u64 recorded = (u32)old ? old : old | (left + 1);
    int confirm = age && age + NANO_TO_SEC - left > OUTBOUND_UDP_UNCONN_CONFIRM_MS * 1000000ULL;
    if (!confirm && recorded == old) return 0;
    if (*(volatile u64 *)&ip->rate.next_update != end) return 0;
    u64 next = confirm ? (old & ~(UDP_EPOCH_STEP - 1)) | udp_claim_token(now) : recorded;
    if (__sync_val_compare_and_swap(&ip->hard_history, old, next) != old) return 0;
    return confirm ? recorded : 0;
}

// Helpers may have raced with LRU recycling or manual deletion. Reacquire
// by key and undo only this packet's own claim.
static __noinline void rollback_udp_ban(void *map, const void *key, u64 now, u64 recorded)
{
    udp_unconn_stats_t *ip = bpf_map_lookup_elem(map, key);
    u64 expected = (recorded & ~(UDP_EPOCH_STEP - 1)) | udp_claim_token(now);
    if (ip) __sync_val_compare_and_swap(&ip->hard_history, expected, recorded);
}
#endif

static __always_inline int finish_outbound_udp_unconn_defer(
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u16 src_port,
    u16 dst_port,
    u64 now,
    u64 log_pps,
    int unconn_rl_defer,
    const rule_ctx_t *rule)
{
#if !defined(ENABLE_OUTBOUND_UDP_UNCONN_BLOCK)
    (void)iph;
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
    (void)src_port;
    (void)dst_port;
    (void)now;
    (void)log_pps;
    (void)unconn_rl_defer;
#elif !defined(ENABLE_IPV6)
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif
    if (RULE_IS_EXPLICIT_SRC_ALLOW(rule))
    {
        return pass_with_reason(stats, XDP_REASON_ALLOW_OUTBOUND_UNCONN);
    }

#ifdef ENABLE_OUTBOUND_UDP_UNCONN_BLOCK
    if (unlikely(unconn_rl_defer == UNCONN_UDP_RL_DEFER_HARD))
    {
#ifdef ENABLE_UDP_UNCONN_CONFIRM
        udp_unconn_stats_t *ip = NULL;
        if (iph) ip = bpf_map_lookup_elem(&map_udp_unconn_ip_stats, &iph->saddr);
#ifdef ENABLE_IPV6
        else if (iph6) ip = bpf_map_lookup_elem(&map_udp_unconn_ip6_stats, src_ip6);
#endif
        // The LRU entry may have been evicted or manually cleared during the scan.
        if (!ip || !udp_hard_exceeded(ip->rate.pps, ip->rate.bps)) goto drop_only;
        u64 recorded = claim_udp_ban(ip, now);
        if (!recorded) goto drop_only;
#endif
        u8 flags = BAN_IGNORE_SHIELD | BAN_REVOKE_ON_FAILURE;
#ifdef ENABLE_UDP_UNCONN_CONFIRM
        flags |= BAN_CHECK_UDP_CLAIM;
#endif
        enum block_result result = block_src_with_log_ex(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_UDP,
                              ntohs(src_port), ntohs(dst_port), log_pps,
                              OUTBOUND_UDP_UNCONN_BLOCK_TIME, XDP_REASON_DROP_UDP_UNCONN_HARD, flags);
#ifdef ENABLE_UDP_UNCONN_CONFIRM
        // Retry contention/failed writes and release claims skipped for non-blockable/trusted sources.
        if (result == BLOCK_FAILED || result == BLOCK_NON_BLOCKABLE)
        {
            if (iph) rollback_udp_ban(&map_udp_unconn_ip_stats, &iph->saddr, now, recorded);
#ifdef ENABLE_IPV6
            else if (iph6) rollback_udp_ban(&map_udp_unconn_ip6_stats, src_ip6, now, recorded);
#endif
        }
#endif
        if (BLOCK_RESULT_IS_APPLIED(result))
        {
            return drop_with_reason(stats, XDP_REASON_DROP_UDP_UNCONN_HARD);
        }
        if (result == BLOCK_FAILED)
        {
            return drop_with_reason(stats, XDP_REASON_DROP_UDP_UNCONN_HARD_FAILED);
        }
    }
#endif
#ifdef ENABLE_UDP_UNCONN_CONFIRM
drop_only:
#endif
    return drop_with_reason(stats, XDP_REASON_DROP_UDP_UNCONN_SOFT);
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
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u16 src_port,
    u16 dst_port,
    u8 protocol,
    u64 now,
    int has_l4_ports,
    int allow_over_rate,
    const rule_ctx_t *rule)
{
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
        // Only late replies on outbound ports with an outbound IP shield may avoid a ban.
        if (has_l4_ports && IS_OUTBOUND_PORT(ntohs(dst_port)))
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
    else if (!rule->has_src_ip && !rule->has_rl && has_l4_ports && !IS_OUTBOUND_PORT(ntohs(dst_port)))
    {
        // Share scan history with closed ports. Only the two most recent
        // scored destination ports are remembered, regardless of protocol.
        // Outbound ports and rules with source or rate conditions skip this path.
        if (scan_drop(stats, iph, iph6, src_ip6, dst_ip6, now, protocol, src_port, dst_port))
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
