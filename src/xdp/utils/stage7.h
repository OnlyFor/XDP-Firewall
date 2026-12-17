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

#ifdef ENABLE_FILTERS
static __always_inline void revoke_allow_ip_shield(
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
#endif
    if (iph)
    {
        bpf_map_delete_elem(&map_allow_ip, &iph->saddr);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        bpf_map_delete_elem(&map_allow_ip6, src_ip6);
    }
#endif
}
#endif

#ifdef ENABLE_ALLOW_CACHE
static __always_inline void revoke_inbound_allow_shield(
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    u64 now)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
#endif
    if (iph)
    {
        shield_value_t *peer = bpf_map_lookup_elem(&map_allow_ip, &iph->saddr);
        if (!peer)
        {
            return;
        }
        if (*(const volatile u64 *)&peer->outbound_expires <= now)
        {
            bpf_map_delete_elem(&map_allow_ip, &iph->saddr);
        }
        else if (*(const volatile u64 *)&peer->inbound.expires)
        {
            *(volatile u64 *)&peer->inbound.expires = 0;
        }
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        shield_value_t *peer = bpf_map_lookup_elem(&map_allow_ip6, src_ip6);
        if (!peer)
        {
            return;
        }
        if (*(const volatile u64 *)&peer->outbound_expires <= now)
        {
            bpf_map_delete_elem(&map_allow_ip6, src_ip6);
        }
        else if (*(const volatile u64 *)&peer->inbound.expires)
        {
            *(volatile u64 *)&peer->inbound.expires = 0;
        }
    }
#endif
}
#endif

#if (defined(ENABLE_TCP_SYN_IP_RL) && (TCP_SYN_IP_COLD_MAX_PPS > 0) && (TCP_SYN_IP_COLD_MAX_PPS < TCP_SYN_IP_MAX_PPS)) || \
    defined(ENABLE_PORT_SCAN_STRIKES) || \
    (defined(ENABLE_FILTERS) && (defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD) || defined(ENABLE_ALLOW_CACHE)))
static __always_inline int has_allow_ip_shield(
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    u64 now)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
#endif
    if (iph)
    {
        shield_value_t *allow_exp = bpf_map_lookup_elem(&map_allow_ip, &iph->saddr);
        return (shield_valid(allow_exp, now));
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        shield_value_t *allow_exp6 = bpf_map_lookup_elem(&map_allow_ip6, src_ip6);
        return (shield_valid(allow_exp6, now));
    }
#endif
    return 0;
}
#endif

#ifdef ENABLE_PORT_SCAN_STRIKES
static __always_inline int port_scan_strike_update(void *map, const void *key, u16 dport_host, u64 now)
{
    u64 win_ns = (u64)PORT_SCAN_WINDOW_SEC * NANO_TO_SEC;
    port_scan_state_t *st = bpf_map_lookup_elem(map, key);
    if (st)
    {
        if (now > st->expire)
        {
            st->expire = now + win_ns;
            st->last_dport = dport_host;
            st->prev_dport = 0;
            st->strikes = 1;
            return 0;
        }
        if (st->last_dport == dport_host || (st->prev_dport != 0 && st->prev_dport == dport_host))
        {
            return 0;
        }
        st->prev_dport = st->last_dport;
        st->last_dport = dport_host;
        if (st->strikes < 255)
        {
            st->strikes++;
        }
        if (st->strikes >= PORT_SCAN_STRIKES)
        {
            bpf_map_delete_elem(map, key);
            return 1;
        }
        return 0;
    }

    port_scan_state_t init = {
        .expire = now + win_ns,
        .last_dport = dport_host,
        .prev_dport = 0,
        .strikes = 1,
    };
    bpf_map_update_elem(map, key, &init, BPF_ANY);
    return 0;
}

static __noinline int port_scan_strike4(u32 src_ip, u16 dport_host, u64 now)
{
    return port_scan_strike_update(&map_port_scan, &src_ip, dport_host, now);
}

#ifdef ENABLE_IPV6
static __noinline int port_scan_strike6(const u128 *src_ip6, u16 dport_host, u64 now)
{
    u128 key6 = 0;
    memcpy(&key6, src_ip6, sizeof(key6));
    return port_scan_strike_update(&map_port_scan6, &key6, dport_host, now);
}
#endif
#endif

#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_ICMP_IP_RL)
static __always_inline int check_per_ip_syn_icmp_rl(
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u64 now,
    u8 protocol,
    int is_pure_syn,
    u16 syn_sport,
    u16 syn_dport,
    int is_non_ndp_icmp)
{
#ifndef ENABLE_IPV6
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
#ifndef ENABLE_TCP_SYN_IP_RL
    (void)is_pure_syn;
#else
    if (unlikely(is_pure_syn))
    {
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
#if (TCP_SYN_IP_COLD_MAX_PPS > 0) && (TCP_SYN_IP_COLD_MAX_PPS < TCP_SYN_IP_MAX_PPS)
        if (unlikely(syn_pps > TCP_SYN_IP_COLD_MAX_PPS))
        {
            int over_max = (syn_pps > TCP_SYN_IP_MAX_PPS);
            if (over_max || !has_allow_ip_shield(iph, iph6, src_ip6, now))
            {
#if TCP_SYN_IP_BLOCK_TIME > 0
                // Cold-IP range (COLD_MAX_PPS..MAX_PPS] is drop-only so legitimate cold-start
                // bursts smooth out via TCP SYN retransmit without false bans; ban only > MAX_PPS.
                if (over_max)
                {
#if TCP_SYN_IP_SHIELD_REVOKE_PPS > 0
                    // Two-tier shield handling: normal NAT bursts (MAX_PPS..SHIELD_REVOKE_PPS) keep
                    // map_allow_ip intact, while blatant floods (> SHIELD_REVOKE_PPS) revoke the shield
                    // so Stage 2 silences the source before it can starve TCP_SYN_GLOBAL_MAX_PPS.
                    int force = unlikely(syn_pps > TCP_SYN_IP_SHIELD_REVOKE_PPS);
#else
                    int force = 0;
#endif
                    block_src_with_log_ex(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, syn_sport, syn_dport,
                                          syn_pps, TCP_SYN_IP_BLOCK_TIME, XDP_REASON_DROP_TCP_SYN_IP_RL, force);
                }
#endif
                inc_pkt_stats(stats, XDP_REASON_DROP_TCP_SYN_IP_RL);
                return XDP_DROP;
            }
        }
#else
        if (unlikely(syn_pps > TCP_SYN_IP_MAX_PPS))
        {
#if TCP_SYN_IP_BLOCK_TIME > 0
#if TCP_SYN_IP_SHIELD_REVOKE_PPS > 0
            // Two-tier shield handling: normal NAT bursts (MAX_PPS..SHIELD_REVOKE_PPS) keep
            // map_allow_ip intact, while blatant floods (> SHIELD_REVOKE_PPS) revoke the shield
            // so Stage 2 silences the source before it can starve TCP_SYN_GLOBAL_MAX_PPS.
            if (unlikely(syn_pps > TCP_SYN_IP_SHIELD_REVOKE_PPS))
            {
                revoke_allow_ip_shield(iph, iph6, src_ip6);
            }
#endif
            block_src_with_log(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_TCP, syn_sport, syn_dport,
                               syn_pps, TCP_SYN_IP_BLOCK_TIME, XDP_REASON_DROP_TCP_SYN_IP_RL);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_SYN_IP_RL);
            return XDP_DROP;
        }
#endif
    }
#endif
#if !defined(ENABLE_ICMP_IP_RL) || (ICMP_IP_BLOCK_TIME == 0)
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
            block_src_with_log(iph, iph6, src_ip6, dst_ip6, now, protocol, 0, 0,
                               icmp_pps, ICMP_IP_BLOCK_TIME, XDP_REASON_DROP_ICMP_IP_RL);
#endif
            inc_pkt_stats(stats, XDP_REASON_DROP_ICMP_IP_RL);
            return XDP_DROP;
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

// Unified allow-path guards shared by both Stage 7 ALLOW rules and default PASS:
//   1. Per-IP pure-SYN and ICMP rate limits (exempt when exempt_per_ip_rl != 0, i.e. explicit src_ip whitelist);
//   2. Retire stale TCP tuples on SYN, apply orphan checks and gate new trust on ESTABLISHED;
//   3. Closed-port strike counter (ENABLE_PORT_SCAN_STRIKES): for non-whitelisted TCP/UDP packets targeting a local port
//      with no bound kernel socket, suppresses allow_cache/map_allow_ip minting (ALLOW_GUARD_NO_LISTENER) and escalates
//      unshielded multi-port scanners to a map_block ban. (Assumes host-local services without PREROUTING DNAT.)
static __always_inline int check_allow_guards(
    struct xdp_md *ctx,
    stats_t *stats,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u32 l4_offset,
    u64 now,
    u8 protocol,
    const struct tcphdr *tcph,
    int has_l4_ports,
    u16 src_port,
    u16 dst_port,
    int is_pure_syn,
    u16 syn_sport,
    u16 syn_dport,
    int is_non_ndp_icmp,
    int exempt_per_ip_rl,
    int allow_over_rate,
    int *guard_mode)
{
#ifndef ENABLE_TCP_INBOUND_SOCK_CHECK
    (void)tcph;
#endif
#if !defined(ENABLE_PORT_SCAN_STRIKES) || !defined(ENABLE_ALLOW_CACHE)
    (void)allow_over_rate;
#endif
#if !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_ICMP_IP_RL) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)src_ip6;
    (void)dst_ip6;
#endif
#if !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_ICMP_IP_RL) && !defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)protocol;
#endif
#if !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_ICMP_IP_RL)
    (void)syn_sport;
    (void)syn_dport;
    (void)is_non_ndp_icmp;
#endif
#if !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_ICMP_IP_RL) && !(defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0)) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)now;
#endif
#if !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_ICMP_IP_RL) && !defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)stats;
    (void)iph;
    (void)iph6;
#endif
#if !defined(ENABLE_TCP_SYN_IP_RL) && !defined(ENABLE_ICMP_IP_RL) && !defined(ENABLE_OUTBOUND_BYPASS) && !defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)exempt_per_ip_rl;
#endif
#if !defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)ctx;
    (void)l4_offset;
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
#if !defined(ENABLE_TCP_SYN_IP_RL) && (!defined(ENABLE_TCP_INBOUND_SOCK_CHECK) || defined(ENABLE_PORT_SCAN_STRIKES))
    (void)is_pure_syn;
#endif

#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_ICMP_IP_RL)
    if (!exempt_per_ip_rl)
    {
        int rl_res = check_per_ip_syn_icmp_rl(stats, iph, iph6, src_ip6, dst_ip6, now, protocol,
                                              is_pure_syn, syn_sport, syn_dport, is_non_ndp_icmp);
        if (unlikely(rl_res >= 0))
        {
            return rl_res;
        }
    }
#endif

#if defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_TCP_INBOUND_SOCK_CHECK)
    // A SYN never consumes a cache hit. Once it passes the rules and SYN
    // limits, retire any previous connection on this tuple before its ACK.
    // The IP shield may belong to other inbound flows or an outbound peer.
    if (unlikely(is_pure_syn))
    {
        u64 ports_proto = ((u64)IPPROTO_TCP << 32) | ((u64)dst_port << 16) | src_port;
        if (iph)
        {
            allow_cache_check4(iph->saddr, iph->daddr, ports_proto, now, ALLOW_CACHE_NEW_SYN);
        }
#ifdef ENABLE_IPV6
        else if (iph6)
        {
            allow_cache_check6(src_ip6, dst_ip6, ports_proto, now, ALLOW_CACHE_NEW_SYN);
        }
#endif
    }
#endif

#if defined(ENABLE_OUTBOUND_BYPASS) || defined(ENABLE_TCP_INBOUND_SOCK_CHECK) || defined(ENABLE_PORT_SCAN_STRIKES)
    if (!exempt_per_ip_rl && has_l4_ports)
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
#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
            if (tcph)
            {
                inbound_state = INBOUND_TCP_NO_LISTENER;
            }
#endif
        }
#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) || defined(ENABLE_PORT_SCAN_STRIKES)
        else if (protocol == IPPROTO_TCP)
        {
#ifndef ENABLE_PORT_SCAN_STRIKES
            if (is_pure_syn)
            {
                return XDP_CONTINUE;
            }
#endif
            inbound_state = lookup_inbound_tcp(ctx, iph, iph6, l4_offset);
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
        if (!ephemeral && unlikely(inbound_state == INBOUND_TCP_NO_LISTENER ||
                                   (protocol == IPPROTO_UDP && !has_inbound_udp_sock(ctx, iph, iph6, l4_offset))))
        {
            if (guard_mode)
            {
                *guard_mode = ALLOW_GUARD_NO_LISTENER;
            }
            int scan_shielded = 0;
#ifdef ENABLE_ALLOW_CACHE
            if (!allow_over_rate)
#endif
            {
                scan_shielded = has_allow_ip_shield(iph, iph6, src_ip6, now);
            }
            if (!scan_shielded)
            {
                int scan_banned = 0;
                u16 dport_host = ntohs(dst_port);

                if (iph && !is_non_blockable_src4(iph->saddr))
                {
                    scan_banned = port_scan_strike4(iph->saddr, dport_host, now);
                }
#ifdef ENABLE_IPV6
                else if (iph6 && !is_non_blockable_src6(src_ip6))
                {
                    scan_banned = port_scan_strike6(src_ip6, dport_host, now);
                }
#endif
                if (unlikely(scan_banned))
                {
                    block_src_with_log(iph, iph6, src_ip6, dst_ip6, now, protocol,
                                       ntohs(src_port), dport_host, PORT_SCAN_STRIKES,
                                       PORT_SCAN_BLOCK_TIME, XDP_REASON_DROP_PORT_SCAN);
                    inc_pkt_stats(stats, XDP_REASON_DROP_PORT_SCAN);
                    return XDP_DROP;
                }
            }
        }
#endif
#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
        // A scan ban takes precedence. Otherwise LISTEN and closed ports share one ACK budget.
        if (inbound_state == INBOUND_TCP_NO_LISTENER && tcph)
        {
            inbound_state = classify_orphan_tcp(tcph);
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
            inc_pkt_stats(stats, XDP_REASON_DROP_TCP_NO_SOCK);
            return XDP_DROP;
        }
#endif
    }
#endif

    return XDP_CONTINUE;
}

#if defined(ENABLE_FILTERS) && defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
#define UNCONN_UDP_RL_DEFER_SOFT (-1)
#define UNCONN_UDP_RL_DEFER_HARD (-2)

// Bounded pass for unconnected local ephemeral UDP sockets (BPF_TCP_CLOSE):
//   1. Read-only port-bucket saturation short-circuit (O(1) drop on spoofed-source floods before LRU
//      and Stage 7 rule scan; intentionally precedes src_ip ALLOW exemptions since MAX_IP < PORT_MAX
//      ensures single-IP traffic defers via step 2 before saturating the port bucket);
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
        inc_pkt_stats(stats, XDP_REASON_DROP_UDP_UNCONN_PORT);
        return XDP_DROP;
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
    int unconn_hard_abuse = rl_exceeds(unconn_ip_pps, unconn_ip_bps, OUTBOUND_UDP_UNCONN_BLOCK_IP_PPS, OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS);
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
        inc_pkt_stats(stats, XDP_REASON_DROP_UDP_UNCONN_PORT);
        return XDP_DROP;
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
    inc_pkt_stats(stats, XDP_REASON_ALLOW_OUTBOUND_UNCONN);
    return XDP_PASS;
}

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
    if (rule->matched && rule->action != 0 && rule->has_src_ip)
    {
        inc_pkt_stats(stats, XDP_REASON_ALLOW_OUTBOUND_UNCONN);
        return XDP_PASS;
    }

    // Two-tier fail-closed policy: Tier-1 soft limit excess is drop-only (lets QUIC/BBR back off
    // without false-banning CDN IPs); only Tier-2 hard abuse revokes map_allow_ip and bans.
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_BLOCK
    if (unlikely(unconn_rl_defer == UNCONN_UDP_RL_DEFER_HARD))
    {
        block_src_with_log_ex(iph, iph6, src_ip6, dst_ip6, now, IPPROTO_UDP,
                              ntohs(src_port), ntohs(dst_port), log_pps,
                              OUTBOUND_UDP_UNCONN_BLOCK_TIME, XDP_REASON_DROP_UDP_UNCONN_HARD, 1);
        inc_pkt_stats(stats, XDP_REASON_DROP_UDP_UNCONN_HARD);
        return XDP_DROP;
    }
#endif
    inc_pkt_stats(stats, XDP_REASON_DROP_UDP_UNCONN_SOFT);
    return XDP_DROP;
}
#endif

#ifdef ENABLE_FILTERS
static __always_inline int handle_filter_drop(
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
    u64 ip_pps,
    u64 ip_bps,
    u64 flow_pps,
    u64 flow_bps,
    int has_l4_ports,
    int allow_over_rate,
    const rule_ctx_t *rule)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#elif !defined(ENABLE_PORT_SCAN_STRIKES) && (!defined(ENABLE_FILTER_LOGGING) || !defined(ENABLE_OUTBOUND_BYPASS) || !defined(ENABLE_OUTBOUND_BYPASS_LOG))
    (void)dst_ip6;
#endif
#ifndef ENABLE_ALLOW_CACHE
    (void)allow_over_rate;
#endif
#if !defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD) && !defined(ENABLE_ALLOW_CACHE) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)has_l4_ports;
#endif
#if !defined(ENABLE_FILTER_LOGGING) && !defined(ENABLE_PORT_SCAN_STRIKES)
    (void)src_port;
    (void)dst_port;
    (void)protocol;
#endif
#ifndef ENABLE_FILTER_LOGGING
    (void)pkt_len;
    (void)ip_pps;
    (void)ip_bps;
    (void)flow_pps;
    (void)flow_bps;
#endif
    int shielded = 0;
    int block_skipped = 0;

    // Before dropping, update the block map.
    if (rule->block_time > 0)
    {
#if defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD) || defined(ENABLE_ALLOW_CACHE)
        // Only late replies on outbound ports may use the IP shield to avoid a ban.
        if (has_l4_ports && IS_OUTBOUND_PORT(ntohs(dst_port)))
        {
#ifdef ENABLE_ALLOW_CACHE
            if (!allow_over_rate)
#endif
            {
                shielded = has_allow_ip_shield(iph, iph6, src_ip6, now);
            }
        }
#endif
        if (!shielded)
        {
            u64 new_time = now + (rule->block_time * NANO_TO_SEC);
            int blocked = 0;

            if (iph)
            {
                if (!is_non_blockable_src4(iph->saddr))
                {
                    blocked = bpf_map_update_elem(&map_block, &iph->saddr, &new_time, BPF_ANY) == 0;
                }
                else
                {
                    block_skipped = 1;
                }
            }
#ifdef ENABLE_IPV6
            else if (iph6)
            {
                if (!is_non_blockable_src6(src_ip6))
                {
                    blocked = bpf_map_update_elem(&map_block6, src_ip6, &new_time, BPF_ANY) == 0;
                }
                else
                {
                    block_skipped = 1;
                }
            }
#endif
            // Over-rate traffic has already revoked its shield before dispatch.
            if (blocked)
            {
                revoke_allow_ip_shield(iph, iph6, src_ip6);
            }
        }
    }
#ifdef ENABLE_PORT_SCAN_STRIKES
    else if (!rule->has_src_ip && !rule->has_rl && has_l4_ports && !IS_OUTBOUND_PORT(ntohs(dst_port)))
    {
        // Generic soft-drop rule (block_time == 0, no explicit src_ip or rate-limit condition) on
        // non-ephemeral ports: single/two-port retries stay drop-only (ephemeral OUTBOUND_PORT_MIN..MAX
        // is exempt so unconnected outbound UDP late replies protected by block_time = 0 rules are never
        // falsely banned), while an unshielded (or over-rate) source probing >= PORT_SCAN_STRIKES
        // distinct destination ports within PORT_SCAN_WINDOW_SEC is escalated to a map_block ban.
        int scan_shielded = 0;
#ifdef ENABLE_ALLOW_CACHE
        if (!allow_over_rate)
#endif
        {
            scan_shielded = has_allow_ip_shield(iph, iph6, src_ip6, now);
        }
        if (!scan_shielded)
        {
            int scan_banned = 0;
            u16 dport_host = ntohs(dst_port);

            if (iph && !is_non_blockable_src4(iph->saddr))
            {
                scan_banned = port_scan_strike4(iph->saddr, dport_host, now);
            }
#ifdef ENABLE_IPV6
            else if (iph6 && !is_non_blockable_src6(src_ip6))
            {
                scan_banned = port_scan_strike6(src_ip6, dport_host, now);
            }
#endif
            if (unlikely(scan_banned))
            {
                block_src_with_log(iph, iph6, src_ip6, dst_ip6, now, protocol,
                                   ntohs(src_port), dport_host, PORT_SCAN_STRIKES,
                                   PORT_SCAN_BLOCK_TIME, XDP_REASON_DROP_PORT_SCAN);
                inc_pkt_stats(stats, XDP_REASON_DROP_PORT_SCAN);
                return XDP_DROP;
            }
        }
    }
#endif

#ifdef ENABLE_FILTER_LOGGING
    if (rule->log > 0)
    {
        int should_log = 1;
        if (shielded || block_skipped)
        {
            // Throttle non-banned drop logs (shielded peers & non-blockable internal/local sources)
            // per (src_ip, dst_ip, 0, 0, protocol) via map_outbound_log so repeated packets cannot
            // flood the ringbuf.
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
            should_log = outbound_log_cache_check(iph, iph6, src_ip6, dst_ip6,
                                                  0, 0, protocol, now);
#else
            should_log = 0;
#endif
        }
        if (should_log)
        {
            u8 log_flags = shielded ? FILTER_LOG_FLAG_BLOCK_SHIELDED
                         : (block_skipped ? FILTER_LOG_FLAG_BLOCK_SKIPPED : 0);
            log_filter_msg(iph, iph6, src_port, dst_port, protocol, now,
                           ip_pps, ip_bps, flow_pps, flow_bps, pkt_len,
                           (int)rule->matched_id, log_flags | FILTER_LOG_FLAG_RULE_SNAPSHOT, rule->block_time);
        }
    }
#else
    (void)block_skipped;
#endif

    inc_pkt_stats(stats, shielded ? XDP_REASON_DROP_FILTER_SHIELDED : XDP_REASON_DROP_FILTER);
    return XDP_DROP;
}
#endif
