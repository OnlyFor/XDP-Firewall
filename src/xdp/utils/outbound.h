#pragma once

#ifdef ENABLE_OUTBOUND_BYPASS
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#define OUTBOUND_MATCH_NONE       0
#define OUTBOUND_MATCH_TCP        1
#define OUTBOUND_MATCH_TCP_NEW    2
#define OUTBOUND_MATCH_UDP        3
#define OUTBOUND_MATCH_UDP_UNCONN 4
#define OUTBOUND_MATCH_TCP_SYN_ACK_ESTABLISHED 5

#define OUTBOUND_LOOKUP_UDP         0
#define OUTBOUND_LOOKUP_TCP         1
#define OUTBOUND_LOOKUP_TCP_SYN_ACK 2

static __always_inline int classify_outbound_tcp_state(u32 state, int is_syn_ack)
{
    if (state == BPF_TCP_SYN_SENT)
    {
        return is_syn_ack ? OUTBOUND_MATCH_TCP_NEW : OUTBOUND_MATCH_TCP;
    }

    if (is_syn_ack && state == BPF_TCP_ESTABLISHED)
        return OUTBOUND_MATCH_TCP_SYN_ACK_ESTABLISHED;

    // Active & closing TCP socket states for outbound connections
    // (includes TIME_WAIT for late FIN/ACK retransmissions; excludes LISTEN / SYN_RECV / NEW_SYN_RECV / CLOSE).
    if (state == BPF_TCP_ESTABLISHED ||
        state == BPF_TCP_FIN_WAIT1   ||
        state == BPF_TCP_FIN_WAIT2   ||
        state == BPF_TCP_CLOSE_WAIT  ||
        state == BPF_TCP_CLOSING     ||
        state == BPF_TCP_LAST_ACK    ||
        state == BPF_TCP_TIME_WAIT)
    {
        return OUTBOUND_MATCH_TCP;
    }

    return OUTBOUND_MATCH_NONE;
}

static __noinline int lookup_outbound_sk4(
    struct xdp_md *ctx,
    u32 saddr,
    u32 daddr,
    u32 ports,
    u32 mode)
{
    struct bpf_sock_tuple tuple = {0};
    tuple.ipv4.saddr = saddr;
    tuple.ipv4.daddr = daddr;
    tuple.ipv4.sport = (u16)(ports & 0xFFFF);
    tuple.ipv4.dport = (u16)(ports >> 16);

    struct bpf_sock *sk = (mode == OUTBOUND_LOOKUP_UDP)
        ? bpf_sk_lookup_udp(ctx, &tuple, sizeof(tuple.ipv4), (u64)BPF_F_CURRENT_NETNS, 0)
        : bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv4), (u64)BPF_F_CURRENT_NETNS, 0);

    if (!sk)
    {
        return OUTBOUND_MATCH_NONE;
    }

    u32 state = sk->state;
    bpf_sk_release(sk);

    if (mode == OUTBOUND_LOOKUP_UDP)
    {
        // Connected UDP matches exact 4-tuple (full bypass + IP shield).
        if (state == BPF_TCP_ESTABLISHED)
        {
            return OUTBOUND_MATCH_UDP;
        }
#ifdef ENABLE_OUTBOUND_UDP_UNCONN
        // Unconnected local ephemeral UDP socket (BPF_TCP_CLOSE): allow only under the
        // dedicated OUTBOUND_UDP_UNCONN_* rate guards and without granting an IP shield.
        if (state == BPF_TCP_CLOSE)
        {
            return OUTBOUND_MATCH_UDP_UNCONN;
        }
#endif
        return OUTBOUND_MATCH_NONE;
    }

    return classify_outbound_tcp_state(state, mode == OUTBOUND_LOOKUP_TCP_SYN_ACK);
}

#ifdef ENABLE_IPV6
static __noinline int lookup_outbound_sk6(
    struct xdp_md *ctx,
    const u128 *saddr,
    const u128 *daddr,
    u32 ports,
    u32 mode)
{
    struct bpf_sock_tuple tuple = {0};
    memcpy(tuple.ipv6.saddr, saddr, sizeof(tuple.ipv6.saddr));
    memcpy(tuple.ipv6.daddr, daddr, sizeof(tuple.ipv6.daddr));
    tuple.ipv6.sport = (u16)(ports & 0xFFFF);
    tuple.ipv6.dport = (u16)(ports >> 16);

    struct bpf_sock *sk = (mode == OUTBOUND_LOOKUP_UDP)
        ? bpf_sk_lookup_udp(ctx, &tuple, sizeof(tuple.ipv6), (u64)BPF_F_CURRENT_NETNS, 0)
        : bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv6), (u64)BPF_F_CURRENT_NETNS, 0);

    if (!sk)
    {
        return OUTBOUND_MATCH_NONE;
    }

    u32 state = sk->state;
    bpf_sk_release(sk);

    if (mode == OUTBOUND_LOOKUP_UDP)
    {
        // Connected UDP matches exact 4-tuple (full bypass + IP shield).
        if (state == BPF_TCP_ESTABLISHED)
        {
            return OUTBOUND_MATCH_UDP;
        }
#ifdef ENABLE_OUTBOUND_UDP_UNCONN
        // Unconnected local ephemeral UDP socket (BPF_TCP_CLOSE): allow only under the
        // dedicated OUTBOUND_UDP_UNCONN_* rate guards and without granting an IP shield.
        if (state == BPF_TCP_CLOSE)
        {
            return OUTBOUND_MATCH_UDP_UNCONN;
        }
#endif
        return OUTBOUND_MATCH_NONE;
    }

    return classify_outbound_tcp_state(state, mode == OUTBOUND_LOOKUP_TCP_SYN_ACK);
}
#endif

/**
 * Checks whether an incoming TCP or connected UDP packet belongs to a locally
 * initiated outbound socket in the current network namespace.
 *
 * Uses bpf_skc_lookup_tcp() for TCP so late retransmitted FIN/ACK packets during
 * TIME_WAIT are also matched cleanly instead of falling through to drop/block rules.
 * Uses bpf_sk_lookup_udp() for connected UDP sockets (there is no skc variant for UDP).
 *
 * Only inspects packets targeting the configured ephemeral port range so normal
 * inbound service traffic (e.g. 22/80/443) incurs zero socket-lookup overhead.
 * The actual socket lookups run in __noinline subprograms to keep xdp_prog_main's
 * stack frame well below the 512-byte combined BPF verifier limit.
 *
 * @return OUTBOUND_MATCH_TCP_NEW for TCP SYN_SENT SYN+ACK reply,
 *         OUTBOUND_MATCH_TCP_SYN_ACK_ESTABLISHED for a potential retransmission, OUTBOUND_MATCH_TCP for other
 *         active/closing TCP outbound states, OUTBOUND_MATCH_UDP for connected UDP, or
 *         OUTBOUND_MATCH_NONE otherwise.
 */
static __always_inline int is_local_outbound_flow(
    struct xdp_md *ctx,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    struct tcphdr *tcph,
    struct udphdr *udph)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif

    u16 sport = 0;
    u16 dport = 0;
    u32 mode = 0;

    if (tcph)
    {
        sport = tcph->source;
        dport = tcph->dest;
        mode = (tcph->syn && tcph->ack) ? OUTBOUND_LOOKUP_TCP_SYN_ACK : OUTBOUND_LOOKUP_TCP;
    }
    else if (udph)
    {
        sport = udph->source;
        dport = udph->dest;
        mode = OUTBOUND_LOOKUP_UDP;
    }
    else
    {
        return OUTBOUND_MATCH_NONE;
    }

    // Fast path: reject non-ephemeral destination ports inline with zero subprog call overhead.
    u16 dport_host = ntohs(dport);
    if (!IS_OUTBOUND_PORT(dport_host))
    {
        return OUTBOUND_MATCH_NONE;
    }

    u32 ports = ((u32)dport << 16) | (u32)sport;

    if (iph)
    {
        return lookup_outbound_sk4(ctx, iph->saddr, iph->daddr, ports, mode);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        return lookup_outbound_sk6(ctx, src_ip6, dst_ip6, ports, mode);
    }
#endif

    return OUTBOUND_MATCH_NONE;
}

#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
static __always_inline void touch_outbound_shield(void *map, void *blocks, const void *ip, u64 now)
{
    u64 ttl_ns = (u64)OUTBOUND_BYPASS_ALLOW_IP_TIME * NANO_TO_SEC;
    int updated = 0;
    shield_value_t *peer = bpf_map_lookup_elem(map, ip);
    if (!peer)
    {
        shield_value_t init = {.outbound_expires = now + ttl_ns};
        if (!bpf_map_update_elem(map, ip, &init, BPF_NOEXIST))
            updated = 1;
        else
            peer = bpf_map_lookup_elem(map, ip);
    }
    if (!updated && peer && *(const volatile u64 *)&peer->outbound_expires < now + (ttl_ns >> 1))
    {
        *(volatile u64 *)&peer->outbound_expires = now + ttl_ns;
        updated = 1;
    }
    // Stage 2 can precede a concurrent block; drop any shield resurrected after ban publish.
    if (updated && block_active(bpf_map_lookup_elem(blocks, ip), now))
        bpf_map_delete_elem(map, ip);
}

static __noinline void outbound_allow_ip_touch4(u32 src_ip, u64 now)
{
    touch_outbound_shield(&map_allow_ip, &map_block, &src_ip, now);
}

#ifdef ENABLE_IPV6
static __noinline void outbound_allow_ip_touch6(const u128 *src_ip6, u64 now)
{
    u128 key6;
    memcpy(&key6, src_ip6, sizeof(key6));
    touch_outbound_shield(&map_allow_ip6, &map_block6, &key6, now);
}
#endif

static __always_inline void outbound_allow_ip_touch(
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
        outbound_allow_ip_touch4(iph->saddr, now);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        outbound_allow_ip_touch6(src_ip6, now);
    }
#endif
}
#endif

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
static __always_inline int outbound_log_check_exp(u64 *exp, u64 now, u64 ttl_ns, int slide)
{
    u64 new_exp = now + ttl_ns;

    if (*exp <= now)
    {
        *exp = new_exp;
        return 1;
    }

    // Slide the expiry window at most once per half-TTL to keep active flows read-only.
    if (slide && *exp < now + (ttl_ns >> 1))
    {
        *exp = new_exp;
    }

    return 0;
}

static __noinline int outbound_log_cache_check4(
    u32 src_ip,
    u32 dst_ip,
    u64 ports_proto,
    u64 now)
{
    u8 protocol = (u8)(ports_proto >> 32);
    int slide = (protocol == IPPROTO_UDP && (u32)(ports_proto & 0xFFFFFFFFULL) != 0);
    u64 ttl_ns = slide ? ((u64)OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME * NANO_TO_SEC) : NANO_TO_SEC;
    u64 new_exp = now + ttl_ns;

    allow_key4_t key = {0};
    key.src_ip   = src_ip;
    key.dst_ip   = dst_ip;
    key.src_port = (u16)(ports_proto & 0xFFFF);
    key.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    key.protocol = protocol;

    u64 *exp = bpf_map_lookup_elem(&map_outbound_log, &key);
    if (!exp)
    {
        return bpf_map_update_elem(&map_outbound_log, &key, &new_exp, BPF_NOEXIST) == 0;
    }
    return outbound_log_check_exp(exp, now, ttl_ns, slide);
}

#ifdef ENABLE_IPV6
static __noinline int outbound_log_cache_check6(
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u64 ports_proto,
    u64 now)
{
    u8 protocol = (u8)(ports_proto >> 32);
    int slide = (protocol == IPPROTO_UDP && (u32)(ports_proto & 0xFFFFFFFFULL) != 0);
    u64 ttl_ns = slide ? ((u64)OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME * NANO_TO_SEC) : NANO_TO_SEC;
    u64 new_exp = now + ttl_ns;

    allow_key6_t key6 = {0};
    memcpy(&key6.src_ip6, src_ip6, sizeof(key6.src_ip6));
    memcpy(&key6.dst_ip6, dst_ip6, sizeof(key6.dst_ip6));
    key6.src_port = (u16)(ports_proto & 0xFFFF);
    key6.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    key6.protocol = protocol;

    u64 *exp6 = bpf_map_lookup_elem(&map_outbound_log6, &key6);
    if (!exp6)
    {
        return bpf_map_update_elem(&map_outbound_log6, &key6, &new_exp, BPF_NOEXIST) == 0;
    }
    return outbound_log_check_exp(exp6, now, ttl_ns, slide);
}
#endif

static __always_inline int outbound_log_cache_check(
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u16 src_port,
    u16 dst_port,
    u8 protocol,
    u64 now)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif
    u64 ports_proto = ((u64)protocol << 32) | ((u64)dst_port << 16) | (u64)src_port;

    if (iph)
    {
        return outbound_log_cache_check4(iph->saddr, iph->daddr, ports_proto, now);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        return outbound_log_cache_check6(src_ip6, dst_ip6, ports_proto, now);
    }
#endif

    return 0;
}

/**
 * Decides whether a matched outbound bypass packet should emit a log event.
 *
 * - TCP SYN_SENT SYN+ACK: logs once per handshake (throttled via a 1s cache window).
 * - Connected UDP: logs once per 5-tuple and silently slides the idle deadline while traffic
 *   continues, logging again only after idle expiration or LRU eviction.
 * - Unconnected UDP: deduplicates by local endpoint (0, dst_ip, 0, dst_port, UDP) so neither
 *   a single-IP src_port sweep nor a spoofed-source flood can thrash map_outbound_log or
 *   flood the ringbuf; the emitted event still reports the real src_ip:src_port.
 */
static __always_inline int should_log_outbound_flow(
    int outbound_match,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u16 src_port,
    u16 dst_port,
    u8 protocol,
    u64 now)
{
    if (outbound_match == OUTBOUND_MATCH_TCP_NEW ||
        outbound_match == OUTBOUND_MATCH_UDP)
    {
        return outbound_log_cache_check(iph, iph6, src_ip6, dst_ip6, src_port, dst_port,
                                        protocol, now);
    }

    if (outbound_match == OUTBOUND_MATCH_UDP_UNCONN)
    {
        u64 ports_proto = ((u64)protocol << 32) | ((u64)dst_port << 16);

        if (iph)
        {
            return outbound_log_cache_check4(0, iph->daddr, ports_proto, now);
        }
#ifdef ENABLE_IPV6
        else if (iph6)
        {
            u128 zero_ip6 = 0;
            return outbound_log_cache_check6(&zero_ip6, dst_ip6, ports_proto, now);
        }
#endif
    }

    return 0;
}
#endif
#endif
