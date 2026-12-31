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
#define OUTBOUND_MATCH_UDP_UNCONN_MISS 6
#define OUTBOUND_MATCH_NO_SOCK 7

#define OUTBOUND_LOOKUP_UDP         0
#define OUTBOUND_LOOKUP_TCP         1
#define OUTBOUND_LOOKUP_TCP_SYN_ACK 2
#define OUTBOUND_LOOKUP_TCP_RST     3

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

#ifdef ENABLE_OUTBOUND_UDP_UNCONN
static __always_inline int udp_egress_active(void)
{
    u32 zero = 0;
    u32 *active = bpf_map_lookup_elem(&map_udp_egress_active, &zero);
    return active && *active != 0;
}

static __always_inline int outbound_udp_peer_valid(const outbound_udp_key_t *key, u64 now)
{
    if (!udp_egress_active()) return 0;
    outbound_udp_val_t *val = bpf_map_lookup_elem(&map_outbound_udp_peer, key);
    if (!val) return 0;
    return now <= *(const volatile u64 *)&val->expiry;
}

#ifdef ENABLE_UDP_SOCKET_ID
#ifndef UDP_SOCKET_COOKIE
#include <bpf/bpf_core_read.h>
struct sock_reuseport___xdpfw
{
    u16 num_socks;
} __attribute__((preserve_access_index));

struct sock___xdpfw
{
    struct
    {
        struct { long long counter; } skc_cookie;
    } __sk_common;
    struct sock_reuseport___xdpfw *sk_reuseport_cb;
} __attribute__((preserve_access_index));

extern void *bpf_rdonly_cast(const void *, u32) __ksym;

static __always_inline u64 udp_socket_cookie(struct bpf_sock *sk)
{
    struct sock___xdpfw *s = bpf_rdonly_cast(sk, __builtin_btf_type_id(*(struct sock___xdpfw *)0, 1));
    // SO_REUSEADDR alone does not select a group. A shared reuseport
    // group may choose a different recipient when the skb becomes available.
    struct sock_reuseport___xdpfw *group = s->sk_reuseport_cb;
    if (group && group->num_socks != 1) return 0;
    return s->__sk_common.skc_cookie.counter;
}
#define UDP_SOCKET_COOKIE(sk) udp_socket_cookie(sk)
#endif

static __always_inline int udp_socket_peer(const struct bpf_sock_tuple *tuple, u32 len, u64 cookie)
{
    if (!cookie) return 0;
    outbound_udp_key_t key = {.cookie = cookie};
#ifdef ENABLE_IPV6
    if (len == sizeof(tuple->ipv6))
    {
        __builtin_memcpy(key.local, tuple->ipv6.daddr, 16);
        __builtin_memcpy(key.remote, tuple->ipv6.saddr, 16);
        key.local_port = tuple->ipv6.dport;
        key.remote_port = tuple->ipv6.sport;
        key.family = 6;
    }
    else
#endif
    {
        (void)len;
        key.local[0] = tuple->ipv4.daddr;
        key.remote[0] = tuple->ipv4.saddr;
        key.local_port = tuple->ipv4.dport;
        key.remote_port = tuple->ipv4.sport;
        key.family = 4;
    }
    return outbound_udp_peer_valid(&key, bpf_ktime_get_coarse_ns());
}
#else
static __noinline int lookup_outbound_udp_peer4(u32 saddr, u32 daddr, u32 ports, u64 now)
{
    outbound_udp_key_t key = {0};
    key.local[0] = daddr;
    key.remote[0] = saddr;
    key.local_port = (u16)(ports >> 16);
    key.remote_port = (u16)ports;
    key.family = 4;
    return outbound_udp_peer_valid(&key, now);
}

#ifdef ENABLE_IPV6
static __noinline int lookup_outbound_udp_peer6(const u128 *saddr, const u128 *daddr, u32 ports, u64 now)
{
    if (!saddr || !daddr) return 0;
    outbound_udp_key_t key = {0};
    __builtin_memcpy(key.local, daddr, 16);
    __builtin_memcpy(key.remote, saddr, 16);
    key.local_port = (u16)(ports >> 16);
    key.remote_port = (u16)ports;
    key.family = 6;
    return outbound_udp_peer_valid(&key, now);
}
#endif
#endif
#endif

static __always_inline int lookup_outbound_sk(
    struct xdp_md *ctx,
    struct bpf_sock_tuple *tuple,
    u32 tuple_len,
    u32 mode)
{
    if (mode == OUTBOUND_LOOKUP_TCP && !bpf_map_lookup_elem(&map_outbound_tcp_peer, tuple))
        return OUTBOUND_MATCH_NONE;

    struct bpf_sock *sk = (mode == OUTBOUND_LOOKUP_UDP)
        ? bpf_sk_lookup_udp(ctx, tuple, tuple_len, (u64)BPF_F_CURRENT_NETNS, 0)
        : bpf_skc_lookup_tcp(ctx, tuple, tuple_len, (u64)BPF_F_CURRENT_NETNS, 0);

    if (!sk)
    {
        return OUTBOUND_MATCH_NO_SOCK;
    }

    u32 state = sk->state;
#ifdef ENABLE_UDP_SOCKET_ID
    u64 cookie = mode == OUTBOUND_LOOKUP_UDP ? UDP_SOCKET_COOKIE(sk) : 0;
#endif
    bpf_sk_release(sk);

    if (mode == OUTBOUND_LOOKUP_UDP)
    {
#ifdef ENABLE_UDP_SOCKET_ID
        if (!udp_socket_peer(tuple, tuple_len, cookie)) return OUTBOUND_MATCH_UDP_UNCONN_MISS;
#endif
        // Connected UDP matches exact 4-tuple (full bypass + IP shield).
        if (state == BPF_TCP_ESTABLISHED)
        {
            return OUTBOUND_MATCH_UDP;
        }
        // Unconnected local UDP socket (BPF_TCP_CLOSE): caller checks exact TX 4-tuple.
        if (state == BPF_TCP_CLOSE)
        {
            return OUTBOUND_MATCH_UDP_UNCONN;
        }
        return OUTBOUND_MATCH_NONE;
    }

    // Initial SYN+ACK and connection refusals precede ACTIVE_ESTABLISHED.
    if (mode != OUTBOUND_LOOKUP_TCP && state != BPF_TCP_SYN_SENT &&
        !bpf_map_lookup_elem(&map_outbound_tcp_peer, tuple))
        return OUTBOUND_MATCH_NONE;
    if (state != BPF_TCP_SYN_SENT && !sockops_netns()) return OUTBOUND_MATCH_NONE;
    return classify_outbound_tcp_state(state, mode == OUTBOUND_LOOKUP_TCP_SYN_ACK);
}

static __noinline int lookup_outbound_sk4(
    struct xdp_md *ctx,
    u32 saddr,
    u32 daddr,
    u32 ports,
    u32 mode)
{
    struct bpf_sock_tuple tuple = {0};
    init_sock_tuple4(&tuple, saddr, daddr, (u16)ports, (u16)(ports >> 16));
    return lookup_outbound_sk(ctx, &tuple, sizeof(tuple.ipv4), mode);
}

#ifdef ENABLE_IPV6
static __noinline int lookup_outbound_sk6(
    struct xdp_md *ctx,
    const u128 *saddr,
    const u128 *daddr,
    u32 ports,
    u32 mode)
{
    struct bpf_sock_tuple tuple;
    init_sock_tuple6(&tuple, (const u32 *)saddr, (const u32 *)daddr, (u16)ports, (u16)(ports >> 16));
    return lookup_outbound_sk(ctx, &tuple, sizeof(tuple.ipv6), mode);
}
#endif

static __always_inline int is_service_port_bank(int is_tcp, int is_v6, u16 dport_host, u32 bank)
{
    u32 slot = (is_tcp ? 2U : 0U) | (bank & 1U);
    service_ports_t *svc = bpf_map_lookup_elem(&map_service_ports, &slot);
    if (!svc) return 1; // Conservative fail-closed: treat as service port if unreadable.
    u32 fam_idx = is_v6 ? 1U : 0U;
    return (svc->word[fam_idx][dport_host >> 6] & (1ULL << (dport_host & 63U))) != 0;
}

static __always_inline int is_service_port(int is_tcp, int is_v6, u16 dport_host)
{
    return is_service_port_bank(is_tcp, is_v6, dport_host, policy_generation());
}

/**
 * Classify replies to local sockets without ephemeral port-range restrictions:
 * - TCP requires an active open after the initial handshake, independent of policy.
 * - UDP uses a socket-specific TX grant or the compatibility service bitmap.
 */
static __always_inline int is_local_outbound_flow(
    struct xdp_md *ctx,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    struct tcphdr *tcph,
    struct udphdr *udph,
    u16 sport,
    u16 dport,
    u64 now)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif
#if !defined(ENABLE_OUTBOUND_UDP_UNCONN) || defined(ENABLE_UDP_SOCKET_ID)
    (void)now;
#endif

    u32 mode = 0;

    if (tcph)
    {
        // Fast path: pure SYN is never an outbound reply; skip socket lookup immediately.
        if (tcph->syn && !tcph->ack)
        {
            return OUTBOUND_MATCH_NONE;
        }
        mode = tcph->syn ? OUTBOUND_LOOKUP_TCP_SYN_ACK :
               tcph->rst && tcph->ack ? OUTBOUND_LOOKUP_TCP_RST : OUTBOUND_LOOKUP_TCP;
    }
    else if (udph)
    {
#ifndef ENABLE_UDP_SOCKET_ID
        // Open inbound UDP service ports must stay on the inbound path even if
        // a server uses connected UDP or a stale TX peer entry exists after reload.
        if (is_service_port(0, iph6 != NULL, ntohs(dport)))
        {
            return OUTBOUND_MATCH_NONE;
        }
#endif
        mode = OUTBOUND_LOOKUP_UDP;
    }
    else
    {
        return OUTBOUND_MATCH_NONE;
    }

    u32 ports = pack_ports(sport, dport);
    int res = OUTBOUND_MATCH_NONE;

    if (iph)
    {
        res = lookup_outbound_sk4(ctx, iph->saddr, iph->daddr, ports, mode);
#ifndef ENABLE_UDP_SOCKET_ID
        if (res == OUTBOUND_MATCH_UDP_UNCONN)
        {
#ifdef ENABLE_OUTBOUND_UDP_UNCONN
            if (lookup_outbound_udp_peer4(iph->saddr, iph->daddr, ports, now))
                return OUTBOUND_MATCH_UDP_UNCONN;
#endif
            return OUTBOUND_MATCH_UDP_UNCONN_MISS;
        }
#endif
        return res;
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        res = lookup_outbound_sk6(ctx, src_ip6, dst_ip6, ports, mode);
#ifndef ENABLE_UDP_SOCKET_ID
        if (res == OUTBOUND_MATCH_UDP_UNCONN)
        {
#ifdef ENABLE_OUTBOUND_UDP_UNCONN
            if (lookup_outbound_udp_peer6(src_ip6, dst_ip6, ports, now))
                return OUTBOUND_MATCH_UDP_UNCONN;
#endif
            return OUTBOUND_MATCH_UDP_UNCONN_MISS;
        }
#endif
        return res;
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
    touch_outbound_shield(&map_allow_ip6, &map_block6, src_ip6, now);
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
    u64 cur = *(volatile u64 *)exp;
    u64 new_exp = now + ttl_ns;

    if (cur <= now)
    {
        return __sync_val_compare_and_swap(exp, cur, new_exp) == cur;
    }

    // Slide the expiry window at most once per half-TTL to keep active flows read-only.
    if (slide && cur < now + (ttl_ns >> 1))
    {
        __sync_val_compare_and_swap(exp, cur, new_exp);
    }

    return 0;
}

static __noinline int outbound_log_cache_check4(
    u32 src_ip,
    u32 dst_ip,
    u64 ports_proto,
    u64 now,
    int slide)
{
    u64 ttl_ns = slide ? ((u64)OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME * NANO_TO_SEC) : NANO_TO_SEC;
    u64 new_exp = now + ttl_ns;

    allow_key4_t key;
    init_allow_key4(&key, src_ip, dst_ip, ports_proto);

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
    u64 now,
    int slide)
{
    u64 ttl_ns = slide ? ((u64)OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME * NANO_TO_SEC) : NANO_TO_SEC;
    u64 new_exp = now + ttl_ns;

    allow_key6_t key6;
    init_allow_key6(&key6, src_ip6, dst_ip6, ports_proto);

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
    u64 now,
    int slide)
{
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif
    u64 ports_proto = pack_ports_proto(src_port, dst_port, protocol);

    if (iph)
    {
        return outbound_log_cache_check4(iph->saddr, iph->daddr, ports_proto, now, slide);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        return outbound_log_cache_check6(src_ip6, dst_ip6, ports_proto, now, slide);
    }
#endif

    return 0;
}

/**
 * Decides whether a matched outbound bypass packet should emit a log event.
 *
 * - TCP SYN_SENT SYN+ACK: deduplicate by 5-tuple for one second (non-sliding).
 * - Connected UDP: logs once per 5-tuple and silently slides the idle deadline while traffic
 *   continues, logging again only after idle expiration or LRU eviction.
 * - Unconnected UDP: deduplicates by local endpoint (0, dst_ip, 0, dst_port, UDP) with a fixed
 *   one-second non-sliding window so neither a single-IP src_port sweep nor a spoofed-source
 *   flood can thrash map_outbound_log or flood the ringbuf, while still sampling new sources;
 *   the emitted event reports the real src_ip:src_port.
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
        int slide = (outbound_match == OUTBOUND_MATCH_UDP);
        return outbound_log_cache_check(iph, iph6, src_ip6, dst_ip6, src_port, dst_port,
                                        protocol, now, slide);
    }

    if (outbound_match == OUTBOUND_MATCH_UDP_UNCONN)
    {
        u64 ports_proto = pack_ports_proto(0, dst_port, protocol);

        if (iph)
        {
            return outbound_log_cache_check4(0, iph->daddr, ports_proto, now, 0);
        }
#ifdef ENABLE_IPV6
        else if (iph6)
        {
            u128 zero_ip6 = 0;
            return outbound_log_cache_check6(&zero_ip6, dst_ip6, ports_proto, now, 0);
        }
#endif
    }

    return 0;
}
#endif
#endif
