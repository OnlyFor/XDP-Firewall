#pragma once

#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) || defined(ENABLE_PORT_SCAN_STRIKES)
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#ifdef ENABLE_PORT_SCAN_STRIKES
#include <linux/udp.h>
#endif

#define INBOUND_TCP_OK          0
#define INBOUND_TCP_ORPHAN_DROP 1
#define INBOUND_TCP_ORPHAN_ACK  2
#define INBOUND_TCP_NO_LISTENER 3
#define INBOUND_TCP_ESTABLISHED 4
#define INBOUND_TCP_LISTEN_SYN  5

#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
static __always_inline int classify_orphan_tcp(const struct tcphdr *tcp, int is_pure_syn)
{
    if (is_pure_syn)
    {
        return INBOUND_TCP_OK;
    }
    return tcp->ack && !tcp->syn && !tcp->rst ? INBOUND_TCP_ORPHAN_ACK : INBOUND_TCP_ORPHAN_DROP;
}

// XDP sees the handshake ACK before the stack accepts it. Even a valid
// cookie only permits delivery. Only a later established ACK can seed trust.
static __always_inline int classify_inbound_tcp(struct bpf_sock *sk, struct tcphdr *tcp,
                                                void *ip, u32 ip_len, int can_check_cookie)
{
    u32 state = sk->state;
    if (state == BPF_TCP_ESTABLISHED && tcp->ack && !tcp->syn && !tcp->rst && !tcp->fin)
    {
        return INBOUND_TCP_ESTABLISHED;
    }
    if (state != BPF_TCP_LISTEN)
    {
        return INBOUND_TCP_OK;
    }
    int verdict = classify_orphan_tcp(tcp, tcp_is_pure_syn(tcp));
    // Keep listener SYNs distinct from established, closing and no-socket traffic.
    if (verdict == INBOUND_TCP_OK) return INBOUND_TCP_LISTEN_SYN;
    if (verdict != INBOUND_TCP_ORPHAN_ACK)
    {
        return verdict;
    }
    if (!tcp->fin && can_check_cookie &&
        bpf_tcp_check_syncookie(sk, ip, ip_len, tcp, sizeof(*tcp)) == 0)
    {
        return INBOUND_TCP_OK;
    }
    return INBOUND_TCP_ORPHAN_ACK;
}
#endif

// Stage 5 validated both headers. Keep the cookie check restricted to IPv4 without options.
static __noinline int lookup_inbound_tcp4(struct xdp_md *ctx, struct iphdr *iph, struct tcphdr *tcph)
{
    struct bpf_sock_tuple tuple;
    init_sock_tuple4(&tuple, iph->saddr, iph->daddr, tcph->source, tcph->dest);

    struct bpf_sock *sk = bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv4), (u64)BPF_F_CURRENT_NETNS, 0);
    if (!sk)
    {
        return INBOUND_TCP_NO_LISTENER;
    }

    int ret = INBOUND_TCP_OK;
#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
    ret = classify_inbound_tcp(sk, tcph, iph, sizeof(*iph), iph->ihl == 5);
#endif
    bpf_sk_release(sk);
    return ret;
}

#ifdef ENABLE_IPV6
static __noinline int lookup_inbound_tcp6(struct xdp_md *ctx, struct ipv6hdr *iph6, struct tcphdr *tcph)
{
    struct bpf_sock_tuple tuple;
    init_sock_tuple6(&tuple, iph6->saddr.in6_u.u6_addr32, iph6->daddr.in6_u.u6_addr32, tcph->source, tcph->dest);

    struct bpf_sock *sk = bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv6), (u64)BPF_F_CURRENT_NETNS, 0);
    if (!sk)
    {
        return INBOUND_TCP_NO_LISTENER;
    }

    int ret = INBOUND_TCP_OK;
#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
    ret = classify_inbound_tcp(sk, tcph, iph6, sizeof(*iph6), 1);
#endif
    bpf_sk_release(sk);
    return ret;
}
#endif

static __always_inline int lookup_inbound_tcp(
    struct xdp_md *ctx,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    struct tcphdr *tcph)
{
#ifndef ENABLE_IPV6
    (void)iph6;
#endif
    if (iph)
    {
        return lookup_inbound_tcp4(ctx, iph, tcph);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        return lookup_inbound_tcp6(ctx, iph6, tcph);
    }
#endif
    return INBOUND_TCP_OK;
}

#ifdef ENABLE_PORT_SCAN_STRIKES
static __noinline int has_inbound_udp_sock4(struct xdp_md *ctx, u32 src_ip, u32 dst_ip, u32 ports)
{
    struct bpf_sock_tuple tuple;
    init_sock_tuple4(&tuple, src_ip, dst_ip, (u16)ports, (u16)(ports >> 16));

    struct bpf_sock *sk = bpf_sk_lookup_udp(ctx, &tuple, sizeof(tuple.ipv4), (u64)BPF_F_CURRENT_NETNS, 0);
    if (!sk)
    {
        return 0;
    }

    bpf_sk_release(sk);
    return 1;
}

#ifdef ENABLE_IPV6
static __noinline int has_inbound_udp_sock6(struct xdp_md *ctx, const u128 *src_ip6, const u128 *dst_ip6, u32 ports)
{
    struct bpf_sock_tuple tuple;
    init_sock_tuple6(&tuple, (const u32 *)src_ip6, (const u32 *)dst_ip6, (u16)ports, (u16)(ports >> 16));

    struct bpf_sock *sk = bpf_sk_lookup_udp(ctx, &tuple, sizeof(tuple.ipv6), (u64)BPF_F_CURRENT_NETNS, 0);
    if (!sk)
    {
        return 0;
    }

    bpf_sk_release(sk);
    return 1;
}
#endif

static __always_inline int has_inbound_udp_sock(
    struct xdp_md *ctx,
    struct iphdr *iph,
    struct ipv6hdr *iph6,
    const u128 *src_ip6,
    const u128 *dst_ip6,
    u16 src_port,
    u16 dst_port)
{
    u32 ports = pack_ports(src_port, dst_port);
#ifndef ENABLE_IPV6
    (void)iph6;
    (void)src_ip6;
    (void)dst_ip6;
#endif
    if (iph)
    {
        return has_inbound_udp_sock4(ctx, iph->saddr, iph->daddr, ports);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        return has_inbound_udp_sock6(ctx, src_ip6, dst_ip6, ports);
    }
#endif
    return 1;
}
#endif
#endif

#ifdef ENABLE_ALLOW_CACHE
#include <linux/in.h>
// Note: map_allow_ip / map_allow_ip6 are intentionally shared with outbound_allow_ip_touch.
// With inbound socket checks enabled, only established or explicitly trusted TCP
// sources mint map_allow_ip here. Inbound UDP can only populate the 5-tuple cache.
// Over-rate flow eviction is independent of shield revocation. Stage 7
// resolves explicit source allows before revoking a shared IP shield.
// UDP tokens are solely for invalidation. They never confer IP trust.
enum allow_cache_mode
{
    ALLOW_CACHE_LOOKUP,
    ALLOW_CACHE_OVER_RATE,
    ALLOW_CACHE_NEW_SYN,
};

// Keep the fifth BPF argument available for the UDP token snapshot.
static __always_inline u64 cache_request(u64 ports_proto, enum allow_cache_mode mode)
{
    return ports_proto | ((u64)mode << 40);
}

// Bit 40 of ports_proto refreshes only the TCP inbound IP shield without inserting a 5-tuple.
#define ALLOW_INSERT_SHIELD_ONLY (1ULL << 40)

static __always_inline int tcp_grant_matches_gen(const allow_value_t *flow, const shield_value_t *peer,
                                                 u64 now, u32 gen)
{
    if (!peer || !allow_valid_gen(&peer->inbound, now, gen)) return 0;
    u64 id = *(const volatile u64 *)&peer->inbound.admission_id;
    return id && id == flow->admission_id;
}

// Both families use identical generation and source-grant checks. Only
// the tuple layout and the map pair differ.
// Return generation + 1 on hit (including generation 0), zero on miss.
static __always_inline u64 check_cached_tuple(void *flows, void *shields, const void *key,
                                              const void *ip, u8 protocol, u8 mode, u64 now, u64 udp_id)
{
    allow_value_t *flow = bpf_map_lookup_elem(flows, key);
    if (!flow) return 0;
    u32 gen = policy_generation();
    if (!allow_valid_gen(flow, now, gen)) return 0;
    if (mode == ALLOW_CACHE_LOOKUP)
    {
        // The UDP snapshot can predate a concurrent refill of this same tuple.
        if (protocol != IPPROTO_TCP)
            return udp_id && flow->admission_id == udp_id ? (u64)gen + 1 : 0;
        shield_value_t *peer = bpf_map_lookup_elem(shields, ip);
        if (tcp_grant_matches_gen(flow, peer, now, gen)) return (u64)gen + 1;
    }
    bpf_map_delete_elem(flows, key);
    return 0;
}

__noinline u64 allow_cache_check4(u32 src_ip, u32 dst_ip, u64 ports_proto, u64 now, u64 udp_id)
{
    u8 mode = ports_proto >> 40;
    allow_key4_t akey;
    init_allow_key4(&akey, src_ip, dst_ip, ports_proto);

    return check_cached_tuple(&map_allow, &map_allow_ip, &akey, &akey.src_ip,
                              akey.protocol, mode, now, udp_id);
}

// Allocated on new TCP grants and first UDP admissions. Maps and sequence
// share an object lifetime. Deletion, LRU eviction and same-tick re-admission
// must never recycle the previous grant, even within one policy generation.
static u64 admission_seq;

// Bind a refill to the token observed before rule evaluation. A competing
// admission or revocation may cost one cache fill, never the packet verdict.
static __always_inline u64 bind_udp_admission(void *map, void *blocks, const void *key, u64 snapshot, u64 now)
{
    u64 id = snapshot;
    udp_admission_t *source = NULL;
    if (!id)
    {
        source = bpf_map_lookup_elem(map, key);
#ifndef ENABLE_PERCPU_LRU
        if (!source) return 0;
#endif
        id = __sync_add_and_fetch(&admission_seq, 1);
#ifdef ENABLE_PERCPU_LRU
        if (!source)
        {
            udp_admission_t init = {.udp_id = id};
            if (bpf_map_update_elem(map, key, &init, BPF_NOEXIST)) return 0;
        }
        else
#endif
        {
            if (__sync_val_compare_and_swap(&source->udp_id, 0, id)) return 0;
        }
    }
    // Stage 2 can precede a concurrent block. Check again only on refill.
    // Any ban published after this point retires the ID we are about to store.
    if (block_active(bpf_map_lookup_elem(blocks, key), now))
    {
        if (!snapshot)
        {
#ifdef ENABLE_PERCPU_LRU
            if (!source) source = bpf_map_lookup_elem(map, key);
#endif
            if (source) __sync_val_compare_and_swap(&source->udp_id, id, 0);
        }
        return 0;
    }
    return id;
}

static __always_inline u64 touch_inbound_shield(void *map, const void *ip, u64 now,
                                                const allow_value_t *entry, int shield_only)
{
    shield_value_t *peer = bpf_map_lookup_elem(map, ip);
    if (!peer)
    {
        shield_value_t init = {.inbound = *entry};
        init.inbound.admission_id = __sync_add_and_fetch(&admission_seq, 1);
        if (!bpf_map_update_elem(map, ip, &init, BPF_NOEXIST))
            return init.inbound.admission_id;
        peer = bpf_map_lookup_elem(map, ip);
        if (!peer) return 0;
    }

    // Only writers changing an existing grant need exclusion. The selector
    // is u32, so ALLOW_GENERATION_BUSY cannot match a published generation.
    // On contention skip caching this packet and keep its verdict.
    allow_value_t *grant = &peer->inbound;
    u64 gen = xdp_load_acq_u64(&grant->generation);
    if (gen == entry->generation)
    {
        u64 expires = *(const volatile u64 *)&grant->expires;
        u64 id = *(const volatile u64 *)&grant->admission_id;
        if (id && expires > now)
        {
            // Under shield-only rescanning (dynamic cap active), renew only once
            // remaining lifetime drops to half the rule TTL to avoid per-packet CAS
            // and skip the post-write map_block recheck when nothing was written.
            int want_renew = expires < entry->expires &&
                             (!shield_only || (expires - now) <= ((entry->expires - now) >> 1));
            if (!want_renew)
                return shield_only ? 0 : id;
            if (__sync_val_compare_and_swap(&grant->expires, expires, entry->expires) != expires)
                return 0;
            return id;
        }
    }
    if (gen == ALLOW_GENERATION_BUSY || policy_generation() != entry->generation ||
        __sync_val_compare_and_swap(&grant->generation, gen, ALLOW_GENERATION_BUSY) != gen)
        return 0;

    u64 expires = *(const volatile u64 *)&grant->expires;
    u64 id = grant->admission_id;
    if (!id || gen != entry->generation || expires <= now)
    {
        id = __sync_add_and_fetch(&admission_seq, 1);
        grant->admission_id = id;
        *(volatile u64 *)&grant->expires = entry->expires;
    }
    else if (expires < entry->expires)
    {
        // A concurrent soft revocation (expires = 0) wins over renewal.
        if (__sync_val_compare_and_swap(&grant->expires, expires, entry->expires) != expires)
            id = 0;
    }
    xdp_store_rel_u64(&grant->generation, entry->generation);
    return id;
}

static __always_inline int insert_cached_tuple(void *flows, void *shields, void *udp_ids, void *blocks,
                                               const void *key, const void *ip, u8 protocol,
                                               u64 now, allow_value_t *entry, int shield_only)
{
    if (protocol == IPPROTO_TCP)
    {
        entry->admission_id = touch_inbound_shield(shields, ip, now, entry, shield_only);
        if (entry->admission_id && block_active(bpf_map_lookup_elem(blocks, ip), now))
        {
            bpf_map_delete_elem(shields, ip);
            return 0;
        }
        if (shield_only) return 0;
    }
    else
    {
        if (shield_only) return 0;
        entry->admission_id = bind_udp_admission(udp_ids, blocks, ip, entry->admission_id, now);
    }
    if (!entry->admission_id) return 0;
    return bpf_map_update_elem(flows, key, entry, BPF_ANY) == 0;
}

__noinline int allow_cache_insert4(u32 src_ip, u32 dst_ip, u64 ports_proto, u64 now, allow_value_t *entry)
{
    if (!entry) return 0;
    int shield_only = (ports_proto & ALLOW_INSERT_SHIELD_ONLY) != 0;
    allow_key4_t akey;
    init_allow_key4(&akey, src_ip, dst_ip, ports_proto);

    return insert_cached_tuple(&map_allow, &map_allow_ip, &map_udp_id, &map_block,
                               &akey, &akey.src_ip, akey.protocol, now, entry, shield_only);
}

#ifdef ENABLE_IPV6
__noinline u64 allow_cache_check6(const u128 *src_ip6, const u128 *dst_ip6, u64 ports_proto, u64 now, u64 udp_id)
{
    if (!src_ip6 || !dst_ip6) return 0;
    u8 mode = ports_proto >> 40;
    allow_key6_t akey6;
    init_allow_key6(&akey6, src_ip6, dst_ip6, ports_proto);

    return check_cached_tuple(&map_allow6, &map_allow_ip6, &akey6, &akey6.src_ip6,
                              akey6.protocol, mode, now, udp_id);
}

__noinline int allow_cache_insert6(const u128 *src_ip6, const u128 *dst_ip6, u64 ports_proto, u64 now, allow_value_t *entry)
{
    if (!src_ip6 || !dst_ip6 || !entry) return 0;
    int shield_only = (ports_proto & ALLOW_INSERT_SHIELD_ONLY) != 0;
    allow_key6_t akey6;
    init_allow_key6(&akey6, src_ip6, dst_ip6, ports_proto);

    return insert_cached_tuple(&map_allow6, &map_allow_ip6, &map_udp_id6, &map_block6,
                               &akey6, &akey6.src_ip6, akey6.protocol, now, entry, shield_only);
}
#endif
#endif
