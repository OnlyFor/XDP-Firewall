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

#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
static __always_inline int classify_orphan_tcp(const struct tcphdr *tcp)
{
    if (tcp->syn && !tcp->ack && !tcp->rst && !tcp->fin)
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
    int verdict = classify_orphan_tcp(tcp);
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

static __noinline int lookup_inbound_tcp4(struct xdp_md *ctx, u32 l4_offset)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    if (unlikely(l4_offset > sizeof(struct ethhdr) + 60))
    {
        return INBOUND_TCP_OK;
    }

    struct iphdr *iph = data + sizeof(struct ethhdr);
    struct tcphdr *tcph = data + l4_offset;
    if (unlikely((void *)(iph + 1) > data_end || (void *)(tcph + 1) > data_end))
    {
        return INBOUND_TCP_OK;
    }

    struct bpf_sock_tuple tuple = {0};
    tuple.ipv4.saddr = iph->saddr;
    tuple.ipv4.daddr = iph->daddr;
    tuple.ipv4.sport = tcph->source;
    tuple.ipv4.dport = tcph->dest;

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
static __noinline int lookup_inbound_tcp6(struct xdp_md *ctx, u32 l4_offset)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    if (unlikely(l4_offset > sizeof(struct ethhdr) + 60))
    {
        return INBOUND_TCP_OK;
    }

    struct ipv6hdr *iph6 = data + sizeof(struct ethhdr);
    struct tcphdr *tcph = data + l4_offset;
    if (unlikely((void *)(iph6 + 1) > data_end || (void *)(tcph + 1) > data_end))
    {
        return INBOUND_TCP_OK;
    }

    struct bpf_sock_tuple tuple = {0};
    memcpy(tuple.ipv6.saddr, iph6->saddr.in6_u.u6_addr32, sizeof(tuple.ipv6.saddr));
    memcpy(tuple.ipv6.daddr, iph6->daddr.in6_u.u6_addr32, sizeof(tuple.ipv6.daddr));
    tuple.ipv6.sport = tcph->source;
    tuple.ipv6.dport = tcph->dest;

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
    u32 l4_offset)
{
#ifndef ENABLE_IPV6
    (void)iph6;
#endif
    if (iph)
    {
        return lookup_inbound_tcp4(ctx, l4_offset);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        return lookup_inbound_tcp6(ctx, l4_offset);
    }
#endif
    return INBOUND_TCP_OK;
}

#ifdef ENABLE_PORT_SCAN_STRIKES
static __noinline int has_inbound_udp_sock4(struct xdp_md *ctx, u32 l4_offset)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    if (unlikely(l4_offset > sizeof(struct ethhdr) + 60))
    {
        return 1;
    }

    struct iphdr *iph = data + sizeof(struct ethhdr);
    struct udphdr *udph = data + l4_offset;
    if (unlikely((void *)(iph + 1) > data_end || (void *)(udph + 1) > data_end))
    {
        return 1;
    }

    struct bpf_sock_tuple tuple = {0};
    tuple.ipv4.saddr = iph->saddr;
    tuple.ipv4.daddr = iph->daddr;
    tuple.ipv4.sport = udph->source;
    tuple.ipv4.dport = udph->dest;

    struct bpf_sock *sk = bpf_sk_lookup_udp(ctx, &tuple, sizeof(tuple.ipv4), (u64)BPF_F_CURRENT_NETNS, 0);
    if (!sk)
    {
        return 0;
    }

    bpf_sk_release(sk);
    return 1;
}

#ifdef ENABLE_IPV6
static __noinline int has_inbound_udp_sock6(struct xdp_md *ctx, u32 l4_offset)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    if (unlikely(l4_offset > sizeof(struct ethhdr) + 60))
    {
        return 1;
    }

    struct ipv6hdr *iph6 = data + sizeof(struct ethhdr);
    struct udphdr *udph = data + l4_offset;
    if (unlikely((void *)(iph6 + 1) > data_end || (void *)(udph + 1) > data_end))
    {
        return 1;
    }

    struct bpf_sock_tuple tuple = {0};
    memcpy(tuple.ipv6.saddr, iph6->saddr.in6_u.u6_addr32, sizeof(tuple.ipv6.saddr));
    memcpy(tuple.ipv6.daddr, iph6->daddr.in6_u.u6_addr32, sizeof(tuple.ipv6.daddr));
    tuple.ipv6.sport = udph->source;
    tuple.ipv6.dport = udph->dest;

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
    u32 l4_offset)
{
#ifndef ENABLE_IPV6
    (void)iph6;
#endif
    if (iph)
    {
        return has_inbound_udp_sock4(ctx, l4_offset);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        return has_inbound_udp_sock6(ctx, l4_offset);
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

static __always_inline int tcp_grant_matches_gen(const allow_value_t *flow, const shield_value_t *peer,
                                                 u64 now, u32 gen)
{
    if (!peer || !allow_valid_gen(&peer->inbound, now, gen)) return 0;
    u64 id = *(const volatile u64 *)&peer->inbound.admission_id;
    return id && id == flow->admission_id;
}

static __always_inline int tcp_grant_matches(const allow_value_t *flow, const shield_value_t *peer, u64 now)
{
    return tcp_grant_matches_gen(flow, peer, now, policy_generation());
}

static __noinline int allow_cache_check4(u32 src_ip, u32 dst_ip, u64 ports_proto, u64 now, u64 udp_id)
{
    u8 mode = ports_proto >> 40;
    allow_key4_t akey = {0};
    akey.src_ip   = src_ip;
    akey.dst_ip   = dst_ip;
    akey.src_port = (u16)(ports_proto & 0xFFFF);
    akey.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey.protocol = (u8)(ports_proto >> 32);

    allow_value_t *allowed = bpf_map_lookup_elem(&map_allow, &akey);
    u32 gen = policy_generation();
    if (allow_valid_gen(allowed, now, gen))
    {
        if (mode == ALLOW_CACHE_LOOKUP)
        {
            if (akey.protocol == IPPROTO_TCP)
            {
                shield_value_t *peer = bpf_map_lookup_elem(&map_allow_ip, &src_ip);
                if (!tcp_grant_matches_gen(allowed, peer, now, gen))
                {
                    bpf_map_delete_elem(&map_allow, &akey);
                    return 0;
                }
            }
            else if (!udp_id || allowed->admission_id != udp_id)
            {
                // A racing writer may already have replaced the tuple.
                // Leave stale entries for a successful refill or GC.
                return 0;
            }
            return 1;
        }
        bpf_map_delete_elem(&map_allow, &akey);
    }

    return 0;
}

// Allocated on new TCP grants and first UDP admissions. Maps and sequence
// share an object lifetime. Deletion, LRU eviction and same-tick re-admission
// must never recycle the previous grant, even within one policy generation.
static u64 admission_seq;

// Bind a refill to the token observed before rule evaluation. A competing
// admission or revocation may cost one cache fill, never the packet verdict.
static __always_inline u64 bind_udp_admission(void *map, void *blocks, const void *key, u64 snapshot)
{
    u64 id = snapshot;
    if (!id)
    {
        udp_admission_t *source = bpf_map_lookup_elem(map, key);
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
            if (!source || __sync_val_compare_and_swap(&source->udp_id, 0, id)) return 0;
        }
    }
    // Stage 2 can precede a concurrent block. Check again only on refill.
    // Any ban published after this point retires the ID we are about to store.
    if (bpf_map_lookup_elem(blocks, key)) return 0;
    return id;
}

static __always_inline u64 touch_inbound_shield(void *map, const void *ip, u64 now,
                                                const allow_value_t *entry)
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
    u64 gen = *(const volatile u64 *)&grant->generation;
    if (gen == entry->generation)
    {
        u64 expires = *(const volatile u64 *)&grant->expires;
        u64 id = *(const volatile u64 *)&grant->admission_id;
        if (id && expires > now)
        {
            if (expires < entry->expires &&
                __sync_val_compare_and_swap(&grant->expires, expires, entry->expires) != expires)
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
    __sync_lock_test_and_set(&grant->generation, entry->generation);
    return id;
}

static __noinline int allow_cache_insert4(u32 src_ip, u32 dst_ip, u64 ports_proto, u64 now, allow_value_t *entry)
{
    allow_key4_t akey = {0};
    akey.src_ip   = src_ip;
    akey.dst_ip   = dst_ip;
    akey.src_port = (u16)(ports_proto & 0xFFFF);
    akey.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey.protocol = (u8)(ports_proto >> 32);

    if (akey.protocol == IPPROTO_TCP)
    {
        entry->admission_id = touch_inbound_shield(&map_allow_ip, &src_ip, now, entry);
        if (entry->admission_id && bpf_map_lookup_elem(&map_block, &src_ip))
        {
            bpf_map_delete_elem(&map_allow_ip, &src_ip);
            return 0;
        }
    }
    else
    {
        entry->admission_id = bind_udp_admission(&map_udp_id, &map_block, &src_ip, entry->admission_id);
    }
    if (!entry->admission_id) return 0;
    return bpf_map_update_elem(&map_allow, &akey, entry, BPF_ANY) == 0;
}

#ifdef ENABLE_IPV6
static __noinline int allow_cache_check6(const u128 *src_ip6, const u128 *dst_ip6, u64 ports_proto, u64 now, u64 udp_id)
{
    u8 mode = ports_proto >> 40;
    allow_key6_t akey6 = {0};
    memcpy(&akey6.src_ip6, src_ip6, sizeof(akey6.src_ip6));
    memcpy(&akey6.dst_ip6, dst_ip6, sizeof(akey6.dst_ip6));
    akey6.src_port = (u16)(ports_proto & 0xFFFF);
    akey6.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey6.protocol = (u8)(ports_proto >> 32);

    allow_value_t *allowed6 = bpf_map_lookup_elem(&map_allow6, &akey6);
    u32 gen = policy_generation();
    if (allow_valid_gen(allowed6, now, gen))
    {
        if (mode == ALLOW_CACHE_LOOKUP)
        {
            if (akey6.protocol == IPPROTO_TCP)
            {
                shield_value_t *peer6 = bpf_map_lookup_elem(&map_allow_ip6, &akey6.src_ip6);
                if (!tcp_grant_matches_gen(allowed6, peer6, now, gen))
                {
                    bpf_map_delete_elem(&map_allow6, &akey6);
                    return 0;
                }
            }
            else if (!udp_id || allowed6->admission_id != udp_id)
            {
                // A racing writer may already have replaced the tuple.
                // Leave stale entries for a successful refill or GC.
                return 0;
            }
            return 1;
        }
        bpf_map_delete_elem(&map_allow6, &akey6);
    }

    return 0;
}

static __noinline int allow_cache_insert6(const u128 *src_ip6, const u128 *dst_ip6, u64 ports_proto, u64 now, allow_value_t *entry)
{
    allow_key6_t akey6 = {0};
    memcpy(&akey6.src_ip6, src_ip6, sizeof(akey6.src_ip6));
    memcpy(&akey6.dst_ip6, dst_ip6, sizeof(akey6.dst_ip6));
    akey6.src_port = (u16)(ports_proto & 0xFFFF);
    akey6.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey6.protocol = (u8)(ports_proto >> 32);

    if (akey6.protocol == IPPROTO_TCP)
    {
        entry->admission_id = touch_inbound_shield(&map_allow_ip6, &akey6.src_ip6, now, entry);
        if (entry->admission_id && bpf_map_lookup_elem(&map_block6, &akey6.src_ip6))
        {
            bpf_map_delete_elem(&map_allow_ip6, &akey6.src_ip6);
            return 0;
        }
    }
    else
    {
        entry->admission_id = bind_udp_admission(&map_udp_id6, &map_block6, &akey6.src_ip6, entry->admission_id);
    }
    if (!entry->admission_id) return 0;
    return bpf_map_update_elem(&map_allow6, &akey6, entry, BPF_ANY) == 0;
}
#endif
#endif
