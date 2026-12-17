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
// Inbound UDP does not mint map_allow_ip, so dynamic bans cannot revoke existing
// UDP 5-tuple entries in-place; keep UDP rule allow_time <= typical block_time
// (or run `xdpfw-del -m 3` within the ban window) to avoid post-unban cache reuse.
enum allow_cache_mode
{
    ALLOW_CACHE_LOOKUP,
    ALLOW_CACHE_OVER_RATE,
    ALLOW_CACHE_NEW_SYN,
};

static __noinline int allow_cache_check4(u32 src_ip, u32 dst_ip, u64 ports_proto, u64 now, enum allow_cache_mode mode)
{
    allow_key4_t akey = {0};
    akey.src_ip   = src_ip;
    akey.dst_ip   = dst_ip;
    akey.src_port = (u16)(ports_proto & 0xFFFF);
    akey.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey.protocol = (u8)(ports_proto >> 32);

    allow_value_t *allowed = bpf_map_lookup_elem(&map_allow, &akey);
    if (allow_valid(allowed, now))
    {
        if (mode == ALLOW_CACHE_LOOKUP)
        {
            if (akey.protocol == IPPROTO_TCP)
            {
                shield_value_t *peer = bpf_map_lookup_elem(&map_allow_ip, &src_ip);
                if (!peer || !allow_valid(&peer->inbound, now))
                {
                    bpf_map_delete_elem(&map_allow, &akey);
                    return 0;
                }
            }
            return 1;
        }
        bpf_map_delete_elem(&map_allow, &akey);
    }

    return 0;
}

static __always_inline void touch_inbound_shield(void *map, const void *ip, allow_value_t entry)
{
    shield_value_t *peer = bpf_map_lookup_elem(map, ip);
    if (!peer)
    {
        shield_value_t init = {.inbound = entry};
        if (!bpf_map_update_elem(map, ip, &init, BPF_NOEXIST)) return;
        peer = bpf_map_lookup_elem(map, ip);
    }
    if (peer)
    {
        u64 cur_gen = *(const volatile u64 *)&peer->inbound.generation;
        u64 cur_exp = *(const volatile u64 *)&peer->inbound.expires;
        if (cur_gen < entry.generation ||
            (cur_gen == entry.generation && cur_exp < entry.expires))
        {
            *(volatile u64 *)&peer->inbound.expires = entry.expires;
            barrier();
            *(volatile u64 *)&peer->inbound.generation = entry.generation;
        }
    }
}

static __noinline void allow_cache_insert4(u32 src_ip, u32 dst_ip, u64 ports_proto, u64 expire, u32 generation)
{
    allow_value_t entry = {.expires = expire, .generation = generation};
    allow_key4_t akey = {0};
    akey.src_ip   = src_ip;
    akey.dst_ip   = dst_ip;
    akey.src_port = (u16)(ports_proto & 0xFFFF);
    akey.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey.protocol = (u8)(ports_proto >> 32);

    if (akey.protocol == IPPROTO_TCP)
    {
        touch_inbound_shield(&map_allow_ip, &src_ip, entry);
    }

    bpf_map_update_elem(&map_allow, &akey, &entry, BPF_ANY);

}

#ifdef ENABLE_IPV6
static __noinline int allow_cache_check6(const u128 *src_ip6, const u128 *dst_ip6, u64 ports_proto, u64 now, enum allow_cache_mode mode)
{
    allow_key6_t akey6 = {0};
    memcpy(&akey6.src_ip6, src_ip6, sizeof(akey6.src_ip6));
    memcpy(&akey6.dst_ip6, dst_ip6, sizeof(akey6.dst_ip6));
    akey6.src_port = (u16)(ports_proto & 0xFFFF);
    akey6.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey6.protocol = (u8)(ports_proto >> 32);

    allow_value_t *allowed6 = bpf_map_lookup_elem(&map_allow6, &akey6);
    if (allow_valid(allowed6, now))
    {
        if (mode == ALLOW_CACHE_LOOKUP)
        {
            if (akey6.protocol == IPPROTO_TCP)
            {
                shield_value_t *peer6 = bpf_map_lookup_elem(&map_allow_ip6, &akey6.src_ip6);
                if (!peer6 || !allow_valid(&peer6->inbound, now))
                {
                    bpf_map_delete_elem(&map_allow6, &akey6);
                    return 0;
                }
            }
            return 1;
        }
        bpf_map_delete_elem(&map_allow6, &akey6);
    }

    return 0;
}

static __noinline void allow_cache_insert6(const u128 *src_ip6, const u128 *dst_ip6, u64 ports_proto, u64 expire, u32 generation)
{
    allow_value_t entry = {.expires = expire, .generation = generation};
    allow_key6_t akey6 = {0};
    memcpy(&akey6.src_ip6, src_ip6, sizeof(akey6.src_ip6));
    memcpy(&akey6.dst_ip6, dst_ip6, sizeof(akey6.dst_ip6));
    akey6.src_port = (u16)(ports_proto & 0xFFFF);
    akey6.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey6.protocol = (u8)(ports_proto >> 32);

    if (akey6.protocol == IPPROTO_TCP)
    {
        touch_inbound_shield(&map_allow_ip6, &akey6.src_ip6, entry);
    }

    bpf_map_update_elem(&map_allow6, &akey6, &entry, BPF_ANY);

}
#endif
#endif
