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

static __noinline int is_orphan_inbound_tcp4(struct xdp_md *ctx, u32 l4_offset)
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
    if (sk->state == BPF_TCP_LISTEN)
    {
        if (tcph->syn && !tcph->ack && !tcph->rst && !tcph->fin)
        {
            ret = INBOUND_TCP_OK;
        }
        else if (tcph->ack && !tcph->syn && !tcph->rst)
        {
            if (!tcph->fin && iph->ihl == 5 &&
                bpf_tcp_check_syncookie(sk, iph, sizeof(*iph), tcph, sizeof(*tcph)) == 0)
            {
                ret = INBOUND_TCP_OK;
            }
            else
            {
                ret = INBOUND_TCP_ORPHAN_ACK;
            }
        }
        else
        {
            ret = INBOUND_TCP_ORPHAN_DROP;
        }
    }
#endif

    bpf_sk_release(sk);
    return ret;
}

#ifdef ENABLE_IPV6
static __noinline int is_orphan_inbound_tcp6(struct xdp_md *ctx, u32 l4_offset)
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
    if (sk->state == BPF_TCP_LISTEN)
    {
        if (tcph->syn && !tcph->ack && !tcph->rst && !tcph->fin)
        {
            ret = INBOUND_TCP_OK;
        }
        else if (tcph->ack && !tcph->syn && !tcph->rst)
        {
            if (!tcph->fin &&
                bpf_tcp_check_syncookie(sk, iph6, sizeof(*iph6), tcph, sizeof(*tcph)) == 0)
            {
                ret = INBOUND_TCP_OK;
            }
            else
            {
                ret = INBOUND_TCP_ORPHAN_ACK;
            }
        }
        else
        {
            ret = INBOUND_TCP_ORPHAN_DROP;
        }
    }
#endif

    bpf_sk_release(sk);
    return ret;
}
#endif

static __always_inline int is_orphan_inbound_tcp(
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
        return is_orphan_inbound_tcp4(ctx, l4_offset);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        return is_orphan_inbound_tcp6(ctx, l4_offset);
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
// Only handshake-verified inbound TCP flows mint map_allow_ip here (inbound UDP still populates
// the 5-tuple map_allow fast path, but cannot forge a global IP shield with a single stateless packet).
// On inbound over_rate (both allow-cache eviction here and Stage 7 shield checks) we delete
// map_allow_ip so an idle/past outbound peer flooding inbound loses its shield immediately;
// an unblocked active outbound flow self-heals on its next return packet without extra map overhead.
static __noinline int allow_cache_check4(u32 src_ip, u32 dst_ip, u64 ports_proto, u64 now, int over_rate)
{
    allow_key4_t akey = {0};
    akey.src_ip   = src_ip;
    akey.dst_ip   = dst_ip;
    akey.src_port = (u16)(ports_proto & 0xFFFF);
    akey.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey.protocol = (u8)(ports_proto >> 32);

    u64 *allowed = bpf_map_lookup_elem(&map_allow, &akey);
    if (allowed && *allowed > now)
    {
        if (over_rate)
        {
            bpf_map_delete_elem(&map_allow, &akey);
            bpf_map_delete_elem(&map_allow_ip, &src_ip);
            return 0;
        }
        return 1;
    }

    return 0;
}

static __noinline void allow_cache_insert4(u32 src_ip, u32 dst_ip, u64 ports_proto, u64 expire)
{
    allow_key4_t akey = {0};
    akey.src_ip   = src_ip;
    akey.dst_ip   = dst_ip;
    akey.src_port = (u16)(ports_proto & 0xFFFF);
    akey.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey.protocol = (u8)(ports_proto >> 32);

    bpf_map_update_elem(&map_allow, &akey, &expire, BPF_ANY);

    if (akey.protocol == IPPROTO_TCP)
    {
        u64 *old_ip_exp = bpf_map_lookup_elem(&map_allow_ip, &src_ip);
        if (!old_ip_exp || expire > *old_ip_exp)
        {
            bpf_map_update_elem(&map_allow_ip, &src_ip, &expire, BPF_ANY);
        }
    }
}

#ifdef ENABLE_IPV6
static __noinline int allow_cache_check6(const u128 *src_ip6, const u128 *dst_ip6, u64 ports_proto, u64 now, int over_rate)
{
    allow_key6_t akey6 = {0};
    memcpy(&akey6.src_ip6, src_ip6, sizeof(akey6.src_ip6));
    memcpy(&akey6.dst_ip6, dst_ip6, sizeof(akey6.dst_ip6));
    akey6.src_port = (u16)(ports_proto & 0xFFFF);
    akey6.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey6.protocol = (u8)(ports_proto >> 32);

    u64 *allowed6 = bpf_map_lookup_elem(&map_allow6, &akey6);
    if (allowed6 && *allowed6 > now)
    {
        if (over_rate)
        {
            bpf_map_delete_elem(&map_allow6, &akey6);
            bpf_map_delete_elem(&map_allow_ip6, &akey6.src_ip6);
            return 0;
        }
        return 1;
    }

    return 0;
}

static __noinline void allow_cache_insert6(const u128 *src_ip6, const u128 *dst_ip6, u64 ports_proto, u64 expire)
{
    allow_key6_t akey6 = {0};
    memcpy(&akey6.src_ip6, src_ip6, sizeof(akey6.src_ip6));
    memcpy(&akey6.dst_ip6, dst_ip6, sizeof(akey6.dst_ip6));
    akey6.src_port = (u16)(ports_proto & 0xFFFF);
    akey6.dst_port = (u16)((ports_proto >> 16) & 0xFFFF);
    akey6.protocol = (u8)(ports_proto >> 32);

    bpf_map_update_elem(&map_allow6, &akey6, &expire, BPF_ANY);

    if (akey6.protocol == IPPROTO_TCP)
    {
        u64 *old_ip6_exp = bpf_map_lookup_elem(&map_allow_ip6, &akey6.src_ip6);
        if (!old_ip6_exp || expire > *old_ip6_exp)
        {
            bpf_map_update_elem(&map_allow_ip6, &akey6.src_ip6, &expire, BPF_ANY);
        }
    }
}
#endif
#endif
