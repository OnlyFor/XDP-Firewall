#pragma once

#include <common/all.h>
#include <linux/bpf.h>

static __always_inline u32 pack_ports(u16 src_port, u16 dst_port)
{
    return ((u32)dst_port << 16) | src_port;
}

// Ports retain network byte order. Bits 40 and above are reserved for caller metadata.
static __always_inline u64 pack_ports_proto(u16 src_port, u16 dst_port, u8 protocol)
{
    return ((u64)protocol << 32) | ((u64)dst_port << 16) | src_port;
}

static __always_inline void init_allow_key4(allow_key4_t *key, u32 src_ip, u32 dst_ip, u64 ports_proto)
{
    *key = (allow_key4_t){0};
    key->src_ip = src_ip;
    key->dst_ip = dst_ip;
    key->src_port = (u16)ports_proto;
    key->dst_port = (u16)(ports_proto >> 16);
    key->protocol = (u8)(ports_proto >> 32);
}

#ifdef ENABLE_IPV6
static __always_inline void init_allow_key6(allow_key6_t *key, const u128 *src_ip6, const u128 *dst_ip6, u64 ports_proto)
{
    *key = (allow_key6_t){0};
    memcpy(&key->src_ip6, src_ip6, sizeof(key->src_ip6));
    memcpy(&key->dst_ip6, dst_ip6, sizeof(key->dst_ip6));
    key->src_port = (u16)ports_proto;
    key->dst_port = (u16)(ports_proto >> 16);
    key->protocol = (u8)(ports_proto >> 32);
}
#endif

// The socket helpers consume only the selected address family. Initialize
// every byte of that member without clearing the unused IPv6 tail for IPv4.
static __always_inline void init_sock_tuple4(struct bpf_sock_tuple *tuple, u32 src, u32 dst,
                                             u16 sport, u16 dport)
{
    tuple->ipv4.saddr = src;
    tuple->ipv4.daddr = dst;
    tuple->ipv4.sport = sport;
    tuple->ipv4.dport = dport;
}

#ifdef ENABLE_IPV6
static __always_inline void init_sock_tuple6(struct bpf_sock_tuple *tuple, const u32 *src, const u32 *dst,
                                             u16 sport, u16 dport)
{
    memcpy(tuple->ipv6.saddr, src, sizeof(tuple->ipv6.saddr));
    memcpy(tuple->ipv6.daddr, dst, sizeof(tuple->ipv6.daddr));
    tuple->ipv6.sport = sport;
    tuple->ipv6.dport = dport;
}
#endif
