#pragma once

#include <common/all.h>
#include <common/ip_policy.h>

#include <linux/bpf.h>

#include <xdp/xdp_helpers.h>
#include <xdp/prog_dispatcher.h>

#ifdef __LIBXDP_STATIC__
#include <bpf_helpers.h>
#else
#include <bpf/bpf_helpers.h>
#endif

#if defined(USE_BPF_FOR) && defined(__bpf__) && !defined(HAVE_BPF_ITER_NUM)
#if defined(XDPFW_BPF_ITER_NUM_PROBED) || !defined(__BPF_FUNC_MAPPER_APPLY)
// Fallback when active UAPI <linux/bpf.h> predates Linux 6.4 open-coded iterators.
struct bpf_iter_num {
    __u64 __opaque[1];
} __attribute__((aligned(8)));
#endif
#endif

#include <xdp/utils/maps.h>

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
static __always_inline void record_log_drop(void)
{
    u32 zero = 0;
    stats_t *stats = bpf_map_lookup_elem(&map_stats, &zero);
    if (stats) stats->log_dropped++;
}
#endif

#ifdef ENABLE_ARP_FILTER
static __always_inline int is_arp_filter_enabled(void)
{
#ifdef ENABLE_RODATA_MY_IP
    if (xdp_rodata_cfg.my_ip_overflow)
    // Keep map_arp_enabled as a fail-open gate when overflowed (eliminated by JIT when 0).
    {
        u32 zero = 0;
        const u32 *arp_enabled = bpf_map_lookup_elem(&map_arp_enabled, &zero);
        return (arp_enabled && *arp_enabled);
    }
    return xdp_rodata_cfg.arp_enabled != 0;
#else
    u32 zero = 0;
    const u32 *arp_enabled = bpf_map_lookup_elem(&map_arp_enabled, &zero);
    return (arp_enabled && *arp_enabled);
#endif
}

static __always_inline int is_my_ip4(u32 ip)
{
#ifdef ENABLE_RODATA_MY_IP
#pragma unroll
    for (u32 i = 0; i < RODATA_MAX_MY_IPS; i++)
    {
        if (xdp_rodata_cfg.my_ip_cnt > i && ip == xdp_rodata_cfg.my_ips[i])
            return 1;
    }
    if (xdp_rodata_cfg.my_ip_overflow)
        return bpf_map_lookup_elem(&map_my_ip, &ip) != NULL;
    return 0;
#else
    return bpf_map_lookup_elem(&map_my_ip, &ip) != NULL;
#endif
}
#endif

#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
static __always_inline int is_ndp_filter_enabled(void)
{
#ifdef ENABLE_RODATA_MY_IP
    if (xdp_rodata_cfg.my_ip6_overflow)
    // Keep map_ndp_enabled as a fail-open gate when overflowed (eliminated by JIT when 0).
    {
        u32 zero = 0;
        const u32 *ndp_enabled = bpf_map_lookup_elem(&map_ndp_enabled, &zero);
        return (ndp_enabled && *ndp_enabled);
    }
    return xdp_rodata_cfg.ndp_enabled != 0;
#else
    u32 zero = 0;
    const u32 *ndp_enabled = bpf_map_lookup_elem(&map_ndp_enabled, &zero);
    return (ndp_enabled && *ndp_enabled);
#endif
}

static __always_inline int is_my_ip6(const u128 *ip6_ptr)
{
#ifdef ENABLE_RODATA_MY_IP
    xdp_rodata_ip6_t ip6;
    __builtin_memcpy(&ip6, ip6_ptr, sizeof(ip6));
#pragma unroll
    for (u32 i = 0; i < RODATA_MAX_MY_IP6S; i++)
    {
        if (xdp_rodata_cfg.my_ip6_cnt > i &&
            ip6.lo == xdp_rodata_cfg.my_ip6s[i].lo &&
            ip6.hi == xdp_rodata_cfg.my_ip6s[i].hi)
            return 1;
    }
    if (xdp_rodata_cfg.my_ip6_overflow)
        return bpf_map_lookup_elem(&map_my_ip6, &ip6) != NULL;
    return 0;
#else
    return bpf_map_lookup_elem(&map_my_ip6, ip6_ptr) != NULL;
#endif
}
#endif

#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)

// Sentinel return value for XDP pipeline stage helpers meaning "no final verdict yet;
// continue to the next stage" (distinct from all non-negative enum xdp_action values).
#define XDP_CONTINUE (-1)

#ifndef __noinline
#define __noinline __attribute__((noinline))
#endif

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define htons(x) ((__be16)___constant_swab16((x)))
#define ntohs(x) ((__be16)___constant_swab16((x)))
#define htonl(x) ((__be32)___constant_swab32((x)))
#define ntohl(x) ((__be32)___constant_swab32((x)))
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define htons(x) (x)
#define ntohs(x) (x)
#define htonl(x) (x)
#define ntohl(x) (x)
#endif

#ifndef memcpy
#define memcpy(dest, src, n) __builtin_memcpy((dest), (src), (n))
#endif

static __always_inline const u8 *lpm4_lookup_u8(void *map, u32 ip)
{
    lpm_trie_key_t key = {.prefix_len = 32, .data = ip};
    return bpf_map_lookup_elem(map, &key);
}

static __always_inline const volatile u64 *lpm4_lookup_u64(void *map, u32 ip)
{
    lpm_trie_key_t key = {.prefix_len = 32, .data = ip};
    return bpf_map_lookup_elem(map, &key);
}

#ifdef ENABLE_IPV6
static __always_inline const u8 *lpm6_lookup_u8(void *map, const u128 *ip6)
{
    lpm_trie_key6_t key = {.prefix_len = 128};
    __builtin_memcpy(key.data, ip6, sizeof(key.data));
    return bpf_map_lookup_elem(map, &key);
}

static __always_inline const volatile u64 *lpm6_lookup_u64(void *map, const u128 *ip6)
{
    lpm_trie_key6_t key = {.prefix_len = 128};
    __builtin_memcpy(key.data, ip6, sizeof(key.data));
    return bpf_map_lookup_elem(map, &key);
}
#endif

#ifdef ENABLE_IP_RANGE_DROP
static __always_inline int check_ip_range_drop(u32 ip, u64 now);
#ifdef ENABLE_IPV6
__noinline int check_ip6_range_drop(const u128 *src_ip6, u64 now);
#endif
#endif

// The source file is included directly below instead of compiled and linked as an object because when linking, there is no guarantee the compiler will inline the function (which is crucial for performance).
// I'd prefer not to include the function logic inside of the header file.
// More Info: https://stackoverflow.com/questions/24289599/always-inline-does-not-work-when-function-is-implemented-in-different-file
#include "helpers.c"

// Read the selector once per decision. A second read after the loop detects
// reuse of a bank by consecutive updates while a packet was scanning it.
static __always_inline u32 policy_generation(void)
{
#ifdef ENABLE_FILTERS
    u32 zero = 0;
    const volatile u32 *gen = bpf_map_lookup_elem(&map_policy, &zero);
    return gen ? *gen : 0;
#else
    return 0;
#endif
}

// Native BPF_LOAD_ACQ / BPF_STORE_REL require Linux 6.15+ and Clang 21+.
// On older toolchains or when disabled, fall back to volatile + barrier / xchg.
#if defined(__bpf__) && !defined(DISABLE_BPF_ACQ_REL) && defined(__clang_major__) && (__clang_major__ >= 21) && (__BPF_CPU_VERSION__ >= 4)
static __always_inline u64 xdp_load_acq_u64(const volatile u64 *ptr)
{
    return __atomic_load_n((const u64 *)ptr, __ATOMIC_ACQUIRE);
}
static __always_inline void xdp_store_rel_u64(volatile u64 *ptr, u64 val)
{
    __atomic_store_n((u64 *)ptr, val, __ATOMIC_RELEASE);
}
#else
static __always_inline u64 xdp_load_acq_u64(const volatile u64 *ptr)
{
    u64 val = *ptr;
    barrier();
    return val;
}
static __always_inline void xdp_store_rel_u64(volatile u64 *ptr, u64 val)
{
    __sync_lock_test_and_set(ptr, val);
}
#endif

static __always_inline int allow_valid_gen(const allow_value_t *entry, u64 now, u32 gen)
{
    if (!entry || xdp_load_acq_u64(&entry->generation) != gen)
        return 0;
    return *(const volatile u64 *)&entry->expires > now;
}

static __always_inline int allow_valid(const allow_value_t *entry, u64 now)
{
    return allow_valid_gen(entry, now, policy_generation());
}

static __always_inline int outbound_shield_valid(const shield_value_t *peer, u64 now)
{
    return peer && *(const volatile u64 *)&peer->outbound_expires > now;
}

static __always_inline int inbound_shield_valid(const shield_value_t *peer, u64 now)
{
    return peer && allow_valid(&peer->inbound, now) &&
           *(const volatile u64 *)&peer->inbound.admission_id != 0;
}

static __always_inline int shield_valid(const shield_value_t *peer, u64 now)
{
    return outbound_shield_valid(peer, now) || inbound_shield_valid(peer, now);
}

static __always_inline int has_outbound_ip_shield(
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
        return outbound_shield_valid(allow_exp, now);
    }
#ifdef ENABLE_IPV6
    else if (iph6)
    {
        shield_value_t *allow_exp6 = bpf_map_lookup_elem(&map_allow_ip6, src_ip6);
        return outbound_shield_valid(allow_exp6, now);
    }
#endif
    return 0;
}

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

#ifdef ENABLE_ALLOW_CACHE
// A successful source ban invalidates every UDP tuple, regardless of
// which protocol triggered it. Leave the rate window and both shields alone.
static __always_inline void revoke_udp_admission(void *map, const void *key)
{
    udp_admission_t *source = bpf_map_lookup_elem(map, key);
    if (source) __sync_lock_test_and_set(&source->udp_id, 0);
}
#endif

#ifdef ENABLE_SOCKOPS
static __always_inline u64 sockops_netns(void)
{
    u32 zero = 0;
    u64 *ns = bpf_map_lookup_elem(&map_sockops_active, &zero);
    return ns ? *ns : 0;
}
#endif

#include <xdp/utils/pps_rl.h>
#include <xdp/utils/tuple.h>
#include <xdp/utils/block.h>
#include <xdp/utils/inbound.h>
#include <xdp/utils/outbound.h>
