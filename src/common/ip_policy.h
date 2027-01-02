#pragma once

#include <common/config.h>
#include <common/int_types.h>

#ifdef ENABLE_IPV6_PREFIX64_TRACKING
typedef u64 ipv6_track_key_t;
#else
typedef u128 ipv6_track_key_t;
#endif
_Static_assert(sizeof(u128) >= sizeof(ipv6_track_key_t),
               "ipv6_track_key_t must be a prefix of u128 for zero-copy BPF map lookups");

static __always_inline ipv6_track_key_t ipv6_track_key(const void *ip6)
{
    ipv6_track_key_t k;
    __builtin_memcpy(&k, ip6, sizeof(k));
    return k;
}

// XDP tests a single address (/32). Audit can reject a whole rule prefix
// only if every address it covers belongs to a rejected range.
#define IPV4_STAGE1_BOGON(src, src_bits, dst, dst_bits) \
    (((src_bits) >= 8 && (src) == 0) || ((dst_bits) >= 8 && (dst) == 0) || \
     ((src_bits) >= 8 && (src) == 127) || ((dst_bits) >= 8 && (dst) == 127) || \
     ((src_bits) >= 3 && (src) >= 224))

// Shared by XDP single-IP auto-bans and userspace /24 subnet escalation.
// All covered ranges are /8../16 aligned, so checking the top two octets is exact
// for both individual IPv4 addresses and IPv4 /24 prefixes.
static __always_inline int is_non_blockable_ipv4_octets(u8 b0, u8 b1)
{
    return b0 == 0 ||                                    // 0.0.0.0/8
           b0 == 10 ||                                   // 10.0.0.0/8
           (b0 == 100 && b1 >= 64 && b1 <= 127) ||       // 100.64.0.0/10 CGNAT
           b0 == 127 ||                                  // 127.0.0.0/8
           (b0 == 169 && b1 == 254) ||                   // 169.254.0.0/16 link-local/metadata
           (b0 == 172 && b1 >= 16 && b1 <= 31) ||        // 172.16.0.0/12
           (b0 == 192 && b1 == 168) ||                   // 192.168.0.0/16
           b0 >= 224;                                    // multicast/reserved/broadcast
}

// Shared by XDP single-IPv6 auto-bans and userspace /64 subnet escalation.
// Covers ::/8 (unspecified/loopback/IPv4-mapped) and fc00::/6 (ULA, link-local, multicast).
static __always_inline int is_non_blockable_ipv6_msb(u8 b0)
{
    return b0 == 0 || b0 >= 0xfc;
}

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define IPV6_LOOPBACK_WORD3 0x01000000U
#else
#define IPV6_LOOPBACK_WORD3 0x00000001U
#endif

// True when a 4-byte network-order IPv4 address is unspecified (0/8) or loopback (127/8).
static __always_inline int is_ipv4_unspec_or_loopback(u32 addr)
{
    u8 b0 = *((const u8 *)&addr);
    return b0 == 0U || b0 == 127U;
}

// True when a 16-byte network-order IPv6 address is unspecified (::) or loopback (::1).
static __always_inline int is_ipv6_unspec_or_loopback(const u32 a[4])
{
    return !(a[0] | a[1] | a[2]) && (a[3] == 0 || a[3] == IPV6_LOOPBACK_WORD3);
}

static __always_inline u32 ipv4_mask_be(u8 cidr)
{
    if (!cidr || cidr > 32) return 0;
    u32 mask = ~0U << (32 - cidr);
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap32(mask);
#else
    return mask;
#endif
}

// Both IPv4 addresses are in network byte order. Ignore host bits on either side.
static __always_inline int is_ip_in_range(u32 ip, u32 net, u8 cidr)
{
    if (cidr == 0) return 1;
    if (cidr > 32) return 0;
    return !((ip ^ net) & ipv4_mask_be(cidr));
}

// Clear host bits beyond cidr (0..128) in a 16-byte network-order IPv6 address.
static __always_inline void ipv6_mask_prefix(u8 data[16], u8 cidr)
{
    if (cidr >= 128) return;
    u8 full = cidr >> 3;
    u8 rem = cidr & 7;
    if (rem) data[full++] &= (u8)(0xFFU << (8 - rem));
    for (u8 i = full; i < 16; i++) data[i] = 0;
}

static __always_inline u64 ipv6_mask64_be(u8 bits)
{
    if (!bits) return 0;
    u64 mask = bits >= 64 ? ~0ULL : (~0ULL << (64 - bits));
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap64(mask);
#else
    return mask;
#endif
}

// Fill a 16-byte network-order IPv6 bitmask for cidr (0..128).
static __always_inline void ipv6_fill_mask(u32 mask[4], u8 cidr)
{
    u64 hi = ipv6_mask64_be(cidr);
    u64 lo = cidr > 64 ? ipv6_mask64_be((u8)(cidr - 64)) : 0;
    __builtin_memcpy(mask, &hi, sizeof(hi));
    __builtin_memcpy(mask + 2, &lo, sizeof(lo));
}

// Masked 128-bit IPv6 prefix match (precomputed network-order mask; 32-bit word checks keep bpf_for stack tight).
static __always_inline int match_ip6_masked(const u32 ip[4], const u32 net[4], const u32 mask[4])
{
    return !(((ip[0] ^ net[0]) & mask[0]) |
             ((ip[1] ^ net[1]) & mask[1]) |
             ((ip[2] ^ net[2]) & mask[2]) |
             ((ip[3] ^ net[3]) & mask[3]));
}
