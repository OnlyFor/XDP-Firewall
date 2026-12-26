#pragma once

#include <common/int_types.h>

// XDP tests a single address (/32). Audit can reject a whole rule prefix
// only if every address it covers belongs to a rejected range.
#define IPV4_STAGE1_BOGON(src, src_bits, dst, dst_bits) \
    (((src_bits) >= 8 && (src) == 0) || ((dst_bits) >= 8 && (dst) == 0) || \
     ((src_bits) >= 8 && (src) == 127) || ((dst_bits) >= 8 && (dst) == 127) || \
     ((src_bits) >= 3 && (src) >= 224))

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
