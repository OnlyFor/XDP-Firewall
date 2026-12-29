#include <xdp/utils/helpers.h>

#ifdef ENABLE_IP_RANGE_DROP
/**
 * Checks if the IPv4 address matches an active entry in the IP range drop LPM trie.
 *
 * @param ip The IPv4 address (network byte order).
 * @param now Current monotonic timestamp (ns).
 *
 * @return 1 on active match or 0 otherwise.
 */
static __always_inline int check_ip_range_drop(u32 ip, u64 now)
{
    const volatile u64 *val = lpm4_lookup_u64(&map_range_drop, ip);
    return val && ban_in_force(*val, now);
}

#ifdef ENABLE_IPV6
/**
 * Checks if the IPv6 address matches an active entry in the IPv6 range drop LPM trie.
 * Global __noinline subprogram keeps the 20-byte key off xdp_prog_main's stack frame.
 */
__noinline int check_ip6_range_drop(const u128 *src_ip6, u64 now)
{
    if (!src_ip6) return 0;
    const volatile u64 *val = lpm6_lookup_u64(&map_range_drop6, src_ip6);
    return val && ban_in_force(*val, now);
}
#endif
#endif
