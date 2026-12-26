#include <xdp/utils/helpers.h>

#ifdef ENABLE_IP_RANGE_DROP
/**
 * Checks if the IPv4 address matches the IP range drop LPM trie.
 *
 * @param ip The IPv4 address (network byte order).
 *
 * @return 1 on match or 0 otherwise.
 */
static __always_inline int check_ip_range_drop(u32 ip)
{
    lpm_trie_key_t key = {.prefix_len = 32, .data = ip};
    return bpf_map_lookup_elem(&map_range_drop, &key) != NULL;
}

#ifdef ENABLE_IPV6
/**
 * Checks if the IPv6 address matches the IPv6 range drop LPM trie.
 * Global __noinline subprogram keeps the 20-byte key off xdp_prog_main's stack frame.
 */
__noinline int check_ip6_range_drop(const u128 *src_ip6)
{
    if (!src_ip6) return 0;
    lpm_trie_key6_t key = {.prefix_len = 128};
    __builtin_memcpy(key.data, src_ip6, sizeof(key.data));
    return bpf_map_lookup_elem(&map_range_drop6, &key) != NULL;
}
#endif
#endif
