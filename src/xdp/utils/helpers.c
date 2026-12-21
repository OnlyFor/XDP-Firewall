#include <xdp/utils/helpers.h>

#ifdef ENABLE_IP_RANGE_DROP
/**
 * Checks if the IP is in the IP range drop map.
 *
 * @param ip The IP address.
 *
 * @return 1 on yes or 0 on no.
 */
static __always_inline int check_ip_range_drop(u32 ip)
{
    lpm_trie_key_t key = {0};
    key.prefix_len = 32;
    key.data = ip;

    const u64 *entry = bpf_map_lookup_elem(&map_range_drop, &key);

    if (entry)
    {
        u32 bit_mask = *entry >> 32;
        u32 prefix = *entry & 0xFFFFFFFF;

        // Check if matched.
        if ((ip & bit_mask) == prefix)
        {
            return 1;
        }
    }

    return 0;
}
#endif
