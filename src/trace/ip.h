#pragma once

#include <trace/trace_types.h>
#include <common/ip_policy.h>

static __always_inline u16 read_be16(const u8 *p)
{
    return ((u16)p[0] << 8) | p[1];
}

// Called only with a complete Ethernet header. Keep capture and display in sync.
static __always_inline u32 trace_l3_offset(const u8 *p, u32 n, u16 *type)
{
    u32 off = 14;
    *type = read_be16(p + 12);
    while ((*type == 0x8100 || *type == 0x88a8) && off + 4 <= n && off + 4 <= TRACE_CAP_BYTES)
    {
        *type = read_be16(p + off + 2);
        off += 4;
    }
    return off;
}

#ifdef TRACE_CAPTURE
// Keep one prefix per family inline. Larger lists need at most two trie lookups.
static __always_inline int trace_endpoint(const trace_cfg_t *cfg, u32 family, const void *addr)
{
    trace_prefix_t key = {.family = family};
    if (family == TRACE_IPV4)
    {
        __builtin_memcpy(key.ip, addr, 4);
        if (!(cfg->multi & family)) return !((key.ip[0] ^ cfg->ip4) & cfg->mask4);
        key.prefix_len = 32 + 32;
    }
    else
    {
        __builtin_memcpy(key.ip, addr, 16);
        if (!(cfg->multi & family)) return match_ip6_masked(key.ip, cfg->ip6, cfg->mask6);
        key.prefix_len = 32 + 128;
    }
    return trace_prefix_lookup(&key);
}

static __always_inline int trace_endpoints(const trace_cfg_t *cfg, u32 family, const void *a, const void *b)
{
    return (cfg->families & family) && (trace_endpoint(cfg, family, a) || trace_endpoint(cfg, family, b));
}

static __always_inline int trace_packet_matches(const trace_cfg_t *cfg, const u8 *p, u32 n)
{
    if (n < 14 || n > TRACE_CAP_BYTES) return 0;
    u16 type;
    u32 off = trace_l3_offset(p, n, &type);
    p += off;
    if (type == 0x0800 && off + 20 <= n && p[0] >> 4 == 4)
        return trace_endpoints(cfg, TRACE_IPV4, p + 12, p + 16);
    if (type == 0x86dd && off + 40 <= n && p[0] >> 4 == 6)
        return trace_endpoints(cfg, TRACE_IPV6, p + 8, p + 24);
    if (type == 0x0806 && off + 28 <= n && read_be16(p + 2) == 0x0800 && p[4] == 6 && p[5] == 4)
        return trace_endpoints(cfg, TRACE_IPV4, p + 14, p + 24);
    return 0;
}
#endif
