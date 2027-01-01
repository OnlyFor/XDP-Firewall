#pragma once

#include <trace/trace_types.h>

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

static __always_inline int trace_ip4(const trace_cfg_t *cfg, const void *a, const void *b)
{
    return cfg->family == 4 && (!__builtin_memcmp(a, cfg->ip, 4) || !__builtin_memcmp(b, cfg->ip, 4));
}

static __always_inline int trace_ip6(const trace_cfg_t *cfg, const void *a, const void *b)
{
    return cfg->family == 6 && (!__builtin_memcmp(a, cfg->ip, 16) || !__builtin_memcmp(b, cfg->ip, 16));
}

static __always_inline int trace_packet_matches(const trace_cfg_t *cfg, const u8 *p, u32 n)
{
    if (n < 14 || n > TRACE_CAP_BYTES) return 0;
    u16 type;
    u32 off = trace_l3_offset(p, n, &type);
    p += off;
    if (type == 0x0800 && off + 20 <= n && p[0] >> 4 == 4)
        return trace_ip4(cfg, p + 12, p + 16);
    if (type == 0x86dd && off + 40 <= n && p[0] >> 4 == 6)
        return trace_ip6(cfg, p + 8, p + 24);
    if (type == 0x0806 && off + 28 <= n && read_be16(p + 2) == 0x0800 && p[4] == 6 && p[5] == 4)
        return trace_ip4(cfg, p + 14, p + 24);
    return 0;
}
