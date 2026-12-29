#pragma once

#include <common/ip_policy.h>
#include <loader/utils/xdp.h>

typedef struct
{
    lpm_key_any_t key;
    u8 v6, hidden;
    u64 until;
} range_row_t;

static inline int lpm_prefix_covers(const void *parent, const void *child, int v6)
{
    if (v6)
    {
        const lpm_trie_key6_t *p = parent, *c = child;
        if (p->prefix_len > c->prefix_len) return 0;
        u32 bytes = p->prefix_len / 8;
        if (bytes && memcmp(p->data, c->data, bytes) != 0) return 0;
        u32 rem = p->prefix_len % 8;
        if (rem)
        {
            u8 mask = (u8)(0xFFU << (8 - rem));
            if ((p->data[bytes] & mask) != (c->data[bytes] & mask)) return 0;
        }
        return 1;
    }
    const lpm_trie_key_t *p = parent, *c = child;
    if (p->prefix_len > c->prefix_len) return 0;
    return (c->data & ipv4_mask_be(p->prefix_len)) == p->data;
}

// Canonical network bytes put ancestors before their contiguous descendants.
static inline int range4_cmp(const void *a, const void *b)
{
    const lpm_trie_key_t *x = a, *y = b;
    int d = memcmp(&x->data, &y->data, sizeof(x->data));
    return d ? d : (int)x->prefix_len - (int)y->prefix_len;
}

static inline int range6_cmp(const void *a, const void *b)
{
    const lpm_trie_key6_t *x = a, *y = b;
    int d = memcmp(&x->data, &y->data, sizeof(x->data));
    return d ? d : (int)x->prefix_len - (int)y->prefix_len;
}

static inline int range_order(const void *a, const void *b)
{
    const range_row_t *x = a, *y = b;
    if (x->v6 != y->v6) return x->v6 - y->v6;
    return x->v6 ? range6_cmp(&x->key.v6, &y->key.v6) : range4_cmp(&x->key.v4, &y->key.v4);
}

// Keep independent deadlines even when a longer-lived ancestor makes a
// temporary key redundant. Permanent coverage, in contrast, prunes it.
static inline size_t project_ranges(range_row_t *rows, size_t n, u64 now)
{
    if (n > 1) qsort(rows, n, sizeof(*rows), range_order);
    range_row_t *stack[129]; // /0 through /128, strictly increasing lengths
    size_t depth = 0, out = 0;
    for (size_t i = 0; i < n; )
    {
        range_row_t r = rows[i++];
        while (i < n && !range_order(&r, &rows[i]))
        {
            if (!rows[i].until || (r.until && rows[i].until > r.until)) r.until = rows[i].until;
            i++;
        }
        if (!ban_in_force(r.until, now)) continue;
        while (depth && (stack[depth-1]->v6 != r.v6 ||
                         !lpm_prefix_covers(&stack[depth-1]->key, &r.key, r.v6))) depth--;
        if (r.until && depth && !stack[depth-1]->until) continue;
        r.hidden = r.until && depth && r.until <= stack[depth-1]->until;
        rows[out] = r;
        if (!r.hidden) stack[depth++] = &rows[out];
        out++;
    }
    return out;
}
