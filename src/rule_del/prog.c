#include <common/all.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <loader/utils/xdp.h>
#include <loader/utils/blocks.h>
#include <loader/utils/config.h>

#include <time.h>
#include <rule_del/utils/cli.h>

enum sweep_kind { SHIELDS, FLOWS };
typedef union
{
    u128 ip;
    allow_key4_t v4;
#ifdef ENABLE_IPV6
    allow_key6_t v6;
#endif
} sweep_key_t;

static int stale_shield(const shield_value_t *peer, u64 now, u32 generation)
{
    return peer->outbound_expires <= now &&
           (!peer->inbound.admission_id || peer->inbound.expires <= now || peer->inbound.generation != generation);
}

// All four key formats begin with the source address. Prefetch before
// deletion and bound restarts if the LRU also evicts our next cursor.
static int sweep(int fd, const char *name, enum sweep_kind kind, int v6, int block,
                 int shield, int udp, u64 now, u32 generation)
{
#ifndef ENABLE_ALLOW_CACHE
    (void)udp;
#endif
    struct bpf_map_info info = {0};
    u32 len = sizeof(info);
    if (fd < 0 || bpf_obj_get_info_by_fd(fd, &info, &len) || !info.max_entries) return -1;
    u64 remaining = (u64)info.max_entries * 2;
    u64 active = 0, expired = 0, conflict = 0, changed = 0;
    sweep_key_t cur = {0}, next = {0};
    int found = bpf_map_get_next_key(fd, NULL, &cur);
    if (found && errno != ENOENT) return -1;
    while (!found)
    {
        if (!remaining--)
        {
            fprintf(stderr, "Incomplete sweep of %s due to concurrent eviction.\n", name);
            return -1;
        }
        found = bpf_map_get_next_key(fd, &cur, &next);
        if (found && errno != ENOENT) return -1;
        int stale = 0, remove = 0;
        union {
            allow_value_t flow;
            shield_value_t shield;
        } entry = {0}, current = {0};
        if (bpf_map_lookup_elem(fd, &cur, &entry))
        {
            if (errno != ENOENT) return -1;
            cur = next;
            continue;
        }
        if (kind == SHIELDS && entry.shield.inbound.generation == ALLOW_GENERATION_BUSY)
        {
            // A writer is installing a replacement grant.
            active++;
            cur = next;
            continue;
        }
        else if (kind == SHIELDS ? stale_shield(&entry.shield,
                                                        now > 5ULL * NANO_TO_SEC ? now - 5ULL * NANO_TO_SEC : 0,
                                                        generation) :
                         now >= entry.flow.expires || entry.flow.generation != generation)
        {
            stale = 1;
        }
        else
        {
            int protocol = cur.v4.protocol;
#ifdef ENABLE_IPV6
            if (v6) protocol = cur.v6.protocol;
#endif
            u64 until;
            if (bpf_map_lookup_elem(block, &cur, &until))
            {
                if (errno != ENOENT) return -1;
            }
            else remove = ban_in_force(until, now);
#ifdef ENABLE_ALLOW_CACHE
            if (!remove && kind == FLOWS && protocol == IPPROTO_UDP)
            {
                udp_admission_t source;
                if (bpf_map_lookup_elem(udp, &cur, &source))
                {
                    if (errno != ENOENT) return -1;
                    remove = 1;
                }
                else remove = !source.udp_id || entry.flow.admission_id != source.udp_id;
            }
#endif
            if (!remove && kind == FLOWS && protocol == IPPROTO_TCP)
            {
                shield_value_t peer;
                if (bpf_map_lookup_elem(shield, &cur, &peer))
                {
                    if (errno != ENOENT) return -1;
                    remove = 1;
                }
                else remove = peer.inbound.generation != ALLOW_GENERATION_BUSY &&
                              (peer.inbound.expires <= now || peer.inbound.generation != generation ||
                               !entry.flow.admission_id || peer.inbound.admission_id != entry.flow.admission_id);
            }
        }
        if (remove || stale)
        {
            // The policy lock excludes CLI writers, but XDP may renew a
            // grant during the block/admission checks. Never delete a
            // replacement we can observe. Lookup + delete is not atomic.
            if (bpf_map_lookup_elem(fd, &cur, &current))
            {
                if (errno != ENOENT) return -1;
            }
            else if (memcmp(&entry, &current, kind == SHIELDS ? sizeof(entry.shield) : sizeof(entry.flow)))
                changed++;
            else if (!bpf_map_delete_elem(fd, &cur))
            {
                if (stale) expired++;
                else conflict++;
            }
            else if (errno != ENOENT) return -1;
        }
        else active++;
        cur = next;
    }
    printf("  [%s] active: %llu | expired_del: %llu | %s: %llu | changed: %llu\n", name, active, expired,
                kind == SHIELDS ? "blocked_del" : "orphan_del", conflict, changed);
    return 0;
}

enum { PREFIX_TOP = 10 };
typedef struct { u32 network, active, permanent; } prefix_row_t;

static int compare_prefix(const void *a, const void *b)
{
    u32 x = *(const u32 *)a, y = *(const u32 *)b;
    return (x > y) - (x < y);
}

static unsigned rank_prefixes(block_prefix_sample_t *sample, prefix_row_t top[PREFIX_TOP])
{
    qsort(sample->entries, sample->count, sizeof(u32), compare_prefix);
    unsigned count = 0;
    for (u32 i = 0; i < sample->count;)
    {
        prefix_row_t row = {.network = sample->entries[i] & ~1u};
        do
        {
            row.active++;
            row.permanent += sample->entries[i++] & 1;
        } while (i < sample->count && (sample->entries[i] & ~1u) == row.network);

        // Equal counts keep the ascending network order from the sort.
        unsigned pos = 0;
        while (pos < count && top[pos].active >= row.active) pos++;
        if (pos == PREFIX_TOP) continue;
        if (count < PREFIX_TOP) count++;
        for (unsigned j = count - 1; j > pos; j--) top[j] = top[j - 1];
        top[pos] = row;
    }
    return count;
}

static void print_prefix_stats(block_prefix_sample_t *sample, const char *when)
{
    prefix_row_t top[PREFIX_TOP];
    unsigned count = rank_prefixes(sample, top);
    if (!count)
    {
        printf("  No active IPv4 bans sampled %s.\n", when);
        return;
    }
    u32 covered = 0;
    for (unsigned i = 0; i < count; i++) covered += top[i].active;
    printf("  Top %u IPv4 /24 prefixes cover %u/%u active bans sampled %s (%.2f%%)\n",
           count, covered, sample->count, when, covered * 100.0 / sample->count);
    printf("  %-18s %7s %10s %10s %9s\n", "Prefix", "Active", "Temporary", "Permanent", "Density");
    for (unsigned i = 0; i < count; i++)
    {
        prefix_row_t row = top[i];
        char prefix[INET_ADDRSTRLEN + 3];
        snprintf(prefix, sizeof(prefix), "%u.%u.%u.0/24",
                 row.network >> 24, (row.network >> 16) & 255, (row.network >> 8) & 255);
        printf("  %-18s %7u %10u %10u %8.2f%%\n", prefix, row.active,
               row.active - row.permanent, row.permanent, row.active * 100.0 / 256);
    }
}

#ifdef ENABLE_IPV6
typedef struct { u8 prefix[8]; u32 active, permanent; } prefix6_row_t;

static int compare_prefix6(const void *a, const void *b)
{
    const block_prefix6_entry_t *x = a, *y = b;
    return memcmp(x->prefix, y->prefix, sizeof(x->prefix));
}

static unsigned rank_prefixes6(block_prefix_sample_t *sample, prefix6_row_t top[PREFIX_TOP])
{
    qsort(sample->entries6, sample->count, sizeof(block_prefix6_entry_t), compare_prefix6);
    unsigned count = 0;
    for (u32 i = 0; i < sample->count;)
    {
        prefix6_row_t row = {.active = 0, .permanent = 0};
        memcpy(row.prefix, sample->entries6[i].prefix, sizeof(row.prefix));
        do
        {
            row.active++;
            row.permanent += sample->entries6[i++].permanent ? 1 : 0;
        } while (i < sample->count && !memcmp(sample->entries6[i].prefix, row.prefix, sizeof(row.prefix)));

        unsigned pos = 0;
        while (pos < count && top[pos].active >= row.active) pos++;
        if (pos == PREFIX_TOP) continue;
        if (count < PREFIX_TOP) count++;
        for (unsigned j = count - 1; j > pos; j--) top[j] = top[j - 1];
        top[pos] = row;
    }
    return count;
}

static void print_prefix6_stats(block_prefix_sample_t *sample, const char *when)
{
    prefix6_row_t top[PREFIX_TOP];
    unsigned count = rank_prefixes6(sample, top);
    if (!count)
    {
        printf("  No active IPv6 bans sampled %s.\n", when);
        return;
    }
    u32 covered = 0;
    for (unsigned i = 0; i < count; i++) covered += top[i].active;
    printf("  Top %u IPv6 /64 prefixes cover %u/%u active bans sampled %s (%.2f%%)\n",
           count, covered, sample->count, when, covered * 100.0 / sample->count);
    printf("  %-26s %7s %10s %10s %9s\n", "Prefix", "Active", "Temporary", "Permanent", "Share");
    for (unsigned i = 0; i < count; i++)
    {
        prefix6_row_t row = top[i];
        u8 addr[16] = {0};
        memcpy(addr, row.prefix, sizeof(row.prefix));
        char ip_buf[INET6_ADDRSTRLEN];
        char prefix[INET6_ADDRSTRLEN + 4];
        if (!inet_ntop(AF_INET6, addr, ip_buf, sizeof(ip_buf))) strcpy(ip_buf, "::");
        snprintf(prefix, sizeof(prefix), "%s/64", ip_buf);
        printf("  %-26s %7u %10u %10u %8.2f%%\n", prefix, row.active,
               row.active - row.permanent, row.permanent, row.active * 100.0 / sample->count);
    }
}
#endif

static int maintain_family(int v6, u64 now, u32 generation, const void *evict, block_prefix_sample_t *sample)
{
    const char *flow_name = PEER_PIN(allow, v6);
    const char *shield_name = PEER_PIN(allow_ip, v6);
    const char *block_name = PEER_PIN(block, v6);
    peer_maps_t m;
    if (open_peer_maps(&m, v6, 1))
    {
        int saved_errno = errno;
        perror("Cannot open pinned peer maps");
        if (saved_errno == ENOENT)
            fprintf(stderr, "Hint: ensure xdpfw is running with pin_maps = true.\n");
        return -1;
    }
    int ret = -1;
    if (evict)
    {
        int revoke = 1;
#if defined(ENABLE_ALLOW_CACHE) && !defined(ENABLE_PERCPU_LRU)
        u64 until;
        if (bpf_map_lookup_elem(m.block, evict, &until))
        {
            if (errno != ENOENT) goto out;
            revoke = 0;
        }
        else revoke = ban_in_force(until, now);
#endif
        u64 removed = 0;
        ret = retire_peer(&m, evict, revoke, 0, &removed);
        if (!ret)
        {
            printf("Removed %llu flow(s) from %s.\n", removed, flow_name);
            if (!revoke)
                printf("Note: IP is not blocked; UDP admission token was left intact (best-effort flow eviction).\n");
        }
        goto out;
    }
    block_gc_t gc = {0};
    if (collect_blocks(m.block, m.guard, v6, now, &gc, sample)) goto out;
    printf("  [%s] active: %llu/%u | permanent: %llu | expired_del: %llu | changed_or_busy: %llu | recovered: %llu\n",
           block_name, gc.active, gc.capacity, gc.permanent, gc.deleted, gc.skipped, gc.recovered);
    if (sweep(m.shield, shield_name, SHIELDS, v6, m.block, m.shield, m.udp, now, generation)) goto out;
    ret = sweep(m.flows, flow_name, FLOWS, v6, m.block, m.shield, m.udp, now, generation);
out:
    close_peer_maps(&m);
    return ret;
}

typedef struct
{
    u8 ip[16];
    u64 deadline;
} ban_list_row_t;

static int ban_list_cmp(const void *a, const void *b)
{
    const ban_list_row_t *ra = a;
    const ban_list_row_t *rb = b;
    int pa = ra->deadline == 0;
    int pb = rb->deadline == 0;
    if (pa != pb) return pb - pa;
    if (ra->deadline != rb->deadline) return ra->deadline < rb->deadline ? 1 : -1;
    return memcmp(ra->ip, rb->ip, sizeof(ra->ip));
}

// Keep the best limit rows from each full buffer. Later entries can
// still outrank them, including permanent bans at the end of a large map.
static void *grow_dump_rows(void *rows, u32 *count, u32 *cap, size_t size, u32 limit,
                            int (*cmp)(const void *, const void *))
{
    u32 bound = limit > 2048 ? limit * 2 : 4096;
    if (*cap >= bound)
    {
        qsort(rows, *count, size, cmp);
        *count = limit;
        return rows;
    }
    u32 next = *cap ? *cap * 2 : 64;
    if (next > bound) next = bound;
    void *grown = realloc(rows, (size_t)next * size);
    if (grown) *cap = next;
    else perror("Cannot allocate map dump");
    return grown;
}

static void format_ban_remaining(u64 deadline, u64 now, char *buf, size_t sz)
{
    if (deadline == 0)
    {
        snprintf(buf, sz, "permanent");
        return;
    }
    u64 sec = deadline > now ? (deadline - now) / NANO_TO_SEC : 0;
    if (sec == 0) sec = 1;
    if (sec < 60ULL)
        snprintf(buf, sz, "%llus", (unsigned long long)sec);
    else if (sec < 3600ULL)
        snprintf(buf, sz, "%llum%02llus", (unsigned long long)(sec / 60ULL), (unsigned long long)(sec % 60ULL));
    else if (sec < 86400ULL)
        snprintf(buf, sz, "%lluh%02llum", (unsigned long long)(sec / 3600ULL), (unsigned long long)((sec % 3600ULL) / 60ULL));
    else
        snprintf(buf, sz, "%llud%02lluh", (unsigned long long)(sec / 86400ULL), (unsigned long long)((sec % 86400ULL) / 3600ULL));
}

// Missing optional pins are not errors. Reuse the capacity from ABI validation.
static int open_dump_map(const char *name, int *fd, u32 *capacity)
{
    *fd = get_map_fd_pin_capacity(XDP_MAP_PIN_DIR, name, capacity);
    if (*fd >= 0) return 1;
    if (errno != ENOENT) return -1;
    printf("  [%s] not pinned\n", name);
    return 0;
}

static int dump_active_bans(int v6, u64 now, u32 limit, block_prefix_sample_t *sample, int *sample_pinned)
{
    if (sample) *sample = (block_prefix_sample_t){0};
    if (sample_pinned) *sample_pinned = 0;
    const char *name = PEER_PIN(block, v6);
    u32 capacity;
    int fd;
    int opened = open_dump_map(name, &fd, &capacity);
    if (opened <= 0) return opened;

    u32 *prefixes4 = NULL;
#ifdef ENABLE_IPV6
    block_prefix6_entry_t *prefixes6 = NULL;
#endif
    if (sample)
    {
        if (sample_pinned) *sample_pinned = 1;
        if (!v6) prefixes4 = calloc(capacity, sizeof(*prefixes4));
#ifdef ENABLE_IPV6
        else prefixes6 = calloc(capacity, sizeof(*prefixes6));
#endif
    }

    ban_list_row_t *rows = NULL;
    u32 count = 0, cap = 0;
    u64 total_active = 0, total_permanent = 0;
    u32 cursor = 0;
    block_batch_t batch = {0};
    int more = 1, ret = 0;
    size_t key_len = v6 ? 16 : 4;

    while (more > 0)
    {
        more = read_block_batch(fd, cursor, &batch);
        if (more < 0)
        {
            ret = -1;
            break;
        }
        for (u32 i = 0; i < batch.count; i++)
        {
            u64 dl = batch.deadlines[i];
            if (!ban_in_force(dl, now)) continue;
            if (!v6 && prefixes4 && total_active < capacity)
                prefixes4[total_active] = (ntohl(batch.keys.v4[i]) & ~0xffu) | (dl == 0 ? 1u : 0u);
#ifdef ENABLE_IPV6
            if (v6 && prefixes6 && total_active < capacity)
            {
                memcpy(prefixes6[total_active].prefix, &batch.keys.v6[i], sizeof(prefixes6[total_active].prefix));
                prefixes6[total_active].permanent = dl == 0 ? 1 : 0;
            }
#endif
            total_active++;
            if (dl == 0) total_permanent++;
            if (count == cap)
            {
                ban_list_row_t *grown = grow_dump_rows(rows, &count, &cap, sizeof(*rows), limit, ban_list_cmp);
                if (!grown) { ret = -1; break; }
                rows = grown;
            }
            memset(rows[count].ip, 0, sizeof(rows[count].ip));
            memcpy(rows[count].ip, v6 ? (const void *)&batch.keys.v6[i] : (const void *)&batch.keys.v4[i], key_len);
            rows[count].deadline = dl;
            count++;
        }
        if (ret) break;
        cursor = batch.next;
    }

    close(fd);
    if (ret)
    {
        free(prefixes4);
#ifdef ENABLE_IPV6
        free(prefixes6);
#endif
        free(rows);
        return -1;
    }

    if (sample)
    {
        if (!v6 && prefixes4 && total_active <= capacity)
            *sample = (block_prefix_sample_t){.entries = prefixes4, .count = (u32)total_active};
        else
            free(prefixes4);
#ifdef ENABLE_IPV6
        if (v6 && prefixes6 && total_active <= capacity)
            *sample = (block_prefix_sample_t){.entries6 = prefixes6, .count = (u32)total_active};
        else
            free(prefixes6);
#endif
    }

    if (total_active == 0)
    {
        printf("  [%s] active: 0\n", name);
        free(rows);
        return 0;
    }

    if (count > 1) qsort(rows, count, sizeof(*rows), ban_list_cmp);
    u32 shown = count < limit ? count : limit;
    printf("  [%s] active: %llu (permanent: %llu, showing %u):\n",
           name, (unsigned long long)total_active, (unsigned long long)total_permanent, shown);
    printf("    %-40s %s\n", "IP", "Remaining");
    for (u32 i = 0; i < shown; i++)
    {
        char ip_buf[INET6_ADDRSTRLEN];
        char rem_buf[32];
        if (!inet_ntop(v6 ? AF_INET6 : AF_INET, rows[i].ip, ip_buf, sizeof(ip_buf)))
            strcpy(ip_buf, v6 ? "::" : "0.0.0.0");
        format_ban_remaining(rows[i].deadline, now, rem_buf, sizeof(rem_buf));
        printf("    %-40s %s\n", ip_buf, rem_buf);
    }

    free(rows);
    return 0;
}

static int lpm_key_cmp(const lpm_key_any_t *a, const lpm_key_any_t *b, int v6)
{
    int c = v6 ? memcmp(a->v6.data, b->v6.data, sizeof(a->v6.data))
               : memcmp(&a->v4.data, &b->v4.data, sizeof(a->v4.data));
    if (c != 0) return c;
    u32 pa = v6 ? a->v6.prefix_len : a->v4.prefix_len;
    u32 pb = v6 ? b->v6.prefix_len : b->v4.prefix_len;
    return (pa > pb) - (pa < pb);
}

typedef struct
{
    lpm_key_any_t key;
    u8 trusted;
} trust_list_row_t;

static int trust_list_cmp4(const void *a, const void *b)
{
    const trust_list_row_t *ra = a, *rb = b;
    return lpm_key_cmp(&ra->key, &rb->key, 0);
}

static int trust_list_cmp6(const void *a, const void *b)
{
    const trust_list_row_t *ra = a, *rb = b;
    return lpm_key_cmp(&ra->key, &rb->key, 1);
}

// Probe once past a full trie for ENOENT. A moving trie may restart
// enumeration, in which case a partial ranking would be misleading.
static int next_dump_key(int fd, const char *name, u32 capacity, u64 index,
                         lpm_key_any_t *prev, lpm_key_any_t *cur)
{
    if (bpf_map_get_next_key(fd, index ? prev : NULL, cur) != 0)
        return errno == ENOENT ? 0 : -1;
    if (index >= capacity)
    {
        fprintf(stderr, "Map %s changed during enumeration, retry the dump.\n", name);
        return -1;
    }
    *prev = *cur;
    return 1;
}

static int dump_lpm_map(const char *name, int v6)
{
    u32 capacity;
    int fd;
    int opened = open_dump_map(name, &fd, &capacity);
    if (opened <= 0) return opened;

    lpm_key_any_t prev, cur;
    trust_list_row_t *entries = NULL;
    u32 found = 0, cap = 0;
    int ret;
    u64 index = 0;
    while ((ret = next_dump_key(fd, name, capacity, index++, &prev, &cur)) > 0)
    {
        u8 val = 0;
        if (bpf_map_lookup_elem(fd, &cur, &val) != 0)
        {
            if (errno != ENOENT) { ret = -1; break; }
            continue;
        }
        if (found == cap)
        {
            u32 next_cap = cap ? cap * 2 : 32;
            trust_list_row_t *grown = realloc(entries, (size_t)next_cap * sizeof(*entries));
            if (!grown) { perror("Cannot allocate trust dump"); ret = -1; break; }
            entries = grown;
            cap = next_cap;
        }
        entries[found++] = (trust_list_row_t){.key = cur, .trusted = val};
    }
    close(fd);
    if (ret)
    {
        free(entries);
        return -1;
    }
    if (found == 0)
    {
        printf("  [%s] entries: 0\n", name);
        free(entries);
        return 0;
    }
    if (found > 1) qsort(entries, found, sizeof(*entries), v6 ? trust_list_cmp6 : trust_list_cmp4);
    printf("  [%s] entries:\n", name);
    for (u32 i = 0; i < found; i++)
    {
        char cidr_buf[INET6_ADDRSTRLEN + 8];
        if (format_lpm_cidr(&entries[i].key, v6, cidr_buf, sizeof(cidr_buf)) != 0)
            strcpy(cidr_buf, v6 ? "::/0" : "0.0.0.0/0");
        printf("    %s%s\n", cidr_buf, entries[i].trusted ? "" : " (excluded)");
    }
    free(entries);
    return 0;
}

#ifdef ENABLE_IP_RANGE_DROP
typedef struct
{
    lpm_key_any_t key;
    u64 deadline;
} range_list_row_t;

static int range_list_cmp(const range_list_row_t *ra, const range_list_row_t *rb, int v6)
{
    int pa = ra->deadline == 0;
    int pb = rb->deadline == 0;
    if (pa != pb) return pb - pa;
    if (ra->deadline != rb->deadline) return ra->deadline < rb->deadline ? 1 : -1;
    return lpm_key_cmp(&ra->key, &rb->key, v6);
}

static int range_list_cmp4(const void *a, const void *b)
{
    return range_list_cmp(a, b, 0);
}

static int range_list_cmp6(const void *a, const void *b)
{
    return range_list_cmp(a, b, 1);
}

static int dump_range_drop_map(const char *name, int v6, u64 now, u32 limit)
{
    u32 capacity;
    int fd;
    int opened = open_dump_map(name, &fd, &capacity);
    if (opened <= 0) return opened;

    lpm_key_any_t prev, cur;
    range_list_row_t *rows = NULL;
    u32 count = 0, cap = 0;
    u64 active = 0, permanent = 0;
    int ret;
    u64 index = 0;
    while ((ret = next_dump_key(fd, name, capacity, index++, &prev, &cur)) > 0)
    {
        u64 val = 0;
        if (bpf_map_lookup_elem(fd, &cur, &val) != 0)
        {
            if (errno != ENOENT) { ret = -1; break; }
            continue;
        }
        if (!ban_in_force(val, now)) continue;
        active++;
        if (val == 0) permanent++;
        if (count == cap)
        {
            range_list_row_t *grown = grow_dump_rows(rows, &count, &cap, sizeof(*rows), limit,
                                                     v6 ? range_list_cmp6 : range_list_cmp4);
            if (!grown) { ret = -1; break; }
            rows = grown;
        }
        rows[count].key = cur;
        rows[count].deadline = val;
        count++;
    }
    close(fd);
    if (ret)
    {
        free(rows);
        return -1;
    }
    if (active == 0)
    {
        printf("  [%s] entries: 0\n", name);
        free(rows);
        return 0;
    }
    if (count > 1) qsort(rows, count, sizeof(*rows), v6 ? range_list_cmp6 : range_list_cmp4);
    u32 shown = count < limit ? count : limit;
    printf("  [%s] active entries (up to %u shown):\n", name, limit);
    printf("    %-44s %s\n", "CIDR", "Remaining");
    for (u32 i = 0; i < shown; i++)
    {
        char cidr_buf[INET6_ADDRSTRLEN + 8];
        char rem_buf[32];
        if (format_lpm_cidr(&rows[i].key, v6, cidr_buf, sizeof(cidr_buf)) != 0)
            strcpy(cidr_buf, v6 ? "::/0" : "0.0.0.0/0");
        format_ban_remaining(rows[i].deadline, now, rem_buf, sizeof(rem_buf));
        printf("    %-44s %s\n", cidr_buf, rem_buf);
    }
    printf("  [%s] total active: %llu (permanent: %llu, showing %u)\n",
           name, (unsigned long long)active, (unsigned long long)permanent, shown);
    free(rows);
    return 0;
}

static int sweep_pinned_range_map(const char *name, int v6, u64 now)
{
    int fd = get_map_fd_pin(XDP_MAP_PIN_DIR, name);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    // Reconcile any pending range transaction left by an interrupted writer before sweeping.
    int sync_rc = sync_pinned_ranges(fd, NULL, v6);
    if (sync_rc)
    {
        close(fd);
        return -1;
    }
    range_gc_t gc = {0};
    int rc = sweep_range_drops(fd, v6, now, &gc);
    close(fd);
    if (!rc)
        printf("  [%s] active: %llu/%d | permanent: %llu | expired_del: %llu\n",
               name, (unsigned long long)gc.active, MAX_IP_RANGES,
               (unsigned long long)gc.permanent, (unsigned long long)gc.deleted);
    return rc;
}
#endif

int main(int argc, char *argv[])
{
    int ret;

    // Parse command line.
    cli_t cli = {0};
    cli.cfg_file = CONFIG_DEFAULT_PATH;

    parse_cli(&cli, argc, argv);

    if (!cli.help)
    {
        printf("Parsed command line...\n");
    } else
    {
        printf("Usage: xdpfw-del [OPTIONS]\n\n");
        printf("OPTIONS:\n");
        printf("  -c, --cfg         The path to the config file (default /etc/xdpfw/xdpfw.conf).\n");
        printf("  -s, --save        Saves the new config to disk (default in mode 0; optional in mode 1).\n");
        printf("  --ephemeral       Update live filters without saving to disk (mode 0 only; conflicts with -s).\n");
        printf("  -m, --mode        The mode to use (0 = filters, 1 = IP range drop, 2 = IP block map, 3 = GC & stats all maps, 4 = IP allow map, 5 = read-only live map dump).\n");
        printf("  -p, --prefix-stats  Show top 10 IPv4 /24 and IPv6 /64 prefixes by active bans (modes 3 and 5).\n");
        printf("  -n, --limit       Max active bans to display per family in mode 5 (default 50, range 1..100000).\n");
        printf("  -i, --idx         The filters index to remove when using filters mode (0) (index starts from 1; retrieve index using xdpfw -l).\n");
        printf("  -d, --ip          IPv4/IPv6 CIDR range (mode 1) or source IP (modes 2 and 4).\n");
        printf("  -v, --v6          Parse the source IP as IPv6 (modes 2 and 4).\n");
        printf("  -h, --help        Display this help message.\n");

        return EXIT_SUCCESS;
    }

    // Check for config file path.
    if ((cli.save || cli.mode == 0) && (!cli.cfg_file || strlen(cli.cfg_file) < 1))
    {
        fprintf(stderr, "[ERROR] CFG file not specified or empty. This is required for current mode or options set.\n");

        return EXIT_FAILURE;
    }

    // Serialize write/GC/eviction transactions. Mode 5 is strictly read-only.
    int policy_lock = -1;
    if (cli.mode != 5)
    {
        policy_lock = lock_policy();
        if (policy_lock < 0) return EXIT_FAILURE;
    }

    // Load config.
    config__t cfg = {0};

    if (cli.save || cli.mode == 0)
    {
        if ((ret = load_cli_cfg(&cfg, cli.cfg_file)) != 0)
        {
            fprintf(stderr, "[ERROR] Failed to load config at '%s' (%d)\n", cli.cfg_file, ret);

            return EXIT_FAILURE;
        }

        printf("Loaded config...\n");
    }

    // Handle filters mode.
    if (cli.mode == 0)
    {
        printf("Using filters mode (0)...\n");
        if (!cli.save) warn_unsaved_filters(cli.cfg_file);

        // Check index.
        if (cli.idx < 1 || cli.idx > MAX_FILTERS || !cfg.filters[cli.idx - 1].set)
        {
            fprintf(stderr, "Invalid filter index. Index must start from 1.\n");

            return EXIT_FAILURE;
        }

        int cfg_idx = cli.idx - 1;
        // A saved list closes the gap (including disabled rules). Match
        // its indices before publication so the next reload is a no-op.
        set_filter_defaults(&cfg.filters[cfg_idx]);
        if (cli.save)
        {
            cfg.filters_cnt--;
            memmove(&cfg.filters[cfg_idx], &cfg.filters[cfg_idx + 1],
                    (cfg.filters_cnt - cfg_idx) * sizeof(cfg.filters[0]));
            cfg.filters[cfg.filters_cnt] = (filter_rule_cfg_t){0};
        }

        if (publish_cli_filters(cli.cfg_file, cli.save, &cfg, 0)) return EXIT_FAILURE;
        cli.save = 0;
    }
    // Handle IP range drop mode.
    else if (cli.mode == 1)
    {
        printf("Using IP range drop mode (1)...\n");

        // Make sure IP range is specified.
        if (!cli.ip)
        {
            fprintf(stderr, "No IP address or range specified. Please set an IP range using -d, --ip arguments.\n");

            return EXIT_FAILURE;
        }

        int is_v6 = 0;
        lpm_key_any_t range_key;
        int parse_rc = parse_drop_range_key(cli.ip, &is_v6, &range_key);
        if (parse_rc != 0)
        {
            fprintf(stderr, parse_rc == -EAFNOSUPPORT ? "IPv6 range drops require ENABLE_IPV6.\n"
                                                      : "Invalid IP range: %s\n", cli.ip);
            return EXIT_FAILURE;
        }

        const char *map_name = PEER_PIN(range_drop, is_v6);
        int map_range_drop = get_map_fd_pin(XDP_MAP_PIN_DIR, map_name);

        if (map_range_drop < 0)
        {
            fprintf(stderr, "Failed to retrieve '%s' BPF map FD.\n", map_name);

            return EXIT_FAILURE;
        }

        printf("Using '%s' FD => %d.\n", map_name, map_range_drop);

        int previous_count = cfg.drop_ranges_cnt;
        if (cli.save && edit_config_range(&cfg, cli.ip, 0))
        {
            fprintf(stderr, "Cannot remove IP range from config.\n");
            close(map_range_drop);
            return EXIT_FAILURE;
        }
        int had_save = cli.save;
        if (cli.save && cfg.drop_ranges_cnt == previous_count)
        {
            cli.save = 0;
        }

        cfg_save_staged_t staged_cfg = {0};
        if (cli.save && prepare_cli_cfg(&cfg, cli.cfg_file, &staged_cfg) != CFG_SAVED)
        {
            close(map_range_drop);
            return EXIT_FAILURE;
        }

        // A prior live-only delete or failed save can leave a file-only prefix.
        u64 old_val = 0;
        int temporary = edit_pinned_range(map_range_drop, &range_key, is_v6, 0, &old_val);
        int deleted_live = 0;
        if (temporary < 0 && temporary != -ENOENT)
        {
            abort_cfg_save(&staged_cfg);
            fprintf(stderr, "Cannot reconcile range deletion (%d).\n", temporary);
            close(map_range_drop);
            return EXIT_FAILURE;
        }
        if (temporary <= 0 && (ret = edit_range_drop_key(map_range_drop, &range_key, 0)) != 0)
        {
            if (errno != ENOENT || !cli.save)
            {
                abort_cfg_save(&staged_cfg);
                fprintf(stderr, "Error deleting range from BPF map (%d).\n", ret);
                close(map_range_drop);
                return EXIT_FAILURE;
            }
            printf("Range '%s' already absent from live map. Removing from config.\n", cli.ip);
        }
        else
        {
            deleted_live = 1;
            printf("Removed IP range '%s'...\n", cli.ip);
        }
        if (!had_save)
        {
            fprintf(stderr, "[WARNING] Updated live ip_drop_ranges without -s/--save; "
                            "next reload or restart will restore any static entries present in '%s'.\n", cli.cfg_file);
        }
        else if (!cli.save)
        {
            if (cfg.drop_ranges_file && *cfg.drop_ranges_file)
                fprintf(stderr, "[WARNING] Range '%s' is not in inline ip_drop_ranges of '%s' "
                                "(it may come from ip_drop_ranges_file '%s'); only the live map was updated, "
                                "and next reload or restart will restore it unless removed from the external file.\n",
                        cli.ip, cli.cfg_file, cfg.drop_ranges_file);
            else
                fprintf(stderr, "[WARNING] Range '%s' was not present in '%s'; only the live map was updated.\n",
                        cli.ip, cli.cfg_file);
        }
        if (cli.save)
        {
            enum cfg_save_result save_rc = commit_cli_cfg(cli.cfg_file, &staged_cfg);
            if (save_rc != CFG_SAVED)
            {
                if (save_rc == CFG_SAVE_FAILED && deleted_live)
                {
                    if (temporary > 0 ? edit_pinned_range(map_range_drop, &range_key, is_v6, old_val, NULL) > 0
                                      : edit_range_drop_key_exp(map_range_drop, &range_key, old_val) == 0)
                        fprintf(stderr, "Rolled back live ip_drop_ranges deletion after config save failure.\n");
                    else
                        fprintf(stderr, "[WARNING] Failed to roll back live ip_drop_ranges deletion; live map differs from '%s'.\n", cli.cfg_file);
                }
                close(map_range_drop);
                return EXIT_FAILURE;
            }
            cli.save = 0;
        }
        close(map_range_drop);
        if (deleted_live && checkpoint_pins(0))
        {
            fprintf(stderr, "Range deleted, but the persistent snapshot could not be refreshed.\n");
            return EXIT_FAILURE;
        }
    }
    // Handle block map mode.
    else if (cli.mode == 2)
    {
        printf("Using source IP block mode (2)...\n");

        if (!cli.ip)
        {
            fprintf(stderr, "No source IP address specified. Please set an IP using -d, --ip arguments.\n");

            return EXIT_FAILURE;
        }


        unsigned char ip[16] = {0};
        if (inet_pton(cli.v6 ? AF_INET6 : AF_INET, cli.ip, ip) != 1)
        {
            fprintf(stderr, "Invalid IP address '%s'.\n", cli.ip);
            return EXIT_FAILURE;
        }

        // The writer lock does not stop XDP. Keep the block in force while
        // revoking source grants. No tuple sweep is needed for unblocking.
        peer_maps_t maps;
        if (open_peer_maps(&maps, cli.v6, 0))
        {
            int saved_errno = errno;
            perror("Cannot remove block");
            if (saved_errno == ENOENT)
                fprintf(stderr, "Hint: ensure xdpfw is running with pin_maps = true.\n");
            return EXIT_FAILURE;
        }
        int removed = clear_manual_block(&maps, ip);
        close_peer_maps(&maps);
        // Guard release can fail after deletion. Refresh even on partial
        // failure so a removed ban cannot return from the old snapshot.
        int stale = checkpoint_pins(0);
        if (stale) fprintf(stderr, "Cannot refresh the persistent block snapshot.\n");
        if (removed != 1)
        {
            fprintf(stderr, "Block missing, changed, busy or cleanup failed. Check the current ban.\n");
            return EXIT_FAILURE;
        }
        if (stale) return EXIT_FAILURE;
        printf("Deleted IP '%s'...\n", cli.ip);
    }
    else if (cli.mode == 3)
    {
        u32 generation = 0;
#ifdef ENABLE_FILTERS
        u32 zero = 0;
        int policy = get_map_fd_pin(XDP_MAP_PIN_DIR, "map_policy");
        if (policy < 0)
        {
            int saved_errno = errno;
            perror("Cannot open pinned policy map");
            if (saved_errno == ENOENT)
                fprintf(stderr, "Hint: ensure xdpfw is running with pin_maps = true.\n");
            return EXIT_FAILURE;
        }
        int policy_err = bpf_map_lookup_elem(policy, &zero, &generation);
        close(policy);
        if (policy_err)
        {
            perror("Cannot read pinned policy generation");
            return EXIT_FAILURE;
        }
#endif
        u64 now = get_boot_nano_time();
        block_prefix_sample_t sample = {0};
#ifdef ENABLE_IPV6
        block_prefix_sample_t sample6 = {0};
#endif
        ret = !now || maintain_family(0, now, generation, NULL, cli.prefix_stats ? &sample : NULL);
#ifdef ENABLE_IPV6
        if (!ret) ret = maintain_family(1, now, generation, NULL, cli.prefix_stats ? &sample6 : NULL);
#endif
#ifdef ENABLE_IP_RANGE_DROP
        if (!ret) ret = sweep_pinned_range_map(PEER_PIN(range_drop, 0), 0, now);
#ifdef ENABLE_IPV6
        if (!ret) ret = sweep_pinned_range_map(PEER_PIN(range_drop, 1), 1, now);
#endif
#endif
        // The report owns a private copy. Never hold up policy writers while sorting it.
        close(policy_lock);
        if (!ret && cli.prefix_stats)
        {
            if (sample.entries) print_prefix_stats(&sample, "during GC");
            else
            {
                fprintf(stderr, "GC completed, but IPv4 prefix statistics unavailable (allocation failed or sweep exceeded capacity).\n");
                ret = -1;
            }
#ifdef ENABLE_IPV6
            if (sample6.entries6) print_prefix6_stats(&sample6, "during GC");
            else
            {
                fprintf(stderr, "GC completed, but IPv6 prefix statistics unavailable (allocation failed or sweep exceeded capacity).\n");
                ret = -1;
            }
#endif
        }
        free(sample.entries);
#ifdef ENABLE_IPV6
        free(sample6.entries6);
#endif
        if (ret) return EXIT_FAILURE;
    }
    else if (cli.mode == 4)
    {
        unsigned char ip[16] = {0};
        if (!cli.ip || inet_pton(cli.v6 ? AF_INET6 : AF_INET, cli.ip, ip) != 1)
        {
            fprintf(stderr, "Specify a valid IP address using -d.\n");
            return EXIT_FAILURE;
        }
        u64 now = get_boot_nano_time();
        if (!now || maintain_family(cli.v6, now, 0, ip, NULL)) return EXIT_FAILURE;
    }
    else if (cli.mode == 5)
    {
        u64 now = get_boot_nano_time();
        if (!now) return EXIT_FAILURE;
        u32 limit = cli.limit ? (u32)cli.limit : 50U;
        block_prefix_sample_t sample = {0};
        int pinned4 = 0;
#ifdef ENABLE_IPV6
        block_prefix_sample_t sample6 = {0};
        int pinned6 = 0;
#endif
        ret = dump_active_bans(0, now, limit, cli.prefix_stats ? &sample : NULL, &pinned4);
#ifdef ENABLE_IPV6
        if (!ret) ret = dump_active_bans(1, now, limit, cli.prefix_stats ? &sample6 : NULL, &pinned6);
#endif
#ifdef ENABLE_IP_RANGE_DROP
        if (!ret) ret = dump_range_drop_map("map_range_drop", 0, now, limit);
#ifdef ENABLE_IPV6
        if (!ret) ret = dump_range_drop_map("map_range_drop6", 1, now, limit);
#endif
#endif
#ifdef ENABLE_FILTERS
        if (!ret) ret = dump_lpm_map("map_trusted_ip", 0);
#ifdef ENABLE_IPV6
        if (!ret) ret = dump_lpm_map("map_trusted_ip6", 1);
#endif
#endif
        if (!ret && cli.prefix_stats)
        {
            if (pinned4)
            {
                if (sample.entries) print_prefix_stats(&sample, "in live map");
                else
                {
                    fprintf(stderr, "IPv4 prefix statistics unavailable (allocation failed or sweep exceeded capacity).\n");
                    ret = -1;
                }
            }
#ifdef ENABLE_IPV6
            if (pinned6)
            {
                if (sample6.entries6) print_prefix6_stats(&sample6, "in live map");
                else
                {
                    fprintf(stderr, "IPv6 prefix statistics unavailable (allocation failed or sweep exceeded capacity).\n");
                    ret = -1;
                }
            }
#endif
        }
        free(sample.entries);
#ifdef ENABLE_IPV6
        free(sample6.entries6);
#endif
        if (ret) return EXIT_FAILURE;
    }

    printf("Success! Exiting.\n");

    return EXIT_SUCCESS;
}
