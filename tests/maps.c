// Exercise the real GC entry point and loader reconciliation without pinned maps.
#include <assert.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <common/ip_policy.h>
#include <loader/utils/audit.h>
#include <loader/utils/helpers.h>
#include <loader/utils/blocks.h>
#include <loader/utils/ranges.h>
#define checkpoint_pins(stats) 0
#define lock_policy() 0
static int fail_list_alloc;
#define realloc(ptr, size) (fail_list_alloc ? (errno = ENOMEM, (void *)0) : realloc(ptr, size))
#define main xdpfw_del_main
#include <rule_del/prog.c>
#undef main
#undef realloc
#undef lock_policy

enum { LOCAL = 1, ENABLED, FLOW4, FLOW6, SHIELD, BLOCK, POLICY, SHIELD6, BLOCK6, RANGES, RANGES6, TRUSTED4, TRUSTED6, UDP4, UDP6, GUARD, GUARD6, UNCONN4, UNCONN6, ABUSE4, ABUSE6, SCAN4, SCAN6 };
static u32 owner;
static int guard_error, policy_error;
static u32 mock_generation;
static unsigned char keys[MAX_MY_IPS + MAX_MY_IP6S][sizeof(lpm_trie_key6_t)];
static u64 key_vals[MAX_MY_IPS + MAX_MY_IP6S];
static int width, capacity, count, fail_at, trust_values;
static int fail_errno = EPERM, fail_undo;

// Optionally fail the first undo operation after the primary error.
static int inject_failure(void)
{
    if (!fail_at || --fail_at) return 0;
    fail_at = fail_undo;
    fail_undo = 0;
    return 1;
}
static u32 enabled;
static int protocol, blocked, shielded, expired, deleted;
static int bad_size, udp_error, changed_ban, block_error, retained;
static u64 udp_token = 7;
static int unban, unban_step, fail_shield, history_reset;
static int missing_abuse, strike_reset;
static unsigned char unban_ip[16];

static int key_index(const void *key)
{
    for (int i = 0; i < count; i++)
    {
        if (!memcmp(key, keys[i], width))
        {
            return i;
        }
    }
    return -1;
}

static int fail(int err)
{
    errno = err;
    return -err;
}

int libbpf_num_possible_cpus(void) { return 1; }

int bpf_obj_get(const char *path)
{
    const char *name = strrchr(path, '/') + 1;
    if (!strcmp(name, "map_range_drop")) return RANGES;
    if (!strcmp(name, "map_range_drop6")) return RANGES6;
    if (!strcmp(name, "map_trusted_ip")) return TRUSTED4;
    if (!strcmp(name, "map_trusted_ip6")) return TRUSTED6;
    if (!strcmp(name, "map_udp_unconn_ip_stats")) return UNCONN4;
    if (!strcmp(name, "map_udp_unconn_ip_stats6")) return UNCONN6;
    if (IS_PEER_PIN(name, abuse)) return missing_abuse ? fail(ENOENT) :
        (!strcmp(name, "map_abuse") ? ABUSE4 : ABUSE6);
    if (!strcmp(name, "map_port_scan")) return SCAN4;
    if (!strcmp(name, "map_port_scan6")) return SCAN6;
    if (!strcmp(name, "map_udp_id")) return UDP4;
    if (!strcmp(name, "map_udp_id6")) return UDP6;
    if (!strcmp(name, "map_ban_guard")) return GUARD;
    if (!strcmp(name, "map_ban_guard6")) return GUARD6;
    if (!strcmp(name, "map_policy")) return POLICY;
    if (!strcmp(name, "map_allow_ip6")) return SHIELD6;
    if (!strcmp(name, "map_block6")) return BLOCK6;
    if (unban) assert(strcmp(name, "map_allow") && strcmp(name, "map_allow6"));
    if (!strcmp(name, "map_allow")) return FLOW4;
    if (!strcmp(name, "map_allow6")) return FLOW6;
    if (!strncmp(name, "map_allow_ip", 12)) return SHIELD;
    if (!strncmp(name, "map_block", 9)) return BLOCK;
    assert(0);
}

static int churn, steps;
static int renewing, reads;
static u32 sample_capacity, sample_batches, dump_capacity, dump_keys;

static lpm_trie_key_t mock_trusted4[4];
static int mock_trusted4_cnt;
static struct { u32 ip; shield_value_t val; } mock_shield4[4];
static int mock_shield4_cnt, restart_shield_walk;
static struct { u32 ip; u64 until; int deleted; } mock_block4[BLOCK_BATCH_SIZE];
static struct in6_addr mock_block6[8];
static int mock_block6_cnt, confirm_reads, inbound6;
static int mock_block4_cnt;
static int mock_range_lpm, range_lookup_error;

int bpf_obj_get_info_by_fd(int fd, void *data, __u32 *len)
{
    (void)len;
    struct bpf_map_info *info = data;
    info->id = (u32)fd;
    if (fd == RANGES || fd == RANGES6 || fd == TRUSTED4 || fd == TRUSTED6)
    {
        info->type = BPF_MAP_TYPE_LPM_TRIE;
        info->key_size = (fd == RANGES6 || fd == TRUSTED6) ? sizeof(lpm_trie_key6_t) : sizeof(lpm_trie_key_t);
        info->value_size = (fd == RANGES || fd == RANGES6) ? sizeof(u64) : sizeof(u8);
        info->max_entries = (fd == RANGES || fd == RANGES6) ? MAX_IP_RANGES : MAX_FILTERS;
        if (fd == RANGES && dump_capacity) info->max_entries = dump_capacity;
        return 0;
    }
    info->max_entries = (fd == BLOCK || fd == BLOCK6) && sample_capacity ? sample_capacity :
                        (fd == SHIELD && mock_shield4_cnt) ? (u32)mock_shield4_cnt + 4 : 1;
    info->type = fd == POLICY ? BPF_MAP_TYPE_ARRAY : BPF_MAP_TYPE_LRU_HASH;
    info->value_size = fd == SHIELD || fd == SHIELD6 ? sizeof(shield_value_t) : fd == POLICY ? sizeof(u32) : (fd == BLOCK || fd == BLOCK6 ? sizeof(u64) : sizeof(allow_value_t));
    if (fd == BLOCK || fd == BLOCK6 || fd == GUARD || fd == GUARD6)
    {
        info->type = fd == GUARD || fd == GUARD6 ? BPF_MAP_TYPE_HASH : BPF_MAP_TYPE_LRU_HASH;
        info->key_size = fd == BLOCK6 || fd == GUARD6 ? 16 : 4;
        info->value_size = fd == GUARD || fd == GUARD6 ? 4 : 8;
        return 0;
    }
    if (fd >= ABUSE4 && fd <= SCAN6)
    {
        info->key_size = fd == ABUSE4 || fd == SCAN4 ? sizeof(u32) : sizeof(ipv6_track_key_t);
        info->value_size = fd <= ABUSE6 ? sizeof(abuse_state_t) : sizeof(port_scan_state_t);
        return 0;
    }
    if (fd == UNCONN4 || fd == UNCONN6)
    {
#ifdef ENABLE_PERCPU_LRU
        info->type = BPF_MAP_TYPE_LRU_PERCPU_HASH;
#endif
        info->key_size = fd == UNCONN4 ? 4 : 16;
        info->value_size = sizeof(udp_unconn_stats_t);
        return 0;
    }
    if (fd == UDP4 || fd == UDP6)
    {
        info->value_size = sizeof(udp_admission_t) + bad_size;
        info->key_size = fd == UDP4 ? 4 : 16;
        return 0;
    }
    info->key_size = fd == FLOW4 ? sizeof(allow_key4_t) :
#ifdef ENABLE_IPV6
                     fd == FLOW6 ? sizeof(allow_key6_t) :
#endif
                     fd == SHIELD6 || fd == BLOCK6 ? sizeof(u128) : sizeof(u32);
    return 0;
}

int bpf_map_get_next_key(int fd, const void *key, void *next)
{
    if (fd == RANGES && dump_capacity)
    {
        if (dump_keys == MAX_IP_RANGES + 2) return fail(ENOENT);
        *(lpm_trie_key_t *)next = (lpm_trie_key_t){.prefix_len = 32, .data = htonl(++dump_keys)};
        return 0;
    }
    if (fd == GUARD || fd == GUARD6)
    {
        if (!owner || key) return fail(ENOENT);
        memset(next, 0, fd == GUARD ? 4 : 16);
        return 0;
    }
    if (fd == TRUSTED4 && mock_trusted4_cnt)
    {
        int i = 0;
        if (key)
        {
            for (; i < mock_trusted4_cnt; i++)
                if (!memcmp(key, &mock_trusted4[i], sizeof(lpm_trie_key_t))) break;
            i++;
        }
        if (i >= mock_trusted4_cnt) return fail(ENOENT);
        memcpy(next, &mock_trusted4[i], sizeof(lpm_trie_key_t));
        return 0;
    }
    if (fd == SHIELD6 && inbound6 && !key)
    {
        memcpy(next, mock_block6, 16);
        return 0;
    }
    if (fd == SHIELD && mock_shield4_cnt)
    {
        if (restart_shield_walk) key = NULL;
        int i = 0;
        if (key)
        {
            for (; i < mock_shield4_cnt; i++)
                if (*(const u32 *)key == mock_shield4[i].ip) break;
            i++;
        }
        if (i >= mock_shield4_cnt) return fail(ENOENT);
        *(u32 *)next = mock_shield4[i].ip;
        return 0;
    }
    if (fd == RANGES6 || fd == TRUSTED4 || fd == TRUSTED6)
        return fail(ENOENT);
    if (fd == LOCAL || fd == RANGES)
    {
        int i = key ? key_index(key) + 1 : 0;
        if (i >= count) return fail(ENOENT);
        memcpy(next, keys[i], width);
        return 0;
    }
    if (fd == renewing && fd == SHIELD && !key)
    {
        *(u32 *)next = 0;
        return 0;
    }
    assert(!unban); // Emergency unblocking must never walk the tuple LRU.
    if (churn && fd == FLOW4)
    {
        assert(++steps <= 3);
        *(allow_key4_t *)next = (allow_key4_t){.protocol = IPPROTO_UDP};
        return 0;
    }
    if (key || fd == BLOCK || fd == SHIELD || fd == BLOCK6 || fd == SHIELD6) return fail(ENOENT);
    if (fd == FLOW4)
        *(allow_key4_t *)next = (allow_key4_t){.protocol = protocol};
#ifdef ENABLE_IPV6
    else if (fd == FLOW6)
        *(allow_key6_t *)next = (allow_key6_t){.protocol = protocol};
#endif
    else
        assert(0);
    return 0;
}

int bpf_map_lookup_batch(int fd, void *in, void *out, void *keys, void *values,
                         u32 *count, const struct bpf_map_batch_opts *opts)
{
    assert(*count == BLOCK_BATCH_SIZE);
    if (fd == BLOCK6)
    {
        *count = 2;
        ((u128 *)keys)[0] = 1;
        ((u128 *)keys)[1] = ((u128)1 << 96) | 2;
        ((u64 *)values)[0] = 0;
        ((u64 *)values)[1] = 42;
        *(u32 *)out = 7;
        if (in && *(u32 *)in == 7) return fail(ENOENT);
        return 0;
    }
    if (fd == BLOCK && mock_block4_cnt)
    {
        u32 n = 0;
        for (int i = 0; i < mock_block4_cnt; i++)
        {
            if (mock_block4[i].deleted) continue;
            ((u32 *)keys)[n] = mock_block4[i].ip;
            ((u64 *)values)[n] = mock_block4[i].until;
            n++;
        }
        *count = n;
        return fail(ENOENT);
    }
    if (fd == BLOCK && sample_capacity)
    {
        sample_batches++;
        *count = 2;
        ((u32 *)keys)[0] = inet_addr(in ? "192.0.2.255" : "198.51.100.7");
        ((u32 *)keys)[1] = inet_addr(in ? "192.0.2.9" : "192.0.2.0");
        ((u64 *)values)[0] = in ? 42 : 0;
        ((u64 *)values)[1] = in ? 1 : 0;
        if (in) { assert(*(u32 *)in == 1); return fail(ENOENT); }
        *(u32 *)out = 1;
        return 0;
    }
    assert(!in && fd == BLOCK);
    *count = retained ? 2 : 0;
    if (retained)
    {
        memset(keys, 0, 32);
        ((u64 *)values)[0] = 0;
        ((u64 *)values)[1] = 1;
    }
    return fail(ENOENT);
}

int bpf_map_lookup_elem(int fd, const void *key, void *value)
{
    if (fd == RANGES && dump_capacity)
    {
        *(u64 *)value = dump_keys == MAX_IP_RANGES + 2 ? 0 : 100;
        return 0;
    }
    if (fd == GUARD || fd == GUARD6) { *(u32 *)value = owner; return 0; }
    if (fd == ENABLED)
    {
        *(u32 *)value = enabled;
        return 0;
    }
    if (fd == POLICY)
    {
        if (policy_error) return fail(EIO);
        *(u32 *)value = mock_generation;
        return 0;
    }
    if (fd == UDP4 || fd == UDP6)
    {
        if (udp_error) return fail(udp_error);
        *(udp_admission_t *)value = (udp_admission_t){.udp_id = udp_token};
#if defined(ENABLE_ALLOW_CACHE) && !defined(ENABLE_PERCPU_LRU)
        if (unban) ((udp_admission_t *)value)->rate.next_update = RL_WINDOW_BUSY;
#endif
        return 0;
    }
    if (fd == renewing)
    {
        // The first lookup sees an expired grant. Simulate a replacement
        // from XDP before the sweep can delete the key.
        u64 expires = reads++ ? 60 * NANO_TO_SEC : 1;
        if (fd == SHIELD) *(shield_value_t *)value = (shield_value_t){.outbound_expires = expires};
        else *(allow_value_t *)value = (allow_value_t){.expires = expires, .admission_id = 7};
        return 0;
    }
    if (fd == SHIELD6 && inbound6)
    {
        *(shield_value_t *)value = (shield_value_t){.inbound.expires = UINT64_MAX};
        return 0;
    }
    if (fd == BLOCK6 && mock_block6_cnt)
    {
        confirm_reads++;
        if (block_error) return fail(block_error);
        for (int i = 0; i < mock_block6_cnt; i++)
            if (!memcmp(key, &mock_block6[i], 16)) { *(u64 *)value = 0; return 0; }
        return fail(ENOENT);
    }
    if (fd == BLOCK6) fd = BLOCK;
    if (fd == RANGES || fd == RANGES6)
    {
        if (range_lookup_error) return fail(EIO);
        int idx = key_index(key);
        if (idx < 0 && fd == RANGES && mock_range_lpm)
        {
            const lpm_trie_key_t *q = key;
            int best = -1;
            u32 best_len = 0;
            for (int i = 0; i < count; i++)
            {
                const lpm_trie_key_t *e = (const lpm_trie_key_t *)keys[i];
                if (e->prefix_len <= q->prefix_len &&
                    (q->data & ipv4_mask_be(e->prefix_len)) == e->data &&
                    (best < 0 || e->prefix_len > best_len))
                {
                    best = i;
                    best_len = e->prefix_len;
                }
            }
            idx = best;
        }
        if (idx < 0) return fail(ENOENT);
        if (trust_values) *(u8 *)value = key_vals[idx];
        else *(u64 *)value = key_vals[idx];
        return 0;
    }
    if (fd == SHIELD && mock_shield4_cnt)
    {
        for (int i = 0; i < mock_shield4_cnt; i++)
        {
            if (*(const u32 *)key == mock_shield4[i].ip)
            {
                *(shield_value_t *)value = mock_shield4[i].val;
                return 0;
            }
        }
        return fail(ENOENT);
    }
    if (fd == TRUSTED4 || fd == TRUSTED6)
    {
        *(u8 *)value = 1;
        return 0;
    }
    if (fd == SHIELD6) fd = SHIELD;
    if (fd == BLOCK && mock_block4_cnt)
    {
        for (int i = 0; i < mock_block4_cnt; i++)
        {
            if (!mock_block4[i].deleted && mock_block4[i].ip == *(const u32 *)key)
            {
                *(u64 *)value = mock_block4[i].until;
                return 0;
            }
        }
        return fail(ENOENT);
    }
    if (fd == BLOCK && block_error) return fail(block_error);
    if (fd == BLOCK && retained) { *(u64 *)value = retained; return 0; }
    if (fd == BLOCK && !blocked) return fail(ENOENT);
    if (fd == SHIELD && !shielded) return fail(ENOENT);
    if (fd == SHIELD && shielded < 0) return fail(EIO);
    if (fd == BLOCK) *(u64 *)value = changed_ban && unban_step == 1 ? ~0ULL : 0;
    else if (fd == SHIELD)
        *(shield_value_t *)value = (shield_value_t){.outbound_expires = ~0ULL,
            .inbound = {.expires = shielded >= 2 ? ~0ULL : 0, .generation = shielded == 5 ? ALLOW_GENERATION_BUSY : (shielded == 3),
                        .admission_id = shielded == 4 ? 8 : 7}};
    else *(allow_value_t *)value = (allow_value_t){.expires = expired ? 0 : ~0ULL,
                                                    .admission_id = 7};
    return 0;
}

int bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
    if (fd == GUARD || fd == GUARD6)
    {
        if (guard_error) return fail(guard_error);
        u32 request = *(const u32 *)value;
        assert(request == (unban ? BAN_GUARD_MANUAL : BAN_GUARD_GC));
        if (owner && flags == BPF_NOEXIST) return fail(EEXIST);
        assert(owner != BAN_GUARD_XDP);
        owner = request;
        return 0;
    }
    if (inject_failure()) return fail(fail_errno);
    if (fd == UDP4 || fd == UDP6)
    {
        assert(unban && blocked && flags == BPF_EXIST && !unban_step);
        assert(fd == (unban == 6 ? UDP6 : UDP4));
        assert(!((const udp_admission_t *)value)->udp_id);
#if defined(ENABLE_ALLOW_CACHE) && !defined(ENABLE_PERCPU_LRU)
        assert(!((const udp_admission_t *)value)->rate.next_update);
#endif
        udp_token = 0;
        return 0;
    }
    if (fd == ENABLED)
    {
        enabled = *(const u32 *)value;
        return 0;
    }
    assert((fd == LOCAL || fd == RANGES) && count <= capacity);
    int idx = key_index(key);
    if (idx >= 0)
    {
        assert(fd == RANGES);
        key_vals[idx] = trust_values ? *(const u8 *)value : *(const u64 *)value;
        return 0;
    }
    assert(count < capacity);
    if (fd == LOCAL) assert(*(const u8 *)value == 1);
    memcpy(keys[count], key, width);
    key_vals[count] = fd == RANGES && !trust_values ? *(const u64 *)value : *(const u8 *)value;
    count++;
    return 0;
}

int bpf_map_delete_elem(int fd, const void *key)
{
    if (fd >= ABUSE4 && fd <= SCAN6)
    {
        assert(owner == BAN_GUARD_MANUAL && blocked && unban_step == !retained);
        assert(!memcmp(key, unban_ip, unban == 6 ? sizeof(ipv6_track_key_t) : sizeof(u32)));
        int abuse = fd <= ABUSE6;
        assert(fd == (abuse ? ABUSE4 : SCAN4) + (unban == 6));
        strike_reset |= abuse ? 1 : 2;
        return missing_abuse ? fail(EIO) : 0;
    }
    if (fd == UNCONN4 || fd == UNCONN6)
    {
        assert(owner == BAN_GUARD_MANUAL && blocked && fd == (unban == 6 ? UNCONN6 : UNCONN4));
        assert(!memcmp(key, unban_ip, unban == 6 ? 16 : 4));
        history_reset++;
        return 0;
    }
    if (fd == GUARD || fd == GUARD6) { assert(owner == BAN_GUARD_MANUAL || owner == BAN_GUARD_GC); owner = 0; return 0; }
    if (fd == BLOCK || fd == BLOCK6)
    {
        assert(owner == BAN_GUARD_MANUAL || owner == BAN_GUARD_GC);
        if (fd == BLOCK && mock_block4_cnt)
        {
            for (int i = 0; i < mock_block4_cnt; i++)
            {
                if (!mock_block4[i].deleted && mock_block4[i].ip == *(const u32 *)key)
                {
                    mock_block4[i].deleted = 1;
                    return 0;
                }
            }
            return fail(ENOENT);
        }
        if (retained) { retained = 0; return 0; }
    }
    if (fd == RANGES6 || fd == TRUSTED4 || fd == TRUSTED6)
        return fail(ENOENT);
    if (fd == LOCAL || fd == RANGES)
    {
        if (inject_failure()) return fail(fail_errno);
        if (range_lookup_error) return fail(EIO);
        int idx = key_index(key);
        if (idx < 0 && fd == RANGES) return fail(ENOENT);
        assert(idx >= 0);
        --count;
        if (idx != count)
        {
            memcpy(keys[idx], keys[count], width);
            key_vals[idx] = key_vals[count];
        }
        return 0;
    }
    if (unban)
    {
        assert(blocked && !memcmp(key, unban_ip, unban == 6 ? 16 : 4));
        assert(owner == BAN_GUARD_MANUAL);
        if (fd == SHIELD || fd == SHIELD6)
        {
            assert(!unban_step);
            if (fail_shield) return fail(EIO);
        }
        else { assert((fd == BLOCK || fd == BLOCK6) && unban_step == 1); blocked = 0; }
        unban_step++;
        return 0;
    }
    assert(fd == FLOW4 || fd == FLOW6 || fd == SHIELD);
    deleted |= 1 << fd;
    return 0;
}

static void check_gc(int proto, int ttl_elapsed, int block, int shield, int should_delete)
{
    char *args[] = {"xdpfw-del", "-m", "3", NULL};
    protocol = proto;
    expired = ttl_elapsed;
    blocked = block;
    shielded = shield;
    deleted = 0;
    optind = 0;
    assert(xdpfw_del_main(3, args) == 0);
    int expected = 1 << FLOW4;
#ifdef ENABLE_IPV6
    expected |= 1 << FLOW6;
#endif
    assert(deleted == (should_delete ? expected : 0));
}

static void test_addresses(int family)
{
    width = family == AF_INET ? 4 : 16;
    capacity = family == AF_INET ? MAX_MY_IPS : MAX_MY_IP6S;
    char buf[capacity * 2][INET6_ADDRSTRLEN];
    char *ips[capacity * 2];
    for (int i = 0; i < capacity * 2; i++)
    {
        ips[i] = buf[i];
        snprintf(ips[i], sizeof(buf[i]), family == AF_INET ? "192.0.2.%d" : "2001:db8::%x", i + 1);
    }
    char *duplicates[] = {ips[0], ips[0], ips[1]};
    assert(sync_local_ips(LOCAL, ENABLED, family, duplicates, 3) == 0 && count == 2 && enabled);
    assert(sync_local_ips(LOCAL, ENABLED, family, ips + 1, 2) == 0 && count == 2);
    unsigned char key[16];
    assert(inet_pton(family, ips[0], key) == 1 && key_index(key) < 0);
    assert(sync_local_ips(LOCAL, ENABLED, family, ips, capacity) == 0 && count == capacity);
    // Fail after making room and inserting the first new address in a full hash.
    fail_at = 4;
    assert(sync_local_ips(LOCAL, ENABLED, family, ips + capacity, capacity) == -EPERM);
    assert(enabled && count == capacity);
    for (int i = 0; i < capacity; i++)
        assert(inet_pton(family, ips[i], key) == 1 && key_index(key) >= 0);
    assert(sync_local_ips(LOCAL, ENABLED, family, ips + capacity, capacity) == 0 && count == capacity);
    for (int i = capacity; i < capacity * 2; i++)
        assert(inet_pton(family, ips[i], key) == 1 && key_index(key) >= 0);
    fail_errno = EAGAIN;
    fail_at = 3;
    fail_undo = 1;
    assert(sync_local_ips(LOCAL, ENABLED, family, NULL, 0) == -EAGAIN && enabled && count == capacity);
    assert(!fail_at && !fail_undo);
    fail_errno = EPERM;
    fail_at = 3;
    assert(sync_local_ips(LOCAL, ENABLED, family, NULL, 0) == -EPERM && enabled && count == capacity);
    assert(sync_local_ips(LOCAL, ENABLED, family, NULL, 0) == 0 && !enabled && count == 0);
    fail_at = 2;
    assert(sync_local_ips(LOCAL, ENABLED, family, ips, 1) == -EPERM && !enabled && count == 0);
    fail_at = 2;
    fail_undo = 1;
    assert(sync_local_ips(LOCAL, ENABLED, family, ips, 1) == -EUCLEAN);
    assert(sync_local_ips(LOCAL, ENABLED, family, NULL, 0) == 0 && !enabled && !count);
}

static int sync_ranges(config__t *cfg)
{
    range_delta_t delta;
    if (update_range_drops(RANGES, cfg, &delta)) return -1;
    return finish_range_drops(RANGES, &delta, 0);
}

static void test_ranges(void)
{
    width = sizeof(lpm_trie_key_t);
    capacity = 8;
    config__t cfg = {0};
    char *ranges[4] = {
        "192.0.2.42/24",
        "192.0.2.0/24",
        "192.0.2.42/32",
        "0.0.0.0/0",
    };
    cfg.drop_ranges = ranges;
    cfg.drop_ranges_cnt = 4;
    assert(!sync_ranges(&cfg) && count == 3);
    lpm_trie_key_t parent = {.prefix_len=24, .data=inet_addr("192.0.2.0")};
    lpm_trie_key_t child = {.prefix_len=32, .data=inet_addr("192.0.2.42")};
    assert(key_index(&parent) >= 0 && key_index(&child) >= 0);
    cfg.drop_ranges[0] = "198.51.100.0/24";
    cfg.drop_ranges[1] = cfg.drop_ranges[3] = NULL;
    fail_at = 3; // Add one prefix, delete one, then fail on the next deletion.
    assert(sync_ranges(&cfg) && count == 3 && key_index(&parent) >= 0);
    range_delta_t delta;
    assert(!update_range_drops(RANGES, &cfg, &delta) && count == 2);
    // A failed filter publication must also restore live-only prefixes.
    assert(!finish_range_drops(RANGES, &delta, 1) && count == 3 && key_index(&parent) >= 0);
    // A transient error during undo must not lose the live-only /24.
    fail_errno = ENOMEM;
    for (int step = 1; step <= 3; step++)
    {
        assert(!update_range_drops(RANGES, &cfg, &delta) && count == 2);
        fail_at = step;
        assert(!finish_range_drops(RANGES, &delta, 1) && !fail_at);
        assert(count == 3 && key_index(&parent) >= 0 && key_index(&child) >= 0);
    }
    fail_errno = EPERM;
    fail_at = 3;
    fail_undo = 1;
    assert(update_range_drops(RANGES, &cfg, &delta) == -EUCLEAN);
    assert(!sync_ranges(&cfg) && count == 2);
    assert(key_index(&parent) == -1 && key_index(&child) >= 0);
    cfg.drop_ranges[0] = cfg.drop_ranges[2] = NULL;
    assert(!sync_ranges(&cfg) && !count);

    // Promoting /16 and adding an unrelated /20 must still prune the /24.
    lpm_key_any_t outer = {.v4 = {.prefix_len = 16, .data = inet_addr("192.0.0.0")}};
    lpm_key_any_t inner = {.v4 = parent};
    assert(!edit_range_drop_key_exp(RANGES, &outer, 9000));
    assert(!edit_range_drop_key_exp(RANGES, &inner, 7000));
    char *mixed[] = {"192.0.0.0/16", "198.51.96.0/20"};
    cfg.drop_ranges = mixed;
    cfg.drop_ranges_cnt = 2;
    assert(!update_range_drops(RANGES, &cfg, &delta));
    assert(count == 2 && key_index(&parent) < 0 && key_vals[key_index(&outer)] == 0);
    assert(!finish_range_drops(RANGES, &delta, 1) && count == 2);
    assert(key_vals[key_index(&outer)] == 9000 && key_vals[key_index(&inner)] == 7000);
    count = 0;

    // A narrower static key must not displace /0 for later siblings.
    assert(!edit_range_drop_key_exp(RANGES, &inner, UINT64_MAX));
    char *root[] = {"0.0.0.0/1", "0.0.0.0/0"};
    cfg.drop_ranges = root;
    assert(!update_range_drops(RANGES, &cfg, &delta) && delta.active == 2 && key_index(&inner) < 0);
    assert(!finish_range_drops(RANGES, &delta, 1) && count == 1 && key_vals[0] == UINT64_MAX);
    count = 0;

    // Temporary (val > 0) ranges survive SIGHUP reload unless promoted to permanent
    // or covered by a newly installed permanent parent prefix.
    lpm_key_any_t tmp_keep = {.v4 = {.prefix_len = 24, .data = inet_addr("203.0.113.0")}};
    lpm_key_any_t tmp_promo = {.v4 = {.prefix_len = 24, .data = inet_addr("198.51.100.0")}};
    lpm_key_any_t tmp_child = {.v4 = {.prefix_len = 24, .data = inet_addr("192.0.2.0")}};
    assert(!edit_range_drop_key_exp(RANGES, &tmp_keep, 5000));
    assert(!edit_range_drop_key_exp(RANGES, &tmp_promo, 6000));
    assert(!edit_range_drop_key_exp(RANGES, &tmp_child, 7000));
    assert(count == 3);
    char *static_reload[2] = {"198.51.100.0/24", "192.0.0.0/16"};
    cfg.drop_ranges = static_reload;
    cfg.drop_ranges_cnt = 2;
    assert(!update_range_drops(RANGES, &cfg, &delta));
    assert(delta.active == 2); // Two static prefixes, tmp_keep already expired.
    // tmp_keep survives with 5000, tmp_promo promoted to 0, tmp_child pruned under /16.
    assert(count == 3);
    assert(key_index(&tmp_keep.v4) >= 0 && key_vals[key_index(&tmp_keep.v4)] == 5000);
    assert(key_index(&tmp_promo.v4) >= 0 && key_vals[key_index(&tmp_promo.v4)] == 0);
    assert(key_index(&tmp_child.v4) == -1);
    // Rollback restores exact previous values (including pruned child and promoted temp).
    assert(!finish_range_drops(RANGES, &delta, 1) && count == 3);
    assert(key_vals[key_index(&tmp_promo.v4)] == 6000);
    assert(key_index(&tmp_child.v4) >= 0 && key_vals[key_index(&tmp_child.v4)] == 7000);

    key_vals[key_index(&tmp_keep)] = UINT64_MAX;
    assert(!update_range_drops(RANGES, &cfg, &delta) && delta.active == 3);
    assert(!finish_range_drops(RANGES, &delta, 1));
    key_vals[key_index(&tmp_keep)] = 5000;

    // Commit reload and verify sweep_range_drops removes expired temporary entries only.
    assert(!sync_ranges(&cfg) && count == 3);
    range_gc_t rgc = {0};
    assert(!sweep_range_drops(RANGES, 0, 4999, &rgc) && rgc.active == 3 && rgc.permanent == 2 && rgc.deleted == 0);
    assert(!sweep_range_drops(RANGES, 0, 5001, &rgc) && rgc.active == 2 && rgc.permanent == 2 && rgc.deleted == 1);
    assert(key_index(&tmp_keep.v4) == -1 && count == 2);

    // Multi-entry LPM batch sweep: verify deleting multiple expired entries in one
    // pass never restarts iteration, never misses entries, and keeps rgc exact.
    {
        const char *exp_cidrs[] = {"198.51.101.0/24", "198.51.102.0/24", "198.51.103.0/24"};
        const char *act_cidrs[] = {"198.51.104.0/24", "198.51.105.0/24"};
        for (int i = 0; i < 3; i++)
        {
            lpm_key_any_t k;
            int v6 = 0;
            assert(!parse_drop_range_key(exp_cidrs[i], &v6, &k) && !v6);
            assert(edit_range_drop_key_exp(RANGES, &k, 6000) == 0);
        }
        for (int i = 0; i < 2; i++)
        {
            lpm_key_any_t k;
            int v6 = 0;
            assert(!parse_drop_range_key(act_cidrs[i], &v6, &k) && !v6);
            assert(edit_range_drop_key_exp(RANGES, &k, 9000) == 0);
        }
        assert(count == 7); // 2 permanent + 3 expired + 2 active
        assert(!sweep_range_drops(RANGES, 0, 7000, &rgc));
        assert(rgc.deleted == 3 && rgc.active == 4 && rgc.permanent == 2 && count == 4);
        assert(!sweep_range_drops(RANGES, 0, 9001, &rgc) && rgc.deleted == 2 && count == 2);
    }

    // Clean up for subsequent tests.
    cfg.drop_ranges = NULL;
    cfg.drop_ranges_cnt = 0;
    assert(!sync_ranges(&cfg) && !count);

    // Reuse the mock LPM with byte values. A zero child is a real override.
    trust_values = 1;
    int fds[] = {RANGES, -1};
    trust_update_t trust = {0};
    set_cfg_defaults(&cfg);
    cfg.filters_cnt = 2;
    cfg.filters[0].set = cfg.filters[1].set = 1;
    cfg.filters[0].action = 0;
    cfg.filters[0].ip.src_ip = strdup("192.0.2.42");
    cfg.filters[1].ip.src_ip = strdup("192.0.2.0/24");
    assert(!stage_trust(fds, &cfg, NULL, &trust) && count == 2);
    assert(!finish_trust(&trust, 0));
    fail_at = 1; // No writes for an unchanged map, including rollback.
    assert(!stage_trust(fds, &cfg, NULL, &trust));
    assert(!finish_trust(&trust, 1) && fail_at == 1);
    cfg.filters[0].action = 1;
    free(cfg.filters[1].ip.src_ip);
    cfg.filters[1].ip.src_ip = strdup("198.51.100.1");
    for (int step = 1; step <= 4; step++)
    {
        fail_at = step == 4 ? 0 : step;
        assert(stage_trust(fds, &cfg, NULL, &trust) == (step == 4 ? 0 : -EPERM));
        assert(!finish_trust(&trust, 1) && count == 2);
        assert(key_index(&child) >= 0 && !key_vals[key_index(&child)]);
        assert(key_index(&parent) >= 0 && key_vals[key_index(&parent)] == 1);
    }
    fail_errno = ENOMEM;
    for (int step = 1; step <= 3; step++)
    {
        assert(!stage_trust(fds, &cfg, NULL, &trust));
        fail_at = step;
        assert(!finish_trust(&trust, 1) && count == 2);
        assert(key_index(&child) >= 0 && !key_vals[key_index(&child)]);
        assert(key_index(&parent) >= 0 && key_vals[key_index(&parent)] == 1);
    }
    fail_errno = EPERM;
    fail_at = 3;
    fail_undo = 1;
    assert(stage_trust(fds, &cfg, NULL, &trust) == -EPERM);
    assert(finish_trust(&trust, 1) == -EUCLEAN);
    assert(key_index(&child) >= 0 && !key_vals[key_index(&child)]); // Continue restoring after one undo failed.
    assert(!stage_trust(fds, &cfg, NULL, &trust));
    assert(!finish_trust(&trust, 0) && count == 2 && key_index(&parent) < 0);
    trust_values = 0;
    free_cfg(&cfg);
    count = 0;
}

#ifdef ENABLE_IPV6
static void test_ranges6(void)
{
    width = sizeof(lpm_trie_key6_t);
    capacity = 8;
    count = 0;
    config__t cfg = {0};
    // Mixed IPv4 + IPv6 entries: update_range6_drops ignores IPv4 and normalizes IPv6 host bits.
    char *ranges[4] = {
        "192.0.2.0/24",
        "2001:db8:1::abcd/48",
        "2001:db8:1::/48",
        "2001:db8:2::1/128",
    };
    cfg.drop_ranges = ranges;
    cfg.drop_ranges_cnt = 4;
    range6_delta_t delta = {0};
    assert(!update_range6_drops(RANGES, &cfg, &delta) && count == 2);
    assert(delta.active == 2); // Duplicate /48 and IPv4 entry do not inflate the count.
    assert(!finish_range6_drops(RANGES, &delta, 0));

    lpm_trie_key6_t p48 = {.prefix_len = 48};
    assert(inet_pton(AF_INET6, "2001:db8:1::", p48.data) == 1);
    lpm_trie_key6_t h128 = {.prefix_len = 128};
    assert(inet_pton(AF_INET6, "2001:db8:2::1", h128.data) == 1);
    assert(key_index(&p48) >= 0 && key_index(&h128) >= 0);

    cfg.drop_ranges[1] = "2001:db8:3::/48";
    cfg.drop_ranges[2] = NULL;
    assert(!update_range6_drops(RANGES, &cfg, &delta) && count == 2);
    assert(!finish_range6_drops(RANGES, &delta, 1) && count == 2 && key_index(&p48) >= 0);

    cfg.drop_ranges[1] = cfg.drop_ranges[3] = NULL;
    assert(!update_range6_drops(RANGES, &cfg, &delta) && !count);
    assert(!finish_range6_drops(RANGES, &delta, 0));

    // A non-byte-aligned parent covers a sibling of the nested /64, but not the next /47.
    lpm_key_any_t inside = {.v6 = p48}, outside = {.v6 = h128};
    assert(!edit_range_drop_key_exp(RANGES, &inside, UINT64_MAX));
    assert(!edit_range_drop_key_exp(RANGES, &outside, UINT64_MAX));
    ranges[1] = "2001:db8::/47";
    ranges[2] = "2001:db8::/64";
    assert(!update_range6_drops(RANGES, &cfg, &delta) && delta.active == 3);
    assert(key_index(&inside) < 0 && key_index(&outside) >= 0);
    assert(!finish_range6_drops(RANGES, &delta, 1) && count == 2);
    assert(key_index(&inside) >= 0 && key_vals[key_index(&inside)] == UINT64_MAX);
    count = 0;
}
#endif

#ifdef ENABLE_IP_RANGE_DROP
static int delete_saved_range(char *path, int inject_error)
{
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid)
    {
        char *args[] = {"xdpfw-del", "-m", "1", "-d", "192.0.2.7/24", "-s", "-c", path, NULL};
        fail_at = inject_error;
        optind = 0;
        _exit(xdpfw_del_main(8, args));
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
    return WEXITSTATUS(status);
}

static void test_range_retry(void)
{
    width = sizeof(lpm_trie_key_t);
    capacity = 8;
    count = 0;
    char path[] = "/tmp/xdpfw-range-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(dprintf(fd, "filters = (); ip_drop_ranges = (\"192.0.2.0/24\", \"192.0.2.1/24\", \"192.0.2.7/32\");") > 0);
    assert(!close(fd));
    config__t cfg = {0};
    range_lookup_error = 1;
    assert(delete_saved_range(path, 0) == EXIT_FAILURE);
    range_lookup_error = 0;
    assert(delete_saved_range(path, 1) == EXIT_FAILURE);
    assert(!load_cli_cfg(&cfg, path) && cfg.drop_ranges_cnt == 3);
    free_cfg(&cfg);
    assert(!delete_saved_range(path, 0)); // ENOENT with a matching saved prefix
    assert(!load_cli_cfg(&cfg, path) && cfg.drop_ranges_cnt == 1);
    assert(!strcmp(cfg.drop_ranges[0], "192.0.2.7/32"));
    assert(!sync_ranges(&cfg) && count == 1);
    assert(delete_saved_range(path, 0) == EXIT_FAILURE); // absent from both
    free_cfg(&cfg);
    assert(!unlink(path));
    count = 0;
}
#endif

static void test_unban(int v6)
{
    char *args[] = {"xdpfw-del", "-m", "2", "-d", v6 ? "2001:db8::1" : "192.0.2.1", "-v", NULL};
    if (!v6) args[5] = NULL;
    int n = v6 ? 6 : 5;
    assert(inet_pton(v6 ? AF_INET6 : AF_INET, args[4], unban_ip) == 1);
    unban = v6 ? 6 : 4;
    blocked = 1;
    unban_step = optind = 0;
    retained = 1;
    assert(!xdpfw_del_main(n, args) && !retained && !owner && !unban_step);
    retained = 0;
#ifdef ENABLE_ALLOW_CACHE
    udp_token = 7;
    unban_step = optind = 0;
    udp_error = EIO;
    assert(xdpfw_del_main(n, args) && blocked && !unban_step && udp_token == 7);
    udp_error = 0;
#endif
    fail_shield = 1;
    unban_step = optind = 0;
    assert(xdpfw_del_main(n, args) && blocked && !unban_step && !owner);
#ifdef ENABLE_ALLOW_CACHE
    assert(!udp_token);
#endif
    fail_shield = optind = 0;
    changed_ban = 1;
    assert(xdpfw_del_main(n, args) && blocked && unban_step == 1 && !owner);
    changed_ban = unban_step = optind = history_reset = strike_reset = 0;
    assert(!xdpfw_del_main(n, args) && !blocked && unban_step == 2 && !owner);
#ifdef ENABLE_UDP_UNCONN_CONFIRM
    assert(history_reset == 1);
#endif
#ifdef ENABLE_ABUSE_STRIKES
    assert(strike_reset & 1);
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
    assert(strike_reset & 2);
    // Missing abuse pin and failed scan delete must not strand a ban.
    missing_abuse = blocked = 1;
    unban_step = optind = strike_reset = 0;
    assert(!xdpfw_del_main(n, args) && !blocked && !owner && strike_reset == 2);
    missing_abuse = 0;
#endif
    unban = 0;
}

static void test_prefix_stats(void)
{
    block_gc_t gc = {0};
    block_prefix_sample_t sample = {0};
    prefix_row_t top[PREFIX_TOP];
    sample_capacity = 4;
    retained = 1;
    assert(!collect_blocks(BLOCK, GUARD, 0, 42, &gc, &sample));
    assert(sample_batches == 2 && gc.active == 3 && gc.permanent == 2);
    assert(gc.deleted == 1 && !retained && !owner && sample.count == 3);
    assert(rank_prefixes(&sample, top) == 2);
    assert(top[0].network == 0xc0000200 && top[0].active == 2 && top[0].permanent == 1);
    assert(top[1].network == 0xc6336400 && top[1].active == 1 && top[1].permanent == 1);
    free(sample.entries);

#ifdef ENABLE_IPV6
    // IPv6 /64 prefix ranking and share reporting.
    gc = (block_gc_t){0};
    sample = (block_prefix_sample_t){0};
    sample_capacity = 4;
    assert(!collect_blocks(BLOCK6, GUARD6, 1, 42, &gc, &sample));
    assert(gc.active == 4 && gc.permanent == 2 && sample.count == 4 && sample.entries6);
    prefix6_row_t top6[PREFIX_TOP];
    assert(rank_prefixes6(&sample, top6) == 2);
    assert(top6[0].active == 2 && top6[1].active == 2 && top6[0].permanent + top6[1].permanent == 2);
    free(sample.entries6);
#endif

    // Daemon samples retain the complete key, including IPv4 host bits.
    u32 ips[4] = {0};
    gc = (block_gc_t){.capacity = 4};
    assert(collect_block_batch_sample(BLOCK, GUARD, 0, 42, &gc, ips) == 1);
    assert(ips[0] == inet_addr("198.51.100.7") && ips[1] == inet_addr("192.0.2.0"));
    assert(!collect_block_batch_sample(BLOCK, GUARD, 0, 42, &gc, ips));
    assert(gc.active == 3 && ips[2] == inet_addr("192.0.2.255"));

    // More active entries than slots during churn: still reclaim stale bans.
    gc = (block_gc_t){0};
    sample = (block_prefix_sample_t){0};
    sample_capacity = 2;
    retained = 1;
    assert(!collect_blocks(BLOCK, GUARD, 0, 42, &gc, &sample));
    assert(gc.active == 3 && gc.deleted == 1 && !sample.entries && !owner);

    // A renewal after the batch read survives guarded deletion. Do not
    // invent a new sample for a key observed expired at the sweep cutoff.
    gc = (block_gc_t){0};
    sample_capacity = 4;
    retained = 99;
    assert(!collect_blocks(BLOCK, GUARD, 0, 42, &gc, &sample));
    assert(gc.skipped == 1 && retained == 99 && !owner && sample.count == 3);
    free(sample.entries);
    retained = 0;

    // Full /24 plus more tied prefixes than fit in the report.
    u32 entries[256 + PREFIX_TOP + 1];
    sample = (block_prefix_sample_t){.entries = entries};
    assert(!rank_prefixes(&sample, top));
    for (u32 i = PREFIX_TOP + 1; i; i--) entries[sample.count++] = i << 8;
    for (int i = 0; i < 256; i++) entries[sample.count++] = 0xffffff00u | (i & 1);
    assert(rank_prefixes(&sample, top) == PREFIX_TOP);
    assert(top[0].network == 0xffffff00u && top[0].active == 256 && top[0].permanent == 128);
    for (unsigned i = 1; i < PREFIX_TOP; i++) assert(top[i].network == i << 8);

    char *args[] = {"xdpfw-del", "-m", "3", "--prefix-stats", NULL};
    protocol = IPPROTO_UDP;
    sample_capacity = 4;
    sample_batches = optind = 0;
    assert(!xdpfw_del_main(4, args) && sample_batches == 2);
    sample_capacity = 0;
    deleted = 0;
}

static void test_mode5_dump(void)
{
    // Populate IPv4 range entries and sample active bans; mode 5 (including
    // --prefix-stats) must succeed read-only without deleting anything.
    count = 1;
    width = sizeof(lpm_trie_key_t);
    lpm_trie_key_t r4 = {.prefix_len = 24, .data = inet_addr("203.0.113.0")};
    memcpy(keys[0], &r4, sizeof(r4));
    key_vals[0] = 0;
    deleted = 0;
    sample_capacity = 4;
    sample_batches = 1;
    char *args[] = {"xdpfw-del", "-m", "5", "-n", "1", NULL};
    optind = 0;
    assert(xdpfw_del_main(5, args) == EXIT_SUCCESS);
    assert(deleted == 0);

    fail_list_alloc = 1;
    sample_batches = 0;
    assert(dump_active_bans(0, 100, 1, NULL, NULL) < 0);
    assert(dump_range_drop_map("map_range_drop", 0, 100, 1) < 0);
    fail_list_alloc = 0;
    assert(!deleted);

    // Mode 5 with --prefix-stats reports top prefixes read-only.
    char *args_p[] = {"xdpfw-del", "-m", "5", "-n", "10", "--prefix-stats", NULL};
    sample_batches = 0;
    optind = 0;
    assert(xdpfw_del_main(6, args_p) == EXIT_SUCCESS);
    assert(deleted == 0 && sample_batches == 2);
    sample_capacity = sample_batches = 0;
    count = 0;

    // Verify mode 5 LPM sorting: permanent first, then longer deadline, then CIDR ascending.
    range_list_row_t rr[4] = {
        {.key.v4 = {.prefix_len = 24, .data = inet_addr("198.51.100.0")}, .deadline = 100},
        {.key.v4 = {.prefix_len = 24, .data = inet_addr("203.0.113.0")}, .deadline = 0},
        {.key.v4 = {.prefix_len = 16, .data = inet_addr("198.51.0.0")}, .deadline = 0},
        {.key.v4 = {.prefix_len = 24, .data = inet_addr("192.0.2.0")}, .deadline = 500},
    };
    qsort(rr, 4, sizeof(*rr), range_list_cmp4);
    assert(rr[0].deadline == 0 && rr[0].key.v4.data == inet_addr("198.51.0.0"));
    assert(rr[1].deadline == 0 && rr[1].key.v4.data == inet_addr("203.0.113.0"));
    assert(rr[2].deadline == 500 && rr[2].key.v4.data == inet_addr("192.0.2.0"));
    assert(rr[3].deadline == 100 && rr[3].key.v4.data == inet_addr("198.51.100.0"));

    // A full buffer must not hide a later permanent ban.
    u32 kept = 0, cap = 0;
    ban_list_row_t *rows = NULL;
    for (u32 i = 1; i <= 100001; i++)
    {
        if (kept == cap) rows = grow_dump_rows(rows, &kept, &cap, sizeof(*rows), 2, ban_list_cmp);
        assert(rows && kept < cap && cap <= 4096);
        rows[kept++] = (ban_list_row_t){.deadline = i == 100001 ? 0 : i};
    }
    qsort(rows, kept, sizeof(*rows), ban_list_cmp);
    assert(rows[0].deadline == 0 && rows[1].deadline == 100000);
    free(rows);

    trust_list_row_t tk[3] = {
        {.key.v4 = {.prefix_len = 24, .data = inet_addr("192.0.2.0")}, .trusted = 1},
        {.key.v4 = {.prefix_len = 16, .data = inet_addr("192.0.0.0")}, .trusted = 1},
        {.key.v4 = {.prefix_len = 32, .data = inet_addr("192.0.2.0")}},
    };
    qsort(tk, 3, sizeof(*tk), trust_list_cmp4);
    assert(tk[0].key.v4.data == inet_addr("192.0.0.0") && tk[0].key.v4.prefix_len == 16);
    assert(tk[1].key.v4.prefix_len == 24 && tk[1].trusted);
    assert(tk[2].key.v4.prefix_len == 32 && !tk[2].trusted);

    // Use the byte-valued mock trie to check the actual CLI rendering.
    trust_values = 1;
    count = 2;
    memcpy(keys[0], &tk[2].key, width);
    memcpy(keys[1], &tk[1].key, width);
    key_vals[0] = 0;
    key_vals[1] = 1;
    FILE *log = tmpfile();
    int saved = dup(STDOUT_FILENO);
    assert(log && saved >= 0 && !fflush(stdout) && dup2(fileno(log), STDOUT_FILENO) >= 0);
    assert(!dump_lpm_map("map_range_drop", 0));
    // A larger live tier has a permanent entry beyond the CLI's compiled limit.
    dump_capacity = MAX_IP_RANGES + 2;
    assert(!dump_range_drop_map("map_range_drop", 0, 1, 1) && dump_keys == dump_capacity);
    dump_capacity = 2;
    dump_keys = 0;
    assert(dump_range_drop_map("map_range_drop", 0, 1, 1) < 0); // moving trie exceeded bound
    dump_capacity = dump_keys = 0;
    assert(!fflush(stdout) && dup2(saved, STDOUT_FILENO) >= 0);
    close(saved);
    rewind(log);
    char output[512] = {0};
    assert(fread(output, 1, sizeof(output) - 1, log));
    assert(strstr(output, "192.0.2.0/24\n    192.0.2.0/32 (excluded)"));
    assert(strstr(output, "permanent: 1, showing 1"));
    fclose(log);
    trust_values = count = 0;

    // Reject invalid flag combinations with mode 5 / --limit / --prefix-stats.
    char *bad_save[] = {"xdpfw-del", "-m", "5", "-s", NULL};
    char *bad_limit_mode[] = {"xdpfw-del", "-m", "3", "-n", "10", NULL};
    char *bad_limit_zero[] = {"xdpfw-del", "-m", "5", "-n", "0", NULL};
    char *bad_prefix_mode[] = {"xdpfw-del", "-m", "2", "-d", "192.0.2.1", "-p", NULL};
    char **bad_cases[] = {bad_save, bad_limit_mode, bad_limit_zero, bad_prefix_mode};
    int bad_argcs[] = {4, 5, 5, 6};
    for (int i = 0; i < 4; i++)
    {
        pid_t child = fork();
        assert(child >= 0);
        if (!child)
        {
            optind = 0;
            xdpfw_del_main(bad_argcs[i], bad_cases[i]);
            _exit(0);
        }
        int status = 0;
        assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
        assert(WEXITSTATUS(status) != 0);
    }
}

static void fill_prefix_sample(u32 *buf, u32 *pos, const char *cidr_base, u32 n)
{
    struct in_addr a;
    assert(inet_pton(AF_INET, cidr_base, &a) == 1);
    u32 prefix = ntohl(a.s_addr) & 0xffffff00u;
    for (u32 i = 0; i < n; i++)
        buf[(*pos)++] = htonl(prefix + i + 1);
}

// Populate the rest of a sampled prefix with permanent bans.
static void add_sampled_blocks(const u32 *ips, u32 n)
{
    for (u32 i = 0; i < n; i++)
    {
        int j = 0;
        while (j < mock_block4_cnt && mock_block4[j].ip != ips[i]) j++;
        if (j < mock_block4_cnt) continue;
        assert(j < BLOCK_BATCH_SIZE);
        mock_block4[mock_block4_cnt++] = (typeof(mock_block4[0])){.ip = ips[i]};
    }
}

static void make_test_range_store(range_store_t *s, int v6, char tmpl[32])
{
    strcpy(tmpl, "/tmp/xdpfw-maps-XXXXXX");
    assert(mkdtemp(tmpl));
    int dir = open(tmpl, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dir >= 0);
    int rmaps[2] = {v6 ? -1 : RANGES, v6 ? RANGES : -1};
    assert(!init_range_store(s, dir, 2, rmaps));
    u32 dummy[2] = {0};
    assert(!restore_ranges(dir, 2, rmaps, dummy));
}

static void destroy_test_range_store(range_store_t *s, const char *tmpl)
{
    unlinkat(s->dir, s->name, 0);
    unlinkat(s->dir, s->pending, 0);
    close(s->dir);
    rmdir(tmpl);
}

static void test_subnet_search(void)
{
    // Cross an octet boundary, with hits on both sides and at the midpoint.
    static config__t cfg;
    set_cfg_defaults(&cfg);
    cfg.auto_subnet_ban_threshold = 4;
    u32 entries[41 * 4];
    for (int i = 0; i < 41; i++)
        for (int j = 0; j < 4; j++)
            entries[i * 4 + j] = htonl(0x1100f000u + (40 - i) * 512 + j);
    u64 now = get_boot_nano_time();
    int offsets[] = {0, 20, 40, 1};
    for (int i = 0; i < 4; i++)
    {
        u32 ip = htonl(0x1100f0ffu + offsets[i] * 512);
        mock_shield4[i].ip = ip;
        mock_shield4[i].val.outbound_expires = i == 3 ? now : now + 1;
        mock_block4[i] = (typeof(mock_block4[0])){ip, now + 1, 0};
    }
    mock_shield4_cnt = mock_block4_cnt = 4;
    count = 0;
    width = sizeof(lpm_trie_key_t);
    capacity = MAX_MY_IPS + MAX_MY_IP6S;
    u32 pos = 41 * 4;
    add_sampled_blocks(entries, pos);
    range_store_t store;
    char tmpl[32];
    make_test_range_store(&store, 0, tmpl);
    subnet_ban_stats_t stats;
    subnet_ban_event_t events[2];
    assert(apply_auto_subnet_bans(0, &store, -1, SHIELD, BLOCK, GUARD, POLICY, &cfg, entries, pos, now, events, 2, &stats) == 2);
    assert(stats.installed == 38 && stats.vetoed == 3 && stats.released == 1);
    assert(events[0].released == 1 && mock_block4[3].deleted);
    assert(!stats.error && !stats.unattempted && !stats.guard_errors && !stats.release_errors);

    // Capacity limit during staging commits the preceding candidates and still runs cleanup.
    for (int i = 0; i < 2; i++)
    {
        destroy_test_range_store(&store, tmpl);
        count = 0;
        make_test_range_store(&store, 0, tmpl);
        store.capacity[0] = 3;
        mock_block4[3].deleted = 0;
        guard_error = i ? EIO : 0;
        assert(apply_auto_subnet_bans(0, &store, -1, SHIELD, BLOCK, GUARD, POLICY, &cfg, entries, pos, now, events, 2, &stats) == 2);
        assert(stats.installed == 3 && stats.added == 3 && stats.error == -ENOSPC);
        assert(stats.unattempted == 34 && stats.vetoed == 3 && !stats.skipped);
        assert(stats.release_errors == i && stats.released == !i);
    }
    guard_error = 0;
    // Mid-commit map write failure aborts release of single-IP bans.
    destroy_test_range_store(&store, tmpl);
    count = 0;
    make_test_range_store(&store, 0, tmpl);
    mock_block4[3].deleted = 0;
    fail_at = 4;
    fail_errno = EIO;
    assert(apply_auto_subnet_bans(0, &store, -1, SHIELD, BLOCK, GUARD, POLICY, &cfg, entries, pos, now, events, 2, &stats) == -EIO);
    assert(!stats.installed && !stats.released && !mock_block4[3].deleted && stats.error == -EIO);
    fail_at = 0;
    // Lookup error during guard check aborts without installing.
    destroy_test_range_store(&store, tmpl);
    count = 0;
    make_test_range_store(&store, 0, tmpl);
    range_lookup_error = 1;
    assert(apply_auto_subnet_bans(0, &store, -1, SHIELD, BLOCK, GUARD, POLICY, &cfg, entries, pos, now, events, 2, &stats) == -EIO);
    assert(!stats.installed && stats.error == -EIO && stats.unattempted == 37);
    range_lookup_error = 0;
    fail_errno = EPERM;
    destroy_test_range_store(&store, tmpl);
    mock_shield4_cnt = mock_block4_cnt = count = 0;
}

static void test_auto_subnet_bans(void)
{
    static config__t cfg;
    memset(&cfg, 0, sizeof(cfg));
    set_cfg_defaults(&cfg);
    cfg.abuse_profile = 2; // These fixtures exercise balanced thresholds and TTL.
    cfg.my_ips[0] = "192.0.2.10";
    cfg.my_ips_cnt = 1;

    count = 0;
    capacity = MAX_MY_IPS + MAX_MY_IP6S;
    width = sizeof(lpm_trie_key_t);
    mock_range_lpm = 1;

    // Pre-install a permanent /16 parent covering 198.51.100.0/24.
    lpm_trie_key_t perm16 = {.prefix_len = 16, .data = inet_addr("198.51.0.0")};
    memcpy(keys[count], &perm16, width);
    key_vals[count++] = 0;

    // Trusted /32 child inside 85.217.149.0/24 and /16 parent covering 85.216.140.0/24.
    mock_trusted4[0] = (lpm_trie_key_t){.prefix_len = 32, .data = inet_addr("85.217.149.7")};
    mock_trusted4[1] = (lpm_trie_key_t){.prefix_len = 16, .data = inet_addr("85.216.0.0")};
    mock_trusted4_cnt = 2;

    u64 now = get_boot_nano_time();
    // Active outbound shield in 198.46.134.0/24, expired shield in 198.46.135.0/24,
    // inbound-only shields in 198.46.136.0/24 (< 2x threshold: vetoed) and 198.46.137.0/24 (>= 2x: escalated).
    mock_shield4[0].ip = inet_addr("198.46.134.5");
    mock_shield4[0].val = (shield_value_t){.outbound_expires = now + 300 * NANO_TO_SEC};
    mock_shield4[1].ip = inet_addr("198.46.135.5");
    mock_shield4[1].val = (shield_value_t){.outbound_expires = now - 1};
    mock_shield4[2].ip = inet_addr("198.46.136.5");
    mock_shield4[2].val = (shield_value_t){.inbound = {.generation = 1, .admission_id = 1, .expires = now + 300 * NANO_TO_SEC}};
    mock_shield4[3].ip = inet_addr("198.46.137.5");
    mock_shield4[3].val = (shield_value_t){.inbound = {.generation = 1, .admission_id = 1, .expires = now + 300 * NANO_TO_SEC}};
    mock_shield4_cnt = 4;

    u32 entries[320];
    u32 pos = 0;
    fill_prefix_sample(entries, &pos, "203.0.113.0", 15);  // below threshold (15 < 16)
    fill_prefix_sample(entries, &pos, "203.0.114.0", 16);  // triggers ban!
    fill_prefix_sample(entries, &pos, "198.51.100.0", 20); // skipped: permanent /16 parent
    fill_prefix_sample(entries, &pos, "10.1.2.0", 20);     // vetoed: RFC1918
    fill_prefix_sample(entries, &pos, "100.64.5.0", 20);   // vetoed: CGNAT
    fill_prefix_sample(entries, &pos, "192.0.2.0", 20);    // vetoed: my_ips
    fill_prefix_sample(entries, &pos, "85.217.149.0", 20); // vetoed: trusted child /32
    fill_prefix_sample(entries, &pos, "85.216.140.0", 20); // vetoed: trusted parent /16
    fill_prefix_sample(entries, &pos, "198.46.134.0", 35); // vetoed: active outbound shield (>= 2x still vetoed!)
    fill_prefix_sample(entries, &pos, "198.46.135.0", 18); // triggers ban! (shield expired)
    fill_prefix_sample(entries, &pos, "198.46.136.0", 20); // vetoed: active inbound shield (< 2x threshold)
    fill_prefix_sample(entries, &pos, "198.46.137.0", 32); // triggers ban! (inbound shield overridden at >= 2x)

    // Populate mock_block4 to verify covered temporary single-IP release while
    // preserving permanent bans, longer manual bans, and non-escalated /24s.
    mock_block4[0] = (typeof(mock_block4[0])){inet_addr("203.0.114.1"), now + 3600ULL * NANO_TO_SEC, 0};     // released
    mock_block4[1] = (typeof(mock_block4[0])){inet_addr("203.0.114.2"), 0, 0};                               // permanent: kept
    mock_block4[2] = (typeof(mock_block4[0])){inet_addr("203.0.114.3"), now + 2000000ULL * NANO_TO_SEC, 0};  // > 6d: kept
    mock_block4[3] = (typeof(mock_block4[0])){inet_addr("198.46.135.9"), now + 86400ULL * NANO_TO_SEC, 0};   // released
    mock_block4[4] = (typeof(mock_block4[0])){inet_addr("198.46.134.9"), now + 3600ULL * NANO_TO_SEC, 0};    // vetoed /24: kept
    mock_block4_cnt = 5;
    owner = 0;

    add_sampled_blocks(entries, pos);
    range_store_t store;
    char tmpl[32];
    make_test_range_store(&store, 0, tmpl);
    subnet_ban_event_t events[8];
    subnet_ban_stats_t stats = {0};
    policy_error = 1;
    assert(!apply_auto_subnet_bans(0, &store, TRUSTED4, SHIELD, BLOCK, GUARD, POLICY, &cfg, entries, pos, now, events, 8, &stats));
    assert(!stats.installed && !stats.released && stats.vetoed == 11 && stats.guard_errors == 1);
    policy_error = 0;
    mock_generation = 1;
    // A restarted walk never reaches ENOENT. No prefix is safe to escalate.
    restart_shield_walk = 1;
    assert(!apply_auto_subnet_bans(0, &store, TRUSTED4, SHIELD, BLOCK, GUARD, POLICY, &cfg, entries, pos, now, events, 8, &stats));
    assert(!stats.installed && !stats.released && stats.vetoed == 11 && stats.guard_errors == 1);
    restart_shield_walk = 0;
    // 31 live with an inbound shield cannot fall back to the ordinary threshold of 16.
    int last = mock_block4_cnt - 1;
    assert(mock_block4[last].ip == inet_addr("198.46.137.32"));
    mock_block4[last].until = now - 1;
    assert(apply_auto_subnet_bans(0, &store, TRUSTED4, SHIELD, BLOCK, -1, POLICY, &cfg, entries, pos, now, events, 8, &stats) == 2);
    assert(stats.vetoed == 8 && !stats.guard_errors);
    mock_generation = 2;
    // Stale-generation inbound shields (policy_gen=2 != shield.generation=1) do not double /24 threshold.
    destroy_test_range_store(&store, tmpl);
    count = 1;
    make_test_range_store(&store, 0, tmpl);
    assert(apply_auto_subnet_bans(0, &store, TRUSTED4, SHIELD, BLOCK, -1, POLICY, &cfg, entries, pos, now, events, 8, &stats) == 4);
    destroy_test_range_store(&store, tmpl);
    mock_generation = 1;
    count = 1; // Keep the permanent parent.
    make_test_range_store(&store, 0, tmpl);
    mock_block4[last].until = 0;
    int nev = apply_auto_subnet_bans(0, &store, TRUSTED4, SHIELD, BLOCK, GUARD, POLICY, &cfg, entries, pos, now, events, 8, &stats);
    assert(nev == 3);
    assert(stats.installed == 3 && stats.added == 3);
    assert(stats.skipped == 1);
    assert(stats.vetoed == 7);
    assert(stats.released == 2);
    assert(events[0].active == 18 && events[0].released == 1 && events[0].block_time == 518400); // 198.46.135.0/24
    assert(events[1].active == 32 && events[1].released == 0 && events[1].block_time == 518400); // 198.46.137.0/24
    assert(events[2].active == 16 && events[2].released == 1 && events[2].block_time == 518400); // 203.0.114.0/24
    assert(mock_block4[0].deleted == 1 && mock_block4[1].deleted == 0 && mock_block4[2].deleted == 0);
    assert(mock_block4[3].deleted == 1 && mock_block4[4].deleted == 0 && owner == 0);

    // Anti-churn: re-running 60s later skips all 3 because >= 50% TTL remains.
    nev = apply_auto_subnet_bans(0, &store, TRUSTED4, SHIELD, BLOCK, GUARD, POLICY, &cfg, entries, pos, now + 60 * NANO_TO_SEC, events, 8, &stats);
    assert(nev == 0 && stats.installed == 0 && stats.skipped == 4 && stats.vetoed == 7 && stats.released == 0);

    // Upgrade short manual temporary ban (< 50% TTL remaining) on 203.0.114.0/24.
    lpm_key_any_t k203 = {.v4 = {.prefix_len = 24, .data = inet_addr("203.0.114.0")}};
    range_tx_t *rtx = NULL;
    assert(!begin_ranges(&store, &rtx));
    assert(stage_range(rtx, &k203, 0, now + 300 * NANO_TO_SEC, NULL) == 1);
    assert(!commit_ranges(rtx, NULL));
    free_ranges(rtx);
    int idx = key_index(&k203.v4);
    assert(idx >= 0);
    nev = apply_auto_subnet_bans(0, &store, TRUSTED4, SHIELD, BLOCK, GUARD, POLICY, &cfg, entries, pos, now, events, 8, &stats);
    assert(!nev && stats.vetoed == 8 && !stats.guard_errors); // Released .1 is missing.
    mock_block4[0].deleted = 0;
    nev = apply_auto_subnet_bans(0, &store, TRUSTED4, SHIELD, BLOCK, GUARD, POLICY, &cfg, entries, pos, now, events, 8, &stats);
    assert(nev == 1 && stats.installed == 1 && stats.added == 0 && key_vals[idx] == now + 518400ULL * NANO_TO_SEC);

    // Disabled config does nothing.
    cfg.auto_subnet_ban_threshold = 0;
    nev = apply_auto_subnet_bans(0, &store, TRUSTED4, SHIELD, BLOCK, GUARD, POLICY, &cfg, entries, pos, now, events, 8, &stats);
    assert(nev == 0 && stats.installed == 0 && stats.skipped == 0 && stats.vetoed == 0 && stats.released == 0);

    // Auto-escalated /24 covered by a longer temporary /23 stays hidden in LPM,
    // releases covered single-IP bans, and appears when the /23 parent is removed.
    destroy_test_range_store(&store, tmpl);
    count = 1; // Keep the permanent parent.
    make_test_range_store(&store, 0, tmpl);
    cfg.auto_subnet_ban_threshold = -1;
    lpm_key_any_t k23 = {.v4 = {.prefix_len = 23, .data = inet_addr("203.0.114.0")}};
    assert(!begin_ranges(&store, &rtx));
    assert(stage_range(rtx, &k23, 0, now + 1000000ULL * NANO_TO_SEC, NULL) == 1);
    assert(!commit_ranges(rtx, NULL));
    free_ranges(rtx);
    mock_block4[0].deleted = 0;
    mock_block4[3].deleted = 0;
    nev = apply_auto_subnet_bans(0, &store, TRUSTED4, SHIELD, BLOCK, GUARD, POLICY, &cfg, entries, pos, now, events, 8, &stats);
    assert(nev == 3 && stats.installed == 3 && stats.added == 3 && mock_block4[0].deleted == 1);
    assert(key_index(&k23.v4) >= 0 && key_index(&k203.v4) < 0); // /24 hidden under longer /23
    assert(!begin_ranges(&store, &rtx));
    assert(stage_range(rtx, &k23, 0, 0, NULL) == 1);
    assert(!commit_ranges(rtx, NULL));
    free_ranges(rtx);
    idx = key_index(&k203.v4);
    assert(key_index(&k23.v4) < 0 && idx >= 0 && key_vals[idx] == now + 518400ULL * NANO_TO_SEC);

    destroy_test_range_store(&store, tmpl);
    mock_block4_cnt = 0;
    mock_trusted4_cnt = 0;
    mock_shield4_cnt = 0;
    mock_range_lpm = 0;
    count = 0;
}

#ifdef ENABLE_IPV6
static void fill_prefix6_sample(struct in6_addr *buf, u32 *pos, const char *ip6_str, u32 n)
{
    struct in6_addr a6;
    assert(inet_pton(AF_INET6, ip6_str, &a6) == 1);
    for (u32 i = 0; i < n; i++)
    {
        buf[*pos] = a6;
        buf[*pos].s6_addr[15] = i + 1;
        (*pos)++;
    }
}

static void test_auto_subnet_bans6(void)
{
    static config__t cfg;
    memset(&cfg, 0, sizeof(cfg));
    set_cfg_defaults(&cfg);
    cfg.abuse_profile = 2; // These fixtures exercise balanced thresholds and TTL.
    cfg.my_ip6s[0] = "2001:db8:1::10";
    cfg.my_ip6s_cnt = 1;

    count = 0;
    capacity = MAX_MY_IPS + MAX_MY_IP6S;
    width = sizeof(lpm_trie_key6_t);

    struct in6_addr entries6[64];
    u32 pos = 0;
    fill_prefix6_sample(entries6, &pos, "2604:a880:400:d0::1", 3);  // below balanced threshold6 (3 < 4)
    fill_prefix6_sample(entries6, &pos, "2604:a880:400:d1::1", 4);  // triggers /64 ban!
    fill_prefix6_sample(entries6, &pos, "fe80::1", 6);              // vetoed: link-local
    fill_prefix6_sample(entries6, &pos, "fc00:1::1", 6);            // vetoed: ULA
    fill_prefix6_sample(entries6, &pos, "2001:db8:1::99", 6);       // vetoed: my_ip6s

    u64 now = get_boot_nano_time();
    memcpy(mock_block6, entries6 + 3, 4 * sizeof(*entries6));
    mock_block6_cnt = 4;
    range_store_t store;
    char tmpl[32];
    make_test_range_store(&store, 1, tmpl);
    subnet_ban_event_t events[4];
    subnet_ban_stats_t stats = {0};
    assert(!apply_auto_subnet_bans(1, &store, TRUSTED6, -1, BLOCK6, -1, POLICY, &cfg, entries6, pos, now, events, 4, &stats));
    block_error = EIO;
    assert(!apply_auto_subnet_bans(1, &store, TRUSTED6, SHIELD6, BLOCK6, -1, POLICY, &cfg, entries6, pos, now, events, 4, &stats));
    assert(stats.guard_errors == 1 && stats.vetoed == 4 && !count);
    block_error = 0;
    confirm_reads = 0;
    policy_error = 1; // IPv6 ignores inbound generation even if the policy lookup would fail.
    int nev = apply_auto_subnet_bans(1, &store, TRUSTED6, SHIELD6, BLOCK6, -1, POLICY, &cfg, entries6, pos, now, events, 4, &stats);
    policy_error = 0;
    assert(nev == 1 && stats.installed == 1 && stats.added == 1 && stats.vetoed == 3);
    assert(events[0].v6 == 1 && events[0].active == 4 && events[0].block_time == 518400);
    char cidr[64];
    assert(format_lpm_cidr(&events[0].key, 1, cidr, sizeof(cidr)) == 0);
    assert(!strcmp(cidr, "2604:a880:400:d1::/64") && confirm_reads == 4);
    destroy_test_range_store(&store, tmpl);
    count = 0;
    make_test_range_store(&store, 1, tmpl);
    cfg.abuse_profile = 3;
    struct in6_addr check[] = {mock_block6[0], mock_block6[0], mock_block6[1]};
    assert(!apply_auto_subnet_bans(1, &store, TRUSTED6, SHIELD6, BLOCK6, -1, POLICY, &cfg, check, 2, now, events, 4, &stats));
    assert(!stats.guard_errors && stats.vetoed == 1);
    confirm_reads = 0;
    assert(apply_auto_subnet_bans(1, &store, TRUSTED6, SHIELD6, BLOCK6, -1, POLICY, &cfg, check, 3, now, events, 4, &stats) == 1);
    assert(confirm_reads == 2);
    destroy_test_range_store(&store, tmpl);
    count = 0;
    make_test_range_store(&store, 1, tmpl);

    // Single-tenant IPv6 /64 does not double its threshold on an inbound-only shield.
    inbound6 = 1;
    pos = 0;
    fill_prefix6_sample(entries6, &pos, "2604:a880:400:d1::", 3);
    memcpy(mock_block6, entries6, pos * sizeof(*entries6));
    mock_block6_cnt = 3;
    assert(apply_auto_subnet_bans(1, &store, TRUSTED6, SHIELD6, BLOCK6, -1, POLICY, &cfg, entries6, pos, now, events, 4, &stats) == 1);
    confirm_reads = 0;
    assert(!apply_auto_subnet_bans(1, &store, TRUSTED6, SHIELD6, BLOCK6, -1, POLICY, &cfg, entries6, pos, now, events, 4, &stats));
    assert(stats.skipped == 1 && !confirm_reads);
    destroy_test_range_store(&store, tmpl);
    inbound6 = mock_block6_cnt = 0;
    count = 0;
}
#endif

static void test_range_projection(void)
{
    const char *cidr[] = {"192.0.2.128/25", "192.0.2.0/23", "192.0.2.130/32",
                          "192.0.2.129/25", "192.0.3.0/24", "198.51.100.0/24",
                          "2001:db8::/47", "2001:db8:1::/65", "2001:db8:1::1/128"};
    u64 until[] = {200, 600, 700, 300, 600, 99, 400, 100, 401};
    range_row_t rows[9] = {0};
    for (int i = 0; i < 9; i++)
    {
        int v6;
        assert(!parse_drop_range_key(cidr[i], &v6, &rows[i].key));
        rows[i].v6 = v6;
        rows[i].until = until[i];
    }
    size_t n = project_ranges(rows, 9, 100);
    assert(n == 7 && rows[1].until == 300 && rows[1].hidden && !rows[2].hidden && rows[3].hidden);
    assert(!rows[4].hidden && rows[5].hidden && !rows[6].hidden);
    rows[0].until = 250;
    rows[4].until = 0;
    n = project_ranges(rows, n, 100);
    assert(n == 5 && !rows[1].hidden && !rows[3].hidden && !rows[4].until);
    assert(project_ranges(rows, n, 601) == 2 && rows[0].until == 700);
}

int main(void)
{
    test_range_projection();
    test_prefix_stats();
    shield_value_t mixed = {.inbound = {.generation = 2, .expires = 300, .admission_id = 7}, .outbound_expires = 200};
    assert(!stale_shield(&mixed, 199, 3) && stale_shield(&mixed, 200, 3));
    assert(!stale_shield(&mixed, 200, 2) && stale_shield(&mixed, 300, 2));
    // A read-only consumer and GC see the same final batch, including its data.
    block_batch_t batch;
    assert(read_block_batch(BLOCK6, 0, &batch) == 1 && batch.next == 7);
    assert(batch.count == 2 && batch.keys.v6[1] == (((u128)1 << 96) | 2));
    assert(read_block_batch(BLOCK6, batch.next, &batch) == 0 && !batch.next);
    assert(batch.count == 2 && !batch.deadlines[0] && batch.deadlines[1] == 42);
    assert(read_block_batch(BLOCK6, 8, &batch) == -1 && errno == EIO);
    retained = 1;
    block_gc_t gc = {0};
    guard_error = ENOSPC;
    assert(!collect_block_batch(BLOCK, GUARD, 0, 2, &gc) && gc.skipped == 1 && retained);
    guard_error = EIO;
    assert(collect_block_batch(BLOCK, GUARD, 0, 2, &gc) < 0 && retained);
    guard_error = 0;
    gc = (block_gc_t){0};
    owner = BAN_GUARD_XDP;
    assert(!collect_block_batch(BLOCK, GUARD, 0, 2, &gc) && gc.skipped == 1 && retained);
    assert(owner == BAN_GUARD_XDP);
    owner = BAN_GUARD_MANUAL; // abandoned by a previous flock holder
    retained = 42; // renewal between batch snapshot and guarded re-read
    assert(!collect_block_batch(BLOCK, GUARD, 0, 2, &gc) && gc.skipped == 2 && retained && !owner);
    retained = 1;
    assert(!collect_block_batch(BLOCK, GUARD, 0, 2, &gc) && gc.deleted == 1 && !retained && !owner);
    assert(gc.active == 3 && gc.permanent == 3);
    owner = BAN_GUARD_MANUAL;
    assert(!collect_block_batch(BLOCK, GUARD, 0, 2, &gc) && gc.recovered == 2 && !owner);
    retained = 0;
    block_error = EIO;
    protocol = IPPROTO_UDP;
    assert(sweep(FLOW4, "map_allow", FLOWS, 0, BLOCK, SHIELD, UDP4, 1, 0) && !deleted);
    block_error = 0;
    test_ranges();
#ifdef ENABLE_IPV6
    test_ranges6();
#endif
#ifdef ENABLE_IP_RANGE_DROP
    test_range_retry();
#endif
    test_addresses(AF_INET);
    test_addresses(AF_INET6);
    check_gc(IPPROTO_UDP, 0, 0, 0, 0);
#ifdef ENABLE_ALLOW_CACHE
    udp_token = 8;
    check_gc(IPPROTO_UDP, 0, 0, 2, 1);
    udp_token = 0;
    check_gc(IPPROTO_UDP, 0, 0, 1, 1);
    udp_token = 7;
    udp_error = ENOENT;
    check_gc(IPPROTO_UDP, 0, 0, 0, 1);
    udp_error = EIO;
    deleted = 0;
    assert(sweep(FLOW4, "map_allow", FLOWS, 0, BLOCK, SHIELD, UDP4, 1, 0) && !deleted);
    udp_error = 0;
    bad_size = 8;
    assert(get_map_fd_pin(XDP_MAP_PIN_DIR, "map_udp_id") < 0);
    bad_size = 0;
#endif
    check_gc(IPPROTO_UDP, 1, 0, 0, 1);
    check_gc(IPPROTO_UDP, 0, 1, 0, 1);
    check_gc(IPPROTO_TCP, 0, 0, 0, 1);
    check_gc(IPPROTO_TCP, 0, 0, 1, 1); // Outbound only
    check_gc(IPPROTO_TCP, 0, 0, 2, 0); // Matching inbound grant
    check_gc(IPPROTO_TCP, 0, 0, 3, 1); // Old generation
    check_gc(IPPROTO_TCP, 0, 0, 4, 1); // Different admission
    check_gc(IPPROTO_TCP, 0, 0, 5, 0); // In-flight grant replacement
    check_gc(IPPROTO_TCP, 0, 1, 2, 1);
    for (int i = 0; i < 2; i++)
    {
        renewing = i ? SHIELD : FLOW4;
        reads = deleted = 0;
        assert(!sweep(renewing, "renewal", i ? SHIELDS : FLOWS, 0, BLOCK, SHIELD, UDP4, 10 * NANO_TO_SEC, 0));
        assert(!deleted && reads == 2);
    }
    renewing = 0;
    test_unban(0);
#ifdef ENABLE_IPV6
    test_unban(1);
#endif
    protocol = IPPROTO_TCP;
    expired = blocked = deleted = 0;
    shielded = -1;
    assert(sweep(FLOW4, "map_allow", FLOWS, 0, BLOCK, SHIELD, UDP4, 1, 0) && !deleted);
    shielded = 0;
    churn = 1;
    assert(sweep(FLOW4, "map_allow", FLOWS, 0, BLOCK, SHIELD, UDP4, 1, 0) != 0 && steps == 3);
    steps = 0;
    u32 ip = 0;
    assert(evict_allow_flows(FLOW4, 0, &ip, NULL) != 0 && steps == 3);
    test_mode5_dump();
    test_subnet_search();
    test_auto_subnet_bans();
#ifdef ENABLE_IPV6
    test_auto_subnet_bans6();
    {
        // Dual-stack ALLOW with a Stage 1 dead IPv4 branch (dst_ip=127.0.0.1) and live IPv6 branch:
        // rule overall is live, IPv4 branch is dead, IPv6 branch is live.
        config__t tc = {0};
        set_cfg_defaults(&tc);
        tc.filters_cnt = 1;
        tc.filters[0].set = 1;
        tc.filters[0].enabled = 1;
        tc.filters[0].action = 1;
        tc.filters[0].ip.src_ip = "203.0.113.10";
        tc.filters[0].ip.dst_ip = "127.0.0.1";
        tc.filters[0].ip.src_ip6 = "2001:db8::/32";
        assert(!audit_rule_is_dead(&tc, 0, NULL));
        assert(audit_rule_is_dead_for_family(&tc, 0, 0) == 1);
        assert(audit_rule_is_dead_for_family(&tc, 0, 1) == 0);
        tc.filters[0].ip.src_ip = tc.filters[0].ip.dst_ip = tc.filters[0].ip.src_ip6 = NULL;
        free_cfg(&tc);
    }
#endif
    puts("Map regression tests passed.");
    return 0;
}
