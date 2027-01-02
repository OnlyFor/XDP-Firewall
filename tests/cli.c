// Run the real add command in child processes. Replace all privileged operations
// so a parser regression cannot modify a pinned map or a system configuration.
#include <assert.h>
#include <common/ip_policy.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <loader/utils/xdp.h>
#include <unistd.h>

static int writes, expect_block, fail_block, fail_guard_release, expect_v6;
static unsigned char blocked_ip[16];
static int udp_cleared, fail_udp, missing_udp;
static int live, policy_fd, filters_fd, range_fd = -1, full, swept;
static int caps_fd = -1, missing_caps, caps_writes;
static cache_caps_t caps_staged[2];
static int svc_fd = -1, missing_svc, short_svc, svc_writes;
static service_ports_t svc_staged[2];
static int trusted_fd[2] = {-1, -1}, missing_trust = -1, wrong_capacity = -1;
static int expect_range, range_full, range_expired;
static filter_t staged[MAX_FILTERS];
static u32 staged_count;

static int pin(const char *dir, const char *name);
int libbpf_num_possible_cpus(void) { return 2; }
int bpf_obj_get(const char *path)
{
    const char *name = strrchr(path, '/') + 1;
    if (expect_block) return pin(NULL, name);
    if (expect_range && !strcmp(name, "map_range_drop")) return range_fd = dup(STDIN_FILENO);
    if (!strcmp(name, "map_policy")) return policy_fd = dup(STDIN_FILENO);
#ifdef ENABLE_ALLOW_CACHE
    if (!strcmp(name, "map_cache_caps") && !missing_caps) return caps_fd = dup(STDIN_FILENO);
#endif
    if (!strcmp(name, "map_filter_stats") || !strcmp(name, "map_cache_caps")) { errno = ENOENT; return -1; }
    if (!strcmp(name, "map_service_ports"))
    {
#ifdef ENABLE_OUTBOUND_BYPASS
        if (!missing_svc) return svc_fd = dup(STDIN_FILENO);
#endif
        errno = ENOENT;
        return -1;
    }
    if (IS_PEER_PIN(name, trusted_ip))
    {
        int v6 = !strcmp(name, "map_trusted_ip6");
        if (missing_trust == v6) { errno = ENOENT; return -1; }
        return trusted_fd[v6] = dup(STDIN_FILENO);
    }
    assert(!strcmp(name, "map_filters"));
    return filters_fd = dup(STDIN_FILENO);
}

static int pin(const char *dir, const char *name)
{
    if (!strncmp(name, "map_udp_id", 10))
    {
        assert(!strcmp(name, expect_v6 ? "map_udp_id6" : "map_udp_id"));
        if (missing_udp) { errno = ENOENT; return -1; }
        return 5;
    }
    if (!strncmp(name, "map_ban_guard", 13)) return 6;
    if (!strncmp(name, "map_block", 9)) return 1;
    if (!strncmp(name, "map_allow_ip", 12)) return 2;
    if (!strcmp(name, "map_service_ports")) { errno = ENOENT; return -1; }
    if (!strncmp(name, "map_abuse", 9)) return 8;
    if (!strncmp(name, "map_port_scan", 13)) return 9;
    assert(0 && "Manual blocking must not open the flow table");
}
int bpf_map_lookup_elem(int fd, const void *key, void *value)
{
    if (expect_range && fd == range_fd)
    {
        const lpm_trie_key_t *k = key;
        if (k->prefix_len == 32 && k->data == inet_addr("198.51.100.1") && !swept)
        {
            *(u64 *)value = range_expired ? 1 : UINT64_MAX;
            return 0;
        }
        errno = ENOENT;
        return -1;
    }
#ifdef ENABLE_ALLOW_CACHE
    if (!expect_block && fd == caps_fd)
    {
        cache_caps_t defaults = {
            .flow_pps = ALLOW_CACHE_MAX_FLOW_PPS + !!ALLOW_CACHE_MAX_FLOW_PPS,
            .flow_bps = ALLOW_CACHE_MAX_FLOW_BPS + !!ALLOW_CACHE_MAX_FLOW_BPS,
            .ip_pps = ALLOW_CACHE_MAX_IP_PPS + !!ALLOW_CACHE_MAX_IP_PPS,
            .ip_bps = ALLOW_CACHE_MAX_IP_BPS + !!ALLOW_CACHE_MAX_IP_BPS,
        };
        *(cache_caps_t *)value = writes ? caps_staged[*(const u32 *)key >> 1] : defaults;
        return 0;
    }
#endif
    if (!expect_block && fd == svc_fd)
    {
        if (writes) memcpy(value, &svc_staged[*(const u32 *)key >> 1], sizeof(service_ports_t));
        else memset(value, 0xff, sizeof(service_ports_t)); // empty rules default to PASS
        return 0;
    }
    if (fd == policy_fd) { *(u32 *)value = 3 + writes; return 0; }
    if (fd == filters_fd)
    {
        if (writes)
        {
            u32 slot = *(const u32 *)key;
            assert(slot < staged_count);
            memcpy(value, &staged[slot], sizeof(filter_t));
            return 0;
        }
        assert(*(const u32 *)key == MAX_FILTERS);
        if (live < 0) { errno = EIO; return -1; }
        *(filter_t *)value = (filter_t){.set = live};
        return 0;
    }
    assert(fd == 5 && writes == 1 && !memcmp(key, blocked_ip, expect_v6 ? 16 : 4));
    udp_admission_t *source = value;
    source->udp_id = 27;
#if defined(ENABLE_ALLOW_CACHE) && !defined(ENABLE_PERCPU_LRU)
    source->rate = (cl_stats_t){.pps = 17, .bps = 2048, .next_update = 456};
#endif
    return 0;
}
static int fail_save = 0;

int bpf_map_update_elem(int fd, const void *key, const void *value, u64 flags)
{
    if (expect_range && fd == range_fd)
    {
        assert(flags == BPF_ANY && *(const u64 *)value == 0);
        if (range_full && !swept) { errno = ENOSPC; return -1; }
        writes++;
        return 0;
    }
    // Generation 3 is active. Verify the real CLI fills the inactive bank
    // in configuration order before committing generation 4 (or rolls back to 5 on fail_save).
    if (!expect_block)
    {
        assert(flags == BPF_ANY);
        if (fail_save && writes == 1)
        {
            // A failed rename reselects the original bank without recompiling disk rules.
            assert(fd == policy_fd && !*(const u32 *)key && *(const u32 *)value == 5);
            writes++;
            return 0;
        }
        assert(!writes);
        if (fd == caps_fd)
        {
            assert(caps_writes < 2 && *(const u32 *)key == (u32)caps_writes * 2);
            caps_staged[caps_writes++] = *(const cache_caps_t *)value;
            return 0;
        }
        if (fd == svc_fd)
        {
            assert(*(const u32 *)key == (u32)svc_writes * 2);
            assert(svc_writes < 2);
            memcpy(&svc_staged[svc_writes++], value, sizeof(service_ports_t));
            return 0;
        }
        if (fd == filters_fd)
        {
            assert(*(const u32 *)key == staged_count && staged_count < MAX_FILTERS);
            memcpy(&staged[staged_count++], value, sizeof(filter_t));
            return 0;
        }
#ifdef ENABLE_OUTBOUND_BYPASS
        assert(svc_writes == 2);
#endif
#ifdef ENABLE_ALLOW_CACHE
        assert(caps_writes == 2);
        if (staged[0].tcp.enabled && staged[0].do_ip_pps && staged[0].ip_pps == 1)
            assert(caps_staged[1].ip_pps == 1 && caps_staged[0].ip_pps != 1);
#endif
        assert(fd == policy_fd && !*(const u32 *)key && *(const u32 *)value == 4);
        assert(staged_count && staged[0].set);
        assert(staged_count == MAX_FILTERS || !staged[staged_count - 1].set);
        for (u32 i = 1; i + 1 < staged_count; i++)
            assert(staged[i].set && staged[i].config_idx > staged[i - 1].config_idx);
        writes++;
        return 0;
    }
    if (fd == 6) { assert(*(u32 *)value == BAN_GUARD_MANUAL); return 0; }
    if (fd == 5)
    {
        const udp_admission_t *source = value;
        assert(writes == 1 && flags == BPF_EXIST && !source->udp_id);
#if defined(ENABLE_ALLOW_CACHE) && !defined(ENABLE_PERCPU_LRU)
        assert(source->rate.pps == 17 && source->rate.bps == 2048 && source->rate.next_update == 456);
#endif
        if (fail_udp) { errno = EIO; return -1; }
        udp_cleared = 1;
        return 0;
    }
    assert(expect_block && fd == 1 && !writes);
    if (fail_block) { errno = EPERM; return -1; }
    if (full && (!swept || full == 2)) { errno = E2BIG; return -1; }
    memcpy(blocked_ip, key, expect_v6 ? 16 : 4);
    u64 expiry = *(const u64 *)value;
    if (expect_block == 60)
        assert(expiry > get_boot_nano_time() + 59 * NANO_TO_SEC && expiry <= get_boot_nano_time() + 60 * NANO_TO_SEC);
    else assert(!expiry);
    writes++;
    return 0;
}
int bpf_map_delete_elem(int fd, const void *key)
{
    if (expect_range && fd == range_fd)
    {
        const lpm_trie_key_t *k = key;
        assert(range_expired && !swept && k->prefix_len == 32 && k->data == inet_addr("198.51.100.1"));
        swept = 1;
        return 0;
    }
    if (fd == 6)
    {
        if (fail_guard_release) { errno = EIO; return -1; }
        return 0;
    }
    if (fd == 7 || fd == 8 || fd == 9)
    {
        size_t klen = (fd == 8 || fd == 9) ? (expect_v6 ? sizeof(ipv6_track_key_t) : sizeof(u32))
                                           : (expect_v6 ? sizeof(u128) : sizeof(u32));
        assert(writes == 2 && !memcmp(key, blocked_ip, klen));
        return 0;
    }
#ifdef ENABLE_ALLOW_CACHE
    assert(udp_cleared || fail_udp);
#endif
    assert(fd == 2 && writes == 1);
    assert(!memcmp(key, blocked_ip, expect_v6 ? 16 : 4));
    writes++;
    return 0;
}
int bpf_obj_get_info_by_fd(int fd, void *data, __u32 *len)
{
    if (expect_block)
    {
        struct bpf_map_info *info = data;
        info->max_entries = 2;
        info->type = fd == 6 ? BPF_MAP_TYPE_HASH : BPF_MAP_TYPE_LRU_HASH;
        info->key_size = (fd == 8 || fd == 9) ? (expect_v6 ? sizeof(ipv6_track_key_t) : sizeof(u32))
                                              : (expect_v6 ? sizeof(u128) : sizeof(u32));
        info->value_size = fd == 1 ? 8 : fd == 6 ? 4 : fd == 5 ? sizeof(udp_admission_t) :
                           fd == 8 ? sizeof(abuse_state_t) :
                           fd == 9 ? sizeof(port_scan_state_t) :
                           sizeof(shield_value_t);
        return 0;
    }
    if (expect_range && fd == range_fd)
    {
        *(struct bpf_map_info *)data = (struct bpf_map_info){.type = BPF_MAP_TYPE_LPM_TRIE,
            .key_size = sizeof(lpm_trie_key_t), .value_size = 8, .max_entries = MAX_IP_RANGES};
        return 0;
    }
    if (fd == caps_fd)
    {
        *(struct bpf_map_info *)data = (struct bpf_map_info){.type = BPF_MAP_TYPE_ARRAY, .key_size = 4,
            .value_size = sizeof(cache_caps_t), .max_entries = 4};
        return 0;
    }
    if (fd == svc_fd)
    {
        *(struct bpf_map_info *)data = (struct bpf_map_info){.type = BPF_MAP_TYPE_ARRAY, .key_size = 4,
            .value_size = sizeof(service_ports_t), .max_entries = short_svc ? 2 : 4};
        return 0;
    }
    if (fd == trusted_fd[0] || fd == trusted_fd[1])
    {
        int v6 = fd == trusted_fd[1];
        *(struct bpf_map_info *)data = (struct bpf_map_info){.type = BPF_MAP_TYPE_LPM_TRIE,
            .key_size = v6 ? sizeof(lpm_trie_key6_t) : sizeof(lpm_trie_key_t), .value_size = 1,
            .max_entries = MAX_FILTERS + (wrong_capacity == v6)};
        return 0;
    }
    if (fd == policy_fd || fd == filters_fd)
    {
        *(struct bpf_map_info *)data = (struct bpf_map_info){.type = BPF_MAP_TYPE_ARRAY, .key_size = 4,
            .value_size = fd == policy_fd ? 4 : sizeof(filter_t),
            .max_entries = fd == policy_fd ? 1 : 2 * MAX_FILTERS};
        return 0;
    }
    assert(0 && "Unexpected map descriptor");
}
int bpf_map_lookup_batch(int fd, void *in, void *out, void *keys, void *values,
                         u32 *count, const struct bpf_map_batch_opts *opts)
{
    assert(fd == 1 && full && !swept);
    swept = 1;
    *count = 0;
    errno = ENOENT;
    return -1;
}

int bpf_map_get_next_key(int fd, const void *key, void *next)
{
    if (expect_range && fd == range_fd)
    {
        if (!key && !swept)
        {
            *(lpm_trie_key_t *)next = (lpm_trie_key_t){.prefix_len = 32, .data = inet_addr("198.51.100.1")};
            return 0;
        }
        errno = ENOENT;
        return -1;
    }
    assert(fd == 6 || fd == trusted_fd[0] || fd == trusted_fd[1]);
    errno = ENOENT;
    return -1;
}
// Simulate the loader observing each saved edit. The compiled bank must
// match byte-for-byte so reload preserves existing cache generations.
static enum cfg_save_result prepare_and_check(config__t *cfg, const char *path, cfg_save_staged_t *staged)
{
    if (fail_save == 3) return CFG_SAVE_FAILED;
    return prepare_cli_cfg(cfg, path, staged);
}

static enum cfg_save_result commit_and_reload(const char *path, cfg_save_staged_t *staged)
{
    if (fail_save == 1)
    {
        abort_cfg_save(staged);
        return CFG_SAVE_FAILED;
    }
    if (fail_save == 2)
    {
        abort_cfg_save(staged);
        return CFG_DIR_SYNC_FAILED;
    }
    enum cfg_save_result rc = commit_cli_cfg(path, staged);
    if (rc != CFG_SAVED) return rc;
    config__t saved = {0};
    assert(!load_cli_cfg(&saved, path));
    assert(!update_pinned_filters(&saved));
    free_cfg(&saved);
    return CFG_SAVED;
}

#include <loader/utils/blocks.h>
#define prepare_cli_cfg prepare_and_check
#define commit_cli_cfg commit_and_reload
#define checkpoint_pins(stats) 0
#define sync_pinned_ranges(fd, add, v6) 0
#define lock_policy() 0
#define main add_main
#include <rule_add/prog.c>
#undef main

enum { UNCHANGED = 2 };
static void check(int ok, int n, char **args)
{
    pid_t child = fork();
    assert(child >= 0);
    if (!child)
    {
        optind = 0;
        int rc = add_main(n, args);
        if (expect_block) assert(writes == ((ok || fail_udp || fail_guard_release) ? 2 : 0));
        else if (fail_save == 1) assert(writes == 2);
        else if (fail_save == 2) assert(writes == 1);
        else if (ok == 1) assert(writes == 1);
        else assert(!staged_count && !writes);
        _exit(rc);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
    assert(WEXITSTATUS(status) == (ok ? EXIT_SUCCESS : EXIT_FAILURE));
}

#define CHECK(ok, ...) do { char *args[] = {"xdpfw-add", __VA_ARGS__, NULL}; \
    check(ok, sizeof(args) / sizeof(args[0]) - 1, args); } while (0)
int main(void)
{
    char path[] = P_tmpdir "/xdpfw-cli-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    const char text[] = "log_file=\"\"; filters=();";
    assert(write(fd, text, sizeof(text)-1) == sizeof(text)-1);
    close(fd);
    char *bare[] = {"xdpfw-add", NULL};
    check(0, 1, bare);
    CHECK(0, "-c", path);
    CHECK(0, "-c", path, "--action", "1");
    CHECK(0, "-c", path, "--match-a");
    CHECK(0, "-c", path, "--unknown", "--tcp", "1");
    CHECK(0, "-c", path, "--tcp", "1", "typo");
    CHECK(0, "-c", path, "--tcp", "1", "--block-time", "0");
    CHECK(0, "-c", path, "--tcp", "1", "--block-time", "-1");
    CHECK(0, "-c", path, "--tcp", "1", "--action", "0", "--allow-time", "0");
    CHECK(0, "-c", path, "--tcp", "1", "--min-ttl", "-2");
    CHECK(0, "-c", path, "--tdport", "80");
    CHECK(0, "-c", path, "-i", "1", "--tcp", "1");
    CHECK(0, "-c", path, "--idx", "1", "-s", "--match-all");
    CHECK(0, "-c", path, "-i", "2", "--action", "0", "--match-all");
    CHECK(0, "-c", path, "-i", "2", "--action", "0", "--match-all", "-s");
    CHECK(0, "-c", path, "--ephemeral", "-s", "--tcp", "1");
#ifdef ENABLE_OUTBOUND_BYPASS
    missing_svc = 1;
    CHECK(0, "-c", path, "--tcp", "1", "--action", "0");
    missing_svc = 0;
    short_svc = 1;
    CHECK(0, "-c", path, "--ephemeral", "--tcp", "1", "--action", "0");
    short_svc = 0;
#endif
    for (int v6 = 0; v6 < 2; v6++)
    {
#ifndef ENABLE_IPV6
        if (v6) break;
#endif
        missing_trust = v6;
        CHECK(0, "-c", path, "--tcp", "1", "--action", "0");
        missing_trust = -1;
        wrong_capacity = v6;
        CHECK(0, "-c", path, "--ephemeral", "--tcp", "1", "--action", "0");
        wrong_capacity = -1;
    }
#ifdef ENABLE_ALLOW_CACHE
    missing_caps = 1;
    CHECK(0, "-c", path, "--ephemeral", "--tcp", "1", "--action", "0");
    missing_caps = 0;
    CHECK(1, "-c", path, "--ephemeral", "--tcp", "1", "--action", "0", "--ip-pps", "1");
#endif
    CHECK(UNCHANGED, "-c", path, "--ephemeral", "--tcp", "1", "--enabled", "0");
    CHECK(1, "-c", path, "--ephemeral", "--tcp", "1", "--action", "0");
    {
        config__t saved = {0};
        assert(!load_cli_cfg(&saved, path) && saved.filters_cnt == 0);
        free_cfg(&saved);
    }
    CHECK(1, "-c", path, "-i", "1", "--tcp", "1", "--action", "0");
    CHECK(1, "-c", path, "--idx", "1", "--match-all", "--action", "1", "--allow-time", "60");
    // The example's catch-all shadows an appended DROP. Reject before
    // publication (writes == 0 in check()) and before atomic file replacement.
    struct stat before, after;
    assert(!stat(path, &before));
    CHECK(0, "-c", path, "--tcp", "1", "--tdport", "8080", "--action", "0");
    CHECK(0, "-c", path, "--ephemeral", "--tcp", "1", "--tdport", "8080", "--action", "0");
    CHECK(0, "-c", path, "--insert-before", "2", "--tcp", "1");
    CHECK(0, "-c", path, "--insert-before", "1", "-i", "1", "--tcp", "1", "--action", "1");
    CHECK(0, "-m", "2", "--insert-before", "1", "-d", "192.0.2.1");
#ifdef ENABLE_TCP_JUNK_FILTER
    CHECK(0, "-c", path, "-i", "1", "--tcp", "1", "--syn", "1", "--fin", "1", "--action", "0");
#endif
    assert(!stat(path, &after) && before.st_ino == after.st_ino);
    CHECK(1, "-c", path, "--insert-before", "1", "--tcp", "1", "--tdport", "8080", "--action", "0");
    CHECK(0, "-c", path, "-i", "2", "--tcp", "1", "--tdport", "8080", "--action", "1");
    CHECK(0, "-c", path, "--insert-before", "2", "--tcp", "1", "--tdport", "8080", "--action", "1");
    CHECK(1, "-c", path, "--ephemeral", "--insert-before", "1", "--udp", "1", "--udport", "443");
    {
        config__t saved = {0};
        assert(!load_cli_cfg(&saved, path) && saved.filters_cnt == 2);
        assert(!saved.filters[0].action && !strcmp(saved.filters[0].tcp.dport, "8080"));
        assert(saved.filters[1].action && saved.filters[1].allow_time == 60);
        free_cfg(&saved);
    }
    CHECK(1, "-c", path, "--tcp", "1", "--enabled", "0");
    // Stage failure (e.g. disk full / read-only dir) must abort before touching live filters.
    fail_save = 3;
    CHECK(0, "-c", path, "-i", "1", "--tcp", "1", "--tdport", "9090", "--action", "0");
    // Commit failure while replacing a rule with heap-allocated strings must roll back
    // live filters cleanly without use-after-free on replaced rule strings.
    fail_save = 1;
    CHECK(0, "-c", path, "-i", "1", "--tcp", "1", "--tdport", "9090", "--action", "0");
    // Directory fsync failure after rename must NOT roll back live filters (disk already has new config).
    fail_save = 2;
    CHECK(0, "-c", path, "-i", "1", "--tcp", "1", "--tdport", "9090", "--action", "0");
    fail_save = 0;
    CHECK(1, "-c", path, "-i", "2", "--match-all", "--action", "1", "--allow-time", "60");
    CHECK(1, "-c", path, "-i", "2", "--tcp", "1", "--tdport", "80", "--action", "1");
    CHECK(1, "-c", path, "--match-all", "--action", "0");
#ifdef ENABLE_FILTERS
    assert(!truncate(path, strlen("log_file=\"\";")));
    live = 1;
    CHECK(0, "-c", path, "-s", "--tcp", "1", "--tdport", "80", "--action", "1");
    live = -1;
    CHECK(0, "-c", path, "--match-all", "--action", "0");
    live = 0;
    CHECK(1, "-c", path, "--ephemeral", "--match-all", "--action", "0");
#endif
    expect_block = 60;
    CHECK(0, "-m", "1", "-d", "203.0.113.0/24", "-e", "3600", "-s");
    CHECK(0, "-m", "2", "--ephemeral", "-d", "192.0.2.1");
    CHECK(0, "-m", "4", "-d", "192.0.2.1");
    CHECK(0, "-m", "2", "-d", "192.0.2.1", "-e", "-60");
    CHECK(0, "-m", "2", "-d", "192.0.2.1", "-e", "abc");
    CHECK(0, "-m", "2", "-d", "192.0.2.1", "-e", "60s");
    CHECK(0, "-m", "2", "-d", "192.0.2.1", "-e", "18446744074");
    CHECK(1, "-m", "2", "-d", "192.0.2.1", "-e", "60");
#ifdef ENABLE_IPV6
    expect_v6 = 1;
    CHECK(1, "-m", "2", "-v", "-d", "2001:db8::1", "-e", "60");
    expect_v6 = 0;
#else
    CHECK(0, "-c", path, "--sip6", "2001:db8::1");
#endif
    expect_block = 1;
    CHECK(1, "-m", "2", "-d", "192.0.2.1");
#ifdef ENABLE_ALLOW_CACHE
    missing_udp = 1;
    CHECK(0, "-m", "2", "-d", "192.0.2.1");
    missing_udp = 0;
    fail_udp = 1;
    CHECK(0, "-m", "2", "-d", "192.0.2.1");
    fail_udp = 0;
#endif
    fail_guard_release = 1;
    CHECK(0, "-m", "2", "-d", "192.0.2.1");
    fail_guard_release = 0;
    full = 1;
    CHECK(1, "-m", "2", "-d", "192.0.2.1");
    full = 2;
    CHECK(0, "-m", "2", "-d", "192.0.2.1");
    full = 0;
    fail_block = 1;
    CHECK(0, "-m", "2", "-d", "192.0.2.1");
#ifdef ENABLE_IP_RANGE_DROP
    expect_block = 0;
    expect_range = 1;
    range_full = 1;
    range_expired = 0;
    CHECK(0, "-m", "1", "-d", "203.0.113.0/24");
    range_expired = 1;
    CHECK(1, "-m", "1", "-d", "203.0.113.0/24");
    expect_range = 0;
    range_full = 0;
    range_expired = 0;
#endif
    unlink(path);
    puts("CLI regression tests passed.");
}
