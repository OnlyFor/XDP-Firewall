// Run the real add command in child processes. Replace all privileged operations
// so a parser regression cannot modify a pinned map or a system configuration.
#include <assert.h>
#include <sys/wait.h>
#include <loader/utils/xdp.h>
#include <unistd.h>

static int writes, expect_block, fail_block, fail_guard_release, expect_v6;
static unsigned char blocked_ip[16];
static int udp_cleared, fail_udp, missing_udp;
static int live, policy_fd, filters_fd, full, swept;

static int pin(const char *dir, const char *name);
int bpf_obj_get(const char *path)
{
    const char *name = strrchr(path, '/') + 1;
    if (expect_block) return pin(NULL, name);
    if (!strcmp(name, "map_policy")) return policy_fd = dup(STDIN_FILENO);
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
    assert(0 && "Manual blocking must not open the flow table");
}
static int publish(config__t *cfg)
{
    assert(!expect_block && cfg->filters[0].set);
    writes++;
    return 0;
}
int bpf_map_lookup_elem(int fd, const void *key, void *value)
{
    if (fd == policy_fd) { *(u32 *)value = 3; return 0; }
    if (fd == filters_fd)
    {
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
int bpf_map_update_elem(int fd, const void *key, const void *value, u64 flags)
{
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
    if (fd == 6)
    {
        if (fail_guard_release) { errno = EIO; return -1; }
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
        info->key_size = expect_v6 ? 16 : 4;
        info->value_size = fd == 1 ? 8 : fd == 6 ? 4 : fd == 5 ? sizeof(udp_admission_t) :
                           sizeof(shield_value_t);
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
    assert(fd == 6);
    errno = ENOENT;
    return -1;
}
#include <loader/utils/blocks.h>
#define checkpoint_pins(stats) 0
#define lock_policy() 0
#define update_pinned_filters publish
#define main add_main
#include <rule_add/prog.c>
#undef main

static void check(int ok, int n, char **args)
{
    pid_t child = fork();
    assert(child >= 0);
    if (!child)
    {
        optind = 0;
        int rc = add_main(n, args);
        assert(writes == (ok ? (expect_block ? 2 : 1) : ((fail_udp || fail_guard_release) ? 2 : 0)));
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
    CHECK(0, "-c", path, "--tcp", "1", "--action", "0", "--allow-time", "0");
    CHECK(0, "-c", path, "--tcp", "1", "--min-ttl", "-2");
    CHECK(0, "-c", path, "--tdport", "80");
    CHECK(0, "-c", path, "-i", "1", "--tcp", "1");
    CHECK(0, "-c", path, "--idx", "1", "-s", "--match-all");
    CHECK(0, "-c", path, "-i", "2", "--action", "0", "--match-all");
    CHECK(0, "-c", path, "-i", "2", "--action", "0", "--match-all", "-s");
    CHECK(0, "-c", path, "--ephemeral", "-s", "--tcp", "1");
    CHECK(1, "-c", path, "--ephemeral", "--tcp", "1", "--action", "0");
    {
        config__t saved = {0};
        assert(!load_cli_cfg(&saved, path) && saved.filters_cnt == 0);
        free_cfg(&saved);
    }
    CHECK(1, "-c", path, "-i", "1", "--tcp", "1", "--action", "0");
    CHECK(1, "-c", path, "--idx", "1", "--tcp", "1", "--action", "1");
    CHECK(1, "-c", path, "--tcp", "1");
    {
        config__t saved = {0};
        assert(!load_cli_cfg(&saved, path) && saved.filters_cnt == 2);
        free_cfg(&saved);
    }
    CHECK(1, "-c", path, "--tcp", "1", "--tdport", "80", "--action", "1");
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
    unlink(path);
    puts("CLI regression tests passed.");
}
