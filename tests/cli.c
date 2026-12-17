// Run the real add command in child processes. Replace all privileged operations
// so a parser regression cannot modify a pinned map or a system configuration.
#include <assert.h>
#include <sys/wait.h>
#include <loader/utils/xdp.h>
#include <unistd.h>

static int writes, expect_block, fail_block;
static int pin(const char *dir, const char *name)
{
    if (!strncmp(name, "map_block", 9)) return 1;
    if (!strncmp(name, "map_allow_ip", 12)) return 2;
    assert(0);
}
static int publish(config__t *cfg)
{
    assert(!expect_block && cfg->filters[0].set);
    writes++;
    return 0;
}
int bpf_map_update_elem(int fd, const void *key, const void *value, u64 flags)
{
    assert(expect_block && fd == 1 && !writes);
    if (fail_block) { errno = EPERM; return -1; }
    u64 expiry = *(const u64 *)value;
    if (expect_block == 60)
        assert(expiry > get_boot_nano_time() + 59 * NANO_TO_SEC && expiry <= get_boot_nano_time() + 60 * NANO_TO_SEC);
    else assert(!expiry);
    writes++;
    return 0;
}
int bpf_map_delete_elem(int fd, const void *key)
{
    assert(fd == 2 && writes == 1);
    writes++;
    return 0;
}
#define lock_policy() 0
#define get_map_fd_pin pin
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
        assert(writes == (ok ? (expect_block ? 2 : 1) : 0));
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
    CHECK(1, "-c", path, "--tcp", "1", "--tdport", "80", "--action", "1");
    CHECK(1, "-c", path, "--match-all", "--action", "0");
    expect_block = 60;
    CHECK(0, "-m", "4", "-d", "192.0.2.1");
    CHECK(0, "-m", "2", "-d", "192.0.2.1", "-e", "-60");
    CHECK(0, "-m", "2", "-d", "192.0.2.1", "-e", "abc");
    CHECK(0, "-m", "2", "-d", "192.0.2.1", "-e", "60s");
    CHECK(0, "-m", "2", "-d", "192.0.2.1", "-e", "18446744074");
    CHECK(1, "-m", "2", "-d", "192.0.2.1", "-e", "60");
#ifdef ENABLE_IPV6
    CHECK(1, "-m", "2", "-v", "-d", "2001:db8::1", "-e", "60");
#else
    CHECK(0, "-c", path, "--sip6", "2001:db8::1");
#endif
    expect_block = 1;
    CHECK(1, "-m", "2", "-d", "192.0.2.1");
    fail_block = 1;
    CHECK(0, "-m", "2", "-d", "192.0.2.1");
    unlink(path);
    puts("CLI regression tests passed.");
}
