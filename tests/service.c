// Verify ownership checks without touching a real interface, pin or service.
#include <assert.h>
#include <loader/utils/service.c>

static int detached, fail_info, pin_reads;
static const char *name = "xdp_prog_main";
static struct xdp_program *const program = (void *)&detached;

int xdp_program__fd(const struct xdp_program *p)
{
    assert(p == program);
    return 7;
}

int bpf_obj_get_info_by_fd(int fd, void *data, u32 *len)
{
    struct bpf_prog_info *info = data;
    assert(fd == 7 && *len == sizeof(*info));
    if (fail_info) return -1;
    snprintf(info->name, sizeof(info->name), "%s", name);
    u32 *ids = (void *)(uintptr_t)info->map_ids;
    assert(info->nr_map_ids >= 2);
    ids[0] = 10;
    ids[1] = 42;
    info->nr_map_ids = 2;
    return 0;
}

int xdp_program__detach(struct xdp_program *p, int idx, enum xdp_attach_mode mode, unsigned int flags)
{
    assert(p == program && idx == 9 && mode == XDP_MODE_SKB && !flags);
    detached++;
    return 0;
}

int bpf_obj_get(const char *path)
{
    pin_reads++;
    errno = ENOENT;
    return -1;
}

int main(void)
{
    char path[PATH_MAX];
    unsetenv("RUNTIME_DIRECTORY");
    assert(!service_path(path));
    setenv("RUNTIME_DIRECTORY", SERVICE_DIR, 1);
    setenv("INVOCATION_ID", "../other", 1);
    assert(service_path(path) < 0);
    setenv("INVOCATION_ID", "1234567890abcdef1234567890abcdef", 1);
    assert(service_path(path) == 1 && !strcmp(path, SERVICE_DIR "/1234567890abcdef1234567890abcdef"));
    assert(!detach_owned(NULL, 9, XDP_MODE_SKB, 42));
    assert(!detach_owned(program, 9, XDP_MODE_SKB, 0));
    assert(!detach_owned(program, 9, XDP_MODE_SKB, 41));
    name = "other_program";
    assert(!detach_owned(program, 9, XDP_MODE_SKB, 42));
    name = "xdp_prog_main";
    fail_info = 1;
    assert(detach_owned(program, 9, XDP_MODE_SKB, 42) != 0);
    assert(!detached);
    fail_info = 0;
    assert(!detach_owned(program, 9, XDP_MODE_SKB, 42) && detached == 1);
    assert(!pin_reads); // A single detach must not unpin shared maps.
    puts("Service ownership regression tests passed.");
}
