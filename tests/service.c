// Verify ownership checks without touching a real interface, pin or service.
#include <assert.h>
#include <loader/utils/service.c>

static int detached, fail_info, pin_reads, fail_pin, fail_owner, owner_checks;

int clear_orphan_block_owner(u32 id)
{
    assert(id == 42);
    owner_checks++;
    return fail_owner;
}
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

int bpf_prog_get_fd_by_id(u32 id)
{
    (void)id;
    errno = ENOENT;
    return -1;
}

int bpf_obj_get(const char *path)
{
    pin_reads++;
    errno = fail_pin && !strcmp(path, XDP_MAP_PIN_DIR "/map_stats") ? EACCES : ENOENT;
    return -1;
}

static void test_service_layouts(void)
{
    for (size_t missing = 0; missing <= 8; missing += 2)
    {
        size_t slots = PIN_COUNT - missing;
        struct service_state state = {.stats_id = 42, .pin_count = slots};
        int indices[MAX_INTERFACES] = {9, 12};
        ssize_t size = sizeof(state) - missing * sizeof(u32);
        memcpy((char *)&state + size - sizeof(indices), indices, sizeof(indices));
        if (missing == 2)
        {
            assert(!valid_service_state(&state, size));
            continue;
        }
        assert(!valid_service_state(&state, size - 1));
        assert(!valid_service_state(&state, size + 1));
        state.pin_count++;
        assert(!valid_service_state(&state, size));
        state.pin_count--;
        assert(valid_service_state(&state, size));
        assert(!memcmp(state.ifindex, indices, sizeof(indices)));
    }
}

int main(void)
{
    test_service_layouts();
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
    u32 ids[] = {42};
    assert(!unpin_owned(ids, 1)); // already removed
    fail_pin = 1;
    assert(unpin_owned(ids, 1)); // inaccessible is not the same as absent
    // No real pins. Use a private file for the service record.
    char record[] = "/tmp/xdpfw-service-XXXXXX";
    int fd = mkstemp(record);
    assert(fd >= 0);
    close(fd);
    struct service_state state = {.stats_id = 42, .pin_count = 1, .pin_ids = {42}};
    fail_pin = pin_reads = 0;
    assert(finish_service_cleanup(record, &state, 1, 0) == EXIT_FAILURE);
    assert(!owner_checks && !pin_reads && !access(record, F_OK));
    fail_owner = 1;
    assert(finish_service_cleanup(record, &state, 0, 0) == EXIT_FAILURE);
    assert(owner_checks == 1 && pin_reads && !access(record, F_OK));
    fail_owner = 0;
    assert(finish_service_cleanup(record, &state, 0, 1) == EXIT_FAILURE);
    assert(owner_checks == 2 && access(record, F_OK) && errno == ENOENT);
    assert(finish_service_cleanup(record, &state, 0, 0) == EXIT_SUCCESS);

    // Verify systemd Type=notify datagram delivery without libsystemd.
    unsetenv("NOTIFY_SOCKET");
    assert(notify_service("READY=1") == 0);
    char sock_dir[] = "/tmp/xdpfw-notify-XXXXXX";
    assert(mkdtemp(sock_dir) != NULL);
    char sock_path[108];
    snprintf(sock_path, sizeof(sock_path), "%s/notify.sock", sock_dir);
    int srv = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    assert(srv >= 0);
    struct sockaddr_un un = {.sun_family = AF_UNIX};
    strcpy(un.sun_path, sock_path);
    assert(bind(srv, (struct sockaddr *)&un, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(sock_path) + 1)) == 0);
    assert(setenv("NOTIFY_SOCKET", sock_path, 1) == 0);
    assert(notify_service("READY=1") == 0);
    char nbuf[64] = {0};
    ssize_t nrecv = recv(srv, nbuf, sizeof(nbuf) - 1, 0);
    assert(nrecv == 7 && strcmp(nbuf, "READY=1") == 0);
    unsetenv("NOTIFY_SOCKET");
    close(srv);
    unlink(sock_path);
    rmdir(sock_dir);

    puts("Service ownership regression tests passed.");
}
