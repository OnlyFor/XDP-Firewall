// Verify ownership checks without touching a real interface, pin or service.
#include <assert.h>
#include <limits.h>
static char sockops_pin_path[PATH_MAX];
#define SOCKOPS_LINK_PIN sockops_pin_path
#include <loader/utils/service.c>

static int retired_reads;
static int detached, fail_info, pin_reads, fail_pin, fail_owner, owner_checks;
static int sockops_link_fd = -1, sockops_prog_fd = -1, fail_sockops_pin, fail_link_info, fail_prog_info;
static u32 sockops_prog_id = 77, sockops_map_id = 42;
static const char *sockops_prog_name = "xdpfw_sockops";
#ifdef ENABLE_UDP_SOCKET_ID
static u64 observer_cg;
static u32 observer_attach = BPF_CGROUP_INET_INGRESS;
#endif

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
    if (sockops_link_fd >= 0 && fd == sockops_link_fd)
    {
        struct bpf_link_info *linfo = data;
        assert(*len == sizeof(*linfo));
        if (fail_link_info) return -1;
        linfo->prog_id = sockops_prog_id;
#ifdef ENABLE_UDP_SOCKET_ID
        linfo->type = BPF_LINK_TYPE_CGROUP;
        linfo->cgroup.cgroup_id = observer_cg;
        linfo->cgroup.attach_type = observer_attach;
#endif
        return 0;
    }
    if (sockops_prog_fd >= 0 && fd == sockops_prog_fd)
    {
        struct bpf_prog_info *pinfo = data;
        assert(*len == sizeof(*pinfo));
        if (fail_prog_info) return -1;
        snprintf(pinfo->name, sizeof(pinfo->name), "%s", sockops_prog_name);
        u32 *ids = (void *)(uintptr_t)pinfo->map_ids;
        assert(pinfo->nr_map_ids >= 1);
        ids[0] = sockops_map_id;
        pinfo->nr_map_ids = 1;
#ifdef ENABLE_UDP_SOCKET_ID
        if (observer_cg)
        {
            pinfo->type = BPF_PROG_TYPE_CGROUP_SKB;
            ids[1] = 43;
            pinfo->nr_map_ids = 2;
        }
#endif
        return 0;
    }
    if (*len == sizeof(struct bpf_map_info))
    {
        ((struct bpf_map_info *)data)->id = fd;
        return 0;
    }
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
    if (id && id == sockops_prog_id)
    {
        sockops_prog_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        assert(sockops_prog_fd >= 0);
        return sockops_prog_fd;
    }
    errno = ENOENT;
    return -1;
}

int bpf_obj_get(const char *path)
{
    if (sockops_pin_path[0] && !strncmp(path, sockops_pin_path, strlen(sockops_pin_path)))
    {
        if (fail_sockops_pin)
        {
            errno = EACCES;
            return -1;
        }
        if (access(path, F_OK) != 0)
        {
            errno = ENOENT;
            return -1;
        }
        sockops_link_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        assert(sockops_link_fd >= 0);
        return sockops_link_fd;
    }
    if (!pin_reads && !retired_reads) assert(!strcmp(path, XDP_MAP_PIN_DIR "/map_policy"));
    if (!strcmp(path, XDP_MAP_PIN_DIR "/map_udp_unconn_ip_stats") ||
        !strcmp(path, XDP_MAP_PIN_DIR "/map_udp_unconn_ip_stats6") ||
        !strcmp(path, XDP_MAP_PIN_DIR "/map_udp_service_ports")) retired_reads++;
    pin_reads++;
    errno = fail_pin && !strcmp(path, XDP_MAP_PIN_DIR "/map_stats") ? EACCES : ENOENT;
    return -1;
}

static void test_service_layouts(void)
{
    static const size_t cases[] = {PIN_COUNT, 21, 19, 17, 15, 13};
    for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++)
    {
        size_t slots = cases[ci];
        size_t missing = PIN_COUNT - slots;
        struct service_state state = {.stats_id = 42, .pin_count = slots};
        int indices[MAX_INTERFACES] = {9, 12};
        ssize_t size = sizeof(state) - missing * sizeof(u32);
        memcpy((char *)&state + size - sizeof(indices), indices, sizeof(indices));
        if (slots == 19)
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
    assert(retired_reads == 3);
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

    // Verify sockops_link ownership checks before unlinking.
    snprintf(sockops_pin_path, sizeof(sockops_pin_path), "/tmp/xdpfw-sockops-XXXXXX");
    int sfd = mkstemp(sockops_pin_path);
    assert(sfd >= 0);
    close(sfd);
    char own[PATH_MAX], other[PATH_MAX];
    assert(format_sockops_pin(own, 0));
    assert(!format_sockops_pin(own, state.stats_id));
    assert(!format_sockops_pin(other, 43));
    assert(strcmp(own, other) && strcmp(own, sockops_pin_path));
    assert(!link(sockops_pin_path, own) && !link(sockops_pin_path, other));
    assert(!link(sockops_pin_path, record));
    fail_link_info = 1;
    assert(finish_service_cleanup(record, &state, 0, 0) == EXIT_FAILURE);
    assert(!access(record, F_OK) && !access(own, F_OK));
    fail_link_info = 0;
    fail_prog_info = 1;
    assert(finish_service_cleanup(record, &state, 0, 0) == EXIT_FAILURE);
    assert(!access(record, F_OK) && !access(own, F_OK));
    fail_prog_info = 0;
    assert(finish_service_cleanup(record, &state, 0, 0) == EXIT_SUCCESS);
    assert(access(record, F_OK) && access(own, F_OK) && !access(other, F_OK));
    assert(!rename(other, sockops_pin_path));
    fail_sockops_pin = 1;
    assert(unpin_owned_cgroup_link(sockops_pin_path, "xdpfw_sockops", ids, 1) != 0);
    assert(access(sockops_pin_path, F_OK) == 0);
    fail_sockops_pin = 0;
    sockops_prog_name = "other_sockops";
    sockops_map_id = 42;
    assert(unpin_owned_cgroup_link(sockops_pin_path, "xdpfw_sockops", ids, 1) == 0);
    assert(access(sockops_pin_path, F_OK) == 0);
    sockops_prog_name = "xdpfw_sockops";
    sockops_map_id = 99;
    assert(unpin_owned_cgroup_link(sockops_pin_path, "xdpfw_sockops", ids, 1) == 0);
    assert(access(sockops_pin_path, F_OK) == 0);
    sockops_map_id = 42;
    assert(unpin_owned_cgroup_link(sockops_pin_path, "xdpfw_sockops", ids, 1) == 0);
    assert(access(sockops_pin_path, F_OK) != 0 && errno == ENOENT);
    assert(unpin_owned_cgroup_link(sockops_pin_path, "xdpfw_sockops", ids, 1) == 0);
    sockops_pin_path[0] = '\0';

#ifdef ENABLE_UDP_SOCKET_ID
    // Reusing socket storage requires both maps and the original live ingress.
    struct stat cg;
    assert(!stat("/sys/fs/cgroup", &cg));
    observer_cg = cg.st_ino;
    sockops_link_fd = 100;
    assert(observer_program(100, 42, 43) < 0); // wrong program
    sockops_prog_name = "xdpfw_udp_rx";
    assert(observer_program(100, 42, 44) < 0);
    assert(observer_program(100, 44, 43) < 0);
    int rx = observer_program(100, 42, 43);
    assert(rx >= 0);
    close(rx);
    observer_attach = BPF_CGROUP_INET_EGRESS;
    assert(observer_program(100, 42, 43) < 0);
    observer_attach = BPF_CGROUP_INET_INGRESS;
    observer_cg++;
    assert(observer_program(100, 42, 43) < 0);
    observer_cg = 0;
    assert(observer_program(100, 42, 43) < 0);
#endif

    const char *names = "socket:" PEER_STORE ":other:" PEER_STORE;
    int idx = 0;
    assert(next_peer_fd(&names, &idx, 4) == 4);
    assert(next_peer_fd(&names, &idx, 4) == 6);
    assert(next_peer_fd(&names, &idx, 4) == -1);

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
    int pair[2];
    assert(!pipe(pair));
    assert(!notify_fds("FDSTORE=1", pair, 2));
    union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(pair))]; } control = {0};
    struct iovec iov = {nbuf, sizeof(nbuf)};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control.data,
                         .msg_controllen = sizeof(control)};
    assert(recvmsg(srv, &msg, 0) == 9 && !memcmp(nbuf, "FDSTORE=1", 9));
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    assert(c && c->cmsg_type == SCM_RIGHTS && c->cmsg_len == CMSG_LEN(sizeof(pair)));
    close(pair[0]);
    close(pair[1]);
    memcpy(pair, CMSG_DATA(c), sizeof(pair));
    assert(write(pair[1], "x", 1) == 1 && read(pair[0], nbuf, 1) == 1 && *nbuf == 'x');
    close(pair[0]);
    close(pair[1]);
    unsetenv("NOTIFY_SOCKET");
    close(srv);
    unlink(sock_path);
    rmdir(sock_dir);

    puts("Service ownership regression tests passed.");
}
