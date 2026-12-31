#include <loader/utils/service.h>
#include <loader/utils/blocks.h>
#include <loader/utils/logging.h>
#include <fcntl.h>
#include <stddef.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

// The unit gives each invocation a private, root-only directory in /run.
// Record the unique stats map *before* attach, even when pin_maps is false.
// A kill between attach and pinning must not leave an unidentifiable program.
#define SERVICE_DIR "/run/xdpfw"

static const char *const pins[] = {
    "map_stats", PEER_PINS(ban_guard), PEER_PINS(block), PEER_PINS(allow),
    PEER_PINS(allow_ip), PEER_PINS(range_drop), "map_filter_log",
    PEER_PINS(udp_id), "map_service_ports", "map_outbound_udp_peer", PEER_PINS(abuse),
    PEER_PINS(port_scan), PEER_PINS(trusted_ip), "map_filters", "map_filter_stats", "map_policy"
};
#define PIN_COUNT (sizeof(pins) / sizeof(*pins))

struct service_state
{
    u32 stats_id;
    u32 pin_count;
    u32 pin_ids[PIN_COUNT];
    int ifindex[MAX_INTERFACES];
};

static int service_path(char path[PATH_MAX])
{
    const char *dir = getenv("RUNTIME_DIRECTORY");
    const char *id = getenv("INVOCATION_ID");
    if (!dir || strcmp(dir, SERVICE_DIR)) return 0; // standalone loader
    if (!id || strlen(id) != 32 || strspn(id, "0123456789abcdef") != 32) return -1;
    snprintf(path, PATH_MAX, SERVICE_DIR "/%s", id);
    return 1;
}

// A failed final checkpoint can be retried by this invocation's ExecStopPost.
int service_cleanup_pending(void)
{
    char path[PATH_MAX];
    return service_path(path) == 1 && access(path, F_OK) == 0;
}

void clear_service(void)
{
    char path[PATH_MAX];
    if (service_path(path) == 1)
        (void)unlink(path);
}

// The CLI reads one shared UDP admission record per source.
static struct bpf_map *pin_source(struct bpf_object *obj, const char *name)
{
#ifdef ENABLE_ALLOW_CACHE
    if (!strcmp(name, PEER_PIN(udp_id, 0))) name = UDP_ADMISSION_MAP4;
    if (!strcmp(name, PEER_PIN(udp_id, 1))) name = UDP_ADMISSION_MAP6;
#endif
    return bpf_object__find_map_by_name(obj, name);
}

static u32 collect_pin_ids(struct bpf_object *obj, u32 ids[PIN_COUNT])
{
    u32 count = 0;
    if (!obj) return 0;
    for (size_t i = 0; i < PIN_COUNT; i++)
    {
        struct bpf_map *map = pin_source(obj, pins[i]);
        if (!map) continue;
        u32 id = map_id(bpf_map__fd(map));
        if (id) ids[count++] = id;
    }
    return count;
}

int record_service(struct bpf_object *obj, int stats_fd, const int ifindex[MAX_INTERFACES])
{
    static int warned = 0;
    char path[PATH_MAX], tmp[PATH_MAX];
    int enabled = service_path(path);
    if (enabled == 0 && !warned && getenv("INVOCATION_ID"))
    {
        warned = 1;
        fprintf(stderr, "[WARNING] Running under systemd without RuntimeDirectory=xdpfw; service crash cleanup is disabled. Update xdpfw.service and run 'systemctl daemon-reload'.\n");
    }
    if (enabled <= 0) return enabled;
    struct service_state state = {.stats_id = map_id(stats_fd)};
    if (!state.stats_id) return -1;
    state.pin_count = collect_pin_ids(obj, state.pin_ids);
    memcpy(state.ifindex, ifindex, sizeof(state.ifindex));

    int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) return -1;
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    int failed = write(fd, &state, sizeof(state)) != sizeof(state);
    if (close(fd) || failed || rename(tmp, path))
    {
        unlink(tmp);
        return -1;
    }
    return 0;
}

// The CLI has one global pin directory. A second active owner would replace
// the first loader's map handles even though both programs are still running.
int claim_pins(void)
{
    int fd = open(PIN_OWNER_PATH, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd >= 0 && !flock(fd, LOCK_EX | LOCK_NB)) return fd;
    if (fd >= 0) close(fd);
    return -1;
}

static int contains_id(const u32 *ids, u32 count, u32 id)
{
    if (!id) return 0;
    for (u32 i = 0; i < count; i++)
        if (ids[i] == id) return 1;
    return 0;
}

// Visit the selector first, then include retired pins without changing service_state.
static const char *cleanup_pin(size_t i)
{
    static const char *const retired[] = {PEER_PINS(udp_unconn_ip_stats), "map_udp_service_ports", NULL};
    return i < PIN_COUNT ? pins[PIN_COUNT - 1 - i] : retired[i - PIN_COUNT];
}

// Never unlink a pin replaced by another loader after this instance started.
static int unpin_owned(const u32 *ids, u32 count)
{
    int failed = 0;
    const char *pin;
    for (size_t i = 0; (pin = cleanup_pin(i)); i++)
    {
        char path[PATH_MAX];
        snprintf(path, sizeof(path), XDP_MAP_PIN_DIR "/%s", pin);
        int fd = bpf_obj_get(path);
        if (fd < 0 && errno == ENOENT) continue;
        u32 id = fd < 0 ? 0 : map_id(fd);
        if (!id || (contains_id(ids, count, id) && unlink(path) && errno != ENOENT))
        {
            perror(path);
            failed = 1;
        }
        if (fd >= 0) close(fd);
    }
    return failed;
}

static int unpin_owned_cgroup_link(const char *path, const char *prog_name, const u32 *ids, u32 count)
{
    int fd = bpf_obj_get(path);
    if (fd < 0) return errno == ENOENT ? 0 : 1;
    struct bpf_link_info linfo = {0};
    u32 llen = sizeof(linfo);
    int err = bpf_obj_get_info_by_fd(fd, &linfo, &llen);
    int pfd = !err && linfo.prog_id ? bpf_prog_get_fd_by_id(linfo.prog_id) : -1;
    close(fd);
    if (pfd < 0) return 1;

    u32 map_ids[128];
    struct bpf_prog_info pinfo = {.map_ids = (uintptr_t)map_ids, .nr_map_ids = 128};
    u32 plen = sizeof(pinfo);
    err = bpf_obj_get_info_by_fd(pfd, &pinfo, &plen);
    close(pfd);
    if (err || pinfo.nr_map_ids > sizeof(map_ids) / sizeof(*map_ids)) return 1;
    if (strcmp(pinfo.name, prog_name)) return 0;
    for (u32 i = 0; i < pinfo.nr_map_ids; i++)
    {
        if (!contains_id(ids, count, map_ids[i])) continue;
        if (!unlink(path) || errno == ENOENT) return 0;
        perror(path);
        return 1;
    }
    return 0;
}

int unpin_maps(struct bpf_object *obj)
{
    u32 ids[PIN_COUNT];
    u32 count = collect_pin_ids(obj, ids);
    return !count || unpin_owned(ids, count);
}

int pin_maps_for_cli(config__t *cfg, struct bpf_object *obj)
{
    // The CLI must never see a new selector paired with an old filter bank.
    // Remove the old selector first and publish it last, under the writer lock.
    int filters_ready = 0;
    const char *pin;
    for (size_t i = 0; (pin = cleanup_pin(i)); i++)
    {
        char path[PATH_MAX];
        snprintf(path, sizeof(path), XDP_MAP_PIN_DIR "/%s", pin);
        int fd = bpf_obj_get(path);
        if (fd < 0 && errno == ENOENT) continue;
        if (fd >= 0) close(fd);
        if (fd < 0 || (unlink(path) && errno != ENOENT))
        {
            log_msg(cfg, 0, 1, "[ERROR] Cannot replace %s. Aborting map pinning.", path);
            return -1;
        }
    }
    for (size_t i = 0; i < sizeof(pins) / sizeof(*pins); i++)
    {
        const char *name = pins[i];
        struct bpf_map *map = pin_source(obj, name);
        if (!map) continue;
        if (!strcmp(name, "map_policy") && !filters_ready) continue;
        if (pin_bpf_map(map, XDP_MAP_PIN_DIR, name))
        {
            log_msg(cfg, 0, 1, "[ERROR] Failed to pin '%s'.", name);
            unpin_maps(obj);
            return -1;
        }
        if (!strcmp(name, "map_filters"))
            filters_ready = 1;
    }
    return 0;
}

// Identify our component inside a dispatcher as well as legacy and HW programs.
// libxdp checks program IDs again at detach, preserving other components.
static int detach_owned(struct xdp_program *prog, int ifindex, enum xdp_attach_mode mode, u32 stats_id)
{
    if (!prog) return 0;
    u32 ids[128];
    struct bpf_prog_info info = {.map_ids = (uintptr_t)ids, .nr_map_ids = sizeof(ids) / sizeof(*ids)};
    u32 len = sizeof(info);
    if (bpf_obj_get_info_by_fd(xdp_program__fd(prog), &info, &len)) return -1;
    if (strcmp(info.name, "xdp_prog_main")) return 0;
    if (info.nr_map_ids > sizeof(ids) / sizeof(*ids)) return -1;
    if (!contains_id(ids, info.nr_map_ids, stats_id)) return 0;
    int rc = xdp_program__detach(prog, ifindex, mode, 0);
    if (rc && rc != -ENOENT) return -1;
    // All interfaces share the pins. Release them once cleanup and the final save have run.
    return 0;
}

// ExecStopPost may run a newer binary. Only known record sizes may relocate
// the interface list. Reject truncated/oversized records before using any ID.
static int valid_service_state(struct service_state *state, ssize_t size)
{
    // Earlier layouts had 21, 17, 15 or 13 slots. There was no 19-slot layout.
    static const size_t layouts[] = {PIN_COUNT, 21, 17, 15, 13};
    for (size_t i = 0; i < sizeof(layouts) / sizeof(layouts[0]); i++)
    {
        size_t slots = layouts[i];
        size_t missing = PIN_COUNT - slots;
        if (size != (ssize_t)(sizeof(*state) - missing * sizeof(u32))) continue;
        if (!state->stats_id || state->pin_count > slots) return 0;
        if (missing) memmove(state->ifindex, (char *)state + size - sizeof(state->ifindex), sizeof(state->ifindex));
        return 1;
    }
    return 0;
}

static int finish_service_cleanup(const char *path, const struct service_state *state,
                                  int detach_error, int checkpoint_error)
{
    int err = detach_error;
    if (checkpoint_error)
        fprintf(stderr, "Cannot refresh block snapshot during service cleanup.\n");
    if (err)
        fprintf(stderr, "Could not verify or detach all xdpfw service attachments.\n");
    else
    {
        if (clear_orphan_block_owner(state->stats_id))
        {
            fprintf(stderr, "Cannot clear block snapshot owner during service cleanup.\n");
            err = 1;
        }
        char link_path[PATH_MAX];
        _Static_assert(sizeof("xdpfw_sockops") <= BPF_OBJ_NAME_LEN, "sockops program name must not truncate");
        _Static_assert(sizeof("xdpfw_udp_tx") <= BPF_OBJ_NAME_LEN, "udp tx program name must not truncate");
        if (format_sockops_pin(link_path, state->stats_id)) err = 1;
        else err |= unpin_owned_cgroup_link(link_path, "xdpfw_sockops", state->pin_ids, state->pin_count);
        // Older loaders used one shared path. Verify map ownership there too.
        err |= unpin_owned_cgroup_link(SOCKOPS_LINK_PIN, "xdpfw_sockops", state->pin_ids, state->pin_count);
        for (size_t i = 0; i < sizeof(udp_hooks) / sizeof(*udp_hooks); i++)
        {
            if (format_udp_pin(link_path, state->stats_id, i)) err = 1;
            else err |= unpin_owned_cgroup_link(link_path, udp_hooks[i].name, state->pin_ids, state->pin_count);
        }
        err |= unpin_owned(state->pin_ids, state->pin_count);
        if (!err && unlink(path) && errno != ENOENT) err = 1;
    }
    return err || checkpoint_error ? EXIT_FAILURE : EXIT_SUCCESS;
}

int notify_service(const char *state)
{
    const char *path = getenv("NOTIFY_SOCKET");
    if (!state || !*state || !path || (path[0] != '/' && path[0] != '@'))
        return 0;

    size_t len = strlen(path);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    if (len == 0 || len >= sizeof(addr.sun_path))
        return -1;

    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;

    memcpy(addr.sun_path, path, len + 1);
    socklen_t addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len + 1);
    if (path[0] == '@')
    {
        addr.sun_path[0] = '\0';
        addrlen--;
    }

    ssize_t sent = sendto(fd, state, strlen(state), MSG_NOSIGNAL,
                          (const struct sockaddr *)&addr, addrlen);
    close(fd);
    return sent < 0 ? -1 : 0;
}

int cleanup_service(void)
{
    char path[PATH_MAX];
    if (service_path(path) != 1) return EXIT_FAILURE;
    int lock = lock_policy();
    if (lock < 0) return EXIT_FAILURE;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
    {
        int missing = errno == ENOENT;
        close(lock);
        return missing ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    struct service_state state = {0};
    struct stat st;
    ssize_t n = fstat(fd, &st) || st.st_size > (off_t)sizeof(state) ? -1 : read(fd, &state, sizeof(state));
    if (n >= 0 && n != st.st_size) n = -1;
    close(fd);
    if (!valid_service_state(&state, n))
    {
        close(lock);
        return EXIT_FAILURE;
    }
    // Verify pin ownership first. Read after the detach attempts so late
    // automatic renewals are included. Keep pins on partial detach failure.
    block_checkpoint_t checkpoint;
    int checkpoint_error = open_checkpoint(&checkpoint, state.stats_id);
    int err = 0;
    for (int i = 0; i < MAX_INTERFACES; i++)
    {
        int idx = state.ifindex[i];
        if (idx <= 0) continue;
        errno = 0;
        struct xdp_multiprog *mp = xdp_multiprog__get_from_ifindex(idx);
        long rc = libxdp_get_error(mp);
        if (!mp || rc)
        {
            if (rc && rc != -ENOENT && rc != -ENODEV) err = 1;
            continue;
        }
        enum xdp_attach_mode mode = xdp_multiprog__attach_mode(mp);
        if (xdp_multiprog__is_legacy(mp))
            err |= detach_owned(xdp_multiprog__main_prog(mp), idx, mode, state.stats_id);
        else
        {
            struct xdp_program *p = NULL;
            while ((p = xdp_multiprog__next_prog(p, mp)))
                err |= detach_owned(p, idx, mode, state.stats_id);
        }
        err |= detach_owned(xdp_multiprog__hw_prog(mp), idx, XDP_MODE_HW, state.stats_id);
        xdp_multiprog__close(mp);
    }
    // Report snapshot failures separately so they cannot suppress detach
    // diagnostics or prevent cleanup of already detached programs.
    if (!checkpoint_error) checkpoint_error = finish_checkpoint(&checkpoint);
    int result = finish_service_cleanup(path, &state, err, checkpoint_error);
    close(lock);
    return result;
}
