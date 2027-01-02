// Run the loader's address checks without attaching XDP or changing host addresses.
#include <assert.h>
#include <ifaddrs.h>
#include <common/config.h>
#ifdef TEST_MAP_IPS
#undef ENABLE_RODATA_MY_IP
#endif

static struct ifaddrs entries[5];
static int scans, failed;
static int scan(struct ifaddrs **out)
{
    scans++;
    *out = entries;
    return failed;
}
static void release(struct ifaddrs *list) { assert(list == entries); }
#define getifaddrs scan
#define freeifaddrs release
#define get_bpf_obj mock_get_bpf_obj
#define attach_xdp mock_attach_xdp
#define main loader_main
#include <loader/prog.c>
#undef main
#undef get_bpf_obj
#undef attach_xdp
#include <loader/utils/audit.c>
#include <loader/utils/config.c>
#include <loader/utils/helpers.c>
#include <loader/utils/xdp.c>

void stats_filter_rollback(u32 previous) { (void)previous; }
int doing_stats = 0;
void log_msg(config__t *cfg, int level, int error, const char *fmt, ...) {}

#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
static int log_cleanup_step;
static size_t pending_events;

int ring_buffer__consume_n(struct ring_buffer *rb, size_t n)
{
    assert(rb && log_cleanup_step == 0);
    size_t consumed = pending_events < n ? pending_events : n;
    pending_events -= consumed;
    return consumed;
}

void ring_buffer__free(struct ring_buffer *rb)
{
    assert(rb && log_cleanup_step == 0);
    log_cleanup_step = 1;
}

void log_flush(void)
{
    assert(log_cleanup_step == 1);
    log_cleanup_step = 2;
}

static void check_log_cleanup(void)
{
    struct ring_buffer *rb = (void *)&pending_events;
    close_filter_log(NULL);
    assert(!log_cleanup_step);
    pending_events = (1U << 18) / sizeof(filter_log_event_t);
    close_filter_log(rb);
    assert(!pending_events && log_cleanup_step == 2);
    log_cleanup_step = 0;
    pending_events = 32 * RB_POLL_BATCH + 1;
    close_filter_log(rb);
    assert(pending_events == 1 && log_cleanup_step == 2);
}
#endif

static int events[16], total, fail_index, interrupt_index, record_error;
unsigned int if_nametoindex(const char *name)
{
    return name[0] == 'n' ? name[1] - '0' : 0;
}

struct bpf_object *mock_get_bpf_obj(struct xdp_program *prog) { return NULL; }

int record_service(struct bpf_object *obj, int stats, const int indices[MAX_INTERFACES])
{
    assert(!total && indices[0] == 1 && indices[1] == 0 && indices[2] == 2);
    return record_error;
}

static char notification[256];
int notify_service(const char *state)
{
    assert(strlen(state) < sizeof(notification));
    strcpy(notification, state);
    return 0;
}
void clear_service(void) {}

static int allow_auto_mode = 0, last_detach_skb = -1;

int mock_attach_xdp(struct xdp_program *prog, char **mode, int index, int detach, int skb, int offload, int *fallback_err)
{
    if (fallback_err) *fallback_err = 0;
    if (!allow_auto_mode) assert(skb && !offload);
    if (!detach && allow_auto_mode && mode) *mode = "SKB/generic";
    if (detach) last_detach_skb = skb;
    events[total++] = detach ? -index : index;
    if (index == interrupt_index) cont = 0;
    return !detach && index == fail_index;
}

static void check_attach(void)
{
    static config__t cfg = {.interfaces = {"n1", "n1", "n2", "missing"}, .interfaces_cnt = 4};
    static config__t live = {.interfaces = {"n1", "n1", "n2", "missing"}, .interfaces_cnt = 4, .strict_attach = 1};
    assert(preserve_startup_settings(&live, &cfg) == 1);
    assert(cfg.strict_attach);
    assert(preserve_startup_settings(&live, &cfg) == 0);
    notify_active_status(1, RELOAD_REJECTED, 1, 1, 1, 0);
    assert(!strcmp(notification, "STATUS=Config reload failed; previous policy retained "
                                 "(sock_ops disabled; restart required for my_ips/my_ip6s and startup settings)\nREADY=1"));
    notify_active_status(0, RELOAD_REJECTED, 0, 0, 1, 1);
    assert(!strcmp(notification, "STATUS=Config reload failed; previous policy retained (sock_ops disabled; udp_egress disabled)"));
    notify_active_status(0, RELOAD_ROLLED_BACK, 0, 0, 0, 0);
    assert(!strcmp(notification, "STATUS=Config reload failed; policy maps rolled back"));
    notify_active_status(1, RELOAD_INCOMPLETE, 1, 1, 1, 0);
    assert(strstr(notification, "Incomplete policy rollback") && !strstr(notification, "retained"));
    assert(strstr(notification, "startup settings)\nREADY=1"));
    notify_active_status(0, 0, 0, 1, 0, 0);
    assert(!strcmp(notification, "STATUS=Active (restart required for startup settings)"));
    notify_active_status(1, 0, 0, 0, 0, 1);
    assert(!strcmp(notification, "STATUS=Active (udp_egress disabled)\nREADY=1"));
    notify_active_status(1, 0, 0, 0, 0, 0);
    assert(!strcmp(notification, "STATUS=Active\nREADY=1"));
    int attached[MAX_INTERFACES] = {0};
    assert(attach_interfaces(&cfg, NULL, 0, attached, 1, 0) == EX_TEMPFAIL && !total);
    cfg.interfaces[3] = "n3";
    record_error = 1;
    assert(attach_interfaces(&cfg, NULL, 0, attached, 1, 0) == -1 && !total);
    record_error = 0;
    fail_index = 2;
    assert(attach_interfaces(&cfg, NULL, 0, attached, 1, 0) == -1);
    assert(total == 3 && events[0] == 1 && events[1] == 2 && events[2] == -1);
    total = fail_index = 0;
    interrupt_index = 2;
    assert(attach_interfaces(&cfg, NULL, 0, attached, 1, 0));
    assert(total == 4 && events[2] == -1 && events[3] == -2);
    total = interrupt_index = 0;
    cont = 1;
    assert(!attach_interfaces(&cfg, NULL, 0, attached, 1, 0) && total == 3);
    assert(attached[0] == 1 && !attached[1] && attached[2] == 2 && attached[3] == 3);
    memset(attached, 0, sizeof(attached));
    total = 0;
    cfg.strict_attach = 0;
    cfg.interfaces[1] = "missing";
    fail_index = 2;
    assert(!attach_interfaces(&cfg, NULL, 0, attached, 1, 0) && total == 3);
    assert(attached[0] == 1 && !attached[1] && !attached[2] && attached[3] == 3);

    // Fallback to SKB/generic during auto-attach must be remembered for detach.
    memset(attached, 0, sizeof(attached));
    total = fail_index = 0;
    allow_auto_mode = 1;
    last_detach_skb = -1;
    assert(!attach_interfaces(&cfg, NULL, 0, attached, 0, 0) && attached_mode[0] == ATTACHED_MODE_SKB);
    assert(!detach_attached_interfaces(&cfg, NULL, attached, 0, 0) && last_detach_skb == 1);
    allow_auto_mode = 0;

    // Non-strict startup with no resolved interfaces yet must also request retry.
    static config__t missing_cfg = {.interfaces = {"missing"}, .interfaces_cnt = 1};
    memset(attached, 0, sizeof(attached));
    total = 0;
    assert(attach_interfaces(&missing_cfg, NULL, 0, attached, 1, 0) == EX_TEMPFAIL && !total);
    // The only matching local address may belong to the late second NIC.
    missing_cfg.interfaces[0] = "n1";
    missing_cfg.interfaces[1] = "missing";
    missing_cfg.interfaces_cnt = 2;
    missing_cfg.my_ips[0] = "192.0.2.3";
    missing_cfg.my_ips_cnt = 1;
    assert(!check_startup_interfaces(&missing_cfg));
    missing_cfg.strict_attach = 1;
    assert(check_startup_interfaces(&missing_cfg) == EX_TEMPFAIL);
    missing_cfg.interfaces[1] = "n2";
    assert(!check_startup_interfaces(&missing_cfg));
    missing_cfg.interfaces[1] = "";
    assert(check_startup_interfaces(&missing_cfg) == EXIT_FAILURE);
    missing_cfg.interfaces[1] = "too-long-for-an-interface";
    assert(check_startup_interfaces(&missing_cfg) == EXIT_FAILURE);
}

static void check_ipv4_labels(void)
{
    static config__t cfg = {.interfaces = {"eth0"}, .interfaces_cnt = 1,
                            .my_ips = {"1.2.3.45", "1.2.3.174"}, .my_ips_cnt = 2};
    set_filter_defaults(&cfg.filters[0]);
    cfg.filters[0].set = 1;
    cfg.filters[0].action = 1;
    cfg.filters_cnt = 1;
    struct sockaddr_in primary = {.sin_family = AF_INET}, secondary = {.sin_family = AF_INET};
    assert(inet_pton(AF_INET, cfg.my_ips[0], &secondary.sin_addr) == 1);
    assert(inet_pton(AF_INET, cfg.my_ips[1], &primary.sin_addr) == 1);
    entries[0] = (struct ifaddrs){.ifa_name = "eth0", .ifa_addr = (void *)&primary, .ifa_next = entries + 1};
    entries[1] = (struct ifaddrs){.ifa_name = "eth0:1", .ifa_addr = (void *)&secondary};

    audit_local_ips_t ips;
    int warnings = 0;
    collect_local_ips(&cfg, &ips, &warnings);
    assert(!warnings && ips.v4_cnt == 2);
    cfg.my_ips_cnt = 0;
    collect_local_ips(&cfg, &ips, &warnings);
    assert(!warnings && ips.v4_cnt == 2 && list_has_v4(ips.v4, 2, secondary.sin_addr.s_addr));

    // A list containing only the secondary address must pass the startup check.
    cfg.my_ips_cnt = 1;
    assert(!prepare_local_ips(&cfg, NULL));
    assert(!prepare_local_ips(&cfg, &cfg));
    entries[1].ifa_name = "eth0:vip";
    assert(!prepare_local_ips(&cfg, NULL));
    entries[1].ifa_name = "eth01:1";
    assert(prepare_local_ips(&cfg, NULL) == EXIT_FAILURE);
    assert(audit_config(&cfg) == 1);
    entries[1].ifa_name = "eth0.1";
    assert(prepare_local_ips(&cfg, NULL) == EXIT_FAILURE);
    struct sockaddr_in6 v6 = {.sin6_family = AF_INET6};
    entries[1] = (struct ifaddrs){.ifa_name = "eth0:1", .ifa_addr = (void *)&v6};
    assert(!address_on_target(&cfg, &entries[1]));
}

// Exercise apply_policy and sync_local_ips with separate in-memory address maps.
// The empty rule bank and generation zero stay unchanged throughout this test.
enum { IP4 = 1, IP6, ARP_FLAG, NDP_FLAG, FILTERS, GENERATION };
static struct address_map {
    unsigned char keys[3][16];
    int count;
    u32 enabled;
} addresses[2];

static int find_key(int fd, const void *key)
{
    assert(fd == IP4 || fd == IP6);
    struct address_map *map = &addresses[fd - IP4];
    for (int i = 0; i < map->count; i++)
        if (!memcmp(map->keys[i], key, fd == IP4 ? 4 : 16)) return i;
    return -1;
}

int bpf_map_lookup_elem(int fd, const void *key, void *value)
{
    assert(*(const u32 *)key == 0);
    if (fd == FILTERS) memset(value, 0, sizeof(filter_t));
    else if (fd == GENERATION) *(u32 *)value = 0;
    else
    {
        assert(fd == ARP_FLAG || fd == NDP_FLAG);
        *(u32 *)value = addresses[fd - ARP_FLAG].enabled;
    }
    return 0;
}

int bpf_map_get_next_key(int fd, const void *key, void *next)
{
    if (fd != IP4 && fd != IP6)
    {
        errno = ENOENT;
        return -ENOENT;
    }
    struct address_map *map = &addresses[fd - IP4];
    int i = key ? find_key(fd, key) + 1 : 0;
    if (i == map->count)
    {
        errno = ENOENT;
        return -ENOENT;
    }
    memcpy(next, map->keys[i], fd == IP4 ? 4 : 16);
    return 0;
}

#ifdef ENABLE_ABUSE_HALF_SYN
static int fail_disable, unpins, destroys, unpin_error, gate_fd = -1;
static const u64 test_cookie = 1;
int bpf_link__unpin(struct bpf_link *link)
{
    unpins++;
    return unpin_error;
}
int bpf_link__destroy(struct bpf_link *link)
{
    destroys++;
    return 0;
}

static int test_gate(void)
{
    int fd = open("/dev/null", O_RDONLY);
    assert(fd >= 0);
    int gate = enable_hook_gate(fd, &test_cookie);
    close(fd); // Simulate libbpf unwinding a failed XDP load.
    assert(gate >= 0 && fcntl(gate, F_GETFD) == FD_CLOEXEC);
    return gate;
}

static void check_sockops_shutdown(void)
{
    struct bpf_link *link = (void *)&unpins;
    assert(!detach_cgroup_link(NULL, -1, 0, "sock_ops"));
    fail_disable = 1;
    assert(detach_cgroup_link(link, test_gate(), 0, "sock_ops") && !unpins && destroys == 1);
    assert(detach_cgroup_link(link, test_gate(), 1, "sock_ops") && unpins == 1 && destroys == 2);
    fail_disable = 0;
    assert(!detach_cgroup_link(link, test_gate(), 0, "sock_ops") && unpins == 2 && destroys == 3);
    unpin_error = -EACCES;
    assert(detach_cgroup_link(link, test_gate(), 1, "sock_ops") && unpins == 3 && destroys == 4);
    assert(fcntl(gate_fd, F_GETFD) == -1 && errno == EBADF);
    gate_fd = -1;
}
#endif

static int fail_restore;
int libbpf_num_possible_cpus(void) { return 2; }
int bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
#ifdef ENABLE_ABUSE_HALF_SYN
    if (value == &test_cookie) { gate_fd = fd; return 0; }
    if (fd == gate_fd && fd >= 0)
    {
        assert(fcntl(fd, F_GETFD) == FD_CLOEXEC);
        assert(flags == BPF_ANY && !*(const u32 *)key && !*(const u32 *)value);
        if (fail_disable) errno = EIO;
        return fail_disable ? -1 : 0;
    }
#endif
    if (fd == 78 || (fd == IP4 && fail_restore))
    {
        errno = EPERM;
        return -1;
    }
    if (fd == ARP_FLAG || fd == NDP_FLAG)
    {
        assert(flags == BPF_ANY && !*(const u32 *)key);
        addresses[fd - ARP_FLAG].enabled = *(const u32 *)value;
        return 0;
    }
    assert(flags == BPF_NOEXIST && *(const u8 *)value == 1 && find_key(fd, key) < 0);
    struct address_map *map = &addresses[fd - IP4];
    assert(map->count < 3);
    memcpy(map->keys[map->count++], key, fd == IP4 ? 4 : 16);
    return 0;
}

int bpf_map_delete_elem(int fd, const void *key)
{
    int i = find_key(fd, key);
    assert(i >= 0);
    struct address_map *map = &addresses[fd - IP4];
    map->count--;
    if (i != map->count) memcpy(map->keys[i], map->keys[map->count], 16);
    return 0;
}

static void check_address_maps(const struct sockaddr_in *v4, const struct sockaddr_in6 *v6)
{
    assert(addresses[0].enabled == 1 && addresses[1].enabled == 1);
    assert(addresses[0].count == 2 && addresses[1].count == 3);
    for (int i = 0; i < 2; i++) assert(find_key(IP4, &v4[i].sin_addr) >= 0);
    for (int i = 0; i < 3; i++) assert(find_key(IP6, &v6[i].sin6_addr) >= 0);
}

static void check_dual_stack_addresses(int manual_link_local)
{
    static config__t cfg = {.interfaces = {"eth0"}, .interfaces_cnt = 1,
                            .my_ips = {"1.2.3.174", "1.2.3.45"}, .my_ips_cnt = 2,
                            .my_ip6s = {"aaa:bbb::109a", "aaa:bbb::10e3"}};
    char *link_local = "fe80::401e:6bff:fe90:4201";
    cfg.my_ip6s[2] = manual_link_local ? link_local : NULL;
    cfg.my_ip6s_cnt = manual_link_local ? 3 : 2;

    struct sockaddr_in v4[2] = {0};
    struct sockaddr_in6 v6[3] = {0};
    for (int i = 0; i < 2; i++)
    {
        v4[i].sin_family = AF_INET;
        assert(inet_pton(AF_INET, cfg.my_ips[i], &v4[i].sin_addr) == 1);
        entries[i] = (struct ifaddrs){.ifa_name = i ? "eth0:1" : "eth0", .ifa_addr = (void *)&v4[i],
                                      .ifa_next = &entries[i + 1]};
    }
    for (int i = 0; i < 3; i++)
    {
        v6[i].sin6_family = AF_INET6;
        assert(inet_pton(AF_INET6, i == 2 ? link_local : cfg.my_ip6s[i], &v6[i].sin6_addr) == 1);
        entries[2 + i] = (struct ifaddrs){.ifa_name = "eth0", .ifa_addr = (void *)&v6[i],
                                          .ifa_next = i == 2 ? NULL : &entries[3 + i]};
    }

    audit_local_ips_t ips;
    int warnings = 0;
    collect_local_ips(&cfg, &ips, &warnings);
    assert(!warnings && ips.v4_cnt == 2 && ips.v6_cnt == 3);
    assert(audit_config(&cfg) == 1); // empty filters warning only
    assert(!prepare_local_ips(&cfg, NULL));
    assert(cfg.my_ips_cnt == 2 && cfg.my_ip6s_cnt == 3);
    assert(!strcmp(cfg.my_ip6s[2], link_local));
    if (manual_link_local) assert(cfg.my_ip6s[2] == link_local);

#ifdef ENABLE_RODATA_MY_IP
    xdp_rodata_cfg_t rodata;
    my_ip_snapshot_t snapshot;
    build_rodata_cfg(&cfg, &rodata, &snapshot, 1);
    assert(rodata.my_ip_cnt == 2 && rodata.my_ip6_cnt == 3);
    assert(rodata.arp_enabled && rodata.ndp_enabled);
    assert(!rodata.my_ip_overflow && !rodata.my_ip6_overflow);
    for (int i = 0; i < 2; i++) assert(rodata.my_ips[i] == v4[i].sin_addr.s_addr);
    for (int i = 0; i < 3; i++)
        assert(!memcmp(&rodata.my_ip6s[i], &v6[i].sin6_addr, sizeof(v6[i].sin6_addr)));
#endif

    policy_maps_t maps = {.my_ip = IP4, .my_ip6 = IP6, .arp = ARP_FLAG, .ndp = NDP_FLAG,
                          .filters = FILTERS, .policy = GENERATION, .svc_ports = -1, .cache_caps = -1, .filter_stats = -1, .abuse_cfg = -1,
                          .trusted = {-1, -1}};
    memset(addresses, 0, sizeof(addresses));
    assert(!apply_policy(&maps, &cfg, NULL));
    check_address_maps(v4, v6);

    // Reordering the same addresses must leave the frozen snapshot equal.
    static config__t next;
    next = cfg;
    next.my_ips[0] = cfg.my_ips[1];
    next.my_ips[1] = cfg.my_ips[0];
    next.my_ip6s[0] = cfg.my_ip6s[1];
    next.my_ip6s[1] = cfg.my_ip6s[0];
    assert(!prepare_local_ips(&next, &cfg));
    assert(!apply_policy(&maps, &next, &cfg));
#ifdef ENABLE_RODATA_MY_IP
    my_ip_snapshot_t changed;
    build_rodata_cfg(&next, &rodata, &changed, 1);
    assert(!memcmp(&changed, &snapshot, sizeof(snapshot)));
#endif

    // Keep only the labeled IPv4, one global IPv6 and the link-local address.
    next = cfg;
    next.my_ips[0] = cfg.my_ips[1];
    next.my_ips_cnt = 1;
    next.my_ip6s[0] = cfg.my_ip6s[1];
    next.my_ip6s[1] = cfg.my_ip6s[2];
    next.my_ip6s_cnt = 2;
    assert(!prepare_local_ips(&next, &cfg));
#if !defined(ENABLE_RODATA_MY_IP) && defined(ENABLE_ABUSE_STRIKES)
    // Fail the profile write after both address sets changed, then fail IPv4 restoration.
    maps.abuse_cfg = 78;
    assert(apply_policy(&maps, &next, &cfg) == RELOAD_ROLLED_BACK);
    check_address_maps(v4, v6);
    fail_restore = 1;
    assert(apply_policy(&maps, &next, &cfg) == RELOAD_INCOMPLETE);
    assert(addresses[0].count == 1 && addresses[1].count == 3);
    fail_restore = 0;
    maps.abuse_cfg = -1;
#endif
    assert(!apply_policy(&maps, &next, &cfg));
#ifdef ENABLE_RODATA_MY_IP
    build_rodata_cfg(&next, &rodata, &changed, 1);
    assert(memcmp(&changed, &snapshot, sizeof(snapshot)) != 0);
    check_address_maps(v4, v6);
#else
    assert(addresses[0].count == 1 && addresses[1].count == 2);
    assert(find_key(IP4, &v4[0].sin_addr) < 0 && find_key(IP6, &v6[0].sin6_addr) < 0);
#endif
    assert(find_key(IP4, &v4[1].sin_addr) >= 0);
    assert(find_key(IP6, &v6[1].sin6_addr) >= 0 && find_key(IP6, &v6[2].sin6_addr) >= 0);
    // Restoring the full list on reload must recover all five keys.
    assert(!apply_policy(&maps, &cfg, &next));
    check_address_maps(v4, v6);
    if (!manual_link_local) free(cfg.my_ip6s[2]);
    cfg.my_ip6s[2] = NULL;
}

int main(void)
{
    check_attach();
#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING)
    check_log_cleanup();
#endif
#ifdef ENABLE_ABUSE_HALF_SYN
    check_sockops_shutdown();
#endif
    static config__t cfg, live;
    live.interfaces[0] = cfg.interfaces[0] = "eth0";
    live.interfaces_cnt = cfg.interfaces_cnt = 1;
    struct sockaddr_in v4 = {.sin_family = AF_INET};
    struct sockaddr_in6 v6 = {.sin6_family = AF_INET6}, ll = {.sin6_family = AF_INET6};
    assert(inet_pton(AF_INET, "192.0.2.1", &v4.sin_addr) == 1);
    assert(inet_pton(AF_INET6, "2001:db8::1", &v6.sin6_addr) == 1);
    assert(inet_pton(AF_INET6, "fe80::1", &ll.sin6_addr) == 1);
    entries[0] = (struct ifaddrs){.ifa_name = "eth0", .ifa_addr = (void *)&ll, .ifa_next = entries + 1};
    entries[1] = (struct ifaddrs){.ifa_name = "eth1", .ifa_addr = (void *)&v4, .ifa_next = entries + 2};
    entries[2] = (struct ifaddrs){.ifa_name = "eth1", .ifa_addr = (void *)&v6};
    assert(!prepare_local_ips(&cfg, NULL) && !scans);

    cfg.my_ips[0] = "192.0.2.2";
    cfg.my_ips_cnt = 1;
    assert(prepare_local_ips(&cfg, NULL) == EX_TEMPFAIL);
    entries[1].ifa_name = "eth0";
    // A fallback IPv4 link-local address can coexist with pending DHCP.
    assert(inet_pton(AF_INET, "169.254.1.2", &v4.sin_addr) == 1);
    assert(prepare_local_ips(&cfg, NULL) == EX_TEMPFAIL);
    cfg.my_ips[0] = "169.254.1.2";
    assert(!prepare_local_ips(&cfg, NULL));
    cfg.my_ips[0] = "192.0.2.2";
    assert(inet_pton(AF_INET, "192.0.2.1", &v4.sin_addr) == 1);
    assert(prepare_local_ips(&cfg, NULL) == EXIT_FAILURE);
    cfg.my_ips[1] = "192.0.2.1";
    cfg.my_ips_cnt++;
    assert(!prepare_local_ips(&cfg, NULL));

    cfg.my_ip6s[0] = "2001:db8:0::1";
    cfg.my_ip6s_cnt = 1;
    assert(prepare_local_ips(&cfg, NULL) == EX_TEMPFAIL && cfg.my_ip6s_cnt == 2);
    free(cfg.my_ip6s[1]);
    cfg.my_ip6s_cnt = 1;
    entries[2].ifa_name = "eth0";
    assert(!prepare_local_ips(&cfg, NULL) && cfg.my_ip6s_cnt == 2);
    free(cfg.my_ip6s[1]);
#if defined(ENABLE_FILTERS) && defined(ENABLE_IPV6)
    {
        // Audit must mirror daemon auto-addition of interface fe80:: link-local addresses.
        static config__t audit_cfg;
        audit_cfg = (config__t){0};
        audit_cfg.interfaces[0] = "eth0";
        audit_cfg.interfaces_cnt = 1;
        audit_cfg.my_ip6s[0] = "2001:db8::1";
        audit_cfg.my_ip6s_cnt = 1;
        set_filter_defaults(&audit_cfg.filters[0]);
        audit_cfg.filters[0].set = 1;
        audit_cfg.filters[0].action = 1;
        audit_cfg.filters[0].ip.dst_ip6 = "fe80::1";
        audit_cfg.filters_cnt = 1;
        assert(audit_config(&audit_cfg) == 0);
        audit_cfg.filters[0].ip.dst_ip6 = "fe80::2";
        assert(audit_config(&audit_cfg) == 1);
    }
#endif
    cfg.my_ip6s[1] = "fe80::0001";
    assert(!prepare_local_ips(&cfg, NULL) && cfg.my_ip6s_cnt == 2);

    // Reload uses the running interfaces. Frozen addresses cannot change until restart.
    cfg.interfaces[0] = "eth1";
    cfg.my_ips_cnt = 1;
#ifdef ENABLE_RODATA_MY_IP
    assert(!prepare_local_ips(&cfg, &live));
#else
    assert(prepare_local_ips(&cfg, &live) == EXIT_FAILURE);
#endif
    failed = -1;
    assert(prepare_local_ips(&cfg, &live));
    failed = 0;
    check_ipv4_labels();
    check_dual_stack_addresses(1);
    check_dual_stack_addresses(0);
    puts("Local address checks passed.");
}
