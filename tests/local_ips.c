// Run the loader's address checks without attaching XDP or changing host addresses.
#include <assert.h>
#include <ifaddrs.h>
#include <common/config.h>
#ifdef TEST_MAP_IPS
#undef ENABLE_RODATA_MY_IP
#endif

static struct ifaddrs entries[3];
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
#define main loader_main
#include <loader/prog.c>
#undef main

void log_msg(config__t *cfg, int level, int error, const char *fmt, ...) {}

int main(void)
{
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
    puts("Local address checks passed.");
}
