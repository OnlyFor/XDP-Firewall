#include <loader/utils/helpers.h>
#include <sys/file.h>
#include <unistd.h>

#ifndef POLICY_LOCK_PATH
#define POLICY_LOCK_PATH "/run/xdpfw.lock"
#endif

volatile sig_atomic_t cont = 1;

// All writers use one stable inode, independent of config path and atomic renames.
static int policy_lock(int flags)
{
    int fd = open(POLICY_LOCK_PATH, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
    {
        perror("Cannot lock " POLICY_LOCK_PATH);
        return -1;
    }
    int rc;
    do
    {
        rc = flock(fd, LOCK_EX | flags);
    } while (rc != 0 && errno == EINTR && !(flags & LOCK_NB));
    if (rc != 0)
    {
        if (!flags || errno != EWOULDBLOCK) perror("Cannot lock " POLICY_LOCK_PATH);
        close(fd);
        return -1;
    }
    return fd;
}

int lock_policy(void) { return policy_lock(0); }
int try_lock_policy(void) { return policy_lock(LOCK_NB); }

void cli_invalid(const char *arg)
{
    fprintf(stderr, "Invalid argument or option combination: %s\n", arg ? arg : "(missing)");
    exit(EXIT_FAILURE);
}

// getopt_long accepts unambiguous prefixes by default. Require full names
// for policy-changing options, especially --match-all and --expires.
int cli_option(int argc, char **argv, const char *shorts, const struct option *options)
{
    int index = -1;
    int option = getopt_long(argc, argv, shorts, options, &index);
    if (index >= 0)
    {
        const char *arg = argv[optind - 1];
        if (optarg && arg == optarg) arg = argv[optind - 2];
        if (strcspn(arg + 2, "=") != strlen(options[index].name)) cli_invalid(arg);
    }
    return option;
}

s64 cli_number(const char *arg, s64 min, s64 max)
{
    char *end;
    errno = 0;
    s64 val = strtoll(arg, &end, 10);
    if (errno || end == arg || *end || (!isdigit((unsigned char)*arg) &&
        !(min < 0 && !strcmp(arg, "-1"))) || val < min || val > max)
    {
        cli_invalid(arg);
    }
    return val;
}

/**
 * Prints help menu.
 *
 * @return void
 */
void print_help_menu()
{
    printf("Usage: xdpfw [OPTIONS]\n\n");

    printf("  -c, --config         Config file location (default: /etc/xdpfw/xdpfw.conf).\n");
    printf("  -o, --offload        Load the XDP program in hardware/offload mode.\n");
    printf("  -s, --skb            Force the XDP program to load with SKB mode instead of DRV.\n");
    printf("  -p, --pin-maps       Override config's pin_maps value.\n");
    printf("  -t, --time           Duration to run the program (seconds). 0 or unset = infinite.\n");
    printf("  -l, --list           Print config details including filters (exits after execution).\n");
    printf("  -h, --help           Show this help message.\n\n");
    printf("  -a, --audit          Validate config and audit filter rules, then exit.\n");
    printf("  -v, --verbose        Override config's verbose value.\n");
    printf("      --log-file       Override config's log file value.\n");
    printf("      --migrate-blocks Move a legacy snapshot to the configured interfaces and exit.\n");
    printf("      --cleanup-service Clean up XDP/sock_ops attachments for the current systemd invocation and exit.\n");
    printf("  -i, --interface      Override config's interface value.\n");
    printf("  -u, --update-time    Override config's update time value.\n");
    printf("  -n, --no-stats       Override config's no stats value.\n");
    printf("      --stats-ps       Override config's stats per second value.\n");
    printf("      --stdout-ut      Override config's stdout update time value.\n");
}

/**
 * Handles signals from user.
 *
 * @param code Signal code.
 *
 * @return void
 */
void hdl_signal(int code)
{
    (void)code;
    cont = 0;
}

/**
 * Parses an IP string with CIDR support. Stores IP in network byte order in ip.ip and CIDR in ip.cidr.
 *
 * @param ip The IP string.
 *
 * @return Returns an IP structure with IP and CIDR.
 */
ip_range_t parse_ip_range(const char *ip)
{
    ip_range_t ret = {0};
    ret.cidr = 32;

    char ip_copy[INET_ADDRSTRLEN + 3];
    if (!ip || strlen(ip) >= sizeof(ip_copy))
    {
        return ret;
    }
    strcpy(ip_copy, ip);

    char *prefix = strchr(ip_copy, '/');
    if (prefix)
    {
        *prefix++ = '\0';
        if (!isdigit((unsigned char)*prefix))
        {
            return ret;
        }
        char *end;
        errno = 0;
        unsigned long cidr = strtoul(prefix, &end, 10);

        if (errno || end == prefix || *end != '\0' || cidr > 32)
        {
            return ret;
        }
        ret.cidr = cidr;
    }

    struct in_addr addr;
    if (inet_pton(AF_INET, ip_copy, &addr) != 1)
    {
        return ret;
    }

    ret.ip = addr.s_addr;
    ret.success = 1;
    return ret;
}

ip6_range_t parse_ip6_range(const char *ip)
{
    ip6_range_t ret = {0};
    ret.cidr = 128;

    char ip_copy[INET6_ADDRSTRLEN + 5];
    if (!ip || strlen(ip) >= sizeof(ip_copy))
    {
        return ret;
    }
    strcpy(ip_copy, ip);

    char *prefix = strchr(ip_copy, '/');
    if (prefix)
    {
        *prefix++ = '\0';
        if (!isdigit((unsigned char)*prefix))
        {
            return ret;
        }
        char *end;
        errno = 0;
        unsigned long cidr = strtoul(prefix, &end, 10);

        if (errno || end == prefix || *end != '\0' || cidr > 128)
        {
            return ret;
        }
        ret.cidr = (u8)cidr;
    }

    struct in6_addr addr;
    if (inet_pton(AF_INET6, ip_copy, &addr) != 1)
    {
        return ret;
    }

    memcpy(ret.ip, addr.s6_addr, sizeof(ret.ip));
    ret.success = 1;
    return ret;
}

int is_valid_drop_range(const char *ip)
{
    if (!ip) return 0;
    if (strchr(ip, ':'))
    {
#ifdef ENABLE_IPV6
        return parse_ip6_range(ip).success != 0;
#else
        return 0;
#endif
    }
    return parse_ip_range(ip).success != 0;
}

/**
 * Retrieves protocol name by ID.
 *
 * @param id The protocol ID
 *
 * @return The protocol string.
 */
const char* get_protocol_str_by_id(int id)
{
    switch (id)
    {
        case IPPROTO_TCP:
            return "TCP";

        case IPPROTO_UDP:
            return "UDP";

        case IPPROTO_ICMP:
            return "ICMP";

        case IPPROTO_ICMPV6:
            return "ICMPv6";
    }

    return "N/A";
}

/**
 * Prints tool name and author.
 *
 * @return void
 */
void print_tool_info()
{
    printf(
        " __  ______  ____    _____ _                        _ _ \n"
        " \\ \\/ /  _ \\|  _ \\  |  ___(_)_ __ _____      ____ _| | |\n"
        "  \\  /| | | | |_) | | |_  | | '__/ _ \\ \\ /\\ / / _` | | |\n"
        "  /  \\| |_| |  __/  |  _| | | | |  __/\\ V  V / (_| | | |\n"
        " /_/\\_\\____/|_|     |_|   |_|_|  \\___| \\_/\\_/ \\__,_|_|_|\n"
        "\n\n"
    );
}

/**
 * Retrieves coarse monotonic nanoseconds (CLOCK_MONOTONIC_COARSE) to align
 * with kernel bpf_ktime_get_coarse_ns() timestamps used in BPF maps.
 *
 * @return Coarse monotonic nanoseconds, or 0 on clock failure.
 */
u64 get_boot_nano_time()
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC_COARSE, &now) != 0)
    {
        return 0;
    }

    return (u64)now.tv_sec * NANO_TO_SEC + now.tv_nsec;
}

/**
 * Retrieves monotonic time in milliseconds.
 *
 * @return Monotonic milliseconds, or 0 on clock failure.
 */
u64 get_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    {
        return 0;
    }

    return (u64)ts.tv_sec * 1000ULL + (u64)ts.tv_nsec / 1000000ULL;
}

/**
 * Parses a port range string and returns the minimum and maximum port.
 *
 * @param range_str The port range string.
 *
 * @return The port range as port_range_t type. Fields will be set to 0 on failure.
 */
port_range_t parse_port_range(const char* range_str)
{
    port_range_t ret = {0};

    if (!range_str)
    {
        return ret;
    }

    // Copy range string.
    char range_str_copy[24];
    if (strlen(range_str) >= sizeof(range_str_copy))
    {
        return ret;
    }
    strcpy(range_str_copy, range_str);

    // First scan for port ranges with ":".
    char* start = range_str_copy;
    char* end = strchr(range_str_copy, '-');

    if (!end)
    {
        end = strchr(range_str_copy, ':');
    }

    if (end)
    {
        *end = '\0';
        end++;
    }

    char *end_ptr = NULL;

    errno = 0;
    long min = strtol(start, &end_ptr, 10);
    char *digits_end = end_ptr;
    while (isspace((unsigned char)*end_ptr))
    {
        end_ptr++;
    }

    if (errno || digits_end == start || *end_ptr != '\0' || min < 0 || min > 65535)
    {
        return ret;
    }

    long max = min;
    if (end)
    {
        errno = 0;
        max = strtol(end, &end_ptr, 10);
        digits_end = end_ptr;
        while (isspace((unsigned char)*end_ptr))
        {
            end_ptr++;
        }

        if (errno || digits_end == end || *end_ptr != '\0' || max < min || max > 65535)
        {
            return ret;
        }
    }

    ret.min = min;
    ret.max = max;
    ret.success = 1;

    return ret;
}

/**
 * Reads a sysctl-style local port range file (e.g. /proc/sys/net/ipv4/ip_local_port_range).
 *
 * @param path Path to the port range file.
 * @param min_port Output pointer for the minimum port.
 * @param max_port Output pointer for the maximum port.
 *
 * @return 0 on success, -1 on failure.
 */
int read_local_port_range(const char* path, u16* min_port, u16* max_port)
{
    if (!path || !min_port || !max_port)
    {
        return -1;
    }

    FILE* f = fopen(path, "r");
    if (!f)
    {
        return -1;
    }

    char buf[64];
    if (!fgets(buf, sizeof(buf), f))
    {
        fclose(f);
        return -1;
    }
    fclose(f);

    char* end1 = NULL;
    errno = 0;
    long min = strtol(buf, &end1, 10);
    if (errno || end1 == buf || !isspace((unsigned char)*end1))
    {
        return -1;
    }

    char* p = end1;
    while (isspace((unsigned char)*p))
    {
        p++;
    }

    char* end2 = NULL;
    errno = 0;
    long max = strtol(p, &end2, 10);
    if (errno || end2 == p)
    {
        return -1;
    }

    while (isspace((unsigned char)*end2))
    {
        end2++;
    }

    if (*end2 != '\0' || min < 1 || max > 65535 || min > max)
    {
        return -1;
    }

    *min_port = (u16)min;
    *max_port = (u16)max;
    return 0;
}

/**
 * Reads a single integer sysctl file (e.g. /proc/sys/net/ipv4/tcp_tw_reuse).
 *
 * @param path Path to the sysctl file.
 * @param value Output pointer for the parsed integer.
 *
 * @return 0 on success, -1 on failure.
 */
int read_sysctl_int(const char* path, int* value)
{
    if (!path || !value)
    {
        return -1;
    }

    FILE* f = fopen(path, "r");
    if (!f)
    {
        return -1;
    }

    char buf[64];
    if (!fgets(buf, sizeof(buf), f))
    {
        fclose(f);
        return -1;
    }
    fclose(f);

    char* end = NULL;
    errno = 0;
    long v = strtol(buf, &end, 10);
    if (errno || end == buf || v < INT_MIN || v > INT_MAX)
    {
        return -1;
    }

    while (isspace((unsigned char)*end))
    {
        end++;
    }

    if (*end != '\0')
    {
        return -1;
    }

    *value = (int)v;
    return 0;
}
