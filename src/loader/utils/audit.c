#include <loader/utils/audit.h>
#include <common/ip_policy.h>
#include <common/port_policy.h>
#include <common/tcp_policy.h>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static audit_log_fn audit_logger = NULL;
static const config__t *audit_active_cfg = NULL;

void audit_set_logger(audit_log_fn fn)
{
    audit_logger = fn;
}

static void audit_vemit(int is_warn, const char *fmt, va_list args)
{
    if (audit_logger && audit_active_cfg)
    {
        char buf[1024];
        vsnprintf(buf, sizeof(buf), fmt, args);
        audit_logger(audit_active_cfg, is_warn, buf);
        return;
    }

    fprintf(stderr, is_warn ? "[WARNING] [audit] " : "[INFO] [audit] ");
    vfprintf(stderr, fmt, args);
    fputc('\n', stderr);
}

#ifdef ENABLE_FILTERS

typedef struct
{
    u32 v4[MAX_MY_IPS];
    int v4_cnt;
    int v4_from_cfg;
#ifdef ENABLE_IPV6
    struct in6_addr v6[MAX_MY_IP6S];
    int v6_cnt;
    int v6_from_cfg;
#endif
} audit_local_ips_t;

static void audit_warn(int *count, const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    audit_vemit(1, fmt, args);
    va_end(args);

    if (count)
    {
        (*count)++;
    }
}

static void audit_info(const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    audit_vemit(0, fmt, args);
    va_end(args);
}

static inline int cidr4_contains(u32 outer_ip, u8 outer_cidr, u32 inner_ip, u8 inner_cidr)
{
    return outer_cidr <= inner_cidr && is_ip_in_range(inner_ip, outer_ip, outer_cidr);
}

#ifdef ENABLE_IP_RANGE_DROP
static inline int cidr4_overlaps(u32 a_ip, u8 a_cidr, u32 b_ip, u8 b_cidr)
{
    return is_ip_in_range(a_ip, b_ip, a_cidr < b_cidr ? a_cidr : b_cidr);
}
#endif

static int list_has_v4(const u32 *list, int cnt, u32 addr)
{
    for (int i = 0; i < cnt; i++)
    {
        if (list[i] == addr)
        {
            return 1;
        }
    }

    return 0;
}

static void add_v4_unique(u32 *list, int *cnt, int cap, u32 addr)
{
    if (list_has_v4(list, *cnt, addr))
    {
        return;
    }

    if (*cnt < cap)
    {
        list[(*cnt)++] = addr;
    }
}

#ifdef ENABLE_IPV6
static int list_has_v6(const struct in6_addr *list, int cnt, const struct in6_addr *addr)
{
    for (int i = 0; i < cnt; i++)
    {
        if (IN6_ARE_ADDR_EQUAL(&list[i], addr))
        {
            return 1;
        }
    }

    return 0;
}

static void add_v6_unique(struct in6_addr *list, int *cnt, int cap, const struct in6_addr *addr)
{
    if (list_has_v6(list, *cnt, addr))
    {
        return;
    }

    if (*cnt < cap)
    {
        list[(*cnt)++] = *addr;
    }
}
#endif

// Check explicit addresses against the full interface list. The configured
// address limit does not constrain how many addresses a NIC can have.
static int iface_has_address(const config__t *cfg, const struct ifaddrs *list,
                             int family, const void *addr)
{
    for (const struct ifaddrs *ifa = list; ifa; ifa = ifa->ifa_next)
    {
        if (!address_on_target(cfg, ifa) || ifa->ifa_addr->sa_family != family)
            continue;
        if (family == AF_INET)
        {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            if (!memcmp(&sin->sin_addr, addr, sizeof(sin->sin_addr))) return 1;
        }
#ifdef ENABLE_IPV6
        else if (family == AF_INET6)
        {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
            if (!memcmp(&sin6->sin6_addr, addr, sizeof(sin6->sin6_addr))) return 1;
        }
#endif
    }
    return 0;
}

static void collect_local_ips(const config__t *cfg, audit_local_ips_t *ips, int *warnings)
{
    memset(ips, 0, sizeof(*ips));
    struct ifaddrs *list = NULL;
    int check = cfg->interfaces_cnt > 0;
    if (check && getifaddrs(&list) != 0)
    {
        audit_warn(warnings, "Cannot enumerate interface addresses. Skipping interface checks.");
        check = 0;
        list = NULL;
    }

    // Keep the configured set intact even if an address is temporarily
    // absent. Startup can accept a partially present list, e.g. during DHCP.
    for (int i = 0; i < cfg->my_ips_cnt; i++)
    {
        struct in_addr addr;
        if (!cfg->my_ips[i] || inet_pton(AF_INET, cfg->my_ips[i], &addr) != 1) continue;
        ips->v4_from_cfg = 1;
        add_v4_unique(ips->v4, &ips->v4_cnt, MAX_MY_IPS, addr.s_addr);
        if (check && !iface_has_address(cfg, list, AF_INET, &addr))
            audit_warn(warnings, "my_ips entry '%s' is absent from the target interfaces.", cfg->my_ips[i]);
    }
#ifdef ENABLE_IPV6
    for (int i = 0; i < cfg->my_ip6s_cnt; i++)
    {
        struct in6_addr addr;
        if (!cfg->my_ip6s[i] || inet_pton(AF_INET6, cfg->my_ip6s[i], &addr) != 1) continue;
        ips->v6_from_cfg = 1;
        add_v6_unique(ips->v6, &ips->v6_cnt, MAX_MY_IP6S, &addr);
        if (check && !iface_has_address(cfg, list, AF_INET6, &addr))
            audit_warn(warnings, "my_ip6s entry '%s' is absent from the target interfaces.", cfg->my_ip6s[i]);
    }
#endif

    for (const struct ifaddrs *ifa = list; ifa; ifa = ifa->ifa_next)
    {
        if (!address_on_target(cfg, ifa)) continue;
        if (!ips->v4_from_cfg && ifa->ifa_addr->sa_family == AF_INET)
        {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            add_v4_unique(ips->v4, &ips->v4_cnt, MAX_MY_IPS, sin->sin_addr.s_addr);
        }
#ifdef ENABLE_IPV6
        if (ifa->ifa_addr->sa_family == AF_INET6)
        {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
            if (!ips->v6_from_cfg || IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr))
            {
                add_v6_unique(ips->v6, &ips->v6_cnt, MAX_MY_IP6S, &sin6->sin6_addr);
            }
        }
#endif
    }
    if (list) freeifaddrs(list);
}

static int ipv4_range_is_stage1_bogon(ip_range_t range, int is_src)
{
    if (!range.success) return 0;
    u8 first = ntohl(range.ip) >> 24;
    return is_src ? IPV4_STAGE1_BOGON(first, range.cidr, 0, 0)
                  : IPV4_STAGE1_BOGON(0, 0, first, range.cidr);
}

#ifdef ENABLE_IPV6
static int cidr6_contains(const u8 a[16], u8 a_cidr, const u8 b[16], u8 b_cidr)
{
    if (a_cidr > b_cidr) return 0;
    u8 am[16], bm[16];
    memcpy(am, a, sizeof(am));
    memcpy(bm, b, sizeof(bm));
    ipv6_mask_prefix(am, a_cidr);
    ipv6_mask_prefix(bm, a_cidr);
    return memcmp(am, bm, sizeof(am)) == 0;
}

static int cidr6_overlaps(const u8 a[16], u8 a_cidr, const u8 b[16], u8 b_cidr)
{
    u8 min_cidr = a_cidr < b_cidr ? a_cidr : b_cidr;
    return cidr6_contains(a, min_cidr, b, min_cidr);
}

static int ipv6_range_is_stage1_bogon(ip6_range_t r, int is_src)
{
    if (!r.success || r.cidr == 0) return 0;
    if (is_src && r.cidr >= 8 && r.ip[0] == 0xff) return 1;
    struct in6_addr addr;
    memcpy(&addr, r.ip, sizeof(addr));
    if (r.cidr >= 96 && IN6_IS_ADDR_V4MAPPED(&addr)) return 1;
    if (r.cidr == 128)
    {
        if (IN6_IS_ADDR_LOOPBACK(&addr)) return 1;
        if (!is_src && IN6_IS_ADDR_UNSPECIFIED(&addr)) return 1;
    }
    return 0;
}

static int ipv6_field_is_wildcard(const char *ip_str)
{
    if (!ip_str) return 1;
    ip6_range_t r = parse_ip6_range(ip_str);
    return r.success && r.cidr == 0;
}
#endif

static void audit_rule_ips(const filter_rule_cfg_t *f, int number,
                           const audit_local_ips_t *local_ips,
                           int *skipped_dst4, int *skipped_dst6, int *warnings)
{
    ip_range_t src4 = {0};
    ip_range_t dst4 = {0};

    if (f->ip.src_ip)
    {
        src4 = parse_ip_range(f->ip.src_ip);
        if (src4.success)
        {
            if (src4.ip == 0 && src4.cidr == 32)
            {
                audit_warn(warnings,
                           "Filter #%d src_ip='%s' parses as 0.0.0.0/32 and is dropped in Stage 1 (0.0.0.0/8). "
                           "Use '0.0.0.0/0' for all IPv4, or omit src_ip to match both IPv4 and IPv6.",
                           number, f->ip.src_ip);
            }
            else if (ipv4_range_is_stage1_bogon(src4, 1))
            {
                audit_warn(warnings,
                           "Filter #%d src_ip='%s' falls inside Stage 1 bogon drop ranges "
                           "(0.0.0.0/8, 127.0.0.0/8, or >=224.0.0.0/3) and will never match.",
                           number, f->ip.src_ip);
            }
        }
    }

    if (f->ip.dst_ip)
    {
        dst4 = parse_ip_range(f->ip.dst_ip);
        if (dst4.success)
        {
            if (dst4.ip == 0 && dst4.cidr == 32)
            {
                audit_warn(warnings,
                           "Filter #%d dst_ip='%s' parses as 0.0.0.0/32 and is dropped in Stage 1 (0.0.0.0/8). "
                           "Use '0.0.0.0/0' for all IPv4, or omit dst_ip to match both IPv4 and IPv6.",
                           number, f->ip.dst_ip);
            }
            else if (ipv4_range_is_stage1_bogon(dst4, 0))
            {
                audit_warn(warnings,
                           "Filter #%d dst_ip='%s' falls inside Stage 1 bogon drop ranges "
                           "(0.0.0.0/8 or 127.0.0.0/8) and will never match.",
                           number, f->ip.dst_ip);
            }
            else if (dst4.cidr > 0)
            {
                if (local_ips->v4_cnt == 0)
                {
                    if (skipped_dst4)
                    {
                        *skipped_dst4 = 1;
                    }
                }
                else
                {
                    u8 msb = (u8)(ntohl(dst4.ip) >> 24);
                    int is_mcast_bcast = (dst4.cidr >= 4 && msb >= 0xE0);
                    int matched = 0;

                    for (int i = 0; i < local_ips->v4_cnt; i++)
                    {
                        if (cidr4_contains(dst4.ip, dst4.cidr, local_ips->v4[i], 32))
                        {
                            matched = 1;
                            break;
                        }
                    }

                    // When my_ips is active, Stage 1 drops non-my_ips destinations including mcast/bcast.
                    // When inferred from interface addresses only, skip mcast/bcast to avoid false positives.
                    if (!matched && (local_ips->v4_from_cfg || !is_mcast_bcast))
                    {
                        audit_warn(warnings,
                                   "Filter #%d dst_ip='%s' does not match any known local IPv4 address "
                                   "(source: %s); inbound XDP traffic will likely never hit this rule.",
                                   number, f->ip.dst_ip, local_ips->v4_from_cfg ? "my_ips" : "interface");
                    }
                }
            }
        }
    }

    if (src4.success && dst4.success && src4.cidr == 32 && dst4.cidr == 32 && src4.ip == dst4.ip)
    {
        audit_warn(warnings,
                   "Filter #%d has identical /32 src_ip and dst_ip ('%s'); Stage 1 drops LAND packets (saddr == daddr).",
                   number, f->ip.src_ip);
    }

#ifdef ENABLE_IPV6
    ip6_range_t src6 = {0};
    ip6_range_t dst6 = {0};

    if (f->ip.src_ip6)
    {
        src6 = parse_ip6_range(f->ip.src_ip6);
        if (ipv6_range_is_stage1_bogon(src6, 1))
        {
            audit_warn(warnings,
                       "Filter #%d src_ip6='%s' is dropped in Stage 1 (loopback, multicast or IPv4-mapped) and will never match.",
                       number, f->ip.src_ip6);
        }
    }

    if (f->ip.dst_ip6)
    {
        dst6 = parse_ip6_range(f->ip.dst_ip6);
        if (ipv6_range_is_stage1_bogon(dst6, 0))
        {
            audit_warn(warnings,
                       "Filter #%d dst_ip6='%s' is dropped in Stage 1 (unspecified, loopback or IPv4-mapped) and will never match.",
                       number, f->ip.dst_ip6);
        }
        else if (dst6.success && dst6.cidr > 0)
        {
            if (local_ips->v6_cnt == 0)
            {
                if (skipped_dst6)
                {
                    *skipped_dst6 = 1;
                }
            }
            else
            {
                int matched = 0;
                for (int i = 0; i < local_ips->v6_cnt; i++)
                {
                    if (cidr6_contains(dst6.ip, dst6.cidr, local_ips->v6[i].s6_addr, 128))
                    {
                        matched = 1;
                        break;
                    }
                }
                int is_mcast = dst6.cidr >= 8 && dst6.ip[0] == 0xff;
                if (!matched && (local_ips->v6_from_cfg || !is_mcast))
                {
                    audit_warn(warnings,
                               "Filter #%d dst_ip6='%s' does not match any known local IPv6 address "
                               "(source: %s); inbound XDP traffic will likely never hit this rule.",
                               number, f->ip.dst_ip6, local_ips->v6_from_cfg ? "my_ip6s" : "interface");
                }
            }
        }
    }

    if (src6.success && dst6.success && src6.cidr == 128 && dst6.cidr == 128 &&
        memcmp(src6.ip, dst6.ip, sizeof(src6.ip)) == 0)
    {
        audit_warn(warnings,
                   "Filter #%d has identical /128 src_ip6 and dst_ip6 ('%s'); Stage 1 drops LAND packets (saddr == daddr).",
                   number, f->ip.src_ip6);
    }
#else
    (void)skipped_dst6;
#endif
}

static int rule_has_ip_hdr_cond(const filter_rule_cfg_t *f)
{
    return f->ip.min_ttl >= 0 || f->ip.max_ttl >= 0 ||
           f->ip.min_len >= 0 || f->ip.max_len >= 0 || f->ip.tos >= 0;
}

static int ipv4_field_is_wildcard(const char *ip_str)
{
    if (!ip_str)
    {
        return 1;
    }

    ip_range_t r = parse_ip_range(ip_str);
    return r.success && r.cidr == 0;
}

// Guard diagnostics need any local hit. Default PASS needs every known
// destination covered, possibly by separate unconditional rules.
typedef struct
{
    u8 v4[MAX_MY_IPS];
#ifdef ENABLE_IPV6
    u8 v6[MAX_MY_IP6S];
#endif
} local_hits_t;

static int dst4_targets_local(const char *dst_str, const audit_local_ips_t *local_ips, u8 *hits)
{
    if (ipv4_field_is_wildcard(dst_str))
    {
        return 1;
    }

    ip_range_t r = parse_ip_range(dst_str);
    if (!r.success || !local_ips || local_ips->v4_cnt <= 0)
    {
        return 0;
    }

    for (int i = 0; i < local_ips->v4_cnt; i++)
    {
        if (cidr4_contains(r.ip, r.cidr, local_ips->v4[i], 32))
        {
            if (!hits) return 1;
            hits[i] = 1;
        }
    }

    return hits && !memchr(hits, 0, local_ips->v4_cnt);
}

#ifdef ENABLE_IPV6
static int dst6_targets_local(const char *dst_str, const audit_local_ips_t *local_ips, u8 *hits)
{
    if (ipv6_field_is_wildcard(dst_str))
    {
        return 1;
    }

    ip6_range_t r6 = parse_ip6_range(dst_str);
    if (!r6.success || !local_ips || local_ips->v6_cnt <= 0)
    {
        return 0;
    }

    for (int i = 0; i < local_ips->v6_cnt; i++)
    {
        if (cidr6_contains(r6.ip, r6.cidr, local_ips->v6[i].s6_addr, 128))
        {
            if (!hits) return 1;
            hits[i] = 1;
        }
    }

    return hits && !memchr(hits, 0, local_ips->v6_cnt);
}
#endif

#ifdef ENABLE_IP_RANGE_DROP
static void audit_check_drop_range_host(const config__t *cfg, const char *range_str, int *warnings)
{
    if (!range_str)
    {
        return;
    }

    if (!strchr(range_str, ':'))
    {
        ip_range_t dr = parse_ip_range(range_str);
        if (!dr.success)
        {
            return;
        }
        if (dr.cidr == 0)
        {
            audit_warn(warnings,
                       "Stage 2 ip_drop_ranges '%s' matches all IPv4 traffic and drops packets before Stage 7 rules.",
                       range_str);
            return;
        }
        if (!cfg)
        {
            return;
        }
        for (int j = 0; j < cfg->my_ips_cnt; j++)
        {
            struct in_addr local_ip;
            if (!cfg->my_ips[j] || inet_pton(AF_INET, cfg->my_ips[j], &local_ip) != 1)
            {
                continue;
            }
            if (is_ip_in_range(local_ip.s_addr, dr.ip, dr.cidr))
            {
                audit_warn(warnings,
                           "Stage 2 ip_drop_ranges '%s' covers local address '%s' in my_ips.",
                           range_str, cfg->my_ips[j]);
                break;
            }
        }
        return;
    }

#ifdef ENABLE_IPV6
    ip6_range_t dr6 = parse_ip6_range(range_str);
    if (!dr6.success)
    {
        return;
    }
    if (dr6.cidr == 0)
    {
        audit_warn(warnings,
                   "Stage 2 ip_drop_ranges '%s' matches all IPv6 traffic and drops packets before Stage 7 rules.",
                   range_str);
        return;
    }
    if (!cfg)
    {
        return;
    }
    for (int j = 0; j < cfg->my_ip6s_cnt; j++)
    {
        struct in6_addr local6;
        if (!cfg->my_ip6s[j] || inet_pton(AF_INET6, cfg->my_ip6s[j], &local6) != 1)
        {
            continue;
        }
        if (cidr6_contains(dr6.ip, dr6.cidr, local6.s6_addr, 128))
        {
            audit_warn(warnings,
                       "Stage 2 ip_drop_ranges '%s' covers local address '%s' in my_ip6s.",
                       range_str, cfg->my_ip6s[j]);
            break;
        }
    }
#endif
}

static int audit_check_filter_drop_range(int idx, const filter_rule_cfg_t *f, const char *range_str, int *warnings)
{
    if (!range_str)
    {
        return 0;
    }

    if (!strchr(range_str, ':'))
    {
        if (!f->ip.src_ip)
        {
            return 0;
        }
        ip_range_t src = parse_ip_range(f->ip.src_ip);
        ip_range_t dr = parse_ip_range(range_str);
        if (!src.success || src.cidr == 0 || !dr.success)
        {
            return 0;
        }
        if (cidr4_contains(dr.ip, dr.cidr, src.ip, src.cidr))
        {
            audit_warn(warnings,
                       "Filter #%d ALLOW src_ip='%s' is completely shadowed by Stage 2 ip_drop_ranges '%s'.",
                       idx + 1, f->ip.src_ip, range_str);
            return 1;
        }
        if (cidr4_overlaps(dr.ip, dr.cidr, src.ip, src.cidr))
        {
            audit_warn(warnings,
                       "Filter #%d ALLOW src_ip='%s' partially overlaps Stage 2 ip_drop_ranges '%s' "
                       "(overlapping addresses are dropped before Stage 7).",
                       idx + 1, f->ip.src_ip, range_str);
            return 1;
        }
        return 0;
    }

#ifdef ENABLE_IPV6
    if (!f->ip.src_ip6)
    {
        return 0;
    }
    ip6_range_t src6 = parse_ip6_range(f->ip.src_ip6);
    ip6_range_t dr6 = parse_ip6_range(range_str);
    if (!src6.success || src6.cidr == 0 || !dr6.success)
    {
        return 0;
    }
    if (cidr6_contains(dr6.ip, dr6.cidr, src6.ip, src6.cidr))
    {
        audit_warn(warnings,
                   "Filter #%d ALLOW src_ip6='%s' is completely shadowed by Stage 2 ip_drop_ranges '%s'.",
                   idx + 1, f->ip.src_ip6, range_str);
        return 1;
    }
    if (cidr6_overlaps(dr6.ip, dr6.cidr, src6.ip, src6.cidr))
    {
        audit_warn(warnings,
                   "Filter #%d ALLOW src_ip6='%s' partially overlaps Stage 2 ip_drop_ranges '%s' "
                   "(overlapping addresses are dropped before Stage 7).",
                   idx + 1, f->ip.src_ip6, range_str);
        return 1;
    }
#endif
    return 0;
}

static void audit_drop_range_conflicts(const config__t *cfg, const u8 *live, int *warnings)
{
    if (cfg->drop_ranges_cnt <= 0)
    {
        return;
    }

    for (int r = 0; r < cfg->drop_ranges_cnt; r++)
    {
        audit_check_drop_range_host(cfg, cfg->drop_ranges[r], warnings);
    }

    for (int i = 0; i < cfg->filters_cnt; i++)
    {
        const filter_rule_cfg_t *f = &cfg->filters[i];
        if (!f->set || !f->enabled || f->action != 1)
        {
            continue;
        }

        if ((live[i] & RULE_V4) && f->ip.src_ip)
        {
            for (int r = 0; r < cfg->drop_ranges_cnt; r++)
            {
                if (cfg->drop_ranges[r] && !strchr(cfg->drop_ranges[r], ':') &&
                    audit_check_filter_drop_range(i, f, cfg->drop_ranges[r], warnings))
                {
                    break;
                }
            }
        }

#ifdef ENABLE_IPV6
        if ((live[i] & RULE_V6) && f->ip.src_ip6)
        {
            for (int r = 0; r < cfg->drop_ranges_cnt; r++)
            {
                if (cfg->drop_ranges[r] && strchr(cfg->drop_ranges[r], ':') &&
                    audit_check_filter_drop_range(i, f, cfg->drop_ranges[r], warnings))
                {
                    break;
                }
            }
        }
#endif
    }
}
#endif

int audit_drop_range(const config__t *cfg, const char *range_str)
{
#ifdef ENABLE_IP_RANGE_DROP
    if (!range_str)
    {
        return 0;
    }

    const config__t *prev_cfg = audit_active_cfg;
    audit_active_cfg = cfg;
    int warnings = 0;

    audit_check_drop_range_host(cfg, range_str, &warnings);
    int v6 = strchr(range_str, ':') != NULL;
    if (cfg)
    {
        for (int i = 0; i < cfg->filters_cnt; i++)
        {
            const filter_rule_cfg_t *f = &cfg->filters[i];
            if (!f->set || !f->enabled || f->action != 1)
            {
                continue;
            }
            if ((v6 ? f->ip.src_ip6 : f->ip.src_ip) && !audit_rule_is_dead_for_family(cfg, i, v6))
                audit_check_filter_drop_range(i, f, range_str, &warnings);
        }
    }

    audit_active_cfg = prev_cfg;
    return warnings;
#else
    (void)cfg;
    (void)range_str;
    return 0;
#endif
}

static int ipv4_opt_covers(const char *a_str, const char *b_str);
#ifdef ENABLE_IPV6
static int ipv6_opt_covers(const char *a_str, const char *b_str);
#endif
static u8 tcp_rule_bits(const filter_rule_filter_tcp_t *t, int state);

// Diagnostic coverage only. Local addresses can change independently of the rules.
static u8 local_coverage(const filter_rule_cfg_t *f, u8 live, const audit_local_ips_t *ips, local_hits_t *hits)
{
    if ((live & RULE_V4) && (!ipv4_field_is_wildcard(f->ip.src_ip) ||
                             !dst4_targets_local(f->ip.dst_ip, ips, hits ? hits->v4 : NULL)))
        live &= ~RULE_V4;
#ifdef ENABLE_IPV6
    if ((live & RULE_V6) && (!ipv6_field_is_wildcard(f->ip.src_ip6) ||
                             !dst6_targets_local(f->ip.dst_ip6, ips, hits ? hits->v6 : NULL)))
        live &= ~RULE_V6;
#endif
    return live;
}

#ifdef ENABLE_OUTBOUND_BYPASS
static int port_range_overlaps_outbound(const char *range_str)
{
    if (!range_str)
    {
        return 0;
    }

    port_range_t pr = parse_port_range(range_str);
    if (!pr.success)
    {
        return 0;
    }

    return pr.min <= OUTBOUND_PORT_MAX && pr.max >= OUTBOUND_PORT_MIN;
}

static int port_range_covers_outbound(const char *range_str)
{
    if (!range_str)
    {
        return 1;
    }

    port_range_t pr = parse_port_range(range_str);
    return pr.success && pr.min <= OUTBOUND_PORT_MIN && pr.max >= OUTBOUND_PORT_MAX;
}

static int rule_covers_outbound_proto(const filter_rule_cfg_t *r, int is_tcp)
{
    if (r->tcp.enabled != 1 && r->udp.enabled != 1 && r->icmp.enabled != 1)
    {
        return 1;
    }
    return is_tcp ? (r->tcp.enabled == 1 && !r->tcp.sport &&
                     port_range_covers_outbound(r->tcp.dport) &&
                     tcp_rule_bits(&r->tcp, -1) == 0xff)
                  : (r->udp.enabled == 1 && !r->udp.sport && port_range_covers_outbound(r->udp.dport));
}

static void emit_outbound_ephemeral_guard(int is_tcp, const char *fam_tag, int filter_num,
                                          int block_time, int guard_rule, int *warnings)
{
    if (is_tcp)
    {
        if (!guard_rule)
        {
            audit_info("Catch-all blocking %sDROP Filter #%d (block_time=%d) has no prior non-blocking rule for "
                       "tcp_dport='%d-%d'; connected outbound TCP has a %ds outbound IP shield, but adding "
                       "{ action = 0, tcp_enabled = true, tcp_dport = \"%d-%d\", block_time = 0 } before it "
                       "guards very late stray packets after shield expiry and keeps catch-all logs clean.",
                       fam_tag, filter_num, block_time, OUTBOUND_PORT_MIN, OUTBOUND_PORT_MAX,
                       OUTBOUND_BYPASS_ALLOW_IP_TIME, OUTBOUND_PORT_MIN, OUTBOUND_PORT_MAX);
        }
        return;
    }

    if (guard_rule > 0)
    {
        audit_info("Catch-all blocking %sDROP Filter #%d (block_time=%d) is preceded by non-blocking "
                   "UDP ephemeral port (%d-%d) guard Filter #%d; outbound %sUDP config OK.",
                   fam_tag, filter_num, block_time, OUTBOUND_PORT_MIN, OUTBOUND_PORT_MAX,
                   guard_rule, fam_tag);
    }
    else
    {
        audit_warn(warnings,
                   "Catch-all blocking %sDROP Filter #%d (block_time=%d) has no prior non-blocking rule for "
                   "udp_dport='%d-%d'; lagging unconnected-UDP replies may ban legitimate peers. "
                   "Consider adding { action = 0, udp_enabled = true, udp_dport = \"%d-%d\", block_time = 0 } before it.",
                   fam_tag, filter_num, block_time, OUTBOUND_PORT_MIN, OUTBOUND_PORT_MAX,
                   OUTBOUND_PORT_MIN, OUTBOUND_PORT_MAX);
    }
}

static void report_outbound_ephemeral_guard(int is_tcp, int filter_num, int block_time,
                                            int covers_v4, int covers_v6, int guard_v4, int guard_v6,
                                            int *checked_v4, int *checked_v6, int *warnings)
{
    if (covers_v4 && covers_v6 && !*checked_v4 && checked_v6 && !*checked_v6 && guard_v4 == guard_v6)
    {
        *checked_v4 = 1;
        *checked_v6 = 1;
        emit_outbound_ephemeral_guard(is_tcp, "", filter_num, block_time, guard_v4, warnings);
        return;
    }
    if (covers_v4 && !*checked_v4)
    {
        *checked_v4 = 1;
        emit_outbound_ephemeral_guard(is_tcp, "IPv4 ", filter_num, block_time, guard_v4, warnings);
    }
    if (covers_v6 && checked_v6 && !*checked_v6)
    {
        *checked_v6 = 1;
        emit_outbound_ephemeral_guard(is_tcp, "IPv6 ", filter_num, block_time, guard_v6, warnings);
    }
}

static void audit_outbound_port_traps(const config__t *cfg, const u8 *live, const audit_local_ips_t *local_ips, int *warnings)
{
    int checked_v4 = 0, checked_tcp_v4 = 0;
    int checked_v6 = 0, checked_tcp_v6 = 0;

    for (int i = 0; i < cfg->filters_cnt; i++)
    {
        const filter_rule_cfg_t *f = &cfg->filters[i];
        if (!f->set || !f->enabled)
        {
            continue;
        }

        // Check if an explicit blocking DROP targets the outbound ephemeral port range.
        if (f->action == 0 && f->block_time > 0)
        {
            if (f->tcp.enabled == 1 && port_range_overlaps_outbound(f->tcp.dport))
            {
                audit_warn(warnings,
                           "Filter #%d DROP tcp_dport='%s' with block_time=%d overlaps outbound ephemeral ports %d-%d; "
                           "lagging outbound replies after socket close may trigger false bans (consider block_time = 0).",
                           i + 1, f->tcp.dport, f->block_time, OUTBOUND_PORT_MIN, OUTBOUND_PORT_MAX);
            }
            if (f->udp.enabled == 1 && port_range_overlaps_outbound(f->udp.dport))
            {
                audit_warn(warnings,
                           "Filter #%d DROP udp_dport='%s' with block_time=%d overlaps outbound ephemeral ports %d-%d; "
                           "lagging unconnected-UDP replies may trigger false bans (consider block_time = 0).",
                           i + 1, f->udp.dport, f->block_time, OUTBOUND_PORT_MIN, OUTBOUND_PORT_MAX);
            }
        }

        if (f->action != 0 || f->block_time <= 0 || filter_has_rate_cond(f) || rule_has_ip_hdr_cond(f))
        {
            continue;
        }

        int matches_udp = rule_covers_outbound_proto(f, 0);
        int matches_tcp = rule_covers_outbound_proto(f, 1);
        if (!matches_udp && !matches_tcp)
        {
            continue;
        }

        u8 covered = local_coverage(f, live[i], local_ips, NULL);
        int covers_v4 = covered & RULE_V4;
        int covers_v6 = covered & RULE_V6;

        // Find preceding non-blocking UDP / TCP ephemeral port guards covering this catch-all DROP.
        int guard_v4 = 0, tcp_guard_v4 = 0;
        int guard_v6 = 0, tcp_guard_v6 = 0;
        for (int k = 0; k < i; k++)
        {
            const filter_rule_cfg_t *g = &cfg->filters[k];
            if (!g->set || !g->enabled || filter_has_rate_cond(g) || rule_has_ip_hdr_cond(g))
            {
                continue;
            }
            if (!(g->action == 1 || g->block_time == 0))
            {
                continue;
            }
            int g_udp = rule_covers_outbound_proto(g, 0);
            int g_tcp = rule_covers_outbound_proto(g, 1);
            if (!g_udp && !g_tcp)
            {
                continue;
            }
            if (covers_v4 && (live[k] & RULE_V4) &&
                ipv4_field_is_wildcard(g->ip.src_ip) &&
                ipv4_opt_covers(g->ip.dst_ip, f->ip.dst_ip))
            {
                if (g_udp && !guard_v4) guard_v4 = k + 1;
                if (g_tcp && !tcp_guard_v4) tcp_guard_v4 = k + 1;
            }
#ifdef ENABLE_IPV6
            if (covers_v6 && (live[k] & RULE_V6) &&
                ipv6_field_is_wildcard(g->ip.src_ip6) &&
                ipv6_opt_covers(g->ip.dst_ip6, f->ip.dst_ip6))
            {
                if (g_udp && !guard_v6) guard_v6 = k + 1;
                if (g_tcp && !tcp_guard_v6) tcp_guard_v6 = k + 1;
            }
#endif
        }

        if (matches_udp)
        {
            report_outbound_ephemeral_guard(0, i + 1, f->block_time, covers_v4, covers_v6,
                                            guard_v4, guard_v6, &checked_v4, &checked_v6, warnings);
        }
        if (matches_tcp)
        {
            report_outbound_ephemeral_guard(1, i + 1, f->block_time, covers_v4, covers_v6,
                                            tcp_guard_v4, tcp_guard_v6, &checked_tcp_v4, &checked_tcp_v6, warnings);
        }
    }
}
#endif

static int audit_default_pass_mode(const config__t *cfg, const u8 *live, const audit_local_ips_t *local_ips, int *warnings)
{
    int enabled_rules = 0;
    int has_selective_allow = 0;
    local_hits_t hits = {0};
    u8 uncovered = RULE_V4;
#ifdef ENABLE_IPV6
    uncovered |= RULE_V6;
#endif

    for (int i = 0; i < cfg->filters_cnt; i++)
    {
        const filter_rule_cfg_t *f = &cfg->filters[i];
        if (!f->set || !f->enabled) continue;
        enabled_rules++;

        int unconditional = !filter_has_rate_cond(f) && !rule_has_ip_hdr_cond(f) &&
                            f->tcp.enabled != 1 && f->udp.enabled != 1 && f->icmp.enabled != 1;
        // Either unconditional verdict prevents implicit PASS for that family.
        u8 covered = unconditional ? local_coverage(f, live[i], local_ips, &hits) : 0;
        uncovered &= ~covered;
        if (!uncovered) break;
        if (f->action == 1 && (live[i] & ~covered)) has_selective_allow = 1;
    }

    if (enabled_rules == 0)
    {
        audit_warn(warnings,
                   "No enabled Stage 7 filter rules configured; all traffic passing prefilters "
                   "will default to PASS (add a trailing action = 0 rule for default-deny).");
    }
    else if (has_selective_allow && uncovered)
    {
        audit_info("Rules contain selective ALLOW entries without a trailing catch-all DROP; "
                   "unmatched traffic defaults to PASS (add a trailing action = 0 rule for default-deny).");
    }
    return enabled_rules;
}

static void audit_catchall_icmp(const config__t *cfg, const u8 *live, const audit_local_ips_t *local_ips, int *warnings)
{
    int checked_v4 = 0;
#ifdef ENABLE_IPV6
    int checked_v6 = 0;
#endif

    for (int i = 0; i < cfg->filters_cnt; i++)
    {
        const filter_rule_cfg_t *f = &cfg->filters[i];
        if (!f->set || !f->enabled || filter_has_rate_cond(f) || rule_has_ip_hdr_cond(f))
        {
            continue;
        }

        int no_l4 = (f->tcp.enabled != 1 && f->udp.enabled != 1 && f->icmp.enabled != 1);
        if (f->action != 0 || !(no_l4 || (f->icmp.enabled == 1 && f->icmp.type < 0 && f->icmp.code < 0)))
        {
            continue;
        }

        u8 covered = local_coverage(f, live[i], local_ips, NULL);
        int covers_v4 = covered & RULE_V4;
#ifdef ENABLE_IPV6
        int covers_v6 = covered & RULE_V6;
#endif

        int allow_icmp4_rule = 0;
#ifdef ENABLE_IPV6
        int allow_icmp6_rule = 0;
#endif
        for (int k = 0; k < i; k++)
        {
            const filter_rule_cfg_t *g = &cfg->filters[k];
            if (!g->set || !g->enabled || g->action != 1 || filter_has_rate_cond(g) || rule_has_ip_hdr_cond(g))
            {
                continue;
            }
            int g_no_l4 = (g->tcp.enabled != 1 && g->udp.enabled != 1 && g->icmp.enabled != 1);
            if (!g_no_l4 && !(g->icmp.enabled == 1 && g->icmp.type < 0 && g->icmp.code < 0))
            {
                continue;
            }
            if (covers_v4 && !allow_icmp4_rule && (live[k] & RULE_V4) &&
                ipv4_field_is_wildcard(g->ip.src_ip) &&
                ipv4_opt_covers(g->ip.dst_ip, f->ip.dst_ip))
            {
                allow_icmp4_rule = k + 1;
            }
#ifdef ENABLE_IPV6
            if (covers_v6 && !allow_icmp6_rule && (live[k] & RULE_V6) &&
                ipv6_field_is_wildcard(g->ip.src_ip6) &&
                ipv6_opt_covers(g->ip.dst_ip6, f->ip.dst_ip6))
            {
                allow_icmp6_rule = k + 1;
            }
#endif
        }

        if (covers_v4 && !checked_v4)
        {
            checked_v4 = 1;
            if (allow_icmp4_rule > 0)
            {
                audit_info("Catch-all IPv4 DROP Filter #%d is preceded by ICMPv4 ALLOW Filter #%d covering all types and codes.",
                           i + 1, allow_icmp4_rule);
            }
            else
            {
                audit_warn(warnings,
                           "Catch-all IPv4 DROP Filter #%d has no preceding unrestricted ICMPv4 ALLOW. "
                           "Check that required ICMP types and codes are allowed.",
                           i + 1);
            }
        }
#ifdef ENABLE_IPV6
        if (covers_v6 && !checked_v6)
        {
            checked_v6 = 1;
            if (allow_icmp6_rule > 0)
            {
                audit_info("Catch-all IPv6 DROP Filter #%d is preceded by ICMPv6 ALLOW Filter #%d covering all types and codes.",
                           i + 1, allow_icmp6_rule);
            }
            else
            {
                audit_warn(warnings,
                           "Catch-all IPv6 DROP Filter #%d has no preceding unrestricted ICMPv6 ALLOW. "
                           "Check that required ICMP types and codes are allowed.",
                           i + 1);
            }
        }
#endif
    }
}

static int port_covers(const char *a_str, const char *b_str)
{
    if (!a_str)
    {
        return 1;
    }

    if (!b_str)
    {
        return 0;
    }

    port_range_t a = parse_port_range(a_str);
    port_range_t b = parse_port_range(b_str);
    return a.success && b.success && a.min <= b.min && a.max >= b.max;
}

static int ipv4_opt_covers(const char *a_str, const char *b_str)
{
    if (!a_str) return 1;
    ip_range_t a = parse_ip_range(a_str);
    if (!a.success || !a.cidr) return a.success;
    ip_range_t b = parse_ip_range(b_str);
    return b.success && cidr4_contains(a.ip, a.cidr, b.ip, b.cidr);
}

#ifdef ENABLE_IPV6
static int ipv6_opt_covers(const char *a_str, const char *b_str)
{
    if (!a_str) return 1;
    ip6_range_t a = parse_ip6_range(a_str);
    if (!a.success || !a.cidr) return a.success;
    ip6_range_t b = parse_ip6_range(b_str);
    return b.success && cidr6_contains(a.ip, a.cidr, b.ip, b.cidr);
}
#endif

// Wire byte 13, built with the same bitfield layout as the packet matcher.
static u8 tcp_rule_bits(const filter_rule_filter_tcp_t *t, int state)
{
    struct tcphdr tcp = {
        .fin = t->fin == state, .syn = t->syn == state, .rst = t->rst == state,
        .psh = t->psh == state, .ack = t->ack == state, .urg = t->urg == state,
        .ece = t->ece == state, .cwr = t->cwr == state,
    };
    return ((const u8 *)&tcp)[13];
}

static int protocol_covers(const filter_rule_cfg_t *a, const filter_rule_cfg_t *b)
{
    int a_l4 = (a->tcp.enabled == 1) || (a->udp.enabled == 1) || (a->icmp.enabled == 1);
    if (!a_l4)
    {
        return 1;
    }

    if (a->tcp.enabled == 1)
    {
        if (b->tcp.enabled != 1 || tcp_rule_bits(&a->tcp, -1) != 0xff)
        {
            return 0;
        }
        return port_covers(a->tcp.sport, b->tcp.sport) &&
               port_covers(a->tcp.dport, b->tcp.dport);
    }

    if (a->udp.enabled == 1)
    {
        if (b->udp.enabled != 1)
        {
            return 0;
        }
        return port_covers(a->udp.sport, b->udp.sport) &&
               port_covers(a->udp.dport, b->udp.dport);
    }

    if (a->icmp.enabled == 1)
    {
        if (b->icmp.enabled != 1)
        {
            return 0;
        }
        if (a->icmp.type >= 0 && a->icmp.type != b->icmp.type)
        {
            return 0;
        }
        if (a->icmp.code >= 0 && a->icmp.code != b->icmp.code)
        {
            return 0;
        }
        return 1;
    }

    return 0;
}

#if defined(ENABLE_TCP_JUNK_FILTER) || defined(ENABLE_UDP_JUNK_FILTER)
static int only_port_zero(const char *range)
{
    if (!range) return 0;
    port_range_t ports = parse_port_range(range);
    return ports.success && ports.max == 0;
}

// An unspecified port includes every nonzero value. Stage 5/6 reject
// port zero separately. Invalid ranges never justify pruning.
static port_range_t candidate_ports(const char *range)
{
    if (!range) return (port_range_t){.success = 1, .min = 1, .max = 65535};
    port_range_t ports = parse_port_range(range);
    if (!ports.min) ports.min = 1;
    if (!ports.max) ports.success = 0;
    return ports;
}

// Source 53 is the only possible source exception to either junk table.
// For full coverage try the exception first, for overlap try a nonexception.
static int junk_dports(const filter_rule_cfg_t *f, int all)
{
    const int tcp = f->tcp.enabled == 1;
    const char *dest = tcp ? f->tcp.dport : f->udp.dport;
    if (!dest) return 0;
    port_range_t src = candidate_ports(tcp ? f->tcp.sport : f->udp.sport);
    port_range_t dst = candidate_ports(dest);
    if (!src.success || !dst.success) return 0;
    u16 sport = src.min;
    if (all && src.min <= DNS_REPLY_PORT && src.max >= DNS_REPLY_PORT) sport = DNS_REPLY_PORT;
    if (!all && sport == DNS_REPLY_PORT) sport = src.max;
    for (u32 p = dst.min; p <= dst.max; p++)
    {
        int rejected = 0;
#ifdef ENABLE_TCP_JUNK_FILTER
        if (tcp)
        {
            // SYN+ACK skips the junk table and faces a separate reflection
            // check. A wildcard permits both paths, a forced flag may not.
            int synack = all ? f->tcp.syn != 0 && f->tcp.ack != 0
                             : f->tcp.syn == 1 && f->tcp.ack == 1;
            rejected = TCP_JUNK_DST(sport, p, 0) && (!synack || TCP_SYNACK_REFLECTION(p));
        }
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
        if (!tcp) rejected = UDP_JUNK_DST(sport, p);
#endif
        if (rejected != all) return !all;
    }
    return all;
}
#endif

#ifdef ENABLE_UDP_JUNK_FILTER
// Conditional amplification ports block privileged destinations except
// the same port. One witness per source suffices even for wide ranges.
static int udp_amp_sports(const filter_rule_filter_udp_t *u, int all)
{
    if (!u->sport) return 0;
    port_range_t src = candidate_ports(u->sport), dst = candidate_ports(u->dport);
    if (!src.success || !dst.success) return 0;
    for (u32 p = src.min; p <= src.max; p++)
    {
        u16 dest = all ? dst.max : dst.min;
        if (all && dst.min <= p && p <= dst.max) dest = p;
        if (!all && dest == p && dest < dst.max) dest++;
        if (!!match_udp_amp_port(p, dest) != all) return !all;
    }
    return all;
}
#endif

#ifdef ENABLE_TCP_JUNK_FILTER
// Only the loader expands wildcards. Try subsets of unspecified bits until
// one can reach the scan. AE can be clear and URG can have a valid pointer.
// Socket, port and rate checks cannot establish that a flag pattern is dead.
static int tcp_syn_spoof_sports(const filter_rule_filter_tcp_t *t)
{
    // Stage 5 rejects TCP_SYN_SPOOF_SPORTS on pure SYN only.
    if (t->syn != 1 || t->ack != 0 || !t->sport) return 0;
    port_range_t src = candidate_ports(t->sport);
    if (!src.success) return 0;
    for (u32 p = src.min; p <= src.max; p++)
    {
        if (!is_spoofed_syn_port((u16)p)) return 0;
    }
    return 1;
}

static int tcp_flags_can_reach_scan(const filter_rule_filter_tcp_t *t)
{
    const u8 optional = tcp_rule_bits(t, -1);
    if (optional == 0xff) return 1;
    const u8 required = tcp_rule_bits(t, 1);
    struct tcphdr tcp = {0};
    unsigned subset = 0;
    do
    {
        ((u8 *)&tcp)[13] = required | subset;
        if (!TCP_SYN_CONFLICT(&tcp) && !TCP_SYNACK_NEEDS_SOCKET(&tcp) && !TCP_BAD_SYN_CWR(&tcp) &&
            !TCP_NULL_SCAN(&tcp) && !TCP_STEALTH_SCAN(&tcp) && !TCP_TERMINAL_CONFLICT(&tcp))
            return 1;
        // Advance to the next subset in ascending order, wrapping at 0.
        subset = (subset - optional) & optional;
    } while (subset);
    return 0;
}
#endif

#ifdef ENABLE_ARP_FILTER
static int icmp4_can_reach_scan(int type, int code)
{
    if (type < 0) return code < 0 || code <= 15;
    if (type == 0 || type == 8) return code < 0 || code == 0;
    if (type == 3) return code < 0 || code <= 15;
    if (type == 11) return code < 0 || code <= 1;
    if (type == 12) return code < 0 || code <= 2;
    return 0;
}
#endif

#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
static int icmp6_can_reach_scan(int type, int code)
{
    if (type < 0) return code < 0 || code <= 6;
    if (type == 128 || type == 129 || type == 2) return code < 0 || code == 0;
    if (type == 1) return code < 0 || code <= 6;
    if (type == 3) return code < 0 || code <= 1;
    if (type == 4) return code < 0 || code <= 2;
    return 0;
}
#endif

static u8 rule_families(const filter_rule_cfg_t *f)
{
    int family = filter_ip_version(f);
    u8 mask = family == 6 ? 0 : RULE_V4;
#ifdef ENABLE_IPV6
    if (family != 4) mask |= RULE_V6;
#endif
    return mask;
}

// Only reject predicates that cannot reach the rule scan. An unset flag
// (-1) is a wildcard, and a range starting at zero can include valid ports.
static const char *prefilter_rejection(const filter_rule_cfg_t *f, u8 *families)
{
    if (f->ip.max_ttl == 0) return "Stage 1 rejects zero TTL or Hop Limit";
#ifdef ENABLE_TCP_JUNK_FILTER
    const filter_rule_filter_tcp_t *t = &f->tcp;
    if (t->enabled == 1)
    {
        if (only_port_zero(t->sport) || only_port_zero(t->dport))
            return "Stage 5 rejects TCP port zero";
        if (junk_dports(f, 1))
            return "Stage 5 rejects all ports in tcp_dport (TCP_JUNK_PORTS); edit src/common/config.h and rebuild if needed";
        if (tcp_syn_spoof_sports(t))
            return "Stage 5 rejects pure SYN from all ports in tcp_sport (TCP_SYN_SPOOF_SPORTS); edit src/common/config.h and rebuild if needed";
        if (!tcp_flags_can_reach_scan(t))
            return "TCP flags cannot reach the rule scan after prefiltering and outbound checks";
    }
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
    if (f->udp.enabled == 1)
    {
        if (only_port_zero(f->udp.sport) || only_port_zero(f->udp.dport))
            return "Stage 6 rejects UDP port zero";
        if (udp_amp_sports(&f->udp, 1))
            return "Stage 6 rejects all ports in udp_sport (UDP_AMP_SPORTS or UDP_AMP_PRIV_SPORTS); edit src/common/config.h and rebuild if needed";
        if (junk_dports(f, 1))
            return "Stage 6 rejects all ports in udp_dport (UDP_JUNK_PORTS); edit src/common/config.h and rebuild if needed";
    }
#endif
    if (f->icmp.enabled == 1 && (f->icmp.type >= 0 || f->icmp.code >= 0))
    {
#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
        if (*families == RULE_V6 && f->icmp.type >= 134 && f->icmp.type <= 136)
            return "Stage 1 NDP prefilter handles ICMPv6 types 134..136 before Stage 7";
        if (!icmp6_can_reach_scan(f->icmp.type, f->icmp.code)) *families &= ~RULE_V6;
#endif
#ifdef ENABLE_ARP_FILTER
        if (!icmp4_can_reach_scan(f->icmp.type, f->icmp.code)) *families &= ~RULE_V4;
#endif
        if (!*families)
        {
            return "Stage 4 ICMP prefilter rejects this icmp_type/icmp_code before Stage 7";
        }
    }
    return NULL;
}

static void audit_rule_semantics(const config__t *cfg, int *warnings)
{
    for (int i = 0; i < cfg->filters_cnt; i++)
    {
        const filter_rule_cfg_t *f = &cfg->filters[i];
        if (!f->set || !f->enabled)
        {
            continue;
        }

        int number = i + 1;

        // Impossible IP header bounds.
        if (f->ip.min_ttl >= 0 && f->ip.max_ttl >= 0 && f->ip.min_ttl > f->ip.max_ttl)
        {
            audit_warn(warnings,
                       "Filter #%d has min_ttl=%d > max_ttl=%d; this rule can never match.",
                       number, f->ip.min_ttl, f->ip.max_ttl);
        }
        if (f->ip.min_len >= 0 && f->ip.max_len >= 0 && f->ip.min_len > f->ip.max_len)
        {
            audit_warn(warnings,
                       "Filter #%d has min_len=%d > max_len=%d; this rule can never match.",
                       number, f->ip.min_len, f->ip.max_len);
        }

        u8 families = rule_families(f);
        const char *rejection = prefilter_rejection(f, &families);
        if (rejection)
        {
            audit_warn(warnings, "Filter #%d can never match. %s.", number, rejection);
        }
        else if (f->action == 1)
        {
#ifdef ENABLE_TCP_JUNK_FILTER
            if (f->tcp.enabled == 1 && junk_dports(f, 0))
            {
                audit_warn(warnings,
                           "Filter #%d ALLOW tcp_dport=%s overlaps TCP_JUNK_PORTS (overlapping ports are filtered in Stage 5).",
                           number, f->tcp.dport);
            }
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
            if (f->udp.enabled == 1 && junk_dports(f, 0))
            {
                audit_warn(warnings,
                           "Filter #%d ALLOW udp_dport=%s overlaps UDP_JUNK_PORTS (overlapping ports are filtered in Stage 6).",
                           number, f->udp.dport);
            }
            if (f->udp.enabled == 1 && udp_amp_sports(&f->udp, 0))
            {
                audit_warn(warnings,
                           "Filter #%d ALLOW udp_sport=%s overlaps UDP_AMP_SPORTS or UDP_AMP_PRIV_SPORTS (overlapping ports are filtered in Stage 6).",
                           number, f->udp.sport);
            }
#endif
        }

#ifdef ENABLE_ALLOW_CACHE
        // ICMP never populates the 5-tuple allow cache.
        if (f->action == 1 && f->allow_time > 0 && f->icmp.enabled == 1)
        {
            audit_warn(warnings,
                       "Filter #%d sets allow_time=%d on an ICMP rule, but the 5-tuple allow cache only applies to TCP/UDP.",
                       number, f->allow_time);
        }

        if (f->action == 1 && f->allow_time > 0 && f->icmp.enabled != 1 && rule_exceeds_cache_limits(f))
        {
            audit_warn(warnings,
                       "Filter #%d ALLOW has allow_time=%d but its rate threshold exceeds ALLOW_CACHE_MAX_* "
                       "(flow_pps=%lld flow_bps=%lld ip_pps=%lld ip_bps=%lld); it will never populate the allow cache.",
                       number, f->allow_time,
                       (long long)ALLOW_CACHE_MAX_FLOW_PPS, (long long)ALLOW_CACHE_MAX_FLOW_BPS,
                       (long long)ALLOW_CACHE_MAX_IP_PPS, (long long)ALLOW_CACHE_MAX_IP_BPS);
        }
#endif

#ifdef ENABLE_PORT_SCAN_STRIKES
        if (f->action == 0 && f->block_time > 0 && f->icmp.enabled != 1 &&
            ipv4_field_is_wildcard(f->ip.src_ip) &&
#ifdef ENABLE_IPV6
            ipv6_field_is_wildcard(f->ip.src_ip6) &&
#else
            !f->ip.src_ip6 &&
#endif
            !filter_has_rate_cond(f))
        {
            u32 scan_block =
#ifdef ENABLE_ABUSE_STRIKES
                abuse_cfg_for_profile(cfg->abuse_profile).block_time;
#else
                PORT_SCAN_BLOCK_TIME;
#endif
            if ((u32)f->block_time < scan_block)
            {
                audit_info("Filter #%d DROP sets block_time=%d (< PORT_SCAN %us) and therefore skips PORT_SCAN escalation; "
                           "for a catch-all deny rule, block_time = 0 avoids single-packet false bans while letting scanners escalate to %us.",
                           number, f->block_time, scan_block, scan_block);
            }
        }
#endif
    }
}

typedef struct
{
    ip_range_t src, dst;
#ifdef ENABLE_IPV6
    ip6_range_t src6, dst6;
#endif
} rule_ranges_t;

static rule_ranges_t rule_ranges(const filter_rule_cfg_t *f)
{
    rule_ranges_t r = {0};
    if (f->ip.src_ip) r.src = parse_ip_range(f->ip.src_ip);
    if (f->ip.dst_ip) r.dst = parse_ip_range(f->ip.dst_ip);
#ifdef ENABLE_IPV6
    if (f->ip.src_ip6) r.src6 = parse_ip6_range(f->ip.src_ip6);
    if (f->ip.dst_ip6) r.dst6 = parse_ip6_range(f->ip.dst_ip6);
#endif
    return r;
}

// Coverage of one family says nothing about the other side of a dual-stack rule.
static u8 shadowed_families(const filter_rule_cfg_t *a, const filter_rule_cfg_t *b, u8 live,
                             const rule_ranges_t *x, const rule_ranges_t *y)
{
    if (filter_has_rate_cond(a) || rule_has_ip_hdr_cond(a)) return 0;
    u8 covered = live & rule_families(a);
    if ((covered & RULE_V4) && (!cidr4_contains(x->src.ip, x->src.cidr, y->src.ip, y->src.cidr) ||
                                !cidr4_contains(x->dst.ip, x->dst.cidr, y->dst.ip, y->dst.cidr)))
        covered &= ~RULE_V4;
#ifdef ENABLE_IPV6
    if ((covered & RULE_V6) && (!cidr6_contains(x->src6.ip, x->src6.cidr, y->src6.ip, y->src6.cidr) ||
                                !cidr6_contains(x->dst6.ip, x->dst6.cidr, y->dst6.ip, y->dst6.cidr)))
        covered &= ~RULE_V6;
#endif
    return covered && protocol_covers(a, b) ? covered : 0;
}

static u8 address_families(const filter_rule_cfg_t *f, const rule_ranges_t *r, u8 families,
                           u8 *sources, u8 *multicast)
{
    int transport = 0;
#ifdef ENABLE_TCP_JUNK_FILTER
    transport = f->tcp.enabled == 1;
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
    transport |= f->udp.enabled == 1;
#endif
    if (families & RULE_V4)
    {
        ip_range_t src = r->src, dst = r->dst;
        if (sources && src.success && src.cidr) *sources |= RULE_V4;
        // Limited broadcast still admits DHCP replies when both port ranges allow them.
        if (transport && dst.success &&
            ((dst.cidr >= 4 && IN_MULTICAST(ntohl(dst.ip))) ||
             (dst.cidr == 32 && dst.ip == INADDR_BROADCAST &&
              !(f->udp.enabled == 1 && port_covers(f->udp.sport, "67") && port_covers(f->udp.dport, "68")))))
            *multicast |= RULE_V4;
        if (ipv4_range_is_stage1_bogon(src, 1) || ipv4_range_is_stage1_bogon(dst, 0) ||
            (src.success && dst.success && src.cidr == 32 && dst.cidr == 32 && src.ip == dst.ip))
            families &= ~RULE_V4;
    }
#ifdef ENABLE_IPV6
    if (families & RULE_V6)
    {
        ip6_range_t src = r->src6, dst = r->dst6;
        if (sources && src.success && src.cidr) *sources |= RULE_V6;
        if (transport && dst.success && dst.cidr >= 8 && dst.ip[0] == 0xff)
            *multicast |= RULE_V6;
        if (ipv6_range_is_stage1_bogon(src, 1) || ipv6_range_is_stage1_bogon(dst, 0) ||
            (src.success && dst.success && src.cidr == 128 && dst.cidr == 128 &&
             memcmp(src.ip, dst.ip, sizeof(src.ip)) == 0))
            families &= ~RULE_V6;
    }
#endif
    return families;
}

static u8 rule_live_families(const config__t *cfg, int idx, const char **reason, int *warnings, u8 *sources,
                               rule_ranges_t *cache)
{
    // Inactive or invalid slots are never marked dead by either audit API.
    if (!cfg || idx < 0 || idx >= MAX_FILTERS) return RULE_V4 | RULE_V6;
    const filter_rule_cfg_t *f = &cfg->filters[idx];
    if (!f->set || !f->enabled) return RULE_V4 | RULE_V6;

    // Keep the masks separate until both stages have supplied their own diagnostics.
    u8 families = rule_families(f);
    u8 multicast = 0;
    rule_ranges_t current = rule_ranges(f);
    if (cache) cache[idx] = current;
    u8 addresses = address_families(f, &current, families, sources, &multicast);
    if (!addresses)
    {
        if (reason) *reason = "Stage 1 rejects every eligible address family";
        return 0;
    }

    // Impossible IP header bounds.
    if (f->ip.min_ttl >= 0 && f->ip.max_ttl >= 0 && f->ip.min_ttl > f->ip.max_ttl)
    {
        if (reason) *reason = "min_ttl > max_ttl";
        return 0;
    }
    if (f->ip.min_len >= 0 && f->ip.max_len >= 0 && f->ip.min_len > f->ip.max_len)
    {
        if (reason) *reason = "min_len > max_len";
        return 0;
    }

    const char *rejection = prefilter_rejection(f, &families);
    if (rejection)
    {
        if (reason) *reason = rejection;
        return 0;
    }

    families &= addresses;
    if (!families)
    {
        if (reason) *reason = "Stage 1 and Stage 4 prefilters reject every eligible address family";
        return 0;
    }

    // Stage 7 measures the Ethernet frame. UDP and both ICMP headers are 8 bytes.
    if (f->ip.max_len >= 0)
    {
        unsigned base = ETH_HLEN + (f->tcp.enabled == 1 ? sizeof(struct tcphdr) : sizeof(struct udphdr));
        if ((unsigned)f->ip.max_len < base + sizeof(struct iphdr)) families &= ~RULE_V4;
        if ((unsigned)f->ip.max_len < base + sizeof(struct ipv6hdr)) families &= ~RULE_V6;
    }
    if (!(families & ~multicast))
    {
        const char *why = families ? "remaining destinations are multicast or limited broadcast"
                                    : "max_len is below the minimum Ethernet frame length for this rule";
        if (reason) *reason = why;
        if (warnings) audit_warn(warnings, "Filter #%d can never match. %s.", idx + 1, why);
        return 0;
    }

    families &= ~multicast;
    u8 initial = families;
    // Local addresses are diagnostic only. Reloads can retain startup
    // rodata, and pinned CLI updates do not publish the address maps.
    for (int i = 0; i < idx; i++)
    {
        const filter_rule_cfg_t *earlier = &cfg->filters[i];
        if (!earlier->set || !earlier->enabled)
        {
            continue;
        }

        rule_ranges_t tmp;
        if (!cache) tmp = rule_ranges(earlier);
        u8 covered = shadowed_families(earlier, f, families, cache ? &cache[i] : &tmp, &current);
        families &= ~covered;
        if (!families)
        {
            if (warnings && covered != initial)
                audit_warn(warnings, "Filter #%d is completely shadowed by earlier rules across both families.", idx + 1);
            else if (warnings)
                audit_warn(warnings,
                           "Filter #%d (%s) is completely shadowed by earlier Filter #%d (%s) and will never be reached.",
                           idx + 1, f->action == 1 ? "ALLOW" : "DROP",
                           i + 1, earlier->action == 1 ? "ALLOW" : "DROP");
            if (reason) *reason = "completely shadowed by earlier rules";
            return 0;
        }
    }

    return families;
}

int audit_rule_is_dead(const config__t *cfg, int idx, const char **reason)
{
    return !rule_live_families(cfg, idx, reason, NULL, NULL, NULL);
}

int audit_rule_is_dead_for_family(const config__t *cfg, int idx, int v6)
{
    return !(rule_live_families(cfg, idx, NULL, NULL, NULL, NULL) & (v6 ? RULE_V6 : RULE_V4));
}

#ifdef ENABLE_ALLOW_CACHE
// Low two bits are TCP families, high two are UDP families.
static u8 transport_mask(const filter_rule_cfg_t *f, u8 families)
{
    if (f->icmp.enabled == 1) return 0;
    if (f->tcp.enabled == 1) return families;
    if (f->udp.enabled == 1) return families << 2;
    return families | (families << 2);
}
#endif

int audit_filter_families(const config__t *cfg, u8 *live)
{
    if (!cfg)
    {
        return 0;
    }

    const config__t *prev_cfg = audit_active_cfg;
    audit_active_cfg = cfg;
    int warnings = 0;
    {
#ifdef ENABLE_IP_RANGE_DROP
        subnet_ban_cfg_t sb = effective_subnet_ban_cfg(cfg);
        if (sb.threshold > 0 && sb.threshold < 8)
            audit_warn(&warnings,
                       "auto_subnet_ban_threshold=%d is aggressive; shared cloud or CGNAT /24 (and IPv6 /64) ranges may be affected (recommended >= 8).",
                       sb.threshold);
#else
        if (cfg->auto_subnet_ban_threshold > 0 || cfg->auto_subnet_ban_time > 0)
            audit_warn(&warnings,
                       "auto_subnet_ban_* is configured, but ENABLE_IP_RANGE_DROP is disabled in this build.");
#endif
    }
    int skipped_dst4 = 0;
    int skipped_dst6 = 0;
    audit_local_ips_t local_ips;
    collect_local_ips(cfg, &local_ips, &warnings);

    for (int i = 0; i < cfg->filters_cnt; i++)
    {
        const filter_rule_cfg_t *f = &cfg->filters[i];
        if (!f->set || !f->enabled)
        {
            continue;
        }

        audit_rule_ips(f, i + 1, &local_ips, &skipped_dst4, &skipped_dst6, &warnings);
    }

    if (skipped_dst4)
    {
        audit_warn(&warnings,
                   "Could not determine local IPv4 addresses (no my_ips and no IPv4 found on target interface(s)); "
                   "skipped dst_ip local-address verification.");
    }
#ifdef ENABLE_IPV6
    if (skipped_dst6)
    {
        audit_warn(&warnings,
                   "Could not determine local IPv6 addresses (no my_ip6s and no IPv6 found on target interface(s)); "
                   "skipped dst_ip6 local-address verification.");
    }
#endif

    audit_rule_semantics(cfg, &warnings);

#if defined(ENABLE_ABUSE_HALF_SYN) && defined(ENABLE_QUIC_PREFILTER)
#define QUIC_PORT_ENTRY(p, ...) { .port = (p) },
    struct { u16 port; u8 tcp, udp; int tcp_idx[2], udp_idx[2]; } quic[] = { QUIC_UDP_PORTS(QUIC_PORT_ENTRY, 0) };
#undef QUIC_PORT_ENTRY
#endif
#ifdef ENABLE_WG_PREFILTER
#define WG_PORT_ENTRY(p, ...) (p),
    static const u16 wg_ports[] = { WG_UDP_PORTS(WG_PORT_ENTRY, 0) };
#undef WG_PORT_ENTRY
    u16 wg_hit_port = 0;
    int wg_hit_idx = 0;
#endif

    // Publication also accepts sparse programmatic configs. Use the original
    // config index so pruning cannot renumber logs or alter rule priority.
    int limit = live ? MAX_FILTERS : cfg->filters_cnt;
    if (live)
    {
        while (limit && !cfg->filters[limit - 1].set) limit--;
        memset(live + limit, RULE_V4 | RULE_V6, MAX_FILTERS - limit);
    }
    // Reuse parsed prefixes across the quadratic shadow check. Single-rule callers
    // and allocation failure use the same comparison with on-demand parsing.
    rule_ranges_t *cache = limit > 1 ? calloc(limit, sizeof(*cache)) : NULL;
    u8 scratch[MAX_FILTERS];
    u8 *reachable = live ? live : scratch;
    int live_rules = 0;
#ifdef ENABLE_ALLOW_CACHE
    u8 seen_rate_drop = 0, cached = 0;
    int cached_allow_first = 0;
    int cached_allow_count = 0;
#endif
    for (int i = 0; i < limit; i++)
    {
        const char *dead_reason = NULL;
        u8 sources = 0;
        u8 families = rule_live_families(cfg, i, &dead_reason, &warnings, &sources, cache);
        reachable[i] = families;
        if (!families)
        {
            audit_info("Filter #%d is dead and will be skipped at load time (%s).",
                       i + 1, dead_reason ? dead_reason : "unreachable");
            continue;
        }
        const filter_rule_cfg_t *f = &cfg->filters[i];
        if (!f->set || !f->enabled) continue;
        live_rules++;
#ifdef ENABLE_IPV6
        if (f->icmp.enabled == 1 && f->icmp.type >= 0 &&
            !f->ip.src_ip && !f->ip.dst_ip && !f->ip.src_ip6 && !f->ip.dst_ip6)
        {
            if (families == (RULE_V4 | RULE_V6))
                audit_warn(&warnings, "Filter #%d with icmp_type=%d has no IPv4/IPv6 address filter and matches both families by raw numeric type.",
                           i + 1, f->icmp.type);
            else
                audit_info("Filter #%d with icmp_type=%d is reachable only on IPv%d.", i + 1, f->icmp.type, families == RULE_V4 ? 4 : 6);
        }
#endif
        int rate = filter_has_rate_cond(f);
        if (f->action != 1)
        {
#ifdef ENABLE_ALLOW_CACHE
            if (rate) seen_rate_drop |= transport_mask(f, families);
#endif
            continue;
        }

        // Positive minima preclude source trust. Zero still sets has_rl
        // and prevents the Stage 7 packet exemption (see rule.c).
        u8 trusted = rate ? 0 : families & sources;
        int zero = !f->ip_pps || !f->ip_bps || !f->flow_pps || !f->flow_bps;
        if (!live && trusted)
        {
            const char *v4 = trusted & RULE_V4 ? f->ip.src_ip : NULL;
            const char *v6 = trusted & RULE_V6 ? f->ip.src_ip6 : NULL;
            audit_info("Filter #%d source trust candidate %s%s%s: trust can span all ports and destinations. %s",
                       i + 1, v4 ?: "", v4 && v6 ? ", " : "", v6 ?: "",
                       zero ? "Zero rate fields prevent the Stage 7 packet exemption but do not exclude source trust."
                            : "The Stage 7 packet exemption requires a first match.");
        }
        if (f->icmp.enabled == 1) continue;
#ifdef ENABLE_ALLOW_CACHE
        int cacheable = f->allow_time > 0 && !rule_exceeds_cache_limits(f);
        if (cacheable)
        {
            u8 exempt = zero ? 0 : trusted;
            cached |= transport_mask(f, families);
            if (transport_mask(f, families & ~exempt) & ~seen_rate_drop)
            {
                if (!cached_allow_first) cached_allow_first = i + 1;
                cached_allow_count++;
            }
        }
#endif
#if defined(ENABLE_ABUSE_HALF_SYN) && defined(ENABLE_QUIC_PREFILTER)
        // HALF_SYN scoring also checks the trust map, even for a zero minimum.
        u8 scored = families & ~trusted;
        if (scored)
        {
            int tcp = f->tcp.enabled == 1, udp = f->udp.enabled == 1;
            port_range_t dst = candidate_ports(tcp ? f->tcp.dport : udp ? f->udp.dport : NULL);
            if (dst.success)
            {
                int cached_syn = !udp && cacheable && (!tcp || (f->tcp.syn != 0 && f->tcp.ack != 1));
                for (size_t j = 0; j < sizeof(quic) / sizeof(*quic); j++)
                {
                    if (quic[j].port < dst.min || quic[j].port > dst.max) continue;
                    if (!tcp)
                    {
                        if ((scored & RULE_V4) && !quic[j].udp_idx[0]) quic[j].udp_idx[0] = i + 1;
                        if ((scored & RULE_V6) && !quic[j].udp_idx[1]) quic[j].udp_idx[1] = i + 1;
                        quic[j].udp |= scored;
                    }
                    if (cached_syn)
                    {
                        if ((scored & RULE_V4) && !quic[j].tcp_idx[0]) quic[j].tcp_idx[0] = i + 1;
                        if ((scored & RULE_V6) && !quic[j].tcp_idx[1]) quic[j].tcp_idx[1] = i + 1;
                        quic[j].tcp |= scored;
                    }
                }
            }
        }
#endif
#ifdef ENABLE_WG_PREFILTER
        if (!wg_hit_port && f->udp.enabled == 1)
        {
            port_range_t wdst = candidate_ports(f->udp.dport);
            if (wdst.success)
            {
                for (size_t j = 0; j < sizeof(wg_ports) / sizeof(*wg_ports); j++)
                {
                    if (wg_ports[j] >= wdst.min && wg_ports[j] <= wdst.max)
                    {
                        wg_hit_port = wg_ports[j];
                        wg_hit_idx = i + 1;
                        break;
                    }
                }
            }
        }
#endif
    }
    free(cache);
#ifdef ENABLE_IP_RANGE_DROP
    audit_drop_range_conflicts(cfg, reachable, &warnings);
#endif
#ifdef ENABLE_OUTBOUND_BYPASS
    audit_outbound_port_traps(cfg, reachable, &local_ips, &warnings);
#endif
    audit_catchall_icmp(cfg, reachable, &local_ips, &warnings);
    int enabled_rules = audit_default_pass_mode(cfg, reachable, &local_ips, &warnings);
    if (enabled_rules > 0 && live_rules == 0)
    {
        audit_info("All enabled Stage 7 filter rules are dead and will be skipped at load time; "
                   "all traffic passing prefilters will default to PASS.");
    }
#ifdef ENABLE_ALLOW_CACHE
    // A cache hit skips the entire scan, including DROP rules before the ALLOW.
    for (int i = 0; cached && i < limit; i++)
    {
        const filter_rule_cfg_t *f = &cfg->filters[i];
        if (!f->set || !f->enabled || f->action != 0 || !filter_has_rate_cond(f) ||
            !(cached & transport_mask(f, reachable[i])) || rule_exceeds_cache_limits(f)) continue;
        audit_warn(&warnings, "Filter #%d rate DROP may be skipped on cache hits if it overlaps a cached ALLOW. "
                "Keep source exemptions first. For other traffic, put DROP before ALLOW and lower the relevant "
                "nonzero cache limit or disable caching on that ALLOW. Cache limits (0 = off): flow_pps=%lld flow_bps=%lld ip_pps=%lld ip_bps=%lld.",
                i + 1, (long long)ALLOW_CACHE_MAX_FLOW_PPS, (long long)ALLOW_CACHE_MAX_FLOW_BPS,
                (long long)ALLOW_CACHE_MAX_IP_PPS, (long long)ALLOW_CACHE_MAX_IP_BPS);
    }
    if (cached_allow_count == 1)
    {
        audit_info("Filter #%d (allow_time > 0) has no preceding rate-limit DROP for at least one protocol/address family. "
                   "ALLOW_CACHE_MAX_* only evicts flows back to Stage 7 and does not drop traffic; "
                   "add a flow_bps/ip_bps DROP rule ahead of ALLOW if you need post-handshake flood limits.",
                   cached_allow_first);
    }
    else if (cached_allow_count > 1)
    {
        audit_info("Filter #%d (and %d other cached ALLOW rule(s), allow_time > 0) have no preceding rate-limit DROP for at least one protocol/address family. "
                   "ALLOW_CACHE_MAX_* only evicts flows back to Stage 7 and does not drop traffic; "
                   "add a flow_bps/ip_bps DROP rule ahead of ALLOW if you need post-handshake flood limits.",
                   cached_allow_first, cached_allow_count - 1);
    }
#endif
#if defined(ENABLE_ABUSE_HALF_SYN) && defined(ENABLE_QUIC_PREFILTER)
    for (size_t j = 0; j < sizeof(quic) / sizeof(*quic); j++)
    {
        u8 overlap = quic[j].tcp & quic[j].udp;
        if (!overlap) continue;
        int fam = (overlap & RULE_V4) ? 0 : 1;
        int tidx = quic[j].tcp_idx[fam];
        int uidx = quic[j].udp_idx[fam];
        if (tidx == uidx)
        {
            audit_info("Filter #%d allows TCP with caching and UDP on QUIC_UDP_PORTS (port %u) while ENABLE_ABUSE_HALF_SYN is active. "
                       "HTTP/3 Happy Eyeballs races can occasionally abandon TCP SYNs or close zero-byte/short TCP preconnections; "
                       "adjust ABUSE_WEIGHT_HALF_SYN, ABUSE_WEIGHT_EMPTY_CONN, or ABUSE_EMPTY_CONN_MAX_ACKED in src/common/config.h if you observe false bans.",
                       tidx, quic[j].port);
        }
        else
        {
            audit_info("Filter #%d (TCP) and Filter #%d (UDP) allow TCP with caching and UDP on QUIC_UDP_PORTS (port %u) while ENABLE_ABUSE_HALF_SYN is active. "
                       "HTTP/3 Happy Eyeballs races can occasionally abandon TCP SYNs or close zero-byte/short TCP preconnections; "
                       "adjust ABUSE_WEIGHT_HALF_SYN, ABUSE_WEIGHT_EMPTY_CONN, or ABUSE_EMPTY_CONN_MAX_ACKED in src/common/config.h if you observe false bans.",
                       tidx, uidx, quic[j].port);
        }
        break;
    }
#endif
#ifdef ENABLE_WG_PREFILTER
    if (wg_hit_port)
    {
        audit_info("Filter #%d allows UDP on WG_UDP_PORTS (port %u) while ENABLE_WG_PREFILTER is active. "
                   "Standard WireGuard (kernel, wireguard-go, WARP, Xray, sing-box, mihomo) passes; "
                   "if running AmneziaWG or another non-WireGuard UDP service on this port, disable ENABLE_WG_PREFILTER or edit WG_UDP_PORTS in src/common/config.h.",
                   wg_hit_idx, wg_hit_port);
    }
#endif

    audit_active_cfg = prev_cfg;
    return warnings;
}


#else

int audit_filter_families(const config__t *cfg, u8 *live)
{
    (void)cfg;
    if (live) memset(live, RULE_V4 | RULE_V6, MAX_FILTERS);
    return 0;
}

int audit_rule_is_dead(const config__t *cfg, int idx, const char **reason)
{
    (void)cfg;
    (void)idx;
    (void)reason;
    return 0;
}

int audit_rule_is_dead_for_family(const config__t *cfg, int idx, int v6)
{
    (void)v6;
    return audit_rule_is_dead(cfg, idx, NULL);
}

int audit_drop_range(const config__t *cfg, const char *range_str)
{
    (void)cfg;
    (void)range_str;
    return 0;
}

#endif

int audit_filters(const config__t *cfg, u8 *dead)
{
    int warnings = audit_filter_families(cfg, dead);
    if (cfg && dead)
        for (int i = 0; i < MAX_FILTERS; i++) dead[i] = !dead[i];
    return warnings;
}

int audit_config(const config__t *cfg)
{
    return audit_filters(cfg, NULL);
}
