#include <assert.h>
#include <string.h>
#include <stdio.h>
#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <common/all.h>

static void *lookup(const void *map, const void *key);
static long update(const void *map, const void *key, const void *value, u64 flags);
static long del_elem(const void *map, const void *key);
static u64 mock_time_ns = NANO_TO_SEC;
static u64 mock_now(void) { return mock_time_ns; }
static long loop(u32 count, long (*callback)(u32, void *), void *ctx, u64 flags)
{
    for (u32 i = 0; i < count; i++)
    {
        if (callback(i, ctx))
        {
            break;
        }
    }
    return 0;
}

static struct bpf_sock mock_sock;
static int mock_has_sock;
static int mock_sock_releases;
static int mock_lookup_calls;
static int mock_last_lookup_is_tcp;
static struct bpf_sock_tuple mock_last_tuple;
static __u32 mock_last_tuple_size;
static __u64 mock_last_netns;
static __u64 mock_last_flags;
static void check_lookup_tuple(void *ctx, const struct bpf_sock_tuple *tuple, u32 size, int tcp);
static struct bpf_sock *mock_skc_lookup_tcp(void *ctx, struct bpf_sock_tuple *tuple, __u32 tuple_size, __u64 netns, __u64 flags)
{
    mock_lookup_calls++;
    mock_last_lookup_is_tcp = 1;
    check_lookup_tuple(ctx, tuple, tuple_size, mock_last_lookup_is_tcp);
    mock_last_tuple_size = tuple_size;
    mock_last_netns = netns;
    mock_last_flags = flags;
    return mock_has_sock ? &mock_sock : NULL;
}
static struct bpf_sock *mock_sk_lookup_udp(void *ctx, struct bpf_sock_tuple *tuple, __u32 tuple_size, __u64 netns, __u64 flags)
{
    mock_lookup_calls++;
    mock_last_lookup_is_tcp = 0;
    check_lookup_tuple(ctx, tuple, tuple_size, mock_last_lookup_is_tcp);
    mock_last_tuple_size = tuple_size;
    mock_last_netns = netns;
    mock_last_flags = flags;
    return mock_has_sock ? &mock_sock : NULL;
}
static long mock_sk_release(void *sock)
{
    if (sock)
    {
        mock_sock_releases++;
    }
    return 0;
}

static long mock_syncookie_ret = -1;
static int mock_syncookie_calls;
static long mock_tcp_check_syncookie(void *sk, void *iph, __u32 iph_len, struct tcphdr *th, __u32 th_len)
{
    (void)sk;
    (void)iph;
    (void)iph_len;
    (void)th;
    (void)th_len;
    mock_syncookie_calls++;
    return mock_syncookie_ret;
}

static filter_log_event_t mock_log_event;
static int mock_log_submits;
static void *mock_ringbuf_reserve(void *ringbuf, __u64 size, __u64 flags)
{
    (void)ringbuf;
    (void)flags;
    if (size > sizeof(mock_log_event))
    {
        return NULL;
    }
    return &mock_log_event;
}
static void mock_ringbuf_submit(void *data, __u64 flags)
{
    (void)flags;
    if (data == &mock_log_event)
    {
        mock_log_submits++;
    }
}

// Use native-sized packet pointers while executing the unchanged XDP entrypoint
// in userspace. BPF helpers are mocked; no kernel maps or interfaces are touched.
struct test_xdp_md { unsigned long data, data_end; };
#define xdp_md test_xdp_md
#define bpf_map_lookup_elem lookup
#define bpf_map_update_elem update
#define bpf_map_delete_elem del_elem
#define bpf_ktime_get_ns() mock_now()
#define bpf_ktime_get_coarse_ns() mock_now()
#define bpf_xdp_get_buff_len(ctx) ((u64)((ctx)->data_end - (ctx)->data))
#define bpf_loop loop
#ifdef bpf_for
#undef bpf_for
#endif
#define bpf_for(i, start, end) for ((i) = (start); (i) < (end); (i)++)
#define bpf_skc_lookup_tcp mock_skc_lookup_tcp
#define bpf_sk_lookup_udp mock_sk_lookup_udp
#define bpf_sk_release mock_sk_release
#define bpf_tcp_check_syncookie mock_tcp_check_syncookie
#define bpf_ringbuf_reserve mock_ringbuf_reserve
#define bpf_ringbuf_submit mock_ringbuf_submit
#ifdef ENABLE_RODATA_MY_IP
#define XDP_RODATA_CFG_CUSTOM
static xdp_rodata_cfg_t xdp_rodata_cfg;
#endif
#include <xdp/prog.c>

static filter_t filter, fallback;
static int policy_reads, guard_busy, guard_attempts;
static u32 guard_owner;
static int guard_held, check_retirement;
static u32 mock_generation;
static int switch_during_scan;
static int mock_filter_lookups, mock_tuple_lookups;
static int mock_shield_lookups;
static stats_t counters;
static int blocked;
static u64 expires;
static int mock_block_updates;
static int mock_block_failure;
#define MOCK_ALLOW_IP_CAP 8
static struct { allow_key4_t key; allow_value_t val; int used; } mock_allow[MOCK_ALLOW_IP_CAP];
static struct { u32 key; shield_value_t val; int used; } mock_allow_ip[MOCK_ALLOW_IP_CAP];
#ifdef ENABLE_IPV6
static u128 blocked_ip6;
static int check_block_key;
static struct { allow_key6_t key; allow_value_t val; int used; } mock_allow6[MOCK_ALLOW_IP_CAP];
static struct { u128 key; shield_value_t val; int used; } mock_allow_ip6[MOCK_ALLOW_IP_CAP];
#endif
static void mock_reset_allow_ip(void)
{
    memset(mock_allow, 0, sizeof(mock_allow));
    memset(mock_allow_ip, 0, sizeof(mock_allow_ip));
#ifdef ENABLE_IPV6
    memset(mock_allow6, 0, sizeof(mock_allow6));
    memset(mock_allow_ip6, 0, sizeof(mock_allow_ip6));
#endif
}
#ifdef ENABLE_RL_FLOW
static int mock_use_flow_stats;
static cl_stats_t mock_flow_stats;
static flow_t mock_last_flow_key;
static int mock_match_flow_dport;
static u16 mock_flow_dport;
#ifdef ENABLE_IPV6
static flow6_t mock_last_flow6_key;
#endif
#endif
#ifdef ENABLE_RL_IP
static int mock_use_ip_stats;
static ip_stats_t mock_ip_entry;
#if defined(ENABLE_ALLOW_CACHE) && !defined(ENABLE_PERCPU_LRU)
#define mock_ip_stats mock_ip_entry.rate
#else
#define mock_ip_stats mock_ip_entry
#endif
#endif
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
static int mock_use_udp_unconn_ip_stats;
static udp_unconn_stats_t mock_unconn_entry;
#ifdef ENABLE_UDP_UNCONN_CONFIRM
static int replace_unconn_during_scan, reset_on_guard;
#endif
#define mock_udp_unconn_ip_stats mock_unconn_entry.rate
#endif
#ifdef ENABLE_ARP_FILTER
static u32 mock_arp_enabled_val;
static int mock_my_ip_enabled;
static u32 mock_my_ip_entry;
static u8 mock_my_ip_val = 1;
#endif
#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
static u32 mock_ndp_enabled_val;
static int mock_my_ip6_enabled;
static xdp_rodata_ip6_t mock_my_ip6_entry;
static u8 mock_my_ip6_val = 1;
#endif
#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
#define MOCK_OB_LOG_CAP 16
static struct { allow_key4_t key; u64 val; int used; } mock_ob_log[MOCK_OB_LOG_CAP];
#ifdef ENABLE_IPV6
static struct { allow_key6_t key; u64 val; int used; } mock_ob_log6[MOCK_OB_LOG_CAP];
#endif
#endif
static void mock_reset_ob_log(void)
{
#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    memset(mock_ob_log, 0, sizeof(mock_ob_log));
#ifdef ENABLE_IPV6
    memset(mock_ob_log6, 0, sizeof(mock_ob_log6));
#endif
#endif
}
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
#ifdef ENABLE_PERCPU_LRU
static cl_stats_t mock_outbound_udp_port_stats[OUTBOUND_UDP_UNCONN_PORT_BUCKETS];
#else
#define mock_outbound_udp_port_stats outbound_udp_port_stats
#endif
static void mock_reset_udp_port_stats(void)
{
    memset(mock_outbound_udp_port_stats, 0, sizeof(mock_outbound_udp_port_stats));
}
#endif
#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_TCP_SYN_GLOBAL_RL) || \
    defined(ENABLE_ICMP_IP_RL) || defined(ENABLE_ICMP_GLOBAL_RL)
#define MOCK_PPS_RL_CAP 16
static struct { u32 key; pps_rl_stats_t val; int used; } mock_syn_rl[MOCK_PPS_RL_CAP];
static struct { u32 key; pps_rl_stats_t val; int used; } mock_icmp_rl[MOCK_PPS_RL_CAP];
#ifdef ENABLE_IPV6
static struct { u128 key; pps_rl_stats_t val; int used; } mock_syn_rl6[MOCK_PPS_RL_CAP];
static struct { u128 key; pps_rl_stats_t val; int used; } mock_icmp_rl6[MOCK_PPS_RL_CAP];
#endif
#ifdef ENABLE_PERCPU_LRU
static pps_rl_stats_t mock_syn_global_rl;
static pps_rl_stats_t mock_icmp_global_rl[2];
#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0)
static pps_rl_stats_t mock_tcp_no_sock_global_rl;
#endif
#else
#ifdef ENABLE_TCP_SYN_GLOBAL_RL
#define mock_syn_global_rl syn_global_rl_state
#endif
#ifdef ENABLE_ICMP_GLOBAL_RL
#define mock_icmp_global_rl icmp_global_rl_state
#endif
#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0)
#define mock_tcp_no_sock_global_rl tcp_no_sock_global_rl_state
#endif
#endif
static void mock_reset_syn_icmp_rl(void)
{
    memset(mock_syn_rl, 0, sizeof(mock_syn_rl));
    memset(mock_icmp_rl, 0, sizeof(mock_icmp_rl));
#ifdef ENABLE_IPV6
    memset(mock_syn_rl6, 0, sizeof(mock_syn_rl6));
    memset(mock_icmp_rl6, 0, sizeof(mock_icmp_rl6));
#endif
#ifdef ENABLE_TCP_SYN_GLOBAL_RL
    memset(&mock_syn_global_rl, 0, sizeof(mock_syn_global_rl));
#endif
#ifdef ENABLE_ICMP_GLOBAL_RL
    memset(&mock_icmp_global_rl, 0, sizeof(mock_icmp_global_rl));
#endif
#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0)
    memset(&mock_tcp_no_sock_global_rl, 0, sizeof(mock_tcp_no_sock_global_rl));
#endif
}
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
#define MOCK_PORT_SCAN_CAP 8
static struct { int used; u32 key; port_scan_state_t val; } mock_port_scan[MOCK_PORT_SCAN_CAP];
#ifdef ENABLE_IPV6
static struct { int used; u128 key; port_scan_state_t val; } mock_port_scan6[MOCK_PORT_SCAN_CAP];
#endif
static void mock_reset_port_scan(void)
{
    memset(mock_port_scan, 0, sizeof(mock_port_scan));
#ifdef ENABLE_IPV6
    memset(mock_port_scan6, 0, sizeof(mock_port_scan6));
#endif
}
#endif
#ifdef ENABLE_ABUSE_STRIKES
#define MOCK_ABUSE_CAP 8
static struct { int used; u32 key; abuse_state_t val; } mock_abuse[MOCK_ABUSE_CAP];
#ifdef ENABLE_IPV6
static struct { int used; u128 key; abuse_state_t val; } mock_abuse6[MOCK_ABUSE_CAP];
#endif
static void mock_reset_abuse(void)
{
    memset(mock_abuse, 0, sizeof(mock_abuse));
#ifdef ENABLE_IPV6
    memset(mock_abuse6, 0, sizeof(mock_abuse6));
#endif
}
#endif

#ifdef ENABLE_ALLOW_CACHE
// This models either extended shared IP values or the separate fallback
// hash. The latter must survive switching the simulated CPU counters.
static struct { const void *map; u128 key; udp_admission_t value; } udp_sources[64];
static int udp_lookups, fail_udp_insert;
static int udp_key_size(const void *map)
{
    if (map == &map_udp_id) return 4;
#ifdef ENABLE_IPV6
    if (map == &map_udp_id6) return 16;
#endif
    return 0;
}

static udp_admission_t *udp_source(const void *map, const void *key, int create)
{
    int width = udp_key_size(map);
    for (int i = 0; i < 64; i++)
    {
        if (udp_sources[i].map == map && !memcmp(&udp_sources[i].key, key, width))
            return &udp_sources[i].value;
        if (create && !udp_sources[i].map)
        {
            udp_sources[i].map = map;
            memcpy(&udp_sources[i].key, key, width);
            return &udp_sources[i].value;
        }
    }
    return NULL;
}
#endif

#ifdef ENABLE_IP_RANGE_DROP
static u64 *mock_range;
#endif

static void *lookup(const void *map, const void *key)
{
#ifdef ENABLE_IP_RANGE_DROP
    if (map == &map_range_drop) return mock_range;
#endif
    if (map == &map_stats) return &counters;
#if defined(ENABLE_PERCPU_LRU) && defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0)
    if (map == &map_tcp_no_sock_global_rl) return &mock_tcp_no_sock_global_rl;
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
    if (map == &map_port_scan)
    {
        for (int i = 0; i < MOCK_PORT_SCAN_CAP; i++)
        {
            if (mock_port_scan[i].used && mock_port_scan[i].key == *(const u32 *)key)
                return &mock_port_scan[i].val;
        }
        return NULL;
    }
#ifdef ENABLE_IPV6
    if (map == &map_port_scan6)
    {
        for (int i = 0; i < MOCK_PORT_SCAN_CAP; i++)
        {
            if (mock_port_scan6[i].used && memcmp(&mock_port_scan6[i].key, key, sizeof(u128)) == 0)
                return &mock_port_scan6[i].val;
        }
        return NULL;
    }
#endif
#endif
#ifdef ENABLE_ABUSE_STRIKES
    if (map == &map_abuse)
    {
        for (int i = 0; i < MOCK_ABUSE_CAP; i++)
        {
            if (mock_abuse[i].used && mock_abuse[i].key == *(const u32 *)key)
                return &mock_abuse[i].val;
        }
        return NULL;
    }
#ifdef ENABLE_IPV6
    if (map == &map_abuse6)
    {
        for (int i = 0; i < MOCK_ABUSE_CAP; i++)
        {
            if (mock_abuse6[i].used && memcmp(&mock_abuse6[i].key, key, sizeof(u128)) == 0)
                return &mock_abuse6[i].val;
        }
        return NULL;
    }
#endif
#endif
    if (map == &map_policy) { policy_reads++; return &mock_generation; }
    if (map == &map_filters)
    {
        mock_filter_lookups++;
#ifdef ENABLE_UDP_UNCONN_CONFIRM
        if (replace_unconn_during_scan)
        {
            mock_unconn_entry = (udp_unconn_stats_t){.rate.next_update = mock_time_ns + NANO_TO_SEC};
            replace_unconn_during_scan = 0;
        }
#endif
        u32 bank = (mock_generation & 1) * MAX_FILTERS;
        if (switch_during_scan)
        {
            mock_generation++;
            switch_during_scan = 0;
        }
        if (*(const u32 *)key == bank + 1 && fallback.set) return &fallback;
        return *(const u32 *)key == bank && filter.set ? &filter : NULL;
    }
#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    if (map == &map_outbound_log)
    {
        for (int i = 0; i < MOCK_OB_LOG_CAP; i++)
        {
            if (mock_ob_log[i].used && memcmp(&mock_ob_log[i].key, key, sizeof(allow_key4_t)) == 0)
            {
                return &mock_ob_log[i].val;
            }
        }
        return NULL;
    }
#ifdef ENABLE_IPV6
    if (map == &map_outbound_log6)
    {
        for (int i = 0; i < MOCK_OB_LOG_CAP; i++)
        {
            if (mock_ob_log6[i].used && memcmp(&mock_ob_log6[i].key, key, sizeof(allow_key6_t)) == 0)
            {
                return &mock_ob_log6[i].val;
            }
        }
        return NULL;
    }
#endif
#endif
#if defined(ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL) && defined(ENABLE_PERCPU_LRU)
    if (map == &map_outbound_udp_port_stats)
    {
        u32 idx = *(const u32 *)key;
        return (idx < OUTBOUND_UDP_UNCONN_PORT_BUCKETS) ? &mock_outbound_udp_port_stats[idx] : NULL;
    }
#endif
#ifdef ENABLE_TCP_SYN_IP_RL
    if (map == &map_syn_rl)
    {
        for (int i = 0; i < MOCK_PPS_RL_CAP; i++)
        {
            if (mock_syn_rl[i].used && mock_syn_rl[i].key == *(const u32 *)key) return &mock_syn_rl[i].val;
        }
        return NULL;
    }
#ifdef ENABLE_IPV6
    if (map == &map_syn_rl6)
    {
        for (int i = 0; i < MOCK_PPS_RL_CAP; i++)
        {
            if (mock_syn_rl6[i].used && memcmp(&mock_syn_rl6[i].key, key, sizeof(u128)) == 0) return &mock_syn_rl6[i].val;
        }
        return NULL;
    }
#endif
#endif
#if defined(ENABLE_TCP_SYN_GLOBAL_RL) && defined(ENABLE_PERCPU_LRU)
    if (map == &map_syn_global_rl) return &mock_syn_global_rl;
#endif
#ifdef ENABLE_ICMP_IP_RL
    if (map == &map_icmp_rl)
    {
        for (int i = 0; i < MOCK_PPS_RL_CAP; i++)
        {
            if (mock_icmp_rl[i].used && mock_icmp_rl[i].key == *(const u32 *)key) return &mock_icmp_rl[i].val;
        }
        return NULL;
    }
#ifdef ENABLE_IPV6
    if (map == &map_icmp_rl6)
    {
        for (int i = 0; i < MOCK_PPS_RL_CAP; i++)
        {
            if (mock_icmp_rl6[i].used && memcmp(&mock_icmp_rl6[i].key, key, sizeof(u128)) == 0) return &mock_icmp_rl6[i].val;
        }
        return NULL;
    }
#endif
#endif
#if defined(ENABLE_ICMP_GLOBAL_RL) && defined(ENABLE_PERCPU_LRU)
    if (map == &map_icmp_global_rl)
    {
        u32 idx = *(const u32 *)key;
        return (idx < 2) ? &mock_icmp_global_rl[idx] : NULL;
    }
#endif
#ifdef ENABLE_RL_FLOW
    if (map == &map_flow_stats)
    {
        mock_last_flow_key = *(const flow_t *)key;
        if (mock_use_flow_stats && (!mock_match_flow_dport || mock_last_flow_key.dst_port == mock_flow_dport))
        {
            return &mock_flow_stats;
        }
        return NULL;
    }
#ifdef ENABLE_IPV6
    if (map == &map_flow6_stats)
    {
        mock_last_flow6_key = *(const flow6_t *)key;
        if (mock_use_flow_stats && (!mock_match_flow_dport || mock_last_flow6_key.dst_port == mock_flow_dport))
        {
            return &mock_flow_stats;
        }
        return NULL;
    }
#endif
#endif
#ifdef ENABLE_RL_IP
    if (mock_use_ip_stats && (map == &map_ip_stats
#ifdef ENABLE_IPV6
        || map == &map_ip6_stats
#endif
    )) return &mock_ip_entry;
#endif
#ifdef ENABLE_ALLOW_CACHE
    if (udp_key_size(map))
    {
        udp_lookups++;
        return udp_source(map, key, 0);
    }
#endif
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
    if (mock_use_udp_unconn_ip_stats && (map == &map_udp_unconn_ip_stats
#ifdef ENABLE_IPV6
        || map == &map_udp_unconn_ip6_stats
#endif
    )) return &mock_unconn_entry;
#endif
#ifdef ENABLE_IPV6
    if (map == &map_allow6)
    {
        mock_tuple_lookups++;
        for (int i = 0; i < MOCK_ALLOW_IP_CAP; i++)
        {
            if (mock_allow6[i].used && memcmp(&mock_allow6[i].key, key, sizeof(allow_key6_t)) == 0)
            {
                return &mock_allow6[i].val;
            }
        }
        return NULL;
    }
    if (map == &map_allow_ip6)
    {
        mock_shield_lookups++;
        for (int i = 0; i < MOCK_ALLOW_IP_CAP; i++)
        {
            if (mock_allow_ip6[i].used && memcmp(&mock_allow_ip6[i].key, key, sizeof(u128)) == 0)
            {
                return &mock_allow_ip6[i].val;
            }
        }
        return NULL;
    }
    if (map == &map_block6 && check_block_key)
    {
        return memcmp(key, &blocked_ip6, 16) == 0 ? &expires : NULL;
    }
    if (map == &map_block6) return blocked ? &expires : NULL;
#endif
    if (map == &map_allow)
    {
        mock_tuple_lookups++;
        for (int i = 0; i < MOCK_ALLOW_IP_CAP; i++)
        {
            if (mock_allow[i].used && memcmp(&mock_allow[i].key, key, sizeof(allow_key4_t)) == 0)
            {
                return &mock_allow[i].val;
            }
        }
        return NULL;
    }
    if (map == &map_allow_ip)
    {
        mock_shield_lookups++;
        for (int i = 0; i < MOCK_ALLOW_IP_CAP; i++)
        {
            if (mock_allow_ip[i].used && mock_allow_ip[i].key == *(const u32 *)key)
            {
                return &mock_allow_ip[i].val;
            }
        }
        return NULL;
    }
    if (map == &map_ban_guard) return &guard_owner;
    if (map == &map_block) return blocked ? &expires : NULL;
#ifdef ENABLE_ARP_FILTER
    if (map == &map_arp_enabled)
    {
        return &mock_arp_enabled_val;
    }
    if (map == &map_my_ip && mock_my_ip_enabled && *(const u32 *)key == mock_my_ip_entry)
    {
        return &mock_my_ip_val;
    }
#endif
#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
    if (map == &map_ndp_enabled)
    {
        return &mock_ndp_enabled_val;
    }
    if (map == &map_my_ip6 && mock_my_ip6_enabled && memcmp(key, &mock_my_ip6_entry, sizeof(mock_my_ip6_entry)) == 0)
    {
        return &mock_my_ip6_val;
    }
#endif
    return NULL;
}
static long update(const void *map, const void *key, const void *value, u64 flags)
{
#ifdef ENABLE_ALLOW_CACHE
    if (udp_key_size(map))
    {
        if (fail_udp_insert || (flags == BPF_NOEXIST && udp_source(map, key, 0))) return -1;
        udp_admission_t *slot = udp_source(map, key, 1);
        assert(slot);
        *slot = *(const udp_admission_t *)value;
        return 0;
    }
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
    if (map == &map_port_scan)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_PORT_SCAN_CAP; i++)
        {
            if (mock_port_scan[i].used && mock_port_scan[i].key == *(const u32 *)key)
            {
                mock_port_scan[i].val = *(const port_scan_state_t *)value;
                return 0;
            }
            if (!mock_port_scan[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx >= 0)
        {
            mock_port_scan[free_idx].used = 1;
            mock_port_scan[free_idx].key = *(const u32 *)key;
            mock_port_scan[free_idx].val = *(const port_scan_state_t *)value;
        }
        return 0;
    }
#ifdef ENABLE_IPV6
    if (map == &map_port_scan6)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_PORT_SCAN_CAP; i++)
        {
            if (mock_port_scan6[i].used && memcmp(&mock_port_scan6[i].key, key, sizeof(u128)) == 0)
            {
                mock_port_scan6[i].val = *(const port_scan_state_t *)value;
                return 0;
            }
            if (!mock_port_scan6[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx >= 0)
        {
            mock_port_scan6[free_idx].used = 1;
            memcpy(&mock_port_scan6[free_idx].key, key, sizeof(u128));
            mock_port_scan6[free_idx].val = *(const port_scan_state_t *)value;
        }
        return 0;
    }
#endif
#endif
#ifdef ENABLE_ABUSE_STRIKES
    if (map == &map_abuse)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_ABUSE_CAP; i++)
        {
            if (mock_abuse[i].used && mock_abuse[i].key == *(const u32 *)key)
            {
                mock_abuse[i].val = *(const abuse_state_t *)value;
                return 0;
            }
            if (!mock_abuse[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx >= 0)
        {
            mock_abuse[free_idx].used = 1;
            mock_abuse[free_idx].key = *(const u32 *)key;
            mock_abuse[free_idx].val = *(const abuse_state_t *)value;
        }
        return 0;
    }
#ifdef ENABLE_IPV6
    if (map == &map_abuse6)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_ABUSE_CAP; i++)
        {
            if (mock_abuse6[i].used && memcmp(&mock_abuse6[i].key, key, sizeof(u128)) == 0)
            {
                mock_abuse6[i].val = *(const abuse_state_t *)value;
                return 0;
            }
            if (!mock_abuse6[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx >= 0)
        {
            mock_abuse6[free_idx].used = 1;
            memcpy(&mock_abuse6[free_idx].key, key, sizeof(u128));
            mock_abuse6[free_idx].val = *(const abuse_state_t *)value;
        }
        return 0;
    }
#endif
#endif
#ifdef ENABLE_TCP_SYN_IP_RL
    if (map == &map_syn_rl)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_PPS_RL_CAP; i++)
        {
            if (mock_syn_rl[i].used && mock_syn_rl[i].key == *(const u32 *)key)
            {
                mock_syn_rl[i].val = *(const pps_rl_stats_t *)value;
                return 0;
            }
            if (!mock_syn_rl[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx >= 0)
        {
            mock_syn_rl[free_idx].used = 1;
            mock_syn_rl[free_idx].key = *(const u32 *)key;
            mock_syn_rl[free_idx].val = *(const pps_rl_stats_t *)value;
        }
        return 0;
    }
#ifdef ENABLE_IPV6
    if (map == &map_syn_rl6)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_PPS_RL_CAP; i++)
        {
            if (mock_syn_rl6[i].used && memcmp(&mock_syn_rl6[i].key, key, sizeof(u128)) == 0)
            {
                mock_syn_rl6[i].val = *(const pps_rl_stats_t *)value;
                return 0;
            }
            if (!mock_syn_rl6[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx >= 0)
        {
            mock_syn_rl6[free_idx].used = 1;
            memcpy(&mock_syn_rl6[free_idx].key, key, sizeof(u128));
            mock_syn_rl6[free_idx].val = *(const pps_rl_stats_t *)value;
        }
        return 0;
    }
#endif
#endif
#ifdef ENABLE_ICMP_IP_RL
    if (map == &map_icmp_rl)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_PPS_RL_CAP; i++)
        {
            if (mock_icmp_rl[i].used && mock_icmp_rl[i].key == *(const u32 *)key)
            {
                mock_icmp_rl[i].val = *(const pps_rl_stats_t *)value;
                return 0;
            }
            if (!mock_icmp_rl[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx >= 0)
        {
            mock_icmp_rl[free_idx].used = 1;
            mock_icmp_rl[free_idx].key = *(const u32 *)key;
            mock_icmp_rl[free_idx].val = *(const pps_rl_stats_t *)value;
        }
        return 0;
    }
#ifdef ENABLE_IPV6
    if (map == &map_icmp_rl6)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_PPS_RL_CAP; i++)
        {
            if (mock_icmp_rl6[i].used && memcmp(&mock_icmp_rl6[i].key, key, sizeof(u128)) == 0)
            {
                mock_icmp_rl6[i].val = *(const pps_rl_stats_t *)value;
                return 0;
            }
            if (!mock_icmp_rl6[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx >= 0)
        {
            mock_icmp_rl6[free_idx].used = 1;
            memcpy(&mock_icmp_rl6[free_idx].key, key, sizeof(u128));
            mock_icmp_rl6[free_idx].val = *(const pps_rl_stats_t *)value;
        }
        return 0;
    }
#endif
#endif
#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    if (map == &map_outbound_log)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_OB_LOG_CAP; i++)
        {
            if (mock_ob_log[i].used && memcmp(&mock_ob_log[i].key, key, sizeof(allow_key4_t)) == 0)
            {
                if (flags == BPF_NOEXIST) return -1;
                mock_ob_log[i].val = *(const u64 *)value;
                return 0;
            }
            if (!mock_ob_log[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx < 0) free_idx = 0;
        mock_ob_log[free_idx].key = *(const allow_key4_t *)key;
        mock_ob_log[free_idx].val = *(const u64 *)value;
        mock_ob_log[free_idx].used = 1;
        return 0;
    }
#ifdef ENABLE_IPV6
    if (map == &map_outbound_log6)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_OB_LOG_CAP; i++)
        {
            if (mock_ob_log6[i].used && memcmp(&mock_ob_log6[i].key, key, sizeof(allow_key6_t)) == 0)
            {
                if (flags == BPF_NOEXIST) return -1;
                mock_ob_log6[i].val = *(const u64 *)value;
                return 0;
            }
            if (!mock_ob_log6[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx < 0) free_idx = 0;
        mock_ob_log6[free_idx].key = *(const allow_key6_t *)key;
        mock_ob_log6[free_idx].val = *(const u64 *)value;
        mock_ob_log6[free_idx].used = 1;
        return 0;
    }
#endif
#endif
    if (map == &map_allow)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_ALLOW_IP_CAP; i++)
        {
            if (mock_allow[i].used && memcmp(&mock_allow[i].key, key, sizeof(allow_key4_t)) == 0)
            {
                mock_allow[i].val = *(const allow_value_t *)value;
                return 0;
            }
            if (!mock_allow[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx < 0) free_idx = 0;
        mock_allow[free_idx].key = *(const allow_key4_t *)key;
        mock_allow[free_idx].val = *(const allow_value_t *)value;
        mock_allow[free_idx].used = 1;
        return 0;
    }
    if (map == &map_allow_ip)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_ALLOW_IP_CAP; i++)
        {
            if (mock_allow_ip[i].used && mock_allow_ip[i].key == *(const u32 *)key)
            {
                if (flags == BPF_NOEXIST) return -1;
                mock_allow_ip[i].val = *(const shield_value_t *)value;
                return 0;
            }
            if (!mock_allow_ip[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx < 0) free_idx = 0;
        mock_allow_ip[free_idx].key = *(const u32 *)key;
        mock_allow_ip[free_idx].val = *(const shield_value_t *)value;
        mock_allow_ip[free_idx].used = 1;
        return 0;
    }
#ifdef ENABLE_IPV6
    if (map == &map_allow6)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_ALLOW_IP_CAP; i++)
        {
            if (mock_allow6[i].used && memcmp(&mock_allow6[i].key, key, sizeof(allow_key6_t)) == 0)
            {
                mock_allow6[i].val = *(const allow_value_t *)value;
                return 0;
            }
            if (!mock_allow6[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx < 0) free_idx = 0;
        mock_allow6[free_idx].key = *(const allow_key6_t *)key;
        mock_allow6[free_idx].val = *(const allow_value_t *)value;
        mock_allow6[free_idx].used = 1;
        return 0;
    }
    if (map == &map_allow_ip6)
    {
        int free_idx = -1;
        for (int i = 0; i < MOCK_ALLOW_IP_CAP; i++)
        {
            if (mock_allow_ip6[i].used && memcmp(&mock_allow_ip6[i].key, key, sizeof(u128)) == 0)
            {
                if (flags == BPF_NOEXIST) return -1;
                mock_allow_ip6[i].val = *(const shield_value_t *)value;
                return 0;
            }
            if (!mock_allow_ip6[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx < 0) free_idx = 0;
        memcpy(&mock_allow_ip6[free_idx].key, key, sizeof(u128));
        mock_allow_ip6[free_idx].val = *(const shield_value_t *)value;
        mock_allow_ip6[free_idx].used = 1;
        return 0;
    }
    if (map == &map_ban_guard6) return 0;
    if (map == &map_block6)
    {
        assert(flags == BPF_ANY);
        if (blocked) { expires = *(const u64 *)value; return 0; }
        mock_block_updates++;
        return mock_block_failure ? -1 : 0;
    }
#endif
    if (map == &map_ban_guard)
    {
        assert(flags == BPF_NOEXIST);
#ifdef ENABLE_UDP_UNCONN_CONFIRM
        if (reset_on_guard)
        {
            mock_unconn_entry = (udp_unconn_stats_t){0};
            reset_on_guard = 0;
        }
#endif
        guard_attempts++;
        if (guard_busy && guard_attempts <= guard_busy) return -EEXIST;
        assert(!guard_held);
        guard_held = 1;
        return 0;
    }
    if (map == &map_block)
    {
        assert(flags == BPF_ANY);
        if (blocked) { expires = *(const u64 *)value; return 0; }
        mock_block_updates++;
        return mock_block_failure ? -E2BIG : 0;
    }
    (void)map;
    (void)key;
    (void)value;
    (void)flags;
    return 0;
}

static long del_elem(const void *map, const void *key)
{
    if (map == &map_ban_guard)
    {
        assert(guard_held);
        if (check_retirement)
        {
            assert(!lookup(&map_allow_ip, key));
#ifdef ENABLE_ALLOW_CACHE
            assert(!udp_source(&map_udp_id, key, 0)->udp_id);
#endif
            check_retirement = 0;
        }
        guard_held = 0;
        return 0;
    }
#ifdef ENABLE_IPV6
    if (map == &map_ban_guard6) return 0;
#endif
    assert(map != &map_block);
#ifdef ENABLE_IPV6
    assert(map != &map_block6);
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
    if (map == &map_port_scan)
    {
        for (int i = 0; i < MOCK_PORT_SCAN_CAP; i++)
        {
            if (mock_port_scan[i].used && mock_port_scan[i].key == *(const u32 *)key)
            {
                mock_port_scan[i].used = 0;
                return 0;
            }
        }
        return -1;
    }
#ifdef ENABLE_IPV6
    if (map == &map_port_scan6)
    {
        for (int i = 0; i < MOCK_PORT_SCAN_CAP; i++)
        {
            if (mock_port_scan6[i].used && memcmp(&mock_port_scan6[i].key, key, sizeof(u128)) == 0)
            {
                mock_port_scan6[i].used = 0;
                return 0;
            }
        }
        return -1;
    }
#endif
#endif
#ifdef ENABLE_ABUSE_STRIKES
    if (map == &map_abuse)
    {
        for (int i = 0; i < MOCK_ABUSE_CAP; i++)
        {
            if (mock_abuse[i].used && mock_abuse[i].key == *(const u32 *)key)
            {
                mock_abuse[i].used = 0;
                return 0;
            }
        }
        return -1;
    }
#ifdef ENABLE_IPV6
    if (map == &map_abuse6)
    {
        for (int i = 0; i < MOCK_ABUSE_CAP; i++)
        {
            if (mock_abuse6[i].used && memcmp(&mock_abuse6[i].key, key, sizeof(u128)) == 0)
            {
                mock_abuse6[i].used = 0;
                return 0;
            }
        }
        return -1;
    }
#endif
#endif
    if (map == &map_allow)
    {
        for (int i = 0; i < MOCK_ALLOW_IP_CAP; i++)
        {
            if (mock_allow[i].used && memcmp(&mock_allow[i].key, key, sizeof(allow_key4_t)) == 0)
            {
                mock_allow[i].used = 0;
                return 0;
            }
        }
        return -1;
    }
    if (map == &map_allow_ip)
    {
        for (int i = 0; i < MOCK_ALLOW_IP_CAP; i++)
        {
            if (mock_allow_ip[i].used && mock_allow_ip[i].key == *(const u32 *)key)
            {
                mock_allow_ip[i].used = 0;
                return 0;
            }
        }
        return -1;
    }
#ifdef ENABLE_IPV6
    if (map == &map_allow6)
    {
        for (int i = 0; i < MOCK_ALLOW_IP_CAP; i++)
        {
            if (mock_allow6[i].used && memcmp(&mock_allow6[i].key, key, sizeof(allow_key6_t)) == 0)
            {
                mock_allow6[i].used = 0;
                return 0;
            }
        }
        return -1;
    }
    if (map == &map_allow_ip6)
    {
        for (int i = 0; i < MOCK_ALLOW_IP_CAP; i++)
        {
            if (mock_allow_ip6[i].used && memcmp(&mock_allow_ip6[i].key, key, sizeof(u128)) == 0)
            {
                mock_allow_ip6[i].used = 0;
                return 0;
            }
        }
        return -1;
    }
#endif
    (void)map;
    (void)key;
    return 0;
}

// Check the exact bytes consumed by the kernel, including IPv4 options.
static void check_lookup_tuple(void *ctx, const struct bpf_sock_tuple *tuple, u32 size, int tcp)
{
    const struct test_xdp_md *md = ctx;
    const struct ethhdr *eth = (void *)md->data;
    const u8 *ports;
    if (eth->h_proto == htons(ETH_P_IP))
    {
        const struct iphdr *ip = (const void *)(eth + 1);
        assert(size == sizeof(tuple->ipv4));
        assert(ip->protocol == (tcp ? IPPROTO_TCP : IPPROTO_UDP));
        assert(tuple->ipv4.saddr == ip->saddr && tuple->ipv4.daddr == ip->daddr);
        ports = (const u8 *)ip + ip->ihl * 4;
        assert(!memcmp(&tuple->ipv4.sport, ports, 4));
    }
    else
    {
        const struct ipv6hdr *ip = (const void *)(eth + 1);
        assert(eth->h_proto == htons(ETH_P_IPV6) && size == sizeof(tuple->ipv6));
        assert(ip->nexthdr == (tcp ? IPPROTO_TCP : IPPROTO_UDP));
        assert(!memcmp(tuple->ipv6.saddr, &ip->saddr, sizeof(ip->saddr)));
        assert(!memcmp(tuple->ipv6.daddr, &ip->daddr, sizeof(ip->daddr)));
        ports = (const u8 *)(ip + 1);
        assert(!memcmp(&tuple->ipv6.sport, ports, 4));
    }
    memcpy(&mock_last_tuple, tuple, size);
}

static void test_tuple_keys(void)
{
    u16 sport = htons(0x1234), dport = htons(0xabcd);
    u64 packed = pack_ports_proto(sport, dport, IPPROTO_UDP);
    assert((u32)packed == pack_ports(sport, dport));
    assert((packed >> 32) == IPPROTO_UDP);

    // Cache operations travel in the upper bits and must never enter map keys.
    packed |= 0xffffffULL << 40;
    allow_key4_t key4, expected4 = {.src_ip = htonl(0xc0000201), .dst_ip = htonl(0xc6336402),
                                   .src_port = sport, .dst_port = dport, .protocol = IPPROTO_UDP};
    memset(&key4, 0xff, sizeof(key4));
    init_allow_key4(&key4, expected4.src_ip, expected4.dst_ip, packed);
    assert(!memcmp(&key4, &expected4, sizeof(key4)));
#ifdef ENABLE_IPV6
    allow_key6_t key6, expected6 = {.src_ip6 = ((u128)1 << 96) | 2, .dst_ip6 = ((u128)3 << 96) | 4,
                                   .src_port = sport, .dst_port = dport, .protocol = IPPROTO_UDP};
    memset(&key6, 0xff, sizeof(key6));
    init_allow_key6(&key6, &expected6.src_ip6, &expected6.dst_ip6, packed);
    assert(!memcmp(&key6, &expected6, sizeof(key6)));
#endif
}

static int run(void *data, size_t len)
{
    struct test_xdp_md ctx = {.data = (unsigned long)data, .data_end = (unsigned long)data + len};
    stats_t before = counters;
    int verdict = xdp_prog_main(&ctx);
    // A continued stage must not count a second verdict. Scan drops and
    // optional map-hit statistics also pass through this check.
    assert(verdict == XDP_PASS || verdict == XDP_DROP);
    int counted = 0;
    for (int i = 0; i < XDP_REASON_MAX; i++)
    {
        if (before.cnt[i] == counters.cnt[i]) continue;
        assert(counters.cnt[i] == before.cnt[i] + 1);
        stat_cat_t cat = xdp_reason_get_meta(i)->cat;
        assert(verdict == XDP_PASS ? (cat == STAT_CAT_ALLOW || cat == STAT_CAT_PASS) : cat == STAT_CAT_DROP);
        counted++;
    }
#if defined(DO_STATS_ON_BLOCK_MAP) && (!defined(ENABLE_IP_RANGE_DROP) || defined(DO_STATS_ON_IP_RANGE_DROP_MAP))
    assert(counted == 1);
#else
    assert(counted == 1 || (verdict == XDP_DROP && !counted));
#endif
#ifdef TEST_PACKET_TRACE
    // Stable, pointer-free trace for differential tests across XDP builds.
    printf("%zu %d %d %d %d %d %d %d %d", len, verdict, mock_lookup_calls,
           mock_sock_releases, mock_filter_lookups, mock_tuple_lookups,
           mock_shield_lookups, mock_block_updates, mock_log_submits);
    for (int i = 0; i < XDP_REASON_MAX; i++) printf(" %llu", counters.cnt[i]);
    printf(" %llu %llu %llu %llu %llu\n", counters.ban_busy, counters.ban_full,
           counters.ban_error, counters.ban_applied, counters.ban_cancelled);
#endif
    return verdict;
}

#ifdef ENABLE_OUTBOUND_BYPASS
#ifdef ENABLE_TCP_JUNK_FILTER
static void test_accecn(void *packet, size_t len, struct tcphdr *tcp)
{
    const struct tcphdr saved = *tcp;
    int blocks = mock_block_updates;
    u64 allowed = counters.cnt[XDP_REASON_ALLOW_OUTBOUND];
    u64 rejected = counters.cnt[XDP_REASON_DROP_TCP_BAD_CWR];
    const u32 closing[] = {BPF_TCP_FIN_WAIT1, BPF_TCP_FIN_WAIT2, BPF_TCP_CLOSE_WAIT,
                           BPF_TCP_CLOSING, BPF_TCP_LAST_ACK, BPF_TCP_TIME_WAIT};
    tcp->syn = tcp->ack = 1;
    for (int ace = 2; ace <= 7; ace++)
    {
        ((u8 *)tcp)[12] = (tcp->doff << 4) | (ace >> 2);
        tcp->cwr = (ace >> 1) & 1;
        tcp->ece = ace & 1;
        int valid = ace != 5 && ace != 7;
        int lookups = mock_lookup_calls, releases = mock_sock_releases;
        mock_sock.state = BPF_TCP_SYN_SENT;
        assert(run(packet, len) == (valid ? XDP_PASS : XDP_DROP));
        assert(mock_lookup_calls == lookups + valid && mock_sock_releases == releases + valid);
        mock_reset_allow_ip();
        int logs = mock_log_submits, shields = mock_shield_lookups;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(run(packet, len) == (valid ? XDP_PASS : XDP_DROP));
        assert(mock_shield_lookups == shields);
        assert(mock_lookup_calls == lookups + 2 * valid && mock_sock_releases == releases + 2 * valid);
        for (size_t i = 0; i < sizeof(closing) / sizeof(*closing); i++)
        {
            mock_sock.state = closing[i];
            assert(run(packet, len) == XDP_DROP);
        }
        assert(mock_log_submits == logs && !mock_allow_ip[0].used && !mock_allow[0].used);
#ifdef ENABLE_IPV6
        assert(!mock_allow_ip6[0].used && !mock_allow6[0].used);
#endif
        mock_has_sock = 0;
        assert(run(packet, len) == XDP_DROP);
        mock_has_sock = 1;
    }
    assert(counters.cnt[XDP_REASON_ALLOW_OUTBOUND] == allowed + 8);
    assert(counters.cnt[XDP_REASON_DROP_TCP_BAD_CWR] == rejected + 10 + 6 * (sizeof(closing) / sizeof(*closing)));
    // Both ordinary and classic ECN fallback replies still use the existing path.
    *tcp = saved;
    tcp->syn = tcp->ack = 1;
    mock_sock.state = BPF_TCP_SYN_SENT;
    assert(run(packet, len) == XDP_PASS);
    tcp->ece = 1;
    assert(run(packet, len) == XDP_PASS);
    assert(counters.cnt[XDP_REASON_ALLOW_OUTBOUND] == allowed + 10);
    assert(mock_block_updates == blocks);
    *tcp = saved;
}
#endif

static void test_outbound_bypass(void)
{
    // Outbound bypass regression tests (TCP via bpf_skc_lookup_tcp including TIME_WAIT,
    // connected UDP via bpf_sk_lookup_udp, port-range fast path, IPv6, rate-limit bypass, and allow-IP shield).
    _Alignas(8) unsigned char ob_storage[130] = {0};
    unsigned char *ob_pkt = ob_storage + 2;
    struct ethhdr *ob_eth = (void *)ob_pkt;
    struct iphdr *ob_ip = (void *)(ob_eth + 1);
    struct tcphdr *ob_tcp = (void *)(ob_ip + 1);
    size_t tcp4_len = sizeof(*ob_eth) + sizeof(*ob_ip) + sizeof(*ob_tcp);

    // Configure a catch-all drop filter so only outbound bypass can return XDP_PASS.
    blocked = 0;
    mock_time_ns = NANO_TO_SEC;
    mock_reset_allow_ip();
#if defined(ENABLE_FILTERS) && defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    mock_reset_ob_log();
#endif
    filter = (filter_t){.set = 1, .action = 0};

    ob_eth->h_proto = htons(ETH_P_IP);
    ob_ip->version = 4;
    ob_ip->ihl = 5;
    ob_ip->ttl = 64;
    ob_ip->tot_len = htons((u16)(sizeof(*ob_ip) + sizeof(*ob_tcp)));
    ob_ip->protocol = IPPROTO_TCP;
    ob_ip->saddr = htonl(0x01010101); // 1.1.1.1 (remote)
    ob_ip->daddr = htonl(0xcb007101); // 203.0.113.1 (local)
    ob_tcp->source = htons(443);
    ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
    ob_tcp->doff = 5;
    ob_tcp->ack = 1;

#ifdef ENABLE_IP_RANGE_DROP
    // A live prefix deny takes precedence over even an established outbound socket.
    {
        u32 mask = htonl(0xffffff00u);
        u64 range = ((u64)mask << 32) | (ob_ip->saddr & mask);
        mock_range = &range;
        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        int before = mock_lookup_calls, shields = mock_shield_lookups;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP && mock_lookup_calls == before);
        assert(mock_shield_lookups == shields);
        mock_range = NULL;
    }
#endif
    // Allowed TCP outbound states (including TIME_WAIT) must pass and release sk.
    const u32 tcp_allow_states[] = {
        BPF_TCP_ESTABLISHED,
        BPF_TCP_SYN_SENT,
        BPF_TCP_FIN_WAIT1,
        BPF_TCP_FIN_WAIT2,
        BPF_TCP_CLOSE_WAIT,
        BPF_TCP_CLOSING,
        BPF_TCP_LAST_ACK,
        BPF_TCP_TIME_WAIT,
    };
    mock_has_sock = 1;
    for (size_t i = 0; i < sizeof(tcp_allow_states) / sizeof(tcp_allow_states[0]); i++)
    {
        int prev_lookups = mock_lookup_calls;
        int prev_releases = mock_sock_releases;
        int prev_logs = mock_log_submits;
        u64 prev_ob_cnt = counters.cnt[XDP_REASON_ALLOW_OUTBOUND];
        mock_sock.state = tcp_allow_states[i];
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_OUTBOUND] == prev_ob_cnt + 1);
        assert(mock_lookup_calls == prev_lookups + 1);
        assert(mock_sock_releases == prev_releases + 1);
        assert(mock_last_lookup_is_tcp == 1);
        assert(mock_last_tuple_size == sizeof(mock_last_tuple.ipv4));
        assert(mock_last_tuple.ipv4.saddr == ob_ip->saddr);
        assert(mock_last_tuple.ipv4.daddr == ob_ip->daddr);
        assert(mock_last_tuple.ipv4.sport == ob_tcp->source);
        assert(mock_last_tuple.ipv4.dport == ob_tcp->dest);
        assert(mock_last_netns == (u64)BPF_F_CURRENT_NETNS);
        assert(mock_last_flags == 0);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        // Pure ACK (non-SYN+ACK) packets never trigger outbound bypass logging, even in SYN_SENT.
        assert(mock_log_submits == prev_logs);
#else
        (void)prev_logs;
#endif
    }

    // TCP SYN_SENT with SYN+ACK logs once per 1s cache window and is throttled on duplicates.
    ob_tcp->syn = 1;
    ob_tcp->ack = 1;
    mock_sock.state = BPF_TCP_SYN_SENT;
    {
        int prev_releases = mock_sock_releases;
        int prev_logs = mock_log_submits;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(mock_sock_releases == prev_releases + 1);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.filter_id == OUTBOUND_BYPASS_LOG_ID);
        assert(mock_log_event.src_ip == ob_ip->saddr);
        assert(mock_log_event.dst_ip == ob_ip->daddr);
        assert(mock_log_event.src_port == ob_tcp->source);
        assert(mock_log_event.dst_port == ob_tcp->dest);
        assert(mock_log_event.protocol == IPPROTO_TCP);

        // Cache throttles duplicate SYN+ACK within 1s, then allows again after 1s.
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(mock_log_submits == prev_logs);
        mock_time_ns += 2 * NANO_TO_SEC;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(mock_log_submits == prev_logs + 1);
#else
        (void)prev_logs;
#endif
    }
#ifdef ENABLE_TCP_JUNK_FILTER
    test_accecn(ob_pkt, tcp4_len, ob_tcp);
    // Even an explicit allow cannot turn a stray handshake into a trusted reply.
    mock_reset_allow_ip();
    filter = (filter_t){.set = 1, .action = 1, .allow_time = 60,
                        .ip = {.do_src_ip = 1, .src_ip = ob_ip->saddr, .src_cidr = 32}};
    mock_has_sock = 0;
    ob_tcp->cwr = 1;
    assert(run(ob_pkt, tcp4_len) == XDP_DROP);
    assert(!mock_allow_ip[0].used && !mock_allow[0].used);
    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_SYN_SENT;
    assert(run(ob_pkt, tcp4_len) == XDP_PASS);
    assert(!mock_allow[0].used);
#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
    assert(mock_allow_ip[0].used && mock_allow_ip[0].val.outbound_expires > mock_time_ns);
    assert(!mock_allow_ip[0].val.inbound.admission_id);
#endif
    ob_tcp->cwr = 0;
    filter = (filter_t){.set = 1, .action = 0};
#endif
    ob_tcp->syn = 0;

    // Disallowed TCP states must fall through to drop filter and still release sk.
    const u32 tcp_deny_states[] = {
        BPF_TCP_LISTEN,
        BPF_TCP_SYN_RECV,
        BPF_TCP_NEW_SYN_RECV,
        BPF_TCP_CLOSE,
    };
    for (size_t i = 0; i < sizeof(tcp_deny_states) / sizeof(tcp_deny_states[0]); i++)
    {
        int prev_releases = mock_sock_releases;
        mock_sock.state = tcp_deny_states[i];
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_sock_releases == prev_releases + 1);
    }

    // Upper boundary port is accepted; out-of-range ports skip lookup completely.
    mock_sock.state = BPF_TCP_ESTABLISHED;
    ob_tcp->dest = htons(OUTBOUND_PORT_MAX);
    assert(run(ob_pkt, tcp4_len) == XDP_PASS);

    int prev_lookups = mock_lookup_calls;
    u16 below_min = OUTBOUND_PORT_MIN - 1;
#ifdef ENABLE_TCP_JUNK_FILTER
    while (below_min > 1 && is_tcp_junk_port(below_min))
    {
        below_min--;
    }
#endif
    ob_tcp->dest = htons(below_min);
    assert(run(ob_pkt, tcp4_len) == XDP_DROP);
    assert(mock_lookup_calls == prev_lookups);

#if OUTBOUND_PORT_MAX < 65535
    u16 above_max = OUTBOUND_PORT_MAX + 1;
#ifdef ENABLE_TCP_JUNK_FILTER
    while (above_max < 65535 && is_tcp_junk_port(above_max))
    {
        above_max++;
    }
#endif
    ob_tcp->dest = htons(above_max);
    assert(run(ob_pkt, tcp4_len) == XDP_DROP);
    assert(mock_lookup_calls == prev_lookups);
#endif

    // No matching socket -> drop without calling bpf_sk_release.
    ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
    mock_has_sock = 0;
    int prev_releases = mock_sock_releases;
    assert(run(ob_pkt, tcp4_len) == XDP_DROP);
    assert(mock_sock_releases == prev_releases);

#if defined(ENABLE_RL_FLOW) || defined(ENABLE_RL_IP)
    // Outbound bypass runs BEFORE rate-limit maps: high-rate local outbound traffic is never
    // throttled and never increments or pollutes inbound ip/flow PPS/BPS counters.
    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_ESTABLISHED;
#ifdef ENABLE_RL_FLOW
    mock_use_flow_stats = 1;
    mock_flow_stats.pps = 1000000;
    mock_flow_stats.bps = 1000000000ULL;
    mock_flow_stats.next_update = mock_now() + NANO_TO_SEC;
#endif
#ifdef ENABLE_RL_IP
    mock_use_ip_stats = 1;
    mock_ip_stats.pps = 1000000;
    mock_ip_stats.bps = 1000000000ULL;
    mock_ip_stats.next_update = mock_now() + NANO_TO_SEC;
#endif
    assert(run(ob_pkt, tcp4_len) == XDP_PASS);
#ifdef ENABLE_RL_FLOW
    assert(mock_flow_stats.pps == 1000000);
    assert(mock_flow_stats.bps == 1000000000ULL);
    mock_use_flow_stats = 0;
#endif
#ifdef ENABLE_RL_IP
    assert(mock_ip_stats.pps == 1000000);
    assert(mock_ip_stats.bps == 1000000000ULL);
    mock_use_ip_stats = 0;
#endif

    // Non-outbound inbound traffic still enters rate-limit maps normally.
    mock_has_sock = 0;
#ifdef ENABLE_RL_FLOW
    mock_use_flow_stats = 1;
    mock_flow_stats.pps = 10;
    mock_flow_stats.bps = 1000;
    mock_flow_stats.next_update = mock_now() + NANO_TO_SEC;
    assert(run(ob_pkt, tcp4_len) == XDP_DROP);
    assert(mock_flow_stats.pps == 11);
    assert(mock_last_flow_key.ip == ob_ip->saddr);
    assert(mock_last_flow_key.src_port == ob_tcp->source);
    assert(mock_last_flow_key.dst_port == ob_tcp->dest);
    assert(mock_last_flow_key.protocol == IPPROTO_TCP);
    mock_use_flow_stats = 0;
#endif
#endif

    // Connected UDP passes (BPF_TCP_ESTABLISHED); unconnected UDP drops (BPF_TCP_CLOSE).
    struct udphdr *ob_udp = (void *)(ob_ip + 1);
    size_t udp4_len = sizeof(*ob_eth) + sizeof(*ob_ip) + sizeof(*ob_udp);
    memset(ob_udp, 0, sizeof(*ob_udp));
    ob_ip->tot_len = htons((u16)(sizeof(*ob_ip) + sizeof(*ob_udp)));
    ob_ip->protocol = IPPROTO_UDP;
    ob_udp->source = htons(53);
    ob_udp->dest = htons(OUTBOUND_PORT_MIN);
    ob_udp->len = htons(sizeof(*ob_udp));

    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_ESTABLISHED;
    prev_releases = mock_sock_releases;
    int prev_logs = mock_log_submits;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_last_lookup_is_tcp == 0);
    assert(mock_sock_releases == prev_releases + 1);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    // First packet of a connected UDP flow logs once.
    assert(mock_log_submits == prev_logs + 1);
    assert(mock_log_event.filter_id == OUTBOUND_BYPASS_LOG_ID);
    assert(mock_log_event.protocol == IPPROTO_UDP);

    // Subsequent packets stay silent across 1s flow_pps resets while within idle window.
    prev_logs = mock_log_submits;
    mock_time_ns += 2 * NANO_TO_SEC;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_log_submits == prev_logs);

    // Activity past half the idle TTL slides the expiry forward without re-logging.
    u64 udp_idle_ns = (u64)OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME * NANO_TO_SEC;
    mock_time_ns += (udp_idle_ns / 2) + NANO_TO_SEC;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_log_submits == prev_logs);

    // Past the original deadline (but still within the slid deadline) remains silent.
    mock_time_ns += (udp_idle_ns / 2) + NANO_TO_SEC;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_log_submits == prev_logs);

    // Once idle for >= OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME, a new packet logs once again.
    mock_time_ns += udp_idle_ns + NANO_TO_SEC;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_log_submits == prev_logs + 1);

#if OUTBOUND_PORT_MAX > OUTBOUND_PORT_MIN
    // A second connected UDP flow on another local port logs independently.
    prev_logs = mock_log_submits;
    ob_udp->dest = htons(OUTBOUND_PORT_MIN + 1);
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_log_submits == prev_logs + 1);
    ob_udp->dest = htons(OUTBOUND_PORT_MIN);
#endif
#else
    (void)prev_logs;
#endif

    mock_sock.state = BPF_TCP_CLOSE;
    prev_releases = mock_sock_releases;
#ifdef ENABLE_OUTBOUND_UDP_UNCONN
    // Port range is checked before lookup even with a matching unconnected socket.
    ob_udp->dest = htons(OUTBOUND_PORT_MIN - 1);
    assert(is_local_outbound_flow(NULL, ob_ip, NULL, NULL, NULL, NULL, ob_udp, ob_udp->source, ob_udp->dest) == OUTBOUND_MATCH_NONE);
    assert(mock_sock_releases == prev_releases);
    ob_udp->dest = htons(OUTBOUND_PORT_MIN);
    // Unconnected ephemeral UDP (BPF_TCP_CLOSE): passes within dedicated OUTBOUND_UDP_UNCONN_*
    // limits, is rate-accounted, does NOT grant map_allow_ip shield, and flags log as unconn.
    mock_reset_allow_ip();
    mock_reset_ob_log();
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
    mock_reset_udp_port_stats();
#endif
    prev_logs = mock_log_submits;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(mock_sock_releases == prev_releases + 1);
    assert(lookup(&map_allow_ip, &ob_ip->saddr) == NULL);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    assert(mock_log_submits == prev_logs + 1);
    assert((mock_log_event.flags & FILTER_LOG_FLAG_OUTBOUND_UNCONN) != 0);
    assert(mock_log_event.src_ip == ob_ip->saddr);
    assert(mock_log_event.src_port == ob_udp->source);
    // Unconnected UDP logs deduplicate by local endpoint (0, dst_ip, 0, dst_port, UDP):
    // varying src_port or src_ip to the same local port must NOT emit extra logs,
    // while a different local port still logs once.
    {
        u16 saved_sport = ob_udp->source;
        u32 saved_saddr_log = ob_ip->saddr;
        ob_udp->source = htons(5354);
        assert(run(ob_pkt, udp4_len) == XDP_PASS);
        assert(mock_log_submits == prev_logs + 1);
        ob_ip->saddr = htonl(0xc6336477);
        ob_udp->source = htons(5356);
        assert(run(ob_pkt, udp4_len) == XDP_PASS);
        assert(mock_log_submits == prev_logs + 1);
        ob_udp->dest = htons(OUTBOUND_PORT_MIN + 1);
        assert(run(ob_pkt, udp4_len) == XDP_PASS);
        assert(mock_log_submits == prev_logs + 2);
        assert(mock_log_event.src_ip == ob_ip->saddr);
        assert(mock_log_event.src_port == ob_udp->source);
        ob_udp->dest = htons(OUTBOUND_PORT_MIN);
        ob_udp->source = saved_sport;
        ob_ip->saddr = saved_saddr_log;
    }
#endif
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
    // High inbound map_ip_stats (e.g. 450 Mbps / 50k PPS on inbound 443) must NOT cross-talk
    // with unconnected outbound UDP, because unconnected UDP tracks per-IP stats separately.
#ifdef ENABLE_RL_IP
    mock_use_ip_stats = 1;
    mock_ip_stats.pps = 50000;
    mock_ip_stats.bps = 56000000;
    mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    mock_use_ip_stats = 0;
#endif
#if OUTBOUND_UDP_UNCONN_MAX_IP_BPS > 0
    // Tier 1 (soft limit): over dedicated OUTBOUND_UDP_UNCONN_MAX_IP_BPS but below Tier 2
    // BLOCK_IP_BPS -> drop-only (fail-closed even without a Stage 7 DROP rule), does NOT ban,
    // does NOT revoke map_allow_ip, and does NOT charge the shared per-port bucket.
    filter_t saved_unconn_f = filter;
    filter = (filter_t){0}; // no Stage 7 DROP rule at all -> must still fail-closed!
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
    u32 unconn_port_bkt = OUTBOUND_PORT_MIN & (OUTBOUND_UDP_UNCONN_PORT_BUCKETS - 1);
    u64 pre_port_pps = OUTBOUND_UDP_UNCONN_PORT_MAX_PPS > 0 ? OUTBOUND_UDP_UNCONN_PORT_MAX_PPS : 1;
    u64 pre_port_bps = OUTBOUND_UDP_UNCONN_PORT_MAX_BPS;
    mock_outbound_udp_port_stats[unconn_port_bkt].pps = pre_port_pps;
    mock_outbound_udp_port_stats[unconn_port_bkt].bps = pre_port_bps;
    mock_outbound_udp_port_stats[unconn_port_bkt].next_update = mock_time_ns + NANO_TO_SEC;
#endif
    mock_use_udp_unconn_ip_stats = 1;
    mock_udp_unconn_ip_stats.pps = 1;
    mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_MAX_IP_BPS;
    mock_udp_unconn_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
    int prev_blocks_u4 = mock_block_updates;
    prev_logs = mock_log_submits;
    u64 prev_u4_soft = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_SOFT];
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    mock_use_udp_unconn_ip_stats = 0;
    filter = saved_unconn_f;
    assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_SOFT] == prev_u4_soft + 1);
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
    // Tier-1 dropped packet must not charge or saturate the shared port bucket.
    assert(mock_outbound_udp_port_stats[unconn_port_bkt].pps == pre_port_pps);
    assert(mock_outbound_udp_port_stats[unconn_port_bkt].bps == pre_port_bps);
    mock_reset_udp_port_stats();
#endif
#if defined(ENABLE_OUTBOUND_UDP_UNCONN_BLOCK) && (OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS == 0 || OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS > OUTBOUND_UDP_UNCONN_MAX_IP_BPS + 64)
    assert(mock_block_updates == prev_blocks_u4);
#ifdef ENABLE_FILTER_LOGGING
    assert(mock_log_submits == prev_logs);
#endif
#endif

#if defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD) && defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_OUTBOUND_UDP_UNCONN_BLOCK) && (OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS > 0)
    // Explicit src_ip ALLOW whitelist MUST exempt trusted peers even above Tier-2 BLOCK_IP_BPS
    // (passes without banning or revoking map_allow_ip).
    u64 dual_exp = mock_time_ns + (u64)OUTBOUND_BYPASS_ALLOW_IP_TIME * NANO_TO_SEC;
    assert(update(&map_allow_ip, &ob_ip->saddr, &(shield_value_t){.inbound = {.expires = dual_exp, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
    filter_t saved_wl_f = filter;
    filter = (filter_t){0};
    filter.set = 1;
    filter.enabled = 1;
    filter.action = 1;
    filter.ip.do_src_ip = 1;
    filter.ip.src_ip = ob_ip->saddr;
    filter.ip.src_cidr = 32;
    mock_use_udp_unconn_ip_stats = 1;
    mock_udp_unconn_ip_stats.pps = 1;
    mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS;
    mock_udp_unconn_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
    prev_blocks_u4 = mock_block_updates;
    u64 prev_unconn_allow = counters.cnt[XDP_REASON_ALLOW_OUTBOUND_UNCONN];
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
    assert(counters.cnt[XDP_REASON_ALLOW_OUTBOUND_UNCONN] == prev_unconn_allow + 1);
    assert(mock_block_updates == prev_blocks_u4);
    assert(lookup(&map_allow_ip, &ob_ip->saddr) != NULL);
    filter = saved_wl_f;

    // Non-whitelisted shielded peer exceeding Tier-2 (> OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS)
    // revokes map_allow_ip and bans into map_block so a flooder is silenced at Stage 2.
    filter.block_time = 60;
#if OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS > OUTBOUND_UDP_UNCONN_MAX_IP_BPS
    // Exactly at the hard limit is still Tier 1. Even this dropped packet
    // counts toward the next packet's ban in the same window.
    mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS - udp4_len;
    assert(run(ob_pkt, udp4_len) == XDP_DROP && mock_block_updates == prev_blocks_u4);
    assert(mock_udp_unconn_ip_stats.bps == OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS);
    assert(lookup(&map_allow_ip, &ob_ip->saddr));
#endif
#ifdef ENABLE_UDP_UNCONN_CONFIRM
    assert(!(u32)mock_unconn_entry.hard_history); // whitelist and Tier 1 did not arm
    replace_unconn_during_scan = 1;
    assert(run(ob_pkt, udp4_len) == XDP_DROP && !replace_unconn_during_scan);
    assert(!(u32)mock_unconn_entry.hard_history && mock_block_updates == prev_blocks_u4);
    mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS;
    assert(run(ob_pkt, udp4_len) == XDP_DROP && mock_block_updates == prev_blocks_u4);
    assert((u32)mock_unconn_entry.hard_history == NANO_TO_SEC + 1);
    assert(run(ob_pkt, udp4_len) == XDP_DROP && mock_block_updates == prev_blocks_u4);
    assert(lookup(&map_allow_ip, &ob_ip->saddr));
    mock_time_ns = mock_udp_unconn_ip_stats.next_update + 1;
    assert(run(ob_pkt, udp4_len) == XDP_PASS); // actual window rollover
    mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS;
#endif
    u64 failed_before = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD_FAILED];
    u64 applied_before = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD];
    mock_block_failure = 1;
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD_FAILED] == failed_before + 1);
    assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD] == applied_before);
    assert(!lookup(&map_allow_ip, &ob_ip->saddr));
    mock_block_failure = 0;
    assert(!update(&map_allow_ip, &ob_ip->saddr, &(shield_value_t){.outbound_expires = dual_exp}, BPF_ANY));
    mock_udp_unconn_ip_stats.pps = 1;
    mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS;
    mock_udp_unconn_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
    prev_blocks_u4 = mock_block_updates;
    prev_logs = mock_log_submits;
    u64 prev_u4_hard = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD];
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    mock_use_udp_unconn_ip_stats = 0;
    filter.block_time = 0;
    assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD] == prev_u4_hard + 1);
    assert(mock_block_updates == prev_blocks_u4 + 1);
#ifdef ENABLE_UDP_UNCONN_CONFIRM
    assert(mock_unconn_entry.hard_history & UDP_CLAIMED);
    mock_unconn_entry = (udp_unconn_stats_t){0};
#endif
#ifdef ENABLE_FILTER_LOGGING
    assert(mock_log_submits == prev_logs + 1);
    assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_UDP_UNCONN_HARD);
#endif
    assert(lookup(&map_allow_ip, &ob_ip->saddr) == NULL);
    mock_reset_allow_ip();
#endif
#endif
#endif
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
    // Spoofed/multi-source flood targeting a single open local UDP port:
    // 1) Boundary commit (pps == PORT_MAX_PPS): Step 3 drops without emitting an OUTBOUND pass log
    //    or polluting map_block;
    // 2) Already-saturated bucket (pps > PORT_MAX_PPS): Step 1 short-circuits O(1) before LRU
    //    per-IP accounting (leaving mock_udp_unconn_ip_stats untouched) and without colliding with
    //    OUTBOUND_PORT_MIN + 1024 (2048 buckets cover all 2000 ports).
    mock_reset_udp_port_stats();
    u32 port_bucket = OUTBOUND_PORT_MIN & (OUTBOUND_UDP_UNCONN_PORT_BUCKETS - 1);
    mock_outbound_udp_port_stats[port_bucket].pps = OUTBOUND_UDP_UNCONN_PORT_MAX_PPS > 0 ? OUTBOUND_UDP_UNCONN_PORT_MAX_PPS : 1;
    mock_outbound_udp_port_stats[port_bucket].bps = OUTBOUND_UDP_UNCONN_PORT_MAX_BPS;
    mock_outbound_udp_port_stats[port_bucket].next_update = mock_time_ns + NANO_TO_SEC;
    u32 saved_saddr = ob_ip->saddr;
    filter_t saved_port_f = filter;
    filter = (filter_t){0};
    ob_ip->saddr = htonl(0xc63364aa); // fresh spoofed src IP (ip_pps = 1)
    u64 prev_port_rl = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_PORT];
    int prev_port_blocks = mock_block_updates;
#ifdef ENABLE_FILTER_LOGGING
    int prev_port_logs = mock_log_submits;
#endif
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_PORT] == prev_port_rl + 1);
    assert(mock_block_updates == prev_port_blocks);
#ifdef ENABLE_FILTER_LOGGING
    assert(mock_log_submits == prev_port_logs);
#endif
    // Bucket is now saturated (> PORT_MAX_PPS/BPS): next packet must short-circuit in Step 1
    // before touching per-IP LRU stats.
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
    mock_use_udp_unconn_ip_stats = 1;
    mock_udp_unconn_ip_stats.pps = 7;
    mock_udp_unconn_ip_stats.bps = 700;
    mock_udp_unconn_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
#endif
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_PORT] == prev_port_rl + 2);
    assert(mock_block_updates == prev_port_blocks);
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_IP_RL
    assert(mock_udp_unconn_ip_stats.pps == 7);
    assert(mock_udp_unconn_ip_stats.bps == 700);
    mock_use_udp_unconn_ip_stats = 0;
#endif
    ob_udp->dest = htons(OUTBOUND_PORT_MIN + 1);
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
#if (OUTBOUND_PORT_MIN + 1024) <= OUTBOUND_PORT_MAX
    ob_udp->dest = htons(OUTBOUND_PORT_MIN + 1024);
    assert(run(ob_pkt, udp4_len) == XDP_PASS);
#endif
    ob_udp->dest = htons(OUTBOUND_PORT_MIN);
    ob_ip->saddr = saved_saddr;
    filter = saved_port_f;
    mock_reset_udp_port_stats();
#endif
    // Non-ESTABLISHED/non-CLOSE socket states still fall through to drop.
    mock_sock.state = BPF_TCP_LISTEN;
    prev_releases = mock_sock_releases;
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    assert(mock_sock_releases == prev_releases + 1);
#else
    assert(run(ob_pkt, udp4_len) == XDP_DROP);
    assert(mock_sock_releases == prev_releases + 1);
#endif

#ifdef ENABLE_IPV6
    // IPv6 TCP TIME_WAIT & connected UDP outbound replies.
    memset(ob_pkt, 0, sizeof(ob_storage) - 2);
    struct ipv6hdr *ob_ip6 = (void *)(ob_eth + 1);
    struct tcphdr *ob_tcp6 = (void *)(ob_ip6 + 1);
    size_t tcp6_len = sizeof(*ob_eth) + sizeof(*ob_ip6) + sizeof(*ob_tcp6);
    ob_eth->h_proto = htons(ETH_P_IPV6);
    ob_ip6->version = 6;
    ob_ip6->payload_len = htons(sizeof(*ob_tcp6));
    ob_ip6->nexthdr = IPPROTO_TCP;
    ob_ip6->hop_limit = 64;
    ob_ip6->saddr.s6_addr[0] = 0x20;
    ob_ip6->saddr.s6_addr[15] = 1;
    ob_ip6->daddr.s6_addr[0] = 0x20;
    ob_ip6->daddr.s6_addr[15] = 2;
    ob_tcp6->source = htons(443);
    ob_tcp6->dest = htons(OUTBOUND_PORT_MIN);
    ob_tcp6->doff = 5;
    ob_tcp6->ack = 1;

    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_TIME_WAIT;
    prev_releases = mock_sock_releases;
#ifdef ENABLE_RL_FLOW
    mock_last_flow6_key = (flow6_t){0};
#endif
    assert(run(ob_pkt, tcp6_len) == XDP_PASS);
    assert(mock_last_lookup_is_tcp == 1);
    assert(mock_last_tuple_size == sizeof(mock_last_tuple.ipv6));
    assert(memcmp(mock_last_tuple.ipv6.saddr, &ob_ip6->saddr, 16) == 0);
    assert(memcmp(mock_last_tuple.ipv6.daddr, &ob_ip6->daddr, 16) == 0);
    assert(mock_last_tuple.ipv6.sport == ob_tcp6->source);
    assert(mock_last_tuple.ipv6.dport == ob_tcp6->dest);
    assert(mock_sock_releases == prev_releases + 1);
#ifdef ENABLE_RL_FLOW
    // IPv6 outbound bypass skips flow rate-limit maps.
    assert(mock_last_flow6_key.protocol == 0);
#endif

#ifdef ENABLE_TCP_JUNK_FILTER
    test_accecn(ob_pkt, tcp6_len, ob_tcp6);
#endif
    struct udphdr *ob_udp6 = (void *)(ob_ip6 + 1);
    size_t udp6_len = sizeof(*ob_eth) + sizeof(*ob_ip6) + sizeof(*ob_udp6);
    memset(ob_udp6, 0, sizeof(*ob_udp6));
    ob_ip6->payload_len = htons(sizeof(*ob_udp6));
    ob_ip6->nexthdr = IPPROTO_UDP;
    ob_udp6->source = htons(53);
    ob_udp6->dest = htons(OUTBOUND_PORT_MIN);
    ob_udp6->len = htons(sizeof(*ob_udp6));
    ob_udp6->check = htons(0x1234); // RFC 8200: IPv6 UDP checksum must be non-zero.

    mock_sock.state = BPF_TCP_ESTABLISHED;
    prev_releases = mock_sock_releases;
    prev_logs = mock_log_submits;
    assert(run(ob_pkt, udp6_len) == XDP_PASS);
    assert(mock_last_lookup_is_tcp == 0);
    assert(mock_last_tuple_size == sizeof(mock_last_tuple.ipv6));
    assert(mock_sock_releases == prev_releases + 1);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
    assert(mock_log_submits == prev_logs + 1);
    mock_time_ns += 2 * NANO_TO_SEC;
    assert(run(ob_pkt, udp6_len) == XDP_PASS);
    assert(mock_log_submits == prev_logs + 1);
#endif

    mock_sock.state = BPF_TCP_CLOSE;
    prev_releases = mock_sock_releases;
#ifdef ENABLE_OUTBOUND_UDP_UNCONN
    // IPv6 unconnected ephemeral UDP (BPF_TCP_CLOSE): passes within dedicated limits, updates
    // flow6 stats, does NOT grant map_allow_ip6 shield, and drops when over IP/port rate.
    {
        u8 saved_s6_last = ob_ip6->saddr.s6_addr[15];
        ob_ip6->saddr.s6_addr[15] = 0x99;
        mock_reset_ob_log();
#ifdef ENABLE_OUTBOUND_UDP_UNCONN_PORT_RL
        mock_reset_udp_port_stats();
#endif
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, udp6_len) == XDP_PASS);
        assert(mock_sock_releases == prev_releases + 1);
        u128 ob_s6_unconn = 0;
        memcpy(&ob_s6_unconn, &ob_ip6->saddr, sizeof(ob_s6_unconn));
        assert(lookup(&map_allow_ip6, &ob_s6_unconn) == NULL);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        assert(mock_log_submits == prev_logs + 1);
        assert((mock_log_event.flags & FILTER_LOG_FLAG_OUTBOUND_UNCONN) != 0);
        assert(memcmp(mock_log_event.src_ip6, &ob_ip6->saddr, 16) == 0);
        assert(mock_log_event.src_port == ob_udp6->source);
#endif
#ifdef ENABLE_RL_FLOW
        assert(memcmp(&mock_last_flow6_key.ip, &ob_ip6->saddr, 16) == 0);
        assert(mock_last_flow6_key.src_port == ob_udp6->source);
        assert(mock_last_flow6_key.dst_port == ob_udp6->dest);
        assert(mock_last_flow6_key.protocol == IPPROTO_UDP);
#endif
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        // IPv6 unconnected UDP logs also deduplicate by local endpoint (::, dst_ip6, 0, dst_port, UDP).
        {
            u16 saved_sport6 = ob_udp6->source;
            u8 saved_s6_cur = ob_ip6->saddr.s6_addr[15];
            ob_udp6->source = htons(5354);
            assert(run(ob_pkt, udp6_len) == XDP_PASS);
            assert(mock_log_submits == prev_logs + 1);
            ob_ip6->saddr.s6_addr[15] = 0xaa;
            ob_udp6->source = htons(5356);
            assert(run(ob_pkt, udp6_len) == XDP_PASS);
            assert(mock_log_submits == prev_logs + 1);
            ob_udp6->dest = htons(OUTBOUND_PORT_MIN + 1);
            assert(run(ob_pkt, udp6_len) == XDP_PASS);
            assert(mock_log_submits == prev_logs + 2);
            assert(memcmp(mock_log_event.src_ip6, &ob_ip6->saddr, 16) == 0);
            assert(mock_log_event.src_port == ob_udp6->source);
            ob_udp6->dest = htons(OUTBOUND_PORT_MIN);
            ob_udp6->source = saved_sport6;
            ob_ip6->saddr.s6_addr[15] = saved_s6_cur;
        }
#endif
#if defined(ENABLE_OUTBOUND_UDP_UNCONN_IP_RL) && (OUTBOUND_UDP_UNCONN_MAX_IP_BPS > 0)
        // IPv6 Tier 1 soft drop (no ban) and Tier 2 hard ban.
        filter.block_time = 60;
        mock_use_udp_unconn_ip_stats = 1;
        mock_udp_unconn_ip_stats.pps = 1;
        mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_MAX_IP_BPS;
        mock_udp_unconn_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        int prev_blocks_u6 = mock_block_updates;
        u64 prev_u6_soft = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_SOFT];
        assert(run(ob_pkt, udp6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_SOFT] == prev_u6_soft + 1);
#if defined(ENABLE_OUTBOUND_UDP_UNCONN_BLOCK) && (OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS == 0 || OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS > OUTBOUND_UDP_UNCONN_MAX_IP_BPS + 80)
        assert(mock_block_updates == prev_blocks_u6);
#endif
#if defined(ENABLE_OUTBOUND_UDP_UNCONN_BLOCK) && (OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS > 0)
        u64 prev_u6_hard = counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD];
        mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS;
#ifdef ENABLE_UDP_UNCONN_CONFIRM
        assert(run(ob_pkt, udp6_len) == XDP_DROP && mock_block_updates == prev_blocks_u6);
        mock_time_ns = mock_udp_unconn_ip_stats.next_update + 1;
        assert(run(ob_pkt, udp6_len) == XDP_PASS);
        mock_udp_unconn_ip_stats.bps = OUTBOUND_UDP_UNCONN_BLOCK_IP_BPS;
#endif
        assert(run(ob_pkt, udp6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_UDP_UNCONN_HARD] == prev_u6_hard + 1);
        assert(mock_block_updates == prev_blocks_u6 + 1);
#endif
        mock_use_udp_unconn_ip_stats = 0;
        filter.block_time = 0;
#endif
        ob_ip6->saddr.s6_addr[15] = saved_s6_last;
    }
#else
    assert(run(ob_pkt, udp6_len) == XDP_DROP);
    assert(mock_sock_releases == prev_releases + 1);
#ifdef ENABLE_RL_FLOW
    assert(memcmp(&mock_last_flow6_key.ip, &ob_ip6->saddr, 16) == 0);
    assert(mock_last_flow6_key.src_port == ob_udp6->source);
    assert(mock_last_flow6_key.dst_port == ob_udp6->dest);
    assert(mock_last_flow6_key.protocol == IPPROTO_UDP);
#endif
#endif

#if defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD) && defined(ENABLE_TCP_JUNK_FILTER)
    // Verify IPv6 outbound bypass also populates map_allow_ip6 and shields peer from junk_block_src.
    {
        shield_value_t *exp6 = lookup(&map_allow_ip6, &ob_ip6->saddr);
        assert(exp6 != NULL && exp6->outbound_expires > mock_time_ns);
        memset(ob_tcp6, 0, sizeof(*ob_tcp6));
        ob_ip6->payload_len = htons(sizeof(*ob_tcp6));
        ob_ip6->nexthdr = IPPROTO_TCP;
        ob_tcp6->source = htons(443);
        ob_tcp6->dest = htons(37215); // TCP junk port
        ob_tcp6->doff = 5;
        ob_tcp6->ack = 1;
        int prev_blocks = mock_block_updates;
        assert(run(ob_pkt, tcp6_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks);
    }
#endif
#endif

#if defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD) && defined(ENABLE_TCP_JUNK_FILTER)
    // Verify IPv4 outbound bypass populates map_allow_ip, stays read-only within half-TTL,
    // slides TTL past half-window, does not shorten a longer existing TTL, shields peer from
    // junk_block_src until expiry, and restores map_allow_ip after inbound over-rate eviction.
    {
        mock_reset_allow_ip();
        memset(ob_pkt, 0, sizeof(ob_storage) - 2);
        ob_eth->h_proto = htons(ETH_P_IP);
        ob_ip->version = 4;
        ob_ip->ihl = 5;
        ob_ip->ttl = 64;
        ob_ip->tot_len = htons((u16)(sizeof(*ob_ip) + sizeof(*ob_tcp)));
        ob_ip->protocol = IPPROTO_TCP;
        ob_ip->saddr = htonl(0x01010101);
        ob_ip->daddr = htonl(0xcb007101);
        ob_tcp->source = htons(443);
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
        ob_tcp->doff = 5;
        ob_tcp->ack = 1;

        u64 allow_ttl_ns = (u64)OUTBOUND_BYPASS_ALLOW_IP_TIME * NANO_TO_SEC;
        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        blocked = 1;
        expires = mock_time_ns;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        expires--;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        blocked = 0;

        shield_value_t *exp4 = lookup(&map_allow_ip, &ob_ip->saddr);
        u64 initial_exp = mock_time_ns + allow_ttl_ns;
        assert(exp4 != NULL && exp4->outbound_expires == initial_exp);

#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && defined(ENABLE_ALLOW_CACHE)
        // The same peer now opens an inbound connection. Its outbound shield
        // cannot authorize the pending tuple, and the pending ACK cannot extend it.
        filter_t saved_filter = filter;
        filter = (filter_t){.set = 1, .action = 1, .allow_time = 65535};
        ob_tcp->source = htons(54321);
        ob_tcp->dest = htons(443);
        mock_sock.state = BPF_TCP_NEW_SYN_RECV;
        int before_lookup = mock_lookup_calls;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS && mock_lookup_calls == before_lookup + 1);
        assert(!mock_allow[0].used && exp4->outbound_expires == initial_exp);
        filter = saved_filter;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        ob_tcp->source = htons(443);
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
#endif

        // Within half-TTL, subsequent outbound traffic keeps the entry read-only.
        mock_time_ns += allow_ttl_ns / 4;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(exp4->outbound_expires == initial_exp);

        // Junk packet from this peer is dropped, but NOT inserted into map_block while shielded.
        ob_tcp->dest = htons(37215);
        int prev_blocks = mock_block_updates;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks);

        // Slide expiry forward past half-TTL on subsequent outbound traffic.
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
        mock_time_ns = initial_exp - (allow_ttl_ns / 2) + NANO_TO_SEC;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(exp4->outbound_expires == mock_time_ns + allow_ttl_ns);

        // Existing longer TTL (e.g. from a filter allow_time) must not be shortened.
        u64 long_exp = mock_time_ns + allow_ttl_ns * 5;
        exp4->inbound = (allow_value_t){.expires = long_exp, .generation = mock_generation, .admission_id = 42};
        u64 outbound_exp = exp4->outbound_expires;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(exp4->outbound_expires == outbound_exp && exp4->inbound.expires == long_exp);
        assert(shield_valid(exp4, outbound_exp));
        mock_generation++;
        assert(shield_valid(exp4, outbound_exp - 1) && !shield_valid(exp4, outbound_exp));

        // Once expired, junk_block_src blocks the peer normally again.
        mock_time_ns = long_exp + NANO_TO_SEC;
        ob_tcp->dest = htons(37215);
        prev_blocks = mock_block_updates;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks + 1);

#if defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_RL_IP) && (ALLOW_CACHE_MAX_IP_BPS > 0)
        // Soft eviction removes the tuple and clears only the inbound grant.
        allow_key4_t in_key = {0};
        in_key.src_ip   = ob_ip->saddr;
        in_key.dst_ip   = ob_ip->daddr;
        in_key.src_port = htons(54321);
        in_key.dst_port = htons(443);
        in_key.protocol = IPPROTO_TCP;
        u64 in_exp = mock_time_ns + allow_ttl_ns;
        assert(update(&map_allow, &in_key, &(allow_value_t){.expires = in_exp, .generation = mock_generation, .admission_id = 42}, BPF_ANY) == 0);
        assert(update(&map_allow_ip, &ob_ip->saddr, &(shield_value_t){.inbound = {.expires = in_exp, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
        ob_tcp->source = htons(54321);
        ob_tcp->dest = htons(443);
        mock_use_ip_stats = 1;
        mock_ip_stats.pps = 1;
        mock_ip_stats.bps = ALLOW_CACHE_MAX_IP_BPS;
        mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        mock_use_ip_stats = 0;
        assert(lookup(&map_allow, &in_key) == NULL);
        assert(!shield_valid(lookup(&map_allow_ip, &ob_ip->saddr), mock_time_ns));
        // Subsequent outbound return traffic immediately restores the IP shield.
        ob_tcp->source = htons(443);
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        exp4 = lookup(&map_allow_ip, &ob_ip->saddr);
        assert(exp4 != NULL && exp4->outbound_expires == mock_time_ns + allow_ttl_ns);
#endif
    }
#endif

#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
    // Verify Stage 7 filter drop (rule.block_time > 0) respects map_allow_ip ONLY for
    // outbound ephemeral ports:
    //   1. Shielded peer's post-close TCP packet to OUTBOUND_PORT_MIN is dropped WITHOUT blocking;
    //   2. Same shielded peer's packet to a service port (443) IS still blocked normally;
    //   3. Unshielded scanner probing OUTBOUND_PORT_MIN IS still blocked normally;
    //   4. An over-rate peer loses the shield even on an outbound port.
    //   5. IPv6 mirrors the same behavior with map_allow_ip6.
    {
        mock_reset_allow_ip();
        filter = (filter_t){.set = 1, .log = 1, .action = 0, .block_time = 60};
        memset(ob_pkt, 0, sizeof(ob_storage) - 2);
        ob_eth->h_proto = htons(ETH_P_IP);
        ob_ip->version = 4;
        ob_ip->ihl = 5;
        ob_ip->ttl = 64;
        ob_ip->tot_len = htons((u16)(sizeof(*ob_ip) + sizeof(*ob_tcp)));
        ob_ip->protocol = IPPROTO_TCP;
        ob_ip->saddr = htonl(0x01010101);
        ob_ip->daddr = htonl(0xcb007101);
        ob_tcp->source = htons(443);
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
        ob_tcp->doff = 5;
        ob_tcp->ack = 1;

        // Populate IPv4 outbound shield via an active outbound packet.
        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);

        mock_generation++; // A new rule table must not remove a socket-derived grant.
        // 1. Socket closes (mock_has_sock = 0): late in-flight packet to OUTBOUND_PORT_MIN
        //    drops via filter, does NOT insert the shielded peer into map_block, flags the log event,
        //    and throttles immediate duplicate shielded logs via map_outbound_log.
        mock_reset_ob_log();
        mock_has_sock = 0;
        int prev_blocks = mock_block_updates;
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.filter_id == 0);
        assert(mock_log_event.rule_time == 60);
        assert(mock_log_event.flags & FILTER_LOG_FLAG_RULE_SNAPSHOT);
        assert(!(mock_log_event.flags & FILTER_LOG_FLAG_RULE_ALLOW));
        assert((mock_log_event.flags & FILTER_LOG_FLAG_BLOCK_SHIELDED) != 0);
        // Immediate second shielded stray packet (even with different sport/dport) is throttled
        // per (src_ip, dst_ip, 0, 0, protocol) so port scanning cannot flood logs.
        ob_tcp->source = htons(54321);
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN + 1);
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks);
        assert(mock_log_submits == prev_logs + 1);
        ob_tcp->source = htons(443);
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
#endif

        // 2. Only the soft drop preserves the shield. A failed guarded write revokes it.
        ob_tcp->dest = htons(443);
        filter.block_time = 0;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP && mock_block_updates == prev_blocks);
        assert(lookup(&map_allow_ip, &ob_ip->saddr));
        filter.block_time = 60;
        mock_block_failure = 1;
        u64 failures = counters.cnt[XDP_REASON_DROP_FILTER_BLOCK_FAILED];
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_FILTER_BLOCK_FAILED] == failures + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_event.flags == (FILTER_LOG_FLAG_RULE_SNAPSHOT | FILTER_LOG_FLAG_BLOCK_FAILED));
#endif
        mock_block_failure = 0;
        assert(!lookup(&map_allow_ip, &ob_ip->saddr));
        assert(!update(&map_allow_ip, &ob_ip->saddr,
                       &(shield_value_t){.outbound_expires = mock_time_ns + 120 * NANO_TO_SEC}, BPF_ANY));
        prev_blocks = mock_block_updates;
        // A successful ban must retire the old shield even if its TTL exceeds the ban.
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.flags == FILTER_LOG_FLAG_RULE_SNAPSHOT);
#endif

        assert(!lookup(&map_allow_ip, &ob_ip->saddr));

        // 3. Unshielded IP probing OUTBOUND_PORT_MIN MUST still be blocked (unshielded log).
        ob_ip->saddr = htonl(0xc6336409); // 198.51.100.9 (not in map_allow_ip)
        ob_tcp->dest = htons(OUTBOUND_PORT_MIN);
        prev_blocks = mock_block_updates;
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.flags == FILTER_LOG_FLAG_RULE_SNAPSHOT);
#endif

#if defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_RL_IP) && (ALLOW_CACHE_MAX_IP_BPS > 0)
        // 4. A fresh outbound connection restores the shield. Over-rate late replies revoke it.
        ob_ip->saddr = htonl(0x01010101);
        mock_has_sock = 1;
        assert(run(ob_pkt, tcp4_len) == XDP_PASS);
        assert(lookup(&map_allow_ip, &ob_ip->saddr));
        mock_has_sock = 0;
        mock_use_ip_stats = 1;
        mock_ip_stats.pps = 1;
        mock_ip_stats.bps = ALLOW_CACHE_MAX_IP_BPS;
        mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        prev_blocks = mock_block_updates;
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, tcp4_len) == XDP_DROP);
        mock_use_ip_stats = 0;
        assert(mock_block_updates == prev_blocks + 1);
        assert(lookup(&map_allow_ip, &ob_ip->saddr) == NULL);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.flags == FILTER_LOG_FLAG_RULE_SNAPSHOT);
#endif
#endif

#ifdef ENABLE_IPV6
        // 5. IPv6 shielded peer: post-close OUTBOUND_PORT_MIN drops without blocking,
        //    while service port 443 still blocks into map_block6.
        memset(ob_pkt, 0, sizeof(ob_storage) - 2);
        struct ipv6hdr *sh_ip6 = (void *)(ob_eth + 1);
        struct tcphdr *sh_tcp6 = (void *)(sh_ip6 + 1);
        size_t sh_tcp6_len = sizeof(*ob_eth) + sizeof(*sh_ip6) + sizeof(*sh_tcp6);
        ob_eth->h_proto = htons(ETH_P_IPV6);
        sh_ip6->version = 6;
        sh_ip6->payload_len = htons(sizeof(*sh_tcp6));
        sh_ip6->nexthdr = IPPROTO_TCP;
        sh_ip6->hop_limit = 64;
        sh_ip6->saddr.s6_addr[0] = 0x20;
        sh_ip6->saddr.s6_addr[15] = 0x55;
        sh_ip6->daddr.s6_addr[0] = 0x20;
        sh_ip6->daddr.s6_addr[15] = 0x02;
        sh_tcp6->source = htons(443);
        sh_tcp6->dest = htons(OUTBOUND_PORT_MIN);
        sh_tcp6->doff = 5;
        sh_tcp6->ack = 1;

        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(run(ob_pkt, sh_tcp6_len) == XDP_PASS);
        mock_generation++;

        mock_has_sock = 0;
        prev_blocks = mock_block_updates;
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, sh_tcp6_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks);
#ifdef ENABLE_FILTER_LOGGING
#ifndef ENABLE_OUTBOUND_BYPASS_LOG
        // The fallback sampler shares the IPv4 rule slot across families.
        assert(mock_log_submits == prev_logs);
        mock_time_ns += NANO_TO_SEC;
        assert(run(ob_pkt, sh_tcp6_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks);
#endif
        assert(mock_log_submits == prev_logs + 1);
        assert((mock_log_event.flags & FILTER_LOG_FLAG_BLOCK_SHIELDED) != 0);
#endif

        u128 sh_s6 = 0;
        memcpy(&sh_s6, &sh_ip6->saddr, sizeof(sh_s6));
        assert(lookup(&map_allow_ip6, &sh_s6));
        sh_tcp6->dest = htons(443);
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, sh_tcp6_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.flags == FILTER_LOG_FLAG_RULE_SNAPSHOT);
#endif

        assert(!lookup(&map_allow_ip6, &sh_s6));
#if defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_RL_IP) && (ALLOW_CACHE_MAX_IP_BPS > 0)
        // 5b. Repeat with a fresh IPv6 outbound shield.
        sh_tcp6->dest = htons(OUTBOUND_PORT_MIN);
        mock_has_sock = 1;
        assert(run(ob_pkt, sh_tcp6_len) == XDP_PASS);
        assert(lookup(&map_allow_ip6, &sh_s6));
        mock_has_sock = 0;
        mock_use_ip_stats = 1;
        mock_ip_stats.pps = 1;
        mock_ip_stats.bps = ALLOW_CACHE_MAX_IP_BPS;
        mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        prev_blocks = mock_block_updates;
        prev_logs = mock_log_submits;
        assert(run(ob_pkt, sh_tcp6_len) == XDP_DROP);
        mock_use_ip_stats = 0;
        assert(mock_block_updates == prev_blocks + 1);
        assert(lookup(&map_allow_ip6, &sh_s6) == NULL);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.flags == FILTER_LOG_FLAG_RULE_SNAPSHOT);
#endif
#endif
#endif
    }
#endif

    mock_reset_allow_ip();
    mock_has_sock = 0;
    filter = (filter_t){0};
}
#endif

#ifdef ENABLE_UDP_JUNK_FILTER
static void check_udp_mcast_log(struct ethhdr *eth, struct udphdr *udp)
{
    *udp = (struct udphdr){.source = htons(53001), .dest = htons(5353),
                           .len = htons(sizeof(*udp)), .check = htons(1)};
    u64 drops = counters.cnt[XDP_REASON_DROP_UDP_MCAST_DST];
    int logs = mock_log_submits;
    assert(run(eth, (u8 *)(udp + 1) - (u8 *)eth) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_UDP_MCAST_DST] == drops + 1);
#if JUNK_FILTER_BLOCK_TIME > 0 && defined(ENABLE_FILTER_LOGGING)
    assert(mock_log_submits == logs + 1);
    assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_UDP_MCAST_DST);
    assert(mock_log_event.protocol == IPPROTO_UDP);
    assert(mock_log_event.src_port == udp->source && mock_log_event.dst_port == udp->dest);
#else
    assert(mock_log_submits == logs);
#endif
}

static void test_udp_mcast_logs(void)
{
    _Alignas(8) u8 storage[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr)] = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    eth->h_proto = htons(ETH_P_IP);
    struct iphdr *ip = (void *)(eth + 1);
    *ip = (struct iphdr){.version = 4, .ihl = 5, .ttl = 64, .protocol = IPPROTO_UDP,
                         .tot_len = htons(sizeof(*ip) + sizeof(struct udphdr)),
                         .saddr = htonl(0xc0000201), .daddr = htonl(0xe00000fb)};
    check_udp_mcast_log(eth, (void *)(ip + 1));
    ip->saddr = htonl(0xc0000202);
    ip->daddr = htonl(0xffffffff);
    check_udp_mcast_log(eth, (void *)(ip + 1));
#ifdef ENABLE_IPV6
    eth->h_proto = htons(ETH_P_IPV6);
    struct ipv6hdr *ip6 = (void *)(eth + 1);
    *ip6 = (struct ipv6hdr){.version = 6, .hop_limit = 64, .nexthdr = IPPROTO_UDP,
                            .payload_len = htons(sizeof(struct udphdr))};
    ip6->saddr.s6_addr[0] = 0x20;
    ip6->daddr.s6_addr[0] = 0xff;
    ip6->daddr.s6_addr[1] = 2;
    ip6->daddr.s6_addr[15] = 0xfb;
    check_udp_mcast_log(eth, (void *)(ip6 + 1));
#endif
}
#endif

#if defined(ENABLE_TCP_JUNK_FILTER) && defined(ENABLE_UDP_JUNK_FILTER)
static void test_transport_drop_order(void)
{
    _Alignas(8) u8 storage[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr)] = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    struct iphdr *ip = (void *)(eth + 1);
    eth->h_proto = htons(ETH_P_IP);
    for (int tcp = 0; tcp <= 1; tcp++)
    {
        u16 len = tcp ? sizeof(struct tcphdr) : sizeof(struct udphdr);
        *ip = (struct iphdr){.version = 4, .ihl = 5, .ttl = 64, .protocol = tcp ? IPPROTO_TCP : IPPROTO_UDP,
                             .tot_len = htons(sizeof(*ip) + len), .saddr = htonl(0xc0000205)};
        size_t frame = sizeof(*eth) + sizeof(*ip) + len;
        // Both packets start with a zero source port and a junk destination port.
        if (tcp)
            *(struct tcphdr *)(ip + 1) = (struct tcphdr){.dest = htons(37215), .doff = 5, .ack = 1};
        else
            *(struct udphdr *)(ip + 1) = (struct udphdr){.dest = htons(53413), .len = htons(len)};
        xdp_reason_t mcast = tcp ? XDP_REASON_DROP_TCP_MCAST_DST : XDP_REASON_DROP_UDP_MCAST_DST;
        xdp_reason_t zero = tcp ? XDP_REASON_DROP_TCP_PORT0 : XDP_REASON_DROP_UDP_PORT0;
        u64 before = counters.cnt[mcast];
        ip->daddr = htonl(0xe00000fb);
        assert(run(eth, frame) == XDP_DROP && counters.cnt[mcast] == before + 1);
        before = counters.cnt[zero];
        ip->daddr = htonl(0xcb007101);
        assert(run(eth, frame) == XDP_DROP && counters.cnt[zero] == before + 1);
    }
}
#endif

static void test_fragments_and_lengths(void)
{
    // A valid-sized first fragment and a late fragment must both stop before
    // socket lookup, filter logging, cache admission, or a catch-all ban.
    _Alignas(8) unsigned char storage[2 + sizeof(struct ethhdr) + 40 + 8 + 256] = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    struct iphdr *ip = (void *)(eth + 1);
    *eth = (struct ethhdr){.h_proto = htons(ETH_P_IP)};
    *ip = (struct iphdr){.version = 4, .ihl = 5, .ttl = 64, .protocol = IPPROTO_UDP,
                         .saddr = htonl(0xc0000201), .daddr = htonl(0xcb007101),
                         .tot_len = htons(sizeof(*ip) + 256)};
    struct udphdr *udp = (void *)(ip + 1);
    *udp = (struct udphdr){.source = htons(53000), .dest = htons(443), .len = htons(512), .check = htons(1)};
    filter = (filter_t){.set = 1, .log = 1, .block_time = 120};
    int rules = mock_filter_lookups, socks = mock_lookup_calls, bans = mock_block_updates, logs = mock_log_submits;
    u64 drops = counters.cnt[XDP_REASON_DROP_L3_FRAG];
    ip->frag_off = htons(0x2000);
    assert(run(eth, sizeof(*eth) + sizeof(*ip) + 256) == XDP_DROP);
    ip->frag_off = htons(32);
    assert(run(eth, sizeof(*eth) + sizeof(*ip) + 256) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_L3_FRAG] == drops + 2);
    // A shielded peer gets the same early drop and keeps its existing shield.
    u64 expiry = mock_time_ns + NANO_TO_SEC;
    assert(update(&map_allow_ip, &ip->saddr, &(shield_value_t){.inbound = {.expires = expiry, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
    assert(run(eth, sizeof(*eth) + sizeof(*ip) + 256) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_L3_FRAG] == drops + 3);
    assert(lookup(&map_allow_ip, &ip->saddr));
    mock_reset_allow_ip();

    // Frame padding cannot complete a TCP header outside the IP payload.
    ip->frag_off = 0;
    ip->protocol = IPPROTO_TCP;
    struct tcphdr *tcp = (void *)(ip + 1);
    *tcp = (struct tcphdr){.source = htons(53000), .dest = htons(443), .ack = 1, .doff = 5};
    u64 bad_tcp = counters.cnt[XDP_REASON_DROP_TCP_MALFORMED];
    ip->tot_len = htons(sizeof(*ip) + sizeof(*tcp) - 1);
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    ip->tot_len = htons(sizeof(*ip) + sizeof(*tcp));
    tcp->doff = 4;
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    tcp->doff = 6;
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_TCP_MALFORMED] == bad_tcp + 3);

    ip->protocol = IPPROTO_ICMP;
    ip->tot_len = htons(sizeof(*ip) + sizeof(struct icmphdr) - 1);
    u64 bad_icmp = counters.cnt[XDP_REASON_DROP_ICMP4_INVALID];
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_ICMP4_INVALID] == bad_icmp + 1);
#ifdef ENABLE_IPV6
    struct ipv6hdr *ip6 = (void *)(eth + 1);
    eth->h_proto = htons(ETH_P_IPV6);
    *ip6 = (struct ipv6hdr){.version = 6, .hop_limit = 64, .nexthdr = IPPROTO_FRAGMENT, .payload_len = htons(264)};
    ip6->saddr.s6_addr[0] = ip6->daddr.s6_addr[0] = 0x20;
    ip6->saddr.s6_addr[15] = 1;
    ip6->daddr.s6_addr[15] = 2;
    unsigned char *frag = (void *)(ip6 + 1);
    frag[0] = IPPROTO_UDP;
    struct udphdr *udp6 = (void *)(frag + 8);
    *udp6 = (struct udphdr){.source = htons(53000), .dest = htons(443), .len = htons(512), .check = htons(1)};
    filter.action = 1;
    filter.allow_time = 60;
    frag[3] = 1; // M flag
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    frag[3] = 0;
    frag[2] = 1; // Offset 256
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    frag[2] = 0; // Atomic fragment
    udp6->len = htons(256);
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_L3_FRAG] == drops + 6);

    ip6->nexthdr = IPPROTO_UDP;
    ip6->payload_len = htons(sizeof(*udp6));
    udp6 = (void *)(ip6 + 1);
    *udp6 = (struct udphdr){.source = htons(53000), .dest = htons(443), .check = htons(1)};
    u64 bad_udp6 = counters.cnt[XDP_REASON_DROP_UDP_MALFORMED];
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    udp6->len = htons(sizeof(*udp6) + 1);
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_UDP_MALFORMED] == bad_udp6 + 2);
    ip6->nexthdr = IPPROTO_TCP;
    ip6->payload_len = htons(sizeof(*tcp));
    tcp = (void *)(ip6 + 1);
    *tcp = (struct tcphdr){.source = htons(53000), .dest = htons(443), .ack = 1, .doff = 6};
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_TCP_MALFORMED] == bad_tcp + 4);
    ip6->nexthdr = IPPROTO_ICMPV6;
    ip6->payload_len = htons(sizeof(struct icmp6hdr) - 1);
    u64 bad_icmp6 = counters.cnt[XDP_REASON_DROP_ICMP6_INVALID];
    assert(run(eth, sizeof(storage) - 2) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_ICMP6_INVALID] == bad_icmp6 + 1);
#endif
    assert(mock_filter_lookups == rules && mock_lookup_calls == socks);
    assert(mock_block_updates == bans && mock_log_submits == logs);
    filter = (filter_t){0};
}

#ifdef ENABLE_ALLOW_CACHE
static void test_udp_admission(void)
{
    _Alignas(8) unsigned char storage[66] = {0};
    struct ethhdr *eth = (void *)(storage + 2);
    struct iphdr *ip = (void *)(eth + 1);
    struct udphdr *udp = (void *)(ip + 1);
    eth->h_proto = htons(ETH_P_IP);
    ip->version = 4;
    ip->ihl = 5;
    ip->ttl = 64;
    ip->protocol = IPPROTO_UDP;
    ip->tot_len = htons(50);
    ip->saddr = htonl(0xc63364fe);
    ip->daddr = htonl(0xcb007101);
    udp->source = htons(51111);
    udp->dest = htons(443);
    udp->len = htons(30);
    mock_reset_allow_ip();
    memset(udp_sources, 0, sizeof(udp_sources));
    mock_use_ip_stats = blocked = mock_has_sock = 0;
    mock_time_ns += 2 * NANO_TO_SEC;
    filter = (filter_t){.set = 1, .action = 1, .allow_time = 60,
        .ip = {.do_src_ip = 1, .src_ip = ip->saddr, .src_cidr = 32},
        .udp = {.enabled = 1, .do_dport_max = 1, .dport_max = 443}};
    fallback = (filter_t){.set = 1, .block_time = 1};
    // A failed allocation only skips caching, including for explicit ALLOW.
    int tuples = mock_tuple_lookups;
    fail_udp_insert = 1;
    assert(run(eth, 64) == XDP_PASS && !mock_allow[0].used);
    fail_udp_insert = 0;
    assert(run(eth, 64) == XDP_PASS && mock_allow[0].used);
    assert(mock_tuple_lookups == tuples);
    udp_admission_t *source = udp_source(&map_udp_id, &ip->saddr, 0);
    assert(source && source->udp_id && !mock_allow_ip[0].used);
    u64 first = source->udp_id;
    assert(first == mock_allow[0].val.admission_id);
    int rules = mock_filter_lookups;
    int lookups = udp_lookups;
#ifdef ENABLE_IP_RANGE_DROP
    // A temporary /0 blocks a cached explicit allow without invalidating it.
    u64 all_sources = 0;
    mock_range = &all_sources;
    assert(run(eth, 64) == XDP_DROP && udp_lookups == lookups && mock_allow[0].used);
    mock_range = NULL;
#endif
    mock_time_ns += 2 * NANO_TO_SEC;
#ifdef ENABLE_PERCPU_LRU
    mock_use_ip_stats = 1;
    mock_ip_stats = (cl_stats_t){0};
#endif
    assert(run(eth, 64) == XDP_PASS && mock_filter_lookups == rules);
    assert(mock_tuple_lookups == tuples + 1);
    assert(udp_lookups == lookups + 1 && source->udp_id == first);
    udp->source = htons(51112);
    assert(run(eth, 64) == XDP_PASS && mock_allow[1].val.admission_id == first);
    udp->dest = htons(8443);
    fallback.block_time = 0;
    assert(run(eth, 64) == XDP_DROP && source->udp_id == first);
    fallback.block_time = 1;
    mock_block_failure = 1;
    assert(run(eth, 64) == XDP_DROP && !source->udp_id);
    mock_block_failure = 0;
    source->udp_id = first; // Exercise successful retirement independently.
    assert(run(eth, 64) == XDP_DROP && !source->udp_id);
#ifndef ENABLE_PERCPU_LRU
    assert(source->rate.pps == 5 && source->rate.bps == 5 * 64);
#endif
    udp->dest = htons(443);
    expires = mock_time_ns + NANO_TO_SEC;
    blocked = 1;
    assert(run(eth, 64) == XDP_DROP);
    assert(!bind_udp_admission(&map_udp_id, &map_block, &ip->saddr, first, mock_time_ns));
    mock_time_ns += 2 * NANO_TO_SEC;
    // Stage 2 and the UDP refill must both ignore a retained expired ban.
    rules = mock_filter_lookups;
    assert(run(eth, 64) == XDP_PASS && mock_filter_lookups > rules);
    blocked = 0;
    u64 second = source->udp_id;
    assert(second && second != first && mock_allow[1].val.admission_id == second);
    // A delayed lookup from before the ban cannot erase the replacement tuple.
    allow_key4_t *fresh = &mock_allow[1].key;
    assert(!check_cached_tuple(&map_allow, &map_allow_ip, fresh, &ip->saddr,
                               IPPROTO_UDP, ALLOW_CACHE_LOOKUP, mock_time_ns, first));
    assert(check_cached_tuple(&map_allow, &map_allow_ip, fresh, &ip->saddr,
                              IPPROTO_UDP, ALLOW_CACHE_LOOKUP, mock_time_ns, second));
    // A late writer with the old snapshot cannot adopt the replacement ID.
    assert(!bind_udp_admission(&map_udp_id, &map_block, &ip->saddr, 0, mock_time_ns));
    assert(source->udp_id == second);
    udp->source = htons(51111);
    u64 ports = ((u64)IPPROTO_UDP << 32) | ((u64)udp->dest << 16) | udp->source;
    allow_value_t late = mock_allow[0].val;
    allow_cache_insert4(ip->saddr, ip->daddr, ports, mock_time_ns, &late);
    rules = mock_filter_lookups;
    assert(run(eth, 64) == XDP_PASS && mock_filter_lookups > rules);
    assert(mock_allow[0].val.admission_id == second && !mock_allow_ip[0].used);
    rules = mock_filter_lookups;
    assert(run(eth, 64) == XDP_PASS && mock_filter_lookups == rules);
    memset(udp_sources, 0, sizeof(udp_sources));
    assert(run(eth, 64) == XDP_PASS && mock_filter_lookups > rules);
    assert(mock_allow[0].val.admission_id && mock_allow[0].val.admission_id != second);
    mock_generation++;
    filter.action = 0;
    assert(run(eth, 64) == XDP_DROP);
    mock_use_ip_stats = 0;
    filter = fallback = (filter_t){0};
    mock_reset_allow_ip();
}
#endif

static void test_block_merge(void)
{
    u32 ip = 1;
    blocked = 1;
    expires = 0;
    assert(block_active(&expires, 100));
    u64 applied = counters.ban_applied;
    assert(ban_source4(ip, 40, 0, 0) == BLOCK_ALREADY_APPLIED && !expires);
    assert(counters.ban_applied == applied);
    // Another CPU installed a sufficient ban after Stage 2. Still count the
    // dropped packet, without emitting another log or counting another ban.
    int logs = mock_log_submits;
    u64 drops = counters.cnt[XDP_REASON_DROP_FILTER];
    struct iphdr peer = {.saddr = htonl(0xc6336401)};
    rule_ctx_t rule = {.block_time = 1};
#ifdef ENABLE_FILTER_LOGGING
    rule.log = 1;
#endif
    assert(handle_filter_drop(&counters, &peer, NULL, NULL, NULL, 0, 0,
                              IPPROTO_ICMP, 100, 0, 0, &rule) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_FILTER] == drops + 1);
    assert(mock_log_submits == logs && counters.ban_applied == applied);
    expires = 80;
    assert(!update(&map_allow_ip, &ip, &(shield_value_t){.outbound_expires = 120}, BPF_ANY));
#ifdef ENABLE_ALLOW_CACHE
    udp_source(&map_udp_id, &ip, 1)->udp_id = 47;
#endif
    assert(ban_source4(ip, 60, 0, 0) == BLOCK_ALREADY_APPLIED && expires == 80);
    assert(!guard_held && lookup(&map_allow_ip, &ip));
#ifdef ENABLE_ALLOW_CACHE
    assert(udp_source(&map_udp_id, &ip, 0)->udp_id == 47);
#endif
    assert(block_active(&expires, 80) && !block_active(&expires, 81));
    guard_attempts = 0;
    u64 busy_before = counters.ban_busy;
    guard_busy = BAN_GUARD_RETRIES;
    guard_owner = BAN_GUARD_MANUAL;
    assert(ban_source4(ip, 120, 0, 0) == BLOCK_FAILED && expires == 80);
    assert(guard_attempts == 1 && counters.ban_busy == busy_before + 1);
    guard_owner = BAN_GUARD_GC;
    guard_attempts = 0;
    guard_busy = 2;
    assert(ban_source4(ip, 120, 0, 0) == BLOCK_FAILED && expires == 80);
    assert(guard_attempts == 1 && counters.ban_busy == busy_before + 2);
    expires = 120;
    guard_attempts = 0;
    guard_owner = BAN_GUARD_XDP;
    // The owning writer retires the grants. A waiter must not do so
    // outside the guard, even if it observes a sufficient deadline.
    assert(!update(&map_allow_ip, &ip, &(shield_value_t){.outbound_expires = 160}, BPF_ANY));
    assert(ban_source4(ip, 120, 0, 0) == BLOCK_ALREADY_APPLIED && guard_attempts == 1);
    assert(lookup(&map_allow_ip, &ip));
    guard_attempts = 0;
    check_retirement = 1;
    assert(ban_source4(ip, 125, 0, 0) == BLOCK_APPLIED && guard_attempts == 3);
    assert(!lookup(&map_allow_ip, &ip));
    assert(!guard_held && !check_retirement);
    assert(counters.ban_applied == applied + 1); // only the extension
    guard_busy = 0;
#ifdef ENABLE_IPV6
    u128 ip6 = 1;
    assert(ban_source6(&ip6, 100, 0, 0) == BLOCK_ALREADY_APPLIED && expires == 125);
    assert(ban_source6(&ip6, 160, 0, 0) == BLOCK_APPLIED && expires == 160);
#endif
    blocked = expires = 0;
    // Ignoring a shield does not imply revocation on a failed write.
    struct iphdr hdr = {.saddr = htonl(0xc6336401)};
    assert(!update(&map_allow_ip, &hdr.saddr, &(shield_value_t){.outbound_expires = 200}, BPF_ANY));
    stats_t snapshot = counters;
    mock_block_failure = 1;
    assert(block_src_with_log_ex(&hdr, NULL, NULL, NULL, 100, IPPROTO_TCP, 1, 2, 0, 60,
                                 XDP_REASON_DROP_TCP_SYN_IP_RL, BAN_REVOKE_ON_FAILURE) == BLOCK_SHIELDED);
    assert(!memcmp(&counters, &snapshot, sizeof(snapshot)));
    assert(block_src_with_log_ex(&hdr, NULL, NULL, NULL, 100, IPPROTO_TCP, 1, 2, 0, 60,
                                 XDP_REASON_DROP_TCP_SYN_IP_RL, BAN_IGNORE_SHIELD) == BLOCK_FAILED);
    snapshot.ban_full++; // IPv4 mock returns -E2BIG.
    assert(!memcmp(&counters, &snapshot, sizeof(snapshot)));
#ifdef ENABLE_IPV6
    assert(ban_source6(&ip6, 200, 0, 100) == BLOCK_FAILED);
    snapshot.ban_error++; // IPv6 mock returns -EPERM.
    assert(!memcmp(&counters, &snapshot, sizeof(snapshot)));
#endif
    assert(lookup(&map_allow_ip, &hdr.saddr));
    assert(!del_elem(&map_allow_ip, &hdr.saddr));
    mock_block_failure = 0;
#ifdef ENABLE_ALLOW_CACHE
    int before = policy_reads;
    assert(!allow_cache_check4(ip, ip, 0, 1, 0));
#ifdef ENABLE_IPV6
    assert(!allow_cache_check6(&ip6, &ip6, 0, 1, 0));
#endif
    assert(policy_reads == before);
#endif
}

#ifdef ENABLE_UDP_UNCONN_CONFIRM
static void test_udp_confirmation(void)
{
    const u64 end = 5 * NANO_TO_SEC, wait = OUTBOUND_UDP_UNCONN_CONFIRM_MS * 1000000ULL;
    udp_unconn_stats_t ip = {.rate.next_update = end};
    u64 bps;
    assert(!claim_udp_ban(NULL, end));
    assert(!claim_udp_ban(&ip, end)); // very late first strike
    assert(!claim_udp_ban(&ip, end) && (u32)ip.hard_history == 1);
    assert(!claim_udp_ban(&ip, end + 1)); // expired snapshot
    rl_window_bump_with_history(&ip.rate.next_update, &ip.rate.pps, &ip.rate.bps, end + 1, 60, &bps, &ip);
    assert(!claim_udp_ban(&ip, end)); // delayed old packet
    assert(!claim_udp_ban(&ip, end + wait - 1)); // cross-boundary burst
    assert(claim_udp_ban(&ip, end + wait));
    assert(!claim_udp_ban(&ip, end + wait)); // only one winner
    assert(!claim_udp_ban(&ip, end + NANO_TO_SEC));
    ip.rate.next_update = RL_WINDOW_BUSY;
    assert(!claim_udp_ban(&ip, end));

    // An early strike in window two is too soon to confirm window one,
    // but must qualify as the first strike for window three.
    ip = (udp_unconn_stats_t){.rate.next_update = end};
    assert(!claim_udp_ban(&ip, end));
    rl_window_bump_with_history(&ip.rate.next_update, &ip.rate.pps, &ip.rate.bps, end + 1, 60, &bps, &ip);
    assert(!claim_udp_ban(&ip, end + 2));
    u64 early = ip.hard_history;
    assert(!claim_udp_ban(&ip, end + 3) && ip.hard_history == early);
    rl_window_bump_with_history(&ip.rate.next_update, &ip.rate.pps, &ip.rate.bps, end + NANO_TO_SEC + 2, 60, &bps, &ip);
    assert(claim_udp_ban(&ip, end + NANO_TO_SEC + 2));

    // Reproduce an old failed writer resuming after four real rollovers.
    // The epoch and the age of the preceding strike both repeat.
    u32 key = 42;
    mock_use_udp_unconn_ip_stats = 1;
    udp_unconn_stats_t *live = &mock_unconn_entry;
    *live = (udp_unconn_stats_t){.rate.next_update = end};
    assert(!claim_udp_ban(live, end - NANO_TO_SEC));
    u64 first_time = end + 1, first_record = 0, latest = 0;
    for (int i = 0; i <= 4; i++)
    {
        u64 start = live->rate.next_update + 1;
        rl_window_bump_with_history(&live->rate.next_update, &live->rate.pps,
                                    &live->rate.bps, start, 60, &bps, live);
        if (i == 0) first_record = claim_udp_ban(live, start);
        if (i == 3) assert(!claim_udp_ban(live, start));
        if (i == 4) latest = claim_udp_ban(live, start);
    }
    assert(first_record && latest == first_record);
    u64 claimed = live->hard_history;
    rollback_udp_ban(&map_udp_unconn_ip_stats, &key, first_time, first_record);
    assert(live->hard_history == claimed);
    u64 current = live->rate.next_update - NANO_TO_SEC;
    rollback_udp_ban(&map_udp_unconn_ip_stats, &key, current, latest);
    assert(live->hard_history == latest && claim_udp_ban(live, current));

    // Unblock deleted the entry just before the writer acquired ban_guard.
    int writes = mock_block_updates;
    u8 flags = BAN_IGNORE_SHIELD | BAN_REVOKE_ON_FAILURE | BAN_CHECK_UDP_CLAIM;
    u64 cancelled = counters.ban_cancelled;
    reset_on_guard = 1;
    assert(ban_source4(key, current + NANO_TO_SEC, flags, current) == BLOCK_CANCELLED);
    assert(!reset_on_guard && mock_block_updates == writes);
    assert(counters.ban_cancelled == cancelled + 1);
    rollback_udp_ban(&map_udp_unconn_ip_stats, &key, current, latest);
    assert(!live->hard_history);

    // The manual writer can still hold the guard after resetting the record.
    // A stale forced ban must not revoke a newly issued shield on contention.
    assert(!update(&map_allow_ip, &key, &(shield_value_t){.outbound_expires = current + NANO_TO_SEC}, BPF_ANY));
    guard_attempts = 0;
    u64 busy_before = counters.ban_busy;
    guard_busy = 1;
    guard_owner = BAN_GUARD_MANUAL;
    assert(ban_source4(key, current + NANO_TO_SEC, flags, current) == BLOCK_FAILED);
    assert(counters.ban_busy == busy_before + 1 && guard_attempts == 1);
    assert(lookup(&map_allow_ip, &key) && mock_block_updates == writes);
    assert(counters.ban_cancelled == cancelled + 1);
    assert(!del_elem(&map_allow_ip, &key));
    guard_busy = guard_attempts = guard_owner = 0;
    mock_use_udp_unconn_ip_stats = 0;

    // A quiet window or a full idle gap breaks adjacency.
    ip = (udp_unconn_stats_t){.rate.next_update = end, .hard_history = 1};
    rl_window_bump_with_history(&ip.rate.next_update, &ip.rate.pps, &ip.rate.bps, end + NANO_TO_SEC, 60, &bps, &ip);
    assert(!claim_udp_ban(&ip, end + NANO_TO_SEC));
    for (int i = 0; i < 2; i++)
        rl_window_bump_with_history(&ip.rate.next_update, &ip.rate.pps, &ip.rate.bps, ip.rate.next_update + 1, 60, &bps, &ip);
    assert(!claim_udp_ban(&ip, ip.rate.next_update));
}
#endif

static void test_rate_rollover(void)
{
    cl_stats_t rate = {.pps = 70, .bps = 9000, .next_update = 100};
    u64 bps;
    assert(rl_window_bump(&rate.next_update, &rate.pps, &rate.bps, 100, 60, &bps) == 71);
    assert(bps == 9060 && rate.next_update == 100);
    assert(rl_window_bump(&rate.next_update, &rate.pps, &rate.bps, 101, 80, &bps) == 1);
    assert(rate.pps == 1 && bps == 80 && rate.bps == 80 && rate.next_update == 101 + NANO_TO_SEC);
    pps_rl_stats_t bucket = {.pps = 99, .next_update = 100};
    assert(rl_window_bump(&bucket.next_update, &bucket.pps, NULL, 101, 0, NULL) == 1);
    assert(bucket.pps == 1 && bucket.next_update == 101 + NANO_TO_SEC);
#ifndef ENABLE_PERCPU_LRU
    // Simulate arrival while another CPU owns rollover. The old totals
    // must neither trigger a drop nor be overwritten by the contender.
    rate = (cl_stats_t){.pps = 70, .bps = 9000, .next_update = RL_WINDOW_BUSY};
    assert(rl_window_bump(&rate.next_update, &rate.pps, &rate.bps, 101, 80, &bps) == 1);
    assert(bps == 80 && rate.pps == 71 && rate.bps == 9080 && rate.next_update == RL_WINDOW_BUSY);
#if defined(ENABLE_TCP_SYN_GLOBAL_RL) || defined(ENABLE_ICMP_GLOBAL_RL)
    bucket = (pps_rl_stats_t){.pps = 99, .next_update = RL_WINDOW_BUSY};
    assert(pps_rl_global_check(&bucket, 10, 101) == 1 && bucket.pps == 100);
#endif
#endif
}

int main(void)
{
    test_tuple_keys();
    test_rate_rollover();
#ifdef ENABLE_UDP_UNCONN_CONFIRM
    test_udp_confirmation();
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
    // The fast path must agree with the full tables for every source port.
    for (unsigned int port = 0; port <= 0xffff; port++)
    {
        assert(is_udp_amp_port(port, 443) == match_udp_amp_port(port, 443));
        assert(is_udp_amp_port(port, 5000) == match_udp_amp_port(port, 5000));
        assert(is_udp_amp_port(port, port) == match_udp_amp_port(port, port));
    }
    assert(is_udp_amp_port(137, 443) && is_udp_junk_port(138));
    assert(is_udp_amp_port(68, 443) && !is_udp_junk_port(68));
    assert(!is_udp_amp_port(67, 443) && is_udp_junk_port(67));
    assert(is_udp_amp_port(3702, 443) && !is_udp_junk_port(3702));
    assert(!is_udp_amp_port(1968, 443) && is_udp_junk_port(1968));
    assert(is_udp_amp_port(53, 443) && !is_udp_amp_port(53, 53) && !is_udp_amp_port(53, 5000));
#endif
    test_block_merge();
    test_fragments_and_lengths();
#if defined(ENABLE_TCP_JUNK_FILTER) && defined(ENABLE_UDP_JUNK_FILTER)
    test_transport_drop_order();
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
    test_udp_mcast_logs();
#endif
    // Ethernet's 14-byte header needs two bytes of headroom for aligned IP/L4.
    _Alignas(8) unsigned char storage[130] = {0};
    unsigned char *packet = storage + 2;
    const size_t packet_len = sizeof(storage) - 2;
    struct ethhdr *eth = (void *)packet;
#ifdef ENABLE_IPV6
    struct ipv6hdr *ip6 = (void *)(eth + 1);
    struct icmp6hdr *icmp6 = (void *)(ip6 + 1);
    eth->h_proto = htons(ETH_P_IPV6);
    ip6->version = 6;
    ip6->payload_len = htons(sizeof(*icmp6));
    ip6->nexthdr = IPPROTO_ICMPV6;
    ip6->hop_limit = 64;
    ip6->saddr.s6_addr[0] = 0x20;
    ip6->saddr.s6_addr[15] = 1;
    ip6->daddr.s6_addr[0] = 0x20;
    ip6->daddr.s6_addr[15] = 0xfe;
    icmp6->icmp6_type = 128;
    filter.set = 1;
    filter.icmp.enabled = 1;
    filter.icmp.do_type = 1;
    filter.icmp.type = 128;
    assert(run(packet, sizeof(*eth) + sizeof(*ip6) + sizeof(*icmp6)) == XDP_DROP);
    // ICMP type/code numbers are shared. A destination selects one address family.
#ifdef ALLOW_SINGLE_IP_V4_V6
    struct iphdr v4 = {.daddr = htonl(0xcb007101)};
    struct icmphdr icmp4 = {.type = 3};
    rule_ctx_t v4_ctx = {.iph = &v4, .icmp = (const u8 *)&icmp4};
    rule_ctx_t v6_ctx = {.iph6 = ip6, .icmp = (const u8 *)icmp6};
    filter.icmp.type = icmp6->icmp6_type = 3;
    filter.icmp.do_code = 1;
    filter.icmp.code = icmp4.code = 4;
    assert(process_rule(0, &v4_ctx) && !process_rule(0, &v6_ctx));
    filter.icmp.code = icmp6->icmp6_code;
    assert(process_rule(0, &v6_ctx) && !process_rule(0, &v4_ctx));
    assert(!process_rule(0, &(rule_ctx_t){.iph = &v4}));
    filter.icmp.do_code = 0;
    filter.ip_version = 4;
    filter.ip.do_dst_ip = 1;
    filter.ip.dst_ip = v4.daddr;
    filter.ip.dst_cidr = 32;
    assert(process_rule(0, &v4_ctx) && !process_rule(0, &v6_ctx));
    filter.ip.do_dst_ip = 0;
    filter.ip_version = 6;
    filter.ip.do_dst_ip6 = 1;
    memcpy(filter.ip.dst_ip6, &ip6->daddr, 16);
    assert(process_rule(0, &v6_ctx) && !process_rule(0, &v4_ctx));
    filter.ip_version = 0;
    filter.ip.do_dst_ip = filter.ip.do_src_ip = filter.ip.do_src_ip6 = 1;
    filter.ip.src_cidr = 32;
    filter.ip.src_ip = v4.saddr;
    memcpy(filter.ip.src_ip6, &ip6->saddr, 16);
    assert(process_rule(0, &v4_ctx) && v4_ctx.has_src_ip);
    assert(process_rule(0, &v6_ctx) && v6_ctx.has_src_ip);
    filter.ip.src_ip ^= 1;
    filter.ip.src_ip6[0] ^= 1;
    assert(!process_rule(0, &v4_ctx) && !process_rule(0, &v6_ctx));
    filter.ip.do_dst_ip = filter.ip.do_src_ip = filter.ip.do_src_ip6 = 0;
    filter.ip.do_dst_ip6 = 0;
    filter.icmp.type = icmp6->icmp6_type = 128;
#endif
    // Both nibbles of Traffic Class matter, the high flow-label nibble does not.
    filter.ip.do_tos = 1;
    filter.ip.tos = 0xab;
    ip6->priority = 0xa;
    ip6->flow_lbl[0] = 0xbf;
    assert(run(packet, packet_len) == XDP_DROP);
    filter.ip.tos = 0xaa;
    assert(run(packet, packet_len) == XDP_PASS);
    filter.ip.tos = 0x0b;
    assert(run(packet, packet_len) == XDP_PASS);
    filter.ip.do_tos = 0;
    filter.icmp.type = 129;
    assert(run(packet, sizeof(*eth) + sizeof(*ip6) + sizeof(*icmp6)) == XDP_PASS);
    filter.icmp.enabled = 0;
    filter.ip.do_src_ip6 = 1;
    memcpy(filter.ip.src_ip6, &ip6->saddr, 16);
    assert(run(packet, packet_len) == XDP_DROP);
    ip6->saddr.s6_addr[15] = 2;
    assert(run(packet, packet_len) == XDP_PASS);
    // Explicit :: must not become a wildcard.
    memset(filter.ip.src_ip6, 0, 16);
    assert(run(packet, packet_len) == XDP_PASS);
    memset(&ip6->saddr, 0, 16);
    assert(run(packet, packet_len) == XDP_DROP);
    assert(run(packet, sizeof(*eth) + sizeof(*ip6)) == XDP_DROP);
    filter.set = 0;
    // Stage 3 drops non-TCP/UDP/ICMP/ICMPv6 protocols (including GRE) whether blocked or not.
    blocked = 1;
    ip6->nexthdr = IPPROTO_GRE;
    assert(run(packet, packet_len) == XDP_DROP);
    blocked = 0;
    assert(run(packet, packet_len) == XDP_DROP);
    ip6->nexthdr = IPPROTO_ICMPV6;
    ip6->saddr.s6_addr[15] = 1;
    memcpy(&blocked_ip6, &ip6->saddr, sizeof(blocked_ip6));
    check_block_key = 1;
    assert(run(packet, packet_len) == XDP_DROP);
    ip6->saddr.s6_addr[15] = 2;
    assert(run(packet, packet_len) == XDP_PASS);
    check_block_key = 0;
#endif

    memset(packet, 0, packet_len);
    eth->h_proto = htons(ETH_P_IP);
    struct iphdr *ip = (void *)(eth + 1);
    struct udphdr *udp = (void *)(ip + 1);
    size_t udp4_len = sizeof(*eth) + sizeof(*ip) + sizeof(*udp);
    ip->version = 4;
    ip->ihl = 4;
    ip->ttl = 64;
    ip->tot_len = htons((u16)(sizeof(*ip) + sizeof(*udp)));
    ip->protocol = IPPROTO_UDP;
    ip->saddr = htonl(0xc0000201);
    ip->daddr = htonl(0xcb007101);
    udp->source = htons(12345);
    udp->dest = htons(54321);
    udp->len = htons(sizeof(*udp));
    u64 prev_l3_mal = counters.cnt[XDP_REASON_DROP_L3_MALFORMED];
    assert(run(packet, udp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_l3_mal + 1);
    ip->ihl = 5;
    ip->frag_off = htons(0x4000); // DF alone is not fragmentation.
    mock_has_sock = 1;
    // UDP length is structural even with the optional junk policy disabled.
    u64 malformed = counters.cnt[XDP_REASON_DROP_UDP_MALFORMED];
    int udp_rules = mock_filter_lookups, udp_socks = mock_lookup_calls, udp_bans = mock_block_updates;
    udp->len = htons(sizeof(*udp) - 1);
    assert(run(packet, udp4_len) == XDP_DROP);
    udp->len = htons(sizeof(*udp) + 1);
    assert(run(packet, udp4_len + 1) == XDP_DROP); // Padding isn't part of the IP payload.
    assert(counters.cnt[XDP_REASON_DROP_UDP_MALFORMED] == malformed + 2);
    assert(udp_rules == mock_filter_lookups && udp_socks == mock_lookup_calls && udp_bans == mock_block_updates);
    udp->len = htons(sizeof(*udp));
    u64 prev_pass = counters.cnt[XDP_REASON_PASS_DEFAULT_UDP];
    assert(run(packet, udp4_len) == XDP_PASS);
    assert(counters.cnt[XDP_REASON_PASS_DEFAULT_UDP] == prev_pass + 1);
    mock_has_sock = 0;
#ifdef ENABLE_UDP_JUNK_FILTER
    // Shared UDP_JUNK_PORTS table drops configured junk destination ports.
    udp->dest = htons(53413);
    u64 prev_udp_junk = counters.cnt[XDP_REASON_DROP_UDP_JUNK_PORT];
    assert(run(packet, udp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_UDP_JUNK_PORT] == prev_udp_junk + 1);
#if JUNK_FILTER_BLOCK_TIME > 0 && defined(ENABLE_FILTER_LOGGING)
    assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_UDP_JUNK_PORT);
#endif
    // Hot UDP service ports short-circuit junk-port checks cleanly.
#ifndef ENABLE_QUIC_PREFILTER
    udp->dest = htons(443);
    assert(run(packet, udp4_len) == XDP_PASS);
#else
    udp->dest = htons(443);
    assert(run(packet, udp4_len) == XDP_DROP); // Empty UDP payload rejected by QUIC prefilter
#endif
    udp->dest = htons(8443);
    assert(run(packet, udp4_len) == XDP_PASS);
    udp->dest = htons(54321);
#endif
#ifdef ENABLE_TCP_JUNK_FILTER
    // Shared TCP_JUNK_PORTS table drops both single junk ports and junk ranges.
    struct tcphdr *tcp = (void *)(ip + 1);
    size_t tcp4_len = sizeof(*eth) + sizeof(*ip) + sizeof(*tcp);
    memset(tcp, 0, sizeof(*tcp));
    ip->tot_len = htons((u16)(sizeof(*ip) + sizeof(*tcp)));
    ip->protocol = IPPROTO_TCP;
    tcp->source = htons(12345);
    tcp->doff = 5;
    tcp->ack = 1;
    tcp->dest = htons(37215);
    u64 prev_tcp_junk = counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT];
    assert(run(packet, tcp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT] == prev_tcp_junk + 1);
#if JUNK_FILTER_BLOCK_TIME > 0 && defined(ENABLE_FILTER_LOGGING)
    assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_TCP_JUNK_PORT);
#endif
    tcp->dest = htons(49665);
    assert(run(packet, tcp4_len) == XDP_DROP);
    // Hot TCP service ports short-circuit junk-port checks cleanly.
    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_ESTABLISHED;
    tcp->dest = htons(80);
    assert(run(packet, tcp4_len) == XDP_PASS);
    tcp->dest = htons(443);
    assert(run(packet, tcp4_len) == XDP_PASS);
    tcp->dest = htons(8443);
    assert(run(packet, tcp4_len) == XDP_PASS);
    mock_has_sock = 0;
#ifdef ENABLE_PORT_SCAN_STRIKES
    mock_reset_port_scan();
#endif
#ifdef ENABLE_OUTBOUND_BYPASS
    // With ENABLE_OUTBOUND_BYPASS, sport==53 no longer bypasses Step 0b junk-port drop;
    // spoofed pure SYN with sport==53 to a non-junk port is still dropped by Step 2.
    tcp->source = htons(53);
    tcp->dest = htons(37215);
    assert(run(packet, tcp4_len) == XDP_DROP);
    tcp->dest = htons(54321);
#else
    // Without ENABLE_OUTBOUND_BYPASS, TCP sport==53 ACK replies bypass Step 0b junk-port drop.
    tcp->source = htons(53);
    tcp->dest = htons(37215);
    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_ESTABLISHED;
    assert(run(packet, tcp4_len) == XDP_PASS);
    mock_has_sock = 0;
#endif
    tcp->ack = 0;
    tcp->syn = 1;
    tcp->window = htons(65535);
    u64 prev_bad_syn = counters.cnt[XDP_REASON_DROP_TCP_BAD_SYN];
    assert(run(packet, tcp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_TCP_BAD_SYN] == prev_bad_syn + 1);
#if JUNK_FILTER_BLOCK_TIME > 0 && defined(ENABLE_FILTER_LOGGING)
    assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_TCP_BAD_SYN);
#endif
    tcp->syn = 0;
    tcp->ack = 1;
    tcp->source = htons(12345);
    tcp->dest = htons(54321);
    mock_has_sock = 1;
    mock_sock.state = BPF_TCP_ESTABLISHED;
    assert(run(packet, tcp4_len) == XDP_PASS);
    mock_has_sock = 0;
    ip->tot_len = htons((u16)(sizeof(*ip) + sizeof(*udp)));
    ip->protocol = IPPROTO_UDP;
    memset(udp, 0, sizeof(*udp));
    udp->source = htons(12345);
    udp->dest = htons(54321);
    udp->len = htons(sizeof(*udp));
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
    mock_reset_port_scan();
#endif
    filter = (filter_t){.set = 1};
    filter.ip.do_src_ip = 1;
    filter.ip.src_ip = htonl(0xc0000202);
    filter.ip.src_cidr = 32;
    ip->saddr = htonl(0xc0000201);
    assert(run(packet, udp4_len) == XDP_PASS);
    ip->saddr = htonl(0xc0000202);
    u64 prev_filter_drop = counters.cnt[XDP_REASON_DROP_FILTER];
    assert(run(packet, udp4_len) == XDP_DROP);
    assert(counters.cnt[XDP_REASON_DROP_FILTER] == prev_filter_drop + 1);
    filter.ip.src_ip = 0;
    filter.ip.src_cidr = 0;
    ip->saddr = htonl(0xc0000201);
    assert(run(packet, udp4_len) == XDP_DROP);
    // Flip each address bit to check network byte order and the prefix boundary.
    for (unsigned prefix = 0; prefix <= 32; prefix++)
    {
        u32 net = htonl(0xc0000201U);
        for (unsigned bit = 0; bit < 32; bit++)
            assert(is_ip_in_range(net ^ htonl(1U << bit), net, prefix) == (bit < 32 - prefix));
    }
    assert(is_ip_in_range(0, 0, 0));
    assert(!is_ip_in_range(0, 0, 33));
#ifdef ENABLE_OUTBOUND_BYPASS
    test_outbound_bypass();
#endif
#ifdef ENABLE_RODATA_MY_IP
    {
        memset(&xdp_rodata_cfg, 0, sizeof(xdp_rodata_cfg));
        filter.set = 0;
        blocked = 0;
#ifdef ENABLE_ARP_FILTER
        // Configure 4 IPv4 addresses in .rodata.cfg without overflow.
        xdp_rodata_cfg.arp_enabled = 1;
        xdp_rodata_cfg.my_ip_cnt = RODATA_MAX_MY_IPS;
        xdp_rodata_cfg.my_ip_overflow = 0;
        for (u32 i = 0; i < RODATA_MAX_MY_IPS; i++)
        {
            xdp_rodata_cfg.my_ips[i] = htonl(0xcb007101u + i);
        }

        ip->saddr = htonl(0xc0000201);
        ip->daddr = xdp_rodata_cfg.my_ips[0];
        assert(run(packet, udp4_len) == XDP_PASS);
        ip->daddr = xdp_rodata_cfg.my_ips[RODATA_MAX_MY_IPS - 1];
        assert(run(packet, udp4_len) == XDP_PASS);
        // Unlisted IPv4 destination is dropped when overflow is 0.
        ip->daddr = htonl(0xcb007199);
        assert(run(packet, udp4_len) == XDP_DROP);

        // Overflow (> RODATA_MAX_MY_IPS) gates on map_arp_enabled until map_my_ip is populated,
        // then falls back to map_my_ip instead of dropping.
        mock_my_ip_enabled = 1;
        mock_my_ip_entry = htonl(0xcb007199);
        assert(run(packet, udp4_len) == XDP_DROP); // overflow flag still 0
        xdp_rodata_cfg.my_ip_overflow = 1;
        mock_arp_enabled_val = 0;
        ip->daddr = htonl(0xcb00719a);
        assert(run(packet, udp4_len) == XDP_PASS); // startup window before map_arp_enabled=1
        mock_arp_enabled_val = 1;
        ip->daddr = htonl(0xcb007199);
        assert(run(packet, udp4_len) == XDP_PASS); // fallback hits map_my_ip
        ip->daddr = htonl(0xcb00719a);
        assert(run(packet, udp4_len) == XDP_DROP); // not in rodata nor map_my_ip
        mock_arp_enabled_val = 0;
        mock_my_ip_enabled = 0;
#endif
#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
        size_t v6pkt_len = sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr);
        u8 v6pkt_buf[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr)] __attribute__((aligned(4))) = {0};
        u8 *v6pkt = v6pkt_buf + 2;
        struct ethhdr *eth6 = (void *)v6pkt;
        struct ipv6hdr *iph6_t = (void *)(eth6 + 1);
        struct udphdr *udph6_t = (void *)(iph6_t + 1);
        eth6->h_proto = htons(ETH_P_IPV6);
        iph6_t->version = 6;
        iph6_t->payload_len = htons(sizeof(*udph6_t));
        iph6_t->nexthdr = IPPROTO_UDP;
        iph6_t->hop_limit = 64;
        iph6_t->saddr.s6_addr[0] = 0x20;
        iph6_t->saddr.s6_addr[1] = 0x01;
        iph6_t->saddr.s6_addr[15] = 0x10;
        udph6_t->source = htons(12345);
        udph6_t->dest = htons(54321);
        udph6_t->len = htons(sizeof(*udph6_t));
        udph6_t->check = htons(0x1234);

        xdp_rodata_cfg.ndp_enabled = 1;
        xdp_rodata_cfg.my_ip6_cnt = RODATA_MAX_MY_IP6S;
        xdp_rodata_cfg.my_ip6_overflow = 0;
        for (u32 i = 0; i < RODATA_MAX_MY_IP6S; i++)
        {
            u8 addr[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (u8)(1 + i)};
            memcpy(&xdp_rodata_cfg.my_ip6s[i], addr, sizeof(addr));
        }

        // Hits rodata IPv6 slots (first and last).
        memcpy(&iph6_t->daddr, &xdp_rodata_cfg.my_ip6s[0], 16);
        assert(run(v6pkt, v6pkt_len) == XDP_PASS);
        memcpy(&iph6_t->daddr, &xdp_rodata_cfg.my_ip6s[RODATA_MAX_MY_IP6S - 1], 16);
        assert(run(v6pkt, v6pkt_len) == XDP_PASS);

        // Overflow (> RODATA_MAX_MY_IP6S) gates on map_ndp_enabled until map_my_ip6 is populated,
        // then falls back to map_my_ip6 instead of dropping.
        u8 extra_v6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99};
        memcpy(&iph6_t->daddr, extra_v6, 16);
        memcpy(&mock_my_ip6_entry, extra_v6, 16);
        mock_my_ip6_enabled = 1;
        assert(run(v6pkt, v6pkt_len) == XDP_DROP); // overflow flag still 0
        xdp_rodata_cfg.my_ip6_overflow = 1;
        mock_ndp_enabled_val = 0;
        iph6_t->daddr.s6_addr[15] = 0x9a;
        assert(run(v6pkt, v6pkt_len) == XDP_PASS); // startup window before map_ndp_enabled=1
        mock_ndp_enabled_val = 1;
        memcpy(&iph6_t->daddr, extra_v6, 16);
        assert(run(v6pkt, v6pkt_len) == XDP_PASS); // fallback hits map_my_ip6
        iph6_t->daddr.s6_addr[15] = 0x9a;
        assert(run(v6pkt, v6pkt_len) == XDP_DROP); // not in rodata nor map_my_ip6
        mock_ndp_enabled_val = 0;
        mock_my_ip6_enabled = 0;
#endif
        memset(&xdp_rodata_cfg, 0, sizeof(xdp_rodata_cfg));
    }
#endif
    // Dedicated pre-filter pure-SYN and ICMP/ICMPv6 rate limit regression tests.
    {
        mock_reset_allow_ip();
        mock_reset_syn_icmp_rl();
        filter = (filter_t){0};
        mock_time_ns = 100 * NANO_TO_SEC;

#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_TCP_SYN_GLOBAL_RL)
        // Build a valid pure SYN packet (doff=6, window=65535, sport=54321, dport=443).
        _Alignas(8) unsigned char syn_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + 24] = {0};
        unsigned char *syn_pkt = syn_buf + 2;
        struct ethhdr *s_eth = (void *)syn_pkt;
        struct iphdr *s_ip = (void *)(s_eth + 1);
        struct tcphdr *s_tcp = (void *)(s_ip + 1);
        size_t syn_len = sizeof(*s_eth) + sizeof(*s_ip) + 24;
        s_eth->h_proto = htons(ETH_P_IP);
        s_ip->version = 4;
        s_ip->ihl = 5;
        s_ip->ttl = 64;
        s_ip->tot_len = htons((u16)(sizeof(*s_ip) + 24));
        s_ip->protocol = IPPROTO_TCP;
        s_ip->saddr = htonl(0xc6336421); // 198.51.100.33
        s_ip->daddr = htonl(0xcb007101);
        s_tcp->source = htons(54321);
        s_tcp->dest = htons(443);
        s_tcp->doff = 6;
        s_tcp->syn = 1;
        s_tcp->window = htons(65535);

#ifdef ENABLE_TCP_SYN_IP_RL
        // 1. High established ACK rate (ip_pps = 5000) must NOT trip pure-SYN IP rate limit!
        //    Also verify pure SYN matching an allow_time > 0 rule does NOT populate map_allow
        //    or map_allow_ip (prevents Path A fixed-sport bypass and Path B shield minting).
        filter = (filter_t){.set = 1, .action = 1, .allow_time = 60, .tcp = {.enabled = 1, .do_dport_min = 1, .dport_min = 443, .do_dport_max = 1, .dport_max = 443}};
        mock_use_ip_stats = 1;
        mock_ip_stats.pps = 5000;
        mock_ip_stats.bps = 5000000;
        mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        assert(run(syn_pkt, syn_len) == XDP_PASS);
        mock_use_ip_stats = 0;
#ifdef ENABLE_ALLOW_CACHE
        assert(lookup(&map_allow_ip, &s_ip->saddr) == NULL);
        allow_key4_t syn_akey = {
            .src_ip = s_ip->saddr,
            .dst_ip = s_ip->daddr,
            .src_port = s_tcp->source,
            .dst_port = s_tcp->dest,
            .protocol = IPPROTO_TCP,
        };
        assert(lookup(&map_allow, &syn_akey) == NULL);
#endif

        // 2. Public allow rule (no src_ip): exceeding TCP_SYN_IP_MAX_PPS drops with
        //    DROP_TCP_SYN_IP_RL, blocks (not shielded by prior SYN), and logs syn_pps,
        //    even if the same 5-tuple was already in map_allow!
#ifdef ENABLE_ALLOW_CACHE
        u64 fake_allow_exp = mock_time_ns + 60 * NANO_TO_SEC;
        assert(update(&map_allow, &syn_akey, &(allow_value_t){.expires = fake_allow_exp, .generation = mock_generation, .admission_id = 42}, BPF_ANY) == 0);
#endif
        pps_rl_stats_t *syn_st = lookup(&map_syn_rl, &s_ip->saddr);
        assert(syn_st != NULL);
        syn_st->pps = TCP_SYN_IP_MAX_PPS;
        int prev_blocks = mock_block_updates;
        int prev_logs = mock_log_submits;
        u64 prev_syn_ip_cnt = counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_RL];
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_RL] == prev_syn_ip_cnt + 1);
#if TCP_SYN_IP_BLOCK_TIME > 0
        assert(mock_block_updates == prev_blocks + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_logs + 1);
        assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_TCP_SYN_IP_RL);
        assert(mock_log_event.ip_pps == TCP_SYN_IP_MAX_PPS + 1);
        assert(mock_log_event.src_port == s_tcp->source && mock_log_event.dst_port == s_tcp->dest);
#endif
#endif
        mock_reset_allow_ip();
#if (TCP_SYN_IP_COLD_MAX_PPS > 0) && (TCP_SYN_IP_COLD_MAX_PPS < TCP_SYN_IP_MAX_PPS)
        // 2-cold. Cold-IP dual-tier SYN RL: unshielded stranger exceeding TCP_SYN_IP_COLD_MAX_PPS
        //         (but <= TCP_SYN_IP_MAX_PPS) is drop-only (no false ban on cold-start burst),
        //         while a shielded peer (in map_allow_ip) passes up to TCP_SYN_IP_MAX_PPS.
        syn_st->pps = TCP_SYN_IP_COLD_MAX_PPS;
        prev_blocks = mock_block_updates;
        u64 prev_syn_soft_cnt = counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_SOFT];
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_SOFT] == prev_syn_soft_cnt + 1);
        assert(mock_block_updates == prev_blocks);
        u64 warm_exp = mock_time_ns + 60 * NANO_TO_SEC;
        assert(update(&map_allow_ip, &s_ip->saddr, &(shield_value_t){.inbound = {.expires = warm_exp, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
        syn_st->pps = TCP_SYN_IP_COLD_MAX_PPS;
        assert(run(syn_pkt, syn_len) == XDP_PASS);
        mock_reset_allow_ip();
#endif
#if defined(ENABLE_ALLOW_CACHE) && (TCP_SYN_IP_BLOCK_TIME > 0) && (TCP_SYN_IP_SHIELD_REVOKE_PPS > TCP_SYN_IP_MAX_PPS)
        // 2a. Two-tier shield handling for per-IP pure-SYN RL:
        //     - Moderate burst (TCP_SYN_IP_MAX_PPS..SHIELD_REVOKE_PPS): drop excess SYN, keep shield;
        //     - Blatant flood (> SHIELD_REVOKE_PPS): revoke shield and ban into map_block.
        u64 syn_shield_exp = mock_time_ns + 60 * NANO_TO_SEC;
        assert(update(&map_allow_ip, &s_ip->saddr, &(shield_value_t){.inbound = {.expires = syn_shield_exp, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
        syn_st->pps = TCP_SYN_IP_MAX_PPS;
        prev_blocks = mock_block_updates;
        u64 shield_soft = counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_SOFT];
        u64 shield_hard = counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_RL];
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_SOFT] == shield_soft + 1);
        assert(counters.cnt[XDP_REASON_DROP_TCP_SYN_IP_RL] == shield_hard);
        assert(mock_block_updates == prev_blocks);
        assert(lookup(&map_allow_ip, &s_ip->saddr) != NULL);

        syn_st->pps = TCP_SYN_IP_SHIELD_REVOKE_PPS;
        mock_block_failure = 1;
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(!lookup(&map_allow_ip, &s_ip->saddr));
        assert(counters.ban_full);
        mock_block_failure = 0;
        prev_blocks = mock_block_updates;
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(mock_block_updates == prev_blocks + 1);
        assert(lookup(&map_allow_ip, &s_ip->saddr) == NULL);
#endif
        // 2b. Explicit src_ip whitelist rule MUST exempt the peer from per-IP pure-SYN RL.
        filter = (filter_t){.set = 1, .action = 1, .ip = {.do_src_ip = 1, .src_ip = s_ip->saddr, .src_cidr = 32}};
        syn_st->pps = TCP_SYN_IP_MAX_PPS + 100;
        prev_blocks = mock_block_updates;
        assert(run(syn_pkt, syn_len) == XDP_PASS);
        assert(mock_block_updates == prev_blocks);
        filter = (filter_t){0};
#endif

#ifdef ENABLE_TCP_SYN_GLOBAL_RL
        // 3. Spoofed-source SYN flood hitting TCP_SYN_GLOBAL_MAX_PPS drops WITHOUT banning.
        mock_reset_syn_icmp_rl();
        mock_syn_global_rl.pps = TCP_SYN_GLOBAL_MAX_PPS;
        mock_syn_global_rl.next_update = mock_time_ns + NANO_TO_SEC;
        s_ip->saddr = htonl(0xc6336422);
        int prev_g_blocks = mock_block_updates;
        u64 prev_syn_g_cnt = counters.cnt[XDP_REASON_DROP_TCP_SYN_GLOBAL_RL];
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_SYN_GLOBAL_RL] == prev_syn_g_cnt + 1);
        assert(mock_block_updates == prev_g_blocks);
        // Once saturated (> TCP_SYN_GLOBAL_MAX_PPS), subsequent drops stay read-only (no further increment).
        u64 sat_syn_pps = mock_syn_global_rl.pps;
        assert(sat_syn_pps == TCP_SYN_GLOBAL_MAX_PPS + 1);
        assert(run(syn_pkt, syn_len) == XDP_DROP);
        assert(mock_syn_global_rl.pps == sat_syn_pps);
#endif
#endif

#if defined(ENABLE_ICMP_IP_RL) || defined(ENABLE_ICMP_GLOBAL_RL)
        // Build a valid ICMPv4 Echo Request (type=8, code=0).
        mock_reset_syn_icmp_rl();
        _Alignas(8) unsigned char ic_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct icmphdr)] = {0};
        unsigned char *ic_pkt = ic_buf + 2;
        struct ethhdr *ic_eth = (void *)ic_pkt;
        struct iphdr *ic_ip = (void *)(ic_eth + 1);
        struct icmphdr *ic_h = (void *)(ic_ip + 1);
        size_t ic_len = sizeof(*ic_eth) + sizeof(*ic_ip) + sizeof(*ic_h);
        ic_eth->h_proto = htons(ETH_P_IP);
        ic_ip->version = 4;
        ic_ip->ihl = 5;
        ic_ip->ttl = 64;
        ic_ip->tot_len = htons((u16)(sizeof(*ic_ip) + sizeof(*ic_h)));
        ic_ip->protocol = IPPROTO_ICMP;
        ic_ip->saddr = htonl(0xc6336431);
        ic_ip->daddr = htonl(0xcb007101);
        ic_h->type = 8;
        ic_h->code = 0;

#ifdef ENABLE_ICMP_IP_RL
        assert(run(ic_pkt, ic_len) == XDP_PASS);
        pps_rl_stats_t *ic_st = lookup(&map_icmp_rl, &ic_ip->saddr);
        assert(ic_st != NULL);
        ic_st->pps = ICMP_IP_MAX_PPS;
        int prev_ic_blocks = mock_block_updates;
        int prev_ic_logs = mock_log_submits;
        u64 prev_ic_cnt = counters.cnt[XDP_REASON_DROP_ICMP_IP_RL];
        assert(run(ic_pkt, ic_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_ICMP_IP_RL] == prev_ic_cnt + 1);
#if ICMP_IP_BLOCK_TIME > 0
        assert(mock_block_updates == prev_ic_blocks + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_ic_logs + 1);
        assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_ICMP_IP_RL);
        assert(mock_log_event.ip_pps == ICMP_IP_MAX_PPS + 1);
#endif
#else
        assert(mock_block_updates == prev_ic_blocks);
        (void)prev_ic_logs;
#endif
        // Explicit src_ip whitelist rule MUST exempt the peer from per-IP ICMP RL.
        filter = (filter_t){.set = 1, .action = 1, .ip = {.do_src_ip = 1, .src_ip = ic_ip->saddr, .src_cidr = 32}};
        ic_st->pps = ICMP_IP_MAX_PPS + 100;
        prev_ic_blocks = mock_block_updates;
        assert(run(ic_pkt, ic_len) == XDP_PASS);
        assert(mock_block_updates == prev_ic_blocks);
        filter = (filter_t){0};
#endif

#ifdef ENABLE_ICMP_GLOBAL_RL
        mock_reset_syn_icmp_rl();
        mock_icmp_global_rl[0].pps = ICMP_GLOBAL_MAX_PPS;
        mock_icmp_global_rl[0].next_update = mock_time_ns + NANO_TO_SEC;
        ic_ip->saddr = htonl(0xc6336432);
        int prev_icg_blocks = mock_block_updates;
        u64 prev_icg_cnt = counters.cnt[XDP_REASON_DROP_ICMP_ECHO_RL];
        assert(run(ic_pkt, ic_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_ICMP_ECHO_RL] == prev_icg_cnt + 1);
        assert(mock_block_updates == prev_icg_blocks);
        // Once saturated (> ICMP_GLOBAL_MAX_PPS), subsequent drops stay read-only (no further increment).
        u64 sat_ic_pps = mock_icmp_global_rl[0].pps;
        assert(sat_ic_pps == ICMP_GLOBAL_MAX_PPS + 1);
        assert(run(ic_pkt, ic_len) == XDP_DROP);
        assert(mock_icmp_global_rl[0].pps == sat_ic_pps);

        // Saturated ICMP Echo bucket [0] MUST NOT starve IPv4 PMTUD (Type 3 Code 4, bucket [1])!
        {
            _Alignas(8) unsigned char pmtud_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + 40] = {0};
            unsigned char *pmtud_pkt = pmtud_buf + 2;
            struct ethhdr *pm_eth = (void *)pmtud_pkt;
            struct iphdr *pm_ip = (void *)(pm_eth + 1);
            struct icmphdr *pm_ic = (void *)(pm_ip + 1);
            struct iphdr *pm_inner = (void *)(pm_ic + 1);
            size_t pm_len = sizeof(*pm_eth) + sizeof(*pm_ip) + 36;
            pm_eth->h_proto = htons(ETH_P_IP);
            pm_ip->version = 4;
            pm_ip->ihl = 5;
            pm_ip->ttl = 64;
            pm_ip->protocol = IPPROTO_ICMP;
            pm_ip->tot_len = htons(sizeof(*pm_ip) + 36);
            pm_ip->saddr = htonl(0xc6336433);
            pm_ip->daddr = htonl(0xcb007101);
            pm_ic->type = 3;
            pm_ic->code = 4;
            pm_inner->version = 4;
            pm_inner->ihl = 5;
            pm_inner->saddr = pm_ip->daddr;
            pm_inner->protocol = IPPROTO_TCP;
            u16 *pm_ports = (u16 *)(pm_inner + 1);
            // Zero quoted TCP ports must be rejected as DROP_ICMP4_INVALID.
            {
                u64 inv0 = counters.cnt[XDP_REASON_DROP_ICMP4_INVALID];
                assert(run(pmtud_pkt, pm_len) == XDP_DROP);
                assert(counters.cnt[XDP_REASON_DROP_ICMP4_INVALID] == inv0 + 1);
            }
            pm_ports[0] = htons(443);
            pm_ports[1] = htons(54321);
            assert(run(pmtud_pkt, pm_len) == XDP_PASS);
            assert(mock_icmp_global_rl[1].pps == 1);
            // The quoted IPv4 options cannot replace the first eight data bytes.
            pm_inner->ihl = 6;
            u64 invalid = counters.cnt[XDP_REASON_DROP_ICMP4_INVALID];
            assert(run(pmtud_pkt, pm_len + 4) == XDP_DROP); // padding beyond outer tot_len
            assert(counters.cnt[XDP_REASON_DROP_ICMP4_INVALID] == invalid + 1);
            assert(mock_icmp_global_rl[1].pps == 1);
            pm_ip->tot_len = htons(sizeof(*pm_ip) + 40);
            pm_len += 4;
            assert(run(pmtud_pkt, pm_len) == XDP_PASS);
            // Saturating ICMP Error bucket [1] drops with DROP_ICMP_ERR_RL.
            mock_icmp_global_rl[1].pps = ICMP_GLOBAL_MAX_PPS;
            u64 prev_ic_err = counters.cnt[XDP_REASON_DROP_ICMP_ERR_RL];
            assert(run(pmtud_pkt, pm_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ICMP_ERR_RL] == prev_ic_err + 1);
        }

#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
        // NDP (ICMPv6 Type 135 NS) MUST be exempt even when global ICMP bucket is full!
        _Alignas(8) unsigned char ndp_buf[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + 24] = {0};
        unsigned char *ndp_pkt = ndp_buf + 2;
        struct ethhdr *ndp_eth = (void *)ndp_pkt;
        struct ipv6hdr *ndp_ip6 = (void *)(ndp_eth + 1);
        struct icmp6hdr *ndp_h = (void *)(ndp_ip6 + 1);
        size_t ndp_len = sizeof(*ndp_eth) + sizeof(*ndp_ip6) + 24;
        ndp_eth->h_proto = htons(ETH_P_IPV6);
        ndp_ip6->version = 6;
        ndp_ip6->payload_len = htons(24);
        ndp_ip6->nexthdr = IPPROTO_ICMPV6;
        ndp_ip6->hop_limit = 255;
        ndp_ip6->saddr.s6_addr[0] = 0xfe;
        ndp_ip6->saddr.s6_addr[1] = 0x80;
        ndp_ip6->saddr.s6_addr[15] = 0x01;
        ndp_ip6->daddr.s6_addr[0] = 0xff;
        ndp_ip6->daddr.s6_addr[1] = 0x02;
        ndp_ip6->daddr.s6_addr[15] = 0x02;
        ndp_h->icmp6_type = 135;
        ndp_h->icmp6_code = 0;
        assert(run(ndp_pkt, ndp_len) == XDP_PASS);
#endif
#endif
        mock_reset_syn_icmp_rl();
#endif
    }

#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
    {
        // Inbound non-SYN TCP socket validation + SYN cookie synergy (IPv4 & IPv6).
        filter = (filter_t){.set = 1, .action = 1, .allow_time = 60,
                            .tcp = {.enabled = 1, .do_dport_min = 1, .dport_min = 443,
                                    .do_dport_max = 1, .dport_max = 443}};
        mock_reset_allow_ip();
        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_LISTEN;
        mock_syncookie_ret = -1;
        mock_syncookie_calls = 0;

        _Alignas(8) unsigned char ack_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr) + 4] = {0};
        unsigned char *ack_pkt = ack_buf + 2;
        struct ethhdr *ack_eth = (void *)ack_pkt;
        struct iphdr *ack_ip = (void *)(ack_eth + 1);
        struct tcphdr *ack_tcp = (void *)(ack_ip + 1);
        size_t ack_len = sizeof(*ack_eth) + sizeof(*ack_ip) + sizeof(*ack_tcp);

        ack_eth->h_proto = htons(ETH_P_IP);
        ack_ip->version = 4;
        ack_ip->ihl = 5;
        ack_ip->ttl = 64;
        ack_ip->protocol = IPPROTO_TCP;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + sizeof(*ack_tcp));
        ack_ip->saddr = htonl(0xc6336455);
        ack_ip->daddr = htonl(0xcb007101);
        ack_tcp->source = htons(54321);
        ack_tcp->dest = htons(443);
        ack_tcp->doff = 5;
        ack_tcp->ack = 1;
        ack_tcp->window = htons(1024);

        // A non-minimal IPv4 header shifts the ports and precludes the cookie helper.
        _Alignas(8) unsigned char options_buf[sizeof(ack_buf)];
        memcpy(options_buf, ack_buf, sizeof(ack_buf));
        struct iphdr *options_ip = (void *)(options_buf + 2 + sizeof(*ack_eth));
        options_ip->ihl = 6;
        options_ip->tot_len = htons(24 + sizeof(*ack_tcp));
        memset(options_ip + 1, 1, 4); // Four NOPs.
        memcpy((u8 *)options_ip + 24, ack_tcp, sizeof(*ack_tcp));
        int lookups_before_options = mock_lookup_calls;
#ifdef ENABLE_TCP_JUNK_FILTER
        assert(run(options_buf + 2, ack_len + 4) == XDP_DROP);
        assert(mock_lookup_calls == lookups_before_options && mock_syncookie_calls == 0);
#else
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        memset(&mock_tcp_no_sock_global_rl, 0, sizeof(mock_tcp_no_sock_global_rl));
        assert(run(options_buf + 2, ack_len + 4) == XDP_PASS);
#else
        assert(run(options_buf + 2, ack_len + 4) == XDP_DROP);
#endif
        assert(mock_lookup_calls == lookups_before_options + 1 && mock_syncookie_calls == 0);
        assert(mock_last_tuple.ipv4.sport == ack_tcp->source && mock_last_tuple.ipv4.dport == ack_tcp->dest);
#endif

        // 1. Small-volume orphan ACK/PSH+ACK to LISTEN socket:
        //    - When TCP_NO_SOCK_PASS_MAX_PPS > 0: PASS to kernel for 1-RTT RST, but NEVER populate allow_cache!
        //    - When TCP_NO_SOCK_PASS_MAX_PPS == 0: DROP immediately (TCP_NO_SOCK).
        u64 prev_nosock = counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK];
        int prev_releases = mock_sock_releases;
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        memset(&mock_tcp_no_sock_global_rl, 0, sizeof(mock_tcp_no_sock_global_rl));
        ack_tcp->psh = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK] == prev_nosock);
        assert(mock_syncookie_calls == 1);
        assert(mock_sock_releases == prev_releases + 1);
        assert(lookup(&map_allow_ip, &ack_ip->saddr) == NULL);

        // Once global orphan ACK budget is exhausted, further orphan ACKs are dropped (read-only saturation).
        mock_tcp_no_sock_global_rl.pps = TCP_NO_SOCK_PASS_MAX_PPS;
        mock_tcp_no_sock_global_rl.next_update = mock_time_ns + NANO_TO_SEC;
        assert(run(ack_pkt, ack_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK] == prev_nosock + 1);
        assert(lookup(&map_allow_ip, &ack_ip->saddr) == NULL);
        u64 sat_nosock_pps = mock_tcp_no_sock_global_rl.pps;
        assert(sat_nosock_pps == TCP_NO_SOCK_PASS_MAX_PPS + 1);
        assert(run(ack_pkt, ack_len) == XDP_DROP);
        assert(mock_tcp_no_sock_global_rl.pps == sat_nosock_pps);

        // Explicit src_ip whitelist rule MUST skip inbound socket check completely (passes ACK and
        // RST without calling bpf_skc_lookup_tcp, and populates allow_cache — e.g. for PREROUTING REDIRECT).
        filter.ip.do_src_ip = 1;
        filter.ip.src_ip = ack_ip->saddr;
        filter.ip.src_cidr = 32;
        int rel_before_wl = mock_sock_releases;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(mock_sock_releases == rel_before_wl);
#ifdef ENABLE_ALLOW_CACHE
        assert(lookup(&map_allow_ip, &ack_ip->saddr) != NULL);
#else
        assert(lookup(&map_allow_ip, &ack_ip->saddr) == NULL);
#endif
        mock_reset_allow_ip();
        ack_tcp->psh = 0;
        ack_tcp->ack = 0;
        ack_tcp->rst = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(mock_sock_releases == rel_before_wl);
        mock_reset_allow_ip();
        ack_tcp->rst = 0;
        ack_tcp->ack = 1;
        filter.ip.do_src_ip = 0;
        filter.ip.src_ip = 0;
        filter.ip.src_cidr = 0;
#else
        assert(run(ack_pkt, ack_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK] == prev_nosock + 1);
        assert(mock_syncookie_calls == 1);
        assert(mock_sock_releases == prev_releases + 1);
        assert(lookup(&map_allow_ip, &ack_ip->saddr) == NULL);
#endif

        // 2. Orphan RST to LISTEN socket -> ALWAYS DROP without calling bpf_tcp_check_syncookie.
        ack_tcp->ack = 0;
        ack_tcp->rst = 1;
        int sc_before_rst = mock_syncookie_calls;
        prev_nosock = counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK];
        assert(run(ack_pkt, ack_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK] == prev_nosock + 1);
        assert(mock_syncookie_calls == sc_before_rst);

        // A valid SYN cookie and half-open sockets may pass, without either cache.
        filter.log = 1;
#ifdef ENABLE_FILTER_LOGGING
        int before_logs = mock_log_submits;
#endif
        u64 before_filter = counters.cnt[XDP_REASON_ALLOW_FILTER];
        ack_tcp->rst = 0;
        ack_tcp->ack = 1;
        mock_syncookie_ret = 0;
        int sc_before_valid = mock_syncookie_calls;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(mock_syncookie_calls == sc_before_valid + 1);
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);
        assert(counters.cnt[XDP_REASON_ALLOW_FILTER] == before_filter + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == before_logs + 1);
        assert(mock_log_event.flags == (FILTER_LOG_FLAG_RULE_SNAPSHOT | FILTER_LOG_FLAG_RULE_ALLOW));
#endif
        // A port-only rule or a catch-all IPv4 /0 is not a source whitelist.
        filter.ip.do_src_ip = 1;
        filter.ip.src_cidr = 0;
        const int pass_only[] = {BPF_TCP_NEW_SYN_RECV, BPF_TCP_SYN_RECV, BPF_TCP_TIME_WAIT,
                           BPF_TCP_FIN_WAIT1, BPF_TCP_FIN_WAIT2, BPF_TCP_CLOSE_WAIT,
                           BPF_TCP_LAST_ACK, BPF_TCP_CLOSING, BPF_TCP_CLOSE, BPF_TCP_SYN_SENT};
        mock_syncookie_ret = -1;
        for (size_t i = 0; i < sizeof(pass_only) / sizeof(pass_only[0]); i++)
        {
            prev_releases = mock_sock_releases;
            mock_sock.state = pass_only[i];
            assert(run(ack_pkt, ack_len) == XDP_PASS);
            assert(!mock_allow[0].used && !mock_allow_ip[0].used);
            assert(mock_sock_releases == prev_releases + 1);
        }
        filter.ip.do_src_ip = 0;
        mock_sock.state = BPF_TCP_ESTABLISHED;
        ack_tcp->rst = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);
        ack_tcp->rst = 0;
        ack_tcp->fin = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);
        ack_tcp->fin = 0;
        fallback = (filter_t){.set = 1, .action = 0, .block_time = 2, .config_idx = 1};
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(mock_syncookie_calls == sc_before_valid + 1);
        int prev_lookups = mock_lookup_calls;
#ifdef ENABLE_ALLOW_CACHE
        assert(mock_allow[0].used && mock_allow_ip[0].used);
        int prev_rules = mock_filter_lookups;
        u64 prev_hits = counters.cnt[XDP_REASON_ALLOW_CACHE];
        // Even after the socket closes, a healthy cache hit skips rules and socket checks.
        mock_has_sock = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        mock_has_sock = 1;
        assert(mock_lookup_calls == prev_lookups && mock_filter_lookups == prev_rules);
        assert(counters.cnt[XDP_REASON_ALLOW_CACHE] == prev_hits + 1);

        // Same policy, two connections. Re-admission after a short ban must
        // never restore the unexpired tuple of the previous grant.
        u64 first_id = mock_allow[0].val.admission_id;
        assert(first_id && mock_allow_ip[0].val.inbound.admission_id == first_id);
        // A grant in transition cannot serve hits or accept another writer.
        // A shorter TTL on a second connection cannot shorten the grant.
        allow_value_t shorter = mock_allow[0].val;
        shorter.expires--;
        shorter.admission_id = 0;
        u64 saved_expiry = mock_allow_ip[0].val.inbound.expires;
        assert(touch_inbound_shield(&map_allow_ip, &ack_ip->saddr, mock_time_ns, &shorter) == first_id);
        assert(mock_allow_ip[0].val.inbound.expires == saved_expiry);
        mock_allow_ip[0].val.inbound.generation = ALLOW_GENERATION_BUSY;
        assert(!tcp_grant_matches(&mock_allow[0].val, &mock_allow_ip[0].val, mock_time_ns));
        assert(!touch_inbound_shield(&map_allow_ip, &ack_ip->saddr, mock_time_ns, &shorter));
        mock_allow_ip[0].val.inbound.generation = mock_generation;
        mock_allow_ip[0].val.inbound.admission_id = 0;
        assert(!tcp_grant_matches(&mock_allow[0].val, &mock_allow_ip[0].val, mock_time_ns));
        assert(!shield_valid(&mock_allow_ip[0].val, mock_time_ns));
        mock_allow_ip[0].val.inbound.admission_id = first_id;
        int bans_before = mock_block_updates;
        ack_tcp->source = htons(54322);
        ack_tcp->dest = htons(8443);
        assert(run(ack_pkt, ack_len) == XDP_DROP && mock_block_updates == bans_before + 1);
        assert(!mock_allow_ip[0].used && mock_allow[0].used);
        blocked = 1;
        expires = mock_time_ns + 2 * NANO_TO_SEC;
        ack_tcp->dest = htons(443);
        ack_tcp->source = htons(54321);
        assert(run(ack_pkt, ack_len) == XDP_DROP);
        mock_time_ns += 3 * NANO_TO_SEC;
        ack_tcp->source = htons(54323);
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        blocked = 0; // TCP re-admission succeeded with the expired key still present.
        u64 second_id = mock_allow_ip[0].val.inbound.admission_id;
        assert(second_id && first_id != second_id);
        ack_tcp->source = htons(54321);
        mock_has_sock = 0;
        prev_hits = counters.cnt[XDP_REASON_ALLOW_CACHE];
        prev_rules = mock_filter_lookups;
        prev_lookups = mock_lookup_calls;
        (void)run(ack_pkt, ack_len);
        assert(counters.cnt[XDP_REASON_ALLOW_CACHE] == prev_hits && !mock_allow[0].used);
        assert(mock_filter_lookups > prev_rules && mock_lookup_calls > prev_lookups);
        mock_has_sock = 1;
        mock_time_ns += NANO_TO_SEC;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(mock_allow[0].val.admission_id == second_id);
        assert(mock_allow_ip[0].val.inbound.expires == mock_allow[0].val.expires);
        fallback = (filter_t){0};

        // Simulate a switch while reading an old bank. Even a matched
        // blocking rule must cause no persistent side effects in this case.
        mock_generation++;
        switch_during_scan = 1;
        filter.action = 0;
        u16 saved_block_time = filter.block_time;
        filter.block_time = 60;
        int saved_blocks = mock_block_updates;
        u64 switched = counters.cnt[XDP_REASON_DROP_POLICY_SWITCH];
        assert(run(ack_pkt, ack_len) == XDP_DROP && !switch_during_scan);
        assert(counters.cnt[XDP_REASON_DROP_POLICY_SWITCH] == switched + 1);
        assert(mock_block_updates == saved_blocks);
        filter.block_time = saved_block_time;

        // Publishing a DROP retires the cached tuple and shield logically, without a sweep.
        mock_generation++;
        filter.action = 0;
        assert(!has_allow_ip_shield(ack_ip, NULL, NULL, mock_time_ns));
        assert(run(ack_pkt, ack_len) == XDP_DROP);
        filter.action = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(mock_allow[0].val.generation == mock_generation);
        assert(mock_allow[0].val.admission_id != second_id);
        assert(mock_allow[0].val.admission_id == mock_allow_ip[0].val.inbound.admission_id);
        assert(mock_allow_ip[0].val.inbound.generation == mock_generation);
#ifndef ENABLE_TCP_JUNK_FILTER
        ack_tcp->ack = 0;
        ack_tcp->syn = ack_tcp->rst = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_allow[0].used);
        ack_tcp->rst = 0;
        ack_tcp->fin = 1;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_allow[0].used);
        ack_tcp->syn = ack_tcp->fin = 0;
        ack_tcp->ack = 1;
#endif

        // A new SYN on the same tuple must not let its handshake ACK inherit
        // an old fast path. Keep the shared shield and unrelated flows intact.
        allow_key4_t old_key = mock_allow[0].key, other_key = old_key;
        other_key.src_port = htons(54320);
        u64 old_exp = mock_allow[0].val.expires;
        assert(update(&map_allow, &other_key, &mock_allow[0].val, BPF_ANY) == 0);
        mock_sock.state = BPF_TCP_LISTEN;
        ack_tcp->syn = 1;
        ack_tcp->ack = 0;
        ack_tcp->doff = 6;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + 24);
        assert(run(ack_pkt, ack_len + 4) == XDP_PASS);
        assert(lookup(&map_allow, &old_key) == NULL);
        assert(lookup(&map_allow, &other_key) != NULL);
        assert(mock_allow_ip[0].used && mock_allow_ip[0].val.inbound.expires == old_exp);

        // An explicit source ALLOW skips the socket check, but must also retire the old tuple.
        assert(update(&map_allow, &old_key, lookup(&map_allow, &other_key), BPF_ANY) == 0);
        filter.ip.do_src_ip = 1;
        filter.ip.src_ip = ack_ip->saddr;
        filter.ip.src_cidr = 32;
        prev_lookups = mock_lookup_calls;
        assert(run(ack_pkt, ack_len + 4) == XDP_PASS && mock_lookup_calls == prev_lookups);
        assert(!lookup(&map_allow, &old_key) && lookup(&map_allow, &other_key));
        assert(mock_allow_ip[0].used && mock_allow_ip[0].val.inbound.expires == old_exp);
        filter.ip.do_src_ip = 0;
        ack_tcp->syn = 0;
        ack_tcp->ack = 1;
        ack_tcp->doff = 5;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + sizeof(*ack_tcp));
        mock_sock.state = BPF_TCP_NEW_SYN_RECV;
        prev_lookups = mock_lookup_calls;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_lookup_calls == prev_lookups + 1);
        assert(lookup(&map_allow, &old_key) == NULL);
        assert(mock_allow_ip[0].used && mock_allow_ip[0].val.inbound.expires == old_exp);
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(run(ack_pkt, ack_len) == XDP_PASS && lookup(&map_allow, &old_key));

#if ALLOW_CACHE_MAX_FLOW_BPS > 0 && ALLOW_CACHE_MAX_IP_BPS > 0
        // Equality still hits. Flow excess evicts only this tuple, whereas
        // source excess retires the inbound grant (tested below for PPS).
        mock_use_flow_stats = mock_use_ip_stats = 1;
        mock_flow_stats = (cl_stats_t){.bps = ALLOW_CACHE_MAX_FLOW_BPS - ack_len, .next_update = mock_time_ns + NANO_TO_SEC};
        mock_ip_stats = (cl_stats_t){.bps = ALLOW_CACHE_MAX_IP_BPS - ack_len, .next_update = mock_time_ns + NANO_TO_SEC};
        prev_rules = mock_filter_lookups;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_filter_lookups == prev_rules);
        mock_use_ip_stats = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_filter_lookups > prev_rules);
        assert(!lookup(&map_allow, &old_key) && mock_allow_ip[0].val.inbound.expires);
        mock_use_flow_stats = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS && lookup(&map_allow, &old_key));
#endif
#if ALLOW_CACHE_MAX_FLOW_PPS > 0
        // Exactly at the limit is a hit. Above it, re-scan even when an ALLOW
        // rule still matches, keeping the shared grant and unrelated tuple.
        mock_use_flow_stats = 1;
        mock_flow_stats = (cl_stats_t){.pps = ALLOW_CACHE_MAX_FLOW_PPS - 1, .next_update = mock_time_ns + NANO_TO_SEC};
        prev_rules = mock_filter_lookups;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_filter_lookups == prev_rules);
        assert(mock_flow_stats.pps == ALLOW_CACHE_MAX_FLOW_PPS);
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_filter_lookups > prev_rules);
        assert(!lookup(&map_allow, &old_key) && mock_allow_ip[0].val.inbound.expires);
        mock_flow_stats = (cl_stats_t){0};
        mock_sock.state = BPF_TCP_SYN_RECV;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(!lookup(&map_allow, &old_key) && mock_allow_ip[0].val.inbound.expires);
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(lookup(&map_allow, &old_key) && mock_allow_ip[0].val.inbound.expires);
        allow_value_t *other = lookup(&map_allow, &other_key);
        assert(other && other->admission_id == mock_allow_ip[0].val.inbound.admission_id);
        u64 old_ports = ((u64)other_key.protocol << 32) | ((u64)other_key.dst_port << 16) | other_key.src_port;
        assert(allow_cache_check4(other_key.src_ip, other_key.dst_ip, cache_request(old_ports, ALLOW_CACHE_LOOKUP), mock_time_ns, 0));
        assert(lookup(&map_allow, &other_key));
        mock_use_flow_stats = 0;
#if ALLOW_CACHE_MAX_IP_PPS > 0
        // Source-wide pressure retires both connections. Re-admission
        // under the same policy must not validate the previous sibling.
        u64 shared_id = other->admission_id;
        mock_use_ip_stats = 1;
        mock_ip_stats = (cl_stats_t){.pps = ALLOW_CACHE_MAX_IP_PPS, .next_update = mock_time_ns + NANO_TO_SEC};
        assert(run(ack_pkt, ack_len) == XDP_PASS && !mock_allow_ip[0].val.inbound.expires);
        mock_use_ip_stats = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_allow_ip[0].val.inbound.expires);
        assert(shared_id != mock_allow_ip[0].val.inbound.admission_id);
        assert(!allow_cache_check4(other_key.src_ip, other_key.dst_ip, cache_request(old_ports, ALLOW_CACHE_LOOKUP), mock_time_ns, 0));
#endif
#endif
#if ALLOW_CACHE_MAX_FLOW_BPS > 0
        // Rate DROP before service ALLOW. Cache a fresh tuple under this
        // policy, then reach the inclusive hard threshold in one packet.
        mock_generation++;
        fallback = filter;
        filter = (filter_t){.set = 1, .block_time = 120, .do_flow_bps = 1,
                            .flow_bps = 2ULL * ALLOW_CACHE_MAX_FLOW_BPS};
        assert(run(ack_pkt, ack_len) == XDP_PASS && lookup(&map_allow, &old_key));
        mock_use_flow_stats = 1;
        mock_flow_stats = (cl_stats_t){.bps = filter.flow_bps - ack_len, .next_update = mock_time_ns + NANO_TO_SEC};
        saved_blocks = mock_block_updates;
        assert(run(ack_pkt, ack_len) == XDP_DROP && mock_block_updates == saved_blocks + 1);
        assert(!lookup(&map_allow, &old_key) && !mock_allow_ip[0].used);
        mock_use_flow_stats = 0;
        filter = fallback;
        fallback = (filter_t){0};
#endif
#else
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_lookup_calls == prev_lookups + 1);
#endif
#if defined(ENABLE_ALLOW_CACHE) && ALLOW_CACHE_MAX_IP_PPS > 0
        // A different tuple can exceed the source budget without a cache hit.
        mock_time_ns += 2 * NANO_TO_SEC;
        mock_reset_allow_ip();
        mock_use_ip_stats = 1;
        mock_ip_stats = (cl_stats_t){.pps = ALLOW_CACHE_MAX_IP_PPS, .next_update = mock_time_ns + NANO_TO_SEC};
        shield_value_t trust = {.inbound = {.expires = mock_time_ns + NANO_TO_SEC, .generation = mock_generation, .admission_id = 42}};
        assert(!update(&map_allow_ip, &ack_ip->saddr, &trust, BPF_ANY));
        filter.ip.do_src_ip = 1;
        filter.ip.src_cidr = 32;
        filter.ip.src_ip = ack_ip->saddr;
        filter.allow_time = 0;
#ifdef ENABLE_FILTER_LOGGING
        int sampled = mock_log_submits;
#endif
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_allow_ip[0].val.inbound.expires);
        assert(run(ack_pkt, ack_len) == XDP_PASS && mock_allow_ip[0].val.inbound.expires);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == sampled + 1);
#endif
        filter.allow_time = 60;
        filter.ip.do_src_ip = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(!mock_allow_ip[0].val.inbound.expires && !mock_allow[0].used);
        assert(!update(&map_allow_ip, &ack_ip->saddr, &trust, BPF_ANY));
        struct tcphdr saved = *ack_tcp;
        ack_tcp->ack = 0;
        ack_tcp->syn = 1;
        ack_tcp->doff = 6;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + 24);
        mock_sock.state = BPF_TCP_LISTEN;
#ifdef ENABLE_ABUSE_STRIKES
        mock_reset_abuse();
#endif
        assert(run(ack_pkt, ack_len + 4) == XDP_PASS && !mock_allow_ip[0].val.inbound.expires);
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(!update(&map_allow_ip, &ack_ip->saddr, &trust, BPF_ANY));
        struct icmphdr *echo = (void *)ack_tcp;
        *echo = (struct icmphdr){.type = ICMP_ECHO};
        ack_ip->protocol = IPPROTO_ICMP;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + sizeof(*echo));
        assert(run(ack_pkt, sizeof(*ack_eth) + sizeof(*ack_ip) + sizeof(*echo)) == XDP_PASS);
        assert(!mock_allow_ip[0].val.inbound.expires);
        *ack_tcp = saved;
        ack_ip->protocol = IPPROTO_TCP;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + sizeof(*ack_tcp));
        mock_use_ip_stats = 0;
#endif
        // An established socket alone does not authorize either map.
        mock_reset_allow_ip();
        filter.allow_time = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);
        filter.allow_time = 60;
        filter.set = 0;
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);
        filter.set = 1;

        // A closed service port shares the exhausted LISTEN budget.
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        mock_tcp_no_sock_global_rl.pps = TCP_NO_SOCK_PASS_MAX_PPS;
        mock_tcp_no_sock_global_rl.next_update = mock_time_ns + NANO_TO_SEC;
#endif
        mock_reset_allow_ip();
        mock_has_sock = 0;
#ifdef ENABLE_PORT_SCAN_STRIKES
        mock_reset_port_scan();
#endif
        prev_nosock = counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK];
        assert(run(ack_pkt, ack_len) == XDP_DROP);
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        mock_tcp_no_sock_global_rl.pps = 0;
#endif
        ack_tcp->rst = 1;
        assert(run(ack_pkt, ack_len) == XDP_DROP); // RST+ACK
        ack_tcp->ack = 0;
        assert(run(ack_pkt, ack_len) == XDP_DROP); // RST
        assert(counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK] == prev_nosock + 3);
        ack_tcp->rst = 0;
        ack_tcp->syn = 1;
        ack_tcp->doff = 6;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + 24);
        assert(run(ack_pkt, ack_len + 4) == XDP_PASS);
        ack_tcp->syn = 0;
        ack_tcp->ack = 1;
        ack_tcp->doff = 5;
        ack_ip->tot_len = htons(sizeof(*ack_ip) + 20);
        filter.set = 0; // Default PASS also enforces the orphan policy.
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        assert(mock_tcp_no_sock_global_rl.pps == 0);
        mock_tcp_no_sock_global_rl.pps = TCP_NO_SOCK_PASS_MAX_PPS - 1;
        mock_tcp_no_sock_global_rl.next_update = mock_time_ns + NANO_TO_SEC;
        u64 orphan_pass = counters.cnt[XDP_REASON_PASS_TCP_ORPHAN_ACK];
#ifdef ENABLE_ABUSE_STRIKES
        mock_reset_abuse();
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
        // UDP on the same closed port must leave the final TCP ACK grant intact.
        _Alignas(8) unsigned char closed_udp[sizeof(ack_buf) + 18] = {0};
        memcpy(closed_udp, ack_buf, sizeof(ack_buf));
        struct iphdr *udp_ip = (void *)(closed_udp + 2 + sizeof(*ack_eth));
        struct udphdr *udp = (void *)(udp_ip + 1);
        udp_ip->protocol = IPPROTO_UDP;
        udp_ip->tot_len = htons(sizeof(*udp_ip) + sizeof(*udp) + 18);
        *udp = (struct udphdr){.source = ack_tcp->source, .dest = ack_tcp->dest, .len = htons(sizeof(*udp) + 18)};
        u64 closed_before = counters.cnt[XDP_REASON_PASS_CLOSED_PORT];
        assert(run(closed_udp + 2, sizeof(*ack_eth) + sizeof(*udp_ip) + sizeof(*udp) + 18) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_PASS_CLOSED_PORT] == closed_before + 1);
        assert(mock_tcp_no_sock_global_rl.pps == TCP_NO_SOCK_PASS_MAX_PPS - 1);
#endif
        assert(run(ack_pkt, ack_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_PASS_TCP_ORPHAN_ACK] == orphan_pass + 1);
#endif
        assert(run(ack_pkt, ack_len) == XDP_DROP);
#ifdef ENABLE_OUTBOUND_BYPASS
        ack_tcp->dest = htons(OUTBOUND_PORT_MIN);
        prev_lookups = mock_lookup_calls;
        assert(run(ack_pkt, ack_len) == XDP_DROP && mock_lookup_calls == prev_lookups + 1);
#endif
#ifdef ENABLE_PORT_SCAN_STRIKES
        // A ban on the Nth distinct port wins even when every ACK is over budget.
        mock_reset_port_scan();
        u64 scans = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        for (int k = 0; k < PORT_SCAN_STRIKES; k++)
        {
            ack_tcp->dest = htons(10001 + k);
            assert(run(ack_pkt, ack_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == scans + (k + 1 == PORT_SCAN_STRIKES));
        }
        mock_reset_port_scan();
#endif
        ack_tcp->dest = htons(443);
        filter.set = 1;
        assert(!mock_allow[0].used && !mock_allow_ip[0].used);

#ifdef ENABLE_IPV6
        _Alignas(8) unsigned char ack6_buf[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct tcphdr) + 4] = {0};
        unsigned char *ack6_pkt = ack6_buf + 2;
        struct ethhdr *ack6_eth = (void *)ack6_pkt;
        struct ipv6hdr *ack6_ip = (void *)(ack6_eth + 1);
        struct tcphdr *ack6_tcp = (void *)(ack6_ip + 1);
        size_t ack6_len = sizeof(*ack6_eth) + sizeof(*ack6_ip) + sizeof(*ack6_tcp);

        ack6_eth->h_proto = htons(ETH_P_IPV6);
        ack6_ip->version = 6;
        ack6_ip->payload_len = htons(sizeof(*ack6_tcp));
        ack6_ip->nexthdr = IPPROTO_TCP;
        ack6_ip->hop_limit = 64;
        ack6_ip->saddr.s6_addr[0] = 0x20;
        ack6_ip->saddr.s6_addr[1] = 0x01;
        ack6_ip->saddr.s6_addr[15] = 0x55;
        ack6_ip->daddr.s6_addr[0] = 0x20;
        ack6_ip->daddr.s6_addr[1] = 0x01;
        ack6_ip->daddr.s6_addr[15] = 0x01;
        ack6_tcp->source = htons(54322);
        ack6_tcp->dest = htons(443);
        ack6_tcp->doff = 5;
        ack6_tcp->ack = 1;
        ack6_tcp->window = htons(1024);

        mock_reset_allow_ip();
        mock_has_sock = 1;
        mock_sock.state = BPF_TCP_LISTEN;
        mock_syncookie_ret = -1;
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        memset(&mock_tcp_no_sock_global_rl, 0, sizeof(mock_tcp_no_sock_global_rl));
        assert(run(ack6_pkt, ack6_len) == XDP_PASS);
        u128 ack6_src = 0;
        memcpy(&ack6_src, &ack6_ip->saddr, sizeof(ack6_src));
        assert(lookup(&map_allow_ip6, &ack6_src) == NULL);

        mock_tcp_no_sock_global_rl.pps = TCP_NO_SOCK_PASS_MAX_PPS;
        mock_tcp_no_sock_global_rl.next_update = mock_time_ns + NANO_TO_SEC;
#endif
        prev_nosock = counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK];
        assert(run(ack6_pkt, ack6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_NO_SOCK] == prev_nosock + 1);

        mock_syncookie_ret = 0;
        assert(run(ack6_pkt, ack6_len) == XDP_PASS);
        assert(!mock_allow6[0].used && !mock_allow_ip6[0].used);
        mock_sock.state = BPF_TCP_NEW_SYN_RECV;
        assert(run(ack6_pkt, ack6_len) == XDP_PASS);
        assert(!mock_allow6[0].used && !mock_allow_ip6[0].used);
        mock_sock.state = BPF_TCP_ESTABLISHED;
        assert(run(ack6_pkt, ack6_len) == XDP_PASS);
#ifdef ENABLE_ALLOW_CACHE
        assert(mock_allow6[0].used && mock_allow_ip6[0].used);
        // Same-tick LRU removal and replacement must not reuse the old ID.
        u64 old_id6 = mock_allow6[0].val.admission_id;
        assert(old_id6 && !del_elem(&map_allow_ip6, &ack6_ip->saddr));
        u16 port6 = ack6_tcp->source;
        ack6_tcp->source = htons(54319);
        assert(run(ack6_pkt, ack6_len) == XDP_PASS);
        assert(mock_allow_ip6[0].val.inbound.admission_id != old_id6);
        ack6_tcp->source = port6;
        prev_lookups = mock_lookup_calls;
        assert(run(ack6_pkt, ack6_len) == XDP_PASS && mock_lookup_calls > prev_lookups);
        assert(mock_allow6[0].val.admission_id == mock_allow_ip6[0].val.inbound.admission_id);
        mock_sock.state = BPF_TCP_LISTEN;
        ack6_tcp->syn = 1;
        ack6_tcp->ack = 0;
        ack6_tcp->doff = 6;
        ack6_ip->payload_len = htons(24);
        assert(run(ack6_pkt, ack6_len + 4) == XDP_PASS);
        assert(!mock_allow6[0].used && mock_allow_ip6[0].used);
#ifdef ENABLE_ABUSE_STRIKES
        // A server-initiated close can refund only its own IPv6 tuple.
        mock_reset_allow_ip();
        mock_reset_abuse();
        assert(run(ack6_pkt, ack6_len + 4) == XDP_PASS);
        abuse_state_t *pending6 = lookup(&map_abuse6, &ack6_ip->saddr);
        assert(pending6 && abuse_points(pending6) == ABUSE_WEIGHT_HALF_SYN);
        mock_sock.state = BPF_TCP_FIN_WAIT1;
        ack6_tcp->syn = 0;
        ack6_tcp->ack = 1;
        ack6_tcp->source = htons(54323);
        assert(run(ack6_pkt, ack6_len + 4) == XDP_PASS);
        assert(abuse_points(pending6) == ABUSE_WEIGHT_HALF_SYN);
        ack6_tcp->source = port6;
        assert(run(ack6_pkt, ack6_len + 4) == XDP_PASS);
        assert(!pending6->tally && !mock_allow6[0].used && !mock_allow_ip6[0].used);
        mock_sock.state = BPF_TCP_LISTEN;
#endif
        ack6_tcp->syn = 0;
        ack6_tcp->ack = 1;
        ack6_tcp->doff = 5;
        ack6_ip->payload_len = htons(sizeof(*ack6_tcp));
#else
        assert(!mock_allow6[0].used && !mock_allow_ip6[0].used);
#endif
        mock_reset_allow_ip();
        mock_has_sock = 0;
        assert(run(ack6_pkt, ack6_len) == XDP_DROP);
        assert(!mock_allow6[0].used && !mock_allow_ip6[0].used);
        filter.ip.do_src_ip6 = 1;
        memcpy(filter.ip.src_ip6, &ack6_ip->saddr, sizeof(filter.ip.src_ip6));
        prev_lookups = mock_lookup_calls;
        assert(run(ack6_pkt, ack6_len) == XDP_PASS && mock_lookup_calls == prev_lookups);
#ifdef ENABLE_ALLOW_CACHE
        assert(mock_allow6[0].used && mock_allow_ip6[0].used);
#else
        assert(!mock_allow6[0].used && !mock_allow_ip6[0].used);
#endif
#if TCP_NO_SOCK_PASS_MAX_PPS > 0
        memset(&mock_tcp_no_sock_global_rl, 0, sizeof(mock_tcp_no_sock_global_rl));
#endif
#endif

        mock_has_sock = 0;
        mock_syncookie_ret = -1;
        mock_reset_allow_ip();
        filter = (filter_t){0};
    }
#endif

#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
    {
        // Stage 4 NDP parity with ARP: valid NDP (134 RA / 135 NS for my_ip6 / 136 NA)
        // immediately XDP_PASSes with ALLOW_NDP (immune to Stage 7 catch-all DROP/ban),
        // non-my-IP NS drops with DROP_NDP_FILTER, and malformed NDP drops with DROP_NDP_INVALID.
        xdp_rodata_cfg_t saved_rodata = xdp_rodata_cfg;
        memset(&xdp_rodata_cfg, 0, sizeof(xdp_rodata_cfg));
        xdp_rodata_cfg.ndp_enabled = 1;
        xdp_rodata_cfg.my_ip6_cnt = 1;
        unsigned char my_v6[16] = {0};
        my_v6[0] = 0x20;
        my_v6[1] = 0x01;
        my_v6[15] = 0x01;
        memcpy(&xdp_rodata_cfg.my_ip6s[0], my_v6, sizeof(my_v6));

        // Catch-all Stage 7 DROP + block_time > 0 rule must NOT catch or ban valid NDP.
        filter = (filter_t){.set = 1, .action = 0, .block_time = 120};
        int prev_block_updates = mock_block_updates;

        // Keep the NS target 4-byte aligned but off an 8-byte boundary.
        _Alignas(16) unsigned char ndp_buf[6 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + 24] = {0};
        unsigned char *ndp_pkt = ndp_buf + 6;
        struct ethhdr *ndp_eth = (void *)ndp_pkt;
        struct ipv6hdr *ndp_ip6 = (void *)(ndp_eth + 1);
        struct icmp6hdr *ndp_h = (void *)(ndp_ip6 + 1);
        size_t ndp_len = sizeof(*ndp_eth) + sizeof(*ndp_ip6) + 24;

        ndp_eth->h_proto = htons(ETH_P_IPV6);
        ndp_ip6->version = 6;
        ndp_ip6->payload_len = htons(24);
        ndp_ip6->nexthdr = IPPROTO_ICMPV6;
        ndp_ip6->hop_limit = 255;
        ndp_ip6->saddr.s6_addr[0] = 0xfe;
        ndp_ip6->saddr.s6_addr[1] = 0x80;
        ndp_ip6->saddr.s6_addr[15] = 0x01;
        ndp_ip6->daddr.s6_addr[0] = 0xff;
        ndp_ip6->daddr.s6_addr[1] = 0x02;
        ndp_ip6->daddr.s6_addr[15] = 0x01;

        // 1) NS (135) targeting my_ip6 -> XDP_PASS + ALLOW_NDP (not PASS_DEFAULT_ICMP / DROP_FILTER).
        ndp_h->icmp6_type = 135;
        ndp_h->icmp6_code = 0;
        memcpy((unsigned char *)ndp_h + 8, my_v6, sizeof(my_v6));
        u64 prev_allow_ndp = counters.cnt[XDP_REASON_ALLOW_NDP];
        u64 prev_pass_def = counters.cnt[XDP_REASON_PASS_DEFAULT_ICMP];
        u64 prev_drop_flt = counters.cnt[XDP_REASON_DROP_FILTER];
        assert(run(ndp_pkt, ndp_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_NDP] == prev_allow_ndp + 1);
        assert(counters.cnt[XDP_REASON_PASS_DEFAULT_ICMP] == prev_pass_def);
        assert(counters.cnt[XDP_REASON_DROP_FILTER] == prev_drop_flt);
        assert(mock_block_updates == prev_block_updates);

        // 2) NS (135) targeting another host's IPv6 -> XDP_DROP + DROP_NDP_FILTER.
        unsigned char other_v6[16] = {0};
        other_v6[0] = 0x20;
        other_v6[1] = 0x01;
        other_v6[15] = 0x99;
        memcpy((unsigned char *)ndp_h + 8, other_v6, sizeof(other_v6));
        u64 prev_ndp_flt = counters.cnt[XDP_REASON_DROP_NDP_FILTER];
        u64 prev_ndp_inv = counters.cnt[XDP_REASON_DROP_NDP_INVALID];
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_NDP_FILTER] == prev_ndp_flt + 1);
        assert(counters.cnt[XDP_REASON_DROP_NDP_INVALID] == prev_ndp_inv);

        // 3) Malformed NDP (hop_limit != 255) -> XDP_DROP + DROP_NDP_INVALID.
        ndp_ip6->hop_limit = 64;
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_NDP_INVALID] == prev_ndp_inv + 1);
        ndp_ip6->hop_limit = 255;

        // 4) Valid RA (134) and NA (136) -> XDP_PASS + ALLOW_NDP;
        //    truncated RA (< 16B) and NA with unspecified :: source -> DROP_NDP_INVALID.
        ndp_h->icmp6_type = 134;
        assert(run(ndp_pkt, ndp_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_NDP] == prev_allow_ndp + 2);
        ndp_ip6->payload_len = htons(12);
        assert(run(ndp_pkt, sizeof(*ndp_eth) + sizeof(*ndp_ip6) + 12) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_NDP_INVALID] == prev_ndp_inv + 2);
        ndp_ip6->payload_len = htons(24);
        ndp_h->icmp6_type = 136;
        assert(run(ndp_pkt, ndp_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_NDP] == prev_allow_ndp + 3);
        memset(&ndp_ip6->saddr, 0, sizeof(ndp_ip6->saddr));
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_NDP_INVALID] == prev_ndp_inv + 3);

        // When rodata overflows, match the full NS target against the fallback map.
        ndp_h->icmp6_type = 135;
        xdp_rodata_cfg.my_ip6_overflow = 1;
        mock_ndp_enabled_val = mock_my_ip6_enabled = 1;
        memcpy(&mock_my_ip6_entry, other_v6, sizeof(other_v6));
        assert(run(ndp_pkt, ndp_len) == XDP_PASS);
        ndp_pkt[ndp_len - 1] ^= 1;
        assert(run(ndp_pkt, ndp_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_NDP_FILTER] == prev_ndp_flt + 2);
        ndp_ip6->payload_len = htons(23);
        assert(run(ndp_pkt, ndp_len - 1) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_NDP_INVALID] == prev_ndp_inv + 4);
        mock_ndp_enabled_val = mock_my_ip6_enabled = 0;

        filter = (filter_t){0};
        xdp_rodata_cfg = saved_rodata;
    }
#endif

    // Stage 1 IPv6 L3 parity (hop_limit == 0, loopback ::1) and Stage 7 blocklist guardrails
    // (private/link-local/ULA sources are dropped by rule, never inserted into map_block/map_block6).
    {
        filter = (filter_t){.set = 1, .log = 1, .action = 0, .block_time = 120};
        mock_reset_ob_log();

        // 1) IPv4 private/metadata source (169.254.169.254) hitting Stage 7 DROP+block_time:
        //    dropped as DROP_FILTER, NOT written to map_block, flagged BLOCK_SKIPPED and log-throttled.
        _Alignas(8) unsigned char priv4_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr)] = {0};
        unsigned char *priv4_pkt = priv4_buf + 2;
        struct ethhdr *p4_eth = (void *)priv4_pkt;
        struct iphdr *p4_ip = (void *)(p4_eth + 1);
        struct udphdr *p4_udp = (void *)(p4_ip + 1);
        size_t p4_len = sizeof(*p4_eth) + sizeof(*p4_ip) + sizeof(*p4_udp);
        p4_eth->h_proto = htons(ETH_P_IP);
        p4_ip->version = 4;
        p4_ip->ihl = 5;
        p4_ip->ttl = 64;
        p4_ip->tot_len = htons(sizeof(*p4_ip) + sizeof(*p4_udp));
        p4_ip->protocol = IPPROTO_UDP;
        p4_ip->saddr = htonl(0xA9FEA9FEu); // 169.254.169.254
        p4_ip->daddr = htonl(0xCB007101u); // 203.0.113.1
        p4_udp->source = htons(12345);
        p4_udp->dest = htons(8080);
        p4_udp->len = htons(sizeof(*p4_udp));
        int prev_blk = mock_block_updates;
        u64 prev_flt = counters.cnt[XDP_REASON_DROP_FILTER];
#ifdef ENABLE_FILTER_LOGGING
        int prev_priv_logs = mock_log_submits;
#endif
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_FILTER] == prev_flt + 1);
        assert(mock_block_updates == prev_blk);
#if defined(ENABLE_FILTER_LOGGING) && defined(ENABLE_OUTBOUND_BYPASS_LOG)
        assert(mock_log_submits == prev_priv_logs + 1);
        assert((mock_log_event.flags & FILTER_LOG_FLAG_BLOCK_SKIPPED) != 0);
        // Second immediate packet from same non-blockable source is throttled.
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(mock_log_submits == prev_priv_logs + 1);
#elif defined(ENABLE_FILTER_LOGGING)
        assert(mock_log_submits == prev_priv_logs);
#endif

#ifdef ENABLE_UDP_JUNK_FILTER
        // 1b) UDP_AMP_PRIV_SPORTS (NTP sport=123): drops to privileged dport=443 without banning,
        //     but does NOT drop symmetric dport=123 or ephemeral return port.
        filter = (filter_t){0};
        p4_ip->saddr = htonl(0xC6336455u); // 198.51.100.85
        p4_udp->source = htons(123);
        p4_udp->dest = htons(443);
        prev_blk = mock_block_updates;
        u64 prev_amp = counters.cnt[XDP_REASON_DROP_UDP_AMP_SPORT];
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_UDP_AMP_SPORT] == prev_amp + 1);
        assert(mock_block_updates == prev_blk);
        p4_udp->dest = htons(123);
        assert(run(priv4_pkt, p4_len) == XDP_PASS);
#ifdef ENABLE_OUTBOUND_BYPASS
        p4_udp->dest = htons(OUTBOUND_PORT_MIN);
#else
        p4_udp->dest = htons(42000);
#endif
        assert(run(priv4_pkt, p4_len) == XDP_PASS);
        filter = (filter_t){.set = 1, .action = 0, .block_time = 120};
#endif

#ifdef ENABLE_IPV6
        _Alignas(8) unsigned char v6chk_buf[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr)] = {0};
        unsigned char *v6chk_pkt = v6chk_buf + 2;
        struct ethhdr *v6_eth = (void *)v6chk_pkt;
        struct ipv6hdr *v6_ip = (void *)(v6_eth + 1);
        struct udphdr *v6_udp = (void *)(v6_ip + 1);
        size_t v6_len = sizeof(*v6_eth) + sizeof(*v6_ip) + sizeof(*v6_udp);
        v6_eth->h_proto = htons(ETH_P_IPV6);
        v6_ip->version = 6;
        v6_ip->payload_len = htons(sizeof(*v6_udp));
        v6_ip->nexthdr = IPPROTO_UDP;
        v6_ip->hop_limit = 64;
        v6_ip->saddr.s6_addr[0] = 0xfc; // fc00::2 (ULA)
        v6_ip->saddr.s6_addr[15] = 0x02;
        v6_ip->daddr.s6_addr[0] = 0x20;
        v6_ip->daddr.s6_addr[1] = 0x01;
        v6_ip->daddr.s6_addr[15] = 0x01;
        v6_udp->source = htons(12345);
        v6_udp->dest = htons(8080);
        v6_udp->len = htons(sizeof(*v6_udp));
        v6_udp->check = htons(0x1234);

        // 2) IPv6 ULA source (fc00::2) hitting Stage 7 DROP+block_time: dropped, NOT written to map_block6.
        prev_blk = mock_block_updates;
        prev_flt = counters.cnt[XDP_REASON_DROP_FILTER];
        assert(run(v6chk_pkt, v6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_FILTER] == prev_flt + 1);
        assert(mock_block_updates == prev_blk);

        // 3) IPv6 hop_limit == 0 -> DROP_L3_MALFORMED.
        u64 prev_l3m = counters.cnt[XDP_REASON_DROP_L3_MALFORMED];
        v6_ip->hop_limit = 0;
        assert(run(v6chk_pkt, v6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_l3m + 1);
        v6_ip->hop_limit = 64;

        // 4) IPv6 loopback ::1 as saddr or daddr, and unspecified :: as daddr -> DROP_L3_MALFORMED.
        memset(&v6_ip->saddr, 0, sizeof(v6_ip->saddr));
        v6_ip->saddr.s6_addr[15] = 0x01; // ::1
        assert(run(v6chk_pkt, v6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_l3m + 2);
        v6_ip->saddr.s6_addr[0] = 0x20;
        memset(&v6_ip->daddr, 0, sizeof(v6_ip->daddr));
        v6_ip->daddr.s6_addr[15] = 0x01; // ::1
        assert(run(v6chk_pkt, v6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_l3m + 3);
        v6_ip->daddr.s6_addr[15] = 0x00; // ::
        assert(run(v6chk_pkt, v6_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_l3m + 4);
#endif

        // 5) IPv4 0.0.0.0/8 destination -> DROP_L3_MALFORMED.
        u64 prev_l3m4 = counters.cnt[XDP_REASON_DROP_L3_MALFORMED];
        p4_ip->daddr = htonl(0x00000001u);
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_L3_MALFORMED] == prev_l3m4 + 1);
        p4_ip->daddr = htonl(0xCB007101u);

#if defined(ENABLE_TCP_JUNK_FILTER) && defined(ENABLE_OUTBOUND_BYPASS)
        // 6) High-port SYN+ACK reflection (!IS_OUTBOUND_PORT) drops in Stage 5 without banning;
        //    SYN+ACK with CWR=1 on outbound port drops as DROP_TCP_BAD_CWR;
        //    sport=53 to TCP junk port (3306) no longer bypasses Stage 5 junk filter.
        _Alignas(8) unsigned char tcp4_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr)] = {0};
        unsigned char *t4_pkt = tcp4_buf + 2;
        struct ethhdr *t4_eth = (void *)t4_pkt;
        struct iphdr *t4_ip = (void *)(t4_eth + 1);
        struct tcphdr *t4_tcp = (void *)(t4_ip + 1);
        size_t t4_len = sizeof(*t4_eth) + sizeof(*t4_ip) + sizeof(*t4_tcp);
        t4_eth->h_proto = htons(ETH_P_IP);
        t4_ip->version = 4;
        t4_ip->ihl = 5;
        t4_ip->ttl = 64;
        t4_ip->tot_len = htons(sizeof(*t4_ip) + sizeof(*t4_tcp));
        t4_ip->protocol = IPPROTO_TCP;
        t4_ip->saddr = htonl(0xC6336466u);
        t4_ip->daddr = htonl(0xCB007101u);
        t4_tcp->doff = 5;
        t4_tcp->source = htons(443);
        t4_tcp->dest = htons(8443); // non-outbound high port
        t4_tcp->syn = 1;
        t4_tcp->ack = 1;
        t4_tcp->window = htons(1024);
        prev_blk = mock_block_updates;
        u64 prev_synack_ref = counters.cnt[XDP_REASON_DROP_TCP_SYNACK_REF];
        assert(run(t4_pkt, t4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_SYNACK_REF] == prev_synack_ref + 1);
        assert(mock_block_updates == prev_blk);

        // SYN+ACK with CWR=1 targeting outbound port -> DROP_TCP_BAD_CWR.
        t4_tcp->dest = htons(OUTBOUND_PORT_MIN);
        t4_tcp->cwr = 1;
        u64 prev_cwr = counters.cnt[XDP_REASON_DROP_TCP_BAD_CWR];
        assert(run(t4_pkt, t4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_BAD_CWR] == prev_cwr + 1);

        assert(mock_block_updates == prev_blk);

        // No options alone must not ban, even on a service port.
        t4_tcp->dest = htons(443);
        t4_tcp->source = htons(50123);
        t4_tcp->cwr = t4_tcp->ack = 0;
        u64 bad_syn = counters.cnt[XDP_REASON_DROP_TCP_BAD_SYN];
        assert(run(t4_pkt, t4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_BAD_SYN] == bad_syn + 1);
        assert(mock_block_updates == prev_blk);
        t4_tcp->ack = 1;

        // sport=53 non-SYN targeting junk port 3306 -> DROP_TCP_JUNK_PORT.
        t4_tcp->syn = 0;
        t4_tcp->cwr = 0;
        t4_tcp->source = htons(53);
        t4_tcp->dest = htons(3306);
        u64 prev_tj = counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT];
        assert(run(t4_pkt, t4_len) == XDP_DROP);
        assert(counters.cnt[XDP_REASON_DROP_TCP_JUNK_PORT] == prev_tj + 1);
#endif

#ifdef ENABLE_PORT_SCAN_STRIKES
        // 7) Port-scan strike counter on soft-drop (block_time == 0) rule:
        //    - Ephemeral OUTBOUND_PORT_MIN..MAX ports (late unconnected UDP replies) never strike;
        //    - Repeated hits to the SAME port or alternating 2 ports (A -> B -> A) stay drop-only;
        //    - Shielded peer hitting distinct ports stays drop-only;
        //    - Unshielded scanner probing >= PORT_SCAN_STRIKES distinct non-ephemeral ports bans with DROP_PORT_SCAN.
        mock_reset_port_scan();
        mock_reset_allow_ip();
        filter = (filter_t){.set = 1, .log = 0, .action = 0, .block_time = 0};
        p4_ip->saddr = htonl(0xC6336477u); // 198.51.100.119
        p4_ip->daddr = htonl(0xCB007101u);
        p4_udp->source = htons(55555);
        prev_blk = mock_block_updates;
        u64 prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];

        // Outbound ephemeral ports (40100..40103) are exempt even without map_allow_ip shield.
        for (int k = 0; k < PORT_SCAN_STRIKES + 1; k++)
        {
            p4_udp->dest = htons((u16)(OUTBOUND_PORT_MIN + 100 + k));
            assert(run(priv4_pkt, p4_len) == XDP_DROP);
        }
        assert(mock_block_updates == prev_blk);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);

        // Two-port alternation (8080 -> 8081 -> 8080 -> 8081) must NOT trigger PORT_SCAN_STRIKES=3.
        for (int k = 0; k < 4; k++)
        {
            p4_udp->dest = htons((u16)(8080 + (k & 1)));
            assert(run(priv4_pkt, p4_len) == XDP_DROP);
        }
        assert(mock_block_updates == prev_blk);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);

        // Shielded peer hitting distinct non-ephemeral ports must NOT be escalated to a port-scan ban.
        mock_reset_port_scan();
        u64 ps_shield_exp = mock_time_ns + 60 * NANO_TO_SEC;
        assert(update(&map_allow_ip, &p4_ip->saddr, &(shield_value_t){.inbound = {.expires = ps_shield_exp, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
        for (int k = 0; k < PORT_SCAN_STRIKES + 1; k++)
        {
            p4_udp->dest = htons((u16)(8100 + k));
            assert(run(priv4_pkt, p4_len) == XDP_DROP);
        }
        assert(mock_block_updates == prev_blk);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);
        mock_reset_allow_ip();

        // Unshielded scanner sweeping distinct non-ephemeral ports escalates on strike PORT_SCAN_STRIKES.
        mock_reset_port_scan();
#ifdef ENABLE_FILTER_LOGGING
        int prev_ps_logs = mock_log_submits;
#endif
        for (int k = 0; k < PORT_SCAN_STRIKES - 1; k++)
        {
            p4_udp->dest = htons((u16)(8200 + k));
            assert(run(priv4_pkt, p4_len) == XDP_DROP);
        }
        assert(mock_block_updates == prev_blk);
        p4_udp->dest = htons((u16)(8200 + PORT_SCAN_STRIKES - 1));
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blk + 1);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_ps_logs + 1);
        assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_PORT_SCAN);
        assert(mock_log_event.ip_pps == PORT_SCAN_STRIKES);
#endif
        mock_reset_port_scan();

        // 8) Broad ALLOW rule (allow_time > 0, e.g. allow all traffic to host IP) targeting CLOSED
        //    ports (mock_has_sock = 0):
        //    - Strikes 1..(N-1) pass as PASS_CLOSED_PORT and MUST NOT mint map_allow / map_allow_ip;
        //    - Strike N escalates to XDP_DROP + map_block ban + DROP_PORT_SCAN;
        //    - Open port (mock_has_sock = 1) passes as ALLOW_FILTER and populates allow_cache normally.
        filter = (filter_t){.set = 1, .log = 0, .action = 1, .allow_time = 60};
        p4_ip->saddr = htonl(0xC6336488u); // 198.51.100.136
        p4_ip->daddr = htonl(0xCB007101u);
        p4_udp->source = htons(55556);
        mock_has_sock = 0;
        mock_reset_allow_ip();
        prev_blk = mock_block_updates;
        prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        u64 prev_closed = counters.cnt[XDP_REASON_PASS_CLOSED_PORT];
        for (int k = 0; k < PORT_SCAN_STRIKES - 1; k++)
        {
            p4_udp->dest = htons((u16)(10001 + k));
            assert(run(priv4_pkt, p4_len) == XDP_PASS);
            assert(counters.cnt[XDP_REASON_PASS_CLOSED_PORT] == prev_closed + (u64)(k + 1));
#ifdef ENABLE_ALLOW_CACHE
            assert(lookup(&map_allow_ip, &p4_ip->saddr) == NULL);
#endif
        }
        assert(mock_block_updates == prev_blk);
        p4_udp->dest = htons((u16)(10001 + PORT_SCAN_STRIKES - 1));
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        assert(mock_block_updates == prev_blk + 1);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps + 1);

        // Open UDP listener (mock_has_sock = 1) passes as ALLOW_FILTER and populates 5-tuple map_allow,
        // but MUST NOT mint a global map_allow_ip shield (stateless UDP cannot prove a handshake).
        mock_has_sock = 1;
        p4_udp->dest = htons(8443);
        filter.log = 1;
        filter.config_idx = 17;
        u64 prev_flt_allow = counters.cnt[XDP_REASON_ALLOW_FILTER];
        u64 prev_cache_allow = counters.cnt[XDP_REASON_ALLOW_CACHE];
        assert(run(priv4_pkt, p4_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_FILTER] == prev_flt_allow + 1);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_event.filter_id == 17);
#ifdef ENABLE_ALLOW_CACHE
        assert(mock_log_event.rule_time == 60);
#else
        assert(mock_log_event.rule_time == 0);
#endif
        assert(mock_log_event.flags == (FILTER_LOG_FLAG_RULE_SNAPSHOT | FILTER_LOG_FLAG_RULE_ALLOW));
#endif
#ifdef ENABLE_ALLOW_CACHE
        assert(lookup(&map_allow_ip, &p4_ip->saddr) == NULL);
        // Second packet on the same 5-tuple still hits map_allow fast path.
        assert(run(priv4_pkt, p4_len) == XDP_PASS);
        assert(counters.cnt[XDP_REASON_ALLOW_CACHE] == prev_cache_allow + 1);
        assert(lookup(&map_allow_ip, &p4_ip->saddr) == NULL);
#else
        (void)prev_cache_allow;
#endif
        mock_has_sock = 0;
        mock_reset_allow_ip();
        mock_reset_port_scan();

        // 9) Broad ALLOW rule (allow_time > 0, log = 1) targeting un-socketed outbound ephemeral
        //    ports (OUTBOUND_PORT_MIN..MAX): MUST pass as PASS_CLOSED_PORT without minting
        //    map_allow / map_allow_ip, without emitting filter logs, and without port-scan bans.
        filter = (filter_t){.set = 1, .log = 1, .action = 1, .allow_time = 60};
        p4_ip->saddr = htonl(0xC6336489u); // 198.51.100.137
        p4_ip->daddr = htonl(0xCB007101u);
        p4_udp->source = htons(55557);
        mock_has_sock = 0;
        mock_reset_allow_ip();
        mock_reset_port_scan();
        prev_blk = mock_block_updates;
        prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        prev_closed = counters.cnt[XDP_REASON_PASS_CLOSED_PORT];
#ifdef ENABLE_FILTER_LOGGING
        u64 prev_ob_logs = mock_log_submits;
#endif
        for (int k = 0; k < PORT_SCAN_STRIKES + 1; k++)
        {
            p4_udp->dest = htons((u16)(OUTBOUND_PORT_MIN + 200 + k));
            assert(run(priv4_pkt, p4_len) == XDP_PASS);
            assert(counters.cnt[XDP_REASON_PASS_CLOSED_PORT] == prev_closed + (u64)(k + 1));
#ifdef ENABLE_ALLOW_CACHE
            assert(lookup(&map_allow_ip, &p4_ip->saddr) == NULL);
#endif
        }
        assert(mock_block_updates == prev_blk);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);
#ifdef ENABLE_FILTER_LOGGING
        assert(mock_log_submits == prev_ob_logs);
#endif

        // 10) Explicit src_ip soft-drop rule (action = 0, block_time = 0) across distinct ports
        //     must remain drop-only and NOT escalate to a PORT_SCAN ban.
        p4_ip->saddr = htonl(0xC633648Au); // 198.51.100.138
        filter = (filter_t){.set = 1, .log = 0, .action = 0, .block_time = 0, .ip.do_src_ip = 1, .ip.src_ip = p4_ip->saddr, .ip.src_cidr = 32};
        mock_reset_allow_ip();
        mock_reset_port_scan();
        prev_blk = mock_block_updates;
        prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        for (int k = 0; k < PORT_SCAN_STRIKES + 1; k++)
        {
            p4_udp->dest = htons((u16)(8300 + k));
            assert(run(priv4_pkt, p4_len) == XDP_DROP);
        }
        assert(mock_block_updates == prev_blk);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);
        mock_reset_port_scan();

#ifdef ENABLE_RL_IP
        // 10b) Rate-limited soft-drop rule (action = 0, block_time = 0, do_ip_pps = 1) across
        //      distinct ports must remain drop-only and NOT escalate to a PORT_SCAN ban.
        p4_ip->saddr = htonl(0xC633648Cu); // 198.51.100.140
        filter = (filter_t){.set = 1, .log = 0, .action = 0, .block_time = 0, .do_ip_pps = 1, .ip_pps = 1};
        mock_reset_allow_ip();
        mock_reset_port_scan();
        prev_blk = mock_block_updates;
        prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        for (int k = 0; k < PORT_SCAN_STRIKES + 1; k++)
        {
            p4_udp->dest = htons((u16)(8400 + k));
            assert(run(priv4_pkt, p4_len) == XDP_DROP);
        }
        assert(mock_block_updates == prev_blk);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);
        mock_reset_port_scan();
#endif

#if defined(ENABLE_ALLOW_CACHE) && defined(ENABLE_RL_IP) && (ALLOW_CACHE_MAX_IP_BPS > 0)
        // 10c) Shielded source exceeding ALLOW_CACHE_MAX_IP_BPS while probing closed ports under
        //      a broad ALLOW rule must revoke map_allow_ip and escalate to a PORT_SCAN ban.
        p4_ip->saddr = htonl(0xC633648Du); // 198.51.100.141
        filter = (filter_t){.set = 1, .log = 0, .action = 1, .allow_time = 60};
        mock_has_sock = 0;
        mock_reset_allow_ip();
        mock_reset_port_scan();
        u64 shield_exp = mock_time_ns + 60ULL * NANO_TO_SEC;
        assert(bpf_map_update_elem(&map_allow_ip, &p4_ip->saddr, &(shield_value_t){.inbound = {.expires = shield_exp, .generation = mock_generation, .admission_id = 42}}, BPF_ANY) == 0);
        mock_use_ip_stats = 1;
        mock_ip_stats.pps = 1;
        mock_ip_stats.bps = ALLOW_CACHE_MAX_IP_BPS;
        mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        prev_blk = mock_block_updates;
        prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        for (int k = 0; k < PORT_SCAN_STRIKES - 1; k++)
        {
            p4_udp->dest = htons((u16)(11000 + k));
            assert(run(priv4_pkt, p4_len) == XDP_PASS);
            assert(!shield_valid(lookup(&map_allow_ip, &p4_ip->saddr), mock_time_ns));
        }
        p4_udp->dest = htons((u16)(11000 + PORT_SCAN_STRIKES - 1));
        assert(run(priv4_pkt, p4_len) == XDP_DROP);
        mock_use_ip_stats = 0;
        assert(mock_block_updates == prev_blk + 1);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps + 1);
        mock_reset_port_scan();

        // 10d) Over-rate revocation clears inbound shield while preserving an active outbound_expires.
        p4_ip->saddr = htonl(0xC633648Eu); // 198.51.100.142
        mock_reset_allow_ip();
        mock_reset_port_scan();
        u64 ob_exp = mock_time_ns + 60ULL * NANO_TO_SEC;
        assert(bpf_map_update_elem(&map_allow_ip, &p4_ip->saddr,
                &(shield_value_t){.inbound = {.expires = shield_exp, .generation = mock_generation, .admission_id = 42},
                                    .outbound_expires = ob_exp}, BPF_ANY) == 0);
        mock_use_ip_stats = 1;
        mock_ip_stats.pps = 1;
        mock_ip_stats.bps = ALLOW_CACHE_MAX_IP_BPS;
        mock_ip_stats.next_update = mock_time_ns + NANO_TO_SEC;
        prev_ps = counters.cnt[XDP_REASON_DROP_PORT_SCAN];
        prev_blk = mock_block_updates;
        for (int pass = 0; pass < 2; pass++)
        {
            filter.action = pass;
            filter.block_time = 0;
            for (int k = 0; k <= PORT_SCAN_STRIKES; k++)
            {
                p4_udp->dest = htons(11200 + pass * 100 + k);
                assert(run(priv4_pkt, p4_len) == (pass ? XDP_PASS : XDP_DROP));
                assert(!lookup(&map_port_scan, &p4_ip->saddr));
            }
        }
        assert(mock_block_updates == prev_blk && counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);
        mock_use_ip_stats = 0;
        shield_value_t *kept = lookup(&map_allow_ip, &p4_ip->saddr);
        assert(kept != NULL && kept->inbound.expires == 0 && kept->outbound_expires == ob_exp);
        mock_reset_port_scan();

        // Once the outbound grant expires, a failed ban drops the triggering
        // packet without reporting a successful block.
        kept->outbound_expires = mock_time_ns;
        mock_block_failure = 1;
        u64 prev_failed = counters.cnt[XDP_REASON_DROP_PORT_SCAN_FAILED];
        for (int k = 0; k < PORT_SCAN_STRIKES; k++)
        {
            p4_udp->dest = htons(11400 + k);
            assert(run(priv4_pkt, p4_len) == (k + 1 == PORT_SCAN_STRIKES ? XDP_DROP : XDP_PASS));
        }
        mock_block_failure = 0;
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN_FAILED] == prev_failed + 1);
        assert(counters.cnt[XDP_REASON_DROP_PORT_SCAN] == prev_ps);
        int attempts = mock_block_updates;
        assert(run(priv4_pkt, p4_len) == XDP_DROP && mock_block_updates == attempts);
        mock_time_ns += NANO_TO_SEC / 4;
        assert(run(priv4_pkt, p4_len) == XDP_DROP && mock_block_updates == attempts + 1);
        assert(!lookup(&map_port_scan, &p4_ip->saddr));
        mock_reset_port_scan();

#endif
#endif

#ifdef ENABLE_ARP_FILTER
        // 11) Padded 60-byte Ethernet frame carrying IPv4 tot_len = 24 (l4_len = 4 < 8B icmphdr)
        //     must be rejected as DROP_ICMP4_INVALID even though data_end covers 60 bytes.
        {
            _Alignas(8) u8 pad_storage[62] = {0};
            u8 *pad_icmp4 = pad_storage + 2;
            struct ethhdr *pe = (struct ethhdr *)pad_icmp4;
            struct iphdr *pi = (struct iphdr *)(pe + 1);
            pe->h_proto = htons(ETH_P_IP);
            pi->version = 4;
            pi->ihl = 5;
            pi->ttl = 64;
            pi->tot_len = htons(24); // 20B IPv4 + 4B truncated ICMPv4 (rest is L2 padding)
            pi->protocol = IPPROTO_ICMP;
            pi->saddr = htonl(0xC633648Bu);
            pi->daddr = htonl(0xCB007101u);
            u64 prev_icmp4_inv = counters.cnt[XDP_REASON_DROP_ICMP4_INVALID];
            assert(run(pad_icmp4, 60) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ICMP4_INVALID] == prev_icmp4_inv + 1);
        }
        // 11b) ICMPv4 carrying outer IPv4 options (ihl=6) must be dropped as DROP_ICMP4_INVALID.
        {
            _Alignas(8) u8 opt_storage[2 + sizeof(struct ethhdr) + 24 + sizeof(struct icmphdr)] = {0};
            u8 *opt_icmp4 = opt_storage + 2;
            struct ethhdr *oe = (struct ethhdr *)opt_icmp4;
            struct iphdr *oi = (struct iphdr *)(oe + 1);
            struct icmphdr *oc = (struct icmphdr *)((u8 *)oi + 24);
            oe->h_proto = htons(ETH_P_IP);
            oi->version = 4;
            oi->ihl = 6;
            oi->ttl = 64;
            oi->tot_len = htons(24 + sizeof(*oc));
            oi->protocol = IPPROTO_ICMP;
            oi->saddr = htonl(0xC633648Cu);
            oi->daddr = htonl(0xCB007101u);
            oc->type = 8;
            oc->code = 0;
            u64 prev_icmp4_inv = counters.cnt[XDP_REASON_DROP_ICMP4_INVALID];
            assert(run(opt_icmp4, sizeof(*oe) + 24 + sizeof(*oc)) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ICMP4_INVALID] == prev_icmp4_inv + 1);
        }
#endif
#if defined(ENABLE_NDP_FILTER) && defined(ENABLE_IPV6)
        // 11c) ICMPv6 Packet Too Big (Type 2) with zero quoted TCP ports must drop as DROP_ICMP6_INVALID.
        {
            _Alignas(8) u8 ptb_storage[2 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + 56] = {0};
            u8 *ptb = ptb_storage + 2;
            struct ethhdr *e6 = (struct ethhdr *)ptb;
            struct ipv6hdr *ip6 = (struct ipv6hdr *)(e6 + 1);
            struct icmp6hdr *ic6 = (struct icmp6hdr *)(ip6 + 1);
            struct ipv6hdr *in6 = (struct ipv6hdr *)(ic6 + 1);
            u16 *in6_ports = (u16 *)(in6 + 1);
            e6->h_proto = htons(ETH_P_IPV6);
            ip6->version = 6;
            ip6->hop_limit = 64;
            ip6->nexthdr = IPPROTO_ICMPV6;
            ip6->payload_len = htons(56);
            ip6->saddr.in6_u.u6_addr32[0] = htonl(0x20010db8u);
            ip6->saddr.in6_u.u6_addr32[3] = htonl(0x00000088u);
            ip6->daddr.in6_u.u6_addr32[0] = htonl(0x20010db8u);
            ip6->daddr.in6_u.u6_addr32[3] = htonl(0x00000001u);
            ic6->icmp6_type = 2;
            ic6->icmp6_code = 0;
            in6->version = 6;
            in6->saddr = ip6->daddr;
            in6->nexthdr = IPPROTO_TCP;
            size_t ptb_len = sizeof(*e6) + sizeof(*ip6) + 56;
            u64 prev_icmp6_inv = counters.cnt[XDP_REASON_DROP_ICMP6_INVALID];
            assert(run(ptb, ptb_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ICMP6_INVALID] == prev_icmp6_inv + 1);
            in6_ports[0] = htons(443);
            in6_ports[1] = htons(54321);
            filter = (filter_t){.set = 1, .action = 1};
            assert(run(ptb, ptb_len) == XDP_PASS);
        }
#endif

#ifdef ENABLE_TCP_JUNK_FILTER
        // 12) Pure-SYN TCP options validation (RFC 9293 §3.1) + TFO compatibility:
        //     malformed option lengths/bounds or disallowed SYN SACK blocks drop as DROP_TCP_BAD_SYN
        //     without an immediate ban, while unknown option kinds and valid TFO cookies pass.
        {
            u32 syn_src = htonl(0xC6336499u);
            u32 syn_dst = htonl(0xCB007101u);
            filter = (filter_t){.set = 1, .action = 1};
            mock_has_sock = 1;
            mock_sock.state = BPF_TCP_LISTEN;

            struct {
                const u8 opts[24];
                u8 doff;
                u8 payload_len;
                int expect_verdict;
                xdp_reason_t expect_reason;
            } cases[] = {
                // Valid MSS(1460) + SACK_PERM + TS(nonzero TSecr allowed) + NOP + WScale + unknown(kind=253,len=4)
                { { 2,4,5,180, 4,2, 8,10,0,0,0,1,0,0,0,9, 1, 3,3,7, 253,4,0,0 }, 11, 0, XDP_PASS, XDP_REASON_ALLOW_FILTER },
                // Valid TFO cookie request (kind=34, len=2) without payload
                { { 2,4,5,180, 34,2, 1, 0 }, 7, 0, XDP_PASS, XDP_REASON_ALLOW_FILTER },
                // Valid TFO cookie (kind=34, len=10) with SYN payload
                { { 2,4,5,180, 34,10,1,2,3,4,5,6,7,8, 1, 1 }, 9, 4, XDP_PASS, XDP_REASON_ALLOW_FILTER },
                // Valid SYN options with payload but no TFO cookie -> DROP_TCP_SYN_DATA
                { { 2,4,5,180, 4,2, 1, 1 }, 7, 4, XDP_DROP, XDP_REASON_DROP_TCP_SYN_DATA },
                // Option length < 2 (len=0) -> DROP_TCP_BAD_SYN
                { { 2,0,5,180 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Option length < 2 (len=1) -> DROP_TCP_BAD_SYN
                { { 30,1,0,0 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Option length overruns TCP header (pos+len > opt_len) -> DROP_TCP_BAD_SYN
                { { 2,4,5,180, 8,10,0,0 }, 7, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Truncated 1-byte option header at end of options -> DROP_TCP_BAD_SYN
                { { 1,1,1,2 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Wrong MSS length (len=3) -> DROP_TCP_BAD_SYN
                { { 2,3,5,0 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Tiny MSS (< 256) -> DROP_TCP_BAD_SYN
                { { 2,4,0,64 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Wrong Window Scale length (len=4) -> DROP_TCP_BAD_SYN
                { { 3,4,7,0 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Wrong SACK-Permitted length (len=4) -> DROP_TCP_BAD_SYN
                { { 4,4,0,0 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // SACK data block (kind=5) on pure SYN -> DROP_TCP_BAD_SYN
                { { 5,10,0,0,0,1,0,0,0,2, 1, 1 }, 8, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Wrong Timestamps length (len=8) -> DROP_TCP_BAD_SYN
                { { 8,8,0,0,0,1,0,0 }, 7, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Invalid TFO length (len=4) -> DROP_TCP_BAD_SYN
                { { 34,4,1,2 }, 6, 0, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
                // Invalid TFO odd length (len=7) -> DROP_TCP_BAD_SYN
                { { 34,7,1,2,3,4,5, 0 }, 7, 4, XDP_DROP, XDP_REASON_DROP_TCP_BAD_SYN },
            };

            for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++)
            {
                _Alignas(8) u8 buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + 64] = {0};
                u8 *pkt = buf + 2;
                struct ethhdr *e = (struct ethhdr *)pkt;
                struct iphdr *ip = (struct iphdr *)(e + 1);
                struct tcphdr *t = (struct tcphdr *)(ip + 1);
                size_t tcp_len = (size_t)cases[ci].doff * 4;
                size_t opt_len = tcp_len - sizeof(*t);
                size_t total_len = sizeof(*e) + sizeof(*ip) + tcp_len + cases[ci].payload_len;
                e->h_proto = htons(ETH_P_IP);
                ip->version = 4;
                ip->ihl = 5;
                ip->ttl = 64;
                ip->tot_len = htons((u16)(sizeof(*ip) + tcp_len + cases[ci].payload_len));
                ip->protocol = IPPROTO_TCP;
                ip->saddr = syn_src;
                ip->daddr = syn_dst;
                t->source = htons(54321);
                t->dest = htons(443);
                t->doff = cases[ci].doff;
                t->syn = 1;
                t->window = htons(65535);
                memcpy((u8 *)(t + 1), cases[ci].opts, opt_len);
                u64 prev_reason = counters.cnt[cases[ci].expect_reason];
                int prev_blocks = mock_block_updates;
#ifdef ENABLE_ABUSE_STRIKES
                mock_reset_abuse();
#endif
                assert(run(pkt, total_len) == cases[ci].expect_verdict);
                assert(counters.cnt[cases[ci].expect_reason] == prev_reason + 1);
                assert(mock_block_updates == prev_blocks); // First strike in an empty window.
                mock_time_ns += NANO_TO_SEC; // keep SYN rate-limit windows fresh
            }
            mock_has_sock = 0;
        }
#endif

#ifdef ENABLE_QUIC_PREFILTER
        // 13) QUIC v1/v2 prefilter on UDP 443 + unified SYN/QUIC Initial rate limits & cache skip:
        {
            u32 q_src = htonl(0xC63364AAu);
            u32 q_dst = htonl(0xCB007101u);
            filter = (filter_t){.set = 1, .action = 1, .allow_time = 60,
                                .udp = {.enabled = 1, .do_dport_min = 1, .dport_min = 443,
                                        .do_dport_max = 1, .dport_max = 443}};
            mock_has_sock = 1;
            mock_sock.state = BPF_TCP_CLOSE;
            mock_reset_allow_ip();
            mock_reset_syn_icmp_rl();

            _Alignas(8) u8 qbuf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + 1220] = {0};
            u8 *qpkt = qbuf + 2;
            struct ethhdr *qe = (struct ethhdr *)qpkt;
            struct iphdr *qip = (struct iphdr *)(qe + 1);
            struct udphdr *qudp = (struct udphdr *)(qip + 1);
            u8 *qpay = (u8 *)(qudp + 1);
            qe->h_proto = htons(ETH_P_IP);
            qip->version = 4;
            qip->ihl = 5;
            qip->ttl = 64;
            qip->protocol = IPPROTO_UDP;
            qip->saddr = q_src;
            qip->daddr = q_dst;
            qudp->source = htons(54321);
            qudp->dest = htons(443);

            // Helper lambda-style macro to size and run UDP 443 packet.
            #define RUN_QUIC(paylen) ({ \
                qip->tot_len = htons((u16)(sizeof(*qip) + sizeof(*qudp) + (paylen))); \
                qudp->len = htons((u16)(sizeof(*qudp) + (paylen))); \
                run(qpkt, sizeof(*qe) + sizeof(*qip) + sizeof(*qudp) + (paylen)); \
            })

            // a) Short non-QUIC payload (<18B) -> DROP_UDP_QUIC_INVALID (drop-only)
            memset(qpay, 0, 1220);
            qpay[0] = 0x40;
            u64 qinv = counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID];
            int qblks = mock_block_updates;
            assert(RUN_QUIC(17) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 1);
            assert(mock_block_updates == qblks);

            // b) Long Header with unknown version (0xdeadbeef) -> DROP_UDP_QUIC_INVALID
#ifdef ENABLE_ABUSE_STRIKES
            mock_reset_abuse();
#endif
            qpay[0] = 0xC0; qpay[1] = 0xde; qpay[2] = 0xad; qpay[3] = 0xbe; qpay[4] = 0xef;
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 2);

            // c) Long Header v1 Retry (type=3, 0xF0) from client -> DROP_UDP_QUIC_INVALID
            qpay[0] = 0xF0; qpay[1] = 0; qpay[2] = 0; qpay[3] = 0; qpay[4] = 1; qpay[5] = 8; qpay[14] = 8;
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 3);

            // d) QUIC v1 Initial < 1200B -> DROP_UDP_QUIC_INVALID
            qpay[0] = 0xC0; qpay[1] = 0; qpay[2] = 0; qpay[3] = 0; qpay[4] = 1; qpay[5] = 8; qpay[14] = 8;
            assert(RUN_QUIC(1199) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 4);

            // e) Reject oversized DCIDs before following the length field.
#ifdef ENABLE_ABUSE_STRIKES
            mock_reset_abuse();
#endif
            qpay[5] = 21;
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 5);

            // f) QUIC v1 Initial with SCID > 20 -> DROP_UDP_QUIC_INVALID
            qpay[5] = 8; qpay[14] = 21;
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 6);

            // g) Valid QUIC v1 Initial (>=1200B, DCID=8, SCID=8) passes, does NOT populate map_allow
            qpay[5] = 8; qpay[14] = 8;
            allow_key4_t qkey = {.src_ip = q_src, .dst_ip = q_dst,
                                 .src_port = qudp->source, .dst_port = qudp->dest, .protocol = IPPROTO_UDP};
            assert(RUN_QUIC(1200) == XDP_PASS);
            assert(!lookup(&map_allow, &qkey));

            // A subsequent Initial can carry a short server-issued DCID or
            // a greased QUIC bit. Both still bypass the tuple cache.
            qpay[5] = 4; qpay[10] = 8;
            assert(RUN_QUIC(1200) == XDP_PASS && !lookup(&map_allow, &qkey));
            qpay[0] = 0x80; qpay[5] = 8;
            assert(RUN_QUIC(1200) == XDP_PASS && !lookup(&map_allow, &qkey));
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == qinv + 6);

            // h) Valid QUIC v2 Initial (version 0x6b3343cf, type=1 -> 0xD0) passes, does NOT populate map_allow
            qpay[0] = 0xD0; qpay[1] = 0x6b; qpay[2] = 0x33; qpay[3] = 0x43; qpay[4] = 0xcf;
            qpay[5] = 8; qpay[14] = 8;
            assert(RUN_QUIC(1200) == XDP_PASS);
            assert(!lookup(&map_allow, &qkey));

            // i) Short header at the local 18B floor with a greased QUIC bit passes & populates map_allow
            memset(qpay, 0, 32);
            qpay[0] = 0x00; // Short header, Fixed Bit = 0 (greased)
            assert(RUN_QUIC(18) == XDP_PASS);
            assert(lookup(&map_allow, &qkey) != NULL);

            // j) Subsequent QUIC v1 Initial still skips allow cache and hits unified SYN/QUIC rate limits!
            qpay[0] = 0xC0; qpay[1] = 0; qpay[2] = 0; qpay[3] = 0; qpay[4] = 1; qpay[5] = 8; qpay[14] = 8;
#ifdef ENABLE_TCP_SYN_GLOBAL_RL
            mock_syn_global_rl.pps = TCP_SYN_GLOBAL_MAX_PPS;
            mock_syn_global_rl.next_update = mock_time_ns + NANO_TO_SEC;
            u64 qgrl = counters.cnt[XDP_REASON_DROP_UDP_QUIC_GLOBAL_RL];
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_GLOBAL_RL] == qgrl + 1);
            mock_syn_global_rl.pps = 0;
#endif
#ifdef ENABLE_TCP_SYN_IP_RL
            // Cold-start soft drop when unshielded (> TCP_SYN_IP_COLD_MAX_PPS)
            mock_time_ns += 2 * NANO_TO_SEC;
            u64 qsoft = counters.cnt[XDP_REASON_DROP_UDP_QUIC_IP_SOFT];
            u64 qhard = counters.cnt[XDP_REASON_DROP_UDP_QUIC_IP_RL];
            for (int k = 0; k < TCP_SYN_IP_COLD_MAX_PPS; k++) assert(RUN_QUIC(1200) == XDP_PASS);
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_IP_SOFT] == qsoft + 1);
            // Hard limit (> TCP_SYN_IP_MAX_PPS) drops with DROP_UDP_QUIC_IP_RL and bans
            int qblks_before = mock_block_updates;
            for (int k = TCP_SYN_IP_COLD_MAX_PPS + 1; k < TCP_SYN_IP_MAX_PPS; k++) assert(RUN_QUIC(1200) == XDP_DROP);
            assert(RUN_QUIC(1200) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_IP_RL] == qhard + 1);
#if TCP_SYN_IP_BLOCK_TIME > 0
            assert(mock_block_updates == qblks_before + 1);
#ifdef ENABLE_FILTER_LOGGING
            assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_UDP_QUIC_IP_RL);
            assert(mock_log_event.ip_pps == TCP_SYN_IP_MAX_PPS + 1);
            assert(mock_log_event.src_port == qudp->source && mock_log_event.dst_port == qudp->dest);
#endif
#endif
#endif
            #undef RUN_QUIC
            mock_has_sock = 0;
        }
#endif

#ifdef ENABLE_ABUSE_STRIKES
        // 14) Slow-path cumulative abuse strike escalation:
        //     malformed QUIC (+3 x4), orphan TCP (+2 x5), persistent unshielded half-open SYN (+2 x5 across seconds,
        //     while 1s bursts only count once), mixed probes (+6 + +4), and shield exemption.
        {
            u32 ab_src = htonl(0xC63364B0u);
            u32 ab_dst = htonl(0xCB007101u);
            filter = (filter_t){.set = 1, .action = 1, .allow_time = 60};
            mock_has_sock = 1;
            mock_sock.state = BPF_TCP_LISTEN;
            mock_reset_allow_ip();
            mock_reset_abuse();
            mock_time_ns += 10 * NANO_TO_SEC;

            // a) Malformed QUIC UDP 443: 3 drops as QUIC_INVALID, 4th escalates to DROP_ABUSE_STRIKE + ban
#ifdef ENABLE_QUIC_PREFILTER
            _Alignas(8) u8 badq_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + 8] = {0};
            u8 *badq = badq_buf + 2;
            struct ethhdr *bqe = (struct ethhdr *)badq;
            struct iphdr *bqi = (struct iphdr *)(bqe + 1);
            struct udphdr *bqu = (struct udphdr *)(bqi + 1);
            bqe->h_proto = htons(ETH_P_IP);
            bqi->version = 4; bqi->ihl = 5; bqi->ttl = 64; bqi->protocol = IPPROTO_UDP;
            bqi->tot_len = htons(sizeof(*bqi) + sizeof(*bqu) + 8);
            bqi->saddr = ab_src; bqi->daddr = ab_dst;
            bqu->source = htons(54321); bqu->dest = htons(443);
            bqu->len = htons(sizeof(*bqu) + 8);
            size_t badq_len = sizeof(*bqe) + sizeof(*bqi) + sizeof(*bqu) + 8;

            u64 ab_cnt = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            int ab_blks = mock_block_updates;
            int ab_logs = mock_log_submits;
            u64 invalid_before = counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID];
            for (int k = 0; k < 3; k++) assert(run(badq, badq_len) == XDP_DROP);
            assert(mock_log_submits == ab_logs);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt && mock_block_updates == ab_blks);
            assert(run(badq, badq_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt + 1 && mock_block_updates == ab_blks + 1);
            assert(counters.cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] == invalid_before + 3);
#ifdef ENABLE_FILTER_LOGGING
            assert(mock_log_submits == ab_logs + 1);
            assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_ABUSE_STRIKE);
            assert(mock_log_event.protocol == IPPROTO_UDP && mock_log_event.ip_pps == 12);
            assert(mock_log_event.src_port == bqu->source && mock_log_event.dst_port == bqu->dest);
#endif
            assert(lookup(&map_abuse, &ab_src) == NULL); // cleared on successful ban
            // A live shield exempts scoring, never the protocol rejection itself.
            assert(!bpf_map_update_elem(&map_allow_ip, &ab_src,
                   &(shield_value_t){.outbound_expires = mock_time_ns + NANO_TO_SEC}, BPF_ANY));
            assert(run(badq, badq_len) == XDP_DROP);
            assert(!lookup(&map_abuse, &ab_src));
            mock_reset_allow_ip();
#endif

            // b) Orphan TCP RST on listening port 443: 4 drops as DROP_TCP_NO_SOCK, 5th escalates to DROP_ABUSE_STRIKE
#ifdef ENABLE_TCP_INBOUND_SOCK_CHECK
            mock_reset_abuse();
            _Alignas(8) u8 ort_buf[2 + sizeof(struct ethhdr) + sizeof(struct iphdr) + 28] = {0};
            u8 *ort = ort_buf + 2;
            struct ethhdr *oe = (struct ethhdr *)ort;
            struct iphdr *oi = (struct iphdr *)(oe + 1);
            struct tcphdr *ot = (struct tcphdr *)(oi + 1);
            oe->h_proto = htons(ETH_P_IP);
            oi->version = 4; oi->ihl = 5; oi->ttl = 64; oi->protocol = IPPROTO_TCP;
            oi->tot_len = htons(sizeof(*oi) + 24);
            oi->saddr = ab_src; oi->daddr = ab_dst;
            ot->source = htons(55000); ot->dest = htons(443); ot->doff = 6; ot->rst = 1; ot->window = htons(65535);
            size_t ort_len = sizeof(*oe) + sizeof(*oi) + 24;

#ifdef ENABLE_QUIC_PREFILTER
            // Mixed UDP/TCP strikes, failed ban, cooldown and retry.
            int before_mix = mock_block_updates;
            int mix_logs = mock_log_submits;
            u64 failures = counters.ban_busy + counters.ban_full + counters.ban_error;
            u64 failed_mix = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE_FAILED];
            assert(run(badq, badq_len) == XDP_DROP);
            assert(run(badq, badq_len) == XDP_DROP);
            assert(run(ort, ort_len) == XDP_DROP && mock_block_updates == before_mix);
            mock_block_failure = 1;
            assert(run(ort, ort_len) == XDP_DROP && mock_block_updates == before_mix + 1);
            mock_block_failure = 0;
            assert(run(ort, ort_len) == XDP_DROP && mock_block_updates == before_mix + 1);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE_FAILED] == failed_mix + 2);
            assert(counters.ban_busy + counters.ban_full + counters.ban_error == failures + 1);
            assert(mock_log_submits == mix_logs);
            mock_time_ns += NANO_TO_SEC / 4;
            assert(run(ort, ort_len) == XDP_DROP && mock_block_updates == before_mix + 2);
#ifdef ENABLE_FILTER_LOGGING
            assert(mock_log_submits == mix_logs + 1);
            assert(mock_log_event.filter_id == -(int)XDP_REASON_DROP_ABUSE_STRIKE);
            assert(mock_log_event.protocol == IPPROTO_TCP && mock_log_event.ip_pps == 10);
            assert(mock_log_event.src_port == ot->source && mock_log_event.dst_port == ot->dest);
#endif
            assert(!lookup(&map_abuse, &ab_src));
#endif
            u64 ab_cnt2 = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            int ab_blks2 = mock_block_updates;
            for (int k = 0; k < 4; k++) assert(run(ort, ort_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt2 && mock_block_updates == ab_blks2);
            assert(run(ort, ort_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt2 + 1 && mock_block_updates == ab_blks2 + 1);

            // c) Persistent unshielded half-open SYN: 6 SYNs in the same second only score once (+2),
            //    4 more across distinct seconds reach 10 and escalate to DROP_ABUSE_STRIKE.
#ifdef ENABLE_ALLOW_CACHE
            mock_reset_abuse();
            mock_time_ns += 2 * NANO_TO_SEC;
            ot->rst = 0; ot->syn = 1;
            // Closed ports use scan strikes. Only a cacheable LISTEN SYN can
            // reasonably be expected to earn a shield after the handshake.
            for (int i = 0; i < 6; i++)
            {
                mock_time_ns += 2 * NANO_TO_SEC;
                mock_has_sock = i != 0;
                mock_sock.state = i == 1 ? BPF_TCP_ESTABLISHED : BPF_TCP_LISTEN;
                filter.set = i != 2;
                filter.allow_time = i < 3 ? 60 : 0;
                assert(run(ort, ort_len) == XDP_PASS);
                assert(!lookup(&map_abuse, &ab_src));
            }
            filter.allow_time = 60;
            mock_time_ns += 2 * NANO_TO_SEC;
            u64 ab_cnt3 = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            int ab_blks3 = mock_block_updates;
            for (int k = 0; k < 6; k++) assert(run(ort, ort_len) == XDP_PASS);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt3 && mock_block_updates == ab_blks3);
            // Simulate a packet timestamped just before another CPU scored the SYN.
            assert(!abuse_strike_update(&map_abuse, &ab_src, (1U << 16) | ABUSE_WEIGHT_HALF_SYN, mock_time_ns - 1));
            assert(abuse_points(lookup(&map_abuse, &ab_src)) == ABUSE_WEIGHT_HALF_SYN);
            for (int k = 0; k < 3; k++)
            {
                mock_time_ns += NANO_TO_SEC + 1000;
                assert(run(ort, ort_len) == XDP_PASS);
            }
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt3 && mock_block_updates == ab_blks3);
            mock_time_ns += NANO_TO_SEC + 1000;
            assert(run(ort, ort_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt3 + 1 && mock_block_updates == ab_blks3 + 1);
            // e) Established FIN+ACK or RST (SO_LINGER=0 health probe) refunds one pending half-SYN
            //    strike without clearing unrelated abuse score or allowing replay underflow.
            mock_reset_abuse();
            u64 ab_cnt_probe = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            int ab_blks_probe = mock_block_updates;
            for (int k = 0; k < 8; k++)
            {
                mock_time_ns += NANO_TO_SEC + 1000;
                mock_sock.state = BPF_TCP_LISTEN;
                ot->syn = 1; ot->ack = 0; ot->fin = 0; ot->rst = 0;
                assert(run(ort, ort_len) == XDP_PASS);
                abuse_state_t *st_probe = lookup(&map_abuse, &ab_src);
                assert(st_probe && abuse_points(st_probe) == ABUSE_WEIGHT_HALF_SYN && st_probe->last_syn_ts != 0);
                mock_sock.state = BPF_TCP_ESTABLISHED;
                ot->syn = 0;
                if (k & 1) { ot->ack = 1; ot->fin = 1; ot->rst = 0; }
                else       { ot->ack = 1; ot->fin = 0; ot->rst = 1; }
                assert(run(ort, ort_len) == XDP_PASS);
                st_probe = lookup(&map_abuse, &ab_src);
                assert(st_probe && st_probe->tally == 0 && st_probe->last_syn_ts == mock_time_ns);
            }
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt_probe && mock_block_updates == ab_blks_probe);
            // Server closes before any inbound ESTABLISHED packet. The handshake
            // ACK cannot refund, but the peer's reply to our FIN can.
            mock_reset_allow_ip();
            mock_reset_abuse();
            for (int k = 0; k < 6; k++)
            {
                mock_time_ns += 10 * NANO_TO_SEC;
                ot->source = htons(35000 + k);
                ot->syn = 1; ot->ack = ot->fin = ot->rst = 0;
                mock_sock.state = BPF_TCP_LISTEN;
                assert(run(ort, ort_len) == XDP_PASS);
                abuse_state_t *pending = lookup(&map_abuse, &ab_src);
                assert(pending && abuse_points(pending) == ABUSE_WEIGHT_HALF_SYN);
                ot->syn = 0; ot->ack = 1;
                mock_sock.state = BPF_TCP_NEW_SYN_RECV;
                assert(run(ort, ort_len) == XDP_PASS);
                assert(abuse_points(pending) == ABUSE_WEIGHT_HALF_SYN);
                mock_sock.state = k & 1 ? BPF_TCP_FIN_WAIT2 : BPF_TCP_FIN_WAIT1;
                ot->fin = k % 3 == 1;
                ot->rst = k % 3 == 2;
                allow_key4_t key = {.src_ip = ab_src, .dst_ip = ab_dst, .src_port = ot->source,
                                    .dst_port = ot->dest, .protocol = IPPROTO_TCP};
                assert(run(ort, ort_len) == XDP_PASS);
                assert(!pending->tally && pending->last_syn_ts == mock_time_ns);
                assert(!lookup(&map_allow, &key) && !lookup(&map_allow_ip, &ab_src));
            }
            assert(mock_block_updates == ab_blks_probe);
            // Unrelated malformed score (+3) + SYN (+2) = 5; FIN+ACK refunds only 2 (-> 3),
            // and a replayed FIN+ACK must not deduct again.
            mock_reset_abuse();
            mock_time_ns += 2 * NANO_TO_SEC;
            assert(!abuse_strike_update(&map_abuse, &ab_src, ABUSE_WEIGHT_MALFORMED, mock_time_ns));
            mock_sock.state = BPF_TCP_LISTEN;
            ot->syn = 1; ot->ack = 0; ot->fin = 0; ot->rst = 0;
            assert(run(ort, ort_len) == XDP_PASS);
            abuse_state_t *st_mix = lookup(&map_abuse, &ab_src);
            assert(st_mix && abuse_points(st_mix) == ABUSE_WEIGHT_MALFORMED + ABUSE_WEIGHT_HALF_SYN);
            mock_sock.state = BPF_TCP_ESTABLISHED;
            ot->syn = 0; ot->ack = 1; ot->fin = 1; ot->rst = 0;
            assert(run(ort, ort_len) == XDP_PASS);
            assert(st_mix->tally == ABUSE_WEIGHT_MALFORMED && st_mix->last_syn_ts == mock_time_ns);
            assert(run(ort, ort_len) == XDP_PASS);
            assert(st_mix->tally == ABUSE_WEIGHT_MALFORMED && st_mix->last_syn_ts == mock_time_ns);
            // Another connection from this IP can acquire a shield while our
            // SYN is pending. Our close must neither renew it nor evict its flow.
            mock_time_ns += 2 * NANO_TO_SEC;
            ot->source = htons(36000);
            ot->syn = 1; ot->ack = ot->fin = 0;
            mock_sock.state = BPF_TCP_LISTEN;
            assert(run(ort, ort_len) == XDP_PASS);
            ot->source = htons(36001);
            ot->syn = 0; ot->ack = 1;
            mock_sock.state = BPF_TCP_ESTABLISHED;
            assert(run(ort, ort_len) == XDP_PASS);
            assert(abuse_points(st_mix) == ABUSE_WEIGHT_MALFORMED + ABUSE_WEIGHT_HALF_SYN);
            shield_value_t *shared = lookup(&map_allow_ip, &ab_src);
            assert(shared && shield_valid(shared, mock_time_ns));
            shield_value_t original = *shared;
            mock_time_ns += NANO_TO_SEC;
            ot->source = htons(36000);
            mock_sock.state = BPF_TCP_FIN_WAIT1;
            assert(run(ort, ort_len) == XDP_PASS);
            assert(st_mix->tally == ABUSE_WEIGHT_MALFORMED);
            mock_sock.state = BPF_TCP_FIN_WAIT2;
            ot->fin = 1;
            assert(run(ort, ort_len) == XDP_PASS);
            assert(st_mix->tally == ABUSE_WEIGHT_MALFORMED);
            shared = lookup(&map_allow_ip, &ab_src);
            assert(shared && !memcmp(shared, &original, sizeof(original)));
            ot->source = htons(36001);
            ot->fin = 0;
            mock_sock.state = BPF_TCP_ESTABLISHED;
            u64 hits = counters.cnt[XDP_REASON_ALLOW_CACHE];
            assert(run(ort, ort_len) == XDP_PASS && counters.cnt[XDP_REASON_ALLOW_CACHE] == hits + 1);
            mock_reset_allow_ip();
            // f) Short allow_time (5s) with normal data connections every 8s: ESTABLISHED ACK
            //    refunds the pending SYN before seeding the cache, so cached FIN+ACK never causes a ban.
            mock_reset_abuse();
            filter.allow_time = 5;
            u64 ab_cnt_short = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            int ab_blks_short = mock_block_updates;
            for (int k = 0; k < 6; k++)
            {
                mock_time_ns += 8 * NANO_TO_SEC;
                ot->source = htons((u16)(41000 + k));
                mock_sock.state = BPF_TCP_LISTEN;
                ot->syn = 1; ot->ack = 0; ot->fin = 0; ot->rst = 0;
                assert(run(ort, ort_len) == XDP_PASS);
                abuse_state_t *st_s = lookup(&map_abuse, &ab_src);
                assert(st_s && abuse_points(st_s) == ABUSE_WEIGHT_HALF_SYN);
                mock_sock.state = BPF_TCP_ESTABLISHED;
                ot->syn = 0; ot->ack = 1; ot->fin = 0; ot->rst = 0;
                assert(run(ort, ort_len) == XDP_PASS);
                assert(st_s->tally == 0);
                // Subsequent FIN+ACK hits the allow cache; score remains 0.
                ot->fin = 1;
                assert(run(ort, ort_len) == XDP_PASS);
                assert(st_s->tally == 0);
            }
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt_short &&
                   mock_block_updates == ab_blks_short);
            filter.allow_time = 60;
            // g) Tag isolation & cooldown preservation: a different source port cannot refund
            //    another connection's SYN, and refunding preserves the 1s SYN scoring cooldown.
            mock_reset_abuse();
            mock_time_ns += 6 * NANO_TO_SEC;
            ot->source = htons(42001);
            mock_sock.state = BPF_TCP_LISTEN;
            ot->syn = 1; ot->ack = 0; ot->fin = 0; ot->rst = 0;
            assert(run(ort, ort_len) == XDP_PASS);
            abuse_state_t *st_tag = lookup(&map_abuse, &ab_src);
            assert(st_tag && abuse_points(st_tag) == ABUSE_WEIGHT_HALF_SYN);
            // Conn B (different sport) ESTABLISHED FIN+ACK must NOT refund Conn A's pending SYN.
            ot->source = htons(42002);
            mock_sock.state = BPF_TCP_ESTABLISHED;
            ot->syn = 0; ot->ack = 1; ot->fin = 1; ot->rst = 0;
            assert(run(ort, ort_len) == XDP_PASS);
            assert(abuse_points(st_tag) == ABUSE_WEIGHT_HALF_SYN);
            // Conn A ESTABLISHED FIN+ACK refunds Conn A's SYN while keeping last_syn_ts intact.
            ot->source = htons(42001);
            assert(run(ort, ort_len) == XDP_PASS);
            assert(st_tag->tally == 0 && st_tag->last_syn_ts == mock_time_ns);
            // Conn C SYN within 1s after refund is still suppressed by the cooldown.
            mock_time_ns += 1000;
            ot->source = htons(42003);
            mock_sock.state = BPF_TCP_LISTEN;
            ot->syn = 1; ot->ack = 0; ot->fin = 0; ot->rst = 0;
            assert(run(ort, ort_len) == XDP_PASS);
            assert(st_tag->tally == 0);
            ot->source = htons(40000);
            mock_sock.state = BPF_TCP_LISTEN;
            ot->syn = 1; ot->ack = 0; ot->fin = 0; ot->rst = 0;
#endif
#ifdef ENABLE_TCP_JUNK_FILTER
            // d) Mixed optionless pure SYN (doff=5) + non-TFO SYN+Data share the +3 malformed score:
            //    2x optionless SYN (+6) + 1x SYN+Data (+3) = 9 (drop-only), 2nd SYN+Data (+3 = 12) bans.
            mock_reset_abuse();
            mock_time_ns += 2 * NANO_TO_SEC;
            ot->rst = 0; ot->syn = 1; ot->doff = 5;
            oi->tot_len = htons(sizeof(*oi) + 20);
            size_t optless_len = sizeof(*oe) + sizeof(*oi) + 20;
            u64 ab_cnt4 = counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE];
            int ab_blks4 = mock_block_updates;
            assert(run(ort, optless_len) == XDP_DROP);
            assert(run(ort, optless_len) == XDP_DROP);
            // Switch to doff=6 (4B EOL options) + 4B payload without TFO cookie.
            ot->doff = 6;
            oi->tot_len = htons(sizeof(*oi) + 28);
            size_t syndata_len = sizeof(*oe) + sizeof(*oi) + 28;
            assert(run(ort, syndata_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt4 && mock_block_updates == ab_blks4);
            assert(run(ort, syndata_len) == XDP_DROP);
            assert(counters.cnt[XDP_REASON_DROP_ABUSE_STRIKE] == ab_cnt4 + 1 && mock_block_updates == ab_blks4 + 1);
#endif
#endif
            mock_reset_abuse();
            mock_has_sock = 0;
        }
#endif

        filter = (filter_t){0};
    }

#ifdef ENABLE_ALLOW_CACHE
    test_udp_admission();
#endif
    puts("Packet regression tests passed.");
    return 0;
}
