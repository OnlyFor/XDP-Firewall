#pragma once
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
struct test_skb { unsigned long data, data_end; struct bpf_sock *sk; };
#define __sk_buff test_skb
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
static u64 mock_sockops_active = 1, mock_cookie = 1;
static int mock_cb_error;
static struct bpf_sock *mock_passive;
static void *mock_storage(struct bpf_sock *sk, u64 flags)
{
    if (flags) mock_passive = sk;
    return sk == mock_passive ? sk : NULL;
}
#ifdef ENABLE_UDP_SOCKET_ID
static u64 mock_rx_bits;
static struct bpf_sock *mock_udp_sk;
static void *mock_udp_storage(struct bpf_sock *sk, const u64 *init, u64 flags)
{
    if (flags && mock_udp_sk != sk) { mock_udp_sk = sk; mock_rx_bits = init ? *init : 0; }
    return sk == mock_udp_sk ? &mock_rx_bits : NULL;
}
#define bpf_sk_storage_get(map, sk, init, flags) ((void *)(map) == (void *)&map_udp_passive ? mock_udp_storage(sk, init, flags) : mock_storage(sk, flags))
#define bpf_sk_fullsock(sk) (sk)
#define UDP_SOCKET_COOKIE(sk) mock_cookie
static int mock_udp_unbound_port;
#define UDP_SOCKET_UNBOUND_PORT(sk) mock_udp_unbound_port
#else
#define bpf_sk_storage_get(map, sk, init, flags) mock_storage(sk, flags)
#endif
#define bpf_get_socket_cookie(ctx) mock_cookie
#define bpf_get_netns_cookie(ctx) 1ULL
static long mock_sock_ops_cb_flags_set(struct bpf_sock_ops *skops, int flags)
{
    if (mock_cb_error) return mock_cb_error;
    skops->bpf_sock_ops_cb_flags = (u32)flags;
    return 0;
}
#define bpf_sock_ops_cb_flags_set mock_sock_ops_cb_flags_set
#ifdef ENABLE_RODATA_MY_IP
#define XDP_RODATA_CFG_CUSTOM
static xdp_rodata_cfg_t xdp_rodata_cfg;
#endif
#include <xdp/prog.c>

#ifdef ENABLE_OUTBOUND_BYPASS
static struct bpf_sock_tuple mock_tcp_key;
static u64 mock_tcp_owner;
static int mock_tcp_full;
#endif
static filter_t filter, fallback;
static int policy_reads, guard_busy, guard_attempts;
static u32 guard_owner;
static int guard_held, check_retirement;
static u32 mock_generation;
static int switch_during_scan;
static int mock_filter_lookups, mock_tuple_lookups;
static int mock_shield_lookups;
static stats_t counters;
static filter_stats_t mock_filter_stats[2 * MAX_FILTERS];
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
#ifdef ENABLE_ALLOW_CACHE
static cache_caps_t mock_cache_caps[4];
static int mock_cache_caps_enabled, switch_after_caps;
#endif
#ifdef ENABLE_OUTBOUND_BYPASS
static service_ports_t mock_service_ports[4];
static void mock_reset_service_ports(void)
{
    memset(mock_service_ports, 0, sizeof(mock_service_ports));
}
static void mock_set_service_port(int is_tcp, int is_v6, u16 port_host)
{
    u32 base = is_tcp ? 2U : 0U;
    u32 fam = is_v6 ? 1U : 0U;
    mock_service_ports[base].word[fam][port_host >> 6] |= (1ULL << (port_host & 63U));
    mock_service_ports[base | 1U].word[fam][port_host >> 6] |= (1ULL << (port_host & 63U));
}
#endif
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
static u32 mock_udp_egress_active = 1;
static struct { outbound_udp_key_t key; outbound_udp_val_t val; int used; } mock_peer;
static void mock_reset_udp_peers(void)
{
    memset(&mock_peer, 0, sizeof(mock_peer));
    mock_reset_service_ports();
    mock_udp_egress_active = 1;
}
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
#if defined(ENABLE_TCP_SYN_IP_RL) || defined(ENABLE_HANDSHAKE_GLOBAL_RL) || \
    defined(ENABLE_ICMP_IP_RL) || defined(ENABLE_ICMP_GLOBAL_RL)
#define MOCK_PPS_RL_CAP 16
static struct { u32 key; pps_rl_stats_t val; int used; } mock_syn_rl[MOCK_PPS_RL_CAP];
static struct { u32 key; pps_rl_stats_t val; int used; } mock_icmp_rl[MOCK_PPS_RL_CAP];
#ifdef ENABLE_IPV6
static struct { ipv6_track_key_t key; pps_rl_stats_t val; int used; } mock_syn_rl6[MOCK_PPS_RL_CAP];
static struct { ipv6_track_key_t key; pps_rl_stats_t val; int used; } mock_icmp_rl6[MOCK_PPS_RL_CAP];
#endif
#ifdef ENABLE_PERCPU_LRU
static pps_rl_stats_t mock_syn_global_rl[GLOBAL_RL_BUCKETS];
static pps_rl_stats_t mock_icmp_global_rl[GLOBAL_RL_BUCKETS];
#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && (TCP_NO_SOCK_PASS_MAX_PPS > 0)
static pps_rl_stats_t mock_tcp_no_sock_global_rl;
#endif
#else
#ifdef ENABLE_HANDSHAKE_GLOBAL_RL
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
#ifdef ENABLE_HANDSHAKE_GLOBAL_RL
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
static struct { int used; ipv6_track_key_t key; port_scan_state_t val; } mock_port_scan6[MOCK_PORT_SCAN_CAP];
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
static abuse_cfg_t mock_abuse_cfg;
#define MOCK_ABUSE_CAP 8
static struct { int used; u32 key; abuse_state_t val; } mock_abuse[MOCK_ABUSE_CAP];
#ifdef ENABLE_IPV6
static struct { int used; ipv6_track_key_t key; abuse_state_t val; } mock_abuse6[MOCK_ABUSE_CAP];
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
#ifdef ENABLE_IPV6
static u64 *mock_range6;
#endif
#endif
#ifdef ENABLE_FILTERS
#define MOCK_TRUSTED_CAP 8
static struct { int used; lpm_trie_key_t key; u8 val; } mock_trusted_ip[MOCK_TRUSTED_CAP];
#ifdef ENABLE_IPV6
static struct { int used; lpm_trie_key6_t key; u8 val; } mock_trusted_ip6[MOCK_TRUSTED_CAP];
#endif
static void mock_reset_trusted_ips(void)
{
    memset(mock_trusted_ip, 0, sizeof(mock_trusted_ip));
#ifdef ENABLE_IPV6
    memset(mock_trusted_ip6, 0, sizeof(mock_trusted_ip6));
#endif
}
#endif

static void *lookup(const void *map, const void *key)
{
#ifdef ENABLE_SOCKOPS
    if (map == &map_sockops_active) return &mock_sockops_active;
#endif
#ifdef ENABLE_OUTBOUND_BYPASS
    if (map == &map_outbound_tcp_peer)
        return mock_tcp_owner && !memcmp(key, &mock_tcp_key, sizeof(mock_tcp_key)) ? &mock_tcp_owner : NULL;
#endif
#ifdef ENABLE_IP_RANGE_DROP
    if (map == &map_range_drop) return mock_range;
#ifdef ENABLE_IPV6
    if (map == &map_range_drop6) return mock_range6;
#endif
#endif
    if (map == &map_stats) return &counters;
#ifdef ENABLE_FILTERS
    if (map == &map_trusted_ip)
    {
        const lpm_trie_key_t *q = (const lpm_trie_key_t *)key;
        int best = -1;
        for (int i = 0; i < MOCK_TRUSTED_CAP; i++)
        {
            if (!mock_trusted_ip[i].used) continue;
            u32 plen = mock_trusted_ip[i].key.prefix_len;
            if (plen > q->prefix_len) continue;
            u32 mask = plen == 0 ? 0U : htonl(0xFFFFFFFFU << (32 - plen));
            if ((q->data & mask) == (mock_trusted_ip[i].key.data & mask))
            {
                if (best < 0 || plen > mock_trusted_ip[best].key.prefix_len)
                    best = i;
            }
        }
        return best >= 0 ? &mock_trusted_ip[best].val : NULL;
    }
#ifdef ENABLE_IPV6
    if (map == &map_trusted_ip6)
    {
        const lpm_trie_key6_t *q = (const lpm_trie_key6_t *)key;
        int best = -1;
        for (int i = 0; i < MOCK_TRUSTED_CAP; i++)
        {
            if (!mock_trusted_ip6[i].used) continue;
            u32 plen = mock_trusted_ip6[i].key.prefix_len;
            if (plen > q->prefix_len) continue;
            u8 qm[16], km[16];
            memcpy(qm, q->data, sizeof(qm));
            memcpy(km, mock_trusted_ip6[i].key.data, sizeof(km));
            ipv6_mask_prefix(qm, (u8)plen);
            ipv6_mask_prefix(km, (u8)plen);
            if (memcmp(qm, km, sizeof(qm)) == 0)
            {
                if (best < 0 || plen > mock_trusted_ip6[best].key.prefix_len)
                    best = i;
            }
        }
        return best >= 0 ? &mock_trusted_ip6[best].val : NULL;
    }
#endif
    if (map == &map_filter_stats)
    {
        u32 idx = *(const u32 *)key;
        return idx < 2 * MAX_FILTERS ? &mock_filter_stats[idx] : NULL;
    }
#endif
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
            if (mock_port_scan6[i].used && memcmp(&mock_port_scan6[i].key, key, sizeof(ipv6_track_key_t)) == 0)
                return &mock_port_scan6[i].val;
        }
        return NULL;
    }
#endif
#endif
#ifdef ENABLE_ABUSE_STRIKES
    if (map == &map_abuse_cfg2)
    {
        return &mock_abuse_cfg;
    }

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
            if (mock_abuse6[i].used && memcmp(&mock_abuse6[i].key, key, sizeof(ipv6_track_key_t)) == 0)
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
#ifdef ENABLE_ALLOW_CACHE
    if (map == &map_cache_caps)
    {
        if (!mock_cache_caps_enabled) return NULL;
        if (switch_after_caps)
        {
            switch_after_caps = 0;
            mock_allow[0].val.generation = ++mock_generation;
        }
        u32 slot = *(const u32 *)key;
        return slot < 4 ? &mock_cache_caps[slot] : NULL;
    }
#endif
#ifdef ENABLE_OUTBOUND_BYPASS
    if (map == &map_service_ports)
    {
        u32 slot = *(const u32 *)key;
        return slot < 4 ? &mock_service_ports[slot] : NULL;
    }
#endif
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    if (map == &map_udp_egress_active) return &mock_udp_egress_active;
    if (map == &map_outbound_udp_peer)
    {
        return mock_peer.used && !memcmp(&mock_peer.key, key, sizeof(mock_peer.key)) ? &mock_peer.val : NULL;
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
            if (mock_syn_rl6[i].used && memcmp(&mock_syn_rl6[i].key, key, sizeof(ipv6_track_key_t)) == 0) return &mock_syn_rl6[i].val;
        }
        return NULL;
    }
#endif
#endif
#if defined(ENABLE_HANDSHAKE_GLOBAL_RL) && defined(ENABLE_PERCPU_LRU)
    if (map == &map_syn_global_rl)
    {
        u32 idx = *(const u32 *)key;
        return idx < GLOBAL_RL_BUCKETS ? &mock_syn_global_rl[idx] : NULL;
    }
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
            if (mock_icmp_rl6[i].used && memcmp(&mock_icmp_rl6[i].key, key, sizeof(ipv6_track_key_t)) == 0) return &mock_icmp_rl6[i].val;
        }
        return NULL;
    }
#endif
#endif
#if defined(ENABLE_ICMP_GLOBAL_RL) && defined(ENABLE_PERCPU_LRU)
    if (map == &map_icmp_global_rl)
    {
        u32 idx = *(const u32 *)key;
        return (idx < GLOBAL_RL_BUCKETS) ? &mock_icmp_global_rl[idx] : NULL;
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
#ifdef ENABLE_OUTBOUND_BYPASS
    if (map == &map_outbound_tcp_peer)
    {
        if (mock_tcp_full) return -1;
        memcpy(&mock_tcp_key, key, sizeof(mock_tcp_key));
        mock_tcp_owner = *(const u64 *)value;
        return 0;
    }
#endif
#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
    if (map == &map_outbound_udp_peer)
    {
        assert(flags == BPF_NOEXIST && !mock_peer.used);
        memcpy(&mock_peer.key, key, sizeof(mock_peer.key));
        memcpy(&mock_peer.val, value, sizeof(mock_peer.val));
        mock_peer.used = 1;
        return 0;
    }
#endif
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
                if (flags == BPF_NOEXIST) return -EEXIST;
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
            if (mock_port_scan6[i].used && memcmp(&mock_port_scan6[i].key, key, sizeof(ipv6_track_key_t)) == 0)
            {
                if (flags == BPF_NOEXIST) return -EEXIST;
                mock_port_scan6[i].val = *(const port_scan_state_t *)value;
                return 0;
            }
            if (!mock_port_scan6[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx >= 0)
        {
            mock_port_scan6[free_idx].used = 1;
            memcpy(&mock_port_scan6[free_idx].key, key, sizeof(ipv6_track_key_t));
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
            if (mock_abuse6[i].used && memcmp(&mock_abuse6[i].key, key, sizeof(ipv6_track_key_t)) == 0)
            {
                mock_abuse6[i].val = *(const abuse_state_t *)value;
                return 0;
            }
            if (!mock_abuse6[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx >= 0)
        {
            mock_abuse6[free_idx].used = 1;
            memcpy(&mock_abuse6[free_idx].key, key, sizeof(ipv6_track_key_t));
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
            if (mock_syn_rl6[i].used && memcmp(&mock_syn_rl6[i].key, key, sizeof(ipv6_track_key_t)) == 0)
            {
                mock_syn_rl6[i].val = *(const pps_rl_stats_t *)value;
                return 0;
            }
            if (!mock_syn_rl6[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx >= 0)
        {
            mock_syn_rl6[free_idx].used = 1;
            memcpy(&mock_syn_rl6[free_idx].key, key, sizeof(ipv6_track_key_t));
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
            if (mock_icmp_rl6[i].used && memcmp(&mock_icmp_rl6[i].key, key, sizeof(ipv6_track_key_t)) == 0)
            {
                mock_icmp_rl6[i].val = *(const pps_rl_stats_t *)value;
                return 0;
            }
            if (!mock_icmp_rl6[i].used && free_idx < 0) free_idx = i;
        }
        if (free_idx >= 0)
        {
            mock_icmp_rl6[free_idx].used = 1;
            memcpy(&mock_icmp_rl6[free_idx].key, key, sizeof(ipv6_track_key_t));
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
#ifdef ENABLE_OUTBOUND_BYPASS
    if (map == &map_outbound_tcp_peer)
    {
        if (!lookup(map, key)) return -1;
        mock_tcp_owner = 0;
        return 0;
    }
#endif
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
            if (mock_port_scan6[i].used && memcmp(&mock_port_scan6[i].key, key, sizeof(ipv6_track_key_t)) == 0)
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
            if (mock_abuse6[i].used && memcmp(&mock_abuse6[i].key, key, sizeof(ipv6_track_key_t)) == 0)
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
