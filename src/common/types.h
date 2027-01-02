#pragma once

#include <common/int_types.h>
#include <common/reasons.h>

// Both XDP and userspace use the same inclusive monotonic deadline.
static inline int ban_in_force(u64 until, u64 now)
{
    return !until || until >= now;
}

struct filter_ip
{
    unsigned int do_src_ip : 1;
    unsigned int do_dst_ip : 1;
    u32 src_ip;
    u8 src_cidr;

    u32 dst_ip;
    u8 dst_cidr;

#ifdef ENABLE_IPV6
    unsigned int do_src_ip6 : 1;
    unsigned int do_dst_ip6 : 1;
    u32 src_ip6[4];
    u32 src_ip6_mask[4];
    u8 src_ip6_cidr;
    u32 dst_ip6[4];
    u32 dst_ip6_mask[4];
    u8 dst_ip6_cidr;
#endif

    unsigned int do_min_ttl : 1;
    u8 min_ttl;

    unsigned int do_max_ttl : 1;
    u8 max_ttl;

    unsigned int do_min_len : 1;
    u16 min_len;

    unsigned int do_max_len : 1;
    u16 max_len;

    unsigned int do_tos : 1;
    u8 tos;
} typedef filter_ip_t;

struct filter_tcp
{
    unsigned int enabled : 1;

    unsigned int do_sport_min : 1;
    u16 sport_min;

    unsigned int do_sport_max : 1;
    u16 sport_max;

    unsigned int do_dport_min : 1;
    u16 dport_min;

    unsigned int do_dport_max : 1;
    u16 dport_max;

    // TCP flags.
    unsigned int do_urg : 1;
    unsigned int urg : 1;

    unsigned int do_ack : 1;
    unsigned int ack : 1;

    unsigned int do_rst : 1;
    unsigned int rst : 1;

    unsigned int do_psh : 1;
    unsigned int psh : 1;

    unsigned int do_syn : 1;
    unsigned int syn : 1;

    unsigned int do_fin : 1;
    unsigned int fin : 1;

    unsigned int do_ece : 1;
    unsigned int ece : 1;

    unsigned int do_cwr : 1;
    unsigned int cwr : 1;
} typedef filter_tcp_t;

struct filter_udp
{
    unsigned int enabled : 1;

    unsigned int do_sport_min : 1;
    u16 sport_min;

    unsigned int do_sport_max : 1;
    u16 sport_max;

    unsigned int do_dport_min : 1;
    u16 dport_min;

    unsigned int do_dport_max : 1;
    u16 dport_max;
} typedef filter_udp_t;

struct filter_icmp
{
    unsigned int enabled : 1;

    unsigned int do_code : 1;
    u8 code;

    unsigned int do_type : 1;
    u8 type;
} typedef filter_icmp_t;

struct filter
{
    unsigned int set : 1;
    unsigned int log : 1;
    unsigned int enabled : 1;

    u8 action;
    u16 allow_time;          // Eligible TCP/UDP cache lifetime in seconds (0 disables caching).
    u32 block_time;

#ifdef ENABLE_RL_IP
    unsigned int do_ip_pps : 1;
    u64 ip_pps;

    unsigned int do_ip_bps : 1;
#endif

    // Zero-based config index before compaction.
    u32 config_idx;

#ifdef ENABLE_RL_IP
    u64 ip_bps;
#endif

#ifdef ENABLE_RL_FLOW
    unsigned int do_flow_pps : 1;
    u64 flow_pps;

    unsigned int do_flow_bps : 1;
    u64 flow_bps;
#endif

    filter_ip_t ip;

    filter_tcp_t tcp;
    filter_udp_t udp;
    filter_icmp_t icmp;
#if defined(ENABLE_IPV6) && defined(ALLOW_SINGLE_IP_V4_V6)
    // A full trailing word makes older rule maps fail the value-size check.
    u64 ip_version; // 0 for both families, otherwise 4 or 6
#endif
} __attribute__((__aligned__(8))) typedef filter_t;

struct stats
{
    u64 cnt[XDP_REASON_MAX];
    // Separate diagnostics: never double-count a packet in the verdict totals.
    u64 ban_busy, ban_full, ban_error;
    u64 ban_applied, ban_cancelled;
    u64 log_dropped;
    u64 pass_bytes, drop_bytes;
    u64 v4_pass, v4_drop;
#ifdef ENABLE_IPV6
    u64 v6_pass, v6_drop;
#endif
    // Last counted verdict reason on this CPU for optional fexit latency tracing (0 = none).
    u64 last_reason;
} typedef stats_t;

struct filter_stats
{
    u64 allow;
    u64 drop;
} typedef filter_stats_t;

typedef struct
{
    u32 threshold;
    u32 window_sec;
    u32 block_time;
    u32 escalate_cfg; // Bits 0..3: max_level (0=off). Bits 4..7: shift (1=x2, 2=x4). Bits 8..15: decay_hours. Bits 16..31: max_hours.
} abuse_cfg_t;

_Static_assert(sizeof(abuse_cfg_t) == 16, "Keep abuse_cfg_t map value size stable");

#define ABUSE_ESCALATE_PACK(max_lvl, shift, decay_h, max_h) \
    (((u32)(max_lvl) & 0xFU) | (((u32)(shift) & 0xFU) << 4) | \
     (((u32)(decay_h) & 0xFFU) << 8) | (((u32)(max_h) & 0xFFFFU) << 16))
#define ABUSE_ESCALATE_MAX_LEVEL(cfg)   ((u32)((cfg).escalate_cfg & 0xFU))
#define ABUSE_ESCALATE_SHIFT(cfg)       ((u32)(((cfg).escalate_cfg >> 4) & 0xFU))
#define ABUSE_ESCALATE_DECAY_HOURS(cfg) ((u32)(((cfg).escalate_cfg >> 8) & 0xFFU))
#define ABUSE_ESCALATE_MAX_HOURS(cfg)   ((u32)(((cfg).escalate_cfg >> 16) & 0xFFFFU))

struct cl_stats
{
    u64 pps;
    u64 bps;
    u64 next_update;
} typedef cl_stats_t;

// Dual-stack 65536-bit service port bitmap (16 KiB per bank; [0]=IPv4, [1]=IPv6).
// map_service_ports uses 4 slots: [0..1] = UDP banks 0/1, [2..3] = TCP banks 0/1.
typedef struct
{
    u64 word[2][1024];
} service_ports_t;

_Static_assert(sizeof(service_ports_t) == 16384, "Keep service_ports_t size stable");

// Dynamic allow-cache eviction thresholds (>= threshold evicts; 0 disables).
// map_cache_caps uses 4 slots: [0..1] = UDP banks 0/1, [2..3] = TCP banks 0/1.
typedef struct
{
    u64 flow_pps;
    u64 flow_bps;
    u64 ip_pps;
    u64 ip_bps;
} cache_caps_t;

_Static_assert(sizeof(cache_caps_t) == 32, "Keep cache_caps_t size stable");

// TX grant for an exact UDP tuple, optionally bound to a socket cookie.
typedef struct
{
    u32 local[4];
    u32 remote[4];
    u16 local_port;
    u16 remote_port;
    u8  family; // 4 or 6
    u8  _pad[3];
#ifdef ENABLE_UDP_SOCKET_ID
    u64 cookie;
#endif
} outbound_udp_key_t;

#ifdef ENABLE_UDP_SOCKET_ID
_Static_assert(sizeof(outbound_udp_key_t) == 48, "UDP socket key layout");
#else
_Static_assert(sizeof(outbound_udp_key_t) == 40, "Keep outbound_udp_key_t size stable");
#endif

typedef struct
{
    u64 expiry;
} outbound_udp_val_t;

_Static_assert(sizeof(outbound_udp_val_t) == 8, "Keep outbound_udp_val_t size stable");

// Only the shared inbound IP counters can carry a cross-CPU UDP token.
// Per-CPU counters instead use a separate shared hash containing just the ID.
#if defined(ENABLE_ALLOW_CACHE) && !defined(ENABLE_PERCPU_LRU)
typedef struct
{
    cl_stats_t rate;
    u64 udp_id;
} ip_stats_t;
typedef ip_stats_t udp_admission_t;
#define UDP_ADMISSION_MAP4 "map_ip_stats"
#define UDP_ADMISSION_MAP6 "map_ip6_stats"
#else
typedef cl_stats_t ip_stats_t;
typedef struct { u64 udp_id; } udp_admission_t;
#define UDP_ADMISSION_MAP4 "map_udp_id"
#define UDP_ADMISSION_MAP6 "map_udp_id6"
#endif

struct pps_rl_stats
{
    u64 pps;
    u64 next_update;
} typedef pps_rl_stats_t;

struct port_scan_state
{
    u64 expire;
    u64 retry_after;
    u64 tally; // Bits 0..7: strikes. Bits 16..31: last_dport. Bits 32..47: prev_dport.
} typedef port_scan_state_t;

_Static_assert(sizeof(port_scan_state_t) == 24, "Keep the per-source port-scan map footprint stable");

static inline u64 port_scan_pack(u8 strikes, u16 last_dport, u16 prev_dport)
{
    return (u64)strikes | ((u64)last_dport << 16) | ((u64)prev_dport << 32);
}

static inline u8 port_scan_strikes(const port_scan_state_t *st)
{
    return (u8)st->tally;
}

struct abuse_state
{
    u64 expire;
    u32 retry_left_ms; // Remaining window at last attempt, rounded down + 1 (0 = not armed).
    u32 ban_hist;      // Bits 0..3: next level. Bits 4..31: absolute expiry tick (10 minutes).
    u64 last_syn_ts;   // Half-SYN scoring cooldown (3s per source), independent of pending_syn.
    u64 last_empty_ts; // Empty/reject close scoring cooldown (2s per source), independent of pending_empty.
    u64 tally;         // Bits 0..15: total score. Bits 16..31: pending_syn. Bits 32..47: pending_empty. Bits 48..55: ban flags.
} typedef abuse_state_t;

_Static_assert(sizeof(abuse_state_t) == 40, "Keep the per-source abuse map footprint stable");

#define ABUSE_BAN_TICK_NS (600ULL * 1000000000ULL)
_Static_assert(~0ULL / ABUSE_BAN_TICK_NS < (1ULL << 28), "Ban ticks must cover all u64 timestamps");

static inline u32 abuse_pack_ban_hist(u8 level, u32 end_tick)
{
    return (end_tick << 4) | (level & 15U);
}

static inline u32 abuse_time_tick(u64 ns)
{
    return ns / ABUSE_BAN_TICK_NS;
}

static inline u16 abuse_points(const abuse_state_t *st)
{
    return (u16)st->tally;
}

static inline u16 abuse_pending_syn(const abuse_state_t *st)
{
    return (u16)(st->tally >> 16);
}

struct flow
{
    u32 ip;
    u16 src_port;
    u16 dst_port;
    u8 protocol;
    u8 _pad[3];
} typedef flow_t;

struct flow6
{
    u128 ip;
    u16 src_port;
    u16 dst_port;
    u8 protocol;
    u8   _pad[11];
} typedef flow6_t;

#define FILTER_LOG_FLAG_BLOCK_SHIELDED  (1U << 0)
#define FILTER_LOG_FLAG_OUTBOUND_UNCONN (1U << 1)
#define FILTER_LOG_FLAG_BLOCK_SKIPPED   (1U << 2)
#define FILTER_LOG_FLAG_RULE_SNAPSHOT   (1U << 3)
#define FILTER_LOG_FLAG_RULE_ALLOW      (1U << 4)
#define FILTER_LOG_FLAG_BLOCK_FAILED    (1U << 5)
// Sampled rule drops carry the socket lookup result in the two spare bits.
#define FILTER_LOG_LOOKUP_SHIFT         6
#define LOOKUP_NO_SOCKET                1U
#define LOOKUP_UDP_NO_GRANT             2U
#define LOOKUP_TCP_NO_OWNER             3U

// Shared with the optional TCP lookup probes.
#define OUTBOUND_MATCH_NONE       0
#define OUTBOUND_MATCH_TCP        1
#define OUTBOUND_MATCH_TCP_NEW    2
#define OUTBOUND_MATCH_UDP        3
#define OUTBOUND_MATCH_UDP_UNCONN 4
#define OUTBOUND_MATCH_TCP_SYN_ACK_ESTABLISHED 5
// Miss codes carry the inbound guard state above the three verdict bits.
#define OUTBOUND_MATCH_UDP_UNCONN_MISS (LOOKUP_UDP_NO_GRANT << 3)
#define OUTBOUND_MATCH_NO_SOCK (LOOKUP_NO_SOCKET << 3)
#define OUTBOUND_MATCH_TCP_NO_OWNER (LOOKUP_TCP_NO_OWNER << 3)

#define OUTBOUND_LOOKUP_UDP         0
#define OUTBOUND_LOOKUP_TCP         1
#define OUTBOUND_LOOKUP_TCP_SYN_ACK 2
#define OUTBOUND_LOOKUP_TCP_RST     3

struct filter_log_event
{
    u64 ts;
    int filter_id;

    int length;

    u32 src_ip;
    u32 src_ip6[4];

    u16 src_port;
    u16 dst_port;

    u32 dst_ip;
    u32 dst_ip6[4];

    u32 rule_time; // ALLOW and DROP times are mutually exclusive (up to XDP_MAX_BLOCK_TIME).

    u8 protocol;
    u8 flags;

    // Automatic ban events also use this field for scan strikes or abuse points.
    u64 ip_pps;
    u64 ip_bps;

    u64 flow_pps;
    u64 flow_bps;
} typedef filter_log_event_t;

struct lpm_trie_key
{
    u32 prefix_len;
    u32 data;
} typedef lpm_trie_key_t;

struct lpm_trie_key6
{
    u32 prefix_len;
    u8 data[16];
} typedef lpm_trie_key6_t;

// Outside the u32 selector range. Only visible while replacing an invalid grant.
#define ALLOW_GENERATION_BUSY (~0ULL)

// A policy switch invalidates old admissions even if an in-flight packet
// finishes inserting an old-generation entry after publication.
typedef struct
{
    u64 expires;
    u64 generation;
    u64 admission_id; // TCP inbound grant or UDP invalidation token. Zero never authorizes a hit.
} allow_value_t;

// One revocation key, two independent grants. Only rule-derived trust is
// invalidated by reload. The socket grant cannot inherit a longer rule TTL.
typedef struct
{
    allow_value_t inbound;
    u64 outbound_expires;
} shield_value_t;

struct allow_key4
{
    u32 src_ip;
    u32 dst_ip;
    u16 src_port;
    u16 dst_port;
    u8  protocol;
    u8  _pad[3];
} typedef allow_key4_t;

#ifdef ENABLE_IPV6
struct allow_key6
{
    u128 src_ip6;
    u128 dst_ip6;
    u16 src_port;
    u16 dst_port;
    u8  protocol;
    u8  _pad[11];
} typedef allow_key6_t;
#endif

#ifdef ENABLE_RODATA_MY_IP
struct xdp_rodata_ip6
{
    u64 lo;
    u64 hi;
} typedef xdp_rodata_ip6_t;

struct xdp_rodata_cfg
{
    u32 arp_enabled;
    u32 my_ip_cnt;
    u32 my_ip_overflow;
    u32 ndp_enabled;
    u32 my_ip6_cnt;
    u32 my_ip6_overflow;
    u32 my_ips[RODATA_MAX_MY_IPS];
    xdp_rodata_ip6_t my_ip6s[RODATA_MAX_MY_IP6S];
} __attribute__((__aligned__(8))) typedef xdp_rodata_cfg_t;
#endif
