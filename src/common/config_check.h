#pragma once

// Internal compile-time validation, derived feature flags, and port-matching helpers
// for src/common/config.h. User-tunable knobs live in src/common/config.h.

#define XDP_MAX_BLOCK_TIME 16777215

#define XDP_CHECK_RANGE(name, lo, hi) \
    _Static_assert((name) >= (lo) && (name) <= (hi), #name " must be in " #lo ".." #hi)
#define XDP_CHECK_MIN(name, lo) \
    _Static_assert((name) >= (lo), #name " must be >= " #lo)
#define XDP_CHECK_BLOCK_TIME(name, lo) \
    XDP_CHECK_RANGE(name, lo, XDP_MAX_BLOCK_TIME)
#define XDP_CHECK_LIMIT_LE(lo, hi) \
    _Static_assert(!((lo) > 0 && (hi) > 0) || (lo) <= (hi), #lo " must be 0 or <= " #hi)
#define XDP_CHECK_LIMIT_LT(lo, hi) \
    _Static_assert(!((lo) > 0 && (hi) > 0) || (lo) < (hi), #lo " must be < " #hi)

// --- Core & local IP checks ---

#if defined(ENABLE_NDP_FILTER) && !defined(ENABLE_IPV6)
#error "ENABLE_NDP_FILTER requires ENABLE_IPV6"
#endif

XDP_CHECK_MIN(MAX_FILTERS, 1);
XDP_CHECK_MIN(MAX_BLOCK, 1);
XDP_CHECK_MIN(RODATA_MAX_MY_IPS, 1);
XDP_CHECK_MIN(RODATA_MAX_MY_IP6S, 1);
XDP_CHECK_RANGE(STATS_FILTER_TOP_N, 0, MAX_FILTERS);

// --- Port matching helpers ---

#define XDP_PORT_MATCH(p, dport) ((dport) == (p)) ||

#ifdef ENABLE_QUIC_PREFILTER
#ifndef ENABLE_UDP_JUNK_FILTER
#error "ENABLE_QUIC_PREFILTER requires ENABLE_UDP_JUNK_FILTER"
#endif
#define IS_QUIC_UDP_PORT(dport) (QUIC_UDP_PORTS(XDP_PORT_MATCH, dport) 0)
#endif

#ifdef ENABLE_WG_PREFILTER
#ifndef ENABLE_UDP_JUNK_FILTER
#error "ENABLE_WG_PREFILTER requires ENABLE_UDP_JUNK_FILTER"
#endif
#define IS_WG_UDP_PORT(dport) (WG_UDP_PORTS(XDP_PORT_MATCH, dport) 0)
#endif

#if defined(ENABLE_UDP_JUNK_FILTER) || defined(ENABLE_TCP_JUNK_FILTER)
XDP_CHECK_BLOCK_TIME(JUNK_FILTER_BLOCK_TIME, 0);
XDP_CHECK_BLOCK_TIME(UDP_JUNK_BLOCK_TIME, 0);
#define IS_HOT_TCP_PORT(dport) (HOT_TCP_PORTS(XDP_PORT_MATCH, dport) 0)
#define IS_HOT_UDP_PORT(dport) (HOT_UDP_PORTS(XDP_PORT_MATCH, dport) 0)
#define UDP_AMP_PRIV_MATCH(p, sport, dport) (((sport) == (p)) && ((dport) < 1024) && ((dport) != (p))) ||
#define IS_UDP_AMP_PRIV_SPORT(sport, dport) (UDP_AMP_PRIV_SPORTS(UDP_AMP_PRIV_MATCH, sport, dport) 0)
#endif

// --- Pure-SYN / QUIC Initial handshake rate limits ---

XDP_CHECK_MIN(TCP_SYN_IP_COLD_MAX_PPS, 0);
XDP_CHECK_MIN(TCP_SYN_IP_MAX_PPS, 0);
XDP_CHECK_MIN(TCP_SYN_IP_SHIELD_REVOKE_PPS, 0);
XDP_CHECK_BLOCK_TIME(TCP_SYN_IP_BLOCK_TIME, 0);
XDP_CHECK_MIN(TCP_SYN_IP_RL_MAX, 1);
XDP_CHECK_MIN(TCP_SYN_GLOBAL_MAX_PPS, 0);
XDP_CHECK_LIMIT_LE(TCP_SYN_IP_COLD_MAX_PPS, TCP_SYN_IP_MAX_PPS);
XDP_CHECK_LIMIT_LE(TCP_SYN_IP_MAX_PPS, TCP_SYN_IP_SHIELD_REVOKE_PPS);

#if TCP_SYN_IP_MAX_PPS > 0
#ifndef ENABLE_TCP_JUNK_FILTER
#error "TCP_SYN_IP_MAX_PPS > 0 requires ENABLE_TCP_JUNK_FILTER"
#endif
#define ENABLE_TCP_SYN_IP_RL
#endif
#if TCP_SYN_GLOBAL_MAX_PPS > 0
#ifndef ENABLE_TCP_JUNK_FILTER
#error "TCP_SYN_GLOBAL_MAX_PPS > 0 requires ENABLE_TCP_JUNK_FILTER"
#endif
#define ENABLE_TCP_SYN_GLOBAL_RL
#endif
#ifndef QUIC_INITIAL_GLOBAL_MAX_PPS
#define QUIC_INITIAL_GLOBAL_MAX_PPS TCP_SYN_GLOBAL_MAX_PPS
#endif
XDP_CHECK_MIN(QUIC_INITIAL_GLOBAL_MAX_PPS, 0);
#if (defined(ENABLE_QUIC_PREFILTER) || defined(ENABLE_WG_PREFILTER)) && QUIC_INITIAL_GLOBAL_MAX_PPS > 0
#define ENABLE_QUIC_GLOBAL_RL
#endif
#if defined(ENABLE_TCP_SYN_GLOBAL_RL) || defined(ENABLE_QUIC_GLOBAL_RL)
#define ENABLE_HANDSHAKE_GLOBAL_RL
#endif

// --- Inbound TCP socket check ---

#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && !defined(ENABLE_FILTERS)
#error "ENABLE_TCP_INBOUND_SOCK_CHECK requires ENABLE_FILTERS"
#endif
XDP_CHECK_MIN(TCP_NO_SOCK_PASS_MAX_PPS, 0);

// --- ICMP / ICMPv6 rate limits ---

XDP_CHECK_MIN(ICMP_IP_MAX_PPS, 0);
XDP_CHECK_BLOCK_TIME(ICMP_IP_BLOCK_TIME, 0);
XDP_CHECK_MIN(ICMP_IP_RL_MAX, 1);
XDP_CHECK_MIN(ICMP_GLOBAL_MAX_PPS, 0);

#if ICMP_IP_MAX_PPS > 0 || ICMP_GLOBAL_MAX_PPS > 0
#ifndef ENABLE_ARP_FILTER
#error "ICMP rate limiting requires ENABLE_ARP_FILTER for IPv4 ICMPv4 prefilter"
#endif
#if defined(ENABLE_IPV6) && !defined(ENABLE_NDP_FILTER)
#error "ICMP rate limiting with ENABLE_IPV6 requires ENABLE_NDP_FILTER so IPv6 ICMPv6 is not silently bypassed"
#endif
#endif
#if ICMP_IP_MAX_PPS > 0
#define ENABLE_ICMP_IP_RL
#endif
#if ICMP_GLOBAL_MAX_PPS > 0
#define ENABLE_ICMP_GLOBAL_RL
#endif

// --- Hot port vs junk port overlap checks ---

#define HOT_PORT_NEQ(hp, jp)               ((hp) != (jp)) &&
#define HOT_PORT_OUTSIDE_RANGE(hp, lo, hi) (((hp) < (lo)) || ((hp) > (hi))) &&

#define HOT_ASSERT_NO_TCP_JUNK_PORT(p) \
    _Static_assert(HOT_TCP_PORTS(HOT_PORT_NEQ, p) 1, \
                   "HOT_TCP_PORTS must not overlap TCP junk port " #p);
#define HOT_ASSERT_NO_TCP_JUNK_RANGE(lo, hi) \
    _Static_assert(HOT_TCP_PORTS(HOT_PORT_OUTSIDE_RANGE, lo, hi) 1, \
                   "HOT_TCP_PORTS must not overlap TCP junk port range " #lo ".." #hi);
#ifdef ENABLE_TCP_JUNK_FILTER
TCP_JUNK_PORTS(HOT_ASSERT_NO_TCP_JUNK_PORT, HOT_ASSERT_NO_TCP_JUNK_RANGE)
#endif

#define HOT_ASSERT_NO_UDP_JUNK_PORT(p) \
    _Static_assert(HOT_UDP_PORTS(HOT_PORT_NEQ, p) 1, \
                   "HOT_UDP_PORTS must not overlap UDP junk port " #p);
#define HOT_ASSERT_NO_UDP_JUNK_RANGE(lo, hi) \
    _Static_assert(HOT_UDP_PORTS(HOT_PORT_OUTSIDE_RANGE, lo, hi) 1, \
                   "HOT_UDP_PORTS must not overlap UDP junk port range " #lo ".." #hi);
#ifdef ENABLE_UDP_JUNK_FILTER
UDP_JUNK_PORTS(HOT_ASSERT_NO_UDP_JUNK_PORT, HOT_ASSERT_NO_UDP_JUNK_RANGE)

#ifdef ENABLE_QUIC_PREFILTER
#define QUIC_ASSERT_NO_UDP_JUNK_PORT(p) \
    _Static_assert(QUIC_UDP_PORTS(HOT_PORT_NEQ, p) 1, \
                   "QUIC_UDP_PORTS must not overlap UDP junk port " #p);
#define QUIC_ASSERT_NO_UDP_JUNK_RANGE(lo, hi) \
    _Static_assert(QUIC_UDP_PORTS(HOT_PORT_OUTSIDE_RANGE, lo, hi) 1, \
                   "QUIC_UDP_PORTS must not overlap UDP junk port range " #lo ".." #hi);
UDP_JUNK_PORTS(QUIC_ASSERT_NO_UDP_JUNK_PORT, QUIC_ASSERT_NO_UDP_JUNK_RANGE)
#endif

#ifdef ENABLE_WG_PREFILTER
#define WG_ASSERT_NO_UDP_JUNK_PORT(p) \
    _Static_assert(WG_UDP_PORTS(HOT_PORT_NEQ, p) 1, \
                   "WG_UDP_PORTS must not overlap UDP junk port " #p);
#define WG_ASSERT_NO_UDP_JUNK_RANGE(lo, hi) \
    _Static_assert(WG_UDP_PORTS(HOT_PORT_OUTSIDE_RANGE, lo, hi) 1, \
                   "WG_UDP_PORTS must not overlap UDP junk port range " #lo ".." #hi);
UDP_JUNK_PORTS(WG_ASSERT_NO_UDP_JUNK_PORT, WG_ASSERT_NO_UDP_JUNK_RANGE)
#endif

#if defined(ENABLE_QUIC_PREFILTER) && defined(ENABLE_WG_PREFILTER)
#define WG_ASSERT_NO_QUIC_PORT(p, _) \
    _Static_assert(WG_UDP_PORTS(HOT_PORT_NEQ, p) 1, \
                   "WG_UDP_PORTS must not overlap QUIC_UDP_PORTS port " #p);
QUIC_UDP_PORTS(WG_ASSERT_NO_QUIC_PORT, 0)
#endif
#endif

// --- Allow cache checks ---

#ifdef ENABLE_ALLOW_CACHE
#ifndef ENABLE_FILTERS
#error "ENABLE_ALLOW_CACHE requires ENABLE_FILTERS (needs L4 header parsing: tcph/udph/src_port)"
#endif
#ifndef ENABLE_RL_FLOW
#error "ENABLE_ALLOW_CACHE requires ENABLE_RL_FLOW (needs rate guard: flow_pps/flow_bps)"
#endif
#ifndef ENABLE_RL_IP
#error "ENABLE_ALLOW_CACHE requires ENABLE_RL_IP (needs IP-level rate guard: ip_pps/ip_bps)"
#endif
XDP_CHECK_MIN(ALLOW_CACHE_MAX_FLOW_PPS, 0);
XDP_CHECK_MIN(ALLOW_CACHE_MAX_FLOW_BPS, 0);
XDP_CHECK_MIN(ALLOW_CACHE_MAX_IP_PPS, 0);
XDP_CHECK_MIN(ALLOW_CACHE_MAX_IP_BPS, 0);
#endif

// --- Outbound bypass & unconnected UDP rate limits ---

#ifdef ENABLE_OUTBOUND_BYPASS
#ifndef ENABLE_FILTERS
#error "ENABLE_OUTBOUND_BYPASS requires ENABLE_FILTERS (needs L4 header parsing: tcph/udph)"
#endif
#if OUTBOUND_PORT_MIN < 1024 || OUTBOUND_PORT_MAX > 65535 || OUTBOUND_PORT_MIN > OUTBOUND_PORT_MAX
#error "OUTBOUND_PORT_MIN/OUTBOUND_PORT_MAX must satisfy 1024 <= MIN <= MAX <= 65535"
#endif
#define IS_OUTBOUND_PORT(dport) ((dport) >= OUTBOUND_PORT_MIN && (dport) <= OUTBOUND_PORT_MAX)

XDP_CHECK_RANGE(OUTBOUND_TCP_TIMESTAMPS, -1, 2);
XDP_CHECK_RANGE(OUTBOUND_TCP_TW_REUSE, -1, 2);

#define XDP_ASSERT_NO_OUTBOUND_OVERLAP_PORT(p, ...) \
    _Static_assert((p) < OUTBOUND_PORT_MIN || (p) > OUTBOUND_PORT_MAX, \
                   "OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX must not overlap port " #p);
#define XDP_ASSERT_NO_OUTBOUND_OVERLAP_RANGE(lo, hi) \
    _Static_assert((hi) < OUTBOUND_PORT_MIN || (lo) > OUTBOUND_PORT_MAX, \
                   "OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX must not overlap port range " #lo ".." #hi);
#ifdef ENABLE_TCP_JUNK_FILTER
TCP_JUNK_PORTS(XDP_ASSERT_NO_OUTBOUND_OVERLAP_PORT, XDP_ASSERT_NO_OUTBOUND_OVERLAP_RANGE)
HOT_TCP_PORTS(XDP_ASSERT_NO_OUTBOUND_OVERLAP_PORT, 0)
#endif

XDP_CHECK_MIN(OUTBOUND_BYPASS_ALLOW_IP_TIME, 0);
#if OUTBOUND_BYPASS_ALLOW_IP_TIME > 0
#define ENABLE_OUTBOUND_ALLOW_IP_SHIELD
#endif

#ifdef ENABLE_OUTBOUND_UDP_UNCONN
XDP_CHECK_MIN(OUTBOUND_UDP_PEER_MAX, 1);
XDP_CHECK_RANGE(OUTBOUND_UDP_PEER_TTL_SEC, 1, 3600);
XDP_CHECK_MIN(OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS, 0);
XDP_CHECK_MIN(OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS, 0);
#if (OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS > 0 || OUTBOUND_UDP_UNCONN_MAX_FLOW_BPS > 0)
#ifndef ENABLE_RL_FLOW
#error "OUTBOUND_UDP_UNCONN_MAX_FLOW_PPS/BPS > 0 requires ENABLE_RL_FLOW"
#endif
#define ENABLE_OUTBOUND_UDP_UNCONN_FLOW_RL
#endif
#endif

#ifdef ENABLE_OUTBOUND_BYPASS_LOG
XDP_CHECK_MIN(OUTBOUND_BYPASS_LOG_MAX, 1);
XDP_CHECK_MIN(OUTBOUND_BYPASS_UDP_LOG_IDLE_TIME, 1);
#endif
#else
#define IS_OUTBOUND_PORT(dport) 0
#endif

// --- Port-scan strike counter ---

_Static_assert(PORT_SCAN_STRIKES == 0 || (PORT_SCAN_STRIKES >= 2 && PORT_SCAN_STRIKES <= 255),
               "PORT_SCAN_STRIKES must be 0 or 2..255");
XDP_CHECK_MIN(PORT_SCAN_WINDOW_SEC, 1);
XDP_CHECK_BLOCK_TIME(PORT_SCAN_BLOCK_TIME, 1);
XDP_CHECK_MIN(PORT_SCAN_RL_MAX, 1);
#if defined(ENABLE_FILTERS) && defined(ENABLE_OUTBOUND_BYPASS) && (PORT_SCAN_STRIKES >= 2)
#define ENABLE_PORT_SCAN_STRIKES
#endif

// --- Slow-path abuse strike counter ---

_Static_assert(ABUSE_STRIKE_THRESHOLD == 0 || (ABUSE_STRIKE_THRESHOLD >= 2 && ABUSE_STRIKE_THRESHOLD <= 65535),
               "ABUSE_STRIKE_THRESHOLD must be 0 or 2..65535");
// The retry marker stores remaining milliseconds plus one in a u32.
XDP_CHECK_RANGE(ABUSE_STRIKE_WINDOW_SEC, 1, 4294967);
XDP_CHECK_BLOCK_TIME(ABUSE_STRIKE_BLOCK_TIME, 1);
XDP_CHECK_MIN(ABUSE_STRIKE_RL_MAX, 1);
XDP_CHECK_RANGE(BAN_ESCALATE_MAX_LEVEL, 0, 15);
XDP_CHECK_RANGE(BAN_ESCALATE_SHIFT, 0, 15);
XDP_CHECK_RANGE(BAN_ESCALATE_DECAY_HOURS, 0, 255);
XDP_CHECK_RANGE(BAN_ESCALATE_MAX_HOURS, 0, 65535);
XDP_CHECK_MIN(ABUSE_WEIGHT_MALFORMED, 0);
XDP_CHECK_MIN(ABUSE_WEIGHT_ORPHAN, 0);
XDP_CHECK_MIN(ABUSE_WEIGHT_HALF_SYN, 0);
XDP_CHECK_MIN(ABUSE_WEIGHT_EMPTY_CONN, 0);
XDP_CHECK_MIN(ABUSE_EMPTY_CONN_MAX_ACKED, 0);
#if ABUSE_STRIKE_THRESHOLD >= 2
#define ENABLE_ABUSE_STRIKES
#if defined(ENABLE_TCP_INBOUND_SOCK_CHECK) && defined(ENABLE_ALLOW_CACHE) && (ABUSE_WEIGHT_HALF_SYN > 0)
#define ENABLE_ABUSE_HALF_SYN
#endif
#if ABUSE_WEIGHT_EMPTY_CONN > 0
#define ENABLE_ABUSE_EMPTY_CONN
#endif
#endif
#if defined(ENABLE_ABUSE_HALF_SYN) || defined(ENABLE_ABUSE_EMPTY_CONN) || defined(ENABLE_OUTBOUND_ALLOW_IP_SHIELD)
#define ENABLE_SOCKOPS
#endif
