#pragma once

#include <common/config.h>

// Each counted packet has one final verdict. A reason-coded automatic ban
// event uses the negated reason as its filter ID. Events and packet counts
// differ during retries, existing bans and ring buffer pressure. Outbound
// events use their own sentinel and rule events use nonnegative IDs.

enum stat_cat
{
    STAT_CAT_NONE = 0,
    STAT_CAT_ALLOW,
    STAT_CAT_PASS,
    STAT_CAT_DROP
} typedef stat_cat_t;

enum stat_layer
{
    STAT_LAYER_NONE = 0,
    STAT_LAYER_ALLOW,
    STAT_LAYER_PASS,
    STAT_LAYER_BLOCK,
    STAT_LAYER_L2,
    STAT_LAYER_L3,
    STAT_LAYER_ICMP,
    STAT_LAYER_TCP,
    STAT_LAYER_UDP,
    STAT_LAYER_FILTER,
    STAT_LAYER_MAX
} typedef stat_layer_t;

// X(ENUM_SUFFIX, CAT, LAYER, DISPLAY_NAME)
// Hot-path counters are placed first so common traffic stays within the first 64B cache line.
#define XDP_REASON_TABLE(X) \
    /* ---- Allow / Pass ---- */ \
    X(ALLOW_CACHE,          STAT_CAT_ALLOW, STAT_LAYER_ALLOW,  "ALLOW_CACHE")        \
    X(ALLOW_OUTBOUND,       STAT_CAT_ALLOW, STAT_LAYER_ALLOW,  "OUTBOUND")           \
    X(ALLOW_OUTBOUND_UNCONN,STAT_CAT_ALLOW, STAT_LAYER_ALLOW,  "OUTBOUND_UNCONN")    \
    X(ALLOW_FILTER,         STAT_CAT_ALLOW, STAT_LAYER_ALLOW,  "FILTER_ALLOW")       \
    X(ALLOW_ARP,            STAT_CAT_ALLOW, STAT_LAYER_ALLOW,  "ARP_ALLOW")          \
    X(ALLOW_NDP,            STAT_CAT_ALLOW, STAT_LAYER_ALLOW,  "NDP_ALLOW")          \
    X(PASS_TCP_ORPHAN_ACK,  STAT_CAT_PASS,  STAT_LAYER_PASS,   "TCP_ORPHAN_ACK")     \
    X(PASS_CLOSED_PORT,     STAT_CAT_PASS,  STAT_LAYER_PASS,   "CLOSED_PORT")        \
    X(PASS_DEFAULT_TCP,     STAT_CAT_PASS,  STAT_LAYER_PASS,   "DEFAULT_TCP")        \
    X(PASS_DEFAULT_UDP,     STAT_CAT_PASS,  STAT_LAYER_PASS,   "DEFAULT_UDP")        \
    X(PASS_DEFAULT_ICMP,    STAT_CAT_PASS,  STAT_LAYER_PASS,   "DEFAULT_ICMP")       \
    /* ---- Drop: Blocklist / Range ---- */ \
    X(DROP_BLOCK_MAP,       STAT_CAT_DROP,  STAT_LAYER_BLOCK,  "BLOCK_MAP")          \
    X(DROP_IP_RANGE,        STAT_CAT_DROP,  STAT_LAYER_BLOCK,  "IP_RANGE")           \
    /* ---- Drop: L2 / ARP ---- */ \
    X(DROP_L2_MALFORMED,    STAT_CAT_DROP,  STAT_LAYER_L2,     "L2_MALFORMED")       \
    X(DROP_L2_PROTO,        STAT_CAT_DROP,  STAT_LAYER_L2,     "L2_PROTO")           \
    X(DROP_ARP_INVALID,     STAT_CAT_DROP,  STAT_LAYER_L2,     "ARP_INVALID")        \
    X(DROP_ARP_FILTER,      STAT_CAT_DROP,  STAT_LAYER_L2,     "ARP_FILTER")         \
    /* ---- Drop: L3 ---- */ \
    X(DROP_L3_NOT_MY_IP,    STAT_CAT_DROP,  STAT_LAYER_L3,     "L3_NOT_MY_IP")       \
    X(DROP_L3_MCAST_BCAST,  STAT_CAT_DROP,  STAT_LAYER_L3,     "L3_MCAST_BCAST")     \
    X(DROP_L3_MALFORMED,    STAT_CAT_DROP,  STAT_LAYER_L3,     "L3_MALFORMED")       \
    X(DROP_L3_FRAG,         STAT_CAT_DROP,  STAT_LAYER_L3,     "L3_FRAG")            \
    X(DROP_L3_PROTO,        STAT_CAT_DROP,  STAT_LAYER_L3,     "L3_PROTO")           \
    /* ---- Drop: ICMP / NDP ---- */ \
    X(DROP_ICMP4_INVALID,   STAT_CAT_DROP,  STAT_LAYER_ICMP,   "ICMP4_INVALID")      \
    X(DROP_NDP_INVALID,     STAT_CAT_DROP,  STAT_LAYER_ICMP,   "NDP_INVALID")        \
    X(DROP_NDP_FILTER,      STAT_CAT_DROP,  STAT_LAYER_ICMP,   "NDP_FILTER")         \
    X(DROP_ICMP6_INVALID,   STAT_CAT_DROP,  STAT_LAYER_ICMP,   "ICMP6_INVALID")      \
    X(DROP_ICMP_IP_RL,      STAT_CAT_DROP,  STAT_LAYER_ICMP,   "ICMP_IP_RL")         \
    X(DROP_ICMP_ECHO_RL,    STAT_CAT_DROP,  STAT_LAYER_ICMP,   "ICMP_ECHO_RL")       \
    X(DROP_ICMP_ERR_RL,     STAT_CAT_DROP,  STAT_LAYER_ICMP,   "ICMP_ERR_RL")        \
    /* ---- Drop: TCP ---- */ \
    X(DROP_TCP_MALFORMED,   STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_MALFORMED")      \
    X(DROP_TCP_PORT0,       STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_PORT0")          \
    X(DROP_TCP_JUNK_PORT,   STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_JUNK_PORT")      \
    X(DROP_TCP_MCAST_DST,   STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_MCAST_DST")      \
    X(DROP_TCP_SYN_COMBO,   STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_SYN_COMBO")      \
    X(DROP_TCP_SYNACK_REF,  STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_SYNACK_REFLECT") \
    X(DROP_TCP_BAD_SYN,     STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_BAD_SYN")        \
    X(DROP_TCP_SYN_DATA,    STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_SYN_DATA")       \
    X(DROP_TCP_SYN_IP_SOFT, STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_SYN_IP_SOFT")    \
    X(DROP_TCP_SYN_IP_RL,   STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_SYN_IP_RL")      \
    X(DROP_TCP_SYN_GLOBAL_RL, STAT_CAT_DROP, STAT_LAYER_TCP,   "TCP_SYN_GLOBAL_RL")  \
    X(DROP_TCP_NULL_SCAN,   STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_NULL_SCAN")      \
    X(DROP_TCP_STEALTH,     STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_STEALTH_SCAN")   \
    X(DROP_TCP_BAD_FLAGS,   STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_BAD_FLAGS")      \
    X(DROP_TCP_BAD_CWR,     STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_BAD_CWR")        \
    X(DROP_TCP_NO_SOCK,     STAT_CAT_DROP,  STAT_LAYER_TCP,    "TCP_NO_SOCK")        \
    /* ---- Drop: UDP ---- */ \
    X(DROP_UDP_MALFORMED,   STAT_CAT_DROP,  STAT_LAYER_UDP,    "UDP_MALFORMED")      \
    X(DROP_UDP_MCAST_DST,   STAT_CAT_DROP,  STAT_LAYER_UDP,    "UDP_MCAST_DST")      \
    X(DROP_UDP_PORT0,       STAT_CAT_DROP,  STAT_LAYER_UDP,    "UDP_PORT0")          \
    X(DROP_UDP_V6_ZCSUM,    STAT_CAT_DROP,  STAT_LAYER_UDP,    "UDP_V6_ZERO_CSUM")   \
    X(DROP_UDP_AMP_SPORT,   STAT_CAT_DROP,  STAT_LAYER_UDP,    "UDP_AMP_SPORT")      \
    X(DROP_UDP_JUNK_PORT,   STAT_CAT_DROP,  STAT_LAYER_UDP,    "UDP_JUNK_PORT")      \
    X(DROP_UDP_QUIC_INVALID,STAT_CAT_DROP,  STAT_LAYER_UDP,    "QUIC_INVALID")       \
    X(DROP_UDP_QUIC_GLOBAL_RL,STAT_CAT_DROP,STAT_LAYER_UDP,    "QUIC_GLOBAL_RL")     \
    X(DROP_UDP_QUIC_IP_SOFT,STAT_CAT_DROP,  STAT_LAYER_UDP,    "QUIC_IP_SOFT")       \
    X(DROP_UDP_QUIC_IP_RL,  STAT_CAT_DROP,  STAT_LAYER_UDP,    "QUIC_IP_RL")         \
    X(DROP_UDP_WG_INVALID,  STAT_CAT_DROP,  STAT_LAYER_UDP,    "WG_INVALID")         \
    X(DROP_UDP_UNCONN_PORT, STAT_CAT_DROP,  STAT_LAYER_UDP,    "UDP_UNCONN_PORT")    \
    X(DROP_UDP_UNCONN_SOFT, STAT_CAT_DROP,  STAT_LAYER_UDP,    "UDP_UNCONN_SOFT")    \
    X(DROP_UDP_UNCONN_HARD, STAT_CAT_DROP,  STAT_LAYER_UDP,    "UDP_UNCONN_HARD")    \
    X(DROP_UDP_UNCONN_HARD_FAILED, STAT_CAT_DROP,  STAT_LAYER_UDP,    "UDP_UNCONN_HARD_FAILED") \
    /* ---- Drop: Dynamic Filter ---- */ \
    X(DROP_FILTER,          STAT_CAT_DROP,  STAT_LAYER_FILTER, "FILTER_DROP")        \
    X(DROP_FILTER_SHIELDED, STAT_CAT_DROP,  STAT_LAYER_FILTER, "FILTER_SHIELDED")    \
    X(DROP_PORT_SCAN,       STAT_CAT_DROP,  STAT_LAYER_FILTER, "PORT_SCAN")          \
    X(DROP_POLICY_SWITCH,   STAT_CAT_DROP,  STAT_LAYER_FILTER, "POLICY_SWITCH")    \
    X(DROP_FILTER_BLOCK_FAILED, STAT_CAT_DROP, STAT_LAYER_FILTER, "FILTER_BLOCK_FAILED") \
    X(DROP_PORT_SCAN_FAILED, STAT_CAT_DROP, STAT_LAYER_FILTER, "PORT_SCAN_FAILED") \
    X(DROP_ABUSE_STRIKE,    STAT_CAT_DROP,  STAT_LAYER_FILTER, "ABUSE_STRIKE")       \
    X(DROP_ABUSE_STRIKE_FAILED, STAT_CAT_DROP, STAT_LAYER_FILTER, "ABUSE_STRIKE_FAILED")

#define XDP_REASON_ENUM_ENTRY(name, cat, layer, str) XDP_REASON_##name,

enum xdp_reason
{
    XDP_REASON_NONE = 0, // Reserved so -(int)reason is always strictly negative (< 0)
    XDP_REASON_TABLE(XDP_REASON_ENUM_ENTRY)
    XDP_REASON_MAX
} typedef xdp_reason_t;

#undef XDP_REASON_ENUM_ENTRY

// Negative filter_id used by outbound bypass ringbuf events (unified with XDP_REASON_ALLOW_OUTBOUND).
#ifdef ENABLE_OUTBOUND_BYPASS
#define OUTBOUND_BYPASS_LOG_ID (-((int)XDP_REASON_ALLOW_OUTBOUND))
#endif

#ifndef __bpf__
struct xdp_reason_meta
{
    stat_cat_t cat;
    stat_layer_t layer;
    const char *name;
} typedef xdp_reason_meta_t;

static inline const xdp_reason_meta_t *xdp_reason_get_meta(int reason)
{
#define XDP_REASON_META_ENTRY(name, cat, layer, str) [XDP_REASON_##name] = { (cat), (layer), (str) },
    static const xdp_reason_meta_t table[XDP_REASON_MAX] = {
        [XDP_REASON_NONE] = { STAT_CAT_NONE, STAT_LAYER_NONE, "UNKNOWN" },
        XDP_REASON_TABLE(XDP_REASON_META_ENTRY)
    };
#undef XDP_REASON_META_ENTRY

    if (reason <= XDP_REASON_NONE || reason >= XDP_REASON_MAX)
    {
        return &table[XDP_REASON_NONE];
    }
    return &table[reason];
}

static inline const char *xdp_layer_name(stat_layer_t layer)
{
    switch (layer)
    {
        case STAT_LAYER_ALLOW:  return "ALLOW";
        case STAT_LAYER_PASS:   return "PASS";
        case STAT_LAYER_BLOCK:  return "BLOCK";
        case STAT_LAYER_L2:     return "L2";
        case STAT_LAYER_L3:     return "L3";
        case STAT_LAYER_ICMP:   return "ICMP";
        case STAT_LAYER_TCP:    return "TCP";
        case STAT_LAYER_UDP:    return "UDP";
        case STAT_LAYER_FILTER: return "FILTER";
        default:                return "OTHER";
    }
}
#endif
