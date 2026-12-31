#pragma once

#include <common/config.h>
#include <common/int_types.h>

// Keep table lookups out of the XDP fast path. The loader uses the same
// predicates on candidate ports without the BPF call boundary.
#ifdef __BPF__
#define PORT_LOOKUP __noinline
#else
#define PORT_LOOKUP static inline
#endif

#define JUNK_MATCH_PORT(p)       (port == (p)) ||
#define JUNK_MATCH_RANGE(lo, hi) (port >= (lo) && port <= (hi)) ||

#define DNS_REPLY_PORT 53

// Limited-broadcast DHCPv4 server reply (UDP 67 -> 68 to 255.255.255.255).
static inline int is_bcast_dhcp_reply(u32 daddr_be, u16 sport_host, u16 dport_host)
{
    return daddr_be == 0xFFFFFFFFU && sport_host == 67 && dport_host == 68;
}
// Stage 5 rejects SYN+ACK to privileged ports (< 1024, except DNS 53) without a socket lookup;
// non-privileged SYN+ACKs are verified against kernel SYN_SENT / ESTABLISHED sockets in Fast Path A.
#define TCP_SYNACK_REFLECTION(dport) ((dport) < 1024 && (dport) != DNS_REPLY_PORT)

#ifdef ENABLE_TCP_JUNK_FILTER
PORT_LOOKUP int is_spoofed_syn_port(u16 port)
{
    return (TCP_SYN_SPOOF_SPORTS(JUNK_MATCH_PORT, JUNK_MATCH_RANGE) 0);
}

PORT_LOOKUP int is_tcp_junk_port(u16 port)
{
    return (TCP_JUNK_PORTS(JUNK_MATCH_PORT, JUNK_MATCH_RANGE) 0);
}

// Skip packets with ACK set so outbound replies on any ephemeral port (including
// high ports overlapping TCP_JUNK_PORTS) are never false-dropped or banned in Stage 5.
#define TCP_JUNK_DST(sport, dport, has_ack) \
    ((void)(sport), !(has_ack) && !IS_HOT_TCP_PORT(dport) && is_tcp_junk_port(dport))
#endif

#ifdef ENABLE_UDP_JUNK_FILTER
PORT_LOOKUP int match_udp_amp_port(u16 port, u16 dest)
{
    return (UDP_AMP_SPORTS(JUNK_MATCH_PORT, JUNK_MATCH_RANGE) IS_UDP_AMP_PRIV_SPORT(port, dest));
}

PORT_LOOKUP int is_udp_junk_port(u16 port)
{
    return (UDP_JUNK_PORTS(JUNK_MATCH_PORT, JUNK_MATCH_RANGE) 0);
}

#define UDP_JUNK_DST(sport, dport) \
    ((void)(sport), !IS_HOT_UDP_PORT(dport) && is_udp_junk_port(dport))
#endif

#undef PORT_LOOKUP
#undef JUNK_MATCH_PORT
#undef JUNK_MATCH_RANGE
