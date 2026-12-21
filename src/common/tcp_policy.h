#pragma once

#include <linux/tcp.h>
#include <common/int_types.h>

// Concrete flag predicates shared by the packet path and rule reachability.
// Keep the verdict, reason and decision to ban in the individual XDP stages.
static __always_inline int tcp_is_pure_syn(const struct tcphdr *tcp)
{
    return tcp->syn && !tcp->ack && !tcp->rst && !tcp->fin;
}

// AE is the low bit of wire byte 12 (part of res1 on older kernels).
static __always_inline int tcp_ae(const struct tcphdr *tcp)
{
    return ((const u8 *)tcp)[12] & 1;
}

// Keep short-circuit expressions at the XDP call site to preserve BPF
// branch layout. Pass a stable header pointer without side effects.
#define TCP_SYN_CONFLICT(tcp) ((tcp)->syn && ((tcp)->fin || (tcp)->rst || (tcp)->urg))

// These replies must be handled by outbound socket checks or dropped.
// They never enter the dynamic rule scan.
#define TCP_SYNACK_NEEDS_SOCKET(tcp) ((tcp)->syn && (tcp)->ack && ((tcp)->cwr || tcp_ae(tcp)))

#define TCP_BAD_SYN_CWR(tcp) ((tcp)->syn && !(tcp)->ack && (tcp)->cwr && !(tcp)->ece)

#define TCP_NULL_SCAN(tcp) (!(tcp)->syn && !(tcp)->ack && !(tcp)->fin && !(tcp)->rst && !(tcp)->psh && !(tcp)->urg)

#define TCP_STEALTH_SCAN(tcp) (!(tcp)->syn && !(tcp)->ack && !(tcp)->rst && ((tcp)->fin || (tcp)->psh || (tcp)->urg))

#define TCP_TERMINAL_CONFLICT(tcp) (((tcp)->rst && ((tcp)->fin || (tcp)->urg)) || ((tcp)->fin && (tcp)->urg))
