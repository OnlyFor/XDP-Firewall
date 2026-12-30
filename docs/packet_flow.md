> **English** | [简体中文](./zh-CN/packet_flow.md)

# Packet lifecycle and branch decisions

Follow one frame through [prog.c](../src/xdp/prog.c). The trees use pseudocode and [reason names](../src/common/reasons.h) without `XDP_REASON_`. Read top to bottom until a verdict. `XDP_CONTINUE` stays inside the program. The separate `sock_ops` program updates state for later packets.

Values follow the default build and balanced profile. Check [configuration](../src/common/config.h), [derived switches](../src/common/config_check.h), [architecture](architecture.md) and the [reverse call index](hotspot_callchains.md) for variants and shared helpers.

```text
xdp_prog_main → xdp_prog_eval
  ├─ 0 Ethernet → ARP verdict
  ├─ 1 IP (on-link NDP verdict) → 2 block map / IPv4 & IPv6 LPM → 3 protocol
  ├─ 4–6 mutually exclusive dispatch: TCP → 5 / UDP → 6 / ICMP → 4A / non-NDP ICMPv6 → 4B
  ├─ ENABLE_FILTERS
  │   ├─ A outbound → verdict / B unconnected UDP → verdict or defer directly to 7.1
  │   ├─ C ordinary rates → cache hit → PASS / miss or skipped lookup → 7.1
  │   └─ 7.1 rules → generation check → deferred? 7.2 verdict : 7.3 shield → 7.4 DROP if matched
  ├─ 7.5 ALLOW / default guards
  └─ 7.6 optional cache + log → PASS
xdp_prog_main ← action → byte & family counters → return action

xdpfw_sockops → passive refund / active shield / close scoring → return 1
```

[Entry and exit](../src/xdp/prog.c) (`xdp_prog_main`) use `map_stats[0]` when available. Bytes use `bpf_xdp_get_buff_len`, family totals use the visible EtherType, and rule/rate length saturates at 65535. Direct header reads must fit within `data_end`. Without `ENABLE_FILTERS`, evaluation continues from transport parsing to the compiled guards with no source exemption or cache TTL. The trees show default thresholds unless stated otherwise. With `ENABLE_IPV6` disabled, IPv6 frames count toward `DROP_L2_PROTO` and RX drop bytes but no IPv6 family total.

## Stage 0 · Ethernet and ARP

[prog.c](../src/xdp/prog.c) · [prefilter.h](../src/xdp/utils/prefilter.h) · [helpers.h](../src/xdp/utils/helpers.h)

Only visible EtherTypes count. With ARP filtering compiled out, ARP passes. The runtime switch controls only the target and sender checks.

```text
[Stage 0]
├── if (eth + 1 > data_end)
│     └── XDP_DROP [DROP_L2_MALFORMED]
│
├── if (eth->h_proto == htons(ETH_P_ARP))
│     └── return prefilter_arp(data, data_end, stats)
│           ├── #ifdef ENABLE_ARP_FILTER
│           │     ├── if (arp + 28B > data_end) ──► XDP_DROP [DROP_ARP_INVALID]
│           │     ├── if (ar_hrd!=1 || ar_pro!=0x0800 || ar_hln!=6 || ar_pln!=4 || op∉{1,2})
│           │     │     └── XDP_DROP [DROP_ARP_INVALID]
│           │     └── if (is_arp_filter_enabled())
│           │           ├── if (!is_my_ip4(ar_tip)) ──► XDP_DROP [DROP_ARP_FILTER]
│           │           └── if (is_my_ip4(ar_sip))  ──► XDP_DROP [DROP_ARP_FILTER]
│           └── XDP_PASS [ALLOW_ARP]
│
└── if (eth->h_proto != htons(ETH_P_IP) && (!ENABLE_IPV6 || eth->h_proto != htons(ETH_P_IPV6)))
      └── XDP_DROP [DROP_L2_PROTO]
```

## Stage 1A · IPv4

[prog.c](../src/xdp/prog.c) · [ip_policy.h](../src/common/ip_policy.h) · [port_policy.h](../src/common/port_policy.h)

Reject either endpoint in 0/8 or 127/8 and sources in 224/3. DF may be set or clear. UDP 67→68 to 255.255.255.255 skips the local destination check and Stage 6 multicast/broadcast check only.

```text
[Stage 1A: IPv4] if (eth->h_proto == htons(ETH_P_IP))
├── if (iph + 1 > data_end) ──► XDP_DROP [DROP_L3_MALFORMED]
├── if (version!=4 || ihl<5 || ttl==0 || tot_len<ihl_len || 14+tot_len>buff_len ||
│       iph+ihl_len>data_end || IPV4_STAGE1_BOGON(s_msb,32,d_msb,32) ||
│       saddr==daddr || protocol==IPPROTO_ICMPV6 || (frag_off & htons(0x8000)))
│     └── XDP_DROP [DROP_L3_MALFORMED]
├── if (frag_off & htons(0x3FFF))
│     └── XDP_DROP [DROP_L3_FRAG]
└── #ifdef ENABLE_ARP_FILTER
      if (is_arp_filter_enabled() && !is_my_ip4(iph->daddr))
        ├── if (protocol==IPPROTO_UDP && iph->ihl==5 && l4_len>=8 && (dh+1)<=data_end &&
        │       is_bcast_dhcp_reply(iph->daddr, ntohs(dh->source), ntohs(dh->dest)))
        │     └──  is_bcast_dhcp = 1
        └── if (!is_bcast_dhcp) ──► XDP_DROP [DROP_L3_MCAST_BCAST / DROP_L3_NOT_MY_IP]
```

## Stage 1B · IPv6

[prog.c](../src/xdp/prog.c) · [helpers.h](../src/xdp/utils/helpers.h)

Loopback and IPv4-mapped tests cover both endpoints. Non-NDP ICMPv6 destination checks move to Stage 4B, while on-link NDP is decided in Stage 1 without reading the common coarse clock or touching Stage 2 block/range maps or Stage 3+. Both families share the offset bound and one coarse clock sample per path reaching Stage 2. Only the base Next Header is inspected. An immediate 44 gives `DROP_L3_FRAG`, 59 gives `DROP_L3_MALFORMED`. Other extension headers reaching Stage 3 give `DROP_L3_PROTO`.

```text
[Stage 1B: IPv6] else (#ifdef ENABLE_IPV6)
├── if (iph6 + 1 > data_end) ──► XDP_DROP [DROP_L3_MALFORMED]
├── if (version!=6 || hop_limit==0 || 54+plen>buff_len || s6_msb==0xff || dst_ip6==0 ||
│       is_loopback_v6 || is_v4mapped_v6 || src_ip6==dst_ip6 ||
│       (src_ip6==0 && protocol!=IPPROTO_ICMPV6 && protocol!=IPPROTO_FRAGMENT))
│     └── XDP_DROP [DROP_L3_MALFORMED]
├── if (protocol == IPPROTO_FRAGMENT /*44*/) ──► XDP_DROP [DROP_L3_FRAG]
├── if (protocol==IPPROTO_ICMP || protocol==59) ──► XDP_DROP [DROP_L3_MALFORMED]
└── #ifdef ENABLE_NDP_FILTER
      ├── if (protocol == IPPROTO_ICMPV6) ──► prefilter_ndp(ctx, stats, l4_len)
      │     ├── if (l4_len < 8 || icmp6 + 1 > data_end) ──► XDP_DROP [DROP_ICMP6_INVALID]
      │     ├── if (type ∉ {134, 135, 136}) ──► continue to Stage 2 & Stage 4B
      │     ├── if (hop_limit != 255 || code != 0) ──► XDP_DROP [DROP_NDP_INVALID]
      │     ├── if (type == 134 /*RA*/ && (l4_len<16 || out_of_bounds || src∉fe80::/10)) ──► XDP_DROP [DROP_NDP_INVALID]
      │     ├── if (type ∈ {135,136} && (l4_len<24 || out_of_bounds || (type==136 && src==::))) ──► XDP_DROP [DROP_NDP_INVALID]
      │     ├── if (type==135 && is_ndp_filter_enabled() && !is_my_ip6(&target)) ──► XDP_DROP [DROP_NDP_FILTER]
      │     └── XDP_PASS [ALLOW_NDP]
      └── else if (is_ndp_filter_enabled())
            ├── if (dst ∈ ff00::/8) ──► XDP_DROP [DROP_L3_MCAST_BCAST]
            └── if (!is_my_ip6(&dst_ip6)) ──► XDP_DROP [DROP_L3_NOT_MY_IP]

[Stage 1 join: IPv4 + IPv6]
├── if (l4_offset > sizeof(ethhdr) + 60) ──► XDP_DROP [DROP_L3_MALFORMED]
└── l4_hdr = data + l4_offset, now = bpf_ktime_get_coarse_ns()
```

## Stages 2–3 · Bans and protocols

[prog.c](../src/xdp/prog.c) · [prefilter.h](../src/xdp/utils/prefilter.h) · [types.h](../src/common/types.h) · [helpers.c](../src/xdp/utils/helpers.c)

Ban deadlines are inclusive (`0` = permanent, `> 0` = monotonic ns deadline) for both `map_block*` and `map_range_drop*`. The IPv4/IPv6 prefix tries are enabled by default. `DO_STATS_ON_BLOCK_MAP` and `DO_STATS_ON_IP_RANGE_DROP_MAP` control reason counters independently of the verdict. No extension headers are traversed. Stage 2 sees IP traffic after Stage 1 validation; ARP (Stage 0) and on-link NDP (Stage 1 when `ENABLE_NDP_FILTER` is compiled) have already returned. An active ban takes precedence over a matching IPv4/IPv6 prefix.

```text
[Stage 2] prefilter_block_map(stats, iph, &src_ip6, now)
├── lookup map_block (IPv4) / map_block6 (IPv6)
│     └── if (blocked && (*blocked == 0 || now <= *blocked))
│           └── count DROP_BLOCK_MAP──► XDP_DROP
├── #ifdef ENABLE_IP_RANGE_DROP
│     └── if (iph ? check_ip_range_drop(iph->saddr, now) : check_ip6_range_drop(src_ip6, now))
│           └── count DROP_IP_RANGE──► XDP_DROP
└── XDP_CONTINUE

[Stage 3] L4 allowlist
└── if (protocol != TCP && protocol != UDP && protocol != ICMP && protocol != ICMPV6)
      └── XDP_DROP [DROP_L3_PROTO]
```

## Stage 4A · ICMPv4

[prog.c](../src/xdp/prog.c) · [prefilter.h](../src/xdp/utils/prefilter.h) · [pps_rl.h](../src/xdp/utils/pps_rl.h)

ICMPv4 accepts types 0 and 8 with code 0, type 3 with codes 0–15, type 11 with 0–1 and type 12 with 0–2. Errors require 36 readable bytes and declared space for the quoted header plus eight bytes. Dual-stack builds maintain four independent 200 PPS global ICMP buckets (`0`=v4 Echo, `1`=v4 Error, `2`=v6 Echo, `3`=v6 Error; IPv4-only builds keep two).

```text
[Stage 4A: ICMPv4] if (iph && protocol == IPPROTO_ICMP)
├── if (l4_len < 8 || icmp + 1 > data_end) ──► XDP_DROP [DROP_ICMP4_INVALID]
└── #ifdef ENABLE_ARP_FILTER ──► prefilter_icmp4()
      ├── if (iph->ihl != 5 || is_mcast_or_bcast_dst(iph, NULL)) ──► XDP_DROP [DROP_ICMP4_INVALID]
      ├── if (!valid_icmp4)
      │     └── XDP_DROP [DROP_ICMP4_INVALID]
      ├── if (type ∈ {3, 11, 12})  ──► check quoted packet
      │     ├── if (l4_len<36 || out_of_bounds || inner.v!=4 || inner.ihl<5 || l4_len<8+inner_ihl*4+8 ||
      │     │       inner.saddr!=iph->daddr || inner.proto∉{TCP,UDP,ICMP})
      │     │     └── XDP_DROP [DROP_ICMP4_INVALID]
      │     └── if (inner.ihl==5 && inner.proto∈{TCP,UDP} && (!inner_ports[0] || !inner_ports[1]))
      │           └── XDP_DROP [DROP_ICMP4_INVALID]
      └── if (#ifdef ENABLE_FILTERS: !is_trusted_src4(saddr))
            ├── #ifdef ENABLE_ICMP_IP_RL: if (icmp_ip_rl_check4() > 20)
            │     └── (ICMP_IP_BLOCK_TIME>0 ? block_src_with_log_ex(..., BAN_DEFAULT) : noop)
            │           ──► XDP_DROP [DROP_ICMP_IP_RL] (skips global bucket)
            └── #ifdef ENABLE_ICMP_GLOBAL_RL: if (icmp_global_rl_check(now, is_err ? 1 : 0) > 200)
                  └── XDP_DROP [DROP_ICMP_ERR_RL / DROP_ICMP_ECHO_RL]
```

## Stage 4B · Non-NDP ICMPv6

[prog.c](../src/xdp/prog.c) · [prefilter.h](../src/xdp/utils/prefilter.h)

On-link NDP (`134`/`135`/`136`) already returned in Stage 1 when `ENABLE_NDP_FILTER` is compiled (permitting an unspecified source only for NS, checking the target only for NS, and returning before Stage 2 bans, rate accounting and rules). Stage 4B accepts non-NDP types 128, 129 and 2 with code 0, type 1 with 0–6, 3 with 0–1 and 4 with 0–2, and keys `map_icmp_rl6` by `/64` prefix when `ENABLE_IPV6_PREFIX64_TRACKING` is enabled (default; `/128` when disabled). Both families always check the base ICMP header bounds. Compiling out the corresponding ARP/NDP filter removes deeper ICMP validation, per-IP and global ICMP rate limits, and their trusted-source rate-limit exemptions for that family. An empty local list disables only address membership checks.

```text
[Stage 4B: Non-NDP ICMPv6] if (iph6 && protocol == IPPROTO_ICMPV6)
├── if (l4_len < 8 || icmp6 + 1 > data_end) ──► XDP_DROP [DROP_ICMP6_INVALID]
└── #ifdef ENABLE_NDP_FILTER ──► prefilter_icmp6()
      ├── if (!valid_icmp6 || src==:: || dst∈ff00::/8) ──► XDP_DROP [DROP_ICMP6_INVALID]
      ├── if (is_ndp_filter_enabled() && !is_my_ip6(dst_ip6)) ──► XDP_DROP [DROP_L3_NOT_MY_IP]
      ├── if (type <= 4)  ──► check quoted packet
      │     ├── if (l4_len<48 || out_of_bounds || inner.v!=6 || inner.saddr!=dst_ip6 ||
      │     │       inner.nexthdr∉{TCP,UDP,ICMPV6,44})
      │     │     └── XDP_DROP [DROP_ICMP6_INVALID]
      │     └── if (inner.nexthdr∈{TCP,UDP} && (l4_len<52 || out_of_bounds || !ports[0] || !ports[1]))
      │           └── XDP_DROP [DROP_ICMP6_INVALID]
      └── if (#ifdef ENABLE_FILTERS: !is_trusted_src6(src_ip6))
            ├── #ifdef ENABLE_ICMP_IP_RL: if (icmp_ip_rl_check6() > 20)
            │     └── (ICMP_IP_BLOCK_TIME>0 ? block_src_with_log_ex(..., BAN_DEFAULT) : noop)
            │           ──► XDP_DROP [DROP_ICMP_IP_RL] (skips global bucket)
            └── #ifdef ENABLE_ICMP_GLOBAL_RL: if (icmp_global_rl_check(now, type<=4 ? 3 : 2) > 200)
                  └── XDP_DROP [DROP_ICMP_ERR_RL / DROP_ICMP_ECHO_RL]
```

## Stage 5A · TCP flags and ports

[prog.c](../src/xdp/prog.c) · [prefilter.h](../src/xdp/utils/prefilter.h) · [port_policy.h](../src/common/port_policy.h) · [tcp_policy.h](../src/common/tcp_policy.h)

After bounds checking, Stages 5A–5C are gated by `ENABLE_TCP_JUNK_FILTER`: junk-destination checks exclude SYN+ACK, popular, and exempt ports; SYN cannot be combined with FIN/RST/URG; with outbound bypass enabled, SYN+ACK outside the outbound port range is rejected (along with remaining SYN+ACKs carrying both AE and ECE); and SYNs without ACK cannot carry CWR without ECE. Only branches that call `junk_block_src()` attempt a ban, ignoring inbound shields while respecting active outbound shields.

With outbound bypass enabled, the inclusive outbound destination range skips only the junk destination lists. Without bypass, those lists exempt source port 53 to destinations ≥1024. The reflection check then rejects SYN+ACK to ports below 1024 except 53, and remaining SYN+ACK with CWR or AE drops before socket lookup.

```text
[Stage 5A: TCP Step 0–1] if (protocol == IPPROTO_TCP)
├── if (l4_len<20 || tcph+1>data_end || doff<5 || doff*4>l4_len || tcph+doff*4>data_end)
│     └── XDP_DROP [DROP_TCP_MALFORMED]
└── #ifdef ENABLE_TCP_JUNK_FILTER ──► prefilter_tcp_junk()
      ├── if (iph && iph->ihl != 5) ──► XDP_DROP [DROP_TCP_MALFORMED]
      ├── reason = transport_drop_reason(iph, iph6, sport, dport, IPPROTO_TCP)
      │     └── if (reason != NONE) ──► junk_block_src() ──► XDP_DROP [DROP_TCP_MCAST_DST / DROP_TCP_PORT0]
      ├── if (TCP_JUNK_DST(sport, dport, syn&&ack))
      │     └── junk_block_src() ──► XDP_DROP [DROP_TCP_JUNK_PORT]
      ├── if (TCP_SYN_CONFLICT(tcph))
      │     └── junk_block_src() ──► XDP_DROP [DROP_TCP_SYN_COMBO]
      ├── if (syn && ack && TCP_SYNACK_REFLECTION(dport))
      │     └── XDP_DROP [DROP_TCP_SYNACK_REF]
      ├── if (ENABLE_OUTBOUND_BYPASS ? (syn && ack && tcp_ae && ece) : TCP_SYNACK_NEEDS_SOCKET)
      │     └── XDP_DROP [DROP_TCP_BAD_CWR]
      └── if (TCP_BAD_SYN_CWR(tcph))
            └── junk_block_src() ──► XDP_DROP [DROP_TCP_BAD_CWR]
```

## Stage 5B · SYN options and data

[prog.c](../src/xdp/prog.c) · [prefilter.h](../src/xdp/utils/prefilter.h) · [block.h](../src/xdp/utils/block.h)

A pure SYN (SYN without ACK/RST/FIN) must carry TCP options including an MSS option of length 4 and value ≥256. The option walker stops at EOL, skips NOP, validates option lengths, and rejects SACK blocks; by default it also requires at least one modern option—WS (kind 3, len 3), SACK Permitted (kind 4, len 2), Timestamp (kind 8, len 10), or TFO. TFO accepts standard kind 34 (length 2 for request-only, or even lengths 6–18 for a cookie) and experimental kind 254 (magic `F989` with even lengths 8–20, also treated as a cookie), while other well-framed unknown options are skipped. Only cookie-bearing SYNs may carry payload data, and malformed-packet scoring ignores inbound shields while respecting active outbound shields.

```text
[Stage 5B: TCP Step 2] if (tcp_is_pure_syn(tcph))
├── if (tcph->window == 0 || is_spoofed_syn_port(sport))
│     └── junk_block_src() ──► XDP_DROP [DROP_TCP_BAD_SYN]
├── syn_opts = tcp_inspect_syn_options(tcph, data_end)
│     ├── if (syn_opts < 0)
│     │     └── syn_bad = DROP_TCP_BAD_SYN
│     └── else if (tcp_payload > 0 && syn_opts != TCP_SYN_OPTS_TFO)
│           └── syn_bad = DROP_TCP_SYN_DATA
└── if (syn_bad != NONE)
      ├── #if defined(ENABLE_ABUSE_STRIKES) && (ABUSE_WEIGHT_MALFORMED > 0)
      │     if (abuse_drop(..., weight=+3, is_syn=0, shield_mode=1))
      │       └── XDP_DROP [DROP_ABUSE_STRIKE / DROP_ABUSE_STRIKE_FAILED]
      └── XDP_DROP [syn_bad]
```

## Stage 5C · Final TCP checks

[prog.c](../src/xdp/prog.c) · [prefilter.h](../src/xdp/utils/prefilter.h) · [tcp_policy.h](../src/common/tcp_policy.h)

This stage drops three illegal TCP flag combinations: NULL scans (all six classic flags cleared), stealth scans (FIN/PSH/URG without SYN/ACK/RST), and terminal flag conflicts (RST with FIN or URG, FIN with URG, or URG with a zero urgent pointer). Even when junk filtering is disabled, this stage still records ports and the pure-SYN marker for downstream stages.

```text
[Stage 5C: TCP Step 3–5]
├── if (TCP_NULL_SCAN(tcph))
│     └── junk_block_src() ──► XDP_DROP [DROP_TCP_NULL_SCAN]
├── if (TCP_STEALTH_SCAN(tcph))
│     └── junk_block_src() ──► XDP_DROP [DROP_TCP_STEALTH]
├── if (TCP_TERMINAL_CONFLICT(tcph) || (tcph->urg && tcph->urg_ptr == 0))
│     └── junk_block_src() ──► XDP_DROP [DROP_TCP_BAD_FLAGS]
└── XDP_CONTINUE ──► prog.c set src_port / dst_port / has_l4_ports=1 / handshake_proto=(pure_SYN?TCP:0)
```

## Stage 6A · UDP length and ports

[prog.c](../src/xdp/prog.c) · [prefilter.h](../src/xdp/utils/prefilter.h) · [port_policy.h](../src/common/port_policy.h)

The UDP header length may be smaller than the IP L4 length; amplification source-port checks run before junk-destination exemptions (which skip popular and exempt ports). By default `UDP_JUNK_BLOCK_TIME=0` drops without banning, and both address families still record L4 ports even when UDP junk filtering is disabled.

```text
[Stage 6A: UDP] else if (protocol == IPPROTO_UDP)
├── if (l4_len<8 || udph+1>data_end || ntohs(udph->len)<8 || ntohs(udph->len)>l4_len)
│     └── XDP_DROP [DROP_UDP_MALFORMED]
└── #ifdef ENABLE_UDP_JUNK_FILTER ──► prefilter_udp_junk()
      ├── if (iph && iph->ihl != 5) ──► XDP_DROP [DROP_UDP_MALFORMED]
      ├── is_bcast_dhcp = (iph && is_bcast_dhcp_reply(iph->daddr, sport, dport))
      ├── if (!is_bcast_dhcp && (reason = transport_drop_reason()) != NONE)
      │     └── (UDP_JUNK_BLOCK_TIME>0 ? udp_junk_block_src() : noop) ──► XDP_DROP [DROP_UDP_MCAST_DST / DROP_UDP_PORT0]
      ├── if (iph6 && udph->check == 0)
      │     └── (optional udp_junk_block_src) ──► XDP_DROP [DROP_UDP_V6_ZCSUM]
      ├── if (is_udp_amp_port(sport, dport))
      │     └── XDP_DROP [DROP_UDP_AMP_SPORT]
      └── if (UDP_JUNK_DST(sport, dport))
            └── (optional udp_junk_block_src) ──► XDP_DROP [DROP_UDP_JUNK_PORT]
```

## Stage 6B · QUIC / WireGuard

[prog.c](../src/xdp/prog.c) · [prefilter.h](../src/xdp/utils/prefilter.h)

Checks here use the UDP payload length: QUIC long headers must expose at least the SCID length byte, and valid QUIC packets return immediately from the prefilter with only Initial packets setting the UDP handshake marker; WireGuard validates the first-byte type and packet length (leaving bytes 1–3 unchecked) and sets the same UDP handshake marker on Type 1 (Handshake Initiation, 148 B) so it is rate-limited and kept out of `map_allow`. Both invalid branches share the same optional +3 abuse scoring as Stage 5B.

```text
[Stage 6B: QUIC / WireGuard]
├── #ifdef ENABLE_QUIC_PREFILTER ──► if (IS_QUIC_UDP_PORT(dport) /*443*/)
│     ├── if (udp_payload < 18 || q+1 > data_end) ──► goto quic_invalid
│     ├── if (q[0] & 0x80)  ──► Long Header
│     │     ├── require q+7 <= data_end, ver∈{v1(0x1), v2(0x6b3343cf)}, reject Retry(v1:3/v2:0), dcid<=20,scid<=20,7+dcid+scid<=udp_payload
│     │     ├── if (Initial: v1:0 / v2:1)
│     │     │     ├── if (udp_payload < 1200) ──► goto quic_invalid
│     │     │     └── *handshake_proto = IPPROTO_UDP
│     │     └── valid long header → XDP_CONTINUE
│     ├── else (Short Header 1-RTT) ──► >=18B, QUIC Bit Grease OK ──► XDP_CONTINUE
│     └── quic_invalid:
│           ├── if (abuse_drop(..., weight=+3, is_syn=0, shield_mode=1)) ──► XDP_DROP [DROP_ABUSE_STRIKE / DROP_ABUSE_STRIKE_FAILED]
│           └── XDP_DROP [DROP_UDP_QUIC_INVALID]
│
├── #ifdef ENABLE_WG_PREFILTER ──► if (IS_WG_UDP_PORT(dport) /*51820*/)
│     ├── if (udp_payload<32 || w+1>data_end ||
│     │       !((w[0]==1&&len==148)||(w[0]==2&&len==92)||(w[0]==3&&len==64)||(w[0]==4)))
│     │     ├── if (abuse_drop(..., weight=+3, is_syn=0, shield_mode=1)) ──► XDP_DROP [DROP_ABUSE_STRIKE / DROP_ABUSE_STRIKE_FAILED]
│     │     └── XDP_DROP [DROP_UDP_WG_INVALID]
│     └── if (w[0] == 1) ──► *handshake_proto = IPPROTO_UDP
│
└── XDP_CONTINUE ──► prog.c set src_port / dst_port / has_l4_ports=1
```

## Fast Path A · Outbound sockets

[prog.c](../src/xdp/prog.c) · [outbound.h](../src/xdp/utils/outbound.h)

After Stages 4–6 converge (TCP, UDP, ICMP, and ICMPv6), `ENABLE_FILTERS` packs `l4_meta` (ICMP/ICMPv6 carry zero ports and `has_l4_ports=0`; omitted when `ENABLE_FILTERS` is disabled) and unpacks the Stage 7 working scalars before Fast Path A. Look up the current network namespace and release socket references after classification data is read. With TCP junk filtering, SYN+ACK carrying CWR or AE requires a socket. Only this gated ESTABLISHED retransmit returns before shield and log handling. Normal touches create a 300 s grant or renew below half life, then check for a concurrent ban after a write.

```text
[Stage 7 common entry] (#ifdef ENABLE_FILTERS: TCP / UDP / ICMP / ICMPv6 converge)
└── (#if ENABLE_ALLOW_CACHE || ENABLE_OUTBOUND_BYPASS: barrier_var(tcph/udph))
    ──► pack l4_meta ──► barrier_var(l4_meta) ──► unpack ports / proto / handshake_proto / has_l4_ports

[Fast Path A] (#ifdef ENABLE_OUTBOUND_BYPASS)
├── outbound_match = is_local_outbound_flow()
│     ├── TCP/UDP && IS_OUTBOUND_PORT(dport) /*42000..43999*/ ? lookup : NONE
│     └── lookup_outbound_sk4/6() ──► lookup_outbound_sk():
│           ├── UDP: ESTABLISHED ──► MATCH_UDP, CLOSE ──► MATCH_UDP_UNCONN, else NONE
│           └── TCP: SYN_SENT ──► SYNACK ? TCP_NEW : MATCH_TCP, ESTABLISHED+SYNACK ──► TCP_SYN_ACK_ESTABLISHED,
│                    ESTABLISHED/FIN_WAIT*/CLOSE_WAIT/CLOSING/LAST_ACK/TIME_WAIT ──► MATCH_TCP, else NONE
│
├── if (ENABLE_TCP_JUNK_FILTER && tcph && TCP_SYNACK_NEEDS_SOCKET(tcph))
│     ├── if (outbound_match == OUTBOUND_MATCH_TCP_SYN_ACK_ESTABLISHED)
│     │     └── XDP_PASS [ALLOW_OUTBOUND]
│     └── if (outbound_match != OUTBOUND_MATCH_TCP_NEW)
│           └── XDP_DROP [DROP_TCP_BAD_CWR]
│
└── if (outbound_match && outbound_match != OUTBOUND_MATCH_UDP_UNCONN)
      ├── outbound_allow_ip_touch()
      ├── if (should_log_outbound_flow()) ──► log_filter_msg(..., OUTBOUND_BYPASS_LOG_ID, 0, 0)
      └── XDP_PASS [ALLOW_OUTBOUND]
```

## Fast Path B · Unconnected UDP

[prog.c](../src/xdp/prog.c) · [stage7.h](../src/xdp/utils/stage7.h) · [rl.c](../src/xdp/utils/rl.c)

`ENABLE_OUTBOUND_UDP_UNCONN` handles unconnected outbound UDP sockets in `CLOSE` state. Entry performs a read-only saturation check on the local port bucket (24k PPS or 30 MB/s / ~240 Mbps, keyed solely by local port and shared across local addresses and families) and charges it only after both per-source and per-flow limits pass—so committing the current packet can still return `DROP_UDP_UNCONN_PORT` after source/flow accounting (exact equality at a cap is allowed). Deferred verdicts skip both the port charge and Fast Path C (exporting zero flow rates when the per-source limit tripped), and this path never issues an IP shield.

```text
[Fast Path B] if (outbound_match == OUTBOUND_MATCH_UDP_UNCONN) ──► handle_outbound_udp_unconn()
├── if (outbound_udp_port_is_saturated(port_stats, now))
│     └── XDP_DROP [DROP_UDP_UNCONN_PORT]
├── update per-IP LRU (update_outbound_udp_ip[6]_stats, unconn=1)
│     ├── if (rl_exceeds > Tier 1: 12k PPS / 120 Mbps) ──► unconn_over_rate = 1
│     └── if (udp_hard_exceeded > Tier 2: 20k PPS / 200 Mbps) ──► unconn_hard_abuse = 1, unconn_over_rate = 1
├── if (!unconn_over_rate) ──► update shared flow LRU (update_flow[6]_stats)
│     └── if (rl_exceeds > Tier 1: 10k PPS / 100 Mbps) ──► unconn_over_rate = 1
├── if (unconn_over_rate)
│     └── export rates to rule, return UNCONN_UDP_RL_DEFER_HARD(-2) / SOFT(-1) ──► skip C, go to Stage 7.1
├── if (outbound_udp_port_commit(port_stats, pkt_len, now))
│     └── XDP_DROP [DROP_UDP_UNCONN_PORT]
└── (optional log, FILTER_LOG_FLAG_OUTBOUND_UNCONN) ──► XDP_PASS [ALLOW_OUTBOUND_UNCONN]
```

## Fast Path C · Rates and cache

[prog.c](../src/xdp/prog.c) · [rl.c](../src/xdp/utils/rl.c) · [inbound.h](../src/xdp/utils/inbound.h) · [rate_limits.h](../src/common/rate_limits.h)

Flow rates are keyed by source IP, both ports, and protocol, while cache keys also include destination IP; exceeding 20k PPS or 12.5 MB/s per flow—or 30k PPS or 25 MB/s per source—flags over-rate (shared builds read `udp_id` alongside IP stats). Only live current-generation entries can hit or be evicted here (expired or stale-generation entries simply miss without deletion): over-limit mode deletes the entry, a UDP ID mismatch misses without deletion, and a TCP grant mismatch deletes the entry; handshakes skip lookup, and cache hits never extend tuple lifetime. ICMP packets reaching Fast Path C still contribute to source and flow rates (with both ports zero) but cannot hit the tuple cache.

```text
[Fast Path C] if (!unconn_rl_defer)
├── update map_ip_stats/map_ip6_stats + map_flow_stats/map_flow6_stats
└── #ifdef ENABLE_ALLOW_CACHE
      ├── if (cache_flow_over_limit(flow_pps, flow_bps)) ──► allow_over_rate = 1
      ├── if (cache_ip_over_limit(ip_pps, ip_bps))       ──► allow_over_rate = 1; allow_ip_over_rate = 1
      ├── (#ifdef ENABLE_PERCPU_LRU) if (UDP && !handshake_proto && !allow_over_rate) ──► lookup map_udp_id[6] for shared udp_id
      └── if (has_l4_ports && !handshake_proto && (protocol!=UDP || udp_id || allow_over_rate))
            ├── mode = allow_over_rate ? ALLOW_CACHE_OVER_RATE : ALLOW_CACHE_LOOKUP
            ├── cache_hit = allow_cache_check4/6()
            │     └── expiry + generation + (UDP ID / TCP inbound grant ID)
            └── if (cache_hit) ──► XDP_PASS [ALLOW_CACHE]
```

## Stage 7.1–7.3 · Rules and deferred decisions

[prog.c](../src/xdp/prog.c) · [rule.c](../src/xdp/utils/rule.c) · [stage7.h](../src/xdp/utils/stage7.h)

### Stage 7.1 · Rule loop

The loop stops at the first missing, unset, or matching slot (`matched_id` records `config_idx`). Rate minima and length/TTL bounds are inclusive; both IPv4 and IPv6 match by CIDR (IPv6 also matches traffic class and hop limit), then check the enabled TCP, UDP, or ICMP conditions in order. Inside `rule_ctx_t`, callback result fields sit ahead of rates and packet pointers (`bank` is `u16` when `MAX_FILTERS <= 65535`, else `u32`). Under `USE_BPF_FOR`, `xdp_prog_eval` places `barrier_var(rule.bank)` before the iterator; under `bpf_loop` (`USE_NEW_LOOP && !USE_BPF_FOR`), it wraps the callback with `barrier_var(l4_meta)` and re-extracts `src_port`/`dst_port`/`protocol`/`has_l4_ports` after reloading packet pointers (leaving `handshake_proto` to the post-DROP unpack).

```text
[Stage 7.1] rule loop in xdp_prog_eval ──► process_rule()
├── generation = policy_generation(); rule.bank = (generation & 1) * MAX_FILTERS
├── (#ifdef USE_BPF_FOR) barrier_var(rule.bank) ──► bpf_for(0..MAX_FILTERS-1) → process_rule()
├── (#elif USE_NEW_LOOP) barrier_var(l4_meta) ──► bpf_loop(MAX_FILTERS, process_rule)
│     └── reload iph/iph6/tcph ──► barrier_var(l4_meta) ──► re-extract src_port/dst_port/protocol/has_l4_ports
├── (#else) bounded loop → process_rule()
│     └── check ip_pps/bps >=, flow_pps/bps >=, pkt_len, IPv4/IPv6 src/dst/version/tos/ttl,
│                   TCP(ports + 8 flags) / UDP(ports) / ICMP(type+code)
└── if (generation != policy_generation()) ──► XDP_DROP [DROP_POLICY_SWITCH]
```

### Stage 7.2 · Deferred unconnected UDP

Deferred outbound UDP traffic only accepts the `RULE_IS_EXPLICIT_SRC_ALLOW` exception (`matched && has_src_ip && !has_rl && action`, requiring an explicit source prefix >0 in this family and no rate-limit condition; a preceding matching rule still stops the scan). When granted, Stage 7.2 returns `ALLOW_OUTBOUND_UNCONN` immediately without rule logging, per-rule counters, caching, or Stage 7.5 guards. Otherwise, hard-limit bans require excess in consecutive source windows ≥1000 ms apart by default; a failed write or non-blockable source attempts claim rollback, and cancellation or a non-blockable source falls back to soft drop.

```text
[Stage 7.2] if (unconn_rl_defer) ──► finish_outbound_udp_unconn_defer()
├── if (RULE_IS_EXPLICIT_SRC_ALLOW(rule))
│     └── XDP_PASS [ALLOW_OUTBOUND_UNCONN]
├── if (unconn_rl_defer == UNCONN_UDP_RL_DEFER_HARD)
│     ├── (#ifdef ENABLE_UDP_UNCONN_CONFIRM) recheck hard limit + claim_udp_ban()
│     │     └── no claim ──► goto drop_only
│     ├── block_src_with_log_ex(..., BAN_IGNORE_SHIELD | BAN_REVOKE_ON_FAILURE [| BAN_CHECK_UDP_CLAIM])
│     ├── if (BLOCK_FAILED || BLOCK_NON_BLOCKABLE) ──► optional rollback_udp_ban()
│     ├── if (BLOCK_FAILED) ──► XDP_DROP [DROP_UDP_UNCONN_HARD_FAILED]
│     └── if (BLOCK_RESULT_IS_APPLIED(result)) ──► XDP_DROP [DROP_UDP_UNCONN_HARD]
└── drop_only ──► XDP_DROP [DROP_UDP_UNCONN_SOFT]
```

### Stage 7.3 · Source ALLOW and shield revocation

On the ordinary path, `RULE_IS_EXPLICIT_SRC_ALLOW(&rule)` is saved for Stage 7.5. If the source exceeded `allow_ip` cache rate caps without matching an explicit source ALLOW, Stage 7.3 revokes only its inbound shield expiry (leaving outbound expiry intact).

```text
[Stage 7.3] source ALLOW / revocation
├── explicit_src_allow = RULE_IS_EXPLICIT_SRC_ALLOW(&rule)
└── if (allow_ip_over_rate && !explicit_src_allow) ──► revoke_inbound_allow_shield()
```

## Stage 7.4 · Rule DROP

[prog.c](../src/xdp/prog.c) · [stage7.h](../src/xdp/utils/stage7.h)

A positive `block_time` requests a source ban: non-blockable sources always skip the write, trusted sources skip it unless the matching DROP explicitly specifies a source in this family, and an outbound shield suppresses only the ban while still dropping the packet. If port-scan escalation triggers, it returns before rule logging and per-rule counters; otherwise hits are counted by active bank and `config_idx`. When logging is enabled, new or extended bans log immediately, already-sufficient bans stay silent, and other outcomes use per-rule 1-second sampling with a separate failure slot.

```text
[Stage 7.4] if (rule.matched && !rule.action) ──► handle_filter_drop()
├── if (rule->block_time > 0)
│     ├── if (has_l4_ports && IS_OUTBOUND_PORT(dport) && !allow_over_rate && has_outbound_ip_shield())
│     │     └── shielded = 1
│     └── else ──► if blockable && (has_src_ip || !trusted): ban_source4/6(..., BAN_REVOKE_ON_FAILURE)
├── else if (!has_src_ip && !has_rl && has_l4_ports && !IS_OUTBOUND_PORT(dport))
│     └── if (scan_drop()) ──► XDP_DROP [DROP_PORT_SCAN / DROP_PORT_SCAN_FAILED]
├── if (rule->log > 0 && !block_already) ──► new ban || sample_drop_log() ──► log_filter_msg()
└── count_filter_stat(..., 0) ──► XDP_DROP [DROP_FILTER_SHIELDED / DROP_FILTER_BLOCK_FAILED / DROP_FILTER]

[Non-DROP continuation] (#ifdef ENABLE_FILTERS)
└── barrier_var(l4_meta) ──► re-extract ports / protocol / handshake_proto / has_l4_ports ──► Stage 7.5
```

## Stage 7.5A · Exemptions and limits

[prog.c](../src/xdp/prog.c) · [stage7.h](../src/xdp/utils/stage7.h) · [block.h](../src/xdp/utils/block.h)

An explicit source ALLOW attempts to refund pending empty-close points, retires any live cached tuple on pure SYN, and skips the remaining guards; on the ordinary path, stale tuples are retired only after handshake limits pass (under IPv6, `map_syn_rl6` keys by `/64` prefix by default via `ENABLE_IPV6_PREFIX64_TRACKING`). Above 40 PPS per source, shielded or non-blockable outcomes fall back to the soft drop reason while failed ban writes still report the hard reason; above 200 PPS, both shields are ignored and write failure requests shield revocation. Finally, the pending-ban drain checks any still-active saturated score across protocols while honoring the shield flags saved when that score reached threshold.

```text
[Stage 7.5A: check_allow_guards()]
├── if (explicit_src_allow)
│     ├── (#ifdef ENABLE_ABUSE_EMPTY_CONN) abuse_refund_empty(..., 65535)
│     ├── (#if ENABLE_ALLOW_CACHE && ENABLE_TCP_INBOUND_SOCK_CHECK) if (is_pure_syn) ──► retire_syn_allow_cache()
│     └── return XDP_CONTINUE
│
├── check_handshake_rl()
│     └── if (is_pure_syn || is_udp_handshake)
│           ├── syn_pps = syn_ip_rl_check4/6()     (per-IP first; abusive sources never starve global bucket)
│           ├── if (syn_pps > 40) ──► try base 300s ban (>200: BAN_IGNORE_SHIELD | BAN_REVOKE_ON_FAILURE)
│           │     ├── SHIELDED / NON_BLOCKABLE → XDP_DROP [DROP_TCP_SYN_IP_SOFT / DROP_UDP_QUIC_IP_SOFT]
│           │     └── XDP_DROP [DROP_TCP_SYN_IP_RL / DROP_UDP_QUIC_IP_RL]
│           ├── if (syn_pps > 15 && !has_allow_ip_shield()) ──► XDP_DROP [DROP_TCP_SYN_IP_SOFT / DROP_UDP_QUIC_IP_SOFT]
│           └── if (syn_global_rl_check(now, is_udp_handshake + (iph6 ? 2 : 0)))  /* 1500 SYN / 500 UDP handshake per family */
│                 └── XDP_DROP [DROP_TCP_SYN_GLOBAL_RL / DROP_UDP_QUIC_GLOBAL_RL]
│
├── (#if ENABLE_ALLOW_CACHE && ENABLE_TCP_INBOUND_SOCK_CHECK) if (is_pure_syn) ──► retire_syn_allow_cache()
│
└── if (ENABLE_ABUSE_EMPTY_CONN && abuse_pending_ban())   /* checks total score >= threshold (sock_ops or prior failed ban) */
      └── if (abuse_drop(..., weight=0, is_syn=0, shield_mode=2)) /* mode 2 admits drain; internal retry rechecks saved flags */ ──► XDP_DROP [DROP_ABUSE_STRIKE / DROP_ABUSE_STRIKE_FAILED]
```

## Stage 7.5B · Inbound sockets

[prog.c](../src/xdp/prog.c) · [stage7.h](../src/xdp/utils/stage7.h) · [inbound.h](../src/xdp/utils/inbound.h)

Only an `ESTABLISHED` TCP ACK without SYN/RST/FIN returns immediately in `NORMAL` mode here. A pure SYN to a `LISTEN` socket is classified as `LISTEN_SYN`; a non-FIN ACK without SYN/RST can validate a SYN cookie on IPv4 (IHL 5) or IPv6; and remaining non-SYN/RST ACKs on `LISTEN` sockets (including FIN+ACKs, which cannot validate a cookie) compete alongside socketless packets for the global orphan ACK budget (admitting packet 100 and rejecting packet 101 per window). Socketless pure SYNs remain eligible for closed-port PASS, port-scan tracking here includes ephemeral pure SYNs, half-SYN scoring requires a positive rule TTL within cache caps plus active `sock_ops` refunds, and other matched non-`LISTEN` states continue in `PASS_ONLY` mode.

```text
[Stage 7.5B: check_allow_guards()] if (has_l4_ports)
├── if (IS_OUTBOUND_PORT(dport))
│     └── guard_mode = NO_LISTENER, if tcph then inbound_state = INBOUND_TCP_NO_LISTENER
├── else if (tcph)
│     ├── inbound_state = lookup_inbound_tcp()
│     ├── if (inbound_state == INBOUND_TCP_ESTABLISHED) ──► return XDP_CONTINUE
│     └── else ──► guard_mode = ALLOW_GUARD_PASS_ONLY
│
├── if ((!ephemeral || is_pure_syn) && (inbound_state == INBOUND_TCP_NO_LISTENER || (!tcph && !has_inbound_udp_sock())))
│     └── guard_mode = NO_LISTENER, if (scan_drop()) ──► XDP_DROP [DROP_PORT_SCAN / DROP_PORT_SCAN_FAILED]
│
├── if (inbound_state == INBOUND_TCP_NO_LISTENER) ──► inbound_state = classify_orphan_tcp(tcph, is_pure_syn)
├── if (inbound_state ∈ {ORPHAN_ACK, ORPHAN_DROP})
│     ├── if (ORPHAN_ACK && tcp_no_sock_global_rl_check() <= 100)
│     │     └── guard_mode = ALLOW_GUARD_ORPHAN_ACK ──► return XDP_CONTINUE
│     ├── if (!ephemeral && abuse_drop(..., weight=+2, is_syn=0, shield_mode=1)) ──► XDP_DROP [DROP_ABUSE_STRIKE / DROP_ABUSE_STRIKE_FAILED]
│     └── XDP_DROP [DROP_TCP_NO_SOCK]
│
└── if (inbound_state == INBOUND_TCP_LISTEN_SYN && eligible_allow_ttl && sockops_refund_active())
      └── if (abuse_drop(..., weight=+2, is_syn=1, shield_mode=0)) ──► XDP_DROP [DROP_ABUSE_STRIKE / DROP_ABUSE_STRIKE_FAILED]
```

## Stage 7.6 · Cache, logs and PASS

[prog.c](../src/xdp/prog.c) · [inbound.h](../src/xdp/utils/inbound.h)

If the policy generation has changed by insertion time, only caching is skipped while PASS stands. TCP caching binds an inbound grant and UDP caching binds a source `udp_id`—both recheck active bans and prepare their grant or ID before the final tuple write, so a failed tuple write leaves PASS intact (though prepared state may remain) and reports zero cache time in any ALLOW log. Explicit source ALLOW stays in `NORMAL` mode without socket checks, orphan and closed-port exits precede per-rule counters, and successful TCP caching bypasses ALLOW log sampling.

```text
[Stage 7.6]
├── if (rule.matched)
│     ├── (#ifdef ENABLE_ALLOW_CACHE)
│     │     ├── will_cache = (allow_time>0 && has_l4_ports && !handshake_proto && !allow_over_rate && NORMAL)
│     │     └── if (will_cache && generation == policy_generation())
│     │           └── allow_cache_insert4/6() ──► insert_cached_tuple()
│     └── (#ifdef ENABLE_FILTER_LOGGING) if (rule.log>0 && guard_mode∈{NORMAL, PASS_ONLY} && ((cached && TCP) || sample_allow_log()))
│           └── barrier_var(l4_meta) ──► unpack src_port/dst_port/protocol
│                 ──► log_filter_msg(..., RULE_SNAPSHOT | RULE_ALLOW, cached ? allow_time : 0)
├── if (guard_mode == ALLOW_GUARD_ORPHAN_ACK)  ──► XDP_PASS [PASS_TCP_ORPHAN_ACK]
├── if (guard_mode == ALLOW_GUARD_NO_LISTENER) ──► XDP_PASS [PASS_CLOSED_PORT]
├── if (rule.matched) ──► count_filter_stat(..., 1) ──► XDP_PASS [ALLOW_FILTER]
└── default ──► XDP_PASS [PASS_DEFAULT_TCP / PASS_DEFAULT_UDP / PASS_DEFAULT_ICMP]
```

## Auto-Ban Slow Path · `block_src{4,6}_with_log`

[block.h](../src/xdp/utils/block.h)

The following automatic ban triggers (`junk_block_src`, `udp_junk_block_src`, `scan_drop`, `abuse_ban4/6`, SYN/QUIC/WG/ICMP RL, and unconnected UDP Tier 2) funnel through `block_src4_with_log()` / `block_src6_with_log()`. Non-blockable ranges and explicit trusted source prefixes (`map_trusted_ip` / `map_trusted_ip6`) exit early as `BLOCK_NON_BLOCKABLE` before shield checks or map writes, so Stage 5/6 still drops the offending packet without auto-banning trusted sources. The IPv6 guard checks the first byte for `0x00` or `>= 0xfc`. With `ENABLE_NDP_FILTER` it also checks configured local IPv6 addresses. Dynamic DROP rules use their own ban path. See [the ten entry guards](hotspot_callchains.md#ten-null-guards-in-global-bpf-subprograms) for return values and caller behavior.

```text
[Auto-Ban Slow Path] block_src4_with_log() / block_src6_with_log()
├── (v6 global BPF ABI) if (!src_ip6 || !dst_ip6) ──► return BLOCK_FAILED
├── if (is_non_blockable_src4/6(src)) ──► return BLOCK_NON_BLOCKABLE
├── #ifdef ENABLE_FILTERS
│     if (is_trusted_src4(saddr) / is_trusted_src6_inline(src_ip6)) ──► return BLOCK_NON_BLOCKABLE
├── if (is_peer_ban_shielded(src, now, flags)) ──► return BLOCK_SHIELDED  (BAN_IGNORE_INBOUND respects outbound)
├── #ifdef ENABLE_ABUSE_STRIKES
│     (next_level, block_sec) = ban_escalate_compute(map_abuse{,6}, src, now, block_sec)
├── expire = now + block_sec * NANO_TO_SEC
├── result = ban_source4/6(src, expire, flags, now) ──► install_auto_block()
└── if (result == BLOCK_APPLIED)
      ├── (#ifdef ENABLE_ABUSE_STRIKES) ban_escalate_commit(map_abuse{,6}, src, expire, next_level)
      └── (#if ENABLE_FILTERS && ENABLE_FILTER_LOGGING) emit_auto_ban_log(..., block_sec)  (actual duration)
```

`BLOCK_ALREADY_APPLIED`, `BLOCK_FAILED`, and `BLOCK_CANCELLED` do not advance the escalation ladder; Stage 7 explicit DROP rules write bans via their own `handle_filter_drop()` path without escalation.

### Auto-Ban Writer · `install_auto_block`

Both `block_src{4,6}_with_log()` and Stage 7.4 `handle_filter_drop()` converge here as the single automatic writer to `map_block` / `map_block6`, serialized by non-LRU `map_ban_guard{,6}`. Automatic writers only extend existing deadlines (never shorten or overwrite a permanent `0` ban).

```text
[Auto-Ban Writer] install_auto_block(map, guards, key, until, flags, now)
└── for attempt in 0..BAN_GUARD_RETRIES-1:
      ├── bpf_map_update_elem(guards, key, BAN_GUARD_XDP, BPF_NOEXIST)
      ├── if (acquired)
      │     ├── (#ifdef ENABLE_UDP_UNCONN_CONFIRM) if (flags & BAN_CHECK_UDP_CLAIM)
      │     │     └── claim token mismatch/evicted ──► release guard ──► record_ban_result(BLOCK_CANCELLED)
      │     ├── lookup existing deadline in map_block{,6}
      │     ├── if (entry exists && (existing == 0 || existing >= until)) ──► release guard ──► return BLOCK_ALREADY_APPLIED
      │     ├── err = bpf_map_update_elem(map, key, &until, BPF_ANY)
      │     ├── if (!err || (flags & BAN_REVOKE_ON_FAILURE)) ──► revoke_banned_peer() (del map_allow_ip{,6}, zero udp_id)
      │     └── release guard ──► return record_ban_result(err ? BLOCK_FAILED : BLOCK_APPLIED, err)
      ├── if (err != -EEXIST) ──► return record_ban_result(BLOCK_FAILED, err)
      ├── holder = bpf_map_lookup_elem(guards, key)
      ├── if (holder == BAN_GUARD_MANUAL || holder == BAN_GUARD_GC) ──► break
      └── if (holder == BAN_GUARD_XDP && published deadline covers until) ──► return BLOCK_ALREADY_APPLIED
└── break or retries exhausted ──► return record_ban_result(BLOCK_FAILED, -EBUSY)
```

### Abuse Scoring & Escalation · `abuse_drop`

Six call sites across Stage 5 (malformed SYN / SYN+Data), Stage 6 (invalid QUIC / WG), and Stage 7.5 (unified pending-ban drain for any source whose total score already reached threshold—whether armed by `sock_ops` empty closes or left saturated after a prior failed ban retry—plus orphan TCP and listening SYN) funnel through `abuse_drop()`, while `map_abuse6` and `map_port_scan6` key by `/64` prefix by default (`ENABLE_IPV6_PREFIX64_TRACKING`). Scoring and retries follow one sequence inside `abuse_strike_update()`: entry shield-level check → abuse map lookup → on already-saturated retry, check saved threshold-reaching shield flags before backoff → restore saved flags via `abuse_ban_packet()` and low-16-bit real score → final shield recheck inside `block_src4/6_with_log()`. A zero return tells the caller to keep its own verdict; a nonzero return owns the drop counter (`DROP_ABUSE_STRIKE` or `DROP_ABUSE_STRIKE_FAILED`).

```text
[Abuse Funnel] abuse_drop(stats, ..., weight, is_syn, shield_mode)
├── rc = abuse_score4/6(src, packed_weight_flags, now)
│     ├── (v6 global BPF ABI) if (!src_ip6) ──► return 0
│     ├── if (is_non_blockable_src4/6(src)) ──► return 0
│     ├── (#ifdef ENABLE_FILTERS) if (is_trusted_src4/6(src)) ──► return 0
│     └── abuse_strike_update()
│           ├── overrides = abuse_shield_overrides(map, key, now)  (one lookup for entry & retry)
│           ├── if (overrides && !(flags & overrides)) ──► return 0
│           ├── lookup map_abuse{,6}
│           ├── saturated retry: if (overrides && !(saved_flags & overrides)) ──► return 0 (no backoff advance)
│           │     └── backoff active ──► return -1; else return ABUSE_RETRY | (saved_flags << 16) | score
│           └── below threshold: active window updates score + saved flags in up to 2 CAS tries (slides expire only if still < threshold and <win/2 left); new/expired window initializes via map update
│                 └── 0 (below threshold) / -1 (concurrent threshold) / score (reached threshold)
├── if (rc > 0) ──► rc = abuse_ban4/6(addrs, now, ports_proto_len, rc)
│     ├── (v6 global BPF ABI) if (!src_ip6 || !dst_ip6) ──► return -1
│     ├── ports_proto_len = abuse_ban_packet(ports_proto_len, rc); score = (u16)rc  (restore saved flags & real score)
│     ├── result = block_src4/6_with_log(..., XDP_REASON_DROP_ABUSE_STRIKE, get_abuse_cfg().block_time)
│     └── abuse_ban_finish(map_abuse{,6}, src, result)
│           ├── BLOCK_SHIELDED ──► return 0
│           ├── BLOCK_NON_BLOCKABLE ──► delete map_abuse{,6} entry ──► return 0
│           ├── BLOCK_RESULT_IS_APPLIED
│           │     ├── st && st->ban_hist ──► st->expire = 0; atomic xchg(st->tally, 0)
│           │     ├── else if (st) ──► delete map_abuse{,6} entry
│           │     └── return 1
│           └── else ──► return -1
├── if (!rc) ──► return 0 (caller keeps original drop/pass reason)
└── if (stats) stats->cnt[rc > 0 ? DROP_ABUSE_STRIKE : DROP_ABUSE_STRIKE_FAILED]++ ; return 1
```

## sock_ops · Asynchronous callbacks

[prog.c](../src/xdp/prog.c) · [block.h](../src/xdp/utils/block.h)

With `ENABLE_SOCKOPS` and attachment, passive establishment requests close notifications for empty scoring and refunds up to two pending SYN points when enabled (both SYN and empty-close refunds preserve the high flag metadata bits in `tally`). Active establishment can warm the outbound shield. Close scoring ignores both shields. Threshold revocation leaves outbound expiry intact. A later eligible Stage 7.5A visit may install the ban. A refund, expiry or earlier verdict can intervene. `remote_ip4` and `remote_ip6[3]` are read via fixed-offset `volatile` loads so the compiler does not merge the two context accesses; the `::ffff:a.b.c.d` → IPv4 normalization path remains active even when `ENABLE_IPV6` is disabled (native IPv6 handling remains gated by `ENABLE_IPV6`).

```text
[sock_ops] xdpfw_sockops(skops)
├── accept PASSIVE_ESTABLISHED_CB (HALF_SYN || EMPTY_CONN), ACTIVE_ESTABLISHED_CB (OUTBOUND_SHIELD),
│   or STATE_CB(CLOSE, EMPTY_CONN); else return 1
├── AF_INET / ::ffff:a.b.c.d → shared IPv4 path, native AF_INET6 (#ifdef ENABLE_IPV6) → IPv6 path
├── if (is_non_blockable_src4/6(remote_ip)) ──► return 1
└── dispatch ──► sockops_handle_peer(skops, is_v6, key, event)
      ├── if (SOCKOPS_EVENT_PASSIVE_ESTAB)
      │     ├── (#ifdef ENABLE_ABUSE_EMPTY_CONN) bpf_sock_ops_cb_flags_set(..., BPF_SOCK_OPS_STATE_CB_FLAG)
      │     └── (#ifdef ENABLE_ABUSE_HALF_SYN) abuse_refund_syn_impl()
      ├── else if (SOCKOPS_EVENT_ACTIVE_ESTAB) (#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD)
      │     └── touch_outbound_shield()
      └── else if (SOCKOPS_EVENT_CLOSE) (#ifdef ENABLE_ABUSE_EMPTY_CONN)
            └── abuse_empty_conn_impl(..., sockops_had_real_exchange(skops))
                  ├── if (bytes_received > 0 && (MAX_ACKED == 0 || bytes_acked > MAX_ACKED /*16*/))
                  │     └── abuse_refund_empty(..., 2) ──► return
                  ├── (#ifdef ENABLE_FILTERS) if (is_trusted_src4/6(key)) ──► return (no strike/revocation)
                  └── else ──► abuse_strike_update(..., kind=2, +2, 2s cooldown)
                        └── score >= threshold ──► clear inbound.expires (+ revoke_udp_admission())
```

## Userspace GC · Single-IP & `/24` / `/64` Ban Lifecycle

[block.h](../src/xdp/utils/block.h) · [prog.c](../src/loader/prog.c) · [xdp.c](../src/loader/utils/xdp.c)

Single-IP escalation (`map_abuse*.ban_hist`, XDP) and dual-stack IPv4 `/24` / IPv6 `/64` subnet escalation (`map_range_drop*`, userspace GC) run as decoupled loops with zero BPF data-plane overhead for subnet tracking. On the XDP side, `ban_hist` packs `(next_level, end_tick)` in 10-minute ticks and decays lazily on the next offense based on quiet time after the previous ban expired (never via a background timer):

```text
[XDP: Single-IP Escalation & Decay] ban_escalate_compute() / ban_escalate_commit()
├── lookup map_abuse{,6}[ip].ban_hist ──► (next_level: 0..4, end_tick: last ban expiry in 10m ticks)
├── if (no history) ──► level = 0
├── else
│     ├── quiet = max(now_tick - end_tick, 0)                  (quiet time AFTER last ban expired)
│     ├── decay = quiet / (decay_hours * 6)                    (relaxed: 12h/step; balanced & strict: 24h/step)
│     └── level = max(next_level - decay, 0)                   (lazy decay on next offense; 0 = back to base)
├── duration = min(base << (level * shift), max_hours)         (relaxed ×2 ≤ 6h; balanced ×4 ≤ 72h; strict ×4 ≤ 168h)
└── on BLOCK_APPLIED ──► ban_hist = (min(level + 1, max_level), floor((now + duration) / 10m))
```

On the userspace side, each full IPv4 or IPv6 GC pass samples active IP keys before sweeping expired temporary CIDRs, then groups the sampled IPs by `/24` or `/64`, applies four safety guardrails, and re-confirms enough distinct live single-IP bans right before staging:

```text
[Userspace GC · Part 1: Sampling, Sweep & Candidate Gating] prog.c GC loop (~60s idle, per family)
├── single-IP GC pass (collect_block_batch_sample()) ──► sample complete active map_block{,6} IP keys
├── recover_ranges() ──► sweep_range_drops() ──► delete expired temporary CIDRs (incl. manual -m 1 -e)
└── if (ENABLE_IP_RANGE_DROP && threshold > 0) ──► apply_auto_subnet_bans(v6, ...)
      ├── sort sampled IPs in place & group by /24 or /64 (v4 threshold: 24/16/10; v6: 8/4/3)
      └── for each candidate /24 or /64:
            ├── Guardrails 1–3: non-blockable, local host (my_ips*), or trusted overlap/incomplete ──► veto
            ├── Guardrail 4 (map_allow_ip*): outbound shield ──► veto; walk/gen error ──► veto rest
            │     └── active IPv4 inbound shield (valid gen & admission_id) ──► require 2×threshold (v6 ignores)
            ├── permanent parent (val == 0) or exact /24 / /64 remaining >= 50% TTL                ──► skip
            ├── confirm_subnet(map_block*): fresh-clock re-lookup per distinct IP (early stop)     ──► veto on short/err
            └── stage_range(/24 or /64, now + block_time)     (default 2×max_hours; stops rest on full/error)
```

Staged prefixes commit once per family per round via sparse LPM projection, after which redundant covered temporary single-IP bans are released under `map_ban_guard*` (leaving `ban_hist` intact to decay naturally so quiet or reassigned subnets self-heal on expiry):

```text
[Userspace GC · Part 2: Batch Commit, Single-IP Release & Reporting]
├── if (installed > 0) ──► commit_ranges() once per family/round
│     ├── sparse-project hidden children & sync LPM (mode 2 persists ranges; mode 0/1 sidecar only if hidden)
│     └── commit failure aborts single-IP release below
├── sweep map_block{,6} under map_ban_guard{,6} (runs for committed prefixes even if later candidate hit full):
│     ├── 0 < until <= subnet_deadline              ──► delete redundant temporary single-IP ban
│     └── permanent (0) or until > subnet_deadline  ──► keep; map_abuse{,6}.ban_hist ──► keep
└── update active counters ──► if (released > 0 && preserve_blocks == 2): save_blocks() under lock
      └── release policy lock ──► update rollup, log incomplete warning & [SUBNET_BAN] (≤16/family/round)
```
