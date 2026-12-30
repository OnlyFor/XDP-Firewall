> [English](../packet_flow.md) | **简体中文**

# 数据包全生命周期与分支决策流转图

沿 [prog.c](../../src/xdp/prog.c) 跟踪一帧报文。图中使用伪代码，[原因码](../../src/common/reasons.h) 省略 `XDP_REASON_`。从上到下读到首个最终判决为止，`XDP_CONTINUE` 只在程序内部传递。独立的 `sock_ops` 程序更新后续报文使用的状态。

数值按默认构建和 balanced 档说明。变体与共用函数见[配置](../../src/common/config.h)、[派生开关](../../src/common/config_check.h)、[架构](architecture.md)和[反向调用索引](hotspot_callchains.md)。

```text
xdp_prog_main → xdp_prog_eval
  ├─ 0 Ethernet → ARP verdict
  ├─ 1 IP (on-link NDP verdict) → 2 block map / IPv4 & IPv6 LPM → 3 protocol
  ├─ 4–6 互斥分派：TCP → 5 / UDP → 6 / ICMP → 4A / 非 NDP ICMPv6 → 4B
  ├─ ENABLE_FILTERS
  │   ├─ A outbound → verdict / B unconnected UDP → verdict or defer directly to 7.1
  │   ├─ C ordinary rates → cache hit → PASS / miss or skipped lookup → 7.1
  │   └─ 7.1 rules → generation check → deferred? 7.2 verdict : 7.3 shield → 7.4 DROP if matched
  ├─ 7.5 ALLOW / default guards
  └─ 7.6 optional cache + log → PASS
xdp_prog_main ← action → byte & family counters → return action

xdpfw_sockops → passive refund / active shield / close scoring → return 1
```

[入口与收尾](../../src/xdp/prog.c)（`xdp_prog_main`）在 `map_stats[0]` 可用时更新统计。字节数取 `bpf_xdp_get_buff_len`，分族计数依据可见的 EtherType，规则和速率使用上限为 65535 的帧长。直接读取的头部必须在 `data_end` 内。未编译 `ENABLE_FILTERS` 时，传输层解析后直接进入已编译的守卫，无源地址豁免或缓存 TTL。除另有说明，流程树使用默认阈值。关闭 `ENABLE_IPV6` 时，IPv6 帧计入 `DROP_L2_PROTO` 和 RX 丢弃字节，不计入 IPv6 分族总量。

## Stage 0 · 以太网与 ARP

[prog.c](../../src/xdp/prog.c) · [prefilter.h](../../src/xdp/utils/prefilter.h) · [helpers.h](../../src/xdp/utils/helpers.h)

按可见的 EtherType 判定。编译时关闭 ARP 过滤则直接放行 ARP，运行期开关只控制目标与发送方地址检查。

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

[prog.c](../../src/xdp/prog.c) · [ip_policy.h](../../src/common/ip_policy.h) · [port_policy.h](../../src/common/port_policy.h)

任一端在 0/8、127/8 或源在 224/3 均拒绝。DF 可为 0 或 1。发往 255.255.255.255 的 UDP 67→68 仅豁免本机目的检查和 Stage 6 组播广播检查。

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

[prog.c](../../src/xdp/prog.c) · [helpers.h](../../src/xdp/utils/helpers.h)

两端都检查回环和 IPv4 映射地址。普通非 NDP ICMPv6 的目的检查位于 Stage 4B，片上 NDP 则在 Stage 1 独立完成判决，不经过公共粗粒度时钟读取、Stage 2 封禁 Map、Stage 2 CIDR 网段表及 Stage 3+ 协议过滤。两族汇合后检查偏移上界，到达 Stage 2 的报文共用一次粗粒度时钟采样。只检查基本头的 Next Header。直接为 44 时记 `DROP_L3_FRAG`，为 59 时记 `DROP_L3_MALFORMED`。其他扩展头若到达 Stage 3 则记 `DROP_L3_PROTO`。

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

## Stages 2–3 · 封禁与协议

[prog.c](../../src/xdp/prog.c) · [prefilter.h](../../src/xdp/utils/prefilter.h) · [types.h](../../src/common/types.h) · [helpers.c](../../src/xdp/utils/helpers.c)

`map_block*` 与 `map_range_drop*` 均采用包含截止时刻的期限语义（`0` = 永久、`> 0` = 单调时钟纳秒截止）。IPv4/IPv6 前缀树默认开启。`DO_STATS_ON_BLOCK_MAP` 与 `DO_STATS_ON_IP_RANGE_DROP_MAP` 分别控制原因计数，不改变判决。程序不遍历扩展头。Stage 2 处理通过 Stage 1 的 IP 报文；ARP（Stage 0）与片上 NDP（编译 `ENABLE_NDP_FILTER` 时于 Stage 1 处理）均已提前返回。活跃封禁优先于同样命中的 IPv4/IPv6 前缀。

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

[prog.c](../../src/xdp/prog.c) · [prefilter.h](../../src/xdp/utils/prefilter.h) · [pps_rl.h](../../src/xdp/utils/pps_rl.h)

ICMPv4 允许类型 0 和 8 的代码 0、类型 3 的代码 0–15、类型 11 的代码 0–1 及类型 12 的代码 0–2。错误报文要求至少 36 字节可读，声明长度还须容纳引用的 IP 头和后续八字节。双栈构建维护 4 个独立的 200 PPS 全局 ICMP 桶（`0`=v4 Echo、`1`=v4 Error、`2`=v6 Echo、`3`=v6 Error；纯 IPv4 构建保留 2 个桶）。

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
            │           ──► XDP_DROP [DROP_ICMP_IP_RL]（不扣全局桶）
            └── #ifdef ENABLE_ICMP_GLOBAL_RL: if (icmp_global_rl_check(now, is_err ? 1 : 0) > 200)
                  └── XDP_DROP [DROP_ICMP_ERR_RL / DROP_ICMP_ECHO_RL]
```

## Stage 4B · 非 NDP ICMPv6

[prog.c](../../src/xdp/prog.c) · [prefilter.h](../../src/xdp/utils/prefilter.h)

编译 `ENABLE_NDP_FILTER` 时，片上 NDP（`134`/`135`/`136`）已在 Stage 1 提前返回（仅允许 NS 使用未指定源地址，仅 NS 检查目标地址，三类通过检查的 NDP 均在 Stage 2 封禁、速率统计和规则前放行）。Stage 4B 仅处理非 NDP 报文，允许 128、129、2 的 code 0，1 的 0–6，3 的 0–1 和 4 的 0–2，并在默认开启 `ENABLE_IPV6_PREFIX64_TRACKING` 时按 `/64` 前缀索引 `map_icmp_rl6`（关闭时回退 `/128`）。两族始终检查基本 ICMP 头边界。编译时关闭对应 ARP/NDP 过滤会移除该族的深入 ICMP 合法性校验、单 IP 与全局 ICMP 限速及对应的受信源限速豁免判断。本机地址列表为空仅关闭地址归属检查。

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
            │           ──► XDP_DROP [DROP_ICMP_IP_RL]（不扣全局桶）
            └── #ifdef ENABLE_ICMP_GLOBAL_RL: if (icmp_global_rl_check(now, type<=4 ? 3 : 2) > 200)
                  └── XDP_DROP [DROP_ICMP_ERR_RL / DROP_ICMP_ECHO_RL]
```

## Stage 5A · TCP 标志与端口

[prog.c](../../src/xdp/prog.c) · [prefilter.h](../../src/xdp/utils/prefilter.h) · [port_policy.h](../../src/common/port_policy.h) · [tcp_policy.h](../../src/common/tcp_policy.h)

边界检查之后的 Stage 5A–5C 均受 `ENABLE_TCP_JUNK_FILTER` 控制：垃圾目的端口检查会跳过 SYN+ACK、常见热门端口及豁免端口；SYN 不能与 FIN/RST/URG 同时置位；开启出站旁路时会拒绝出站端口范围外的 SYN+ACK（其余 SYN+ACK 禁止同时置位 AE 与 ECE），而不带 ACK 的 SYN 禁止仅有 CWR 却无 ECE。只有在图中显式调用垃圾封禁函数的分支才会尝试写入封禁，忽略入站护盾但尊重活跃出站护盾。

启用出站旁路时，出站目的端口段（含两端）在此仅豁免垃圾目的端口列表。关闭旁路时，列表豁免源端口 53 且目的端口 ≥1024 的报文。此时反射检查拒绝发往 1024 以下端口（53 除外）的 SYN+ACK，剩余带 CWR 或 AE 的 SYN+ACK 在查 socket 前丢弃。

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

## Stage 5B · SYN 选项与载荷

[prog.c](../../src/xdp/prog.c) · [prefilter.h](../../src/xdp/utils/prefilter.h) · [block.h](../../src/xdp/utils/block.h)

纯 SYN 指仅置位 SYN 且不带 ACK/RST/FIN 的报文，必须携带 TCP 选项以及长度为 4、值不少于 256 的 MSS 选项。解析器遇到 EOL 即停止、跳过 NOP、校验每个选项长度并拒绝 SACK 数据块；默认还要求至少带有 WS（kind 3、长 3）、SACK Permitted（kind 4、长 2）、时间戳（kind 8、长 10）或 TFO 之一。其中 TFO 支持标准 kind 34（长 2 仅请求，或偶数长 6–18 携带 Cookie）和实验性 kind 254（带魔数 `F989` 且偶数长 8–20，同样视作携带 Cookie）；其余长度合法的未知选项会被跳过。只有携带 TFO Cookie 的纯 SYN 才允许附带载荷，畸形包计分忽略入站护盾但尊重活跃出站护盾。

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

## Stage 5C · TCP 末尾检查

[prog.c](../../src/xdp/prog.c) · [prefilter.h](../../src/xdp/utils/prefilter.h) · [tcp_policy.h](../../src/common/tcp_policy.h)

本阶段拦截三类非法 TCP 标志组合：六个传统标志全为零的 NULL 扫描、无 SYN/ACK/RST 却带有 FIN/PSH/URG 的隐蔽扫描，以及 RST 搭配 FIN/URG、FIN 搭配 URG 或置位 URG 却将紧急指针设为零的异常包。即使关闭垃圾过滤，本阶段末尾仍会记录端口与纯 SYN 标记供后续阶段使用。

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

## Stage 6A · UDP 长度与端口

[prog.c](../../src/xdp/prog.c) · [prefilter.h](../../src/xdp/utils/prefilter.h) · [port_policy.h](../../src/common/port_policy.h)

UDP 头长度允许小于 IPv4/IPv6 四层长度；反射放大源端口检查排在垃圾目的端口豁免之前，后者会跳过热门与豁免端口。默认 `UDP_JUNK_BLOCK_TIME = 0` 仅丢包不封禁，且关闭 UDP 垃圾过滤后两族依然会提取并记录四层端口。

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

## Stage 6B · QUIC 与 WireGuard

[prog.c](../../src/xdp/prog.c) · [prefilter.h](../../src/xdp/utils/prefilter.h)

本阶段以 UDP 载荷长度为准进行校验：QUIC 长头必须至少能够读到 SCID 长度字节，通过校验的合法 QUIC 直接返回预过滤调用方，其中只有 Initial 包会置位 UDP 握手标记；WireGuard 则校验首字节类型与对应长度（忽略字节 1–3），并对 Type 1（Handshake Initiation，148 B）置位相同的 UDP 握手标记以纳入握手限速并避免进入 `map_allow` 缓存。两条非法分支均沿用 Stage 5B 的可选 +3 异常计分机制。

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

## Fast Path A · 出站套接字

[prog.c](../../src/xdp/prog.c) · [outbound.h](../../src/xdp/utils/outbound.h)

Stage 4–6（TCP、UDP、ICMP、ICMPv6）在此汇合；开启 `ENABLE_FILTERS` 时，入口先打包 `l4_meta`（ICMP/ICMPv6 端口为零且 `has_l4_ports=0`；关闭 `ENABLE_FILTERS` 时不编译此步骤）并解包供本阶段使用的标量，再进入 Fast Path A。在当前网络命名空间查找，读取状态后释放 socket 引用。启用 TCP 垃圾过滤时，带 CWR 或 AE 的 SYN+ACK 必须匹配 socket。只有走此检查的 ESTABLISHED 重传提前返回，跳过护盾与日志。常规路径新建 300 秒护盾或在剩余不足一半时续期，写后复查封禁。

```text
[Stage 7 公共入口] (#ifdef ENABLE_FILTERS: TCP / UDP / ICMP / ICMPv6 汇合)
└── (#if ENABLE_ALLOW_CACHE || ENABLE_OUTBOUND_BYPASS: barrier_var(tcph/udph))
    ──► 打包 l4_meta ──► barrier_var(l4_meta) ──► 提取端口 / 协议 / handshake_proto / has_l4_ports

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

## Fast Path B · 未连接 UDP

[prog.c](../../src/xdp/prog.c) · [stage7.h](../../src/xdp/utils/stage7.h) · [rl.c](../../src/xdp/utils/rl.c)

`ENABLE_OUTBOUND_UDP_UNCONN` 用于处理处于 `CLOSE` 状态的未连接出站 UDP socket。入口先对本地端口桶（上限 24k PPS 或 30 MB/s，约 240 Mbps，仅按本地端口索引并跨本机地址与协议族共享）执行只读饱和检查，待单源与单流均通过后再真正累加端口计数（因此即使首次只读未饱和，累加本包后仍可能在此返回 `DROP_UDP_UNCONN_PORT`，而恰好等于上限仍允许放行）。一旦触发延迟判决，则跳过端口提交与 Fast Path C（单源超限时导出的单流速率记为零），且未连接 UDP 路径绝不签发 IP 护盾。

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

## Fast Path C · 速率与缓存

[prog.c](../../src/xdp/prog.c) · [rl.c](../../src/xdp/utils/rl.c) · [inbound.h](../../src/xdp/utils/inbound.h) · [rate_limits.h](../../src/common/rate_limits.h)

流速率表以「源 IP + 源/目的端口 + 协议」为键，元组缓存表额外包含目的 IP；单流超过 20k PPS 或 12.5 MB/s、或单源超过 30k PPS 或 25 MB/s 即视为超限（共享模式下读取 IP 统计时会顺带取出 `udp_id`）。缓存查询仅命中或删除当前代次且未过期的条目（过期或旧代次条目仅未命中而不在此删除）：超限模式直接删除条目，UDP ID 不符只返回未命中，TCP 授权不符则顺手删除；握手包跳过查询，且命中缓存不会延长元组有效期。到达 Fast Path C 的 ICMP 报文虽会以双端口为零参与单源和单流计数，但不会命中元组缓存。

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

## Stage 7.1–7.3 · 规则与延迟判决

[prog.c](../../src/xdp/prog.c) · [rule.c](../../src/xdp/utils/rule.c) · [stage7.h](../../src/xdp/utils/stage7.h)

### Stage 7.1 · 规则循环

规则遍历在首次遇到缺项、未启用槽位或命中规则时立即停止（`matched_id` 取 `config_idx`）。速率下限与长度、TTL 边界均含等号；IPv4/IPv6 均按 CIDR 匹配（IPv6 另支持流量类别与跳数限制），随后按序检查已启用的 TCP、UDP 或 ICMP 条件。`rule_ctx_t` 将回调结果字段排在速率输入与报文指针之前（`MAX_FILTERS <= 65535` 时 `bank` 用 `u16`，否则用 `u32`）。`USE_BPF_FOR` 下 `xdp_prog_eval` 在迭代器前放置 `barrier_var(rule.bank)`；`bpf_loop`（`USE_NEW_LOOP && !USE_BPF_FOR`）则在回调前后使用 `barrier_var(l4_meta)`，并在重载报文指针后重新提取 `src_port`/`dst_port`/`protocol`/`has_l4_ports`（`handshake_proto` 留待规则 DROP 后的公共解包）。

```text
[Stage 7.1] rule loop in xdp_prog_eval ──► process_rule()
├── generation = policy_generation(); rule.bank = (generation & 1) * MAX_FILTERS
├── (#ifdef USE_BPF_FOR) barrier_var(rule.bank) ──► bpf_for(0..MAX_FILTERS-1) → process_rule()
├── (#elif USE_NEW_LOOP) barrier_var(l4_meta) ──► bpf_loop(MAX_FILTERS, process_rule)
│     └── 重载 iph/iph6/tcph ──► barrier_var(l4_meta) ──► 重提 src_port/dst_port/protocol/has_l4_ports
├── (#else) 普通有限循环 → process_rule()
│     └── check ip_pps/bps >=, flow_pps/bps >=, pkt_len, IPv4/IPv6 src/dst/version/tos/ttl,
│                   TCP(ports + 8 flags) / UDP(ports) / ICMP(type+code)
└── if (generation != policy_generation()) ──► XDP_DROP [DROP_POLICY_SWITCH]
```

### Stage 7.2 · 延迟判决的未连接 UDP

延迟出站 UDP 仅接受 `RULE_IS_EXPLICIT_SRC_ALLOW` 豁免（`matched && has_src_ip && !has_rl && action`，要求当前地址族显式源前缀 >0 且无速率条件；前序命中规则同样终止扫描）。命中豁免时直接返回 `ALLOW_OUTBOUND_UNCONN`，跳过普通规则日志、单规则计数、缓存写入与 Stage 7.5 守卫。否则硬超限封禁默认需在连续两个单源窗口超限且间隔至少 1000 ms；写失败或不可封源均尝试回滚认领，取消或不可封源回退为软丢弃。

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

### Stage 7.3 · 显式源放行与护盾撤销

普通路径在此保存 `RULE_IS_EXPLICIT_SRC_ALLOW(&rule)` 供 Stage 7.5 使用。若源地址超出 `allow_ip` 缓存速率上限且未命中显式源 ALLOW，Stage 7.3 仅撤销其入站护盾有效期（保留出站护盾）。

```text
[Stage 7.3] source ALLOW / revocation
├── explicit_src_allow = RULE_IS_EXPLICIT_SRC_ALLOW(&rule)
└── if (allow_ip_over_rate && !explicit_src_allow) ──► revoke_inbound_allow_shield()
```

## Stage 7.4 · 规则丢弃

[prog.c](../../src/xdp/prog.c) · [stage7.h](../../src/xdp/utils/stage7.h)

规则设置了正值 `block_time` 时会请求封禁源地址：不可封禁源始终跳过写表，受信源则仅在命中的 DROP 规则未显式指定当前地址族源地址时跳过写表，而护盾豁免仅阻止写封禁而不改变丢包。若触发端口扫描判决，会在规则日志与规则计数之前直接返回；其余情况按当前规则表和 `config_idx` 记账。开启日志时，新增或延长封禁立即记录，已有期限足够时保持静默，其余结果按每规则每秒抽样（失败结果单独抽样）。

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

[非 DROP 续行路径] (#ifdef ENABLE_FILTERS)
└── barrier_var(l4_meta) ──► 重新提取端口 / 协议 / handshake_proto / has_l4_ports ──► Stage 7.5
```

## Stage 7.5A · 豁免与限速

[prog.c](../../src/xdp/prog.c) · [stage7.h](../../src/xdp/utils/stage7.h) · [block.h](../../src/xdp/utils/block.h)

命中显式源 ALLOW 时，先尝试退清空连分并在纯 SYN 上淘汰有效旧缓存，随后跳过其余守卫；普通路径则在通过握手限速后才淘汰旧缓存（IPv6 下 `map_syn_rl6` 通过 `ENABLE_IPV6_PREFIX64_TRACKING` 默认按 `/64` 前缀索引）。单源握手速率超过 40 PPS 时尝试触发封禁（若受护盾保护或属于不可封禁源，则退回软限速原因；封禁写入失败仍记硬限速原因），超过 200 PPS 时则忽略双盾并在写表失败时请求撤盾。末尾的待封检查会排空跨协议任一仍有效且已满阈值的异常积分记录，并遵循当初达标时保存的护盾等级。

```text
[Stage 7.5A: check_allow_guards()]
├── if (explicit_src_allow)
│     ├── (#ifdef ENABLE_ABUSE_EMPTY_CONN) abuse_refund_empty(..., 65535)
│     ├── (#if ENABLE_ALLOW_CACHE && ENABLE_TCP_INBOUND_SOCK_CHECK) if (is_pure_syn) ──► retire_syn_allow_cache()
│     └── return XDP_CONTINUE
│
├── check_handshake_rl()
│     └── if (is_pure_syn || is_udp_handshake)
│           ├── syn_pps = syn_ip_rl_check4/6()     （先单源、后全局，避免高频源饿死全局桶）
│           ├── if (syn_pps > 40) ──► 基础 300s 封禁（>200 用 BAN_IGNORE_SHIELD | BAN_REVOKE_ON_FAILURE）
│           │     ├── SHIELDED / NON_BLOCKABLE → XDP_DROP [DROP_TCP_SYN_IP_SOFT / DROP_UDP_QUIC_IP_SOFT]
│           │     └── XDP_DROP [DROP_TCP_SYN_IP_RL / DROP_UDP_QUIC_IP_RL]
│           ├── if (syn_pps > 15 && !has_allow_ip_shield()) ──► XDP_DROP [DROP_TCP_SYN_IP_SOFT / DROP_UDP_QUIC_IP_SOFT]
│           └── if (syn_global_rl_check(now, is_udp_handshake + (iph6 ? 2 : 0)))  /* 每族 1500 SYN / 500 UDP 握手 */
│                 └── XDP_DROP [DROP_TCP_SYN_GLOBAL_RL / DROP_UDP_QUIC_GLOBAL_RL]
│
├── (#if ENABLE_ALLOW_CACHE && ENABLE_TCP_INBOUND_SOCK_CHECK) if (is_pure_syn) ──► retire_syn_allow_cache()
│
└── if (ENABLE_ABUSE_EMPTY_CONN && abuse_pending_ban())   /* 判断总积分已达阈值（含 sock_ops 空连或前次写封禁失败待重试） */
      └── if (abuse_drop(..., weight=0, is_syn=0, shield_mode=2)) /* Mode 2 允许进入排空，内部重试复核原始 flags */ ──► XDP_DROP [DROP_ABUSE_STRIKE / DROP_ABUSE_STRIKE_FAILED]
```

## Stage 7.5B · 入站套接字

[prog.c](../../src/xdp/prog.c) · [stage7.h](../../src/xdp/utils/stage7.h) · [inbound.h](../../src/xdp/utils/inbound.h)

此处仅当报文命中 `ESTABLISHED` TCP socket 且为不带 SYN/RST/FIN 的 ACK 时，才保持 `NORMAL` 模式提前返回；`LISTEN` 端口上的纯 SYN 归为 `LISTEN_SYN`，不带 FIN/SYN/RST 的 ACK 在 IPv4（IHL=5）或 IPv6 下可校验 SYN Cookie，其余无 SYN/RST 的 `LISTEN` 端口 ACK（含可消耗孤儿预算但不能校验 Cookie 的 FIN+ACK）则与无 socket 的同类包共用全局孤儿预算（同一窗口允许第 100 包通过、第 101 包超限）。无 socket 的纯 SYN 仍可按关闭端口放行，且端口扫描计数在此包含临时端口上的纯 SYN；半连接计分则要求规则缓存时长为正、未超缓存限速且 `sock_ops` 退分已激活。其余已匹配的非 `LISTEN` 状态均以 `PASS_ONLY` 继续向下执行。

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

## Stage 7.6 · 缓存、日志与放行

[prog.c](../../src/xdp/prog.c) · [inbound.h](../../src/xdp/utils/inbound.h)

写入缓存前若检测到策略代次已变更，仅跳过写缓存而不影响放行；TCP 缓存会绑定入站授权、UDP 缓存会绑定源 `udp_id`，两者写入前均会复查封禁表并先准备授权或 UDP ID，即便最终写元组失败（先前准备的状态可能保留）也不会改变放行判决。显式源 ALLOW 跳过 socket 检查并保持 `NORMAL` 模式，孤儿 ACK 与关闭端口出口位于规则计数之前；TCP 成功写入缓存时放行日志免抽样，且只有缓存插入真正成功，ALLOW 日志才会报告非零缓存时长。

```text
[Stage 7.6]
├── if (rule.matched)
│     ├── (#ifdef ENABLE_ALLOW_CACHE)
│     │     ├── will_cache = (allow_time>0 && has_l4_ports && !handshake_proto && !allow_over_rate && NORMAL)
│     │     └── if (will_cache && generation == policy_generation())
│     │           └── allow_cache_insert4/6() ──► insert_cached_tuple()
│     └── (#ifdef ENABLE_FILTER_LOGGING) if (rule.log>0 && guard_mode∈{NORMAL, PASS_ONLY} && ((cached && TCP) || sample_allow_log()))
│           └── barrier_var(l4_meta) ──► 解包 src_port/dst_port/protocol
│                 ──► log_filter_msg(..., RULE_SNAPSHOT | RULE_ALLOW, cached ? allow_time : 0)
├── if (guard_mode == ALLOW_GUARD_ORPHAN_ACK)  ──► XDP_PASS [PASS_TCP_ORPHAN_ACK]
├── if (guard_mode == ALLOW_GUARD_NO_LISTENER) ──► XDP_PASS [PASS_CLOSED_PORT]
├── if (rule.matched) ──► count_filter_stat(..., 1) ──► XDP_PASS [ALLOW_FILTER]
└── default ──► XDP_PASS [PASS_DEFAULT_TCP / PASS_DEFAULT_UDP / PASS_DEFAULT_ICMP]
```

## 自动封禁慢路径 · `block_src{4,6}_with_log`

[block.h](../../src/xdp/utils/block.h)

下列自动封禁入口（`junk_block_src`、`udp_junk_block_src`、`scan_drop`、`abuse_ban4/6`、SYN/QUIC/WG/ICMP 限速及未连接 UDP Tier 2）均汇总到 `block_src4_with_log()` / `block_src6_with_log()`。不可封禁源段与显式受信源前缀（`map_trusted_ip` / `map_trusted_ip6`）在护盾检查和写封禁表之前即返回 `BLOCK_NON_BLOCKABLE`，因此 Stage 5/6 仍会丢弃违规单包，但不会自动封禁受信管理源。IPv6 保护条件检查首字节是否为 `0x00` 或 `>= 0xfc`。开启 `ENABLE_NDP_FILTER` 时还检查已配置的本机 IPv6 地址。动态 DROP 规则另走独立的封禁路径。十处入口守卫的返回值与调用方行为见[调用链说明](hotspot_callchains.md#全局-bpf-子程序的十处空指针守卫)。

```text
[自动封禁慢路径] block_src4_with_log() / block_src6_with_log()
├── (v6 全局 BPF ABI) if (!src_ip6 || !dst_ip6) ──► return BLOCK_FAILED
├── if (is_non_blockable_src4/6(src)) ──► return BLOCK_NON_BLOCKABLE
├── #ifdef ENABLE_FILTERS
│     if (is_trusted_src4(saddr) / is_trusted_src6_inline(src_ip6)) ──► return BLOCK_NON_BLOCKABLE
├── if (is_peer_ban_shielded(src, now, flags)) ──► return BLOCK_SHIELDED  （BAN_IGNORE_INBOUND 尊重出站护盾）
├── #ifdef ENABLE_ABUSE_STRIKES
│     (next_level, block_sec) = ban_escalate_compute(map_abuse{,6}, src, now, block_sec)
├── expire = now + block_sec * NANO_TO_SEC
├── result = ban_source4/6(src, expire, flags, now) ──► install_auto_block()
└── if (result == BLOCK_APPLIED)
      ├── (#ifdef ENABLE_ABUSE_STRIKES) ban_escalate_commit(map_abuse{,6}, src, expire, next_level)
      └── (#if ENABLE_FILTERS && ENABLE_FILTER_LOGGING) emit_auto_ban_log(..., block_sec)  （记录实际阶梯时长）
```

`BLOCK_ALREADY_APPLIED`、`BLOCK_FAILED` 与 `BLOCK_CANCELLED` 均不推进阶梯；Stage 7 显式 DROP 规则走独立的 `handle_filter_drop()` 路径写封禁，不参与阶梯递增。

### 自动封禁写表核心 · `install_auto_block`

`block_src{4,6}_with_log()` 与 Stage 7.4 `handle_filter_drop()` 均汇聚于此，作为 `map_block` / `map_block6` 唯一的自动写入入口，并通过非 LRU 的 `map_ban_guard{,6}` 串行化并发写入。自动写入只会延长已有期限（绝不缩短，也不会覆盖永久封禁 `0`）。

```text
[自动封禁写表] install_auto_block(map, guards, key, until, flags, now)
└── for attempt in 0..BAN_GUARD_RETRIES-1:
      ├── bpf_map_update_elem(guards, key, BAN_GUARD_XDP, BPF_NOEXIST)
      ├── if (取得守卫锁)
      │     ├── (#ifdef ENABLE_UDP_UNCONN_CONFIRM) if (flags & BAN_CHECK_UDP_CLAIM)
      │     │     └── 认领令牌失配或已被淘汰 ──► 释放守卫 ──► record_ban_result(BLOCK_CANCELLED)
      │     ├── 查询 map_block{,6} 已有截止时间
      │     ├── if (entry exists && (existing == 0 || existing >= until)) ──► release guard ──► return BLOCK_ALREADY_APPLIED
      │     ├── err = bpf_map_update_elem(map, key, &until, BPF_ANY)
      │     ├── if (!err || (flags & BAN_REVOKE_ON_FAILURE)) ──► revoke_banned_peer() (删 map_allow_ip{,6}，清零 udp_id)
      │     └── 释放守卫 ──► return record_ban_result(err ? BLOCK_FAILED : BLOCK_APPLIED, err)
      ├── if (err != -EEXIST) ──► return record_ban_result(BLOCK_FAILED, err)
      ├── holder = bpf_map_lookup_elem(guards, key)
      ├── if (holder == BAN_GUARD_MANUAL || holder == BAN_GUARD_GC) ──► break
      └── if (holder == BAN_GUARD_XDP && 已发布期限覆盖 until) ──► return BLOCK_ALREADY_APPLIED
└── break or retries exhausted ──► return record_ban_result(BLOCK_FAILED, -EBUSY)
```

### 异常积分与升级漏斗 · `abuse_drop`

横跨 Stage 5（畸形 SYN / SYN+Data）、Stage 6（非法 QUIC / WG）与 Stage 7.5（统一排空所有总积分已达阈值的待封来源——无论由 `sock_ops` 空连触发还是其他路径写封禁失败后留存待重试——以及孤儿 TCP、监听 SYN）的 6 处调用点均汇聚于 `abuse_drop()`，且 `map_abuse6` 与 `map_port_scan6` 默认按 `/64` 前缀索引（`ENABLE_IPV6_PREFIX64_TRACKING`）。`abuse_strike_update()` 内部按固定顺序区分首次计分与已达标重试：入口护盾等级检查 → 查异常积分表 → 已达标时复核历史达标护盾等级 → 判断退避 → 经 `abuse_ban_packet()` 恢复原始标志并还原低 16 位真实积分 → 在 `block_src4/6_with_log()` 写表前再次复核护盾。返回 0 时调用方保留原有判决；返回非零时由本路径接管丢弃原因（`DROP_ABUSE_STRIKE` 或 `DROP_ABUSE_STRIKE_FAILED`）。

```text
[异常积分漏斗] abuse_drop(stats, ..., weight, is_syn, shield_mode)
├── rc = abuse_score4/6(src, packed_weight_flags, now)
│     ├── (v6 全局 BPF ABI) if (!src_ip6) ──► return 0
│     ├── if (is_non_blockable_src4/6(src)) ──► return 0
│     ├── (#ifdef ENABLE_FILTERS) if (is_trusted_src4/6(src)) ──► return 0
│     └── abuse_strike_update()
│           ├── overrides = abuse_shield_overrides(map, key, now)  （入口与重试共用一次护盾查询）
│           ├── if (overrides && !(flags & overrides)) ──► return 0
│           ├── 查询 map_abuse{,6}
│           ├── 已达标重试：if (overrides && !(saved_flags & overrides)) ──► return 0（不推进退避）
│           │     └── 退避期内 ──► return -1；否则 return ABUSE_RETRY | (saved_flags << 16) | score
│           └── 未达阈值：有效窗口内以最多两次 CAS 同步更新积分与标志（仅本次计分后仍未达阈值且剩余不足半窗时延长 expire）；新建或过期窗口通过 Map 更新初始化
│                 └── 0（未达阈值）/ -1（并发达阈值）/ score（首次达阈值）
├── if (rc > 0) ──► rc = abuse_ban4/6(addrs, now, ports_proto_len, rc)
│     ├── (v6 全局 BPF ABI) if (!src_ip6 || !dst_ip6) ──► return -1
│     ├── ports_proto_len = abuse_ban_packet(ports_proto_len, rc); score = (u16)rc（恢复原始 flags 与真实积分）
│     ├── result = block_src4/6_with_log(..., XDP_REASON_DROP_ABUSE_STRIKE, get_abuse_cfg().block_time)
│     └── abuse_ban_finish(map_abuse{,6}, src, result)
│           ├── BLOCK_SHIELDED ──► return 0
│           ├── BLOCK_NON_BLOCKABLE ──► 删除 map_abuse{,6} 条目 ──► return 0
│           ├── BLOCK_RESULT_IS_APPLIED
│           │     ├── st && st->ban_hist ──► st->expire = 0; 原子清零 st->tally
│           │     ├── else if (st) ──► 删除 map_abuse{,6} 条目
│           │     └── return 1
│           └── else ──► return -1
├── if (!rc) ──► return 0（调用方保留原丢弃/放行原因）
└── if (stats) stats->cnt[rc > 0 ? DROP_ABUSE_STRIKE : DROP_ABUSE_STRIKE_FAILED]++ ; return 1
```

## sock_ops · 异步回调

[prog.c](../../src/xdp/prog.c) · [block.h](../../src/xdp/utils/block.h)

启用并挂载 `ENABLE_SOCKOPS` 后，被动建连会按开关订阅关闭事件并退还最多 2 分半连接分（半连接与空连退分均保留 `tally` 高位标志元数据），主动建连则顺手预热出站护盾。连接关闭计分忽略入站/出站两类护盾，达到阈值时立即撤销入站授权但保留出站有效期，随后由后续到达 Stage 7.5A 且积分仍达标的报文真正写入封禁（期间可能因退分、窗口过期或更早判决而中止）。实现上，`remote_ip4` 与 `remote_ip6[3]` 通过固定偏移的 `volatile` 读取以避免编译器合并上下文字段访问；即使关闭 `ENABLE_IPV6`，`::ffff:a.b.c.d` 到 IPv4 的归一化路径仍保持启用（原生 IPv6 仍受 `ENABLE_IPV6` 控制）。

```text
[sock_ops] xdpfw_sockops(skops)
├── 仅接收 PASSIVE_ESTABLISHED_CB（HALF_SYN || EMPTY_CONN）、ACTIVE_ESTABLISHED_CB（OUTBOUND_SHIELD）
│   或 STATE_CB(CLOSE, EMPTY_CONN)；其余 return 1
├── AF_INET / ::ffff:a.b.c.d → 合并 IPv4 路径，原生 AF_INET6 (#ifdef ENABLE_IPV6) → IPv6 路径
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
                  ├── (#ifdef ENABLE_FILTERS) if (is_trusted_src4/6(key)) ──► return（不计分不撤盾）
                  └── else ──► abuse_strike_update(..., kind=2, +2, 2s cooldown)
                        └── score >= threshold ──► clear inbound.expires（+ revoke_udp_admission()）
```

## 用户态 GC · 单 IP 与 `/24` / `/64` 封禁生命周期

[block.h](../../src/xdp/utils/block.h) · [prog.c](../../src/loader/prog.c) · [xdp.c](../../src/loader/utils/xdp.c)

单 IP 阶梯（`map_abuse*.ban_hist`，XDP 数据面）与双栈 IPv4 `/24` / IPv6 `/64` 网段升级（`map_range_drop*`，用户态 GC）为两条解耦的执行流，网段聚合不引入任何 BPF 数据面开销。XDP 侧将 `(next_level, end_tick)` 以 10 分钟刻度打包在 `ban_hist` 中，不在后台定时递减，而是在下次违规时按上次封禁到期后的静默时长惰性结算衰减：

```text
[XDP：单 IP 阶梯升级与静默衰减] ban_escalate_compute() / ban_escalate_commit()
├── 查 map_abuse{,6}[ip].ban_hist ──► (next_level: 0..4, end_tick: 上次封禁到期时刻，10 分钟一格)
├── if (无历史记录) ──► level = 0
├── else
│     ├── quiet = max(now_tick - end_tick, 0)                  (上次封禁到期后的静默时长)
│     ├── decay = quiet / (decay_hours * 6)                    (relaxed 每 12h 降 1 级；balanced/strict 每 24h 降 1 级)
│     └── level = max(next_level - decay, 0)                   (下次违规时惰性结算；降到 0 即回到基础时长)
├── duration = min(base << (level * shift), max_hours)         (relaxed ×2 ≤ 6h；balanced ×4 ≤ 72h；strict ×4 ≤ 168h)
└── BLOCK_APPLIED 成功时 ──► ban_hist = (min(level + 1, max_level), floor((now + duration) / 10m))
```

用户态侧在每轮完整 IPv4/IPv6 GC 中先采样活跃单 IP 键、再清理过期临时 CIDR，随后按 `/24` 或 `/64` 分组并通过四重安全护栏与写入前逐项精确复核，确认达标后暂存待写前缀：

```text
[用户态 GC · 阶段 1：采样、过期清理与候选把关] prog.c GC 循环（空闲约每 60s，双栈分别执行）
├── 单 IP GC 轮次（collect_block_batch_sample()）──► 采样 map_block{,6} 完整活跃 IP 键
├── recover_ranges() ──► sweep_range_drops() ──► 批量删除过期临时 CIDR（含手动 -m 1 -e）
└── if (ENABLE_IP_RANGE_DROP && threshold > 0) ──► apply_auto_subnet_bans(v6, ...)
      ├── 原地排序采样 IP 并按 /24 或 /64 分组（v4 阈值：24/16/10；v6：8/4/3）
      └── 逐个处理候选 /24 或 /64：
            ├── 护栏 1–3：不可封禁源、本机前缀（my_ips*）或受信表重叠/遍历不完整 ──► 否决
            ├── 护栏 4（map_allow_ip*）：出站护盾 ──► 否决；遍历/代次读取失败 ──► 保守否决其余候选
            │     └── 有效 IPv4 入站护盾（匹配当前代次且 admission_id!=0）──► 阈值翻倍至 2×（v6 忽略）
            ├── 永久父前缀（val == 0）或精确 /24 / /64 剩余 >= 50% TTL            ──► 跳过
            ├── confirm_subnet(map_block*)：逐候选重新取时复查去重活跃 IP（提前结束）──► 不足/异常则否决
            └── stage_range(/24 或 /64, now + block_time)     （默认 2×max_hours；表满/出错停止后续候选）
```

暂存的前缀按每族每轮经稀疏 LPM 投影统一提交一次，随后在 `map_ban_guard*` 保护下释放被覆盖的冗余临时单 IP（保留 `ban_hist` 随时间自然衰减，使停扫或转手的网段在到期后自动无感自愈）：

```text
[用户态 GC · 阶段 2：批量提交、单 IP 释放与上报]
├── 若 installed > 0 ──► 每族每轮调用一次 commit_ranges()
│     ├── 稀疏投影隐藏子网并同步 LPM（模式 2 持久化 ranges；模式 0/1 仅存在隐藏记录时写 sidecar）
│     └── 提交失败则中止下方单 IP 释放
├── 在 map_ban_guard{,6} 保护下扫 map_block{,6}（即使后续候选满表，已提交前缀仍执行释放）：
│     ├── 0 < until <= subnet_deadline              ──► 删除被覆盖的冗余临时单 IP 封禁
│     └── 永久（0）或 until > subnet_deadline       ──► 保留；map_abuse{,6}.ban_hist ──► 保留
└── 更新活跃计数 ──► 若 released > 0 && preserve_blocks == 2：持锁 save_blocks()
      └── 释放策略锁 ──► 累计 rollup、输出异常告警与 [SUBNET_BAN] 明细（每族每轮 ≤16 条）
```
