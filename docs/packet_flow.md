> [English](https://www.google.com/search?q=..%2Fpacket-flow.md) | **简体中文**

# 数据包全生命周期与分支决策流转图

本文档基于最新提交后的 `src/xdp/` 与 `src/common/` 全部数据面代码，还原一个以太网帧从进入 `SEC("xdp_prog") xdp_prog_main` 到最终返回 `XDP_DROP` / `XDP_PASS`（含 `SEC("sockops") xdpfw_sockops` 异步闭环）的全量 `if / else` 判定明细。

为了方便阅读与排查跨阶段调用一致性，文档拆分为两篇配套维护：
* **本文档（`packet-flow.md`）**：按报文流转顺序（Stage 0 → 7 + `sock_ops`）展开每一步 `if / else` 分支、代码入口与引用模块。
* **配套文档（`hotspot-callchains.md`）**：反过来按**高频热点函数（调用 > 2 次）**梳理反向调用链、不同调用方的入参差异矩阵以及内部兼容逻辑。

> 图例：`├──` / `└──` 表示条件分支或顺序步骤，`──►` 表示判决跳转或状态流向，`[REASON]` 对应 `src/common/reasons.h` 中的 `XDP_REASON_*` 统计枚举，`#ifdef` 标注编译期门控开关。

## 1. 宏观全生命周期主干流转图

```text
[网卡入站帧 ctx]
  │
  ▼
xdp_prog_main()  (src/xdp/prog.c:650)
  ├── 读取 Per-CPU map_stats[0]、预取 eth->h_proto、bpf_xdp_get_buff_len(ctx) 获取真实帧长(含 xdp_frags)
  ├── 调用 action = xdp_prog_eval(ctx, stats, buff_len)
  │     │
  │     ├── [Stage 0] L2 以太网头与 ARP 过滤 (prog.c + prefilter.h)
  │     │     ├── ARP ──► prefilter_arp() ──► XDP_DROP [ARP_INVALID / ARP_FILTER] 或 XDP_PASS [ALLOW_ARP]
  │     │     └── 非 IPv4/IPv6 ──► XDP_DROP [L2_PROTO]
  │     │
  │     ├── [Stage 1] L3 IPv4/IPv6 合法性、Bogon、分片与本机目的 IP 校验 (prog.c)
  │     │     └── 畸形/Bogon/LAND/分片/非本机 IP(is_bcast_dhcp_reply 除外) ──► XDP_DROP [L3_*]
  │     │
  │     ├── [Stage 2] 活跃封禁表 & 静态 IPv4 CIDR 拦截树 (prefilter.h)
  │     │     └── 命中 map_block/map_block6 或 map_range_drop ──► XDP_DROP [BLOCK_MAP / IP_RANGE]（纯只读热路径）
  │     │
  │     ├── [Stage 3] L4 协议白名单 (prog.c)
  │     │     └── 非 TCP / UDP / ICMP / ICMPv6 ──► XDP_DROP [L3_PROTO]
  │     │
  │     ├── [Stage 4] ICMPv4 / ICMPv6 / NDP 校验与全局双桶限速 (prog.c + prefilter.h)
  │     │     ├── 合法 NDP (134/135/136) ──► XDP_PASS [ALLOW_NDP]
  │     │     └── 畸形/非本机 NS/伪造内嵌错误包/全局超限 ──► XDP_DROP [ICMP*_INVALID / NDP_* / ICMP_*_RL]
  │     │
  │     ├── [Stage 5] TCP 报头与前置策略过滤 (prog.c + prefilter.h)
  │     │     └── 畸形/组播/0端口/垃圾端口/非法Flags/SYN+ACK反射/异常SYN ──► XDP_DROP（部分直封或 +3 异常分）
  │     │
  │     ├── [Stage 6] UDP 报头、反射端口、垃圾端口与 QUIC/WireGuard 粗筛 (prog.c + prefilter.h)
  │     │     └── 畸形/IPv6零校验和/放大源端口/垃圾端口/非法QUIC或WG ──► XDP_DROP（非法QUIC/WG记 +3 异常分）
  │     │
  │     ├── [Fast Path] 出站旁路 + 未连接 UDP 限速 + 入站速率统计 + 五元组缓存
  │     │     ├── 已连接出站 TCP/UDP ──► 刷新 300s outbound 护盾 ──► XDP_PASS [ALLOW_OUTBOUND]
  │     │     ├── 未连接出站 UDP ([unconn]) ──► Tier 1/2 限速
  │     │     │     ├── 端口桶饱和 ──► XDP_DROP [UDP_UNCONN_PORT]
  │     │     │     ├── 未超限 ──► XDP_PASS [ALLOW_OUTBOUND_UNCONN]
  │     │     │     └── 单 IP/单流超限 ──► 置 unconn_rl_defer ──► 跳过入站统计与缓存，直入 Stage 7 规则扫描
  │     │     └── 普通入站流量 ──► 更新 IP/Flow 速率 ──► 低于软阈值查 map_allow
  │     │           └── 缓存命中 ──► XDP_PASS [ALLOW_CACHE]
  │     │
  │     └── [Stage 7] 动态规则扫描、翻代校验、后置守卫、缓存签发与最终放行
  │           ├── 扫描活跃 Bank (map_filters) ──► 若中途翻代 ──► XDP_DROP [POLICY_SWITCH]
  │           ├── 若 unconn_rl_defer ──► finish_outbound_udp_unconn_defer() ──► 白名单放行 或 软丢/双窗口硬封
  │           ├── 若单 IP 超缓存软限且非显式源白名单 ──► 撤销 inbound 护盾
  │           ├── 若命中 DROP 规则 ──► handle_filter_drop() ──► 封禁 / 喂 PORT_SCAN / 抽样日志 ──► XDP_DROP
  │           ├── 命中 ALLOW 或默认放行 ──► check_allow_guards()（白名单快返 / 握手与ICMP限速 / 排空封禁 / socket守卫）
  │           └── 通过全部守卫 ──► 按条件签发 map_allow + inbound 护盾 / 日志 ──► XDP_PASS [ALLOW_FILTER / PASS_*]
  │
  └── 统一收尾统计：按 action 累加 drop_bytes/v4_drop/v6_drop 或 pass_bytes/v4_pass/v6_pass ──► 返回 action

[异步旁路闭环] SEC("sockops") xdpfw_sockops()  (src/xdp/prog.c:733)
  ├── PASSIVE_ESTABLISHED_CB ──► 开启 STATE_CB 监听 + abuse_refund_syn_impl()（退最多 2 分半连接分）
  ├── ACTIVE_ESTABLISHED_CB  ──► touch_outbound_shield()（预热对端 300s outbound 护盾）
  └── STATE_CB (BPF_TCP_CLOSE) ──► abuse_empty_conn_impl()（空连/<=16B 记 +2 分，达阈值撤 inbound 盾与 udp_id）
```

## 2. 逐阶段 `if / else` 完整分支明细

每个小节统一标明 **入口**（主干控制流位置）与 **引用**（本节实际调用的子函数与策略宏所在文件及行号）。长阶段（Stage 1、4、5、6、Fast Path、Stage 7）已按职责拆为独立子模块。

### Stage 0：以太网头与 ARP 前置过滤

* **入口**：`src/xdp/prog.c:35-54`、`src/xdp/utils/prefilter.h:33-80`
* **引用**：
  * `drop_with_reason()` / `pass_with_reason()` — `src/xdp/utils/stats.h:13-29`
  * `is_arp_filter_enabled()` / `is_my_ip4()` — `src/xdp/utils/helpers.h:36-70`（`.rodata.cfg` 折叠 + `map_my_ip` 溢出回落）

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
│           │           ├── if (!is_my_ip4(ar_tip)) ──► XDP_DROP [DROP_ARP_FILTER]（非本机目标）
│           │           └── if (is_my_ip4(ar_sip))  ──► XDP_DROP [DROP_ARP_FILTER]（反 ARP 欺骗）
│           └── XDP_PASS [ALLOW_ARP]
│
└── if (eth->h_proto != ETH_P_IP && (ENABLE_IPV6 ? eth->h_proto != ETH_P_IPV6 : 1))
      └── XDP_DROP [DROP_L2_PROTO]（丢弃 VLAN/STP/LLDP/CDP 等非 IP 帧）
```

### Stage 1A：L3 IPv4 校验、分片拦截与本机地址检查

* **入口**：`src/xdp/prog.c:74-137`
* **引用**：
  * `IPV4_STAGE1_BOGON()` — `src/common/ip_policy.h:7-10`（拦截 `0/8`、`127/8` 及源 `>=224/3`）
  * `is_arp_filter_enabled()` / `is_my_ip4()` — `src/xdp/utils/helpers.h:36-70`
  * `is_bcast_dhcp_reply()` — `src/common/port_policy.h:18-21`（共享谓词：判断 `255.255.255.255` 且 UDP `67→68`）
  * `drop_with_reason()` — `src/xdp/utils/stats.h:21-29`

```text
[Stage 1A: IPv4] if (eth->h_proto == htons(ETH_P_IP))
├── if (iph + 1 > data_end) ──► XDP_DROP [DROP_L3_MALFORMED]
├── if (version!=4 || ihl<5 || ttl==0 || tot_len<ihl_len || 14+tot_len>buff_len ||
│       iph+ihl_len>data_end || IPV4_STAGE1_BOGON(s_msb,32,d_msb,32) ||
│       saddr==daddr || protocol==IPPROTO_ICMPV6 || (frag_off & 0x8000))
│     └── XDP_DROP [DROP_L3_MALFORMED]
├── if (frag_off & 0x3FFF)  （MF=1 或分片偏移非零；仅 DF=1 合法）
│     └── XDP_DROP [DROP_L3_FRAG]
└── #ifdef ENABLE_ARP_FILTER
      if (is_arp_filter_enabled() && !is_my_ip4(iph->daddr))
        ├── if (protocol==IPPROTO_UDP && iph->ihl==5 && l4_len>=8 && (dh+1)<=data_end &&
        │       is_bcast_dhcp_reply(iph->daddr, ntohs(dh->source), ntohs(dh->dest)))
        │     └── 置 is_bcast_dhcp = 1（放行 DHCPv4 广播续租回包）
        └── if (!is_bcast_dhcp) ──► XDP_DROP [DROP_L3_NOT_MY_IP]
```

### Stage 1B：L3 IPv6 校验与双栈汇合

* **入口**：`src/xdp/prog.c:139-215`
* **引用**：
  * `is_ndp_filter_enabled()` / `is_my_ip6()` — `src/xdp/utils/helpers.h:73-110`
  * `bpf_ktime_get_coarse_ns()` — BPF 内核 helper（全流程唯一粗粒度单调时钟采样点）
  * `drop_with_reason()` — `src/xdp/utils/stats.h:21-29`

```text
[Stage 1B: IPv6 与汇合] else (#ifdef ENABLE_IPV6)
├── if (iph6 + 1 > data_end) ──► XDP_DROP [DROP_L3_MALFORMED]
├── if (version!=6 || hop_limit==0 || 54+plen>buff_len || s6_msb==0xff || dst_ip6==0 ||
│       is_loopback_v6 || is_v4mapped_v6 || src_ip6==dst_ip6)
│     └── XDP_DROP [DROP_L3_MALFORMED]
├── if (protocol == IPPROTO_FRAGMENT /*44*/) ──► XDP_DROP [DROP_L3_FRAG]
├── if ((src_ip6==0 && protocol!=IPPROTO_ICMPV6) || protocol==IPPROTO_ICMP || protocol==59)
│     └── XDP_DROP [DROP_L3_MALFORMED]
├── #ifdef ENABLE_NDP_FILTER
│     if (protocol != IPPROTO_ICMPV6 && is_ndp_filter_enabled() && !is_my_ip6(&dst_ip6))
│       └── XDP_DROP [DROP_L3_NOT_MY_IP]（ICMPv6 推迟到 Stage 4B 校验，因 NDP 目的为组播）
├── [双栈汇合] if (l4_offset > sizeof(ethhdr) + 60) ──► XDP_DROP [DROP_L3_MALFORMED]
└── l4_hdr = data + l4_offset；now = bpf_ktime_get_coarse_ns()
```

### Stage 2 & Stage 3：活跃封禁表、静态 CIDR 拦截树与 L4 协议白名单

* **入口**：`src/xdp/prog.c:217-233`、`src/xdp/utils/prefilter.h:85-126`
* **引用**：
  * `block_active()` — `src/xdp/utils/block.h:7-11`（调用 `ban_in_force()` — `src/common/types.h:7`）
  * `check_ip_range_drop()` — `src/xdp/utils/helpers.c:11-32`（查询 `map_range_drop` LPM Trie）
  * `inc_pkt_stats()` / `drop_with_reason()` — `src/xdp/utils/stats.c:3-13`、`src/xdp/utils/stats.h:21-29`

```text
[Stage 2] prefilter_block_map(stats, iph, &src_ip6, now)
├── 查 map_block (IPv4) 或 map_block6 (IPv6)
│     └── if (block_active(blocked, now))  （0=永久封禁，否则 now < *blocked）
│           └── 记 DROP_BLOCK_MAP（#ifdef DO_STATS_ON_BLOCK_MAP）──► XDP_DROP
├── #ifdef ENABLE_IP_RANGE_DROP
│     └── if (iph && check_ip_range_drop(iph->saddr))
│           └── 记 DROP_IP_RANGE（#ifdef DO_STATS_ON_IP_RANGE_DROP_MAP）──► XDP_DROP
└── XDP_CONTINUE

[Stage 3] L4 协议白名单
└── if (protocol != TCP && protocol != UDP && protocol != ICMP && protocol != ICMPV6)
      └── XDP_DROP [DROP_L3_PROTO]（拦截 GRE/ESP/SCTP 及所有 IPv6 扩展头链）
```

### Stage 4A：ICMPv4 校验与全局双桶限速

* **入口**：`src/xdp/prog.c:239-253`、`src/xdp/utils/prefilter.h:154-237`
* **引用**：
  * `is_mcast_or_bcast_dst()` — `src/xdp/utils/prefilter.h:129-147`
  * `icmp_global_rl_check()` — `src/xdp/utils/pps_rl.h:206-215`（调用 `pps_rl_global_check()`）
  * `drop_with_reason()` — `src/xdp/utils/stats.h:21-29`

```text
[Stage 4A: ICMPv4] if (iph && protocol == IPPROTO_ICMP)
├── if (l4_len < 8 || icmp + 1 > data_end) ──► XDP_DROP [DROP_ICMP4_INVALID]
└── #ifdef ENABLE_ARP_FILTER ──► prefilter_icmp4()
      ├── if (iph->ihl != 5 || is_mcast_or_bcast_dst(iph, NULL)) ──► XDP_DROP [DROP_ICMP4_INVALID]
      ├── if (!valid_icmp4)  （仅放 0/8(code 0)、3(0..15)、11(0..1)、12(0..2)）
      │     └── XDP_DROP [DROP_ICMP4_INVALID]
      ├── if (type ∈ {3, 11, 12})  ──► 内嵌原包防伪校验
      │     ├── if (l4_len<36 || 越界 || inner.v!=4 || inner.ihl<5 || l4_len<8+inner_ihl*4+8 ||
      │     │       inner.saddr!=iph->daddr || inner.proto∉{TCP,UDP,ICMP})
      │     │     └── XDP_DROP [DROP_ICMP4_INVALID]
      │     └── if (inner.ihl==5 && inner.proto∈{TCP,UDP} && (!inner_ports[0] || !inner_ports[1]))
      │           └── XDP_DROP [DROP_ICMP4_INVALID]
      ├── #ifdef ENABLE_ICMP_GLOBAL_RL
      │     if (icmp_global_rl_check(now, is_err) > ICMP_GLOBAL_MAX_PPS /*200*/)
      │       └── XDP_DROP [DROP_ICMP_ERR_RL 或 DROP_ICMP_ECHO_RL]
      └── #ifdef ENABLE_ICMP_IP_RL ──► *is_non_ndp_icmp = 1 ──► XDP_CONTINUE
```

### Stage 4B：ICMPv6 / NDP 校验与全局双桶限速

* **入口**：`src/xdp/prog.c:255-269`、`src/xdp/utils/prefilter.h:241-370`
* **引用**：
  * `is_ndp_filter_enabled()` / `is_my_ip6()` — `src/xdp/utils/helpers.h:73-110`
  * `icmp_global_rl_check()` — `src/xdp/utils/pps_rl.h:206-215`
  * `drop_with_reason()` / `pass_with_reason()` — `src/xdp/utils/stats.h:13-29`

```text
[Stage 4B: ICMPv6 / NDP] if (iph6 && protocol == IPPROTO_ICMPV6)
├── if (l4_len < 8 || icmp6 + 1 > data_end) ──► XDP_DROP [DROP_ICMP6_INVALID]
└── #ifdef ENABLE_NDP_FILTER ──► prefilter_icmp6()
      ├── [Case A] if (type ∈ {134, 135, 136})  ──► 链路本地 NDP
      │     ├── if (hop_limit != 255 || code != 0) ──► XDP_DROP [DROP_NDP_INVALID]
      │     ├── if (type == 134 /*RA*/)
      │     │     └── if (l4_len<16 || 越界 || src∉fe80::/10) ──► XDP_DROP [DROP_NDP_INVALID]
      │     ├── else  （135 NS / 136 NA）
      │     │     ├── if (l4_len<24 || 越界 || (type==136 && src==::)) ──► XDP_DROP [DROP_NDP_INVALID]
      │     │     └── if (type==135 && is_ndp_filter_enabled() && !is_my_ip6(&target))
      │     │           └── XDP_DROP [DROP_NDP_FILTER]
      │     └── XDP_PASS [ALLOW_NDP]（合法 NDP 直接放行，不入 Stage 7）
      │
      └── [Case B] else  ──► 非 NDP ICMPv6（128/129/2 code 0；1(0..6)；3(0..1)；4(0..2)）
            ├── if (!valid_icmp6 || src==:: || dst∈ff00::/8) ──► XDP_DROP [DROP_ICMP6_INVALID]
            ├── if (is_ndp_filter_enabled() && !is_my_ip6(dst_ip6)) ──► XDP_DROP [DROP_L3_NOT_MY_IP]
            ├── if (type <= 4)  ──► 内嵌原包防伪校验
            │     ├── if (l4_len<48 || 越界 || inner.v!=6 || inner.saddr!=dst_ip6 ||
            │     │       inner.nexthdr∉{TCP,UDP,ICMPV6,44})
            │     │     └── XDP_DROP [DROP_ICMP6_INVALID]
            │     └── if (inner.nexthdr∈{TCP,UDP} && (l4_len<52 || 越界 || !ports[0] || !ports[1]))
            │           └── XDP_DROP [DROP_ICMP6_INVALID]
            ├── #ifdef ENABLE_ICMP_GLOBAL_RL
            │     if (icmp_global_rl_check(now, type<=4) > ICMP_GLOBAL_MAX_PPS /*200*/)
            │       └── XDP_DROP [DROP_ICMP_ERR_RL 或 DROP_ICMP_ECHO_RL]
            └── #ifdef ENABLE_ICMP_IP_RL ──► *is_non_ndp_icmp = 1 ──► XDP_CONTINUE
```

### Stage 5A：TCP 报头边界、垃圾端口与 SYN 冲突/反射（Step 0–1）

* **入口**：`src/xdp/prog.c:280-297`、`src/xdp/utils/prefilter.h:566-652`
* **引用**：
  * `transport_drop_reason()` — `src/xdp/utils/prefilter.h:376-384`（调用 `is_mcast_or_bcast_dst()`）
  * `TCP_JUNK_DST()` / `is_tcp_junk_port()` / `TCP_SYNACK_REFLECTION()` — `src/common/port_policy.h:23-45`
  * `TCP_SYN_CONFLICT()` / `tcp_ae()` / `TCP_SYNACK_NEEDS_SOCKET()` / `TCP_BAD_SYN_CWR()` — `src/common/tcp_policy.h:14-27`
  * `junk_block_src()` — `src/xdp/utils/block.h:416-421`（仅豁免 `outbound` 护盾，受 `JUNK_FILTER_BLOCK_TIME > 0` 门控）
  * `drop_with_reason()` — `src/xdp/utils/stats.h:21-29`

```text
[Stage 5A: TCP Step 0–1] if (protocol == IPPROTO_TCP)
├── if (l4_len<20 || tcph+1>data_end || doff<5 || doff*4>l4_len || tcph+doff*4>data_end)
│     └── XDP_DROP [DROP_TCP_MALFORMED]
└── #ifdef ENABLE_TCP_JUNK_FILTER ──► prefilter_tcp_junk()
      ├── if (iph && iph->ihl != 5) ──► XDP_DROP [DROP_TCP_MALFORMED]（拒 IPv4 选项，不封禁）
      ├── reason = transport_drop_reason(iph, iph6, sport, dport, IPPROTO_TCP)
      │     └── if (reason != NONE) ──► junk_block_src() ──► XDP_DROP [TCP_MCAST_DST / TCP_PORT0]
      ├── if (TCP_JUNK_DST(sport, dport, syn&&ack))  （跳过 SYN+ACK、HOT_TCP_PORTS、出站端口）
      │     └── junk_block_src() ──► XDP_DROP [DROP_TCP_JUNK_PORT]
      ├── if (TCP_SYN_CONFLICT(tcph))  （SYN + FIN/RST/URG）
      │     └── junk_block_src() ──► XDP_DROP [DROP_TCP_SYN_COMBO]
      ├── if (syn && ack && TCP_SYNACK_REFLECTION(dport))  （出站旁路开启时为 !IS_OUTBOUND_PORT）
      │     └── XDP_DROP [DROP_TCP_SYNACK_REF]（只丢不封，防误封反射源）
      ├── if (ENABLE_OUTBOUND_BYPASS ? (syn && ack && tcp_ae && ece) : TCP_SYNACK_NEEDS_SOCKET)
      │     └── XDP_DROP [DROP_TCP_BAD_CWR]（非法 AccECN ACE 101/111，只丢不封）
      └── if (TCP_BAD_SYN_CWR(tcph))  （纯 SYN 带 CWR 但无 ECE）
            └── junk_block_src() ──► XDP_DROP [DROP_TCP_BAD_CWR]
```

### Stage 5B：TCP 纯 SYN 选项与 TFO 载荷校验（Step 2）

* **入口**：`src/xdp/utils/prefilter.h:654-690`
* **引用**：
  * `tcp_is_pure_syn()` — `src/common/tcp_policy.h:8-11`
  * `is_spoofed_syn_port()` — `src/common/port_policy.h:33-36`
  * `tcp_inspect_syn_options()` / `scan_syn_option()` — `src/xdp/utils/prefilter.h:407-564`（`doff <= 5` 直接返回 `TCP_SYN_OPTS_INVALID`）
  * `junk_block_src()` / `abuse_drop()` — `src/xdp/utils/block.h:416-421, 697-738`

```text
[Stage 5B: TCP Step 2] if (tcp_is_pure_syn(tcph))
├── if (tcph->window == 0 || is_spoofed_syn_port(sport))
│     └── junk_block_src() ──► XDP_DROP [DROP_TCP_BAD_SYN]
├── syn_opts = tcp_inspect_syn_options(tcph, data_end)  （doff<=5 直接返 INVALID；否则 bpf_loop(40, scan_syn_option)）
│     ├── if (syn_opts < 0)  （无选项 / 缺 MSS / MSS<256 / 畸形长度 / 含 SACK 块 / 缺现代选项）
│     │     └── syn_bad = DROP_TCP_BAD_SYN
│     └── else if (tcp_payload > 0 && syn_opts != TCP_SYN_OPTS_TFO)
│           └── syn_bad = DROP_TCP_SYN_DATA（无 TFO Cookie 却带载荷）
└── if (syn_bad != NONE)
      ├── #if defined(ENABLE_ABUSE_STRIKES) && (ABUSE_WEIGHT_MALFORMED > 0)
      │     if (abuse_drop(..., weight=+3, is_syn=0, outbound_only=1))
      │       └── XDP_DROP [DROP_ABUSE_STRIKE 或 DROP_ABUSE_STRIKE_FAILED]
      └── XDP_DROP [syn_bad]
```

### Stage 5C：TCP 隐蔽扫描与异常终端 Flags（Step 3–5）

* **入口**：`src/xdp/utils/prefilter.h:692-720`、`src/xdp/prog.c:293-296`
* **引用**：
  * `TCP_NULL_SCAN()` / `TCP_STEALTH_SCAN()` / `TCP_TERMINAL_CONFLICT()` — `src/common/tcp_policy.h:29-33`
  * `junk_block_src()` — `src/xdp/utils/block.h:416-421`
  * `tcp_is_pure_syn()` — `src/common/tcp_policy.h:8-11`

```text
[Stage 5C: TCP Step 3–5]
├── if (TCP_NULL_SCAN(tcph))  （SYN/ACK/FIN/RST/PSH/URG 全 0）
│     └── junk_block_src() ──► XDP_DROP [DROP_TCP_NULL_SCAN]
├── if (TCP_STEALTH_SCAN(tcph))  （无 SYN/ACK/RST 但含 FIN/PSH/URG）
│     └── junk_block_src() ──► XDP_DROP [DROP_TCP_STEALTH]
├── if (TCP_TERMINAL_CONFLICT(tcph) || (tcph->urg && tcph->urg_ptr == 0))
│     └── junk_block_src() ──► XDP_DROP [DROP_TCP_BAD_FLAGS]
└── 返回 XDP_CONTINUE ──► prog.c 记录 src_port / dst_port / has_l4_ports=1 / handshake_proto=(纯SYN?TCP:0)
```

### Stage 6A：UDP 报头、放大源端口与垃圾目的端口

* **入口**：`src/xdp/prog.c:303-317`、`src/xdp/utils/prefilter.h:740-811`
* **引用**：
  * `is_bcast_dhcp_reply()` — `src/common/port_policy.h:18-21`
  * `transport_drop_reason()` — `src/xdp/utils/prefilter.h:376-384`
  * `is_udp_amp_port()` / `match_udp_amp_port()` / `UDP_JUNK_DST()` / `is_udp_junk_port()` — `prefilter.h:729-738`、`src/common/port_policy.h:48-60`
  * `udp_junk_block_src()` — `src/xdp/utils/block.h:424-429`（默认 `UDP_JUNK_BLOCK_TIME=0` 编译期关闭）

```text
[Stage 6A: UDP 基础前置] else if (protocol == IPPROTO_UDP)
├── if (l4_len<8 || udph+1>data_end || ntohs(udph->len)<8 || ntohs(udph->len)>l4_len)
│     └── XDP_DROP [DROP_UDP_MALFORMED]
└── #ifdef ENABLE_UDP_JUNK_FILTER ──► prefilter_udp_junk()
      ├── if (iph && iph->ihl != 5) ──► XDP_DROP [DROP_UDP_MALFORMED]
      ├── is_bcast_dhcp = (iph && is_bcast_dhcp_reply(iph->daddr, sport, dport))
      ├── if (!is_bcast_dhcp && (reason = transport_drop_reason()) != NONE)
      │     └── (UDP_JUNK_BLOCK_TIME>0 ? udp_junk_block_src() : noop) ──► XDP_DROP [UDP_MCAST_DST / UDP_PORT0]
      ├── if (iph6 && udph->check == 0)  （RFC 8200 禁止 IPv6 UDP 零校验和）
      │     └── (可选 udp_junk_block_src) ──► XDP_DROP [DROP_UDP_V6_ZCSUM]
      ├── if (is_udp_amp_port(sport, dport))  （编译期折叠端口上界 + match_udp_amp_port）
      │     └── XDP_DROP [DROP_UDP_AMP_SPORT]（只丢不封）
      └── if (UDP_JUNK_DST(sport, dport))  （跳过 HOT_UDP_PORTS 与出站端口）
            └── (可选 udp_junk_block_src) ──► XDP_DROP [DROP_UDP_JUNK_PORT]
```

### Stage 6B：UDP 443 (QUIC) 与 UDP 51820 (WireGuard) 首部粗筛

* **入口**：`src/xdp/utils/prefilter.h:812-911`、`src/xdp/prog.c:314-317`
* **引用**：
  * `IS_QUIC_UDP_PORT()` / `IS_WG_UDP_PORT()` — `src/common/config_check.h`（派生端口宏）
  * `abuse_drop()` — `src/xdp/utils/block.h:697-738`
  * `drop_with_reason()` — `src/xdp/utils/stats.h:21-29`

```text
[Stage 6B: QUIC / WireGuard]
├── #ifdef ENABLE_QUIC_PREFILTER ──► if (IS_QUIC_UDP_PORT(dport) /*默认443*/)
│     ├── if (udp_payload < 18 || q+1 > data_end) ──► goto quic_invalid
│     ├── if (q[0] & 0x80)  ──► Long Header
│     │     ├── 校验 >=7B、ver∈{v1(0x1), v2(0x6b3343cf)}、拒 Retry(v1:3/v2:0)、dcid<=20、scid<=20、不越界
│     │     └── if (Initial: v1:0 或 v2:1)
│     │           ├── if (udp_payload < 1200) ──► goto quic_invalid
│     │           └── *handshake_proto = IPPROTO_UDP（接入 Stage 7 握手限速，绕过缓存）
│     ├── else (Short Header 1-RTT) ──► >=18B 已满足，兼容 QUIC Bit Grease ──► XDP_CONTINUE
│     └── quic_invalid:
│           ├── if (abuse_drop(..., weight=+3, is_syn=0, outbound_only=1)) ──► XDP_DROP [ABUSE_STRIKE*]
│           └── XDP_DROP [DROP_UDP_QUIC_INVALID]
│
├── #ifdef ENABLE_WG_PREFILTER ──► if (IS_WG_UDP_PORT(dport) /*默认51820*/)
│     └── if (udp_payload<32 || w+1>data_end ||
│             !((w[0]==1&&len==148)||(w[0]==2&&len==92)||(w[0]==3&&len==64)||(w[0]==4)))
│           ├── if (abuse_drop(..., weight=+3, is_syn=0, outbound_only=1)) ──► XDP_DROP [ABUSE_STRIKE*]
│           └── XDP_DROP [DROP_UDP_WG_INVALID]
│
└── 返回 XDP_CONTINUE ──► prog.c 记录 src_port / dst_port / has_l4_ports=1
```

### Fast Path A：出站旁路与 AccECN SYN+ACK 门控

* **入口**：`src/xdp/prog.c:346-378`
* **引用**：
  * `is_local_outbound_flow()` / `lookup_outbound_sk4/6()` / `lookup_outbound_sk()` / `classify_outbound_tcp_state()` — `src/xdp/utils/outbound.h:20-170`
  * `TCP_SYNACK_NEEDS_SOCKET()` — `src/common/tcp_policy.h:25`
  * `outbound_allow_ip_touch()` / `touch_outbound_shield()` — `src/xdp/utils/outbound.h:200-256`
  * `should_log_outbound_flow()` / `outbound_log_cache_check*()` — `src/xdp/utils/outbound.h:260-403`
  * `log_filter_msg()` — `src/xdp/utils/logging.c:28-88`

```text
[Fast Path A] (#ifdef ENABLE_OUTBOUND_BYPASS)
├── outbound_match = is_local_outbound_flow()
│     ├── 仅 TCP/UDP 且 IS_OUTBOUND_PORT(dport) /*42000..43999*/ 查内核 socket，其余返 NONE
│     └── lookup_outbound_sk4/6() ──► lookup_outbound_sk():
│           ├── UDP: ESTABLISHED ──► MATCH_UDP；CLOSE ──► MATCH_UDP_UNCONN；其余 NONE
│           └── TCP: SYN_SENT+SYNACK ──► TCP_NEW；ESTABLISHED+SYNACK ──► TCP_SYN_ACK_ESTABLISHED；
│                    ESTABLISHED/FIN_WAIT*/CLOSE_WAIT/CLOSING/LAST_ACK/TIME_WAIT ──► MATCH_TCP；其余 NONE
│
├── if (tcph && TCP_SYNACK_NEEDS_SOCKET(tcph))  （AccECN SYN+ACK 必须匹配内核出站 socket）
│     ├── if (outbound_match == OUTBOUND_MATCH_TCP_SYN_ACK_ESTABLISHED)
│     │     └── XDP_PASS [ALLOW_OUTBOUND]（重传放行，不刷护盾不记日志）
│     └── if (outbound_match != OUTBOUND_MATCH_TCP_NEW)
│           └── XDP_DROP [DROP_TCP_BAD_CWR]
│
└── if (outbound_match && outbound_match != OUTBOUND_MATCH_UDP_UNCONN)
      ├── outbound_allow_ip_touch()（刷新 300s outbound 护盾 + 复检 map_block 防复活）
      ├── if (should_log_outbound_flow()) ──► log_filter_msg(..., OUTBOUND_BYPASS_LOG_ID, 0, 0)
      └── XDP_PASS [ALLOW_OUTBOUND]
```

### Fast Path B：未连接出站 UDP（`[unconn]`）限速与延迟判定

* **入口**：`src/xdp/prog.c:380-396`、`src/xdp/utils/stage7.h:519-638`
* **引用**：
  * `outbound_udp_port_stats_get()` / `outbound_udp_port_is_saturated()` / `outbound_udp_port_commit()` — `src/xdp/utils/rl.c:126-160`
  * `update_outbound_udp_ip[6]_stats()` / `update_flow[6]_stats()` — `src/xdp/utils/rl.c:86-123`
  * `rl_exceeds()` — `src/common/rate_limits.h:7-10`、`udp_hard_exceeded()` — `src/xdp/utils/stage7.h:505-508`
  * `should_log_outbound_flow()` — `src/xdp/utils/outbound.h:366-403`、`log_filter_msg()` — `src/xdp/utils/logging.c:28-88`

```text
[Fast Path B] if (outbound_match == OUTBOUND_MATCH_UDP_UNCONN) ──► handle_outbound_udp_unconn()
├── if (outbound_udp_port_is_saturated(port_stats, now))  （只读端口桶饱和短路，不进 LRU）
│     └── XDP_DROP [DROP_UDP_UNCONN_PORT]
├── 更新专用单 IP LRU (update_outbound_udp_ip[6]_stats, unconn=1 维护双窗口历史)
│     ├── if (rl_exceeds > Tier 1: 12k PPS / 120 Mbps) ──► unconn_over_rate = 1
│     └── if (udp_hard_exceeded > Tier 2: 20k PPS / 200 Mbps) ──► unconn_hard_abuse = 1, unconn_over_rate = 1
├── if (!unconn_over_rate) ──► 更新共享单流 LRU (update_flow[6]_stats)
│     └── if (rl_exceeds > Tier 1: 10k PPS / 100 Mbps) ──► unconn_over_rate = 1
├── if (unconn_over_rate)
│     └── 导出速率到 rule，返回 UNCONN_UDP_RL_DEFER_HARD(-2) 或 SOFT(-1) ──► 跳过 Fast Path C，直入 Stage 7.1
├── if (outbound_udp_port_commit(port_stats, pkt_len, now))  （超 24k PPS / 240 Mbps）
│     └── XDP_DROP [DROP_UDP_UNCONN_PORT]
└── (可选日志，带 FILTER_LOG_FLAG_OUTBOUND_UNCONN) ──► XDP_PASS [ALLOW_OUTBOUND_UNCONN]（永不授护盾）
```

### Fast Path C：入站速率统计与五元组放行缓存

* **入口**：`src/xdp/prog.c:400-486`
* **引用**：
  * `update_ip_stats()` / `update_flow[6]_stats()` — `src/xdp/utils/rl.c:64-109`
  * `cache_flow_over_limit()` / `cache_ip_over_limit()` — `src/common/rate_limits.h:13-21`
  * `pack_ports_proto()` — `src/xdp/utils/tuple.h:12-15`、`cache_request()` — `src/xdp/utils/inbound.h:201-204`
  * `allow_cache_check4/6()` / `check_cached_tuple()` / `tcp_grant_matches_gen()` — `src/xdp/utils/inbound.h:206-244, 368-376`

```text
[Fast Path C] if (!unconn_rl_defer)
├── 更新 map_ip[6]_stats（非 PERCPU 时顺带返回 udp_id）与 map_flow[6]_stats
└── #ifdef ENABLE_ALLOW_CACHE
      ├── if (cache_flow_over_limit(flow_pps, flow_bps)) ──► allow_over_rate = 1
      ├── if (cache_ip_over_limit(ip_pps, ip_bps))       ──► allow_over_rate = 1; allow_ip_over_rate = 1
      ├── (#ifdef ENABLE_PERCPU_LRU) if (UDP && !allow_over_rate) ──► 查 map_udp_id[6] 取共享 udp_id
      └── if (has_l4_ports && !handshake_proto && (protocol!=UDP || udp_id || allow_over_rate))
            ├── mode = allow_over_rate ? ALLOW_CACHE_OVER_RATE(命中时删条目) : ALLOW_CACHE_LOOKUP
            ├── cache_hit = allow_cache_check4/6()
            │     └── 校验过期、policy_generation()；UDP 比对 udp_id / TCP 比对 map_allow_ip.inbound.admission_id
            └── if (cache_hit) ──► XDP_PASS [ALLOW_CACHE]
```

### Stage 7.1–7.3：动态规则扫描、翻代校验、未连接 UDP 终裁与超限撤盾

* **入口**：`src/xdp/prog.c:488-563`、`src/xdp/utils/rule.c:12-294`、`src/xdp/utils/stage7.h:15-31, 643-749`
* **引用**：
  * `policy_generation()` — `src/xdp/utils/helpers.h:151-160`
  * `process_rule()` — `src/xdp/utils/rule.c:12-294`（调用 `is_ip_in_range()` — `src/common/ip_policy.h:24-29`）
  * `finish_outbound_udp_unconn_defer()` / `claim_udp_ban()` / `rollback_udp_ban()` — `src/xdp/utils/stage7.h:643-749`
  * `block_src_with_log_ex()` — `src/xdp/utils/block.h:352-394`
  * `revoke_inbound_allow_shield()` — `src/xdp/utils/stage7.h:15-31`

```text
[Stage 7.1] 动态规则扫描与翻代校验
├── generation = policy_generation(); rule.bank = (generation & 1) * MAX_FILTERS
├── 循环 0..MAX_FILTERS-1 调用 process_rule(i, &rule)（首条命中即 break；遇 !filter->set 提前 break）
│     └── 依次校验：ip_pps/bps >=、flow_pps/bps >=、pkt_len、IPv4/IPv6 src/dst/version/tos/ttl、
│                   TCP(端口+8标志位) / UDP(端口) / ICMP(type+code)
└── if (generation != policy_generation()) ──► XDP_DROP [DROP_POLICY_SWITCH]

[Stage 7.2] if (unconn_rl_defer) ──► finish_outbound_udp_unconn_defer()
├── if (rule.matched && rule.action!=0 && rule.has_src_ip)
│     └── XDP_PASS [ALLOW_OUTBOUND_UNCONN]（显式源白名单豁免）
├── if (unconn_rl_defer == UNCONN_UDP_RL_DEFER_HARD)
│     ├── (#ifdef ENABLE_UDP_UNCONN_CONFIRM) 复查仍超硬限 + claim_udp_ban()（双窗口 >=1000ms CAS 确认）
│     │     └── 未确认 ──► goto drop_only
│     ├── block_src_with_log_ex(..., BAN_IGNORE_SHIELD | BAN_REVOKE_ON_FAILURE [| BAN_CHECK_UDP_CLAIM])
│     ├── if (BLOCK_FAILED) ──► rollback_udp_ban() ──► XDP_DROP [DROP_UDP_UNCONN_HARD_FAILED]
│     └── if (BLOCK_APPLIED || BLOCK_ALREADY_APPLIED) ──► XDP_DROP [DROP_UDP_UNCONN_HARD]
└── drop_only ──► XDP_DROP [DROP_UDP_UNCONN_SOFT]

[Stage 7.3] 显式白名单标记与超限撤盾
├── explicit_src_allow = rule.matched && rule.action && rule.has_src_ip
└── if (allow_ip_over_rate && !explicit_src_allow) ──► revoke_inbound_allow_shield()（仅清 inbound.expires）
```

### Stage 7.4：命中 DROP 规则处置（`handle_filter_drop`）

* **入口**：`src/xdp/prog.c:565-570`、`src/xdp/utils/stage7.h:782-888`
* **引用**：
  * `has_outbound_ip_shield()` — `src/xdp/utils/helpers.h:211-234`
  * `is_non_blockable_src4/6()` / `ban_source4/6()` — `src/xdp/utils/block.h:129-184`
  * `scan_drop()` — `src/xdp/utils/stage7.h:103-137`
  * `sample_drop_log()` / `sample_log_slot()` / `count_filter_stat()` — `src/xdp/utils/stage7.h:758-786`、`log_filter_msg()` — `src/xdp/utils/logging.c:28-88`

```text
[Stage 7.4] if (rule.matched && !rule.action) ──► handle_filter_drop()
├── if (rule->block_time > 0)
│     ├── if (has_l4_ports && IS_OUTBOUND_PORT(dport) && !allow_over_rate && has_outbound_ip_shield())
│     │     └── shielded = 1（仅出站端口迟到回包受 outbound 护盾免封）
│     └── else ──► ban_source4/6(..., BAN_REVOKE_ON_FAILURE)（先判 is_non_blockable_src*）
├── else if (!has_src_ip && !has_rl && has_l4_ports && !IS_OUTBOUND_PORT(dport))
│     └── if (scan_drop()) ──► XDP_DROP [DROP_PORT_SCAN / DROP_PORT_SCAN_FAILED]
├── if (rule->log > 0 && !block_already) ──► 非首封走 sample_drop_log() 抽样 ──► log_filter_msg()
└── count_filter_stat(..., 0) ──► XDP_DROP [DROP_FILTER_SHIELDED / DROP_FILTER_BLOCK_FAILED / DROP_FILTER]
```

### Stage 7.5A：ALLOW 守卫前半段 — 白名单快返、握手/ICMP 限速与排空封禁

* **入口**：`src/xdp/prog.c:576-588`、`src/xdp/utils/stage7.h:268-388`（含 `check_per_ip_syn_icmp_rl` L141-256）
* **引用**：
  * `abuse_refund_empty()` / `abuse_pending_ban()` / `abuse_drop()` — `src/xdp/utils/block.h:625-738`
  * `retire_syn_allow_cache()` — `src/xdp/utils/stage7.h:269-284`（内部调 `allow_cache_check4/6()` / `cache_request()` — `src/xdp/utils/inbound.h:201-244, 368-376`）
  * `syn_global_rl_check()` / `syn_ip_rl_check4/6()` / `icmp_ip_rl_check4/6()` — `src/xdp/utils/pps_rl.h:163-203`
  * `block_src_with_log_ex()` — `src/xdp/utils/block.h:352-394`
  * `has_allow_ip_shield()` — `src/xdp/utils/helpers.h:236-259`

```text
[Stage 7.5A: check_allow_guards() 前半段]
├── if (exempt_per_ip_rl)  （最新 commit 收敛的显式源白名单快返块）
│     ├── (#ifdef ENABLE_ABUSE_EMPTY_CONN) abuse_refund_empty(..., 65535)（清零待退空连分）
│     ├── if (is_pure_syn) ──► retire_syn_allow_cache()（清同五元组旧缓存）
│     └── return XDP_CONTINUE（直接跳过全部后续守卫）
│
├── check_per_ip_syn_icmp_rl()  （此时已确定非白名单）
│     ├── if (is_pure_syn || is_quic_initial)
│     │     ├── if (syn_global_rl_check() > 2000) ──► XDP_DROP [TCP_SYN_GLOBAL_RL / QUIC_GLOBAL_RL]
│     │     ├── syn_pps = syn_ip_rl_check4/6()
│     │     ├── if (syn_pps > 40) ──► 尝试封禁 300s（>200 加 BAN_IGNORE_SHIELD|BAN_REVOKE_ON_FAILURE）
│     │     │     └── XDP_DROP [TCP_SYN_IP_RL / QUIC_IP_RL（受盾/不可封降级为 *_SOFT）]
│     │     └── if (syn_pps > 15 && !has_allow_ip_shield()) ──► XDP_DROP [TCP_SYN_IP_SOFT / QUIC_IP_SOFT]
│     └── if (is_non_ndp_icmp && icmp_ip_rl_check4/6() > 20)
│           └── (ICMP_IP_BLOCK_TIME>0 ? block_src_with_log_ex(..., BAN_DEFAULT) : noop) ──► XDP_DROP [DROP_ICMP_IP_RL]
│
├── if (is_pure_syn) ──► retire_syn_allow_cache()（通过 SYN 限速后淘汰旧五元组缓存）
│
└── if (abuse_pending_ban())  （排空 sock_ops 空连满阈值待落盘封禁，覆盖 TCP/UDP/ICMP）
      └── if (abuse_drop(..., weight=0, is_syn=0, outbound_only=1)) ──► XDP_DROP [DROP_ABUSE_STRIKE*]
```

### Stage 7.5B：ALLOW 守卫后半段 — 入站 Socket、`PORT_SCAN`、孤儿 TCP 与 `HALF_SYN`

* **入口**：`src/xdp/utils/stage7.h:390-498`
* **引用**：
  * `lookup_inbound_tcp()` / `classify_inbound_tcp()` / `classify_orphan_tcp()` / `has_inbound_udp_sock()` — `src/xdp/utils/inbound.h:20-182`
  * `scan_drop()` / `port_scan_strike_update()` — `src/xdp/utils/stage7.h:35-137`
  * `tcp_no_sock_global_rl_check()` — `src/xdp/utils/pps_rl.h:219-228`
  * `sockops_refund_active()` / `abuse_drop()` — `src/xdp/utils/block.h:586-591, 697-738`

```text
[Stage 7.5B: check_allow_guards() 后半段] if (has_l4_ports)
├── if (IS_OUTBOUND_PORT(dport))  （ephemeral=1，未命中活跃出站 socket 的迟到包或扫描包）
│     └── guard_mode = NO_LISTENER；若 tcph 则 inbound_state = INBOUND_TCP_NO_LISTENER
├── else if (tcph)
│     ├── inbound_state = lookup_inbound_tcp()（bpf_skc_lookup_tcp + classify_inbound_tcp + SYN Cookie）
│     ├── if (inbound_state == INBOUND_TCP_ESTABLISHED) ──► return XDP_CONTINUE（保持 NORMAL，可签缓存与护盾）
│     └── else ──► guard_mode = ALLOW_GUARD_PASS_ONLY（含 LISTEN_SYN / Cookie ACK / 半关闭态）
│
├── if ((!ephemeral || is_pure_syn) && (NO_LISTENER || (!tcph && !has_inbound_udp_sock())))
│     └── guard_mode = NO_LISTENER；if (scan_drop()) ──► XDP_DROP [DROP_PORT_SCAN / DROP_PORT_SCAN_FAILED]
│
├── if (inbound_state == INBOUND_TCP_NO_LISTENER) ──► inbound_state = classify_orphan_tcp(tcph, is_pure_syn)
├── if (inbound_state ∈ {ORPHAN_ACK, ORPHAN_DROP})
│     ├── if (ORPHAN_ACK && tcp_no_sock_global_rl_check() <= 100)
│     │     └── guard_mode = ALLOW_GUARD_ORPHAN_ACK ──► return XDP_CONTINUE
│     ├── if (!ephemeral && abuse_drop(..., weight=+2, is_syn=0, outbound_only=0)) ──► XDP_DROP [ABUSE_STRIKE*]
│     └── XDP_DROP [DROP_TCP_NO_SOCK]
│
└── if (inbound_state == INBOUND_TCP_LISTEN_SYN && shield_ttl && sockops_refund_active())
      └── if (abuse_drop(..., weight=+2, is_syn=1, outbound_only=0)) ──► XDP_DROP [ABUSE_STRIKE*]
```

### Stage 7.6：缓存签发、放行日志与最终 PASS 判决

* **入口**：`src/xdp/prog.c:590-648`
* **引用**：
  * `policy_generation()` — `src/xdp/utils/helpers.h:151-160`
  * `allow_cache_insert4/6()` / `insert_cached_tuple()` / `touch_inbound_shield()` / `bind_udp_admission()` — `src/xdp/utils/inbound.h:253-395`
  * `sample_allow_log()` / `sample_log_slot()` / `count_filter_stat()` — `src/xdp/utils/stage7.h:758-786`、`log_filter_msg()` — `src/xdp/utils/logging.c:28-88`
  * `pass_with_reason()` — `src/xdp/utils/stats.h:13-19`

```text
[Stage 7.6]
├── if (rule.matched)
│     ├── will_cache = (allow_time>0 && has_l4_ports && !handshake_proto && !allow_over_rate && guard_mode==NORMAL)
│     ├── if (will_cache && generation == policy_generation())
│     │     └── allow_cache_insert4/6() ──► insert_cached_tuple()（TCP: touch_inbound_shield + 复查 map_block；UDP: bind_udp_admission + 复查 map_block）
│     └── if (rule.log>0 && guard_mode∈{NORMAL, PASS_ONLY} && ((cached && TCP) || sample_allow_log()))
│           └── log_filter_msg(..., FILTER_LOG_FLAG_RULE_SNAPSHOT | FILTER_LOG_FLAG_RULE_ALLOW, cached?allow_time:0)
├── if (guard_mode == ALLOW_GUARD_ORPHAN_ACK)  ──► XDP_PASS [PASS_TCP_ORPHAN_ACK]
├── if (guard_mode == ALLOW_GUARD_NO_LISTENER) ──► XDP_PASS [PASS_CLOSED_PORT]
├── if (rule.matched) ──► count_filter_stat(..., 1) ──► XDP_PASS [ALLOW_FILTER]
└── 默认放行 ──► XDP_PASS [PASS_DEFAULT_TCP / PASS_DEFAULT_UDP / PASS_DEFAULT_ICMP]
```

### 异步旁路：`SEC("sockops") xdpfw_sockops`

* **入口**：`src/xdp/prog.c:686-795`
* **引用**：
  * `sockops_had_real_exchange()` / `sockops_handle_peer()` — `src/xdp/prog.c:686-731`
  * `is_non_blockable_src4/6()` — `src/xdp/utils/block.h:129-171`
  * `abuse_refund_syn_impl()` / `abuse_empty_conn_impl()` / `abuse_refund_empty()` — `src/xdp/utils/block.h:590-667`
  * `touch_outbound_shield()` — `src/xdp/utils/outbound.h:200-221`

```text
[sock_ops 回调] xdpfw_sockops(skops)
├── 仅响应 PASSIVE_ESTABLISHED_CB / ACTIVE_ESTABLISHED_CB / STATE_CB(args[1]==BPF_TCP_CLOSE)，其余 return 1
├── 地址族归一化：AF_INET 取 remote_ip4；AF_INET6 若为 ::ffff:a.b.c.d 剥离前缀归并至 IPv4 表
├── if (is_non_blockable_src4/6(remote_ip)) ──► return 1
└── 统一转发 ──► sockops_handle_peer(skops, is_v6, key, is_estab, is_active)（编译期常量 is_v6 折叠静态 Map 指针）
      ├── if (is_estab)  （被动三次握手完成）
      │     ├── bpf_sock_ops_cb_flags_set(..., BPF_SOCK_OPS_STATE_CB_FLAG)（订阅关闭事件）
      │     └── abuse_refund_syn_impl()（单次 CAS 退还最多 ABUSE_WEIGHT_HALF_SYN=2 分）
      ├── else if (is_active)  （本机主动建连完成）
      │     └── touch_outbound_shield()（预热对端 300s outbound 护盾）
      └── else  （被动连接进入 BPF_TCP_CLOSE）
            └── abuse_empty_conn_impl(..., sockops_had_real_exchange(skops))
                  ├── if (outbound_expires > now) ──► return（出站护盾免计分）
                  ├── if (bytes_received > 0 && bytes_acked > 16) ──► abuse_refund_empty(..., 2)（正常交互退分）
                  └── else ──► abuse_strike_update(..., kind=2, +2, 2s 冷却)
                        └── 若达阈值 ──► 原子清零 inbound.expires + revoke_udp_admission()（由下一 XDP 包在 Stage 7.5A 落盘封禁）
```

> 有关数据面全量函数的调用分布、调用 ≥ 3 次热点函数的反向调用链与入参差异矩阵，以及 ≤ 2 次函数的完备性盘点，请继续阅读配套文档 `hotspot-callchains.md`。
