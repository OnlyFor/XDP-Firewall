> **English** | [简体中文](./zh-CN/architecture.md)

# Architecture & Packet Processing

This document describes the XDP packet pipeline, handshake/QUIC policies, caching and rate-limit interactions, abuse scoring, `sock_ops`, map capacities, and BPF internals.

Follow individual decisions in the [packet flow](packet_flow.md). Compare ban, cache and accounting paths in the [reverse call chains](hotspot_callchains.md).

## Packet Processing Pipeline

The first final verdict ends processing. Stage numbers identify checks. The table follows execution order, including the protocol check before Stage 2. `XDP_CONTINUE` is internal.

| Stage | Scope & checks | Verdict / effect | Bypassed by `src_ip` ALLOW? |
|---|---|---|---|
| **Stage 0** | Ethernet and ARP. With `ENABLE_ARP_FILTER`, validate ARP syntax. With runtime filtering and nonempty `my_ips`, require a local target and nonlocal sender IP. | ARP returns here, passing unchecked if compiled out | No |
| **Stage 1** | IP header, TTL/hop limit, LAND, bogons, reserved IPv4 flag, mapped IPv6, cross-family ICMP, conditional local destination checks (non-NDP ICMPv6 deferred), optional `ENABLE_NDP_FILTER` on-link NDP (`RA 134`/`NS 135`/`NA 136`, checking NS targets against nonempty `my_ip6s`). IPv4 MF or nonzero offset, immediate IPv6 Next Header 44 (even atomic) or 59 | Valid RA/NS/NA pass here before Stage 2; otherwise drop only (44 counts as fragment, 59 as malformed) | No |
| **Stage 3** | L4 protocol whitelist (TCP, UDP, family ICMP only) | Drop other L4 protocols / IPv6 ext chains | No |
| **Fast Path A/B** | TCP header and option bounds / UDP length, then outbound lookup | Verified replies pass before inbound bans, prefilters, limits, rules and scans. Unconnected UDP over its optional flow cap drops (`UDP_UNCONN_SOFT`) | No |
| **Stage 2** | Active source ban (`map_block`/`map_block6`) & IPv4/IPv6 CIDR tries (`map_range_drop`/`map_range_drop6`, permanent `0` or expiring `u64` deadlines) | Immediate `XDP_DROP` (read-only hot path) | No |
| **Stage 4** | Non-NDP ICMPv4/ICMPv6 validation and local destination check → `map_trusted_ip*` exemption → per-source limit (20 PPS) → global Echo/info and error buckets (200 PPS each) | Drop invalid or over-limit ICMP; valid non-NDP ICMP continues to Stage 7 | Rate limits: Yes (`map_trusted_ip*`); Validation: No |
| **Stage 5** | IPv4 options, multicast/broadcast, zero port, `TCP_JUNK_PORTS`, `TCP_SYNACK_REFLECTION`, `TCP_SYN_SPOOF_SPORTS`, invalid flags, pure-SYN MSS/modern options & TFO data | Drop (TCP junk ports request a ban; invalid SYN options or non-TFO data can add `+3` abuse) | Drop: No; Auto-ban: Yes (`map_trusted_ip*`) |
| **Stage 6** | IPv4 options, multicast/broadcast, zero port, `UDP_JUNK_PORTS`, `UDP_AMP_SPORTS`, `ENABLE_QUIC_PREFILTER` (UDP 443 QUIC v1/v2), `ENABLE_WG_PREFILTER` (UDP 51820 WireGuard) | Drop (UDP junk drop-only by default via `UDP_JUNK_BLOCK_TIME=0`; invalid QUIC/WG can add `+3` abuse) | Drop: No; Auto-ban: Yes (`map_trusted_ip*`) |
| **Fast Path C** | Ordinary rate counters and inbound 5-tuple cache | Pass on a valid hit within limits | No |
| **Stage 7** | First match → generation check → inbound shield review → matched DROP exit → limits → pure SYN retirement → pending ban → sockets/scan → orphan or `HALF_SYN` → cache/log | `XDP_PASS` or `XDP_DROP` | Matching rate-free source ALLOW skips ordinary guards, see below |

### Deployment Limits & Header Checks

The loader targets host-local services. An 802.1Q Ethernet VLAN tag still visible at XDP does not match the supported EtherTypes. Stage 3 accepts direct TCP, UDP and family-specific ICMP. GRE, ESP, SCTP and IPv6 extension header chains are outside this policy. A dynamic ALLOW cannot override an earlier drop. Check VLAN offload, tunnel endpoints and container port translation on the target host before enabling strict attachment (`strict_attach`).

The parser validates ICMP, TCP and UDP header bounds even when their optional policy checks are disabled. Ethernet padding cannot satisfy a short IP payload. The default TCP and UDP prefilters reject IPv4 options, then multicast destinations and IPv4 limited broadcast, then a zero source or destination port. The first rejection determines the reason. TCP also drops optionless pure SYNs and requires a recognized Fast Open cookie for data on a pure SYN. The UDP check rejects a zero source port even though it is allowed by [RFC 768](https://www.rfc-editor.org/rfc/rfc768.html). These restrictions can affect specialized clients. With NDP filtering enabled, valid Router Advertisements, Neighbor Solicitations and Neighbor Advertisements exit in Stage 1 (before Stage 2 bans/ranges, mirroring Stage 0 ARP). Other accepted ICMP packets reach rules without a tuple.

Stage 2 checks active bans after outbound lookup and before inbound cache hits. A ban applies to the source address across protocols in its family. Automatic writers share the per-address guard and only extend existing deadlines. A manual set can shorten a ban. GC rechecks the deadline under the guard. Startup imports into fresh maps before attachment. No live grants need revocation during that import.

**Compatibility considerations**
* **Dropping all IP fragments + allowing PMTUD**: Modern internet TCP and QUIC rely on Path MTU Discovery (`DF=1`) and avoid mid-path IP fragmentation; meanwhile non-initial fragments lack L4 port headers and are a classic filter-bypass/reassembly-DoS vector. Because fragments are dropped in Stage 1, default-deny rulesets **must** allow PMTUD ICMP (IPv4 `type 3, code 4` Fragmentation Needed; IPv6 `type 2` Packet Too Big)—otherwise you hit an **MTU blackhole** where SSH connects or TLS handshakes succeed, yet large outputs (`ls`, images) stall.
* **Source ports** — `TCP_SYN_SPOOF_SPORTS` checks pure SYNs, including legitimate clients bound to `80` or `443`. For UDP sources `53` and `123`, `UDP_AMP_PRIV_SPORTS` applies when `dport < 1024 && dport != sport`. Non-privileged replies (`dport >= 1024`) and symmetric NTP `123→123` skip this check.

## TCP, UDP & ICMP Design Differences

The table assumes the default guards, eligible service ALLOW rules with positive cache time and successful state writes.

| Aspect | TCP (stateful, verifiable handshake) | UDP (connectionless, spoofable source) | ICMP / ICMPv6 (control & diagnostics, no L4 ports) |
|---|---|---|---|
| **Stage 4–6 prefilters** | `TCP_JUNK_PORTS`, invalid flags, SYN+ACK reflection, `TCP_SYN_SPOOF_SPORTS`, pure-SYN MSS/modern options & TFO checks | `UDP_JUNK_PORTS`, `UDP_AMP_SPORTS` / `UDP_AMP_PRIV_SPORTS`, UDP 443 QUIC v1/v2 & UDP 51820 WireGuard header screens | Stage 1 NDP (`ENABLE_NDP_FILTER`: passes valid RA/NS/NA before Stage 2, checks NS targets when local filtering is active), Stage 4 bounds/RFC check & **dual-bucket global non-NDP ICMP RL** (`200 PPS` each: **Echo/info** `ICMP_ECHO_RL` vs **Error/PMTUD** `ICMP_ERR_RL` — v4 `type 3/11/12`, v6 `type 1–4`) |
| **Per-IP / handshake RL** | Pure SYNs (per-IP cold 15 / warm 40 / shield-revoke 200 PPS checked before independent global 1,500 PPS) | **QUIC Initial** (`>=1200 B`) & **WireGuard Type 1** (`148 B`): share per-IP handshake limits and bans with TCP SYN before independent shared global 500 PPS | Stage 4 `ENABLE_ICMP_IP_RL` (`20 PPS` per IP, default `ICMP_IP_BLOCK_TIME = 0` drop-only) runs before the global 200 PPS buckets; exempts NDP & `map_trusted_ip*` |
| **Inbound cache & IP shield** | Eligible ACKs on established sockets mint `map_allow` (5-tuple) **+ `map_allow_ip` inbound IP shield** (raises the SYN pass limit 15→40 PPS & exempts `HALF_SYN`; does not exempt `PORT_SCAN`/`JUNK_PORTS`/malformed/orphan/empty-close) | Open ports mint `map_allow` (5-tuple) + per-IP `udp_id` token only; **never grants an IP shield** | **Never cached & never grants an IP shield** (no L4 ports; caching would bypass per-`type`/`code` rules such as drop ping + allow PMTUD) |
| **Outbound bypass** | Eligible TCP socket matches can refresh a 60 s `outbound` shield. The special SYN+ACK retransmission return skips refresh. | Connected UDP can refresh the shield. Unconnected UDP (`[unconn]`) uses `cgroup_skb/egress` 4-tuple tracking with optional per-flow soft cap and grants no shield. | No TCP/UDP bypass. In allowlist mode allow PMTUD before the final DROP (IPv4 type 3 code 4, IPv6 type 2). |
| **Kernel `sock_ops` & socket check** | `sock_ops` (SYN refund, empty or short-reply close, outbound warm-up) + `bpf_skc_lookup_tcp` (orphan ACK budget + SYN cookie) | No `sock_ops`; `bpf_sk_lookup_udp` checks host listener existence (closed ports feed `PORT_SCAN`) | **Not applicable** (no transport socket or port state; does not feed `PORT_SCAN`) |
| **Shared state** | TCP and UDP share source bans, `PORT_SCAN` history and `map_abuse` scores within each family. | New or extended automatic bans revoke both TCP shields and UDP `udp_id`. | Stage 2 source bans also cover ICMP. `icmp_type` and `icmp_code` use numeric values. Use `dst_ip` or `dst_ip6` for family-specific rules. |

## TCP Handshake Policy

A pure SYN has `SYN=1` and `ACK`/`RST`/`FIN` clear. Stage 5 and the fast path apply the following checks to pure SYNs and AccECN/SYN+ACK replies.

| Check | Trigger condition | Action / score |
|---|---|---|
| **Zero window / spoofed sport** | Pure SYN with `window == 0` or `sport` in `TCP_SYN_SPOOF_SPORTS` | Drop (`TCP_BAD_SYN`) + immediate junk ban (unless trusted/non-blockable) |
| **MSS & option framing** | Missing MSS, malformed option length, SACK data blocks, or `MSS < 256` B (normal internet MSS is `1220–1460` B) | Drop (`TCP_BAD_SYN`) + `+3` abuse score |
| **Modern TCP options** | `ENABLE_TCP_SYN_MODERN_OPTS` on (default) and no WScale, SACK-Permitted, Timestamps, or recognized TFO option | Drop (`TCP_BAD_SYN`) + `+3` abuse score (unknown well-framed options are skipped) |
| **SYN with payload** | Pure SYN carrying data without a recognized TFO cookie (cookie request alone does not allow data; kernel authenticates cookies) | Drop (`TCP_SYN_DATA`) + `+3` abuse score |
| **SYN+ACK reflection / bad AE+ECE** | `SYN+ACK` reaching Stage 5 on privileged port `< 1024` (except 53), or `AE=1 && ECE=1` | Drop only (`TCP_SYNACK_REFLECT` / `TCP_BAD_CWR`) |
| **Socket-gated `SYN+ACK` / AccECN** | Eligible `SYN+ACK` on any local port | `SYN_SENT` can refresh the shield. Retransmits on an owned `ESTABLISHED` socket pass without refreshing or logging. Remaining SYN+ACKs drop before rules by default |

#### TCP Scan & Abuse Coverage

| TCP Scan / Abuse Pattern | Common Tools / Traits | Defense Mechanism |
|---|---|---|
| **Malformed flags** (NULL / FIN / Xmas / SYN+FIN / SYN+RST) | `nmap -sN/-sF/-sX` | **Stage 5 drop** (`TCP_SYN_COMBO`, `TCP_NULL_SCAN`, `TCP_STEALTH_SCAN`, `TCP_BAD_FLAGS`) |
| **Raw-socket / malformed SYN** (missing MSS/modern opts, `MSS<256`, spoofed sport) | `masscan`, `zmap`, `hping3`, botnets | **Stage 5** — `+3` abuse score (spoofed source ports ban immediately) |
| **Half-open SYN scan** (SYN without completing handshake) | `nmap -sS` | Stage 5/7 can request junk bans or record closed ports. With active `sock_ops`, eligible listener SYNs under cache caps with positive `allow_time` can score +2 once per 3 s. The SYN itself is never cached. |
| **Connect / empty-close probe** (handshake then 0-byte close) | `nmap -sT`, port liveness probes | **`sock_ops`** — `ENABLE_ABUSE_EMPTY_CONN` can add `+2` for `rx==0` every 2s. See the deferred ban below. |
| **ACK / Window scan & orphan floods** | `nmap -sA/-sW/-sM`, spoofed ACK/RST floods | **Stage 7** — `bpf_skc_lookup_tcp` (100 PPS global ACK pass budget; excess & non-ACK orphans drop and can score `+2` abuse) |
| **SYN+ACK reflection & SYN floods** | Reflected SYN+ACK, bad AccECN, SYN floods | **Fast Path A + Stages 5/7** — Rejects SYN+ACKs that fail outbound verification, with global 1.5k PPS + per-IP 15/40/200 PPS + SYN cookie awareness |
| **Bad SNI / WAF / `return 444` rejections** | Cert/Host scanners hitting NGINX/proxy | **`sock_ops`** — `acked <= 16 B` can add points. A later eligible packet may trigger a ban. |
| **L7 brute-force / slow app abuse** (valid handshake + `>16 B` reply) | SSH password brute-force, HTTP 404 scans, Slowloris | **L7 boundary** — Handled by `sshd`/NGINX + `Fail2Ban`/`CrowdSec` via `return 444`, `iptables DROP` (`HALF_SYN`), or `xdpfw-add -m 2` |

## UDP 443 and QUIC

By default (`ENABLE_QUIC_PREFILTER`), Stage 6 checks the first header on `QUIC_UDP_PORTS` (default UDP 443) **after outbound lookup and before cache lookup and rule evaluation**. If the port also carries other non-standard UDP protocols (such as WireGuard, Hysteria2, or TUIC), adjust `QUIC_UDP_PORTS` or disable `ENABLE_QUIC_PREFILTER` in [`src/common/config.h`](../src/common/config.h). Must also be disabled when turning off `ENABLE_UDP_JUNK_FILTER`.

This is a coarse screen based on RFC 9000 / RFC 9287 wire minimums:
* **Short headers** require a readable first byte and a reported UDP payload of at least 18 bytes. This screen does not authenticate the packet.
* **Long headers**: Must use QUIC v1 or v2; each Connection ID is capped at **20 bytes** (RFC 9000 limit); **Retry** packets are dropped (servers send Retry to clients, never vice versa); **QUIC bit grease** (RFC 9287 random fixed-bit flipping used by modern browsers to prevent middlebox ossification) is allowed.
* **Initial packets**: Must carry at least **1,200 bytes** of UDP payload (RFC 9000 mandatory client padding to prevent UDP amplification and probe PMTU; subsequent Initials may use a shorter server-issued DCID). Initials share the UDP handshake global budget (`QUIC_INITIAL_GLOBAL_MAX_PPS`, default `500 PPS`) with WireGuard Type 1 while sharing per-source handshake limits and bans with TCP pure SYNs, and neither consume nor create a tuple cache entry. The application still validates the handshake.

## UDP 51820 and WireGuard

By default, `ENABLE_WG_PREFILTER` runs a lightweight Stage 6 screen on `WG_UDP_PORTS` (default UDP `51820`) **after outbound lookup and before cache lookup and Stage 7 rules**:
* Accepts standard message types and wire lengths: Type `1` Handshake Initiation (`148 B`), Type `2` Handshake Response (`92 B`), Type `3` Cookie Reply (`64 B`), and Type `4` Transport Data / Keepalive (`>= 32 B`).
* The screen checks the first byte and length, leaving `payload[1..3]` unchecked. Passing does not establish protocol validity.
* Type `1` Handshake Initiation (`148 B`) triggers asymmetric cryptography and therefore follows the same Stage 7 UDP handshake path as QUIC Initial: it skips/never populates `map_allow`, shares per-source handshake limits and bans with TCP pure SYNs and QUIC Initials, and shares the `QUIC_INITIAL_GLOBAL_MAX_PPS` (`500 PPS`) global UDP handshake budget.
* Failure drops as `WG_INVALID` and can add +3 abuse points. Escalation can replace the reason with `ABUSE_STRIKE` or `ABUSE_STRIKE_FAILED`. For other formats on 51820, adjust `WG_UDP_PORTS` or disable `ENABLE_WG_PREFILTER`.

#### Why Stage 6 Screens Only QUIC (443) & WireGuard (51820)

| Top-Scanned Public UDP Ports | Current Handling | Why Not a Default Protocol Screen? |
|---|---|---|
| **161 (SNMP), 1900 (SSDP), 5060 (SIP), 389 (CLDAP), 11211 (Memcached), 137–138, 111, 1434, 5353, 5683, 623, 19, 69, 27015** | **Stage 6 `UDP_JUNK_PORTS`** (drop-only by default via `UDP_JUNK_BLOCK_TIME=0`; set `> 0` for 1-packet ban) | Already dropped unconditionally at Stage 6—stricter and cheaper than protocol parsing |
| **443 (QUIC) & 51820 (WireGuard)** | **Stage 6 `ENABLE_QUIC_PREFILTER` / `ENABLE_WG_PREFILTER`** | The checks validate selected fields and lengths. Other protocols on these ports may be dropped. |
| **53 (DNS) & 123 (NTP)** | Source-port amp in `UDP_AMP_PRIV_SPORTS` (for non-same-port `dport < 1024`); `dport` handled in Stage 7 | Scanners send valid standard queries (`ANY .`, NTP `monlist`) that pass header checks, and personal VPSes often run VPN/proxy tunnels on UDP 53; if unused, add `53`/`123` to your own `UDP_JUNK_PORTS` or Stage 7 DROP (host outbound DNS/NTP replies stay unaffected via `cgroup_skb/egress` 4-tuple tracking) |
| **500 / 4500 (IKE) & 1194 (OpenVPN)** | Handled in Stage 7 (`PORT_SCAN`) | IKE scanners send valid ISAKMP headers (and Stage 3 already drops ESP); modern OpenVPN `tls-crypt` encrypts headers completely, so stateless screening would break valid clients |

## ICMP / ICMPv6 Defense Policy

Stage 4 enforces per-source ICMP limits (20 PPS) before separate global Echo and Error/PMTUD budgets (200 PPS each), skipping both for `map_trusted_ip*` sources. Stage 7 applies dynamic rules.

| ICMP Scan / Attack Pattern | Common Tools / Traits | Coverage & Mechanism |
|---|---|---|
| **Non-standard type discovery** (Timestamp `13`, Address Mask `17`, Info `15`, Redirect `5`) | `nmap -PP` / `-PM` bypassing ping-only blocks | **Dropped (Stage 4)** — Strict RFC whitelist (`0/8/3/11/12` for IPv4; valid NDP `134–136`, `1–4`, `128/129` for IPv6); all other types drop as `ICMP*_INVALID` |
| **ICMP OS fingerprinting** | `nmap -O`, `Sing` (Echo with `code != 0` or IPv4 options) | **Dropped (Stage 4)** — Rejects IPv4 options (`ihl != 5`) and enforces `code == 0` on Echo |
| **Ping sweep (host discovery)** | `nmap -PE`, `fping` | **Configurable (Stage 7)** — Place a non-blocking (`block_time = 0`) `icmp_type = 8, icmp_code = 0` (`128` for IPv6) DROP before your ICMP ALLOW to stay silent while preserving PMTUD |
| **Ping flood / Ping of Death** | High-rate Echo floods, oversized fragmented ICMP | **Stage 1 + 4** — Fragment checks, shared 20 PPS per source (drop only by default) before separate 200 PPS global buckets for `ICMP_ECHO_RL` and `ICMP_ERR_RL`. |
| **Smurf broadcast/multicast amp** | Spoofed Echo targeting broadcast/multicast | **Dropped (Stage 1 + 4)** — Rejected by bogon/multicast/broadcast and `my_ips` checks |
| **Forged ICMP errors / fake PMTUD** | Spoofed `type 3/11` teardown or tiny-MTU attacks | Stage 4 checks quoted source and protocol, including IPv6 Fragment Header 44. Nonzero port checks apply to TCP/UDP with IPv4 `ihl == 5` or direct IPv6 TCP/UDP. Source limit 20 PPS runs before the 200 PPS Error bucket. |

## Handshake Rate Limits (TCP SYN, QUIC Initial & WireGuard Type 1)

By default, pure TCP SYNs and UDP handshakes (QUIC Initial and WireGuard Type 1) reaching Stage 7 first **share per-source counters and bans** across destination ports, then check separate per-protocol, per-family one-second global budgets (IPv4 and IPv6 isolated so floods in one protocol cannot starve another). Packets exceeding per-source limits drop or attempt a ban immediately without consuming the global budget:

| Handshake type | Per-source budget | Global 1-second budget (IPv4 & IPv6 isolated) |
|---|---|---|
| Pure TCP SYN | Shared across protocols | `1,500 PPS` (`TCP_SYN_GLOBAL_MAX_PPS`) |
| QUIC Initial | Shared across protocols | Shared UDP `500 PPS` (`QUIC_INITIAL_GLOBAL_MAX_PPS`) |
| WireGuard Type 1 | Shared across protocols | Shared UDP `500 PPS` (`QUIC_INITIAL_GLOBAL_MAX_PPS`) |

The combined per-family ceiling stays at `2,000 PPS`; per-source limits depend on whether the source holds a valid shield:

| Source at the time of the check | Drop only | Attempt a 300-second base source ban |
|---|---|---|
| Without a valid IP shield | 16–40 PPS | Above 40 PPS |
| With a valid IP shield | 41–200 PPS | Above 200 PPS, overriding the shield |

For example, 10 pure SYNs and 6 Initials in one source window exceed the 15 PPS unshielded limit. Other policies can still drop or ban a source. With `ENABLE_PERCPU_LRU`, per-CPU rate accounting applies across the handshake, ICMP (global/per-IP), orphan TCP ACK budget, and Stage 7 `map_ip_stats`/`map_flow_stats` counters (scaling effective global caps by CPU count); `map_outbound_udp_peer`, scan, and abuse scores remain shared.

## Rate Rules and Cached Traffic

### Rate-Limit Scope by Traffic Class

XDP runs on ingress. The UDP egress hook observes local transmissions and always returns 1.

| Traffic class | Subject to Stage 7 `ip_*` / `flow_*` rules? | Effective rate-limiting path |
|---|---|---|
| **Explicit `src_ip`/`src_ip6` ALLOW** (placed before rate DROPs) | **No** | A first matching rate-free source ALLOW ends the scan. Ordinary counters have already been updated. |
| **Uncached inbound** | If it reaches the ordinary scan | Flow keys use source address, both ports and protocol, excluding destination address. |
| **Cached inbound** | Valid hits skip rules | No sliding expiry. Expiry or generation mismatch misses without immediate deletion. Invalid grants or IDs, skipped lookups and excesses also lead to rescans. Excess evicts a checked tuple. |
| **Outbound TCP & connected UDP replies** | **No (bypassed)** | Fast-pathed via `ALLOW_OUTBOUND` without updating inbound rate counters or scanning Stage 7 rules |
| **Unconnected UDP replies** | **No (bypassed)** | Fast-pathed via `ALLOW_OUTBOUND_UNCONN` on `cgroup_skb/egress` 4-tuple hit, with optional drop-only per-flow soft cap (`map_flow_stats*`, `UDP_UNCONN_SOFT`). |

### Cache Soft Caps & Rule Ordering

* **Rate window** — Each 1-second window includes the current packet. BPS counts bytes including headers, capped at 65,535 per frame. RX totals use the full `bpf_xdp_get_buff_len(ctx)`.
* **Headroom for downloads & NAT**: Default cache soft caps are `20,000 PPS / 100 Mbps` per flow and `30,000 PPS / 200 Mbps` per IP. High-speed VPS → client downloads (e.g. 1 Gbps) can still generate `20,000–40,000 PPS` of inbound TCP ACKs despite low ingress BPS—leave PPS headroom in `ALLOW_CACHE_MAX_*_PPS` and custom `flow_pps`/`ip_pps` rules. Verified outbound TCP and connected UDP replies bypass inbound counters entirely.
* **Dynamic cache caps (`map_cache_caps`)**: At policy publication, the loader and CLI compute per-protocol (TCP/UDP) eviction thresholds independently per dimension as the minimum of the compile-time ceiling (`ALLOW_CACHE_MAX_* + 1`, when nonzero) and the lowest positive rate threshold among live enabled DROP rules, publishing them in dual-bank `map_cache_caps` synchronized with `map_policy`. Setting a compile-time `ALLOW_CACHE_MAX_*` to `0` disables only that compile-time ceiling without disabling dynamic thresholds derived from active DROP rules. Dynamic thresholds evict the 5-tuple back to Stage 7 and suppress re-caching while over limit, whereas inbound IP shield revocation triggers only when exceeding the compile-time `ALLOW_CACHE_MAX_IP_*` safety ceiling.
* **Suggested order** — Rate-free source ALLOW → rate DROP → service ALLOW → PMTUD ICMP → catch-all DROP. Start with `block_time = 0`. A positive value requests a source-wide ban even for a flow match.

### Outbound Bypass & Service Ports

Outbound bypass requires neither a fixed `OUTBOUND_PORT_MIN..MAX` ephemeral range nor tuning `net.ipv4.ip_local_port_range`:

* **Dual-bank dual-stack service port bitmaps (`map_service_ports`)**: The loader and CLI derive four 16 KiB bitmaps from the rules reachable in each address family after dead-rule pruning (slots `0..1` for UDP banks 0/1, slots `2..3` for TCP banks 0/1), flipping them atomically with `map_policy` generation. Explicit service ALLOW ports, unscoped wide ALLOW rules, and protocol/family pairs lacking a catch-all DROP (default PASS) are conservatively excluded, whereas source-scoped admin ALLOWs (`src_ip`/`src_ip6` without `dport`) do not exclude all ports. These bitmaps gate compatibility-mode UDP, cold enrollment of untracked UDP sockets, and the Stage 7 DROP outbound-shield exemption (TCP reply verification no longer consults them).
* **TCP (`map_outbound_tcp_peer`)**: `xdpfw_sockops` records active opens in `map_outbound_tcp_peer` (4-tuple → socket cookie, `OUTBOUND_TCP_PEER_MAX = MAX_ALLOW / 4`), skipping loopback (`127/8`, `::`/`::1`) to avoid peer-table churn and `STATE_CB` overhead. Established/closing replies require a live peer record, an active `sock_ops` hook in the loader's netns, and a matching socket state; initial `SYN+ACK` and `RST+ACK` packets match `SYN_SENT` before `ACTIVE_ESTABLISHED` fires. Passive opens clear stale owners, and `BPF_TCP_CLOSE` verifies the stored cookie before deleting the record.
* **UDP (`map_outbound_udp_peer`)**: In compatibility mode (`UDP_SOCKET_ID=0`), service ports are excluded; connected sockets pass on exact tuple match while unconnected sockets require a TX grant. In socket identity mode (`UDP_SOCKET_ID=1`, default on Linux ≥ 6.12 with BTF), both connected and unconnected UDP replies are verified against the live socket cookie and TX grant independently of service ports. The shared `map_outbound_udp_peer` LRU stores both endpoints and ports (`40 B`, or `48 B` with cookie) with a 30 s expiry lazily refreshed by `xdpfw_udp_tx` once half the TTL has elapsed.
* **UDP socket identity & passive peer isolation**: In identity mode, `xdpfw_udp_new` (`cgroup/sock_create`) creates per-socket `map_udp_passive` storage from birth, while `xdpfw_udp_rx` (`cgroup_skb/ingress`) records any remote `(ip, port)` delivered without a valid grant into a 64-bit bloom bitmap so inbound server requests can never turn a reply into an outbound TX grant. Loopback, unspecified, and multicast/broadcast datagrams are ignored without poisoning the bitmap, whereas unparseable external headers (IPv4 options/fragments, IPv6 extension headers, or truncated headers) fail closed (`~0ULL`). Passive bits persist across grant expiry (and a saturated bitmap blocks new grants on that socket); `map_passive_open` disambiguates naturally completed bits 0 and 63 from cold-start pending tags. Multi-member `SO_REUSEPORT` groups (`num_socks != 1`) fail the identity check (`SO_REUSEADDR` alone is unaffected). All three UDP hooks (`xdpfw_udp_tx`, `xdpfw_udp_rx`, `xdpfw_udp_new`) remain dormant until `map_udp_egress_active` is armed.
* **Cold enrollment & fallback**: Pre-existing sockets lacking `map_udp_passive` storage on non-service ports can enroll via TX during the 60 s startup window (`OUTBOUND_UDP_COLD_SEC`), and auto-bound client sockets (`SOCK_BINDPORT_LOCK == 0`, i.e., never bound to an explicit non-zero port) remain eligible even after that window. Whenever evidence is missing—such as an unavailable hook, LRU eviction, or NAT-translated tuples—packets fall through to ordinary Stage 7 inbound policy.

## Ban Lifetime, Abuse Scoring and Statistics

The default abuse counter (`map_abuse`) is separate from the port scan counter (`map_port_scan`) and accumulates TCP and UDP events per source IP across ports. The first valid strike opens a full scoring window (60 seconds under `balanced`); later positive strikes while still below threshold slide expiry to `now + window / 2` whenever less than half a window remains (zero-weight drains, cooldown rejections, refunds, and already-saturated retries do not slide it). Reaching the threshold attempts a base source ban across services, and thresholds/windows can be hot-reloaded via `abuse_profile` in `xdpfw.conf`:

| `abuse_profile` | Threshold | Window | Base ban | Escalation ladder (cap / quiet decay) |
|---|---:|---:|---:|---|
| `relaxed` | 14 | 60 s | 600 s (10 min) | `×2` (`10m → 20m → 40m → 80m → 2.7h`, cap `6h`; `-1` level / `12h` quiet) |
| `balanced` (default) | 10 | 60 s | 1,800 s (30 min) | `×4` (`30m → 2h → 8h → 32h → 3d`, cap `72h`; `-1` level / `24h` quiet) |
| `strict` | 6 | 120 s | 3,600 s (1 h) | `×4` (`1h → 4h → 16h → 64h → 7d`, cap `168h`; `-1` level / `24h` quiet) |

* **Saved shield policy across retries**: Reaching the threshold records the triggering event's shield policy, so later strikes or the Stage 7.5A unified pending-ban drain cannot escalate shield-override privileges beyond that original event. Failed ban writes preserve both the score and those saved flags; if a refund drops the score below threshold, the next threshold-reaching strike re-establishes the shield policy (see [hotspot callchains](hotspot_callchains.md) for the internal bit layout).
* **Hot-reload behavior**: Changing `abuse_profile` leaves active bans intact. Reloading to a stricter threshold (e.g. `balanced` → `strict`) clears pending strike tallies and cooldowns in `map_abuse`/`map_abuse6` (preserving `ban_hist` escalation history and deleting entries only when `ban_hist == 0`) after committing rules and before lowering the threshold, preventing instant bans on pre-existing lower scores; if clearing either abuse map fails or cannot finish, the loader aborts and rolls back policy maps (already-cleared tallies are not restored). Keeping or relaxing the threshold retains existing windows and tallies (e.g. `strict` → `relaxed` keeps the prior 120 s window).
* **Shared escalation (`ban_hist`)**: With `ENABLE_ABUSE_STRIKES`, `abuse_profile` also aligns base durations for new `PORT_SCAN` and enabled `JUNK` bans, and drives per-source automatic ban escalation within each address family (triggers share escalation history while keeping their own base durations, decaying lazily in 10-minute ticks from the previous ban's expiry). Stage 7 explicit `FILTER_DROP` rules keep their configured `block_time` without escalating.
* **IPv6 `/64` prefix aggregation**: With `ENABLE_IPV6_PREFIX64_TRACKING` on by default, `map_abuse6`, `map_port_scan6`, `map_syn_rl6`, and `map_icmp_rl6` aggregate by `/64` prefix so suffix rotation cannot reset scores or limits—meaning addresses within the same `/64` share abuse points, saved shield flags, cooldowns, refunds, escalation history, `/128`-triggered explicit-allow refunds or shielded scan clears, and pending-ban drains (which install the `/128` ban on whichever address in the `/64` next hits Stage 7.5A)—while `map_block6` and shields stay `/128` (commenting out the macro reverts all four maps to `/128`).

| Event | Strike score | Escalation history (`ban_hist`) |
|---|---|---|
| Score window expires | Reset | Preserved |
| SYN / empty-close refund | Reduced accordingly | Preserved |
| `ABUSE_STRIKE` ban applied | Cleared | Updated and preserved |
| Existing ban covers request (`BLOCK_ALREADY_APPLIED`) | Cleared (`ABUSE_STRIKE`) | Not escalated further |
| Ban write fails | Preserved | Not escalated |
| Manual ban / unblock (`xdpfw-add` / `xdpfw-del -m 2`) | Deleted | Deleted |
| Ordinary rule reload | Preserved | Preserved |
| Tightening `abuse_profile` threshold | Cleared | Preserved |
| Relaxing `abuse_profile` threshold | Preserved | Preserved |
| LRU eviction | Lost | Lost |
| Service restart | Not restored | Approximated from restored long-lived bans |

`preserve_blocks` does not persist full strike scores or escalation history; on startup `seed_escalated_levels_from_blocks()` scans the full restored `map_block`/`map_block6` tables and infers initial levels from remaining durations of temporary bans exceeding the base ban duration (under IPv6 `/64` aggregation, multiple addresses in the same `/64` merge by keeping the highest inferred level, breaking ties with the latest expiry tick).

### Scoring & Exemption Summary

| Signal | Weight / trigger | Cooldown & refund | Exempted / skipped when |
|---|---|---|---|
| **Malformed packet** (Stage 5/6: bad/optionless SYN, non-TFO SYN+Data, invalid QUIC/WG) | `+3` | None / non-refundable | Non-blockable source, trusted source `map_trusted_ip*`, and active **outbound** IP shield (**not** bypassed by inbound-only shields; the offending packet itself is still dropped) |
| **Dropped orphan TCP** (Stage 7, ineligible for or over the global ACK budget) | `+2` | None / non-refundable | Non-blockable or trusted source, explicit `src_ip`/`src_ip6` ALLOW, active **outbound** IP shield, or ACK passed under global budget (**not** bypassed by inbound-only shields) |
| **Half-open pure SYN** (Stage 7 listened port on positive-TTL ALLOW within cache limits) | `+2` | 3 s cooldown; `PASSIVE_ESTABLISHED_CB` refunds up to `2` | Non-blockable or trusted source, live IP shield, explicit `src_ip`/`src_ip6` ALLOW, `allow_time = 0`, or `sock_ops` inactive |
| **Empty / short-reply close** (`sock_ops` `BPF_TCP_CLOSE`: `rx == 0` or `acked <= 16`) | `+2` | 2 s cooldown; real-exchange close refunds up to `2`; threshold revokes inbound shield & `udp_id` | Non-blockable or trusted sources (`map_trusted_ip*`). Shields do not exempt. Explicit source ALLOW at Stage 7.5 attempts to refund accumulated empty-close points. |
| **Port scan (`PORT_SCAN`)** (separate LRU: ≥ 3 distinct eligible destination ports in 600 s, last 2 remembered) | `3` strikes → ban attempt | No refund; single-port or 2-port alternation does not advance | Non-blockable or trusted source, active **outbound** IP shield (non-pure-SYN packets only; pure SYNs ignore outbound shields), explicit `src_ip`/`src_ip6` ALLOW, or DROP with `src_ip`/`src_ip6`/rate/`block_time > 0` (**not** bypassed by inbound-only shields) |

### `sock_ops` Callback Details

* **Passive handshake refund (`BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB`)**: Refunds up to one pending SYN charge (2 points by default) for the source IP (IPv4-mapped IPv6 peers use the IPv4 score). Leaves malformed/orphan points, the scoring window, and the SYN cooldown unchanged. Never grants a cached flow or IP shield. Set `ABUSE_WEIGHT_HALF_SYN` to zero in `src/common/config.h` to disable just half-SYN scoring without disabling the other `sock_ops` features.
* **Passive close (`BPF_SOCK_OPS_STATE_CB` → `BPF_TCP_CLOSE`)** — By default `bytes_received == 0` or `bytes_acked <= 16` adds `+2` at most once per source every 2s. A real exchange refunds up to 2 pending close points. At threshold the callback revokes inbound trust and `udp_id`. A later eligible packet reaching Stage 7.5A may install the ban if the score still qualifies.
  * Short replies and health checks can also qualify. The callback cannot identify a specific application rejection. Set `ABUSE_EMPTY_CONN_MAX_ACKED=0` to count only zero-receive closes or `ABUSE_WEIGHT_EMPTY_CONN=0` to disable close scoring. `bytes_received` describes data received by the local socket. `bytes_acked` measures local data acknowledged by the peer. A client can send a request and still meet the short-reply condition. Check normal response sizes and probe behavior before tuning. Idle-open L7 slot-holding attacks (Slowloris) do not trigger `BPF_TCP_CLOSE` until the application times them out and should be bounded by your server's header timeout and per-IP connection limits (e.g. Nginx/Caddy).
* **Outbound shield warm-up (`BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB`)**: Refreshes the peer's outbound IP shield when the host completes an active outbound TCP handshake. Peer tracking remains enabled with bypass even if the shield is off. Passive opens clear stale owners. Close checks the stored cookie before deleting the record.

Scoring does not emit a log for each point—each counted packet has one final verdict. For example, under the default `balanced` profile, four invalid QUIC datagrams from a new eligible source within one window produce three `QUIC_INVALID` drops under UDP and one `ABUSE_STRIKE` drop under FILTER on successful escalation; if the ban write fails, the source enters a ~250 ms retry backoff (`ABUSE_STRIKE_FAILED`) while the current score window remains active and at threshold.

### `block_time` / `allow_time` Interaction Matrix

The ALLOW rows describe ordinary service rules. Explicit source ALLOW (IPv4 or IPv6 prefix length above zero, and no rate-limit condition) returns early in Stage 7.5, skipping socket checks and retaining NORMAL. Other cache conditions still apply.

| Rule setting | Caching & shields | Automatic guards triggered / skipped |
|---|---|---|
| DROP, `block_time > 0` | Requests a source ban unless non-blockable or trusted without a source-specific DROP. Inbound shields do not protect. Outbound shields apply only to TCP/UDP other than pure SYNs on non-service ports (`!is_service_port_bank`) within cache caps. | Skips `PORT_SCAN`. With `log = true`, new or extended bans request immediate logging. |
| DROP, `block_time = 0` | Drop-only, no direct ban | Feeds `PORT_SCAN` for L4 packets when no `src_ip`/`src_ip6` or rate condition is set; `log = true` is sampled at most once per second per rule |
| ALLOW, `allow_time > 0` (TCP/UDP) | Within caps, eligible TCP ACKs without SYN/RST/FIN can mint `map_allow` and an inbound shield. UDP can mint `map_allow` and `udp_id` only. | Ordinary socket guards require established TCP for caching and check UDP listeners when scan tracking is enabled. Valid hits skip rules. |
| ALLOW, `allow_time = 0` | No `map_allow` cache and no inbound shield | Skips `HALF_SYN`. Ordinary guards still apply unless explicitly exempt. |

### Source trust and packet exemptions

* **Per packet** — `RULE_IS_EXPLICIT_SRC_ALLOW` requires the first match to be a `src_ip` or `src_ip6` ALLOW without rate conditions. Even zero is a rate condition. At Stage 7.5 it attempts an empty-close refund and retires stale pure-SYN tuples when enabled, then skips handshake limits, pending bans, socket checks, scan, orphan and half-open handling. Eligible caching can still follow in NORMAL mode.
* **Per address** — The loader and CLI derive `map_trusted_ip` and `map_trusted_ip6` from enabled, non-pruned rules. A source ALLOW without positive rate thresholds can confer trust across ports even with destination restrictions or `allow_time = 0`. Trust skips Stage 4 per-IP and global ICMP rate limits (neither counting, dropping, nor triggering `ICMP_IP_RL` bans), suppresses new abuse and scan strikes, automatic `block_src{4,6}_with_log` bans and generic DROP bans. It does not grant PASS, cancel existing bans, waive Stage 7 per-IP/flow rate checks or override source-specific DROP. `filter_has_rate_cond` checks positive thresholds. A zero field therefore permits trust candidacy but prevents the per-packet exemption above.
* **Resolution** — IPv4 normalizes `/1`–`/32` and IPv6 normalizes `/1`–`/128` (both skip `/0`), with the first recorded entry per prefix winning: ALLOW records `1`, unconditional source-only DROP (no destination, protocol, rate, length, TTL, or TOS constraints) records `0`, an earlier covering DROP prevents a later ALLOW entry, and both families use longest-prefix LPM trie lookup.

### Port Scan Policy & Ban Concurrency

The default scan policy attempts a 1,800-second base ban on an eligible, untrusted peer after three distinct destination ports in a 600-second window, always ignoring inbound shields and—when the triggering packet is a pure TCP SYN—ignoring outbound shields as well (aligned with `abuse_profile`). The counter remembers only the last two ports that earned a strike. Repeated traffic to one port alone (or alternating between two ports) cannot reach the threshold. Eligible probes of closed host ports can also earn strikes on the allow path. TCP and UDP share the same destination port history. Scan bans use `PORT_SCAN` and `PORT_SCAN_FAILED` under FILTER with an exact 250 ms retry backoff within the active scan window (`now <= expire`). Only two ports are remembered even at higher thresholds. Once saturated, an eligible repeat can retry after backoff.

The two scores live in separate LRU maps per address family. Eviction can discard partial scores and escalation history. Concurrent packets can race on score updates, so thresholds are approximate under contention. A successful `ABUSE_STRIKE` ban clears its score while preserving `ban_hist` (or deletes the entry if no history exists). Ordinary rule reloads do not reset the score maps (only tightening `abuse_profile` flushes `map_abuse`/`map_abuse6`), and ban snapshots do not save strike scores or full escalation history.

Packets hitting an active ban drop before rule evaluation and leave the deadline unchanged. Concurrent automatic requests keep the longer deadline or an existing permanent ban. An explicit manual ban can replace either. After expiry, a new violation can start another ban before GC removes the old entry.

The `map_ban_guard` owner publishes the deadline and retires UDP admission and both IP grants before releasing the guard. Dynamic DROP rules with positive `block_time` and extreme handshake rates can revoke grants even if the block write fails while holding the guard. A writer that cannot acquire the guard never revokes grants.

### Automatic IPv4 `/24` & IPv6 `/64` Subnet Ban Escalation (Userspace)

* **Trigger & defaults**: Requires `ENABLE_IP_RANGE_DROP` and active `auto_subnet_ban_threshold` / `auto_subnet_ban_time` (default `-1` follows `abuse_profile` at `2×` single-IP `max_hours`: IPv4/IPv6 `relaxed` 32/8 & 12h, `balanced` 16/4 & 6d, `strict` 8/2 & 14d; `0` disables). Runs purely in userspace during IPv4/IPv6 `map_block*` GC (`apply_auto_subnet_bans()`, zero BPF overhead).
* **Four safety guardrails & pre-write confirmation**: When a `/24` or `/64` reaches `threshold`, it must pass four guardrails—non-blockable ranges, `my_ips`/`my_ip6s`, bidirectional `map_trusted_ip*` overlap, and active `map_allow_ip*` shields (outbound shields always veto; inbound-only shields raise confirmation to `2×threshold` for IPv4 `/24` only, not single-tenant IPv6 `/64`). After skipping permanent parents (`val == 0`) or exact temporary prefixes with `>= 50%` TTL left, `confirm_subnet()` re-queries sampled distinct IPs in `map_block*` right before writing to filter out entries expired, manually unblocked, or evicted across GC batches (per-key re-checks are not an atomic snapshot).
* **Projection, single-IP release & persistence**: Confirmed prefixes stage and commit via userspace sparse LPM projection (`stage_range()` → `commit_ranges()`, preserving independent deadlines for hidden temporary children and persisting `ranges` when `preserve_blocks = 2`). Redundant covered temporary single-IP bans (`0 < until <= subnet_deadline`) are released under `map_ban_guard*`, `blocks` refreshes under lock when `preserve_blocks = 2` and any IPs were released, and `[SUBNET_BAN]` / rollup accounting runs after releasing the lock. See [Userspace GC · Single-IP & `/24` / `/64` Ban Lifecycle](packet_flow.md#userspace-gc--single-ip--24--64-ban-lifecycle) for the full diagrams.

### Statistics Accounting

Cumulative logs include the entries restored at startup. For example, `Bans (total) total=160 restored=128 applied=32 cancelled=0` reports 128 restored entries plus 32 successful automatic ban writes since startup. The total counts both new bans and extensions; expiry and removal do not decrease it, so it does not represent the current active ban count.

* `Logs dropped` counts failed event reservations in the 256 KiB ring buffer, excluding intentional sampling. It follows total or delta mode.
* `restored` counts IPv4 and IPv6 entries successfully imported from the snapshot, including manual bans.
* `total` is `restored + applied`. Manual edits during this run, exemptions, failed writes and cancelled requests do not increase it. In per-second mode (`stats_per_second = true`), `Auto bans (delta)` reports only changes to `applied` and `cancelled` over the reporting interval.
* `applied` counts new bans and extensions. A concurrent request covered by an existing deadline still counts as a packet drop and skips the ban write/event.
* `cancelled` is retained as a `0`-valued compatibility counter in `[STATS]` / `[ROLLUP]` logs.
* `busy`, `full` and `error` report contention, capacity/allocation failures, and other write errors.

## Key Data-Plane Engineering Highlights

* **Double-buffered rule banks (`map_filters` / `map_policy`)**: Both `map_filters` and the per-CPU `map_filter_stats` allocate `2 * MAX_FILTERS` slots (`MAX_FILTERS` per bank), with `map_filters` and the single `map_policy` selector marked `BPF_F_RDONLY_PROG` while the data plane updates the counters. Every publication delta-syncs trusted sources against live map keys and values; only when the compiled rule table changes does userspace populate the inactive bank, clear its rule stats, and atomically flip `map_policy` generation; a `policy_generation()` mismatch across the scan drops as `POLICY_SWITCH` before deferred or ordinary actions, while a mismatch at the final cache check only skips insertion.
* **O(1) instant cache revocation & ABA-free tokens (`map_ban_guard`, `udp_id`, `ALLOW_GENERATION_BUSY`)**: `map_ban_guard` is a non-LRU `BPF_MAP_TYPE_HASH` so per-IP ban serialization locks can never be evicted mid-update. UDP flows bind to a monotonically increasing 64-bit per-source `udp_id` token (preventing same-generation ABA reuse), while TCP grants use an `ALLOW_GENERATION_BUSY` sentinel with acquire/release ordering. On a new or extended automatic ban, `revoke_banned_peer()` deletes the `map_allow_ip`/`map_allow_ip6` entry and zeroes the peer's `udp_id` field (stored inside `map_ip_stats`/`map_ip6_stats` on default shared builds, or in standalone `map_udp_id`/`map_udp_id6` under `ENABLE_PERCPU_LRU`), invalidating every cached 5-tuple for that peer in O(1) without scanning `map_allow`.
* **Quoted ICMP error header checks**: Stage 4 inspects the quoted inner IP/L4 header inside ICMP errors (IPv4 `type 3/11/12`, IPv6 `type 1–4`), validating the inner source address and protocol (also allowing IPv6 Fragment Header `44`) and requiring nonzero TCP/UDP ports for IPv4 without IP options (`ihl == 5`) and direct IPv6 TCP/UDP. These are stateless consistency checks and cannot cryptographically authenticate the error message.
* **`.rodata.cfg` JIT constant folding & hot-port fast paths**: Up to 4 local IPv4/IPv6 addresses and ARP/NDP switches are frozen in `.rodata.cfg` for zero-lookup JIT constant folding (falling back to a read-only overflow hash only beyond 4 addresses). `HOT_TCP_PORTS` (`80`/`443`/`8443`) and `HOT_UDP_PORTS` (`443`/`8443`) short-circuit past `JUNK_PORTS` lookups, and `is_udp_amp_port()` folds a compile-time upper port bound so higher ports skip the out-of-line lookup entirely.
* **Conntrack-free SYN cookie awareness with deferred trust**: During SYN floods with kernel SYN cookies active, the handshake's third ACK still matches a `BPF_TCP_LISTEN` socket at XDP. `bpf_tcp_check_syncookie()` permits valid cookie ACKs through to the stack, but *intentionally withholds* `map_allow` and IP shields until a subsequent ACK observes `BPF_TCP_ESTABLISHED`—preventing unestablished spoofed packets from minting trust. This check belongs to the ordinary inbound socket guard.
* **Dual-stack IPv4-mapped IPv6 (`::ffff:a.b.c.d`) attribution & `xdp_frags` length**: When an IPv4 client hits a dual-stack `[::]` listener, `sock_ops` strips `::ffff:` and routes scoring/shields to the IPv4 maps (`map_abuse`/`map_allow_ip`) so IPv4 offenders cannot evade `sock_ops` escalation (reading `remote_ip4` and `remote_ip6[3]` at fixed context offsets so normalization stays verifier-safe even when `ENABLE_IPV6` is disabled). Frame byte counters use `bpf_xdp_get_buff_len(ctx)` across linear and paged `xdp_frags` buffers.

## Map Sizing & BPF Internals

### Map Sizing & `MEM_TIER`

Start with shared counters and measure on the deployment host. Per-CPU rate maps (`ENABLE_PERCPU_LRU`) multiply value storage by the number of possible CPUs and change rate-limit semantics. Compare `memlock` in map FD information under `/proc/<loader-pid>/fdinfo`, counting each map ID once. Use `make MEM_TIER=auto|1g|2g|4g|high` (`auto` selects `1g` on hosts with `≤ 1.5 GiB` RAM) for general sizing and `block_max_entries` / `block6_max_entries` for the ban LRUs. Reducing capacity can evict active entries sooner. When `ENABLE_ALLOW_CACHE` is disabled, the two tuple maps request one entry each for CLI compatibility; IP shields retain their normal capacity. (This document highlights core architectural maps; see [`src/xdp/utils/maps.h`](../src/xdp/utils/maps.h) and [`docs/codebase.md`](./codebase.md) for the complete map list.)

### XDP Attach Modes

The default attach order is native (DRV), then generic (SKB) if native fails. `--skb` starts directly in generic mode. `--offload` tries hardware first, then native and generic modes. Hardware support depends on the driver, maps and helpers. `strict_attach = true` requires success on each target interface and still permits mode fallback. The loader warns via `log_msg()` on automatic SKB fallback (with the native failure errno) and remembers each interface's mode for detach.

### BPF Loop Selection

The [`Makefile`](../Makefile) requires Linux 5.18 or newer (`BPF_CPU=v4` targets Linux 6.6+ and Clang 18+), and the instruction set and rule loop are independent build choices. Object BTF describes global helper signatures, while the kernel BTF requirement below applies to UDP socket identity, `bpf_for` loop support and `xdpfw-trace` packet capture (`xdp_capture.o` CO-RE relocations, overridable with `--btf PATH`):

| Target kernel | Build settings for the rule scan |
| --- | --- |
| 6.6+ with kernel BTF | Defaults use `BPF_CPU=v4` and `USE_BPF_FOR`. |
| 6.4–6.5 with kernel BTF | Use `BPF_CPU=v3` and keep `USE_BPF_FOR`. |
| 5.18–6.3 or no readable `/sys/kernel/btf/vmlinux` | Disable `USE_BPF_FOR` in [`src/common/config.h`](../src/common/config.h) and keep `USE_NEW_LOOP` for `bpf_loop()`. Use `BPF_CPU=v3` below 6.6. |

Clang 21+ targeting v4 can emit native acquire/release operations (`Makefile` blocks `Clang >= 21` + `BPF_CPU=v4` on Linux `< 6.15` by default). For older kernels or JITs without that support, define `DISABLE_BPF_ACQ_REL` in `src/common/config.h` or build for `BPF_CPU=v3`.

When both macros are defined, `bpf_for` takes precedence. Disabling both selects a plain bounded loop. The pure SYN option parser also uses `bpf_loop()` independently of the rule scan. Check the actual build on the deployment kernel.

Verified outbound replies return before Stage 2. Inbound cache hits also skip the rule scan. For other traffic the scan stops at the first match, the first unset slot or `MAX_FILTERS`. Preserve rule priority when ordering frequent matches.

### Filter & LibBPF Logging

The default build sends events through a 256 KiB ring buffer. A rule's `log` flag controls its own events. Independent defenses such as scan and abuse bans can still produce events with all rule logging flags off.

* Cache hits skip rule logging. A newly cached TCP admission can log immediately. Other eligible ALLOW events, including UDP cache fills, are sampled at most once per second per rule slot.
* Soft rule drops (`block_time = 0`), shielded drops and drops from non-blockable or `map_trusted_ip*` trusted sources share one sample per second per rule slot across IPv4 and IPv6. Failed ban writes have a separate one-second window per slot. The outbound log cache (`map_outbound_log`/`map_outbound_log6`) is reserved for outbound bypass events.
* An existing sufficient ban suppresses duplicate ban events. Intentional sampling does not increment `Logs dropped`.
* On orderly shutdown or startup rollback, the loader attempts to detach XDP before draining queued events (bounded at 4,096 events). A forced kill (`SIGKILL`/OOM) can lose queued logs.
* There is no global log rate limit. Monitor disk usage on busy hosts. To disable event logging at build time, comment out `ENABLE_FILTER_LOGGING` in `src/common/config.h`.
* Start the loader with `-v 5` or higher to retain LibBPF diagnostics during load and attachment.
