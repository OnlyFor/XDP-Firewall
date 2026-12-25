> **English** | [简体中文](./zh-CN/architecture.md)

# Architecture & Packet Processing

This document describes the XDP packet pipeline, handshake/QUIC policies, caching and rate-limit interactions, abuse scoring, `sock_ops`, map capacities, and BPF internals.

Follow individual decisions in the [packet flow](packet_flow.md). Compare ban, cache and accounting paths in the [reverse call chains](hotspot_callchains.md).

## Packet Processing Pipeline

Packets are evaluated in order; the first drop or fast-path allow terminates processing:

| Stage | Scope & checks | Verdict / effect | Bypassed by `src_ip` ALLOW? |
|---|---|---|---|
| **Stage 0** | Ethernet & ARP (`ENABLE_ARP_FILTER`: RFC 826 sanity, target IP in `my_ips`) | Drop invalid/foreign ARP; pass valid ARP | No |
| **Stage 1** | L3 IPv4/IPv6 sanity (`TTL/HopLimit == 0`, LAND `src == dst`, RFC 791 reserved flag `0x8000`, wire `::ffff:0:0/96`, cross-family ICMP), bogons (`0.0.0.0/8`, `127.0.0.0/8`, src `>=224.0.0.0/3`, `::1`, `ff00::/8`), **all IP fragments**, local dst (`my_ips`/`my_ip6s`) | Drop only (never bans) | No |
| **Stage 2** | Active source ban (`map_block`/`map_block6`) & optional static IPv4 CIDR trie (`map_range_drop`) | Immediate `XDP_DROP` (read-only hot path) | No |
| **Stage 3** | L4 protocol whitelist (TCP, UDP, family ICMP only) | Drop other L4 protocols / IPv6 ext chains | No |
| **Stage 4** | ICMP/ICMPv6 bounds, RFC validation & NDP (gated by `ENABLE_ARP_FILTER` / `ENABLE_NDP_FILTER`: validates RFC syntax and drops foreign NS `135`; passes valid RA/NS/NA without cryptographic RA/NA anti-spoofing), dual-bucket global ICMP RL (Echo vs Error/PMTUD, 200 PPS each) | Pass valid NDP; drop invalid/over-limit ICMP | No |
| **Stage 5** | TCP bounds, IPv4 options, multicast/broadcast, zero port, `TCP_JUNK_PORTS`, `TCP_SYNACK_REFLECTION`, `TCP_SYN_SPOOF_SPORTS`, invalid flags, pure-SYN MSS/modern options & TFO data | Drop (TCP junk ports ban; invalid SYN options or non-TFO data can add `+3` abuse) | Drop: No; Auto-ban: Yes (`map_trusted_ip*`) |
| **Stage 6** | UDP bounds, IPv4 options, multicast/broadcast, zero port, `UDP_JUNK_PORTS`, `UDP_AMP_SPORTS`, `ENABLE_QUIC_PREFILTER` (UDP 443 QUIC v1/v2), `ENABLE_WG_PREFILTER` (UDP 51820 WireGuard) | Drop (UDP junk drop-only by default via `UDP_JUNK_BLOCK_TIME=0`; invalid QUIC/WG adds `+3` abuse) | Drop: No; Auto-ban: Yes (`map_trusted_ip*`) |
| **Fast Path** | Outbound sockets, unconnected UDP limits and valid 5-tuple cache entries within limits | Pass on hit, drop on port excess, defer unconnected UDP source or flow excess to Stage 7.2 | Only deferred decisions check explicit source ALLOW |
| **Stage 7** | Dynamic rules (`filters`, first match wins) → global & per-IP SYN/QUIC RL, per-IP ICMP RL → `sock_ops` pending ban drain → inbound TCP/UDP socket checks, `PORT_SCAN`, `HALF_SYN`, orphan TCP → `map_allow`/shield minting | `XDP_PASS` or `XDP_DROP` (with optional ban) | Yes (skips Stage 7 guards & refunds empty-close points) |

### Deployment Limits & Header Checks

The loader targets host-local services. An 802.1Q Ethernet VLAN tag still visible at XDP does not match the supported EtherTypes. Stage 3 accepts direct TCP, UDP and family-specific ICMP. GRE, ESP, SCTP and IPv6 extension header chains are outside this policy. A dynamic ALLOW cannot override an earlier drop. Check VLAN offload, tunnel endpoints and container port translation on the target host before enabling strict attachment (`strict_attach`).

Stages 4–6 validate ICMP, TCP and UDP header bounds even when their optional policy checks are disabled. Ethernet padding cannot satisfy a short IP payload. The default TCP and UDP prefilters reject IPv4 options, then multicast destinations and IPv4 limited broadcast, then a zero source or destination port. The first rejection determines the reason. TCP also drops optionless pure SYNs and requires a recognized Fast Open cookie for data on a pure SYN. The UDP check rejects a zero source port even though it is allowed by [RFC 768](https://www.rfc-editor.org/rfc/rfc768.html). These restrictions can affect specialized clients. With NDP filtering enabled, valid Router Advertisements, Neighbor Solicitations and Neighbor Advertisements exit in Stage 4. Other accepted ICMP packets reach rules without a tuple.

Stage 2 checks active bans before socket exceptions and cache hits. A ban applies to the source address across protocols in its family. Automatic writers share the per-address guard and only extend existing deadlines. A manual set can shorten a ban. GC rechecks the deadline under the guard. Startup imports into fresh maps before attachment. No live grants need revocation during that import.

**Why these prefilter defaults rarely cause false positives:**
* **Dropping all IP fragments + allowing PMTUD**: Modern internet TCP and QUIC rely on Path MTU Discovery (`DF=1`) and avoid mid-path IP fragmentation; meanwhile non-initial fragments lack L4 port headers and are a classic filter-bypass/reassembly-DoS vector. Because fragments are dropped in Stage 1, default-deny rulesets **must** allow PMTUD ICMP (IPv4 `type 3, code 4` Fragmentation Needed; IPv6 `type 2` Packet Too Big)—otherwise you hit an **MTU blackhole** where SSH connects or TLS handshakes succeed, yet large outputs (`ls`, images) stall.
* **Spoofed/amplification source ports (`TCP_SYN_SPOOF_SPORTS` & `UDP_AMP_PRIV_SPORTS`)**: Blocking TCP source ports like `80`/`443` only applies to **pure SYNs** (no `ACK`), whereas legitimate web replies always carry `ACK` and servers never initiate pure SYNs from port 80/443. Blocking UDP source ports `53`/`123` only applies when targeting a non-matching privileged port (`dport < 1024 && dport != sport`), so host-initiated DNS/NTP replies to `42000–43999` and symmetric NTP `123→123` pass untouched.

## TCP, UDP & ICMP Design Differences

Because each Stage 3 protocol has different statefulness and spoofing characteristics, protections are tailored per protocol:

| Aspect | TCP (stateful, verifiable handshake) | UDP (connectionless, spoofable source) | ICMP / ICMPv6 (control & diagnostics, no L4 ports) |
|---|---|---|---|
| **Stage 4–6 prefilters** | `TCP_JUNK_PORTS`, invalid flags, SYN+ACK reflection, `TCP_SYN_SPOOF_SPORTS`, pure-SYN MSS/modern options & TFO checks | `UDP_JUNK_PORTS`, `UDP_AMP_SPORTS` / `UDP_AMP_PRIV_SPORTS`, UDP 443 QUIC v1/v2 & UDP 51820 WireGuard header screens | Stage 4 bounds check, NDP (`ENABLE_NDP_FILTER`: passes valid RA/NS/NA, drops foreign NS), **dual-bucket global non-NDP ICMP RL** (`200 PPS` each: **Echo/info** `ICMP_ECHO_RL` vs **Error/PMTUD** `ICMP_ERR_RL` — v4 `type 3/11/12`, v6 `type 1–4` — so ping floods cannot starve PMTUD) |
| **Per-IP / handshake RL** | Pure SYNs (global 2k PPS + per-IP cold 15 / warm 40 / shield-revoke 200 PPS) | Only **QUIC Initial** (`>=1200 B`) shares the same global and per-IP handshake limits | Standalone `ENABLE_ICMP_IP_RL` in Stage 7 (`20 PPS` per IP, default `ICMP_IP_BLOCK_TIME = 0` drop-only; exempts NDP & explicit `src_ip` ALLOW) |
| **Inbound cache & IP shield** | Established flows mint `map_allow` (5-tuple) **+ `map_allow_ip` inbound IP shield** (raises the SYN pass limit 15→40 PPS & exempts `HALF_SYN`/orphan scoring; does not exempt `PORT_SCAN`/`JUNK_PORTS`/malformed/empty-close) | Open ports mint `map_allow` (5-tuple) + per-IP `udp_id` token only; **never grants an IP shield** | **Never cached & never grants an IP shield** (no L4 ports; caching would bypass `ICMP_IP_RL` and per-`type`/`code` rules such as drop ping + allow PMTUD) |
| **Outbound bypass** | Established/TIME_WAIT 4-tuple socket lookup grants **300 s `outbound` IP shield** | **Connected UDP**: 300 s `outbound` shield; **Unconnected UDP (`[unconn]`)**: **no IP shield**, bounded by Tier 1/2 rate limits | **Not covered** by TCP/UDP outbound bypass; in allowlist mode, allow PMTUD (`v4 type 3 code 4`, `v6 type 2`) explicitly before catch-all DROP |
| **Kernel `sock_ops` & socket check** | `sock_ops` (SYN refund, empty/444 close, outbound warm-up) + `bpf_skc_lookup_tcp` (orphan ACK budget + SYN cookie) | No `sock_ops`; `bpf_sk_lookup_udp` checks host listener existence (closed ports feed `PORT_SCAN`) | **Not applicable** (no transport socket or port state; does not feed `PORT_SCAN`) |
| **Cross-protocol defenses** | Shares Stage 2 `map_block`, cross-protocol `PORT_SCAN` (last 2 ports), and composite `map_abuse` with UDP | Same; any ban simultaneously revokes both TCP IP shields and UDP `udp_id` | Shares Stage 2 `map_block` (banned sources drop ICMP immediately) and Stage 7 rules (`icmp_type`/`icmp_code` are numeric across families; split v4/v6 with `dst_ip`/`dst_ip6`) |

## TCP Handshake Policy

A pure SYN has `SYN=1` and `ACK`/`RST`/`FIN` clear. Stage 5 validates pure SYNs and AccECN/SYN+ACK replies in order:

| Check | Trigger condition | Action / score |
|---|---|---|
| **Zero window / spoofed sport** | Pure SYN with `window == 0` or `sport` in `TCP_SYN_SPOOF_SPORTS` | Drop (`TCP_BAD_SYN`) + immediate junk ban (unless trusted/non-blockable) |
| **MSS & option framing** | Missing MSS, malformed option length, SACK data blocks, or `MSS < 256` B (normal internet MSS is `1220–1460` B) | Drop (`TCP_BAD_SYN`) + `+3` abuse score |
| **Modern TCP options** | `ENABLE_TCP_SYN_MODERN_OPTS` on (default) and no WScale, SACK-Permitted, Timestamps, or recognized TFO option | Drop (`TCP_BAD_SYN`) + `+3` abuse score (unknown well-framed options are skipped) |
| **SYN with payload** | Pure SYN carrying data without a recognized TFO cookie (cookie request alone does not allow data; kernel authenticates cookies) | Drop (`TCP_SYN_DATA`) + `+3` abuse score |
| **SYN+ACK reflection / bad AE+ECE** | `SYN+ACK` outside `OUTBOUND_PORT_MIN..MAX`, or `AE=1 && ECE=1` | Drop only (`TCP_SYNACK_REFLECT` / `TCP_BAD_CWR`) |
| **Socket-gated AccECN `SYN+ACK`** | `SYN+ACK` with `CWR` or `AE` inside outbound range | `SYN_SENT` passes & refreshes outbound shield; `ESTABLISHED` passes retransmits without refreshing shield/logging; other states drop before rules |

#### TCP Scan & Abuse Coverage

| TCP Scan / Abuse Pattern | Common Tools / Traits | Defense Mechanism |
|---|---|---|
| **Malformed flags** (NULL / FIN / Xmas / SYN+FIN / SYN+RST) | `nmap -sN/-sF/-sX` | **Stage 5 drop** (`TCP_SYN_COMBO`, `TCP_NULL_SCAN`, `TCP_STEALTH_SCAN`, `TCP_BAD_FLAGS`) |
| **Raw-socket / malformed SYN** (missing MSS/modern opts, `MSS<256`, spoofed sport) | `masscan`, `zmap`, `hping3`, botnets | **Stage 5** — `+3` abuse score (spoofed source ports ban immediately) |
| **Half-open SYN scan** (SYN without completing handshake) | `nmap -sS` | **Stage 5/7 + `sock_ops`** — Junk ports ban on 1st pkt; closed ports feed `PORT_SCAN`; open cached ports score `+2` `HALF_SYN` (3s cooldown) |
| **Connect / empty-close probe** (handshake then 0-byte close) | `nmap -sT`, port liveness probes | **`sock_ops`** — `ENABLE_ABUSE_EMPTY_CONN` (`rx==0`) scores `+2` (2s cooldown) and escalates |
| **ACK / Window scan & orphan floods** | `nmap -sA/-sW/-sM`, spoofed ACK/RST floods | **Stage 7** — `bpf_skc_lookup_tcp` (100 PPS global ACK pass budget; excess & non-ACK orphans drop, `+2` abuse on non-ephemeral ports) |
| **SYN+ACK reflection & SYN floods** | Reflected SYN+ACK, bad AccECN, SYN floods | **Stage 5 + 7** — Drops SYN+ACK outside `42000-43999`; global 2k + per-IP 15/40/200 PPS + SYN cookie awareness |
| **Bad SNI / WAF / `return 444` rejections** | Cert/Host scanners hitting NGINX/proxy | **`sock_ops`** — `ENABLE_ABUSE_EMPTY_CONN` (`acked <= 16 B`) auto-escalates into Stage 2 `map_block` |
| **L7 brute-force / slow app abuse** (valid handshake + `>16 B` reply) | SSH password brute-force, HTTP 404 scans, Slowloris | **L7 boundary** — Handled by `sshd`/NGINX + `Fail2Ban`/`CrowdSec` via `return 444`, `iptables DROP` (`HALF_SYN`), or `xdpfw-add -m 2` |

## UDP 443 and QUIC

By default (`ENABLE_QUIC_PREFILTER`), Stage 6 checks the first header on `QUIC_UDP_PORTS` (default UDP 443) **before outbound bypass, cache lookup and rule evaluation**. If the port also carries other non-standard UDP protocols (such as WireGuard, Hysteria2, or TUIC), adjust `QUIC_UDP_PORTS` or disable `ENABLE_QUIC_PREFILTER` in [`src/common/config.h`](../src/common/config.h). Must also be disabled when turning off `ENABLE_UDP_JUNK_FILTER`.

This is a coarse screen based on RFC 9000 / RFC 9287 wire minimums:
* **Short headers (1-RTT)**: Require at least **18 bytes** of UDP payload (`1 B` flags + `≥ 1 B` packet number + `16 B` AEAD authentication tag—the physical minimum for any valid encrypted QUIC packet).
* **Long headers**: Must use QUIC v1 or v2; each Connection ID is capped at **20 bytes** (RFC 9000 limit); **Retry** packets are dropped (servers send Retry to clients, never vice versa); **QUIC bit grease** (RFC 9287 random fixed-bit flipping used by modern browsers to prevent middlebox ossification) is allowed.
* **Initial packets**: Must carry at least **1,200 bytes** of UDP payload (RFC 9000 mandatory client padding to prevent UDP amplification and probe PMTU; subsequent Initials may use a shorter server-issued DCID). Initials share the enabled global and per-source TCP SYN budgets and neither consume nor create a tuple cache entry. The application still validates the handshake.

## UDP 51820 and WireGuard

By default, `ENABLE_WG_PREFILTER` runs a lightweight Stage 6 screen on `WG_UDP_PORTS` (default UDP `51820`) **before outbound bypass, cache lookup, and Stage 7 rules**:
* Accepts standard message types and wire lengths: Type `1` Handshake Initiation (`148 B`), Type `2` Handshake Response (`92 B`), Type `3` Cookie Reply (`64 B`), and Type `4` Transport Data / Keepalive (`>= 32 B`).
* Intentionally leaves the 3 reserved bytes (`payload[1..3]`) unchecked so kernel WireGuard, `wireguard-go`, Cloudflare WARP (`client_id` in reserved bytes), `xray-core`, `sing-box`, and `mihomo` all pass.
* Drops non-WireGuard probes (such as 0-byte or random UDP scans) as `WG_INVALID` and adds `+3` abuse points, enabling single-port scanner escalation even when WireGuard is not running. If running AmneziaWG / obfuscated WireGuard or another UDP service on `51820`, comment out `ENABLE_WG_PREFILTER` or adjust `WG_UDP_PORTS` in [`src/common/config.h`](../src/common/config.h).

#### Why Stage 6 Screens Only QUIC (443) & WireGuard (51820)

| Top-Scanned Public UDP Ports | Current Handling | Why Not a Default Protocol Screen? |
|---|---|---|
| **161 (SNMP), 1900 (SSDP), 5060 (SIP), 389 (CLDAP), 11211 (Memcached), 137–138, 111, 1434, 5353, 5683, 623, 19, 69, 27015** | **Stage 6 `UDP_JUNK_PORTS`** (drop-only by default via `UDP_JUNK_BLOCK_TIME=0`; set `> 0` for 1-packet ban) | Already dropped unconditionally at Stage 6—stricter and cheaper than protocol parsing |
| **443 (QUIC) & 51820 (WireGuard)** | **Stage 6 `ENABLE_QUIC_PREFILTER` / `ENABLE_WG_PREFILTER`** | Strong port-to-protocol binding and strict stateless headers; high catch rate with near-zero false positives |
| **53 (DNS) & 123 (NTP)** | Source-port amp in `UDP_AMP_PRIV_SPORTS` (for non-same-port `dport < 1024`); `dport` handled in Stage 7 | Scanners send valid standard queries (`ANY .`, NTP `monlist`) that pass header checks, and personal VPSes often run VPN/proxy tunnels on UDP 53; if unused, add `53`/`123` to your own `UDP_JUNK_PORTS` or Stage 7 DROP (host outbound DNS/NTP replies to `42000-43999` stay unaffected) |
| **500 / 4500 (IKE) & 1194 (OpenVPN)** | Handled in Stage 7 (`PORT_SCAN`) | IKE scanners send valid ISAKMP headers (and Stage 3 already drops ESP); modern OpenVPN `tls-crypt` encrypts headers completely, so stateless screening would break valid clients |

## ICMP / ICMPv6 Defense Policy

Stage 4 (strict stateless validation + dual-bucket global RL) and Stage 7 (per-IP RL + dynamic rules) cover common ICMP scan and abuse patterns without starving PMTUD:

| ICMP Scan / Attack Pattern | Common Tools / Traits | Coverage & Mechanism |
|---|---|---|
| **Non-standard type discovery** (Timestamp `13`, Address Mask `17`, Info `15`, Redirect `5`) | `nmap -PP` / `-PM` bypassing ping-only blocks | **Dropped (Stage 4)** — Strict RFC whitelist (`0/8/3/11/12` for IPv4; valid NDP `134–136`, `1–4`, `128/129` for IPv6); all other types drop as `ICMP*_INVALID` |
| **ICMP OS fingerprinting** | `nmap -O`, `Sing` (Echo with `code != 0` or IPv4 options) | **Dropped (Stage 4)** — Rejects IPv4 options (`ihl != 5`) and enforces `code == 0` on Echo |
| **Ping sweep (host discovery)** | `nmap -PE`, `fping` | **Configurable (Stage 7)** — Place a non-blocking (`block_time = 0`) `icmp_type = 8, icmp_code = 0` (`128` for IPv6) DROP before your ICMP ALLOW to stay silent while preserving PMTUD |
| **Ping flood / Ping of Death** | High-rate Echo floods, oversized fragmented ICMP | **Covered (Stage 1 + 4 + 7)** — Stage 1 drops all fragments; Stage 4 isolates Echo in its own 200 PPS global bucket (`ICMP_ECHO_RL`) so Error/PMTUD (`ICMP_ERR_RL`) is never starved; Stage 7 caps per-IP at 20 PPS (drop-only by default) |
| **Smurf broadcast/multicast amp** | Spoofed Echo targeting broadcast/multicast | **Dropped (Stage 1 + 4)** — Rejected by bogon/multicast/broadcast and `my_ips` checks |
| **Forged ICMP errors / fake PMTUD** | Spoofed `type 3/11` teardown or tiny-MTU attacks | **Covered (Stage 4 + 7)** — Quoted inner IP/L4 header check (inner src IP == outer local dst IP, TCP/UDP/ICMP plus Fragment Header `44` for ICMPv6, nonzero ports) + 200 PPS Error bucket + 20 PPS per-IP cap |

## Shared Handshake Limits

With the default build, pure TCP SYNs and QUIC Initials share the same one-second counters across destination ports in Stage 7 on the ALLOW or default PASS path (after explicit `src_ip` ALLOW exemptions and DROP rules, so floods to closed ports cannot lock out whitelisted SSH). Packets above 2,000 PPS globally drop without issuing a ban; below that, Stage 7 applies the per-source limits below.

| Source at the time of the check | Drop only | Attempt a 300-second source ban |
|---|---|---|
| Without a valid IP shield | 16–40 PPS | Above 40 PPS |
| With a valid IP shield | 41–200 PPS | Above 200 PPS, overriding the shield |

For example, 10 pure SYNs and 6 Initials in one source window exceed the 15 PPS unshielded limit. Other policies can still drop or ban a source. With `ENABLE_PERCPU_LRU`, per-CPU rate accounting applies across the handshake, ICMP (global/per-IP), orphan TCP ACK budget, Stage 7 `map_ip_stats`/`map_flow_stats`, and unconnected UDP IP/port counters (scaling effective global caps by CPU count); scan and abuse scores remain shared.

## Rate Rules and Cached Traffic

### Rate-Limit Scope by Traffic Class

(XDP processes ingress only; host egress is never inspected.)

| Traffic class | Subject to Stage 7 `ip_*` / `flow_*` rules? | Effective rate-limiting path |
|---|---|---|
| **Explicit `src_ip`/`src_ip6` ALLOW** (placed before rate DROPs) | **No** | First-match allow exempts the source from subsequent Stage 7 rate rules |
| **Uncached inbound traffic** | **Yes (every packet)** | Evaluated directly against Stage 7 `flow_pps`/`flow_bps`/`ip_pps`/`ip_bps` rules |
| **Cached inbound traffic** (`allow_time > 0`) | **Only above `ALLOW_CACHE_MAX_*`** | Hits `ALLOW_CACHE` within soft limits (default `20,000 PPS / 100 Mbps` flow, `30,000 PPS / 200 Mbps` IP); exceeding forces eviction and Stage 7 rescan (and exceeding `ALLOW_CACHE_MAX_IP_*` also revokes the non-allowlisted peer's inbound IP shield) |
| **Outbound TCP & connected UDP replies** | **No (bypassed)** | Fast-pathed via `ALLOW_OUTBOUND` without updating inbound rate counters or scanning Stage 7 rules |
| **Outbound unconnected UDP replies (`[unconn]`)** | **Independent `OUTBOUND_UDP_UNCONN_*` limits** | Fast-pathed via `ALLOW_OUTBOUND_UNCONN` within Tier 1 limits (100 Mbps flow / 120 Mbps IP / 240 Mbps port); port excess drops directly, while source or flow excess defers to Stage 7 only to check explicit `src_ip` ALLOW exemption before soft drop (Tier 1) or a Tier 2 ban attempt (200 Mbps IP) |

### Cache Soft Caps & Rule Ordering

* **1-second window & frame length**: Rate windows span 1 second (including the current packet), and BPS counts the full XDP frame length including headers (`bpf_xdp_get_buff_len(ctx)`).
* **Headroom for downloads & NAT**: Default cache soft caps are `20,000 PPS / 100 Mbps` per flow and `30,000 PPS / 200 Mbps` per IP. High-speed VPS → client downloads (e.g. 1 Gbps) can still generate `20,000–40,000 PPS` of inbound TCP ACKs despite low ingress BPS—leave PPS headroom in `ALLOW_CACHE_MAX_*_PPS` and custom `flow_pps`/`ip_pps` rules. Verified outbound TCP and connected UDP replies bypass inbound counters entirely.
* **Strict `>` vs inclusive `>=`**: A cache hit skips Stage 7 rules even at the exact `ALLOW_CACHE_MAX_*` limit; exceeding (`>`) a nonzero soft cap forces eviction and rescan (`0` disables that check). Dynamic rule thresholds match at `>=`, so to enforce a lower custom rate limit (e.g. 50 Mbps) on cached flows, lower the corresponding `ALLOW_CACHE_MAX_*` below it or set `allow_time = 0` on overlapping ALLOW rules.
* **Recommended order**: Explicit `src_ip` ALLOW → rate-limit DROP → service ALLOW (`allow_time = 300`) → PMTUD ICMP → catch-all DROP (recommended `block_time = 0`). Conditions within one rule are ANDed; use separate rules for OR. Start with `block_time = 0` to observe before enabling bans (even a flow-rate DROP with `block_time > 0` bans the entire source IP on the first hit).

### Unconnected Outbound UDP (`[unconn]`)

Matches local destination ports in `OUTBOUND_PORT_MIN..MAX` (default `42000–43999`) with an unconnected kernel UDP socket (`BPF_TCP_CLOSE`), and **intentionally grants no IP shield**. Keep UDP listeners outside this range.

| Layer | Default threshold | On excess | Notes |
|---|---|---|---|
| **Local port bucket** | `24,000 PPS` / `240 Mbps` | Immediate `UDP_UNCONN_PORT` drop before source accounting | Protects shared port from spoofed-source floods; drops even explicit source ALLOW when saturated |
| **Tier 1 (soft limit)** | Flow `10k PPS / 100 Mbps`; IP `12k PPS / 120 Mbps` | Defers to Stage 7 for explicit `src_ip` ALLOW check; otherwise drop-only (`UDP_UNCONN_SOFT`) | Dropped packets still count toward the Tier 2 per-IP ban threshold |
| **Tier 2 (2-window ban)** | IP `20,000 PPS` / `200 Mbps` | 1st hard excess drops only (preserves grants); 2nd hard excess in the next 1 s window (≥ `1,000 ms` later) installs a `300 s` ban (`UDP_UNCONN_HARD`) | Any quiet or idle window resets confirmation; per-CPU builds require both windows on the same CPU, while the resulting ban applies globally |

Tune `OUTBOUND_UDP_UNCONN_CONFIRM_MS` (`1–1000`), set `OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS = 1` for immediate bans, or set `OUTBOUND_UDP_UNCONN_BLOCK_TIME = 0` for drop-only in `src/common/config.h` (rebuild & restart). Confirmation history is transient (independent of reloads/snapshots); `xdpfw-del -m 2` clears that source's unconnected UDP counter across CPUs.

## Ban Lifetime, Abuse Scoring and Statistics

The default abuse counter (`map_abuse`) is separate from the port scan counter (`map_port_scan`). It combines TCP and UDP events per source IP across ports in a fixed 60-second window starting with the first scored packet, attempting a 1,800-second source ban across services at 10 points, and supports hot-reloading via `abuse_profile` in `xdpfw.conf`:

| `abuse_profile` | Threshold | Window | Ban duration |
|---|---:|---:|---:|
| `relaxed` | 14 | 60 s | 600 s (10 min) |
| `balanced` (default) | 10 | 60 s | 1,800 s (30 min) |
| `strict` | 6 | 120 s | 3,600 s (1 h) |

Changing `abuse_profile` leaves active bans intact. When hot-reloading to a stricter threshold (e.g. `relaxed`/`balanced` → `strict`), the loader flushes `map_abuse`/`map_abuse6` after committing rules and before lowering the threshold so pre-existing lower-score peers are not banned immediately; keeping or relaxing the threshold retains existing score windows and tallies (for example, `strict` → `relaxed` keeps the prior 120 s window for existing entries). With `ENABLE_ABUSE_STRIKES` enabled, `abuse_profile` also sets the duration of new `PORT_SCAN` and `JUNK` bans where enabled.

### Scoring & Exemption Summary

| Signal | Weight / trigger | Cooldown & refund | Exempted / skipped when |
|---|---|---|---|
| **Malformed packet** (Stage 5/6: bad/optionless SYN, non-TFO SYN+Data, invalid QUIC/WG) | `+3` | None / non-refundable | Non-blockable source and trusted source `map_trusted_ip*` (**not** bypassed by inbound/outbound IP shields; the offending packet itself is still dropped) |
| **Dropped orphan TCP** (Stage 7 non-ephemeral port, ineligible for or over the global ACK budget) | `+2` | None / non-refundable | Non-blockable source, live IP shield, explicit `src_ip` ALLOW, or ACK passed under global budget |
| **Half-open pure SYN** (Stage 7 listened port on cached ALLOW within cache limits) | `+2` | 3 s cooldown; `PASSIVE_ESTABLISHED_CB` refunds up to `2` | Non-blockable source, live IP shield, explicit `src_ip` ALLOW, `allow_time = 0`, or `sock_ops` inactive |
| **Empty / short-reply close** (`sock_ops` `BPF_TCP_CLOSE`: `rx == 0` or `acked <= 16`) | `+2` | 2 s cooldown; real-exchange close refunds up to `2`; threshold revokes inbound shield & `udp_id` | Non-blockable source and trusted source `map_trusted_ip*` (**not** bypassed by IP shields); explicit `src_ip` ALLOW also atomically clears any pending empty-close points on Stage 7 |
| **Port scan (`PORT_SCAN`)** (separate LRU: ≥ 3 distinct eligible destination ports in 600 s, last 2 remembered) | `3` strikes → ban | No refund; single-port or 2-port alternation does not advance | Non-blockable source, outbound ports `42000-43999` except pure SYNs on the allow path, explicit `src_ip` ALLOW, or DROP with `src_ip`/rate/`block_time > 0` (**not** bypassed by IP shields) |

### `sock_ops` Callback Details

* **Passive handshake refund (`BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB`)**: Refunds up to one pending SYN charge (2 points by default) for the source IP (IPv4-mapped IPv6 peers use the IPv4 score). Leaves malformed/orphan points, the scoring window, and the SYN cooldown unchanged. Never grants a cached flow or IP shield. Set `ABUSE_WEIGHT_HALF_SYN` to zero in `src/common/config.h` to disable just half-SYN scoring without disabling the other `sock_ops` features.
* **Empty / short-reply close (`BPF_SOCK_OPS_STATE_CB` → `BPF_TCP_CLOSE`)**: Counts passive closes with `bytes_received == 0` or `bytes_acked <= 16` (`ABUSE_EMPTY_CONN_MAX_ACKED`, e.g. NGINX `return 444` or TLS Alert rejection) at most once every 2 seconds per source. Closes with a larger exchange refund up to one empty-close charge (2 points). At threshold, it atomically revokes the peer's `inbound` shield and `udp_id` so the next eligible XDP packet can install the ban.
  * **Why `<= 16` bytes (and why false positives are near zero)**: `bytes_acked` counts acknowledged TCP *payload* bytes sent by the server (excluding IP/TCP headers and SYN/FIN). Silent drops (e.g. NGINX `return 444`) acknowledge **0 bytes**, and a TLS fatal Alert rejection (e.g. `ssl_reject_handshake` / SNI mismatch) is only **7 bytes** on the wire (`1 B` type `0x15` + `2 B` version + `2 B` length + `2 B` alert). By contrast, even the shortest valid reply in normal protocols is far larger: HTTP/1.1 (`HTTP/1.1 204 No Content\r\n\r\n`) is `≥ 27` bytes (typically `100+` B with headers), a TLS `ServerHello` is `90–150+` B (`1–4` KB with cert), an SSH banner is `25–40` B, and SMTP/IMAP/FTP greetings are `20–50` B. Combined with the 2 s per-IP cooldown and 2-point refund on real closes, normal traffic is virtually unaffected. The only edge case is a custom bare-TCP health check or tiny protocol whose entire reply is `≤ 16` bytes (e.g. `OK\n` or `PONG\r\n`)—allowlist that source with `src_ip`, set `ABUSE_EMPTY_CONN_MAX_ACKED=0` to count zero-receive closes only, or set `ABUSE_WEIGHT_EMPTY_CONN=0` to disable close scoring.
* **Outbound shield warm-up (`BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB`)**: Refreshes the peer's outbound IP shield when the host completes an active outbound TCP handshake.

Scoring does not emit a log for each point. Each counted packet has one verdict. For example, under the default `balanced` profile, four invalid QUIC datagrams from a new, eligible source within the window produce three `QUIC_INVALID` drops under UDP and one `ABUSE_STRIKE` drop under FILTER on successful escalation. A failed ban attempt starts a 250 ms backoff (`ABUSE_STRIKE_FAILED`).

### `block_time` / `allow_time` Interaction Matrix

The ALLOW rows describe ordinary service rules. Explicit source ALLOW (IPv4 prefix length above zero or an IPv6 source match, and no rate-limit condition) returns early in Stage 7.5, skipping socket checks and retaining NORMAL. Other cache conditions still apply.

| Rule setting | Caching & shields | Automatic guards triggered / skipped |
|---|---|---|
| DROP, `block_time > 0` | Bans source directly in `map_block`/`map_block6` for `block_time` s (ignores inbound shield; honors the outbound shield only on outbound ports within cache limits) | Skips `PORT_SCAN` escalation; logs on ban application |
| DROP, `block_time = 0` | Drop-only, no direct ban | Feeds `PORT_SCAN` with L4 ports outside `OUTBOUND_PORT_MIN..MAX` when no `src_ip` or rate condition is set; `log = true` is sampled at most once per second per rule |
| ALLOW, `allow_time > 0` (TCP/UDP) | Mints `map_allow` + `map_allow_ip` inbound shield on established TCP; mints `map_allow` + `udp_id` only on open UDP (no IP shield) | Enables `HALF_SYN` scoring on listened SYNs (refunded on handshake); cached hits skip Stage 7 rules until `ALLOW_CACHE_MAX_*` is exceeded; active inbound shield raises the SYN pass limit (15→40 PPS) and exempts `HALF_SYN`/orphan scoring (revoked on empty-close threshold), but does **not** exempt `PORT_SCAN`, `JUNK_PORTS`, or Stage 5/6 malformed abuse; closed ports never cache and still feed `PORT_SCAN` |
| ALLOW, `allow_time = 0` | No `map_allow` cache and no inbound shield | Skips `HALF_SYN` scoring; always evaluates Stage 7 rate rules; still drains pending `sock_ops` empty-close bans and feeds `PORT_SCAN` on closed ports |

Explicit `src_ip`/`src_ip6` ALLOW rules (without rate conditions, regardless of `allow_time` or port scope) additionally skip Stage 7 global & per-IP handshake rate limits, per-IP ICMP rate limits, `PORT_SCAN`, `HALF_SYN`, and orphan scoring, and atomically refund pending `sock_ops` empty-close points. The loader/CLI also extracts these live explicit `src_ip`/`src_ip6` ALLOW prefixes (skipping dead rules and respecting earlier unconditional source `DROP` overrides) into read-only `map_trusted_ip` (IPv4 LPM trie) / `map_trusted_ip6` (IPv6 hash), checked on abuse/scan strike entry (`abuse_score4/6`, `abuse_empty_conn_impl`, `port_scan_strike4/6`), in the `block_src{4,6}_with_log()` auto-ban slow path, and on generic dynamic `DROP` rules (`block_time > 0` without `src_ip`/`src_ip6`)—so trusted management sources never accumulate abuse/scan strikes or get auto-banned by Stage 5/6 prefilters or generic rate/catch-all DROPs (the offending packet itself is still dropped, and explicit source `DROP` rules still ban as configured).

### Port Scan Policy & Ban Concurrency

The default scan policy bans a blockable peer regardless of shields for 1,800 seconds (aligned with `abuse_profile`) after three distinct destination ports in a 600-second window. The counter remembers only the last two ports that earned a strike. Repeated traffic to one port alone (or alternating between two ports) cannot reach the threshold. Eligible probes of closed host ports can also earn strikes on the allow path. TCP and UDP share the same destination port history. Scan bans use `PORT_SCAN` and `PORT_SCAN_FAILED` under FILTER with the same 250 ms retry backoff.

The two scores live in separate LRU maps per address family. Eviction can discard a partial score. Concurrent packets can race on score updates, so thresholds are approximate under contention. A successful escalation clears its own score. Ordinary rule reloads do not reset the score maps (only tightening `abuse_profile` flushes `map_abuse`/`map_abuse6`), and ban snapshots do not save them.

Packets hitting an active ban drop before rule evaluation and leave the deadline unchanged. Concurrent automatic requests keep the longer deadline or an existing permanent ban. An explicit manual ban can replace either. After expiry, a new violation can start another ban before GC removes the old entry.

The `map_ban_guard` owner publishes the deadline and retires UDP admission and both IP grants before releasing the guard. Dynamic DROP rules with a positive block time, extreme handshake rates and confirmed unconnected UDP abuse can revoke grants even if the block write fails while holding the guard. A writer that cannot acquire the guard never revokes grants. A failed UDP attempt can retry while its claim still matches.

### Statistics Accounting

Cumulative logs include the entries restored at startup. For example, `Bans (total) total=160 restored=128 applied=32 cancelled=2` reports 128 restored entries plus 32 successful automatic ban writes since startup. The total counts both new bans and extensions; expiry and removal do not decrease it, so it does not represent the current active ban count.

* `Logs dropped` counts failed event reservations in the 256 KiB ring buffer, excluding intentional sampling. It follows total or delta mode.
* `restored` counts IPv4 and IPv6 entries successfully imported from the snapshot, including manual bans.
* `total` is `restored + applied`. Manual edits during this run, exemptions, failed writes and cancelled requests do not increase it. In per-second mode (`stats_per_second = true`), `Auto bans (delta)` reports only changes to `applied` and `cancelled` over the reporting interval.
* `applied` counts new bans and extensions. A concurrent request covered by an existing deadline still counts as a packet drop and skips the ban write/event.
* `cancelled` counts UDP claims that failed revalidation under the guard.
* `busy`, `full` and `error` report contention, capacity/allocation failures, and other write errors.

## Key Data-Plane Engineering Highlights

* **Lock-free double-buffered rule banks (`map_filters` / `map_policy`)**: Both `map_filters` and `map_filter_stats` allocate `2 * MAX_FILTERS` slots, with `map_filters` and `map_policy` marked `BPF_F_RDONLY_PROG` (read-only to XDP). On reloads or CLI rule edits, userspace populates the inactive bank, clears its stats bank, and flips `map_policy` (`generation`) in one atomic write. XDP reads `policy_generation()` both *before* and *after* the rule scan—if a flip happened mid-packet, it never acts on mixed-generation rules or mints stale cache entries.
* **O(1) instant cache revocation & ABA-free tokens (`map_ban_guard`, `udp_id`, `ALLOW_GENERATION_BUSY`)**: `map_ban_guard` is a non-LRU `BPF_MAP_TYPE_HASH` so per-IP ban serialization locks can never be evicted mid-update. UDP flows bind to a monotonically increasing 64-bit per-source `udp_id` token (preventing same-generation ABA reuse), while TCP grants use an `ALLOW_GENERATION_BUSY` sentinel with acquire/release ordering. On any ban, `revoke_banned_peer()` deletes the `map_allow_ip`/`map_allow_ip6` entry and zeroes the peer's `udp_id` field (stored inside `map_ip_stats`/`map_ip6_stats` on default shared builds, or in standalone `map_udp_id`/`map_udp_id6` under `ENABLE_PERCPU_LRU`), invalidating every cached 5-tuple for that peer in O(1) without scanning `map_allow`.
* **ICMP/ICMPv6 embedded-header validation & OS-fingerprint filtering**: Beyond strict RFC type/code whitelisting (dropping non-zero Echo codes `code != 0` used by Nmap/Sing OS probes and Smurf multicast/broadcast targets), Stage 4 parses the *quoted inner IP/L4 header* inside every ICMP error (IPv4 `type 3/11/12`, IPv6 `type 1–4`), verifying that the inner source IP matches the outer local destination IP, the inner protocol is TCP/UDP/ICMP (plus IPv6 Fragment Header `44` for ICMPv6), and inner L4 ports are nonzero (for IPv4, inner L4 ports are checked only when `ihl == 5` without IP options)—blocking spoofed ICMP teardown and fake PMTUD attacks.
* **`.rodata.cfg` JIT constant folding & hot-port fast paths**: Up to 4 local IPv4/IPv6 addresses and ARP/NDP switches are frozen in `.rodata.cfg` for zero-lookup JIT constant folding (falling back to a read-only overflow hash only beyond 4 addresses). `HOT_TCP_PORTS` (`80`/`443`/`8443`) and `HOT_UDP_PORTS` (`443`/`8443`) short-circuit past `JUNK_PORTS` lookups, and `is_udp_amp_port()` folds a compile-time upper port bound so higher ports skip the out-of-line lookup entirely.
* **Conntrack-free SYN cookie awareness with deferred trust**: During SYN floods with kernel SYN cookies active, the handshake's third ACK still matches a `BPF_TCP_LISTEN` socket at XDP. `bpf_tcp_check_syncookie()` permits valid cookie ACKs through to the stack, but *intentionally withholds* `map_allow` and IP shields until a subsequent ACK observes `BPF_TCP_ESTABLISHED`—preventing unestablished spoofed packets from minting trust.
* **Dual-stack IPv4-mapped IPv6 (`::ffff:a.b.c.d`) attribution & `xdp_frags` length**: When an IPv4 client hits a dual-stack `[::]` listener, `sock_ops` strips `::ffff:` and routes scoring/shields to the IPv4 maps (`map_abuse`/`map_allow_ip`) so IPv4 offenders cannot evade `sock_ops` escalation. Frame byte counters use `bpf_xdp_get_buff_len(ctx)` across linear and paged `xdp_frags` buffers.

## Map Sizing & BPF Internals

### Map Sizing & `MEM_TIER`

Start with shared counters and measure on the deployment host. Per-CPU rate maps (`ENABLE_PERCPU_LRU`) multiply value storage by the number of possible CPUs and change rate-limit semantics. Compare `memlock` in map FD information under `/proc/<loader-pid>/fdinfo`, counting each map ID once. Use `make MEM_TIER=auto|1g|2g|4g|high` (`auto` selects `1g` on hosts with `≤ 1.5 GiB` RAM) for general sizing and `block_max_entries` / `block6_max_entries` for the ban LRUs. Reducing capacity can evict active entries sooner. When `ENABLE_ALLOW_CACHE` is disabled, the two tuple maps request one entry each for CLI compatibility; IP shields retain their normal capacity. (This document highlights core architectural maps; see [`src/xdp/utils/maps.h`](../src/xdp/utils/maps.h) and [`docs/codebase.md`](./codebase.md) for the complete map list.)

### XDP Attach Modes

The default attach order is native (DRV), then generic (SKB) if native fails. `--skb` starts directly in generic mode. `--offload` tries hardware first, then native and generic modes. Hardware support depends on the driver, maps and helpers. `strict_attach = true` requires success on each target interface and still permits mode fallback. The loader warns via `log_msg()` on automatic SKB fallback (with the native failure errno) and remembers each interface's mode for detach.

### BPF Loop Selection

The [`Makefile`](../Makefile) checks the build host for Linux 5.18 or newer (`BPF_CPU=v4` requires Linux 6.6+). The instruction set and the rule loop are separate build choices.

| Target kernel | Build settings for the rule scan |
| --- | --- |
| 6.6+ with kernel BTF | Defaults use `BPF_CPU=v4` and `USE_BPF_FOR`. |
| 6.4–6.5 with kernel BTF | Use `BPF_CPU=v3` and keep `USE_BPF_FOR`. |
| 5.18–6.3 or no readable `/sys/kernel/btf/vmlinux` | Disable `USE_BPF_FOR` in [`src/common/config.h`](../src/common/config.h) and keep `USE_NEW_LOOP` for `bpf_loop()`. Use `BPF_CPU=v3` below 6.6. |

Clang 21+ targeting v4 can emit native acquire/release operations (`Makefile` blocks `Clang >= 21` + `BPF_CPU=v4` on Linux `< 6.15` by default). For older kernels or JITs without that support, define `DISABLE_BPF_ACQ_REL` in `src/common/config.h` or build for `BPF_CPU=v3`.

When both macros are defined, `bpf_for` takes precedence. Disabling both selects a plain bounded loop. The pure SYN option parser also uses `bpf_loop()` independently of the rule scan. Check the actual build on the deployment kernel.

Only packets reaching the rule scan pay its per-rule cost. Stage 2 checks source bans and optional IPv4 denies first. Verified outbound TCP and connected UDP replies bypass the scan, as do valid inbound cache hits. For other traffic the scan stops at the first match, the first unset slot or `MAX_FILTERS`. Preserve rule priority when ordering frequent matches.

### Filter & LibBPF Logging

The default build sends events through a 256 KiB ring buffer. A rule's `log` flag controls its own events. Independent defenses such as scan and abuse bans can still produce events with all rule logging flags off.

* Cache hits skip rule logging. A newly cached TCP admission can log immediately. Other eligible ALLOW events, including UDP cache fills, are sampled at most once per second per rule slot.
* Soft rule drops (`block_time = 0`), shielded drops and drops from non-blockable or `map_trusted_ip*` trusted sources share one sample per second per rule slot across IPv4 and IPv6. Failed ban writes have a separate one-second window per slot. The outbound log cache (`map_outbound_log`/`map_outbound_log6`) is reserved for outbound bypass events.
* An existing sufficient ban suppresses duplicate ban events. Intentional sampling does not increment `Logs dropped`.
* On orderly shutdown or startup rollback, the loader attempts to detach XDP before draining queued events (bounded at 4,096 events). A forced kill (`SIGKILL`/OOM) can lose queued logs.
* There is no global log rate limit. Monitor disk usage on busy hosts. To disable event logging at build time, comment out `ENABLE_FILTER_LOGGING` in `src/common/config.h`.
* Start the loader with `-v 5` or higher to retain LibBPF diagnostics during load and attachment.
