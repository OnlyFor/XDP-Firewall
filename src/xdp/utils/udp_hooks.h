#pragma once

// UDP cgroup hooks for outbound peer tracking and socket-identity passive isolation.
// Included into the single xdp_prog.o BPF translation unit from src/xdp/prog.c.

#if defined(ENABLE_OUTBOUND_BYPASS) && defined(ENABLE_OUTBOUND_UDP_UNCONN)
// Returns: 1 = external UDP 4-tuple parsed; 0 = intentionally ignored
// (loopback/unspec/multicast/broadcast, port 0, non-UDP, or IPv6 in v4-only);
// -1 = unparseable external packet (truncated, IP options/fragment, IPv6 exthdr).
static __always_inline int udp_skb_key(struct __sk_buff *skb, outbound_udp_key_t *key, int tx)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if (data + 1 > data_end)
    {
        return -1;
    }

    u8 ver = *(u8 *)data >> 4;
    if (ver == 4)
    {
        struct iphdr *iph = data;
        if ((void *)(iph + 1) > data_end) return -1;
        if (iph->protocol != IPPROTO_UDP) return 0;
        // Skip loopback (127/8), unspecified (0/8), and multicast/reserved/broadcast (224/3)
        // endpoints before option/fragment checks: they never traverse NIC XDP and must not
        // pollute the peer LRU or poison a shared socket's passive mask on RX.
        u8 s0 = *((u8 *)&iph->saddr);
        u8 d0 = *((u8 *)&iph->daddr);
        if (IPV4_STAGE1_BOGON(d0, 32, s0, 32))
            return 0;
        if (iph->ihl != 5 || (iph->frag_off & htons(0x3FFF)))
            return -1;
        struct udphdr *udph = (void *)(iph + 1);
        if ((void *)(udph + 1) > data_end) return -1;
        key->local[0] = tx ? iph->saddr : iph->daddr;
        key->remote[0] = tx ? iph->daddr : iph->saddr;
        key->local_port = tx ? udph->source : udph->dest;
        key->remote_port = tx ? udph->dest : udph->source;
        key->family = 4;
    }
#ifdef ENABLE_IPV6
    else if (ver == 6)
    {
        struct ipv6hdr *iph6 = data;
        if ((void *)(iph6 + 1) > data_end) return -1;
        // Skip multicast (ff00::/8) and loopback/unspecified (::, ::1) endpoints.
        if (iph6->daddr.s6_addr[0] == 0xFFU ||
            is_ipv6_unspec_or_loopback(iph6->daddr.s6_addr32) ||
            is_ipv6_unspec_or_loopback(iph6->saddr.s6_addr32))
            return 0;
        if (iph6->nexthdr != IPPROTO_UDP) return -1;
        struct udphdr *udph = (void *)(iph6 + 1);
        if ((void *)(udph + 1) > data_end) return -1;
        __builtin_memcpy(key->local, tx ? &iph6->saddr : &iph6->daddr, 16);
        __builtin_memcpy(key->remote, tx ? &iph6->daddr : &iph6->saddr, 16);
        key->local_port = tx ? udph->source : udph->dest;
        key->remote_port = tx ? udph->dest : udph->source;
        key->family = 6;
    }
#else
    else if (ver == 6)
    {
        return 0;
    }
#endif
    else
    {
        return -1;
    }

    return (key->local_port && key->remote_port) ? 1 : 0;
}

#ifdef ENABLE_UDP_SOCKET_ID
SEC("cgroup/sock_create")
int xdpfw_udp_new(struct bpf_sock *sk)
{
    // Track new sockets from birth. map_stats identifies this link to crash cleanup.
    u32 zero = 0;
    if (sk->protocol == IPPROTO_UDP && udp_egress_active() && bpf_map_lookup_elem(&map_stats, &zero))
        bpf_sk_storage_get(&map_udp_passive, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
    return 1;
}

// Both bits may be real legacy peers. Never clear either on enrollment.
#define UDP_RX_TAG (1ULL << 63)
#define UDP_RX_PENDING (UDP_RX_TAG | 1ULL)

// Collisions only deny new grants. Wildcard servers may reply from another local IP.
static __always_inline u64 udp_rx_bit(const outbound_udp_key_t *key)
{
    u32 h = key->remote_port;
    for (int i = 0; i < 4; i++) h ^= key->remote[i];
    return 1ULL << ((h * 0x9e3779b1U) >> 26);
}

// Read folded history from older builds, but write raw bits for rollback.
static __always_inline int udp_passive(u64 mask, const outbound_udp_key_t *key)
{
    u64 bit = udp_rx_bit(key);
    return (mask & (bit == UDP_RX_TAG ? UDP_RX_PENDING : bit)) != 0;
}

static __always_inline int udp_cold_eligible(struct bpf_sock *sk, const outbound_udp_key_t *key, u64 now, u32 since)
{
    if (!OUTBOUND_UDP_COLD_SEC || !key->cookie) return 0;
    if (since <= 1 || since == ~0U) return 0;
    if (now >= ((u64)since + OUTBOUND_UDP_COLD_SEC) * NANO_TO_SEC && !UDP_SOCKET_UNBOUND_PORT(sk))
        return 0;
    return !is_service_port(0, key->family == 6, ntohs(key->local_port));
}

SEC("cgroup_skb/ingress")
int xdpfw_udp_rx(struct __sk_buff *skb)
{
    struct bpf_sock *sk = skb->sk;
    if (!sk || !(sk = bpf_sk_fullsock(sk)) || sk->protocol != IPPROTO_UDP) return 1;
    // Stay dormant until the UDP hook set (and XDP on cold start) is armed.
    u32 since = udp_egress_active();
    if (!since) return 1;
    u64 *seen = bpf_sk_storage_get(&map_udp_passive, sk, NULL, 0);
    if (seen && *seen == ~0ULL) return 1;

    outbound_udp_key_t key = {0};
    int parsed = udp_skb_key(skb, &key, 0);
    if (parsed <= 0)
    {
        if (parsed < 0)
        {
            // Unparseable external UDP (options/fragments/IPv6 exthdr/truncated): fail closed.
            // A concurrent creator can win and return storage without our initial mask.
            u64 deny = ~0ULL;
            if (!seen) seen = bpf_sk_storage_get(&map_udp_passive, sk, &deny, BPF_SK_STORAGE_GET_F_CREATE);
            if (seen && *seen != deny) __sync_fetch_and_or(seen, deny);
        }
        return 1;
    }
    u64 bit = udp_rx_bit(&key);
    if (seen && (*seen & bit)) return 1;
    key.cookie = bpf_get_socket_cookie(skb);
    if (!seen)
    {
        // An inbound request after expiry must not turn a server reply into
        // a new outbound grant on a socket predating this attachment.
        outbound_udp_val_t *old = bpf_map_lookup_elem(&map_outbound_udp_peer, &key);
        u64 now = bpf_ktime_get_coarse_ns();
        if (old)
        {
            u64 expiry = *(volatile u64 *)&old->expiry;
            if (expiry >= now) return 1;
            if (expiry) __sync_val_compare_and_swap(&old->expiry, expiry, 0);
        }
        // Recording a passive peer alone must not confer enrollment.
        u64 initial = bit;
        if (!udp_cold_eligible(sk, &key, now, since)) initial |= UDP_RX_PENDING;
        seen = bpf_sk_storage_get(&map_udp_passive, sk, &initial, BPF_SK_STORAGE_GET_F_CREATE);
        if (!seen) return 1;
    }
    if (!(*seen & bit) && !outbound_udp_peer_valid(&key, bpf_ktime_get_coarse_ns()))
    {
        // Only the RX that completes the pair can prove it was not a cold tag.
        // TCP and UDP sockets never share a storage entry. Lost proof fails closed.
        u64 prior = __sync_fetch_and_or(seen, bit);
        if ((bit & UDP_RX_PENDING) && (prior & UDP_RX_PENDING) == (UDP_RX_PENDING ^ bit))
            bpf_sk_storage_get(&map_passive_open, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
    }
    return 1;
}
#endif

SEC("cgroup_skb/egress")
int xdpfw_udp_tx(struct __sk_buff *skb)
{
    struct bpf_sock *sk = skb->sk;
    if (!sk) return 1;
#ifdef ENABLE_UDP_SOCKET_ID
    if (!(sk = bpf_sk_fullsock(sk)) || sk->protocol != IPPROTO_UDP) return 1;
#else
    if (sk->state != BPF_TCP_CLOSE) return 1;
#endif
    // Stay inactive until all UDP hooks are pinned (and stop immediately on detach).
    u32 since = udp_egress_active();
    if (!since) return 1;
    outbound_udp_key_t key = {0};
    if (udp_skb_key(skb, &key, 1) <= 0) return 1;
#ifdef ENABLE_UDP_SOCKET_ID
    key.cookie = bpf_get_socket_cookie(skb);
    if (!key.cookie) return 1;
#else
    u32 zero = 0;
    u32 *gen_ptr = bpf_map_lookup_elem(&map_policy, &zero);
    if (!gen_ptr)
    {
        return 1;
    }
    u32 gen = *gen_ptr;
    if (is_service_port_bank(0, key.family == 6, ntohs(key.local_port), gen))
    {
        return 1;
    }

#endif
    u64 now = bpf_ktime_get_coarse_ns();
    u64 ttl_ns = (u64)OUTBOUND_UDP_PEER_TTL_SEC * NANO_TO_SEC;
    u64 new_exp = now + ttl_ns;

    outbound_udp_val_t *cur = bpf_map_lookup_elem(&map_outbound_udp_peer, &key);
    if (cur)
    {
        u64 expiry = *(volatile u64 *)&cur->expiry;
        if (expiry > now + (ttl_ns >> 1)) return 1;
#ifdef ENABLE_UDP_SOCKET_ID
        if (expiry < now)
        {
            if (!expiry) return 1;
            u64 *seen = bpf_sk_storage_get(&map_udp_passive, sk, NULL, 0);
            if (seen)
            {
                if (udp_passive(*seen, &key)) return 1;
            }
            else
            {
                // Only resume a legacy grant live at hook activation.
                if (since <= 1 || expiry < (u64)since * NANO_TO_SEC) return 1;
            }
        }
#endif
        __sync_val_compare_and_swap(&cur->expiry, expiry, new_exp);
        return 1;
    }
#ifdef ENABLE_UDP_SOCKET_ID
    u64 *seen = bpf_sk_storage_get(&map_udp_passive, sk, NULL, 0);
    if (seen && udp_passive(*seen, &key)) return 1;
    int pending = seen && (*seen & UDP_RX_PENDING) == UDP_RX_PENDING;
    if (pending && bpf_sk_storage_get(&map_passive_open, sk, NULL, 0)) pending = 0;
    if (!seen || pending)
    {
        if (!udp_cold_eligible(sk, &key, now, since)) return 1;
        if (!seen) seen = bpf_sk_storage_get(&map_udp_passive, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
        if (!seen || udp_passive(*(volatile u64 *)seen, &key)) return 1;
    }
#endif
    outbound_udp_val_t val = {.expiry = new_exp};
    bpf_map_update_elem(&map_outbound_udp_peer, &key, &val, BPF_NOEXIST);
    return 1;
}
#endif
