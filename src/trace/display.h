// Decode only the captured prefix. Never interpret padding or a later fragment as ports.
static u16 read_be16(const u8 *p)
{
    return ((u16)p[0] << 8) | p[1];
}

static void print_packet(const u8 *p, size_t n)
{
    if (n < 14) { printf("truncated Ethernet"); return; }
    u16 type = read_be16(p + 12);
    p += 14;
    n -= 14;
    while ((type == 0x8100 || type == 0x88a8) && n >= 4)
    {
        type = read_be16(p + 2);
        p += 4;
        n -= 4;
    }

    if (type == 0x8100 || type == 0x88a8 || (type == 0x0800 && n < 20) ||
        (type == 0x86dd && n < 40) || (type == 0x0806 && n < 8))
    {
        printf("eth=0x%04x truncated", type);
        return;
    }
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    unsigned proto;
    size_t off;
    int fragment = 0, more = 0;
    if (type == 0x0800 && p[0] >> 4 == 4)
    {
        inet_ntop(AF_INET, p + 12, src, sizeof(src));
        inet_ntop(AF_INET, p + 16, dst, sizeof(dst));
        proto = p[9];
        off = (p[0] & 15) * 4;
        if (read_be16(p + 2) < n) n = read_be16(p + 2);
        if (off < 20) off = n + 1;
        fragment = read_be16(p + 6) & 0x1fff;
        more = read_be16(p + 6) & 0x2000;
    }
    else if (type == 0x86dd && p[0] >> 4 == 6)
    {
        inet_ntop(AF_INET6, p + 8, src, sizeof(src));
        inet_ntop(AF_INET6, p + 24, dst, sizeof(dst));
        proto = p[6];
        off = 40;
        size_t end = off + read_be16(p + 4);
        if (end < n) n = end;
        while (proto == 0 || proto == 43 || proto == 44 || proto == 60 || proto == 51)
        {
            if (off + 8 > n) { off = n + 1; break; }
            const u8 *ext = p + off;
            if (proto == 44)
            {
                fragment = read_be16(ext + 2) & 0xfff8;
                more = read_be16(ext + 2) & 1;
            }
            off += proto == 44 ? 8 : proto == 51 ? (ext[1] + 2) * 4 : (ext[1] + 1) * 8;
            proto = ext[0];
            if (fragment) break;
        }
    }
    else if (type == 0x0806 && read_be16(p + 2) == 0x0800 && p[4] == 6 && p[5] == 4)
    {
        if (n < 28) { printf("ARP truncated"); return; }
        inet_ntop(AF_INET, p + 14, src, sizeof(src));
        inet_ntop(AF_INET, p + 24, dst, sizeof(dst));
        printf("ARP op=%u %s -> %s", read_be16(p + 6), src, dst);
        return;
    }
    else { printf("eth=0x%04x", type); return; }

    if (more && !fragment) printf("first-fragment ");
    if (proto == 6 || proto == 17) printf("%s ", proto == 6 ? "TCP" : "UDP");
    else printf("proto=%u ", proto);
    if (fragment || off + 4 > n || (proto != 6 && proto != 17))
    {
        int short_hdr = off > n || ((proto == 6 || proto == 17) && off + 4 > n);
        printf("%s -> %s%s", src, dst, fragment ? " fragment" : short_hdr ? " truncated" : "");
        return;
    }
    printf(type == 0x86dd ? "[%s]:%u -> [%s]:%u" : "%s:%u -> %s:%u",
           src, read_be16(p + off), dst, read_be16(p + off + 2));
    if (proto == 6 && off + 14 <= n)
    {
        unsigned flags = p[off + 13];
        printf(" flags=0x%02x[", flags);
        for (int i = 0; i < 8; i++)
            if (flags & (1u << i)) putchar("FSRPAUEC"[i]);
        putchar(']');
    }
    if (off + (proto == 6 ? 20 : 8) > n ||
        (proto == 6 && off + (p[off + 12] >> 4) * 4 > n)) printf(" truncated");
}

static int reason_id(const char *name)
{
    static const char *const suffix[] = {
        [0] = "NONE",
#define TRACE_SUFFIX(s, cat, layer, str, path, bg) [XDP_REASON_##s] = #s,
        XDP_REASON_TABLE(TRACE_SUFFIX)
#undef TRACE_SUFFIX
    };
    if (!strncasecmp(name, "XDP_REASON_", 11)) name += 11;
    for (int i = 0; i < XDP_REASON_MAX; i++)
        if (!strcasecmp(name, reason_display_names[i]) || !strcasecmp(name, suffix[i])) return i;
    return -1;
}

static void print_cpus(const cpu_totals_t *cpus, int n, u64 packets, double elapsed)
{
    printf("\nActive CPUs (all verdicts)\n%5s %12s %8s %12s %10s\n",
           "CPU", "Packets", "Share", "Avg", "CPU(1c)");
    for (int c = 0; c < n; c++)
    {
        const cpu_totals_t *b = &cpus[c];
        if (!b->count) continue;
        printf("%5d %12llu %7.2f%% %9llu ns %9.3f%%\n", c, b->count, 100.0 * b->count / packets,
               b->total_ns / b->count, 100.0 * b->total_ns / (elapsed * 1e9));
    }
}

static void print_hist(const char *name, const trace_reason_t *r)
{
    printf("\nLatency histogram (ns)  %s  %llu packets\n", name, r->count);
    if (!r->count) return;
    u64 peak = 0;
    for (int i = 0; i < TRACE_HIST_BUCKETS; i++)
        if (r->hist[i] > peak) peak = r->hist[i];
    for (int i = 0; i < TRACE_HIST_BUCKETS; i++)
    {
        u64 count = r->hist[i];
        unsigned lo = i ? 1u << (i + 5) : 0;
        if (i == TRACE_HIST_BUCKETS - 1) printf("%7u+         ", lo);
        else printf("%7u-%-8u ", lo, (1u << (i + 6)) - 1);
        printf("%10llu %6.2f%% |", count, 100.0 * count / r->count);
        int width = count ? 1 + (int)(39.0 * count / peak) : 0;
        while (width-- > 0) putchar('#');
        putchar('\n');
    }
}

struct capture
{
    unsigned limit;
    u64 seen;
    double deadline;
};

static const char *tcp_result(u32 match)
{
    switch (match)
    {
        case OUTBOUND_MATCH_TCP_NEW: return "syn-sent";
        case OUTBOUND_MATCH_TCP_SYN_ACK_ESTABLISHED: return "synack-retransmit";
        case OUTBOUND_MATCH_TCP: return "accepted";
        case OUTBOUND_MATCH_TCP_NO_OWNER: return "tcp-no-owner";
        case OUTBOUND_MATCH_NO_SOCK: return "no-socket";
        case OUTBOUND_MATCH_NONE: return "state-or-hook";
        default: return "unknown";
    }
}

static void print_peer(const trace_peer_event_t *e)
{
    const struct bpf_sock_tuple *t = &e->key;
    int v6 = !!t->ipv6.dport;
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    inet_ntop(v6 ? AF_INET6 : AF_INET, v6 ? (const void *)t->ipv6.saddr : (const void *)&t->ipv4.saddr, src, sizeof(src));
    inet_ntop(v6 ? AF_INET6 : AF_INET, v6 ? (const void *)t->ipv6.daddr : (const void *)&t->ipv4.daddr, dst, sizeof(dst));
    printf("PEER %s TCP ", e->op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB ? "active" :
           e->op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB ? "passive" : "state");
    printf(v6 ? "[%s]:%u -> [%s]:%u" : "%s:%u -> %s:%u",
           src, ntohs(v6 ? t->ipv6.sport : t->ipv4.sport), dst, ntohs(v6 ? t->ipv6.dport : t->ipv4.dport));
    if (e->op == BPF_SOCK_OPS_STATE_CB) printf(" state=%u->%u", e->old, e->new_state);
    printf(" cookie=%llu owner=%llu t=%llu", e->cookie, e->owner, e->now);
}

static int receive_packet(void *ctx, void *data, size_t len)
{
    struct capture *cap = ctx;
    const trace_pkt_event_t *ev = data;
    int peer = len == sizeof(trace_peer_event_t);
    if (!peer && (len != sizeof(*ev) || ev->cap_len > sizeof(ev->pkt) || ev->cap_len > ev->pkt_len ||
        ev->reason >= XDP_REASON_MAX))
        return -EINVAL;
    // A busy ring can keep a single poll running indefinitely.
    if (stop_trace || monotonic_sec() >= cap->deadline) return -ECANCELED;
    if (peer) print_peer(data);
    else
    {
        printf("%s %-22s len=%u %lluns ", ev->action == XDP_DROP ? "DROP" :
               ev->action == XDP_PASS ? "PASS" : "OTHER", reason_display_names[ev->reason],
               ev->pkt_len, ev->dt_ns);
        if (ev->cap_len) print_packet(ev->pkt, ev->cap_len);
        else printf("header unavailable");
        if (ev->mode) printf(" lookup=%s t=%llu", tcp_result(ev->match), ev->now);
    }
    putchar('\n');
    if (fflush(stdout) || ferror(stdout)) return -EIO;
    return ++cap->seen == cap->limit ? -ECANCELED : 0;
}
