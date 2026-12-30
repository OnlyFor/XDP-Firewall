#include <assert.h>
#define main trace_main
#include "../src/trace/prog.c"
#undef main

int main(int argc, char **argv)
{
    if (argc > 1) return trace_main(argc, argv);
    assert(reason_id("QUIC_INVALID") == XDP_REASON_DROP_UDP_QUIC_INVALID);
    assert(reason_id("xdp_reason_allow_outbound") == XDP_REASON_ALLOW_OUTBOUND);
    assert(reason_id("UNCOUNTED") == 0);
    trace_reason_t r = {.count = 2, .min_ns = 1, .max_ns = 2000000, .hist = {1, [15] = 1}};
    assert(hist_percentile_ns(&r, .95) >= 1048576);
    print_hist("ALL", &r);

    u8 tcp[54] = {[12]=8, [14]=0x45, [17]=40, [23]=6,
                  [26]=192, [28]=2, [29]=1, [30]=192, [32]=2, [33]=2,
                  [34]=1, [35]=187, [37]=80, [47]=0x12};
    print_packet(tcp, sizeof(tcp));
    putchar('\n');
    tcp[20] = 0x20;
    print_packet(tcp, sizeof(tcp));
    putchar('\n');
    tcp[20] = 0;
    print_packet(tcp, 37);
    putchar('\n');
    u8 udp[70] = {[12]=0x86, [13]=0xdd, [14]=0x60, [19]=16, [20]=44,
                  [37]=1, [53]=2, [54]=17, [63]=53, [64]=4, [65]=210};
    print_packet(udp, sizeof(udp));
    putchar('\n');
    udp[57] = 1;
    print_packet(udp, sizeof(udp));
    putchar('\n');
    udp[57] = 8;
    print_packet(udp, sizeof(udp));
    putchar('\n');
    struct capture cap = {.limit = 1, .deadline = monotonic_sec() + 5};
    trace_pkt_event_t ev = {.action = XDP_DROP, .reason = XDP_REASON_DROP_L2_PROTO};
    assert(receive_packet(&cap, &ev, sizeof(ev) - 1) == -EINVAL);
    ev.cap_len = TRACE_CAP_BYTES + 1;
    assert(receive_packet(&cap, &ev, sizeof(ev)) == -EINVAL);
    ev.cap_len = 0;
    assert(receive_packet(&cap, &ev, sizeof(ev)) == -ECANCELED && cap.seen == 1);
    cap.deadline = 0;
    assert(receive_packet(&cap, &ev, sizeof(ev)) == -ECANCELED && cap.seen == 1);
    return 0;
}
