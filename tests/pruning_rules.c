// Use the loader's private compiler without exposing a new production API.
#include <assert.h>
#include <loader/utils/xdp.c>

int compile_tcp_case(unsigned code, filter_t *out)
{
    static config__t cfg = {.filters_cnt = 1};
    filter_rule_cfg_t *f = cfg.filters;
    set_filter_defaults(f);
    f->set = 1;
    f->action = 0;
    f->tcp.enabled = 1;
    int *bits[] = {&f->tcp.fin, &f->tcp.syn, &f->tcp.rst, &f->tcp.psh,
                   &f->tcp.ack, &f->tcp.urg, &f->tcp.ece, &f->tcp.cwr};
    for (unsigned i = 0; i < 8; i++)
    {
        *bits[i] = (int)(code % 3) - 1;
        code /= 3;
    }
    assert(!compile_filter(f, 0, out));
    return audit_rule_is_dead(&cfg, 0, NULL);
}

int compile_port_case(int tcp, char *source, char *dest, int syn, int ack, filter_t *out)
{
    static config__t cfg = {.filters_cnt = 1};
    filter_rule_cfg_t *f = cfg.filters;
    *f = (filter_rule_cfg_t){0}; // The previous case borrowed string literals.
    set_filter_defaults(f);
    f->set = f->action = 1;
    f->ip.src_ip = "198.51.100.10";
    if (tcp)
    {
        f->tcp.enabled = 1;
        f->tcp.sport = source;
        f->tcp.dport = dest;
        f->tcp.syn = syn;
        f->tcp.ack = ack;
    }
    else
    {
        f->udp.enabled = 1;
        f->udp.sport = source;
        f->udp.dport = dest;
    }
    assert(!compile_filter(f, 0, out));
    return audit_rule_is_dead(&cfg, 0, NULL);
}
