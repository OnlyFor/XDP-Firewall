#include <loader/utils/helpers.h>
#include <rule_add/utils/cli.h>

const struct option opts[] =
{
    { "cfg", required_argument, NULL, 'c' },
    { "help", no_argument, NULL, 'h' },

    { "save", no_argument, NULL, 's' },
    { "ephemeral", no_argument, NULL, 1001 },

    { "mode", required_argument, NULL, 'm' },

    { "idx", required_argument, NULL, 'i' },
    { "insert-before", required_argument, NULL, 1002 },

    { "ip", required_argument, NULL, 'd' },
    { "v6", no_argument, NULL, 'v' },
    { "expires", required_argument, NULL, 'e' },

    { "enabled", required_argument, NULL, 28 },
    { "action", required_argument, NULL, 29 },
    { "log", required_argument, NULL, 30 },
    { "block-time", required_argument, NULL, 31 },
    { "allow-time", required_argument, NULL, 98 },
    { "match-all", no_argument, NULL, 1000 },

    { "sip", required_argument, NULL, 0 },
    { "dip", required_argument, NULL, 1 },
    { "sip6", required_argument, NULL, 2 },
    { "dip6", required_argument, NULL, 3 },
    { "min-ttl", required_argument, NULL, 4 },
    { "max-ttl", required_argument, NULL, 5 },
    { "min-len", required_argument, NULL, 6 },
    { "max-len", required_argument, NULL, 7 },
    { "tos", required_argument, NULL, 8 },

    { "ip-pps", required_argument, NULL, 9 },
    { "ip-bps", required_argument, NULL, 10 },

    { "flow-pps", required_argument, NULL, 32 },
    { "flow-bps", required_argument, NULL, 33 },

    { "tcp", required_argument, NULL, 11 },
    { "tsport", required_argument, NULL, 12 },
    { "tdport", required_argument, NULL, 13 },
    { "urg", required_argument, NULL, 14 },
    { "ack", required_argument, NULL, 15 },
    { "rst", required_argument, NULL, 16 },
    { "psh", required_argument, NULL, 17 },
    { "syn", required_argument, NULL, 18 },
    { "fin", required_argument, NULL, 19 },
    { "ece", required_argument, NULL, 20 },
    { "cwr", required_argument, NULL, 21 },

    { "udp", required_argument, NULL, 22 },
    { "usport", required_argument, NULL, 23 },
    { "udport", required_argument, NULL, 24 },

    { "icmp", required_argument, NULL, 25 },
    { "code", required_argument, NULL, 26 },
    { "type", required_argument, NULL, 27 },

    { NULL, 0, NULL, 0 }
};

void parse_cli(cli_t* cli, int argc, char* argv[])
{
    int c;
    int filter_option = 0, has_expires = 0;

    while ((c = cli_option(argc, argv, "c:hm:i:d:e:sv", opts)) != -1)
    {
        if ((c >= 0 && c <= 33) || c == 98 || c == 1000) filter_option = 1;
        switch (c)
        {
            case 'c':
                cli->cfg_file = optarg;

                break;

            case 'h':
                cli->help = 1;

                break;

            case 's':
                cli->save = 1;

                break;

            case 'm':
                cli->mode = cli_number(optarg, 0, 2);

                break;

            case 'i':
                cli->idx = cli_number(optarg, 1, MAX_FILTERS);

                break;

            case 'd':
                cli->ip = optarg;

                break;

            case 'v':
                cli->v6 = 1;

                break;

            case 1000:
                cli->match_all = 1;
                break;

            case 1001:
                cli->ephemeral = 1;
                break;

            case 1002:
                cli->insert_before = cli_number(optarg, 1, MAX_FILTERS);
                break;

            case 'e':
                has_expires = 1;
                cli->expires = cli_number(optarg, 0, LLONG_MAX);

                break;

            case 28:
                cli->enabled = cli_number(optarg, 0, 1);

                break;

            case 29:
                cli->action = cli_number(optarg, 0, 1);

                break;

            case 30:
                cli->log = cli_number(optarg, 0, 1);

                break;

            case 31:
                cli->block_time = cli_number(optarg, 0, XDP_MAX_BLOCK_TIME);

                break;

            case 98:
                cli->allow_time = cli_number(optarg, 0, 65535);

                break;

            case 0:
                cli->src_ip = optarg;

                break;

            case 1:
                cli->dst_ip = optarg;

                break;

            case 2:
                cli->src_ip6 = optarg;

                break;

            case 3:
                cli->dst_ip6 = optarg;

                break;

            case 4:
                cli->min_ttl = cli_number(optarg, 0, 255);

                break;

            case 5:
                cli->max_ttl = cli_number(optarg, 0, 255);

                break;

            case 6:
                cli->min_len = cli_number(optarg, 0, 65535);

                break;

            case 7:
                cli->max_len = cli_number(optarg, 0, 65535);

                break;

            case 8:
                cli->tos = cli_number(optarg, 0, 255);

                break;

            case 9:
                cli->ip_pps = cli_number(optarg, 0, LLONG_MAX);

                break;

            case 10:
                cli->ip_bps = cli_number(optarg, 0, LLONG_MAX);

                break;

            case 32:
                cli->flow_pps = cli_number(optarg, 0, LLONG_MAX);

                break;

            case 33:
                cli->flow_bps = cli_number(optarg, 0, LLONG_MAX);

                break;

            case 11:
                cli->tcp_enabled = cli_number(optarg, 0, 1);

                break;

            case 12:
                cli->tcp_sport = optarg;

                break;

            case 13:
                cli->tcp_dport = optarg;

                break;

            case 14:
                cli->tcp_urg = cli_number(optarg, 0, 1);

                break;

            case 15:
                cli->tcp_ack = cli_number(optarg, 0, 1);

                break;

            case 16:
                cli->tcp_rst = cli_number(optarg, 0, 1);

                break;

            case 17:
                cli->tcp_psh = cli_number(optarg, 0, 1);

                break;

            case 18:
                cli->tcp_syn = cli_number(optarg, 0, 1);

                break;

            case 19:
                cli->tcp_fin = cli_number(optarg, 0, 1);

                break;

            case 20:
                cli->tcp_ece = cli_number(optarg, 0, 1);

                break;

            case 21:
                cli->tcp_cwr = cli_number(optarg, 0, 1);

                break;

            case 22:
                cli->udp_enabled = cli_number(optarg, 0, 1);

                break;

            case 23:
                cli->udp_sport = optarg;

                break;

            case 24:
                cli->udp_dport = optarg;

                break;

            case 25:
                cli->icmp_enabled = cli_number(optarg, 0, 1);

                break;

            case 26:
                cli->icmp_code = cli_number(optarg, 0, 255);

                break;

            case 27:
                cli->icmp_type = cli_number(optarg, 0, 255);

                break;

            case '?':
            default:
                cli_invalid(argv[optind - 1]);
        }
    }
    if (optind != argc) cli_invalid(argv[optind]);
    if (cli->help) return;
    if (cli->ephemeral && (cli->mode != 0 || cli->save))
        cli_invalid("--ephemeral");
    if (cli->insert_before && (cli->mode != 0 || cli->idx))
        cli_invalid("--insert-before requires mode 0 and conflicts with --idx");
    if ((cli->idx && cli->mode != 0) || (cli->save && cli->mode > 1) ||
        (cli->ip && cli->mode != 1 && cli->mode != 2) ||
        (cli->v6 && cli->mode != 2))
        cli_invalid("--mode");
    if (cli->mode == 0 && !cli->ephemeral) cli->save = 1;
#ifndef ENABLE_IPV6
    if (cli->v6) cli_invalid("--v6");
#endif
    if ((has_expires && cli->mode != 1 && cli->mode != 2) || (filter_option && cli->mode != 0))
        cli_invalid("--mode");
    if (cli->mode == 1 && cli->expires > 0 && cli->save)
        cli_invalid("--expires > 0 cannot be combined with --save in mode 1");
    if (cli->mode == 0)
    {
        if (cli->idx && cli->action < 0) cli_invalid("--idx replaces the entire rule and requires --action");
        int match = cli->src_ip || cli->dst_ip || cli->src_ip6 || cli->dst_ip6 ||
                    cli->tcp_enabled == 1 || cli->udp_enabled == 1 || cli->icmp_enabled == 1 ||
                    cli->min_ttl >= 0 || cli->max_ttl >= 0 || cli->min_len >= 0 ||
                    cli->max_len >= 0 || cli->tos >= 0 || cli->ip_pps >= 0 || cli->ip_bps >= 0 ||
                    cli->flow_pps >= 0 || cli->flow_bps >= 0;
        if (match == cli->match_all) cli_invalid("specify a match or explicitly use --match-all");
    }
}
