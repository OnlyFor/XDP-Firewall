#include <loader/utils/helpers.h>
#include <rule_del/utils/cli.h>

const struct option opts[] =
{
    { "cfg", required_argument, NULL, 'c' },
    { "help", no_argument, NULL, 'h' },

    { "save", no_argument, NULL, 's' },
    { "ephemeral", no_argument, NULL, 1001 },

    { "mode", required_argument, NULL, 'm' },

    { "idx", required_argument, NULL, 'i' },
    { "ip", required_argument, NULL, 'd' },
    { "limit", required_argument, NULL, 'n' },
    { "prefix-stats", no_argument, NULL, 'p' },
    { "v6", no_argument, NULL, 'v' },

    { NULL, 0, NULL, 0 }
};

void parse_cli(cli_t* cli, int argc, char* argv[])
{
    int c;

    while ((c = cli_option(argc, argv, "c:hm:i:d:n:svp", opts)) != -1)
    {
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

            case 1001:
                cli->ephemeral = 1;

                break;

            case 'm':
                cli->mode = cli_number(optarg, 0, 5);

                break;

            case 'i':
                cli->idx = cli_number(optarg, 1, MAX_FILTERS);

                break;

            case 'd':
                cli->ip = optarg;

                break;

            case 'n':
                cli->limit = cli_number(optarg, 1, 100000);

                break;

            case 'p':
                cli->prefix_stats = 1;
                break;

            case 'v':
                cli->v6 = 1;

                break;

            case '?':
            default:
                cli_invalid(argv[optind - 1]);
        }
    }
    if (optind != argc) cli_invalid(argv[optind]);
    if (cli->help) return;
    if (cli->prefix_stats && cli->mode != 3 && cli->mode != 5) cli_invalid("--prefix-stats");
    if (cli->limit && cli->mode != 5) cli_invalid("--limit");
    if (cli->ephemeral && (cli->mode != 0 || cli->save))
        cli_invalid("--ephemeral");
    if ((cli->idx && cli->mode != 0) || (cli->save && cli->mode > 1) ||
        (cli->ip && cli->mode != 1 && cli->mode != 2 && cli->mode != 4) ||
        (cli->v6 && cli->mode != 2 && cli->mode != 4))
        cli_invalid("--mode");
    if (cli->mode == 0 && !cli->ephemeral) cli->save = 1;
#ifndef ENABLE_IPV6
    if (cli->v6) cli_invalid("--v6");
#endif
}
