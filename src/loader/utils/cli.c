#include <loader/utils/helpers.h>
#include <loader/utils/cli.h>

const struct option opts[] =
{
    { "config", required_argument, NULL, 'c' },
    { "offload", no_argument, NULL, 'o' },
    { "skb", no_argument, NULL, 's' },
    { "time", required_argument, NULL, 't' },
    { "migrate-blocks", no_argument, NULL, 3 },
    { "audit", no_argument, NULL, 'a' },
    { "list", no_argument, NULL, 'l' },
    { "help", no_argument, NULL, 'h' },

    { "verbose", required_argument, NULL, 'v' },
    { "log-file", required_argument, NULL, 0 },
    { "interface", required_argument, NULL, 'i' },
    { "pin-maps", required_argument, NULL, 'p' },
    { "update-time", required_argument, NULL, 'u' },
    { "no-stats", required_argument, NULL, 'n' },
    { "stats-ps", required_argument, NULL, 1 },
    { "stdout-ut", required_argument, NULL, 2 },

    { NULL, 0, NULL, 0 }
};

/**
 * Parses the command line and stores values in the cli structure.
 *
 * @param cli A pointer to the cli structure.
 *
 * @return Void
 */
void parse_cli(cli_t *cli, int argc, char *argv[])
{
    int c;

    while ((c = cli_option(argc, argv, "c:ost:lahv:i:p:u:n:", opts)) != -1)
    {
        switch (c)
        {
            case 'c':
                cli->cfg_file = optarg;

                break;

            case 'o':
                cli->offload = 1;

                break;

            case 's':
                cli->skb = 1;

                break;

            case 't':
                cli->time = cli_number(optarg, 0, INT_MAX);

                break;

            case 3:
                cli->migrate_blocks = 1;
                break;

            case 'a':
                cli->audit = 1;
                break;

            case 'l':
                cli->list = 1;

                break;

            case 'h':
                cli->help = 1;

                break;

            case 'v':
                cli->verbose = cli_number(optarg, 0, INT_MAX);

                break;

            case 0:
                cli->log_file = optarg;

                break;

            case 'i':
                cli->interface = optarg;

                break;

            case 'p':
                cli->pin_maps = cli_number(optarg, 0, 1);

                break;

            case 'u':
                cli->update_time = cli_number(optarg, 0, INT_MAX);

                break;

            case 'n':
                cli->no_stats = cli_number(optarg, 0, 1);

                break;

            case 1:
                cli->stats_per_second = cli_number(optarg, 0, 1);

                break;

            case 2:
                cli->stdout_update_time = cli_number(optarg, 1, 3600000);

                break;

            case '?':
            default:
                cli_invalid(argv[optind - 1]);
        }
    }
    if (optind != argc) cli_invalid(argv[optind]);
    if (cli->skb && cli->offload) cli_invalid("--skb/--offload");
}
