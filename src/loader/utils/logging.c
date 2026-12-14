#include <loader/utils/logging.h>
#include <sys/stat.h>
#include <unistd.h>

/**
 * Prints a log message to stdout/stderr along with a file if specified.
 *
 * @param req_lvl The required level for this message.
 * @param cur_lvl The current verbose level.
 * @param error If 1, sets pipe to stderr instead of stdout.
 * @param msg The log message.
 * @param args A VA list of arguments for the message.
 *
 * @return void
 */
static void log_msg_raw(int req_lvl, int cur_lvl, int error, const char* log_path, const char* msg, va_list args)
{
    if (cur_lvl < req_lvl)
    {
        return;
    }

    FILE* pipe = stdout;

    if (error)
    {
        pipe = stderr;
    }

    // We need to format the message.
    va_list args_copy;
    va_copy(args_copy, args);
    int len = vsnprintf(NULL, 0, msg, args_copy);
    va_end(args_copy);

    if (len < 0)
    {
        return;
    }

    char f_msg[len + 1];
    vsnprintf(f_msg, sizeof(f_msg), msg, args);

    char full_msg[len + 6 + 1];
    snprintf(full_msg, sizeof(full_msg), "[%d] %s", req_lvl, f_msg);

    // If we're calculating stats on an interactive TTY, move up over the status line.
    int pipe_is_tty = isatty(fileno(pipe));
    if (doing_stats && pipe_is_tty && isatty(STDOUT_FILENO))
    {
        printf("\033[F");
        fflush(stdout);

        fprintf(pipe, "\n%s\n", full_msg);
    }
    else if (!pipe_is_tty)
    {
        time_t now_wall = time(NULL);
        struct tm* tm_wall = localtime(&now_wall);
        if (tm_wall)
        {
            fprintf(pipe, "[%02d-%02d-%02d %02d:%02d:%02d]%s\n",
                    tm_wall->tm_year % 100, tm_wall->tm_mon + 1, tm_wall->tm_mday,
                    tm_wall->tm_hour, tm_wall->tm_min, tm_wall->tm_sec, full_msg);
        }
        else
        {
            fprintf(pipe, "%s\n", full_msg);
        }
        fflush(pipe);
    }
    else
    {
        fprintf(pipe, "%s\n", full_msg);
    }

    if (log_path != NULL)
    {
        FILE* log_file = fopen(log_path, "a");

        if (!log_file)
        {
            return;
        }

        time_t now = time(NULL);
        struct tm* tm_val = localtime(&now);

        if (!tm_val)
        {
            fclose(log_file);

            return;
        }

        // "[YY-MM-DD HH:MM:SS]" (19 bytes) + full_msg (includes NUL).
        char log_file_msg[sizeof(full_msg) + 20];

        snprintf(log_file_msg, sizeof(log_file_msg), "[%02d-%02d-%02d %02d:%02d:%02d]%s", tm_val->tm_year % 100, tm_val->tm_mon + 1, tm_val->tm_mday,
        tm_val->tm_hour, tm_val->tm_min, tm_val->tm_sec, full_msg);

        fprintf(log_file, "%s\n", log_file_msg);

        fclose(log_file);
    }
}

/**
 * Prints a log message using log_msg_raw().
 *
 * @param cfg A pointer to the config structure.
 * @param req_lvl The required level for this message.
 * @param error Whether this is an error.
 * @param msg The log message with format support.
 *
 * @return void
 */
void log_msg(config__t* cfg, int req_lvl, int error, const char* msg, ...)
{
    va_list args;
    va_start(args, msg);

    log_msg_raw(req_lvl, cfg->verbose, error, (const char*)cfg->log_file, msg, args);

    va_end(args);
}

/**
 * Checks whether cfg->log_file points to the same regular file as stdout
 * (for example, when systemd sets StandardOutput=append:/var/log/xdpfw.log).
 * If so, disables cfg->log_file and logs a warning to avoid duplicate lines.
 *
 * @param cfg A pointer to the config structure.
 *
 * @return 1 if cfg->log_file was cleared, 0 otherwise.
 */
int dedup_log_file_with_stdout(config__t* cfg)
{
    if (!cfg || !cfg->log_file)
    {
        return 0;
    }

    struct stat st_out;
    struct stat st_log;
    if (fstat(STDOUT_FILENO, &st_out) != 0 || !S_ISREG(st_out.st_mode))
    {
        return 0;
    }
    if (stat(cfg->log_file, &st_log) != 0)
    {
        return 0;
    }

    if (st_out.st_dev == st_log.st_dev && st_out.st_ino == st_log.st_ino)
    {
        char* dup_path = cfg->log_file;
        cfg->log_file = NULL;
        log_msg(cfg, 1, 0, "[WARNING] 'log_file' ('%s') points to the same file as stdout (e.g. systemd StandardOutput); ignoring 'log_file' to prevent duplicate log lines.", dup_path);
        free(dup_path);
        return 1;
    }

    return 0;
}

/**
 * Polls the filters map ringbuffer.
 *
 * @param rb A pointer to the ringbuffer.
 *
 * @return void
 */
void poll_filters_rb(struct ring_buffer* rb)
{
    if (rb)
    {
        ring_buffer__poll(rb, RB_TIMEOUT);
    }
}


/**
 * Callback for BPF ringbuffer event (filter logging).
 *
 * @param ctx The context (should be config__t*).
 * @param data The event data (should be filter_log_event_t*).
 * @param sz The event data size.
 *
 * @return 0 on success or 1 on failure.
 */
int hdl_filters_rb_event(void* ctx, void* data, size_t sz)
{
    if (sz < sizeof(filter_log_event_t))
    {
        return 1;
    }

    config__t* cfg = (config__t*)ctx;
    filter_log_event_t* e = (filter_log_event_t*)data;

    const char* protocol_str = get_protocol_str_by_id(e->protocol);

    char src_ip_str[INET6_ADDRSTRLEN];
    char dst_ip_str[INET6_ADDRSTRLEN];

    if (memcmp(e->src_ip6, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16) != 0)
    {
        inet_ntop(AF_INET6, e->src_ip6, src_ip_str, sizeof(src_ip_str));
        inet_ntop(AF_INET6, e->dst_ip6, dst_ip_str, sizeof(dst_ip_str));
    }
    else
    {
        inet_ntop(AF_INET, &e->src_ip, src_ip_str, sizeof(src_ip_str));
        inet_ntop(AF_INET, &e->dst_ip, dst_ip_str, sizeof(dst_ip_str));
    }

#ifdef OUTBOUND_BYPASS_LOG_ID
    // 特定负数 filter_id 代表本机出站旁路首包放行事件
    if (e->filter_id == OUTBOUND_BYPASS_LOG_ID)
    {
        log_msg(cfg, 0, 0, "[OUTBOUND] Passed %s packet '%s:%d' => '%s:%d' (IP PPS => %llu, IP BPS => %llu, Flow PPS => %llu, Flow BPS => %llu, length => %d)...",
                protocol_str, src_ip_str, ntohs(e->src_port), dst_ip_str, ntohs(e->dst_port),
                e->ip_pps, e->ip_bps, e->flow_pps, e->flow_bps, e->length);
        return 0;
    }
#endif

    // 负数 filter_id 代表 junk_block_src 前置拦截并拉黑事件
    if (e->filter_id < 0)
    {
        int reason = -e->filter_id;
        const xdp_reason_meta_t* meta = xdp_reason_get_meta(reason);
        int block_time = 0;
#ifdef JUNK_FILTER_BLOCK_TIME
        block_time = JUNK_FILTER_BLOCK_TIME;
#endif
        log_msg(cfg, 0, 0, "[JUNK %d:%s] Blocked %s packet '%s:%d' => '%s:%d' (Junk Block Time => %d, length => %d)...",
                reason, meta->name, protocol_str,
                src_ip_str, ntohs(e->src_port), dst_ip_str, ntohs(e->dst_port),
                block_time, e->length);
        return 0;
    }

    if (e->filter_id >= MAX_FILTERS)
    {
        return 1;
    }
    // Event IDs are compacted BPF keys, not config array indexes.
    filter_rule_cfg_t* filter = NULL;
    int key = 0;
    int cfg_idx = 0;
    for (; cfg_idx < MAX_FILTERS; cfg_idx++)
    {
        if (!cfg->filters[cfg_idx].set || !cfg->filters[cfg_idx].enabled)
        {
            continue;
        }
        if (key++ == e->filter_id)
        {
            filter = &cfg->filters[cfg_idx];
            break;
        }
    }
    if (!filter)
    {
        return 1;
    }

    char* action = "Dropped";

    if (filter->action != 0)
    {
        action = "Passed";
    }

    // log_msg(cfg, 0, 0, "[FILTER %d] %s %s packet '%s:%d' => '%s:%d' (IP PPS => %llu, IP BPS => %llu, Flow PPS => %llu, Flow BPS => %llu Filter Block Time => %llu, length => %d)...", e->filter_id + 1, action, protocol_str, src_ip_str, htons(e->src_port), dst_ip_str, htons(e->dst_port), e->ip_pps, e->ip_bps, e->flow_pps, e->flow_bps, filter->block_time, e->length);
    // log_msg(cfg, 0, 0, "[FILTER %d] %s %s packet '%s:%d' => '%s:%d' (IP PPS => %llu, IP BPS => %llu, Flow PPS => %llu, Flow BPS => %llu Filter Block Time => %d, Filter Allow Time => %d, length => %d)...", e->filter_id + 1, action, protocol_str, src_ip_str, htons(e->src_port), dst_ip_str, htons(e->dst_port), e->ip_pps, e->ip_bps, e->flow_pps, e->flow_bps, filter->block_time, filter->allow_time, e->length);
    log_msg(cfg, 0, 0, "[FILTER %d] %s %s packet '%s:%d' => '%s:%d' (IP PPS => %llu, IP BPS => %llu, Flow PPS => %llu, Flow BPS => %llu Filter Block Time => %d, Filter Allow Time => %d, length => %d)...", cfg_idx + 1, action, protocol_str, src_ip_str, ntohs(e->src_port), dst_ip_str, ntohs(e->dst_port), e->ip_pps, e->ip_bps, e->flow_pps, e->flow_bps, filter->block_time, filter->allow_time, e->length);

    return 0;
}
