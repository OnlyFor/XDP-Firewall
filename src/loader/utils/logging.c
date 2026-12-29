#include <loader/utils/logging.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef LOG_RECHECK_SEC
#define LOG_RECHECK_SEC 5
#endif

int doing_stats = 0;

struct log_sink_state
{
    int initialized;
    int stdout_tty;
    int stderr_tty;
    int stdout_is_reg;
    dev_t stdout_dev;
    ino_t stdout_ino;
    int stderr_is_reg;
    dev_t stderr_dev;
    ino_t stderr_ino;

    char* path;
    int stdout_same;
    int stderr_same;

    FILE* fp;
    dev_t fp_dev;
    ino_t fp_ino;
    u64 fp_last_check_ms;
    int fp_has_fail;
    u64 fp_last_fail_ms;
};

static struct log_sink_state log_sink = {0};

static void close_log_fp(void)
{
    if (log_sink.fp)
    {
        fclose(log_sink.fp);
        log_sink.fp = NULL;
        log_sink.fp_dev = 0;
        log_sink.fp_ino = 0;
        log_sink.fp_last_check_ms = 0;
    }
}

void log_flush(void)
{
    fflush(stdout);
    fflush(stderr);
    if (log_sink.fp)
    {
        if (fflush(log_sink.fp) != 0)
        {
            int saved_errno = errno;
            u64 now_ms = get_monotonic_ms();
            if (!log_sink.fp_has_fail && log_sink.path)
            {
                fprintf(stderr, "[WARNING] Failed to flush log file '%s': %s (will retry every %d s).\n",
                        log_sink.path, strerror(saved_errno), LOG_RECHECK_SEC);
            }
            close_log_fp();
            log_sink.fp_has_fail = 1;
            log_sink.fp_last_fail_ms = now_ms;
        }
        else if (log_sink.path)
        {
            // Release unlinked/rotated log files during quiet periods even when no new
            // log line is written or SIGHUP is sent.
            u64 now_ms = get_monotonic_ms();
            if (!log_sink.fp_last_check_ms ||
                now_ms - log_sink.fp_last_check_ms >= (u64)LOG_RECHECK_SEC * 1000ULL)
            {
                log_sink.fp_last_check_ms = now_ms;
                struct stat st_cur;
                if (stat(log_sink.path, &st_cur) != 0 ||
                    st_cur.st_dev != log_sink.fp_dev ||
                    st_cur.st_ino != log_sink.fp_ino)
                {
                    close_log_fp();
                }
            }
        }
    }
}

void log_close(void)
{
    log_flush();
    close_log_fp();
    free(log_sink.path);
    memset(&log_sink, 0, sizeof(log_sink));
}

// copytruncate preserves the inode and the old descriptor offset. A shell
// redirection with > would otherwise create a hole on the next flush.
static void ensure_log_append(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || (!(flags & O_APPEND) && fcntl(fd, F_SETFL, flags | O_APPEND) < 0))
        fprintf(stderr, "[WARNING] Cannot enable append mode on log fd %d: %s\n", fd, strerror(errno));
}

void log_sync_sink(const char* log_path)
{
    if (log_path && log_path[0] == '\0')
    {
        log_path = NULL;
    }

    struct stat st;
    log_sink.stdout_tty = isatty(STDOUT_FILENO);
    log_sink.stderr_tty = isatty(STDERR_FILENO);

    if (fstat(STDOUT_FILENO, &st) == 0 && S_ISREG(st.st_mode))
    {
        log_sink.stdout_is_reg = 1;
        log_sink.stdout_dev = st.st_dev;
        log_sink.stdout_ino = st.st_ino;
    }
    else
    {
        log_sink.stdout_is_reg = 0;
        log_sink.stdout_dev = 0;
        log_sink.stdout_ino = 0;
    }

    if (fstat(STDERR_FILENO, &st) == 0 && S_ISREG(st.st_mode))
    {
        log_sink.stderr_is_reg = 1;
        log_sink.stderr_dev = st.st_dev;
        log_sink.stderr_ino = st.st_ino;
    }
    else
    {
        log_sink.stderr_is_reg = 0;
        log_sink.stderr_dev = 0;
        log_sink.stderr_ino = 0;
    }

    int same_path = (log_path == NULL && log_sink.path == NULL) ||
                    (log_path != NULL && log_sink.path != NULL && strcmp(log_path, log_sink.path) == 0);
    if (!same_path)
    {
        close_log_fp();
        free(log_sink.path);
        log_sink.path = log_path ? strdup(log_path) : NULL;
    }
    else if (log_sink.fp && log_sink.path)
    {
        // Release a rotated/unlinked log file immediately on SIGHUP even during quiet periods.
        struct stat st_cur;
        if (stat(log_sink.path, &st_cur) != 0 ||
            st_cur.st_dev != log_sink.fp_dev ||
            st_cur.st_ino != log_sink.fp_ino)
        {
            close_log_fp();
        }
    }
    log_sink.fp_last_check_ms = 0;
    log_sink.fp_has_fail = 0;
    log_sink.fp_last_fail_ms = 0;

    log_sink.stdout_same = 0;
    log_sink.stderr_same = 0;
    if (log_sink.path && (log_sink.stdout_is_reg || log_sink.stderr_is_reg))
    {
        struct stat st_path;
        if (stat(log_sink.path, &st_path) == 0)
        {
            log_sink.stdout_same = log_sink.stdout_is_reg &&
                                   st_path.st_dev == log_sink.stdout_dev &&
                                   st_path.st_ino == log_sink.stdout_ino;
            log_sink.stderr_same = log_sink.stderr_is_reg &&
                                   st_path.st_dev == log_sink.stderr_dev &&
                                   st_path.st_ino == log_sink.stderr_ino;
        }
    }

    if (log_sink.stdout_same)
    {
        ensure_log_append(STDOUT_FILENO);
        if (!same_path)
        {
            fprintf(stderr, "[WARNING] stdout and log_file ('%s') point to the same file; "
                            "logrotate 'create' cannot reopen stdout automatically (use StandardOutput=null or copytruncate).\n",
                    log_sink.path);
        }
    }
    if (log_sink.stderr_same) ensure_log_append(STDERR_FILENO);

    if (log_sink.fp && log_sink.stdout_same && log_sink.stderr_same)
    {
        close_log_fp();
    }

    log_sink.initialized = 1;
}

static void ensure_log_sink(const char* log_path)
{
    if (log_path && log_path[0] == '\0')
    {
        log_path = NULL;
    }

    if (!log_sink.initialized)
    {
        log_sync_sink(log_path);
        return;
    }

    int same_path = (log_path == NULL && log_sink.path == NULL) ||
                    (log_path != NULL && log_sink.path != NULL && strcmp(log_path, log_sink.path) == 0);
    if (!same_path)
    {
        log_sync_sink(log_path);
    }
}

static int stream_is_same_as_log(FILE* pipe)
{
    if (pipe == stdout)
    {
        return log_sink.stdout_same;
    }
    if (pipe == stderr)
    {
        return log_sink.stderr_same;
    }
    return 0;
}

static FILE* get_log_fp(u64 now_ms)
{
    if (!log_sink.path)
    {
        return NULL;
    }

    const u64 recheck_ms = (u64)LOG_RECHECK_SEC * 1000ULL;

    if (log_sink.fp)
    {
        // Periodically verify the path still maps to the same inode so external
        // unlink/cleanup recreates the file without per-line stat/fopen overhead.
        if (now_ms < log_sink.fp_last_check_ms || (now_ms - log_sink.fp_last_check_ms) >= recheck_ms)
        {
            log_sink.fp_last_check_ms = now_ms;
            struct stat st;
            if (stat(log_sink.path, &st) != 0 ||
                st.st_dev != log_sink.fp_dev ||
                st.st_ino != log_sink.fp_ino)
            {
                close_log_fp();
            }
        }
    }

    if (!log_sink.fp)
    {
        if (log_sink.fp_has_fail &&
            now_ms >= log_sink.fp_last_fail_ms &&
            (now_ms - log_sink.fp_last_fail_ms) < recheck_ms)
        {
            return NULL;
        }

        int fd = open(log_sink.path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
        if (fd >= 0)
        {
            log_sink.fp = fdopen(fd, "a");
            if (!log_sink.fp)
            {
                int saved_errno = errno;
                close(fd);
                errno = saved_errno;
            }
        }
        if (log_sink.fp)
        {
            setvbuf(log_sink.fp, NULL, _IOFBF, 65536);
            struct stat st;
            if (fstat(fileno(log_sink.fp), &st) == 0)
            {
                log_sink.fp_dev = st.st_dev;
                log_sink.fp_ino = st.st_ino;
            }
            if (log_sink.fp_has_fail)
            {
                fprintf(stderr, "[INFO] Reopened log file '%s'.\n", log_sink.path);
            }
            log_sink.fp_last_check_ms = now_ms;
            log_sink.fp_has_fail = 0;
            log_sink.fp_last_fail_ms = 0;
        }
        else
        {
            int saved_errno = errno;
            if (!log_sink.fp_has_fail)
            {
                fprintf(stderr, "[WARNING] Failed to open log file '%s': %s (will retry every %d s).\n",
                        log_sink.path, strerror(saved_errno), LOG_RECHECK_SEC);
            }
            log_sink.fp_has_fail = 1;
            log_sink.fp_last_fail_ms = now_ms;
        }
    }

    return log_sink.fp;
}

void log_format_timestamp(time_t now, char* buf, size_t sz)
{
    struct tm tm_val;

    if (localtime_r(&now, &tm_val))
    {
        snprintf(buf, sz, "[%02d-%02d-%02d %02d:%02d:%02d]",
                 tm_val.tm_year % 100, tm_val.tm_mon + 1, tm_val.tm_mday,
                 tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec);
    }
    else
    {
        buf[0] = '\0';
    }
}

static void log_write_line_ex(FILE* pipe, int write_pipe, const char* log_path, const char* line, int flush_now)
{
    ensure_log_sink(log_path);

    int need_pipe = (write_pipe && pipe != NULL);
    int need_file = (log_sink.path != NULL && !(need_pipe && stream_is_same_as_log(pipe)));
    if (!need_pipe && !need_file)
    {
        return;
    }

    time_t now = time(NULL);
    char ts[24];
    log_format_timestamp(now, ts, sizeof(ts));

    if (need_pipe)
    {
        fprintf(pipe, "%s%s\n", ts, line);
        if (flush_now)
        {
            fflush(pipe);
        }
    }

    // Keep the file copy on the same stream as buffered events when stdout
    // already targets log_path so a second stream cannot reorder events.
    if (need_file && log_sink.stdout_same)
    {
        fprintf(stdout, "%s%s\n", ts, line);
        if (flush_now)
        {
            fflush(stdout);
        }
    }
    else if (need_file)
    {
        u64 now_ms = get_monotonic_ms();
        FILE* fp = get_log_fp(now_ms);
        if (fp)
        {
            if (fprintf(fp, "%s%s\n", ts, line) < 0 || (flush_now && fflush(fp) != 0))
            {
                close_log_fp();
                log_sink.fp_has_fail = 1;
                log_sink.fp_last_fail_ms = now_ms;
            }
        }
    }
}

void log_write_line(FILE* pipe, int write_pipe, const char* log_path, const char* line)
{
    log_write_line_ex(pipe, write_pipe, log_path, line, 1);
}

/**
 * Prints a log message to stdout/stderr along with a file if specified.
 *
 * @param req_lvl The required level for this message.
 * @param cur_lvl The current verbose level.
 * @param error If 1, sets pipe to stderr instead of stdout.
 * @param flush_now If 1, flushes immediately; if 0, buffers for periodic batch flush.
 * @param log_path The configured log file path.
 * @param msg The log message.
 * @param args A VA list of arguments for the message.
 *
 * @return void
 */
static void log_msg_raw(int req_lvl, int cur_lvl, int error, int flush_now, const char* log_path, const char* msg, va_list args)
{
    if (cur_lvl < req_lvl)
    {
        return;
    }

    FILE* pipe = error ? stderr : stdout;
    ensure_log_sink(log_path);

    // We need to format the message.
    va_list args_copy;
    va_copy(args_copy, args);
    int len = vsnprintf(NULL, 0, msg, args_copy);
    va_end(args_copy);

    if (len < 0)
    {
        return;
    }

    char stack_buf[1024];
    int prefix_len = snprintf(stack_buf, sizeof(stack_buf), "[%d] ", req_lvl);
    if (prefix_len < 0)
    {
        return;
    }

    size_t need = (size_t)prefix_len + (size_t)len + 1;
    char *heap_buf = NULL;
    char *full_msg = stack_buf;
    size_t full_sz = sizeof(stack_buf);
    if (need > sizeof(stack_buf))
    {
        heap_buf = malloc(need);
        if (heap_buf)
        {
            memcpy(heap_buf, stack_buf, (size_t)prefix_len);
            full_msg = heap_buf;
            full_sz = need;
        }
    }
    vsnprintf(full_msg + prefix_len, full_sz - (size_t)prefix_len, msg, args);

    // Clear the live stats line before printing on an interactive TTY.
    int pipe_is_tty = error ? log_sink.stderr_tty : log_sink.stdout_tty;
    if (doing_stats && pipe_is_tty && log_sink.stdout_tty)
    {
        printf("\r\033[K");
        fflush(stdout);
        fprintf(pipe, "%s\n", full_msg);
        log_write_line_ex(pipe, 0, log_path, full_msg, flush_now);
    }
    else if (!pipe_is_tty)
    {
        log_write_line_ex(pipe, 1, log_path, full_msg, flush_now);
    }
    else
    {
        fprintf(pipe, "%s\n", full_msg);
        log_write_line_ex(pipe, 0, log_path, full_msg, flush_now);
    }
    free(heap_buf);
}

/**
 * Prints a log message using log_msg_raw() with immediate flush.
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

    log_msg_raw(req_lvl, cfg->verbose, error, 1, (const char*)cfg->log_file, msg, args);

    va_end(args);
}

static void log_event_msg(config__t* cfg, const char* msg, ...)
{
    va_list args;
    va_start(args, msg);

    log_msg_raw(0, cfg->verbose, 0, 0, (const char*)cfg->log_file, msg, args);

    va_end(args);
}

/**
 * Polls the filters map ringbuffer.
 *
 * @param rb A pointer to the ringbuffer.
 * @param timeout_ms Maximum wait time in milliseconds.
 *
 * @return Number of consumed events, or negative errno on failure.
 */
int poll_filters_rb(struct ring_buffer* rb, int timeout_ms)
{
    if (!rb)
    {
        return 0;
    }

    int n = ring_buffer__consume_n(rb, RB_POLL_BATCH);
    if (n != 0)
    {
        return n;
    }

    int epfd = ring_buffer__epoll_fd(rb);
    if (epfd < 0)
    {
        return -EINVAL;
    }

    struct epoll_event ev;
    int cnt = epoll_wait(epfd, &ev, 1, timeout_ms);
    if (cnt < 0)
    {
        return -errno;
    }
    if (cnt == 0)
    {
        return 0;
    }

    return ring_buffer__consume_n(rb, RB_POLL_BATCH);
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

    static const u32 zero_ip6[4] = {0};
    if (memcmp(e->src_ip6, zero_ip6, sizeof(zero_ip6)) != 0 ||
        memcmp(e->dst_ip6, zero_ip6, sizeof(zero_ip6)) != 0)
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
    // Dedicated negative filter_id represents an outbound bypass first-packet pass event.
    if (e->filter_id == OUTBOUND_BYPASS_LOG_ID)
    {
        int is_unconn = (e->flags & FILTER_LOG_FLAG_OUTBOUND_UNCONN) != 0;
        int allow_ip_time = 0;
#ifdef ENABLE_OUTBOUND_ALLOW_IP_SHIELD
        if (!is_unconn)
        {
            allow_ip_time = OUTBOUND_BYPASS_ALLOW_IP_TIME;
        }
#endif
        log_event_msg(cfg, "[OUTBOUND] Passed %s packet '%s:%d' => '%s:%d' (Allow IP Time => %d%s, length => %d)...",
                      protocol_str, src_ip_str, ntohs(e->src_port), dst_ip_str, ntohs(e->dst_port),
                      allow_ip_time, is_unconn ? " [unconn]" : "", e->length);
        return 0;
    }
#endif

    // After the outbound sentinel, negative IDs identify reason-coded automatic bans.
    if (e->filter_id < 0)
    {
        unsigned int reason = (unsigned int)(-(long long)e->filter_id);
        const xdp_reason_meta_t* meta = (reason < (unsigned int)XDP_REASON_MAX)
            ? xdp_reason_get_meta((int)reason)
            : xdp_reason_get_meta(XDP_REASON_NONE);

        if (reason == (unsigned int)XDP_REASON_DROP_TCP_SYN_IP_RL ||
            reason == (unsigned int)XDP_REASON_DROP_UDP_QUIC_IP_RL)
        {
            u32 block_time = e->rule_time;
            if (!block_time)
            {
#ifdef TCP_SYN_IP_BLOCK_TIME
                block_time = TCP_SYN_IP_BLOCK_TIME;
#endif
            }
            // The tag identifies the triggering packet. Both use the same per-IP bucket.
            const char *tag = reason == (unsigned int)XDP_REASON_DROP_TCP_SYN_IP_RL ? "SYN_RL" : "QUIC_RL";
#if defined(ENABLE_QUIC_PREFILTER) && defined(ENABLE_WG_PREFILTER)
            const char *bucket = "QUIC/WG/SYN";
#elif defined(ENABLE_QUIC_PREFILTER)
            const char *bucket = "QUIC/SYN";
#elif defined(ENABLE_WG_PREFILTER)
            const char *bucket = "WG/SYN";
#else
            const char *bucket = "SYN";
#endif
            log_event_msg(cfg, "[%s %u:%s] Blocked %s packet '%s:%d' => '%s:%d' (%s PPS => %llu, Block Time => %u, length => %d)...",
                          tag, reason, meta->name, protocol_str,
                          src_ip_str, ntohs(e->src_port), dst_ip_str, ntohs(e->dst_port),
                          bucket, e->ip_pps, block_time, e->length);
            return 0;
        }

        if (reason == (unsigned int)XDP_REASON_DROP_ICMP_IP_RL)
        {
            u32 block_time = e->rule_time;
            if (!block_time)
            {
#ifdef ICMP_IP_BLOCK_TIME
                block_time = ICMP_IP_BLOCK_TIME;
#endif
            }
            log_event_msg(cfg, "[ICMP_RL %u:%s] Blocked %s packet '%s:%d' => '%s:%d' (ICMP PPS => %llu, Block Time => %u, length => %d)...",
                          reason, meta->name, protocol_str,
                          src_ip_str, ntohs(e->src_port), dst_ip_str, ntohs(e->dst_port),
                          e->ip_pps, block_time, e->length);
            return 0;
        }

        if (reason == (unsigned int)XDP_REASON_DROP_UDP_UNCONN_HARD)
        {
            u32 block_time = e->rule_time;
            if (!block_time)
            {
#ifdef OUTBOUND_UDP_UNCONN_BLOCK_TIME
                block_time = OUTBOUND_UDP_UNCONN_BLOCK_TIME;
#endif
            }
            log_event_msg(cfg, "[UDP_UNCONN_RL %u:%s] Blocked %s packet '%s:%d' => '%s:%d' (IP PPS => %llu [PPS/BPS limit], Block Time => %u, length => %d)...",
                          reason, meta->name, protocol_str,
                          src_ip_str, ntohs(e->src_port), dst_ip_str, ntohs(e->dst_port),
                          e->ip_pps, block_time, e->length);
            return 0;
        }

        if (reason == (unsigned int)XDP_REASON_DROP_PORT_SCAN)
        {
            u32 block_time = e->rule_time;
            if (!block_time)
            {
#ifdef ENABLE_ABUSE_STRIKES
                block_time = abuse_cfg_for_profile(cfg ? cfg->abuse_profile : 0).block_time;
#elif defined(PORT_SCAN_BLOCK_TIME)
                block_time = PORT_SCAN_BLOCK_TIME;
#endif
            }
            log_event_msg(cfg, "[PORT_SCAN %u:%s] Blocked %s packet '%s:%d' => '%s:%d' (Strikes => %llu, Block Time => %u, length => %d)...",
                          reason, meta->name, protocol_str,
                          src_ip_str, ntohs(e->src_port), dst_ip_str, ntohs(e->dst_port),
                          e->ip_pps, block_time, e->length);
            return 0;
        }

        if (reason == (unsigned int)XDP_REASON_DROP_ABUSE_STRIKE)
        {
            u32 block_time = e->rule_time ? (u32)e->rule_time :
                             abuse_cfg_for_profile(cfg ? cfg->abuse_profile : 0).block_time;
            log_event_msg(cfg, "[ABUSE %u:%s] Blocked %s packet '%s:%d' => '%s:%d' (Score => %llu, Block Time => %u, length => %d)...",
                          reason, meta->name, protocol_str,
                          src_ip_str, ntohs(e->src_port), dst_ip_str, ntohs(e->dst_port),
                          e->ip_pps, block_time, e->length);
            return 0;
        }

        u32 block_time = e->rule_time;
        if (!block_time)
        {
            if (e->protocol == IPPROTO_UDP)
            {
#if defined(ENABLE_ABUSE_STRIKES) && defined(UDP_JUNK_BLOCK_TIME) && (UDP_JUNK_BLOCK_TIME > 0)
                block_time = abuse_cfg_for_profile(cfg ? cfg->abuse_profile : 0).block_time;
#elif defined(UDP_JUNK_BLOCK_TIME)
                block_time = UDP_JUNK_BLOCK_TIME;
#endif
            }
            else
            {
#if defined(ENABLE_ABUSE_STRIKES) && defined(JUNK_FILTER_BLOCK_TIME) && (JUNK_FILTER_BLOCK_TIME > 0)
                block_time = abuse_cfg_for_profile(cfg ? cfg->abuse_profile : 0).block_time;
#elif defined(JUNK_FILTER_BLOCK_TIME)
                block_time = JUNK_FILTER_BLOCK_TIME;
#endif
            }
        }
        log_event_msg(cfg, "[JUNK %u:%s] Blocked %s packet '%s:%d' => '%s:%d' (Junk Block Time => %u, length => %d)...",
                      reason, meta->name, protocol_str,
                      src_ip_str, ntohs(e->src_port), dst_ip_str, ntohs(e->dst_port),
                      block_time, e->length);
        return 0;
    }

    if (e->filter_id >= MAX_FILTERS)
    {
        return 1;
    }
    int cfg_idx = e->filter_id;
    int allowed = (e->flags & FILTER_LOG_FLAG_RULE_ALLOW) != 0;
    int block_time = allowed ? 0 : e->rule_time;
    int allow_time = allowed ? e->rule_time : 0;
    if (!(e->flags & FILTER_LOG_FLAG_RULE_SNAPSHOT))
    {
        // Older BPF objects emitted only the compacted map key.
        int key = 0;
        for (cfg_idx = 0; cfg_idx < MAX_FILTERS; cfg_idx++)
        {
            const filter_rule_cfg_t *filter = &cfg->filters[cfg_idx];
            if (filter->set && filter->enabled && key++ == e->filter_id)
            {
                allowed = filter->action != 0;
                block_time = allowed ? 0 : filter->block_time;
                allow_time = allowed ? filter->allow_time : 0;
                break;
            }
        }
        if (cfg_idx == MAX_FILTERS)
        {
            return 1;
        }
    }
    const char *action = allowed ? "Passed" : "Dropped";
    const char* shield_note = "";
    if (!allowed && (e->flags & FILTER_LOG_FLAG_BLOCK_FAILED))
    {
        block_time = 0;
        shield_note = " [block-failed]";
    }
    else if (!allowed && (e->flags & FILTER_LOG_FLAG_BLOCK_SHIELDED))
    {
        block_time = 0;
        shield_note = " [shielded]";
    }
    else if (!allowed && (e->flags & FILTER_LOG_FLAG_BLOCK_SKIPPED))
    {
        block_time = 0;
        shield_note = " [non-blockable]";
    }

    log_event_msg(cfg, "[FILTER %d] %s %s packet '%s:%d' => '%s:%d' (IP PPS => %llu, IP BPS => %llu, Flow PPS => %llu, Flow BPS => %llu, Filter Block Time => %d%s, Filter Allow Time => %d, length => %d)...", cfg_idx + 1, action, protocol_str, src_ip_str, ntohs(e->src_port), dst_ip_str, ntohs(e->dst_port), e->ip_pps, e->ip_bps, e->flow_pps, e->flow_bps, block_time, shield_note, allow_time, e->length);

    return 0;
}
