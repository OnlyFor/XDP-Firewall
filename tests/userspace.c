#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/syscall.h>
#include <stdarg.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#include <loader/utils/xdp.h>
#include <loader/utils/audit.h>
#include <loader/utils/stats.h>

static const char *fail_copy;
static const char *replace_from, *replace_to;
char *__real_strdup(const char *s);
char *__wrap_strdup(const char *s)
{
    if (replace_from && !strcmp(s, "198.51.100.0/24"))
    {
        assert(!rename(replace_from, replace_to));
        replace_from = NULL;
    }
    if (fail_copy && !strcmp(s, fail_copy)) return NULL;
    return __real_strdup(s);
}

// Inject failures on either side of the atomic rename.
static mode_t fail_sync_type;
int fsync(int fd)
{
    struct stat st;
    if (fail_sync_type && !fstat(fd, &st) && (st.st_mode & S_IFMT) == fail_sync_type)
    {
        errno = EIO;
        return -1;
    }
    return syscall(SYS_fsync, fd);
}

static int possible_cpus = 300;
static filter_t banks[2 * MAX_FILTERS];
static u32 generation;
#define rules (banks + (generation & 1) * MAX_FILTERS)
static int writes;
static int fail_key = -1;
static lpm_trie_key_t range_key;
static u64 mock_v4_pass, mock_v4_drop, mock_v6_pass, mock_v6_drop;
static u64 mock_extra_drop = 0, mock_busy = 0, mock_full, mock_error, mock_applied, mock_cancelled, mock_log_dropped;
static u64 mock_filter_allow_extra = 0, mock_filter_drop = 0, mock_filter_shielded = 0;
static u64 mock_pass_bytes = 0, mock_drop_bytes = 0;
static u64 mock_reason_delta[XDP_REASON_MAX];
static filter_stats_t mock_filter_stats[2 * MAX_FILTERS];
static int mock_rb_queued = 0;
static int mock_rb_epfd = -1;
static size_t mock_rb_last_max = 0;

int ring_buffer__consume_n(struct ring_buffer *rb, size_t n)
{
    (void)rb;
    mock_rb_last_max = n;
    if (mock_rb_queued <= 0)
    {
        return 0;
    }
    int take = ((size_t)mock_rb_queued > n) ? (int)n : mock_rb_queued;
    mock_rb_queued -= take;
    return take;
}

int ring_buffer__epoll_fd(const struct ring_buffer *rb)
{
    (void)rb;
    return mock_rb_epfd;
}

int libbpf_num_possible_cpus(void)
{
    return possible_cpus;
}

int bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
    if (fd == 2)
    {
        range_key = *(const lpm_trie_key_t *)key;
        return 0;
    }
    if (fd == 4)
    {
        if (fail_key == -2) return -1;
        generation = *(const u32 *)value;
        return 0;
    }
    assert(fd == 1);
    int idx = *(const int *)key;
    assert(idx >= 0 && idx < 2 * MAX_FILTERS);
    if (idx % MAX_FILTERS == fail_key)
    {
        return -1;
    }
    banks[idx] = *(const filter_t *)value;
    writes++;
    return 0;
}

int bpf_map_lookup_elem(int fd, const void *key, void *value)
{
    if (fd == 4)
    {
        *(u32 *)value = generation;
        return 0;
    }
    if (fd == 1)
    {
        *(filter_t *)value = banks[*(const u32 *)key];
        return 0;
    }
    if (fd == 5)
    {
        u32 idx = *(const u32 *)key;
        assert(idx < 2 * MAX_FILTERS);
        filter_stats_t *fstats = value;
        for (int i = 0; i < possible_cpus; i++)
        {
            memset(&fstats[i], 0, sizeof(fstats[i]));
        }
        fstats[0].allow = mock_filter_stats[idx].allow;
        fstats[possible_cpus - 1].drop = mock_filter_stats[idx].drop;
        return 0;
    }
    assert(fd == 3);
    stats_t *stats = value;
    for (int i = 0; i < possible_cpus; i++)
    {
        memset(&stats[i], 0, sizeof(stats[i]));
        if (!i)
        {
            stats[i].ban_busy = mock_busy;
            stats[i].ban_applied = mock_applied;
            stats[i].ban_cancelled = mock_cancelled;
            stats[i].log_dropped = mock_log_dropped;
            stats[i].pass_bytes = mock_pass_bytes;
            stats[i].v4_pass = mock_v4_pass;
            stats[i].v4_drop = mock_v4_drop;
        }
        if (i == possible_cpus - 1)
        {
            stats[i].ban_full = mock_full;
            stats[i].ban_error = mock_error;
            stats[i].drop_bytes = mock_drop_bytes;
#ifdef ENABLE_IPV6
            stats[i].v6_pass = mock_v6_pass;
            stats[i].v6_drop = mock_v6_drop;
#endif
        }
        if (!i)
        {
            stats[i].cnt[XDP_REASON_DROP_TCP_SYN_IP_RL] = 2;
            stats[i].cnt[XDP_REASON_DROP_UDP_QUIC_INVALID] = 3;
            stats[i].cnt[XDP_REASON_DROP_UDP_QUIC_GLOBAL_RL] = 4;
            stats[i].cnt[XDP_REASON_DROP_UDP_QUIC_IP_SOFT] = 5;
            stats[i].cnt[XDP_REASON_DROP_UDP_QUIC_IP_RL] = 6;
            stats[i].cnt[XDP_REASON_DROP_ABUSE_STRIKE] = 7;
        }
        if (i == possible_cpus - 1)
        {
            stats[i].cnt[XDP_REASON_DROP_ABUSE_STRIKE] += 2;
            stats[i].cnt[XDP_REASON_DROP_ABUSE_STRIKE_FAILED] = 1;
        }
        stats[i].cnt[XDP_REASON_ALLOW_CACHE] = 4;
        stats[i].cnt[XDP_REASON_ALLOW_OUTBOUND] = 2;
        stats[i].cnt[XDP_REASON_ALLOW_FILTER] = 1 + (i == 0 ? mock_filter_allow_extra : 0);
        stats[i].cnt[XDP_REASON_DROP_FILTER] = (i == 0 ? mock_filter_drop : 0);
        stats[i].cnt[XDP_REASON_DROP_FILTER_SHIELDED] = (i == 0 ? mock_filter_shielded : 0);
        stats[i].cnt[XDP_REASON_DROP_BLOCK_MAP] = 5;
        stats[i].cnt[XDP_REASON_DROP_TCP_JUNK_PORT] = 2 + (i == 0 ? mock_extra_drop : 0);
        stats[i].cnt[XDP_REASON_PASS_DEFAULT_TCP] = 2;
        stats[i].cnt[XDP_REASON_PASS_TCP_ORPHAN_ACK] = 1;
    }
    for (int r = 1; r < XDP_REASON_MAX; r++)
        stats[0].cnt[r] += mock_reason_delta[r];
    return 0;
}

int bpf_map_delete_elem(int fd, const void *key)
{
    // Array deletion is unsupported. No filter operation should call this.
    assert(fd == 2);
    range_key = *(const lpm_trie_key_t *)key;
    return 0;
}

static void test_parsers(void)
{
    assert(parse_ip_range("255.255.255.255/32").success);
    assert(parse_ip_range("0.0.0.0/0").success);
    assert(parse_ip_range("192.0.2.1").cidr == 32);
    const char *bad_ips[] = {NULL, "", "1.2.3", "1.2.3.4/33", "1.2.3.4/256",
        "1.2.3.4/-1", "1.2.3.4/", "1.2.3.4/24/1", "invalid", "1.2.3.4/24junk",
        "1.2.3.4/+24", "1.2.3.4/ 24"};
    for (size_t i = 0; i < sizeof(bad_ips) / sizeof(*bad_ips); i++)
    {
        assert(!parse_ip_range(bad_ips[i]).success);
    }
    port_range_t range = parse_port_range(" 0 : 65535 ");
    assert(range.success && range.min == 0 && range.max == 65535);
    range = parse_port_range("443");
    assert(range.success && range.min == 443 && range.max == 443);
    const char *bad_ports[] = {NULL, "", "65536", "-1", "80-79", "80-", "80 junk",
        "80-90 junk", "999999999999999999999999999", "80-90-100"};
    for (size_t i = 0; i < sizeof(bad_ports) / sizeof(*bad_ports); i++)
    {
        assert(!parse_port_range(bad_ports[i]).success);
    }
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC_COARSE, &now);
    u64 before = (u64)now.tv_sec * NANO_TO_SEC + now.tv_nsec;
    assert(get_boot_nano_time() >= before);
    u64 mono_before = get_monotonic_ms();
    assert(get_monotonic_ms() >= mono_before);
}

static void write_config(const char *path, const char *data)
{
    FILE *file = fopen(path, "w");
    assert(file);
    assert(fputs(data, file) >= 0);
    assert(fclose(file) == 0);
}

#ifdef ENABLE_ALLOW_CACHE
static void test_cache_rate_warning(void)
{
    config__t cfg = {0};
    cfg.filters_cnt = 3;
    for (int i = 0; i < cfg.filters_cnt; i++)
    {
        set_filter_defaults(&cfg.filters[i]);
        cfg.filters[i].set = 1;
    }
    filter_rule_cfg_t *drop = &cfg.filters[0], *allow = &cfg.filters[2];
    drop->action = 0;
    s64 *rates[] = {&allow->flow_pps, &allow->flow_bps, &allow->ip_pps, &allow->ip_bps};
    const s64 limits[] = {ALLOW_CACHE_MAX_FLOW_PPS, ALLOW_CACHE_MAX_FLOW_BPS,
                          ALLOW_CACHE_MAX_IP_PPS, ALLOW_CACHE_MAX_IP_BPS};
    assert(!rule_exceeds_cache_limits(allow));
    for (int i = 0; i < 4; i++)
    {
        *rates[i] = limits[i];
        assert(!rule_exceeds_cache_limits(allow));
        *rates[i] = limits[i] + 1;
        assert(rule_exceeds_cache_limits(allow) == (limits[i] != 0));
        *rates[i] = -1;
    }
    drop->flow_bps = ALLOW_CACHE_MAX_FLOW_BPS;
    allow->tcp.enabled = 1;
    cfg.filters[1].set = 0;
    FILE *log = tmpfile();
    int saved = dup(STDERR_FILENO);
    assert(log && saved >= 0 && dup2(fileno(log), STDERR_FILENO) >= 0);
    assert(audit_config(&cfg) == 0); // no cached ALLOW
    allow->allow_time = 60;
    drop->udp.enabled = 1;
    assert(audit_config(&cfg) == 0); // different protocols
    drop->udp.enabled = 0;
    drop->ip_bps = ALLOW_CACHE_MAX_IP_BPS + 1;
#if ALLOW_CACHE_MAX_IP_BPS > 0
    assert(audit_config(&cfg) == 0); // AND includes a guaranteed rescan
#endif
    drop->ip_bps = -1;
#if ALLOW_CACHE_MAX_FLOW_PPS > 0
    allow->flow_pps = ALLOW_CACHE_MAX_FLOW_PPS + 1;
    assert(audit_config(&cfg) == 1); // Only the ALLOW itself exceeds the cache limit
    allow->flow_pps = -1;
#endif
#if defined(ENABLE_IPV6) && defined(ALLOW_SINGLE_IP_V4_V6)
    drop->ip.src_ip = "192.0.2.1";
    allow->ip.src_ip6 = "2001:db8::1";
    assert(!audit_config(&cfg)); // different address families
    drop->ip.src_ip = NULL;
    allow->ip.src_ip6 = NULL;
#endif
    drop->enabled = 0;
    assert(!audit_config(&cfg));
    assert(!fflush(stderr));
    rewind(log);
    char line[512];
    int saw_default_pass_info = 0;
    while (fgets(line, sizeof(line), log))
    {
        assert(!strstr(line, "rate DROP may be skipped"));
        if (strstr(line, "without a trailing catch-all DROP"))
            saw_default_pass_info = 1;
    }
    assert(saw_default_pass_info);
    drop->enabled = 1;
    assert(!audit_config(&cfg)); // Equality forces a rescan via the dynamic cache cap.
    assert(!fflush(stderr) && dup2(saved, STDERR_FILENO) >= 0);
    fclose(log);
    close(saved);
}
#endif

static void test_range_edits(void)
{
    config__t cfg = {0};
    assert(!edit_config_range(&cfg, "192.0.2.1", 1));
    assert(!edit_config_range(&cfg, "198.51.100.42/24", 1));
    assert(!edit_config_range(&cfg, "198.51.100.0/24", 1));
    assert(cfg.drop_ranges_cnt == 2);
    // Hand-written files can contain multiple spellings of the same prefix.
    cfg.drop_ranges[cfg.drop_ranges_cnt++] = strdup("198.51.100.1/24");
    assert(!edit_config_range(&cfg, "203.0.113.0/24", 1));
    assert(!edit_config_range(&cfg, "198.51.100.0/24", 0));
    assert(cfg.drop_ranges_cnt == 2 && !strcmp(cfg.drop_ranges[1], "203.0.113.0/24"));
    assert(!cfg.drop_ranges[2] && !cfg.drop_ranges[3]);
    fail_copy = "0.0.0.0/0";
    assert(edit_config_range(&cfg, fail_copy, 1) && cfg.drop_ranges_cnt == 2);
    fail_copy = NULL;
    assert(!edit_config_range(&cfg, "0.0.0.0/0", 1));
    assert(!edit_config_range(&cfg, "192.0.2.1/32", 0));
    assert(cfg.drop_ranges_cnt == 2 && !strcmp(cfg.drop_ranges[1], "0.0.0.0/0"));
    free_cfg(&cfg);
}

static void test_config(void)
{
    config__t cfg = {0};
    char path[] = P_tmpdir "/xdpfw-test-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    // Load the shipped example with both optional address lists enabled.
    FILE *example = fopen("xdpfw.conf.example", "r");
    FILE *out = fdopen(fd, "w");
    assert(example && out);
    char line[1024];
    while (fgets(line, sizeof(line), example))
    {
        int address = !strncmp(line, "# my_ips =", 10) || !strncmp(line, "# my_ip6s =", 11);
        int pmtud = !strncmp(line, "    # {", 7) && strstr(line, "icmp_enabled = true");
        assert(fputs(pmtud ? line + 6 : address ? line + 2 : line, out) >= 0);
    }
    assert(!ferror(example) && !fclose(example) && !fclose(out));
    assert(!load_cfg(&cfg, path, 1, NULL) && cfg.my_ips_cnt == 1 && cfg.my_ip6s_cnt == 1);
    assert(cfg.filters_cnt == 3);
    assert(cfg.filters[0].action == 1 && cfg.filters[0].ip.dst_ip &&
           cfg.filters[0].icmp.type == 3 && cfg.filters[0].icmp.code == 4);
    assert(cfg.filters[1].action == 1 && cfg.filters[1].ip.dst_ip6 &&
           cfg.filters[1].icmp.type == 2 && cfg.filters[1].icmp.code == 0);
    write_config(path, "log_file = \"\"; interface = (\"eth0\", \"eth1\"); filters = ({tcp_enabled=true; tcp_syn=false; tcp_dport=0;});");
    assert(load_cfg(&cfg, path, 1, NULL) == 0);
    assert(cfg.interfaces_cnt == 2 && cfg.filters_cnt == 1);
    assert(cfg.filters[0].tcp.syn == 0);
    assert(save_cfg(&cfg, "/dev/full") != 0);
    assert(cfg.filters[0].ip.min_ttl == -1);
    cfg.filters[0].tcp.syn = 1;
    fail_sync_type = S_IFREG;
    assert(save_cfg(&cfg, path) == CFG_SAVE_FAILED);
    assert(!load_cfg(&cfg, path, 1, NULL) && cfg.filters[0].tcp.syn == 0);
    cfg.filters[0].tcp.syn = 1;
    fail_sync_type = S_IFDIR;
    assert(save_cfg(&cfg, path) == CFG_DIR_SYNC_FAILED);
    assert(!load_cfg(&cfg, path, 1, NULL) && cfg.filters[0].tcp.syn == 1);
    fail_sync_type = 0;
    cfg.filters[0].tcp.syn = 0;
    assert(save_cfg(&cfg, path) == CFG_SAVED);
    assert(load_cfg(&cfg, path, 1, NULL) == 0);
    assert(cfg.log_file == NULL);
    assert(cfg.filters[0].tcp.syn == 0);
    write_config(path, "log_file = \"\"; filters = ({src_ip=\"bad\";});");
    assert(load_cfg(&cfg, path, 1, NULL) != 0);
    assert(cfg.filters_cnt == 1 && cfg.filters[0].tcp.syn == 0);
    assert(cfg.interfaces_cnt == 2);
    write_config(path, "log_file=\"\"; filters=({action=-1;src_ip6=\"::\";});");
    assert(load_cfg(&cfg, path, 1, NULL) != 0);
    write_config(path, "log_file=\"\"; filters=({src_ip6=\"::\";});");
    assert(load_cfg(&cfg, path, 1, NULL) == 0);
    assert(update_filters(1, 4, &cfg) == 0);
    assert(rules[0].action == 1 && rules[0].block_time == 0);
    assert(rules[0].ip.do_src_ip6);
    assert(cfg.filters[0].block_time == 0);
    write_config(path, "log_file=\"\"; filters=({action=0;},{action=0;block_time=60;});");
    assert(load_cfg(&cfg, path, 1, NULL) == 0);
    assert(cfg.filters[0].block_time == 0 && cfg.filters[1].block_time == 60);
    assert(update_filters(1, 4, &cfg) == 0 && rules[0].block_time == 0);
    assert(update_filters(1, 4, &cfg) == 0 && rules[1].block_time == 60);
    assert(save_cfg(&cfg, path) == 0 && load_cfg(&cfg, path, 1, NULL) == 0);
    assert(cfg.filters[0].block_time == 0 && cfg.filters[1].block_time == 60);
    write_config(path, "log_file=\"\"; filters=({action=0;block_time=-1;});");
    assert(load_cfg(&cfg, path, 1, NULL) != 0);
    write_config(path, "log_file=\"\"; interface=(\"eth0\",\"eth1\"); filters=({tcp_enabled=true;tcp_syn=false;});");
    assert(load_cfg(&cfg, path, 1, NULL) == 0);
    write_config(path, "filters=({tcp_enabled=true;tcp_dport=\"4444\";});");
    fail_copy = "4444";
    assert(load_cfg(&cfg, path, 1, NULL) != 0);
    fail_copy = NULL;
    assert(cfg.filters[0].tcp.syn == 0 && cfg.interfaces_cnt == 2);
    const char *bad_rules[] = {
        "src_ip=\"192.0.2.1\";dst_ip6=\"::1\";", "src_ip6=\"::1\";dst_ip=\"192.0.2.1\";",
        "src_ip=\"192.0.2.1\";src_ip6=\"::1\";dst_ip6=\"::2\";",
        "tcp_enabled=true;tcp_dport=(80,443);", "tcp_enabled=1;", "action=\"drop\";",
        "src_ip=123;", "udp_dport=53;", "tcp_enabled=true;udp_enabled=true;",
        "action=0;allow_time=0;", "action=1;block_time=0;", "tcp_dpport=80;",
        "allow_time=1;block_time=0;", "ip_pps=\"20\";"
    };
    for (size_t i = 0; i < sizeof(bad_rules)/sizeof(*bad_rules); i++)
    {
        char input[256];
        snprintf(input, sizeof(input), "filters=({%s});", bad_rules[i]);
        write_config(path, input);
        assert(load_cfg(&cfg, path, 1, NULL) != 0);
        assert(cfg.filters[0].tcp.syn == 0 && cfg.interfaces_cnt == 2);
    }
    write_config(path, "broken = ;");
    assert(load_cfg(&cfg, path, 1, NULL) != 0);
    assert(cfg.interfaces_cnt == 2);

    FILE *file = fopen(path, "w");
    assert(file);
    fputs("log_file=\"\"; filters=(", file);
    for (int i = 0; i <= MAX_FILTERS; i++)
    {
        fputs(i ? ",{}" : "{}", file);
    }
    fputs(");", file);
    fclose(file);
    assert(load_cfg(&cfg, path, 1, NULL) != 0);
    assert(cfg.interfaces_cnt == 2);
    write_config(path, "log_file=\"\"; stdout_update_time=0;");
    assert(load_cfg(&cfg, path, 1, NULL) != 0);
    write_config(path, "log_file=\"\"; interface=\"eth2\"; filters=();");
    assert(load_cfg(&cfg, path, 1, NULL) == 0);
    assert(cfg.interfaces_cnt == 1 && cfg.filters_cnt == 0);
    assert(!cfg.interfaces[1] && !cfg.strict_attach);
    write_config(path, "strict_attach=1;");
    assert(load_cfg(&cfg, path, 1, NULL) && !cfg.strict_attach);
    write_config(path, "interface=\"eth2\"; strict_attach=true; block_max_entries=65536; block6_max_entries=8192; preserve_blocks=2; block_snapshot_interval=300;");
    assert(!load_cfg(&cfg, path, 1, NULL) && !save_cfg(&cfg, path));
    assert(!load_cfg(&cfg, path, 1, NULL) && cfg.block_max_entries == 65536 && cfg.block6_max_entries == 8192 && cfg.preserve_blocks == 2);
    assert(cfg.strict_attach && cfg.block_snapshot_interval == 300 && cfg.abuse_profile == 0);
    write_config(path, "interface=\"eth2\"; abuse_profile=\"strict\";");
    assert(!load_cfg(&cfg, path, 1, NULL) && cfg.abuse_profile == 3 && !save_cfg(&cfg, path));
    assert(!load_cfg(&cfg, path, 1, NULL) && cfg.abuse_profile == 3);
    abuse_cfg_t scfg = abuse_cfg_for_profile(cfg.abuse_profile);
    assert(scfg.threshold == 6 && scfg.window_sec == 120 && scfg.block_time == 3600);
    assert(ABUSE_ESCALATE_MAX_LEVEL(scfg) == 4 && ABUSE_ESCALATE_SHIFT(scfg) == 2 &&
           ABUSE_ESCALATE_DECAY_HOURS(scfg) == 24 && ABUSE_ESCALATE_MAX_HOURS(scfg) == 168);
    write_config(path, "interface=\"eth2\"; abuse_profile=\"relaxed\";");
    assert(!load_cfg(&cfg, path, 1, NULL) && cfg.abuse_profile == 1);
    abuse_cfg_t rcfg = abuse_cfg_for_profile(cfg.abuse_profile);
    assert(rcfg.block_time == 600 && ABUSE_ESCALATE_MAX_LEVEL(rcfg) == 4 &&
           ABUSE_ESCALATE_SHIFT(rcfg) == 1 && ABUSE_ESCALATE_DECAY_HOURS(rcfg) == 12 &&
           ABUSE_ESCALATE_MAX_HOURS(rcfg) == 6);
    write_config(path, "interface=\"eth2\"; abuse_profile=\"balanced\";");
    assert(!load_cfg(&cfg, path, 1, NULL) && cfg.abuse_profile == 2);
    abuse_cfg_t bcfg = abuse_cfg_for_profile(cfg.abuse_profile);
    assert(bcfg.block_time == 1800 && ABUSE_ESCALATE_MAX_LEVEL(bcfg) == 4 &&
           ABUSE_ESCALATE_SHIFT(bcfg) == 2 && ABUSE_ESCALATE_DECAY_HOURS(bcfg) == 24 &&
           ABUSE_ESCALATE_MAX_HOURS(bcfg) == 72);
    write_config(path, "interface=\"eth2\"; abuse_profile=\"invalid\";");
    assert(load_cfg(&cfg, path, 1, NULL) && cfg.abuse_profile == 2);
    write_config(path, "interface=\"eth2\"; strict_attach=true; block_max_entries=65536; block6_max_entries=8192; preserve_blocks=2; block_snapshot_interval=300;");
    assert(!load_cfg(&cfg, path, 1, NULL));
    write_config(path, "block_snapshot_interval=-1;");
    assert(load_cfg(&cfg, path, 1, NULL) && cfg.block_snapshot_interval == 300);
    write_config(path, "block_snapshot_interval=true;");
    assert(load_cfg(&cfg, path, 1, NULL));
    write_config(path, "preserve_blocks=3;");
    assert(load_cfg(&cfg, path, 1, NULL) && cfg.preserve_blocks == 2);
    write_config(path, "preserve_blocks=true;");
    assert(load_cfg(&cfg, path, 1, NULL));
    write_config(path, "block_max_entries=-1;");
    assert(load_cfg(&cfg, path, 1, NULL) && cfg.block_max_entries == 65536);
    write_config(path, "block6_max_entries=\"123\";");
    assert(load_cfg(&cfg, path, 1, NULL));
    write_config(path, "block_snapshot_interval=0;");
    assert(!load_cfg(&cfg, path, 1, NULL) && !cfg.block_snapshot_interval);
    // A syntactically valid partial write must not replace the running policy.
    config_overrides_t opts = {.verbose = -1, .pin_maps = -1, .update_time = -1,
        .no_stats = -1, .stats_per_second = -1, .stdout_update_time = -1};
    write_config(path, "interface=\"eth0\"; update_time=15; filters=({action=0;});");
    assert(!load_cfg(&cfg, path, 1, &opts) && !update_filters(1, 4, &cfg));
    assert(cfg.block_snapshot_interval == 600);
    u32 before = generation;
    opts.require_filters = 1;
    const char *partial[] = {"interface=\"eth0\";", "# comment only", "filter=({action=0;});",
                             "filters=(); updat_time=10;"};
    for (size_t i = 0; i < sizeof(partial)/sizeof(*partial); i++)
    {
        write_config(path, partial[i]);
        assert(load_cfg(&cfg, path, 1, &opts) != 0);
        assert(cfg.filters_cnt == 1 && cfg.update_time == 15 && generation == before && rules[0].set);
    }
    write_config(path, "interface=(\"eth0\",\"eth1\"); filters=();");
    FILE *truncated = fopen(path, "ab");
    assert(truncated && fputc(0, truncated) == 0 && fputs("bad", truncated) >= 0);
    assert(!fclose(truncated));
    assert(load_cfg(&cfg, path, 1, &opts) && cfg.filters_cnt == 1 && generation == before);
    write_config(path, "interface=(\"eth0\",\"eth1\"); filters=();");
    opts.interface = "eth9";
    assert(!load_cfg(&cfg, path, 1, &opts) && !update_filters(1, 4, &cfg));
    assert(cfg.interfaces_cnt == 1 && !strcmp(cfg.interfaces[0], "eth9"));
    assert(generation == before + 1 && !rules[0].set);
    free_cfg(&cfg);
    unlink(path);
}

static void test_stage1_prefix_pruning(void)
{
#if !defined(ENABLE_IPV6) || defined(ALLOW_SINGLE_IP_V4_V6)
    static config__t cfg;
    cfg.filters_cnt = 1;
    filter_rule_cfg_t *f = cfg.filters;
    set_filter_defaults(f);
    f->set = 1;

    // Derive containment from inclusive interval endpoints, independently of XDP masks.
    char text[32];
    for (unsigned prefix = 0; prefix <= 32; prefix++)
    {
        u64 span = 1ULL << (32 - prefix);
        for (unsigned first = 0; first < 256; first++)
        {
            snprintf(text, sizeof(text), "%u.1.2.3/%u", first, prefix);
            u64 start = ((first << 24) | 0x010203U) & ~(span - 1);
            u64 end = start + span - 1;
            int common = end <= 0x00ffffffU || (start >= 0x7f000000U && end <= 0x7fffffffU);
            f->ip.src_ip = text;
            assert(audit_rule_is_dead(&cfg, 0, NULL) == (common || start >= 0xe0000000U));
            f->ip.src_ip = NULL;
            f->ip.dst_ip = text;
            assert(audit_rule_is_dead(&cfg, 0, NULL) == common);
            f->ip.dst_ip = NULL;
        }
    }
#endif
}

static void test_prefilter_pruning(void)
{
    static config__t cfg;
    cfg.filters_cnt = 1;
    filter_rule_cfg_t *f = cfg.filters;
    set_filter_defaults(f);
    f->set = 1;
    f->ip.max_ttl = 0;
    assert(audit_rule_is_dead(&cfg, 0, NULL));
    f->ip.max_ttl = 1;
    assert(!audit_rule_is_dead(&cfg, 0, NULL));
    f->tcp.enabled = 1;
    f->tcp.sport = "0";
#ifdef ENABLE_TCP_JUNK_FILTER
    assert(audit_config(&cfg) == 1 && audit_rule_is_dead(&cfg, 0, NULL));
    f->tcp.sport = "0-1";
    assert(!audit_rule_is_dead(&cfg, 0, NULL));
    int *flags[] = {&f->tcp.syn, &f->tcp.fin, &f->tcp.rst, &f->tcp.urg};
    for (int i = 0; i < 4; i++)
    {
        *flags[i] = 1;
        assert(!audit_rule_is_dead(&cfg, 0, NULL));
        for (int j = i + 1; j < 4; j++)
        {
            *flags[j] = 1;
            assert(audit_rule_is_dead(&cfg, 0, NULL));
            *flags[j] = -1;
        }
        *flags[i] = -1;
    }
    f->tcp.syn = f->tcp.ack = 0;
    assert(!audit_rule_is_dead(&cfg, 0, NULL));
    f->tcp.rst = 0;
    assert(audit_rule_is_dead(&cfg, 0, NULL));
    f->tcp.syn = f->tcp.cwr = 1;
    assert(!audit_rule_is_dead(&cfg, 0, NULL));
    f->tcp.ece = 0;
    assert(audit_rule_is_dead(&cfg, 0, NULL));
#else
    f->tcp.syn = f->tcp.fin = 1;
    assert(!audit_config(&cfg) && !audit_rule_is_dead(&cfg, 0, NULL));
#endif
    f->tcp.sport = NULL;

    set_filter_defaults(f);
    f->set = 1;
    f->udp.enabled = 1;
    f->udp.dport = "0:0";
#ifdef ENABLE_UDP_JUNK_FILTER
    assert(audit_config(&cfg) == 1 && audit_rule_is_dead(&cfg, 0, NULL));
    f->udp.dport = "0:53";
    assert(!audit_rule_is_dead(&cfg, 0, NULL));
#else
    assert(!audit_config(&cfg) && !audit_rule_is_dead(&cfg, 0, NULL));
#endif
    f->udp.dport = NULL;

    // Stage 1 NDP & Stage 4 ICMPv4/ICMPv6 prefilter reachability.
    set_filter_defaults(f);
    f->set = 1;
    f->icmp.enabled = 1;
    f->ip.dst_ip = "192.0.2.1";
    f->icmp.type = 5; // ICMPv4 Redirect (not in Stage 4 whitelist)
#ifdef ENABLE_ARP_FILTER
    assert(audit_rule_is_dead(&cfg, 0, NULL));
    f->icmp.type = 8;
    f->icmp.code = 1; // ICMPv4 Echo requires code 0
    assert(audit_rule_is_dead(&cfg, 0, NULL));
    f->icmp.code = 0;
    assert(!audit_rule_is_dead(&cfg, 0, NULL));
    f->icmp.type = -1;
    f->icmp.code = 16; // Exceeds max valid ICMPv4 code (15)
    assert(audit_rule_is_dead(&cfg, 0, NULL));
#else
    assert(!audit_rule_is_dead(&cfg, 0, NULL));
#endif
    f->ip.dst_ip = NULL;

#ifdef ENABLE_IPV6
    set_filter_defaults(f);
    f->set = 1;
    f->icmp.enabled = 1;
    f->ip.dst_ip6 = "2001:db8::1";
    f->icmp.type = 135; // Stage 1 NDP NS
#ifdef ENABLE_NDP_FILTER
    {
        const char *reason = NULL;
        assert(audit_rule_is_dead(&cfg, 0, &reason));
        assert(reason && strstr(reason, "NDP"));
    }
    f->icmp.type = 128;
    f->icmp.code = 1; // ICMPv6 Echo requires code 0
    assert(audit_rule_is_dead(&cfg, 0, NULL));
    f->icmp.code = 0;
    assert(!audit_rule_is_dead(&cfg, 0, NULL));
#else
    assert(!audit_rule_is_dead(&cfg, 0, NULL));
#endif
    f->ip.dst_ip6 = NULL;

    // Dual-stack ICMP rule must stay reachable if valid on either family,
    // while per-family deadness (used by trusted-source sync) must still reject the unreachable family.
    set_filter_defaults(f);
    f->set = 1;
    f->icmp.enabled = 1;
    f->ip.src_ip = "192.0.2.1";
    f->ip.src_ip6 = "2001:db8::1";
    f->icmp.type = 8; // Valid on IPv4 only
    assert(!audit_rule_is_dead(&cfg, 0, NULL));
    assert(!audit_rule_is_dead_for_family(&cfg, 0, 0));
#ifdef ENABLE_NDP_FILTER
    assert(audit_rule_is_dead_for_family(&cfg, 0, 1));
#endif
    f->icmp.type = 128; // Valid on IPv6 only
    assert(!audit_rule_is_dead(&cfg, 0, NULL));
#ifdef ENABLE_ARP_FILTER
    assert(audit_rule_is_dead_for_family(&cfg, 0, 0));
#endif
    assert(!audit_rule_is_dead_for_family(&cfg, 0, 1));
    f->icmp.type = 5; // Invalid on both IPv4 and IPv6
#if defined(ENABLE_ARP_FILTER) && defined(ENABLE_NDP_FILTER)
    assert(audit_rule_is_dead(&cfg, 0, NULL));
#endif
    // Cross-stage elimination: IPv4 dies in Stage 1 (loopback) while IPv6 dies in Stage 4 (ICMPv4 type 8).
    f->ip.src_ip = "127.0.0.1";
    f->ip.src_ip6 = "2001:db8::5";
    f->icmp.type = 8;
#ifdef ENABLE_NDP_FILTER
    assert(audit_rule_is_dead(&cfg, 0, NULL));
    assert(audit_rule_is_dead_for_family(&cfg, 0, 0));
    assert(audit_rule_is_dead_for_family(&cfg, 0, 1));
#endif
    // Reverse the two stages: IPv6 loopback and an IPv6-only ICMP type.
    f->ip.src_ip = "192.0.2.1";
    f->ip.src_ip6 = "::1";
    f->icmp.type = 128;
#ifdef ENABLE_ARP_FILTER
    assert(audit_rule_is_dead(&cfg, 0, NULL));
    assert(audit_rule_is_dead_for_family(&cfg, 0, 0));
    assert(audit_rule_is_dead_for_family(&cfg, 0, 1));
#endif
    f->ip.src_ip = NULL;
    f->ip.src_ip6 = NULL;
#endif
}

#ifdef ENABLE_TCP_JUNK_FILTER
static void test_tcp_pruned_publication(void)
{
    static config__t cfg;
    cfg.filters_cnt = 4;
    filter_rule_cfg_t *f = cfg.filters;
    for (int i = 0; i < cfg.filters_cnt; i++)
    {
        set_filter_defaults(&f[i]);
        f[i].set = 1;
        f[i].tcp.enabled = 1;
    }
    // ACK=0 rules out FIN. An omitted ACK still permits FIN+ACK.
    f[0].tcp.fin = 1;
    f[0].tcp.ack = 0;
    f[1].tcp.fin = 1;
    // CWR+SYN needs ECE and a clear ACK. Wildcards can satisfy both.
    f[2].tcp.syn = f[2].tcp.cwr = f[2].tcp.ack = 1;
    f[3].tcp.syn = f[3].tcp.cwr = 1;
    assert(!update_filters(1, 4, &cfg));
    filter_t kept[] = {rules[1], rules[3]};
    assert(kept[0].config_idx == 1 && kept[1].config_idx == 3);
    assert(!update_filters_pruned(1, 4, &cfg));
    assert(!memcmp(rules, kept, sizeof(kept)) && !rules[2].set);

    // An earlier TCP rule requiring even one clear bit cannot cover all TCP.
    cfg.filters_cnt = 2;
    set_filter_defaults(&f[0]);
    set_filter_defaults(&f[1]);
    f[0].set = f[1].set = 1;
    f[0].tcp.enabled = f[1].tcp.enabled = 1;
    assert(audit_rule_is_dead(&cfg, 1, NULL));
    f[0].tcp.psh = 0;
    assert(!audit_rule_is_dead(&cfg, 1, NULL));
    f[0].tcp.psh = 1;
    assert(!audit_rule_is_dead(&cfg, 1, NULL));
}
#endif

static void test_family_pruning(void)
{
    static config__t cfg;
    filter_rule_cfg_t *f = cfg.filters;
    set_filter_defaults(f);
    f->set = 1;
    f->ip.max_len = 41;
    assert(audit_rule_is_dead(&cfg, 0, NULL));
    f->ip.max_len = 42;
    assert(!audit_rule_is_dead(&cfg, 0, NULL));
    f->tcp.enabled = 1;
    f->ip.max_len = 53;
    assert(audit_rule_is_dead(&cfg, 0, NULL));
    f->ip.max_len = 54;
    assert(!audit_rule_is_dead_for_family(&cfg, 0, 0));
#ifdef ENABLE_IPV6
    f->ip.max_len = 73;
    assert(audit_rule_is_dead_for_family(&cfg, 0, 1));
    f->ip.max_len = 74;
    assert(!audit_rule_is_dead_for_family(&cfg, 0, 1));
    f->ip.src_ip6 = "::ffff:192.0.2.1/96";
    assert(audit_rule_is_dead_for_family(&cfg, 0, 1));
    f->ip.src_ip6 = "::ffff:192.0.2.1/95";
    assert(!audit_rule_is_dead_for_family(&cfg, 0, 1));
    f->ip.src_ip6 = NULL;
    f->ip.dst_ip6 = "::ffff:192.0.2.1";
    assert(audit_rule_is_dead_for_family(&cfg, 0, 1));
#ifdef ENABLE_TCP_JUNK_FILTER
    f->ip.dst_ip6 = "ff00::/8";
    assert(audit_rule_is_dead_for_family(&cfg, 0, 1));
#endif
    f->ip.dst_ip6 = NULL;
#endif
    f->ip.max_len = -1;
#ifdef ENABLE_TCP_JUNK_FILTER
    f->ip.dst_ip = "224.0.0.0/4";
    assert(audit_rule_is_dead_for_family(&cfg, 0, 0));
    f->ip.dst_ip = "224.0.0.0/3";
    assert(!audit_rule_is_dead_for_family(&cfg, 0, 0));
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
    f->tcp.enabled = 0;
    f->udp.enabled = 1;
    f->ip.dst_ip = "255.255.255.255";
    f->udp.sport = "66-67";
    f->udp.dport = "68";
    assert(!audit_rule_is_dead_for_family(&cfg, 0, 0));
    f->udp.sport = "66";
    assert(audit_rule_is_dead_for_family(&cfg, 0, 0));
#endif
}

static void test_pruned_publication(void)
{
    config__t cfg = {0};
    set_cfg_defaults(&cfg);
    cfg.filters_cnt = 6;
    filter_rule_cfg_t *f = cfg.filters;
    for (int i = 0; i < cfg.filters_cnt; i++)
    {
        f[i].set = 1;
        f[i].action = 0;
    }
    // Only one side of each dual-stack rule is rejected by Stage 1.
    f[0].ip.src_ip = strdup("127.0.0.1");
    f[0].ip.src_ip6 = strdup("2001:db8::1");
    f[1].ip.src_ip = strdup("192.0.2.1");
    f[1].ip.src_ip6 = strdup("::1");
    f[2].ip.src_ip = strdup("127.0.0.2");
    f[2].ip.src_ip6 = strdup("::1");
    // The live local-address list can differ from the candidate on reload.
    cfg.my_ips[cfg.my_ips_cnt++] = strdup("192.0.2.10");
    cfg.my_ip6s[cfg.my_ip6s_cnt++] = strdup("2001:db8::10");
    f[3].ip.dst_ip = strdup("192.0.2.20");
    f[4].ip.dst_ip6 = strdup("2001:db8::20");
    f[5].ip.dst_ip = strdup("192.0.2.20"); // Shadowed by rule 3.
    assert(!update_filters_pruned(1, 4, &cfg));
    assert(rules[0].config_idx == 0 && rules[0].ip.do_src_ip6);
    assert(rules[1].config_idx == 1 && rules[1].ip.do_src_ip);
    assert(rules[2].config_idx == 3 && rules[3].config_idx == 4);
    assert(!rules[4].set && f[2].set && f[5].set);
    u32 before = generation;
    assert(!update_filters_pruned(1, 4, &cfg) && generation == before);
    f[5].action = 2;
    assert(update_filters_pruned(1, 4, &cfg) && generation == before);
    free_cfg(&cfg);
}

static void test_maps(void)
{
    writes = 0;
    config__t cfg = {0};
    set_cfg_defaults(&cfg);
    cfg.filters[0].set = 1;
    cfg.filters[0].enabled = 0;
    cfg.filters[1].set = 1;
    cfg.filters[1].ip.src_ip6 = strdup("::1");
    cfg.filters[1].ip.dst_ip6 = strdup("2001:db8:1234:5678::abcd");
    cfg.filters[5].set = 1;
    cfg.filters[5].ip.src_ip = strdup("0.0.0.0/0");
    cfg.filters[5].tcp.enabled = 1;
    cfg.filters[5].tcp.dport = strdup("0");
    // Deliberately leave filters_cnt at zero: sparse CLI additions still work.
    assert(update_filters(1, 4, &cfg) == 0);
    assert(writes == 3); // Two active rules and one sentinel; no deletes.
    struct in6_addr addr;
    inet_pton(AF_INET6, "2001:db8:1234:5678::abcd", &addr);
    assert(memcmp(rules[0].ip.dst_ip6, &addr, 16) == 0);
    inet_pton(AF_INET6, "::1", &addr);
    assert(memcmp(rules[0].ip.src_ip6, &addr, 16) == 0);
    assert(rules[0].ip.do_src_ip6 && rules[0].ip.do_dst_ip6);
    assert(rules[1].ip.do_src_ip && rules[1].ip.src_cidr == 0);
    assert(rules[1].tcp.do_dport_min && rules[1].tcp.dport_min == 0);
    assert(!rules[2].set);
    assert(rules[0].config_idx == 1 && rules[1].config_idx == 5);
#ifdef ALLOW_SINGLE_IP_V4_V6
    assert(rules[0].ip_version == 6 && rules[1].ip_version == 4);
    u32 initial = generation;
    cfg.filters[1].ip.src_ip = strdup("192.0.2.1");
    assert(update_filters(1, 4, &cfg) && generation == initial && rules[0].ip_version == 6);
    cfg.filters[1].ip.dst_ip = strdup("192.0.2.2");
    assert(!update_filters(1, 4, &cfg) && generation == initial + 1 && !rules[0].ip_version);
    assert(!update_filters(1, 4, &cfg) && generation == initial + 1);
    free(cfg.filters[1].ip.src_ip);
    free(cfg.filters[1].ip.dst_ip);
    cfg.filters[1].ip.src_ip = cfg.filters[1].ip.dst_ip = NULL;
    assert(!update_filters(1, 4, &cfg) && generation == initial + 2 && rules[0].ip_version == 6);
#endif
    cfg.filters[1].set = 0;
    cfg.filters[5].set = 0;
    assert(update_filters(1, 4, &cfg) == 0 && !rules[0].set);
    cfg.filters[1].set = 1;
    fail_key = 0;
    assert(update_filters(1, 4, &cfg) != 0);
    fail_key = -1;
    u32 before = generation;
    // An interrupted stage is invisible. A delayed commit cannot undo a
    // later writer, even after two flips return to the same bank.
    filter_update_t staged;
    assert(!stage_filters(1, 4, &cfg, 0, &staged) && staged.changed);
    assert(generation == before && !rules[0].set);
    generation += 2;
    assert(commit_filters(4, &staged) && errno == ESTALE && !rules[0].set);
    assert(generation == before + 2);
    before = generation;
    // Fail after writing a prefix, then at the selector. Neither failure is visible.
    fail_key = 1;
    assert(update_filters(1, 4, &cfg) != 0 && generation == before && !rules[0].set);
    fail_key = -2;
    assert(update_filters(1, 4, &cfg) != 0 && generation == before && !rules[0].set);
    fail_key = -1;
    assert(update_filters(1, 4, &cfg) == 0 && rules[0].set && !rules[1].set);
    assert(update_filters(1, 4, &cfg) == 0 && generation == before + 1);
    assert(add_range_drop(2, inet_addr("192.0.2.12"), 24) == 0);
    assert(range_key.prefix_len == 24 && range_key.data == inet_addr("192.0.2.0"));
    assert(add_range_drop(2, 0, 0) == 0 && range_key.data == 0);
    assert(delete_range_drop(2, 0, 0) == 0 && range_key.prefix_len == 0);
    assert(add_range_drop(2, 0, 33) != 0);
#ifdef ENABLE_IPV6
    {
        ip6_range_t r6 = parse_ip6_range("2001:db8:1::abcd/48");
        assert(r6.success && r6.cidr == 48);
        assert(!parse_ip6_range("2001:db8::/129").success);
        assert(!parse_ip6_range("not-an-ip").success);
        assert(is_valid_drop_range("2001:db8::/32") && is_valid_drop_range("192.0.2.0/24"));
        assert(add_range6_drop(2, r6.ip, 129) != 0);
        assert(delete_range6_drop(2, r6.ip, 129) != 0);
        config__t rcfg = {0};
        assert(edit_config_range(&rcfg, "2001:db8:1::abcd/48", 1) == 0 && rcfg.drop_ranges_cnt == 1);
        assert(edit_config_range(&rcfg, "2001:db8:1::/48", 1) == 0 && rcfg.drop_ranges_cnt == 1);
        assert(edit_config_range(&rcfg, "192.0.2.0/24", 1) == 0 && rcfg.drop_ranges_cnt == 2);
        assert(edit_config_range(&rcfg, "2001:db8:1::1234/48", 0) == 0 && rcfg.drop_ranges_cnt == 1);
        assert(!strcmp(rcfg.drop_ranges[0], "192.0.2.0/24"));
        free_cfg(&rcfg);
        // Stage 7 IPv6 CIDR validation and shadowing audit.
        config__t c6 = {0};
        set_filter_defaults(&c6.filters[0]);
        c6.filters[0].set = 1;
        c6.filters[0].enabled = 1;
        c6.filters[0].action = 1;
        c6.filters[0].ip.src_ip6 = strdup("2001:db8:1::/48");
        set_filter_defaults(&c6.filters[1]);
        c6.filters[1].set = 1;
        c6.filters[1].enabled = 1;
        c6.filters[1].action = 1;
        c6.filters[1].ip.src_ip6 = strdup("2001:db8:1::1/128");
        c6.filters_cnt = 2;
        assert(validate_filter(&c6.filters[0]) == 0 && validate_filter(&c6.filters[1]) == 0);
        assert(audit_rule_is_dead(&c6, 1, NULL) == 1);
        free_cfg(&c6);
    }
#endif
    assert(calc_stats(3, possible_cpus, 0, NULL, 0) == 0);
    assert(calc_stats(3, possible_cpus, 1, NULL, 0) == 0);
    assert(calc_stats(3, possible_cpus, 1, NULL, 0) == 0);
    filter_rule_cfg_t invalid = {0};
    set_filter_defaults(&invalid);
    invalid.set = 1;
    invalid.tcp.dport = strdup("65536");
    assert(validate_filter(&invalid) != 0);
    set_filter_defaults(&invalid);
    invalid.ip.min_ttl = 256;
    assert(validate_filter(&invalid) != 0);
    set_filter_defaults(&invalid);
    possible_cpus = -1;
    assert(update_filters(1, 4, &cfg) == 0); // Shared read-only banks do not depend on CPU count.
    assert(calc_stats(3, possible_cpus, 0, NULL, 0) != 0);
    possible_cpus = 300;
#ifdef OUTBOUND_BYPASS_LOG_ID
    filter_log_event_t ob_ev = {
        .filter_id = OUTBOUND_BYPASS_LOG_ID,
        .src_ip = inet_addr("1.1.1.1"),
        .dst_ip = inet_addr("203.0.113.1"),
        .src_port = htons(443),
        .dst_port = htons(40000),
        .protocol = IPPROTO_TCP,
        .length = 60,
    };
    assert(hdl_filters_rb_event(&cfg, &ob_ev, sizeof(ob_ev)) == 0);
#endif
    // Unified reason metadata & negative junk-reason ringbuf events.
    for (int r = XDP_REASON_NONE + 1; r < XDP_REASON_MAX; r++)
    {
        const xdp_reason_meta_t *meta = xdp_reason_get_meta(r);
        assert(meta->cat != STAT_CAT_NONE);
        assert(meta->layer > STAT_LAYER_NONE && meta->layer < STAT_LAYER_MAX);
        assert(meta->name != NULL && meta->name[0] != '\0');
        assert(strcmp(xdp_layer_name(meta->layer), "OTHER") != 0);
    }
    assert(strcmp(xdp_reason_get_meta(XDP_REASON_NONE)->name, "UNKNOWN") == 0);
    assert(strcmp(xdp_reason_get_meta(-1)->name, "UNKNOWN") == 0);
    assert(strcmp(xdp_reason_get_meta(XDP_REASON_MAX)->name, "UNKNOWN") == 0);

    filter_log_event_t junk_ev = {
        .filter_id = -(int)XDP_REASON_DROP_TCP_JUNK_PORT,
        .src_ip = inet_addr("198.51.100.2"),
        .dst_ip = inet_addr("203.0.113.1"),
        .src_port = htons(54321),
        .dst_port = htons(37215),
        .protocol = IPPROTO_TCP,
        .length = 54,
    };
    assert(hdl_filters_rb_event(&cfg, &junk_ev, sizeof(junk_ev)) == 0);
    junk_ev.filter_id = -9999;
    assert(hdl_filters_rb_event(&cfg, &junk_ev, sizeof(junk_ev)) == 0);
    junk_ev.filter_id = INT_MIN;
    assert(hdl_filters_rb_event(&cfg, &junk_ev, sizeof(junk_ev)) == 0);

    // Verify unified stdout/stderr/log_file output:
    // 1) Non-TTY stdout/stderr are timestamped and flushed immediately.
    // 2) Same regular file as log_file is deduplicated per-stream (no duplicate lines).
    // 3) Separate stderr errors still reach log_file when only stdout points to log_file.
    // 4) calc_stats writes the same timestamped [STATS] line to log_file / non-TTY stdout
    //    and suppresses redundant unchanged / all-zero lines.
    {
        char log_tmp[] = P_tmpdir "/xdpfw-logdedup-XXXXXX";
        int tmp_fd = mkstemp(log_tmp);
        assert(tmp_fd >= 0);
        char err_tmp[] = P_tmpdir "/xdpfw-err-XXXXXX";
        int err_fd = mkstemp(err_tmp);
        assert(err_fd >= 0);
        int saved_stdout = dup(STDOUT_FILENO);
        int saved_stderr = dup(STDERR_FILENO);
        assert(saved_stdout >= 0 && saved_stderr >= 0);
        fflush(stdout);
        fflush(stderr);
        assert(dup2(tmp_fd, STDOUT_FILENO) >= 0);
        assert(dup2(tmp_fd, STDERR_FILENO) >= 0);
        free(cfg.log_file);
        cfg.log_file = strdup(log_tmp);
        cfg.verbose = 1;

        // Separate non-append redirections retain their offsets across
        // copytruncate. Both streams must resume at the new end of file.
        int second = open(log_tmp, O_WRONLY);
        assert(second >= 0 && dup2(second, STDERR_FILENO) >= 0);
        close(second);
        log_sync_sink(log_tmp);
        log_msg(&cfg, 0, 0, "before-rotation");
        log_msg(&cfg, 0, 1, "before-rotation-error");
        log_flush();
        assert(!ftruncate(tmp_fd, 0));
        log_msg(&cfg, 0, 0, "after-rotation");
        log_msg(&cfg, 0, 1, "after-rotation-error");
        log_flush();
        char rotated[512] = {0};
        ssize_t bytes = pread(tmp_fd, rotated, sizeof(rotated) - 1, 0);
        assert(bytes > 0 && (size_t)bytes == strlen(rotated));
        assert(strstr(rotated, "after-rotation\n") && strstr(rotated, "after-rotation-error\n"));
        assert(!ftruncate(tmp_fd, 0));
        assert(dup2(tmp_fd, STDERR_FILENO) >= 0);
        log_sync_sink(log_tmp);

        log_msg(&cfg, 0, 0, "flushed-stdout-line");
        log_msg(&cfg, 0, 1, "timestamped-stderr-line");

        // Verify FILTER drop log reflects shielded block suppression accurately.
        {
            filter_rule_cfg_t saved_f0 = cfg.filters[0];
            cfg.filters[0].set = 1;
            cfg.filters[0].enabled = 1;
            cfg.filters[0].action = 0;
            cfg.filters[0].block_time = 60;
            cfg.filters[0].allow_time = 0;

            filter_log_event_t f_ev = {
                .filter_id = 0,
                .src_ip = inet_addr("1.1.1.1"),
                .dst_ip = inet_addr("203.0.113.1"),
                .src_port = htons(443),
                .dst_port = htons(40000),
                .protocol = IPPROTO_TCP,
                .flags = 0,
                .length = 60,
            };
            assert(hdl_filters_rb_event(&cfg, &f_ev, sizeof(f_ev)) == 0);
            // A queued ALLOW survives a reload to DROP, and a removed DROP
            // still has its original index and duration.
            f_ev.flags = FILTER_LOG_FLAG_RULE_SNAPSHOT | FILTER_LOG_FLAG_RULE_ALLOW;
            f_ev.rule_time = 65535;
            assert(hdl_filters_rb_event(&cfg, &f_ev, sizeof(f_ev)) == 0);
            f_ev.filter_id = 17;
            f_ev.flags = FILTER_LOG_FLAG_RULE_SNAPSHOT | (LOOKUP_TCP_NO_OWNER << FILTER_LOG_LOOKUP_SHIFT);
            f_ev.rule_time = 0;
            assert(hdl_filters_rb_event(&cfg, &f_ev, sizeof(f_ev)) == 0);
            f_ev.flags = FILTER_LOG_FLAG_RULE_SNAPSHOT;
            f_ev.rule_time = 1;
            assert(hdl_filters_rb_event(&cfg, &f_ev, sizeof(f_ev)) == 0);
            f_ev.filter_id = 0;
            f_ev.flags = FILTER_LOG_FLAG_BLOCK_SHIELDED | FILTER_LOG_FLAG_RULE_SNAPSHOT;
            assert(hdl_filters_rb_event(&cfg, &f_ev, sizeof(f_ev)) == 0);
            f_ev.flags = FILTER_LOG_FLAG_RULE_SNAPSHOT | FILTER_LOG_FLAG_BLOCK_FAILED;
            f_ev.rule_time = 60;
            assert(hdl_filters_rb_event(&cfg, &f_ev, sizeof(f_ev)) == 0);
            f_ev.flags = FILTER_LOG_FLAG_BLOCK_SKIPPED;
            assert(hdl_filters_rb_event(&cfg, &f_ev, sizeof(f_ev)) == 0);
#ifdef OUTBOUND_BYPASS_LOG_ID
            filter_log_event_t ob_u_ev = {
                .filter_id = OUTBOUND_BYPASS_LOG_ID,
                .src_ip = inet_addr("1.1.1.1"),
                .dst_ip = inet_addr("203.0.113.1"),
                .src_port = htons(443),
                .dst_port = htons(40000),
                .protocol = IPPROTO_UDP,
                .flags = FILTER_LOG_FLAG_OUTBOUND_UNCONN,
                .length = 60,
            };
            assert(hdl_filters_rb_event(&cfg, &ob_u_ev, sizeof(ob_u_ev)) == 0);
#endif
            filter_log_event_t syn_rl_ev = {
                .filter_id = -(int)XDP_REASON_DROP_TCP_SYN_IP_RL,
                .src_ip = inet_addr("198.51.100.33"),
                .dst_ip = inet_addr("203.0.113.1"),
                .src_port = htons(54321),
                .dst_port = htons(443),
                .protocol = IPPROTO_TCP,
                .ip_pps = 41,
                .length = 64,
            };
            assert(hdl_filters_rb_event(&cfg, &syn_rl_ev, sizeof(syn_rl_ev)) == 0);
            filter_log_event_t quic_rl_ev = {
                .filter_id = -(int)XDP_REASON_DROP_UDP_QUIC_IP_RL,
                .src_ip = inet_addr("198.51.100.38"),
                .dst_ip = inet_addr("203.0.113.1"),
                .src_port = htons(54321),
                .dst_port = htons(443),
                .protocol = IPPROTO_UDP,
                .ip_pps = 41,
                .length = 1242,
            };
            assert(hdl_filters_rb_event(&cfg, &quic_rl_ev, sizeof(quic_rl_ev)) == 0);
            filter_log_event_t icmp_rl_ev = {
                .filter_id = -(int)XDP_REASON_DROP_ICMP_IP_RL,
                .src_ip = inet_addr("198.51.100.34"),
                .dst_ip = inet_addr("203.0.113.1"),
                .protocol = IPPROTO_ICMP,
                .ip_pps = 21,
                .length = 42,
            };
            assert(hdl_filters_rb_event(&cfg, &icmp_rl_ev, sizeof(icmp_rl_ev)) == 0);
            filter_log_event_t pscan_ev = {
                .filter_id = -(int)XDP_REASON_DROP_PORT_SCAN,
                .src_ip = inet_addr("198.51.100.36"),
                .dst_ip = inet_addr("203.0.113.1"),
                .src_port = htons(54321),
                .dst_port = htons(8082),
                .protocol = IPPROTO_TCP,
                .ip_pps = 3,
                .length = 60,
            };
            assert(hdl_filters_rb_event(&cfg, &pscan_ev, sizeof(pscan_ev)) == 0);
            filter_log_event_t abuse_ev = {
                .filter_id = -(int)XDP_REASON_DROP_ABUSE_STRIKE,
                .src_ip = inet_addr("198.51.100.39"),
                .dst_ip = inet_addr("203.0.113.1"),
                .src_port = htons(54321),
                .dst_port = htons(443),
                .protocol = IPPROTO_UDP,
                .ip_pps = 12,
                .length = 50,
            };
            assert(hdl_filters_rb_event(&cfg, &abuse_ev, sizeof(abuse_ev)) == 0);
            cfg.filters[0] = saved_f0;
        }

        // Redirect stderr elsewhere while stdout still points to log_tmp: error must still reach log_tmp once.
        fflush(stderr);
        assert(dup2(err_fd, STDERR_FILENO) >= 0);
        log_sync_sink(cfg.log_file);
        log_msg(&cfg, 0, 1, "separate-stderr-line");
        log_flush();

        char buf[4096] = {0};
        ssize_t nread = pread(tmp_fd, buf, sizeof(buf) - 1, 0);
        assert(nread > 0);
        const char *p1 = strstr(buf, "][0] flushed-stdout-line\n");
        assert(p1 != NULL && strstr(p1 + 1, "][0] flushed-stdout-line\n") == NULL);
        const char *p2 = strstr(buf, "][0] timestamped-stderr-line\n");
        assert(p2 != NULL && strstr(p2 + 1, "][0] timestamped-stderr-line\n") == NULL);
        const char *p3 = strstr(buf, "][0] separate-stderr-line\n");
        assert(p3 != NULL && strstr(p3 + 1, "][0] separate-stderr-line\n") == NULL);
        assert(strstr(buf, "Filter Block Time => 60, Filter Allow Time => 0") != NULL);
        assert(strstr(buf, "[FILTER 1] Passed TCP") != NULL);
        assert(strstr(buf, "Filter Block Time => 0, Filter Allow Time => 65535") != NULL);
        assert(strstr(buf, "[FILTER 18] Dropped TCP") != NULL);
        assert(strstr(buf, "[tcp-no-owner]"));
        assert(strstr(buf, "Filter Block Time => 1, Filter Allow Time => 0") != NULL);
        assert(strstr(buf, "Filter Block Time => 0 [shielded], Filter Allow Time => 0") != NULL);
        assert(strstr(buf, "Filter Block Time => 0 [block-failed]") != NULL);
        assert(strstr(buf, "Filter Block Time => 0 [non-blockable], Filter Allow Time => 0") != NULL);
#ifdef OUTBOUND_BYPASS_LOG_ID
        assert(strstr(buf, "Allow IP Time => 0 [unconn], length => 60") != NULL);
#endif
#if defined(ENABLE_QUIC_PREFILTER) && defined(ENABLE_WG_PREFILTER)
        assert(strstr(buf, "TCP_SYN_IP_RL] Blocked TCP packet '198.51.100.33:54321' => '203.0.113.1:443' (QUIC/WG/SYN PPS => 41, Block Time => ") != NULL);
        assert(strstr(buf, "QUIC_IP_RL] Blocked UDP packet '198.51.100.38:54321' => '203.0.113.1:443' (QUIC/WG/SYN PPS => 41, Block Time => ") != NULL);
#elif defined(ENABLE_QUIC_PREFILTER)
        assert(strstr(buf, "TCP_SYN_IP_RL] Blocked TCP packet '198.51.100.33:54321' => '203.0.113.1:443' (QUIC/SYN PPS => 41, Block Time => ") != NULL);
        assert(strstr(buf, "QUIC_IP_RL] Blocked UDP packet '198.51.100.38:54321' => '203.0.113.1:443' (QUIC/SYN PPS => 41, Block Time => ") != NULL);
#elif defined(ENABLE_WG_PREFILTER)
        assert(strstr(buf, "TCP_SYN_IP_RL] Blocked TCP packet '198.51.100.33:54321' => '203.0.113.1:443' (WG/SYN PPS => 41, Block Time => ") != NULL);
        assert(strstr(buf, "QUIC_IP_RL] Blocked UDP packet '198.51.100.38:54321' => '203.0.113.1:443' (WG/SYN PPS => 41, Block Time => ") != NULL);
#else
        assert(strstr(buf, "TCP_SYN_IP_RL] Blocked TCP packet '198.51.100.33:54321' => '203.0.113.1:443' (SYN PPS => 41, Block Time => ") != NULL);
#endif
        assert(strstr(buf, "ICMP_IP_RL] Blocked ICMP packet '198.51.100.34:0' => '203.0.113.1:0' (ICMP PPS => 21, Block Time => ") != NULL);
        assert(strstr(buf, "PORT_SCAN] Blocked TCP packet '198.51.100.36:54321' => '203.0.113.1:8082' (Strikes => 3, Block Time => ") != NULL);
        assert(strstr(buf, "ABUSE_STRIKE] Blocked UDP packet '198.51.100.39:54321' => '203.0.113.1:443' (Score => 12, Block Time => ") != NULL);

        // A separate append stream would leave stdout behind the end of the file.
        assert(lseek(tmp_fd, 0, SEEK_CUR) == nread);

        // Verify calc_stats writes once (no dup with log_file) and skips unchanged lines.
        assert(calc_stats(3, possible_cpus, 0, cfg.log_file, 0) == 0);
        off_t sz_after_first = lseek(tmp_fd, 0, SEEK_END);
        assert(sz_after_first > nread);
        memset(buf, 0, sizeof(buf));
        assert(pread(tmp_fd, buf, sizeof(buf) - 1, nread) > 0);
        const char *s1 = strstr(buf, "][STATS] Allowed: ");
        assert(s1 != NULL && strstr(s1 + 1, "][STATS] Allowed: ") == NULL);
        assert(strstr(s1, "Passed: ") != NULL && strstr(s1, "TCP_ORPHAN_ACK:") != NULL && strstr(s1, "DEFAULT_TCP:") != NULL);
        // Across 300 CPUs, every verdict contributes to exactly one layer.
        assert(strstr(s1, "Dropped: 2130  |"));
        assert(strstr(s1, "TCP=602(") && strstr(s1, "TCP_SYN_IP_RL:2"));
        assert(strstr(s1, "UDP=18(QUIC_INVALID:3,QUIC_GLOBAL_RL:4,QUIC_IP_SOFT:5,QUIC_IP_RL:6)"));
        assert(strstr(s1, "FILTER=10(ABUSE_STRIKE:9,ABUSE_STRIKE_FAILED:1)"));

        assert(calc_stats(3, possible_cpus, 0, cfg.log_file, 0) == 0);
        off_t sz_after_dup = lseek(tmp_fd, 0, SEEK_END);
        assert(sz_after_dup == sz_after_first);

        // Verify per-second mode skips the synthetic baseline-only sample, logs the first
        // real zero interval once, suppresses consecutive all-zero lines, and reports non-zero deltas.
        assert(calc_stats(3, possible_cpus, 1, cfg.log_file, 0) == 0);
        assert(lseek(tmp_fd, 0, SEEK_END) == sz_after_dup);
        assert(calc_stats(3, possible_cpus, 1, cfg.log_file, 0) == 0);
        off_t sz_after_pps1 = lseek(tmp_fd, 0, SEEK_END);
        assert(sz_after_pps1 > sz_after_dup);
        assert(calc_stats(3, possible_cpus, 1, cfg.log_file, 0) == 0);
        assert(lseek(tmp_fd, 0, SEEK_END) == sz_after_pps1);

        mock_extra_drop++;
        assert(calc_stats(3, possible_cpus, 1, cfg.log_file, 0) == 0);
        off_t sz_after_pps2 = lseek(tmp_fd, 0, SEEK_END);
        assert(sz_after_pps2 > sz_after_pps1);
        memset(buf, 0, sizeof(buf));
        assert(pread(tmp_fd, buf, sizeof(buf) - 1, sz_after_pps1) > 0);
        assert(strstr(buf, "TCP_JUNK_PORT:") != NULL);
        assert(strstr(buf, "\033[") == NULL);

        // Verify calc_stats writes to a distinct log_file even when stdout points elsewhere,
        // and continues writing cleanly at offset 0 after external truncation (`truncate -s 0`).
        char separate_log[] = P_tmpdir "/xdpfw-statslog-XXXXXX";
        int sep_fd = mkstemp(separate_log);
        assert(sep_fd >= 0);
        assert(calc_stats(3, possible_cpus, 0, separate_log, 0) == 0);
        memset(buf, 0, sizeof(buf));
        assert(pread(sep_fd, buf, sizeof(buf) - 1, 0) > 0);
        assert(strstr(buf, "][STATS] Allowed: ") != NULL);

        assert(ftruncate(sep_fd, 0) == 0);
        mock_extra_drop++;
        assert(calc_stats(3, possible_cpus, 0, separate_log, 0) == 0);
        memset(buf, 0, sizeof(buf));
        ssize_t sep_read = pread(sep_fd, buf, sizeof(buf) - 1, 0);
        assert(sep_read > 0 && buf[0] == '[');
        assert(strstr(buf, "][STATS] Allowed: ") != NULL);

        // Verify ringbuf event logs are buffered in log_file (no per-event fflush)
        // and written out cleanly on log_flush().
        {
            char batch_log[] = P_tmpdir "/xdpfw-batchlog-XXXXXX";
            int batch_fd = mkstemp(batch_log);
            assert(batch_fd >= 0);
            char *saved_log_file = cfg.log_file;
            cfg.log_file = strdup(batch_log);
            log_sync_sink(cfg.log_file);

            filter_log_event_t batch_ev = {
                .filter_id = -(int)XDP_REASON_DROP_PORT_SCAN,
                .src_ip = inet_addr("198.51.100.37"),
                .dst_ip = inet_addr("203.0.113.1"),
                .src_port = htons(54322),
                .dst_port = htons(8083),
                .protocol = IPPROTO_TCP,
                .ip_pps = 3,
                .length = 60,
            };
            assert(hdl_filters_rb_event(&cfg, &batch_ev, sizeof(batch_ev)) == 0);
            assert(lseek(batch_fd, 0, SEEK_END) == 0);
            log_flush();
            assert(lseek(batch_fd, 0, SEEK_END) > 0);
            memset(buf, 0, sizeof(buf));
            assert(pread(batch_fd, buf, sizeof(buf) - 1, 0) > 0);
            assert(strstr(buf, "PORT_SCAN] Blocked TCP packet '198.51.100.37:54322'") != NULL);

            free(cfg.log_file);
            cfg.log_file = saved_log_file;
            log_sync_sink(cfg.log_file);
            close(batch_fd);
            unlink(batch_log);
        }

        // Verify log_write_line with write_pipe=0 still writes to log_file even when stdout overlaps it.
        off_t sz_before_fileonly = lseek(tmp_fd, 0, SEEK_END);
        log_write_line(stdout, 0, cfg.log_file, "file-only-same-stdout");
        off_t sz_after_fileonly = lseek(tmp_fd, 0, SEEK_END);
        assert(sz_after_fileonly > sz_before_fileonly);
        memset(buf, 0, sizeof(buf));
        assert(pread(tmp_fd, buf, sizeof(buf) - 1, sz_before_fileonly) > 0);
        assert(strstr(buf, "]file-only-same-stdout\n") != NULL);

        // Verify reset_stats_log_state() forces a fresh emit while preserving PPS sample baseline.
        assert(calc_stats(3, possible_cpus, 1, separate_log, 0) == 0);
        off_t sep_sz_pps0 = lseek(sep_fd, 0, SEEK_END);
        reset_stats_log_state();
        mock_extra_drop++;
        assert(calc_stats(3, possible_cpus, 1, separate_log, 0) == 0);
        off_t sep_sz_pps1 = lseek(sep_fd, 0, SEEK_END);
        assert(sep_sz_pps1 > sep_sz_pps0);
        memset(buf, 0, sizeof(buf));
        assert(pread(sep_fd, buf, sizeof(buf) - 1, sep_sz_pps0) > 0);
        assert(strstr(buf, "TCP_JUNK_PORT:") != NULL);

        // Verify reset_stats_state() forces a fresh baseline emit even if counters are unchanged,
        // and empty log_file "" is treated as unset.
        assert(calc_stats(3, possible_cpus, 0, separate_log, 0) == 0);
        off_t sep_sz_before = lseek(sep_fd, 0, SEEK_END);
        assert(calc_stats(3, possible_cpus, 0, separate_log, 0) == 0);
        assert(lseek(sep_fd, 0, SEEK_END) == sep_sz_before);
        reset_stats_state();
        assert(calc_stats(3, possible_cpus, 0, "", 0) == 0);
        assert(lseek(sep_fd, 0, SEEK_END) == sep_sz_before);
        reset_stats_state();
        assert(calc_stats(3, possible_cpus, 0, separate_log, 0) == 0);
        assert(lseek(sep_fd, 0, SEEK_END) > sep_sz_before);

        // A restore alone is visible once. Repeated samples and resets never add it again.
        reset_stats_state();
        off_t restored_pos = lseek(sep_fd, 0, SEEK_END);
        assert(!calc_stats(3, possible_cpus, 0, separate_log, 128));
        memset(buf, 0, sizeof(buf));
        assert(pread(sep_fd, buf, sizeof(buf) - 1, restored_pos) > 0);
        assert(strstr(buf, "Bans (total) total=128 restored=128 applied=0 cancelled=0"));
        restored_pos = lseek(sep_fd, 0, SEEK_END);
        assert(!calc_stats(3, possible_cpus, 0, separate_log, 128));
        assert(lseek(sep_fd, 0, SEEK_END) == restored_pos);

        // Ban-only changes must survive both cumulative and idle PPS deduplication.
        for (int per_sec = 0; per_sec <= 1; per_sec++)
        {
            reset_stats_state();
            for (int i = 0; i < 3; i++) assert(!calc_stats(3, possible_cpus, per_sec, separate_log, 128));
            off_t pos = lseek(sep_fd, 0, SEEK_END);
            mock_busy++;
            mock_full += 2;
            mock_error += 3;
            assert(!calc_stats(3, possible_cpus, per_sec, separate_log, 128));
            memset(buf, 0, sizeof(buf));
            assert(pread(sep_fd, buf, sizeof(buf) - 1, pos) > 0);
            assert(strstr(buf, per_sec ? "Ban failures (delta) busy=1 full=2 error=3" :
                                         "Ban failures (total) busy=1 full=2 error=3"));
            for (int i = 0; i < 2; i++) assert(!calc_stats(3, possible_cpus, per_sec, separate_log, 128));
            pos = lseek(sep_fd, 0, SEEK_END);
            mock_applied += 2;
            mock_cancelled++;
            mock_log_dropped += 5;
            assert(!calc_stats(3, possible_cpus, per_sec, separate_log, 128));
            memset(buf, 0, sizeof(buf));
            assert(pread(sep_fd, buf, sizeof(buf) - 1, pos) > 0);
            assert(strstr(buf, per_sec ? "Auto bans (delta) applied=2 cancelled=1" :
                                         "Bans (total) total=130 restored=128 applied=2 cancelled=1"));
            assert(strstr(buf, per_sec ? "Logs dropped (delta)=5" : "Logs dropped (total)=5"));
            if (per_sec) assert(!strstr(buf, "restored="));
            else
            {
                reset_stats_state();
                pos = lseek(sep_fd, 0, SEEK_END);
                assert(!calc_stats(3, possible_cpus, 0, separate_log, 0));
                memset(buf, 0, sizeof(buf));
                assert(pread(sep_fd, buf, sizeof(buf) - 1, pos) > 0);
                assert(strstr(buf, "Bans (total) total=2 restored=0 applied=2 cancelled=1"));
            }
        }

        mock_busy = mock_full = mock_error = mock_applied = mock_cancelled = mock_log_dropped = 0;
        // Verify unlink() rotation recovery after LOG_RECHECK_SEC and sub-1 PPS ("<1") formatting.
        reset_stats_state();
        assert(calc_stats(3, possible_cpus, 1, separate_log, 0) == 0);
        assert(unlink(separate_log) == 0);
        usleep(2100 * 1000);
        mock_extra_drop++;
        assert(calc_stats(3, possible_cpus, 1, separate_log, 0) == 0);
        int recreated_fd = open(separate_log, O_RDONLY);
        assert(recreated_fd >= 0);
        memset(buf, 0, sizeof(buf));
        assert(pread(recreated_fd, buf, sizeof(buf) - 1, 0) > 0);
        assert(strstr(buf, "Dropped: <1 PPS") != NULL);
        assert(strstr(buf, "TCP=<1(TCP_JUNK_PORT:<1)") != NULL);
        close(recreated_fd);

        // Verify per-rule inline breakdown for FILTER_ALLOW and FILTER_DROP (total, shielded, top-N, and per-second delta).
        reset_stats_state();
        memset(mock_filter_stats, 0, sizeof(mock_filter_stats));
        mock_filter_allow_extra = 0;
        mock_filter_drop = 440;
        mock_filter_shielded = 0;
        mock_filter_stats[0].allow = 200; // #1
        mock_filter_stats[2].allow = 100; // #3
        mock_filter_stats[7].drop = 420;  // #8
        mock_filter_stats[8].drop = 20;   // #9
        assert(calc_stats_with_filters(3, 5, -1, possible_cpus, 0, separate_log, 0) == 0);
        recreated_fd = open(separate_log, O_RDONLY);
        assert(recreated_fd >= 0);
        off_t pos = lseek(recreated_fd, 0, SEEK_END);
        assert(pos > 0);
        memset(buf, 0, sizeof(buf));
        assert(pread(recreated_fd, buf, sizeof(buf) - 1, 0) > 0);
        assert(strstr(buf, "FILTER_ALLOW:300[#1:200,#3:100]") != NULL);
        assert(strstr(buf, "FILTER_DROP:440[#8:420,#9:20]") != NULL);

        // When FILTER_SHIELDED is also present, rule drops attach after FILTER=(...) so totals stay consistent.
        mock_filter_shielded = 10;
        mock_filter_stats[7].drop = 430;
        assert(calc_stats_with_filters(3, 5, -1, possible_cpus, 0, separate_log, 0) == 0);
        memset(buf, 0, sizeof(buf));
        assert(pread(recreated_fd, buf, sizeof(buf) - 1, pos) > 0);
        assert(strstr(buf, "FILTER_DROP:440,FILTER_SHIELDED:10") != NULL);
        assert(strstr(buf, ")[#8:430,#9:20]") != NULL);
        pos = lseek(recreated_fd, 0, SEEK_END);

        // Top-8 sorting + ",+K" truncation when >8 rules match.
        mock_filter_shielded = 0;
        memset(mock_filter_stats, 0, sizeof(mock_filter_stats));
        for (u32 r = 0; r < 10; r++) mock_filter_stats[r].drop = (u64)(r + 1) * 10;
        mock_filter_drop = 550;
        assert(calc_stats_with_filters(3, 5, -1, possible_cpus, 0, separate_log, 0) == 0);
        memset(buf, 0, sizeof(buf));
        assert(pread(recreated_fd, buf, sizeof(buf) - 1, pos) > 0);
        assert(strstr(buf, "FILTER_DROP:550[#10:100,#9:90,#8:80,#7:70,#6:60,#5:50,#4:40,#3:30,+2]") != NULL);
        pos = lseek(recreated_fd, 0, SEEK_END);

        // Per-second delta mode with sub-1 PPS ("<1") formatting.
        reset_stats_state();
        assert(calc_stats_with_filters(3, 5, -1, possible_cpus, 1, separate_log, 0) == 0);
        usleep(2100 * 1000);
        mock_filter_allow_extra += 1;
        mock_filter_stats[2].allow += 1;
        mock_filter_drop += 1;
        mock_filter_stats[8].drop += 1;
        assert(calc_stats_with_filters(3, 5, -1, possible_cpus, 1, separate_log, 0) == 0);
        memset(buf, 0, sizeof(buf));
        assert(pread(recreated_fd, buf, sizeof(buf) - 1, pos) > 0);
        assert(strstr(buf, "FILTER_ALLOW:<1[#3:<1]") != NULL);
        assert(strstr(buf, "FILTER_DROP:<1[#9:<1]") != NULL);
        close(recreated_fd);
        mock_filter_allow_extra = mock_filter_drop = mock_filter_shielded = 0;
        memset(mock_filter_stats, 0, sizeof(mock_filter_stats));

        // Verify RX byte totals (KiB/MiB) and per-second bitrate (Kbps/Mbps).
        reset_stats_state();
        mock_pass_bytes = 12ULL * 1024ULL * 1024ULL + 512ULL * 1024ULL; // 12.5 MiB
        mock_drop_bytes = 1536ULL;                                      // 1.5 KiB
        recreated_fd = open(separate_log, O_RDONLY);
        assert(recreated_fd >= 0);
        pos = lseek(recreated_fd, 0, SEEK_END);
        assert(calc_stats(3, possible_cpus, 0, separate_log, 0) == 0);
        memset(buf, 0, sizeof(buf));
        assert(pread(recreated_fd, buf, sizeof(buf) - 1, pos) > 0);
        assert(strstr(buf, "RX: pass=12.5 MiB drop=1.5 KiB") != NULL);
        pos = lseek(recreated_fd, 0, SEEK_END);

        reset_stats_state();
        assert(calc_stats(3, possible_cpus, 1, separate_log, 0) == 0);
        usleep(1000 * 1000);
        mock_pass_bytes += 1250000ULL; // ~10 Mbps over 1s
        mock_drop_bytes += 12500ULL;   // ~100 Kbps over 1s
        assert(calc_stats(3, possible_cpus, 1, separate_log, 0) == 0);
        memset(buf, 0, sizeof(buf));
        assert(pread(recreated_fd, buf, sizeof(buf) - 1, pos) > 0);
        assert(strstr(buf, "RX: pass=") != NULL);
        assert(strstr(buf, " Mbps drop=") != NULL);
        assert(strstr(buf, " Kbps") != NULL);
        close(recreated_fd);
        mock_pass_bytes = mock_drop_bytes = 0;

        // Verify fopen() failure backoff suppresses immediate retries and recovers after log_sync_sink().
        char missing_dir[] = P_tmpdir "/xdpfw-logdir-XXXXXX";
        assert(mkdtemp(missing_dir) != NULL);
        assert(rmdir(missing_dir) == 0);
        char missing_log[256];
        snprintf(missing_log, sizeof(missing_log), "%s/xdpfw.log", missing_dir);
        log_write_line(NULL, 0, missing_log, "open-fail-initial");
        assert(mkdir(missing_dir, 0700) == 0);
        log_write_line(NULL, 0, missing_log, "open-fail-backed-off");
        assert(access(missing_log, F_OK) != 0);
        log_sync_sink(missing_log);
        log_write_line(NULL, 0, missing_log, "open-recovered");
        int rec_fd = open(missing_log, O_RDONLY);
        assert(rec_fd >= 0);
        memset(buf, 0, sizeof(buf));
        assert(pread(rec_fd, buf, sizeof(buf) - 1, 0) > 0);
        assert(strstr(buf, "]open-recovered\n") != NULL);
        close(rec_fd);
        assert(unlink(missing_log) == 0);
        assert(rmdir(missing_dir) == 0);

        // Verify write/flush failure (ENOSPC via /dev/full) also triggers backoff and recovers after log_sync_sink().
        char full_dir[] = P_tmpdir "/xdpfw-enospc-XXXXXX";
        assert(mkdtemp(full_dir) != NULL);
        char full_link[256];
        char real_log[256];
        snprintf(full_link, sizeof(full_link), "%s/current.log", full_dir);
        snprintf(real_log, sizeof(real_log), "%s/real.log", full_dir);
        int real_fd = open(real_log, O_CREAT | O_RDWR | O_TRUNC, 0600);
        assert(real_fd >= 0);
        assert(symlink("/dev/full", full_link) == 0);
        log_write_line(NULL, 0, full_link, "write-fail-enospc");
        assert(unlink(full_link) == 0);
        assert(symlink(real_log, full_link) == 0);
        log_write_line(NULL, 0, full_link, "write-fail-backed-off");
        assert(lseek(real_fd, 0, SEEK_END) == 0);
        log_sync_sink(full_link);
        log_write_line(NULL, 0, full_link, "write-recovered");
        memset(buf, 0, sizeof(buf));
        assert(pread(real_fd, buf, sizeof(buf) - 1, 0) > 0);
        assert(strstr(buf, "]write-recovered\n") != NULL);
        assert(strstr(buf, "write-fail-backed-off") == NULL);
        close(real_fd);
        assert(unlink(full_link) == 0);
        assert(unlink(real_log) == 0);
        assert(rmdir(full_dir) == 0);

        // Verify narrow/ultra-narrow/wide TTY stats truncation preserves valid ANSI sequences and column bounds.
        {
            int pty_master = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
            assert(pty_master >= 0);
            assert(grantpt(pty_master) == 0);
            assert(unlockpt(pty_master) == 0);
            const char *slave_name = ptsname(pty_master);
            assert(slave_name != NULL);
            int pty_slave = open(slave_name, O_RDWR | O_NOCTTY);
            assert(pty_slave >= 0);

            struct termios tio;
            assert(tcgetattr(pty_slave, &tio) == 0);
            tio.c_oflag &= ~(tcflag_t)OPOST;
            assert(tcsetattr(pty_slave, TCSANOW, &tio) == 0);

            fflush(stdout);
            assert(dup2(pty_slave, STDOUT_FILENO) >= 0);
            log_sync_sink(NULL);

            const unsigned short widths[] = { 40, 3, 240, 512 };
            for (size_t wi = 0; wi < sizeof(widths) / sizeof(*widths); wi++)
            {
                struct winsize ws = { .ws_row = 24, .ws_col = widths[wi] };
                assert(ioctl(pty_master, TIOCSWINSZ, &ws) == 0);

                assert(calc_stats(3, possible_cpus, 0, NULL, 0) == 0);

                char tty_buf[4096] = {0};
                ssize_t n = read(pty_master, tty_buf, sizeof(tty_buf) - 1);
                assert(n > 0);
                tty_buf[n] = '\0';

                assert(tty_buf[0] == '\r');
                int vis_cols = 0;
                for (const char *p = tty_buf + 1; *p != '\0'; )
                {
                    if (*p == '\033')
                    {
                        assert(p[1] == '[');
                        p += 2;
                        while (*p != '\0' && (*p < 0x40 || *p > 0x7E))
                        {
                            p++;
                        }
                        assert(*p >= 0x40 && *p <= 0x7E);
                        p++;
                        continue;
                    }
                    assert(*p != '\n');
                    vis_cols++;
                    p++;
                }

                int max_cols = (int)widths[wi] - 1;
                assert(vis_cols <= max_cols);

                if (widths[wi] == 40 || widths[wi] == 240)
                {
                    assert(vis_cols == max_cols);
                    assert(strstr(tty_buf, "\033[0m...\033[K") != NULL);
                }
                else if (widths[wi] == 3)
                {
                    assert(vis_cols == 2);
                    assert(strstr(tty_buf, "\033[0m\033[K") != NULL);
                    assert(strstr(tty_buf, "...") == NULL);
                }
                else
                {
                    assert(strstr(tty_buf, "...") == NULL);
                    assert(strstr(tty_buf, "\033[K") != NULL);
                    assert(strstr(tty_buf, "TCP_JUNK_PORT:") != NULL);
                    assert(strstr(tty_buf, "ABUSE_STRIKE_FAILED:1)") != NULL);
                }
            }

            fflush(stdout);
            assert(dup2(tmp_fd, STDOUT_FILENO) >= 0);
            log_sync_sink(cfg.log_file);
            close(pty_slave);
            close(pty_master);
        }

        // Verify bounded batch polling in poll_filters_rb() avoids starvation under event bursts.
        assert(poll_filters_rb(NULL, 1) == 0);
        struct ring_buffer *fake_rb = (struct ring_buffer *)(uintptr_t)1;
        mock_rb_epfd = epoll_create1(0);
        assert(mock_rb_epfd >= 0);
        mock_rb_queued = RB_POLL_BATCH + 5;
        assert(poll_filters_rb(fake_rb, 50) == RB_POLL_BATCH);
        assert(mock_rb_last_max == RB_POLL_BATCH && mock_rb_queued == 5);
        assert(poll_filters_rb(fake_rb, 50) == 5);
        assert(poll_filters_rb(fake_rb, 1) == 0);
        int pfd[2];
        assert(pipe(pfd) == 0);
        struct epoll_event ev = { .events = EPOLLIN, .data.fd = pfd[0] };
        assert(epoll_ctl(mock_rb_epfd, EPOLL_CTL_ADD, pfd[0], &ev) == 0);
        assert(write(pfd[1], "x", 1) == 1);
        assert(poll_filters_rb(fake_rb, 10) == 0);
        close(pfd[0]);
        close(pfd[1]);
        close(mock_rb_epfd);
        mock_rb_epfd = -1;

        log_close();
        fflush(stdout);
        fflush(stderr);
        assert(dup2(saved_stdout, STDOUT_FILENO) >= 0);
        assert(dup2(saved_stderr, STDERR_FILENO) >= 0);
        log_sync_sink(NULL);
        close(saved_stdout);
        close(saved_stderr);
        close(sep_fd);
        unlink(separate_log);
        close(err_fd);
        unlink(err_tmp);
        close(tmp_fd);
        unlink(log_tmp);
    }
    free_cfg(&cfg);
}

static void test_audit_log_cb(const config__t *cfg, int is_warn, const char *msg)
{
    log_msg((config__t *)cfg, is_warn ? 0 : 1, is_warn, "[%s] [audit] %s",
            is_warn ? "WARNING" : "INFO", msg);
}

static int pass_notes;
static void count_pass_notes(const config__t *cfg, int is_warn, const char *msg)
{
    if (strstr(msg, "unmatched traffic defaults to PASS")) pass_notes++;
}

static void test_local_coverage(void)
{
    static config__t cfg;
    set_cfg_defaults(&cfg);
    audit_set_logger(count_pass_notes);
    cfg.my_ips[0] = strdup("192.0.2.1");
    cfg.my_ips[1] = strdup("192.0.2.2");
    cfg.my_ips_cnt = 2;
    cfg.filters_cnt = 3;
    for (int i = 0; i < cfg.filters_cnt; i++)
    {
        cfg.filters[i].set = 1;
        cfg.filters[i].action = i == 0;
    }
    cfg.filters[0].tcp.enabled = 1;
    cfg.filters[1].ip.dst_ip = strdup("192.0.2.1");
    cfg.filters[2].ip.dst_ip = strdup("192.0.2.2");
#ifdef ENABLE_IPV6
    cfg.my_ip6s[0] = strdup("2001:db8::1");
    cfg.my_ip6s[1] = strdup("2001:db8::2");
    cfg.my_ip6s_cnt = 2;
    cfg.filters[1].ip.dst_ip6 = strdup("2001:db8::1");
    cfg.filters[2].ip.dst_ip6 = strdup("2001:db8::2");
#endif
    audit_config(&cfg);
    assert(!pass_notes); // Separate rules cover all local destinations.
    free(cfg.filters[2].ip.dst_ip);
    cfg.filters[2].ip.dst_ip = strdup("192.0.2.1");
    audit_config(&cfg);
    assert(pass_notes == 1);
    free(cfg.filters[1].ip.dst_ip);
    cfg.filters[1].ip.dst_ip = strdup("192.0.2.0/24");
    audit_config(&cfg);
    assert(pass_notes == 1);
#ifdef ENABLE_IPV6
    cfg.filters[2].enabled = 0;
    audit_config(&cfg);
    assert(pass_notes == 2);
    free(cfg.filters[1].ip.dst_ip6);
    cfg.filters[1].ip.dst_ip6 = strdup("2001:db8::/64");
    audit_config(&cfg);
    assert(pass_notes == 2);
#endif
    audit_set_logger(NULL);
    free_cfg(&cfg);
}

#if defined(ENABLE_ABUSE_HALF_SYN) && defined(ENABLE_QUIC_PREFILTER)
static int race_notes;
static void count_race_notes(const config__t *cfg, int is_warn, const char *msg)
{
    if (strstr(msg, "HTTP/3")) { assert(!is_warn); race_notes++; }
}

static void test_quic_race_audit(void)
{
    static config__t cfg;
    set_cfg_defaults(&cfg);
    audit_set_logger(count_race_notes);
    u8 dead[MAX_FILTERS] = {0};
    filter_rule_cfg_t *first = &cfg.filters[0], *second = &cfg.filters[1];
    first->set = second->set = 1;
    first->action = 0;
    first->tcp.enabled = 1;
    second->action = 1;
    second->allow_time = 60;
    second->tcp.enabled = 1;
    cfg.filters[2].set = cfg.filters[2].action = cfg.filters[2].udp.enabled = 1;
    cfg.filters_cnt = 3;
    audit_filters(&cfg, dead);
    assert(dead[1] && !race_notes);
    first->enabled = 0;
    audit_filters(&cfg, dead);
    assert(!dead[1] && race_notes == 1);
    second->tcp.enabled = 0;
    cfg.filters_cnt = 2;
    cfg.filters[2].set = 0;
    audit_config(&cfg);
    assert(race_notes == 2);
    second->ip.src_ip = strdup("8.8.8.8");
#ifdef ENABLE_IPV6
    second->ip.src_ip6 = strdup("2001:db8::1");
#endif
    audit_config(&cfg);
    assert(race_notes == 2); // Explicit source ALLOW skips scoring.
    audit_set_logger(NULL);
    free_cfg(&cfg);
}
#endif

static void test_daemon_audit_logger(void)
{
    char log_tmp[] = P_tmpdir "/xdpfw-auditlog-XXXXXX";
    int fd = mkstemp(log_tmp);
    assert(fd >= 0);

    config__t cfg = {0};
    set_cfg_defaults(&cfg);
    cfg.verbose = 1;
    free(cfg.log_file);
    cfg.log_file = strdup(log_tmp);
    cfg.filters_cnt = 6;
    cfg.filters[0].set = 1;
    cfg.filters[0].action = 1;
    cfg.filters[0].tcp.enabled = 1;
    cfg.filters[0].tcp.dport = strdup("23");
    cfg.filters[0].tcp.ack = 0;
    cfg.filters[1].set = 1;
    cfg.filters[1].action = 1;
    cfg.filters[1].tcp.enabled = 1;
    cfg.filters[1].tcp.dport = strdup("22-23");
    cfg.filters[2].set = 1;
    cfg.filters[2].action = 1;
    cfg.filters[2].tcp.enabled = 1;
    cfg.filters[2].tcp.dport = strdup("443");
    cfg.filters[3].set = 1;
    cfg.filters[3].action = 1;
    cfg.filters[3].tcp.enabled = 1;
    cfg.filters[3].tcp.dport = strdup("443");
    cfg.filters[4].set = 1;
    cfg.filters[4].action = 1;
    cfg.filters[4].udp.enabled = 1;
    cfg.filters[4].udp.dport = strdup("5060");
    cfg.filters[5].set = 1;
    cfg.filters[5].action = 1;
    cfg.filters[5].udp.enabled = 1;
    cfg.filters[5].udp.sport = strdup("1900");

    log_sync_sink(cfg.log_file);
    audit_set_logger(test_audit_log_cb);
    u8 dead[MAX_FILTERS] = {0};
    int warnings = audit_filters(&cfg, dead);
    int expected = 1; // shadowed rule
#ifdef ENABLE_TCP_JUNK_FILTER
    expected += 2;
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
    expected += 2;
#endif
    assert(warnings >= expected);
#if defined(ENABLE_TCP_JUNK_FILTER) && defined(ENABLE_OUTBOUND_BYPASS)
    assert(dead[0] == 1); // tcp_dport=23 is entirely in TCP_JUNK_PORTS
    assert(dead[1] == 0); // tcp_dport=22-23 partially overlaps; port 22 is live
#endif
    assert(dead[2] == 0);
    assert(dead[3] == 1); // shadowed by filter #3
#if defined(ENABLE_UDP_JUNK_FILTER) && defined(ENABLE_OUTBOUND_BYPASS)
    assert(dead[4] == 1); // udp_dport=5060 is entirely in UDP_JUNK_PORTS
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
    assert(dead[5] == 1); // udp_sport=1900 is entirely in UDP_AMP_SPORTS
#endif
    audit_set_logger(NULL);
    log_close();

    char buf[8192] = {0};
    ssize_t n = pread(fd, buf, sizeof(buf) - 1, 0);
    assert(n > 0);
#ifdef ENABLE_TCP_JUNK_FILTER
    const char *overlap = strstr(buf, "Filter #1 ALLOW tcp_dport=23 overlaps TCP_JUNK_PORTS");
    assert(dead[0] && !overlap);
    assert(strstr(buf, "[WARNING] [audit] Filter #2 ALLOW tcp_dport=22-23 overlaps TCP_JUNK_PORTS") != NULL);
#endif
    assert(strstr(buf, "[WARNING] [audit] Filter #4 (ALLOW) is completely shadowed") != NULL);
    assert(strstr(buf, "[INFO] [audit] Filter #4 is dead and will be skipped at load time") != NULL);
#if defined(ENABLE_TCP_JUNK_FILTER) && defined(ENABLE_OUTBOUND_BYPASS)
    assert(strstr(buf, "Stage 5 rejects all ports in tcp_dport (TCP_JUNK_PORTS)") != NULL);
#endif
#if defined(ENABLE_UDP_JUNK_FILTER) && defined(ENABLE_OUTBOUND_BYPASS)
    assert(strstr(buf, "Stage 6 rejects all ports in udp_dport (UDP_JUNK_PORTS)") != NULL);
#endif
#ifdef ENABLE_UDP_JUNK_FILTER
    assert(strstr(buf, "Stage 6 rejects all ports in udp_sport (UDP_AMP_SPORTS or UDP_AMP_PRIV_SPORTS)") != NULL);
#endif

    close(fd);
    unlink(log_tmp);
    free_cfg(&cfg);
}

static void test_stats_runtime_and_rollup(void)
{
    // 1) action = -1 must be rejected by filter validation.
    filter_rule_cfg_t bad_action = {0};
    set_filter_defaults(&bad_action);
    bad_action.set = 1;
    bad_action.action = -1;
    assert(validate_filter(&bad_action) != 0);

    // 2) stats_rollup_interval accepts 0 or >= 60 and rejects negative or 1..59 values.
    char cfg_tmp[] = P_tmpdir "/xdpfw-rollupcfg-XXXXXX";
    int cfd = mkstemp(cfg_tmp);
    assert(cfd >= 0);
    const char *good_cfg = "stats_rollup_interval = 60;\nfilters = ({ action = 1; });\n";
    assert(write(cfd, good_cfg, strlen(good_cfg)) == (ssize_t)strlen(good_cfg));
    close(cfd);
    config__t cfg = {0};
    assert(load_cfg(&cfg, cfg_tmp, 1, NULL) == 0);
    assert(cfg.stats_rollup_interval == 60);
    free_cfg(&cfg);

    cfd = open(cfg_tmp, O_WRONLY | O_TRUNC);
    assert(cfd >= 0);
    const char *bad_cfg = "stats_rollup_interval = -10;\nfilters = ({ action = 1; });\n";
    assert(write(cfd, bad_cfg, strlen(bad_cfg)) == (ssize_t)strlen(bad_cfg));
    close(cfd);
    assert(load_cfg(&cfg, cfg_tmp, 1, NULL) != 0);

    cfd = open(cfg_tmp, O_WRONLY | O_TRUNC);
    assert(cfd >= 0);
    const char *too_small_cfg = "stats_rollup_interval = 30;\nfilters = ({ action = 1; });\n";
    assert(write(cfd, too_small_cfg, strlen(too_small_cfg)) == (ssize_t)strlen(too_small_cfg));
    close(cfd);
    assert(load_cfg(&cfg, cfg_tmp, 1, NULL) != 0);

    // filter_has_rate_cond() uses > 0 consistently (ip_pps = 0 imposes no rate gate).
    filter_rule_cfg_t rate_f = {0};
    set_filter_defaults(&rate_f);
    assert(!filter_has_rate_cond(&rate_f));
    rate_f.ip_pps = 0;
    assert(!filter_has_rate_cond(&rate_f));
    rate_f.ip_pps = 10;
    assert(filter_has_rate_cond(&rate_f));

#ifdef ENABLE_WG_PREFILTER
    // WireGuard prefilter audit must also detect protocol-agnostic ALLOW rules.
    cfd = open(cfg_tmp, O_WRONLY | O_TRUNC);
    assert(cfd >= 0);
    const char *wg_generic_cfg = "filters = ({ action = 1; });\n";
    assert(write(cfd, wg_generic_cfg, strlen(wg_generic_cfg)) == (ssize_t)strlen(wg_generic_cfg));
    close(cfd);
    assert(load_cfg(&cfg, cfg_tmp, 1, NULL) == 0);
    assert(audit_config(&cfg) >= 0);
    free_cfg(&cfg);
#endif
    unlink(cfg_tmp);

    // 3) [STATS] renders up=... and Bans (total) active=...(%.1f%).
    char log_tmp[] = P_tmpdir "/xdpfw-statsrt-XXXXXX";
    int lfd = mkstemp(log_tmp);
    assert(lfd >= 0);
    close(lfd);
    reset_stats_state();
    stats_runtime_t rt = {
        .uptime_sec = 8ULL * 3600ULL,
        .has_uptime = 1,
        .active_bans = 142,
        .ban_capacity = 16384,
        .has_active_bans = 1,
    };
    stats_set_runtime(&rt);
    assert(calc_stats(3, possible_cpus, 0, log_tmp, 28) == 0);
    log_close();

    lfd = open(log_tmp, O_RDONLY);
    assert(lfd >= 0);
    char buf[4096] = {0};
    assert(pread(lfd, buf, sizeof(buf) - 1, 0) > 0);
    assert(strstr(buf, "[STATS] up=8h00m  |  Allowed:") != NULL);
    assert(strstr(buf, "Bans (total) active=142(0.9%) total=28 restored=28 applied=0 cancelled=0") != NULL);
    close(lfd);
    unlink(log_tmp);
    reset_stats_state();

    // 4) Periodic delta rollup appends one timestamped [ROLLUP] line to state_dir/stats.log.
    char dir_tmp[] = P_tmpdir "/xdpfw-rollupdir-XXXXXX";
    assert(mkdtemp(dir_tmp) != NULL);
    int dfd = open(dir_tmp, O_RDONLY | O_DIRECTORY);
    assert(dfd >= 0);
    stats_rollup_reset();
    generation = 0;
    mock_busy = 8;
    assert(stats_rollup_init(3, 5, 4, possible_cpus) == 0);
    mock_busy += 1;
    mock_full += 2;
    mock_error += 3;
    mock_cancelled += 4;
    mock_log_dropped += 5;
    mock_extra_drop += 5;
    mock_reason_delta[XDP_REASON_ALLOW_OUTBOUND_UNCONN] = 7;
    mock_reason_delta[XDP_REASON_ALLOW_FILTER] = 3;
    mock_reason_delta[XDP_REASON_PASS_TCP_ORPHAN_ACK] = 2;
    mock_filter_drop += 3;
    mock_v4_pass = 5;
    mock_v4_drop = 6;
    mock_v6_pass = 7;
    mock_v6_drop = 2;
    mock_filter_stats[2].allow += 3;
    mock_filter_stats[7].drop += 3;
    assert(stats_rollup_flush(dfd, 3, 5, 4, possible_cpus, 142, 16384, 1) == 0);

    int jfd = openat(dfd, "stats.log", O_RDONLY);
    assert(jfd >= 0);
    memset(buf, 0, sizeof(buf));
    ssize_t jn = read(jfd, buf, sizeof(buf) - 1);
    assert(jn > 0 && buf[jn - 1] == '\n');
    assert(memchr(buf, '\n', (size_t)jn) == buf + jn - 1);
    assert(buf[0] == '[' && strstr(buf, "][ROLLUP] dur_s=") != NULL);
    assert(strstr(buf, " bans_active=142 bans_applied=0 ban_cap_pct=0.9") != NULL);
    assert(strstr(buf, " pass=12 drop=8 "));
    assert(strstr(buf, " v4_pass=5 v4_drop=6 "));
#ifdef ENABLE_IPV6
    assert(strstr(buf, " v6_pass=7 v6_drop=2 "));
#else
    assert(!strstr(buf, " v6_pass="));
#endif
    assert(STATS_FILTER_TOP_N ? strstr(buf, " top_allow=#3:3 ") != NULL : !strstr(buf, " top_allow="));
    assert(strstr(buf, " allows=OUTBOUND_UNCONN:7,FILTER_ALLOW:3 passes=TCP_ORPHAN_ACK:2 drops=TCP_JUNK_PORT:5"));
    assert(STATS_FILTER_TOP_N ? strstr(buf, " top_drop=#8:3\n") != NULL : !strstr(buf, " top_drop="));
    assert(strstr(buf, " policy_generation=0 ban_busy=1 ban_full=2 ban_error=3 ban_cancelled=4 logs_dropped=5 "));
    // Rollback reselects the same bank without recounting its history.
    stats_filter_rollback(generation);
    mock_filter_drop++;
    generation += 2;
    mock_filter_stats[7].drop++;
    assert(!stats_rollup_flush(dfd, 3, 5, 4, possible_cpus, 0, 0, 1));
    memset(buf, 0, sizeof(buf));
    assert(read(jfd, buf, sizeof(buf) - 1) > 0);
    assert(!STATS_FILTER_TOP_N || strstr(buf, " top_drop=#8:1\n"));
    assert(!strstr(buf, " top_allow=") && strstr(buf, " v4_pass=0 v4_drop=0 "));
    // A new bank starts at zero, even for the same rule index.
    generation++;
    mock_filter_stats[MAX_FILTERS + 7].drop = 9;
    mock_log_dropped++;
    assert(!stats_rollup_flush(dfd, 3, 5, 4, possible_cpus, 0, 0, 1));
    memset(buf, 0, sizeof(buf));
    assert(read(jfd, buf, sizeof(buf) - 1) > 0);
    assert(strstr(buf, " policy_generation=3 ban_busy=0 ban_full=0 ban_error=0 ban_cancelled=0 logs_dropped=1"));
    assert(STATS_FILTER_TOP_N ? strstr(buf, " top_drop=#8:9\n") != NULL : !strstr(buf, " top_drop="));
    assert(!strstr(buf, " allows=") && !strstr(buf, " passes="));
    mock_reason_delta[XDP_REASON_PASS_CLOSED_PORT] = 1;
    mock_cancelled++;
    stats_rollup_set_ranges_active(5);
    stats_rollup_add_subnet_bans(2, 0, 0);
    assert(!stats_rollup_flush(dfd, 3, -1, -1, possible_cpus, 0, 0, 1));
    memset(buf, 0, sizeof(buf));
    assert(read(jfd, buf, sizeof(buf) - 1) > 0);
    assert(!strstr(buf, "policy_generation=") && !strstr(buf, "top_drop="));
    assert(strstr(buf, " ranges_active=5 subnet_bans=2 "));
    assert(strstr(buf, " ban_cancelled=1 logs_dropped=0 passes=CLOSED_PORT:1\n"));
    // Next flush retains ranges_active snapshot while subnet_bans delta resets to 0 (omitted).
    mock_cancelled++;
    assert(!stats_rollup_flush(dfd, 3, -1, -1, possible_cpus, 0, 0, 1));
    memset(buf, 0, sizeof(buf));
    assert(read(jfd, buf, sizeof(buf) - 1) > 0);
    assert(strstr(buf, " ranges_active=5 ") && !strstr(buf, " subnet_bans="));
    // A failure-only window must flush even with no packet deltas.
    stats_rollup_add_subnet_bans(0, 1, 0);
    stats_rollup_add_subnet_bans(0, 1, 1);
    assert(!stats_rollup_flush(dfd, 3, -1, -1, possible_cpus, 0, 0, 1));
    memset(buf, 0, sizeof(buf));
    assert(read(jfd, buf, sizeof(buf) - 1) > 0);
    assert(strstr(buf, " subnet_full=2 subnet_error=1 ") && !strstr(buf, " subnet_bans="));
    stats_rollup_set_ranges_active(0);

    // A missing rule baseline must not replay earlier hits. Flush even uncounted IP-only drops.
    mock_v4_drop = 1; // reset
    mock_filter_stats[MAX_FILTERS + 1].allow = 10;
    assert(!stats_rollup_flush(dfd, 3, 5, 4, possible_cpus, 0, 0, 1));
    memset(buf, 0, sizeof(buf));
    assert(read(jfd, buf, sizeof(buf) - 1) > 0);
    assert(strstr(buf, " pass=0 drop=0 ") && strstr(buf, " v4_pass=0 v4_drop=1 "));
    assert(!strstr(buf, " top_"));
    mock_filter_stats[MAX_FILTERS + 1].allow++;
    mock_pass_bytes++;
    assert(!stats_rollup_flush(dfd, 3, 5, 4, possible_cpus, 0, 0, 1));
    memset(buf, 0, sizeof(buf));
    assert(read(jfd, buf, sizeof(buf) - 1) > 0);
    assert(!STATS_FILTER_TOP_N || strstr(buf, " top_allow=#2:1\n"));

    // Failed appends must not commit a missing rule snapshot or consume GC events.
    mock_busy++;
    stats_rollup_add_subnet_bans(1, 0, 1);
    assert(stats_rollup_flush(jfd, 3, -1, 4, possible_cpus, 0, 0, 1) < 0); // ENOTDIR
    mock_filter_stats[MAX_FILTERS + 1].allow++;
    assert(!stats_rollup_flush(dfd, 3, 5, 4, possible_cpus, 0, 0, 1));
    memset(buf, 0, sizeof(buf));
    assert(read(jfd, buf, sizeof(buf) - 1) > 0);
    assert(strstr(buf, " subnet_bans=1 subnet_error=1 ") && strstr(buf, " ban_busy=1 "));
    assert(!STATS_FILTER_TOP_N || strstr(buf, " top_allow=#2:1\n"));

    // A quiet pre-reload flush can still recover a missing rule baseline.
    mock_busy++;
    assert(!stats_rollup_flush(dfd, 3, -1, 4, possible_cpus, 0, 0, 1));
    assert(read(jfd, buf, sizeof(buf)) > 0);
    mock_filter_stats[MAX_FILTERS + 1].allow += 10;
    assert(!stats_rollup_flush(dfd, 3, 5, 4, possible_cpus, 0, 0, 1));
    assert(read(jfd, buf, sizeof(buf)) == 0);
    mock_filter_stats[MAX_FILTERS + 1].allow++;
    mock_pass_bytes++;
    assert(!stats_rollup_flush(dfd, 3, 5, 4, possible_cpus, 0, 0, 1));
    memset(buf, 0, sizeof(buf));
    assert(read(jfd, buf, sizeof(buf) - 1) > 0);
    assert(!STATS_FILTER_TOP_N || strstr(buf, " top_allow=#2:1\n"));

    // Retrying an initial stats failure must not reset independent GC accounting.
    assert(stats_rollup_init(-1, 5, 4, possible_cpus) < 0);
    stats_rollup_set_ranges_active(7);
    stats_rollup_add_subnet_bans(3, 0, 0);
    assert(!stats_rollup_flush(dfd, 3, 5, 4, possible_cpus, 0, 0, 0));
    memset(buf, 0, sizeof(buf));
    assert(read(jfd, buf, sizeof(buf) - 1) > 0);
    assert(strstr(buf, " ranges_active=7 subnet_bans=3 ") && strstr(buf, " pass=0 drop=0 "));
    stats_rollup_set_ranges_active(0);

    // Fill every list with wide counters and check the last rule and newline survive.
    for (int r = 1; r < XDP_REASON_MAX; r++)
        mock_reason_delta[r] = UINT64_MAX - 10000;
    for (int i = 0; i < STATS_FILTER_TOP_N; i++)
        mock_filter_stats[MAX_FILTERS + i].allow = mock_filter_stats[MAX_FILTERS + i].drop = UINT64_MAX;
    mock_v4_pass = mock_v4_drop = mock_v6_pass = mock_v6_drop = UINT64_MAX;
    generation += 2; // Fresh generation in the same bank.
    assert(!stats_rollup_flush(dfd, 3, 5, 4, possible_cpus, 0, 0, 1));
    char wide[4096 + 66 * STATS_FILTER_TOP_N] = {0};
    assert(read(jfd, wide, sizeof(wide) - 1) > 0);
    assert(!strstr(wide, " subnet_full=") && !strstr(wide, " subnet_error="));
    for (int r = 1; r < XDP_REASON_MAX; r++)
        assert(strstr(wide, xdp_reason_get_meta(r)->name));
    if (STATS_FILTER_TOP_N)
    {
        char tail[64];
        snprintf(tail, sizeof(tail), "#%u:%llu\n", (unsigned)STATS_FILTER_TOP_N, (unsigned long long)UINT64_MAX);
        assert(strstr(wide, tail));
        assert(strstr(wide, " top_allow=#1:18446744073709551615"));
        assert(strstr(wide, " top_drop=#1:18446744073709551615"));
    }
    else
        assert(!strstr(wide, " top_drop=") && wide[strlen(wide) - 1] == '\n');
    memset(mock_reason_delta, 0, sizeof(mock_reason_delta));
    close(jfd);
    unlinkat(dfd, "stats.log", 0);
    close(dfd);
    rmdir(dir_tmp);
    stats_rollup_reset();
}

#ifdef ENABLE_IP_RANGE_DROP
static void test_drop_range_audit(void)
{
    static config__t cfg;
    memset(&cfg, 0, sizeof(cfg));
    set_cfg_defaults(&cfg);

    cfg.my_ips[0] = "198.51.100.10";
    cfg.my_ips_cnt = 1;
#ifdef ENABLE_IPV6
    cfg.my_ip6s[0] = "2001:db8:1::10";
    cfg.my_ip6s_cnt = 1;
#endif
    cfg.filters_cnt = 1;
    set_filter_defaults(&cfg.filters[0]);
    cfg.filters[0].set = cfg.filters[0].enabled = cfg.filters[0].action = 1;
    cfg.filters[0].ip.src_ip = "203.0.113.10/32";
#ifdef ENABLE_IPV6
    cfg.filters[0].ip.src_ip6 = "2001:db8:2::/64";
#endif

    // Clean non-overlapping range produces no warnings.
    assert(audit_drop_range(&cfg, "192.0.2.0/24") == 0);
#ifdef ENABLE_IPV6
    assert(audit_drop_range(&cfg, "2001:db8:bad::/48") == 0);
#endif

    // Wildcard /0 warns even without a loaded config (live-only CLI mode 1).
    assert(audit_drop_range(NULL, "0.0.0.0/0") == 1);
#ifdef ENABLE_IPV6
    assert(audit_drop_range(NULL, "::/0") == 1);
#endif

    // Covering local my_ips / my_ip6s warns.
    assert(audit_drop_range(&cfg, "198.51.100.0/24") == 1);
#ifdef ENABLE_IPV6
    assert(audit_drop_range(&cfg, "2001:db8:1::/64") == 1);
#endif

    // Shadowing or overlapping an enabled Stage 7 ALLOW src_ip / src_ip6 warns.
    assert(audit_drop_range(&cfg, "203.0.113.0/24") == 1);
#ifdef ENABLE_IPV6
    assert(audit_drop_range(&cfg, "2001:db8:2::1/128") == 1);
    cfg.filters[0].ip.max_len = 60;
    assert(!audit_drop_range(&cfg, "2001:db8:2::1/128"));
    assert(audit_drop_range(&cfg, "203.0.113.0/24") == 1);
    cfg.filters[0].ip.max_len = -1;
#endif

    // Full audit_config() also catches /0 and my_ips/my_ip6s coverage in ip_drop_ranges.
    char *ranges[2] = {"0.0.0.0/0", "198.51.100.0/24"};
    cfg.drop_ranges = ranges;
    cfg.drop_ranges_cnt = 2;
    assert(audit_config(&cfg) >= 2);
}

static void test_drop_ranges_file(void)
{
    char list_path[] = P_tmpdir "/xdpfw-ranges-XXXXXX";
    int lfd = mkstemp(list_path);
    assert(lfd >= 0);
    const char list_text[] =
        "# External blocklist\n"
        "  198.51.100.0/24  # inline comment\n"
        "\n"
#ifdef ENABLE_IPV6
        "2001:db8:bad::/48\n"
#endif
        ;
    assert(write(lfd, list_text, sizeof(list_text) - 1) == (ssize_t)(sizeof(list_text) - 1));
    close(lfd);

    char cfg_path[] = P_tmpdir "/xdpfw-rfile-cfg-XXXXXX";
    int cfd = mkstemp(cfg_path);
    assert(cfd >= 0);
    char cfg_text[512];
    int n = snprintf(cfg_text, sizeof(cfg_text),
                     "log_file = \"\";\n"
                     "ip_drop_ranges = ( \"203.0.113.0/24\" );\n"
                     "ip_drop_ranges_file = \"%s\";\n"
                     "filters = ();\n", list_path);
    assert(n > 0 && write(cfd, cfg_text, (size_t)n) == n);
    close(cfd);

    static config__t cfg;
    memset(&cfg, 0, sizeof(cfg));
    set_cfg_defaults(&cfg);
    assert(load_cfg(&cfg, cfg_path, 0, NULL) == 0);
    assert(cfg.drop_ranges_file && !strcmp(cfg.drop_ranges_file, list_path));
    assert(cfg.drop_ranges_inline_cnt == 1);
#ifdef ENABLE_IPV6
    assert(cfg.drop_ranges_cnt == 3);
#else
    assert(cfg.drop_ranges_cnt == 2);
#endif

    int count = cfg.drop_ranges_cnt;
    assert(!ranges_file_changed(&cfg));
    assert(!parse_cfg(&cfg, "filters = ();", NULL) && cfg.drop_ranges_cnt == count);

    // Audit automatically covers external ip_drop_ranges_file entries (e.g., overlapping ALLOW).
    cfg.filters_cnt = 1;
    set_filter_defaults(&cfg.filters[0]);
    cfg.filters[0].set = cfg.filters[0].enabled = cfg.filters[0].action = 1;
    cfg.filters[0].ip.src_ip = strdup("198.51.100.5/32");
    assert(audit_config(&cfg) >= 1);
    set_filter_defaults(&cfg.filters[0]);
    cfg.filters_cnt = 0;

    // CLI range add + save must update only inline ip_drop_ranges and keep ip_drop_ranges_file.
    assert(edit_config_range(&cfg, "192.0.2.0/24", 1) == 0);
    assert(cfg.drop_ranges_inline_cnt == 2);
    assert(save_cli_cfg(&cfg, cfg_path) == CFG_SAVED);
    free_cfg(&cfg);

    // Re-parse saved config: inline count is 2, external entries were NOT duplicated into xdpfw.conf.
    set_cfg_defaults(&cfg);
    assert(load_cfg(&cfg, cfg_path, 0, NULL) == 0);
    assert(cfg.drop_ranges_inline_cnt == 2);
#ifdef ENABLE_IPV6
    assert(cfg.drop_ranges_cnt == 4);
#else
    assert(cfg.drop_ranges_cnt == 3);
#endif
    // Removing an inline entry preserves external file entries.
    assert(edit_config_range(&cfg, "203.0.113.0/24", 0) == 0);
    assert(cfg.drop_ranges_inline_cnt == 1);
#ifdef ENABLE_IPV6
    assert(cfg.drop_ranges_cnt == 3);
#else
    assert(cfg.drop_ranges_cnt == 2);
#endif
    free_cfg(&cfg);

    // Replace the file after the first prefix is read. Keep the old policy
    // until a stable retry picks up the new file, even without a final newline.
    assert(!load_cfg(&cfg, cfg_path, 1, NULL));
    char newer[] = P_tmpdir "/xdpfw-replace-XXXXXX";
    int fd = mkstemp(newer);
    const char prefix[] = "192.0.2.128/25";
    assert(fd >= 0 && write(fd, prefix, sizeof(prefix) - 1) == sizeof(prefix) - 1);
    close(fd);
    replace_from = newer;
    replace_to = list_path;
    assert(load_cfg(&cfg, cfg_path, 1, NULL) != 0 && !replace_from);
    assert(ranges_file_changed(&cfg));
    assert(!strcmp(cfg.drop_ranges[cfg.drop_ranges_inline_cnt], "198.51.100.0/24"));
    assert(!load_cfg(&cfg, cfg_path, 1, NULL) && !ranges_file_changed(&cfg));
    assert(!strcmp(cfg.drop_ranges[cfg.drop_ranges_inline_cnt], prefix));
    assert(!parse_cfg(&cfg, "ip_drop_ranges_file = \"\";", NULL));
    assert(cfg.drop_ranges_cnt == cfg.drop_ranges_inline_cnt && !ranges_file_changed(&cfg));

    // The original 256-byte reader allowed 254 bytes before the newline.
    for (int len = 254; len <= 255; len++)
    {
        FILE *line = fopen(list_path, "w");
        assert(line && fprintf(line, "#%*s\n", len - 1, "") == len + 1);
        assert(!fclose(line));
        if (len == 255) assert(ranges_file_changed(&cfg));
        assert((load_cfg(&cfg, cfg_path, 1, NULL) == 0) == (len == 254));
    }
    assert(ranges_file_changed(&cfg));
    assert(cfg.drop_ranges_cnt == cfg.drop_ranges_inline_cnt);
    free_cfg(&cfg);

    FILE *binary = fopen(list_path, "w");
    const char invalid[] = "192.0.2.0/24\0ignored\n";
    assert(binary && fwrite(invalid, 1, sizeof(invalid) - 1, binary) == sizeof(invalid) - 1);
    fclose(binary);
    assert(load_cfg(&cfg, cfg_path, 1, NULL) != 0);

    // Invalid CIDR line in external file fails parsing.
    FILE *bad = fopen(list_path, "w");
    assert(bad != NULL);
    fputs("not-a-cidr\n", bad);
    fclose(bad);
    set_cfg_defaults(&cfg);
    assert(load_cfg(&cfg, cfg_path, 0, NULL) != 0);
    free_cfg(&cfg);

    // Missing external file fails parsing.
    unlink(list_path);
    set_cfg_defaults(&cfg);
    assert(load_cfg(&cfg, cfg_path, 0, NULL) != 0);
    free_cfg(&cfg);

    unlink(cfg_path);
}
#endif

static void test_auto_subnet_ban_config(void)
{
    static config__t cfg;
    memset(&cfg, 0, sizeof(cfg));
    set_cfg_defaults(&cfg);

    // Defaults are -1 (profile-aligned auto).
    assert(cfg.auto_subnet_ban_threshold == -1);
    assert(cfg.auto_subnet_ban_time == -1);
    subnet_ban_cfg_t sb = effective_subnet_ban_cfg(&cfg);
    assert(sb.threshold == (ABUSE_PROFILE == 1 ? 32 : ABUSE_PROFILE == 3 ? 8 : 16));
    assert(sb.threshold6 == (ABUSE_PROFILE == 1 ? 8 : ABUSE_PROFILE == 3 ? 2 : 4));
    assert(!parse_cfg(&cfg, "abuse_profile = \"balanced\"; filters = ();", NULL));
    sb = effective_subnet_ban_cfg(&cfg);
    assert(sb.threshold == 16 && sb.threshold6 == 4 && sb.block_time == 518400);

    // Profile alignment: relaxed (32/8, 12h) / balanced (16/4, 6d) / strict (8/2, 14d).
    assert(!parse_cfg(&cfg, "abuse_profile = \"relaxed\"; filters = ();", NULL));
    sb = effective_subnet_ban_cfg(&cfg);
    assert(sb.threshold == 32 && sb.threshold6 == 8 && sb.block_time == 43200);

    assert(!parse_cfg(&cfg, "abuse_profile = \"strict\"; filters = ();", NULL));
    sb = effective_subnet_ban_cfg(&cfg);
    assert(sb.threshold == 8 && sb.threshold6 == 2 && sb.block_time == 1209600);

    // Explicit 0 disables auto subnet ban regardless of the other parameter.
    assert(!parse_cfg(&cfg, "auto_subnet_ban_threshold = 0; filters = ();", NULL));
    sb = effective_subnet_ban_cfg(&cfg);
    assert(sb.threshold == 0 && sb.threshold6 == 0 && sb.block_time == 0);

    assert(!parse_cfg(&cfg, "auto_subnet_ban_threshold = 12; auto_subnet_ban_time = 0; filters = ();", NULL));
    sb = effective_subnet_ban_cfg(&cfg);
    assert(sb.threshold == 0 && sb.threshold6 == 0 && sb.block_time == 0);

    // Explicit custom values override presets and survive save_cfg().
    assert(!parse_cfg(&cfg, "auto_subnet_ban_threshold = 12; auto_subnet_ban_time = 7200; filters = ();", NULL));
    sb = effective_subnet_ban_cfg(&cfg);
    assert(sb.threshold == 12 && sb.threshold6 == 12 && sb.block_time == 7200);

    char cfg_path[] = P_tmpdir "/xdpfw-subnet-cfg-XXXXXX";
    int cfd = mkstemp(cfg_path);
    assert(cfd >= 0);
    close(cfd);
    assert(save_cfg(&cfg, cfg_path) == 0);
    free_cfg(&cfg);

    // Reload saved custom config.
    set_cfg_defaults(&cfg);
    assert(load_cfg(&cfg, cfg_path, 0, NULL) == 0);
    assert(cfg.auto_subnet_ban_threshold == 12 && cfg.auto_subnet_ban_time == 7200);

    // Reset to -1 (auto) and verify save_cfg() omits both keys.
    cfg.auto_subnet_ban_threshold = -1;
    cfg.auto_subnet_ban_time = -1;
    assert(save_cfg(&cfg, cfg_path) == 0);
    FILE *fp = fopen(cfg_path, "r");
    assert(fp != NULL);
    char saved[4096] = {0};
    size_t nread = fread(saved, 1, sizeof(saved) - 1, fp);
    fclose(fp);
    assert(nread > 0);
    assert(strstr(saved, "auto_subnet_ban_threshold") == NULL);
    assert(strstr(saved, "auto_subnet_ban_time") == NULL);
    unlink(cfg_path);

    // Out-of-range values are rejected.
    const char *bad_cfgs[] = {
        "auto_subnet_ban_threshold = -2; filters = ();",
        "auto_subnet_ban_threshold = 3; filters = ();",
        "auto_subnet_ban_threshold = 257; filters = ();",
        "auto_subnet_ban_time = -2; filters = ();",
        "auto_subnet_ban_time = 59; filters = ();",
        "auto_subnet_ban_time = 2592001; filters = ();",
    };
    for (size_t i = 0; i < sizeof(bad_cfgs) / sizeof(*bad_cfgs); i++)
    {
        static config__t bad;
        memset(&bad, 0, sizeof(bad));
        set_cfg_defaults(&bad);
        assert(parse_cfg(&bad, bad_cfgs[i], NULL) != 0);
        free_cfg(&bad);
    }

    // Aggressive threshold (< 8) triggers an audit warning.
    assert(!parse_cfg(&cfg, "auto_subnet_ban_threshold = 4; filters = ();", NULL));
    assert(audit_config(&cfg) >= 1);

    free_cfg(&cfg);
}

static int svc_port_set(const service_ports_t *svc, int v6, u16 port)
{
    return (svc->word[v6 ? 1 : 0][port >> 6] & (1ULL << (port & 63))) != 0;
}

static void test_udp_service_ports(void)
{
    service_ports_t svc;

    // 1) Dual-stack UDP ALLOW 8442..8444 + 65535 + catch-all DROP.
    filter_t r1[3] = {
        {.set = 1, .enabled = 1, .action = 1, .udp = {.enabled = 1, .do_dport_min = 1, .dport_min = 8442, .do_dport_max = 1, .dport_max = 8444}},
        {.set = 1, .enabled = 1, .action = 1, .udp = {.enabled = 1, .do_dport_min = 1, .dport_min = 65535, .do_dport_max = 1, .dport_max = 65535}},
        {.set = 1, .enabled = 1, .action = 0},
    };
    build_service_ports(r1, 3, &svc, NULL);
    assert(svc_port_set(&svc, 0, 8442) && svc_port_set(&svc, 0, 8443) && svc_port_set(&svc, 0, 8444));
    assert(svc_port_set(&svc, 0, 65535) && !svc_port_set(&svc, 0, 8441) && !svc_port_set(&svc, 0, 45555));
#ifdef ENABLE_IPV6
    assert(svc_port_set(&svc, 1, 8442) && svc_port_set(&svc, 1, 65535) && !svc_port_set(&svc, 1, 45555));
#endif

    // 2) IPv4-only UDP ALLOW 51820 + dual-stack catch-all DROP.
#if defined(ENABLE_IPV6) && defined(ALLOW_SINGLE_IP_V4_V6)
    filter_t r2[2] = {
        {.set = 1, .enabled = 1, .action = 1, .ip_version = 4, .udp = {.enabled = 1, .do_dport_min = 1, .dport_min = 51820, .do_dport_max = 1, .dport_max = 51820}},
        {.set = 1, .enabled = 1, .action = 0},
    };
    build_service_ports(r2, 2, &svc, NULL);
    assert(svc_port_set(&svc, 0, 51820) && !svc_port_set(&svc, 0, 443));
    assert(!svc_port_set(&svc, 1, 51820) && !svc_port_set(&svc, 1, 443));
#endif

    // 3) No catch-all UDP DROP (default PASS) conservatively excludes all ports.
    filter_t r3[1] = {
        {.set = 1, .enabled = 1, .action = 1, .udp = {.enabled = 1, .do_dport_min = 1, .dport_min = 443, .do_dport_max = 1, .dport_max = 443}},
    };
    build_service_ports(r3, 1, &svc, NULL);
    assert(svc_port_set(&svc, 0, 443) && svc_port_set(&svc, 0, 45555));
#ifdef ENABLE_IPV6
    assert(svc_port_set(&svc, 1, 443) && svc_port_set(&svc, 1, 45555));
#endif

    // 4) Source-scoped admin ALLOW (src_ip = 1.2.3.4/32, no dport) + catch-all DROP must NOT
    //    exclude all ports, whereas an unscoped wide ALLOW (no src_ip, no dport) must exclude all ports.
    filter_t r4[2] = {
        {.set = 1, .enabled = 1, .action = 1, .ip = {.do_src_ip = 1, .src_ip = 0x01020304, .src_cidr = 32}},
        {.set = 1, .enabled = 1, .action = 0},
    };
    service_ports_t tcp_svc;
    build_service_ports(r4, 2, &svc, &tcp_svc);
    assert(!svc_port_set(&svc, 0, 12345) && !svc_port_set(&svc, 0, 45555));
    assert(!svc_port_set(&tcp_svc, 0, 12345) && !svc_port_set(&tcp_svc, 0, 45555));

    filter_t r5[2] = {
        {.set = 1, .enabled = 1, .action = 1},
        {.set = 1, .enabled = 1, .action = 0},
    };
    build_service_ports(r5, 2, &svc, &tcp_svc);
    assert(svc_port_set(&svc, 0, 12345) && svc_port_set(&tcp_svc, 0, 45555));

    // 5) Explicit TCP ALLOW 22, 443 + catch-all DROP excludes only 22, 443 in TCP bitmap.
    filter_t r6[3] = {
        {.set = 1, .enabled = 1, .action = 1, .tcp = {.enabled = 1, .do_dport_min = 1, .dport_min = 22, .do_dport_max = 1, .dport_max = 22}},
        {.set = 1, .enabled = 1, .action = 1, .tcp = {.enabled = 1, .do_dport_min = 1, .dport_min = 443, .do_dport_max = 1, .dport_max = 443}},
        {.set = 1, .enabled = 1, .action = 0},
    };
    build_service_ports(r6, 3, &svc, &tcp_svc);
    assert(svc_port_set(&tcp_svc, 0, 22) && svc_port_set(&tcp_svc, 0, 443));
    assert(!svc_port_set(&tcp_svc, 0, 80) && !svc_port_set(&tcp_svc, 0, 45555));
    assert(!svc_port_set(&svc, 0, 22) && !svc_port_set(&svc, 0, 443));

    // 6) Unconditional dst_ip DROP covering all configured my_ips counts as catch-all DROP.
    config__t cfg_ips = {0};
    cfg_ips.my_ips[0] = "203.0.113.10";
    cfg_ips.my_ips_cnt = 1;
    filter_t r7[2] = {
        {.set = 1, .enabled = 1, .action = 1, .tcp = {.enabled = 1, .do_dport_min = 1, .dport_min = 443, .do_dport_max = 1, .dport_max = 443}},
        {.set = 1, .enabled = 1, .action = 0, .ip = {.do_dst_ip = 1, .dst_ip = inet_addr("203.0.113.10"), .dst_cidr = 32}},
    };
    build_service_ports_cfg(&cfg_ips, r7, 2, &svc, &tcp_svc);
    assert(svc_port_set(&tcp_svc, 0, 443) && !svc_port_set(&tcp_svc, 0, 45555));
    assert(!svc_port_set(&svc, 0, 45555));

    filter_t all_udp = {.set = 1, .enabled = 1, .udp = {.enabled = 1,
        .do_sport_min = 1, .sport_min = 1, .do_sport_max = 1, .sport_max = 65535,
        .do_dport_min = 1, .dport_min = 1, .do_dport_max = 1, .dport_max = 65535}};
    build_service_ports(&all_udp, 1, &svc, &tcp_svc);
#ifdef ENABLE_UDP_JUNK_FILTER
    assert(!svc_port_set(&svc, 0, 45555));
#else
    assert(svc_port_set(&svc, 0, 45555));
#endif
    assert(svc_port_set(&tcp_svc, 0, 45555));
    all_udp.udp.dport_min = 2;
    build_service_ports(&all_udp, 1, &svc, NULL);
    assert(svc_port_set(&svc, 0, 45555));
}

static int legacy_src_local_warns = 0;
static int legacy_sport_only_warns = 0;
static int legacy_wide_high_infos = 0;

static void legacy_audit_cb(const config__t *cfg, int is_warn, const char *msg)
{
    (void)cfg;
    if (is_warn && strstr(msg, "matches a known local IPv")) legacy_src_local_warns++;
    if (is_warn && strstr(msg, "source-port-only ALLOW")) legacy_sport_only_warns++;
    if (!is_warn && strstr(msg, "wide high")) legacy_wide_high_infos++;
}

static void test_audit_legacy_outbound_and_local_src(void)
{
    config__t cfg = {0};
    set_cfg_defaults(&cfg);
    cfg.my_ips[0] = strdup("198.51.100.10");
    cfg.my_ips_cnt = 1;
#ifdef ENABLE_IPV6
    cfg.my_ip6s[0] = strdup("2001:db8::10");
    cfg.my_ip6s_cnt = 1;
#endif

    // #1: src_ip equals local my_ips -> WARNING
    cfg.filters[0].set = 1;
    cfg.filters[0].action = 1;
    cfg.filters[0].ip.src_ip = strdup("198.51.100.10");

    // #2: sport-only TCP ALLOW without dport -> WARNING
    cfg.filters[1].set = 1;
    cfg.filters[1].action = 1;
    cfg.filters[1].tcp.enabled = 1;
    cfg.filters[1].tcp.sport = strdup("443");

    // #3: wide high TCP dport ALLOW without src_ip -> INFO
    cfg.filters[2].set = 1;
    cfg.filters[2].action = 1;
    cfg.filters[2].tcp.enabled = 1;
    cfg.filters[2].tcp.dport = strdup("42000-43999");

    // #4: sport + dport together (NOT sport-only) + narrow high dport (NOT wide) -> clean
    cfg.filters[3].set = 1;
    cfg.filters[3].action = 1;
    cfg.filters[3].udp.enabled = 1;
    cfg.filters[3].udp.sport = strdup("53");
    cfg.filters[3].udp.dport = strdup("51820");

    // #5: wide high dport WITH explicit src_ip -> NOT flagged as unrestricted wide high
    cfg.filters[4].set = 1;
    cfg.filters[4].action = 1;
    cfg.filters[4].tcp.enabled = 1;
    cfg.filters[4].ip.src_ip = strdup("203.0.113.5");
    cfg.filters[4].tcp.dport = strdup("42000-43999");

    cfg.filters_cnt = 5;
#ifdef ENABLE_IPV6
    // #6: src_ip6 equals local my_ip6s -> WARNING
    cfg.filters[5].set = 1;
    cfg.filters[5].action = 1;
    cfg.filters[5].ip.src_ip6 = strdup("2001:db8::10");
    cfg.filters_cnt = 6;
#endif

    legacy_src_local_warns = legacy_sport_only_warns = legacy_wide_high_infos = 0;
    audit_set_logger(legacy_audit_cb);
    audit_config(&cfg);
    audit_set_logger(NULL);
#ifdef ENABLE_IPV6
    assert(legacy_src_local_warns == 2);
#else
    assert(legacy_src_local_warns == 1);
#endif
    assert(legacy_sport_only_warns == 1);
    assert(legacy_wide_high_infos == 1);
    free_cfg(&cfg);
}

int main(void)
{
    test_parsers();
    test_udp_service_ports();
#ifdef ENABLE_ALLOW_CACHE
    test_cache_rate_warning();
#endif
    test_range_edits();
    test_config();
    test_maps();
    test_stage1_prefix_pruning();
    test_prefilter_pruning();
#ifdef ENABLE_TCP_JUNK_FILTER
    test_tcp_pruned_publication();
#endif
    test_family_pruning();
    test_pruned_publication();
#if defined(ENABLE_ABUSE_HALF_SYN) && defined(ENABLE_QUIC_PREFILTER)
    test_quic_race_audit();
#endif
    test_local_coverage();
    test_daemon_audit_logger();
    test_audit_legacy_outbound_and_local_src();
#ifdef ENABLE_IP_RANGE_DROP
    test_drop_range_audit();
    test_drop_ranges_file();
#endif
    test_auto_subnet_ban_config();
    test_stats_runtime_and_rollup();
    puts("\nUserspace regression tests passed.");
    return 0;
}
