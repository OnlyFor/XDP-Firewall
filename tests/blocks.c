// Real files and instance locks, deterministic monotonic clock and map contents.
#include <assert.h>
#define BLOCK_STATE_DIR "state"
#define PIN_OWNER_PATH "owner"
#define RANGE_RUN_DIR "."
#include <loader/utils/blocks.c>

static int wrong_id;
static int pinned[2] = {-1, -1};

static int range_pin_error;
int get_map_fd_pin(const char *dir, const char *name)
{
    (void)dir;
    if (!strcmp(name, PEER_PIN(range_drop, 0)) || !strcmp(name, PEER_PIN(range_drop, 1)))
    {
        if (range_pin_error == 2 && !strcmp(name, PEER_PIN(range_drop, 0)))
            return open("/dev/null", O_RDONLY);
        errno = range_pin_error == 1 ? EIO : ENOENT;
        return -1;
    }
    int v6 = !strcmp(name, PEER_PIN(block, 1));
    assert(!strcmp(name, PEER_PIN(block, v6)));
    return pinned[v6] = open("/dev/null", O_RDONLY);
}

int bpf_obj_get_info_by_fd(int fd, void *data, u32 *len)
{
    (void)len;
    struct bpf_map_info *info = data;
    if (fd == pinned[0]) info->id = 10;
    else if (fd == pinned[1]) info->id = wrong_id ? 99 : 11;
    else info->id = fd + 10;
    info->max_entries = 8;
    return 0;
}

static u64 now = 100, renewal = 400;
static int writes, fail_read, fail_write;
static u64 restored[2][8];
u64 get_boot_nano_time(void) { return now; }

int read_block_batch(int fd, u32 cursor, block_batch_t *b)
{
    if (fail_read) return -1;
    if (fd == pinned[0]) fd = 0;
    else if (fd == pinned[1]) fd = 1;
    *b = (block_batch_t){.count = 3, .next = cursor ? 0 : 1};
    u64 deadlines[] = {99, 100, 200, 0, 150, renewal};
    for (int i = 0; i < 3; i++)
    {
        int k = i + 3 * cursor;
        if (fd) b->keys.v6[i] = k;
        else b->keys.v4[i] = htonl(k);
        b->deadlines[i] = deadlines[k];
    }
    return !!b->next;
}

static struct { lpm_trie_key_t key; u64 val; } mock_ranges[8];
static int mock_range_cnt, range_walks;
static int range_writes, fail_range_write;

int bpf_map_delete_elem(int fd, const void *key)
{
    if (fd != 10) { errno = ENOENT; return -1; }
    for (int i = 0; i < mock_range_cnt; i++)
    {
        if (!memcmp(&mock_ranges[i].key, key, sizeof(lpm_trie_key_t)))
        {
            mock_ranges[i] = mock_ranges[--mock_range_cnt];
            return 0;
        }
    }
    errno = ENOENT;
    return -1;
}

int bpf_map_get_next_key(int fd, const void *key, void *next)
{
    if (fd != 10) { errno = ENOENT; return -1; }
    range_walks++;
    int idx = 0;
    if (key)
    {
        for (idx = 0; idx < mock_range_cnt; idx++)
            if (!memcmp(&mock_ranges[idx].key, key, sizeof(lpm_trie_key_t))) break;
        idx++;
    }
    if (idx >= mock_range_cnt) { errno = ENOENT; return -1; }
    memcpy(next, &mock_ranges[idx].key, sizeof(lpm_trie_key_t));
    return 0;
}

int bpf_map_lookup_elem(int fd, const void *key, void *value)
{
    if (fd != 10) { errno = ENOENT; return -1; }
    int best = -1;
    for (int i = 0; i < mock_range_cnt; i++)
        if (lpm_prefix_covers(&mock_ranges[i].key, key, 0) &&
            (best < 0 || mock_ranges[i].key.prefix_len > mock_ranges[best].key.prefix_len)) best = i;
    if (best >= 0)
    {
        *(u64 *)value = mock_ranges[best].val;
        return 0;
    }
    errno = ENOENT;
    return -1;
}

int parse_drop_range_key(const char *text, int *is_v6, lpm_key_any_t *out)
{
    memset(out, 0, sizeof(*out));
    *is_v6 = 0;
    const char *slash = strchr(text, '/');
    if (!slash) return -1;
    char ip[64];
    size_t n = (size_t)(slash - text);
    if (n >= sizeof(ip)) return -1;
    memcpy(ip, text, n);
    ip[n] = 0;
    if (strchr(ip, ':'))
    {
        *is_v6 = 1;
        out->v6.prefix_len = (u32)atoi(slash + 1);
        return inet_pton(AF_INET6, ip, out->v6.data) == 1 ? 0 : -1;
    }
    struct in_addr a;
    if (inet_pton(AF_INET, ip, &a) != 1) return -1;
    out->v4.prefix_len = (u32)atoi(slash + 1);
    out->v4.data = a.s_addr;
    return 0;
}

int format_lpm_cidr(const lpm_key_any_t *key, int v6, char *buf, size_t len)
{
    (void)v6;
    char ip[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &key->v4.data, ip, sizeof(ip))) return -1;
    int n = snprintf(buf, len, "%s/%u", ip, key->v4.prefix_len);
    return (n < 0 || (size_t)n >= len) ? -1 : 0;
}

int bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
    if (fail_write) { errno = EIO; return -1; }
    if (fd == 10)
    {
        if (fail_range_write && !--fail_range_write) { errno = EIO; return -1; }
        for (int i = 0; i < mock_range_cnt; i++)
        {
            if (!memcmp(&mock_ranges[i].key, key, sizeof(lpm_trie_key_t)))
            {
                assert(flags == BPF_ANY);
                mock_ranges[i].val = *(const u64 *)value;
                range_writes++;
                return 0;
            }
        }
        if (mock_range_cnt == 8) { errno = ENOSPC; return -1; }
        memcpy(&mock_ranges[mock_range_cnt].key, key, sizeof(lpm_trie_key_t));
        mock_ranges[mock_range_cnt].val = *(const u64 *)value;
        mock_range_cnt++;
        range_writes++;
        return 0;
    }
    u128 ip = 0;
    if (fd) memcpy(&ip, key, 16);
    else { u32 v4; memcpy(&v4, key, 4); ip = ntohl(v4); }
    assert(ip < 8 && flags == BPF_NOEXIST);
    restored[fd][ip] = *(const u64 *)value;
    writes++;
    return 0;
}

static void check_migration(const char *config, char **interfaces, int *maps)
{
    // Construct the old directory independently from the new instance helper.
    u64 hash = 14695981039346656037ULL, id;
    for (size_t i = 0; i <= strlen(config); i++)
        hash = (hash ^ (unsigned char)config[i]) * 1099511628211ULL;
    hash *= 1099511628211ULL;
    char path[64];
    snprintf(path, sizeof(path), "state/%016llx", hash);
    assert(!mkdir(path, 0700));
    int src = open(path, O_DIRECTORY | O_RDONLY), dst;
    assert(src >= 0 && !symlinkat("missing", src, "blocks"));
    assert(migrate_blocks(config, interfaces, 2, 2));
    assert(!unlinkat(src, "blocks", 0));
    assert(!save_blocks(src, 2, maps));
    int fd = openat(src, "blocks", O_WRONLY | O_APPEND);
    assert(fd >= 0 && dprintf(fd, "bad row\n") > 0 && !close(fd));
    assert(migrate_blocks(config, interfaces, 2, 2) && !writes);
    assert(!discard_blocks(src) && !save_blocks(src, 2, maps));
    struct stat original, current;
    assert(!fstatat(src, "blocks", &original, 0));
    assert(migrate_blocks(config, interfaces, 2, 0));
    assert(!flock(src, LOCK_EX | LOCK_NB));
    assert(migrate_blocks(config, interfaces, 2, 2));
    assert(!flock(src, LOCK_UN));
    assert(!open_block_state(config, interfaces, 2, 2, &dst, &id));
    assert(migrate_blocks(config, interfaces, 2, 2));
    assert(!save_blocks(dst, 1, maps));
    assert(!flock(dst, LOCK_UN));
    assert(migrate_blocks(config, interfaces, 2, 2));
    assert(!fstatat(src, "blocks", &current, 0) && original.st_ino == current.st_ino);
    assert(!discard_blocks(dst));
    assert(!migrate_blocks(config, interfaces, 2, 2) && !writes);
    assert(faccessat(src, "blocks", F_OK, 0) && errno == ENOENT);
    assert(!fstatat(dst, "blocks", &current, 0) && original.st_ino == current.st_ino);
    assert(migrate_blocks(config, interfaces, 2, 2));
    u32 capacity[] = {8, 8}, counts[2];
    assert(!restore_blocks(dst, 2, maps, capacity, counts));
    assert(counts[0] == 5 && counts[1] == 5 && restored[0][5] == renewal && restored[1][5] == renewal);
    writes = 0;
    memset(restored, 0, sizeof(restored));
    assert(!discard_blocks(dst));
    close(dst);
    close(src);
    assert(!rmdir(path));
}

static void check_order_upgrade(const char *config, int *maps)
{
    char *interfaces[] = {"wan1", "wan0"};
    const char *names[] = {"wan1", "wan0"};
    char path[64], target[64];
    u64 ordered = snapshot_id(config, names, 2), instance = 0;
    snprintf(path, sizeof(path), "state/%016llx", ordered);
    assert(!mkdir(path, 0700));
    int old = open(path, O_RDONLY | O_DIRECTORY), dir, other;
    assert(old >= 0 && !flock(old, LOCK_EX | LOCK_NB));
    assert(!save_blocks(old, 2, maps));
    struct stat before, after;
    assert(!fstatat(old, "blocks", &before, 0));
    assert(open_block_state(config, interfaces, 2, 2, &dir, &instance));
    close(old);
    assert(!open_block_state(config, interfaces, 2, 2, &dir, &instance));
    assert(instance != ordered && access(path, F_OK) && errno == ENOENT);
    assert(!fstatat(dir, "blocks", &after, 0) && before.st_ino == after.st_ino);
    char *sorted[] = {"wan0", "wan1"};
    assert(open_block_state(config, sorted, 2, 2, &other, &instance));
    close(dir);
    // An existing canonical directory always wins, even if both exist.
    assert(!mkdir(path, 0700));
    assert(!open_block_state(config, interfaces, 2, 2, &dir, &instance));
    assert(!fstatat(dir, "blocks", &after, 0) && before.st_ino == after.st_ino);
    assert(!discard_blocks(dir));
    close(dir);
    snprintf(target, sizeof(target), "state/%016llx", instance);
    assert(!rmdir(path) && !rmdir(target));
}

int main(void)
{
    struct anchor before = {"old", 1000, 5000}, after = {"new", 10, 5200};
    u64 until = 1500;
    assert(rebase(&until, &before, &after) && until == 310);
    until = 1199;
    assert(!rebase(&until, &before, &after));
    until = 0;
    assert(rebase(&until, &before, &after) && !until);
    after.wall = 4999;
    until = 1500;
    assert(!rebase(&until, &before, &after));
    char tmp[] = "/tmp/xdpfw-blocks-XXXXXX";
    assert(mkdtemp(tmp) && !chdir(tmp));
    char *interfaces[] = {"eth0", "eth1"};
    u64 instance;
    int dir, other, maps[] = {0, 1};
    u32 capacity[] = {2, 6}, counts[2];
    assert(block_gc_initial_delay(block_gc_pressure(79, 100, 0)) == 60000);
    assert(block_gc_initial_delay(block_gc_pressure(80, 100, 0)) == 5000);
    assert(block_gc_initial_delay(block_gc_pressure(90, 100, 0)) == 1000);
    assert(block_gc_initial_delay(block_gc_pressure(95, 100, 0)) == 0);
    assert(block_gc_pressure(90, 100, 3) == 3 && block_gc_pressure(89, 100, 3) == 1);
    assert(block_gc_pressure(85, 100, 2) == 2 && block_gc_pressure(84, 100, 2) == 1);
    assert(block_gc_pressure(75, 100, 1) == 1 && block_gc_pressure(74, 100, 1) == 0);
    assert(!open_block_state(".", interfaces, 2, 0, &dir, &instance) && dir == -1);
    assert(!mkdir("state", 0700));
    check_order_upgrade(tmp, maps);
    check_migration(tmp, interfaces, maps);
    assert(!open_block_state(".", interfaces, 2, 2, &dir, &instance));
    assert(open_block_state(".", interfaces, 2, 2, &other, &instance));
    // Reordered interface lists must resolve to the same snapshot directory and lock.
    char *reordered[] = {"eth1", "eth0"};
    u64 other_instance = 0;
    assert(open_block_state(".", reordered, 2, 2, &other, &other_instance));
    close(dir);
    assert(!open_block_state(".", reordered, 2, 2, &dir, &other_instance) && other_instance == instance);
    // A different second interface must not share the lock or the snapshot.
    char *different[] = {"eth0", "eth2"};
    assert(!open_block_state(".", different, 2, 0, &other, &other_instance) && other == -1);
    assert(!open_block_state(".", interfaces, 1, 0, &other, &other_instance) && other == -1);
    int owner = open(PIN_OWNER_PATH, O_CREAT | O_RDWR, 0600);
    assert(owner >= 0 && !publish_block_owner(owner, instance, 2, 2, maps));
    assert(!flock(owner, LOCK_EX | LOCK_NB));
    // Even matching metadata must survive while a live loader owns the lock.
    assert(!clear_orphan_block_owner(12));
    assert(!checkpoint_pins(55) && faccessat(dir, "blocks", F_OK, 0));
    wrong_id = 1;
    assert(checkpoint_pins(0) && faccessat(dir, "blocks", F_OK, 0));
    wrong_id = 0;
    assert(!checkpoint_pins(0));
    struct stat original, current;
    assert(!fstatat(dir, "blocks", &original, 0));
    assert(!checkpoint_pins(0));
    assert(!fstatat(dir, "blocks", &current, 0) && original.st_ino == current.st_ino);
#ifdef ENABLE_IP_RANGE_DROP
    // A failed range checkpoint must not replace the previous single-IP snapshot.
    renewal = 402;
    range_pin_error = 1;
    assert(checkpoint_pins(0));
    assert(!fstatat(dir, "blocks", &current, 0) && original.st_ino == current.st_ino);
    // A dual-stack owner with only one range pin must not publish half a snapshot.
    struct anchor anchor;
    assert(!read_anchor(&anchor));
    const char body[] = "2001:db8::/64 900\n";
    assert(!write_snapshot_file(dir, "ranges", "ranges.tmp", &anchor, body, sizeof(body) - 1));
    range_pin_error = 2;
    assert(checkpoint_pins(0));
    assert(unchanged_file(dir, "ranges", &anchor, body, sizeof(body) - 1));
    assert(!fstatat(dir, "blocks", &current, 0) && original.st_ino == current.st_ino);
    assert(!unlinkat(dir, "ranges", 0));
    range_pin_error = 0;
    renewal = 400;
#endif
    // A renewal after pin verification but before the final detach must
    // be visible to crash cleanup even with an unchanged record count.
    block_checkpoint_t cp;
    // A failed shutdown save leaves the previous snapshot available for retry.
    fail_read = 1;
    assert(save_blocks(dir, 2, maps));
    fail_read = 0;
    assert(!fstatat(dir, "blocks", &current, 0) && original.st_ino == current.st_ino);
    // The old pin record can still match after a crash if a new loader
    // has claimed the same state directory with pin_maps=false.
    assert(!flock(owner, LOCK_UN));
    assert(!clear_orphan_block_owner(55)); // delayed cleanup for another service
    assert(open_checkpoint(&cp, 12));
    assert(open_checkpoint(&cp, 0));
    assert(!flock(dir, LOCK_UN));
    assert(!open_checkpoint(&cp, 12));
    renewal = 401;
    assert(!finish_checkpoint(&cp));
    assert(!fstatat(dir, "blocks", &current, 0) && original.st_ino != current.st_ino);
    assert(!restore_blocks(dir, 2, maps, capacity, counts) && restored[0][5] == 401 && restored[1][5] == 401);
    writes = 0;
    renewal = 400;
    assert(!checkpoint_pins(0));
    assert(!clear_orphan_block_owner(12));
    assert(!fstat(owner, &current) && !current.st_size);
    assert(!clear_orphan_block_owner(12));
    assert(!publish_block_owner(owner, instance, 0, 2, maps) && !checkpoint_pins(0));
    close(owner);
    assert(!unlink(PIN_OWNER_PATH));
    assert(!clear_orphan_block_owner(12));
    close(dir);
    assert(!open_block_state(".", interfaces, 2, 2, &dir, &instance));
    fail_write = 1;
    assert(restore_blocks(dir, 2, maps, capacity, counts));
    assert(!counts[0] && !counts[1]);
    fail_write = 0;
    assert(!restore_blocks(dir, 2, maps, capacity, counts) && writes == 7);
    assert(counts[0] == 2 && counts[1] == 5);
    assert(restored[1][1] == 100 && restored[0][5] == 400 && !restored[0][2]);
    now = 151;
    writes = 0;
    assert(!restore_blocks(dir, 2, maps, capacity, counts) && writes == 5);
    writes = 0;
    assert(!restore_blocks(dir, 1, maps, capacity, counts) && writes == 2);
    writes = 0;
    assert(counts[0] == 1 && counts[1] == 1);
    fail_read = 1;
    assert(save_blocks(dir, 2, maps) && faccessat(dir, "blocks.tmp", F_OK, 0));
    fail_read = 0;
    assert(!restore_blocks(dir, 2, maps, capacity, counts) && writes == 5);
    writes = 0;
    int empty[] = {-1, -1};
    assert(!save_blocks(dir, 2, empty) && !faccessat(dir, "blocks", F_OK, 0));
    assert(!restore_blocks(dir, 2, maps, capacity, counts) && !writes);
    assert(!save_blocks(dir, 1, maps));
    assert(!restore_blocks(dir, 2, maps, capacity, counts) && writes == 2);
    int fd = openat(dir, "blocks", O_APPEND | O_WRONLY);
    assert(fd >= 0 && write(fd, "bad\n", 4) == 4);
    close(fd);
    writes = 0;
    assert(!restore_blocks(dir, 2, maps, capacity, counts) && !writes);
    assert(!discard_blocks(dir));
    assert(!save_blocks(dir, 2, maps));
    fd = openat(dir, "blocks", O_WRONLY | O_APPEND);
    assert(fd >= 0 && dprintf(fd, "0.0.0.2 500\n0.0.0.2 450\n") > 0);
    close(fd);
    maps[1] = -1;
    assert(!restore_blocks(dir, 2, maps, capacity, counts) && writes == 2 && restored[0][2] == 500);
    assert(counts[0] == 2 && !counts[1]);
    fd = openat(dir, "blocks", O_WRONLY);
    assert(fd >= 0 && pwrite(fd, "x", 1, 18) == 1);
    close(fd);
    writes = 0;
    assert(!restore_blocks(dir, 2, maps, capacity, counts) && !writes);
    // A malformed UUID must invalidate even permanent rows. A valid new
    // boot with a backwards wall clock must retain only permanent bans.
    fd = openat(dir, "blocks", O_WRONLY | O_TRUNC);
    assert(fd >= 0 && dprintf(fd, "# xdpfw-blocks-v2 0000000000000-0000-0000-000000000000 1 %llu\n"
                              "0.0.0.1 0\n0.0.0.2 500\n", ~0ULL) > 0);
    assert(!restore_blocks(dir, 2, maps, capacity, counts) && !writes);
    assert(pwrite(fd, "-", 1, strlen("# xdpfw-blocks-v2 00000000")) == 1);
    close(fd);
    assert(!restore_blocks(dir, 2, maps, capacity, counts) && writes == 1);
    assert(counts[0] == 1 && !counts[1] && !restored[0][1]);
    writes = 0;

    // Temporary range snapshot: save only active val > 0 under mode 2, sparse-project
    // hidden children while retaining independent deadlines, and test recovery/deletion.
    int rmaps[2] = {10, -1};
    u32 rcounts[2] = {0};
    mock_ranges[0].key = (lpm_trie_key_t){.prefix_len = 24, .data = inet_addr("198.51.100.0")};
    mock_ranges[0].val = 0;   // permanent (not saved to ranges snapshot)
    mock_ranges[1].key = (lpm_trie_key_t){.prefix_len = 24, .data = inet_addr("203.0.113.0")};
    mock_ranges[1].val = 500; // active temporary
    mock_ranges[2].key = (lpm_trie_key_t){.prefix_len = 24, .data = inet_addr("192.0.2.0")};
    mock_ranges[2].val = 100; // expired (now == 151)
    mock_range_cnt = 3;
    assert(!restore_ranges(dir, 2, rmaps, rcounts)); // initializes empty ranges snapshot
    assert(!save_ranges(dir, 2, rmaps) && !faccessat(dir, "ranges", F_OK, 0));
    // Duplicate row for same CIDR keeps longest deadline; /25 (400) is hidden under /24 (900).
    fd = openat(dir, "ranges", O_WRONLY | O_APPEND);
    assert(fd >= 0 && dprintf(fd, "203.0.113.0/24 900\n203.0.113.128/25 400\n203.0.113.0/24 600\n") > 0 && !close(fd));
    mock_range_cnt = 0;
    range_writes = 0;
    assert(!restore_ranges(dir, 2, rmaps, rcounts) && rcounts[0] == 1 && !rcounts[1] && range_writes == 1);
    assert(mock_range_cnt == 1 && mock_ranges[0].key.prefix_len == 24 && mock_ranges[0].val == 900);

    // Hidden children reserve capacity. A rejected preview cannot publish a marker.
    char *candidate[] = {"192.0.2.0/24", "192.0.2.0/24"};
    config__t cfg = {.drop_ranges = candidate, .drop_ranges_cnt = 2};
    range_store_t rs;
    assert(!init_range_store(&rs, dir, 2, rmaps));
    rs.capacity[0] = 2;
    range_walks = 0;
    assert(prepare_static_ranges(&rs, &cfg, NULL, 0) == -ENOSPC);
    assert(faccessat(dir, rs.pending, F_OK, 0) && errno == ENOENT);
    rs.capacity[0] = 3;
    assert(!prepare_static_ranges(&rs, &cfg, NULL, 0) && !range_walks);
    // Interrupted before publication: replay must retain both original deadlines.
    assert(!recover_ranges(&rs, NULL) && mock_range_cnt == 1);

    // Shortening /24 to 300 reveals hidden /25 (400); deleting /24 leaves /25 (400) active.
    range_tx_t *rtx = NULL;
    lpm_key_any_t k24 = {.v4 = {.prefix_len = 24, .data = inet_addr("203.0.113.0")}};
    u64 old_dl = 0;
    u32 ractive[2] = {0};
    assert(!init_range_store(&rs, dir, 2, rmaps));
    assert(!begin_ranges(&rs, &rtx));
    assert(stage_range(rtx, &k24, 0, 300, &old_dl) == 1 && old_dl == 900);
    // If the second write fails, the old parent must still cover both halves.
    fail_range_write = 2;
    assert(commit_ranges(rtx, ractive) == -EIO);
    free_ranges(rtx);
    assert(mock_ranges[0].val == 900 && mock_range_cnt == 2 && mock_ranges[1].val == 400);
    assert(!recover_ranges(&rs, ractive) && ractive[0] == 2 && mock_range_cnt == 2);
    assert(mock_ranges[0].val == 300 && mock_ranges[1].val == 400);
    assert(!begin_ranges(&rs, &rtx));
    assert(stage_range(rtx, &k24, 0, 0, &old_dl) == 1 && old_dl == 300);
    assert(!commit_ranges(rtx, ractive) && ractive[0] == 1 && mock_range_cnt == 1);
    assert(mock_ranges[0].key.prefix_len == 25 && mock_ranges[0].val == 400);
    free_ranges(rtx);

    // Simulated crash with pending marker replays logical snapshot to converge live map.
    mock_range_cnt = 0;
    fd = openat(dir, rs.pending, O_WRONLY | O_CREAT, 0600);
    assert(fd >= 0 && !close(fd));
    ractive[0] = 0;
    assert(!recover_ranges(&rs, ractive) && ractive[0] == 1 && mock_range_cnt == 1 && mock_ranges[0].val == 400);
    assert(faccessat(dir, rs.pending, F_OK, 0) && errno == ENOENT);

    // Corrupt ranges snapshot is ignored and preserved as ranges.corrupt.
    fd = openat(dir, "ranges", O_WRONLY | O_APPEND);
    assert(fd >= 0 && write(fd, "corrupt_line\n", 13) == 13 && !close(fd));
    mock_range_cnt = 0;
    assert(!restore_ranges(dir, 2, rmaps, rcounts) && !rcounts[0]);
    assert(!faccessat(dir, "ranges.corrupt", F_OK, 0));
    // Startup must not commit a candidate policy's pruning before attach.
    struct anchor prior;
    assert(!read_anchor(&prior));
    const char prior_body[] = "203.0.113.0/24 500\n192.0.2.0/24 600\n";
    assert(!write_snapshot_file(dir, "ranges", "ranges.tmp", &prior, prior_body, sizeof(prior_body) - 1));
    mock_ranges[0].key = (lpm_trie_key_t){.prefix_len = 16, .data = inet_addr("203.0.0.0")};
    mock_ranges[0].val = 0;
    mock_range_cnt = 1;
    fail_range_write = 1;
    assert(restore_ranges(dir, 2, rmaps, rcounts) && !rcounts[0]);
    assert(unchanged_file(dir, "ranges", &prior, prior_body, sizeof(prior_body) - 1));
    assert(!restore_ranges(dir, 2, rmaps, rcounts) && rcounts[0] == 1 && mock_range_cnt == 2);
    assert(!mock_ranges[0].val && mock_ranges[1].val == 600);
    assert(unchanged_file(dir, "ranges", &prior, prior_body, sizeof(prior_body) - 1));
    assert(!save_ranges(dir, 2, rmaps));
    assert(!begin_ranges(&rs, &rtx) && !range_deadline(rtx, &k24, 0));
    free_ranges(rtx);
    mock_range_cnt = 0;
    assert(!restore_ranges(dir, 2, rmaps, rcounts) && rcounts[0] == 1 && mock_ranges[0].val == 600);
    assert(!save_ranges(dir, 1, rmaps) && faccessat(dir, "ranges", F_OK, 0) && errno == ENOENT);
    // Missing persistent ranges file in mode 2 refuses to treat as empty.
    assert(begin_ranges(&rs, &rtx) != 0);
    assert(prepare_static_ranges(&rs, &cfg, NULL, 0) == -EIO);

    // Volatile stores must retain their logical file across a failed reveal,
    // then remove it once the last hidden key has become visible.
    for (int mode = 0; mode <= 1; mode++)
    {
        mock_range_cnt = 0;
        assert(!init_range_store(&rs, dir, mode, rmaps));
        lpm_key_any_t k25 = {.v4 = {.prefix_len = 25, .data = inet_addr("203.0.113.128")}};
        range_walks = 0;
        assert(!prepare_static_ranges(&rs, &cfg, NULL, 0) && !range_walks);
        assert(faccessat(rs.dir, rs.pending, F_OK, 0) && errno == ENOENT);
        old_dl = 123;
        assert(edit_range(&rs, &k24, 0, 900, NULL) == 1);
        range_walks = 0;
        assert(edit_range(&rs, &k25, 0, 0, &old_dl) == -ENOENT && old_dl == 123);
        assert(mock_range_cnt == 1 && mock_ranges[0].val == 900);
        assert(edit_range(&rs, &k24, 0, 0, &old_dl) == 1 && old_dl == 900);
        assert(!range_walks && !mock_range_cnt);
        assert(edit_range(&rs, &k24, 0, old_dl, NULL) == 1);
        assert(faccessat(rs.dir, rs.name, F_OK, 0) && errno == ENOENT);
        assert(!begin_ranges(&rs, &rtx));
        assert(stage_range(rtx, &k25, 0, 400, NULL) == 1);
        assert(!commit_ranges(rtx, NULL) && !faccessat(rs.dir, rs.name, F_OK, 0));
        free_ranges(rtx);
        rs.capacity[0] = 2;
        assert(prepare_static_ranges(&rs, &cfg, NULL, 0) == -ENOSPC);
        assert(!prepare_static_ranges(&rs, NULL, &k24, 0));
        assert(!begin_ranges(&rs, &rtx)); // Interrupted CLI promotion.
        assert(range_deadline(rtx, &k25, 0) == 400);
        assert(stage_range(rtx, &k24, 0, 0, NULL) == 1);
        fail_range_write = 1;
        assert(commit_ranges(rtx, NULL) == -EIO);
        free_ranges(rtx);
        assert(mock_range_cnt == 1 && mock_ranges[0].val == 900);
        assert(!recover_ranges(&rs, NULL) && mock_range_cnt == 1 && mock_ranges[0].val == 400);
        assert(faccessat(rs.dir, rs.name, F_OK, 0) && errno == ENOENT);
        // Direct host insert retries through projection only on physical capacity pressure.
        mock_range_cnt = 0;
        rs.capacity[0] = 8;
        lpm_key_any_t host = {.v4.prefix_len = 32};
        for (u32 i = 0; i < 8; i++)
        {
            host.v4.data = htonl(i);
            assert(edit_range(&rs, &host, 0, 900, NULL) == 1);
        }
        host.v4.data = htonl(8);
        assert(edit_range(&rs, &host, 0, 900, NULL) == -ENOSPC);
        mock_ranges[0].val = now - 1;
        assert(edit_range(&rs, &host, 0, 900, NULL) == 1 && mock_range_cnt == 8);
        assert(!bpf_map_lookup_elem(10, &host, &old_dl) && old_dl == 900);
        close_range_store(&rs, 0);
    }

    close(dir);
    assert(!open_block_state(".", interfaces, 2, 0, &dir, &instance));
    assert(!mkdirat(dir, "ranges", 0700));
    assert(discard_blocks(dir) && !unlinkat(dir, "ranges", AT_REMOVEDIR));
    assert(!restore_blocks(dir, 0, maps, capacity, counts) && !writes && !discard_blocks(dir));
    assert(!counts[0] && !counts[1]);
    assert(faccessat(dir, "blocks", F_OK, 0) && errno == ENOENT);
    assert(!fchdir(dir));
    close(dir);
    char path[PATH_MAX];
    assert(getcwd(path, sizeof(path)) && !chdir(tmp) && !rmdir(path));
    assert(!rmdir("state") && !chdir("/") && !rmdir(tmp));
    puts("Block snapshot tests passed.");
}
