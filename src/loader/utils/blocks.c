#include <loader/utils/blocks.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/syscall.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef BLOCK_STATE_DIR
#define BLOCK_STATE_DIR "/var/lib/xdpfw-state"
#endif

static int cmp_iface_name(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static u64 snapshot_id(const char *path, const char *const *names, int interfaces_cnt)
{
    u64 hash = 14695981039346656037ULL;
    const unsigned char *p = (const unsigned char *)path;
    do { hash = (hash ^ *p) * 1099511628211ULL; } while (*p++);
    for (int i = 0; i < interfaces_cnt; i++)
    {
        p = (const unsigned char *)names[i];
        do { hash = (hash ^ *p) * 1099511628211ULL; } while (*p++);
    }
    return hash;
}

// Separate from systemd's per-invocation RuntimeDirectory. Never use the
// config inode (atomic saves replace it) or the changing invocation ID.
int open_block_state(const char *config, char *const *interfaces, int interfaces_cnt, int mode, int *dir, u64 *instance)
{
    *dir = -1;
    if (interfaces_cnt < 0 || interfaces_cnt > MAX_INTERFACES) return -1;
    if (mode && mkdir(BLOCK_STATE_DIR, 0700) && errno != EEXIST) return -1;
    struct stat st;
    if (lstat(BLOCK_STATE_DIR, &st)) return !mode && errno == ENOENT ? 0 : -1;
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077)) return -1;

    char path[PATH_MAX];
    if (!realpath(config, path)) return -1;
    const char *names[MAX_INTERFACES];
    for (int i = 0; i < interfaces_cnt; i++)
        names[i] = interfaces[i] ?: "";
    u64 ordered = snapshot_id(path, names, interfaces_cnt);
    if (interfaces_cnt > 1)
        qsort(names, (size_t)interfaces_cnt, sizeof(*names), cmp_iface_name);
    u64 hash = snapshot_id(path, names, interfaces_cnt);
    snprintf(path, sizeof(path), BLOCK_STATE_DIR "/%016llx", hash);

    // Upgrade only the exact pre-sort interface list. Never merge directories
    // or replace an existing canonical snapshot. Keep the lock across rename.
    char previous[PATH_MAX];
    int fd = open(path, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int moving = 0;
    if (fd < 0 && errno == ENOENT && ordered != hash)
    {
        snprintf(previous, sizeof(previous), BLOCK_STATE_DIR "/%016llx", ordered);
        fd = open(previous, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        moving = fd >= 0;
    }
    if (fd < 0 && errno == ENOENT && mode)
    {
        if (mkdir(path, 0700) && errno != EEXIST) return -1;
        fd = open(path, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    if (fd < 0) return !mode && errno == ENOENT ? 0 : -1;
    if (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 077) || flock(fd, LOCK_EX | LOCK_NB))
    {
        close(fd);
        return -1;
    }
    if (moving)
    {
        int root = open(BLOCK_STATE_DIR, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (root < 0 || syscall(SYS_renameat2, AT_FDCWD, previous, AT_FDCWD, path, RENAME_NOREPLACE) ||
            fsync(root))
        {
            perror("Cannot migrate ordered snapshot directory");
            if (root >= 0) close(root);
            close(fd);
            return -1;
        }
        close(root);
    }
    *instance = hash;
    *dir = fd;
    return 0;
}

int discard_blocks(int dir)
{
    if (dir >= 0)
    {
        unlinkat(dir, "blocks.corrupt", 0);
        unlinkat(dir, "ranges.corrupt", 0);
        if (unlinkat(dir, "ranges", 0) && errno != ENOENT) return -1;
    }
    if (dir >= 0 && unlinkat(dir, "blocks", 0) && errno != ENOENT) return -1;
    return 0;
}

// Keep the exact kernel deadline on the same boot. A new boot needs
// a wall-clock anchor since CLOCK_MONOTONIC restarts at zero.
struct anchor { char boot[38]; u64 mono, wall; };

static int read_anchor(struct anchor *a)
{
    struct timespec ts;
    a->mono = get_boot_nano_time();
    if (!a->mono || clock_gettime(CLOCK_REALTIME, &ts) || ts.tv_sec < 0) return -1;
    a->wall = (u64)ts.tv_sec * NANO_TO_SEC + ts.tv_nsec;
    FILE *f = fopen("/proc/sys/kernel/random/boot_id", "r");
    if (!f) return -1;
    int ok = fgets(a->boot, sizeof(a->boot), f) && strlen(a->boot) == 37 && a->boot[36] == '\n';
    fclose(f);
    a->boot[36] = 0;
    return ok ? 0 : -1;
}

static int parse_number(char *s, char **end, u64 *number)
{
    if (!isdigit((unsigned char)*s)) return -1;
    errno = 0;
    *number = strtoull(s, end, 10);
    return errno ? -1 : 0;
}

static int parse_anchor(char *line, struct anchor *a)
{
    static const char prefix[] = "# xdpfw-blocks-v2 ";
    size_t offset = sizeof(prefix) - 1;
    if (strncmp(line, prefix, offset)) return -1;
    for (int i = 0; i < 36; i++)
    {
        unsigned char c = line[offset++];
        int dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? c != '-' : !isxdigit(c)) return -1;
        a->boot[i] = tolower(c);
    }
    a->boot[36] = 0;
    if (line[offset++] != ' ') return -1;
    char *end;
    if (parse_number(line + offset, &end, &a->mono) || *end != ' ' ||
        parse_number(end + 1, &end, &a->wall) || strcmp(end, "\n")) return -1;
    return a->mono && a->wall ? 0 : -1;
}

static int rebase(u64 *until, const struct anchor *old, const struct anchor *now)
{
    if (!*until || !strcmp(old->boot, now->boot)) return 1;
    if (now->wall < old->wall || *until < old->mono) return 0;
    u64 remaining = *until - old->mono, elapsed = now->wall - old->wall;
    if (remaining < elapsed || remaining - elapsed > ~0ULL - now->mono) return 0;
    *until = now->mono + (remaining - elapsed);
    return 1;
}

static int selected(int mode, u64 until, u64 now)
{
    return mode == 2 ? ban_in_force(until, now) : mode == 1 && !until;
}

static int open_snapshot_file(int dir, const char *name, FILE **file)
{
    *file = NULL;
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077))
    {
        close(fd);
        return -1;
    }
    *file = fdopen(fd, "r");
    if (!*file) { close(fd); return -1; }

    return 0;
}

// Compare the body exactly, including deadlines. Counts alone miss
// renewals and LRU replacements. Refresh the cross-boot clock anchor
// after a significant wall-clock correction even if no bans changed.
static int unchanged_file(int dir, const char *name, const struct anchor *now, const char *body, size_t len)
{
    FILE *f;
    if (open_snapshot_file(dir, name, &f) || !f) return 0;
    struct anchor old;
    char buf[4096];
    int same = 0;
    if (!fgets(buf, 112, f) || parse_anchor(buf, &old) || strcmp(old.boot, now->boot) ||
        old.mono > now->mono || old.wall > now->wall) goto out;
    u64 wall = now->wall - old.wall, mono = now->mono - old.mono;
    if ((wall > mono ? wall - mono : mono - wall) > NANO_TO_SEC) goto out;
    while (len)
    {
        size_t n = len < sizeof(buf) ? len : sizeof(buf);
        if (fread(buf, 1, n, f) != n || memcmp(buf, body, n)) goto out;
        body += n;
        len -= n;
    }
    same = fgetc(f) == EOF && !ferror(f);
out:
    fclose(f);
    return same;
}

static void preserve_corrupt_snapshot(int dir, const char *name, const char *corrupt, const char *label)
{
    unlinkat(dir, corrupt, 0);
    if (linkat(dir, name, dir, corrupt, 0) == 0)
        fprintf(stderr, "[WARNING] Ignoring invalid %s snapshot (preserved as %s).\n", label, corrupt);
    else
        fprintf(stderr, "[WARNING] Ignoring invalid %s snapshot.\n", label);
}

static int write_snapshot_file(int dir, const char *name, const char *tmp_name,
                               const struct anchor *now, const char *body, size_t len)
{
    if (unchanged_file(dir, name, now, body, len)) return 0;
    int fd = openat(dir, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); goto fail; }
    int failed = fprintf(f, "# xdpfw-blocks-v2 %s %llu %llu\n", now->boot, now->mono, now->wall) < 0 ||
                 fwrite(body, 1, len, f) != len || fflush(f) || fsync(fd);
    if (fclose(f) || failed || renameat(dir, tmp_name, dir, name)) goto fail;
    return fsync(dir);
fail:
    unlinkat(dir, tmp_name, 0);
    return -1;
}

// One independent batch walk under the policy lock. Live checkpoints are
// approximate under XDP churn. After detach the final walk is stable.
int save_blocks(int dir, int mode, const int maps[2])
{
    char address[INET6_ADDRSTRLEN];
    struct anchor now;
    if (read_anchor(&now)) return -1;
    if (unlinkat(dir, "blocks.tmp", 0) && errno != ENOENT) return -1;
    char *body = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&body, &len);
    if (!f) return -1;
    int ret = -1;
    for (int v6 = 0; v6 < 2; v6++)
    {
        if (maps[v6] < 0) continue;
        block_batch_t b;
        u32 cursor = 0;
        do
        {
            if (read_block_batch(maps[v6], cursor, &b) < 0) goto error;
            cursor = b.next;
            for (u32 i = 0; i < b.count; i++)
            {
                if (!selected(mode, b.deadlines[i], now.mono)) continue;
                const void *key = v6 ? (void *)&b.keys.v6[i] : (void *)&b.keys.v4[i];
                if (!inet_ntop(v6 ? AF_INET6 : AF_INET, key, address, sizeof(address)) ||
                    fprintf(f, "%s %llu\n", address, b.deadlines[i]) < 0) goto error;
            }
        } while (cursor);
    }
    if (ferror(f)) goto error;
    if (!fclose(f) && body) ret = write_snapshot_file(dir, "blocks", "blocks.tmp", &now, body, len);
    free(body);
    return ret;
error:
    fclose(f);
    free(body);
    return -1;
}

struct entry { struct in6_addr ip; u64 until; };

static int priority(const void *a, const void *b)
{
    u64 x = ((const struct entry *)a)->until, y = ((const struct entry *)b)->until;
    if (!x || !y) return !!x - !!y;
    return (x < y) - (x > y);
}

static int by_ip(const void *a, const void *b)
{
    const struct entry *x = a, *y = b;
    return memcmp(&x->ip, &y->ip, sizeof(x->ip)) ?: priority(a, b);
}

// Keep the strongest record per IP. Compact periodically so even a large
// reduction in map capacity needs only O(new capacity) temporary storage.
static size_t compact(struct entry *rows, size_t n, u32 capacity)
{
    qsort(rows, n, sizeof(*rows), by_ip);
    size_t count = 0;
    for (size_t i = 0; i < n; i++)
        if (!i || memcmp(&rows[i-1].ip, &rows[i].ip, sizeof(rows[i].ip)))
            rows[count++] = rows[i];
    if (count <= capacity) return count;
    qsort(rows, count, sizeof(*rows), priority);
    return capacity;
}

// With no maps, validate a migration source without filtering or importing rows.
// Missing or malformed files are fatal for migration only.
static int read_blocks(int dir, int mode, const int maps[2], const u32 capacity[2], u32 restored[2])
{
    restored[0] = restored[1] = 0;
    if (!mode) return 0;
    FILE *f;
    if (open_snapshot_file(dir, "blocks", &f)) return -1;
    if (!f) return maps ? 0 : -1;

    struct entry *rows[2] = {0};
    size_t n[2] = {0};
    int ret = -1;
    char line[112];
    struct anchor now, old;
    if (read_anchor(&now)) goto out;
    if (!fgets(line, sizeof(line), f) || parse_anchor(line, &old)) goto invalid;
    int clock_backwards = strcmp(old.boot, now.boot) != 0 && now.wall < old.wall;
    u64 clock_skipped = 0;
    while (fgets(line, sizeof(line), f))
    {
        struct entry e = {0};
        char *value = strchr(line, ' '), *end;
        if (!value) goto invalid;
        *value++ = 0;
        int v6 = strchr(line, ':') != NULL;
        if (inet_pton(v6 ? AF_INET6 : AF_INET, line, &e.ip) != 1) goto invalid;
        if (parse_number(value, &end, &e.until) || strcmp(end, "\n")) goto invalid;
        if (!maps || maps[v6] < 0) continue;
        if (clock_backwards && e.until && mode == 2)
        {
            clock_skipped++;
            continue;
        }
        if (!rebase(&e.until, &old, &now) || !selected(mode, e.until, now.mono)) continue;
        size_t limit = 2ULL * capacity[v6];
        if (!rows[v6] && !(rows[v6] = calloc(limit, sizeof(e)))) goto out;
        rows[v6][n[v6]++] = e;
        if (n[v6] == limit) n[v6] = compact(rows[v6], n[v6], capacity[v6]);
    }
    if (ferror(f)) goto out;
    if (clock_skipped)
        fprintf(stderr, "[WARNING] Wall clock moved backwards across reboot; skipped %llu temporary ban(s).\n", clock_skipped);
    // Validate the complete file before changing either fresh map. On map
    // failure the caller discards the object and retains the file for retry.
    for (int v6 = 0; v6 < 2; v6++)
    {
        if (!n[v6]) continue;
        n[v6] = compact(rows[v6], n[v6], capacity[v6]);
        for (size_t i = 0; i < n[v6]; i++)
        {
            struct entry *e = &rows[v6][i];
            if (bpf_map_update_elem(maps[v6], &e->ip, &e->until, BPF_NOEXIST)) goto out;
        }
    }
    // Publish only after both families have been imported successfully.
    restored[0] = n[0];
    restored[1] = n[1];
    ret = 0;
    goto out;
invalid:
    if (maps && !ferror(f))
    {
        // Hard-link the corrupt snapshot before the next atomic save_blocks()
        // replaces "blocks", preserving the original bytes for post-mortem inspection.
        preserve_corrupt_snapshot(dir, "blocks", "blocks.corrupt", "block");
        ret = 0;
    }
out:
    free(rows[0]);
    free(rows[1]);
    fclose(f);
    return ret;
}

int restore_blocks(int dir, int mode, const int maps[2], const u32 capacity[2], u32 restored[2])
{
    return read_blocks(dir, mode, maps, capacity, restored);
}

// Persist only active temporary range drops (val > 0) under preserve_blocks == 2;
// permanent ranges come from static config on startup.
int save_ranges(int dir, int mode, const int maps[2])
{
    if (dir < 0) return 0;
    if (mode != 2)
    {
        if (unlinkat(dir, "ranges", 0) && errno != ENOENT) return -1;
        return 0;
    }
    struct anchor now;
    if (read_anchor(&now)) return -1;
    if (unlinkat(dir, "ranges.tmp", 0) && errno != ENOENT) return -1;
    char *body = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&body, &len);
    if (!f) return -1;
    int ret = -1;
    for (int v6 = 0; v6 < 2; v6++)
    {
        if (maps[v6] < 0) continue;
        lpm_key_any_t prev, cur;
        int has_prev = 0;
        for (int i = 0; i <= MAX_IP_RANGES; i++)
        {
            if (bpf_map_get_next_key(maps[v6], has_prev ? &prev : NULL, &cur) != 0)
            {
                if (errno != ENOENT) goto error;
                break;
            }
            prev = cur;
            has_prev = 1;
            u64 until = 0;
            if (bpf_map_lookup_elem(maps[v6], &cur, &until) != 0)
            {
                if (errno == ENOENT) continue;
                goto error;
            }
            if (!until || !ban_in_force(until, now.mono)) continue;
            char cidr[INET6_ADDRSTRLEN + 8];
            if (format_lpm_cidr(&cur, v6, cidr, sizeof(cidr)) != 0 ||
                fprintf(f, "%s %llu\n", cidr, until) < 0) goto error;
        }
    }
    if (ferror(f)) goto error;
    if (!fclose(f) && body)
    {
        if (len == 0)
            ret = (unlinkat(dir, "ranges", 0) && errno != ENOENT) ? -1 : 0;
        else
            ret = write_snapshot_file(dir, "ranges", "ranges.tmp", &now, body, len);
    }
    free(body);
    return ret;
error:
    fclose(f);
    free(body);
    return -1;
}

struct range_row { lpm_key_any_t key; int v6; u64 until; };

// Restore into fresh maps containing only static policy. Children first keeps
// previously restored temporary ancestors out of the LPM lookup.
static int range_restore_order(const void *a, const void *b)
{
    const struct range_row *x = a, *y = b;
    if (x->v6 != y->v6) return x->v6 - y->v6;
    u32 px = x->key.v4.prefix_len, py = y->key.v4.prefix_len;
    if (px != py) return px > py ? -1 : 1;
    return memcmp(&x->key, &y->key, x->v6 ? sizeof(x->key.v6) : sizeof(x->key.v4));
}

int restore_ranges(int dir, int mode, const int maps[2], u32 restored[2])
{
    restored[0] = restored[1] = 0;
    if (dir < 0 || mode != 2) return 0;
    FILE *f;
    if (open_snapshot_file(dir, "ranges", &f)) return -1;
    if (!f) return 0;

    int ret = -1;
    char line[128];
    struct anchor now, old;
    struct range_row *rows = NULL;
    size_t nrows = 0, cap = 0;
    if (read_anchor(&now)) goto out;
    if (!fgets(line, sizeof(line), f) || parse_anchor(line, &old)) goto invalid;
    int clock_backwards = strcmp(old.boot, now.boot) != 0 && now.wall < old.wall;
    u64 clock_skipped = 0;
    while (fgets(line, sizeof(line), f))
    {
        char *value = strchr(line, ' '), *end;
        if (!value) goto invalid;
        *value++ = 0;
        int v6 = 0;
        lpm_key_any_t key;
        int parse_rc = parse_drop_range_key(line, &v6, &key);
        if (parse_rc != 0 && parse_rc != -EAFNOSUPPORT) goto invalid;
        u64 until = 0;
        if (parse_number(value, &end, &until) || strcmp(end, "\n")) goto invalid;
        if (parse_rc == -EAFNOSUPPORT || !maps || maps[v6] < 0 || !until) continue;
        if (clock_backwards)
        {
            clock_skipped++;
            continue;
        }
        if (!rebase(&until, &old, &now) || !ban_in_force(until, now.mono)) continue;
        if (nrows == cap)
        {
            size_t ncap = cap ? cap * 2 : 64;
            if (ncap > (size_t)MAX_IP_RANGES * 4) ncap = (size_t)MAX_IP_RANGES * 4;
            if (nrows == ncap) continue;
            struct range_row *tmp = realloc(rows, ncap * sizeof(*rows));
            if (!tmp) goto out;
            rows = tmp;
            cap = ncap;
        }
        rows[nrows++] = (struct range_row){.key = key, .v6 = v6, .until = until};
    }
    if (ferror(f)) goto out;
    if (clock_skipped)
        fprintf(stderr, "[WARNING] Wall clock moved backwards across reboot; skipped %llu temporary range(s).\n", clock_skipped);

    // Validate the complete file before changing either fresh range map.
    if (nrows > 1) qsort(rows, nrows, sizeof(*rows), range_restore_order);
    u32 counts[2] = {0};
    for (size_t i = 0; i < nrows; )
    {
        const struct range_row *row = &rows[i++];
        u64 until = row->until;
        while (i < nrows && !range_restore_order(row, &rows[i]))
        {
            if (rows[i].until > until) until = rows[i].until;
            i++;
        }
        int v6 = row->v6;
        int rc = install_temp_range_drop(maps[v6], &row->key, v6, until, 0);
        if (rc < 0) goto out;
        if (rc > 0) counts[v6]++;
    }
    restored[0] = counts[0];
    restored[1] = counts[1];
    ret = 0;
    goto out;
invalid:
    if (!ferror(f))
    {
        preserve_corrupt_snapshot(dir, "ranges", "ranges.corrupt", "range");
        ret = 0;
    }
out:
    free(rows);
    fclose(f);
    return ret;
}

int migrate_blocks(const char *config, char *const *interfaces, int interfaces_cnt, int mode)
{
    if (!mode || !interfaces_cnt)
    {
        fprintf(stderr, "[ERROR] Migration requires preserve_blocks and configured interfaces.\n");
        return -1;
    }
    for (int i = 0; i < interfaces_cnt; i++)
        if (!interfaces[i] || !*interfaces[i]) return -1;

    // Before interface lists were included, a startup without -i hashed
    // the resolved path followed by one empty string, including both NULs.
    char *legacy[] = {""};
    int src = -1, dst = -1, result = -1;
    u64 old_id = 0, new_id = 0;
    u32 counts[2];
    if (open_block_state(config, legacy, 1, 0, &src, &old_id) || src < 0 ||
        read_blocks(src, mode, NULL, NULL, counts))
    {
        fprintf(stderr, "[ERROR] Legacy snapshot missing, busy, unsafe or invalid.\n");
        goto out;
    }
    if (open_block_state(config, interfaces, interfaces_cnt, mode, &dst, &new_id))
    {
        fprintf(stderr, "[ERROR] Cannot lock destination snapshot directory.\n");
        goto out;
    }
    // Preserve the original clock anchor and deadlines. Never merge or overwrite.
    if (syscall(SYS_renameat2, src, "blocks", dst, "blocks", RENAME_NOREPLACE))
    {
        perror("Cannot move legacy snapshot");
        goto out;
    }
    int root = open(BLOCK_STATE_DIR, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0 || fsync(dst) || fsync(root) || fsync(src))
        perror("Snapshot moved but directory sync failed");
    else
    {
        printf("Moved block snapshot %016llx -> %016llx.\n", old_id, new_id);
        result = 0;
    }
    if (root >= 0) close(root);
out:
    if (src >= 0) close(src);
    if (dst >= 0) close(dst);
    return result;
}

// The pin owner holds this inode for its lifetime. All accesses below also
// hold the policy lock. Do not infer the live instance from a CLI config.
struct block_owner { u64 instance; u32 mode, stats, ids[2]; };

int publish_block_owner(int owner, u64 instance, int mode, int stats, const int maps[2])
{
    if (ftruncate(owner, 0)) return -1;
    if (!mode) return 0;
    struct block_owner target = {instance, mode, map_id(stats), {map_id(maps[0]), map_id(maps[1])}};
    if (!target.stats || !target.ids[0] || (maps[1] >= 0 && !target.ids[1])) return -1;
    return pwrite(owner, &target, sizeof(target), 0) == sizeof(target) ? 0 : -1;
}

// ExecStopPost may belong to an unpinned or superseded instance. Under
// the policy lock, clear only an abandoned record for this service.
int clear_orphan_block_owner(u32 expected_stats)
{
    int fd = open(PIN_OWNER_PATH, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    int ret = 0;
    if (flock(fd, LOCK_EX | LOCK_NB))
    {
        if (errno != EWOULDBLOCK) ret = -1;
    }
    else
    {
        struct block_owner target;
        ssize_t n = read(fd, &target, sizeof(target));
        if (n && n != sizeof(target)) ret = -1;
        else if (n && expected_stats && target.stats == expected_stats)
            ret = ftruncate(fd, 0);
    }
    close(fd);
    return ret;
}

int open_checkpoint(block_checkpoint_t *cp, u32 expected_stats)
{
    *cp = (block_checkpoint_t){.dir = -1, .maps = {-1, -1}};
    int owner = open(PIN_OWNER_PATH, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (owner < 0) return errno == ENOENT ? 0 : -1;
    struct block_owner target;
    ssize_t n = read(owner, &target, sizeof(target));
    // A live pinned loader owns both the pin lock and the instance
    // directory. After a crash only the old metadata and pins remain.
    int live = !expected_stats && n > 0 && flock(owner, LOCK_SH | LOCK_NB) < 0 && errno == EWOULDBLOCK;
    close(owner);
    if (!n) return 0;
    if (n != sizeof(target) || !target.ids[0] || !target.stats ||
        (target.mode != 1 && target.mode != 2)) return -1;
    if (expected_stats && expected_stats != target.stats) return 0;

    cp->mode = target.mode;
    for (int v6 = 0; v6 < 2; v6++)
    {
        if (!target.ids[v6]) continue;
        cp->maps[v6] = get_map_fd_pin(XDP_MAP_PIN_DIR, PEER_PIN(block, v6));
        if (map_id(cp->maps[v6]) != target.ids[v6]) goto fail;
    }
    char path[PATH_MAX];
    snprintf(path, sizeof(path), BLOCK_STATE_DIR "/%016llx", target.instance);
    cp->dir = open(path, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cp->dir >= 0)
    {
        // A replacement with pin_maps=false leaves the old IDs intact.
        // Only checkpoint orphaned pins if the instance is still free.
        if (live || !flock(cp->dir, LOCK_EX | LOCK_NB)) return 0;
        close(cp->dir);
        cp->dir = -1;
    }
fail:
    for (int i = 0; i < 2; i++) if (cp->maps[i] >= 0) close(cp->maps[i]);
    return -1;
}

int finish_checkpoint(block_checkpoint_t *cp)
{
    if (cp->dir < 0) return 0;
    int ret = 0;
#ifdef ENABLE_IP_RANGE_DROP
    if (cp->mode == 2)
    {
        int rmaps[2] = {-1, -1};
        rmaps[0] = get_map_fd_pin(XDP_MAP_PIN_DIR, PEER_PIN(range_drop, 0));
        if (rmaps[0] < 0 && errno != ENOENT) ret = -1;
#ifdef ENABLE_IPV6
        if (!ret)
        {
            rmaps[1] = get_map_fd_pin(XDP_MAP_PIN_DIR, PEER_PIN(range_drop, 1));
            if (rmaps[1] < 0 && errno != ENOENT) ret = -1;
        }
#endif
        if (!ret && (rmaps[0] >= 0 || rmaps[1] >= 0))
            ret = save_ranges(cp->dir, cp->mode, rmaps);
        for (int i = 0; i < 2; i++) if (rmaps[i] >= 0) close(rmaps[i]);
    }
#endif
    if (!ret) ret = save_blocks(cp->dir, cp->mode, cp->maps);
    close(cp->dir);
    for (int i = 0; i < 2; i++) if (cp->maps[i] >= 0) close(cp->maps[i]);
    return ret;
}

int checkpoint_pins(u32 expected_stats)
{
    block_checkpoint_t cp;
    if (open_checkpoint(&cp, expected_stats)) return -1;
    return finish_checkpoint(&cp);
}
