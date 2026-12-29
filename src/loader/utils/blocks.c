#include <loader/utils/blocks.h>
#include <loader/utils/ranges.h>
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

#ifndef RANGE_RUN_DIR
#define RANGE_RUN_DIR "/run"
#endif

typedef struct
{
    range_row_t *rows;
    size_t n, cap;
} range_list_t;

struct range_tx
{
    range_store_t *s;
    struct anchor now;
    range_list_t logical, live;
    size_t sorted;
    u32 used[2];
    int file;
};

static int append_range(range_list_t *list, range_row_t row)
{
    if (list->n == list->cap)
    {
        size_t cap = list->cap ? list->cap * 2 : 32;
        range_row_t *rows = realloc(list->rows, cap * sizeof(*rows));
        if (!rows) return -ENOMEM;
        list->rows = rows;
        list->cap = cap;
    }
    list->rows[list->n++] = row;
    return 0;
}

int init_range_store(range_store_t *s, int dir, int mode, const int maps[2])
{
    *s = (range_store_t){.dir = -1, .maps = {maps[0], maps[1]}, .persistent = mode == 2};
    u32 ids[2] = {0};
    for (int v = 0; v < 2; v++)
    {
        if (maps[v] < 0) continue;
        struct bpf_map_info info = {0};
        u32 len = sizeof(info);
        if (bpf_obj_get_info_by_fd(maps[v], &info, &len) || !info.id || !info.max_entries) return -1;
        ids[v] = info.id;
        s->capacity[v] = info.max_entries;
    }
    if (s->persistent)
    {
        s->dir = dir;
        strcpy(s->name, "ranges");
    }
    else
    {
        s->dir = open(RANGE_RUN_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        snprintf(s->name, sizeof(s->name), "xdpfw.ranges.%u.%u", ids[0], ids[1]);
    }
    snprintf(s->pending, sizeof(s->pending), "%s.pending", s->name);
    return s->dir < 0 ? -1 : 0;
}

void close_range_store(range_store_t *s, int discard)
{
    if (s->persistent || s->dir < 0) return;
    if (discard)
    {
        unlinkat(s->dir, s->name, 0);
        unlinkat(s->dir, s->pending, 0);
    }
    close(s->dir);
    s->dir = -1;
}

void free_ranges(range_tx_t *tx)
{
    if (!tx) return;
    free(tx->logical.rows);
    free(tx->live.rows);
    free(tx);
}

static int read_ranges(range_tx_t *tx, int startup)
{
    range_store_t *s = tx->s;
    FILE *f;
    if (open_snapshot_file(s->dir, s->name, &f)) return -1;
    if (!f)
    {
        if (startup) return 0;
        if (s->persistent || !faccessat(s->dir, s->pending, F_OK, 0) || errno != ENOENT) return -1;
        return 0;
    }
    tx->file = 1;
    int ret = -1;
    char line[128];
    struct anchor now = tx->now, old;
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
        if (parse_rc == -EAFNOSUPPORT || s->maps[v6] < 0 || !until) continue;
        if (clock_backwards)
        {
            clock_skipped++;
            continue;
        }
        if (!rebase(&until, &old, &now) || !ban_in_force(until, now.mono)) continue;
        if (tx->logical.n >= (size_t)MAX_IP_RANGES * 4 ||
            append_range(&tx->logical, (range_row_t){.key = key, .v6 = v6, .until = until})) goto out;
    }
    if (ferror(f)) goto out;
    if (clock_skipped)
        fprintf(stderr, "[WARNING] Wall clock moved backwards across reboot; skipped %llu temporary range(s).\n", clock_skipped);

    ret = 0;
    goto out;
invalid:
    if (startup && !ferror(f))
    {
        preserve_corrupt_snapshot(s->dir, "ranges", "ranges.corrupt", "range");
        tx->logical.n = 0;
        tx->file = 0;
        ret = 0;
    }
out:
    fclose(f);
    return ret;
}

static int write_ranges(range_tx_t *tx)
{
    range_store_t *s = tx->s;
    char tmp[80];
    snprintf(tmp, sizeof(tmp), "%s.tmp", s->name);
    if (unlinkat(s->dir, tmp, 0) && errno != ENOENT) return -1;
    char *body = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&body, &len);
    if (!f) return -1;
    int ret = 0;
    for (size_t i = 0; i < tx->logical.n; i++)
    {
        range_row_t *r = &tx->logical.rows[i];
        if (!r->until) continue;
        char cidr[INET6_ADDRSTRLEN + 8];
        if (format_lpm_cidr(&r->key, r->v6, cidr, sizeof(cidr)) ||
            fprintf(f, "%s %llu\n", cidr, r->until) < 0)
        {
            ret = -1;
            break;
        }
    }
    if (fclose(f) || !body) ret = -1;
    if (!ret) ret = write_snapshot_file(s->dir, s->name, tmp, &tx->now, body, len);
    free(body);
    return ret;
}

static int scan_ranges(range_tx_t *tx)
{
    for (int v = 0; v < 2; v++)
    {
        int fd = tx->s->maps[v];
        if (fd < 0) continue;
        lpm_key_any_t prev;
        range_row_t r = {.v6 = v};
        for (u32 i = 0; ; i++)
        {
            if (bpf_map_get_next_key(fd, i ? &prev : NULL, &r.key))
            {
                if (errno != ENOENT) return -errno;
                break;
            }
            if (i >= tx->s->capacity[v]) return -EAGAIN;
            prev = r.key;
            if (bpf_map_lookup_elem(fd, &r.key, &r.until)) return -errno;
            if (append_range(&tx->live, r)) return -ENOMEM;
            if ((!r.until || !tx->file) && append_range(&tx->logical, r)) return -ENOMEM;
        }
    }
    if (tx->live.n > 1) qsort(tx->live.rows, tx->live.n, sizeof(range_row_t), range_order);
    return 0;
}

static int project_tx(range_tx_t *tx)
{
    range_list_t *l = &tx->logical;
    tx->sorted = l->n = project_ranges(l->rows, l->n, tx->now.mono);
    tx->used[0] = tx->used[1] = 0;
    for (size_t i = 0; i < l->n; i++)
    {
        int v = l->rows[i].v6;
        if (++tx->used[v] > tx->s->capacity[v]) return -ENOSPC;
    }
    return 0;
}

static int read_range_snapshot(range_store_t *s, range_tx_t **out, int startup)
{
    range_tx_t *tx = calloc(1, sizeof(*tx));
    if (!tx) return -ENOMEM;
    tx->s = s;
    if (read_anchor(&tx->now) || read_ranges(tx, startup))
    {
        free_ranges(tx);
        return -EIO;
    }
    *out = tx;
    return 0;
}

static int load_ranges(range_store_t *s, range_tx_t **out, int startup)
{
    range_tx_t *tx;
    int rc = read_range_snapshot(s, &tx, startup);
    if (rc) return rc;
    rc = scan_ranges(tx);
    if (!rc) rc = project_tx(tx);
    if (rc) free_ranges(tx);
    else *out = tx;
    return rc;
}

// A batch contains distinct keys. Keep its original sorted prefix searchable
// while appending new auto-escalations without repeated sorting.
static range_row_t *find_range(range_tx_t *tx, const lpm_key_any_t *key, int v6)
{
    range_row_t r = {.key = *key, .v6 = v6};
    return tx->sorted ? bsearch(&r, tx->logical.rows, tx->sorted, sizeof(r), range_order) : NULL;
}

u64 range_deadline(range_tx_t *tx, const lpm_key_any_t *key, int v6)
{
    range_row_t *r = find_range(tx, key, v6);
    return r ? r->until : 0;
}

int stage_range(range_tx_t *tx, const lpm_key_any_t *key, int v6, u64 until, u64 *old)
{
    range_row_t *r = find_range(tx, key, v6);
    if (old) *old = r ? r->until : 0;
    if (r && !r->until) return 0;
    if (!until)
    {
        if (!r) return -ENOENT;
        *r = tx->logical.rows[--tx->logical.n];
        tx->sorted = 0;
    }
    else if (r) r->until = until;
    else
    {
        if (tx->used[v6] >= tx->s->capacity[v6]) return -ENOSPC;
        if (append_range(&tx->logical, (range_row_t){.key = *key, .v6 = v6, .until = until})) return -ENOMEM;
        tx->used[v6]++;
    }
    return 1;
}

// The snapshot is the commit point. A killed writer leaves a marker so the
// next lock holder can replay either side of rename, including an empty set.
static int mark_ranges(range_tx_t *tx)
{
    range_store_t *s = tx->s;
    if (!tx->file)
    {
        range_tx_t prior = {.s = s, .now = tx->now, .logical = tx->live};
        if (write_ranges(&prior)) return -EIO;
        tx->file = 1;
    }
    int fd = openat(s->dir, s->pending, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    close(fd);
    return 0;
}

// First discard expired keys, then restore newly visible children before
// removing their parent. A hidden row still reserves one logical slot.
static int sync_range_maps(range_tx_t *tx)
{
    range_store_t *s = tx->s;
    range_list_t *l = &tx->logical;
    // Reverse canonical order also publishes newly visible children before
    // shortening an existing parent, even if the next map update fails.
    for (int pass = -1; pass <= 1; pass++)
    {
        range_list_t *a = pass ? &tx->live : l, *b = pass ? l : &tx->live;
        for (size_t i = a->n, j = b->n; i > 0; )
        {
            range_row_t *r = &a->rows[--i];
            if (!r->until || r->hidden) continue;
            if (pass && ban_in_force(r->until, tx->now.mono) != (pass > 0)) continue;
            while (j && range_order(&b->rows[j - 1], r) > 0) j--;
            const range_row_t *match = j ? &b->rows[j - 1] : NULL;
            if (match && !range_order(match, r) && !match->hidden &&
                (pass || r->until == match->until)) continue;
            int fd = s->maps[r->v6];
            if (pass ? (bpf_map_delete_elem(fd, &r->key) && errno != ENOENT) :
                       bpf_map_update_elem(fd, &r->key, &r->until, BPF_ANY)) return -errno;
        }
    }
    return 0;
}

static int apply_ranges(range_tx_t *tx, u32 active[2])
{
    range_store_t *s = tx->s;
    range_list_t *l = &tx->logical;
    u32 count[2] = {0};
    int hidden = 0;
    for (size_t i = 0; i < l->n; i++)
    {
        if (l->rows[i].hidden) hidden = 1;
        else count[l->rows[i].v6]++;
    }
    if (s->persistent || tx->file || hidden)
    {
        if (mark_ranges(tx) || write_ranges(tx)) return -EIO;
    }

    int rc = sync_range_maps(tx);
    if (rc) return rc;
    if (tx->file)
    {
        if (unlinkat(s->dir, s->pending, 0) && errno != ENOENT) return -errno;
        if (!s->persistent && !hidden && unlinkat(s->dir, s->name, 0) && errno != ENOENT) return -errno;
    }
    if (active) memcpy(active, count, sizeof(count));
    return 0;
}

int commit_ranges(range_tx_t *tx, u32 active[2])
{
    int rc = project_tx(tx);
    return rc ? rc : apply_ranges(tx, active);
}

int recover_ranges(range_store_t *s, u32 active[2])
{
    if (faccessat(s->dir, s->pending, F_OK, 0)) return errno == ENOENT ? 0 : -errno;
    range_tx_t *tx;
    int rc = load_ranges(s, &tx, 0);
    if (rc) return rc;
    rc = apply_ranges(tx, active);
    free_ranges(tx);
    return rc;
}

int begin_ranges(range_store_t *s, range_tx_t **tx)
{
    int rc = recover_ranges(s, NULL);
    return rc ? rc : load_ranges(s, tx, 0);
}

// Preview new static coverage without discarding any logical records until
// the caller has either committed or rolled back its live policy delta.
int prepare_static_ranges(range_store_t *s, const config__t *cfg, const lpm_key_any_t *add, int v6)
{
    range_tx_t *tx;
    int rc = recover_ranges(s, NULL);
    if (rc) return rc;
    rc = read_range_snapshot(s, &tx, 0);
    if (rc) return rc;
    range_list_t *l = &tx->logical;
    if (cfg)
    {
        // Reload replaces all static keys. Without hidden records the live delta
        // already checks capacity, so no separate projection is needed.
        if (!tx->file) { free_ranges(tx); return 0; }
        for (int i = 0; i < cfg->drop_ranges_cnt; i++)
        {
            if (!cfg->drop_ranges[i]) continue;
            range_row_t r = {0};
            if (parse_drop_range_key(cfg->drop_ranges[i], &v6, &r.key)) { rc = -EINVAL; break; }
            r.v6 = v6;
            if ((rc = append_range(l, r))) break;
        }
    }
    else if (add)
    {
        // A single CLI addition retains existing static keys and needs a rollback image.
        rc = scan_ranges(tx);
        if (!rc) rc = append_range(l, (range_row_t){.key = *add, .v6 = v6});
    }
    if (!rc) rc = project_tx(tx);
    if (!rc && (tx->file || add)) rc = mark_ranges(tx);
    free_ranges(tx);
    return rc;
}

int restore_ranges(int dir, int mode, const int maps[2], u32 restored[2])
{
    restored[0] = restored[1] = 0;
    if (mode != 2 || dir < 0 || (maps[0] < 0 && maps[1] < 0)) return 0;
    range_store_t s;
    range_tx_t *tx;
    if (init_range_store(&s, dir, mode, maps) || load_ranges(&s, &tx, 1)) return -1;
    // Fresh maps are still private. Keep a valid snapshot intact until the
    // post-attach checkpoint commits pruning by the new static policy.
    int rc = sync_range_maps(tx);
    if (!rc && !tx->file) rc = write_ranges(tx);
    if (!rc)
        for (size_t i = 0; i < tx->logical.n; i++)
        {
            range_row_t *r = &tx->logical.rows[i];
            if (r->until && !r->hidden) restored[r->v6]++;
        }
    free_ranges(tx);
    return rc;
}

int save_ranges(int dir, int mode, const int maps[2])
{
    if (dir < 0) return 0;
    if (mode != 2)
        return unlinkat(dir, "ranges", 0) && errno != ENOENT ? -1 : 0;
    if (maps[0] < 0 && maps[1] < 0) return 0;
    range_store_t s;
    range_tx_t *tx;
    if (init_range_store(&s, dir, mode, maps) || load_ranges(&s, &tx, 0)) return -1;
    int rc = apply_ranges(tx, NULL);
    free_ranges(tx);
    return rc;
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

// The logical snapshot spans both families. Never rewrite it from a
// partially unpinned instance or a CLI built for fewer address families.
static int complete_range_maps(const block_checkpoint_t *cp, const int maps[2])
{
    return maps[0] >= 0 && (cp->maps[1] < 0 || maps[1] >= 0);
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
            ret = complete_range_maps(cp, rmaps) ? save_ranges(cp->dir, cp->mode, rmaps) : -1;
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

// Called under the policy lock after replaying any interrupted transaction.
static int edit_range(range_store_t *s, const lpm_key_any_t *key, int v6, u64 until, u64 *old)
{
    int fd = s->maps[v6];
    u64 val = 0;
    int miss = bpf_map_lookup_elem(fd, key, &val);
    if (miss && errno != ENOENT) return -errno;
    if (!miss && !val) return 0; // Permanent coverage.

    if (!s->persistent && faccessat(s->dir, s->name, F_OK, 0) && errno == ENOENT)
    {
        if (!until)
        {
            // Lookup can match an ancestor. Only an exact delete validates val for rollback.
            if (miss) return -ENOENT;
            if (bpf_map_delete_elem(fd, key)) return -errno;
            if (old) *old = val;
            return 1;
        }
        lpm_key_any_t first;
        if (miss && (key->v4.prefix_len == (u32)(v6 ? 128 : 32) ||
                     (bpf_map_get_next_key(fd, NULL, &first) && errno == ENOENT)))
        {
            if (!bpf_map_update_elem(fd, key, &until, BPF_ANY))
            {
                if (old) *old = 0;
                return 1;
            }
            // A full trie can still contain expired keys awaiting GC.
            if (errno != ENOSPC) return -errno;
        }
    }

    range_tx_t *tx;
    int rc = load_ranges(s, &tx, 0);
    if (rc) return rc;
    rc = stage_range(tx, key, v6, until, old);
    if (rc > 0)
    {
        int err = commit_ranges(tx, NULL);
        if (err) rc = err;
    }
    free_ranges(tx);
    return rc;
}

// Use the running owner's mode, never the CLI's (possibly stale) config.
static int pinned_ranges(int fd, const lpm_key_any_t *key, int v6, u64 until, u64 *old, int edit)
{
    block_checkpoint_t cp;
    if (open_checkpoint(&cp, 0)) return -EIO;
    int maps[2] = {-1, -1};
    maps[v6] = fd;
#ifdef ENABLE_IPV6
    maps[!v6] = get_map_fd_pin(XDP_MAP_PIN_DIR, PEER_PIN(range_drop, !v6));
#endif
    int rc = -EIO;
    range_store_t s;
#ifdef ENABLE_IPV6
    if (maps[!v6] < 0 && errno != ENOENT) goto out;
#endif
    if (!complete_range_maps(&cp, maps)) goto out;
    if (init_range_store(&s, cp.dir, cp.mode, maps)) goto out;
    rc = !edit && key ? prepare_static_ranges(&s, NULL, key, v6) : recover_ranges(&s, NULL);
    if (!rc && edit) rc = edit_range(&s, key, v6, until, old);
    close_range_store(&s, 0);
out:
    if (maps[!v6] >= 0) close(maps[!v6]);
    if (cp.dir >= 0) close(cp.dir);
    for (int i = 0; i < 2; i++) if (cp.maps[i] >= 0) close(cp.maps[i]);
    return rc;
}

int edit_pinned_range(int fd, const lpm_key_any_t *key, int v6, u64 until, u64 *old)
{
    return pinned_ranges(fd, key, v6, until, old, 1);
}

int sync_pinned_ranges(int fd, const lpm_key_any_t *add, int v6)
{
    return pinned_ranges(fd, add, v6, 0, NULL, 0);
}
