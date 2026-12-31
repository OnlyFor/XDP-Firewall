#pragma once

#include <xdp/libxdp.h>

#include  <common/all.h>

#include <loader/utils/config.h>
#include <loader/utils/helpers.h>

#define XDP_OBJ_PATH "/etc/xdpfw/xdp_prog.o"
#define XDP_MAP_PIN_DIR "/sys/fs/bpf/xdpfw"

static inline u32 map_id(int fd)
{
    struct bpf_map_info info = {0};
    u32 len = sizeof(info);
    return fd >= 0 && !bpf_obj_get_info_by_fd(fd, &info, &len) ? info.id : 0;
}

int get_map_fd(struct xdp_program *prog, const char *map_name);
void set_libbpf_log_mode(int silent);

struct xdp_program *load_bpf_obj(const char *file_name);
struct bpf_object* get_bpf_obj(struct xdp_program* prog);

int attach_xdp(struct xdp_program *prog, char** mode, int ifidx, int detach, int force_skb, int force_offload, int *fallback_err);

int prepare_map(struct xdp_program *prog, const char *name, enum bpf_map_type type,
                u32 key_size, u32 value_size, u32 capacity);
int live_filters_required(int filters, int policy);
int load_cli_cfg(config__t *cfg, const char *path);
int update_pinned_filters(config__t *cfg);
int publish_cli_filters_impl(const char *cfg_file, int save, config__t *cfg,
                             int index_1based,
                             enum cfg_save_result (*prepare_fn)(config__t *, const char *, cfg_save_staged_t *),
                             enum cfg_save_result (*commit_fn)(const char *, cfg_save_staged_t *));
#define publish_cli_filters(cfg_file, save, cfg, index_1based) \
    publish_cli_filters_impl((cfg_file), (save), (cfg), (index_1based), prepare_cli_cfg, commit_cli_cfg)
int sync_local_ips(int map_fd, int enabled_fd, int family, char *const *ips, int count);
// Zero-initialize before staging and finish even after failure, while the FDs and lock are held.
typedef struct { struct trust_delta *family[2]; } trust_update_t;
int stage_trust(const int fds[2], const config__t *cfg, const u8 *live, trust_update_t *update);
int finish_trust(trust_update_t *update, int rollback);
// Hold the same policy writer lock across staging, side-map updates and commit.
typedef struct
{
    u32 generation;
    int changed;
    u8 live[MAX_FILTERS]; // Original config indices, valid after staging with pruning.
} filter_update_t;
void build_service_ports(const filter_t *rules, u32 count, service_ports_t *udp_out, service_ports_t *tcp_out);
void build_service_ports_cfg(const config__t *cfg, const filter_t *rules, u32 count,
                             service_ports_t *udp_out, service_ports_t *tcp_out);
int stage_filters_ex(int filters, int policy, int svc_ports, config__t *cfg, int prune_dead, filter_update_t *update);
int stage_filters(int filters, int policy, config__t *cfg, int prune_dead, filter_update_t *update);
int clear_filter_stats_bank(int map_filter_stats, u32 next_generation);
int commit_filters(int policy, const filter_update_t *update);
int rollback_filters(int policy, const filter_update_t *update);
int update_filters(int map_filters, int map_policy, config__t *cfg);
int update_filters_pruned(int map_filters, int map_policy, config__t *cfg);

int pin_bpf_map(struct bpf_map* map, const char* pin_dir, const char* map_name);
int get_map_fd_pin(const char* pin_dir, const char* map_name);
int get_map_fd_pin_capacity(const char *pin_dir, const char *map_name, u32 *capacity);

// Stable userspace pin names, including the shared UDP admission aliases.
#define PEER_PIN(base, v6) ((v6) ? "map_" #base "6" : "map_" #base)
#define PEER_PINS(base) PEER_PIN(base, 0), PEER_PIN(base, 1)
#define IS_PEER_PIN(name, base) (!strcmp(name, PEER_PIN(base, 0)) || !strcmp(name, PEER_PIN(base, 1)))

enum { BLOCK_BATCH_SIZE = 256 };
typedef struct {
    union {
        u32 v4[BLOCK_BATCH_SIZE];
        u128 v6[BLOCK_BATCH_SIZE];
    } keys;
    u64 deadlines[BLOCK_BATCH_SIZE];
    u32 count, next;
} block_batch_t;

// Start at cursor 0. Consume count entries even on the final batch.
// Returns 1 for more, 0 for end, -1 for a read or cursor error.
int read_block_batch(int block, u32 cursor, block_batch_t *batch);

typedef struct {
    u32 cursor, capacity;
    u64 active, permanent, deleted, skipped, recovered;
} block_gc_t;

typedef struct {
    int block, guard, shield, flows, udp, v6;
} peer_maps_t;

int open_peer_maps(peer_maps_t *m, int v6, int with_flows);
void close_peer_maps(peer_maps_t *maps);
// 0 on success, 1 if installed with incomplete cleanup, -1 if not installed.
int set_manual_block(const peer_maps_t *maps, const void *ip, u64 seconds);
int retire_peer(const peer_maps_t *maps, const void *ip, int revoke_udp, int best_effort, u64 *removed);

// All removers hold the policy writer lock. Return 1 for removed, 0 for
// changed/busy, -1 for an unexpected map error.
int clear_manual_block(const peer_maps_t *maps, const void *ip);
int collect_block_batch(int block, int guard, int v6, u64 now, block_gc_t *gc);

// Optional manual IPv4 (/24) or IPv6 (/64) report. Each IPv4 entry uses bit 0 for permanence.
// Caller frees entries / entries6 on success. NULL on success means unavailable.
typedef struct {
    u8 prefix[8];
    u8 permanent;
} block_prefix6_entry_t;

typedef struct {
    u32 *entries;
    block_prefix6_entry_t *entries6;
    u32 count;
} block_prefix_sample_t;

// Optional daemon sample: gc->capacity complete keys in network byte order.
int collect_block_batch_sample(int block, int guard, int v6, u64 now, block_gc_t *gc, void *addresses);

int collect_blocks(int block, int guard, int v6, u64 now, block_gc_t *gc, block_prefix_sample_t *sample);
int revoke_blocked_udp(int fd, const void *ip);
int evict_allow_flows(int fd, int v6, const void *ip, u64 *removed);

typedef union
{
    lpm_trie_key_t v4;
    lpm_trie_key6_t v6;
} lpm_key_any_t;

typedef struct
{
    u64 active, permanent, deleted;
} range_gc_t;

int parse_drop_range_key(const char *text, int *is_v6, lpm_key_any_t *out);
int format_lpm_cidr(const lpm_key_any_t *key, int v6, char *buf, size_t len);
int lookup_exact_range_drop(int fd, const lpm_key_any_t *key, int v6, u64 *val_out);
int has_exact_range_drop(int fd, const lpm_key_any_t *key, int v6);
int range_drop_covered_by_permanent(int fd, const lpm_key_any_t *key, int v6);

typedef struct
{
    lpm_key_any_t key; // canonical LPM key: IPv4 /24 or IPv6 /64
    int v6;            // 0 = IPv4 /24, 1 = IPv6 /64
    u32 active;        // active single-IP bans observed in this prefix
    u32 released;      // covered temporary single-IP bans released from map_block{,6}
    u32 block_time;    // applied duration in seconds
} subnet_ban_event_t;

typedef struct
{
    u32 installed;   // newly written or extended /24 or /64 ranges
    u32 added;       // newly created logical ranges (excludes renewals)
    u32 visible;     // physical LPM entries after a successful batch
    u32 skipped;     // covered by permanent or active (>= 50% TTL) temporary range
    u32 vetoed;      // skipped by safety guardrails (non-blockable / my_ips / trusted / shield)
    u32 released;    // total covered temporary single-IP bans released from map_block{,6}
    int error;       // negative errno ending installation, even after partial success
    u32 unattempted; // eligible candidates after an early stop
    u32 guard_errors, release_errors;
} subnet_ban_stats_t;

// Sorts the sampled keys in place. Event active counts refer to the initial scan.
struct range_store;
int apply_auto_subnet_bans(int v6, struct range_store *store, int trusted_fd, int shield_fd,
                           int block_fd, int guard_fd, int policy_fd,
                           const config__t *cfg, void *addresses, u32 count,
                           u64 now, subnet_ban_event_t *events, int max_events,
                           subnet_ban_stats_t *stats_out);
int edit_range_drop_key_exp(int fd, const lpm_key_any_t *key, u64 expires);
int edit_range_drop_key(int fd, const lpm_key_any_t *key, int add);
int sweep_range_drops(int fd, int v6, u64 now, range_gc_t *gc);

int delete_range_drop(int map_range_drop, u32 net, u8 cidr);
int add_range_drop(int map_range_drop, u32 net, u8 cidr);
int delete_range6_drop(int map_range_drop6, const u8 net[16], u8 cidr);
int add_range6_drop(int map_range_drop6, const u8 net[16], u8 cidr);
typedef struct
{
    lpm_trie_key_t *added, *removed, *promoted;
    u64 *removed_vals, *promoted_vals;
    int nadded, nremoved, npromoted;
    u32 active;
} range_delta_t;

typedef struct
{
    lpm_trie_key6_t *added, *removed, *promoted;
    u64 *removed_vals, *promoted_vals;
    int nadded, nremoved, npromoted;
    u32 active;
} range6_delta_t;

int update_range_drops(int fd, config__t *cfg, range_delta_t *delta);
int finish_range_drops(int fd, range_delta_t *delta, int rollback);
int update_range6_drops(int fd, config__t *cfg, range6_delta_t *delta);
int finish_range6_drops(int fd, range6_delta_t *delta, int rollback);
