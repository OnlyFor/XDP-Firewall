#pragma once

#include <xdp/libxdp.h>

#include  <common/all.h>

#include <loader/utils/config.h>
#include <loader/utils/helpers.h>

#define XDP_OBJ_PATH "/etc/xdpfw/xdp_prog.o"
#define XDP_MAP_PIN_DIR "/sys/fs/bpf/xdpfw"

int get_map_fd(struct xdp_program *prog, const char *map_name);
void set_libbpf_log_mode(int silent);

struct xdp_program *load_bpf_obj(const char *file_name);
struct bpf_object* get_bpf_obj(struct xdp_program* prog);

int attach_xdp(struct xdp_program *prog, char** mode, int ifidx, int detach, int force_skb, int force_offload);

int prepare_map(struct xdp_program *prog, const char *name, enum bpf_map_type type,
                u32 key_size, u32 value_size, u32 capacity);
int live_filters_required(int filters, int policy);
int load_cli_cfg(config__t *cfg, const char *path);
int update_pinned_filters(config__t *cfg);
int sync_local_ips(int map_fd, int enabled_fd, int family, char *const *ips, int count);
int update_filters(int map_filters, int map_policy, config__t *cfg);

int pin_bpf_map(struct bpf_map* map, const char* pin_dir, const char* map_name);
int get_map_fd_pin(const char* pin_dir, const char* map_name);

int delete_block(int map_block, u32 ip);
int add_block(int map_block, u32 ip, u64 expires);

int delete_block6(int map_block6, u128 ip);
int add_block6(int map_block6, u128 ip, u64 expires);
int revoke_blocked_udp(int fd, const void *ip);
int evict_allow_flows(int fd, int v6, const void *ip, u64 *removed);

int delete_range_drop(int map_range_drop, u32 net, u8 cidr);
int add_range_drop(int map_range_drop, u32 net, u8 cidr);
typedef struct
{
    lpm_trie_key_t *added, *removed;
    int nadded, nremoved;
} range_delta_t;

int update_range_drops(int fd, config__t *cfg, range_delta_t *delta);
int finish_range_drops(int fd, range_delta_t *delta, int rollback);
