#pragma once

#include <loader/utils/xdp.h>

enum {
    BLOCK_GC_IDLE_MS = 60000,
    BLOCK_GC_WARM_START_MS = 5000,
    BLOCK_GC_PRESSURE_MS = 1000,
    BLOCK_GC_BATCH_MS = 100,
    BLOCK_GC_BUSY_BATCH_MS = 50,
};

// Occupancy is a scheduling hint only. Keep five points of hysteresis
// when leaving a pressure level to avoid oscillating at the thresholds.
static inline int block_gc_pressure(u64 used, u32 capacity, int previous)
{
    u64 percent = 100 * used / capacity;
    if (percent >= 95 || (previous == 3 && percent >= 90)) return 3;
    if (percent >= 90 || (previous == 2 && percent >= 85)) return 2;
    if (percent >= 80 || (previous == 1 && percent >= 75)) return 1;
    return 0;
}

static inline u32 block_gc_initial_delay(int pressure)
{
    static const u32 delay[] = {BLOCK_GC_IDLE_MS, BLOCK_GC_WARM_START_MS, BLOCK_GC_PRESSURE_MS, 0};
    return delay[pressure];
}

// Caller holds the policy lock. Keep the returned directory open until exit.
int open_block_state(const char *config, char *const *interfaces, int interfaces_cnt, int mode, int *dir, u64 *instance);
int migrate_blocks(const char *config, char *const *interfaces, int interfaces_cnt, int mode);
int restore_blocks(int dir, int mode, const int maps[2], const u32 capacity[2], u32 restored[2]);
int discard_blocks(int dir);
int save_blocks(int dir, int mode, const int maps[2]);
int restore_ranges(int dir, int mode, const int maps[2], u32 restored[2]);
int save_ranges(int dir, int mode, const int maps[2]);

// Borrowed map descriptors. The caller serializes mutations with the policy lock.
typedef struct range_store
{
    int dir, maps[2], persistent;
    u32 capacity[2];
    char name[64], pending[80];
} range_store_t;

typedef struct range_tx range_tx_t;
int init_range_store(range_store_t *s, int dir, int mode, const int maps[2]);
void close_range_store(range_store_t *s, int discard);
int recover_ranges(range_store_t *s, u32 active[2]);
int begin_ranges(range_store_t *s, range_tx_t **tx);
u64 range_deadline(range_tx_t *tx, const lpm_key_any_t *key, int v6);
int stage_range(range_tx_t *tx, const lpm_key_any_t *key, int v6, u64 until, u64 *old);
int commit_ranges(range_tx_t *tx, u32 active[2]);
void free_ranges(range_tx_t *tx);
int prepare_static_ranges(range_store_t *s, const config__t *cfg, const lpm_key_any_t *add, int v6);
int edit_pinned_range(int fd, const lpm_key_any_t *key, int v6, u64 until, u64 *old);
int sync_pinned_ranges(int fd, const lpm_key_any_t *add, int v6);

#ifndef PIN_OWNER_PATH
#define PIN_OWNER_PATH "/run/xdpfw.pins.lock"
#endif

int clear_orphan_block_owner(u32 expected_stats);
int publish_block_owner(int owner, u64 instance, int mode, int stats, const int maps[2]);
typedef struct { int dir, mode, maps[2]; } block_checkpoint_t;
int open_checkpoint(block_checkpoint_t *cp, u32 expected_stats);
int finish_checkpoint(block_checkpoint_t *cp);
int checkpoint_pins(u32 expected_stats);
