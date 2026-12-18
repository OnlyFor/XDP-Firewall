#pragma once

#include <loader/utils/xdp.h>

// Caller holds the policy lock. Keep the returned directory open until exit.
int open_block_state(const char *config, const char *interface, int mode, int *dir, u64 *instance);
int restore_blocks(int dir, int mode, const int maps[2], const u32 capacity[2]);
int discard_blocks(int dir);
int save_blocks(int dir, int mode, const int maps[2]);

#ifndef PIN_OWNER_PATH
#define PIN_OWNER_PATH "/run/xdpfw.pins.lock"
#endif

int publish_block_owner(int owner, u64 instance, int mode, int stats, const int maps[2]);
typedef struct { int dir, mode, maps[2]; } block_checkpoint_t;
int open_checkpoint(block_checkpoint_t *cp, u32 expected_stats);
int finish_checkpoint(block_checkpoint_t *cp);
int checkpoint_pins(u32 expected_stats);
