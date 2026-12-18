#pragma once

#include <loader/utils/xdp.h>

// Caller holds the policy lock. Keep the returned directory open until exit.
int open_block_state(const char *config, const char *interface, int mode, int *dir);
int restore_blocks(int dir, int mode, const int maps[2], const u32 capacity[2]);
int discard_blocks(int dir);
int save_blocks(int dir, int mode, const int maps[2]);
