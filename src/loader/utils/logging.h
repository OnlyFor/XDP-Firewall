#pragma once

#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>

#include <time.h>

#include <common/all.h>

#include <loader/utils/config.h>

#include <xdp/libxdp.h>

#define RB_TIMEOUT 100
#define RB_POLL_BATCH 128

extern int doing_stats;

void log_sync_sink(const char* log_path);
void log_flush(void);
void log_close(void);
void log_format_timestamp(time_t now, char* buf, size_t sz);
void log_write_line(FILE* pipe, int write_pipe, const char* log_path, const char* line);
void log_msg(config__t* cfg, int req_lvl, int error, const char* msg, ...);

int poll_filters_rb(struct ring_buffer* rb, int timeout_ms);
int hdl_filters_rb_event(void* ctx, void* data, size_t sz);