#pragma once

#define MAX_BAN_GUARDS 256
#define BAN_GUARD_XDP 1U
#define BAN_GUARD_GC 2U
#define BAN_GUARD_MANUAL 3U
#define BAN_GUARD_RETRIES 8
#define RL_WINDOW_BUSY (~0ULL)
#define NANO_TO_SEC 1000000000ULL

#define XDP_MAP_PIN_DIR "/sys/fs/bpf/xdpfw"
#ifndef SOCKOPS_LINK_PIN
#define SOCKOPS_LINK_PIN XDP_MAP_PIN_DIR "/sockops_link"
#endif
