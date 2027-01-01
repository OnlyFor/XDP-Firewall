#pragma once

#include <loader/utils/xdp.h>
#include <limits.h>
#include <stdio.h>

#ifndef SOCKOPS_LINK_PIN
#define SOCKOPS_LINK_PIN XDP_MAP_PIN_DIR "/sockops_link"
#endif

#ifndef UDP_EGRESS_LINK_PIN
#define UDP_EGRESS_LINK_PIN XDP_MAP_PIN_DIR "/udp_egress_link"
#endif

// Each loader has a distinct stats map, even with CLI map pinning disabled.
static inline int format_sockops_pin(char path[PATH_MAX], u32 stats_id)
{
    int n = snprintf(path, PATH_MAX, "%s_%u", SOCKOPS_LINK_PIN, stats_id);
    return stats_id && n > 0 && n < PATH_MAX ? 0 : -1;
}

// Keep TX first for compatibility. Cleanup recognizes both build modes.
static const struct { const char *name, *pin; } udp_hooks[] = {
    {"xdpfw_udp_tx", UDP_EGRESS_LINK_PIN},
    {"xdpfw_udp_rx", XDP_MAP_PIN_DIR "/udp_ingress_link"},
    {"xdpfw_udp_new", XDP_MAP_PIN_DIR "/udp_create_link"},
};
#ifdef ENABLE_UDP_SOCKET_ID
#define UDP_HOOK_COUNT 3
#else
#define UDP_HOOK_COUNT 1
#endif

static inline int format_udp_pin(char path[PATH_MAX], u32 stats_id, size_t i)
{
    int n = snprintf(path, PATH_MAX, "%s_%u", udp_hooks[i].pin, stats_id);
    return stats_id && n > 0 && n < PATH_MAX ? 0 : -1;
}

// Called with the same writer lock used by loader startup and policy updates.
int claim_pins(void);
int record_service(struct bpf_object *obj, int stats_fd, const int ifindex[MAX_INTERFACES]);
int service_cleanup_pending(void);
void clear_service(void);
int cleanup_service(void);
int pin_maps_for_cli(config__t *cfg, struct bpf_object *obj);
int unpin_maps(struct bpf_object *obj);
int notify_service(const char *state);

// True if the manager already holds exactly the maps this invocation needs.
int restore_service_peers(struct xdp_program *prog);
void store_service_peers(struct bpf_object *obj);
