#pragma once

#include <loader/utils/xdp.h>

// Called with the same writer lock used by loader startup and policy updates.
int claim_pins(void);
int record_service(struct bpf_object *obj, int stats_fd, const int ifindex[MAX_INTERFACES]);
int service_cleanup_pending(void);
int cleanup_service(void);
void pin_maps_for_cli(config__t *cfg, struct bpf_object *obj);
int unpin_maps(struct bpf_object *obj);
int notify_service(const char *state);
