#pragma once

#include <loader/utils/config.h>

/**
 * Performs read-only static diagnostics on parsed configuration and filter rules.
 * Emits [WARNING] lines to stderr for dead rules, non-local dst_ip/dst_ip6,
 * Stage 2 ip_drop_ranges vs Stage 7 ALLOW conflicts, outbound ephemeral port
 * traps, and unreachable shadowed rules.
 *
 * @param cfg A pointer to the parsed config structure (never modified).
 *
 * @return Number of warnings emitted (0 if clean).
 */
int audit_config(const config__t *cfg);