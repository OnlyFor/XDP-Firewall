#pragma once

#include <loader/utils/config.h>

typedef void (*audit_log_fn)(const config__t *cfg, int is_warn, const char *msg);

// Route audit diagnostics through the daemon logger instead of raw stderr.
// Pass NULL to restore the default stderr sink used by --audit and CLI tools.
void audit_set_logger(audit_log_fn fn);

// Emit a warning through the active audit logger (or stderr if unset).
void audit_emit_warning(const config__t *cfg, const char *fmt, ...);

/**
 * Performs read-only static diagnostics on parsed configuration and filter rules.
 * Emits [WARNING] and [INFO] lines to the configured sink for dead rules, my_ips/my_ip6s
 * interface mismatches, non-local dst_ip/dst_ip6, Stage 2 ip_drop_ranges vs
 * Stage 7 ALLOW conflicts, outbound ephemeral port traps, allow-cache conflicts,
 * catch-all DROP ICMP checks, and unreachable shadowed rules.
 *
 * @param cfg A pointer to the parsed config structure (never modified).
 *
 * @return Number of warnings emitted (0 if clean; [INFO] lines do not increment).
 */
int audit_config(const config__t *cfg);

enum { RULE_V4 = 1, RULE_V6 = 2 };
// Per-slot publication masks for enabled rules, consumed before the candidate changes.
int audit_filter_families(const config__t *cfg, u8 *live);

// Also fill an optional MAX_FILTERS-byte pruning mask indexed by config slot.
int audit_filters(const config__t *cfg, u8 *dead);

// Audit a single Stage 2 ip_drop_ranges prefix against wildcard /0, local
// my_ips/my_ip6s, and enabled Stage 7 ALLOW src_ip/src_ip6 rules (cfg may be NULL).
int audit_drop_range(const config__t *cfg, const char *range_str);

/**
 * Checks whether cfg->filters[idx] is mathematically guaranteed to never match
 * any packet in the XDP pipeline (safe to skip when publishing to map_filters,
 * without modifying cfg or the config file on disk).
 *
 * Only returns 1 for unconditionally unreachable rules:
 *  - Stage 1 bogon / LAND addresses in every eligible address family
 *  - Empty IP header bounds (min_ttl > max_ttl, min_len > max_len)
 *  - A zero maximum TTL/Hop Limit or a zero-only port rejected by an enabled prefilter
 *  - No assignment of unspecified TCP flags can reach the rule scan
 *  - An earlier enabled rule covers every possible match of this rule
 *
 * @param cfg    A pointer to the parsed config structure (never modified).
 * @param idx    0-based index into cfg->filters[].
 * @param reason Optional output pointer receiving a static human-readable reason string.
 *
 * @return 1 if mathematically dead (safe to skip at load time), 0 otherwise.
 */
int audit_rule_is_dead(const config__t *cfg, int idx, const char **reason);

// Checks whether cfg->filters[idx] cannot match any packet in address family v6 (0=IPv4, 1=IPv6).
int audit_rule_is_dead_for_family(const config__t *cfg, int idx, int v6);