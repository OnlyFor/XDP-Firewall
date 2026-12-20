#pragma once

#include <loader/utils/config.h>

/**
 * Performs read-only static diagnostics on parsed configuration and filter rules.
 * Emits [WARNING] and [INFO] lines to stderr for dead rules, my_ips/my_ip6s
 * interface mismatches, non-local dst_ip/dst_ip6, Stage 2 ip_drop_ranges vs
 * Stage 7 ALLOW conflicts, outbound ephemeral port traps, rate-limit inversions,
 * catch-all DROP ICMP checks, and unreachable shadowed rules.
 *
 * @param cfg A pointer to the parsed config structure (never modified).
 *
 * @return Number of warnings emitted (0 if clean; [INFO] lines do not increment).
 */
int audit_config(const config__t *cfg);

/**
 * Checks whether cfg->filters[idx] is mathematically guaranteed to never match
 * any packet in the XDP pipeline (safe to skip when publishing to map_filters,
 * without modifying cfg or the config file on disk).
 *
 * Only returns 1 for unconditionally unreachable rules:
 *  - Stage 1 bogon / LAND addresses
 *  - Empty IP header bounds (min_ttl > max_ttl, min_len > max_len)
 *  - Stage 5 illegal TCP flag combinations (SYN+FIN, SYN+RST, FIN+RST)
 *  - dst_ip / dst_ip6 with zero overlap against explicitly configured my_ips / my_ip6s
 *    (only when ARP/NDP filtering is enabled and the rule cannot match the other IP family)
 *  - Completely shadowed by an earlier unconditional enabled rule
 *
 * @param cfg    A pointer to the parsed config structure (never modified).
 * @param idx    0-based index into cfg->filters[].
 * @param reason Optional output pointer receiving a static human-readable reason string.
 *
 * @return 1 if mathematically dead (safe to skip at load time), 0 otherwise.
 */
int audit_rule_is_dead(const config__t *cfg, int idx, const char **reason);