#!/bin/sh
# Rootless regression test for scripts/xdpfw-port-tune.sh.
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
script="$ROOT/scripts/xdpfw-port-tune.sh"
conf="$work/port-tune.conf"
sysctl_out="$work/99-xdpfw.conf"

# 1. Env var opt-out skips everything immediately.
XDPFW_AUTO_TUNE_SYSCTL=0 XDPFW_PORT_TUNE_CONF="$conf" XDPFW_SYSCTL_FILE="$sysctl_out" \
    bash "$script"
[ ! -e "$sysctl_out" ]

# 2. Config file ENABLED=0 opt-out skips everything immediately.
printf 'ENABLED=0\n' >"$conf"
XDPFW_PORT_TUNE_CONF="$conf" XDPFW_SYSCTL_FILE="$sysctl_out" \
    bash "$script"
[ ! -e "$sysctl_out" ]

# 3. Invalid port range (min > max) is rejected before touching sysctl.
printf 'ENABLED=1\nTARGET_LOW=44000\nTARGET_HIGH=42000\n' >"$conf"
if XDPFW_PORT_TUNE_CONF="$conf" XDPFW_SYSCTL_FILE="$sysctl_out" bash "$script" 2>"$work/err"; then
    echo "Expected invalid port range to fail" >&2
    exit 1
fi
grep -Fq "invalid port range" "$work/err"

# 4. Env var override with out-of-bounds port is rejected before touching sysctl.
printf 'ENABLED=1\n' >"$conf"
if XDPFW_PORT_TUNE_CONF="$conf" XDPFW_OUTBOUND_PORT_MAX=70000 XDPFW_SYSCTL_FILE="$sysctl_out" bash "$script" 2>"$work/err"; then
    echo "Expected out-of-bounds port to fail" >&2
    exit 1
fi
grep -Fq "invalid port range" "$work/err"

# 5. Non-numeric or invalid tcp_timestamps / tcp_tw_reuse values are rejected cleanly.
printf 'ENABLED=1\nTARGET_TIMESTAMPS=true\n' >"$conf"
if XDPFW_PORT_TUNE_CONF="$conf" XDPFW_SYSCTL_FILE="$sysctl_out" bash "$script" 2>"$work/err"; then
    echo "Expected invalid tcp_timestamps to fail" >&2
    exit 1
fi
grep -Fq "invalid tcp_timestamps value" "$work/err"

printf 'ENABLED=1\nTARGET_TW_REUSE=9\n' >"$conf"
if XDPFW_PORT_TUNE_CONF="$conf" XDPFW_SYSCTL_FILE="$sysctl_out" bash "$script" 2>"$work/err"; then
    echo "Expected invalid tcp_tw_reuse to fail" >&2
    exit 1
fi
grep -Fq "invalid tcp_tw_reuse value" "$work/err"

# 6. tcp_timestamps=2 is accepted (Linux 4.10+ without random offset) and proceeds past timestamps check.
printf 'ENABLED=1\nTARGET_TIMESTAMPS=2\nTARGET_TW_REUSE=9\n' >"$conf"
if XDPFW_PORT_TUNE_CONF="$conf" XDPFW_SYSCTL_FILE="$sysctl_out" bash "$script" 2>"$work/err"; then
    echo "Expected invalid tcp_tw_reuse to fail after accepting tcp_timestamps=2" >&2
    exit 1
fi
grep -Fq "invalid tcp_tw_reuse value" "$work/err"

# 7. Syntax check.
bash -n "$script"

echo "Port-tune script tests passed."
