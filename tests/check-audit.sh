#!/bin/sh
# Run against a default-feature loader. No active maps or privileges needed.
set -eu
loader=${1:?usage: sh tests/check-audit.sh PATH_TO_XDPFW}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
check_failure() {
    pattern=$1
    shift
    if "$loader" -c "$work/config" --audit "$@" >"$work/log" 2>&1 ||
       ! grep -Fq "$pattern" "$work/log" || grep -Fq "Audit passed" "$work/log"; then
        cat "$work/log" >&2
        exit 1
    fi
}
# Reject ambiguous modes before opening a configuration or migrating any state.
check_failure 'cannot be combined' --list
check_failure 'cannot be combined' --migrate-blocks
echo 'filters=({icmp_enabled=true;icmp_type=8;});' >"$work/config"
check_failure 'matches both families'
echo 'filters=({icmp_enabled=true;icmp_code=0;},{action=0;block_time=0;});' >"$work/config"
check_failure 'no preceding unrestricted ICMP'
echo 'filters=({icmp_enabled=true;},{action=0;block_time=0;});' >"$work/config"
check_failure 'No interface specified'
echo 'interface=("lo");filters=({icmp_enabled=true;},{action=0;block_time=0;});' >"$work/config"
"$loader" -a -c "$work/config"
# Both thresholds are lower bounds.
echo 'interface=("lo");filters=({tcp_enabled=true;action=0;flow_pps=5000;ip_pps=100;});' >"$work/config"
"$loader" -a -c "$work/config"
# An empty or all-disabled filter list must warn loudly in audit mode.
echo 'interface=("lo");filters=();' >"$work/config"
check_failure 'No enabled Stage 7 filter rules configured'
echo 'interface=("lo");filters=({enabled=false;action=1;});' >"$work/config"
check_failure 'No enabled Stage 7 filter rules configured'
# An empty interface address list cannot confirm explicit local addresses.
echo 'interface=("xdpfw_missing");my_ips=("192.0.2.1");my_ip6s=("2001:db8::1");filters=();' >"$work/config"
check_failure "my_ips entry '192.0.2.1' is absent"
grep -Fq "my_ip6s entry '2001:db8::1' is absent" "$work/log"
