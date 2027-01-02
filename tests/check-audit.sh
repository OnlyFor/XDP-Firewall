#!/bin/sh
# Run against a default-feature loader. No active maps or privileges needed.
set -eu
loader=${1:?usage: sh tests/check-audit.sh PATH_TO_XDPFW}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
check_absent() {
    if grep -Fq "$1" "$work/log"; then
        cat "$work/log" >&2
        exit 1
    fi
}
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
echo 'filters=({icmp_enabled=true;icmp_type=3;});' >"$work/config"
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

# Informational build and trust diagnostics must preserve the audit exit code.
cat >"$work/config" <<'EOF'
interface=("lo");
filters=(
    {action=1;src_ip="192.0.2.7";tcp_enabled=true;tcp_dport="443";},
    {action=1;src_ip6="2001:db8::1";ip_pps=0;},
    {action=1;src_ip="192.0.2.8";ip_pps=1;},
    {action=1;src_ip="0.0.0.0/0";},
    {action=1;}
);
EOF
"$loader" -a -c "$work/config" >"$work/log" 2>&1
grep -Fq "Loader build: rules=" "$work/log"
grep -Fq "Filter #1 source trust candidate 192.0.2.7" "$work/log"
grep -Fq "Filter #2 source trust candidate 2001:db8::1" "$work/log"
grep -Fq "Zero rate fields prevent" "$work/log"
test "$(grep -c 'source trust candidate' "$work/log")" -eq 2

# A dual-stack rule only grants source trust in families that reach Stage 7.
cat >"$work/config" <<'CONFIG'
interface=("lo");
filters=(
    {action=1;src_ip="192.0.2.1";src_ip6="2001:db8::1";icmp_enabled=true;icmp_type=8;},
    {action=1;src_ip="192.0.2.2";src_ip6="2001:db8::2";icmp_enabled=true;icmp_type=128;},
    {action=1;src_ip="192.0.2.3";src_ip6="2001:db8::3";icmp_enabled=true;icmp_type=3;}
);
CONFIG
"$loader" -a -c "$work/config" >"$work/log" 2>&1
grep -Fq "Filter #1 source trust candidate 192.0.2.1:" "$work/log"
grep -Fq "Filter #2 source trust candidate 2001:db8::2:" "$work/log"
grep -Fq "Filter #3 source trust candidate 192.0.2.3, 2001:db8::3:" "$work/log"

# Independent earlier rules can cover one or both sides of a dual-stack ALLOW.
cat >"$work/config" <<'CONFIG'
interface=("lo");
filters=(
    {action=0;src_ip="192.0.2.0/24";tcp_enabled=true;tcp_dport="443";},
    {action=1;src_ip="192.0.2.8";src_ip6="2001:db8::8";tcp_enabled=true;tcp_dport="443";}
);
CONFIG
"$loader" -a -c "$work/config" >"$work/log" 2>&1
grep -Fq "Filter #2 source trust candidate 2001:db8::8:" "$work/log"
sed -i '/^filters=(/a\    {action=0;src_ip6="2001:db8::/64";tcp_enabled=true;tcp_dport="443";},' "$work/config"
check_failure 'Filter #3 is completely shadowed'
check_absent 'source trust candidate'

# Explicit source all-protocol ALLOW must not trigger QUIC/WG notices; explicit UDP/TCP rules cite Filter #N.
cat >"$work/config" <<'CONFIG'
interface=("lo");
filters=(
    {action=1;src_ip="192.0.2.9";allow_time=300;},
    {action=1;tcp_enabled=true;tcp_dport=443;allow_time=300;}
);
CONFIG
"$loader" -a -c "$work/config" >"$work/log" 2>&1
grep -Fq "Filter #2 (allow_time > 0) has no preceding rate-limit DROP for at least one protocol/address family." "$work/log"
check_absent "QUIC_UDP_PORTS"
check_absent "WG_UDP_PORTS"

cat >"$work/config" <<'CONFIG'
interface=("lo");
filters=(
    {action=1;tcp_enabled=true;tcp_dport=443;allow_time=300;},
    {action=1;udp_enabled=true;udp_dport=443;allow_time=300;},
    {action=1;udp_enabled=true;udp_dport=51820;allow_time=300;}
);
CONFIG
"$loader" -a -c "$work/config" >"$work/log" 2>&1
grep -Fq "Filter #1 (and 2 other cached ALLOW rule(s), allow_time > 0) have no preceding rate-limit DROP for at least one protocol/address family." "$work/log"
grep -Fq "Filter #1 (TCP) and Filter #2 (UDP) allow TCP with caching and UDP on QUIC_UDP_PORTS (port 443)" "$work/log"
grep -Fq "Filter #3 allows UDP on WG_UDP_PORTS (port 51820)" "$work/log"

# Diagnostics use surviving branches, just like trust publication.
check_rules() {
    echo "interface=(\"lo\"); $1" >"$work/config"
    "$loader" -a -c "$work/config" >"$work/log" 2>&1 || { cat "$work/log" >&2; exit 1; }
}
check_rules 'filters=({action=0;udp_enabled=true;ip_pps=100;},
    {action=1;src_ip="0.0.0.0/0";udp_enabled=true;udp_dport=443;allow_time=30;});'
grep -Fq "public UDP port 443" "$work/log"
check_absent "rate DROP may be skipped"
check_rules 'filters=({action=1;src_ip="192.0.2.1";udp_enabled=true;udp_dport=443;allow_time=30;});'
check_absent "public UDP port 443"
check_rules 'ip_drop_ranges=("2001:db8::/64"); filters=(
    {action=1;src_ip="192.0.2.10";src_ip6="2001:db8::10";icmp_enabled=true;icmp_type=8;},
    {action=1;icmp_enabled=true;icmp_type=8;});'
grep -Fq "reachable only on IPv4" "$work/log"
check_rules 'filters=({action=1;icmp_enabled=true;},{action=1;src_ip="192.0.2.1";},
    {action=0;src_ip="0.0.0.0/0";block_time=0;},{action=0;src_ip6="::/0";block_time=0;});'
check_absent "unmatched traffic defaults"
check_rules 'filters=({action=0;src_ip6="::/0";tcp_enabled=true;ip_pps=1;},
    {action=1;tcp_enabled=true;max_len=60;allow_time=30;});'
grep -Fq "no preceding rate-limit DROP" "$work/log"
check_rules 'filters=({action=0;udp_enabled=true;ip_pps=1;},
    {action=1;src_ip="0.0.0.0/0";tcp_enabled=true;allow_time=30;});'
grep -Fq "no preceding rate-limit DROP" "$work/log"
echo 'interface=("lo");filters=({action=1;icmp_enabled=true;allow_time=30;});' >"$work/config"
check_failure 'only applies to TCP/UDP'
check_absent "no preceding rate-limit DROP"
echo 'interface=("lo");filters=({action=1;tcp_enabled=true;max_ttl=0;allow_time=30;},
    {action=0;tcp_enabled=true;ip_pps=2;});' >"$work/config"
check_failure 'zero TTL'
check_absent "rate DROP may be skipped"

# A zero minimum still enables the packet rate predicate, but permits source trust.
check_rules 'filters=({action=1;src_ip="192.0.2.1";allow_time=30;ip_pps=0;});'
grep -Fq "Zero rate fields prevent" "$work/log"
grep -Fq "no preceding rate-limit DROP" "$work/log"
check_absent "HTTP/3"
check_rules 'filters=({action=1;src_ip="192.0.2.1";tcp_enabled=true;tcp_dport=443;allow_time=30;ip_pps=2;},
    {action=1;udp_enabled=true;udp_dport=443;});'
check_absent "source trust candidate"
grep -Fq "no preceding rate-limit DROP" "$work/log"
grep -Fq "HTTP/3" "$work/log"
echo 'interface=("lo");filters=({action=1;tcp_enabled=true;tcp_dport=443;allow_time=30;flow_pps=20001;},
    {action=1;udp_enabled=true;udp_dport=443;});' >"$work/config"
check_failure "will never populate the allow cache"
check_absent "HTTP/3"
