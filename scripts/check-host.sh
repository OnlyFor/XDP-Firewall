#!/bin/sh
# Read the same preprocessed config as the build. Never attach or change sysctls.
set -u
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
export PATH
defs=$(cat)
macro() { printf '%s\n' "$defs" | awk -v name="$1" '$2 == name {print $3; exit}'; }
enabled() { printf '%s\n' "$defs" | grep -Eq "^#define $1([[:space:]]|$)"; }
failed=0
error() { echo "[ERROR] $*" >&2; failed=1; }
warn() { echo "[WARNING] $*" >&2; }
setting() { cat "/proc/sys/net/$1" 2>/dev/null || echo unavailable; }

echo "Kernel $(uname -r), BPF ISA $1"
[ -r /sys/kernel/btf/vmlinux ] && echo "Kernel BTF available" || warn "Kernel BTF unavailable"
for key in ipv4/tcp_ecn ipv4/tcp_fastopen ipv4/tcp_congestion_control mptcp/enabled ipv6/conf/all/disable_ipv6; do
    echo "net.$(echo "$key" | tr / .) = $(setting "$key")"
done

if enabled ENABLE_OUTBOUND_BYPASS; then
    low=$(macro OUTBOUND_PORT_MIN)
    high=$(macro OUTBOUND_PORT_MAX)
    range=$(setting ipv4/ip_local_port_range)
    echo "net.ipv4.ip_local_port_range = $range (reserved $low..$high)"
    read -r first last <<RANGE
$range
RANGE
    if ! printf '%s\n' "$range" | grep -Eq '^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]*$' ||
       [ "$first" -lt "$low" ] || [ "$last" -gt "$high" ] || [ "$first" -gt "$last" ]; then
        error "Local port range must be contained in $low..$high"
    elif [ "$first" != "$low" ] || [ "$last" != "$high" ]; then
        warn "Keep listeners outside the entire reserved range $low..$high"
    fi
    for key in tcp_timestamps tcp_tw_reuse; do
        want=$(macro "OUTBOUND_$(echo "$key" | tr a-z A-Z)")
        actual=$(setting "ipv4/$key")
        echo "net.ipv4.$key = $actual"
        if [ "$want" != -1 ] && [ "$actual" != "$want" ]; then
            error "Loader requires net.ipv4.$key=$want"
        fi
    done
    command -v ss >/dev/null || warn "Cannot inspect listening ports with ss"
fi

for dev in /sys/class/net/*; do
    [ -r "$dev/mtu" ] && [ "${dev##*/}" != lo ] || continue
    echo "${dev##*/} MTU $(cat "$dev/mtu")"
    xdp-loader features "${dev##*/}" 2>/dev/null || warn "XDP features unknown for ${dev##*/} (requires xdp-loader and driver support)"
done

bpf_magic=$(stat -f -c %t /sys/fs/bpf 2>/dev/null || echo unknown)
case "$bpf_magic" in
    cafe4a11|CAFE4A11) ;;
    *)
        bpf_fs=$(stat -f -c %T /sys/fs/bpf 2>/dev/null || echo unknown)
        warn "/sys/fs/bpf is '$bpf_fs' (magic 0x$bpf_magic, expected bpffs 0xcafe4a11); map pinning (pin_maps/CLI) and sock_ops link pinning will fail unless bpffs is mounted"
        ;;
esac

if enabled ENABLE_SOCKOPS; then
    cg_magic=$(stat -f -c %t /sys/fs/cgroup 2>/dev/null || echo unknown)
    case "$cg_magic" in
        63677270) ;;
        *)
            cg_fs=$(stat -f -c %T /sys/fs/cgroup 2>/dev/null || echo unknown)
            warn "/sys/fs/cgroup is '$cg_fs' (magic 0x$cg_magic, expected cgroup2fs 0x63677270); sock_ops features (half-SYN, empty-conn, outbound shield warm-up) will be disabled"
            ;;
    esac
fi

cfg_file="${XDPFW_CONF:-/etc/xdpfw/xdpfw.conf}"
if [ -r "$cfg_file" ] && grep -Eq '^[[:space:]]*preserve_blocks[[:space:]]*=[[:space:]]*2([[:space:];#]|$)' "$cfg_file"; then
    if command -v systemctl >/dev/null 2>&1; then
        if ! systemctl is-enabled --quiet systemd-time-wait-sync.service 2>/dev/null &&
           ! systemctl is-enabled --quiet chrony-wait.service 2>/dev/null; then
            warn "preserve_blocks = 2 is configured in $cfg_file, but neither systemd-time-wait-sync.service nor chrony-wait.service is enabled; RTC drift across reboot can skip restoring temporary bans"
        fi
    fi
fi

if probe=$(bpftool feature probe kernel 2>/dev/null) && echo "$probe" | grep -q 'helpers supported for program type xdp:'; then
    helpers=$(echo "$probe" | awk '/helpers supported for program type/ {xdp = /type xdp:/} xdp {print $NF}')
    required="bpf_xdp_get_buff_len bpf_ktime_get_coarse_ns"
    if enabled ENABLE_FILTERS && enabled ENABLE_FILTER_LOGGING; then
        required="$required bpf_ringbuf_reserve bpf_ringbuf_submit"
    fi
    if enabled ENABLE_TCP_JUNK_FILTER || { enabled USE_NEW_LOOP && ! enabled USE_BPF_FOR; }; then
        required="$required bpf_loop"
    fi
    if enabled ENABLE_OUTBOUND_BYPASS || enabled ENABLE_PORT_SCAN_STRIKES; then
        required="$required bpf_sk_lookup_udp"
    fi
    if enabled ENABLE_TCP_INBOUND_SOCK_CHECK; then required="$required bpf_tcp_check_syncookie"; fi
    if enabled ENABLE_TCP_INBOUND_SOCK_CHECK || enabled ENABLE_OUTBOUND_BYPASS || enabled ENABLE_PORT_SCAN_STRIKES; then
        required="$required bpf_skc_lookup_tcp bpf_sk_release"
    fi
    for helper in $required; do
        echo "$helpers" | grep -qx "$helper" || warn "bpftool did not report XDP helper $helper"
    done
    if enabled ENABLE_SOCKOPS; then
        if echo "$probe" | grep -q 'helpers supported for program type sock_ops:'; then
            so_helpers=$(echo "$probe" | awk '/helpers supported for program type sock_ops:/ {so = 1; next} /helpers supported for program type/ {so = 0} so {print $NF}')
            echo "$so_helpers" | grep -qx "bpf_ktime_get_coarse_ns" || warn "bpftool did not report sock_ops helper bpf_ktime_get_coarse_ns"
        else
            warn "bpftool did not report support for program type sock_ops; sock_ops features will be disabled"
        fi
    fi
else
    warn "XDP helper probe unavailable (requires bpftool and BPF privileges)"
fi
exit "$failed"
