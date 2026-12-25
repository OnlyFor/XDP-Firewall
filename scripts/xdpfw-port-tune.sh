#!/usr/bin/env bash
# Automatically align host ephemeral port range and TCP TIME_WAIT sysctls with
# XDP-Firewall's compiled OUTBOUND_PORT_MIN..MAX / OUTBOUND_TCP_* settings, and
# persist them to /etc/sysctl.d/99-xdpfw.conf.
#
# Opt-out (enabled by default):
#   - Install-time: make install AUTO_TUNE_SYSCTL=0
#   - Runtime:      XDPFW_AUTO_TUNE_SYSCTL=0 (e.g. via `systemctl edit xdpfw`)
#                   or set ENABLED=0 in /etc/xdpfw/port-tune.conf
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Compiled defaults (stamped from src/common/config.h during `make install`).
DEFAULT_ENABLED=1
DEFAULT_LOW=42000
DEFAULT_HIGH=43999
DEFAULT_TIMESTAMPS=1
DEFAULT_TW_REUSE=1
DEFAULT_SYSCTL_FILE="/etc/sysctl.d/99-xdpfw.conf"

ENABLED="$DEFAULT_ENABLED"
TARGET_LOW="$DEFAULT_LOW"
TARGET_HIGH="$DEFAULT_HIGH"
TARGET_TIMESTAMPS="$DEFAULT_TIMESTAMPS"
TARGET_TW_REUSE="$DEFAULT_TW_REUSE"
SYSCTL_FILE="$DEFAULT_SYSCTL_FILE"

CONF_FILE="${XDPFW_PORT_TUNE_CONF:-/etc/xdpfw/port-tune.conf}"
if [[ -r "$CONF_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$CONF_FILE"
fi

# Environment variables take highest precedence (convenient for systemd drop-ins).
ENABLED="${XDPFW_AUTO_TUNE_SYSCTL:-$ENABLED}"
TARGET_LOW="${XDPFW_OUTBOUND_PORT_MIN:-$TARGET_LOW}"
TARGET_HIGH="${XDPFW_OUTBOUND_PORT_MAX:-$TARGET_HIGH}"
TARGET_TIMESTAMPS="${XDPFW_OUTBOUND_TCP_TIMESTAMPS:-$TARGET_TIMESTAMPS}"
TARGET_TW_REUSE="${XDPFW_OUTBOUND_TCP_TW_REUSE:-$TARGET_TW_REUSE}"
SYSCTL_FILE="${XDPFW_SYSCTL_FILE:-$SYSCTL_FILE}"

if [[ "$ENABLED" == "0" ]]; then
    echo "[xdpfw-port-tune] disabled, skipping"
    exit 0
fi

if [[ ! "$TARGET_LOW" =~ ^[0-9]+$ || ! "$TARGET_HIGH" =~ ^[0-9]+$ ]] || \
   (( TARGET_LOW < 1024 || TARGET_HIGH > 65535 || TARGET_LOW > TARGET_HIGH )); then
    echo "[xdpfw-port-tune] invalid port range: ${TARGET_LOW}-${TARGET_HIGH}" >&2
    exit 1
fi
if [[ ! "$TARGET_TIMESTAMPS" =~ ^(-1|0|1|2)$ ]]; then
    echo "[xdpfw-port-tune] invalid tcp_timestamps value: ${TARGET_TIMESTAMPS} (expected -1, 0, 1, or 2)" >&2
    exit 1
fi
if [[ ! "$TARGET_TW_REUSE" =~ ^(-1|0|1|2)$ ]]; then
    echo "[xdpfw-port-tune] invalid tcp_tw_reuse value: ${TARGET_TW_REUSE} (expected -1, 0, 1, or 2)" >&2
    exit 1
fi

if [[ ! -r /proc/sys/net/ipv4/ip_local_port_range ]]; then
    echo "[xdpfw-port-tune] cannot read /proc/sys/net/ipv4/ip_local_port_range" >&2
    exit 1
fi
if [[ "$TARGET_TIMESTAMPS" != "-1" && ! -r /proc/sys/net/ipv4/tcp_timestamps ]]; then
    echo "[xdpfw-port-tune] cannot read /proc/sys/net/ipv4/tcp_timestamps" >&2
    exit 1
fi
if [[ "$TARGET_TW_REUSE" != "-1" && ! -r /proc/sys/net/ipv4/tcp_tw_reuse ]]; then
    echo "[xdpfw-port-tune] cannot read /proc/sys/net/ipv4/tcp_tw_reuse" >&2
    exit 1
fi

set_sysctl() {
    local key="$1"
    local val="$2"
    local proc="/proc/sys/${key//./\/}"
    local ok=0
    if command -v sysctl >/dev/null 2>&1; then
        sysctl -w "${key}=${val}" > /dev/null && ok=1 || ok=0
    elif [[ -w "$proc" ]]; then
        printf '%s\n' "$val" > "$proc" && ok=1 || ok=0
    fi
    if [[ "$ok" -ne 1 ]]; then
        echo "[xdpfw-port-tune] failed to set ${key}=${val} (check permissions or read-only /proc/sys)." >&2
        echo "[xdpfw-port-tune] To disable auto-tuning: set ENABLED=0 in ${CONF_FILE}, or set Environment=\"XDPFW_AUTO_TUNE_SYSCTL=0\" via 'systemctl edit xdpfw'." >&2
        exit 1
    fi
}

TARGET_RANGE="${TARGET_LOW} ${TARGET_HIGH}"

read -r CUR_LOW CUR_HIGH < /proc/sys/net/ipv4/ip_local_port_range
CUR_TS="skip"
CUR_TW="skip"
if [[ "$TARGET_TIMESTAMPS" != "-1" ]]; then
    read -r CUR_TS < /proc/sys/net/ipv4/tcp_timestamps
fi
if [[ "$TARGET_TW_REUSE" != "-1" ]]; then
    read -r CUR_TW < /proc/sys/net/ipv4/tcp_tw_reuse
fi

echo "[xdpfw-port-tune] current: ip_local_port_range=${CUR_LOW}-${CUR_HIGH} tcp_timestamps=${CUR_TS} tcp_tw_reuse=${CUR_TW}"

NEED_RUNTIME=0
PERSIST_RANGE="${CUR_LOW} ${CUR_HIGH}"
# Align with loader/check-host.sh: any valid sub-range within TARGET_LOW..TARGET_HIGH
# is preserved (both live and in sysctl persistence) rather than overwritten on restart.
if (( CUR_LOW < TARGET_LOW || CUR_HIGH > TARGET_HIGH || CUR_LOW > CUR_HIGH )); then
    set_sysctl net.ipv4.ip_local_port_range "${TARGET_RANGE}"
    echo "[xdpfw-port-tune] set ip_local_port_range=${TARGET_LOW}-${TARGET_HIGH}"
    PERSIST_RANGE="${TARGET_RANGE}"
    NEED_RUNTIME=1
fi

if [[ "$TARGET_TIMESTAMPS" != "-1" && "$CUR_TS" -ne "$TARGET_TIMESTAMPS" ]]; then
    set_sysctl net.ipv4.tcp_timestamps "${TARGET_TIMESTAMPS}"
    echo "[xdpfw-port-tune] set tcp_timestamps=${TARGET_TIMESTAMPS}"
    NEED_RUNTIME=1
fi

if [[ "$TARGET_TW_REUSE" != "-1" && "$CUR_TW" -ne "$TARGET_TW_REUSE" ]]; then
    set_sysctl net.ipv4.tcp_tw_reuse "${TARGET_TW_REUSE}"
    echo "[xdpfw-port-tune] set tcp_tw_reuse=${TARGET_TW_REUSE}"
    NEED_RUNTIME=1
fi

EXPECTED_CONF="# Managed by XDP-Firewall (xdpfw-port-tune): narrowed ephemeral port range for outbound bypass
net.ipv4.ip_local_port_range = ${PERSIST_RANGE}"
if [[ "$TARGET_TIMESTAMPS" != "-1" ]]; then
    EXPECTED_CONF="${EXPECTED_CONF}
net.ipv4.tcp_timestamps = ${TARGET_TIMESTAMPS}"
fi
if [[ "$TARGET_TW_REUSE" != "-1" ]]; then
    EXPECTED_CONF="${EXPECTED_CONF}
net.ipv4.tcp_tw_reuse = ${TARGET_TW_REUSE}"
fi

NEED_PERSIST=0
if [[ -n "$SYSCTL_FILE" ]]; then
    if [[ ! -f "$SYSCTL_FILE" ]] || ! printf '%s\n' "$EXPECTED_CONF" | cmp -s - "$SYSCTL_FILE"; then
        sysctl_dir="$(dirname "$SYSCTL_FILE")"
        mkdir -p "$sysctl_dir"
        tmp_file="$(mktemp "${sysctl_dir}/.99-xdpfw.XXXXXX")"
        trap 'rm -f "$tmp_file"' EXIT
        printf '%s\n' "$EXPECTED_CONF" > "$tmp_file"
        chmod 0644 "$tmp_file"
        mv -f "$tmp_file" "$SYSCTL_FILE"
        trap - EXIT
        echo "[xdpfw-port-tune] updated ${SYSCTL_FILE}"
        NEED_PERSIST=1
    fi
fi

if [[ "$NEED_RUNTIME" -eq 0 && "$NEED_PERSIST" -eq 0 ]]; then
    echo "[xdpfw-port-tune] already configured, skipping"
    exit 0
fi

echo "[xdpfw-port-tune] done"
