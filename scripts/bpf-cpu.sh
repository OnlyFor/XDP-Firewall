#!/usr/bin/env bash
# Measure live XDP-Firewall BPF (xdp_dispatcher / xdp_prog_main, xdpfw_sockops)
# and userspace daemon CPU usage over a configurable sampling window (default 10s).
# Temporarily enables kernel.bpf_stats_enabled and restores its prior value on exit.

set -euo pipefail

DURATION=10

usage() {
    cat <<'EOF'
Usage: sudo bash scripts/bpf-cpu.sh [SECONDS]

Samples live XDP-Firewall kernel BPF programs and the userspace xdpfw daemon
over SECONDS (default: 10, positive integer) and prints an easy-to-read report:
  - Calls/s (packets/s for XDP, events/s for sock_ops)
  - Avg Time (ns per packet/call)
  - CPU (1 core) and CPU (host total)

Requires root (or CAP_SYS_ADMIN / CAP_BPF), bpftool, and python3.
EOF
}

if [ "$#" -gt 1 ]; then
    usage >&2
    exit 1
fi
if [ "$#" -eq 1 ]; then
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        *[!0-9]*|"")
            echo "[ERROR] Sampling duration must be a positive integer (seconds): $1" >&2
            exit 1
            ;;
        *)
            DURATION="$1"
            if [ "$DURATION" -lt 1 ]; then
                echo "[ERROR] Sampling duration must be >= 1 second." >&2
                exit 1
            fi
            ;;
    esac
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] This script requires root (sudo) to toggle kernel.bpf_stats_enabled and query bpftool." >&2
    exit 1
fi
for cmd in bpftool python3 sysctl; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[ERROR] Required command not found: $cmd" >&2
        exit 1
    fi
done

ORIG_STATS="$(sysctl -n kernel.bpf_stats_enabled 2>/dev/null || echo 0)"
restore_stats() {
    sysctl -qw "kernel.bpf_stats_enabled=$ORIG_STATS" 2>/dev/null || true
}
trap restore_stats EXIT INT TERM

if [ "$ORIG_STATS" != "1" ]; then
    sysctl -qw kernel.bpf_stats_enabled=1
fi

echo "Sampling XDP-Firewall CPU usage for ${DURATION}s..."

python3 - "$DURATION" <<'PY'
import json
import os
import subprocess
import sys
import time

duration = int(sys.argv[1])
ncpus = os.cpu_count() or 1
clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])


def read_bpftool():
    out = subprocess.check_output(["bpftool", "-j", "prog", "show"], text=True)
    return json.loads(out)


def find_xdpfw_pid():
    try:
        out = subprocess.check_output(["pidof", "xdpfw"], text=True).strip()
        if out:
            return int(out.split()[0])
    except Exception:
        pass
    return None


def read_proc_cpu(pid):
    if pid is None:
        return None, None
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
            s = f.read()
        # Fields after the closing ')' of comm start at index 2 (state).
        rest = s[s.rfind(")") + 2:].split()
        utime = int(rest[11])
        stime = int(rest[12])
        rss_kb = None
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss_kb = int(line.split()[1])
                    break
        return (utime + stime) / clk_tck, rss_kb
    except Exception:
        return None, None


def index_progs(progs):
    by_id = {}
    for p in progs:
        pid = p.get("id")
        if pid is None:
            continue
        by_id[pid] = {
            "name": p.get("name", ""),
            "type": p.get("type", ""),
            "run_time_ns": int(p.get("run_time_ns", 0)),
            "run_cnt": int(p.get("run_cnt", 0)),
            "has_stats": ("run_time_ns" in p and "run_cnt" in p),
        }
    return by_id


pid = find_xdpfw_pid()
t0 = time.monotonic()
p0 = index_progs(read_bpftool())
u0, _ = read_proc_cpu(pid)

time.sleep(duration)

t1 = time.monotonic()
p1 = index_progs(read_bpftool())
u1, rss_kb = read_proc_cpu(pid)

elapsed = max(t1 - t0, 1e-6)
elapsed_ns = elapsed * 1e9

# Identify XDP entry program(s) and sock_ops.
xdp_main_ids = [i for i, d in p1.items() if d["name"] == "xdp_prog_main"]
disp_ids = [i for i, d in p1.items() if d["name"] == "xdp_dispatcher"]
sockops_ids = [i for i, d in p1.items() if d["name"] == "xdpfw_sockops"]

rows = []
total_core_pct = 0.0


def sum_delta(ids):
    d_ns = 0
    d_cnt = 0
    for i in ids:
        if i in p1 and i in p0:
            d_ns += max(0, p1[i]["run_time_ns"] - p0[i]["run_time_ns"])
            d_cnt += max(0, p1[i]["run_cnt"] - p0[i]["run_cnt"])
    return d_ns, d_cnt


# Under libxdp freplace, xdp_prog_main is type=ext and kernel stats are billed to xdp_dispatcher.
xdp_ext_only = bool(xdp_main_ids) and all(p1[i]["type"] == "ext" for i in xdp_main_ids)
if xdp_ext_only and disp_ids:
    d_ns, d_cnt = sum_delta(disp_ids)
    core_pct = (d_ns / elapsed_ns) * 100.0
    total_core_pct += core_pct
    rows.append((
        "xdp_dispatcher (incl. xdp_prog_main)",
        f"{d_cnt / elapsed:,.1f}",
        f"{d_ns / d_cnt:,.0f} ns" if d_cnt else "-",
        core_pct,
    ))
elif xdp_main_ids:
    d_ns, d_cnt = sum_delta(xdp_main_ids)
    core_pct = (d_ns / elapsed_ns) * 100.0
    total_core_pct += core_pct
    rows.append((
        "xdp_prog_main",
        f"{d_cnt / elapsed:,.1f}",
        f"{d_ns / d_cnt:,.0f} ns" if d_cnt else "-",
        core_pct,
    ))
else:
    rows.append(("xdp_prog_main (not loaded)", "-", "-", 0.0))

if sockops_ids:
    d_ns, d_cnt = sum_delta(sockops_ids)
    core_pct = (d_ns / elapsed_ns) * 100.0
    total_core_pct += core_pct
    rows.append((
        "xdpfw_sockops",
        f"{d_cnt / elapsed:,.1f}",
        f"{d_ns / d_cnt:,.0f} ns" if d_cnt else "-",
        core_pct,
    ))

if pid is not None and u0 is not None and u1 is not None:
    d_cpu = max(0.0, u1 - u0)
    core_pct = (d_cpu / elapsed) * 100.0
    total_core_pct += core_pct
    rss_str = f", RSS {rss_kb / 1024:.1f} MiB" if rss_kb is not None else ""
    rows.append((f"xdpfw daemon (pid {pid}{rss_str})", "-", "-", core_pct))

print(f"\n=== XDP-Firewall Runtime CPU Report ({elapsed:.2f}s window, {ncpus} CPUs) ===")
print(f"{'Component':<40} {'Calls/s':>12} {'Avg Time':>10} {'CPU (1 core)':>14} {'CPU (host)':>12}")
print("-" * 92)
for name, rate, avg, core_pct in rows:
    host_pct = core_pct / ncpus
    print(f"{name:<40} {rate:>12} {avg:>10} {core_pct:>13.3f}% {host_pct:>11.3f}%")
print("-" * 92)
print(f"{'Total estimated CPU':<64} {total_core_pct:>13.3f}% {total_core_pct / ncpus:>11.3f}%")
if xdp_ext_only and disp_ids:
    print("\nNote: xdp_prog_main runs as a libxdp freplace (ext) program, so the kernel bills its runtime to xdp_dispatcher.")
PY
