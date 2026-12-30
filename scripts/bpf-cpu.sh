#!/usr/bin/env bash
# Measure live XDP-Firewall BPF (xdp_dispatcher / xdp_prog_main, xdpfw_sockops),
# userspace daemon CPU/RSS, BPF map memory, and XDP attach mode over a sampling
# window (default 10s), with built-in health guidance for <=1 Gbps VPS hosts.
# Temporarily enables kernel.bpf_stats_enabled and restores its prior value on exit.

set -euo pipefail

DURATION=10

usage() {
    cat <<'EOF'
Usage: sudo bash scripts/bpf-cpu.sh [SECONDS]
   or: sudo /usr/share/xdpfw/scripts/bpf-cpu.sh [SECONDS]

Samples live XDP-Firewall kernel BPF programs, BPF map memory, XDP attach mode,
and the userspace xdpfw daemon over SECONDS (default: 10, positive integer).
Prints an easy-to-read report with built-in health thresholds and diagnostics.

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

echo "Sampling XDP-Firewall runtime metrics for ${DURATION}s..."

python3 - "$DURATION" <<'PY'
import json
import os
import subprocess
import sys
import time

duration = int(sys.argv[1])
ncpus = os.cpu_count() or 1
clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])


def run_bpftool_json(args):
    try:
        out = subprocess.check_output(["bpftool", "-j"] + args, text=True, stderr=subprocess.DEVNULL)
        return json.loads(out)
    except Exception:
        return []


def read_mem_total_bytes():
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) * 1024
    except Exception:
        pass
    return 0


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
        rest = s[s.rfind(")") + 2:].split()
        utime = int(rest[11])
        stime = int(rest[12])
        rss_bytes = None
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss_bytes = int(line.split()[1]) * 1024
                    break
        return (utime + stime) / clk_tck, rss_bytes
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
            "memlock": int(p.get("bytes_memlock", 0)),
            "map_ids": list(p.get("map_ids", []) or []),
        }
    return by_id


def inspect_xdp_attach(net_data):
    attached = []
    for entry in net_data:
        for x in entry.get("xdp", []) or []:
            dev = x.get("devname") or f"if{x.get('ifindex', '?')}"
            mode = x.get("mode", "unknown")
            attached.append((dev, mode))
    return attached


def fmt_mib(b):
    return f"{b / (1024 * 1024):.1f} MiB"


pid = find_xdpfw_pid()
mem_total = read_mem_total_bytes()
t0 = time.monotonic()
p0 = index_progs(run_bpftool_json(["prog", "show"]))
u0, _ = read_proc_cpu(pid)

time.sleep(duration)

t1 = time.monotonic()
p1 = index_progs(run_bpftool_json(["prog", "show"]))
u1, rss_bytes = read_proc_cpu(pid)
maps_raw = run_bpftool_json(["map", "show"])
net_raw = run_bpftool_json(["net", "show"])

elapsed = max(t1 - t0, 1e-6)
elapsed_ns = elapsed * 1e9

xdp_main_ids = [i for i, d in p1.items() if d["name"] == "xdp_prog_main"]
disp_ids = [i for i, d in p1.items() if d["name"] == "xdp_dispatcher"]
sockops_ids = [i for i, d in p1.items() if d["name"] == "xdpfw_sockops"]


def sum_delta(ids):
    d_ns = 0
    d_cnt = 0
    for i in ids:
        if i in p1 and i in p0:
            d_ns += max(0, p1[i]["run_time_ns"] - p0[i]["run_time_ns"])
            d_cnt += max(0, p1[i]["run_cnt"] - p0[i]["run_cnt"])
    return d_ns, d_cnt


rows = []
total_core_pct = 0.0
xdp_core_pct = None
xdp_avg_ns = None

xdp_ext_only = bool(xdp_main_ids) and all(p1[i]["type"] == "ext" for i in xdp_main_ids)
if xdp_ext_only and disp_ids:
    d_ns, d_cnt = sum_delta(disp_ids)
    xdp_core_pct = (d_ns / elapsed_ns) * 100.0
    xdp_avg_ns = (d_ns / d_cnt) if d_cnt else None
    total_core_pct += xdp_core_pct
    rows.append((
        "xdp_dispatcher (incl. xdp_prog_main)",
        f"{d_cnt / elapsed:,.1f}",
        f"{xdp_avg_ns:,.0f} ns" if xdp_avg_ns is not None else "-",
        xdp_core_pct,
    ))
elif xdp_main_ids:
    d_ns, d_cnt = sum_delta(xdp_main_ids)
    xdp_core_pct = (d_ns / elapsed_ns) * 100.0
    xdp_avg_ns = (d_ns / d_cnt) if d_cnt else None
    total_core_pct += xdp_core_pct
    rows.append((
        "xdp_prog_main",
        f"{d_cnt / elapsed:,.1f}",
        f"{xdp_avg_ns:,.0f} ns" if xdp_avg_ns is not None else "-",
        xdp_core_pct,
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
    rss_str = f", RSS {fmt_mib(rss_bytes)}" if rss_bytes is not None else ""
    rows.append((f"xdpfw daemon (pid {pid}{rss_str})", "-", "-", core_pct))

# Collect memory locked by maps referenced by xdp_prog_main / xdpfw_sockops.
owned_map_ids = set()
prog_memlock = 0
for i in set(xdp_main_ids + sockops_ids):
    owned_map_ids.update(p1[i]["map_ids"])
    prog_memlock += p1[i]["memlock"]

map_mem_entries = []
maps_memlock = 0
for m in maps_raw:
    mid = m.get("id")
    if mid in owned_map_ids:
        ml = int(m.get("bytes_memlock", 0))
        maps_memlock += ml
        map_mem_entries.append((ml, m.get("name") or f"map#{mid}", m.get("type", ""), int(m.get("max_entries", 0))))
map_mem_entries.sort(reverse=True)

total_mem_bytes = maps_memlock + prog_memlock + (rss_bytes or 0)
mem_pct = (total_mem_bytes / mem_total * 100.0) if mem_total else None
attached = inspect_xdp_attach(net_raw)

print(f"\n=== XDP-Firewall Runtime Health Report ({elapsed:.2f}s window, {ncpus} CPUs) ===")
if attached:
    attach_str = ", ".join(f"{dev} ({mode})" for dev, mode in attached)
    print(f"XDP attach : {attach_str}")
print(f"\n{'Component':<40} {'Calls/s':>12} {'Avg Time':>10} {'CPU (1 core)':>14} {'CPU (host)':>12}")
print("-" * 92)
for name, rate, avg, core_pct in rows:
    host_pct = core_pct / ncpus
    print(f"{name:<40} {rate:>12} {avg:>10} {core_pct:>13.3f}% {host_pct:>11.3f}%")
print("-" * 92)
print(f"{'Total estimated CPU':<64} {total_core_pct:>13.3f}% {total_core_pct / ncpus:>11.3f}%")

if owned_map_ids:
    mem_line = (
        f"\nMemory     : BPF maps {fmt_mib(maps_memlock)} ({len(owned_map_ids)} maps)"
        f" + BPF progs {prog_memlock / 1024:.0f} KiB"
    )
    if rss_bytes is not None:
        mem_line += f" + daemon RSS {fmt_mib(rss_bytes)}"
    mem_line += f" = {fmt_mib(total_mem_bytes)}"
    if mem_pct is not None:
        mem_line += f" ({mem_pct:.2f}% of {fmt_mib(mem_total)} RAM)"
    print(mem_line)
    top3 = ", ".join(f"{n} ({fmt_mib(sz)})" for sz, n, _, _ in map_mem_entries[:3])
    if top3:
        print(f"Largest    : {top3}")

# Health assessment & actionable diagnostics (tuned for personal <=1 Gbps VPS hosts).
print("\n=== Health Assessment (<=1 Gbps VPS reference) ===")

if xdp_core_pct is None:
    print("  [WARN] XDP CPU     : xdp_prog_main not detected in kernel.")
elif xdp_core_pct < 2.0:
    print(f"  [OK]   XDP CPU     : {xdp_core_pct:.3f}% of 1 core (normal: <2%, moderate: 2-10%, high: >10%).")
elif xdp_core_pct <= 10.0:
    print(f"  [MOD]  XDP CPU     : {xdp_core_pct:.3f}% of 1 core (moderate; normal for 1G bursts or active scans).")
else:
    print(f"  [HIGH] XDP CPU     : {xdp_core_pct:.3f}% of 1 core (>10% — check for floods, SKB mode, or uncached Stage 7 traffic).")

if xdp_avg_ns is not None:
    if xdp_avg_ns < 300:
        print(f"  [OK]   Avg latency : {xdp_avg_ns:.0f} ns/pkt (normal: <300 ns, moderate: 300-800 ns, high: >800 ns).")
    elif xdp_avg_ns <= 800:
        print(f"  [MOD]  Avg latency : {xdp_avg_ns:.0f} ns/pkt (moderate — higher share of uncached/new-flow Stage 7 scans).")
    else:
        print(f"  [HIGH] Avg latency : {xdp_avg_ns:.0f} ns/pkt (>800 ns — check ALLOW_CACHE_MAX_* eviction, rule order, or SKB mode).")

if mem_pct is not None:
    if mem_pct < 6.0:
        print(f"  [OK]   Memory      : {mem_pct:.2f}% of RAM (normal: <6%, moderate: 6-12%, high: >12%).")
    elif mem_pct <= 12.0:
        print(f"  [MOD]  Memory      : {mem_pct:.2f}% of RAM (moderate — expected with higher MEM_TIER or ENABLE_PERCPU_LRU).")
    else:
        print(f"  [HIGH] Memory      : {mem_pct:.2f}% of RAM (>12% — review MEM_TIER, ENABLE_PERCPU_LRU on 1-queue NICs, or block_max_entries).")

if any("generic" in mode for _, mode in attached):
    print("  [INFO] Attach mode : generic (SKB) detected; per-packet overhead is naturally higher than driver (native) XDP.")

if xdp_ext_only and disp_ids:
    print("  [INFO] Accounting  : xdp_prog_main runs under libxdp (ext), so kernel bills its runtime to xdp_dispatcher.")
PY
