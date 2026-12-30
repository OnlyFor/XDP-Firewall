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

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
echo "Sampling XDP-Firewall runtime metrics for ${DURATION}s..."

python3 - "$DURATION" "$SCRIPT_DIR" <<'PY'
import json
import os
import re
import struct
import subprocess
import sys
import time

duration = int(sys.argv[1])
script_dir = sys.argv[2]
ncpus = os.cpu_count() or 1
clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])

# Built-in fallback matching src/common/reasons.h XDP_REASON_TABLE (index 1..N)
# for installed copies under /usr/share/xdpfw/scripts/ when BTF omits enum xdp_reason.
DEFAULT_REASONS = [
    "ALLOW_CACHE", "ALLOW_OUTBOUND", "ALLOW_OUTBOUND_UNCONN", "ALLOW_FILTER",
    "ALLOW_ARP", "ALLOW_NDP", "PASS_TCP_ORPHAN_ACK", "PASS_CLOSED_PORT",
    "PASS_DEFAULT_TCP", "PASS_DEFAULT_UDP", "PASS_DEFAULT_ICMP",
    "DROP_BLOCK_MAP", "DROP_IP_RANGE",
    "DROP_L2_MALFORMED", "DROP_L2_PROTO", "DROP_ARP_INVALID", "DROP_ARP_FILTER",
    "DROP_L3_NOT_MY_IP", "DROP_L3_MCAST_BCAST", "DROP_L3_MALFORMED", "DROP_L3_FRAG", "DROP_L3_PROTO",
    "DROP_ICMP4_INVALID", "DROP_NDP_INVALID", "DROP_NDP_FILTER", "DROP_ICMP6_INVALID",
    "DROP_ICMP_IP_RL", "DROP_ICMP_ECHO_RL", "DROP_ICMP_ERR_RL",
    "DROP_TCP_MALFORMED", "DROP_TCP_PORT0", "DROP_TCP_JUNK_PORT", "DROP_TCP_MCAST_DST",
    "DROP_TCP_SYN_COMBO", "DROP_TCP_SYNACK_REF", "DROP_TCP_BAD_SYN", "DROP_TCP_SYN_DATA",
    "DROP_TCP_SYN_IP_SOFT", "DROP_TCP_SYN_IP_RL", "DROP_TCP_SYN_GLOBAL_RL",
    "DROP_TCP_NULL_SCAN", "DROP_TCP_STEALTH", "DROP_TCP_BAD_FLAGS", "DROP_TCP_BAD_CWR",
    "DROP_TCP_NO_SOCK",
    "DROP_UDP_MALFORMED", "DROP_UDP_MCAST_DST", "DROP_UDP_PORT0", "DROP_UDP_V6_ZCSUM",
    "DROP_UDP_AMP_SPORT", "DROP_UDP_JUNK_PORT", "DROP_UDP_QUIC_INVALID",
    "DROP_UDP_QUIC_GLOBAL_RL", "DROP_UDP_QUIC_IP_SOFT", "DROP_UDP_QUIC_IP_RL",
    "DROP_UDP_WG_INVALID", "DROP_UDP_UNCONN_PORT", "DROP_UDP_UNCONN_SOFT",
    "DROP_UDP_UNCONN_HARD", "DROP_UDP_UNCONN_HARD_FAILED",
    "DROP_FILTER", "DROP_FILTER_SHIELDED", "DROP_PORT_SCAN", "DROP_POLICY_SWITCH",
    "DROP_FILTER_BLOCK_FAILED", "DROP_PORT_SCAN_FAILED",
    "DROP_ABUSE_STRIKE", "DROP_ABUSE_STRIKE_FAILED",
]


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
            "btf_id": p.get("btf_id"),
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


def load_reason_names(btf_id):
    if btf_id:
        # 1. Try JSON raw BTF dump (handles both {"types": [...]} and top-level list).
        data = run_bpftool_json(["btf", "dump", "id", str(btf_id), "format", "raw"])
        types = data.get("types", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
        for t in types:
            if isinstance(t, dict) and t.get("kind") == "ENUM" and t.get("name") == "xdp_reason":
                res = {int(v["val"]): v["name"] for v in t.get("values", []) if "val" in v and "name" in v}
                if res:
                    return res
        # 2. Fallback: parse `bpftool btf dump id <id> format c`.
        try:
            out = subprocess.check_output(
                ["bpftool", "btf", "dump", "id", str(btf_id), "format", "c"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            m = re.search(r"enum\s+xdp_reason\s*\{([^}]*)\}", out, re.S)
            if m:
                res = {}
                next_val = 0
                for item in m.group(1).split(","):
                    item = item.strip()
                    if not item:
                        continue
                    if "=" in item:
                        k, v = item.split("=", 1)
                        next_val = int(v.strip(), 0)
                        k = k.strip()
                    else:
                        k = item
                    res[next_val] = k
                    next_val += 1
                if res:
                    return res
        except Exception:
            pass
    # 3. Fallback: parse local src/common/reasons.h when running inside a source tree.
    reasons_h = os.path.normpath(os.path.join(script_dir, "..", "src", "common", "reasons.h"))
    if os.path.isfile(reasons_h):
        try:
            with open(reasons_h, "r", encoding="utf-8") as f:
                txt = f.read()
            pos = txt.find("#define XDP_REASON_TABLE(X)")
            if pos >= 0:
                body = txt[pos:]
                end = body.find("#define XDP_REASON_ENUM_ENTRY")
                if end > 0:
                    body = body[:end]
                names = re.findall(r"\bX\(\s*([A-Z0-9_]+)\s*,", body)
                if names:
                    return {idx + 1: f"XDP_REASON_{name}" for idx, name in enumerate(names)}
        except Exception:
            pass
    # 4. Final fallback: built-in table matching this release.
    return {idx + 1: f"XDP_REASON_{name}" for idx, name in enumerate(DEFAULT_REASONS)}


def extract_cnt_from_cpu_val(val, max_cnt):
    if isinstance(val, dict):
        cnt = val.get("cnt")
        if isinstance(cnt, list):
            return [int(x) for x in cnt]
    if isinstance(val, list) and val:
        # Raw byte array ["0x00", ...] from bpftool -j map dump (stats_t.cnt[] starts at offset 0).
        raw = bytes(int(x, 0) if isinstance(x, str) else int(x) for x in val)
        n = min(max_cnt, len(raw) // 8) if max_cnt else (len(raw) // 8)
        if n > 0:
            return list(struct.unpack(f"<{n}Q", raw[: n * 8]))
    return None


def read_map_stats_cnt(map_id, max_cnt):
    if not map_id:
        return None
    entries = run_bpftool_json(["map", "dump", "id", str(map_id)])
    if not isinstance(entries, list):
        return None
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        # Prefer BTF-formatted per-CPU values, fallback to raw top-level "values".
        cand_lists = []
        fmt = entry.get("formatted")
        if isinstance(fmt, dict):
            if isinstance(fmt.get("values"), list):
                cand_lists.append(fmt["values"])
            elif isinstance(fmt.get("value"), list):
                cand_lists.append(fmt["value"])
        if isinstance(entry.get("values"), list):
            cand_lists.append(entry["values"])
        for vals in cand_lists:
            totals = None
            for cpu_item in vals:
                v = cpu_item.get("value") if isinstance(cpu_item, dict) else None
                cnt = extract_cnt_from_cpu_val(v, max_cnt)
                if not cnt:
                    continue
                if totals is None:
                    totals = [0] * len(cnt)
                for idx, n in enumerate(cnt):
                    if idx < len(totals):
                        totals[idx] += n
            if totals is not None:
                return totals
    return None


def classify_reason(name):
    short = name[len("XDP_REASON_"):] if name.startswith("XDP_REASON_") else name
    if short in ("ALLOW_OUTBOUND", "ALLOW_CACHE", "ALLOW_OUTBOUND_UNCONN", "ALLOW_ARP", "ALLOW_NDP"):
        return "Fast Path (bypass / cache)", short
    if (
        short.endswith("_RL")
        or short.endswith("_IP_SOFT")
        or short.startswith("DROP_PORT_SCAN")
        or short.startswith("DROP_ABUSE_STRIKE")
        or short.startswith("DROP_UDP_UNCONN_HARD")
        or short == "DROP_FILTER_BLOCK_FAILED"
    ):
        return "Slow Path (RL / ban escalation)", short
    if (
        short in ("ALLOW_FILTER", "PASS_TCP_ORPHAN_ACK", "PASS_CLOSED_PORT", "DROP_FILTER", "DROP_FILTER_SHIELDED", "DROP_POLICY_SWITCH", "DROP_TCP_NO_SOCK", "DROP_UDP_UNCONN_SOFT")
        or short.startswith("PASS_DEFAULT_")
    ):
        return "Stage 7 (rule scan / pass)", short
    return "Early Drop (Stage 0-6 / block)", short


def fmt_mib(b):
    return f"{b / (1024 * 1024):.1f} MiB"


pid = find_xdpfw_pid()
mem_total = read_mem_total_bytes()
maps_raw = run_bpftool_json(["map", "show"])
t0 = time.monotonic()
p0 = index_progs(run_bpftool_json(["prog", "show"]))
u0, _ = read_proc_cpu(pid)

xdp_main_ids0 = [i for i, d in p0.items() if d["name"] == "xdp_prog_main"]
owned_ids0 = set()
btf_id0 = None
for i in xdp_main_ids0:
    owned_ids0.update(p0[i]["map_ids"])
    if p0[i]["btf_id"]:
        btf_id0 = p0[i]["btf_id"]
stats_map_id = next((m.get("id") for m in maps_raw if m.get("id") in owned_ids0 and m.get("name") == "map_stats"), None)
reason_names = load_reason_names(btf_id0)
max_reason_cnt = (max(reason_names.keys()) + 1) if reason_names else 0
s0 = read_map_stats_cnt(stats_map_id, max_reason_cnt)

time.sleep(duration)

t1 = time.monotonic()
p1 = index_progs(run_bpftool_json(["prog", "show"]))
u1, rss_bytes = read_proc_cpu(pid)
s1 = read_map_stats_cnt(stats_map_id, max_reason_cnt)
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
xdp_pps = None

xdp_ext_only = bool(xdp_main_ids) and all(p1[i]["type"] == "ext" for i in xdp_main_ids)
if xdp_ext_only and disp_ids:
    d_ns, d_cnt = sum_delta(disp_ids)
    xdp_core_pct = (d_ns / elapsed_ns) * 100.0
    xdp_avg_ns = (d_ns / d_cnt) if d_cnt else None
    xdp_pps = d_cnt / elapsed
    total_core_pct += xdp_core_pct
    rows.append((
        "xdp_dispatcher (incl. xdp_prog_main)",
        f"{xdp_pps:,.1f}",
        f"{xdp_avg_ns:,.0f} ns" if xdp_avg_ns is not None else "-",
        xdp_core_pct,
    ))
elif xdp_main_ids:
    d_ns, d_cnt = sum_delta(xdp_main_ids)
    xdp_core_pct = (d_ns / elapsed_ns) * 100.0
    xdp_avg_ns = (d_ns / d_cnt) if d_cnt else None
    xdp_pps = d_cnt / elapsed
    total_core_pct += xdp_core_pct
    rows.append((
        "xdp_prog_main",
        f"{xdp_pps:,.1f}",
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

# Traffic path breakdown from map_stats + BTF enum xdp_reason (zero data-plane overhead).
bucket_order = [
    "Fast Path (bypass / cache)",
    "Early Drop (Stage 0-6 / block)",
    "Stage 7 (rule scan / pass)",
    "Slow Path (RL / ban escalation)",
]
bucket_cnt = {b: 0 for b in bucket_order}
bucket_top = {b: {} for b in bucket_order}
stats_total_pkts = 0

if s0 is not None and s1 is not None and len(s0) == len(s1) and reason_names:
    for idx in range(1, len(s1)):
        delta = max(0, s1[idx] - s0[idx])
        if not delta:
            continue
        rname = reason_names.get(idx)
        if not rname or rname in ("XDP_REASON_NONE", "XDP_REASON_MAX"):
            continue
        bucket, short = classify_reason(rname)
        bucket_cnt[bucket] += delta
        bucket_top[bucket][short] = bucket_top[bucket].get(short, 0) + delta
        stats_total_pkts += delta

if stats_total_pkts > 0:
    print(f"\n=== Traffic Path Breakdown ({stats_total_pkts:,} packets, {stats_total_pkts / elapsed:,.1f} PPS) ===")
    print(f"{'Path':<34} {'PPS':>10} {'Share':>8}   Top Reasons")
    print("-" * 92)
    for b in bucket_order:
        c = bucket_cnt[b]
        share = c / stats_total_pkts * 100.0
        tops = sorted(bucket_top[b].items(), key=lambda kv: (-kv[1], kv[0]))[:2]
        top_str = ", ".join(f"{k}:{v}" for k, v in tops) if tops else "-"
        print(f"{b:<34} {c / elapsed:>10,.1f} {share:>7.1f}%   {top_str}")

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

low_traffic = (xdp_pps is not None and xdp_pps < 500.0)
if xdp_avg_ns is not None:
    if low_traffic and xdp_avg_ns >= 300:
        print(f"  [INFO] Avg latency : {xdp_avg_ns:.0f} ns/pkt (low traffic {xdp_pps:.1f} PPS — cold-cache & CPU C-state wakeups dominate; re-test under load).")
    elif xdp_avg_ns < 300:
        print(f"  [OK]   Avg latency : {xdp_avg_ns:.0f} ns/pkt (normal: <300 ns, moderate: 300-800 ns, high: >800 ns).")
    elif xdp_avg_ns <= 800:
        print(f"  [MOD]  Avg latency : {xdp_avg_ns:.0f} ns/pkt (moderate — higher share of uncached/new-flow Stage 7 scans).")
    else:
        print(f"  [HIGH] Avg latency : {xdp_avg_ns:.0f} ns/pkt (>800 ns — check ALLOW_CACHE_MAX_* eviction, rule order, or SKB mode).")

if stats_total_pkts > 0:
    fast_pct = bucket_cnt["Fast Path (bypass / cache)"] / stats_total_pkts * 100.0
    s7_pct = bucket_cnt["Stage 7 (rule scan / pass)"] / stats_total_pkts * 100.0
    slow_pct = bucket_cnt["Slow Path (RL / ban escalation)"] / stats_total_pkts * 100.0
    if not low_traffic and xdp_avg_ns is not None and fast_pct >= 80.0 and xdp_avg_ns > 300:
        print(f"  [HINT] Path mix    : Fast Path is {fast_pct:.1f}% yet avg latency is {xdp_avg_ns:.0f} ns — check SKB mode or UDP_UNCONN rate checks.")
    elif not low_traffic and s7_pct >= 30.0 and (xdp_avg_ns is None or xdp_avg_ns > 300):
        print(f"  [HINT] Path mix    : Stage 7 accounts for {s7_pct:.1f}% of packets — check ALLOW_CACHE_MAX_* caps, allow_time, or rule ordering.")
    if slow_pct >= 10.0:
        print(f"  [HINT] Slow path   : {slow_pct:.1f}% of packets hit RL/ban escalation — active scan/flood or ban-map contention.")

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
