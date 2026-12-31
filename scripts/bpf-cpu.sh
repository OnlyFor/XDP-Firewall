#!/usr/bin/env bash
# Measure live XDP-Firewall BPF (xdp_dispatcher / xdp_prog_main, xdpfw_sockops, xdpfw_udp_tx),
# userspace daemon CPU/RSS, BPF map memory, XDP attach mode, per-path traffic
# breakdown (with multi-window NNLS latency estimation), and hardware PMU
# profiling (cycles / instructions / IPC) in one command.
# Temporarily enables kernel.bpf_stats_enabled and restores its prior value on exit.

set -euo pipefail

DURATION=30
ENABLE_PROFILE=1

usage() {
    cat <<'EOF'
Usage: sudo bash scripts/bpf-cpu.sh [OPTIONS] [SECONDS]
   or: sudo xdpfw-cpu [OPTIONS] [SECONDS]

Samples live XDP-Firewall runtime metrics over SECONDS (default: 30):
  - BPF & daemon CPU usage, avg ns/pkt, attach mode, and BPF map memory
  - UDP peer RX gate and active TCP/UDP service bitmap counts when available
  - 4-path traffic breakdown (via BTF + map_stats) with multi-window NNLS ~ns/pkt estimate
  - Hardware PMU profile of xdp_prog_main (insns/pkt, cycles/pkt, IPC) when supported

Options:
  --no-profile   Skip bpftool prog profile (hardware PMU) attachment.
  -h, --help     Show this help message.

Requires root, bpftool, and python3.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --no-profile)
            ENABLE_PROFILE=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *[!0-9]*|"")
            echo "[ERROR] Invalid argument or duration (expected positive integer seconds): $1" >&2
            exit 1
            ;;
        *)
            DURATION="$1"
            if [ "$DURATION" -lt 1 ]; then
                echo "[ERROR] Sampling duration must be >= 1 second." >&2
                exit 1
            fi
            shift
            ;;
    esac
done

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

python3 - "$DURATION" "$SCRIPT_DIR" "$ENABLE_PROFILE" <<'PY'
import json
import os
import re
import struct
import subprocess
import sys
import time

duration = int(sys.argv[1])
script_dir = sys.argv[2]
enable_profile = int(sys.argv[3]) != 0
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
        data = run_bpftool_json(["btf", "dump", "id", str(btf_id), "format", "raw"])
        types = data.get("types", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
        for t in types:
            if isinstance(t, dict) and t.get("kind") == "ENUM" and t.get("name") == "xdp_reason":
                res = {int(v["val"]): v["name"] for v in t.get("values", []) if "val" in v and "name" in v}
                if res:
                    return res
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
    return {}


def extract_cnt_from_cpu_val(val, max_cnt):
    if isinstance(val, dict):
        cnt = val.get("cnt")
        if isinstance(cnt, list):
            return [int(x) for x in cnt]
    if isinstance(val, list) and val:
        raw = bytes(int(x, 0) if isinstance(x, str) else int(x) for x in val)
        n = min(max_cnt, len(raw) // 8) if max_cnt else (len(raw) // 8)
        if n > 0:
            return list(struct.unpack(f"={n}Q", raw[: n * 8]))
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
        or short.endswith("_SOFT")
        or short.startswith("DROP_PORT_SCAN")
        or short.startswith("DROP_ABUSE_STRIKE")
        or short == "DROP_FILTER_BLOCK_FAILED"
    ):
        return "Slow Path (RL / ban escalation)", short
    if (
        short in ("ALLOW_FILTER", "PASS_TCP_ORPHAN_ACK", "PASS_CLOSED_PORT", "DROP_FILTER", "DROP_FILTER_SHIELDED", "DROP_POLICY_SWITCH", "DROP_TCP_NO_SOCK")
        or short.startswith("PASS_DEFAULT_")
    ):
        return "Stage 7 (rule scan / pass)", short
    return "Early Drop (Stage 0-6 / block)", short


def parse_pmu_profile(text):
    if not text:
        return None
    res = {}
    for key in ("run_cnt", "cycles", "instructions"):
        m = re.search(rf"^\s*(\d+)\s+{key}\b", text, re.M)
        if m:
            res[key] = int(m.group(1))
    if res.get("run_cnt", 0) > 0 and "cycles" in res and "instructions" in res:
        return res
    return None


def fit_nnls(X, y):
    """Non-negative least squares via coordinate descent (zero external deps).
    Returns (coeffs, r2) or (None, 0.0) if underdetermined/collinear.
    """
    n = len(y)
    m = len(X[0]) if n else 0
    if m == 0 or n < m + 2:
        return None, 0.0
    # Compute normal equations G = X^T X, b = X^T y
    G = [[0.0] * m for _ in range(m)]
    b = [0.0] * m
    for k in range(n):
        row = X[k]
        yk = y[k]
        for i in range(m):
            ri = row[i]
            if ri:
                b[i] += ri * yk
                for j in range(m):
                    G[i][j] += ri * row[j]
    if any(G[i][i] <= 0.0 for i in range(m)):
        return None, 0.0
    # Eliminate on a copy: each path must retain independent variation
    # after projection on ALL previous paths, including sums of columns.
    residual = [row[:] for row in G]
    for i in range(m):
        pivot = residual[i][i]
        if pivot <= (1 - 0.985 ** 2) * G[i][i]:
            return None, 0.0
        for j in range(i + 1, m):
            scale = residual[j][i] / pivot
            for k in range(i + 1, m):
                residual[j][k] -= scale * residual[i][k]
    c = [0.0] * m
    for _ in range(400):
        max_diff = 0.0
        for i in range(m):
            rhs = b[i]
            for j in range(m):
                if j != i:
                    rhs -= G[i][j] * c[j]
            new_ci = rhs / G[i][i] if rhs > 0.0 else 0.0
            diff = abs(new_ci - c[i])
            if diff > max_diff:
                max_diff = diff
            c[i] = new_ci
        if max_diff < 1e-6:
            break
    else:
        return None, 0.0  # unconverged
    y_mean = sum(y) / n
    ss_tot = sum((yk - y_mean) ** 2 for yk in y)
    ss_res = sum((y[k] - sum(X[k][j] * c[j] for j in range(m))) ** 2 for k in range(n))
    if ss_tot <= 0.0:
        return None, 0.0
    r2 = 1.0 - (ss_res / ss_tot)
    return c, r2


def fmt_mib(b):
    return f"{b / (1024 * 1024):.1f} MiB"


def sum_prog_delta(p_a, p_b, ids):
    d_ns = 0
    d_cnt = 0
    for i in ids:
        if i in p_a and i in p_b:
            d_ns += max(0, p_b[i]["run_time_ns"] - p_a[i]["run_time_ns"])
            d_cnt += max(0, p_b[i]["run_cnt"] - p_a[i]["run_cnt"])
    return d_ns, d_cnt


def xdp_scope(progs):
    mains = sorted(i for i, p in progs.items() if p["name"] == "xdp_prog_main")
    dispatchers = []
    if any(progs[i]["type"] == "ext" for i in mains):
        dispatchers = sorted(i for i, p in progs.items() if p["name"] == "xdp_dispatcher")
    return mains, dispatchers


def shared_map(progs, mains, maps, name):
    # Never pair aggregate program time with a single instance's counters.
    candidates = {m["id"] for m in maps if m.get("name") in (name, name[:15])}
    ids = [candidates.intersection(progs[i]["map_ids"]) for i in mains]
    if ids and len(ids[0]) == 1 and all(row == ids[0] for row in ids):
        return next(iter(ids[0]))
    return None


def array_value(mid, slot, size):
    key = [str(b) for b in struct.pack("=I", slot)]
    entry = run_bpftool_json(["map", "lookup", "id", str(mid), "key", *key])
    if not isinstance(entry, dict):
        return None
    raw = entry.get("value")
    try:
        if isinstance(raw, list) and len(raw) == size:
            return bytes(int(b, 0) if isinstance(b, str) else b for b in raw)
        fmt = entry.get("formatted") or entry
        if isinstance(fmt, dict):
            value = fmt.get("value")
            if size == 4 and isinstance(value, int):
                return struct.pack("=I", value)
            if size == 16384 and isinstance(value, dict):
                words = value.get("word")
                if isinstance(words, list) and len(words) == 2 and all(isinstance(w, list) and len(w) == 1024 for w in words):
                    return struct.pack("=2048Q", *words[0], *words[1])
    except (ValueError, TypeError, struct.error):
        pass
    return None


def outbound_status(progs, mains, maps):
    # Read only the active banks, outside the sampling window. Never walk the peer LRU.
    svc, policy, gate = (shared_map(progs, mains, maps, name)
                         for name in ("map_service_ports", "map_policy", "map_udp_egress_active"))
    if gate:
        enabled = array_value(gate, 0, 4)
        state = "unknown" if enabled is None else ("enabled" if any(enabled) else "disabled")
        print(f"UDP peer RX: {state} (loader gate)")
    if not svc or not policy:
        return
    before = array_value(policy, 0, 4)
    if before is None:
        return
    generation, = struct.unpack("=I", before)
    counts = []
    for proto, base in (("TCP", 2), ("UDP", 0)):
        bits = array_value(svc, base | (generation & 1), 16384)
        if bits is None:
            return
        v4, v6 = (sum(bin(b).count("1") for b in half) for half in (bits[:8192], bits[8192:]))
        counts.append(f"{proto} {v4}/{v6}")
    if before == array_value(policy, 0, 4):
        print(f"Service bits: {', '.join(counts)} (v4/v6, generation {generation})")


def path_deltas(before, after, names):
    if not before or not after or len(before) != len(after):
        return []
    deltas = []
    for idx, (a, b) in enumerate(zip(before, after)):
        if a == b:
            continue
        name = names.get(idx)
        if b < a or not name or name in ("XDP_REASON_NONE", "XDP_REASON_MAX"):
            return []  # Counter reset or unknown layout.
        bucket, short = classify_reason(name)
        deltas.append((bucket, short, b - a))
    return deltas


def estimate_paths(samples):
    # Keep every nonempty column: even a few expensive packets can bias the fit.
    if not samples:
        return {}, None
    totals = [sum(col) for col in zip(*(vec for _, vec in samples))]
    active = [i for i, n in enumerate(totals) if n]
    if len(active) < 2 or sum(totals) < 200 or min(totals[i] for i in active) < 20:
        return {}, None
    X = [[vec[i] for i in active] for _, vec in samples]
    coeffs, r2 = fit_nnls(X, [ns for ns, _ in samples])
    if coeffs is None or r2 < 0.70:
        return {}, None
    estimates = {bucket_order[i]: c for i, c in zip(active, coeffs)
                 if c > 0 and totals[i] >= 0.02 * sum(totals)}
    return estimates, r2


bucket_order = [
    "Fast Path (bypass / cache)",
    "Early Drop (Stage 0-6 / block)",
    "Stage 7 (rule scan / pass)",
    "Slow Path (RL / ban escalation)",
]

pid = find_xdpfw_pid()
mem_total = read_mem_total_bytes()
maps_raw = run_bpftool_json(["map", "show"])
meta = index_progs(run_bpftool_json(["prog", "show"]))
mains, dispatchers = xdp_scope(meta)
stats_map_id = shared_map(meta, mains, maps_raw, "map_stats")
reason_names = load_reason_names(meta[mains[0]]["btf_id"]) if stats_map_id else {}
# BTF includes the array bound. The reasons.h fallback lists only real counters.
max_reason_cnt = next((i for i, name in reason_names.items() if name == "XDP_REASON_MAX"),
                      max(reason_names, default=-1) + 1)
direct = [i for i in mains if meta[i]["type"] != "ext"]
timing_ids = direct + dispatchers
unique_timing = len(direct) == len(mains) or (not direct and len(dispatchers) == 1)

# Resolve BTF and ownership before starting either counter baseline.
p0 = index_progs(run_bpftool_json(["prog", "show"]))
t0 = time.monotonic()
s0 = read_map_stats_cnt(stats_map_id, max_reason_cnt)
u0, _ = read_proc_cpu(pid)
stable = xdp_scope(p0) == (mains, dispatchers)
prev_p = p0
prev_s = s0
sub_samples = []  # list of (d_ns, [cnt_b0, cnt_b1, cnt_b2, cnt_b3])
steps = max(1, duration)
for step in range(1, steps + 1):
    target_t = t0 + step
    rem = target_t - time.monotonic()
    if rem > 0:
        time.sleep(rem)
    cur_p = index_progs(run_bpftool_json(["prog", "show"]))
    t1 = time.monotonic()
    cur_s = read_map_stats_cnt(stats_map_id, max_reason_cnt)
    stable = stable and xdp_scope(cur_p) == (mains, dispatchers)
    if stable and unique_timing:
        w_ns, w_cnt = sum_prog_delta(prev_p, cur_p, timing_ids)
        bvec = [0] * len(bucket_order)
        for bucket, _, delta in path_deltas(prev_s, cur_s, reason_names):
            bvec[bucket_order.index(bucket)] += delta
        # Program and map reads are adjacent but not atomic.
        if w_ns > 0 and w_cnt > 0 and abs(sum(bvec) - w_cnt) <= 0.05 * w_cnt:
            sub_samples.append((float(w_ns), [float(x) for x in bvec]))
    prev_p = cur_p
    prev_s = cur_s

p1 = prev_p
s1 = prev_s
u1, rss_bytes = read_proc_cpu(pid)
maps_raw = run_bpftool_json(["map", "show"])
net_raw = run_bpftool_json(["net", "show"])

# Run optional hardware PMU profile AFTER the clean timing window so fentry/fexit
# VM-Exits on KVM never inflate xdp_dispatcher run_time_ns.
pmu_data = None
if enable_profile and stable and len(mains) == 1:
    pmu_dur = min(3, max(2, duration // 4))
    try:
        pmu_out = subprocess.check_output(
            ["bpftool", "prog", "profile", "id", str(mains[0]), "duration", str(pmu_dur), "cycles", "instructions"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=pmu_dur + 5,
        )
        pmu_data = parse_pmu_profile(pmu_out)
    except Exception:
        pmu_data = None

elapsed = max(t1 - t0, 1e-6)
elapsed_ns = elapsed * 1e9

xdp_main_ids, _ = xdp_scope(p1)
sockops_ids = [i for i, d in p1.items() if d["name"] == "xdpfw_sockops"]
udp_tx_ids = [i for i, d in p1.items() if d["name"] == "xdpfw_udp_tx"]

rows = []
total_core_pct = 0.0
xdp_core_pct = None
xdp_avg_ns = None
xdp_pps = None

if mains and stable and (unique_timing or dispatchers):
    d_ns, d_cnt = sum_prog_delta(p0, p1, timing_ids)
    label = "xdp_prog_main" if not dispatchers else "xdp_dispatcher (incl. xdp_prog_main)"
    if not unique_timing:
        label = "XDP incl. all dispatchers (aggregate)"
    xdp_core_pct = (d_ns / elapsed_ns) * 100.0
    xdp_avg_ns = (d_ns / d_cnt) if d_cnt and unique_timing else None
    xdp_pps = d_cnt / elapsed
    total_core_pct += xdp_core_pct
    rows.append((
        label,
        f"{xdp_pps:,.1f}",
        f"{xdp_avg_ns:,.0f} ns" if xdp_avg_ns is not None else "-",
        xdp_core_pct,
    ))
else:
    rows.append(("xdp_prog_main (unavailable)", "-", "-", 0.0))

if sockops_ids:
    d_ns, d_cnt = sum_prog_delta(p0, p1, sockops_ids)
    core_pct = (d_ns / elapsed_ns) * 100.0
    total_core_pct += core_pct
    rows.append((
        "xdpfw_sockops",
        f"{d_cnt / elapsed:,.1f}",
        f"{d_ns / d_cnt:,.0f} ns" if d_cnt else "-",
        core_pct,
    ))

if udp_tx_ids:
    d_ns, d_cnt = sum_prog_delta(p0, p1, udp_tx_ids)
    core_pct = (d_ns / elapsed_ns) * 100.0
    total_core_pct += core_pct
    rows.append((
        "xdpfw_udp_tx",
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

owned_map_ids = set()
prog_memlock = 0
for i in set(xdp_main_ids + sockops_ids + udp_tx_ids):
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

if stable:
    outbound_status(p1, mains, maps_raw)

if pmu_data:
    pmu_runs = pmu_data["run_cnt"]
    pmu_insns_pkt = pmu_data["instructions"] / pmu_runs
    pmu_cycles_pkt = pmu_data["cycles"] / pmu_runs
    pmu_ipc = pmu_data["instructions"] / pmu_data["cycles"] if pmu_data["cycles"] else 0.0
    print(
        f"PMU (separate {pmu_dur}s) : {pmu_insns_pkt:,.0f} insns/pkt | {pmu_cycles_pkt:,.0f} cycles/pkt"
        f" | IPC {pmu_ipc:.2f} ({pmu_runs:,} runs)"
    )

# Traffic path breakdown + optional multi-window NNLS latency estimation.
bucket_cnt = {b: 0 for b in bucket_order}
bucket_top = {b: {} for b in bucket_order}
stats_total_pkts = 0

if stable:
    for bucket, short, delta in path_deltas(s0, s1, reason_names):
        bucket_cnt[bucket] += delta
        bucket_top[bucket][short] = bucket_top[bucket].get(short, 0) + delta
        stats_total_pkts += delta

est_ns_by_bucket, fit_r2 = estimate_paths(sub_samples) if stable else ({}, None)
if mains and not stable:
    print("  [INFO] XDP program set changed during sampling. Retry for consistent counters.")
elif len(mains) > 1 and not stats_map_id:
    print("  [INFO] No unique shared map_stats. Path breakdown omitted.")

if stats_total_pkts > 0:
    print(f"\n=== Traffic Path Breakdown ({stats_total_pkts:,} packets, {stats_total_pkts / elapsed:,.1f} PPS) ===")
    print(f"{'Path':<34} {'PPS':>9} {'Share':>7} {'Est ns/pkt':>11}   Top Reasons")
    print("-" * 96)
    for b in bucket_order:
        c = bucket_cnt[b]
        share = c / stats_total_pkts * 100.0
        est_str = f"~{est_ns_by_bucket[b]:,.0f} ns" if b in est_ns_by_bucket else "-"
        tops = sorted(bucket_top[b].items(), key=lambda kv: (-kv[1], kv[0]))[:2]
        top_str = ", ".join(f"{k}:{v}" for k, v in tops) if tops else "-"
        print(f"{b:<34} {c / elapsed:>9,.1f} {share:>6.1f}% {est_str:>11}   {top_str}")
    if est_ns_by_bucket:
        print(f"  (NNLS estimate from {len(sub_samples)} matched windows, R^2={fit_r2:.2f}.)")
    elif not unique_timing:
        print("  (Dispatcher timing cannot be attributed to this traffic mix.)")
    else:
        print("  (No independent path estimate. Avg Time covers the entire traffic mix.)")

# Health assessment & actionable diagnostics (tuned for personal <=1 Gbps VPS hosts).
print("\n=== Health Assessment (<=1 Gbps VPS reference) ===")

all_driver = bool(attached) and all("driver" in mode for _, mode in attached)
skb_hint = "" if all_driver else ", SKB mode"

if stable and not unique_timing and not dispatchers:
    print("  [INFO] XDP CPU     : missing dispatcher accounting for ext programs.")
elif stable and dispatchers and not unique_timing:
    print("  [INFO] XDP CPU     : aggregate includes all dispatchers, possibly unrelated programs.")
elif xdp_core_pct is None:
    print("  [WARN] XDP CPU     : program unavailable or changed during sampling.")
elif xdp_core_pct < 2.0:
    print(f"  [OK]   XDP CPU     : {xdp_core_pct:.3f}% of 1 core (normal: <2%, moderate: 2-10%, high: >10%).")
elif xdp_core_pct <= 10.0:
    print(f"  [MOD]  XDP CPU     : {xdp_core_pct:.3f}% of 1 core (moderate; normal for 1G bursts or active scans).")
else:
    print(f"  [HIGH] XDP CPU     : {xdp_core_pct:.3f}% of 1 core (>10% — check for floods{skb_hint}, or uncached Stage 7 traffic).")

low_pps = 500.0
low_traffic = (xdp_pps is not None and xdp_pps < low_pps) or (xdp_core_pct is not None and xdp_core_pct < 1.0)
if xdp_avg_ns is not None:
    if low_traffic and xdp_avg_ns >= 300:
        print(f"  [INFO] Avg latency : {xdp_avg_ns:.0f} ns/pkt (low load: {xdp_pps:.1f} PPS, {xdp_core_pct:.3f}% of 1 core — cold caches or VM scheduling may dominate; re-test under heavier load).")
    elif xdp_avg_ns < 300:
        print(f"  [OK]   Avg latency : {xdp_avg_ns:.0f} ns/pkt (normal: <300 ns, moderate: 300-800 ns, high: >800 ns).")
    elif xdp_avg_ns <= 800:
        print(f"  [MOD]  Avg latency : {xdp_avg_ns:.0f} ns/pkt (moderate — higher share of uncached/new-flow Stage 7 scans).")
    else:
        lat_tail = "" if all_driver else ", or SKB mode"
        print(f"  [HIGH] Avg latency : {xdp_avg_ns:.0f} ns/pkt (>800 ns — check ALLOW_CACHE_MAX_* eviction, rule order{lat_tail}).")

if pmu_data:
    if pmu_ipc < 0.30 and pmu_runs / pmu_dur < low_pps:
        print(f"  [INFO] PMU profile : {pmu_insns_pkt:,.0f} insns/pkt, IPC {pmu_ipc:.2f} (low PMU sample rate, cold caches or wakeups may contribute).")
    elif pmu_ipc >= 0.80:
        print(f"  [OK]   PMU profile : {pmu_insns_pkt:,.0f} insns/pkt, IPC {pmu_ipc:.2f} (higher instruction throughput).")
    else:
        print(f"  [MOD]  PMU profile : {pmu_insns_pkt:,.0f} insns/pkt, IPC {pmu_ipc:.2f} (under load check for cache or memory stalls).")

if stats_total_pkts > 0 and unique_timing:
    fast_pct = bucket_cnt["Fast Path (bypass / cache)"] / stats_total_pkts * 100.0
    s7_pct = bucket_cnt["Stage 7 (rule scan / pass)"] / stats_total_pkts * 100.0
    slow_pct = bucket_cnt["Slow Path (RL / ban escalation)"] / stats_total_pkts * 100.0
    if not low_traffic and xdp_avg_ns is not None and fast_pct >= 80.0 and xdp_avg_ns > 300:
        fast_cause = "UDP_UNCONN rate checks or host cache contention" if all_driver else "SKB mode or UDP_UNCONN rate checks"
        print(f"  [HINT] Path mix    : Fast Path is {fast_pct:.1f}% yet avg latency is {xdp_avg_ns:.0f} ns — check {fast_cause}.")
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

if stable and dispatchers and unique_timing:
    print("  [INFO] Accounting  : xdp_prog_main runs under libxdp (ext), so kernel bills its runtime to xdp_dispatcher.")
PY
