"""Exercise the embedded report without root, sysctl writes or live BPF programs."""
import contextlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

script = Path(__file__).resolve().parents[1] / "scripts/bpf-cpu.sh"


def report(windows, owners=(10,), dispatchers=0, mismatch=False, reload=False, layout=None, pmu_runs=20, udp_tx=False, script=script):
    body = script.read_text().split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    step = -2  # metadata, then baseline
    profile = []

    def output(cmd, **kwargs):
        nonlocal step
        if cmd[0] == "pidof":
            return ""
        if cmd[1] == "prog":
            profile.append(step)
            return f"{pmu_runs} run_cnt\n{pmu_runs*10} cycles\n{pmu_runs} instructions"
        op = cmd[2:4]
        if op == ["map", "show"]:
            return json.dumps([dict(id=i, name="map_stats") for i in set(owners)])
        if op == ["btf", "dump"]:
            names = ["NONE", "ALLOW_CACHE", "ALLOW_OUTBOUND", "ALLOW_OUTBOUND_UNCONN", "ALLOW_FILTER", "MAX"]
            values = [dict(val=i, name="XDP_REASON_" + name) for i, name in enumerate(names)]
            return json.dumps(
                {"types": [dict(kind="ENUM", name="xdp_reason", values=values)]})
        if op == ["prog", "show"]:
            step += 1
            cnt = sum(a + b for a, b in windows[:max(0, step)])
            ns = sum(100*a + 300*b for a, b in windows[:max(0, step)])
            progs = [dict(id=i + (50 if reload and step > 0 else 1), name="xdp_prog_main",
                          type="ext" if dispatchers else "xdp", map_ids=[owner], btf_id=1 if layout else None)
                     for i, owner in enumerate(owners)]
            progs += [dict(id=i+100, name="xdp_dispatcher") for i in range(dispatchers)]
            progs[-1].update(run_time_ns=ns, run_cnt=cnt * (2 if mismatch else 1))
            if udp_tx:
                progs.append(dict(id=200, name="xdpfw_udp_tx", type="cgroup_skb",
                                  map_ids=[], bytes_memlock=4096,
                                  run_time_ns=max(0, step) * 20000, run_cnt=max(0, step) * 100))
                progs.append(dict(progs[-1], id=201, name="xdpfw_udp_rx"))
                progs.append(dict(progs[-1], id=202, name="xdpfw_udp_new", type="cgroup_sock"))
            return json.dumps(progs)
        if op == ["map", "dump"]:
            a, b = (sum(row[i] for row in windows[:step]) for i in range(2))
            # Two CPUs, with ban_busy changing just past the last reason counter.
            values = []
            for cnt in ([0, a, 0, 0, 0], [0, 0, 0, 0, b]):
                val = dict(cnt=cnt, ban_busy=step)
                if layout == "raw":
                    val = [hex(x) for x in struct.pack("=6Q", *cnt, step)]
                values.append(dict(value=val))
            entry = {"values": values}
            return json.dumps([{"formatted": entry} if layout == "formatted" else entry])
        assert op == ["net", "show"]
        return "[]"

    out = io.StringIO()
    env = {}
    with patch.object(sys, "argv", ["-", str(len(windows)), str(script.parent), "1"]), \
         patch("subprocess.check_output", output), patch("time.sleep"), \
         patch("time.monotonic", lambda: float(step)), contextlib.redirect_stdout(out):
        exec(compile(body, str(script), "exec"), env)
    assert profile == ([len(windows)] if len(owners) == 1 and not reload else [])
    return out.getvalue(), env


mix = [(100, 0), (0, 100), (200, 0), (0, 200), (100, 100), (200, 100)]
text, env = report(mix)
assert env["classify_reason"]("XDP_REASON_DROP_UDP_UNCONN_SOFT")[0] == env["bucket_order"][3]
assert env["classify_reason"]("XDP_REASON_ALLOW_OUTBOUND_UNCONN")[0] == env["bucket_order"][0]
assert not env["path_deltas"]([0, 0], [0, 1], {1: "XDP_REASON_UNKNOWN_FUTURE"})
with tempfile.TemporaryDirectory() as tmp:
    subprocess.run([sys.executable, script.with_name("reason_table.py"), tmp], check=True)
    installed, embedded = report(mix, script=Path(tmp) / "xdpfw-cpu")
    assert installed == text and embedded["reason_names"] == env["reason_names"]
    assert embedded["paths"] == env["paths"] and embedded["reasons"] == env["reasons"]
assert "6.00s window" in text and "~100 ns" in text and "~300 ns" in text
assert env["max_reason_cnt"] == max(env["reason_names"]) + 1  # reasons.h has no sentinel
for layout in ("raw", "formatted"):
    result, btf = report(mix, layout=layout)
    assert btf["max_reason_cnt"] == 5 and result == text
# PMU samples are independent of the main window (2 s here).
assert "[MOD]  PMU profile" in report(mix, pmu_runs=1000)[0]
assert "[INFO] PMU profile" in report([(2000, 0)] * 6)[0]
assert "NNLS estimate" in report(mix, (10, 10))[0]
assert "NNLS estimate" in report(mix, dispatchers=1)[0]
assert "Path Breakdown" not in report(mix, (10, 11))[0]
for kwargs in (dict(dispatchers=2), dict(mismatch=True), dict(reload=True)):
    assert "NNLS estimate" not in report(mix, **kwargs)[0]
for rows in ([(100, 0)] * 6, [(100, 1)] * 6, [(100, 100)] * 6):
    assert "NNLS estimate" not in report(rows)[0]

# Pairwise checks miss C=A+B even with an apparently perfect fit.
X = [[a, b, a+b] for a, b in mix]
assert env["fit_nnls"](X, [400*a + 500*b for a, b in mix])[0] is None
estimate = env["estimate_paths"]
assert not estimate([(100*a+300*b+10000, [a, b, 1, 0]) for a, b in mix])[0]
assert not env["path_deltas"]([0, 10], [0, 1], {1: "XDP_REASON_ALLOW_CACHE"})
tx_text, tx_env = report(mix, udp_tx=True)
assert "xdpfw_udp_tx" in tx_text and "200 ns" in tx_text and tx_env["prog_memlock"] >= 3 * 4096
assert "xdpfw_udp_rx" in tx_text and "xdpfw_udp_new" in tx_text
# Distinguish loaded TX programs from the RX gate and read only the selected banks.
def status(layout, switch=False, shared=True):
    maps = [dict(id=i, name=name[:15]) for i, name in enumerate(
        ("map_policy", "map_service_ports", "map_udp_egress_active"), 1)]
    progs = {1: dict(map_ids=[1, 2, 3]), 2: dict(map_ids=[1, 2, 3] if shared else [4, 5, 6])}
    reads = []
    def lookup(args):
        mid, slot = int(args[3]), int.from_bytes(bytes(map(int, args[5:])), sys.byteorder)
        assert args[:3] == ["map", "lookup", "id"]
        if not layout:
            return []
        if mid == 2:
            assert slot in (1, 3)
            words = [[0] * 1024 for _ in range(2)]
            words[0][-1] = 1 << 63
            words[1][0] = slot
            value = {"word": words}
            raw = struct.pack("=2048Q", *words[0], *words[1])
        else:
            value = 0 if mid == 3 else 1 + int(switch and mid in reads)
            raw = struct.pack("=I", value)
        reads.append(mid)
        return {"formatted": {"value": value}} if layout == "formatted" else {"value": list(map(hex, raw))}
    result = io.StringIO()
    with patch.dict(env, run_bpftool_json=lookup), contextlib.redirect_stdout(result):
        env["outbound_status"](progs, [1, 2], maps)
    return result.getvalue()

for layout in ("raw", "formatted"):
    snapshot = status(layout)
    assert "UDP peer RX: disabled" in snapshot and "TCP 1/2, UDP 1/1" in snapshot
    assert "Service bits" not in status(layout, switch=True)
    assert not status(layout, shared=False)
assert "UDP peer RX: unknown" in status(None)
print("BPF CPU report checks passed.")
