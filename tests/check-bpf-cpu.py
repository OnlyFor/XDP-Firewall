"""Exercise the embedded report without root, sysctl writes or live BPF programs."""
import contextlib
import io
import json
from pathlib import Path
import sys
from unittest.mock import patch

script = Path(__file__).resolve().parents[1] / "scripts/bpf-cpu.sh"
body = script.read_text().split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]


def report(windows, owners=(10,), dispatchers=0, mismatch=False, reload=False):
    step = -2  # metadata, then baseline
    profile = []

    def output(cmd, **kwargs):
        nonlocal step
        if cmd[0] == "pidof":
            return ""
        if cmd[1] == "prog":
            profile.append(step)
            return "20 run_cnt\n200 cycles\n100 instructions"
        op = cmd[2:4]
        if op == ["map", "show"]:
            return json.dumps([dict(id=i, name="map_stats") for i in set(owners)])
        if op == ["prog", "show"]:
            step += 1
            cnt = sum(a + b for a, b in windows[:max(0, step)])
            ns = sum(100*a + 300*b for a, b in windows[:max(0, step)])
            progs = [dict(id=i + (50 if reload and step > 0 else 1), name="xdp_prog_main",
                          type="ext" if dispatchers else "xdp", map_ids=[owner])
                     for i, owner in enumerate(owners)]
            progs += [dict(id=i+100, name="xdp_dispatcher") for i in range(dispatchers)]
            progs[-1].update(run_time_ns=ns, run_cnt=cnt * (2 if mismatch else 1))
            return json.dumps(progs)
        if op == ["map", "dump"]:
            a, b = (sum(row[i] for row in windows[:step]) for i in range(2))
            return json.dumps([{"values": [{"value": {"cnt": [0, a, 0, 0, b]}}]}])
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
assert "6.00s window" in text and "~100 ns" in text and "~300 ns" in text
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
print("BPF CPU report checks passed.")
