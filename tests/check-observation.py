#!/usr/bin/env python3
"""Rootless checks for trace decoding and archived ROLLUP reports."""

from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]


def run(*cmd, ok=True):
    result = subprocess.run(cmd, capture_output=True, text=True, cwd=root)
    assert (result.returncode == 0) == ok, (cmd, result.stderr)
    return result.stdout


with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "trace-test"
    run("clang", "-Isrc", "-Wall", "-Wextra", "tests/trace.c", "-lbpf", "-o", exe)
    out = run(exe)
    assert "TCP 192.0.2.1:443 -> 192.0.2.2:80 flags=0x12[SA]" in out
    assert "UDP [::1]:53 -> [::2]:1234" in out
    assert "::1 -> ::2 fragment" in out
    assert "1048576+" in out and out.count("|") == 16
    for args in [("--reason", "invalid"), ("--hist", "bad"), ("--drops", "--reason", "OUTBOUND"),
                 ("--btf", "vmlinux"), ("--top", "-1"), ("--drops", "-n", "-1"), ("10", "20")]:
        run(exe, *args, ok=False)

    path = Path(tmp) / "stats.log"
    common = "pass=8 drop=10 rx_pass_b=1073741824 rx_drop_b=42 bans_active=99 bans_applied=3 drops=BLOCK_MAP:8,FILTER_DROP:2 top_drop=#3:2"
    path.write_text(
        f"[26-12-26 12:00:00][ROLLUP] dur_s=600 {common}\n"
        f"[26-12-27 11:00:00][ROLLUP] dur_s=5 {common} policy_generation=1 subnet_bans=2\n"
        f"[26-12-27 12:00:00][ROLLUP] dur_s=0 {common} policy_generation=2\n"
        f"[26-12-27 12:00:01][ROLLUP] dur_s=1 {common}\n"
        "[26-12-27 11:10:00][ROLLUP] pass=2\n"
    )
    cmd = (sys.executable, "scripts/xdpfw-report.py", path, "--end", "2026-12-27T12:00")
    out = run(*cmd)
    assert "2 windows" in out and "1 invalid" in out and "2.00 pps" in out
    assert "gen=1 #3" in out and "gen=2 #3" in out and "80.00%" in out
    assert "Total 16 2.0000 20 0.0000 6 2" in " ".join(out.split())
    out = run(*cmd, "--window", "7d")
    assert "3 windows" in out and "gen=? #3" in out
    with path.open("a") as stream:
        stamp = "[26-12-27 11:10:00][ROLLUP] "
        for invalid in ("dur_s=-1", "dur_s=1 pass=8", "dur_s=18446744073709551616"):
            stream.write(f"{stamp}{invalid} {common}\n")
        stream.write(f"{stamp}dur_s=1 {common.replace('drop=10', 'drop=9')}\n")
        stream.write(f"{stamp}dur_s=2 {common}")
    out = run(*cmd)
    assert "3 windows" in out and "5 invalid" in out and "totals retained" in out
    run(*cmd, "--top", "0", ok=False)
    run(*cmd, "--end", "2020-01-01", ok=False)
print("Observation checks passed")
