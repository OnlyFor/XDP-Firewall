#!/usr/bin/env python3
"""Rootless checks for trace decoding and archived ROLLUP reports."""

from pathlib import Path
import runpy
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
    table = runpy.run_path(str(root / "scripts/reason_table.py"))
    rows = run(exe, "--test-paths").splitlines()
    assert len(rows) == len(table["REASONS"])
    for i, (_, _, label, path_id, _) in enumerate(table["entries"], 1):
        assert rows[i - 1] == f'{i} {label} {table["PATHS"][path_id]}'
    run(sys.executable, "scripts/reason_table.py", tmp)
    out = run(exe)
    assert "lookup=tcp-no-owner" in out
    assert "PEER active TCP 192.0.2.1:443 -> 192.0.2.2:80 cookie=23 owner=23" in out
    assert "state=1->7 cookie=23 owner=0" in out
    run(exe, "--tcp-peer", "--ip", "2001:db8::1", "--help")
    run(exe, "--drops", "--ip", "192.0.2.0/24,::1", "--ip", "::ffff:192.0.2.2/128", "--help")
    for value in ("", ",::1", "::1,", "::1,,::2", "::/129", "::/-1", "::ffff:1.2.3.4/95",
                  "192.0.2.1/33", "192.0.2.1/", "192.0.2.1/+1", "192.0.2.1/24/1", "::1,invalid"):
        run(exe, "--tcp-peer", "--ip", value, "--help", ok=False)
    run(exe, "--ip", "::1", ok=False)
    run(exe, "--tcp-peer", "--drops", "--help", ok=False)
    assert "TCP 192.0.2.1:443 -> 192.0.2.2:80 flags=0x12[SA]" in out
    assert "UDP [::1]:53 -> [::2]:1234" in out
    assert "first-fragment TCP" in out and "first-fragment UDP" in out
    assert "192.0.2.1 -> 192.0.2.2 truncated" in out
    assert "eth=0x0800 truncated" in out and "flags=0x12[SA] truncated" in out
    assert "::1 -> ::2 truncated" in out
    assert "::1 -> ::2 fragment" in out
    assert "1048576+" in out and out.count("|") == 16
    run(exe, "--per-cpu", "--help")
    assert "0 4 66.67% 2500 ns 1.000%" in " ".join(out.split())
    assert "2 2 33.33% 1000 ns 0.200%" in " ".join(out.split())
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
    assert "IPv4 packets" not in out and "IPv6 packets" not in out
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

    # Out-of-order snapshots, omitted zero fields and old/new pass breakdowns.
    path.write_text(
        f"[26-12-27 11:59:00][ROLLUP] dur_s=5 {common} allows=OUTBOUND:6 passes=TCP_ORPHAN_ACK:2 "
        "ban_cap_pct=0.3 ban_busy=2 ban_cancelled=1 v4_pass=3 v4_drop=0 v6_pass=1 v6_drop=13 "
        "policy_generation=2 top_allow=#3:6\n"
        f"[26-12-27 11:00:00][ROLLUP] dur_s=5 {common} allows=ALLOW_CACHE:8 ranges_active=4 "
        "ban_cap_pct=1.1 ban_busy=1 ban_cancelled=3 v4_pass=4 v4_drop=1 v6_pass=0 v6_drop=0 "
        "policy_generation=3 top_allow=#3:8\n"
        f"[26-12-27 10:00:00][ROLLUP] dur_s=5 {common} passes=CLOSED_PORT:8 v4_pass=0 v4_drop=0\n"
        f"[26-12-27 09:00:00][ROLLUP] dur_s=5 {common} allows=BAD_SUM:7 v4_pass=7 v6_pass=oops v6_drop=9\n"
        f"[26-12-27 08:00:00][ROLLUP] dur_s=5 {common}\n"
    )
    out = " ".join(run(*cmd).split())
    assert "Allowed 14 Passed 10 Unclassified 16" in out and "BAD_SUM" not in out
    assert "OUTBOUND 6 15.00%" in out and "CLOSED_PORT 8 20.00%" in out
    assert "bans_active 99 / 99" in out and "ranges_active - / 4" in out
    assert "ban_cap_pct 0.3% / 1.1%" in out and "ban_busy=3" in out and "ban_cancelled=4" in out
    assert "IPv4 packets pass=7 drop=1 (3/5 windows)" in out
    assert "v6_pass=1" in out and "partial aggregates" in out
    assert "IPv6 packets pass=1 drop=13 (2/5 windows)" in out
    assert "top_allow gen=2 #3 6" in out and "top_allow gen=3 #3 8" in out
    assert "top_drop gen=2 #3 2" in out and "top_drop gen=? #3 6" in out
    assert "OUTBOUND" not in run(*cmd, "--top", "1")

    # Retry after every possible short write, including a cut inside the timestamp.
    record = f"{stamp}dur_s=2 {common}\n"
    cuts = len(record) - 1
    path.write_text("".join(record[:i] + record for i in range(1, len(record))))
    out = " ".join(run(*cmd).split())
    assert f"{cuts} windows" in out and f"{cuts} invalid" in out
    assert f"Total {8*cuts:,} {cuts:.4f} {10*cuts:,}" in out

    path.write_text(f"[26-12-26 10:00:00][ROLLUP] dur_s=1 pass=1{stamp}dur_s=2 {common}\n"
                    f"{stamp}dur_s=3 {common} allows=OUTBOUND:bad top_allow=#1:bad\n"
                    f"{stamp}dur_s=3 {common} allows=ALLOW_CACHE:8\n")
    out = " ".join(run(*cmd).split())
    assert "3 windows" in out and "Total 24 3.0000 30 0.0000 9 0" in out
    assert "Allowed 8 Passed 0 Unclassified 16" in out and "top_drop gen=? #3 6" in out
    assert "top_allow" not in out and "malformed" in out

    assert "0 invalid" in run(*cmd, "--end", "2026-12-28T11:10", ok=False)

    # Peak windows differ. Only complete breakdowns contribute to Other.
    base = common.split(" drops=")[0]
    path.write_text(
        f"{stamp}dur_s=1 {base} drops=ARP_FILTER:5,NDP_FILTER:2,L3_NOT_MY_IP:1,L3_MCAST_BCAST:1,TCP_BAD_SYN:1\n"
        f"{stamp}dur_s=2 {base} drops=ARP_FILTER:4,BLOCK_MAP:5,FILTER_DROP:1 subnet_bans=2\n"
        f"{stamp}dur_s=0 {base} drops=BLOCK_MAP:10\n"
        f"{stamp}dur_s=1 {base} drops=ARP_FILTER:2 policy_generation=oops top_drop=#2:3 "
        "ban_busy=-1 ban_cap_pct=X ranges_active=9 subnet_bans=? logs_dropped=4\n"
        f"{stamp}dur_s=1 {base}\n"
    )
    out = " ".join(run(*cmd, "--top", "1").split())
    assert "5 windows" in out and "0 invalid" in out and "Total 40 5.0000 50 0.0000 15 2" in out
    assert run(sys.executable, Path(tmp) / "xdpfw-report", *cmd[2:]) == run(*cmd)
    assert "Background 13 (26.00%) Other 17 (34.00%) Unclassified 20" in out
    assert "Peak drop rate (window mean) 10.00 pps" in out and "Reasons ARP_FILTER=5 Whole window" in out
    assert "Peak other drop rate (window mean) 3.00 pps" in out
    assert "Reasons BLOCK_MAP=5 Whole window bans_applied=3 subnet_bans=2" in out
    assert "partial aggregates" in out and "top_drop gen=? #2 3" in out
    assert "ranges_active - / 9" in out and "logs_dropped=4" in out
    path.write_text(f"{stamp}dur_s=1 {base} drops=BLOCK_MAP:bad\n")
    out = " ".join(run(*cmd).split())
    assert "subnet_bans=? drop=0.000 Mbit/s" in out
    assert "Reasons unavailable" in out and "Unclassified 10" in out and "Peak other" not in out

    # Offline xdpfw-recovery.py checks (plain + .gz, all 4 buckets, --proto, --steady-only).
    import gzip
    rec_log1 = Path(tmp) / "xdpfw.log.1.gz"
    rec_log2 = Path(tmp) / "xdpfw.log"
    with gzip.open(rec_log1, "wt", encoding="utf-8") as gz:
        gz.write(
            "[27-01-02 15:24:10][1] Attached XDP program to interface 'eth0' using mode 'DRV/native'.\n"
            "[27-01-02 15:24:15][0] [FILTER 41] Dropped UDP packet '1.1.1.1:443' => '2.2.2.2:50000' (IP PPS => 1, IP BPS => 100, Flow PPS => 1, Flow BPS => 100, Filter Block Time => 0, Filter Allow Time => 0, length => 100)... [udp-no-grant]\n"
            "[27-01-02 15:24:18][0] [OUTBOUND] Passed UDP packet '1.1.1.1:443' => '2.2.2.2:50000' (Allow IP Time => 0 [unconn], length => 100)...\n"
            "[27-01-02 15:24:20][0] [FILTER 41] Dropped TCP packet '8.8.8.8:443' => '2.2.2.2:46658' (IP PPS => 1, IP BPS => 742, Flow PPS => 1, Flow BPS => 742, Filter Block Time => 0, Filter Allow Time => 0, length => 742)... [tcp-no-owner]\n"
        )
    rec_log2.write_text(
        "[27-01-02 15:24:30][0] [OUTBOUND] Passed TCP packet '8.8.8.8:443' => '2.2.2.2:49999' (Allow IP Time => 60, length => 74)...\n"
        "[27-01-02 15:25:00][0] [FILTER 41] Dropped TCP packet '8.8.8.8:443' => '2.2.2.2:49999' (IP PPS => 1, IP BPS => 78, Flow PPS => 1, Flow BPS => 78, Filter Block Time => 0, Filter Allow Time => 0, length => 78)... [tcp-no-owner]\n"
        "[27-01-02 15:30:00][0] [FILTER 41] Dropped TCP packet '9.9.9.9:443' => '2.2.2.2:51111' (IP PPS => 1, IP BPS => 78, Flow PPS => 1, Flow BPS => 78, Filter Block Time => 0, Filter Allow Time => 0, length => 78)... [tcp-no-owner]\n"
    )
    rec_cmd = (sys.executable, root / "scripts/xdpfw-recovery.py")
    rout = run(*rec_cmd, str(rec_log1), str(rec_log2))
    assert "XDP attach events: 1" in rout
    assert "[1] Same 4-tuple DROP -> recovery (1):" in rout and "1.1.1.1:443 => 2.2.2.2:50000" in rout
    assert "[2] Same peer DROP -> OUTBOUND on new local port (1):" in rout and "ok_dst=2.2.2.2:49999" in rout
    assert "[3] Same 4-tuple OUTBOUND -> DROP (1," in rout and "8.8.8.8:443 => 2.2.2.2:49999" in rout
    assert "[4] Unrecovered [tcp-no-owner]/[udp-no-grant]: post-restart=1, steady=1" in rout
    rout_steady = run(*rec_cmd, "--steady-only", "--proto", "tcp", str(rec_log1), str(rec_log2))
    assert "1.1.1.1:443" not in rout_steady and "post-restart=0, steady=1" in rout_steady and "9.9.9.9:443" in rout_steady
print("Observation checks passed")
