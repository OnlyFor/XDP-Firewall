#!/usr/bin/env python3
"""Offline TCP/UDP outbound drop & recovery analyzer for XDP-Firewall event logs.

Reads /var/log/xdpfw.log (or explicit plain / .gz log files) without requiring a
running daemon and classifies:
  1. Same 4-tuple DROP -> OUTBOUND/ALLOW recovery (e.g. UDP udp-no-grant TX resume);
  2. Same remote peer DROP -> OUTBOUND on a new local port (e.g. TCP reconnect);
  3. Same 4-tuple OUTBOUND -> DROP (typically late packets after local close);
  4. Unrecovered [tcp-no-owner] / [udp-no-grant] drops split by post-restart vs steady-state.
"""

import argparse
import gzip
import re
import sys
from collections import defaultdict
from datetime import datetime

TS_RE = re.compile(r"^\[(\d\d-\d\d-\d\d \d\d:\d\d:\d\d)\]")
ATTACH_RE = re.compile(r"Attached XDP program to interface")
OUT_RE = re.compile(r"\[OUTBOUND\] Passed (TCP|UDP) packet '([^']+)' => '([^']+)'")
FILT_RE = re.compile(
    r"\[FILTER (\d+)\] (Dropped|Allowed) (TCP|UDP) packet '([^']+)' => '([^']+)'"
    r".*?(?:\[(tcp-no-owner|udp-no-grant|no-sock)\])?$"
)


def parse_ts(text):
    return datetime.strptime(text, "%y-%m-%d %H:%M:%S")


def open_log(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="xdpfw-recovery",
        description="Analyze TCP/UDP drop-then-recovery and [tcp-no-owner]/[udp-no-grant] events in xdpfw.log.",
    )
    parser.add_argument(
        "files",
        nargs="*",
        default=["/var/log/xdpfw.log"],
        help="Log file(s) to scan in chronological order (.gz supported; default: /var/log/xdpfw.log)",
    )
    parser.add_argument(
        "-w",
        "--window",
        type=int,
        default=120,
        metavar="SEC",
        help="Seconds after 'Attached XDP program' treated as post-restart window (default: 120)",
    )
    parser.add_argument(
        "-n",
        "--limit",
        type=int,
        default=30,
        metavar="N",
        help="Maximum rows shown per section, 0 for unlimited (default: 30)",
    )
    parser.add_argument(
        "--proto",
        choices=("all", "tcp", "udp"),
        default="all",
        help="Filter by protocol (default: all)",
    )
    parser.add_argument(
        "--steady-only",
        action="store_true",
        help="Hide events occurring within the post-restart window",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    want_proto = None if args.proto == "all" else args.proto.upper()
    window_sec = max(0, args.window)

    restarts = []
    flow_events = defaultdict(list)
    peer_events = defaultdict(list)
    readable = 0

    for path in args.files:
        try:
            fh = open_log(path)
        except OSError as exc:
            print(f"[WARN] cannot open {path}: {exc}", file=sys.stderr)
            continue
        readable += 1
        with fh:
            for line in fh:
                m = TS_RE.match(line)
                if not m:
                    continue
                ts = parse_ts(m.group(1))
                if ATTACH_RE.search(line):
                    restarts.append(ts)
                    continue
                mo = OUT_RE.search(line)
                if mo:
                    proto, src, dst = mo.group(1), mo.group(2), mo.group(3)
                    if want_proto and proto != want_proto:
                        continue
                    flow_events[(proto, src, dst)].append((ts, "OUTBOUND", ""))
                    peer_events[(proto, src)].append((ts, "OUTBOUND", dst, ""))
                    continue
                mf = FILT_RE.search(line)
                if mf:
                    fid, act, proto, src, dst, tag = mf.groups()
                    if want_proto and proto != want_proto:
                        continue
                    kind = "DROP" if act == "Dropped" else "ALLOW"
                    tag = tag or f"F{fid}"
                    flow_events[(proto, src, dst)].append((ts, kind, tag))
                    peer_events[(proto, src)].append((ts, kind, dst, tag))

    if readable == 0:
        return 1

    restarts.sort()

    def since_restart(ts):
        prev = None
        for r in restarts:
            if r <= ts:
                prev = r
            else:
                break
        if prev is None:
            return None
        return int((ts - prev).total_seconds())

    def is_post_restart(ts):
        dt = since_restart(ts)
        return dt is not None and dt <= window_sec

    def fmt_phase(ts):
        dt = since_restart(ts)
        if dt is None:
            return "before-attach"
        if dt <= window_sec:
            return f"post-restart +{dt}s"
        return f"steady (+{dt}s)"

    def trim(items):
        ordered = sorted(items, key=lambda x: x[0])
        if args.limit > 0 and len(ordered) > args.limit:
            return ordered[-args.limit:]
        return ordered

    same_tuple_recover = []
    out_then_drop = []
    tagged_drop_only = []

    for (proto, src, dst), evs in flow_events.items():
        evs.sort(key=lambda e: e[0])
        first_drop = next((e for e in evs if e[1] == "DROP"), None)
        first_out = next((e for e in evs if e[1] == "OUTBOUND"), None)
        if not first_drop:
            continue
        if args.steady_only and is_post_restart(first_drop[0]):
            continue
        after_pass = next(
            (e for e in evs if e[0] >= first_drop[0] and e[1] in ("OUTBOUND", "ALLOW")),
            None,
        )
        drops = [e for e in evs if e[1] == "DROP"]
        tags = sorted(set(e[2] for e in drops))
        if after_pass:
            gap = int((after_pass[0] - first_drop[0]).total_seconds())
            same_tuple_recover.append(
                (first_drop[0], proto, src, dst, len(drops), gap, ",".join(tags), after_pass[1])
            )
        elif first_out and first_out[0] < first_drop[0]:
            gap = int((first_drop[0] - first_out[0]).total_seconds())
            out_then_drop.append(
                (first_drop[0], proto, src, dst, len(drops), gap, ",".join(tags))
            )
        elif any(t in ("tcp-no-owner", "udp-no-grant") for t in tags):
            dur = int((drops[-1][0] - drops[0][0]).total_seconds())
            tagged_drop_only.append(
                (first_drop[0], proto, src, dst, len(drops), dur, ",".join(tags))
            )

    peer_reconnect = []
    for (proto, src), evs in peer_events.items():
        evs.sort(key=lambda e: e[0])
        drops = [e for e in evs if e[1] == "DROP" and e[3] in ("tcp-no-owner", "udp-no-grant")]
        if not drops:
            continue
        d0 = drops[0]
        if args.steady_only and is_post_restart(d0[0]):
            continue
        rec = next(
            (e for e in evs if e[0] >= d0[0] and e[1] == "OUTBOUND" and e[2] != d0[2]),
            None,
        )
        if rec:
            gap = int((rec[0] - d0[0]).total_seconds())
            peer_reconnect.append((d0[0], proto, src, d0[2], rec[2], len(drops), gap, d0[3]))

    steady_only = [x for x in tagged_drop_only if not is_post_restart(x[0])]
    post_only = [x for x in tagged_drop_only if is_post_restart(x[0])]

    print(f"=== XDP-Firewall TCP/UDP Drop & Recovery Report (restart window={window_sec}s, proto={args.proto}) ===")
    print(f"Files: {', '.join(args.files)}")
    print(f"XDP attach events: {len(restarts)}")
    for r in restarts[-5:]:
        print(f"  - {r.strftime('%y-%m-%d %H:%M:%S')}")

    print(f"\n[1] Same 4-tuple DROP -> recovery ({len(same_tuple_recover)}):")
    for ts, proto, src, dst, n, gap, tags, how in trim(same_tuple_recover):
        print(f"  {ts.strftime('%H:%M:%S')} [{fmt_phase(ts):<18}] {proto:<3} {src} => {dst}  drops={n} -> {how} (+{gap}s) [{tags}]")

    print(f"\n[2] Same peer DROP -> OUTBOUND on new local port ({len(peer_reconnect)}):")
    for ts, proto, src, d_dst, r_dst, n, gap, tag in trim(peer_reconnect):
        print(f"  {ts.strftime('%H:%M:%S')} [{fmt_phase(ts):<18}] {proto:<3} {src}  drop_dst={d_dst} -> ok_dst={r_dst}  drops={n} (+{gap}s) [{tag}]")

    print(f"\n[3] Same 4-tuple OUTBOUND -> DROP ({len(out_then_drop)}, typically post-close late packets):")
    for ts, proto, src, dst, n, gap, tags in trim(out_then_drop):
        print(f"  {ts.strftime('%H:%M:%S')} [{fmt_phase(ts):<18}] {proto:<3} {src} => {dst}  drops={n} (after OUTBOUND +{gap}s) [{tags}]")

    print(f"\n[4] Unrecovered [tcp-no-owner]/[udp-no-grant]: post-restart={len(post_only)}, steady={len(steady_only)}")
    if post_only and not args.steady_only:
        print("  -- Post-restart window:")
        for ts, proto, src, dst, n, dur, tags in trim(post_only):
            print(f"    {ts.strftime('%H:%M:%S')} [{fmt_phase(ts):<18}] {proto:<3} {src} => {dst}  drops={n} span={dur}s [{tags}]")
    if steady_only:
        print("  -- Steady-state (review):")
        for ts, proto, src, dst, n, dur, tags in trim(steady_only):
            print(f"    {ts.strftime('%H:%M:%S')} [{fmt_phase(ts):<18}] {proto:<3} {src} => {dst}  drops={n} span={dur}s [{tags}]")

    return 0


if __name__ == "__main__":
    sys.exit(main())
