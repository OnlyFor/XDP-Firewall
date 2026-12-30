#!/usr/bin/env python3
"""Summarize completed xdpfw ROLLUP windows in local time, one ledger per report."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
import re
import sys


def timestamp(value):
    return datetime.fromisoformat(value).timestamp()


def local(ts):
    return datetime.fromtimestamp(ts).isoformat(sep=" ", timespec="seconds")


def counter(value):
    if not value.isdecimal() or len(value) > 20 or int(value) >= 2**64:
        raise ValueError
    return int(value)


def breakdown(value, pattern):
    counts = {}
    if value:
        for item in value.split(","):
            name, count = item.split(":")
            if not re.fullmatch(pattern, name) or name in counts:
                raise ValueError
            counts[name] = counter(count)
    return counts


def summarize(path, start, end, top):
    totals, reasons, rules = Counter(), Counter(), Counter()
    days = defaultdict(Counter)
    peak = ban_peak = None
    skipped = windows = incomplete = 0
    with path.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if "[ROLLUP]" not in line:
                continue
            try:
                stamp, body = line.split("][ROLLUP] ", 1)
                ts = datetime.strptime(stamp, "[%y-%m-%d %H:%M:%S").timestamp()
                if not start < ts <= end:
                    continue
                tokens = body.split()
                fields = dict(token.split("=", 1) for token in tokens)
                if not line.endswith("\n") or len(fields) != len(tokens):
                    raise ValueError  # interrupted write or concatenated windows
                row = {k: counter(fields[k]) for k in ("dur_s", "pass", "drop", "rx_pass_b", "rx_drop_b", "bans_applied")}
                for key in ("subnet_bans", "subnet_full", "subnet_error", "ban_full", "ban_error", "logs_dropped"):
                    row[key] = counter(fields.get(key, "0"))
                dur = row["dur_s"]
                if dur > ts:
                    raise ValueError
                gen = counter(fields["policy_generation"]) if "policy_generation" in fields else "?"
                drops = breakdown(fields.get("drops"), r"[A-Z0-9_]+")
                hits = breakdown(fields.get("top_drop"), r"#[0-9]+")
            except (KeyError, ValueError, OverflowError):
                skipped += 1
                continue

            windows += 1
            totals.update(row)
            days[local(ts)[:10]].update(row)
            if sum(drops.values()) == row["drop"]:
                reasons.update(drops)
            else:
                incomplete += 1
            rules.update({f"gen={gen} {name}": count for name, count in hits.items()})
            if dur and row["bans_applied"] and (ban_peak is None or row["bans_applied"] / dur > ban_peak[0]):
                ban_peak = row["bans_applied"] / dur, ts - dur, ts
            if dur and row["drop"] and (peak is None or row["drop"] / dur > peak[0]):
                peak = row["drop"] / dur, ts - dur, ts

    print(f"\n{path}   {windows} windows, {totals['dur_s']/3600:.2f} h recorded, {skipped} invalid")
    if not windows:
        return False
    print("Window end       Pass pkt    Pass GiB       Drop pkt    Drop GiB    Bans   Subnets")
    for label, r in sorted(days.items()) + [("Total", totals)]:
        print(f"{label:10} {r['pass']:14,} {r['rx_pass_b']/2**30:11.4f} "
              f"{r['drop']:14,} {r['rx_drop_b']/2**30:11.4f} {r['bans_applied']:7,} {r['subnet_bans']:9,}")
    if peak:
        print(f"Peak drop rate (window mean)  {peak[0]:,.2f} pps   {local(peak[1])} to {local(peak[2])}")
    if ban_peak:
        print(f"Peak applied bans (window mean)  {ban_peak[0]*60:,.2f}/min   {local(ban_peak[1])} to {local(ban_peak[2])}")
    print("  ".join(f"{key}={totals[key]}" for key in ("ban_full", "ban_error", "subnet_full", "subnet_error", "logs_dropped")))
    print("Top drop reasons (% of all counted drops)")
    for reason, count in reasons.most_common(top):
        if not count:
            continue
        print(f"  {reason:26} {count:14,}  {100*count/totals['drop']:6.2f}%")
    if incomplete:
        print(f"  Omitted incomplete reason breakdowns for {incomplete} windows (totals retained)")
    print("Recorded top_drop hits (partial, generation and slot may repeat after restart)")
    for rule, count in rules.most_common(top):
        print(f"  {rule:26} {count:14,}")
    if not rules:
        print("  No rule samples")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", type=Path, help="default /var/lib/xdpfw-state/*/stats.log")
    parser.add_argument("--window", choices=("24h", "7d"), default="24h")
    parser.add_argument("--end", type=timestamp, default=datetime.now().timestamp(), help="ISO date/time for archived logs")
    parser.add_argument("--top", type=int, default=5)
    args = parser.parse_args()
    if args.top < 1:
        parser.error("--top must be positive")
    files = args.files or sorted(Path("/var/lib/xdpfw-state").glob("*/stats.log"))
    if not files:
        parser.error("No stats.log found. Check permissions and stats_rollup_interval.")
    start = args.end - (24 if args.window == "24h" else 168) * 3600
    print(f"ROLLUP window ends in ({local(start)}, {local(args.end)}] local time, whole records")
    found = failed = False
    for path in files:
        try:
            found |= summarize(path, start, args.end, args.top)
        except OSError as exc:
            print(exc, file=sys.stderr)
            failed = True
    return int(failed or not found)


if __name__ == "__main__":
    sys.exit(main())
