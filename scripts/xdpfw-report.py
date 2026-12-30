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


EVENTS = ("ban_busy", "ban_full", "ban_error", "ban_cancelled", "subnet_full", "subnet_error", "logs_dropped")


def snapshot(fields):
    values = {k: counter(fields[k]) for k in ("bans_active", "ranges_active") if k in fields}
    if "ban_cap_pct" in fields:
        pct = fields["ban_cap_pct"]
        if not re.fullmatch(r"[0-9]{1,20}(?:[.][0-9]+)?", pct):
            raise ValueError
        values["ban_cap_pct"] = float(pct)
    return values


def ranking(title, counts, total, top):
    if not counts:
        return
    print(title)
    for name, count in counts.most_common(top):
        if count:
            print(f"  {name:26} {count:14,}  {100*count/total:6.2f}%")


def summarize(path, start, end, top):
    totals, reasons = Counter(), Counter()
    rules = {"top_allow": Counter(), "top_drop": Counter()}
    families = {"v4": Counter(), "v6": Counter()}
    allowed, passed = Counter(), Counter()
    days = defaultdict(Counter)
    latest, high, last_ts = {}, {}, None
    peak = ban_peak = None
    skipped = windows = incomplete = missing_pass = malformed = 0
    with path.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            marker = line.rfind("[ROLLUP]")
            if marker < 0:
                continue
            # A short O_APPEND write may precede a complete retry without a newline.
            offset = line.rfind("[", 0, marker)
            if offset > 0:
                skipped += 1
                line = line[offset:]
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
                for key in ("subnet_bans", *EVENTS):
                    row[key] = counter(fields.get(key, "0"))
                dur = row["dur_s"]
                if dur > ts:
                    raise ValueError
                gen = counter(fields["policy_generation"]) if "policy_generation" in fields else "?"
                levels = snapshot(fields)
            except (KeyError, ValueError, OverflowError):
                skipped += 1
                continue

            # A malformed optional list must not discard valid independent counters.
            lists = {}
            for key in ("allows", "passes", "drops", *rules):
                try:
                    lists[key] = breakdown(fields.get(key), r"#[0-9]+" if key in rules else r"[A-Z0-9_]+")
                except ValueError:
                    malformed += 1
                    lists[key] = None
            allows, passes, drops = lists["allows"], lists["passes"], lists["drops"]
            windows += 1
            totals.update(row)
            days[local(ts)[:10]].update(row)
            if last_ts is None or ts >= last_ts:
                last_ts, latest = ts, levels
            for key, value in levels.items():
                high[key] = max(high.get(key, 0), value)
            # Either category can be omitted at zero. Old ledgers have neither.
            if (allows is not None and passes is not None and
                    sum(allows.values()) + sum(passes.values()) == row["pass"]):
                allowed.update(allows)
                passed.update(passes)
            else:
                missing_pass += row["pass"]
            if drops is not None and sum(drops.values()) == row["drop"]:
                reasons.update(drops)
            else:
                incomplete += 1
            for key in rules:
                if lists[key]:
                    rules[key].update({f"gen={gen} {name}": n for name, n in lists[key].items()})
            # EtherType counts have their own coverage and need not sum to verdict counts.
            for family, counts in families.items():
                try:
                    accept = counter(fields[family + "_pass"])
                    drop = counter(fields[family + "_drop"])
                except (KeyError, ValueError):
                    continue
                counts["windows"] += 1
                counts["pass"] += accept
                counts["drop"] += drop
            if dur and row["bans_applied"] and (ban_peak is None or row["bans_applied"] / dur > ban_peak[0]):
                ban_peak = row["bans_applied"] / dur, ts - dur, ts
            if dur and row["drop"] and (peak is None or row["drop"] / dur > peak[0]):
                peak = row["drop"] / dur, ts - dur, ts

    print(f"\n{path}   {windows} windows, {totals['dur_s']/3600:.2f} h recorded, {skipped} invalid")
    if malformed:
        print(f"Omitted {malformed} malformed reason or rule lists (totals retained)")
    if not windows:
        return False
    print("Window end       Pass pkt    Pass GiB       Drop pkt    Drop GiB    Bans   Subnets")
    for label, r in sorted(days.items()) + [("Total", totals)]:
        print(f"{label:10} {r['pass']:14,} {r['rx_pass_b']/2**30:11.4f} "
              f"{r['drop']:14,} {r['rx_drop_b']/2**30:11.4f} {r['bans_applied']:7,} {r['subnet_bans']:9,}")
    for family, counts in families.items():
        if counts:
            print(f"IP{family} packets   pass={counts['pass']:,}   drop={counts['drop']:,}   "
                  f"({counts['windows']}/{windows} windows)")
    if peak:
        print(f"Peak drop rate (window mean)  {peak[0]:,.2f} pps   {local(peak[1])} to {local(peak[2])}")
    if ban_peak:
        print(f"Peak applied bans (window mean)  {ban_peak[0]*60:,.2f}/min   {local(ban_peak[1])} to {local(ban_peak[2])}")
    if high:
        print(f"Snapshots at {local(last_ts)} / recorded max (- = omitted)")
        for key, value in high.items():
            unit = "%" if key == "ban_cap_pct" else ""
            last = f"{latest[key]}{unit}" if key in latest else "-"
            print(f"  {key:16} {last} / {value}{unit}")
    print("  ".join(f"{key}={totals[key]}" for key in EVENTS))
    if totals["pass"] and totals["pass"] == missing_pass:
        print(f"Pass detail unavailable for all {missing_pass:,} packets")
    elif totals["pass"]:
        print(f"Recorded pass detail   Allowed {sum(allowed.values()):,}   Passed {sum(passed.values()):,}   "
              f"Unclassified {missing_pass:,} (missing or inconsistent detail)")
    ranking("Top Allowed reasons (% of all pass)", allowed, totals["pass"], top)
    ranking("Top Passed reasons (% of all pass)", passed, totals["pass"], top)
    ranking("Top drop reasons (% of all counted drops)", reasons, totals["drop"], top)
    if incomplete:
        print(f"  Omitted incomplete reason breakdowns for {incomplete} windows (totals retained)")
    print("Recorded rule hits (partial, generation and slot may repeat after restart)")
    for key, counts in rules.items():
        for rule, count in counts.most_common(top):
            print(f"  {key:10} {rule:26} {count:14,}")
    if not any(rules.values()):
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
