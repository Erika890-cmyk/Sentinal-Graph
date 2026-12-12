"""
SentinelGraph, Rule 4: off-hours activity (MITRE ATT&CK T1078, Valid Accounts).

An alert is raised on a USER who suddenly makes many successful logins during the night
(hours 00:00-05:00 on the data's clock), far more than that same user normally does at night.

Conditions (all must hold, per user and per day):
  1. at least MIN_EVENTS successful logins within WINDOW_S seconds, inside the night hours, AND
  2. that burst is at least RATIO times the user's usual night burst (median over their OTHER days,
     days without night logins count as 0).

A few night logins are normal (people work late), so one or two events never trigger it.

Run from the project folder:
    python backend/rule_off_hours.py --csv data/synthetic_clean/auth_clean.csv --labels data/synthetic/attacks.csv
    python backend/rule_off_hours.py --dataset synthetic --labels data/synthetic/attacks.csv

NOTE: time in the data is "seconds since the start". The synthetic data starts at midnight.
The real LANL data does not say what clock time second 0 is, so use --offset-hours to shift it
if you know it (or treat real-data results as a demo only).
"""
import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

import rule_common as common

RULE = "off_hours"
MITRE = "T1078"

NIGHT_START_H = 0      # night begins at this hour ...
NIGHT_END_H = 5        # ... and ends before this hour
WINDOW_S = 1800        # burst window: 30 minutes
MIN_EVENTS = 5         # logins needed in the window
RATIO = 1.5            # times the user's usual night burst on other days
POINTS = 20


def find_off_hours(events: pd.DataFrame, night_start=NIGHT_START_H, night_end=NIGHT_END_H,
                   window_s=WINDOW_S, min_events=MIN_EVENTS, ratio=RATIO,
                   offset_s=0, include_machines=False) -> list:
    """events: DataFrame with time, src_user, result (LogOn events). Returns alert dictionaries."""
    ev = events if include_machines else common.drop_machines(events)
    ev = ev[ev["result"] == "Success"]
    if ev.empty:
        return []
    ev = ev.assign(t=ev["time"].astype("int64") + int(offset_s))
    hour = (ev["t"] % 86400) // 3600
    night = ev[(hour >= night_start) & (hour < night_end)].sort_values(["src_user", "t"], kind="stable")

    n_days = int(ev["t"].max() // 86400) + 1
    alerts = []
    for user, g in night.groupby("src_user", sort=False):
        t = g["t"].to_numpy()
        left = np.searchsorted(t, t - window_s, side="right")
        count = np.arange(len(t)) - left + 1                # logins in the 30 minutes up to each event
        day = t // 86400
        peaks = {}                                           # day -> (best count, index of that event)
        for i in range(len(t)):
            if day[i] not in peaks or count[i] > peaks[day[i]][0]:
                peaks[day[i]] = (int(count[i]), i)
        for d, (peak, i) in sorted(peaks.items()):
            if peak < min_events:
                continue
            others = [p for dd, (p, _) in peaks.items() if dd != d]
            others += [0] * max(n_days - 1 - len(others), 0)     # days with no night logins count as 0
            usual = int(np.median(others)) if others else 0
            if peak < ratio * usual:
                continue
            start, end = int(t[left[i]]) - int(offset_s), int(t[i]) - int(offset_s)
            reason = (f"{user} made {peak} logins within {window_s // 60} minutes during the night "
                      f"(hours {night_start:02d}:00-{night_end:02d}:00, second {start} to {end}). "
                      f"On other nights this user's usual burst is {usual}.")
            alerts.append({"entity": user, "user": user, "start": start, "end": end,
                           "peak": peak, "usual": usual, "score": POINTS, "reason": reason})
    alerts.sort(key=lambda a: a["start"])
    return alerts


def main() -> int:
    ap = argparse.ArgumentParser(description="Rule 4: off-hours activity.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", type=Path, help="clean CSV from ingest.py (no database needed)")
    src.add_argument("--dataset", help="dataset name in PostgreSQL; alerts are saved there")
    ap.add_argument("--labels", type=Path, help="attacks.csv, to check the result (synthetic data)")
    ap.add_argument("--min-events", type=int, default=MIN_EVENTS)
    ap.add_argument("--window", type=int, default=WINDOW_S)
    ap.add_argument("--ratio", type=float, default=RATIO)
    ap.add_argument("--offset-hours", type=float, default=0.0, help="clock hour of second 0 in the data")
    ap.add_argument("--include-machines", action="store_true")
    args = ap.parse_args()

    conn = None
    if args.csv:
        if not args.csv.exists():
            print(f"File not found: {args.csv}", file=sys.stderr)
            return 1
        events = common.load_csv(args.csv)
    else:
        try:
            conn = common.pg_connect()
        except Exception as e:
            print(f"Cannot connect to PostgreSQL. Is 'docker compose up -d' running?\n{e}", file=sys.stderr)
            return 1
        events = common.load_db(conn, args.dataset)

    alerts = find_off_hours(events, window_s=args.window, min_events=args.min_events, ratio=args.ratio,
                            offset_s=int(args.offset_hours * 3600), include_machines=args.include_machines)
    print(f"Events checked: {len(events):,}   Rule: {RULE} ({args.min_events}+ night logins in {args.window}s)")
    print(f"Alerts raised : {len(alerts)}")
    for a in alerts[:15]:
        print(f"  [{a['score']:>3}] {a['reason']}")
    if len(alerts) > 15:
        print(f"  ... and {len(alerts) - 15} more")
    if args.labels:
        common.check_against_labels(alerts, args.labels, "off_hours", "user")
    if conn is not None:
        common.save_alerts(conn, args.dataset, RULE, "user", MITRE, alerts)
        print(f"\nSaved {len(alerts)} alerts to PostgreSQL (dataset '{args.dataset}').")
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())