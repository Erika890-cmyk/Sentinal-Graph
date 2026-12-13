"""
SentinalGraph, Rule 3: lateral movement (MITRE ATT&CK T1021, Remote Services).

An alert is raised on a USER who logs in to many different computers in a short time,
the way an attacker moves from machine to machine after getting in.

Two conditions must both hold:
  1. at least THRESHOLD different computers within WINDOW_S seconds, AND
  2. at least RATIO times that user's own normal level (25th percentile of their history),
     so an administrator who always reaches many computers is not flagged for normal work.

Only successful logins from one computer to a DIFFERENT computer are counted
(a login on your own computer is not movement). Computer accounts (ending in $) are skipped
unless you use --include-machines.

Run from the project folder:
    python backend/rule_lateral_movement.py --csv data/synthetic_clean/auth_clean.csv --labels data/synthetic/attacks.csv
    python backend/rule_lateral_movement.py --dataset synthetic --labels data/synthetic/attacks.csv
    python backend/rule_lateral_movement.py --dataset real_sample

History of the threshold: it started at 12, tuned on one synthetic dataset. On 6 other datasets (different
random seeds) it missed some attackers. Any value from 5 to 9 caught all 56 attackers in 7 datasets with
0 false alarms (the "3x the user's own usual level" condition does most of the protecting), so 8, the middle
of that safe range, is the default. Check it again on real data.
"""
import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

import rule_common as common

RULE = "lateral_movement"
MITRE = "T1021"

# ---- settings you can tune ------------------------------------------------------------
THRESHOLD = 8      # different computers needed ...
WINDOW_S = 900     # ... within this many seconds (15 minutes)
RATIO = 3.0        # ... and at least this many times the user's own normal level
POINTS = 30        # risk points for a lateral-movement alert


def find_lateral_movement(events: pd.DataFrame, threshold=THRESHOLD, window_s=WINDOW_S,
                          ratio=RATIO, include_machines=False) -> list:
    """
    events: DataFrame with columns time, src_user, src_pc, dst_pc, result (LogOn events only).
    If there is no src_pc column, every successful login is counted.
    Returns a list of alert dictionaries, one per episode of one user.
    """
    ev = events if include_machines else common.drop_machines(events)
    ev = ev[ev["result"] == "Success"]
    if "src_pc" in ev.columns:
        ev = ev[ev["src_pc"] != ev["dst_pc"]]           # moving to ANOTHER computer
    ev = ev.sort_values(["src_user", "time"], kind="stable")

    alerts = []
    for user, g in ev.groupby("src_user", sort=False):
        t = g["time"].to_numpy()
        d = g["dst_pc"].to_numpy()
        if len(np.unique(d)) < threshold:
            continue
        distinct, left = common.rolling_distinct(t, d, window_s)
        usual = float(np.percentile(distinct, 25))        # this user's normal level
        flagged = np.flatnonzero((distinct >= threshold) & (distinct >= ratio * usual))
        if flagged.size == 0:
            continue

        for ep in common.episodes_from_flags(t, distinct, left, flagged, window_s):
            start, end = int(t[ep["first_idx"]]), int(t[ep["last"]])
            n_pcs = len(set(d[ep["first_idx"]: ep["last"] + 1]))
            minutes = max(end - start, 1) / 60
            reason = (f"{user} logged in to {n_pcs} different computers in {minutes:.0f} minutes "
                      f"(second {start} to {end}; up to {ep['peak']} within {window_s // 60} minutes). "
                      f"This user normally reaches about {usual:.0f} in that time.")
            alerts.append({"entity": user, "user": user, "start": start, "end": end,
                           "computers": n_pcs, "peak": ep["peak"], "usual": usual,
                           "score": POINTS, "reason": reason})
    alerts.sort(key=lambda a: a["start"])
    return alerts


def main() -> int:
    ap = argparse.ArgumentParser(description="Rule 3: lateral movement.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", type=Path, help="clean CSV from ingest.py (no database needed)")
    src.add_argument("--dataset", help="dataset name in PostgreSQL; alerts are saved there")
    ap.add_argument("--labels", type=Path, help="attacks.csv, to check the result (synthetic data)")
    ap.add_argument("--threshold", type=int, default=THRESHOLD, help="different computers needed")
    ap.add_argument("--window", type=int, default=WINDOW_S, help="window in seconds")
    ap.add_argument("--ratio", type=float, default=RATIO, help="times the user's own normal level")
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

    alerts = find_lateral_movement(events, args.threshold, args.window, args.ratio, args.include_machines)
    print(f"Events checked: {len(events):,}   Rule: {RULE} ({args.threshold}+ computers in {args.window}s, "
          f"{args.ratio:g}x usual)")
    print(f"Alerts raised : {len(alerts)}")
    for a in alerts[:15]:
        print(f"  [{a['score']:>3}] {a['reason']}")
    if len(alerts) > 15:
        print(f"  ... and {len(alerts) - 15} more")

    if args.labels:
        common.check_against_labels(alerts, args.labels, "lateral_movement", "user")
    if conn is not None:
        common.save_alerts(conn, args.dataset, RULE, "user", MITRE, alerts)
        print(f"\nSaved {len(alerts)} alerts to PostgreSQL (dataset '{args.dataset}').")
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())