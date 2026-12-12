"""
SentinelGraph, Rule 2: shared device (MITRE ATT&CK T1078, Valid Accounts).

An alert is raised on a COMPUTER when it is used by an unusually large number of different
users within a short time. That can mean the machine is compromised, or that stolen accounts
are being used from one place.

Normal shared servers have many users all the time, so the rule has two conditions:
  1. at least THRESHOLD different users within WINDOW_S seconds, AND
  2. at least RATIO times what this computer normally has. 'Normally' is the 25th percentile of
     its own history, so a short attack cannot raise its own baseline.

Run from the project folder:
    python backend/rule_shared_device.py --csv data/synthetic_clean/auth_clean.csv --labels data/synthetic/attacks.csv
    python backend/rule_shared_device.py --dataset synthetic --labels data/synthetic/attacks.csv
    python backend/rule_shared_device.py --dataset real_sample

Only successful LogOn events of normal user accounts are counted (computer accounts ending in $
are skipped unless you use --include-machines).
"""
import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

import rule_common as common

RULE = "shared_device"
MITRE = "T1078"

# ---- settings you can tune ------------------------------------------------------------
THRESHOLD = 20      # different users needed ...
WINDOW_S = 3600     # ... within this many seconds
RATIO = 3.0         # ... and at least this many times the computer's usual level
POINTS = 25         # risk points for a shared-device alert


rolling_distinct = common.rolling_distinct  # shared with the other rules


def find_shared_devices(events: pd.DataFrame, threshold=THRESHOLD, window_s=WINDOW_S,
                        ratio=RATIO, include_machines=False) -> list:
    """
    events: DataFrame with columns time, src_user, dst_pc, result (LogOn events only).
    Returns a list of alert dictionaries, one per episode on one computer.
    """
    ev = events if include_machines else common.drop_machines(events)
    ev = ev[ev["result"] == "Success"].sort_values(["dst_pc", "time"], kind="stable")

    alerts = []
    for pc, g in ev.groupby("dst_pc", sort=False):
        t = g["time"].to_numpy()
        u = g["src_user"].to_numpy()
        if len(np.unique(u)) < threshold:
            continue
        distinct, left = common.rolling_distinct(t, u, window_s)
        usual = float(np.percentile(distinct, 25))         # this computer's normal level
        flagged = np.flatnonzero((distinct >= threshold) & (distinct >= ratio * usual))
        if flagged.size == 0:
            continue

        episodes = common.episodes_from_flags(t, distinct, left, flagged, window_s)

        for ep in episodes:
            start, end = int(t[ep["first_idx"]]), int(t[ep["last"]])
            users_in_episode = len(set(u[ep["first_idx"]: ep["last"] + 1]))
            reason = (f"Computer {pc} was used by {users_in_episode} different users between second {start} "
                      f"and second {end} (up to {ep['peak']} within {window_s // 60} minutes). "
                      f"This computer's normal level is about {usual:.0f} in that time.")
            alerts.append({"entity": pc, "computer": pc, "start": start, "end": end,"users": users_in_episode, "peak": ep["peak"], "usual": usual,"score": POINTS, "reason": reason})
    alerts.sort(key=lambda a: a["start"])
    return alerts


def main() -> int:
    ap = argparse.ArgumentParser(description="Rule 2: shared device.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", type=Path, help="clean CSV from ingest.py (no database needed)")
    src.add_argument("--dataset", help="dataset name in PostgreSQL; alerts are saved there")
    ap.add_argument("--labels", type=Path, help="attacks.csv, to check the result (synthetic data)")
    ap.add_argument("--threshold", type=int, default=THRESHOLD, help="different users needed")
    ap.add_argument("--window", type=int, default=WINDOW_S, help="window in seconds")
    ap.add_argument("--ratio", type=float, default=RATIO, help="times the computer's usual level")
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

    alerts = find_shared_devices(events, args.threshold, args.window, args.ratio, args.include_machines)
    print(f"Events checked: {len(events):,}   Rule: {RULE} ({args.threshold}+ users in {args.window}s, "
          f"{args.ratio:g}x usual)")
    print(f"Alerts raised : {len(alerts)}")
    for a in alerts[:15]:
        print(f"  [{a['score']:>3}] {a['reason']}")
    if len(alerts) > 15:
        print(f"  ... and {len(alerts) - 15} more")

    if args.labels:
        common.check_against_labels(alerts, args.labels, "shared_device", "dst_pc")
    if conn is not None:
        common.save_alerts(conn, args.dataset, RULE, "computer", MITRE, alerts)
        print(f"\nSaved {len(alerts)} alerts to PostgreSQL (dataset '{args.dataset}').")
        conn.close()
    return 0
if __name__ == "__main__":
    sys.exit(main())
