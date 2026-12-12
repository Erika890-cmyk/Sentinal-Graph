"""
SentinelGraph, Rule 1: failed-login burst (MITRE ATT&CK T1110, Brute Force).

An alert is raised when one user has THRESHOLD or more failed logins within
WINDOW_S seconds. If a successful login by the same user follows soon after the burst,
the alert gets extra points (the password may have been guessed).

Two ways to run it (from the project folder):

  1. Straight from a clean CSV, no database needed. Good for trying thresholds:
       python backend/rule_failed_login.py --csv data/synthetic_clean/auth_clean.csv
       python backend/rule_failed_login.py --csv data/synthetic_clean/auth_clean.csv --labels data/synthetic/attacks.csv

  2. From PostgreSQL, saving the alerts in the 'alerts' table:
       python backend/rule_failed_login.py --dataset synthetic --labels data/synthetic/attacks.csv
       python backend/rule_failed_login.py --dataset real_sample

Computer accounts (names ending in $ before the @) are skipped unless you use --include-machines.
"""
import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

import rule_common as common

RULE = "failed_login_burst"
MITRE = "T1110"

# ---- settings you can tune ------------------------------------------------------------
THRESHOLD = 20           # failures needed ...
WINDOW_S = 300           # ... within this many seconds
SUCCESS_WITHIN_S = 600   # a success this soon after the burst makes it worse
POINTS = 35              # risk points for a burst
POINTS_SUCCESS_AFTER = 10  # extra points when a success follows (total stays under 100)


def find_bursts(events: pd.DataFrame, threshold=THRESHOLD, window_s=WINDOW_S,
                success_within_s=SUCCESS_WITHIN_S, include_machines=False) -> list:
    """
    events: DataFrame with columns time, src_user, dst_pc, result (LogOn events only).
    Returns a list of alert dictionaries, one per burst.
    """
    ev = events if include_machines else common.drop_machines(events)

    fails = ev[ev["result"] == "Fail"].sort_values(["src_user", "time"], kind="stable")
    success_times = {
        user: np.sort(g["time"].to_numpy())
        for user, g in ev[ev["result"] == "Success"].groupby("src_user", sort=False)
    }

    alerts = []
    for user, g in fails.groupby("src_user", sort=False):
        t = g["time"].to_numpy()
        if len(t) < threshold:
            continue
        # for every failure: how many failures by this user fell in [t - window, t]
        left = np.searchsorted(t, t - window_s, side="left")
        counts = np.arange(len(t)) - left + 1
        flagged = np.flatnonzero(counts >= threshold)
        if flagged.size == 0:
            continue

        # merge flagged failures that belong to the same burst
        episodes, cur = [], None
        for i in flagged:
            if cur is not None and t[i] - t[cur["last"]] <= window_s:
                cur["last"] = i
                cur["peak"] = max(cur["peak"], int(counts[i]))
            else:
                if cur is not None:
                    episodes.append(cur)
                cur = {"first_idx": int(left[i]), "last": int(i), "peak": int(counts[i])}
        episodes.append(cur)

        dst = g["dst_pc"].to_numpy()
        for ep in episodes:
            start, end = int(t[ep["first_idx"]]), int(t[ep["last"]])
            n_fail = ep["last"] - ep["first_idx"] + 1
            n_pcs = len(set(dst[ep["first_idx"]: ep["last"] + 1]))

            success_after = None
            st = success_times.get(user)
            if st is not None:
                j = int(np.searchsorted(st, end, side="right"))
                if j < len(st) and st[j] - end <= success_within_s:
                    success_after = int(st[j] - end)

            score = POINTS + (POINTS_SUCCESS_AFTER if success_after is not None else 0)
            reason = (f"{user} had {n_fail} failed logins in {max(end - start, 1)} seconds "
                      f"(at least {ep['peak']} within {window_s // 60} minutes) "
                      f"on {n_pcs} computer{'s' if n_pcs != 1 else ''}")
            if success_after is not None:
                reason += f", then a successful login {success_after} seconds later. The password may have been guessed."
            else:
                reason += ". No successful login followed."
            alerts.append({"entity": user, "user": user, "start": start, "end": end, "failures": n_fail,
                           "peak": ep["peak"], "computers": n_pcs,
                           "success_after_s": success_after, "score": score, "reason": reason})
    alerts.sort(key=lambda a: a["start"])
    return alerts


def main() -> int:
    ap = argparse.ArgumentParser(description="Rule 1: failed-login burst.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", type=Path, help="clean CSV from ingest.py (no database needed)")
    src.add_argument("--dataset", help="dataset name in PostgreSQL; alerts are saved there")
    ap.add_argument("--labels", type=Path, help="attacks.csv, to check the result (synthetic data)")
    ap.add_argument("--threshold", type=int, default=THRESHOLD)
    ap.add_argument("--window", type=int, default=WINDOW_S, help="window in seconds")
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

    alerts = find_bursts(events, args.threshold, args.window, include_machines=args.include_machines)
    print(f"Events checked: {len(events):,}   Rule: {RULE} ({args.threshold}+ failures in {args.window}s)")
    print(f"Alerts raised : {len(alerts)}")
    for a in alerts[:15]:
        print(f"  [{a['score']:>3}] {a['reason']}")
    if len(alerts) > 15:
        print(f"  ... and {len(alerts) - 15} more")

    if args.labels:
        common.check_against_labels(alerts, args.labels, "brute_force", "user", slack_s=SUCCESS_WITHIN_S)
    if conn is not None:
        common.save_alerts(conn, args.dataset, RULE, "user", MITRE, alerts)
        print(f"\nSaved {len(alerts)} alerts to PostgreSQL (dataset '{args.dataset}').")
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())