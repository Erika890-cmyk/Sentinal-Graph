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
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd

RULE = "failed_login_burst"
MITRE = "T1110"
COLUMNS = ["time", "src_user", "dst_user", "src_pc", "dst_pc",
           "auth_type", "logon_type", "orientation", "result"]

# ---- settings you can tune ------------------------------------------------------------
THRESHOLD = 20           # failures needed ...
WINDOW_S = 300           # ... within this many seconds
SUCCESS_WITHIN_S = 600   # a success this soon after the burst makes it worse
POINTS = 35              # risk points for a burst
POINTS_SUCCESS_AFTER = 10  # extra points when a success follows (total stays under 100)


def is_machine(user: str) -> bool:
    return user.split("@")[0].endswith("$")


def find_bursts(events: pd.DataFrame, threshold=THRESHOLD, window_s=WINDOW_S,
                success_within_s=SUCCESS_WITHIN_S, include_machines=False) -> list:
    """
    events: DataFrame with columns time, src_user, dst_pc, result (LogOn events only).
    Returns a list of alert dictionaries, one per burst.
    """
    ev = events
    if not include_machines:
        machine = ev["src_user"].map(is_machine).astype(bool)  # astype keeps an empty input working
        ev = ev[~machine]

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
            alerts.append({"user": user, "start": start, "end": end, "failures": n_fail,
                           "peak": ep["peak"], "computers": n_pcs,
                           "success_after_s": success_after, "score": score, "reason": reason})
    alerts.sort(key=lambda a: a["start"])
    return alerts


def check_against_labels(alerts: list, labels_path: Path, attack_type="brute_force") -> None:
    """Compare alerts with the injected attacks (synthetic data only), counted per attack."""
    lab = pd.read_csv(labels_path)
    lab = lab[lab["attack_type"] == attack_type]
    # one injected attack = one user's cluster of events (clusters more than 1 hour apart are separate attacks)
    attacks = []
    for user, g in lab.groupby("user"):
        times = np.sort(g["time"].to_numpy())
        cuts = np.flatnonzero(np.diff(times) > 3600) + 1
        for chunk in np.split(times, cuts):
            attacks.append((user, int(chunk[0]), int(chunk[-1])))

    def hit(a, att):
        return a["user"] == att[0] and a["start"] <= att[2] + SUCCESS_WITHIN_S and a["end"] >= att[1]

    caught = [att for att in attacks if any(hit(a, att) for a in alerts)]
    false_alarms = [a for a in alerts if not any(hit(a, att) for att in attacks)]
    print(f"\n=== Check against injected '{attack_type}' attacks ===")
    print(f"Attacks injected : {len(attacks)}")
    print(f"Attacks caught   : {len(caught)}")
    print(f"Missed           : {len(attacks) - len(caught)}")
    print(f"False alarms     : {len(false_alarms)}")
    for att in attacks:
        if att not in caught:
            print(f"  missed: user {att[0]} between {att[1]}s and {att[2]}s")
    for a in false_alarms[:10]:
        print(f"  false alarm: {a['user']} {a['failures']} failures at {a['start']}s")


def load_csv(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path, header=None, names=COLUMNS, dtype=str)
    if len(df) and df.iloc[0]["time"].strip().lower() == "time":
        df = df.iloc[1:]
    df["time"] = df["time"].astype("int64")
    return df[df["orientation"] == "LogOn"][["time", "src_user", "dst_pc", "result"]]


def pg_connect():
    import psycopg2  # imported here so --csv works without it
    return psycopg2.connect(
        host=os.getenv("PGHOST", "localhost"), port=int(os.getenv("PGPORT", "5432")),
        user=os.getenv("PGUSER", "sentinal"), password=os.getenv("PGPASSWORD", "sentinal123"),
        dbname=os.getenv("PGDATABASE", "sentinalgraph"))


def load_db(conn, dataset: str) -> pd.DataFrame:
    with conn.cursor() as cur:
        cur.execute("SELECT time_s, src_user, dst_pc, result FROM auth_events "
                    "WHERE dataset = %s AND orientation = 'LogOn'", (dataset,))
        return pd.DataFrame(cur.fetchall(), columns=["time", "src_user", "dst_pc", "result"])


def save_alerts(conn, dataset: str, alerts: list) -> None:
    with conn, conn.cursor() as cur:
        cur.execute("DELETE FROM alerts WHERE dataset = %s AND rule = %s", (dataset, RULE))
        cur.executemany(
            "INSERT INTO alerts (dataset, rule, entity_type, entity_name, window_start_s, window_end_s, score, reason, mitre) "
            "VALUES (%s, %s, 'user', %s, %s, %s, %s, %s, %s)",
            [(dataset, RULE, a["user"], a["start"], a["end"], a["score"], a["reason"], MITRE) for a in alerts])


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
        events = load_csv(args.csv)
    else:
        try:
            conn = pg_connect()
        except Exception as e:
            print(f"Cannot connect to PostgreSQL. Is 'docker compose up -d' running?\n{e}", file=sys.stderr)
            return 1
        events = load_db(conn, args.dataset)

    alerts = find_bursts(events, args.threshold, args.window, include_machines=args.include_machines)
    print(f"Events checked: {len(events):,}   Rule: {RULE} ({args.threshold}+ failures in {args.window}s)")
    print(f"Alerts raised : {len(alerts)}")
    for a in alerts[:15]:
        print(f"  [{a['score']:>3}] {a['reason']}")
    if len(alerts) > 15:
        print(f"  ... and {len(alerts) - 15} more")

    if args.labels:
        check_against_labels(alerts, args.labels)
    if conn is not None:
        save_alerts(conn, args.dataset, alerts)
        print(f"\nSaved {len(alerts)} alerts to PostgreSQL (dataset '{args.dataset}').")
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())