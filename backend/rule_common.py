"""
SentinalGraph: code shared by all detection rules.

  - reading events from a clean CSV or from PostgreSQL
  - saving alerts to the 'alerts' table
  - checking alerts against the injected attacks of the synthetic data

An alert is a dictionary with at least:
    entity   the user or computer name
    start    first second of the suspicious window
    end      last second of the suspicious window
    score    risk points (0-100)
    reason   one plain sentence that explains the alert
"""
import os
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

COLUMNS = ["time", "src_user", "dst_user", "src_pc", "dst_pc",
           "auth_type", "logon_type", "orientation", "result"]
EVENT_COLUMNS = ["time", "src_user", "src_pc", "dst_pc", "result"]


def is_machine(user: str) -> bool:
    """Computer accounts look like C599$@DOM1: the part before the @ ends with $."""
    return user.split("@")[0].endswith("$")


def drop_machines(events: pd.DataFrame) -> pd.DataFrame:
    machine = events["src_user"].map(is_machine).astype(bool)  # astype keeps an empty input working
    return events[~machine]


def rolling_distinct(times: np.ndarray, values: np.ndarray, window_s: int):
    """
    For every event i: how many DIFFERENT values (users, computers, ...) occur in
    [times[i] - window_s, times[i]]. times must be sorted.
    Returns (distinct_counts, left_index), arrays as long as the input.
    """
    n = len(times)
    distinct = np.zeros(n, dtype=int)
    left_idx = np.zeros(n, dtype=int)
    counts, left = Counter(), 0
    for i in range(n):
        counts[values[i]] += 1
        while times[i] - times[left] > window_s:
            counts[values[left]] -= 1
            if counts[values[left]] == 0:
                del counts[values[left]]
            left += 1
        distinct[i], left_idx[i] = len(counts), left
    return distinct, left_idx


def episodes_from_flags(times: np.ndarray, distinct: np.ndarray, left_idx: np.ndarray,
                        flagged: np.ndarray, window_s: int) -> list:
    """Merge flagged events that belong to the same episode. Each episode: first_idx, last, peak."""
    episodes, cur = [], None
    for i in flagged:
        if cur is not None and times[i] - times[cur["last"]] <= window_s:
            cur["last"] = int(i)
            cur["peak"] = max(cur["peak"], int(distinct[i]))
        else:
            if cur is not None:
                episodes.append(cur)
            cur = {"first_idx": int(left_idx[i]), "last": int(i), "peak": int(distinct[i])}
    if cur is not None:
        episodes.append(cur)
    return episodes


def load_csv(path: Path) -> pd.DataFrame:
    """Read a clean CSV from ingest.py (no header). Only LogOn events are returned."""
    df = pd.read_csv(path, header=None, names=COLUMNS, dtype=str)
    if len(df) and df.iloc[0]["time"].strip().lower() == "time":
        df = df.iloc[1:]
    df["time"] = df["time"].astype("int64")
    return df[df["orientation"] == "LogOn"][EVENT_COLUMNS]


def pg_connect():
    import psycopg2  # imported here so --csv works without it
    return psycopg2.connect(
        host=os.getenv("PGHOST", "localhost"), port=int(os.getenv("PGPORT", "5432")),
        user=os.getenv("PGUSER", "sentinal"), password=os.getenv("PGPASSWORD", "sentinal123"),
        dbname=os.getenv("PGDATABASE", "sentinalgraph"))


def load_db(conn, dataset: str) -> pd.DataFrame:
    with conn.cursor() as cur:
        cur.execute("SELECT time_s, src_user, src_pc, dst_pc, result FROM auth_events "
                    "WHERE dataset = %s AND orientation = 'LogOn'", (dataset,))
        return pd.DataFrame(cur.fetchall(), columns=EVENT_COLUMNS)


def save_alerts(conn, dataset: str, rule: str, entity_type: str, mitre: str, alerts: list) -> None:
    """Replace this rule's alerts for the dataset (so running a rule twice does not double them)."""
    with conn, conn.cursor() as cur:
        cur.execute("DELETE FROM alerts WHERE dataset = %s AND rule = %s", (dataset, rule))
        cur.executemany(
            "INSERT INTO alerts (dataset, rule, entity_type, entity_name, window_start_s, window_end_s, score, reason, mitre) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            [(dataset, rule, entity_type, a["entity"], a["start"], a["end"], a["score"], a["reason"], mitre)
             for a in alerts])


def check_against_labels(alerts: list, labels_path: Path, attack_type: str,
                         group_col: str, slack_s: int = 0) -> None:
    """
    Compare alerts with the injected attacks of one type (synthetic data), counted per attack.
    group_col is the label column that names the attacked entity: 'user' or 'dst_pc'.
    One attack = one entity's cluster of labelled events (clusters over 1 hour apart are separate attacks).
    """
    lab = pd.read_csv(labels_path)
    lab = lab[lab["attack_type"] == attack_type]
    attacks = []
    for entity, g in lab.groupby(group_col):
        times = np.sort(g["time"].to_numpy())
        cuts = np.flatnonzero(np.diff(times) > 3600) + 1
        for chunk in np.split(times, cuts):
            attacks.append((entity, int(chunk[0]), int(chunk[-1])))

    def hit(a, att):
        return a["entity"] == att[0] and a["start"] <= att[2] + slack_s and a["end"] >= att[1] - slack_s

    caught = [att for att in attacks if any(hit(a, att) for a in alerts)]
    false_alarms = [a for a in alerts if not any(hit(a, att) for att in attacks)]
    print(f"\n=== Check against injected '{attack_type}' attacks ===")
    print(f"Attacks injected : {len(attacks)}")
    print(f"Attacks caught   : {len(caught)}")
    print(f"Missed           : {len(attacks) - len(caught)}")
    print(f"False alarms     : {len(false_alarms)}")
    for att in attacks:
        if att not in caught:
            print(f"  missed: {att[0]} between {att[1]}s and {att[2]}s")
    for a in false_alarms[:10]:
        print(f"  false alarm: {a['entity']} at {a['start']}s")


def score_against_labels(alerts: list, labels_path: Path, attack_type: str, group_col: str, slack_s: int = 0):
    """Like check_against_labels but returns (attacks injected, attacks caught) and prints nothing."""
    lab = pd.read_csv(labels_path)
    lab = lab[lab["attack_type"] == attack_type]
    attacks = []
    for entity, g in lab.groupby(group_col):
        times = np.sort(g["time"].to_numpy())
        for chunk in np.split(times, np.flatnonzero(np.diff(times) > 3600) + 1):
            attacks.append((entity, int(chunk[0]), int(chunk[-1])))
    caught = [att for att in attacks
              if any(a["entity"] == att[0] and a["start"] <= att[2] + slack_s and a["end"] >= att[1] - slack_s for a in alerts)]
    return len(attacks), len(caught)