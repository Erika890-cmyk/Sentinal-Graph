"""
SentinelGraph: combined risk score (0-100) per incident.

Each rule gives points. Alerts about the same entity (user or computer) that are close in time
(within GAP_S seconds of each other) are merged into ONE incident. The incident score is the sum of
the points of the DIFFERENT rules that fired (a rule counts once), capped at 100.

    Low    0-24     one weak signal (off-hours alone = 20)
    Medium 25-44    one rule (shared device 25, lateral movement 30, failed-login burst 35)
    High   45-100   a failed-login burst followed by a success (45), or two or more rules on one entity

Run from the project folder:
    python backend/risk_score.py --csv data/synthetic_clean/auth_clean.csv --labels data/synthetic/attacks.csv
    python backend/risk_score.py --dataset synthetic      # also saves incidents into PostgreSQL table 'incidents'
"""
import argparse
import sys
from pathlib import Path

import pandas as pd

import rule_common as common
import rule_failed_login
import rule_lateral_movement
import rule_off_hours
import rule_shared_device

GAP_S = 6 * 3600          # alerts of one entity closer than this belong to the same incident
HIGH, MEDIUM = 45, 25


def level(score: int) -> str:
    return "High" if score >= HIGH else "Medium" if score >= MEDIUM else "Low"


def run_all_rules(events: pd.DataFrame, with_ml: bool = False) -> list:
    """Run the four rules (and, with with_ml=True, add the Isolation Forest as a supporting signal)."""
    out = []
    for module, finder, etype in [
        (rule_failed_login, rule_failed_login.find_bursts, "user"),
        (rule_lateral_movement, rule_lateral_movement.find_lateral_movement, "user"),
        (rule_off_hours, rule_off_hours.find_off_hours, "user"),
        (rule_shared_device, rule_shared_device.find_shared_devices, "computer"),
    ]:
        for a in finder(events):
            # older rule files only had "user" / "computer" keys: accept both
            entity = a.get("entity") or a.get("user") or a.get("computer")
            out.append({**a, "entity": entity, "rule": module.RULE, "entity_type": etype, "mitre": module.MITRE})
    if with_ml:
        import ml_anomaly
        scored = ml_anomaly.score_windows(ml_anomaly.build_features(events))
        out += ml_anomaly.support_alerts(scored, out)
    return out


def combine(alerts: list, gap_s: int = GAP_S) -> list:
    """Merge alerts into incidents and score them. Returns incidents, highest score first."""
    incidents = []
    by_entity = {}
    for a in alerts:
        by_entity.setdefault((a["entity_type"], a["entity"]), []).append(a)
    for (etype, entity), group in by_entity.items():
        group.sort(key=lambda a: a["start"])
        current = None
        for a in group:
            if current is None or a["start"] - current["end"] > gap_s:
                current = {"entity_type": etype, "entity": entity, "start": a["start"], "end": a["end"], "alerts": []}
                incidents.append(current)
            current["alerts"].append(a)
            current["end"] = max(current["end"], a["end"])
    for inc in incidents:
        best = {}                                    # a rule counts once: keep its highest score
        for a in inc["alerts"]:
            if a["rule"] not in best or a["score"] > best[a["rule"]]["score"]:
                best[a["rule"]] = a
        inc["rules"] = sorted(best)
        inc["mitre"] = sorted({a["mitre"] for a in best.values() if a.get("mitre")})
        inc["score"] = min(100, sum(a["score"] for a in best.values()))
        inc["level"] = level(inc["score"])
        inc["reasons"] = [best[r]["reason"] for r in inc["rules"]]
    incidents.sort(key=lambda i: (-i["score"], i["start"]))
    return incidents


def save_incidents(conn, dataset: str, incidents: list) -> None:
    with conn, conn.cursor() as cur:
        cur.execute("""CREATE TABLE IF NOT EXISTS incidents (
            id BIGSERIAL PRIMARY KEY, dataset TEXT NOT NULL, entity_type TEXT NOT NULL, entity_name TEXT NOT NULL,
            window_start_s BIGINT, window_end_s BIGINT, score INTEGER NOT NULL, level TEXT NOT NULL,
            rules TEXT NOT NULL, mitre TEXT, reasons TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now())""")
        cur.execute("DELETE FROM incidents WHERE dataset = %s", (dataset,))
        cur.executemany(
            "INSERT INTO incidents (dataset, entity_type, entity_name, window_start_s, window_end_s, score, level, rules, mitre, reasons) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            [(dataset, i["entity_type"], i["entity"], i["start"], i["end"], i["score"], i["level"],
              ",".join(i["rules"]), ",".join(i["mitre"]), "\n".join(i["reasons"])) for i in incidents])


def check_against_labels(incidents: list, labels_path: Path) -> None:
    """How do the injected attacks score? (an attack = one entity's cluster of labelled events)"""
    import numpy as np
    lab = pd.read_csv(labels_path)
    lab["entity"] = lab.apply(lambda r: r["dst_pc"] if r["attack_type"] == "shared_device" else r["user"], axis=1)
    rows = []
    for (atype, entity), g in lab.groupby(["attack_type", "entity"]):
        times = np.sort(g["time"].to_numpy())
        for chunk in np.split(times, np.flatnonzero(np.diff(times) > 3600) + 1):
            hits = [i for i in incidents if i["entity"] == entity and i["start"] <= chunk[-1] + 600 and i["end"] >= chunk[0] - 600]
            best = max(hits, key=lambda i: i["score"]) if hits else None
            rows.append((atype, entity, best["score"] if best else 0, best["level"] if best else "none"))
    df = pd.DataFrame(rows, columns=["attack_type", "entity", "score", "level"])
    print("\n=== Injected attacks: score per attack type ===")
    print(df.groupby("attack_type").agg(attacks=("score", "size"), min_score=("score", "min"), max_score=("score", "max")).to_string())
    print(f"\nAttacks with an incident: {(df.score > 0).sum()} of {len(df)}")
    attacked = set(df.entity)
    extra = [i for i in incidents if i["entity"] not in attacked]
    print(f"Incidents on entities that were NOT attacked: {len(extra)}")
    for i in extra[:10]:
        print(f"  {i['entity']} score {i['score']} {i['rules']}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Combined risk score.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", type=Path)
    src.add_argument("--dataset")
    ap.add_argument("--labels", type=Path)
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--ml", action="store_true", help="add the Isolation Forest as a supporting signal (+10)")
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

    alerts = run_all_rules(events, with_ml=args.ml)
    incidents = combine(alerts)
    counts = pd.Series([i["level"] for i in incidents]).value_counts()
    print(f"Events: {len(events):,}   Alerts: {len(alerts)}   Incidents: {len(incidents)}   "
          + "  ".join(f"{k}: {counts.get(k, 0)}" for k in ("High", "Medium", "Low")))
    print(f"\nTop {args.top} incidents:")
    for i in incidents[:args.top]:
        print(f"  [{i['score']:>3} {i['level']:<6}] {i['entity']}  rules: {', '.join(i['rules'])}  MITRE: {', '.join(i['mitre'])}")
    if args.labels:
        check_against_labels(incidents, args.labels)
    if conn is not None:
        save_incidents(conn, args.dataset, incidents)
        print(f"\nSaved {len(incidents)} incidents to PostgreSQL (dataset '{args.dataset}').")
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())