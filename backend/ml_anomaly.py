"""
SentinelGraph, Phase 4: Isolation Forest (machine-learning anomaly detection).

The rules look for patterns WE wrote down. The Isolation Forest looks for behaviour that is simply
UNUSUAL compared with everyone else, without being told what an attack looks like.

Each row it studies is one user in one 30-minute window, described by 7 numbers:
    n (logins), fails, fail_ratio, dst (different computers reached), src (different source computers),
    night (1 if the window is between 00:00 and 05:00), rel_n (logins compared with this user's usual window).

Run from the project folder:
    python backend/ml_anomaly.py --csv data/synthetic_clean/auth_clean.csv --labels data/synthetic/attacks.csv
"""
import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

import rule_common as common

BIN_S = 1800
FEATURES = ["n", "fails", "fail_ratio", "dst", "src", "night", "rel_n"]
CONTAMINATION = 0.01      # the share of windows we expect to be unusual
SEED = 42


def build_features(events: pd.DataFrame, include_machines=False) -> pd.DataFrame:
    """One row per (user, 30-minute window). Uses LogOn events (failures and successes)."""
    ev = events if include_machines else common.drop_machines(events)
    if ev.empty:
        return pd.DataFrame(columns=["src_user", "bin"] + FEATURES)
    ev = ev.assign(bin=ev["time"].astype("int64") // BIN_S,
                   fail=(ev["result"] != "Success").astype(int),
                   night=(((ev["time"].astype("int64") % 86400) // 3600) < 5).astype(int))
    g = ev.groupby(["src_user", "bin"]).agg(n=("time", "size"), fails=("fail", "sum"), dst=("dst_pc", "nunique"),
                                            src=("src_pc", "nunique"), night=("night", "max")).reset_index()
    g["fail_ratio"] = g["fails"] / g["n"]
    g["rel_n"] = g["n"] / g.groupby("src_user")["n"].transform("median")
    return g


def score_windows(feat: pd.DataFrame, contamination=CONTAMINATION, seed=SEED) -> pd.DataFrame:
    """Adds anomaly (higher = more unusual) and flag (True for the most unusual share of windows)."""
    from sklearn.ensemble import IsolationForest
    out = feat.copy()
    if len(out) < 10:
        out["anomaly"], out["flag"] = 0.0, False
        return out
    model = IsolationForest(n_estimators=200, contamination=contamination, random_state=seed).fit(out[FEATURES])
    out["anomaly"] = -model.score_samples(out[FEATURES])
    out["flag"] = model.predict(out[FEATURES]) == -1
    return out


RULE = "ml_anomaly"
POINTS = 10               # a supporting signal: it never creates an incident on its own


def support_alerts(scored: pd.DataFrame, rule_alerts: list, points=POINTS, slack_s=600) -> list:
    """
    For every USER alert from the rules, if the forest also flagged that user in the same time, add a
    small 'ml_anomaly' alert. The forest only adds weight to what the rules already found.
    """
    flagged = scored[scored["flag"]]
    by_user = {u: g for u, g in flagged.groupby("src_user")}
    out = []
    for a in rule_alerts:
        if a["entity_type"] != "user" or a["entity"] not in by_user:
            continue
        g = by_user[a["entity"]]
        near = g[(g["bin"] * BIN_S <= a["end"] + slack_s) & ((g["bin"] + 1) * BIN_S >= a["start"] - slack_s)]
        if near.empty:
            continue
        top = near.loc[near["anomaly"].idxmax()]
        out.append({"entity": a["entity"], "entity_type": "user", "rule": RULE, "mitre": None, "score": points,
                    "start": int(top["bin"] * BIN_S), "end": int((top["bin"] + 1) * BIN_S),
                    "reason": (f"The Isolation Forest also marks {a['entity']} as unusual in this period "
                               f"(anomaly {top['anomaly']:.2f}: {int(top['n'])} logins, {int(top['fails'])} failures, "
                               f"{int(top['dst'])} different computers in 30 minutes).")})
    return out


def label_windows(scored: pd.DataFrame, labels_path: Path) -> pd.DataFrame:
    """Mark each window True when it contains labelled attack events of that user."""
    lab = pd.read_csv(labels_path)
    lab = lab[lab["attack_type"] != "shared_device"]            # a computer pattern, not a user window
    hit = set(zip(lab["user"], lab["time"] // BIN_S))
    out = scored.copy()
    out["attack"] = [(u, b) in hit for u, b in zip(out["src_user"], out["bin"])]
    return out


def evaluate(scored: pd.DataFrame, labels_path: Path, rule_alerts: list) -> None:
    from sklearn.metrics import roc_auc_score
    lab = pd.read_csv(labels_path)
    user_attacks = lab[lab["attack_type"] != "shared_device"]
    win = label_windows(scored, labels_path)
    print(f"Windows: {len(win):,}   attack windows: {int(win['attack'].sum())}   flagged by the forest: {int(win['flag'].sum())}")
    print(f"AUC (how well the anomaly score ranks attack windows above normal ones): {roc_auc_score(win['attack'], win['anomaly']):.3f}")
    for k in (20, 50, 100):
        top = win.nlargest(k, "anomaly")
        print(f"  precision in the top {k:>3} windows: {top['attack'].mean():.0%}")
    flagged = win[win["flag"]]
    print(f"  flagged windows that are NOT attacks: {int((~flagged['attack']).sum())} of {len(flagged)}")

    rule_users = {}
    for a in rule_alerts:
        if a["entity_type"] == "user":
            rule_users.setdefault(a["rule"], set()).add(a["entity"])
    ml_users = set(flagged["src_user"])
    print("\nAttacks caught per type (an attack = one user)")
    print(f"{'attack type':<18}{'attacked':>9}{'rules':>8}{'forest':>8}")
    for typ, g in user_attacks.groupby("attack_type"):
        users = set(g["user"])
        rule_name = {"brute_force": "failed_login_burst", "lateral_movement": "lateral_movement", "off_hours": "off_hours"}[typ]
        # the forest counts only if one of that user's flagged windows touches the attack's events
        times = g.groupby("user")["time"].agg(["min", "max"])
        ml = sum(((flagged["src_user"] == u) & (flagged["bin"] * BIN_S <= r["max"]) & ((flagged["bin"] + 1) * BIN_S >= r["min"])).any()
                 for u, r in times.iterrows())
        print(f"{typ:<18}{len(users):>9}{len(users & rule_users.get(rule_name, set())):>8}{ml:>8}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Isolation Forest anomaly detection.")
    ap.add_argument("--csv", type=Path, required=True)
    ap.add_argument("--labels", type=Path)
    ap.add_argument("--contamination", type=float, default=CONTAMINATION)
    ap.add_argument("--top", type=int, default=10)
    args = ap.parse_args()
    if not args.csv.exists():
        print(f"File not found: {args.csv}", file=sys.stderr)
        return 1
    events = common.load_csv(args.csv)
    scored = score_windows(build_features(events), args.contamination)
    print(f"Windows (user x 30 min): {len(scored):,}   flagged: {int(scored['flag'].sum())}\n")
    print(f"Top {args.top} most unusual windows:")
    for _, r in scored.nlargest(args.top, "anomaly").iterrows():
        print(f"  {r['src_user']:<12} second {int(r['bin'] * BIN_S):>7}  logins {int(r['n']):>3}  fails {int(r['fails']):>3}  "
              f"computers {int(r['dst']):>2}  night {int(r['night'])}  anomaly {r['anomaly']:.3f}")
    if args.labels:
        import risk_score
        print()
        evaluate(scored, args.labels, risk_score.run_all_rules(events))
    return 0


if __name__ == "__main__":
    sys.exit(main())