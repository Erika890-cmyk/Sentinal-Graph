"""
SentinalGraph, Phase 4: evaluation. Precision, recall, F1 and the confusion matrix for three methods:

    rules only          the four rules (user alerts)
    model only          the Isolation Forest flag
    rules + model       flagged by the rules OR by the model

Unit of evaluation: one USER in one 30-MINUTE WINDOW that has at least one login (66,078 windows).
A window is a true attack when it holds labelled attack events of that user (brute force, lateral movement,
off-hours). Windows whose only labelled events are shared-device logins are left out: those users did nothing
wrong, the attacked entity is the computer (the shared-device rule is checked per attack in compare.py).

Run from the project folder:
    python backend/evaluate.py --csv data/synthetic_clean/auth_clean.csv --labels data/synthetic/attacks.csv
Writes outputs/evaluation.csv and outputs/evaluation.png
"""
import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

import ml_anomaly as ml
import risk_score
import rule_common as common

USER_RULES = {"failed_login_burst", "lateral_movement", "off_hours"}


def build_windows(events: pd.DataFrame, labels: pd.DataFrame, contamination=ml.CONTAMINATION):
    """One row per user window with: attack (truth), rules, model, either (predictions), anomaly (score)."""
    scored = ml.score_windows(ml.build_features(events), contamination)
    lab = labels[labels["attack_type"] != "shared_device"]
    attack = set(zip(lab["user"], lab["time"] // ml.BIN_S))
    # users who only appear in shared-device labels in that window are ignored
    shared = labels[labels["attack_type"] == "shared_device"]
    ignore = set(zip(shared["user"], shared["time"] // ml.BIN_S)) - attack

    alerts = [a for a in risk_score.run_all_rules(events) if a["rule"] in USER_RULES]
    by_user = {}
    for a in alerts:
        by_user.setdefault(a["entity"], []).append((a["start"], a["end"]))
    w = scored.copy()
    w["attack"] = [(u, b) in attack for u, b in zip(w["src_user"], w["bin"])]
    w["ignore"] = [(u, b) in ignore for u, b in zip(w["src_user"], w["bin"])]

    def covered(u, b):
        lo, hi = b * ml.BIN_S, (b + 1) * ml.BIN_S - 1
        return any(s <= hi and e >= lo for s, e in by_user.get(u, ()))
    w["rules"] = [covered(u, b) for u, b in zip(w["src_user"], w["bin"])]
    w["model"] = w["flag"].astype(bool)
    w["either"] = w["rules"] | w["model"]
    return w[~w["ignore"]].reset_index(drop=True)


def metrics(truth: pd.Series, pred: pd.Series) -> dict:
    t, p = truth.to_numpy(bool), pred.to_numpy(bool)
    tp, fp, fn, tn = int((t & p).sum()), int((~t & p).sum()), int((t & ~p).sum()), int((~t & ~p).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "precision": prec, "recall": rec, "f1": f1}


def evaluate(events, labels, contamination=ml.CONTAMINATION):
    w = build_windows(events, labels, contamination)
    rows = []
    for name, col in (("Rules only", "rules"), ("Isolation Forest only", "model"), ("Rules + Forest (either)", "either")):
        rows.append({"method": name, **metrics(w["attack"], w[col])})
    return pd.DataFrame(rows), w


def draw(df, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(8, 4.5), dpi=200)
    names, w = df["method"].tolist(), 0.26
    for i, (m, c) in enumerate((("precision", "#1f5fbf"), ("recall", "#e8892b"), ("f1", "#2a9d5c"))):
        xs = [k + (i - 1) * w for k in range(len(df))]
        ax.bar(xs, df[m] * 100, w, label=m.upper() if m == "f1" else m.capitalize(), color=c)
        for x, v in zip(xs, df[m] * 100):
            ax.text(x, v + 2, f"{v:.0f}", ha="center", fontsize=9)
    ax.set_xticks(range(len(df))); ax.set_xticklabels(names)
    ax.set_ylim(0, 115); ax.set_ylabel("Score (%)")
    ax.set_title("Detection quality per 30-minute user window (synthetic data)", fontsize=12)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.1), ncol=3)
    fig.tight_layout(); fig.savefig(path); plt.close(fig)


def main() -> int:
    ap = argparse.ArgumentParser(description="Evaluate rules, Isolation Forest and both.")
    ap.add_argument("--csv", type=Path, required=True)
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path("outputs"))
    ap.add_argument("--contamination", type=float, default=ml.CONTAMINATION)
    args = ap.parse_args()
    for f in (args.csv, args.labels):
        if not f.exists():
            print(f"File not found: {f}", file=sys.stderr)
            return 1
    df, w = evaluate(common.load_csv(args.csv), pd.read_csv(args.labels), args.contamination)
    args.out.mkdir(parents=True, exist_ok=True)
    df.to_csv(args.out / "evaluation.csv", index=False)
    draw(df, args.out / "evaluation.png")
    print(f"Windows evaluated: {len(w):,}   real attack windows: {int(w['attack'].sum())}   (forest flags the top {args.contamination:.1%})\n")
    show = df.copy()
    for c in ("precision", "recall", "f1"):
        show[c] = show[c].map(lambda v: f"{v:.2f}")
    print(show.to_string(index=False))
    print("\nConfusion matrices (rows = truth, columns = prediction)")
    for _, r in df.iterrows():
        print(f"\n{r['method']}\n                 predicted attack   predicted normal\n"
              f"  real attack    {r['TP']:>16}   {r['FN']:>16}\n  real normal    {r['FP']:>16}   {r['TN']:>16}")
    print(f"\nSaved {args.out / 'evaluation.csv'} and {args.out / 'evaluation.png'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())