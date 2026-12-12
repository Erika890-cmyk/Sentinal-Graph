"""
SentinelGraph: rules vs Isolation Forest, in one table and one chart for your slides.

Run from the project folder:
    python backend/compare.py --csv data/synthetic_clean/auth_clean.csv --labels data/synthetic/attacks.csv
Writes outputs/comparison.csv and outputs/comparison.png
"""
import argparse
import sys
from pathlib import Path

import pandas as pd

import ml_anomaly as ml
import rule_common as common
import risk_score

RULE_OF = {"brute_force": "failed_login_burst", "lateral_movement": "lateral_movement",
           "off_hours": "off_hours", "shared_device": "shared_device"}


def build_table(events, labels_path):
    lab = pd.read_csv(labels_path)
    alerts = risk_score.run_all_rules(events)
    scored = ml.score_windows(ml.build_features(events))
    flagged = scored[scored["flag"]]
    rows = []
    for typ, g in lab.groupby("attack_type"):
        ent_col = "dst_pc" if typ == "shared_device" else "user"
        ents = sorted(set(g[ent_col]))
        by_rule = {a["entity"] for a in alerts if a["rule"] == RULE_OF[typ]}
        rule_hits = len(set(ents) & by_rule)
        if typ == "shared_device":
            forest_hits = None                        # the forest studies users, not computers
        else:
            spans = g.groupby("user")["time"].agg(["min", "max"])
            forest_hits = sum(((flagged["src_user"] == u) & (flagged["bin"] * ml.BIN_S <= r["max"]) &
                               ((flagged["bin"] + 1) * ml.BIN_S >= r["min"])).any() for u, r in spans.iterrows())
        rows.append({"attack_type": typ, "attacked": len(ents), "rules_caught": rule_hits, "forest_caught": forest_hits})
    df = pd.DataFrame(rows)
    win = ml.label_windows(scored, labels_path)
    fl = win[win["flag"]]
    extra = {"rules_false_alarms": sum(1 for a in alerts if a["entity_type"] == "user" and a["entity"] not in set(lab["user"])) +
                                    sum(1 for a in alerts if a["entity_type"] == "computer" and a["entity"] not in set(lab["dst_pc"])),
             "forest_flagged_windows": len(fl), "forest_false_windows": int((~fl["attack"]).sum())}
    return df, extra


def draw(df, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    labels = [t.replace("_", " ") for t in df["attack_type"]]
    rules = (df["rules_caught"] / df["attacked"] * 100).tolist()
    forest = [0 if pd.isna(v) else v / n * 100 for v, n in zip(df["forest_caught"], df["attacked"])]
    x = range(len(df))
    fig, ax = plt.subplots(figsize=(8, 4.5), dpi=200)
    ax.bar([i - 0.2 for i in x], rules, 0.4, label="Rules", color="#1f5fbf")
    ax.bar([i + 0.2 for i in x], forest, 0.4, label="Isolation Forest", color="#e8892b")
    for i, (r, f, v) in enumerate(zip(rules, forest, df["forest_caught"])):
        ax.text(i - 0.2, r + 2, f"{r:.0f}%", ha="center", fontsize=9)
        ax.text(i + 0.2, f + 2, "n/a" if pd.isna(v) else f"{f:.0f}%", ha="center", fontsize=9)
    ax.set_xticks(list(x)); ax.set_xticklabels(labels)
    ax.set_ylim(0, 115); ax.set_ylabel("Attacks caught (%)")
    ax.set_title("Rules vs Isolation Forest: attacks caught (synthetic data)", fontsize=12)
    ax.spines[["top", "right"]].set_visible(False); ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.1), ncol=2)
    fig.tight_layout(); fig.savefig(path); plt.close(fig)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", type=Path, required=True)
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path("outputs"))
    args = ap.parse_args()
    for f in (args.csv, args.labels):
        if not f.exists():
            print(f"File not found: {f}", file=sys.stderr)
            return 1
    df, extra = build_table(common.load_csv(args.csv), args.labels)
    args.out.mkdir(parents=True, exist_ok=True)
    df.to_csv(args.out / "comparison.csv", index=False)
    draw(df, args.out / "comparison.png")
    print(df.to_string(index=False))
    print(f"\nRules: {extra['rules_false_alarms']} alerts on users or computers that were never attacked")
    print(f"Forest: flagged {extra['forest_flagged_windows']} windows, {extra['forest_false_windows']} of them not attacks")
    print(f"\nSaved {args.out / 'comparison.csv'} and {args.out / 'comparison.png'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())