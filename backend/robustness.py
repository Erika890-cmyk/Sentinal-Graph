"""
SentinalGraph: robustness check. Are the rules just tuned to ONE synthetic dataset?

For each random seed this script
  1. generates a brand-new synthetic log with generate_logs.py (new users, new attacks, new timing),
  2. cleans it with ingest.py,
  3. runs the four rules WITHOUT changing any setting,
  4. counts the attacks caught and the alerts on entities that were never attacked.

Run from the project folder (generate_logs.py must be in the project folder or in data/):
    python backend/robustness.py --seeds 7 99 123
Writes outputs/robustness.csv
"""
import argparse
import subprocess
import sys
from pathlib import Path

import pandas as pd

import risk_score
import rule_common as common

# rule name -> (attack type in the labels, entity column in the labels, entity type of the alert)
RULES = {
    "failed_login_burst": ("brute_force", "user", "user"),
    "lateral_movement": ("lateral_movement", "user", "user"),
    "off_hours": ("off_hours", "user", "user"),
    "shared_device": ("shared_device", "dst_pc", "computer"),
}


def find_generator(name: str) -> Path:
    for c in (Path(name), Path("data") / name, Path(__file__).resolve().parent.parent / name):
        if c.exists():
            return c
    raise FileNotFoundError(f"{name} not found in the project folder or data/ (use --generator PATH)")


def run_seed(seed: int, generator: Path, work: Path) -> dict:
    d = work / f"seed{seed}"
    d.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, str(generator), "--seed", str(seed), "--out", str(d)], check=True, capture_output=True)
    ingest = Path(__file__).resolve().parent / "ingest.py"
    subprocess.run([sys.executable, str(ingest), "--input", str(d / "auth_sample.csv"), "--outdir", str(d / "clean")],
                   check=True, capture_output=True)
    events = common.load_csv(d / "clean" / "auth_clean.csv")
    labels = pd.read_csv(d / "attacks.csv")
    alerts = risk_score.run_all_rules(events)
    attacked_users = set(labels.loc[labels["attack_type"] != "shared_device", "user"])
    attacked_pcs = set(labels.loc[labels["attack_type"] == "shared_device", "dst_pc"])
    row = {"seed": seed}
    false_alarms = 0
    for rule, (atype, col, etype) in RULES.items():
        mine = [a for a in alerts if a["rule"] == rule]
        n, caught = common.score_against_labels(mine, d / "attacks.csv", atype, col)
        row[rule] = f"{caught}/{n}"
        row[rule + "_caught"], row[rule + "_total"] = caught, n
        known = attacked_users if etype == "user" else attacked_pcs
        false_alarms += sum(1 for a in mine if a["entity"] not in known)
    row["false_alarms"] = false_alarms
    return row


def main() -> int:
    ap = argparse.ArgumentParser(description="Run the rules on freshly generated datasets.")
    ap.add_argument("--seeds", type=int, nargs="+", default=[7, 99, 123])
    ap.add_argument("--generator", default="generate_logs.py")
    ap.add_argument("--work", type=Path, default=Path("data/robustness"))
    ap.add_argument("--out", type=Path, default=Path("outputs"))
    args = ap.parse_args()
    try:
        gen = find_generator(args.generator)
    except FileNotFoundError as e:
        print(e, file=sys.stderr)
        return 1
    rows = []
    for s in args.seeds:
        print(f"seed {s} ...", flush=True)
        rows.append(run_seed(s, gen, args.work))
    df = pd.DataFrame(rows)
    args.out.mkdir(parents=True, exist_ok=True)
    df.to_csv(args.out / "robustness.csv", index=False)
    cols = ["seed"] + list(RULES) + ["false_alarms"]
    print("\nAttacks caught per rule (unchanged settings) and alerts on entities that were never attacked\n")
    print(df[cols].to_string(index=False))
    tot_c = sum(df[r + "_caught"].sum() for r in RULES)
    tot_n = sum(df[r + "_total"].sum() for r in RULES)
    print(f"\nTotal: {tot_c} of {tot_n} attacks caught, {int(df['false_alarms'].sum())} false alarms, {len(df)} new datasets")
    print(f"Saved {args.out / 'robustness.csv'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())