"""
SentinalGraph: explanations. Turns each incident into text a human can read and act on:
what happened, why it was flagged (points per rule), which MITRE ATT&CK technique it matches,
and what to do next. Writes outputs/incidents.json (for the API/dashboard) and outputs/incidents.md.

Run from the project folder:
    python backend/explain.py --csv data/synthetic_clean/auth_clean.csv
    python backend/explain.py --dataset synthetic
"""
import argparse
import json
import sys
from pathlib import Path

import rule_common as common
import risk_score

MITRE = {
    "T1110": {"name": "Brute Force", "tactic": "Credential Access",
              "url": "https://attack.mitre.org/techniques/T1110/"},
    "T1021": {"name": "Remote Services", "tactic": "Lateral Movement",
              "url": "https://attack.mitre.org/techniques/T1021/"},
    "T1078": {"name": "Valid Accounts", "tactic": "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
              "url": "https://attack.mitre.org/techniques/T1078/"},
}

RULE_TITLES = {
    "failed_login_burst": "Burst of failed logins",
    "lateral_movement": "Moving across many computers",
    "off_hours": "Unusual night-time activity",
    "shared_device": "Too many different users on one computer",
    "ml_anomaly": "Machine-learning anomaly (Isolation Forest)",
}

ACTIONS = {
    "failed_login_burst": "Check whether the account was locked or the password was guessed (look for a success right after the failures). Reset the password and require MFA if a success followed.",
    "lateral_movement": "Treat the account as possibly compromised: disable it, review the computers it reached, and check for new tools or accounts on them.",
    "off_hours": "Ask the account owner whether they worked at that time. If not, reset the credentials and review what the account touched.",
    "shared_device": "Check whether this computer is a legitimate shared machine (kiosk, jump host). If not, investigate it as a possible attacker pivot point.",
}


def clock(seconds: int) -> str:
    """Seconds since the start of the data as 'day N, HH:MM' (day 1 is the first day)."""
    return f"day {seconds // 86400 + 1}, {seconds % 86400 // 3600:02d}:{seconds % 3600 // 60:02d}"


def explain(inc: dict) -> dict:
    """One incident -> one explanation dictionary (JSON-friendly)."""
    kind = "user" if inc["entity_type"] == "user" else "computer"
    best = {}
    for a in inc["alerts"]:
        if a["rule"] not in best or a["score"] > best[a["rule"]]["score"]:
            best[a["rule"]] = a
    breakdown = [{"rule": r, "title": RULE_TITLES.get(r, r), "points": best[r]["score"], "evidence": best[r]["reason"]}
                 for r in inc["rules"]]
    total = sum(b["points"] for b in breakdown)
    multi = len(breakdown) > 1
    headline = (f"{inc['level']} risk ({inc['score']}/100): {kind} {inc['entity']}, "
                + (" + ".join(b["title"].lower() for b in breakdown)))
    summary = (f"Between {clock(inc['start'])} and {clock(inc['end'])}, {kind} {inc['entity']} triggered "
               f"{len(breakdown)} detection rule{'s' if multi else ''}. "
               + ("Several different signals on the same " + kind + " in a short time make this more serious than any one alone. " if multi else "")
               + f"The risk score is {inc['score']} out of 100"
               + (f" ({total} points added up, capped at 100)." if total > 100 else "."))
    return {
        "entity": inc["entity"], "entity_type": inc["entity_type"], "score": inc["score"], "level": inc["level"],
        "start_s": inc["start"], "end_s": inc["end"], "when": f"{clock(inc['start'])} to {clock(inc['end'])}",
        "headline": headline, "summary": summary, "score_breakdown": breakdown,
        "mitre": [{"id": t, **MITRE[t]} for t in inc["mitre"] if t in MITRE],
        "recommended_actions": [ACTIONS[r] for r in inc["rules"] if r in ACTIONS],
    }


def to_markdown(items: list) -> str:
    lines = ["# SentinalGraph incident report", "", f"{len(items)} incidents, highest risk first.", ""]
    for n, e in enumerate(items, 1):
        lines += [f"## {n}. {e['headline']}", "", e["summary"], "", "**Why it was flagged**", ""]
        lines += [f"- {b['title']} (+{b['points']} points): {b['evidence']}" for b in e["score_breakdown"]]
        lines += ["", "**MITRE ATT&CK**", ""]
        lines += [f"- [{m['id']} {m['name']}]({m['url']}), tactic: {m['tactic']}" for m in e["mitre"]]
        lines += ["", "**What to do**", ""] + [f"- {a}" for a in e["recommended_actions"]] + [""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Explain incidents.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", type=Path)
    src.add_argument("--dataset")
    ap.add_argument("--ml", action="store_true", help="include the Isolation Forest as a supporting signal")
    ap.add_argument("--out", type=Path, default=Path("outputs"))
    args = ap.parse_args()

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
        conn.close()

    items = [explain(i) for i in risk_score.combine(risk_score.run_all_rules(events, with_ml=args.ml))]
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "incidents.json").write_text(json.dumps(items, indent=2), encoding="utf-8")
    (args.out / "incidents.md").write_text(to_markdown(items), encoding="utf-8")
    print(f"{len(items)} incidents explained -> {args.out / 'incidents.json'} and {args.out / 'incidents.md'}\n")
    for e in items[:3]:
        print(e["headline"])
        print("  " + e["summary"])
        for b in e["score_breakdown"]:
            print(f"    +{b['points']:>2}  {b['title']}")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())