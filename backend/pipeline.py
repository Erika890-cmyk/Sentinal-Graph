"""
SentinalGraph: the whole pipeline for one log file, in one function (used by the upload button).

    validate + clean  ->  four rules  ->  Isolation Forest signal  ->  risk score  ->  explanations

Writes into the work folder:   clean/auth_clean.csv, clean/validation_report.json, incidents.json
Run it by hand:
    python backend/pipeline.py --input data/my_logs.csv --work data/uploads/test
"""
import argparse
import json
import sys
import time
from pathlib import Path

import explain
import ingest
import risk_score
import rule_common as common


class PipelineError(Exception):
    """A problem the person can fix (bad file), with a message they can read."""


def run_pipeline(input_path: Path, workdir: Path, with_ml: bool = True) -> dict:
    steps = []

    def step(name, started, detail):
        steps.append({"name": name, "seconds": round(time.time() - started, 2), "detail": detail})

    workdir.mkdir(parents=True, exist_ok=True)
    t = time.time()
    try:
        report = ingest.ingest(Path(input_path), workdir / "clean")
    except Exception as e:  # unreadable file, wrong encoding, not a log file at all
        raise PipelineError(f"Could not read this file as a login log: {e}") from e
    if report["rows_kept"] == 0:
        reasons = ", ".join(f"{k}: {v}" for k, v in report.get("bad_rows_by_reason", {}).items()) or "no rows found"
        raise PipelineError("No valid rows. Expected 9 comma-separated columns "
                            "(time, src_user, dst_user, src_pc, dst_pc, auth_type, logon_type, orientation, result). "
                            f"Problems found: {reasons}.")
    step("Validated", t, f"{report['rows_kept']:,} of {report['rows_read']:,} rows kept")

    t = time.time()
    events = common.load_csv(Path(report["clean_file"]))
    if events.empty:
        raise PipelineError("The file has no LogOn rows with a Success or Fail result, so there is nothing to check.")
    step("Events loaded", t, f"{len(events):,} LogOn events")

    t = time.time()
    alerts = risk_score.run_all_rules(events, with_ml=with_ml)
    step("Rules and model", t, f"{len(alerts)} alerts")

    t = time.time()
    items = [explain.explain(i) for i in risk_score.combine(alerts)]
    incidents_file = workdir / "incidents.json"
    incidents_file.write_text(json.dumps(items, indent=2), encoding="utf-8")
    step("Scored and explained", t, f"{len(items)} incidents")

    levels = {k: sum(1 for i in items if i["level"] == k) for k in ("High", "Medium", "Low")}
    return {"report": report, "steps": steps, "login_events": int(len(events)), "incidents": len(items), "levels": levels,
            "events_file": str(Path(report["clean_file"])), "incidents_file": str(incidents_file),
            "report_file": str(workdir / "clean" / "validation_report.json")}


def main() -> int:
    ap = argparse.ArgumentParser(description="Run the full pipeline on one log file.")
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--work", type=Path, default=Path("data/uploads/manual"))
    ap.add_argument("--no-ml", action="store_true")
    args = ap.parse_args()
    if not args.input.exists():
        print(f"File not found: {args.input}", file=sys.stderr)
        return 1
    try:
        r = run_pipeline(args.input, args.work, with_ml=not args.no_ml)
    except PipelineError as e:
        print(f"Problem: {e}", file=sys.stderr)
        return 1
    for s in r["steps"]:
        print(f"  {s['name']:<22}{s['seconds']:>6}s  {s['detail']}")
    print(f"\n{r['incidents']} incidents  High {r['levels']['High']}  Medium {r['levels']['Medium']}  Low {r['levels']['Low']}")
    print(f"Wrote {r['incidents_file']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())