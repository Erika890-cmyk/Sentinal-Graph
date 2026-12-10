import argparse
import csv
import gzip
import json
import sys
from collections import Counter
from pathlib import Path

COLUMNS = ["time", "src_user", "dst_user", "src_pc", "dst_pc","auth_type", "logon_type", "orientation", "result"]
REQUIRED = ["src_user", "dst_user", "src_pc", "dst_pc", "orientation"]  # auth_type / logon_type may be "?"
VALID_RESULTS = {"Success", "Fail"}

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = PROJECT_ROOT / "data" / "auth_sample.csv"
DEFAULT_OUTDIR = PROJECT_ROOT / "data" / "clean"


def open_text(path: Path):
    """Open a .gz or plain text file for reading."""
    if str(path).endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace", newline="")
    return open(path, "r", encoding="utf-8", errors="replace", newline="")


def check_row(fields):
    """Return None if the row is valid, otherwise the reason it is rejected."""
    if len(fields) != len(COLUMNS):
        return "wrong_field_count"
    row = dict(zip(COLUMNS, (f.strip() for f in fields)))
    if not row["time"].isdigit():
        return "bad_time"
    if any(row[c] == "" for c in REQUIRED):
        return "missing_value"
    if row["result"] not in VALID_RESULTS:
        return "bad_result"
    return None


def ingest(input_path: Path, outdir: Path, keep_duplicates: bool = False) -> dict:
    outdir.mkdir(parents=True, exist_ok=True)
    clean_path = outdir / "auth_clean.csv"
    bad_path = outdir / "bad_rows.csv"
    report_path = outdir / "validation_report.json"

    read = kept = dups = 0
    bad = Counter()
    seen = set()  # hashes of rows already kept (memory grows with the number of rows)
    users, computers = set(), set()
    t_min = t_max = None

    with open_text(input_path) as src, \
            open(clean_path, "w", newline="", encoding="utf-8") as good_f, \
            open(bad_path, "w", newline="", encoding="utf-8") as bad_f:
        reader = csv.reader(src)
        good_w, bad_w = csv.writer(good_f), csv.writer(bad_f)
        bad_w.writerow(["line", "reason", "raw_row"])

        for line_no, fields in enumerate(reader, start=1):
            if line_no == 1 and fields and fields[0].strip().lower() == "time":
                continue  # header row, not data
            if not fields:
                continue  # blank line
            read += 1

            reason = check_row(fields)
            if reason:
                bad[reason] += 1
                bad_w.writerow([line_no, reason, "|".join(fields)])
                continue

            fields = [f.strip() for f in fields]
            if not keep_duplicates:
                h = hash(tuple(fields))
                if h in seen:
                    dups += 1
                    continue
                seen.add(h)

            good_w.writerow(fields)
            kept += 1
            t = int(fields[0])
            t_min = t if t_min is None else min(t_min, t)
            t_max = t if t_max is None else max(t_max, t)
            users.add(fields[1])
            computers.update((fields[3], fields[4]))

    total_bad = sum(bad.values())
    report = {
        "input_file": str(input_path),
        "rows_read": read,
        "rows_kept": kept,
        "duplicates_removed": dups,
        "bad_rows": total_bad,
        "bad_rows_by_reason": dict(bad),
        "kept_percent": round(kept / read * 100, 2) if read else 0.0,
        "time_first": t_min,
        "time_last": t_max,
        "distinct_source_users": len(users),
        "distinct_computers": len(computers),
        "clean_file": str(clean_path),
        "bad_rows_file": str(bad_path),
    }
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def print_report(r: dict) -> None:
    print("\n=== Validation report ===")
    print(f"Rows received        {r['rows_read']:>12,}")
    print(f"Rows kept            {r['rows_kept']:>12,}  ({r['kept_percent']}%)")
    print(f"Duplicates removed   {r['duplicates_removed']:>12,}")
    print(f"Bad rows skipped     {r['bad_rows']:>12,}")
    for reason, n in sorted(r["bad_rows_by_reason"].items(), key=lambda kv: -kv[1]):
        print(f"    {reason:<20} {n:>8,}")
    if r["rows_kept"]:
        print(f"Time range           {r['time_first']:,}s to {r['time_last']:,}s")
        print(f"Distinct users       {r['distinct_source_users']:>12,}")
        print(f"Distinct computers   {r['distinct_computers']:>12,}")
    print(f"\nClean file : {r['clean_file']}")
    print(f"Bad rows   : {r['bad_rows_file']}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate an authentication log file.")
    ap.add_argument("--input", type=Path, default=DEFAULT_INPUT, help="CSV or .gz file")
    ap.add_argument("--outdir", type=Path, default=DEFAULT_OUTDIR, help="folder for the outputs")
    ap.add_argument("--keep-duplicates", action="store_true", help="do not drop identical repeated rows")
    args = ap.parse_args()

    if not args.input.exists():
        print(f"File not found: {args.input}", file=sys.stderr)
        return 1
    print_report(ingest(args.input, args.outdir, args.keep_duplicates))
    return 0


if __name__ == "__main__":
    sys.exit(main())