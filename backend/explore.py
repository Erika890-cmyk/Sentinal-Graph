import argparse
import sys
from pathlib import Path

import pandas as pd

COLUMNS = ["time", "src_user", "dst_user", "src_pc", "dst_pc",
           "auth_type", "logon_type", "orientation", "result"]

PROJECT_ROOT = Path(__file__).resolve().parent.parent  # works from any folder
DEFAULT_FILE = PROJECT_ROOT / "data" / "auth_sample.csv"


def span_hours_total(df: pd.DataFrame) -> float:
    return (df["time"].max() - df["time"].min()) / 3600


def load(path: Path) -> pd.DataFrame:
    """Read the sample. Skips a header row if the file has one."""
    if not path.is_file():
        sys.exit(f"Error: file not found: {path}\n"
                 "Make it first with make_sample.py (or generate_logs.py).")
    with open(path, encoding="utf-8", errors="replace") as f:
        first = f.readline().strip()
    has_header = first.startswith("time,")
    df = pd.read_csv(
        path,
        header=0 if has_header else None,
        names=COLUMNS,
        dtype=str,                 # read everything as text first; convert below
        na_values=[],              # LANL uses "?" for unknown; keep it, count it later
        keep_default_na=False,
        on_bad_lines="skip",       # skip broken lines instead of crashing
    )
    df["time"] = pd.to_numeric(df["time"], errors="coerce")
    bad_time = int(df["time"].isna().sum())
    if bad_time:
        print(f"Note: dropped {bad_time:,} rows with a bad time value.\n")
        df = df.dropna(subset=["time"])
    df["time"] = df["time"].astype("int64")
    return df


def show(title: str, body) -> None:
    print(f"\n=== {title} ===")
    print(body)


def main() -> None:
    ap = argparse.ArgumentParser(description="Explore the authentication sample.")
    ap.add_argument("--file", type=Path, default=DEFAULT_FILE)
    ap.add_argument("--top", type=int, default=5, help="how many top items to list")
    args = ap.parse_args()

    df = load(args.file)
    if df.empty:
        sys.exit("Error: the file has no usable rows.")
    n = len(df)

    show("Size", f"{n:,} rows, {df.shape[1]} columns")
    show("First 5 rows", df.head().to_string(index=False))

    # LANL marks unknown values with "?"
    unknown = (df == "?").sum()
    show("Unknown values (?) per column", unknown[unknown > 0].to_string() or "none")

    span_h = (df["time"].max() - df["time"].min()) / 3600
    show("Time", f"first={df['time'].min():,}s  last={df['time'].max():,}s  "
                 f"span={span_h:,.1f} hours ({span_h / 24:,.1f} days)")

    show("Distinct values",
         pd.Series({
             "users (src_user)": df["src_user"].nunique(),
             "users (dst_user)": df["dst_user"].nunique(),
             "source computers": df["src_pc"].nunique(),
             "destination computers": df["dst_pc"].nunique(),
         }).to_string())

    for col in ["auth_type", "logon_type", "orientation", "result"]:
        show(f"{col} (counts and %)",
             pd.DataFrame({"count": df[col].value_counts(),
                           "percent": (df[col].value_counts(normalize=True) * 100).round(2)}).to_string())

    fails = df[df["result"].str.lower() == "fail"]
    show("Failed logins", f"{len(fails):,} of {n:,} ({len(fails) / n * 100:.2f}%)")
    if len(fails):
        show(f"Top {args.top} users by failed logins",
             fails["src_user"].value_counts().head(args.top).to_string())

    show(f"Top {args.top} busiest users", df["src_user"].value_counts().head(args.top).to_string())
    show(f"Top {args.top} busiest destination computers",
         df["dst_pc"].value_counts().head(args.top).to_string())

    per_user_pcs = df.groupby("src_user")["dst_pc"].nunique().sort_values(ascending=False)
    show(f"Top {args.top} users by number of different computers reached",
         per_user_pcs.head(args.top).to_string())

    # Names look like "C599$@DOM1": the part before "@" ends with "$" for computer accounts.
    is_machine = df["src_user"].str.split("@").str[0].str.endswith("$")
    machine = int(is_machine.sum())
    show("Computer accounts (name before @ ends with $)",
         f"{machine:,} rows ({machine / n * 100:.1f}%) from {df.loc[is_machine, 'src_user'].nunique():,} accounts. "
         "These are usually filtered out or handled separately before detection.")

    # LANL time is seconds since the start of the data, so hour 0 means the first hour, not midnight.
    by_hour = (df["time"] // 3600 % 24).value_counts().sort_index()
    note = ""
    if span_hours_total(df) < 24:
        note = "\n(Note: the sample covers less than 24 hours, so this is NOT a full daily pattern.)"
    show("Logins by hour since start of data (hour: count)", by_hour.to_string() + note)


if __name__ == "__main__":
    main()