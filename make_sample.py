
import argparse
import gzip
import os
import sys

COLUMNS = ["time", "src_user", "dst_user", "src_pc", "dst_pc",
           "auth_type", "logon_type", "orientation", "result"]


def open_text(path):
    """Open a .gz file or a plain text file for reading as text."""
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace", newline="")
    return open(path, "r", encoding="utf-8", errors="replace", newline="")


def main():
    ap = argparse.ArgumentParser(description="Make a small sample of the LANL auth file.")
    ap.add_argument("--input", default=os.path.join("data", "auth.txt.gz"))
    ap.add_argument("--output", default=os.path.join("data", "auth_sample.csv"))
    ap.add_argument("--lines", type=int, default=500_000, help="how many lines to keep")
    ap.add_argument("--header", action="store_true",
                    help="write a header row with the column names")
    ap.add_argument("--force", action="store_true", help="overwrite the output file")
    args = ap.parse_args()

    # ---- checks before doing any work
    if args.lines <= 0:
        sys.exit("Error: --lines must be a positive number.")
    if not os.path.isfile(args.input):
        sys.exit(f"Error: input file not found: {args.input}\n"
                 "Check the path, and run this from your project folder.")
    if os.path.exists(args.output) and not args.force:
        sys.exit(f"Error: {args.output} already exists. Use --force to overwrite it.")
    out_dir = os.path.dirname(args.output)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    kept = skipped = 0
    incomplete = False
    tmp_path = args.output + ".part"  # write here first so a crash never leaves a half file

    try:
        with open_text(args.input) as src, open(tmp_path, "w", encoding="utf-8", newline="") as out:
            if args.header:
                out.write(",".join(COLUMNS) + "\n")
            try:
                for line in src:
                    line = line.rstrip("\r\n")
                    # a valid LANL line has 9 comma-separated fields
                    if line.count(",") != len(COLUMNS) - 1:
                        skipped += 1
                        continue
                    out.write(line + "\n")
                    kept += 1
                    if kept % 100_000 == 0:
                        print(f"  ...{kept:,} lines saved")
                    if kept >= args.lines:
                        break
            except EOFError:
                incomplete = True  # partial download: keep what we could read
        os.replace(tmp_path, args.output)
    except (OSError, gzip.BadGzipFile) as e:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        sys.exit(f"Error while reading or writing: {e}")
    except KeyboardInterrupt:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        sys.exit("Stopped by user. No file was created.")

    if kept == 0:
        os.remove(args.output)
        sys.exit("Error: no valid lines found. Is this the LANL auth file?")

    size_mb = os.path.getsize(args.output) / 1_000_000
    print(f"\nDone. Saved {kept:,} lines to {args.output} ({size_mb:.1f} MB).")
    if skipped:
        print(f"Skipped {skipped:,} lines that did not have {len(COLUMNS)} fields.")
    if incomplete:
        print("Note: the input looks like an incomplete download; the lines read so far were saved.")
    if kept < args.lines:
        print(f"Note: the file had fewer than {args.lines:,} valid lines.")


if __name__ == "__main__":
    main()