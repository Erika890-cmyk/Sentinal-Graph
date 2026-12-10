"""
SentinelGraph: load a validated (clean) log file into PostgreSQL.

Run ingest.py first, then:
    python backend/load_postgres.py --input data/clean/auth_clean.csv --dataset real_sample
    python backend/load_postgres.py --input data/synthetic_clean/auth_clean.csv --dataset synthetic

Use --replace to delete the rows of that dataset first (so you can load it again).

Connection settings come from environment variables, with the defaults of the
docker-compose.yml in this project:
    PGHOST=localhost PGPORT=5432 PGUSER=sentinal PGPASSWORD=sentinal123 PGDATABASE=sentinalgraph
"""
import argparse
import os
import sys
from pathlib import Path

import psycopg2

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCHEMA = Path(__file__).with_name("schema.sql")

INDEXES = [
    "CREATE INDEX IF NOT EXISTS ix_events_user_time ON auth_events (dataset, src_user, time_s)",
    "CREATE INDEX IF NOT EXISTS ix_events_dst_time  ON auth_events (dataset, dst_pc, time_s)",
    "CREATE INDEX IF NOT EXISTS ix_events_fail      ON auth_events (dataset, time_s) WHERE result = 'Fail'",
    "CREATE INDEX IF NOT EXISTS ix_alerts_rule      ON alerts (dataset, rule)",
]


def connect():
    return psycopg2.connect(
        host=os.getenv("PGHOST", "localhost"),
        port=int(os.getenv("PGPORT", "5432")),
        user=os.getenv("PGUSER", "sentinal"),
        password=os.getenv("PGPASSWORD", "sentinal123"),
        dbname=os.getenv("PGDATABASE", "sentinalgraph"),
    )


def load(path: Path, dataset: str, replace: bool) -> None:
    conn = connect()
    try:
        with conn, conn.cursor() as cur:  # one transaction: all or nothing
            cur.execute(SCHEMA.read_text(encoding="utf-8"))

            cur.execute("SELECT count(*) FROM auth_events WHERE dataset = %s", (dataset,))
            existing = cur.fetchone()[0]
            if existing and not replace:
                sys.exit(f"Dataset '{dataset}' already has {existing:,} rows. Use --replace to load it again.")
            if existing:
                cur.execute("DELETE FROM alerts WHERE dataset = %s", (dataset,))
                cur.execute("DELETE FROM auth_events WHERE dataset = %s", (dataset,))
                print(f"Deleted {existing:,} old rows of '{dataset}'.")

            cur.execute("""
                CREATE TEMP TABLE auth_stage (
                    time_s BIGINT, src_user TEXT, dst_user TEXT, src_pc TEXT, dst_pc TEXT,
                    auth_type TEXT, logon_type TEXT, orientation TEXT, result TEXT
                ) ON COMMIT DROP
            """)
            with open(path, "r", encoding="utf-8", newline="") as f:
                cur.copy_expert("COPY auth_stage FROM STDIN WITH (FORMAT csv)", f)  # fast bulk load

            cur.execute("""
                INSERT INTO auth_events
                    (dataset, time_s, src_user, dst_user, src_pc, dst_pc, auth_type, logon_type, orientation, result)
                SELECT %s, time_s, src_user, dst_user, src_pc, dst_pc, auth_type, logon_type, orientation, result
                FROM auth_stage
            """, (dataset,))
            loaded = cur.rowcount

            cur.execute("""
                INSERT INTO users (user_name, is_machine)
                SELECT DISTINCT name, split_part(name, '@', 1) LIKE '%$'
                FROM (SELECT src_user AS name FROM auth_stage
                      UNION SELECT dst_user FROM auth_stage) s
                ON CONFLICT (user_name) DO NOTHING
            """)
            cur.execute("""
                INSERT INTO computers (computer_name)
                SELECT DISTINCT name
                FROM (SELECT src_pc AS name FROM auth_stage
                      UNION SELECT dst_pc FROM auth_stage) s
                ON CONFLICT (computer_name) DO NOTHING
            """)

            for stmt in INDEXES:
                cur.execute(stmt)
            cur.execute("ANALYZE auth_events")
        print(f"Loaded {loaded:,} rows into auth_events as dataset '{dataset}'.")
    finally:
        conn.close()


def summary() -> None:
    conn = connect()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT dataset, count(*), count(*) FILTER (WHERE result = 'Fail')
                FROM auth_events GROUP BY dataset ORDER BY dataset
            """)
            print("\ndataset            events    failed")
            for ds, n, fails in cur.fetchall():
                print(f"{ds:<16} {n:>9,} {fails:>9,}")
            cur.execute("SELECT count(*), count(*) FILTER (WHERE is_machine) FROM users")
            users, machines = cur.fetchone()
            cur.execute("SELECT count(*) FROM computers")
            print(f"\nusers: {users:,} (computer accounts: {machines:,})   computers: {cur.fetchone()[0]:,}")
    finally:
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="Load a clean log file into PostgreSQL.")
    ap.add_argument("--input", type=Path, default=PROJECT_ROOT / "data" / "clean" / "auth_clean.csv")
    ap.add_argument("--dataset", required=True, help="a name for this load, e.g. real_sample or synthetic")
    ap.add_argument("--replace", action="store_true", help="delete this dataset's old rows first")
    args = ap.parse_args()

    if not args.input.exists():
        print(f"File not found: {args.input}. Run ingest.py first.", file=sys.stderr)
        return 1
    try:
        load(args.input, args.dataset, args.replace)
        summary()
    except psycopg2.OperationalError as e:
        print(f"Cannot connect to PostgreSQL. Is 'docker compose up -d' running?\n{e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())