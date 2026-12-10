import argparse
import os
import sys

import psycopg2
from neo4j import GraphDatabase

BATCH = 5000

EDGE_SQL = """
    SELECT src_user,
           dst_pc,
           count(*)                                   AS n,
           count(*) FILTER (WHERE result = 'Fail')    AS failures,
           min(time_s)                                AS first_time,
           max(time_s)                                AS last_time
    FROM auth_events
    WHERE dataset = %s AND orientation = 'LogOn'
    GROUP BY src_user, dst_pc
"""

LOAD_CYPHER = """
UNWIND $rows AS r
MERGE (u:User {id: r.uid})
  ON CREATE SET u.name = r.user, u.dataset = r.ds, u.is_machine = r.machine
MERGE (c:Computer {id: r.cid})
  ON CREATE SET c.name = r.pc, c.dataset = r.ds
MERGE (u)-[e:LOGGED_IN]->(c)
SET e.count = r.n, e.failures = r.failures, e.first_time = r.first_time, e.last_time = r.last_time
"""


def pg_connect():
    return psycopg2.connect(
        host=os.getenv("PGHOST", "localhost"), port=int(os.getenv("PGPORT", "5432")),
        user=os.getenv("PGUSER", "sentinal"), password=os.getenv("PGPASSWORD", "sentinal123"),
        dbname=os.getenv("PGDATABASE", "sentinalgraph"))


def is_machine(user_name: str) -> bool:
    return user_name.split("@")[0].endswith("$")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build the Neo4j graph from PostgreSQL.")
    ap.add_argument("--dataset", required=True, help="dataset name used in load_postgres.py")
    ap.add_argument("--replace", action="store_true", help="delete this dataset's graph first")
    args = ap.parse_args()
    ds = args.dataset

    try:
        pg = pg_connect()
    except psycopg2.OperationalError as e:
        print(f"Cannot connect to PostgreSQL. Is 'docker compose up -d' running?\n{e}", file=sys.stderr)
        return 1

    driver = GraphDatabase.driver(
        os.getenv("NEO4J_URI", "bolt://localhost:7687"),
        auth=(os.getenv("NEO4J_USER", "neo4j"), os.getenv("NEO4J_PASSWORD", "sentinal123")))
    try:
        driver.verify_connectivity()
    except Exception as e:  # wrong password, Neo4j still starting, not running
        print(f"Cannot connect to Neo4j. Check that it is running and the password is right.\n{e}", file=sys.stderr)
        return 1

    with driver.session() as session:
        session.run("CREATE CONSTRAINT user_id IF NOT EXISTS FOR (u:User) REQUIRE u.id IS UNIQUE")
        session.run("CREATE CONSTRAINT computer_id IF NOT EXISTS FOR (c:Computer) REQUIRE c.id IS UNIQUE")

        existing = session.run("MATCH (n {dataset: $ds}) RETURN count(n) AS c", ds=ds).single()["c"]
        if existing and not args.replace:
            print(f"Dataset '{ds}' already has {existing:,} nodes in Neo4j. Use --replace to load it again.")
            return 1
        if existing:
            session.run("MATCH (n {dataset: $ds}) CALL { WITH n DETACH DELETE n } IN TRANSACTIONS OF 10000 ROWS", ds=ds)
            print(f"Deleted {existing:,} old nodes of '{ds}'.")

        cur = pg.cursor(name="edges")  # server-side cursor: does not load everything into memory
        cur.itersize = BATCH
        cur.execute(EDGE_SQL, (ds,))

        batch, total = [], 0
        for user, pc, n, failures, t0, t1 in cur:
            batch.append({"uid": f"{ds}|{user}", "user": user, "cid": f"{ds}|{pc}", "pc": pc, "ds": ds,
                          "machine": is_machine(user), "n": n, "failures": failures,
                          "first_time": t0, "last_time": t1})
            if len(batch) >= BATCH:
                session.run(LOAD_CYPHER, rows=batch).consume()
                total += len(batch)
                batch = []
                print(f"  {total:,} edges loaded...", end="\r")
        if batch:
            session.run(LOAD_CYPHER, rows=batch).consume()
            total += len(batch)

        users = session.run("MATCH (u:User {dataset: $ds}) RETURN count(u) AS c", ds=ds).single()["c"]
        comps = session.run("MATCH (c:Computer {dataset: $ds}) RETURN count(c) AS c", ds=ds).single()["c"]
        edges = session.run("MATCH (:User {dataset: $ds})-[e:LOGGED_IN]->() RETURN count(e) AS c", ds=ds).single()["c"]

    print(f"\nDataset '{ds}': {users:,} users, {comps:,} computers, {edges:,} LOGGED_IN edges.")
    pg.close()
    driver.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())