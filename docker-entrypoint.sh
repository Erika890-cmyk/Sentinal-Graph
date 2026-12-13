#!/bin/sh
# Makes demo data the first time, then starts the API + dashboard.
set -e
if [ ! -f outputs/incidents.json ]; then
  echo "First start: making demo data and running the detection (about 1 minute)..."
  python generate_logs.py --seed 42 --out data/synthetic
  python backend/ingest.py --input data/synthetic/auth_sample.csv --outdir data/synthetic_clean
  python backend/explain.py --csv data/synthetic_clean/auth_clean.csv --ml
fi
echo "Ready: open http://localhost:8000/dashboard/"
exec uvicorn api:app --app-dir backend --host 0.0.0.0 --port 8000
