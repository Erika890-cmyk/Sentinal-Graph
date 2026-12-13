"""
SentinalGraph API (FastAPI).

Start it from the project folder:
    pip install fastapi uvicorn httpx
    python backend/explain.py --csv data/synthetic_clean/auth_clean.csv       # makes outputs/incidents.json
    uvicorn api:app --app-dir backend --reload --port 8000

Then open http://localhost:8000/docs  (interactive page, try every endpoint there).

Files it reads (change with environment variables):
    SENTINEL_INCIDENTS  default outputs/incidents.json
    SENTINEL_EVENTS     default data/synthetic_clean/auth_clean.csv   (only for the graph endpoint)
"""
import json
import os
from pathlib import Path
from typing import Optional

import api_logic as logic
import rule_common as common
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

INCIDENTS_PATH = Path(os.environ.get("SENTINEL_INCIDENTS", "outputs/incidents.json"))
EVENTS_PATH = Path(os.environ.get("SENTINEL_EVENTS", "data/synthetic_clean/auth_clean.csv"))

app = FastAPI(title="SentinalGraph API", version="1.0",
              description="Graph-based login threat detection: incidents, risk scores, explanations, graphs.")
# the React dashboard runs on another port (localhost:5173 or 3000) and must be allowed to call this API
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://localhost:3000"],
                   allow_methods=["GET"], allow_headers=["*"])

# the dashboard (dashboard/index.html) is served by this same API at http://localhost:8000/dashboard/
DASHBOARD_DIR = Path(__file__).resolve().parent.parent / "dashboard"
if DASHBOARD_DIR.exists():
    app.mount("/dashboard", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")

_cache = {}
REPORT_PATH = Path(os.environ.get("SENTINEL_REPORT", str(EVENTS_PATH.parent / "validation_report.json")))


def incidents() -> list:
    if "incidents" not in _cache:
        if not INCIDENTS_PATH.exists():
            raise HTTPException(503, f"{INCIDENTS_PATH} not found. Run: python backend/explain.py --csv <clean csv>")
        _cache["incidents"] = logic.load_incidents(INCIDENTS_PATH)
    return _cache["incidents"]


def events():
    if "events" not in _cache:
        if not EVENTS_PATH.exists():
            raise HTTPException(503, f"{EVENTS_PATH} not found (needed for the graph).")
        _cache["events"] = common.load_csv(EVENTS_PATH)
    return _cache["events"]


@app.get("/")
def home():
    return {"name": "SentinalGraph API", "docs": "/docs", "dashboard": "/dashboard/", "try": ["/stats", "/incidents?level=High", "/health"]}


@app.get("/health")
def health():
    return {"status": "ok", "incidents_file": str(INCIDENTS_PATH), "incidents_file_exists": INCIDENTS_PATH.exists()}


@app.get("/overview")
def get_overview():
    report = json.loads(REPORT_PATH.read_text(encoding="utf-8")) if REPORT_PATH.exists() else None
    return logic.overview(events(), incidents(), report)


@app.get("/stats")
def get_stats():
    return logic.stats(incidents())


@app.get("/incidents")
def list_incidents(level: Optional[str] = Query(None, description="High, Medium or Low"),
                   min_score: int = Query(0, ge=0, le=100), entity: Optional[str] = None,
                   rule: Optional[str] = None, mitre: Optional[str] = Query(None, description="e.g. T1110"),
                   limit: int = Query(100, ge=1, le=1000)):
    found = logic.filter_incidents(incidents(), level, min_score, entity, rule, mitre, limit)
    return {"count": len(found), "incidents": [logic.summary(i) for i in found]}


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: str):
    for it in incidents():
        if it["id"] == incident_id:
            return it
    raise HTTPException(404, f"No incident with id {incident_id}")


@app.get("/incidents/{incident_id}/events")
def get_incident_events(incident_id: str, limit: int = Query(60, ge=1, le=500)):
    for it in incidents():
        if it["id"] == incident_id:
            return logic.incident_events(events(), it, limit=limit)
    raise HTTPException(404, f"No incident with id {incident_id}")


@app.get("/graph/{entity}")
def get_graph(entity: str, entity_type: str = Query("user", pattern="^(user|computer)$"),
              start: Optional[int] = None, end: Optional[int] = None, max_nodes: int = Query(60, ge=5, le=300)):
    g = logic.build_graph(events(), entity, entity_type, start, end, max_nodes)
    if len(g["nodes"]) == 1:
        raise HTTPException(404, f"No logins found for {entity_type} {entity}" + (" in that time window" if start or end else ""))
    return g