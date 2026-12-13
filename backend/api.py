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
import re
import uuid
from pathlib import Path
from typing import Optional

import api_logic as logic
import pipeline
import reports
import rule_common as common
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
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
UPLOAD_DIR = Path(os.environ.get("SENTINEL_UPLOADS", "data/uploads"))
MAX_UPLOAD_MB = int(os.environ.get("SENTINEL_MAX_UPLOAD_MB", "200"))
ALLOWED_SUFFIXES = (".csv", ".csv.gz", ".txt", ".txt.gz")
DATASET_NAME = "Demo data"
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
    return {**logic.overview(events(), incidents(), report), "dataset": DATASET_NAME}


@app.post("/upload")
async def upload(request: Request, filename: str = Query("upload.csv", max_length=200)):
    """
    Send the log file as the raw request body (the dashboard does this). The file is checked, cleaned and run
    through the rules, the model, the risk score and the explanations; the dashboard then shows the new results.
    """
    global INCIDENTS_PATH, EVENTS_PATH, REPORT_PATH, DATASET_NAME
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename).name) or "upload.csv"
    if not safe.lower().endswith(ALLOWED_SUFFIXES):
        raise HTTPException(415, "Upload a .csv, .txt or .gz file (nine comma-separated columns).")
    limit = MAX_UPLOAD_MB * 1024 * 1024
    if int(request.headers.get("content-length", 0)) > limit:
        raise HTTPException(413, f"File is larger than {MAX_UPLOAD_MB} MB. Use a smaller sample.")
    folder = UPLOAD_DIR / uuid.uuid4().hex[:12]
    folder.mkdir(parents=True, exist_ok=True)
    path, size = folder / safe, 0
    with open(path, "wb") as f:
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise HTTPException(413, f"File is larger than {MAX_UPLOAD_MB} MB. Use a smaller sample.")
            f.write(chunk)
    if size == 0:
        raise HTTPException(400, "The file is empty.")
    try:
        result = await run_in_threadpool(pipeline.run_pipeline, path, folder / "work")
    except pipeline.PipelineError as e:
        raise HTTPException(422, str(e))
    INCIDENTS_PATH, EVENTS_PATH = Path(result["incidents_file"]), Path(result["events_file"])
    REPORT_PATH, DATASET_NAME = Path(result["report_file"]), safe
    _cache.clear()
    return {"dataset": safe, **{k: result[k] for k in ("report", "steps", "login_events", "incidents", "levels")}}


@app.get("/export/excel")
def export_excel():
    """Download the Excel report for whatever data is loaded right now."""
    report = json.loads(REPORT_PATH.read_text(encoding="utf-8")) if REPORT_PATH.exists() else None
    items = incidents()
    data = reports.workbook_bytes(items, events(), logic.overview(events(), items, report), DATASET_NAME)
    return Response(content=data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": 'attachment; filename="SentinalGraph_report.xlsx"'})


@app.get("/dataset")
def get_dataset():
    return {"name": DATASET_NAME, "incidents_file": str(INCIDENTS_PATH), "events_file": str(EVENTS_PATH)}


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