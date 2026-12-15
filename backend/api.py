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
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

import api_logic as logic
import pipeline
import threading
import watcher
try:
    import reports
except ImportError:  # openpyxl missing: everything works except the Excel export
    reports = None
import rule_common as common
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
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


INBOX = Path(os.environ.get("SENTINEL_INBOX", "data/inbox"))
WATCH_SECONDS = int(os.environ.get("SENTINEL_WATCH_SECONDS", "0"))
_auto = {"enabled": False, "last_check": None, "last_run": None, "runs": 0, "failed": 0, "lock": threading.Lock()}


def _auto_run(path: Path) -> dict:
    """Run the pipeline on one inbox file and make its results the loaded data (same effect as an upload)."""
    global INCIDENTS_PATH, EVENTS_PATH, REPORT_PATH, DATASET_NAME
    folder = UPLOAD_DIR / uuid.uuid4().hex[:12]
    folder.mkdir(parents=True, exist_ok=True)
    safe, started = watcher.safe_name(path.name), time.time()
    copy = folder / safe
    copy.write_bytes(path.read_bytes())
    history = UPLOAD_DIR / "history.json"
    entry = {"file": safe, "size_mb": round(copy.stat().st_size / 1048576, 1), "when": watcher.stamp(), "source": "Automatic"}
    try:
        result = pipeline.run_pipeline(copy, folder / "work", True)
    except pipeline.PipelineError as e:
        logic.add_history(history, {**entry, "status": "Failed", "error": str(e), "rows": 0, "incidents": 0, "seconds": round(time.time() - started, 1)})
        raise
    with _auto["lock"]:
        INCIDENTS_PATH, EVENTS_PATH = Path(result["incidents_file"]), Path(result["events_file"])
        REPORT_PATH, DATASET_NAME = Path(result["report_file"]), safe
        _cache.clear()
    logic.add_history(history, {**entry, "status": "Loaded" if result["report"]["bad_rows"] == 0 else "Warnings",
                                "rows": result["report"]["rows_kept"], "incidents": result["incidents"],
                                "seconds": round(time.time() - started, 1), "steps": result["steps"], "report": result["report"], "ml": True})
    return {"incidents": result["incidents"]}


def _watch_loop():
    while True:
        try:
            done = watcher.scan_inbox(INBOX, _auto_run)
            _auto["last_check"] = watcher.stamp()
            for d in done:
                _auto["last_run"] = {"file": d["file"], "status": d["status"], "when": watcher.stamp(), "error": d.get("error")}
                _auto["runs" if d["status"] == "ok" else "failed"] += 1
        except Exception:  # never let the thread die
            pass
        time.sleep(WATCH_SECONDS)


@app.on_event("startup")
def start_watcher():
    if WATCH_SECONDS > 0:
        INBOX.mkdir(parents=True, exist_ok=True)
        _auto["enabled"] = True
        threading.Thread(target=_watch_loop, daemon=True).start()


@app.get("/automation")
def get_automation():
    """Status of the automatic inbox run, for the Data collection page."""
    return {"enabled": _auto["enabled"], "folder": str(INBOX), "every_seconds": WATCH_SECONDS, "last_check": _auto["last_check"],
            "last_run": _auto["last_run"], "runs": _auto["runs"], "failed": _auto["failed"]}


@app.post("/upload")
async def upload(request: Request, filename: str = Query("upload.csv", max_length=200), ml: bool = Query(True)):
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
    started, history = time.time(), UPLOAD_DIR / "history.json"
    entry = {"file": safe, "size_mb": round(size / 1048576, 1), "when": datetime.now().strftime("%d %b %H:%M")}
    try:
        result = await run_in_threadpool(pipeline.run_pipeline, path, folder / "work", ml)
    except pipeline.PipelineError as e:
        logic.add_history(history, {**entry, "status": "Failed", "error": str(e), "rows": 0, "incidents": 0,
                                    "seconds": round(time.time() - started, 1)})
        raise HTTPException(422, str(e))
    INCIDENTS_PATH, EVENTS_PATH = Path(result["incidents_file"]), Path(result["events_file"])
    REPORT_PATH, DATASET_NAME = Path(result["report_file"]), safe
    _cache.clear()
    logic.add_history(history, {**entry, "status": "Loaded" if result["report"]["bad_rows"] == 0 else "Warnings",
                                "rows": result["report"]["rows_kept"], "incidents": result["incidents"],
                                "seconds": round(time.time() - started, 1), "steps": result["steps"],
                                "report": result["report"], "ml": ml})
    return {"dataset": safe, **{k: result[k] for k in ("report", "steps", "login_events", "incidents", "levels")}}


@app.get("/export/excel")
def export_excel():
    """Download the Excel report for whatever data is loaded right now."""
    if reports is None:
        raise HTTPException(501, "Excel export needs openpyxl: run  pip install openpyxl  and restart the API.")
    report = json.loads(REPORT_PATH.read_text(encoding="utf-8")) if REPORT_PATH.exists() else None
    items = incidents()
    data = reports.workbook_bytes(items, events(), logic.overview(events(), items, report), DATASET_NAME)
    return Response(content=data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": 'attachment; filename="SentinalGraph_report.xlsx"'})


@app.get("/uploads")
def get_uploads():
    """Everything the Authentication logs page shows: the loaded dataset, its validation report and recent uploads."""
    report = json.loads(REPORT_PATH.read_text(encoding="utf-8")) if REPORT_PATH.exists() else None
    history = logic.read_history(UPLOAD_DIR / "history.json")
    latest = next((h for h in history if h.get("report") and h["file"] == DATASET_NAME), None)
    return {"dataset": DATASET_NAME, "report": report, "steps": (latest or {}).get("steps", []),
            "history": [{k: v for k, v in h.items() if k not in ("report", "steps")} for h in history],
            "max_mb": MAX_UPLOAD_MB}


@app.get("/dataset/bad-rows")
def download_bad_rows():
    report = json.loads(REPORT_PATH.read_text(encoding="utf-8")) if REPORT_PATH.exists() else {}
    f = Path(report.get("bad_rows_file", ""))
    if not f.is_file():
        raise HTTPException(404, "No skipped rows were saved for this dataset.")
    return FileResponse(f, media_type="text/csv", filename="bad_rows.csv")


@app.get("/dataset/sample")
def download_sample(rows: int = Query(1000, ge=10, le=5000)):
    """The first rows of the loaded data, in the exact format the upload expects."""
    if not EVENTS_PATH.exists():
        raise HTTPException(404, "No data loaded.")
    with open(EVENTS_PATH, encoding="utf-8") as f:
        text = "".join(line for _, line in zip(range(rows), f))
    return Response(content=text, media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="sample_logins.csv"'})


@app.get("/band")
def get_band(hours: int = Query(0, ge=0, le=100000)):
    return logic.band(events(), incidents(), hours)


@app.get("/reports")
def get_reports():
    items = incidents()
    return {"hourly": logic.hourly_failed(events()), "by_day": logic.alerts_by_day(items), "stats": logic.stats(items),
            "top_users": logic.user_table(events(), items, limit=5)["rows"]}


@app.get("/users")
def get_users(q: str = Query("", max_length=80), limit: int = Query(100, ge=1, le=500)):
    return logic.user_table(events(), incidents(), q, limit)


@app.get("/hunt")
def get_hunt(kind: str = Query("failed", pattern="^(failed|computers|night|shared)$"), threshold: int = Query(None, ge=1, le=100000)):
    return {**logic.hunt(events(), kind, threshold), "kinds": {k: {"title": v["title"], "default": v["default"], "unit": v["unit"]} for k, v in logic.HUNTS.items()}}


@app.get("/spikes")
def get_spikes(z: float = Query(3.0, ge=1.0, le=10.0), min_failed: int = Query(10, ge=1, le=100000)):
    return logic.spikes(events(), z, min_failed)


@app.get("/events")
def get_events(user: str = Query("", max_length=80), computer: str = Query("", max_length=80),
               result: str = Query("", max_length=10), limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
    return logic.search_events(events(), user, computer, result, limit, offset)


@app.get("/playbooks")
def get_playbooks():
    return logic.playbooks()


@app.get("/workspace")
def get_workspace():
    ev = events()
    return {"dataset": DATASET_NAME, "login_events": int(len(ev)), "users": int(ev["src_user"].nunique()), "computers": int(ev["dst_pc"].nunique()),
            "days": round(int(ev["time"].max()) / 86400, 1), "incidents": len(incidents()), "uploads": len(logic.read_history(UPLOAD_DIR / "history.json")),
            "max_upload_mb": MAX_UPLOAD_MB, "rules": logic.rules_info()}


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


@app.get("/graph")
def get_graph_overview(preset: str = Query("high_risk", pattern="^(high_risk|failed_logins|many_computers|off_hours|shared_devices|all)$"),
                       max_incidents: int = Query(8, ge=1, le=30)):
    """A graph of several incidents at once, for the Graph investigation page."""
    return logic.graph_overview(events(), incidents(), preset, max_incidents)


@app.get("/graph/{entity}")
def get_graph(entity: str, entity_type: str = Query("user", pattern="^(user|computer)$"),
              start: Optional[int] = None, end: Optional[int] = None, max_nodes: int = Query(60, ge=5, le=300)):
    g = logic.build_graph(events(), entity, entity_type, start, end, max_nodes)
    if len(g["nodes"]) == 1:
        raise HTTPException(404, f"No logins found for {entity_type} {entity}" + (" in that time window" if start or end else ""))
    return g