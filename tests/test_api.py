"""
Tests for backend/api.py (the web endpoints). They need:  pip install fastapi uvicorn httpx
They are skipped automatically when those packages are missing.
"""
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import api  # noqa: E402


@pytest.fixture
def client(tmp_path, monkeypatch):
    inc = {"entity": "U1@DOM1", "entity_type": "user", "score": 50, "level": "High", "start_s": 10, "end_s": 70,
           "when": "day 1", "headline": "h", "summary": "s",
           "score_breakdown": [{"rule": "off_hours", "title": "t", "points": 20, "evidence": "e"}],
           "mitre": [{"id": "T1078", "name": "Valid Accounts", "tactic": "x", "url": "u"}], "recommended_actions": []}
    ip = tmp_path / "incidents.json"
    ip.write_text(json.dumps([inc]))
    ep = tmp_path / "auth.csv"
    ep.write_text("10,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success\n20,U1@DOM1,U1@DOM1,C1,C3,Kerberos,Network,LogOn,Fail\n")
    monkeypatch.setattr(api, "INCIDENTS_PATH", ip)
    monkeypatch.setattr(api, "EVENTS_PATH", ep)
    monkeypatch.setattr(api, "REPORT_PATH", tmp_path / "no_report.json")
    monkeypatch.setattr(api, "DATASET_NAME", "Demo data")
    api._cache.clear()
    return TestClient(api.app)


def test_health(client):
    assert client.get("/health").json()["status"] == "ok"


def test_list_and_filter(client):
    r = client.get("/incidents").json()
    assert r["count"] == 1 and r["incidents"][0]["id"] == "U1@DOM1__10"
    assert client.get("/incidents?level=Low").json()["count"] == 0
    assert client.get("/incidents?min_score=101").status_code == 422


def test_one_incident_and_404(client):
    assert client.get("/incidents/U1@DOM1__10").json()["entity"] == "U1@DOM1"
    assert client.get("/incidents/nope").status_code == 404


def test_stats(client):
    assert client.get("/stats").json()["by_level"]["High"] == 1


def test_graph(client):
    g = client.get("/graph/U1@DOM1").json()
    assert {n["data"]["id"] for n in g["nodes"]} == {"U1@DOM1", "C2", "C3"}
    assert client.get("/graph/NOBODY").status_code == 404
    assert client.get("/graph/U1@DOM1?entity_type=bad").status_code == 422


def test_missing_incidents_file_gives_clear_error(client, monkeypatch, tmp_path):
    monkeypatch.setattr(api, "INCIDENTS_PATH", tmp_path / "missing.json")
    api._cache.clear()
    r = client.get("/stats")
    assert r.status_code == 503 and "explain.py" in r.json()["detail"]


def test_overview_and_incident_events(client):
    o = client.get("/overview").json()
    assert o["pipeline"]["incidents"] == 1 and len(o["kpis"]) == 4 and len(o["rules"]) == 4
    e = client.get("/incidents/U1@DOM1__10/events").json()
    assert e["total"] >= 1 and "signal" in e["rows"][0]
    assert client.get("/incidents/nope/events").status_code == 404


def _log(n_fail=25):
    rows = [f"{36000 + i * 5},U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Fail" for i in range(n_fail)]
    rows += [f"{40000 + i},U{i + 5}@DOM1,U{i + 5}@DOM1,C1,C{i % 4 + 3},Kerberos,Network,LogOn,Success" for i in range(10)]
    return ("\n".join(rows) + "\n").encode()


def test_upload_replaces_the_data(client, tmp_path, monkeypatch):
    monkeypatch.setattr(api, "UPLOAD_DIR", tmp_path / "uploads")
    r = client.post("/upload?filename=my logs.csv", content=_log())
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["dataset"] == "my_logs.csv" and body["incidents"] >= 1 and body["levels"]["High"] >= 1
    assert [s["name"] for s in body["steps"]][0] == "Validated"
    assert client.get("/stats").json()["incidents"] == body["incidents"]
    assert client.get("/overview").json()["dataset"] == "my_logs.csv"
    assert client.get("/dataset").json()["name"] == "my_logs.csv"


def test_upload_rejects_bad_files(client, tmp_path, monkeypatch):
    monkeypatch.setattr(api, "UPLOAD_DIR", tmp_path / "uploads")
    assert client.post("/upload?filename=x.exe", content=b"abc").status_code == 415
    assert client.post("/upload?filename=x.csv", content=b"").status_code == 400
    r = client.post("/upload?filename=x.csv", content=b"not a log\nreally not\n")
    assert r.status_code == 422 and "9 comma-separated columns" in r.json()["detail"]


def test_upload_size_limit(client, tmp_path, monkeypatch):
    monkeypatch.setattr(api, "UPLOAD_DIR", tmp_path / "uploads")
    monkeypatch.setattr(api, "MAX_UPLOAD_MB", 0)
    assert client.post("/upload?filename=x.csv", content=_log()).status_code == 413