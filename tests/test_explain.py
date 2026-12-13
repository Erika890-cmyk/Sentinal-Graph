"""
Tests for backend/explain.py

Run from the project folder:
    python -m pytest tests -v
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import explain as ex  # noqa: E402
import risk_score as rs  # noqa: E402


def alert(entity, rule, score, start, mitre, etype="user"):
    return {"entity": entity, "rule": rule, "score": score, "start": start, "end": start + 600,
            "entity_type": etype, "mitre": mitre, "reason": f"{rule} evidence for {entity}"}


def incident(*alerts):
    return rs.combine(list(alerts))[0]


def test_clock():
    assert ex.clock(0) == "day 1, 00:00"
    assert ex.clock(86400 + 3 * 3600 + 5 * 60) == "day 2, 03:05"


def test_single_rule_explanation():
    e = ex.explain(incident(alert("U1@DOM1", "failed_login_burst", 45, 1000, "T1110")))
    assert e["entity"] == "U1@DOM1" and e["score"] == 45 and e["level"] == "High"
    assert e["score_breakdown"][0]["points"] == 45
    assert e["mitre"][0]["id"] == "T1110" and e["mitre"][0]["name"] == "Brute Force"
    assert len(e["recommended_actions"]) == 1
    assert "U1@DOM1" in e["headline"] and "45/100" in e["headline"]


def test_multi_rule_explanation_mentions_several_signals():
    e = ex.explain(incident(alert("U1@DOM1", "lateral_movement", 30, 1000, "T1021"),
                            alert("U1@DOM1", "off_hours", 20, 1100, "T1078")))
    assert e["score"] == 50 and len(e["score_breakdown"]) == 2
    assert [m["id"] for m in e["mitre"]] == ["T1021", "T1078"]
    assert "Several different signals" in e["summary"]
    assert len(e["recommended_actions"]) == 2


def test_computer_incident_wording():
    e = ex.explain(incident(alert("C5", "shared_device", 25, 0, "T1078", etype="computer")))
    assert "computer C5" in e["headline"] and e["level"] == "Medium"


def test_json_serialisable_and_markdown():
    items = [ex.explain(incident(alert("U1@DOM1", "off_hours", 20, 0, "T1078")))]
    json.dumps(items)
    md = ex.to_markdown(items)
    assert "# SentinalGraph incident report" in md and "T1078 Valid Accounts" in md