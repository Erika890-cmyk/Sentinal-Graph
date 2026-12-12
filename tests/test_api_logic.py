"""
Tests for backend/api_logic.py (the logic behind the API endpoints)

Run from the project folder:
    python -m pytest tests -v
"""
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import api_logic as logic  # noqa: E402


def inc(entity, score, level, rules, mitre, start=100, etype="user"):
    return {"entity": entity, "entity_type": etype, "score": score, "level": level, "start_s": start, "end_s": start + 60,
            "when": "day 1", "headline": f"{level} {entity}", "summary": "s",
            "score_breakdown": [{"rule": r, "title": r, "points": 10, "evidence": "e"} for r in rules],
            "mitre": [{"id": m, "name": "N", "tactic": "T", "url": "u"} for m in mitre], "recommended_actions": []}


ITEMS = [inc("U1@DOM1", 50, "High", ["lateral_movement", "off_hours"], ["T1021", "T1078"]),
         inc("U2@DOM1", 45, "High", ["failed_login_burst"], ["T1110"]),
         inc("C5", 25, "Medium", ["shared_device"], ["T1078"], etype="computer"),
         inc("U3@DOM1", 20, "Low", ["off_hours"], ["T1078"])]
for i in ITEMS:
    i["id"] = logic.incident_id(i)


def test_load_incidents_adds_ids(tmp_path):
    p = tmp_path / "i.json"
    p.write_text(json.dumps([inc("U1@DOM1", 50, "High", ["off_hours"], ["T1078"], start=77)]))
    assert logic.load_incidents(p)[0]["id"] == "U1@DOM1__77"


def test_filters():
    assert len(logic.filter_incidents(ITEMS)) == 4
    assert [i["entity"] for i in logic.filter_incidents(ITEMS, level="high")] == ["U1@DOM1", "U2@DOM1"]
    assert [i["entity"] for i in logic.filter_incidents(ITEMS, min_score=40)] == ["U1@DOM1", "U2@DOM1"]
    assert [i["entity"] for i in logic.filter_incidents(ITEMS, entity="u3")] == ["U3@DOM1"]
    assert [i["entity"] for i in logic.filter_incidents(ITEMS, rule="shared_device")] == ["C5"]
    assert len(logic.filter_incidents(ITEMS, mitre="t1078")) == 3
    assert len(logic.filter_incidents(ITEMS, limit=2)) == 2
    assert logic.filter_incidents(ITEMS, level="High", min_score=99) == []


def test_summary_is_short_form():
    s = logic.summary(ITEMS[0])
    assert s["id"] == "U1@DOM1__100" and s["rules"] == ["lateral_movement", "off_hours"] and s["mitre"] == ["T1021", "T1078"]
    assert "summary" not in s


def test_stats():
    s = logic.stats(ITEMS)
    assert s["incidents"] == 4 and s["by_level"] == {"High": 2, "Medium": 1, "Low": 1}
    assert s["by_rule"]["off_hours"] == 2 and s["by_mitre"]["T1078 N"] == 3 and s["top_score"] == 50


def test_stats_empty():
    assert logic.stats([]) == {"incidents": 0, "by_level": {"High": 0, "Medium": 0, "Low": 0},
                               "by_rule": {}, "by_mitre": {}, "top_score": 0}


EV = pd.DataFrame([(10, "U1@DOM1", "C1", "Success"), (20, "U1@DOM1", "C1", "Fail"), (30, "U1@DOM1", "C2", "Success"),
                   (5000, "U1@DOM1", "C3", "Success"), (40, "U2@DOM1", "C1", "Success")],
                  columns=["time", "src_user", "dst_pc", "result"])


def test_user_graph():
    g = logic.build_graph(EV, "U1@DOM1")
    ids = {n["data"]["id"] for n in g["nodes"]}
    assert ids == {"U1@DOM1", "C1", "C2", "C3"}
    e = {x["data"]["target"]: x["data"] for x in g["edges"]}
    assert e["C1"]["count"] == 2 and e["C1"]["failures"] == 1 and e["C2"]["failures"] == 0
    assert g["nodes"][0]["data"]["centre"] is True and g["truncated"] is False


def test_computer_graph():
    g = logic.build_graph(EV, "C1", "computer")
    assert {n["data"]["id"] for n in g["nodes"]} == {"C1", "U1@DOM1", "U2@DOM1"}
    assert all(x["data"]["target"] == "C1" for x in g["edges"])


def test_graph_time_window():
    g = logic.build_graph(EV, "U1@DOM1", start=0, end=100)
    assert {n["data"]["id"] for n in g["nodes"]} == {"U1@DOM1", "C1", "C2"}


def test_graph_unknown_entity_has_only_centre():
    assert len(logic.build_graph(EV, "NOBODY")["nodes"]) == 1


def test_graph_truncates():
    ev = pd.DataFrame([(i, "U1@DOM1", f"C{i}", "Success") for i in range(30)], columns=EV.columns)
    g = logic.build_graph(ev, "U1@DOM1", max_nodes=10)
    assert len(g["nodes"]) == 11 and g["truncated"] is True