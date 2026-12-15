"""
Tests for backend/api_logic.py (the logic behind the API endpoints)

Run from the project folder:
    python -m pytest tests -v
"""
import json
import sys
from pathlib import Path

import pandas as pd
import pytest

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


EV2 = pd.DataFrame([
    (36100, "U1@DOM1", "C1", "C2", "Success"),          # 10:01, remote
    (36200, "U1@DOM1", "C1", "C1", "Fail"),
    (3 * 3600, "U1@DOM1", "C1", "C3", "Success"),          # 03:00, night, remote
    (2 * 3600 + 3600 * 24, "U2@DOM1", "C9", "C9", "Success"),
    (50, "C7$@DOM1", "C7", "C8", "Success"),                # computer account
], columns=["time", "src_user", "src_pc", "dst_pc", "result"])


def test_rules_info_reads_the_rule_files():
    info = {r["rule"]: r["threshold"] for r in logic.rules_info()}
    assert set(info) == {"failed_login_burst", "lateral_movement", "off_hours", "shared_device"}
    assert "20+ failures" in info["failed_login_burst"]


def test_overview_numbers():
    items = [inc("U1@DOM1", 50, "High", ["off_hours"], ["T1078"], start=10800)]
    o = logic.overview(EV2, items, {"rows_read": 99, "rows_kept": 90})
    assert o["pipeline"] == {"rows_read": 99, "rows_kept": 90, "entities": 2 + 6, "login_events": 5, "incidents": 1}
    k = {x["key"]: x for x in o["kpis"]}
    assert k["users"]["value"] == 2 and k["high"]["value"] == 1 and k["events"]["value"] == 5
    assert sum(o["trend"]["events"]) == 5 and sum(o["trend"]["incidents"]) == 1
    assert len(o["trend"]["events"]) == len(o["trend"]["incidents"]) == len(k["events"]["spark"])
    assert o["severity"]["High"] == 1
    assert {r["rule"]: r["alerts"] for r in o["rules"]}["off_hours"] == 1


def test_overview_without_report_and_empty_events():
    o = logic.overview(EV2.iloc[0:0], [], None)
    assert o["pipeline"]["rows_read"] is None and o["pipeline"]["login_events"] == 0


def test_incident_events_rows_and_signals():
    i = inc("U1@DOM1", 50, "High", ["off_hours"], ["T1078"], start=3 * 3600)
    i["end_s"] = 36200
    out = logic.incident_events(EV2, i)
    assert out["total"] == 3 and [r["resource"] for r in out["rows"]] == ["C3", "C2", "C1"]
    sig = [r["signal"] for r in out["rows"]]
    assert sig == ["Night-time, Remote", "Remote", "Failed login"]
    assert out["rows"][0]["clock"] == "day 1, 03:00:00"


def test_incident_events_limit_and_computer():
    i = inc("C3", 25, "Medium", ["shared_device"], ["T1078"], start=3 * 3600, etype="computer")
    out = logic.incident_events(EV2, i, pad_s=0)
    assert out["total"] == 1 and out["rows"][0]["user"] == "U1@DOM1"
    big = pd.DataFrame([(i, "U1@DOM1", "C1", "C2", "Success") for i in range(100)], columns=EV2.columns)
    j = inc("U1@DOM1", 50, "High", ["x"], ["T1"], start=0)
    j["end_s"] = 100
    r = logic.incident_events(big, j, limit=10)
    assert r["total"] == 100 and r["shown"] == 10


def test_upload_history_keeps_newest_first_and_limits_size(tmp_path):
    f = tmp_path / "up" / "history.json"
    assert logic.read_history(f) == []
    for n in range(12):
        logic.add_history(f, {"file": f"f{n}.csv"}, keep=10)
    h = logic.read_history(f)
    assert len(h) == 10 and h[0]["file"] == "f11.csv" and h[-1]["file"] == "f2.csv"


def test_upload_history_survives_a_damaged_file(tmp_path):
    f = tmp_path / "history.json"
    f.write_text("{not json", encoding="utf-8")
    assert logic.read_history(f) == []
    assert logic.add_history(f, {"file": "a.csv"}) == [{"file": "a.csv"}]


def _graph_fixture():
    ev = pd.DataFrame({"time": [100, 110, 120, 130, 5000], "src_user": ["U1@D", "U1@D", "U1@D", "U2@D", "U1@D"],
                       "dst_user": ["U1@D", "U1@D", "U1@D", "U2@D", "U1@D"], "src_pc": ["C1"] * 5,
                       "dst_pc": ["C2", "C3", "C3", "C2", "C9"], "auth_type": ["x"] * 5, "logon_type": ["x"] * 5,
                       "orientation": ["LogOn"] * 5, "result": ["Fail", "Success", "Success", "Success", "Success"]})
    inc = {"entity": "U1@D", "entity_type": "user", "score": 50, "level": "High", "start_s": 100, "end_s": 130, "when": "w",
           "score_breakdown": [{"rule": "lateral_movement", "title": "Moving", "points": 30, "evidence": ""}], "mitre": []}
    inc["id"] = logic.incident_id(inc)
    low = {**inc, "entity": "U2@D", "score": 10, "level": "Low", "id": "U2@D__100"}
    return ev, [inc, low]


def test_graph_overview_uses_only_chosen_incidents_and_window():
    ev, items = _graph_fixture()
    g = logic.graph_overview(ev, items, "high_risk", pad_s=0)
    ids = {n["data"]["id"] for n in g["nodes"]}
    assert ids == {"U1@D", "C2", "C3"}  # C9 is outside the window, U2 is Low risk
    edge = {e["data"]["id"]: e["data"] for e in g["edges"]}["U1@D->C2"]
    assert edge["count"] == 1 and edge["failures"] == 1
    assert [n["data"]["risk"] for n in g["nodes"] if n["data"]["id"] == "U1@D"] == [50]
    assert g["rows"][0]["entity"] == "U1@D" and g["rows"][0]["connections"] == 2


def test_graph_overview_rule_preset_and_unknown_preset():
    ev, items = _graph_fixture()
    assert logic.graph_overview(ev, items, "failed_logins")["nodes"] == []
    assert logic.graph_overview(ev, items, "many_computers")["incidents"] == 2
    with pytest.raises(ValueError):
        logic.graph_overview(ev, items, "nope")


def _ev(rows):
    # the same five columns rule_common.load_csv keeps
    return pd.DataFrame([[t, u, sp, dp, r] for t, u, sp, dp, r in rows], columns=["time", "src_user", "src_pc", "dst_pc", "result"])


def test_hourly_failed_counts_by_hour_of_day():
    ev = _ev([(100, "U1", "C1", "C2", "Fail"), (3700, "U1", "C1", "C2", "Success"), (86400 + 130, "U2", "C1", "C2", "Fail")])
    h = logic.hourly_failed(ev)
    assert len(h) == 24 and h[0] == {"hour": 0, "failed": 2, "success": 0} and h[1]["success"] == 1


def test_alerts_by_day_groups_levels():
    items = [{"start_s": 10, "level": "High"}, {"start_s": 20, "level": "Low"}, {"start_s": 90000, "level": "High"}]
    assert logic.alerts_by_day(items) == [{"day": 1, "High": 1, "Medium": 0, "Low": 1}, {"day": 2, "High": 1, "Medium": 0, "Low": 0}]


def test_user_table_sorts_by_risk_and_filters():
    ev = _ev([(100, "U1", "C1", "C2", "Fail"), (200, "U1", "C1", "C3", "Success"), (300, "U2", "C1", "C2", "Success")])
    items = [{"entity": "U2", "entity_type": "user", "score": 60}]
    t = logic.user_table(ev, items)
    assert [r["user"] for r in t["rows"]] == ["U2", "U1"] and t["rows"][1]["computers"] == 2 and t["rows"][1]["night"] == 2
    assert [r["user"] for r in logic.user_table(ev, items, "u1")["rows"]] == ["U1"]


def test_hunt_thresholds_and_kinds():
    ev = _ev([(100 + i, "U1", "C1", f"C{i}", "Fail") for i in range(5)] + [(100, "U2", "C1", "C0", "Success")])
    assert logic.hunt(ev, "failed", 5)["rows"][0]["entity"] == "U1"
    assert logic.hunt(ev, "failed", 6)["rows"] == []
    assert logic.hunt(ev, "computers", 5)["rows"][0]["count"] == 5
    assert logic.hunt(ev, "night", 1)["total"] == 2
    assert logic.hunt(ev, "shared", 1)["entity"] == "Computer"
    with pytest.raises(ValueError):
        logic.hunt(ev, "nope")


def test_search_events_filters_and_pages():
    ev = _ev([(100, "U1", "C1", "C2", "Fail"), (200, "U2", "C5", "C2", "Success"), (300, "U1", "C1", "C3", "Success")])
    assert logic.search_events(ev, user="u1")["total"] == 2
    assert logic.search_events(ev, computer="C5")["rows"][0]["user"] == "U2"
    assert logic.search_events(ev, result="Fail")["total"] == 1
    assert logic.search_events(ev, limit=1, offset=2)["rows"][0]["to"] == "C3"


def test_playbooks_cover_every_rule():
    pb = logic.playbooks()
    assert {p["rule"] for p in pb} == {"failed_login_burst", "lateral_movement", "off_hours", "shared_device"}
    assert all(p["mitre_id"].startswith("T") and p["action"] for p in pb)


def test_band_counts_range_and_previous_period():
    ev = _ev([(10, "U", "C1", "C2", "Success"), (3600 * 30, "U", "C1", "C2", "Success"), (3600 * 31, "U", "C1", "C2", "Fail"),
              (3600 * 47, "U", "C1", "C2", "Success")])
    items = [{"id": "a", "start_s": 20, "score_breakdown": [1, 2]}, {"id": "b", "start_s": 3600 * 40, "score_breakdown": [1]}]
    b = logic.band(ev, items, 24)  # last 24 hours: from hour 24 to 48
    assert b["now"]["events"] == 3 and b["now"]["incidents"] == 1 and b["now"]["alerts"] == 1 and b["now"]["ids"] == ["b"]
    assert b["previous"] == {"events": 1, "incidents": 1, "alerts": 2}
    allb = logic.band(ev, items, 0)
    assert allb["now"]["events"] == 4 and allb["previous"] is None and allb["label"] == "All data"


def test_spikes_flags_only_the_burst_hour():
    rows = [(h * 3600 + 5, "U1", "C1", "C2", "Fail") for h in range(24) for _ in range(2)]
    rows += [(10 * 3600 + 60 + i, "U2", "C1", "C2", "Fail") for i in range(60)]
    r = logic.spikes(_ev(rows))
    assert [x["hour"] for x in r["spikes"]] == [10] and r["spikes"][0]["failed"] == 62
    assert len(r["series"]) == 24 and r["spikes"][0]["z"] >= 3


def test_spikes_quiet_data_and_min_failed():
    rows = [(h * 3600, "U1", "C1", "C2", "Fail") for h in range(24)] + [(5 * 3600 + 1, "U1", "C1", "C2", "Fail")]
    assert logic.spikes(_ev(rows))["spikes"] == []          # 2 failures is not a spike
    assert logic.spikes(_ev([]))["spikes"] == []