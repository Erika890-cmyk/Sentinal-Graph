import json
from io import BytesIO
from pathlib import Path

import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

import api_logic as logic
import reports
import rule_common as common

openpyxl = pytest.importorskip("openpyxl")


def _make(tmp_path):
    import pandas as pd
    ev = pd.DataFrame({"time": [10, 20, 4000], "src_user": ["U1@D", "U1@D", "U2@D"], "dst_user": ["U1@D", "U1@D", "U2@D"],
                       "src_pc": ["C1", "C1", "C2"], "dst_pc": ["C2", "C3", "C3"], "auth_type": ["NTLM"] * 3,
                       "logon_type": ["Network"] * 3, "orientation": ["LogOn"] * 3, "result": ["Success", "Fail", "Success"]})
    inc = {"entity": "U1@D", "entity_type": "user", "score": 45, "level": "High", "start_s": 10, "end_s": 20, "when": "day 1",
           "headline": "h", "summary": "s",
           "score_breakdown": [{"rule": "failed_login_burst", "title": "Many failed logins", "points": 45, "evidence": "25 failures"}],
           "mitre": [{"id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "url": "u"}],
           "recommended_actions": ["Reset password"]}
    inc["id"] = logic.incident_id(inc)
    return ev, [inc]


def test_workbook_has_all_sheets_and_data(tmp_path):
    ev, items = _make(tmp_path)
    data = reports.workbook_bytes(items, ev, logic.overview(ev, items), "Test file")
    wb = openpyxl.load_workbook(BytesIO(data))
    assert wb.sheetnames == ["Summary", "Incidents", "Top entities", "Rules", "MITRE ATT&CK", "Hourly activity"]
    assert wb["Incidents"]["A2"].value == "U1@D" and wb["Incidents"]["C2"].value == 45
    assert "25 failures" in wb["Incidents"]["H2"].value
    assert wb["Summary"]["B7"].value == 1  # incidents
    assert wb["MITRE ATT&CK"]["A2"].value == "T1110"


def test_workbook_with_no_incidents(tmp_path):
    ev, _ = _make(tmp_path)
    data = reports.workbook_bytes([], ev, logic.overview(ev, []))
    assert openpyxl.load_workbook(BytesIO(data))["Incidents"].max_row == 1