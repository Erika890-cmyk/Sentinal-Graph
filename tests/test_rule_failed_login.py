"""
Tests for backend/rule_failed_login.py (Rule 1: failed-login burst)

Run from the project folder:
    python -m pytest tests -v
"""
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import rule_failed_login as rule  


def events(rows):
    """rows: list of (time, user, dst_pc, result)"""
    return pd.DataFrame(rows, columns=["time", "src_user", "dst_pc", "result"])


def fails(user, times, pc="C1"):
    return [(t, user, pc, "Fail") for t in times]


def test_burst_is_detected():
    ev = events(fails("U1@DOM1", range(0, 100, 4))) 
    alerts = rule.find_bursts(ev)
    assert len(alerts) == 1
    a = alerts[0]
    assert a["user"] == "U1@DOM1"
    assert a["failures"] == 25
    assert a["score"] == rule.POINTS
    assert a["success_after_s"] is None
    assert "U1@DOM1" in a["reason"] and "25 failed logins" in a["reason"]


def test_just_under_the_threshold_gives_no_alert():
    ev = events(fails("U1@DOM1", range(19)))  # 19 failures
    assert rule.find_bursts(ev) == []


def test_failures_spread_over_time_give_no_alert():
    ev = events(fails("U1@DOM1", range(0, 20 * 200, 200)))  # 20 failures, one every 200 s
    assert rule.find_bursts(ev) == []


def test_window_edge_is_inclusive():
    inside = events(fails("U1@DOM1", [round(i * 300 / 19) for i in range(20)]))
    outside = events(fails("U1@DOM1", [round(i * 301 / 19) for i in range(20)]))
    assert len(rule.find_bursts(inside)) == 1
    assert rule.find_bursts(outside) == []


def test_success_soon_after_adds_points():
    rows = fails("U1@DOM1", range(25)) + [(24 + 100, "U1@DOM1", "C1", "Success")]
    a = rule.find_bursts(events(rows))[0]
    assert a["success_after_s"] == 100
    assert a["score"] == rule.POINTS + rule.POINTS_SUCCESS_AFTER
    assert "successful login" in a["reason"]


def test_success_too_late_adds_nothing():
    rows = fails("U1@DOM1", range(25)) + [(24 + 5000, "U1@DOM1", "C1", "Success")]
    a = rule.find_bursts(events(rows))[0]
    assert a["success_after_s"] is None
    assert a["score"] == rule.POINTS


def test_success_by_another_user_does_not_count():
    rows = fails("U1@DOM1", range(25)) + [(50, "U2@DOM1", "C1", "Success")]
    assert rule.find_bursts(events(rows))[0]["success_after_s"] is None


def test_two_separate_bursts_give_two_alerts():
    rows = fails("U1@DOM1", range(25)) + fails("U1@DOM1", range(10000, 10025))
    alerts = rule.find_bursts(events(rows))
    assert len(alerts) == 2
    assert alerts[0]["start"] < alerts[1]["start"]


def test_one_long_burst_is_one_alert():
    ev = events(fails("U1@DOM1", range(0, 600, 5)))  # 120 failures over 10 minutes
    assert len(rule.find_bursts(ev)) == 1


def test_users_are_counted_separately():
    # 12 failures each for two users at the same time: 24 together, but neither reaches 20
    rows = fails("U1@DOM1", range(12)) + fails("U2@DOM1", range(12))
    assert rule.find_bursts(events(rows)) == []


def test_computer_accounts_are_skipped_unless_asked():
    ev = events(fails("C599$@DOM1", range(25)))
    assert rule.find_bursts(ev) == []
    assert len(rule.find_bursts(ev, include_machines=True)) == 1


def test_counts_distinct_computers():
    rows = [(t, "U1@DOM1", f"C{t % 3}", "Fail") for t in range(30)]
    assert rule.find_bursts(events(rows))[0]["computers"] == 3


def test_custom_threshold():
    ev = events(fails("U1@DOM1", range(5)))
    assert rule.find_bursts(ev) == []
    assert len(rule.find_bursts(ev, threshold=5)) == 1


def test_empty_input():
    assert rule.find_bursts(events([])) == []
