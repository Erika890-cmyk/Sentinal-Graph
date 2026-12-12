"""
Tests for backend/rule_off_hours.py (Rule 4: off-hours activity)

Run from the project folder:
    python -m pytest tests -v
"""
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import rule_off_hours as rule  # noqa: E402

H = 3600


def events(rows):
    """rows: list of (time, user, result)"""
    return pd.DataFrame(rows, columns=["time", "src_user", "result"])


def burst(user, n, day=2, hour=3, step=120, result="Success"):
    start = day * 86400 + hour * H
    return [(start + i * step, user, result) for i in range(n)]


def daytime(user, days=7):
    """normal working-hours logins, one every 30 minutes from 09:00 to 17:00"""
    return [(d * 86400 + 9 * H + k * 1800, user, "Success") for d in range(days) for k in range(16)]


def test_night_burst_is_detected():
    alerts = rule.find_off_hours(events(burst("U1@DOM1", 8) + daytime("U1@DOM1")))
    assert len(alerts) == 1
    a = alerts[0]
    assert a["entity"] == "U1@DOM1" and a["score"] == rule.POINTS and a["peak"] == 8
    assert "U1@DOM1" in a["reason"] and "8 logins" in a["reason"]


def test_same_burst_in_daytime_is_not_flagged():
    assert rule.find_off_hours(events(burst("U1@DOM1", 8, hour=11))) == []


def test_small_night_activity_is_normal():
    assert rule.find_off_hours(events(burst("U1@DOM1", 4))) == []


def test_slow_night_logins_are_not_a_burst():
    # 8 logins but 20 minutes apart: at most 2 inside any 30 minutes
    assert rule.find_off_hours(events(burst("U1@DOM1", 8, step=1200))) == []


def test_failed_logins_are_not_counted():
    assert rule.find_off_hours(events(burst("U1@DOM1", 8, result="Fail"))) == []


def test_computer_accounts_are_skipped_unless_asked():
    ev = events(burst("C5$@DOM1", 8))
    assert rule.find_off_hours(ev) == []
    assert len(rule.find_off_hours(ev, include_machines=True)) == 1


def test_a_night_owl_is_not_flagged():
    # this user has an 8-login night burst every single night
    rows = []
    for d in range(5):
        rows += burst("OWL@DOM1", 8, day=d)
    assert rule.find_off_hours(events(rows)) == []


def test_unusually_big_burst_by_a_night_owl_is_flagged():
    rows = []
    for d in range(5):
        rows += burst("OWL@DOM1", 6, day=d)
    rows += burst("OWL@DOM1", 15, day=5)       # 15 >= 1.5 x 6
    alerts = rule.find_off_hours(events(rows))
    assert len(alerts) == 1 and alerts[0]["peak"] == 15


def test_users_are_counted_separately():
    rows = burst("U1@DOM1", 3) + burst("U2@DOM1", 3)
    assert rule.find_off_hours(events(rows)) == []


def test_two_nights_give_two_alerts():
    rows = burst("U1@DOM1", 8, day=1) + burst("U1@DOM1", 8, day=4)
    assert len(rule.find_off_hours(events(rows))) == 2


def test_offset_moves_the_night():
    # events at clock 03:00 data time; with a +10h offset they are at 13:00 (daytime)
    ev = events(burst("U1@DOM1", 8))
    assert len(rule.find_off_hours(ev)) == 1
    assert rule.find_off_hours(ev, offset_s=10 * H) == []


def test_empty_input():
    assert rule.find_off_hours(events([])) == []