"""
Tests for backend/rule_shared_device.py 

Run from the project folder:
    python -m pytest tests -v
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import rule_shared_device as rule  # noqa: E402


def events(rows):
    """rows: list of (time, user, dst_pc, result)"""
    return pd.DataFrame(rows, columns=["time", "src_user", "dst_pc", "result"])


def logins(pc, n_users, start=1000, step=60, prefix="U", result="Success"):
    """n_users different users log in to one computer, one every `step` seconds."""
    return [(start + i * step, f"{prefix}{i}@DOM1", pc, result) for i in range(n_users)]


# ---- rolling_distinct -----------------------------------------------------------------

def test_rolling_distinct_counts_different_users_in_the_window():
    t = np.array([0, 10, 20, 100, 5000])
    u = np.array(["a", "b", "a", "c", "a"])
    distinct, left = rule.rolling_distinct(t, u, window_s=60)
    assert list(distinct) == [1, 2, 2, 1, 1]  # at t=100 the window [40, 100] holds only c
    assert left[3] == 3


# ---- the rule -------------------------------------------------------------------------

def test_many_users_on_a_quiet_computer_is_detected():
    alerts = rule.find_shared_devices(events(logins("C9", 25)))
    assert len(alerts) == 1
    a = alerts[0]
    assert a["entity"] == "C9"
    assert a["users"] == 25
    assert a["score"] == rule.POINTS
    assert "C9" in a["reason"] and "25 different users" in a["reason"]


def test_just_under_the_threshold_gives_no_alert():
    assert rule.find_shared_devices(events(logins("C9", 19))) == []


def test_users_spread_over_many_hours_give_no_alert():
    # 25 users, one every 10 minutes: at most 7 in any hour
    assert rule.find_shared_devices(events(logins("C9", 25, step=600))) == []


def test_failed_logins_are_not_counted():
    assert rule.find_shared_devices(events(logins("C9", 25, result="Fail"))) == []


def test_computer_accounts_are_not_counted_unless_asked():
    ev = events(logins("C9", 25, prefix="C", result="Success"))
    ev["src_user"] = [f"C{i}$@DOM1" for i in range(25)]
    assert rule.find_shared_devices(ev) == []
    assert len(rule.find_shared_devices(ev, include_machines=True)) == 1


def test_computers_are_counted_separately():
    rows = logins("C1", 12) + logins("C2", 12, prefix="V")  # 24 users in total, but 12 per computer
    assert rule.find_shared_devices(events(rows)) == []


def test_two_episodes_on_one_computer_give_two_alerts():
    rows = logins("C9", 25, start=1000) + logins("C9", 25, start=50000, prefix="W")
    alerts = rule.find_shared_devices(events(rows))
    assert len(alerts) == 2
    assert alerts[0]["start"] < alerts[1]["start"]


def test_a_busy_server_is_not_flagged_for_its_normal_load():
    # 30 users take turns on a server all day: always about 30 different users per hour
    rows = [(i * 60, f"U{i % 30}@DOM1", "SRV", "Success") for i in range(1440)]
    assert rule.find_shared_devices(events(rows)) == []


def test_a_spike_on_a_busy_server_is_flagged():
    rows = [(i * 60, f"U{i % 30}@DOM1", "SRV", "Success") for i in range(1440)]
    rows += [(40000 + k * 6, f"X{k}@DOM1", "SRV", "Success") for k in range(100)]  # 100 new users in 10 minutes
    alerts = rule.find_shared_devices(events(rows))
    assert len(alerts) == 1
    assert alerts[0]["entity"] == "SRV"
    assert alerts[0]["peak"] >= 90


def test_custom_threshold_and_ratio():
    ev = events(logins("C9", 8))
    assert rule.find_shared_devices(ev) == []
    assert len(rule.find_shared_devices(ev, threshold=8, ratio=1.0)) == 1


def test_empty_input():
    assert rule.find_shared_devices(events([])) == []
