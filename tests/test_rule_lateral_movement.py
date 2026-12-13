"""
Tests for backend/rule_lateral_movement.py (Rule 3: lateral movement)

Run from the project folder:
    python -m pytest tests -v
"""
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import rule_lateral_movement as rule  # noqa: E402


def events(rows):
    """rows: list of (time, user, src_pc, dst_pc, result)"""
    return pd.DataFrame(rows, columns=["time", "src_user", "src_pc", "dst_pc", "result"])


def hops(user, n, start=1000, step=40, result="Success"):
    """user logs in from one computer to the next, n different computers, one every `step` seconds."""
    return [(start + i * step, user, f"C{i}", f"C{i + 1}", result) for i in range(n)]


def test_fast_hopping_is_detected():
    alerts = rule.find_lateral_movement(events(hops("U1@DOM1", 14)))
    assert len(alerts) == 1
    a = alerts[0]
    assert a["entity"] == "U1@DOM1"
    assert a["computers"] == 14
    assert a["score"] == rule.POINTS
    assert "U1@DOM1" in a["reason"] and "14 different computers" in a["reason"]


def test_just_under_the_threshold_gives_no_alert():
    assert rule.find_lateral_movement(events(hops("U1@DOM1", rule.THRESHOLD - 1))) == []
    assert len(rule.find_lateral_movement(events(hops("U1@DOM1", rule.THRESHOLD + 4)))) == 1


def test_slow_hopping_gives_no_alert():
    # 14 computers, one every 20 minutes: at most 1 or 2 inside any 15-minute window
    assert rule.find_lateral_movement(events(hops("U1@DOM1", 14, step=1200))) == []


def test_logins_on_the_same_computer_are_not_movement():
    rows = [(1000 + i * 40, "U1@DOM1", f"C{i}", f"C{i}", "Success") for i in range(14)]
    assert rule.find_lateral_movement(events(rows)) == []


def test_failed_logins_are_not_counted():
    assert rule.find_lateral_movement(events(hops("U1@DOM1", 14, result="Fail"))) == []


def test_computer_accounts_are_skipped_unless_asked():
    ev = events(hops("C599$@DOM1", 14))
    assert rule.find_lateral_movement(ev) == []
    assert len(rule.find_lateral_movement(ev, include_machines=True)) == 1


def test_users_are_counted_separately():
    rows = hops("U1@DOM1", 7) + hops("U2@DOM1", 7)  # 14 in total, but 7 each
    assert rule.find_lateral_movement(events(rows)) == []


def test_two_episodes_give_two_alerts():
    rows = hops("U1@DOM1", 14, start=1000) + hops("U1@DOM1", 14, start=50000)
    alerts = rule.find_lateral_movement(events(rows))
    assert len(alerts) == 2
    assert alerts[0]["start"] < alerts[1]["start"]


def test_a_user_who_always_reaches_many_computers_is_not_flagged():
    # an administrator touches 15 different computers every 15 minutes, all day
    rows = [(i * 60, "ADMIN@DOM1", "C0", f"S{i % 15}", "Success") for i in range(1440)]
    assert rule.find_lateral_movement(events(rows)) == []


def test_a_spike_by_that_administrator_is_flagged():
    rows = [(i * 60, "ADMIN@DOM1", "C0", f"S{i % 15}", "Success") for i in range(1440)]
    rows += [(40000 + k * 4, "ADMIN@DOM1", "C0", f"X{k}", "Success") for k in range(80)]  # 80 new computers in 5 min
    alerts = rule.find_lateral_movement(events(rows))
    assert len(alerts) == 1
    assert alerts[0]["entity"] == "ADMIN@DOM1"
    assert alerts[0]["peak"] >= 45


def test_works_without_a_src_pc_column():
    ev = events(hops("U1@DOM1", 14)).drop(columns=["src_pc"])
    assert len(rule.find_lateral_movement(ev)) == 1


def test_custom_threshold_and_ratio():
    ev = events(hops("U1@DOM1", 6))
    assert rule.find_lateral_movement(ev) == []
    assert len(rule.find_lateral_movement(ev, threshold=6, ratio=1.0)) == 1


def test_empty_input():
    assert rule.find_lateral_movement(events([])) == []