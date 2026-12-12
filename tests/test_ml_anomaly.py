"""
Tests for backend/ml_anomaly.py (Isolation Forest)

Run from the project folder:
    python -m pytest tests -v
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import ml_anomaly as ml  # noqa: E402


def make_events(seed=0, users=20, days=3):
    rng = np.random.default_rng(seed)
    rows = []
    for u in range(users):
        for d in range(days):
            for _ in range(10):
                t = d * 86400 + int(rng.integers(9 * 3600, 17 * 3600))
                pc = f"C{int(rng.integers(0, 3))}"
                rows.append((t, f"U{u}@DOM1", pc, pc, "Success"))
    return pd.DataFrame(rows, columns=["time", "src_user", "src_pc", "dst_pc", "result"])


def test_features_one_row_per_user_window():
    ev = pd.DataFrame([(10, "U1@DOM1", "C1", "C2", "Success"), (20, "U1@DOM1", "C1", "C3", "Fail"),
                       (4000, "U1@DOM1", "C1", "C2", "Success")],
                      columns=["time", "src_user", "src_pc", "dst_pc", "result"])
    f = ml.build_features(ev)
    assert len(f) == 2
    first = f.iloc[0]
    assert first["n"] == 2 and first["fails"] == 1 and first["dst"] == 2 and first["fail_ratio"] == 0.5


def test_night_flag():
    ev = pd.DataFrame([(3 * 3600, "U1@DOM1", "C1", "C2", "Success"), (12 * 3600, "U1@DOM1", "C1", "C2", "Success")],
                      columns=["time", "src_user", "src_pc", "dst_pc", "result"])
    f = ml.build_features(ev).sort_values("bin")
    assert list(f["night"]) == [1, 0]


def test_machine_accounts_are_skipped():
    ev = pd.DataFrame([(10, "C1$@DOM1", "C1", "C2", "Success")], columns=["time", "src_user", "src_pc", "dst_pc", "result"])
    assert ml.build_features(ev).empty


def test_obvious_outlier_gets_the_highest_anomaly_score():
    ev = make_events()
    # one user fails 60 times and reaches 40 computers within one window, in the middle of the night
    storm = [(2 * 86400 + 2 * 3600 + i * 10, "U5@DOM1", "C0", f"X{i % 40}", "Fail") for i in range(60)]
    ev = pd.concat([ev, pd.DataFrame(storm, columns=ev.columns)], ignore_index=True)
    scored = ml.score_windows(ml.build_features(ev), contamination=0.01)
    top = scored.nlargest(1, "anomaly").iloc[0]
    assert top["src_user"] == "U5@DOM1" and bool(top["flag"])


def test_same_seed_same_result():
    f = ml.build_features(make_events())
    a = ml.score_windows(f)["anomaly"].to_numpy()
    b = ml.score_windows(f)["anomaly"].to_numpy()
    assert np.allclose(a, b)


def test_tiny_input_does_not_crash():
    ev = make_events(users=1, days=1).head(3)
    scored = ml.score_windows(ml.build_features(ev))
    assert not scored["flag"].any()


def test_empty_input():
    ev = pd.DataFrame(columns=["time", "src_user", "src_pc", "dst_pc", "result"])
    assert ml.score_windows(ml.build_features(ev)).empty


def _alert(user, start, end, etype="user"):
    return {"entity": user, "entity_type": etype, "rule": "off_hours", "mitre": "T1078", "score": 20,
            "start": start, "end": end, "reason": "x"}


def _scored(rows):
    return pd.DataFrame(rows, columns=["src_user", "bin", "n", "fails", "dst", "anomaly", "flag"])


def test_support_alert_added_when_forest_agrees():
    scored = _scored([("U1@DOM1", 10, 30, 20, 5, 0.8, True)])
    out = ml.support_alerts(scored, [_alert("U1@DOM1", 18000, 18500)])
    assert len(out) == 1 and out[0]["rule"] == "ml_anomaly" and out[0]["score"] == ml.POINTS and out[0]["mitre"] is None


def test_no_support_when_forest_did_not_flag_or_other_time_or_computer():
    scored = _scored([("U1@DOM1", 10, 30, 20, 5, 0.8, False), ("U2@DOM1", 500, 30, 20, 5, 0.8, True)])
    assert ml.support_alerts(scored, [_alert("U1@DOM1", 18000, 18500)]) == []
    assert ml.support_alerts(scored, [_alert("U2@DOM1", 18000, 18500)]) == []
    assert ml.support_alerts(scored, [_alert("U1@DOM1", 18000, 18500, etype="computer")]) == []


def test_ml_signal_raises_the_incident_score_and_keeps_mitre_clean():
    import risk_score as rs
    scored = _scored([("U1@DOM1", 10, 30, 20, 5, 0.8, True)])
    alerts = [_alert("U1@DOM1", 18000, 18500)]
    inc = rs.combine(alerts + ml.support_alerts(scored, alerts))[0]
    assert inc["score"] == 30 and inc["mitre"] == ["T1078"] and "ml_anomaly" in inc["rules"]