"""
Tests for backend/evaluate.py (precision, recall, F1)

Run from the project folder:
    python -m pytest tests -v
"""
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import evaluate as ev  # noqa: E402


def S(values):
    return pd.Series(values, dtype=bool)


def test_metrics_basic():
    m = ev.metrics(S([1, 1, 1, 0, 0, 0]), S([1, 1, 0, 1, 0, 0]))
    assert (m["TP"], m["FP"], m["FN"], m["TN"]) == (2, 1, 1, 2)
    assert abs(m["precision"] - 2 / 3) < 1e-9 and abs(m["recall"] - 2 / 3) < 1e-9 and abs(m["f1"] - 2 / 3) < 1e-9


def test_metrics_perfect_and_empty():
    m = ev.metrics(S([1, 0]), S([1, 0]))
    assert m["precision"] == m["recall"] == m["f1"] == 1.0
    z = ev.metrics(S([0, 0]), S([0, 0]))          # no attacks, none predicted: no division by zero
    assert z["precision"] == z["recall"] == z["f1"] == 0.0


def test_metrics_never_predicts():
    m = ev.metrics(S([1, 1, 0]), S([0, 0, 0]))
    assert m["recall"] == 0.0 and m["precision"] == 0.0 and m["FN"] == 2


def test_evaluate_on_a_tiny_dataset():
    # one user fails 25 times in 2 minutes (rule 1 fires); nine quiet users log in once
    rows = [(1000 + i * 5, "U1@DOM1", "C1", "C2", "Fail") for i in range(25)]
    rows += [(1200, "U1@DOM1", "C1", "C2", "Success")]
    rows += [(5000 + i, f"U{i + 2}@DOM1", "C1", "C2", "Success") for i in range(12)]
    events = pd.DataFrame(rows, columns=["time", "src_user", "src_pc", "dst_pc", "result"])
    labels = pd.DataFrame([(1000 + i * 5, "U1@DOM1", "C1", "C2", "brute_force") for i in range(25)],
                          columns=["time", "user", "src_pc", "dst_pc", "attack_type"])
    df, w = ev.evaluate(events, labels)
    rules = df[df["method"] == "Rules only"].iloc[0]
    assert rules["TP"] == 1 and rules["FP"] == 0 and rules["FN"] == 0 and rules["recall"] == 1.0
    assert set(df["method"]) == {"Rules only", "Isolation Forest only", "Rules + Forest (either)"}
    assert (df["TP"] + df["FP"] + df["FN"] + df["TN"] == len(w)).all()


def test_shared_device_only_windows_are_ignored():
    rows = [(1000, "U1@DOM1", "C1", "C9", "Success"), (9000, "U2@DOM1", "C1", "C2", "Success")]
    events = pd.DataFrame(rows, columns=["time", "src_user", "src_pc", "dst_pc", "result"])
    labels = pd.DataFrame([(1000, "U1@DOM1", "C1", "C9", "shared_device")],
                          columns=["time", "user", "src_pc", "dst_pc", "attack_type"])
    _, w = ev.evaluate(events, labels)
    assert "U1@DOM1" not in set(w["src_user"])