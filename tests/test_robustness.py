"""
Tests for rule_common.score_against_labels and backend/robustness.py helpers

Run from the project folder:
    python -m pytest tests -v
"""
import sys
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import robustness  # noqa: E402
import rule_common as common  # noqa: E402


def labels_file(tmp_path):
    rows = [(1000 + i, "U1@DOM1", "C1", "C2", "brute_force") for i in range(5)]          # attack 1
    rows += [(9000 + i, "U1@DOM1", "C1", "C2", "brute_force") for i in range(5)]         # attack 2 (over 1 h later)
    rows += [(1000, "U2@DOM1", "C1", "C2", "brute_force")]                                # attack 3
    p = tmp_path / "attacks.csv"
    pd.DataFrame(rows, columns=["time", "user", "src_pc", "dst_pc", "attack_type"]).to_csv(p, index=False)
    return p


def test_score_counts_attacks_and_catches(tmp_path):
    p = labels_file(tmp_path)
    alerts = [{"entity": "U1@DOM1", "start": 900, "end": 1100}, {"entity": "U2@DOM1", "start": 0, "end": 5000}]
    assert common.score_against_labels(alerts, p, "brute_force", "user") == (3, 2)


def test_score_no_alerts_and_wrong_type(tmp_path):
    p = labels_file(tmp_path)
    assert common.score_against_labels([], p, "brute_force", "user") == (3, 0)
    assert common.score_against_labels([], p, "off_hours", "user") == (0, 0)


def test_find_generator_missing_raises():
    with pytest.raises(FileNotFoundError):
        robustness.find_generator("definitely_not_here_12345.py")