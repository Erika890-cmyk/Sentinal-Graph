"""
Tests for backend/pipeline.py (the upload pipeline)

Run from the project folder:
    python -m pytest tests -v
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import pipeline  # noqa: E402


def line(t, user, src, dst, result="Success", orient="LogOn"):
    return f"{t},{user},{user},{src},{dst},Kerberos,Network,{orient},{result}"


def write(tmp_path, lines, name="logs.csv"):
    p = tmp_path / name
    p.write_text("\n".join(lines) + "\n")
    return p


def attack_file(tmp_path):
    rows = [line(36000 + i * 5, "U1@DOM1", "C1", "C2", "Fail") for i in range(25)]        # a failed-login burst
    rows += [line(36200, "U1@DOM1", "C1", "C2", "Success")]
    rows += [line(40000 + i, f"U{i + 5}@DOM1", "C1", "C2") for i in range(15)]            # quiet normal users
    rows += ["garbage line"]
    return write(tmp_path, rows)


def test_full_pipeline_finds_the_burst_and_writes_files(tmp_path):
    r = pipeline.run_pipeline(attack_file(tmp_path), tmp_path / "work", with_ml=False)
    assert r["report"]["rows_read"] == 42 and r["report"]["bad_rows"] == 1
    assert r["incidents"] == 1 and r["levels"]["High"] == 1
    items = json.loads(Path(r["incidents_file"]).read_text())
    assert items[0]["entity"] == "U1@DOM1" and items[0]["score_breakdown"][0]["rule"] == "failed_login_burst"
    assert Path(r["events_file"]).exists() and Path(r["report_file"]).exists()
    assert [s["name"] for s in r["steps"]] == ["Validated", "Events loaded", "Rules and model", "Scored and explained"]


def test_pipeline_with_the_model_still_runs(tmp_path):
    r = pipeline.run_pipeline(attack_file(tmp_path), tmp_path / "work", with_ml=True)
    assert r["incidents"] >= 1


def test_clean_file_with_no_attacks_gives_zero_incidents(tmp_path):
    p = write(tmp_path, [line(36000 + i * 600, f"U{i}@DOM1", "C1", f"C{i % 4 + 2}") for i in range(20)])
    r = pipeline.run_pipeline(p, tmp_path / "work", with_ml=False)
    assert r["incidents"] == 0 and r["levels"] == {"High": 0, "Medium": 0, "Low": 0}


def test_file_with_no_valid_rows_gives_a_readable_error(tmp_path):
    p = write(tmp_path, ["this is not", "a login log"])
    with pytest.raises(pipeline.PipelineError) as e:
        pipeline.run_pipeline(p, tmp_path / "work")
    assert "9 comma-separated columns" in str(e.value)


def test_file_with_only_logoff_rows_gives_a_readable_error(tmp_path):
    p = write(tmp_path, [line(100 + i, "U1@DOM1", "C1", "C2", orient="LogOff") for i in range(5)])
    with pytest.raises(pipeline.PipelineError) as e:
        pipeline.run_pipeline(p, tmp_path / "work")
    assert "no LogOn rows" in str(e.value)