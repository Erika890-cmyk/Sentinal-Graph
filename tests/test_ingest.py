"""
Tests for backend/ingest.py

Run from the project folder:
    python -m pytest tests -v
"""
import gzip
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import ingest  # noqa: E402

GOOD = "100,U1@DOM1,U1@DOM1,C1,C2,NTLM,Network,LogOn,Success"
GOOD_FAIL = "101,U1@DOM1,U1@DOM1,C1,C2,NTLM,Network,LogOn,Fail"
UNKNOWN_TYPES = "102,U2@DOM1,U2@DOM1,C3,C4,?,?,LogOff,Success"  # '?' is allowed for auth_type and logon_type


def write(tmp_path, lines, name="in.csv"):
    p = tmp_path / name
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def run(tmp_path, lines, **kw):
    src = write(tmp_path, lines)
    return ingest.ingest(src, tmp_path / "out", **kw)


# ---- check_row: one row at a time ----------------------------------------------------

def test_good_row_is_valid():
    assert ingest.check_row(GOOD.split(",")) is None


def test_question_marks_are_allowed():
    assert ingest.check_row(UNKNOWN_TYPES.split(",")) is None


@pytest.mark.parametrize("line, reason", [
    ("100,U1@D,U1@D,C1,C2,NTLM,Network,LogOn", "wrong_field_count"),        # 8 fields
    ("100,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Success,extra", "wrong_field_count"),  # 10 fields
    ("abc,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Success", "bad_time"),
    ("-5,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Success", "bad_time"),
    ("1.5,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Success", "bad_time"),
    ("100,,U1@D,C1,C2,NTLM,Network,LogOn,Success", "missing_value"),         # empty src_user
    ("100,U1@D,U1@D,C1,,NTLM,Network,LogOn,Success", "missing_value"),       # empty dst_pc
    ("100,U1@D,U1@D,C1,C2,NTLM,Network,,Success", "missing_value"),          # empty orientation
    ("100,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Maybe", "bad_result"),
    ("100,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,success", "bad_result"),        # wrong case
])
def test_bad_rows_get_the_right_reason(line, reason):
    assert ingest.check_row(line.split(",")) == reason


# ---- ingest: whole file ---------------------------------------------------------------

def test_counts_for_a_clean_file(tmp_path):
    r = run(tmp_path, [GOOD, GOOD_FAIL, UNKNOWN_TYPES])
    assert r["rows_read"] == 3
    assert r["rows_kept"] == 3
    assert r["bad_rows"] == 0
    assert r["duplicates_removed"] == 0
    assert r["kept_percent"] == 100.0


def test_bad_rows_are_counted_and_written_with_a_reason(tmp_path):
    r = run(tmp_path, [GOOD, "abc,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Success", "1,2,3"])
    assert r["rows_kept"] == 1
    assert r["bad_rows"] == 2
    assert r["bad_rows_by_reason"] == {"bad_time": 1, "wrong_field_count": 1}
    bad_text = (tmp_path / "out" / "bad_rows.csv").read_text(encoding="utf-8")
    assert "bad_time" in bad_text and "wrong_field_count" in bad_text


def test_duplicates_are_removed_by_default(tmp_path):
    r = run(tmp_path, [GOOD, GOOD, GOOD, GOOD_FAIL])
    assert r["rows_read"] == 4
    assert r["rows_kept"] == 2
    assert r["duplicates_removed"] == 2


def test_keep_duplicates_option(tmp_path):
    r = run(tmp_path, [GOOD, GOOD, GOOD], keep_duplicates=True)
    assert r["rows_kept"] == 3
    assert r["duplicates_removed"] == 0


def test_read_equals_kept_plus_duplicates_plus_bad(tmp_path):
    lines = [GOOD, GOOD, GOOD_FAIL, "x,y", UNKNOWN_TYPES, "100,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Nope"]
    r = run(tmp_path, lines)
    assert r["rows_read"] == r["rows_kept"] + r["duplicates_removed"] + r["bad_rows"]


def test_header_row_and_blank_lines_are_not_counted(tmp_path):
    header = "time,src_user,dst_user,src_pc,dst_pc,auth_type,logon_type,orientation,result"
    r = run(tmp_path, [header, GOOD, "", GOOD_FAIL])
    assert r["rows_read"] == 2
    assert r["rows_kept"] == 2


def test_time_range_and_distinct_counts(tmp_path):
    r = run(tmp_path, [GOOD, GOOD_FAIL, UNKNOWN_TYPES])
    assert r["time_first"] == 100
    assert r["time_last"] == 102
    assert r["distinct_source_users"] == 2   # U1@DOM1, U2@DOM1
    assert r["distinct_computers"] == 4      # C1, C2, C3, C4


def test_clean_file_has_only_the_kept_rows(tmp_path):
    run(tmp_path, [GOOD, GOOD, "bad,row"])
    clean = (tmp_path / "out" / "auth_clean.csv").read_text(encoding="utf-8").strip().splitlines()
    assert clean == [GOOD]


def test_report_json_is_written(tmp_path):
    r = run(tmp_path, [GOOD])
    data = json.loads((tmp_path / "out" / "validation_report.json").read_text(encoding="utf-8"))
    assert data["rows_kept"] == r["rows_kept"] == 1


def test_gzip_input_is_read(tmp_path):
    p = tmp_path / "in.csv.gz"
    with gzip.open(p, "wt", encoding="utf-8") as f:
        f.write(GOOD + "\n" + GOOD_FAIL + "\n")
    r = ingest.ingest(p, tmp_path / "out")
    assert r["rows_kept"] == 2


def test_empty_file(tmp_path):
    src = tmp_path / "empty.csv"
    src.write_text("", encoding="utf-8")
    r = ingest.ingest(src, tmp_path / "out")
    assert r["rows_read"] == 0 and r["rows_kept"] == 0
    assert r["kept_percent"] == 0.0