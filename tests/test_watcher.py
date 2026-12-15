"""Tests for backend/watcher.py (the automatic inbox run)."""
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import watcher  # noqa: E402


def _old(p):
    t = time.time() - 60
    os.utime(p, (t, t))


def test_good_file_runs_and_moves_to_done(tmp_path):
    f = tmp_path / "a.csv"; f.write_text("x"); _old(f)
    out = watcher.scan_inbox(tmp_path, lambda p: {"incidents": 3})
    assert out[0]["status"] == "ok" and out[0]["result"] == {"incidents": 3}
    assert not f.exists() and (tmp_path / "done" / "a.csv").exists()
    assert watcher.scan_inbox(tmp_path, lambda p: 1 / 0) == []          # nothing left to run


def test_failed_file_goes_to_failed_with_reason(tmp_path):
    f = tmp_path / "bad.csv"; f.write_text("x"); _old(f)
    def boom(p): raise ValueError("missing columns")
    out = watcher.scan_inbox(tmp_path, boom)
    assert out[0]["status"] == "failed" and "missing columns" in out[0]["error"]
    assert (tmp_path / "failed" / "bad.csv").exists()
    assert "missing columns" in (tmp_path / "failed" / "bad.csv.error.txt").read_text()


def test_skips_fresh_hidden_and_other_files(tmp_path):
    (tmp_path / "fresh.csv").write_text("x")                              # still being copied
    for n in (".hidden.csv", "notes.pdf"):
        p = tmp_path / n; p.write_text("x"); _old(p)
    seen = []
    assert watcher.scan_inbox(tmp_path, lambda p: seen.append(p)) == [] and seen == []


def test_same_name_twice_is_not_overwritten(tmp_path):
    for _ in range(2):
        f = tmp_path / "a.csv"; f.write_text("x"); _old(f)
        watcher.scan_inbox(tmp_path, lambda p: 1)
    assert sorted(x.name for x in (tmp_path / "done").iterdir()) == ["a.csv", "a_1.csv"]