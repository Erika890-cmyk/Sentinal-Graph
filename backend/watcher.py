"""
Automatic runs: look in an inbox folder, run the pipeline on every new log file, then move the file away.

    inbox/            drop new .csv / .txt / .gz files here
    inbox/done/       files that ran fine
    inbox/failed/     files the pipeline rejected (the reason is saved next to them as <name>.error.txt)

scan_inbox() does one pass and knows nothing about FastAPI, so it is easy to test. api.py calls it from a
background thread every SENTINEL_WATCH_SECONDS seconds (0 = switched off).
"""
import re
import shutil
import time
from datetime import datetime
from pathlib import Path

SUFFIXES = (".csv", ".txt", ".gz")
SETTLE_S = 2  # a file touched in the last 2 seconds may still be copying: wait for the next pass


def _unique(folder: Path, name: str) -> Path:
    target = folder / name
    n = 1
    while target.exists():
        target = folder / f"{Path(name).stem}_{n}{Path(name).suffix}"
        n += 1
    return target


def scan_inbox(inbox: Path, run, now: float = None) -> list:
    """
    One pass over the inbox. `run(path)` runs the pipeline on one file and returns its result;
    it may raise an exception, which counts as a failed file.
    Returns one dict per file handled: {"file", "status": "ok"|"failed", "result" or "error", "seconds"}.
    """
    inbox = Path(inbox)
    (inbox / "done").mkdir(parents=True, exist_ok=True)
    (inbox / "failed").mkdir(parents=True, exist_ok=True)
    now = time.time() if now is None else now
    handled = []
    for f in sorted(inbox.iterdir()):
        if not f.is_file() or not f.name.lower().endswith(SUFFIXES) or f.name.startswith("."):
            continue
        if now - f.stat().st_mtime < SETTLE_S:
            continue
        started = time.time()
        try:
            result = run(f)
        except Exception as e:  # any failure leaves the loop running
            dest = _unique(inbox / "failed", f.name)
            shutil.move(str(f), dest)
            dest.with_name(dest.name + ".error.txt").write_text(str(e), encoding="utf-8")
            handled.append({"file": f.name, "status": "failed", "error": str(e), "seconds": round(time.time() - started, 1)})
            continue
        shutil.move(str(f), _unique(inbox / "done", f.name))
        handled.append({"file": f.name, "status": "ok", "result": result, "seconds": round(time.time() - started, 1)})
    return handled


def safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(name).name) or "upload.csv"


def stamp() -> str:
    return datetime.now().strftime("%d %b %H:%M")