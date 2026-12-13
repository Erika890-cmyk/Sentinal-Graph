"""
SentinalGraph reports: an Excel workbook for analysts and managers, and the PostgreSQL reporting views.

  python backend/reports.py --incidents outputs/incidents.json --csv data/synthetic_clean/auth_clean.csv
        -> outputs/SentinalGraph_report.xlsx   (Summary, Incidents, Top entities, Rules, MITRE, Hourly activity)
  python backend/reports.py --apply-views      -> creates the views in views.sql in PostgreSQL

The same workbook is downloaded by the dashboard's "Export Excel" button (GET /export/excel).
"""
import argparse
from datetime import datetime
from io import BytesIO
from pathlib import Path

from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

import api_logic as logic

HEAD_FILL = PatternFill("solid", fgColor="1F3A5F")
LEVEL_FILL = {"High": "F8D7DA", "Medium": "FFE8B3", "Low": "DDEBF7"}


def _table(ws, header, rows, widths=None, start_row=1):
    for c, h in enumerate(header, 1):
        cell = ws.cell(row=start_row, column=c, value=h)
        cell.font, cell.fill = Font(bold=True, color="FFFFFF"), HEAD_FILL
        cell.alignment = Alignment(vertical="center", wrap_text=True)
    for r, row in enumerate(rows, start_row + 1):
        for c, v in enumerate(row, 1):
            ws.cell(row=r, column=c, value=v)
    for i, w in enumerate(widths or [], 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = ws.cell(row=start_row + 1, column=1)


def _bar(ws, title, cats, vals, anchor, y_title=None, header=True):
    ch = BarChart()
    ch.type, ch.title, ch.legend = "col", title, None
    ch.y_axis.title = y_title
    ch.y_axis.scaling.min = 0
    ch.add_data(Reference(ws, range_string=vals), titles_from_data=header)
    ch.set_categories(Reference(ws, range_string=cats))
    ch.height, ch.width = 7.5, 13
    ws.add_chart(ch, anchor)


def build_workbook(items: list, events, overview: dict, dataset: str = "Demo data") -> Workbook:
    st = logic.stats(items)
    wb = Workbook()

    # Summary
    ws = wb.active
    ws.title = "Summary"
    ws["A1"], ws["A1"].font = "Sentinal Graph: threat detection report", Font(bold=True, size=16, color="1F3A5F")
    ws["A2"] = f"Dataset: {dataset}    Created: {datetime.now():%Y-%m-%d %H:%M}"
    p = overview["pipeline"]
    rows = [("Login events analysed", p["login_events"]), ("Entities (users + computers)", p["entities"]),
            ("Incidents", st["incidents"]), ("High", st["by_level"]["High"]), ("Medium", st["by_level"]["Medium"]),
            ("Low", st["by_level"]["Low"])]
    _table(ws, ["Measure", "Value"], rows, [34, 16], start_row=4)
    for r in range(5, 5 + len(rows)):
        ws.cell(row=r, column=2).alignment = Alignment(horizontal="right")
    ws["A12"] = ("How to read it: each incident merges the alerts of one user or computer that happened close together. "
                 "The score (0-100) adds the points of the distinct rules that fired. Low 0-24, Medium 25-44, High 45+.")
    ws["A12"].alignment = Alignment(wrap_text=True, vertical="top")
    ws.merge_cells("A12:H14")
    _bar(ws, "Incidents by level", "Summary!$A$8:$A$10", "Summary!$B$8:$B$10", "A16", "incidents", header=False)

    # Incidents
    wi = wb.create_sheet("Incidents")
    _table(wi, ["Entity", "Type", "Score", "Level", "When", "Rules", "MITRE", "Why it was flagged", "What to do"],
           [[i["entity"], i["entity_type"], i["score"], i["level"], i["when"],
             ", ".join(b["title"] for b in i["score_breakdown"]), ", ".join(m["id"] for m in i["mitre"]),
             " | ".join(b["evidence"] for b in i["score_breakdown"]), " | ".join(i.get("recommended_actions", []))]
            for i in items], [16, 10, 8, 9, 28, 38, 14, 90, 70])
    for r in range(2, len(items) + 2):
        wi.cell(row=r, column=4).fill = PatternFill("solid", fgColor=LEVEL_FILL.get(wi.cell(row=r, column=4).value, "FFFFFF"))
        for c in (8, 9):
            wi.cell(row=r, column=c).alignment = Alignment(wrap_text=True, vertical="top")
    wi.auto_filter.ref = f"A1:I{max(len(items), 1) + 1}"

    # Top entities
    best = {}
    for i in items:
        b = best.setdefault((i["entity"], i["entity_type"]), {"score": 0, "n": 0})
        b["score"], b["n"] = max(b["score"], i["score"]), b["n"] + 1
    top = sorted(best.items(), key=lambda kv: (-kv[1]["score"], -kv[1]["n"], kv[0][0]))
    wt = wb.create_sheet("Top entities")
    _table(wt, ["Entity", "Type", "Highest score", "Incidents"], [[k[0], k[1], v["score"], v["n"]] for k, v in top], [18, 10, 14, 11])

    # Rules
    wr = wb.create_sheet("Rules")
    rules = overview["rules"]
    _table(wr, ["Rule", "Setting", "Incidents", "Status"],
           [[r["title"], r["threshold"], r["alerts"], "Fired" if r["alerts"] else "Quiet"] for r in rules], [28, 46, 11, 10])
    if rules:
        _bar(wr, "Incidents by rule", f"Rules!$A$2:$A${len(rules) + 1}", f"Rules!$C$1:$C${len(rules) + 1}", "F2", "incidents")

    # MITRE
    wm = wb.create_sheet("MITRE ATT&CK")
    meta = {m["id"]: m for i in items for m in i["mitre"]}
    mrows = [[k.split()[0], meta.get(k.split()[0], {}).get("name", ""), meta.get(k.split()[0], {}).get("tactic", ""), v,
              meta.get(k.split()[0], {}).get("url", "")] for k, v in sorted(st["by_mitre"].items(), key=lambda kv: -kv[1])]
    _table(wm, ["Technique", "Name", "Tactic", "Incidents", "Link"], mrows, [12, 22, 50, 11, 45])

    # Hourly activity
    wh = wb.create_sheet("Hourly activity")
    t = overview["trend"]
    _table(wh, ["Hour from start", "Day", "Hour of day", "Login events", "Incidents starting"],
           [[n, n // 24 + 1, n % 24, e, a] for n, (e, a) in enumerate(zip(t["events"], t["incidents"]))], [16, 8, 12, 14, 18])
    return wb


def workbook_bytes(items, events, overview, dataset="Demo data") -> bytes:
    buf = BytesIO()
    build_workbook(items, events, overview, dataset).save(buf)
    return buf.getvalue()


def apply_views():
    import rule_common as common
    sql = (Path(__file__).parent / "views.sql").read_text(encoding="utf-8")
    conn = common.pg_connect()
    with conn, conn.cursor() as cur:
        cur.execute(sql)
    print("Views created: failed_logins_by_hour, alerts_by_rule, alerts_by_day, top_risky_users, incidents_by_level")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--incidents", default="outputs/incidents.json")
    ap.add_argument("--csv", default="data/synthetic_clean/auth_clean.csv")
    ap.add_argument("--out", default="outputs/SentinalGraph_report.xlsx")
    ap.add_argument("--apply-views", action="store_true")
    a = ap.parse_args()
    if a.apply_views:
        apply_views()
    else:
        import rule_common as common
        items, ev = logic.load_incidents(a.incidents), common.load_csv(a.csv)
        out = Path(a.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(workbook_bytes(items, ev, logic.overview(ev, items)))
        print(f"Saved {out}  ({len(items)} incidents)")