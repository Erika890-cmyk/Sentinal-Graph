"""
SentinelGraph API: the logic behind the endpoints (no web framework needed, so it is easy to test).

  load_incidents(path)           read outputs/incidents.json (made by explain.py) and give each incident an id
  filter_incidents(...)          level / min score / entity / rule / MITRE filters + limit
  stats(incidents)               counts for the dashboard cards and charts
  build_graph(events, ...)       nodes and edges in Cytoscape.js format for one user or computer
  overview(events, incidents)    numbers, trend lines and the rule table for the dashboard front page
  incident_events(events, inc)   the raw login rows behind one incident, each with a plain-English signal
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

import rule_common as common
import rule_failed_login as r1
import rule_lateral_movement as r3
import rule_off_hours as r4
import rule_shared_device as r2


def incident_id(inc: dict) -> str:
    return f"{inc['entity']}__{inc['start_s']}"


def load_incidents(path: Path) -> list:
    items = json.loads(Path(path).read_text(encoding="utf-8"))
    for it in items:
        it["id"] = incident_id(it)
    return items


def summary(inc: dict) -> dict:
    """The short form used in lists."""
    return {k: inc[k] for k in ("id", "entity", "entity_type", "score", "level", "when", "headline")} | {
        "rules": [b["rule"] for b in inc["score_breakdown"]], "mitre": [m["id"] for m in inc["mitre"]]}


def filter_incidents(items: list, level=None, min_score=0, entity=None, rule=None, mitre=None, limit=100) -> list:
    out = []
    for it in items:
        if level and it["level"].lower() != level.lower():
            continue
        if it["score"] < min_score:
            continue
        if entity and entity.lower() not in it["entity"].lower():
            continue
        if rule and rule not in [b["rule"] for b in it["score_breakdown"]]:
            continue
        if mitre and mitre.upper() not in [m["id"] for m in it["mitre"]]:
            continue
        out.append(it)
    return out[:max(limit, 0)]


def stats(items: list) -> dict:
    by_level = {"High": 0, "Medium": 0, "Low": 0}
    by_rule, by_mitre = {}, {}
    for it in items:
        by_level[it["level"]] = by_level.get(it["level"], 0) + 1
        for b in it["score_breakdown"]:
            by_rule[b["rule"]] = by_rule.get(b["rule"], 0) + 1
        for m in it["mitre"]:
            key = f"{m['id']} {m['name']}"
            by_mitre[key] = by_mitre.get(key, 0) + 1
    return {"incidents": len(items), "by_level": by_level, "by_rule": by_rule, "by_mitre": by_mitre,
            "top_score": max((i["score"] for i in items), default=0)}


def build_graph(events: pd.DataFrame, entity: str, entity_type="user", start=None, end=None, max_nodes=60) -> dict:
    """
    Cytoscape.js elements around one entity. events needs columns time, src_user, dst_pc, result.
    user      -> the computers this user logged in to (edge = how many logins, how many failed)
    computer  -> the users who logged in to it
    Optional start/end (seconds) restrict it to an incident window.
    """
    ev = events
    if start is not None:
        ev = ev[ev["time"].astype("int64") >= int(start)]
    if end is not None:
        ev = ev[ev["time"].astype("int64") <= int(end)]
    if entity_type == "user":
        ev = ev[ev["src_user"] == entity]
        key, centre_type, other_type = "dst_pc", "user", "computer"
    else:
        ev = ev[ev["dst_pc"] == entity]
        key, centre_type, other_type = "src_user", "computer", "user"
    col = "dst_pc" if entity_type == "user" else "src_user"
    ev = ev.assign(failed=(ev["result"] != "Success").astype(int))
    agg = (ev.groupby(col).agg(count=("time", "size"), failures=("failed", "sum"),
                               first=("time", "min"), last=("time", "max"))
           .sort_values("count", ascending=False).head(max_nodes))
    nodes = [{"data": {"id": entity, "label": entity, "type": centre_type, "centre": True}}]
    edges = []
    for other, r in agg.iterrows():
        nodes.append({"data": {"id": other, "label": other, "type": other_type, "centre": False}})
        src, dst = (entity, other) if entity_type == "user" else (other, entity)
        edges.append({"data": {"id": f"{src}->{dst}", "source": src, "target": dst, "count": int(r["count"]),
                               "failures": int(r["failures"]), "first": int(r["first"]), "last": int(r["last"])}})
    return {"entity": entity, "entity_type": entity_type, "nodes": nodes, "edges": edges,
            "truncated": len(ev[col].unique()) > max_nodes}


def clock(seconds: int) -> str:
    return f"day {seconds // 86400 + 1}, {seconds % 86400 // 3600:02d}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}"


def rules_info() -> list:
    """The four rules with their settings, read from the rule files so this table can never drift."""
    return [
        {"rule": "failed_login_burst", "title": "Failed-login burst",
         "threshold": f"{r1.THRESHOLD}+ failures in {r1.WINDOW_S // 60} min"},
        {"rule": "lateral_movement", "title": "Lateral movement",
         "threshold": f"{r3.THRESHOLD}+ computers in {r3.WINDOW_S // 60} min, {r3.RATIO:g}x usual"},
        {"rule": "off_hours", "title": "Off-hours activity",
         "threshold": f"{r4.MIN_EVENTS}+ night logins in {r4.WINDOW_S // 60} min, {r4.RATIO:g}x usual"},
        {"rule": "shared_device", "title": "Shared device",
         "threshold": f"{r2.THRESHOLD}+ users in {r2.WINDOW_S // 60} min, {r2.RATIO:g}x usual"},
    ]


def overview(events: pd.DataFrame, items: list, report: dict = None, bin_s: int = 3600) -> dict:
    """Everything the front page needs in one call."""
    st = stats(items)
    users_ev = common.drop_machines(events)
    t = events["time"].astype("int64").to_numpy() if len(events) else np.array([0])
    first = int(t.min() // bin_s)
    n_bins = int(t.max() // bin_s) - first + 1
    idx = (t // bin_s) - first
    per_bin = np.bincount(idx, minlength=n_bins).tolist() if len(events) else [0]
    ub = (users_ev["time"].astype("int64") // bin_s - first) if len(users_ev) else pd.Series(dtype="int64")
    users_per_bin = (users_ev.assign(b=ub).groupby("b")["src_user"].nunique().reindex(range(n_bins), fill_value=0).tolist()
                     if len(users_ev) else [0] * n_bins)
    pcs_per_bin = (events.assign(b=idx).groupby("b")["dst_pc"].nunique().reindex(range(n_bins), fill_value=0).to_numpy()
                   if len(events) else np.zeros(n_bins, dtype=int))
    entities_per_bin = (np.array(users_per_bin) + pcs_per_bin).tolist()
    inc_bins, high_bins = [0] * n_bins, [0] * n_bins
    for it in items:
        b = min(max(it["start_s"] // bin_s - first, 0), n_bins - 1)
        inc_bins[b] += 1
        high_bins[b] += it["level"] == "High"
    n_users = int(users_ev["src_user"].nunique()) if len(users_ev) else 0
    n_pcs = int(pd.concat([events["src_pc"], events["dst_pc"]]).nunique()) if len(events) else 0
    high_entities = len({i["entity"] for i in items if i["level"] == "High"})
    by_rule = st["by_rule"]
    return {
        "pipeline": {"rows_read": (report or {}).get("rows_read"), "rows_kept": (report or {}).get("rows_kept"),
                     "entities": n_users + n_pcs, "login_events": int(len(events)), "incidents": st["incidents"]},
        "kpis": [
            {"key": "entities", "label": "Total entities", "value": n_users + n_pcs, "note": f"{n_users} users, {n_pcs} computers",
             "spark": entities_per_bin},
            {"key": "users", "label": "Active users", "value": n_users, "note": "unique users, computer accounts excluded",
             "spark": users_per_bin},
            {"key": "high", "label": "High-risk entities", "value": high_entities, "note": f"{st['by_level']['High']} high incidents",
             "spark": high_bins},
            {"key": "events", "label": "Login events", "value": int(len(events)), "note": "LogOn rows after cleaning",
             "spark": per_bin},
        ],
        "trend": {"bin_s": bin_s, "first_bin": first, "events": per_bin, "incidents": inc_bins},
        "severity": st["by_level"],
        "rules": [{**r, "alerts": by_rule.get(r["rule"], 0)} for r in rules_info()],
        "mitre": st["by_mitre"],
    }


def incident_events(events: pd.DataFrame, inc: dict, pad_s: int = 600, limit: int = 60) -> dict:
    """Raw login rows for an incident's entity and time window (plus pad_s either side)."""
    t = events["time"].astype("int64")
    col = "src_user" if inc["entity_type"] == "user" else "dst_pc"
    ev = events[(events[col] == inc["entity"]) & (t >= inc["start_s"] - pad_s) & (t <= inc["end_s"] + pad_s)]
    ev = ev.assign(ts=ev["time"].astype("int64")).sort_values("ts", kind="stable")
    rows = []
    for r in ev.head(limit).itertuples(index=False):
        tags = []
        if r.result != "Success":
            tags.append("Failed login")
        if (r.ts % 86400) // 3600 < 5:
            tags.append("Night-time")
        if r.src_pc != r.dst_pc:
            tags.append("Remote")
        rows.append({"time": int(r.ts), "clock": clock(int(r.ts)), "user": r.src_user, "device": r.src_pc,
                     "resource": r.dst_pc, "result": r.result, "signal": ", ".join(tags) if tags else "Normal"})
    return {"total": int(len(ev)), "shown": len(rows), "rows": rows}