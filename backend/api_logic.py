"""
SentinelGraph API: the logic behind the endpoints (no web framework needed, so it is easy to test).

  load_incidents(path)           read outputs/incidents.json (made by explain.py) and give each incident an id
  filter_incidents(...)          level / min score / entity / rule / MITRE filters + limit
  stats(incidents)               counts for the dashboard cards and charts
  build_graph(events, ...)       nodes and edges in Cytoscape.js format for one user or computer
"""
import json
from pathlib import Path

import pandas as pd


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