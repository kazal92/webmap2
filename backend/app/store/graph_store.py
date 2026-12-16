"""Attack-surface and screen-flow graph builder for Cytoscape visualization."""

from __future__ import annotations

import sqlite3
from typing import Any

from .audit_store import SEVERITY_ORDER
from .page_store import _build_param_index, _param_signal_rank, list_pages_with_routes

_REF_KIND_PRIORITY: dict[str, int] = {"CALL": 0, "TEMPLATE": 1, "FORM": 2, "STRING": 3}


def _origin_host_label(origin: str) -> str:
    return (origin or "").split("://", 1)[-1].rstrip("/")


def _compact_script_label(path: str, url: str) -> str:
    raw = (path or "").strip()
    if not raw or raw == "/":
        return "/"
    if len(raw) <= 34:
        return raw
    base = raw.rsplit("/", 1)[-1]
    if len(base) <= 30:
        return f".../{base}"
    return base[:27] + "..."


def _route_risk_level(route: dict[str, Any]) -> str:
    tags = set(route.get("auto_tags") or [])
    score = int(route.get("triage_score") or 0)
    if "ADMIN" in tags or "AUTHZ_DENIED" in tags or score >= 50:
        return "critical"
    if "UNINVOKED" in tags or "IDOR" in tags or "FILE" in tags or score >= 25:
        return "high"
    if route.get("has_http"):
        return "http"
    return "normal"


def _make_origin_node(sid: str, origin_url: str) -> dict[str, Any]:
    return {
        "id": f"origin:{sid}",
        "kind": "origin",
        "label": _origin_host_label(origin_url),
        "origin": origin_url,
        "site_id": sid,
    }


def _make_route_node(r: dict[str, Any]) -> dict[str, Any]:
    rid = str(r["id"])
    sid = str(r["site_id"])
    return {
        "id": f"route:{rid}",
        "kind": "route",
        "label": f"{r['method']} {r['path_template']}",
        "route_id": rid,
        "site_id": sid,
        "origin": r.get("origin", ""),
        "method": r["method"],
        "path_template": r["path_template"],
        "has_http": bool(r.get("has_http")),
        "has_call": bool(r.get("has_call")),
        "has_template": bool(r.get("has_template")),
        "has_form": bool(r.get("has_form")),
        "has_string": bool(r.get("has_string")),
        "last_status": r.get("last_status"),
        "auto_tags": list(r.get("auto_tags") or []),
        "manual_tags": list(r.get("manual_tags") or []),
        "triage_score": int(r.get("triage_score") or 0),
        "review_status": str(r.get("review_status") or "todo"),
        "review_priority": str(r.get("review_priority") or "normal"),
        "risk_level": _route_risk_level(r),
    }


def _is_high_risk_route(r: dict[str, Any]) -> bool:
    return (
        int(r.get("triage_score") or 0) >= 25
        or str(r.get("review_priority") or "normal").lower() in ("high", "critical")
        or bool(r.get("auto_tags"))
    )


def _add_param_link_edges(
    conn: sqlite3.Connection,
    nodes_map: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    max_edges: int = 60,
) -> int:
    """Connect routes currently in `nodes_map` that share high-signal non-generic params."""
    route_nodes = {
        str(n["route_id"]): n for n in nodes_map.values() if n.get("kind") == "route" and n.get("route_id")
    }
    if len(route_nodes) < 2:
        return 0

    routes_by_id, param_index = _build_param_index(conn)
    pair_params: dict[tuple[str, str], dict[str, tuple[tuple[int, str], str]]] = {}

    for low_key, rids in param_index.items():
        present = sorted(rid for rid in rids if rid in route_nodes)
        if len(present) < 2:
            continue
        for i in range(len(present)):
            for j in range(i + 1, len(present)):
                rid_a, rid_b = present[i], present[j]
                src_info = routes_by_id.get(rid_a) or {}
                orig_key = (src_info.get("params_map") or {}).get(low_key) or low_key
                rank = _param_signal_rank(orig_key)
                bucket = pair_params.setdefault((rid_a, rid_b), {})
                if low_key not in bucket or rank < bucket[low_key][0]:
                    bucket[low_key] = (rank, orig_key)

    ranked_pairs: list[tuple[tuple[int, str], str, str, list[str]]] = []
    for (rid_a, rid_b), pmap in pair_params.items():
        items = sorted(pmap.values(), key=lambda x: x[0])
        best_rank = items[0][0]
        top_names = [name for _, name in items[:2]]
        ranked_pairs.append((best_rank, rid_a, rid_b, top_names))

    ranked_pairs.sort(key=lambda item: (item[0], item[1], item[2]))
    added = 0
    for _, rid_a, rid_b, top_names in ranked_pairs[:max_edges]:
        site_a = str(route_nodes[rid_a].get("site_id") or "")
        site_b = str(route_nodes[rid_b].get("site_id") or "")
        edges.append(
            {
                "id": f"param:{rid_a}:{rid_b}",
                "source": f"route:{rid_a}",
                "target": f"route:{rid_b}",
                "edge_kind": "param_link",
                "label": f"param: {', '.join(top_names)}",
                "params": top_names,
                "cross_origin": bool(site_a and site_b and site_a != site_b),
            }
        )
        added += 1
    return added


def _add_finding_anchors(
    conn: sqlite3.Connection,
    nodes_map: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    include_vendor: bool = False,
    max_anchors: int = 40,
) -> int:
    """Attach grouped high/critical/medium audit finding anchors onto active route/script nodes."""
    route_nodes = {
        str(n["route_id"]): n for n in nodes_map.values() if n.get("kind") == "route" and n.get("route_id")
    }
    script_nodes = {
        str(n["script_id"]): n for n in nodes_map.values() if n.get("kind") == "script" and n.get("script_id")
    }
    if not route_nodes and not script_nodes:
        return 0

    site_ids = sorted(
        {
            str(n["site_id"])
            for n in nodes_map.values()
            if n.get("site_id") and n.get("kind") in ("origin", "route", "script")
        }
    )
    if not site_ids:
        return 0

    placeholders = ",".join("?" for _ in site_ids)
    vendor_sql = "" if include_vendor else "AND f.is_vendor = 0"
    finding_rows = conn.execute(
        f"""
        SELECT f.id, f.site_id, f.category, f.rule_id, f.severity, f.title,
               f.target_kind, f.target_id, f.target_url, s.origin
        FROM chrome_audit_findings f
        JOIN chrome_sites s ON s.id = f.site_id
        WHERE f.site_id IN ({placeholders})
          AND f.severity IN ('critical', 'high', 'medium')
          {vendor_sql}
        ORDER BY CASE f.severity
                     WHEN 'critical' THEN 0
                     WHEN 'high' THEN 1
                     ELSE 2
                 END,
                 f.created_at DESC
        """,
        tuple(site_ids),
    ).fetchall()

    if not finding_rows:
        return 0

    record_ids = sorted(
        {str(r["target_id"]) for r in finding_rows if str(r["target_kind"]) == "record" and r["target_id"]}
    )
    route_by_record: dict[str, str] = {}
    if record_ids and route_nodes:
        rec_ph = ",".join("?" for _ in record_ids)
        rec_rows = conn.execute(
            f"""
            SELECT rec.id AS record_id, rt.id AS route_id
            FROM chrome_records rec
            JOIN chrome_routes rt
              ON rt.site_id = rec.site_id
             AND rt.path_template = rec.path_template
             AND rt.method = rec.method
            WHERE rec.id IN ({rec_ph})
            """,
            tuple(record_ids),
        ).fetchall()
        for rr in rec_rows:
            rid = str(rr["route_id"])
            if rid in route_nodes:
                route_by_record[str(rr["record_id"])] = rid

    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in finding_rows:
        tkind = str(row["target_kind"] or "")
        tid = str(row["target_id"] or "")
        anchor_nid = ""
        if tkind == "script" and tid in script_nodes:
            anchor_nid = f"script:{tid}"
        elif tkind == "record":
            rid = route_by_record.get(tid, "")
            if rid and rid in route_nodes:
                anchor_nid = f"route:{rid}"
        if not anchor_nid:
            continue

        cat = str(row["category"] or "")
        rule_id = str(row["rule_id"] or "")
        sev = str(row["severity"] or "medium").lower()
        key = (anchor_nid, cat, rule_id)
        existing = grouped.get(key)
        if existing:
            existing["count"] += 1
            if SEVERITY_ORDER.get(sev, 9) < SEVERITY_ORDER.get(existing["severity"], 9):
                existing["severity"] = sev
                existing["finding_id"] = str(row["id"])
                existing["title"] = str(row["title"] or rule_id)
        else:
            grouped[key] = {
                "anchor_nid": anchor_nid,
                "finding_id": str(row["id"]),
                "site_id": str(row["site_id"]),
                "origin": str(row["origin"] or ""),
                "category": cat,
                "rule_id": rule_id,
                "severity": sev,
                "title": str(row["title"] or rule_id),
                "target_url": str(row["target_url"] or ""),
                "count": 1,
            }

    sorted_groups = sorted(
        grouped.values(),
        key=lambda g: (SEVERITY_ORDER.get(g["severity"], 9), -g["count"], g["title"]),
    )
    added = 0
    for grp in sorted_groups[:max_anchors]:
        anchor_nid = grp["anchor_nid"]
        cat = grp["category"]
        rule_id = grp["rule_id"]
        cnt = grp["count"]
        sev = grp["severity"]
        finding_nid = f"finding:{anchor_nid}:{cat}:{rule_id}"
        suffix = f" ({cnt})" if cnt > 1 else ""
        nodes_map[finding_nid] = {
            "id": finding_nid,
            "kind": "finding",
            "label": f"[{sev.upper()}] {grp['title']}{suffix}",
            "finding_id": grp["finding_id"],
            "anchor_node_id": anchor_nid,
            "site_id": grp["site_id"],
            "origin": grp["origin"],
            "category": cat,
            "rule_id": rule_id,
            "severity": sev,
            "title": grp["title"],
            "target_url": grp["target_url"],
            "count": cnt,
        }
        edges.append(
            {
                "id": f"fedge:{anchor_nid}:{cat}:{rule_id}",
                "source": anchor_nid,
                "target": finding_nid,
                "edge_kind": "finding",
                "label": cat.upper(),
                "severity": sev,
                "cross_origin": False,
            }
        )
        added += 1
    return added


def _build_screen_flow_graph(
    conn: sqlite3.Connection,
    site_id: str | None,
    *,
    all_sites: bool,
    high_risk_only: bool,
    include_vendor: bool,
    include_param_links: bool,
    include_findings: bool,
    max_nodes: int,
) -> dict[str, Any]:
    from .route_store import list_routes

    pages = list_pages_with_routes(conn, site_id=site_id, all_sites=all_sites)
    nodes_map: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    if not pages:
        return {
            "nodes": [],
            "edges": [],
            "stats": {
                "mode": "screen_flow",
                "origin_count": 0,
                "page_count": 0,
                "script_count": 0,
                "route_count": 0,
                "finding_count": 0,
                "param_link_edges": 0,
                "edge_count": 0,
                "cross_origin_edges": 0,
                "total_routes_before_cap": 0,
                "truncated": False,
            },
        }

    # Build lookup of full route metadata keyed by route_id across involved route_site_ids
    involved_route_sids = sorted(
        {str(r["route_site_id"]) for pg in pages for r in pg.get("routes", []) if r.get("route_site_id")}
    )
    route_meta_map: dict[str, dict[str, Any]] = {}
    origin_by_site: dict[str, str] = {str(pg["site_id"]): str(pg["origin"]) for pg in pages}
    for rsid in involved_route_sids:
        for rt in list_routes(conn, rsid, include_hidden=False, hide_vendor=not include_vendor):
            rid = str(rt["id"])
            origin_by_site.setdefault(rsid, next((r["route_origin"] for pg in pages for r in pg.get("routes", []) if r["route_site_id"] == rsid), ""))
            rt["origin"] = origin_by_site.get(rsid, "")
            route_meta_map[rid] = rt

    cap = max(20, min(int(max_nodes), 400))
    candidate_links: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = []
    seen_route_ids: set[str] = set()

    for pg in pages:
        for link in pg.get("routes", []):
            rid = str(link["route_id"])
            rt = route_meta_map.get(rid)
            if not rt:
                continue
            if high_risk_only and not _is_high_risk_route(rt):
                continue
            candidate_links.append((pg, link, rt))
            seen_route_ids.add(rid)

    total_before_cap = len(seen_route_ids)
    ranked_rids = sorted(
        seen_route_ids,
        key=lambda rid: (
            -int(route_meta_map[rid].get("triage_score") or 0),
            str(route_meta_map[rid].get("path_template") or ""),
            str(route_meta_map[rid].get("method") or ""),
        ),
    )
    allowed_rids = set(ranked_rids[:cap])
    truncated = total_before_cap > cap

    def ensure_origin(sid: str, orig: str) -> str:
        nid = f"origin:{sid}"
        if nid not in nodes_map:
            nodes_map[nid] = _make_origin_node(sid, orig)
        return nid

    pair_triggers: dict[tuple[str, str], dict[str, Any]] = {}
    for pg in pages:
        pid = str(pg["id"])
        psid = str(pg["site_id"])
        orig_nid = ensure_origin(psid, str(pg["origin"]))
        page_nid = f"page:{pid}"

        pg_links = [
            (link, route_meta_map[str(link["route_id"])])
            for link in pg.get("routes", [])
            if str(link["route_id"]) in allowed_rids and str(link["route_id"]) in route_meta_map
        ]
        if high_risk_only and not pg_links:
            continue

        if page_nid not in nodes_map:
            nodes_map[page_nid] = {
                "id": page_nid,
                "kind": "page",
                "label": str(pg.get("display_name") or pg.get("page_path") or "/"),
                "page_id": pid,
                "site_id": psid,
                "origin": str(pg["origin"]),
                "page_path": str(pg.get("page_path") or "/"),
                "route_count": len(pg_links),
                "visit_count": int(pg.get("visit_count") or 1),
                "high_risk_count": int(pg.get("high_risk_count") or 0),
            }
            edges.append(
                {
                    "id": f"has_page:{psid}:{pid}",
                    "source": orig_nid,
                    "target": page_nid,
                    "edge_kind": "has_page",
                    "label": "화면",
                    "cross_origin": False,
                }
            )

        for link, rt in pg_links:
            rid = str(rt["id"])
            route_nid = f"route:{rid}"
            if route_nid not in nodes_map:
                if not rt.get("origin"):
                    rt["origin"] = str(link.get("route_origin") or "")
                nodes_map[route_nid] = _make_route_node(rt)

            pair_key = (pid, rid)
            trig_label = str(link.get("trigger_label") or "페이지 로드").strip()
            is_cross = psid != str(rt["site_id"])
            entry = pair_triggers.get(pair_key)
            if not entry:
                pair_triggers[pair_key] = {
                    "id": f"trig:{pid}:{rid}",
                    "source": page_nid,
                    "target": route_nid,
                    "edge_kind": "triggers",
                    "labels": [trig_label],
                    "trigger_kind": str(link.get("trigger_kind") or "load"),
                    "source_kind": str(link.get("source_kind") or "RUNTIME"),
                    "cross_origin": is_cross,
                }
            elif trig_label not in entry["labels"]:
                entry["labels"].append(trig_label)

    cross_origin_edges = 0
    for edge in pair_triggers.values():
        labels: list[str] = edge.pop("labels")
        # Prefer explicit action labels over generic "페이지 로드" when multiple triggers exist
        non_load = [lbl for lbl in labels if lbl != "페이지 로드"]
        chosen = non_load if non_load else labels
        if len(chosen) > 2:
            edge["label"] = f"{chosen[0]} · {chosen[1]} (+{len(chosen) - 2})"
        else:
            edge["label"] = " · ".join(chosen)
        if edge["cross_origin"]:
            cross_origin_edges += 1
        edges.append(edge)

    param_link_edges = (
        _add_param_link_edges(conn, nodes_map, edges) if include_param_links else 0
    )
    finding_count = (
        _add_finding_anchors(conn, nodes_map, edges, include_vendor=include_vendor)
        if include_findings
        else 0
    )

    nodes = list(nodes_map.values())
    return {
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "mode": "screen_flow",
            "origin_count": sum(1 for n in nodes if n["kind"] == "origin"),
            "page_count": sum(1 for n in nodes if n["kind"] == "page"),
            "script_count": 0,
            "route_count": sum(1 for n in nodes if n["kind"] == "route"),
            "finding_count": finding_count,
            "param_link_edges": param_link_edges,
            "edge_count": len(edges),
            "cross_origin_edges": cross_origin_edges,
            "total_routes_before_cap": total_before_cap,
            "truncated": truncated,
        },
    }


def build_attack_surface_graph(
    conn: sqlite3.Connection,
    site_id: str | None = None,
    *,
    mode: str = "js_surface",
    all_sites: bool = True,
    include_string: bool = False,
    include_vendor: bool = False,
    high_risk_only: bool = False,
    include_param_links: bool = True,
    include_findings: bool = True,
    max_nodes: int = 250,
) -> dict[str, Any]:
    """Build Origin <-> Script/HTML or Screen/Menu <-> Route graph with param & finding anchors."""
    from .route_store import get_site, list_routes, list_sites

    if all_sites or not site_id:
        target_sites = list_sites(conn)
        if site_id and not any(s["id"] == site_id for s in target_sites):
            raise FileNotFoundError(f"Site '{site_id}' not found")
    else:
        site = get_site(conn, site_id)
        if not site:
            raise FileNotFoundError(f"Site '{site_id}' not found")
        target_sites = [site]

    if mode == "screen_flow":
        return _build_screen_flow_graph(
            conn,
            site_id=site_id,
            all_sites=all_sites,
            high_risk_only=high_risk_only,
            include_vendor=include_vendor,
            include_param_links=include_param_links,
            include_findings=include_findings,
            max_nodes=max_nodes,
        )

    origin_by_site = {str(s["id"]): str(s["origin"]) for s in target_sites}
    raw_routes: list[dict[str, Any]] = []
    for s in target_sites:
        sid = str(s["id"])
        for r in list_routes(conn, sid, include_hidden=False, hide_vendor=not include_vendor):
            r["origin"] = origin_by_site[sid]
            raw_routes.append(r)

    filtered_routes: list[dict[str, Any]] = []
    for r in raw_routes:
        has_exec_or_http = bool(r["has_http"] or r["has_call"] or r["has_template"] or r["has_form"])
        if r.get("has_page") and not has_exec_or_http and not r.get("has_string"):
            continue
        if not include_string and not has_exec_or_http:
            continue
        if high_risk_only and not _is_high_risk_route(r):
            continue
        filtered_routes.append(r)

    filtered_routes.sort(
        key=lambda r: (
            -int(r.get("triage_score") or 0),
            0 if (r["has_call"] or r["has_template"] or r["has_form"]) else 1,
            str(r["path_template"]),
            str(r["method"]),
        )
    )
    cap = max(20, min(int(max_nodes), 400))
    total_before_cap = len(filtered_routes)
    selected_routes = filtered_routes[:cap]
    truncated = total_before_cap > cap

    nodes_map: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def ensure_origin_node(sid: str, origin_url: str) -> str:
        nid = f"origin:{sid}"
        if nid not in nodes_map:
            nodes_map[nid] = _make_origin_node(sid, origin_url)
        return nid

    for s in target_sites:
        ensure_origin_node(str(s["id"]), str(s["origin"]))

    selected_route_map: dict[str, dict[str, Any]] = {}
    for r in selected_routes:
        rid = str(r["id"])
        sid = str(r["site_id"])
        selected_route_map[rid] = r
        origin_nid = ensure_origin_node(sid, str(r.get("origin") or origin_by_site.get(sid, "")))
        route_nid = f"route:{rid}"
        nodes_map[route_nid] = _make_route_node(r)
        if r["has_http"]:
            st = r["last_status"]
            edges.append(
                {
                    "id": f"http:{sid}:{rid}",
                    "source": origin_nid,
                    "target": route_nid,
                    "edge_kind": "http",
                    "label": f"HTTP {st}" if st is not None else "HTTP",
                    "cross_origin": False,
                }
            )
        else:
            edges.append(
                {
                    "id": f"owns:{sid}:{rid}",
                    "source": origin_nid,
                    "target": route_nid,
                    "edge_kind": "owns",
                    "label": "SPA" if r.get("has_page") else "미호출",
                    "cross_origin": False,
                }
            )

    script_route_best: dict[tuple[str, str], dict[str, Any]] = {}
    served_script_edges: set[tuple[str, str]] = set()
    if selected_route_map:
        route_ids = list(selected_route_map.keys())
        placeholders = ",".join("?" for _ in route_ids)
        vendor_clause = "" if include_vendor else "AND sc.is_vendor = 0"
        loc_rows = conn.execute(
            f"""
            SELECT
                loc.route_id, loc.script_id, loc.source_site_id, loc.site_id AS route_site_id,
                loc.ref_kind, loc.line, loc.col, loc.callee,
                sc.url AS script_url, sc.path AS script_path, sc.source_kind, sc.is_vendor,
                src_site.origin AS source_origin
            FROM chrome_locations loc
            JOIN chrome_scripts sc ON sc.id = loc.script_id
            JOIN chrome_sites src_site ON src_site.id = loc.source_site_id
            WHERE loc.route_id IN ({placeholders}) {vendor_clause}
            """,
            route_ids,
        ).fetchall()

        for row in loc_rows:
            sc_id = str(row["script_id"])
            rid = str(row["route_id"])
            src_sid = str(row["source_site_id"])
            src_origin = str(row["source_origin"])
            ref_kind = str(row["ref_kind"] or "STRING").upper()
            if not include_string and ref_kind == "STRING":
                continue

            src_origin_nid = ensure_origin_node(src_sid, src_origin)
            script_nid = f"script:{sc_id}"
            if script_nid not in nodes_map:
                nodes_map[script_nid] = {
                    "id": script_nid,
                    "kind": "script",
                    "label": _compact_script_label(str(row["script_path"] or ""), str(row["script_url"] or "")),
                    "script_id": sc_id,
                    "site_id": src_sid,
                    "origin": src_origin,
                    "url": str(row["script_url"] or ""),
                    "source_kind": str(row["source_kind"] or "js"),
                    "is_vendor": bool(row["is_vendor"]),
                }
            if (src_origin_nid, script_nid) not in served_script_edges:
                served_script_edges.add((src_origin_nid, script_nid))
                edges.append(
                    {
                        "id": f"serves:{src_sid}:{sc_id}",
                        "source": src_origin_nid,
                        "target": script_nid,
                        "edge_kind": "serves",
                        "label": str(row["source_kind"] or "js").upper(),
                        "cross_origin": False,
                    }
                )

            pair_key = (sc_id, rid)
            cand_prio = _REF_KIND_PRIORITY.get(ref_kind, 9)
            prev = script_route_best.get(pair_key)
            if prev is None or cand_prio < prev["_prio"]:
                script_route_best[pair_key] = {
                    "_prio": cand_prio,
                    "id": f"ref:{sc_id}:{rid}",
                    "source": script_nid,
                    "target": f"route:{rid}",
                    "edge_kind": ref_kind.lower(),
                    "label": ref_kind,
                    "cross_origin": src_sid != str(row["route_site_id"]),
                    "line": int(row["line"] or 1),
                    "col": int(row["col"] or 0),
                    "callee": str(row["callee"] or ""),
                }

    cross_origin_edges = 0
    for edge in script_route_best.values():
        edge.pop("_prio", None)
        if edge["cross_origin"]:
            cross_origin_edges += 1
        edges.append(edge)

    param_link_edges = (
        _add_param_link_edges(conn, nodes_map, edges) if include_param_links else 0
    )
    finding_count = (
        _add_finding_anchors(conn, nodes_map, edges, include_vendor=include_vendor)
        if include_findings
        else 0
    )

    nodes = list(nodes_map.values())
    return {
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "mode": "js_surface",
            "origin_count": sum(1 for n in nodes if n["kind"] == "origin"),
            "page_count": 0,
            "script_count": sum(1 for n in nodes if n["kind"] == "script"),
            "route_count": sum(1 for n in nodes if n["kind"] == "route"),
            "finding_count": finding_count,
            "param_link_edges": param_link_edges,
            "edge_count": len(edges),
            "cross_origin_edges": cross_origin_edges,
            "total_routes_before_cap": total_before_cap,
            "truncated": truncated,
        },
    }
