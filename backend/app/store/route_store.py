"""Route, capture record, location, and review persistence in SQLite."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import uuid
from typing import Any

from ..analyzers.triage import AUTO_TRIAGE_TAG_CODES, compute_route_triage, sanitize_manual_tags
from ..settings import origin_of, site_domain
from .page_store import find_related_routes_by_params, list_pages_for_route
from .sqlite_base import utc_now_iso


def _json_loads(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


def _merge_param_dict(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, list[str]]:
    merged: dict[str, list[str]] = {}
    for bucket in ("query", "body", "form", "js"):
        vals: set[str] = set()
        for src in (existing.get(bucket, []), incoming.get(bucket, [])):
            if isinstance(src, list):
                for item in src:
                    if isinstance(item, str) and item.strip():
                        vals.add(item.strip())
        if vals:
            merged[bucket] = sorted(vals)
    return merged


def site_id_for_origin(origin: str) -> str:
    return hashlib.sha256(origin.encode("utf-8")).hexdigest()[:16]


def ensure_site(conn: sqlite3.Connection, origin_url: str) -> dict[str, Any]:
    norm = origin_of(origin_url) or origin_url.strip().rstrip("/")
    sid = site_id_for_origin(norm)
    now = utc_now_iso()
    dom = site_domain(norm.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0])
    existing = conn.execute("SELECT * FROM chrome_sites WHERE id = ?", (sid,)).fetchone()
    if existing:
        conn.execute("UPDATE chrome_sites SET updated_at = ? WHERE id = ?", (now, sid))
        row = conn.execute("SELECT * FROM chrome_sites WHERE id = ?", (sid,)).fetchone()
    else:
        conn.execute(
            """
            INSERT INTO chrome_sites(id, origin, site_domain, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (sid, norm, dom, now, now),
        )
        row = conn.execute("SELECT * FROM chrome_sites WHERE id = ?", (sid,)).fetchone()
    return dict(row)


def list_sites(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT
            s.id,
            s.origin,
            s.site_domain,
            s.created_at,
            s.updated_at,
            (SELECT COUNT(*) FROM chrome_routes r WHERE r.site_id = s.id AND r.hidden = 0) AS route_count,
            (SELECT COUNT(*) FROM chrome_routes r WHERE r.site_id = s.id AND r.hidden = 1) AS hidden_route_count,
            (SELECT COUNT(*) FROM chrome_records rec WHERE rec.site_id = s.id) AS record_count,
            (SELECT COUNT(*) FROM chrome_scripts sc WHERE sc.site_id = s.id) AS script_count,
            (SELECT COUNT(*) FROM chrome_sourcemaps sm WHERE sm.site_id = s.id) AS sourcemap_count,
            (SELECT COUNT(*) FROM chrome_ws_frames wf WHERE wf.site_id = s.id) AS ws_frame_count
        FROM chrome_sites s
        ORDER BY s.updated_at DESC, s.origin ASC
        """
    ).fetchall()
    return [dict(r) for r in rows]


def get_site(conn: sqlite3.Connection, site_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM chrome_sites WHERE id = ?", (site_id,)).fetchone()
    return dict(row) if row else None


def insert_record(
    conn: sqlite3.Connection,
    *,
    site_id: str,
    session_id: str | None,
    seq: int,
    method: str,
    url: str,
    path: str,
    path_template: str,
    query_string: str,
    status: int | None,
    mime_type: str,
    resource_type: str,
    request_headers: dict[str, Any],
    wire_request_headers: dict[str, Any],
    request_body: str,
    response_headers: dict[str, Any],
    response_body: str,
    body_truncated: bool,
    redirect_chain: list[Any],
    initiator_url: str,
    started_at: str,
    duration_ms: float,
    dedupe_key: str,
    page_url: str = "",
    menu_name: str = "",
    trigger_label: str = "",
) -> tuple[str, bool]:
    existing = conn.execute(
        "SELECT id FROM chrome_records WHERE site_id = ? AND dedupe_key = ?",
        (site_id, dedupe_key),
    ).fetchone()
    if existing:
        return str(existing["id"]), True

    rec_id = uuid.uuid4().hex
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO chrome_records(
            id, site_id, session_id, seq, method, url, path, path_template, query_string,
            status, mime_type, resource_type, request_headers_json, wire_request_headers_json,
            request_body, response_headers_json, response_body, body_truncated,
            redirect_chain_json, initiator_url, page_url, menu_name, trigger_label,
            started_at, duration_ms, dedupe_key, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            rec_id,
            site_id,
            session_id,
            seq,
            method.upper(),
            url,
            path,
            path_template,
            query_string,
            status,
            mime_type,
            resource_type,
            json.dumps(request_headers, ensure_ascii=False),
            json.dumps(wire_request_headers, ensure_ascii=False),
            request_body,
            json.dumps(response_headers, ensure_ascii=False),
            response_body,
            1 if body_truncated else 0,
            json.dumps(redirect_chain, ensure_ascii=False),
            initiator_url,
            page_url or "",
            menu_name or "",
            trigger_label or "",
            started_at or now,
            float(duration_ms or 0.0),
            dedupe_key,
            now,
        ),
    )
    return rec_id, False


def upsert_route(
    conn: sqlite3.Connection,
    *,
    site_id: str,
    path_template: str,
    method: str,
    source_flag: str,
    status: int | None = None,
    params: dict[str, list[str]] | None = None,
    tags: list[str] | None = None,
    increment_hit: bool = False,
) -> str:
    norm_method = (method or "GET").upper()
    now = utc_now_iso()
    flag_map = {
        "HTTP": "has_http",
        "CALL": "has_call",
        "TEMPLATE": "has_template",
        "FORM": "has_form",
        "STRING": "has_string",
    }
    col_name = flag_map.get(source_flag.upper(), "has_string")

    existing = conn.execute(
        "SELECT * FROM chrome_routes WHERE site_id = ? AND path_template = ? AND method = ?",
        (site_id, path_template, norm_method),
    ).fetchone()

    if existing:
        route_id = str(existing["id"])
        existing_params = _json_loads(existing["params_json"], {})
        merged_params = _merge_param_dict(existing_params, params or {})
        existing_tags = _json_loads(existing["tags_json"], [])
        system_tags = {
            str(t)
            for t in (*existing_tags, *(tags or []))
            if str(t).strip() and str(t) not in AUTO_TRIAGE_TAG_CODES
        }
        new_status = status if status is not None else existing["last_status"]
        new_hits = int(existing["hit_count"]) + (1 if increment_hit else 0)
        flags_now = {
            "has_http": bool(existing["has_http"]),
            "has_call": bool(existing["has_call"]),
            "has_template": bool(existing["has_template"]),
            "has_form": bool(existing["has_form"]),
            "has_string": bool(existing["has_string"]),
        }
        flags_now[col_name] = True
        auto_tags, _ = compute_route_triage(
            path_template=path_template,
            method=norm_method,
            has_http=flags_now["has_http"],
            has_call=flags_now["has_call"],
            has_template=flags_now["has_template"],
            has_form=flags_now["has_form"],
            has_string=flags_now["has_string"],
            last_status=new_status,
            params=merged_params,
        )
        merged_tags = sorted(system_tags | set(auto_tags))
        conn.execute(
            f"""
            UPDATE chrome_routes
            SET {col_name} = 1,
                last_status = ?,
                hit_count = ?,
                params_json = ?,
                tags_json = ?,
                last_seen_at = ?
            WHERE id = ?
            """,
            (
                new_status,
                new_hits,
                json.dumps(merged_params, ensure_ascii=False),
                json.dumps(merged_tags, ensure_ascii=False),
                now,
                route_id,
            ),
        )
        return route_id

    route_id = uuid.uuid4().hex
    flags = {v: 0 for v in flag_map.values()}
    flags[col_name] = 1
    merged_params = _merge_param_dict({}, params or {})
    system_tags = {
        str(t)
        for t in (tags or [])
        if str(t).strip() and str(t) not in AUTO_TRIAGE_TAG_CODES
    }
    auto_tags, _ = compute_route_triage(
        path_template=path_template,
        method=norm_method,
        has_http=bool(flags["has_http"]),
        has_call=bool(flags["has_call"]),
        has_template=bool(flags["has_template"]),
        has_form=bool(flags["has_form"]),
        has_string=bool(flags["has_string"]),
        last_status=status,
        params=merged_params,
    )
    clean_tags = sorted(system_tags | set(auto_tags))
    conn.execute(
        """
        INSERT INTO chrome_routes(
            id, site_id, path_template, method,
            has_http, has_call, has_template, has_form, has_string,
            last_status, hit_count, params_json, tags_json, hidden, first_seen_at, last_seen_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
        """,
        (
            route_id,
            site_id,
            path_template,
            norm_method,
            flags["has_http"],
            flags["has_call"],
            flags["has_template"],
            flags["has_form"],
            flags["has_string"],
            status,
            1 if increment_hit else 0,
            json.dumps(merged_params, ensure_ascii=False),
            json.dumps(clean_tags, ensure_ascii=False),
            now,
            now,
        ),
    )
    return route_id


def add_location(
    conn: sqlite3.Connection,
    *,
    site_id: str,
    route_id: str,
    script_id: str,
    source_site_id: str,
    ref_kind: str,
    method: str,
    raw_target: str,
    resolved_url: str,
    line: int,
    col: int,
    end_line: int,
    end_col: int,
    start_offset: int,
    end_offset: int,
    snippet: str,
    callee: str,
    fields: list[str],
    query_fields: list[str],
    confidence: str,
) -> str:
    loc_id = uuid.uuid4().hex
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO chrome_locations(
            id, site_id, route_id, script_id, source_site_id, ref_kind, method,
            raw_target, resolved_url, line, col, end_line, end_col,
            start_offset, end_offset, snippet, callee, fields_json, query_fields_json,
            confidence, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            loc_id,
            site_id,
            route_id,
            script_id,
            source_site_id,
            ref_kind.upper(),
            (method or "GET").upper(),
            raw_target,
            resolved_url,
            int(line),
            int(col),
            int(end_line),
            int(end_col),
            int(start_offset),
            int(end_offset),
            snippet[:500],
            callee[:200],
            json.dumps(sorted(set(fields)), ensure_ascii=False),
            json.dumps(sorted(set(query_fields)), ensure_ascii=False),
            confidence,
            now,
        ),
    )
    return loc_id


def _format_route_row(row: sqlite3.Row) -> dict[str, Any]:
    params = _json_loads(row["params_json"], {})
    all_param_keys: list[str] = []
    for bucket in ("query", "body", "form", "js"):
        for k in params.get(bucket, []):
            if k not in all_param_keys:
                all_param_keys.append(k)
    has_http = bool(row["has_http"])
    has_call = bool(row["has_call"])
    has_template = bool(row["has_template"])
    has_form = bool(row["has_form"])
    has_string = bool(row["has_string"])
    last_status = row["last_status"]

    persisted_tags = _json_loads(row["tags_json"], [])
    system_tags = [str(t) for t in persisted_tags if str(t).strip() and str(t) not in AUTO_TRIAGE_TAG_CODES]
    manual_raw = row["manual_tags_json"] if "manual_tags_json" in row.keys() else "[]"
    manual_tags = sanitize_manual_tags(_json_loads(manual_raw, []))
    auto_tags, triage_score = compute_route_triage(
        path_template=row["path_template"],
        method=row["method"],
        has_http=has_http,
        has_call=has_call,
        has_template=has_template,
        has_form=has_form,
        has_string=has_string,
        last_status=last_status,
        params=params,
    )

    merged_tags: list[str] = []
    seen_tags: set[str] = set()
    for t in (*system_tags, *auto_tags, *manual_tags):
        if t not in seen_tags:
            seen_tags.add(t)
            merged_tags.append(t)

    return {
        "id": row["id"],
        "site_id": row["site_id"],
        "path_template": row["path_template"],
        "method": row["method"],
        "has_http": has_http,
        "has_call": has_call,
        "has_template": has_template,
        "has_form": has_form,
        "has_string": has_string,
        "last_status": last_status,
        "hit_count": int(row["hit_count"]),
        "params": params,
        "param_count": len(all_param_keys),
        "auto_tags": auto_tags,
        "manual_tags": manual_tags,
        "tags": merged_tags,
        "triage_score": triage_score,
        "hidden": bool(row["hidden"]),
        "first_seen_at": row["first_seen_at"],
        "last_seen_at": row["last_seen_at"],
        "review_status": row["review_status"] or "todo",
        "review_priority": row["review_priority"] or "normal",
        "review_note": row["review_note"] or "",
        "location_count": int(row["location_count"] or 0),
        "vendor_only": bool(row["vendor_only"]),
    }


def list_routes(
    conn: sqlite3.Connection,
    site_id: str,
    *,
    source_filter: str = "all",
    method: str = "",
    search: str = "",
    include_hidden: bool = False,
    hide_vendor: bool = False,
    tag: str = "",
    review_status: str = "",
) -> list[dict[str, Any]]:
    clauses = ["r.site_id = ?"]
    args: list[Any] = [site_id]

    if not include_hidden:
        clauses.append("r.hidden = 0")

    sf = (source_filter or "all").strip().lower()
    if sf == "http_only":
        clauses.append("r.has_http = 1")
    elif sf == "js_refs":
        clauses.append("(r.has_call = 1 OR r.has_template = 1 OR r.has_form = 1 OR r.has_string = 1)")
    elif sf == "js_call_only":
        clauses.append("(r.has_call = 1 OR r.has_template = 1)")
    elif sf == "js_only":
        clauses.append(
            "r.has_http = 0 AND (r.has_call = 1 OR r.has_template = 1 OR r.has_form = 1 OR r.has_string = 1)"
        )
    elif sf == "gql_only":
        clauses.append("(r.tags_json LIKE '%\"GQL\"%' OR r.path_template LIKE '%#%')")

    if method and method.upper() != "ALL":
        clauses.append("r.method = ?")
        args.append(method.upper())

    if search.strip():
        like = f"%{search.strip()}%"
        clauses.append(
            "(r.path_template LIKE ? OR r.params_json LIKE ? OR COALESCE(rev.note, '') LIKE ? OR r.tags_json LIKE ? OR r.manual_tags_json LIKE ?)"
        )
        args.extend([like, like, like, like, like])

    if hide_vendor:
        clauses.append(
            """(
                r.has_http = 1
                OR EXISTS (
                    SELECT 1 FROM chrome_locations loc
                    JOIN chrome_scripts sc ON sc.id = loc.script_id
                    WHERE loc.route_id = r.id AND sc.is_vendor = 0
                )
            )"""
        )

    where_sql = " AND ".join(clauses)
    rows = conn.execute(
        f"""
        SELECT
            r.*,
            rev.status AS review_status,
            rev.priority AS review_priority,
            rev.note AS review_note,
            (SELECT COUNT(*) FROM chrome_locations loc WHERE loc.route_id = r.id) AS location_count,
            CASE
                WHEN r.has_http = 0
                 AND EXISTS (SELECT 1 FROM chrome_locations loc WHERE loc.route_id = r.id)
                 AND NOT EXISTS (
                     SELECT 1 FROM chrome_locations loc
                     JOIN chrome_scripts sc ON sc.id = loc.script_id
                     WHERE loc.route_id = r.id AND sc.is_vendor = 0
                 )
                THEN 1 ELSE 0
            END AS vendor_only
        FROM chrome_routes r
        LEFT JOIN chrome_reviews rev ON rev.route_id = r.id
        WHERE {where_sql}
        ORDER BY r.path_template ASC, r.method ASC
        """,
        args,
    ).fetchall()
    formatted = [_format_route_row(r) for r in rows]

    norm_tag = (tag or "").strip().lower()
    if norm_tag and norm_tag != "all":
        formatted = [
            item
            for item in formatted
            if any(t.lower() == norm_tag for t in item["tags"])
        ]

    norm_rev = (review_status or "").strip().lower()
    if norm_rev and norm_rev != "all":
        if norm_rev == "has_note":
            formatted = [item for item in formatted if bool(item["review_note"].strip())]
        else:
            formatted = [item for item in formatted if item["review_status"] == norm_rev]

    return formatted


def get_route_detail(conn: sqlite3.Connection, site_id: str, route_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT
            r.*,
            rev.status AS review_status,
            rev.priority AS review_priority,
            rev.note AS review_note,
            (SELECT COUNT(*) FROM chrome_locations loc WHERE loc.route_id = r.id) AS location_count,
            0 AS vendor_only
        FROM chrome_routes r
        LEFT JOIN chrome_reviews rev ON rev.route_id = r.id
        WHERE r.site_id = ? AND r.id = ?
        """,
        (site_id, route_id),
    ).fetchone()
    if not row:
        return None

    route = _format_route_row(row)
    records_rows = conn.execute(
        """
        SELECT * FROM chrome_records
        WHERE site_id = ? AND path_template = ? AND method = ?
        ORDER BY seq DESC, created_at DESC
        LIMIT 50
        """,
        (site_id, route["path_template"], route["method"]),
    ).fetchall()
    records = []
    for rec in records_rows:
        records.append(
            {
                "id": rec["id"],
                "site_id": rec["site_id"],
                "session_id": rec["session_id"],
                "seq": rec["seq"],
                "method": rec["method"],
                "url": rec["url"],
                "path": rec["path"],
                "path_template": rec["path_template"],
                "query_string": rec["query_string"],
                "status": rec["status"],
                "mime_type": rec["mime_type"],
                "resource_type": rec["resource_type"],
                "request_headers": _json_loads(rec["request_headers_json"], {}),
                "wire_request_headers": _json_loads(rec["wire_request_headers_json"], {}),
                "request_body": rec["request_body"],
                "response_headers": _json_loads(rec["response_headers_json"], {}),
                "response_body": rec["response_body"],
                "body_truncated": bool(rec["body_truncated"]),
                "redirect_chain": _json_loads(rec["redirect_chain_json"], []),
                "initiator_url": rec["initiator_url"],
                "page_url": rec["page_url"] if "page_url" in rec.keys() else "",
                "menu_name": rec["menu_name"] if "menu_name" in rec.keys() else "",
                "trigger_label": rec["trigger_label"] if "trigger_label" in rec.keys() else "",
                "started_at": rec["started_at"],
                "duration_ms": rec["duration_ms"],
                "created_at": rec["created_at"],
            }
        )

    loc_rows = conn.execute(
        """
        SELECT
            loc.*,
            sc.url AS script_url,
            sc.path AS script_path,
            sc.source_kind AS script_source_kind,
            sc.is_vendor AS script_is_vendor,
            sc.size_bytes AS script_size_bytes,
            src_site.origin AS source_origin
        FROM chrome_locations loc
        JOIN chrome_scripts sc ON sc.id = loc.script_id
        JOIN chrome_sites src_site ON src_site.id = loc.source_site_id
        WHERE loc.route_id = ?
        ORDER BY loc.ref_kind ASC, sc.url ASC, loc.line ASC
        """,
        (route_id,),
    ).fetchall()
    locations = []
    for loc in loc_rows:
        locations.append(
            {
                "id": loc["id"],
                "site_id": loc["site_id"],
                "route_id": loc["route_id"],
                "script_id": loc["script_id"],
                "source_site_id": loc["source_site_id"],
                "source_origin": loc["source_origin"],
                "script_url": loc["script_url"],
                "script_path": loc["script_path"],
                "script_source_kind": loc["script_source_kind"],
                "script_is_vendor": bool(loc["script_is_vendor"]),
                "script_size_bytes": int(loc["script_size_bytes"]),
                "ref_kind": loc["ref_kind"],
                "method": loc["method"],
                "raw_target": loc["raw_target"],
                "resolved_url": loc["resolved_url"],
                "line": int(loc["line"]),
                "col": int(loc["col"]),
                "end_line": int(loc["end_line"]),
                "end_col": int(loc["end_col"]),
                "start_offset": int(loc["start_offset"]),
                "end_offset": int(loc["end_offset"]),
                "snippet": loc["snippet"],
                "callee": loc["callee"],
                "fields": _json_loads(loc["fields_json"], []),
                "query_fields": _json_loads(loc["query_fields_json"], []),
                "confidence": loc["confidence"],
            }
        )

    return {
        "route": route,
        "records": records,
        "locations": locations,
        "related_routes": find_related_routes_by_params(conn, route_id),
        "pages": list_pages_for_route(conn, route_id),
        "review": {
            "route_id": route_id,
            "status": route["review_status"],
            "priority": route["review_priority"],
            "note": route["review_note"],
        },
    }


def set_route_hidden(conn: sqlite3.Connection, site_id: str, route_id: str, hidden: bool) -> bool:
    cur = conn.execute(
        "UPDATE chrome_routes SET hidden = ?, last_seen_at = ? WHERE site_id = ? AND id = ?",
        (1 if hidden else 0, utc_now_iso(), site_id, route_id),
    )
    return cur.rowcount > 0


def upsert_review(
    conn: sqlite3.Connection,
    site_id: str,
    route_id: str,
    *,
    status: str,
    priority: str,
    note: str,
) -> dict[str, Any] | None:
    exists = conn.execute(
        "SELECT id FROM chrome_routes WHERE site_id = ? AND id = ?",
        (site_id, route_id),
    ).fetchone()
    if not exists:
        return None
    clean_status = status if status in {"todo", "investigating", "done"} else "todo"
    clean_priority = priority if priority in {"low", "normal", "high", "critical"} else "normal"
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO chrome_reviews(route_id, status, priority, note, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(route_id) DO UPDATE SET
            status = excluded.status,
            priority = excluded.priority,
            note = excluded.note,
            updated_at = excluded.updated_at
        """,
        (route_id, clean_status, clean_priority, note or "", now),
    )
    return {
        "route_id": route_id,
        "status": clean_status,
        "priority": clean_priority,
        "note": note or "",
        "updated_at": now,
    }


def set_route_manual_tags(
    conn: sqlite3.Connection,
    site_id: str,
    route_id: str,
    manual_tags: list[str],
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT id FROM chrome_routes WHERE site_id = ? AND id = ?",
        (site_id, route_id),
    ).fetchone()
    if not row:
        return None
    cleaned = sanitize_manual_tags(manual_tags)
    conn.execute(
        "UPDATE chrome_routes SET manual_tags_json = ?, last_seen_at = ? WHERE site_id = ? AND id = ?",
        (json.dumps(cleaned, ensure_ascii=False), utc_now_iso(), site_id, route_id),
    )
    updated_row = conn.execute(
        """
        SELECT
            r.*,
            rev.status AS review_status,
            rev.priority AS review_priority,
            rev.note AS review_note,
            (SELECT COUNT(*) FROM chrome_locations loc WHERE loc.route_id = r.id) AS location_count,
            0 AS vendor_only
        FROM chrome_routes r
        LEFT JOIN chrome_reviews rev ON rev.route_id = r.id
        WHERE r.site_id = ? AND r.id = ?
        """,
        (site_id, route_id),
    ).fetchone()
    formatted = _format_route_row(updated_row)
    return {
        "route_id": route_id,
        "manual_tags": formatted["manual_tags"],
        "auto_tags": formatted["auto_tags"],
        "tags": formatted["tags"],
        "triage_score": formatted["triage_score"],
    }


def list_records(
    conn: sqlite3.Connection,
    site_id: str,
    *,
    limit: int = 500,
    offset: int = 0,
) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT
            rec.id, rec.site_id, rec.session_id, rec.seq, rec.method, rec.url,
            rec.path, rec.path_template, rec.query_string, rec.status, rec.mime_type,
            rec.resource_type, rec.started_at, rec.duration_ms, rec.created_at,
            r.id AS route_id
        FROM chrome_records rec
        LEFT JOIN chrome_routes r
            ON r.site_id = rec.site_id
            AND r.path_template = rec.path_template
            AND r.method = rec.method
        WHERE rec.site_id = ?
        ORDER BY rec.created_at ASC, rec.seq ASC
        LIMIT ? OFFSET ?
        """,
        (site_id, max(1, min(limit, 2000)), max(0, offset)),
    ).fetchall()
    return [dict(r) for r in rows]


def export_routes(conn: sqlite3.Connection, site_id: str | None = None) -> list[dict[str, Any]]:
    if site_id:
        sites = [s for s in list_sites(conn) if s["id"] == site_id]
    else:
        sites = list_sites(conn)
    out: list[dict[str, Any]] = []
    for s in sites:
        routes = list_routes(conn, s["id"], include_hidden=True)
        for route in routes:
            route["origin"] = s["origin"]
            out.append(route)
    return out


def export_routes_csv(conn: sqlite3.Connection, site_id: str | None = None) -> str:
    rows = export_routes(conn, site_id=site_id)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "origin",
            "method",
            "path_template",
            "sources",
            "last_status",
            "hit_count",
            "triage_score",
            "auto_tags",
            "manual_tags",
            "params",
            "hidden",
            "review_status",
            "review_priority",
            "review_note",
        ]
    )
    for r in rows:
        sources = [
            name
            for name, flag in (
                ("HTTP", r["has_http"]),
                ("CALL", r["has_call"]),
                ("TEMPLATE", r["has_template"]),
                ("FORM", r["has_form"]),
                ("STRING", r["has_string"]),
            )
            if flag
        ]
        writer.writerow(
            [
                r["origin"],
                r["method"],
                r["path_template"],
                ",".join(sources),
                r["last_status"] or "",
                r["hit_count"],
                r["triage_score"],
                ",".join(r.get("auto_tags", [])),
                ",".join(r.get("manual_tags", [])),
                json.dumps(r["params"], ensure_ascii=False),
                "1" if r["hidden"] else "0",
                r["review_status"],
                r["review_priority"],
                r["review_note"],
            ]
        )
    return buf.getvalue()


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


def build_attack_surface_graph(
    conn: sqlite3.Connection,
    site_id: str | None = None,
    *,
    all_sites: bool = True,
    include_string: bool = False,
    include_vendor: bool = False,
    high_risk_only: bool = False,
    max_nodes: int = 250,
) -> dict[str, Any]:
    """Build Origin <-> Script/HTML <-> Route attack-surface graph with cross-origin call edges."""
    if all_sites or not site_id:
        target_sites = list_sites(conn)
        if site_id and not any(s["id"] == site_id for s in target_sites):
            raise FileNotFoundError(f"Site '{site_id}' not found")
    else:
        site = get_site(conn, site_id)
        if not site:
            raise FileNotFoundError(f"Site '{site_id}' not found")
        target_sites = [site]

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
        if not include_string and not has_exec_or_http:
            continue
        if high_risk_only:
            is_high = (
                int(r.get("triage_score") or 0) >= 25
                or str(r.get("review_priority") or "normal").lower() in ("high", "critical")
                or bool(r.get("auto_tags"))
            )
            if not is_high:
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
            nodes_map[nid] = {
                "id": nid,
                "kind": "origin",
                "label": _origin_host_label(origin_url),
                "origin": origin_url,
                "site_id": sid,
            }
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
        nodes_map[route_nid] = {
            "id": route_nid,
            "kind": "route",
            "label": f"{r['method']} {r['path_template']}",
            "route_id": rid,
            "site_id": sid,
            "origin": r.get("origin", ""),
            "method": r["method"],
            "path_template": r["path_template"],
            "has_http": r["has_http"],
            "has_call": r["has_call"],
            "has_template": r["has_template"],
            "has_form": r["has_form"],
            "has_string": r["has_string"],
            "last_status": r["last_status"],
            "auto_tags": r.get("auto_tags", []),
            "manual_tags": r.get("manual_tags", []),
            "triage_score": r.get("triage_score", 0),
            "review_status": r.get("review_status", "todo"),
            "review_priority": r.get("review_priority", "normal"),
            "risk_level": _route_risk_level(r),
        }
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
                    "label": "미호출",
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

    nodes = list(nodes_map.values())
    origin_count = sum(1 for n in nodes if n["kind"] == "origin")
    script_count = sum(1 for n in nodes if n["kind"] == "script")
    route_count = sum(1 for n in nodes if n["kind"] == "route")

    return {
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "origin_count": origin_count,
            "script_count": script_count,
            "route_count": route_count,
            "edge_count": len(edges),
            "cross_origin_edges": cross_origin_edges,
            "total_routes_before_cap": total_before_cap,
            "truncated": truncated,
        },
    }
