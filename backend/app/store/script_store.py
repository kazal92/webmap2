"""Script/HTML source storage and cross-subdomain project lookup."""

from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

from ..analyzers.triage import AUTO_TRIAGE_TAG_CODES, compute_route_triage
from .sqlite_base import utc_now_iso


def _json_loads(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


def upsert_script(
    conn: sqlite3.Connection,
    *,
    site_id: str,
    url: str,
    path: str,
    sha256: str,
    source_kind: str,
    content: str,
    mime_type: str,
    is_vendor: bool,
) -> tuple[str, bool]:
    existing = conn.execute(
        "SELECT id FROM chrome_scripts WHERE site_id = ? AND url = ? AND sha256 = ?",
        (site_id, url, sha256),
    ).fetchone()
    if existing:
        return str(existing["id"]), False

    script_id = uuid.uuid4().hex
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO chrome_scripts(
            id, site_id, url, path, sha256, source_kind, content, size_bytes,
            mime_type, is_vendor, analysis_status, analysis_limited, analysis_json,
            error_text, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, '{}', '', ?, ?)
        """,
        (
            script_id,
            site_id,
            url,
            path,
            sha256,
            source_kind,
            content,
            len(content.encode("utf-8", errors="replace")),
            mime_type or "",
            1 if is_vendor else 0,
            now,
            now,
        ),
    )
    return script_id, True


def list_scripts(conn: sqlite3.Connection, site_id: str | None = None) -> list[dict[str, Any]]:
    where = "WHERE sc.site_id = ?" if site_id else ""
    args = (site_id,) if site_id else ()
    rows = conn.execute(
        f"""
        SELECT
            sc.id, sc.site_id, s.origin, sc.url, sc.path, sc.sha256, sc.source_kind,
            sc.size_bytes, sc.mime_type, sc.is_vendor, sc.analysis_status,
            sc.analysis_limited, sc.error_text, sc.created_at, sc.updated_at,
            (SELECT COUNT(*) FROM chrome_locations loc WHERE loc.script_id = sc.id) AS location_count
        FROM chrome_scripts sc
        JOIN chrome_sites s ON s.id = sc.site_id
        {where}
        ORDER BY sc.is_vendor ASC, sc.created_at DESC
        """,
        args,
    ).fetchall()
    return [
        {
            "id": r["id"],
            "site_id": r["site_id"],
            "origin": r["origin"],
            "url": r["url"],
            "path": r["path"],
            "sha256": r["sha256"],
            "source_kind": r["source_kind"],
            "size_bytes": int(r["size_bytes"]),
            "mime_type": r["mime_type"],
            "is_vendor": bool(r["is_vendor"]),
            "analysis_status": r["analysis_status"],
            "analysis_limited": bool(r["analysis_limited"]),
            "error_text": r["error_text"],
            "location_count": int(r["location_count"]),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def get_script_in_project(conn: sqlite3.Connection, script_id: str) -> dict[str, Any] | None:
    """Fetch full script/HTML document within the current project DB (cross-subdomain safe)."""
    row = conn.execute(
        """
        SELECT sc.*, s.origin
        FROM chrome_scripts sc
        JOIN chrome_sites s ON s.id = sc.site_id
        WHERE sc.id = ?
        """,
        (script_id,),
    ).fetchone()
    if not row:
        return None
    analysis = _json_loads(row["analysis_json"], {})
    return {
        "id": row["id"],
        "site_id": row["site_id"],
        "origin": row["origin"],
        "url": row["url"],
        "path": row["path"],
        "sha256": row["sha256"],
        "source_kind": row["source_kind"],
        "content": row["content"],
        "size_bytes": int(row["size_bytes"]),
        "mime_type": row["mime_type"],
        "is_vendor": bool(row["is_vendor"]),
        "analysis_status": row["analysis_status"],
        "analysis_limited": bool(row["analysis_limited"]),
        "analysis": analysis,
        "error_text": row["error_text"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def extract_script_context(
    script: dict[str, Any],
    *,
    line: int = 1,
    start_offset: int = 0,
    end_offset: int = 0,
    radius: int = 15,
) -> dict[str, Any]:
    """Return ±radius source lines or a centered minified snippet window around a script match."""
    safe_radius = max(1, min(50, int(radius)))
    content = str(script.get("content") or "")
    lines_raw = content.splitlines()
    total_lines = len(lines_raw)
    target_line = max(1, min(max(1, total_lines), int(line)))
    safe_start = max(0, min(len(content), int(start_offset)))
    safe_end = max(safe_start, min(len(content), int(end_offset)))

    target_line_text = lines_raw[target_line - 1] if 1 <= target_line <= total_lines else ""
    is_minified = len(target_line_text) > 1000 or (total_lines <= 3 and len(content) > 2000)

    if is_minified:
        if safe_start == 0 and target_line > 1 and total_lines > 0:
            # Find character offset of target_line start
            pos = 0
            for idx in range(target_line - 1):
                pos += len(lines_raw[idx]) + 1
            safe_start = min(len(content), pos)
            safe_end = min(len(content), safe_start + 80)
        win_start = max(0, safe_start - 900)
        win_end = min(len(content), max(safe_end, safe_start) + 900)
        return {
            "script_id": str(script.get("id") or ""),
            "source_kind": str(script.get("source_kind") or "js"),
            "is_minified": True,
            "target_line": target_line,
            "total_lines": total_lines,
            "window_start": win_start,
            "window_end": win_end,
            "snippet_window": content[win_start:win_end],
            "target_rel_start": max(0, safe_start - win_start),
            "target_rel_end": max(0, safe_end - win_start),
            "lines": [],
        }

    start_idx = max(0, target_line - 1 - safe_radius)
    end_idx = min(total_lines, target_line + safe_radius)
    ctx_lines = [
        {
            "line": idx + 1,
            "text": lines_raw[idx],
            "is_target": (idx + 1) == target_line,
        }
        for idx in range(start_idx, end_idx)
    ]
    return {
        "script_id": str(script.get("id") or ""),
        "source_kind": str(script.get("source_kind") or "js"),
        "is_minified": False,
        "target_line": target_line,
        "total_lines": total_lines,
        "start_line": start_idx + 1 if ctx_lines else 1,
        "end_line": end_idx,
        "lines": ctx_lines,
    }


def update_script_analysis(
    conn: sqlite3.Connection,
    script_id: str,
    *,
    status: str,
    limited: bool,
    analysis_data: dict[str, Any],
    error_text: str = "",
) -> None:
    conn.execute(
        """
        UPDATE chrome_scripts
        SET analysis_status = ?,
            analysis_limited = ?,
            analysis_json = ?,
            error_text = ?,
            updated_at = ?
        WHERE id = ?
        """,
        (
            status,
            1 if limited else 0,
            json.dumps(analysis_data, ensure_ascii=False),
            error_text or "",
            utc_now_iso(),
            script_id,
        ),
    )


def clear_script_locations(conn: sqlite3.Connection, script_id: str) -> list[str]:
    """Delete locations generated by `script_id` and return affected site IDs."""
    site_rows = conn.execute(
        "SELECT DISTINCT site_id FROM chrome_locations WHERE script_id = ?",
        (script_id,),
    ).fetchall()
    affected = [str(r["site_id"]) for r in site_rows]
    conn.execute("DELETE FROM chrome_locations WHERE script_id = ?", (script_id,))
    return affected


def recompute_site_route_flags(conn: sqlite3.Connection, site_id: str) -> None:
    """Recompute JS/HTML source flags & auto triage tags for `site_id`, preserving HTTP, SPA pages & reviews."""
    route_rows = conn.execute(
        """
        SELECT id, path_template, method, has_http, has_page, last_status, params_json, tags_json
        FROM chrome_routes
        WHERE site_id = ?
        """,
        (site_id,),
    ).fetchall()
    for r in route_rows:
        rid = str(r["id"])
        has_page = bool(r["has_page"]) if "has_page" in r.keys() else False
        counts = conn.execute(
            """
            SELECT
                SUM(CASE WHEN ref_kind = 'CALL' THEN 1 ELSE 0 END) AS c_call,
                SUM(CASE WHEN ref_kind = 'TEMPLATE' THEN 1 ELSE 0 END) AS c_tpl,
                SUM(CASE WHEN ref_kind = 'FORM' THEN 1 ELSE 0 END) AS c_form,
                SUM(CASE WHEN ref_kind = 'STRING' THEN 1 ELSE 0 END) AS c_str
            FROM chrome_locations WHERE route_id = ?
            """,
            (rid,),
        ).fetchone()
        c_call = int(counts["c_call"] or 0)
        c_tpl = int(counts["c_tpl"] or 0)
        c_form = int(counts["c_form"] or 0)
        c_str = int(counts["c_str"] or 0)
        if not r["has_http"] and not has_page and (c_call + c_tpl + c_form + c_str) == 0:
            conn.execute("DELETE FROM chrome_routes WHERE id = ?", (rid,))
        else:
            loc_rows = conn.execute(
                "SELECT ref_kind, fields_json, query_fields_json FROM chrome_locations WHERE route_id = ?",
                (rid,),
            ).fetchall()
            form_keys: set[str] = set()
            js_keys: set[str] = set()
            loc_query_keys: set[str] = set()
            for lr in loc_rows:
                rk = str(lr["ref_kind"] or "").upper()
                f_list = _json_loads(lr["fields_json"], [])
                q_list = _json_loads(lr["query_fields_json"], [])
                for qk in q_list:
                    if isinstance(qk, str) and qk.strip():
                        loc_query_keys.add(qk.strip())
                target_set = form_keys if rk == "FORM" else js_keys
                for fk in f_list:
                    if isinstance(fk, str) and fk.strip():
                        target_set.add(fk.strip())

            existing_params = _json_loads(r["params_json"], {})
            rebuilt_params: dict[str, list[str]] = {}
            if r["has_http"]:
                http_q = {
                    str(k).strip()
                    for k in existing_params.get("query", [])
                    if isinstance(k, str) and str(k).strip()
                }
                merged_q = sorted(http_q | loc_query_keys)
                if merged_q:
                    rebuilt_params["query"] = merged_q
                body_list = sorted(
                    {
                        str(k).strip()
                        for k in existing_params.get("body", [])
                        if isinstance(k, str) and str(k).strip()
                    }
                )
                if body_list:
                    rebuilt_params["body"] = body_list
                http_form = {
                    str(k).strip()
                    for k in existing_params.get("form", [])
                    if isinstance(k, str) and str(k).strip()
                }
                form_keys |= http_form
            elif loc_query_keys:
                rebuilt_params["query"] = sorted(loc_query_keys)
            if form_keys:
                rebuilt_params["form"] = sorted(form_keys)
            if js_keys:
                rebuilt_params["js"] = sorted(js_keys)

            existing_tags = _json_loads(r["tags_json"], [])
            system_tags = {
                str(t)
                for t in existing_tags
                if str(t).strip() and str(t) not in AUTO_TRIAGE_TAG_CODES
            }
            auto_tags, _ = compute_route_triage(
                path_template=str(r["path_template"]),
                method=str(r["method"]),
                has_http=bool(r["has_http"]),
                has_call=c_call > 0,
                has_template=c_tpl > 0,
                has_form=c_form > 0,
                has_string=c_str > 0,
                has_page=has_page,
                last_status=r["last_status"],
                params=rebuilt_params,
            )
            merged_tags = sorted(system_tags | set(auto_tags))
            conn.execute(
                """
                UPDATE chrome_routes
                SET has_call = ?, has_template = ?, has_form = ?, has_string = ?,
                    params_json = ?, tags_json = ?
                WHERE id = ?
                """,
                (
                    1 if c_call > 0 else 0,
                    1 if c_tpl > 0 else 0,
                    1 if c_form > 0 else 0,
                    1 if c_str > 0 else 0,
                    json.dumps(rebuilt_params, ensure_ascii=False),
                    json.dumps(merged_tags, ensure_ascii=False),
                    rid,
                ),
            )


def upsert_sourcemap(
    conn: sqlite3.Connection,
    *,
    site_id: str,
    script_id: str | None,
    url: str,
    sha256: str,
    file_name: str,
    source_root: str,
    raw_size_bytes: int,
    sources: list[dict[str, Any]],
) -> tuple[str, bool]:
    """Store a parsed source map and its normalized original source files."""
    existing = conn.execute(
        "SELECT id FROM chrome_sourcemaps WHERE site_id = ? AND url = ? AND sha256 = ?",
        (site_id, url, sha256),
    ).fetchone()
    if existing:
        sm_id = str(existing["id"])
        if script_id:
            conn.execute(
                "UPDATE chrome_sourcemaps SET script_id = COALESCE(script_id, ?) WHERE id = ?",
                (script_id, sm_id),
            )
        return sm_id, False

    sm_id = uuid.uuid4().hex
    now = utc_now_iso()
    content_count = sum(1 for s in sources if s.get("has_content"))
    conn.execute(
        """
        INSERT INTO chrome_sourcemaps(
            id, site_id, script_id, url, sha256, file_name, source_root,
            source_count, content_count, raw_size_bytes, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            sm_id,
            site_id,
            script_id,
            url,
            sha256,
            file_name or "",
            source_root or "",
            len(sources),
            content_count,
            int(raw_size_bytes),
            now,
        ),
    )

    for src in sources:
        conn.execute(
            """
            INSERT OR REPLACE INTO chrome_sourcemap_sources(
                id, sourcemap_id, source_path, is_node_modules, has_content, content, size_bytes
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                uuid.uuid4().hex,
                sm_id,
                src["source_path"],
                1 if src.get("is_node_modules") else 0,
                1 if src.get("has_content") else 0,
                src.get("content") or "",
                int(src.get("size_bytes") or 0),
            ),
        )
    return sm_id, True


def list_sourcemaps(conn: sqlite3.Connection, site_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT
            sm.*,
            s.origin,
            (SELECT COUNT(*) FROM chrome_sourcemap_sources src WHERE src.sourcemap_id = sm.id AND src.is_node_modules = 0) AS app_source_count
        FROM chrome_sourcemaps sm
        JOIN chrome_sites s ON s.id = sm.site_id
        WHERE sm.site_id = ?
        ORDER BY sm.created_at DESC, sm.url ASC
        """,
        (site_id,),
    ).fetchall()
    return [
        {
            "id": r["id"],
            "site_id": r["site_id"],
            "script_id": r["script_id"],
            "origin": r["origin"],
            "url": r["url"],
            "sha256": r["sha256"],
            "file_name": r["file_name"],
            "source_root": r["source_root"],
            "source_count": int(r["source_count"]),
            "content_count": int(r["content_count"]),
            "app_source_count": int(r["app_source_count"] or 0),
            "raw_size_bytes": int(r["raw_size_bytes"]),
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def list_sourcemap_sources(
    conn: sqlite3.Connection,
    sourcemap_id: str,
    *,
    include_node_modules: bool = False,
) -> list[dict[str, Any]]:
    where_nm = "" if include_node_modules else "AND is_node_modules = 0"
    rows = conn.execute(
        f"""
        SELECT id, sourcemap_id, source_path, is_node_modules, has_content, size_bytes
        FROM chrome_sourcemap_sources
        WHERE sourcemap_id = ? {where_nm}
        ORDER BY is_node_modules ASC, source_path ASC
        """,
        (sourcemap_id,),
    ).fetchall()
    return [
        {
            "id": r["id"],
            "sourcemap_id": r["sourcemap_id"],
            "source_path": r["source_path"],
            "is_node_modules": bool(r["is_node_modules"]),
            "has_content": bool(r["has_content"]),
            "size_bytes": int(r["size_bytes"]),
        }
        for r in rows
    ]


def get_sourcemap_source_in_project(conn: sqlite3.Connection, source_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT src.*, sm.url AS sourcemap_url, sm.site_id, s.origin
        FROM chrome_sourcemap_sources src
        JOIN chrome_sourcemaps sm ON sm.id = src.sourcemap_id
        JOIN chrome_sites s ON s.id = sm.site_id
        WHERE src.id = ?
        """,
        (source_id,),
    ).fetchone()
    if not row:
        return None
    return {
        "id": row["id"],
        "sourcemap_id": row["sourcemap_id"],
        "site_id": row["site_id"],
        "origin": row["origin"],
        "sourcemap_url": row["sourcemap_url"],
        "source_path": row["source_path"],
        "is_node_modules": bool(row["is_node_modules"]),
        "has_content": bool(row["has_content"]),
        "content": row["content"],
        "size_bytes": int(row["size_bytes"]),
    }


def search_sourcemap_sources(
    conn: sqlite3.Connection,
    site_id: str,
    query: str,
    *,
    include_node_modules: bool = False,
    limit: int = 100,
) -> list[dict[str, Any]]:
    q = (query or "").strip()
    if not q:
        return []
    where_nm = "" if include_node_modules else "AND src.is_node_modules = 0"
    like = f"%{q}%"
    rows = conn.execute(
        f"""
        SELECT
            src.id, src.sourcemap_id, src.source_path, src.is_node_modules,
            src.size_bytes, src.content, sm.url AS sourcemap_url
        FROM chrome_sourcemap_sources src
        JOIN chrome_sourcemaps sm ON sm.id = src.sourcemap_id
        WHERE sm.site_id = ? {where_nm}
          AND src.has_content = 1
          AND (src.content LIKE ? OR src.source_path LIKE ?)
        ORDER BY src.is_node_modules ASC, src.source_path ASC
        LIMIT ?
        """,
        (site_id, like, like, max(1, min(limit, 300))),
    ).fetchall()

    q_lower = q.lower()
    matches: list[dict[str, Any]] = []
    for r in rows:
        content = r["content"] or ""
        idx = content.lower().find(q_lower)
        line_no = 1
        snippet = r["source_path"]
        start_off = 0
        end_off = 0
        if idx != -1:
            line_no = content.count("\n", 0, idx) + 1
            line_start = content.rfind("\n", 0, idx) + 1
            line_end = content.find("\n", idx)
            if line_end == -1:
                line_end = len(content)
            snippet = content[line_start:line_end].strip()[:240]
            start_off = idx
            end_off = idx + len(q)
        matches.append(
            {
                "id": r["id"],
                "sourcemap_id": r["sourcemap_id"],
                "sourcemap_url": r["sourcemap_url"],
                "source_path": r["source_path"],
                "is_node_modules": bool(r["is_node_modules"]),
                "size_bytes": int(r["size_bytes"]),
                "line": line_no,
                "start_offset": start_off,
                "end_offset": end_off,
                "snippet": snippet,
            }
        )
    return matches
