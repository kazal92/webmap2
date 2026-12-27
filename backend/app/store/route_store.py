"""Route, capture record, location, and review persistence in SQLite."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sqlite3
import uuid
from typing import Any

from ..analyzers.resources import is_pure_static_js_route
from ..analyzers.triage import AUTO_TRIAGE_TAG_CODES, compute_route_triage, sanitize_manual_tags
from ..settings import origin_of, site_domain
from .page_store import find_related_routes_by_params, get_page_with_routes_by_path, list_pages_for_route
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


_PLACEHOLDER_SEG_RE = re.compile(r"^\{([A-Za-z_][A-Za-z0-9_]*)\}$")
_LOCALE_PARAM_NAMES = frozenset({"lang", "locale", "lng", "language"})
_LOCALE_VALUE_RE = re.compile(r"^[a-z]{2}(?:[-_][A-Za-z]{2,4})?$")
_RESERVED_NON_PARAM_SEGMENTS = frozenset(
    {
        "me",
        "self",
        "current",
        "admin",
        "admins",
        "login",
        "logout",
        "signin",
        "signout",
        "signup",
        "register",
        "auth",
        "oauth",
        "oauth2",
        "sso",
        "token",
        "refresh",
        "session",
        "new",
        "create",
        "add",
        "edit",
        "update",
        "delete",
        "remove",
        "list",
        "all",
        "search",
        "export",
        "import",
        "upload",
        "download",
        "health",
        "status",
        "metrics",
        "config",
        "settings",
        "profile",
        "account",
        "password",
        "reset",
        "verify",
        "callback",
        "webhook",
        "graphql",
        "api",
        "v1",
        "v2",
        "v3",
        "v4",
        "pub",
        "pages",
        "static",
        "assets",
        "public",
        "internal",
        "index",
    }
)
_EXT_SEG_RE = re.compile(r"\.[a-z0-9]{2,6}$", re.IGNORECASE)


def _is_gql_op_path(path: str) -> bool:
    return "#" in path and not path.startswith("/#/") and "#/" not in path


def match_concrete_path_to_template(concrete_path: str, template_path: str) -> tuple[bool, int]:
    """Return `(matched, static_segment_count)` if `concrete_path` instantiates `template_path`."""
    if not concrete_path or not template_path or concrete_path == template_path:
        return False, 0
    if _is_gql_op_path(concrete_path) or _is_gql_op_path(template_path):
        return False, 0
    c_segs = [s for s in concrete_path.split("/") if s]
    t_segs = [s for s in template_path.split("/") if s]
    if not c_segs or len(c_segs) != len(t_segs):
        return False, 0
    if any("{" in seg or "}" in seg for seg in c_segs):
        return False, 0

    placeholder_count = 0
    static_count = 0
    for t_seg, c_seg in zip(t_segs, c_segs):
        m = _PLACEHOLDER_SEG_RE.match(t_seg)
        if not m:
            if t_seg != c_seg:
                return False, 0
            static_count += 1
            continue

        placeholder_count += 1
        param_name = m.group(1).lower()
        c_low = c_seg.lower()
        if c_low in _RESERVED_NON_PARAM_SEGMENTS or _EXT_SEG_RE.search(c_seg):
            return False, 0
        if param_name in _LOCALE_PARAM_NAMES and not _LOCALE_VALUE_RE.match(c_seg):
            return False, 0

    if placeholder_count == 0:
        return False, 0
    if len(t_segs) == 1:
        first_m = _PLACEHOLDER_SEG_RE.match(t_segs[0])
        if not (first_m and first_m.group(1).lower() in _LOCALE_PARAM_NAMES and _LOCALE_VALUE_RE.match(c_segs[0])):
            return False, 0
    elif static_count < 1:
        return False, 0

    return True, static_count


def _merge_concrete_into_template(
    template_item: dict[str, Any],
    concrete_items: list[dict[str, Any]],
) -> dict[str, Any]:
    """Merge matched concrete routes into a copy of `template_item`, recomputing triage/tags."""
    if not concrete_items:
        return template_item

    merged = dict(template_item)
    all_items = [template_item, *concrete_items]
    for flag_key in ("has_http", "has_call", "has_template", "has_form", "has_string", "has_page"):
        merged[flag_key] = any(bool(it.get(flag_key)) for it in all_items)

    merged["hit_count"] = sum(int(it.get("hit_count") or 0) for it in all_items)
    merged["location_count"] = sum(int(it.get("location_count") or 0) for it in all_items)
    merged["vendor_only"] = all(bool(it.get("vendor_only")) for it in all_items)

    if merged.get("last_status") is None:
        for c in concrete_items:
            if c.get("last_status") is not None:
                merged["last_status"] = c["last_status"]
                break

    if not merged.get("menu_name"):
        for c in concrete_items:
            if c.get("menu_name"):
                merged["menu_name"] = c["menu_name"]
                break

    merged_params = dict(template_item.get("params") or {})
    for c in concrete_items:
        merged_params = _merge_param_dict(merged_params, c.get("params") or {})
    all_param_keys: set[str] = set()
    for bucket_vals in merged_params.values():
        all_param_keys.update(bucket_vals)
    merged["params"] = merged_params
    merged["param_count"] = len(all_param_keys)

    manual_tags: list[str] = []
    seen_manual: set[str] = set()
    system_tags: list[str] = []
    seen_sys: set[str] = set()
    for it in all_items:
        it_manual = set(it.get("manual_tags") or [])
        for mt in it.get("manual_tags") or []:
            if mt not in seen_manual:
                seen_manual.add(mt)
                manual_tags.append(mt)
        for tag in it.get("tags") or []:
            if tag in AUTO_TRIAGE_TAG_CODES or tag in it_manual:
                continue
            if tag not in seen_sys:
                seen_sys.add(tag)
                system_tags.append(tag)

    auto_tags, triage_score = compute_route_triage(
        path_template=merged["path_template"],
        method=merged["method"],
        has_http=merged["has_http"],
        has_call=merged["has_call"],
        has_template=merged["has_template"],
        has_form=merged["has_form"],
        has_string=merged["has_string"],
        has_page=merged["has_page"],
        last_status=merged["last_status"],
        params=merged_params,
    )
    merged_tags: list[str] = []
    seen_all: set[str] = set()
    for t in (*system_tags, *auto_tags, *manual_tags):
        if t not in seen_all:
            seen_all.add(t)
            merged_tags.append(t)

    merged["auto_tags"] = auto_tags
    merged["manual_tags"] = manual_tags
    merged["tags"] = merged_tags
    merged["triage_score"] = triage_score

    seen_first = [str(it.get("first_seen_at") or "") for it in all_items if it.get("first_seen_at")]
    seen_last = [str(it.get("last_seen_at") or "") for it in all_items if it.get("last_seen_at")]
    if seen_first:
        merged["first_seen_at"] = min(seen_first)
    if seen_last:
        merged["last_seen_at"] = max(seen_last)

    matched_paths = sorted({str(c["path_template"]) for c in concrete_items if c.get("path_template")})
    sample_path = ""
    for c in concrete_items:
        if c.get("has_http"):
            sample_path = str(c["path_template"])
            break
    if not sample_path:
        for c in concrete_items:
            if c.get("has_page"):
                sample_path = str(c["path_template"])
                break
    if not sample_path and matched_paths:
        sample_path = matched_paths[0]
    merged["matched_paths"] = matched_paths
    merged["sample_path"] = sample_path
    return merged


def _collapse_template_concrete_routes(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse concrete routes into matching template routes per HTTP method."""
    by_method: dict[str, list[dict[str, Any]]] = {}
    for it in items:
        by_method.setdefault(str(it.get("method") or "GET").upper(), []).append(it)

    collapsed_by_id: dict[str, dict[str, Any]] = {}
    dropped_ids: set[str] = set()

    for _, group in by_method.items():
        templates = [
            it
            for it in group
            if any(_PLACEHOLDER_SEG_RE.match(seg) for seg in str(it.get("path_template") or "").split("/") if seg)
        ]
        if not templates:
            continue
        matched_map: dict[str, list[dict[str, Any]]] = {}
        for item in group:
            c_path = str(item.get("path_template") or "")
            if any("{" in seg or "}" in seg for seg in c_path.split("/") if seg):
                continue
            best_tpl: dict[str, Any] | None = None
            best_score = (-1, "")
            for tpl in templates:
                ok, static_cnt = match_concrete_path_to_template(c_path, str(tpl.get("path_template") or ""))
                if not ok:
                    continue
                score = (static_cnt, str(tpl.get("path_template") or ""))
                if best_tpl is None or score[0] > best_score[0] or (score[0] == best_score[0] and score[1] < best_score[1]):
                    best_tpl = tpl
                    best_score = score
            if best_tpl is not None:
                tid = str(best_tpl["id"])
                matched_map.setdefault(tid, []).append(item)
                dropped_ids.add(str(item["id"]))

        for tpl in templates:
            tid = str(tpl["id"])
            concretes = matched_map.get(tid)
            if concretes:
                collapsed_by_id[tid] = _merge_concrete_into_template(tpl, concretes)

    out: list[dict[str, Any]] = []
    for it in items:
        rid = str(it["id"])
        if rid in dropped_ids:
            continue
        out.append(collapsed_by_id.get(rid, it))
    return out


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


def list_sites(conn: sqlite3.Connection, *, include_hidden: bool = False) -> list[dict[str, Any]]:
    where_sql = "" if include_hidden else "WHERE s.hidden = 0"
    rows = conn.execute(
        f"""
        SELECT
            s.id,
            s.origin,
            s.site_domain,
            s.hidden,
            s.created_at,
            s.updated_at,
            (SELECT COUNT(*) FROM chrome_routes r WHERE r.site_id = s.id AND r.hidden = 0) AS route_count,
            (SELECT COUNT(*) FROM chrome_routes r WHERE r.site_id = s.id AND r.hidden = 0 AND r.has_http = 1) AS http_route_count,
            (SELECT COUNT(*) FROM chrome_routes r WHERE r.site_id = s.id AND r.hidden = 1) AS hidden_route_count,
            (SELECT COUNT(*) FROM chrome_records rec WHERE rec.site_id = s.id) AS record_count,
            (SELECT COUNT(*) FROM chrome_scripts sc WHERE sc.site_id = s.id) AS script_count,
            (SELECT COUNT(*) FROM chrome_sourcemaps sm WHERE sm.site_id = s.id) AS sourcemap_count,
            (SELECT COUNT(*) FROM chrome_ws_frames wf WHERE wf.site_id = s.id) AS ws_frame_count
        FROM chrome_sites s
        {where_sql}
        ORDER BY s.updated_at DESC, s.origin ASC
        """
    ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        d["hidden"] = bool(d.get("hidden", 0))
        d["has_traffic"] = bool(
            int(d.get("record_count") or 0) > 0
            or int(d.get("http_route_count") or 0) > 0
            or int(d.get("script_count") or 0) > 0
            or int(d.get("ws_frame_count") or 0) > 0
        )
        out.append(d)
    out.sort(key=lambda s: (1 if s["hidden"] else 0, 0 if s["has_traffic"] else 1))
    return out


def count_hidden_sites(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT COUNT(*) AS cnt FROM chrome_sites WHERE hidden = 1").fetchone()
    return int(row["cnt"] or 0) if row else 0


def set_site_hidden(conn: sqlite3.Connection, site_id: str, hidden: bool) -> bool:
    cur = conn.execute(
        "UPDATE chrome_sites SET hidden = ?, updated_at = ? WHERE id = ?",
        (1 if hidden else 0, utc_now_iso(), site_id),
    )
    return cur.rowcount > 0


def delete_site(conn: sqlite3.Connection, site_id: str) -> bool:
    cur = conn.execute("DELETE FROM chrome_sites WHERE id = ?", (site_id,))
    return cur.rowcount > 0


def delete_records(
    conn: sqlite3.Connection,
    site_id: str,
    record_ids: list[str],
) -> dict[str, int]:
    """Delete selected capture records and cascade cleanup to scripts, locations, audits, routes, and pages."""
    from .page_store import normalize_page_path
    from .script_store import recompute_site_route_flags

    clean_ids: list[str] = []
    seen_ids: set[str] = set()
    for raw_id in record_ids or []:
        rid = str(raw_id or "").strip()
        if rid and rid not in seen_ids:
            seen_ids.add(rid)
            clean_ids.append(rid)

    if not clean_ids:
        return {"deleted_records": 0, "deleted_scripts": 0, "deleted_routes": 0, "deleted_pages": 0}

    matched_rows: list[sqlite3.Row] = []
    for start in range(0, len(clean_ids), 200):
        batch = clean_ids[start : start + 200]
        ph = ",".join("?" for _ in batch)
        matched_rows.extend(
            conn.execute(
                f"""
                SELECT id, method, path_template, url, resource_type, mime_type
                FROM chrome_records
                WHERE site_id = ? AND id IN ({ph})
                """,
                (site_id, *batch),
            ).fetchall()
        )

    if not matched_rows:
        return {"deleted_records": 0, "deleted_scripts": 0, "deleted_routes": 0, "deleted_pages": 0}

    deleted_ids = [str(r["id"]) for r in matched_rows]
    affected_sites: set[str] = {site_id}
    deleted_urls = {str(r["url"] or "") for r in matched_rows if str(r["url"] or "")}
    route_keys = {
        (str(r["method"] or "GET").upper(), str(r["path_template"] or "/"))
        for r in matched_rows
    }
    doc_page_paths = {
        normalize_page_path(str(r["url"] or ""))
        for r in matched_rows
        if str(r["resource_type"] or "") == "Document"
        or "html" in str(r["mime_type"] or "").lower()
    }

    for start in range(0, len(deleted_ids), 200):
        batch = deleted_ids[start : start + 200]
        ph = ",".join("?" for _ in batch)
        conn.execute(f"DELETE FROM chrome_records WHERE site_id = ? AND id IN ({ph})", (site_id, *batch))
        conn.execute(
            f"DELETE FROM chrome_audit_findings WHERE site_id = ? AND target_kind = 'record' AND target_id IN ({ph})",
            (site_id, *batch),
        )
        sse_ids = [f"sse-{rid[:12]}" for rid in batch]
        conn.execute(
            f"DELETE FROM chrome_ws_frames WHERE site_id = ? AND protocol = 'sse' AND connection_id IN ({ph})",
            (site_id, *sse_ids),
        )

    orphan_script_ids: list[str] = []
    for rec_url in deleted_urls:
        still_exists = conn.execute(
            "SELECT 1 FROM chrome_records WHERE site_id = ? AND url = ? LIMIT 1",
            (site_id, rec_url),
        ).fetchone()
        if still_exists:
            continue
        sc_rows = conn.execute(
            "SELECT id FROM chrome_scripts WHERE site_id = ? AND url = ?",
            (site_id, rec_url),
        ).fetchall()
        for sr in sc_rows:
            orphan_script_ids.append(str(sr["id"]))

    if orphan_script_ids:
        for start in range(0, len(orphan_script_ids), 200):
            batch = orphan_script_ids[start : start + 200]
            ph = ",".join("?" for _ in batch)
            loc_sites = conn.execute(
                f"SELECT DISTINCT site_id FROM chrome_locations WHERE script_id IN ({ph})",
                batch,
            ).fetchall()
            for ls in loc_sites:
                affected_sites.add(str(ls["site_id"]))
            conn.execute(
                f"DELETE FROM chrome_audit_findings WHERE site_id = ? AND target_kind = 'script' AND target_id IN ({ph})",
                (site_id, *batch),
            )
            conn.execute(
                f"DELETE FROM chrome_sourcemaps WHERE site_id = ? AND script_id IN ({ph})",
                (site_id, *batch),
            )
            conn.execute(f"DELETE FROM chrome_scripts WHERE id IN ({ph})", batch)

    site_ph = ",".join("?" for _ in affected_sites)
    routes_before = int(
        conn.execute(
            f"SELECT COUNT(*) AS cnt FROM chrome_routes WHERE site_id IN ({site_ph})",
            tuple(affected_sites),
        ).fetchone()["cnt"]
        or 0
    )

    for method, ptpl in route_keys:
        agg = conn.execute(
            """
            SELECT COUNT(*) AS cnt,
                   (SELECT status FROM chrome_records
                    WHERE site_id = ? AND method = ? AND path_template = ?
                    ORDER BY created_at DESC, seq DESC LIMIT 1) AS latest_status
            FROM chrome_records
            WHERE site_id = ? AND method = ? AND path_template = ?
            """,
            (site_id, method, ptpl, site_id, method, ptpl),
        ).fetchone()
        cnt = int(agg["cnt"] or 0) if agg else 0
        if cnt > 0:
            conn.execute(
                """
                UPDATE chrome_routes
                SET has_http = 1, hit_count = ?, last_status = ?
                WHERE site_id = ? AND method = ? AND path_template = ?
                """,
                (cnt, agg["latest_status"], site_id, method, ptpl),
            )
        else:
            conn.execute(
                """
                UPDATE chrome_routes
                SET has_http = 0, hit_count = 0, last_status = NULL
                WHERE site_id = ? AND method = ? AND path_template = ?
                """,
                (site_id, method, ptpl),
            )

    deleted_pages = 0
    if doc_page_paths:
        html_scripts = conn.execute(
            "SELECT url FROM chrome_scripts WHERE site_id = ? AND source_kind = 'html'",
            (site_id,),
        ).fetchall()
        remaining_html_paths = {normalize_page_path(str(r["url"] or "")) for r in html_scripts}
        for p_path in doc_page_paths:
            rec_left = conn.execute(
                "SELECT 1 FROM chrome_records WHERE site_id = ? AND path_template = ? LIMIT 1",
                (site_id, p_path),
            ).fetchone()
            if not rec_left and p_path not in remaining_html_paths:
                cur_pg = conn.execute(
                    "DELETE FROM chrome_pages WHERE site_id = ? AND page_path = ?",
                    (site_id, p_path),
                )
                deleted_pages += cur_pg.rowcount
                conn.execute(
                    "UPDATE chrome_routes SET has_page = 0 WHERE site_id = ? AND path_template = ? AND method = 'GET'",
                    (site_id, p_path),
                )

    for sid in affected_sites:
        recompute_site_route_flags(conn, sid)

    routes_after = int(
        conn.execute(
            f"SELECT COUNT(*) AS cnt FROM chrome_routes WHERE site_id IN ({site_ph})",
            tuple(affected_sites),
        ).fetchone()["cnt"]
        or 0
    )

    return {
        "deleted_records": len(deleted_ids),
        "deleted_scripts": len(orphan_script_ids),
        "deleted_routes": max(0, routes_before - routes_after),
        "deleted_pages": deleted_pages,
    }


def clear_site_captures(conn: sqlite3.Connection, site_id: str) -> dict[str, int]:
    """Delete all capture records, scripts, locations, audits, and derived routes/pages for `site_id`."""
    from .script_store import recompute_site_route_flags

    affected_sites = {
        str(r["site_id"])
        for r in conn.execute(
            "SELECT DISTINCT site_id FROM chrome_locations WHERE source_site_id = ?",
            (site_id,),
        ).fetchall()
    }
    affected_sites.add(site_id)

    deleted_records = int(
        conn.execute("SELECT COUNT(*) FROM chrome_records WHERE site_id = ?", (site_id,)).fetchone()[0] or 0
    )
    deleted_scripts = int(
        conn.execute("SELECT COUNT(*) FROM chrome_scripts WHERE site_id = ?", (site_id,)).fetchone()[0] or 0
    )
    deleted_pages = int(
        conn.execute("SELECT COUNT(*) FROM chrome_pages WHERE site_id = ?", (site_id,)).fetchone()[0] or 0
    )
    site_ph = ",".join("?" for _ in affected_sites)
    routes_before = int(
        conn.execute(
            f"SELECT COUNT(*) FROM chrome_routes WHERE site_id IN ({site_ph})",
            tuple(affected_sites),
        ).fetchone()[0]
        or 0
    )

    conn.execute("DELETE FROM chrome_records WHERE site_id = ?", (site_id,))
    conn.execute("DELETE FROM chrome_scripts WHERE site_id = ?", (site_id,))
    conn.execute("DELETE FROM chrome_sourcemaps WHERE site_id = ?", (site_id,))
    conn.execute("DELETE FROM chrome_ws_frames WHERE site_id = ?", (site_id,))
    conn.execute("DELETE FROM chrome_audit_findings WHERE site_id = ?", (site_id,))
    conn.execute("DELETE FROM chrome_audit_triage WHERE site_id = ?", (site_id,))
    conn.execute("DELETE FROM chrome_pages WHERE site_id = ?", (site_id,))
    conn.execute(
        "UPDATE chrome_routes SET has_http = 0, has_page = 0, hit_count = 0, last_status = NULL WHERE site_id = ?",
        (site_id,),
    )

    for sid in affected_sites:
        recompute_site_route_flags(conn, sid)

    routes_after = int(
        conn.execute(
            f"SELECT COUNT(*) FROM chrome_routes WHERE site_id IN ({site_ph})",
            tuple(affected_sites),
        ).fetchone()[0]
        or 0
    )

    return {
        "deleted_records": deleted_records,
        "deleted_scripts": deleted_scripts,
        "deleted_routes": max(0, routes_before - routes_after),
        "deleted_pages": deleted_pages,
    }


def get_site(conn: sqlite3.Connection, site_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM chrome_sites WHERE id = ?", (site_id,)).fetchone()
    return dict(row) if row else None


def sanitize_role_label(raw: Any) -> str:
    """Normalize an explicit user-assigned role label (max 40 chars)."""
    if raw is None:
        return ""
    cleaned = re.sub(r"\s+", " ", str(raw)).strip()
    return cleaned[:40]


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
    role_label: str = "",
) -> tuple[str, bool]:
    existing = conn.execute(
        "SELECT id FROM chrome_records WHERE site_id = ? AND dedupe_key = ?",
        (site_id, dedupe_key),
    ).fetchone()
    if existing:
        return str(existing["id"]), True

    effective_seq = int(seq or 0)
    if effective_seq <= 0:
        seq_row = conn.execute(
            "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM chrome_records WHERE site_id = ?",
            (site_id,),
        ).fetchone()
        effective_seq = int(seq_row["max_seq"] or 0) + 1

    rec_id = uuid.uuid4().hex
    now = utc_now_iso()
    norm_role = sanitize_role_label(role_label)
    conn.execute(
        """
        INSERT INTO chrome_records(
            id, site_id, session_id, role_label, seq, method, url, path, path_template, query_string,
            status, mime_type, resource_type, request_headers_json, wire_request_headers_json,
            request_body, response_headers_json, response_body, body_truncated,
            redirect_chain_json, initiator_url, page_url, menu_name, trigger_label,
            started_at, duration_ms, dedupe_key, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            rec_id,
            site_id,
            session_id,
            norm_role,
            effective_seq,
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
        "PAGE": "has_page",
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
            "has_page": bool(existing["has_page"]) if "has_page" in existing.keys() else False,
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
            has_page=flags_now["has_page"],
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
        has_page=bool(flags["has_page"]),
        last_status=status,
        params=merged_params,
    )
    clean_tags = sorted(system_tags | set(auto_tags))
    conn.execute(
        """
        INSERT INTO chrome_routes(
            id, site_id, path_template, method,
            has_http, has_call, has_template, has_form, has_string, has_page,
            last_status, hit_count, params_json, tags_json, hidden, first_seen_at, last_seen_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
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
            flags["has_page"],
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
    has_page = bool(row["has_page"]) if "has_page" in row.keys() else False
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
        has_page=has_page,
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
        "has_page": has_page,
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
        "matched_paths": [],
        "sample_path": "",
    }


def _matches_source_filter(item: dict[str, Any], source_filter: str) -> bool:
    sf = (source_filter or "all").strip().lower()
    if sf == "all":
        return True
    has_call = bool(item.get("has_call") or item.get("has_template") or item.get("has_form"))
    has_any_js = bool(has_call or item.get("has_string"))
    tags = item.get("tags") or []
    is_gql = bool("GQL" in tags or _is_gql_op_path(str(item.get("path_template") or "")))
    is_screen = bool(item.get("has_page") or "ROUTE" in tags)

    if sf == "http_only":
        return bool(item.get("has_http"))
    if sf == "spa_only":
        return bool(item.get("has_page") and not item.get("has_http"))
    if sf == "route_only":
        return is_screen
    if sf == "js_refs":
        return has_any_js
    if sf == "js_call_only":
        return has_call
    if sf == "string_only":
        return bool(item.get("has_string") and not has_call)
    if sf == "js_only":
        return bool(not item.get("has_http") and has_any_js)
    if sf == "gql_only":
        return is_gql
    return True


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

    if method and method.upper() != "ALL":
        clauses.append("r.method = ?")
        args.append(method.upper())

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
                 AND r.has_page = 0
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
    formatted = [
        item
        for item in (_format_route_row(r) for r in rows)
        if not (
            is_pure_static_js_route(item["method"], item["path_template"], item["params"])
            and not item["has_call"]
            and not item["has_template"]
            and not item["has_form"]
            and not item["has_page"]
        )
    ]

    if formatted:
        menu_rows = conn.execute(
            """
            SELECT pr.route_id,
                   COALESCE(NULLIF(p.custom_menu_name, ''), NULLIF(p.menu_name, ''), p.page_path) AS display_name,
                   SUM(pr.hit_count) AS total_hits
            FROM chrome_page_routes pr
            JOIN chrome_pages p ON p.id = pr.page_id
            WHERE pr.route_site_id = ?
            GROUP BY pr.route_id, display_name
            ORDER BY total_hits DESC, display_name ASC
            """,
            (site_id,),
        ).fetchall()
        menu_by_route: dict[str, str] = {}
        for mr in menu_rows:
            rid = str(mr["route_id"])
            if rid in menu_by_route:
                continue
            disp = str(mr["display_name"] or "").strip()
            if disp and not disp.startswith("/"):
                menu_by_route[rid] = disp

        page_menu_rows = conn.execute(
            """
            SELECT page_path,
                   COALESCE(NULLIF(custom_menu_name, ''), NULLIF(menu_name, ''), page_path) AS display_name
            FROM chrome_pages
            WHERE site_id = ?
            """,
            (site_id,),
        ).fetchall()
        menu_by_page_path: dict[str, str] = {}
        for pm in page_menu_rows:
            disp = str(pm["display_name"] or "").strip()
            if disp and not disp.startswith("/"):
                menu_by_page_path[str(pm["page_path"])] = disp

        for item in formatted:
            if item["has_page"] and item["path_template"] in menu_by_page_path:
                item["menu_name"] = menu_by_page_path[item["path_template"]]
            else:
                item["menu_name"] = menu_by_route.get(item["id"], "")

        formatted = _collapse_template_concrete_routes(formatted)

    formatted = [item for item in formatted if _matches_source_filter(item, source_filter)]

    if hide_vendor:
        formatted = [
            item
            for item in formatted
            if item["has_http"] or item["has_page"] or not item["vendor_only"]
        ]

    q = search.strip().lower()
    if q:
        formatted = [
            item
            for item in formatted
            if (
                q in item["path_template"].lower()
                or any(q in mp.lower() for mp in item.get("matched_paths") or [])
                or q in str(item.get("menu_name") or "").lower()
                or q in json.dumps(item.get("params") or {}, ensure_ascii=False).lower()
                or q in str(item.get("review_note") or "").lower()
                or any(q in t.lower() for t in item.get("tags") or [])
                or any(q in mt.lower() for mt in item.get("manual_tags") or [])
            )
        ]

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


_AUTH_CONTEXT_HEADER_MAP: dict[str, str] = {
    "cookie": "Cookie",
    "authorization": "Authorization",
    "x-csrf-token": "X-CSRF-Token",
    "x-xsrf-token": "X-XSRF-Token",
    "x-auth-token": "X-Auth-Token",
    "x-api-key": "X-API-Key",
    "x-requested-with": "X-Requested-With",
    "origin": "Origin",
    "referer": "Referer",
    "user-agent": "User-Agent",
}


def get_latest_site_auth_headers(conn: sqlite3.Connection, site_id: str) -> dict[str, str]:
    rows = conn.execute(
        """
        SELECT wire_request_headers_json, request_headers_json
        FROM chrome_records
        WHERE site_id = ?
        ORDER BY created_at DESC, seq DESC
        LIMIT 30
        """,
        (site_id,),
    ).fetchall()
    collected: dict[str, str] = {}
    for row in rows:
        wire_headers = _json_loads(row["wire_request_headers_json"], {})
        req_headers = _json_loads(row["request_headers_json"], {})
        source = wire_headers if isinstance(wire_headers, dict) and wire_headers else req_headers
        if not isinstance(source, dict):
            continue
        for k, v in source.items():
            clean_k = str(k or "").strip().lower()
            canon = _AUTH_CONTEXT_HEADER_MAP.get(clean_k)
            if not canon or canon in collected:
                continue
            val = "" if v is None else str(v).strip()
            if val:
                collected[canon] = val
    return collected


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
    detail_route_ids = [route_id]
    detail_path_templates = [route["path_template"]]
    if any(_PLACEHOLDER_SEG_RE.match(seg) for seg in str(route["path_template"]).split("/") if seg):
        sib_clauses = ["r.site_id = ?", "r.method = ?", "r.id != ?"]
        sib_args: list[Any] = [site_id, route["method"], route_id]
        if not route["hidden"]:
            sib_clauses.append("r.hidden = 0")
        sib_rows = conn.execute(
            f"""
            SELECT
                r.*,
                rev.status AS review_status,
                rev.priority AS review_priority,
                rev.note AS review_note,
                (SELECT COUNT(*) FROM chrome_locations loc WHERE loc.route_id = r.id) AS location_count,
                0 AS vendor_only
            FROM chrome_routes r
            LEFT JOIN chrome_reviews rev ON rev.route_id = r.id
            WHERE {' AND '.join(sib_clauses)}
            ORDER BY r.path_template ASC
            """,
            sib_args,
        ).fetchall()
        matched_concretes = []
        for srow in sib_rows:
            s_fmt = _format_route_row(srow)
            ok, _ = match_concrete_path_to_template(s_fmt["path_template"], route["path_template"])
            if ok:
                matched_concretes.append(s_fmt)
        if matched_concretes:
            route = _merge_concrete_into_template(route, matched_concretes)
            for mc in matched_concretes:
                detail_route_ids.append(mc["id"])
                detail_path_templates.append(mc["path_template"])

    path_placeholders = ",".join("?" for _ in detail_path_templates)
    records_rows = conn.execute(
        f"""
        SELECT * FROM chrome_records
        WHERE site_id = ? AND path_template IN ({path_placeholders}) AND method = ?
        ORDER BY created_at DESC, seq DESC
        LIMIT 50
        """,
        (site_id, *detail_path_templates, route["method"]),
    ).fetchall()
    records = []
    for rec in records_rows:
        records.append(
            {
                "id": rec["id"],
                "site_id": rec["site_id"],
                "session_id": rec["session_id"],
                "role_label": str(rec["role_label"] or "") if "role_label" in rec.keys() else "",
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

    loc_placeholders = ",".join("?" for _ in detail_route_ids)
    loc_rows = conn.execute(
        f"""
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
        WHERE loc.route_id IN ({loc_placeholders})
        ORDER BY loc.ref_kind ASC, sc.url ASC, loc.line ASC
        """,
        tuple(detail_route_ids),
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

    merged_pages: list[dict[str, Any]] = []
    seen_page_keys: set[tuple[str, str]] = set()
    for rid in detail_route_ids:
        for pg in list_pages_for_route(conn, rid):
            pid = str(pg.get("page_id") or pg.get("id") or "")
            trig = str(pg.get("trigger_label") or "")
            pk = (pid, trig)
            if pid and pk not in seen_page_keys:
                seen_page_keys.add(pk)
                merged_pages.append(pg)

    spa_page = get_page_with_routes_by_path(conn, site_id, route["path_template"])
    if spa_page is None and route.get("sample_path"):
        spa_page = get_page_with_routes_by_path(conn, site_id, str(route["sample_path"]))

    return {
        "route": route,
        "records": records,
        "locations": locations,
        "related_routes": find_related_routes_by_params(conn, route_id),
        "pages": merged_pages,
        "spa_page": spa_page,
        "site_auth_headers": get_latest_site_auth_headers(conn, site_id),
        "review": {
            "route_id": route_id,
            "status": route["review_status"],
            "priority": route["review_priority"],
            "note": route["review_note"],
        },
    }


def set_route_hidden(conn: sqlite3.Connection, site_id: str, route_id: str, hidden: bool) -> bool:
    row = conn.execute(
        "SELECT id, path_template, method FROM chrome_routes WHERE site_id = ? AND id = ?",
        (site_id, route_id),
    ).fetchone()
    if not row:
        return False

    target_ids = [route_id]
    tpl_path = str(row["path_template"] or "")
    if any(_PLACEHOLDER_SEG_RE.match(seg) for seg in tpl_path.split("/") if seg):
        sib_rows = conn.execute(
            "SELECT id, path_template FROM chrome_routes WHERE site_id = ? AND method = ? AND id != ?",
            (site_id, row["method"], route_id),
        ).fetchall()
        for sib in sib_rows:
            ok, _ = match_concrete_path_to_template(str(sib["path_template"] or ""), tpl_path)
            if ok:
                target_ids.append(str(sib["id"]))

    placeholders = ",".join("?" for _ in target_ids)
    cur = conn.execute(
        f"UPDATE chrome_routes SET hidden = ?, last_seen_at = ? WHERE site_id = ? AND id IN ({placeholders})",
        (1 if hidden else 0, utc_now_iso(), site_id, *target_ids),
    )
    return cur.rowcount > 0


def delete_routes(
    conn: sqlite3.Connection,
    site_id: str,
    route_ids: list[str],
) -> dict[str, int]:
    """Delete routes (including matched concrete siblings for template routes) while preserving records and scripts."""
    clean_ids: list[str] = []
    seen_ids: set[str] = set()
    for raw_id in route_ids or []:
        rid = str(raw_id or "").strip()
        if rid and rid not in seen_ids:
            seen_ids.add(rid)
            clean_ids.append(rid)

    if not clean_ids:
        return {"deleted_routes": 0, "deleted_locations": 0, "deleted_page_links": 0}

    matched_rows: list[sqlite3.Row] = []
    for start in range(0, len(clean_ids), 200):
        batch = clean_ids[start : start + 200]
        ph = ",".join("?" for _ in batch)
        matched_rows.extend(
            conn.execute(
                f"SELECT id, path_template, method FROM chrome_routes WHERE site_id = ? AND id IN ({ph})",
                (site_id, *batch),
            ).fetchall()
        )

    if not matched_rows:
        return {"deleted_routes": 0, "deleted_locations": 0, "deleted_page_links": 0}

    target_ids: list[str] = []
    target_set: set[str] = set()
    for row in matched_rows:
        rid = str(row["id"])
        if rid not in target_set:
            target_set.add(rid)
            target_ids.append(rid)
        tpl_path = str(row["path_template"] or "")
        if any(_PLACEHOLDER_SEG_RE.match(seg) for seg in tpl_path.split("/") if seg):
            sib_rows = conn.execute(
                "SELECT id, path_template FROM chrome_routes WHERE site_id = ? AND method = ? AND id != ?",
                (site_id, row["method"], rid),
            ).fetchall()
            for sib in sib_rows:
                sib_id = str(sib["id"])
                if sib_id in target_set:
                    continue
                ok, _ = match_concrete_path_to_template(str(sib["path_template"] or ""), tpl_path)
                if ok:
                    target_set.add(sib_id)
                    target_ids.append(sib_id)

    deleted_locations = 0
    deleted_page_links = 0
    deleted_routes = 0
    for start in range(0, len(target_ids), 200):
        batch = target_ids[start : start + 200]
        ph = ",".join("?" for _ in batch)
        deleted_locations += int(
            conn.execute(
                f"SELECT COUNT(*) FROM chrome_locations WHERE route_id IN ({ph})",
                batch,
            ).fetchone()[0]
            or 0
        )
        deleted_page_links += int(
            conn.execute(
                f"SELECT COUNT(*) FROM chrome_page_routes WHERE route_id IN ({ph})",
                batch,
            ).fetchone()[0]
            or 0
        )
        cur = conn.execute(
            f"DELETE FROM chrome_routes WHERE site_id = ? AND id IN ({ph})",
            (site_id, *batch),
        )
        deleted_routes += cur.rowcount

    return {
        "deleted_routes": deleted_routes,
        "deleted_locations": deleted_locations,
        "deleted_page_links": deleted_page_links,
    }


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
            rec.id, rec.site_id, rec.session_id, rec.role_label, rec.seq, rec.method, rec.url,
            rec.path, rec.path_template, rec.query_string, rec.status, rec.mime_type,
            rec.resource_type, rec.started_at, rec.duration_ms, rec.audited_at AS record_audited_at,
            rec.created_at,
            r.id AS route_id
        FROM chrome_records rec
        LEFT JOIN chrome_routes r
            ON r.site_id = rec.site_id
            AND r.path_template = rec.path_template
            AND r.method = rec.method
        WHERE rec.site_id = ?
        ORDER BY rec.created_at DESC, rec.seq DESC
        LIMIT ? OFFSET ?
        """,
        (site_id, max(1, min(limit, 2000)), max(0, offset)),
    ).fetchall()
    script_rows = conn.execute(
        """
        SELECT
            sc.id, sc.url, sc.source_kind, sc.size_bytes, sc.analysis_status,
            sc.analysis_limited, sc.error_text, sc.audited_at AS script_audited_at,
            (SELECT COUNT(*) FROM chrome_locations loc WHERE loc.script_id = sc.id) AS location_count
        FROM chrome_scripts sc
        WHERE sc.site_id = ?
        ORDER BY sc.updated_at DESC
        """,
        (site_id,),
    ).fetchall()
    script_by_url: dict[str, dict[str, Any]] = {}
    for sr in script_rows:
        u = str(sr["url"] or "")
        if u and u not in script_by_url:
            script_by_url[u] = {
                "id": str(sr["id"]),
                "source_kind": str(sr["source_kind"] or ""),
                "size_bytes": int(sr["size_bytes"] or 0),
                "analysis_status": str(sr["analysis_status"] or "pending"),
                "analysis_limited": bool(sr["analysis_limited"]),
                "error_text": str(sr["error_text"] or ""),
                "audited_at": str(sr["script_audited_at"] or ""),
                "location_count": int(sr["location_count"] or 0),
            }

    out: list[dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        rec_audited = str(item.get("record_audited_at") or "")
        sc = script_by_url.get(str(item.get("url") or ""))
        if sc:
            item["script_id"] = sc["id"]
            item["script_source_kind"] = sc["source_kind"]
            item["script_size_bytes"] = sc["size_bytes"]
            item["analysis_status"] = sc["analysis_status"]
            item["analysis_limited"] = sc["analysis_limited"]
            item["analysis_error"] = sc["error_text"]
            item["script_audited_at"] = sc["audited_at"]
            item["audited_at"] = sc["audited_at"] or rec_audited
            item["script_location_count"] = sc["location_count"]
        else:
            item["script_id"] = ""
            item["script_source_kind"] = ""
            item["script_size_bytes"] = 0
            item["analysis_status"] = ""
            item["analysis_limited"] = False
            item["analysis_error"] = ""
            item["script_audited_at"] = ""
            item["audited_at"] = rec_audited
            item["script_location_count"] = 0
        out.append(item)
    return out


def _describe_auth_hint(wire_headers: dict[str, Any], req_headers: dict[str, Any]) -> str:
    merged: dict[str, str] = {}
    for src in (req_headers, wire_headers):
        if isinstance(src, dict):
            for k, v in src.items():
                if v is not None and str(v).strip():
                    merged[str(k).strip().lower()] = str(v)
    parts: list[str] = []
    if "authorization" in merged:
        parts.append("Authorization")
    if "cookie" in merged:
        parts.append("Cookie")
    if any(k in merged for k in ("x-csrf-token", "x-xsrf-token", "x-auth-token", "x-api-key")):
        parts.append("Token/Key")
    return " + ".join(parts) if parts else "인증 헤더 없음"


def list_site_capture_sessions(conn: sqlite3.Connection, site_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT session_id, method, path_template, wire_request_headers_json, request_headers_json, created_at
        FROM chrome_records
        WHERE site_id = ? AND session_id IS NOT NULL AND session_id != ''
        ORDER BY created_at DESC, seq DESC
        """,
        (site_id,),
    ).fetchall()

    sessions_map: dict[str, dict[str, Any]] = {}
    for row in rows:
        sid = str(row["session_id"] or "").strip()
        if not sid:
            continue
        entry = sessions_map.get(sid)
        created_at = str(row["created_at"] or "")
        if entry is None:
            wire_h = _json_loads(row["wire_request_headers_json"], {})
            req_h = _json_loads(row["request_headers_json"], {})
            entry = {
                "session_id": sid,
                "record_count": 0,
                "routes_set": set(),
                "auth_hint": _describe_auth_hint(wire_h, req_h),
                "first_seen_at": created_at,
                "last_seen_at": created_at,
            }
            sessions_map[sid] = entry
        entry["record_count"] += 1
        entry["routes_set"].add((str(row["method"] or "GET"), str(row["path_template"] or "/")))
        if created_at and (not entry["first_seen_at"] or created_at < entry["first_seen_at"]):
            entry["first_seen_at"] = created_at
        if created_at and created_at > entry["last_seen_at"]:
            entry["last_seen_at"] = created_at

    out = [
        {
            "session_id": e["session_id"],
            "record_count": e["record_count"],
            "route_count": len(e["routes_set"]),
            "auth_hint": e["auth_hint"],
            "first_seen_at": e["first_seen_at"],
            "last_seen_at": e["last_seen_at"],
        }
        for e in sessions_map.values()
    ]
    out.sort(key=lambda item: item["last_seen_at"], reverse=True)
    return out


def compare_site_sessions(
    conn: sqlite3.Connection,
    site_id: str,
    session_a: str,
    session_b: str,
) -> dict[str, Any]:
    rows = conn.execute(
        """
        SELECT session_id, seq, method, path_template, url, status, response_body, created_at
        FROM chrome_records
        WHERE site_id = ? AND session_id IN (?, ?)
        ORDER BY created_at DESC, seq DESC
        """,
        (site_id, session_a, session_b),
    ).fetchall()

    def _agg_session(target_sid: str) -> dict[tuple[str, str], dict[str, Any]]:
        bucket: dict[tuple[str, str], dict[str, Any]] = {}
        for rec in rows:
            if str(rec["session_id"] or "") != target_sid:
                continue
            method = str(rec["method"] or "GET").upper()
            ptpl = str(rec["path_template"] or "/")
            key = (method, ptpl)
            body_len = len(str(rec["response_body"] or ""))
            status = int(rec["status"]) if rec["status"] is not None else None
            seq = int(rec["seq"] or 0)
            cur = bucket.get(key)
            if cur is None:
                bucket[key] = {
                    "hit_count": 1,
                    "latest_seq": seq,
                    "status": status,
                    "body_len": body_len,
                    "url": str(rec["url"] or ""),
                }
            else:
                cur["hit_count"] += 1
                if seq > cur["latest_seq"]:
                    cur["latest_seq"] = seq
                    cur["status"] = status
                    cur["body_len"] = body_len
                    cur["url"] = str(rec["url"] or "")
        return bucket

    map_a = _agg_session(session_a)
    map_b = _agg_session(session_b)

    route_rows = conn.execute(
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
        WHERE r.site_id = ?
        """,
        (site_id,),
    ).fetchall()
    route_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for rr in route_rows:
        fmt = _format_route_row(rr)
        route_by_key[(fmt["method"], fmt["path_template"])] = fmt

    def _is_2xx(st: int | None) -> bool:
        return st is not None and 200 <= st < 300

    def _is_denied(st: int | None) -> bool:
        return st in (302, 401, 403)

    all_keys = sorted(set(map_a.keys()) | set(map_b.keys()), key=lambda k: (k[1], k[0]))
    items: list[dict[str, Any]] = []
    counts = {"total": 0, "only_a": 0, "only_b": 0, "status_diff": 0, "same_access": 0, "suspect_count": 0}

    for method, ptpl in all_keys:
        a = map_a.get((method, ptpl))
        b = map_b.get((method, ptpl))
        rmeta = route_by_key.get((method, ptpl))
        auto_tags = list(rmeta["auto_tags"]) if rmeta else []
        triage_score = int(rmeta["triage_score"]) if rmeta else 0
        route_id = str(rmeta["id"]) if rmeta else ""

        st_a = a["status"] if a else None
        st_b = b["status"] if b else None

        suspect = False
        suspect_reason = ""
        if a and not b:
            diff_kind = "only_a"
            counts["only_a"] += 1
            if _is_2xx(st_a):
                suspect = True
                suspect_reason = f"세션 A만 2xx({st_a}) 호출 — 권한 분리·강제 브라우징 점검"
        elif b and not a:
            diff_kind = "only_b"
            counts["only_b"] += 1
            if _is_2xx(st_b):
                suspect = True
                suspect_reason = f"세션 B만 2xx({st_b}) 호출 — 역방향 권한 점검"
        elif st_a != st_b:
            diff_kind = "status_diff"
            counts["status_diff"] += 1
            if (_is_2xx(st_a) and _is_denied(st_b)) or (_is_2xx(st_b) and _is_denied(st_a)):
                suspect = True
                suspect_reason = f"접근 제어 상태 불일치 ({st_a} vs {st_b})"
            else:
                suspect = True
                suspect_reason = f"응답 상태 차이 ({st_a} vs {st_b})"
        else:
            diff_kind = "same_access"
            counts["same_access"] += 1
            len_a = a["body_len"] if a else 0
            len_b = b["body_len"] if b else 0
            max_len = max(len_a, len_b)
            if _is_2xx(st_a):
                if any(t in ("ADMIN", "IDOR", "FILE") for t in auto_tags) or method in ("POST", "PUT", "PATCH", "DELETE"):
                    suspect = True
                    suspect_reason = "양쪽 모두 2xx — 민감·상태변경 API 인가 재검증 권장"
                elif max_len > 0 and abs(len_a - len_b) >= 100 and (abs(len_a - len_b) / max_len) >= 0.35:
                    suspect = True
                    suspect_reason = f"동일 상태({st_a})이나 본문 크기 차이 ({len_a}B vs {len_b}B)"

        if suspect:
            counts["suspect_count"] += 1
        counts["total"] += 1

        items.append(
            {
                "route_id": route_id,
                "method": method,
                "path_template": ptpl,
                "diff_kind": diff_kind,
                "suspect": suspect,
                "suspect_reason": suspect_reason,
                "triage_score": triage_score,
                "auto_tags": auto_tags,
                "session_a_status": st_a,
                "session_a_hits": a["hit_count"] if a else 0,
                "session_a_body_len": a["body_len"] if a else 0,
                "session_b_status": st_b,
                "session_b_hits": b["hit_count"] if b else 0,
                "session_b_body_len": b["body_len"] if b else 0,
            }
        )

    diff_rank = {"status_diff": 0, "only_a": 1, "only_b": 2, "same_access": 3}
    items.sort(
        key=lambda x: (
            0 if x["suspect"] else 1,
            diff_rank.get(x["diff_kind"], 4),
            -x["triage_score"],
            x["path_template"],
            x["method"],
        )
    )
    return {
        "site_id": site_id,
        "session_a": session_a,
        "session_b": session_b,
        "summary": counts,
        "items": items,
    }


def list_site_roles(conn: sqlite3.Connection, site_id: str) -> list[dict[str, Any]]:
    """List explicitly user-labeled capture roles for a site (excludes unlabeled captures)."""
    rows = conn.execute(
        """
        SELECT role_label, session_id, method, path_template, wire_request_headers_json,
               request_headers_json, created_at
        FROM chrome_records
        WHERE site_id = ? AND TRIM(COALESCE(role_label, '')) != ''
        ORDER BY created_at DESC, seq DESC
        """,
        (site_id,),
    ).fetchall()

    roles_map: dict[str, dict[str, Any]] = {}
    for row in rows:
        label = sanitize_role_label(row["role_label"])
        if not label:
            continue
        method = str(row["method"] or "GET").upper()
        ptpl = str(row["path_template"] or "/")
        if is_pure_static_js_route(method, ptpl, {}):
            continue
        created_at = str(row["created_at"] or "")
        entry = roles_map.get(label)
        if entry is None:
            wire_h = _json_loads(row["wire_request_headers_json"], {})
            req_h = _json_loads(row["request_headers_json"], {})
            entry = {
                "role_label": label,
                "record_count": 0,
                "routes_set": set(),
                "sessions_set": set(),
                "auth_hint": _describe_auth_hint(wire_h, req_h),
                "first_seen_at": created_at,
                "last_seen_at": created_at,
            }
            roles_map[label] = entry
        entry["record_count"] += 1
        entry["routes_set"].add((method, ptpl))
        sid = str(row["session_id"] or "").strip()
        if sid:
            entry["sessions_set"].add(sid)
        if created_at and (not entry["first_seen_at"] or created_at < entry["first_seen_at"]):
            entry["first_seen_at"] = created_at
        if created_at and created_at > entry["last_seen_at"]:
            entry["last_seen_at"] = created_at

    out = [
        {
            "role_label": e["role_label"],
            "record_count": e["record_count"],
            "route_count": len(e["routes_set"]),
            "session_count": len(e["sessions_set"]),
            "auth_hint": e["auth_hint"],
            "first_seen_at": e["first_seen_at"],
            "last_seen_at": e["last_seen_at"],
        }
        for e in roles_map.values()
    ]
    out.sort(key=lambda item: (item["last_seen_at"], item["role_label"]), reverse=True)
    return out


def compare_site_roles(
    conn: sqlite3.Connection,
    site_id: str,
    role_a: str,
    role_b: str,
) -> dict[str, Any]:
    """Compare endpoints and statuses between two explicitly labeled roles across all sessions."""
    label_a = sanitize_role_label(role_a)
    label_b = sanitize_role_label(role_b)
    rows = conn.execute(
        """
        SELECT role_label, seq, method, path_template, url, status, response_body, created_at
        FROM chrome_records
        WHERE site_id = ? AND role_label IN (?, ?)
        ORDER BY created_at DESC, seq DESC
        """,
        (site_id, label_a, label_b),
    ).fetchall()

    route_rows = conn.execute(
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
        WHERE r.site_id = ?
        """,
        (site_id,),
    ).fetchall()
    route_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for rr in route_rows:
        fmt = _format_route_row(rr)
        route_by_key[(fmt["method"], fmt["path_template"])] = fmt

    def _agg_role(target_label: str) -> dict[tuple[str, str], dict[str, Any]]:
        bucket: dict[tuple[str, str], dict[str, Any]] = {}
        for rec in rows:
            if sanitize_role_label(rec["role_label"]) != target_label:
                continue
            method = str(rec["method"] or "GET").upper()
            ptpl = str(rec["path_template"] or "/")
            rmeta = route_by_key.get((method, ptpl))
            if is_pure_static_js_route(method, ptpl, rmeta.get("params") if rmeta else {}):
                continue
            key = (method, ptpl)
            body_len = len(str(rec["response_body"] or ""))
            status = int(rec["status"]) if rec["status"] is not None else None
            seq = int(rec["seq"] or 0)
            created_at = str(rec["created_at"] or "")
            cur = bucket.get(key)
            if cur is None:
                bucket[key] = {
                    "hit_count": 1,
                    "latest_at": created_at,
                    "latest_seq": seq,
                    "status": status,
                    "body_len": body_len,
                    "url": str(rec["url"] or ""),
                }
            else:
                cur["hit_count"] += 1
                if (created_at, seq) > (cur["latest_at"], cur["latest_seq"]):
                    cur["latest_at"] = created_at
                    cur["latest_seq"] = seq
                    cur["status"] = status
                    cur["body_len"] = body_len
                    cur["url"] = str(rec["url"] or "")
        return bucket

    map_a = _agg_role(label_a)
    map_b = _agg_role(label_b)

    def _is_2xx(st: int | None) -> bool:
        return st is not None and 200 <= st < 300

    def _is_denied(st: int | None) -> bool:
        return st in (302, 401, 403)

    all_keys = sorted(set(map_a.keys()) | set(map_b.keys()), key=lambda k: (k[1], k[0]))
    items: list[dict[str, Any]] = []
    counts = {"total": 0, "only_a": 0, "only_b": 0, "status_diff": 0, "same_access": 0, "suspect_count": 0}

    for method, ptpl in all_keys:
        a = map_a.get((method, ptpl))
        b = map_b.get((method, ptpl))
        rmeta = route_by_key.get((method, ptpl))
        auto_tags = list(rmeta["auto_tags"]) if rmeta else []
        triage_score = int(rmeta["triage_score"]) if rmeta else 0
        route_id = str(rmeta["id"]) if rmeta else ""

        st_a = a["status"] if a else None
        st_b = b["status"] if b else None

        suspect = False
        suspect_reason = ""
        if a and not b:
            diff_kind = "only_a"
            counts["only_a"] += 1
            if _is_2xx(st_a):
                suspect = True
                suspect_reason = f"{label_a}만 2xx({st_a}) 호출 — {label_b} 미호출(권한 분리·강제 브라우징 점검)"
        elif b and not a:
            diff_kind = "only_b"
            counts["only_b"] += 1
            if _is_2xx(st_b):
                suspect = True
                suspect_reason = f"{label_b}만 2xx({st_b}) 호출 — {label_a} 미호출(역방향 권한 점검)"
        elif st_a != st_b:
            diff_kind = "status_diff"
            counts["status_diff"] += 1
            if (_is_2xx(st_a) and _is_denied(st_b)) or (_is_2xx(st_b) and _is_denied(st_a)):
                suspect = True
                suspect_reason = f"접근 제어 상태 불일치 ({label_a} {st_a} vs {label_b} {st_b})"
            else:
                suspect = True
                suspect_reason = f"응답 상태 차이 ({label_a} {st_a} vs {label_b} {st_b})"
        else:
            diff_kind = "same_access"
            counts["same_access"] += 1
            len_a = a["body_len"] if a else 0
            len_b = b["body_len"] if b else 0
            max_len = max(len_a, len_b)
            if _is_2xx(st_a):
                if any(t in ("ADMIN", "IDOR", "FILE") for t in auto_tags) or method in ("POST", "PUT", "PATCH", "DELETE"):
                    suspect = True
                    suspect_reason = f"{label_a}·{label_b} 모두 2xx — 민감·상태변경 API 인가 재검증 권장"
                elif max_len > 0 and abs(len_a - len_b) >= 100 and (abs(len_a - len_b) / max_len) >= 0.35:
                    suspect = True
                    suspect_reason = f"동일 상태({st_a})이나 본문 크기 차이 ({label_a} {len_a}B vs {label_b} {len_b}B)"

        if suspect:
            counts["suspect_count"] += 1
        counts["total"] += 1

        items.append(
            {
                "route_id": route_id,
                "method": method,
                "path_template": ptpl,
                "diff_kind": diff_kind,
                "suspect": suspect,
                "suspect_reason": suspect_reason,
                "triage_score": triage_score,
                "auto_tags": auto_tags,
                "role_a_status": st_a,
                "role_a_hits": a["hit_count"] if a else 0,
                "role_a_body_len": a["body_len"] if a else 0,
                "role_b_status": st_b,
                "role_b_hits": b["hit_count"] if b else 0,
                "role_b_body_len": b["body_len"] if b else 0,
            }
        )

    diff_rank = {"status_diff": 0, "only_a": 1, "only_b": 2, "same_access": 3}
    items.sort(
        key=lambda x: (
            0 if x["suspect"] else 1,
            diff_rank.get(x["diff_kind"], 4),
            -x["triage_score"],
            x["path_template"],
            x["method"],
        )
    )
    return {
        "site_id": site_id,
        "role_a": label_a,
        "role_b": label_b,
        "summary": counts,
        "items": items,
    }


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


from .graph_store import build_attack_surface_graph  # noqa: E402, F401
