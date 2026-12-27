"""Structured screen/menu-to-API mapping and shared-parameter knowledge links."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import uuid
from typing import Any
from urllib.parse import urlsplit

from ..analyzers.route_catalog import normalize_path_template
from ..analyzers.triage import compute_route_triage, sanitize_manual_tags
from .sqlite_base import utc_now_iso

GENERIC_PARAM_KEYS: frozenset[str] = frozenset(
    {
        "page",
        "size",
        "limit",
        "offset",
        "sort",
        "order",
        "dir",
        "lang",
        "locale",
        "q",
        "query",
        "keyword",
        "search",
        "tab",
        "type",
        "callback",
        "_",
        "t",
        "ts",
        "timestamp",
        "format",
        "per_page",
        "page_size",
        "method",
        "params",
        "jsonrpc",
        "action",
        "cmd",
        "command",
        "version",
        "v",
        "mode",
        "view",
        "theme",
        "rendermapsclientside",
    }
)

_HIGH_SIGNAL_PARAM_TOKENS = (
    "id",
    "token",
    "file",
    "user",
    "order",
    "voucher",
    "key",
    "code",
)


def _json_loads(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


def normalize_page_path(raw_url: str) -> str:
    """Normalize a page URL into a template path (supporting hash SPA routes)."""
    if not raw_url or not isinstance(raw_url, str):
        return "/"
    try:
        parsed = urlsplit(raw_url.strip())
    except ValueError:
        return "/"
    base_path = normalize_path_template(parsed.path or "/")
    frag = (parsed.fragment or "").strip()
    if frag.startswith("/"):
        frag_path = frag.split("?", 1)[0].strip()
        if frag_path:
            return f"{base_path}#{normalize_path_template(frag_path)}"
    return base_path


def _is_informative_menu_name(menu_name: str, page_path: str) -> bool:
    clean = (menu_name or "").strip()
    if not clean:
        return False
    return clean != page_path and not clean.startswith("/")


def upsert_page(
    conn: sqlite3.Connection,
    *,
    site_id: str,
    page_path: str,
    sample_url: str,
    menu_name: str = "",
    page_title: str = "",
    heading: str = "",
    breadcrumb: list[str] | None = None,
    increment_visit: bool = False,
) -> str:
    """Create or update a screen/menu node, preserving user-edited `custom_menu_name`."""
    norm_path = (page_path or "/").strip() or "/"
    page_id = hashlib.sha1(f"{site_id}|{norm_path}".encode("utf-8")).hexdigest()[:16]
    now = utc_now_iso()
    clean_menu = (menu_name or "").strip()[:120]
    clean_title = (page_title or "").strip()[:160]
    clean_heading = (heading or "").strip()[:160]
    clean_bc = [str(x).strip()[:60] for x in (breadcrumb or []) if str(x).strip()][:8]

    existing = conn.execute(
        "SELECT id, menu_name, page_title, heading, breadcrumb_json, visit_count FROM chrome_pages WHERE id = ?",
        (page_id,),
    ).fetchone()
    if existing:
        next_menu = str(existing["menu_name"] or "")
        if _is_informative_menu_name(clean_menu, norm_path) or (not next_menu and clean_menu):
            next_menu = clean_menu
        next_title = clean_title or str(existing["page_title"] or "")
        next_heading = clean_heading or str(existing["heading"] or "")
        next_bc_json = (
            json.dumps(clean_bc, ensure_ascii=False)
            if clean_bc
            else str(existing["breadcrumb_json"] or "[]")
        )
        next_visits = int(existing["visit_count"] or 1) + (1 if increment_visit else 0)
        conn.execute(
            """
            UPDATE chrome_pages
            SET sample_url = COALESCE(NULLIF(?, ''), sample_url),
                menu_name = ?,
                page_title = ?,
                heading = ?,
                breadcrumb_json = ?,
                visit_count = ?,
                last_seen_at = ?
            WHERE id = ?
            """,
            (
                sample_url,
                next_menu,
                next_title,
                next_heading,
                next_bc_json,
                next_visits,
                now,
                page_id,
            ),
        )
        return page_id

    conn.execute(
        """
        INSERT INTO chrome_pages(
            id, site_id, page_path, sample_url, menu_name, custom_menu_name,
            page_title, heading, breadcrumb_json, visit_count, first_seen_at, last_seen_at
        ) VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, 1, ?, ?)
        """,
        (
            page_id,
            site_id,
            norm_path,
            sample_url,
            clean_menu or norm_path,
            clean_title,
            clean_heading,
            json.dumps(clean_bc, ensure_ascii=False),
            now,
            now,
        ),
    )
    return page_id


def link_page_route(
    conn: sqlite3.Connection,
    *,
    page_id: str,
    route_id: str,
    route_site_id: str,
    trigger_label: str = "",
    trigger_kind: str = "load",
    source_kind: str = "RUNTIME",
    status: int | None = None,
) -> str:
    """Link a screen/menu to a route via a user action trigger label."""
    src_kind = "STATIC" if str(source_kind).upper() == "STATIC" else "RUNTIME"
    clean_label = (trigger_label or "").strip()[:80] or (
        "폼 제출" if src_kind == "STATIC" else "페이지 로드"
    )
    clean_tkind = (trigger_kind or "load").strip()[:32] or "load"
    now = utc_now_iso()

    existing = conn.execute(
        """
        SELECT id, hit_count, last_status, source_kind
        FROM chrome_page_routes
        WHERE page_id = ? AND route_id = ? AND trigger_label = ?
        """,
        (page_id, route_id, clean_label),
    ).fetchone()
    if existing:
        next_hits = int(existing["hit_count"] or 1) + (1 if src_kind == "RUNTIME" else 0)
        next_status = status if status is not None else existing["last_status"]
        next_source = "RUNTIME" if (existing["source_kind"] == "RUNTIME" or src_kind == "RUNTIME") else "STATIC"
        conn.execute(
            """
            UPDATE chrome_page_routes
            SET trigger_kind = ?,
                source_kind = ?,
                hit_count = ?,
                last_status = ?,
                last_seen_at = ?
            WHERE id = ?
            """,
            (clean_tkind, next_source, next_hits, next_status, now, str(existing["id"])),
        )
        return str(existing["id"])

    link_id = uuid.uuid4().hex
    conn.execute(
        """
        INSERT INTO chrome_page_routes(
            id, page_id, route_id, route_site_id, trigger_label, trigger_kind,
            source_kind, hit_count, last_status, first_seen_at, last_seen_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
        """,
        (
            link_id,
            page_id,
            route_id,
            route_site_id,
            clean_label,
            clean_tkind,
            src_kind,
            status,
            now,
            now,
        ),
    )
    return link_id


def update_page_menu_name(
    conn: sqlite3.Connection,
    page_id: str,
    custom_menu_name: str,
) -> dict[str, Any] | None:
    """Update user-defined menu name for a page and return summary dict."""
    row = conn.execute("SELECT * FROM chrome_pages WHERE id = ?", (page_id,)).fetchone()
    if not row:
        return None
    clean_custom = (custom_menu_name or "").strip()[:120]
    conn.execute(
        "UPDATE chrome_pages SET custom_menu_name = ?, last_seen_at = ? WHERE id = ?",
        (clean_custom, utc_now_iso(), page_id),
    )
    updated = conn.execute(
        """
        SELECT p.*, s.origin
        FROM chrome_pages p
        JOIN chrome_sites s ON s.id = p.site_id
        WHERE p.id = ?
        """,
        (page_id,),
    ).fetchone()
    if not updated:
        return None
    display = str(updated["custom_menu_name"] or updated["menu_name"] or updated["page_path"])
    return {
        "id": updated["id"],
        "site_id": updated["site_id"],
        "origin": updated["origin"],
        "page_path": updated["page_path"],
        "sample_url": updated["sample_url"],
        "menu_name": updated["menu_name"],
        "custom_menu_name": updated["custom_menu_name"],
        "display_name": display,
        "page_title": updated["page_title"],
        "heading": updated["heading"],
        "breadcrumb": _json_loads(updated["breadcrumb_json"], []),
        "visit_count": int(updated["visit_count"] or 1),
        "last_seen_at": updated["last_seen_at"],
    }


def delete_pages(conn: sqlite3.Connection, page_ids: list[str]) -> dict[str, int]:
    """Delete pages, cascade page-route links, clear `has_page`, and prune orphaned SPA routes."""
    from .script_store import recompute_site_route_flags

    clean_ids: list[str] = []
    seen: set[str] = set()
    for raw_id in page_ids or []:
        pid = str(raw_id or "").strip()
        if pid and pid not in seen:
            seen.add(pid)
            clean_ids.append(pid)

    if not clean_ids:
        return {"deleted_pages": 0}

    rows: list[sqlite3.Row] = []
    for start in range(0, len(clean_ids), 200):
        batch = clean_ids[start : start + 200]
        ph = ",".join("?" for _ in batch)
        rows.extend(
            conn.execute(
                f"SELECT id, site_id, page_path FROM chrome_pages WHERE id IN ({ph})",
                batch,
            ).fetchall()
        )

    if not rows:
        return {"deleted_pages": 0}

    found_ids = [str(r["id"]) for r in rows]
    for start in range(0, len(found_ids), 200):
        batch = found_ids[start : start + 200]
        ph = ",".join("?" for _ in batch)
        conn.execute(f"DELETE FROM chrome_pages WHERE id IN ({ph})", batch)

    affected_sites: set[str] = set()
    for r in rows:
        sid = str(r["site_id"])
        p_path = str(r["page_path"] or "/")
        affected_sites.add(sid)
        conn.execute(
            "UPDATE chrome_routes SET has_page = 0 WHERE site_id = ? AND path_template = ? AND method = 'GET'",
            (sid, p_path),
        )

    for sid in affected_sites:
        recompute_site_route_flags(conn, sid)

    return {"deleted_pages": len(found_ids)}


def clear_site_pages(conn: sqlite3.Connection, site_id: str) -> dict[str, int]:
    """Delete all mapped screens/menus belonging to `site_id`."""
    rows = conn.execute("SELECT id FROM chrome_pages WHERE site_id = ?", (site_id,)).fetchall()
    return delete_pages(conn, [str(r["id"]) for r in rows])


def update_page_route_trigger(
    conn: sqlite3.Connection,
    link_id: str,
    trigger_label: str,
) -> dict[str, Any] | None:
    """Rename a page-to-route action label, merging duplicate `(page_id, route_id, label)` links."""
    row = conn.execute("SELECT * FROM chrome_page_routes WHERE id = ?", (link_id,)).fetchone()
    if not row:
        return None
    clean_label = (trigger_label or "").strip()[:80] or "페이지 로드"
    page_id = str(row["page_id"])
    route_id = str(row["route_id"])
    dup = conn.execute(
        """
        SELECT id, hit_count
        FROM chrome_page_routes
        WHERE page_id = ? AND route_id = ? AND trigger_label = ? AND id != ?
        """,
        (page_id, route_id, clean_label, link_id),
    ).fetchone()
    now = utc_now_iso()
    if dup:
        merged_hits = int(dup["hit_count"] or 0) + int(row["hit_count"] or 0)
        dup_id = str(dup["id"])
        conn.execute(
            "UPDATE chrome_page_routes SET hit_count = ?, last_seen_at = ? WHERE id = ?",
            (merged_hits, now, dup_id),
        )
        conn.execute("DELETE FROM chrome_page_routes WHERE id = ?", (link_id,))
        return {
            "id": dup_id,
            "page_id": page_id,
            "route_id": route_id,
            "trigger_label": clean_label,
            "hit_count": merged_hits,
        }

    conn.execute(
        "UPDATE chrome_page_routes SET trigger_label = ?, last_seen_at = ? WHERE id = ?",
        (clean_label, now, link_id),
    )
    return {
        "id": link_id,
        "page_id": page_id,
        "route_id": route_id,
        "trigger_label": clean_label,
        "hit_count": int(row["hit_count"] or 1),
    }


def _top_trigger_group(trigger_label: str) -> str:
    """Return the top-level menu/action group name from a `Parent > Child` trigger label."""
    clean = str(trigger_label or "").strip()
    if not clean:
        return "페이지 로드"
    return clean.split(" > ", 1)[0].strip() or "페이지 로드"


def _apply_page_route_label_update(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    next_label: str,
    now: str,
) -> bool:
    """Rename a `chrome_page_routes` row, merging if `(page_id, route_id, next_label)` exists.

    Returns True if merged into an existing duplicate row, False if updated in place.
    """
    link_id = str(row["id"])
    page_id = str(row["page_id"])
    route_id = str(row["route_id"])
    dup = conn.execute(
        """
        SELECT id, hit_count, source_kind, last_status, last_seen_at
        FROM chrome_page_routes
        WHERE page_id = ? AND route_id = ? AND trigger_label = ? AND id != ?
        """,
        (page_id, route_id, next_label, link_id),
    ).fetchone()
    if dup:
        merged_hits = int(dup["hit_count"] or 0) + int(row["hit_count"] or 0)
        next_source = (
            "RUNTIME"
            if (dup["source_kind"] == "RUNTIME" or row["source_kind"] == "RUNTIME")
            else "STATIC"
        )
        row_seen = str(row["last_seen_at"] or "")
        dup_seen = str(dup["last_seen_at"] or "")
        next_status = (
            row["last_status"]
            if (row_seen >= dup_seen and row["last_status"] is not None)
            else dup["last_status"]
        )
        next_seen = max(row_seen, dup_seen, now)
        conn.execute(
            """
            UPDATE chrome_page_routes
            SET hit_count = ?, source_kind = ?, last_status = ?, last_seen_at = ?
            WHERE id = ?
            """,
            (merged_hits, next_source, next_status, next_seen, str(dup["id"])),
        )
        conn.execute("DELETE FROM chrome_page_routes WHERE id = ?", (link_id,))
        return True

    conn.execute(
        "UPDATE chrome_page_routes SET trigger_label = ?, last_seen_at = ? WHERE id = ?",
        (next_label, now, link_id),
    )
    return False


def reorganize_page_triggers(
    conn: sqlite3.Connection,
    page_id: str,
    *,
    source_triggers: list[str],
    target_parent: str | None = None,
    rename_to: str | None = None,
) -> dict[str, int]:
    """Move flat triggers under a parent group (`Parent > Child`) or rename a trigger/group."""
    clean_sources: list[str] = []
    seen_src: set[str] = set()
    for raw in source_triggers or []:
        lbl = str(raw or "").strip()[:80]
        if lbl and lbl not in seen_src:
            seen_src.add(lbl)
            clean_sources.append(lbl)
    if not clean_sources:
        return {"updated_links": 0, "merged_links": 0}

    now = utc_now_iso()
    updated = 0
    merged = 0

    if rename_to is not None:
        clean_rename = str(rename_to or "").strip()[:80]
        if not clean_rename:
            return {"updated_links": 0, "merged_links": 0}
        src = clean_sources[0]
        if src == clean_rename:
            return {"updated_links": 0, "merged_links": 0}
        rows = conn.execute(
            """
            SELECT * FROM chrome_page_routes
            WHERE page_id = ? AND (trigger_label = ? OR trigger_label LIKE ?)
            """,
            (page_id, src, f"{src} > %"),
        ).fetchall()
        for row in rows:
            cur_lbl = str(row["trigger_label"] or "")
            if cur_lbl == src:
                next_lbl = clean_rename
            else:
                rest = cur_lbl[len(src) + 3 :].strip()
                next_lbl = f"{clean_rename} > {rest}"[:80] if rest else clean_rename
            if next_lbl == cur_lbl:
                continue
            was_merged = _apply_page_route_label_update(conn, row, next_lbl, now)
            updated += 1
            if was_merged:
                merged += 1
        return {"updated_links": updated, "merged_links": merged}

    if target_parent is None:
        return {"updated_links": 0, "merged_links": 0}

    clean_parent = str(target_parent or "").strip()[:60]
    for src in clean_sources:
        if clean_parent and src == clean_parent:
            continue
        leaf = src.split(" > ")[-1].strip()
        if not leaf:
            continue
        next_lbl = f"{clean_parent} > {leaf}"[:80] if clean_parent else leaf[:80]
        if next_lbl == src:
            continue
        rows = conn.execute(
            "SELECT * FROM chrome_page_routes WHERE page_id = ? AND trigger_label = ?",
            (page_id, src),
        ).fetchall()
        for row in rows:
            was_merged = _apply_page_route_label_update(conn, row, next_lbl, now)
            updated += 1
            if was_merged:
                merged += 1
    return {"updated_links": updated, "merged_links": merged}


def delete_page_route_link(conn: sqlite3.Connection, link_id: str) -> bool:
    """Remove a single action-to-API link from a screen/menu."""
    cur = conn.execute("DELETE FROM chrome_page_routes WHERE id = ?", (link_id,))
    return cur.rowcount > 0


def _extract_non_generic_params(params_obj: dict[str, Any]) -> dict[str, str]:
    """Return `{lower_key: original_key}` excluding generic pagination/noise keys."""
    out: dict[str, str] = {}
    for bucket in ("body", "form", "js", "query"):
        vals = params_obj.get(bucket, [])
        if not isinstance(vals, list):
            continue
        for raw in vals:
            k = str(raw).strip()
            low = k.lower()
            if len(k) < 2 or low in GENERIC_PARAM_KEYS:
                continue
            if low not in out:
                out[low] = k
    return out


def _param_signal_rank(param_name: str) -> tuple[int, str]:
    low = param_name.lower()
    for idx, tok in enumerate(_HIGH_SIGNAL_PARAM_TOKENS):
        if tok in low:
            return (0, f"{idx:02d}:{low}")
    return (1, low)


def _build_param_index(conn: sqlite3.Connection) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]]]:
    """Build project-wide route map & inverted parameter index excluding noisy fan-out > 12."""
    rows = conn.execute(
        """
        SELECT r.id, r.site_id, r.method, r.path_template, r.params_json, s.origin
        FROM chrome_routes r
        JOIN chrome_sites s ON s.id = r.site_id
        WHERE r.hidden = 0
        """
    ).fetchall()
    routes_by_id: dict[str, dict[str, Any]] = {}
    inverted: dict[str, list[str]] = {}
    for row in rows:
        rid = str(row["id"])
        params_map = _extract_non_generic_params(_json_loads(row["params_json"], {}))
        routes_by_id[rid] = {
            "route_id": rid,
            "site_id": str(row["site_id"]),
            "origin": str(row["origin"]),
            "method": str(row["method"]),
            "path_template": str(row["path_template"]),
            "params_map": params_map,
        }
        for low_key in params_map:
            inverted.setdefault(low_key, []).append(rid)
    filtered_index = {k: rids for k, rids in inverted.items() if 2 <= len(rids) <= 12}
    return routes_by_id, filtered_index


def _related_for_route(
    route_id: str,
    routes_by_id: dict[str, dict[str, Any]],
    param_index: dict[str, list[str]],
    *,
    max_results: int = 12,
) -> list[dict[str, Any]]:
    src = routes_by_id.get(route_id)
    if not src:
        return []
    candidates: list[tuple[tuple[int, str], str, dict[str, Any]]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for low_key, orig_key in src["params_map"].items():
        peer_ids = param_index.get(low_key)
        if not peer_ids:
            continue
        for peer_id in peer_ids:
            if peer_id == route_id or (low_key, peer_id) in seen_pairs:
                continue
            seen_pairs.add((low_key, peer_id))
            peer = routes_by_id.get(peer_id)
            if peer:
                candidates.append((_param_signal_rank(orig_key), orig_key, peer))

    candidates.sort(key=lambda x: (x[0], x[2]["path_template"], x[2]["method"]))
    out: list[dict[str, Any]] = []
    for _, param_name, peer in candidates[:max_results]:
        out.append(
            {
                "param": param_name,
                "route_id": peer["route_id"],
                "site_id": peer["site_id"],
                "origin": peer["origin"],
                "method": peer["method"],
                "path_template": peer["path_template"],
            }
        )
    return out


def find_related_routes_by_params(
    conn: sqlite3.Connection,
    route_id: str,
    *,
    max_results: int = 12,
) -> list[dict[str, Any]]:
    """Return other routes sharing high-signal non-generic parameter keys with `route_id`."""
    routes_by_id, param_index = _build_param_index(conn)
    return _related_for_route(route_id, routes_by_id, param_index, max_results=max_results)


def get_page_with_routes_by_path(
    conn: sqlite3.Connection,
    site_id: str,
    page_path: str,
) -> dict[str, Any] | None:
    """Return visited screen/menu summary and its linked API routes for `(site_id, page_path)`."""
    p = conn.execute(
        """
        SELECT p.*, s.origin
        FROM chrome_pages p
        JOIN chrome_sites s ON s.id = p.site_id
        WHERE p.site_id = ? AND p.page_path = ?
        """,
        (site_id, page_path),
    ).fetchone()
    if not p:
        return None
    linked_rows = conn.execute(
        """
        SELECT
            pr.route_id, pr.route_site_id, pr.trigger_label, pr.trigger_kind, pr.hit_count, pr.last_status,
            r.method, r.path_template, r.last_status AS route_status,
            rs.origin AS route_origin
        FROM chrome_page_routes pr
        JOIN chrome_routes r ON r.id = pr.route_id
        JOIN chrome_sites rs ON rs.id = pr.route_site_id
        WHERE pr.page_id = ? AND r.hidden = 0
        ORDER BY pr.hit_count DESC, r.path_template ASC
        """,
        (str(p["id"]),),
    ).fetchall()
    return {
        "id": str(p["id"]),
        "site_id": str(p["site_id"]),
        "origin": str(p["origin"]),
        "page_path": str(p["page_path"]),
        "sample_url": str(p["sample_url"]),
        "menu_name": str(p["menu_name"]),
        "custom_menu_name": str(p["custom_menu_name"]),
        "display_name": str(p["custom_menu_name"] or p["menu_name"] or p["page_path"]),
        "page_title": str(p["page_title"]),
        "heading": str(p["heading"]),
        "breadcrumb": _json_loads(p["breadcrumb_json"], []),
        "visit_count": int(p["visit_count"] or 1),
        "last_seen_at": str(p["last_seen_at"]),
        "routes": [
            {
                "route_id": str(lr["route_id"]),
                "route_site_id": str(lr["route_site_id"]),
                "route_origin": str(lr["route_origin"]),
                "method": str(lr["method"]),
                "path_template": str(lr["path_template"]),
                "trigger_label": str(lr["trigger_label"]),
                "trigger_kind": str(lr["trigger_kind"]),
                "hit_count": int(lr["hit_count"] or 1),
                "last_status": lr["last_status"] if lr["last_status"] is not None else lr["route_status"],
            }
            for lr in linked_rows
        ],
    }


def list_pages_for_route(conn: sqlite3.Connection, route_id: str) -> list[dict[str, Any]]:
    """Return screens/menus and triggers that invoke `route_id`."""
    rows = conn.execute(
        """
        SELECT
            pr.page_id, pr.trigger_label, pr.trigger_kind, pr.source_kind, pr.hit_count, pr.last_status,
            p.site_id, p.page_path, p.menu_name, p.custom_menu_name, s.origin
        FROM chrome_page_routes pr
        JOIN chrome_pages p ON p.id = pr.page_id
        JOIN chrome_sites s ON s.id = p.site_id
        WHERE pr.route_id = ?
        ORDER BY pr.hit_count DESC, p.page_path ASC
        """,
        (route_id,),
    ).fetchall()
    return [
        {
            "page_id": str(r["page_id"]),
            "site_id": str(r["site_id"]),
            "origin": str(r["origin"]),
            "page_path": str(r["page_path"]),
            "display_name": str(r["custom_menu_name"] or r["menu_name"] or r["page_path"]),
            "trigger_label": str(r["trigger_label"]),
            "trigger_kind": str(r["trigger_kind"]),
            "source_kind": str(r["source_kind"]),
            "hit_count": int(r["hit_count"] or 1),
            "last_status": r["last_status"],
        }
        for r in rows
    ]


def list_pages_with_routes(
    conn: sqlite3.Connection,
    site_id: str | None = None,
    *,
    all_sites: bool = True,
) -> list[dict[str, Any]]:
    """Return structured screen/menu tree with trigger-grouped API links and knowledge hints."""
    filter_routes_to_site_id: str | None = None
    scope_mode = "all"
    page_rows: list[sqlite3.Row]

    if site_id and not all_sites:
        scope_mode = "site_pages"
        page_rows = conn.execute(
            """
            SELECT p.*, s.origin
            FROM chrome_pages p
            JOIN chrome_sites s ON s.id = p.site_id
            WHERE p.site_id = ?
            ORDER BY p.visit_count DESC, p.page_path ASC
            """,
            (site_id,),
        ).fetchall()
        if not page_rows:
            scope_mode = "api_callers"
            filter_routes_to_site_id = site_id
            page_rows = conn.execute(
                """
                SELECT DISTINCT p.*, s.origin
                FROM chrome_pages p
                JOIN chrome_sites s ON s.id = p.site_id
                JOIN chrome_page_routes pr ON pr.page_id = p.id
                JOIN chrome_routes r ON r.id = pr.route_id
                WHERE pr.route_site_id = ? AND r.hidden = 0
                ORDER BY p.visit_count DESC, p.page_path ASC
                """,
                (site_id,),
            ).fetchall()
    else:
        page_rows = conn.execute(
            """
            SELECT p.*, s.origin
            FROM chrome_pages p
            JOIN chrome_sites s ON s.id = p.site_id
            ORDER BY p.visit_count DESC, p.page_path ASC
            """
        ).fetchall()

    if not page_rows:
        return []

    routes_by_id, param_index = _build_param_index(conn)
    shared_counts_rows = conn.execute(
        "SELECT route_id, COUNT(DISTINCT page_id) AS cnt FROM chrome_page_routes GROUP BY route_id"
    ).fetchall()
    shared_counts = {str(r["route_id"]): int(r["cnt"] or 0) for r in shared_counts_rows}

    page_ids = [str(p["id"]) for p in page_rows]
    placeholders = ",".join("?" for _ in page_ids)
    shared_trigger_rows = conn.execute(
        f"""
        SELECT DISTINCT page_id, route_id, trigger_label
        FROM chrome_page_routes
        WHERE page_id IN ({placeholders})
        """,
        tuple(page_ids),
    ).fetchall()
    top_groups_by_page_route: dict[tuple[str, str], set[str]] = {}
    for r in shared_trigger_rows:
        key = (str(r["page_id"]), str(r["route_id"]))
        top_groups_by_page_route.setdefault(key, set()).add(_top_trigger_group(str(r["trigger_label"] or "")))
    shared_trigger_counts = {
        key: len(groups) for key, groups in top_groups_by_page_route.items()
    }
    route_filter_sql = " AND pr.route_site_id = ?" if filter_routes_to_site_id else ""
    link_args: list[Any] = list(page_ids)
    if filter_routes_to_site_id:
        link_args.append(filter_routes_to_site_id)

    link_rows = conn.execute(
        f"""
        SELECT
            pr.id AS link_id, pr.page_id, pr.route_id, pr.route_site_id,
            pr.trigger_label, pr.trigger_kind, pr.source_kind, pr.hit_count, pr.last_status,
            r.method, r.path_template, r.has_http, r.has_call, r.has_template, r.has_form, r.has_string, r.has_page,
            r.last_status AS route_status, r.params_json, r.tags_json, r.manual_tags_json, r.hidden,
            rs.origin AS route_origin,
            rev.status AS review_status, rev.priority AS review_priority, rev.note AS review_note
        FROM chrome_page_routes pr
        JOIN chrome_routes r ON r.id = pr.route_id
        JOIN chrome_sites rs ON rs.id = pr.route_site_id
        LEFT JOIN chrome_reviews rev ON rev.route_id = r.id
        WHERE pr.page_id IN ({placeholders}) AND r.hidden = 0{route_filter_sql}
        ORDER BY
            CASE WHEN pr.trigger_label = '페이지 로드' THEN 0 ELSE 1 END ASC,
            pr.trigger_label ASC,
            r.path_template ASC,
            r.method ASC
        """,
        tuple(link_args),
    ).fetchall()

    links_by_page: dict[str, list[dict[str, Any]]] = {pid: [] for pid in page_ids}
    for lr in link_rows:
        rid = str(lr["route_id"])
        params_obj = _json_loads(lr["params_json"], {})
        auto_tags, triage_score = compute_route_triage(
            path_template=str(lr["path_template"]),
            method=str(lr["method"]),
            has_http=bool(lr["has_http"]),
            has_call=bool(lr["has_call"]),
            has_template=bool(lr["has_template"]),
            has_form=bool(lr["has_form"]),
            has_string=bool(lr["has_string"]),
            has_page=bool(lr["has_page"]) if "has_page" in lr.keys() else False,
            last_status=lr["route_status"],
            params=params_obj,
        )
        manual_tags = sanitize_manual_tags(_json_loads(lr["manual_tags_json"], []))
        param_keys: list[str] = []
        for bucket in ("query", "body", "form", "js"):
            for k in params_obj.get(bucket, []):
                if k not in param_keys:
                    param_keys.append(k)

        links_by_page[str(lr["page_id"])].append(
            {
                "id": str(lr["link_id"]),
                "route_id": rid,
                "route_site_id": str(lr["route_site_id"]),
                "route_origin": str(lr["route_origin"]),
                "method": str(lr["method"]),
                "path_template": str(lr["path_template"]),
                "trigger_label": str(lr["trigger_label"]),
                "trigger_kind": str(lr["trigger_kind"]),
                "source_kind": str(lr["source_kind"]),
                "hit_count": int(lr["hit_count"] or 1),
                "last_status": lr["last_status"] if lr["last_status"] is not None else lr["route_status"],
                "param_keys": param_keys,
                "auto_tags": auto_tags,
                "manual_tags": manual_tags,
                "triage_score": triage_score,
                "review_status": str(lr["review_status"] or "todo"),
                "review_priority": str(lr["review_priority"] or "normal"),
                "review_note": str(lr["review_note"] or ""),
                "shared_page_count": shared_counts.get(rid, 1),
                "shared_trigger_count": shared_trigger_counts.get((str(lr["page_id"]), rid), 1),
                "related_params": _related_for_route(rid, routes_by_id, param_index, max_results=2),
            }
        )

    pages: list[dict[str, Any]] = []
    for p in page_rows:
        pid = str(p["id"])
        page_links = links_by_page.get(pid, [])
        high_risk = sum(1 for item in page_links if item["triage_score"] >= 25 or item["review_priority"] in {"high", "critical"})
        display_name = str(p["custom_menu_name"] or p["menu_name"] or p["page_path"])
        pages.append(
            {
                "id": pid,
                "site_id": str(p["site_id"]),
                "origin": str(p["origin"]),
                "page_path": str(p["page_path"]),
                "sample_url": str(p["sample_url"]),
                "menu_name": str(p["menu_name"]),
                "custom_menu_name": str(p["custom_menu_name"]),
                "display_name": display_name,
                "page_title": str(p["page_title"]),
                "heading": str(p["heading"]),
                "breadcrumb": _json_loads(p["breadcrumb_json"], []),
                "visit_count": int(p["visit_count"] or 1),
                "route_count": len(page_links),
                "high_risk_count": high_risk,
                "scope_mode": scope_mode,
                "last_seen_at": str(p["last_seen_at"]),
                "routes": page_links,
            }
        )

    pages.sort(key=lambda item: (-item["route_count"], -item["visit_count"], item["page_path"]))
    return pages


def export_menu_map_csv(conn: sqlite3.Connection, site_id: str | None = None) -> str:
    """Export structured Screen/Menu -> Trigger -> API table as CSV."""
    pages = list_pages_with_routes(conn, site_id=site_id, all_sites=(site_id is None))
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "메뉴명",
            "화면 Origin",
            "화면 경로",
            "트리거",
            "구분",
            "메서드",
            "API Origin",
            "API 경로",
            "파라미터",
            "상태코드",
            "위험태그",
            "검토상태",
            "메모",
        ]
    )
    for page in pages:
        if not page["routes"]:
            writer.writerow(
                [
                    page["display_name"],
                    page["origin"],
                    page["page_path"],
                    "-",
                    "-",
                    "-",
                    "-",
                    "-",
                    "",
                    "",
                    "",
                    "",
                    "",
                ]
            )
            continue
        for r in page["routes"]:
            tags_str = "|".join([*r["auto_tags"], *(f"#{t}" for t in r["manual_tags"])])
            writer.writerow(
                [
                    page["display_name"],
                    page["origin"],
                    page["page_path"],
                    r["trigger_label"],
                    r["source_kind"],
                    r["method"],
                    r["route_origin"],
                    r["path_template"],
                    "|".join(r["param_keys"]),
                    "" if r["last_status"] is None else str(r["last_status"]),
                    tags_str,
                    r["review_status"],
                    r["review_note"],
                ]
            )
    return buf.getvalue()
