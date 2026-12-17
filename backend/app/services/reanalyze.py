"""Full reanalysis orchestration for stored JS and HTML documents."""

from __future__ import annotations

import asyncio
from collections import deque
import json
import math
import re
import threading
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..analyzers.html_analyzer import analyze_html_document
from ..analyzers.js_parser import analyze_js_code
from ..analyzers.resources import is_static_asset_path
from ..analyzers.route_catalog import is_noise_target, normalize_path_template, resolve_target_url
from ..launcher_config import AnalysisConfig
from ..settings import host_of, http_origin_of, in_capture_scope, origin_of, site_domain
from ..store.audit_store import clear_target_findings, upsert_finding
from ..store.page_store import link_page_route, normalize_page_path, upsert_page
from ..store.project_store import ProjectStore
from ..store.route_store import add_location, ensure_site, upsert_route
from ..store.script_store import (
    clear_script_locations,
    get_script_in_project,
    recompute_site_route_flags,
    update_script_analysis,
)
from ..store.sqlite_base import db_session

SAST_SCHEMA_VERSION = 3

_RELATIVE_IMPORT_RE = re.compile(
    r"""\b(?:import|export)\b(?:\s+["']((?:\.\.?/|/)[^"'\r\n;]+)["']|[^;'"`]{1,800}?\bfrom\s*["']((?:\.\.?/|/)[^"'\r\n;]+)["'])"""
)

_PROGRESS_LOCK = threading.Lock()
_SCRIPT_PROGRESS: dict[tuple[str, str], dict[str, Any]] = {}
_PROJECT_REANALYZE_PROGRESS: dict[str, dict[str, Any]] = {}


def _set_project_reanalyze_progress(
    project_id: str,
    *,
    status: str,
    scope: str,
    processed: int,
    total: int,
    analyzed: int,
    errors: int,
    sites_count: int,
    current_url: str,
    started_ts: float,
) -> None:
    now = time.monotonic()
    pct = 100 if status == "done" else (int((processed * 100) / max(1, total)) if total > 0 else 0)
    with _PROGRESS_LOCK:
        _PROJECT_REANALYZE_PROGRESS[project_id] = {
            "status": status,
            "scope": scope,
            "processed": int(processed),
            "total": int(total),
            "analyzed": int(analyzed),
            "errors": int(errors),
            "sites_count": int(sites_count),
            "current_url": current_url,
            "percent": max(0, min(100, pct)),
            "started_ts": started_ts,
            "updated_ts": now,
        }


def get_project_reanalyze_progress(project_id: str) -> dict[str, Any] | None:
    """Return live progress snapshot for project-wide or site-scoped reanalysis."""
    if not project_id:
        return None
    with _PROGRESS_LOCK:
        snap = _PROJECT_REANALYZE_PROGRESS.get(project_id)
        if not snap:
            return None
        out = dict(snap)
    started = float(out.pop("started_ts", 0.0) or 0.0)
    updated = float(out.pop("updated_ts", 0.0) or 0.0)
    elapsed = (updated - started) if out["status"] in ("done", "error") else (time.monotonic() - started)
    out["elapsed_sec"] = round(max(0.0, elapsed), 1)
    return out


def _set_script_progress(
    project_id: str,
    script_id: str,
    *,
    status: str,
    stage: str,
    progress: int,
    size_bytes: int = 0,
    started_ts: float | None = None,
    error: str = "",
    refs_added: int = 0,
    strings_added: int = 0,
) -> None:
    now = time.monotonic()
    with _PROGRESS_LOCK:
        if len(_SCRIPT_PROGRESS) > 500:
            oldest_keys = sorted(
                _SCRIPT_PROGRESS.keys(),
                key=lambda k: _SCRIPT_PROGRESS[k].get("updated_ts", 0.0),
            )[:150]
            for k in oldest_keys:
                _SCRIPT_PROGRESS.pop(k, None)
        _SCRIPT_PROGRESS[(project_id, script_id)] = {
            "status": status,
            "stage": stage,
            "progress": max(0, min(100, int(progress))),
            "size_bytes": max(0, int(size_bytes)),
            "started_ts": started_ts if started_ts is not None else now,
            "updated_ts": now,
            "error": error,
            "refs_added": refs_added,
            "strings_added": strings_added,
        }


def get_script_progress(project_id: str, script_id: str) -> dict[str, Any] | None:
    """Return live progress snapshot (0..100%) and elapsed seconds for a script analysis."""
    if not project_id or not script_id:
        return None
    with _PROGRESS_LOCK:
        entry = _SCRIPT_PROGRESS.get((project_id, script_id))
        if not entry:
            return None
        snap = dict(entry)

    now = time.monotonic()
    started = float(snap.get("started_ts") or now)
    updated = float(snap.get("updated_ts") or now)
    if snap["status"] in ("done", "error"):
        elapsed = max(0.0, updated - started)
    else:
        elapsed = max(0.0, now - started)

    pct = int(snap.get("progress") or 0)
    if snap["status"] == "running" and snap["stage"] == "parsing":
        size_bytes = int(snap.get("size_bytes") or 0)
        est_sec = max(1.5, min(18.0, (size_bytes / 180_000.0) + 1.2))
        pct = min(85, int(15 + 70 * (1.0 - math.exp(-elapsed / est_sec))))

    return {
        "status": snap["status"],
        "stage": snap["stage"],
        "progress": pct,
        "elapsed_sec": round(elapsed, 1),
        "error": snap.get("error", ""),
        "refs_added": int(snap.get("refs_added") or 0),
        "strings_added": int(snap.get("strings_added") or 0),
    }

_NON_API_ROOT_SEGMENTS = frozenset(
    {"assets", "static", "public", "dist", "build", "img", "images", "fonts", "css", "js", "vendor", "_next"}
)
_ROOT_API_HINTS = frozenset({"api", "v1", "v2", "v3", "v4", "rest"})


def collect_known_http_prefixes(
    conn,
    target_domain: str,
    *,
    max_prefixes: int = 30,
) -> list[dict[str, str]]:
    """Derive observed API path prefixes from real HTTP routes on the same site domain."""
    if not target_domain:
        return []
    rows = conn.execute(
        """
        SELECT DISTINCT s.origin, r.path_template
        FROM chrome_routes r
        JOIN chrome_sites s ON s.id = r.site_id
        WHERE s.site_domain = ? AND r.has_http = 1
        """,
        (target_domain,),
    ).fetchall()

    candidates: list[tuple[int, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for row in rows:
        origin = str(row["origin"] or "").strip()
        path_tpl = str(row["path_template"] or "").strip()
        if not origin or not path_tpl or path_tpl == "/":
            continue
        raw_segs = [seg for seg in path_tpl.split("/") if seg]
        if len(raw_segs) < 2:
            continue
        static_segs: list[str] = []
        for seg in raw_segs:
            low = seg.lower()
            if seg.startswith("{") or is_static_asset_path("/" + seg):
                break
            if low.endswith((".js", ".mjs", ".cjs", ".html", ".htm", ".jsp", ".do", ".php", ".aspx", ".asp", ".xml", ".json", ".txt")):
                break
            static_segs.append(seg)
        if not static_segs or static_segs[0].lower() in _NON_API_ROOT_SEGMENTS:
            continue

        if len(static_segs) >= 2:
            p2 = f"{static_segs[0]}/{static_segs[1]}/"
            key = (origin, p2.lower())
            if key not in seen:
                seen.add(key)
                candidates.append((2, p2, origin))

        if static_segs[0].lower() in _ROOT_API_HINTS:
            p1 = f"{static_segs[0]}/"
            key1 = (origin, p1.lower())
            if key1 not in seen:
                seen.add(key1)
                candidates.append((1, p1, origin))

    candidates.sort(key=lambda item: (-item[0], -len(item[1]), item[1], item[2]))
    return [{"prefix": p, "origin": orig} for _, p, orig in candidates[:max_prefixes]]


def persist_analysis_output(
    conn,
    *,
    script: dict[str, Any],
    analysis_res: dict[str, Any],
    scope_origin: str,
    include_subdomains: bool,
) -> dict[str, int]:
    """Persist JS/HTML analyzer refs & strings into target-origin routes and locations."""
    source_site_id = script["site_id"]
    script_id = script["id"]
    page_url = script["url"]
    refs_added = 0
    strings_added = 0

    affected_sites = set(clear_script_locations(conn, script_id))
    affected_sites.add(source_site_id)

    html_page_id: str | None = None
    if script.get("source_kind") == "html":
        page_meta = analysis_res.get("page_meta") or {}
        html_title = str(page_meta.get("title") or "").strip()
        html_heading = str(page_meta.get("heading") or "").strip()
        norm_p_path = normalize_page_path(page_url)
        existing_pg = conn.execute(
            "SELECT menu_name FROM chrome_pages WHERE site_id = ? AND page_path = ?",
            (source_site_id, norm_p_path),
        ).fetchone()
        existing_menu = str(existing_pg["menu_name"] or "").strip() if existing_pg else ""
        keep_existing_menu = bool(existing_menu and existing_menu != norm_p_path and not existing_menu.startswith("/"))
        html_page_id = upsert_page(
            conn,
            site_id=source_site_id,
            page_path=norm_p_path,
            sample_url=page_url,
            menu_name="" if keep_existing_menu else (html_heading or html_title),
            page_title=html_title,
            heading=html_heading,
            increment_visit=False,
        )

    all_items = list(analysis_res.get("refs", [])) + list(analysis_res.get("strings", []))
    for item in all_items:
        raw_target = (item.get("raw_target") or "").strip()
        base_url = (item.get("base_url") or "").strip()
        ref_kind = (item.get("ref_kind") or "STRING").upper()
        if is_noise_target(raw_target, has_base_url=bool(base_url), ref_kind=ref_kind):
            continue

        resolved_url = resolve_target_url(raw_target, base_url=base_url, page_url=page_url)
        if not resolved_url or is_noise_target(resolved_url):
            continue

        if scope_origin and not in_capture_scope(resolved_url, scope_origin, include_subdomains):
            continue

        target_origin = http_origin_of(resolved_url)
        if not target_origin:
            continue

        target_site = ensure_site(conn, target_origin)
        target_site_id = target_site["id"]
        affected_sites.add(target_site_id)

        parsed = urlsplit(resolved_url)
        path_tpl = normalize_path_template(parsed.path or "/")
        method = (item.get("method") or "GET").upper()
        fields = [str(f) for f in (item.get("fields") or []) if str(f).strip()]
        query_fields = [str(f) for f in (item.get("query_fields") or []) if str(f).strip()]

        params_payload: dict[str, list[str]] = {}
        if query_fields:
            params_payload["query"] = query_fields
        if fields:
            bucket = "form" if ref_kind == "FORM" else "js"
            params_payload[bucket] = fields

        route_tags: list[str] = []
        if resolved_url.lower().startswith(("ws://", "wss://")) or item.get("callee") == "new WebSocket":
            route_tags.append("WS")
        callee_name = str(item.get("callee") or "")
        if callee_name in {"router-nested", "next[buildManifest]"} or (
            callee_name == "script[__NEXT_DATA__]"
            and raw_target.startswith("/")
            and not raw_target.startswith("//")
        ):
            route_tags.append("ROUTE")
        route_id = upsert_route(
            conn,
            site_id=target_site_id,
            path_template=path_tpl,
            method=method,
            source_flag=ref_kind,
            params=params_payload,
            tags=route_tags or None,
            increment_hit=False,
        )
        add_location(
            conn,
            site_id=target_site_id,
            route_id=route_id,
            script_id=script_id,
            source_site_id=source_site_id,
            ref_kind=ref_kind,
            method=method,
            raw_target=raw_target,
            resolved_url=resolved_url,
            line=int(item.get("line", 1)),
            col=int(item.get("col", 0)),
            end_line=int(item.get("end_line", item.get("line", 1))),
            end_col=int(item.get("end_col", item.get("col", 0))),
            start_offset=int(item.get("start_offset", 0)),
            end_offset=int(item.get("end_offset", 0)),
            snippet=str(item.get("snippet", "")),
            callee=str(item.get("callee", "")),
            fields=fields,
            query_fields=query_fields,
            confidence=str(item.get("confidence", "medium")),
        )
        if html_page_id and ref_kind == "FORM":
            link_page_route(
                conn,
                page_id=html_page_id,
                route_id=route_id,
                route_site_id=target_site_id,
                trigger_label=str(item.get("submit_label") or "폼 제출"),
                trigger_kind="form_static",
                source_kind="STATIC",
            )
        if ref_kind == "STRING":
            strings_added += 1
        else:
            refs_added += 1

    for sid in affected_sites:
        recompute_site_route_flags(conn, sid)

    # Persist client DOM SAST hints for this script/HTML document
    clear_target_findings(conn, source_site_id, "script", script_id, category="sast")
    is_vendor = bool(script.get("is_vendor"))
    for hint in analysis_res.get("sast_hints", []):
        upsert_finding(
            conn,
            site_id=source_site_id,
            category="sast",
            rule_id=str(hint.get("rule_id") or "sast_hint"),
            severity=str(hint.get("severity") or "medium"),
            title=str(hint.get("title") or "클라이언트 보안 힌트"),
            detail=str(hint.get("detail") or ""),
            target_kind="script",
            target_id=script_id,
            target_url=page_url,
            is_vendor=is_vendor,
            line=int(hint.get("line", 1)),
            col=int(hint.get("col", 0)),
            start_offset=int(hint.get("start_offset", 0)),
            end_offset=int(hint.get("end_offset", 0)),
            snippet=str(hint.get("snippet", "")),
            masked_value=str(hint.get("rule_id") or ""),
            engine="babel-ast",
            metadata={"source_kind": script.get("source_kind", "js")},
        )

    return {"refs_added": refs_added, "strings_added": strings_added}


def _extract_relative_import_specifiers(code: str, *, max_specs: int = 120) -> list[str]:
    if not code or ("import" not in code and "export" not in code):
        return []
    specs: list[str] = []
    seen: set[str] = set()
    for match in _RELATIVE_IMPORT_RE.finditer(code):
        raw = (match.group(1) or match.group(2) or "").strip()
        if not raw or raw in seen:
            continue
        seen.add(raw)
        specs.append(raw)
        if len(specs) >= max_specs:
            break
    return specs


def _resolve_import_url(script_url: str, raw_spec: str) -> str:
    base = str(script_url or "").split("#", 1)[0]
    if not base:
        return ""
    return urljoin(base, raw_spec).split("#", 1)[0]


def collect_imported_symbols(
    conn,
    script_url: str,
    code: str,
    site_id: str,
) -> dict[str, dict[str, Any]]:
    """Collect exported symbol metadata from already-analyzed JS chunks imported by `code`."""
    specs = _extract_relative_import_specifiers(code)
    if not specs or not script_url:
        return {}

    spec_to_url: dict[str, str] = {}
    unique_urls: list[str] = []
    seen_urls: set[str] = set()
    for sp in specs:
        resolved = _resolve_import_url(script_url, sp)
        if not resolved:
            continue
        spec_to_url[sp] = resolved
        if resolved not in seen_urls:
            seen_urls.add(resolved)
            unique_urls.append(resolved)
    if not unique_urls:
        return {}

    exports_by_url: dict[str, dict[str, Any]] = {}
    for start in range(0, len(unique_urls), 80):
        batch = unique_urls[start : start + 80]
        placeholders = ",".join("?" for _ in batch)
        rows = conn.execute(
            f"""
            SELECT url, analysis_json
            FROM chrome_scripts
            WHERE site_id = ? AND source_kind = 'js' AND analysis_status = 'done'
              AND url IN ({placeholders})
            """,
            (site_id, *batch),
        ).fetchall()
        for row in rows:
            u = str(row["url"] or "").split("#", 1)[0]
            if not u or u in exports_by_url:
                continue
            try:
                parsed = json.loads(row["analysis_json"] or "{}")
            except json.JSONDecodeError:
                parsed = {}
            exp = parsed.get("exports") if isinstance(parsed, dict) else None
            if isinstance(exp, dict) and exp:
                exports_by_url[u] = exp

    out: dict[str, dict[str, Any]] = {}
    for sp, resolved in spec_to_url.items():
        exp = exports_by_url.get(resolved)
        if exp:
            out[sp] = exp
    return out


def _find_dependent_script_ids(
    conn,
    *,
    site_id: str,
    target_script_id: str,
    target_url: str,
    limit: int = 25,
) -> list[str]:
    target_no_hash = str(target_url or "").split("#", 1)[0]
    if not target_no_hash:
        return []
    basename = target_no_hash.rsplit("/", 1)[-1].split("?", 1)[0]
    rows = conn.execute(
        """
        SELECT id, url, content
        FROM chrome_scripts
        WHERE site_id = ? AND id != ? AND source_kind = 'js' AND analysis_status = 'done'
        """,
        (site_id, target_script_id),
    ).fetchall()
    deps: list[str] = []
    for row in rows:
        content = str(row["content"] or "")
        if basename and len(basename) >= 3 and basename not in content:
            continue
        dep_url = str(row["url"] or "")
        specs = _extract_relative_import_specifiers(content)
        if any(_resolve_import_url(dep_url, sp) == target_no_hash for sp in specs):
            deps.append(str(row["id"]))
            if len(deps) >= limit:
                break
    return deps


def analyze_single_script_sync(
    project_store: ProjectStore,
    *,
    project_id: str,
    script_id: str,
    analysis_cfg: AnalysisConfig,
    scope_origin: str = "",
    include_subdomains: bool = True,
    allow_dependent_refresh: bool = True,
) -> dict[str, Any]:
    """Run static analyzer on one stored script/HTML document and persist results."""
    db_path = project_store.db_path(project_id)
    started_ts = time.monotonic()
    with db_session(db_path) as conn:
        script = get_script_in_project(conn, script_id)
        if not script:
            return {"status": "missing", "refs_added": 0, "strings_added": 0, "has_exports": False}
        eff_scope = scope_origin or script["origin"]
        known_prefixes = collect_known_http_prefixes(conn, site_domain(host_of(eff_scope)))
        imported_symbols = (
            collect_imported_symbols(conn, script["url"], script["content"], script["site_id"])
            if script["source_kind"] == "js"
            else {}
        )
        size_bytes = int(
            script.get("size_bytes")
            or len(str(script.get("content") or "").encode("utf-8", errors="replace"))
        )
        update_script_analysis(
            conn,
            script_id,
            status="running",
            limited=False,
            analysis_data={},
            error_text="",
        )

    _set_script_progress(
        project_id,
        script_id,
        status="running",
        stage="parsing",
        progress=15,
        size_bytes=size_bytes,
        started_ts=started_ts,
    )

    try:
        if script["source_kind"] == "html":
            res = analyze_html_document(
                script["content"],
                page_url=script["url"],
                node_bin=analysis_cfg.node_bin,
                timeout_sec=analysis_cfg.timeout_sec,
                max_string_refs=analysis_cfg.max_js_url_strings,
            )
        else:
            res = analyze_js_code(
                script["content"],
                url=script["url"],
                node_bin=analysis_cfg.node_bin,
                timeout_sec=analysis_cfg.timeout_sec,
                max_string_refs=analysis_cfg.max_js_url_strings,
                known_prefixes=known_prefixes,
                imported_symbols=imported_symbols,
            )
    except Exception as exc:
        with db_session(db_path) as conn:
            update_script_analysis(
                conn,
                script_id,
                status="error",
                limited=False,
                analysis_data={},
                error_text=str(exc),
            )
        _set_script_progress(
            project_id,
            script_id,
            status="error",
            stage="error",
            progress=100,
            size_bytes=size_bytes,
            started_ts=started_ts,
            error=str(exc),
        )
        return {"status": "error", "error": str(exc), "refs_added": 0, "strings_added": 0, "has_exports": False}

    _set_script_progress(
        project_id,
        script_id,
        status="running",
        stage="persisting",
        progress=90,
        size_bytes=size_bytes,
        started_ts=started_ts,
    )
    limited = bool(res.get("stats", {}).get("limited", False))
    exports_dict = res.get("exports") if isinstance(res.get("exports"), dict) else {}
    dependent_ids: list[str] = []
    with db_session(db_path) as conn:
        counts = persist_analysis_output(
            conn,
            script=script,
            analysis_res=res,
            scope_origin=eff_scope,
            include_subdomains=include_subdomains,
        )
        update_script_analysis(
            conn,
            script_id,
            status="done",
            limited=limited,
            analysis_data={
                **(res.get("stats") or {}),
                "sast_version": SAST_SCHEMA_VERSION,
                "unresolved_sinks": list(res.get("unresolved_sinks") or [])[:30],
                "exports": exports_dict,
            },
            error_text="",
        )
        if allow_dependent_refresh and script.get("source_kind") == "js" and exports_dict:
            dependent_ids = _find_dependent_script_ids(
                conn,
                site_id=script["site_id"],
                target_script_id=script_id,
                target_url=script["url"],
            )
    _set_script_progress(
        project_id,
        script_id,
        status="done",
        stage="done",
        progress=100,
        size_bytes=size_bytes,
        started_ts=started_ts,
        refs_added=counts["refs_added"],
        strings_added=counts["strings_added"],
    )
    for dep_id in dependent_ids:
        analyze_single_script_sync(
            project_store,
            project_id=project_id,
            script_id=dep_id,
            analysis_cfg=analysis_cfg,
            scope_origin=eff_scope,
            include_subdomains=include_subdomains,
            allow_dependent_refresh=False,
        )
    return {"status": "done", "limited": limited, "has_exports": bool(exports_dict), **counts}


async def analyze_single_script_async(
    project_store: ProjectStore,
    *,
    project_id: str,
    script_id: str,
    analysis_cfg: AnalysisConfig,
    scope_origin: str = "",
    include_subdomains: bool = True,
) -> dict[str, Any]:
    return await asyncio.to_thread(
        analyze_single_script_sync,
        project_store,
        project_id=project_id,
        script_id=script_id,
        analysis_cfg=analysis_cfg,
        scope_origin=scope_origin,
        include_subdomains=include_subdomains,
    )


def _toposort_reanalyze_targets(
    raw_targets: list[dict[str, Any]],
) -> tuple[list[tuple[str, str, str]], dict[str, list[str]], dict[str, int]]:
    """Order scripts dependencies-first using Kahn's algorithm on relative ESM imports."""
    by_id: dict[str, dict[str, Any]] = {}
    url_to_ids: dict[tuple[str, str], list[str]] = {}
    ordered_input_ids: list[str] = []

    for item in raw_targets:
        sid = item["id"]
        by_id[sid] = item
        ordered_input_ids.append(sid)
        u_key = (item["site_id"], item["url"].split("#", 1)[0])
        url_to_ids.setdefault(u_key, []).append(sid)

    dependents_of: dict[str, list[str]] = {sid: [] for sid in ordered_input_ids}
    indegree: dict[str, int] = {sid: 0 for sid in ordered_input_ids}
    seen_edges: set[tuple[str, str]] = set()

    for sid in ordered_input_ids:
        item = by_id[sid]
        for imp_url in item["import_urls"]:
            for dep_id in url_to_ids.get((item["site_id"], imp_url), ()):
                if dep_id == sid or (dep_id, sid) in seen_edges:
                    continue
                seen_edges.add((dep_id, sid))
                dependents_of[dep_id].append(sid)
                indegree[sid] += 1

    queue: deque[str] = deque(sid for sid in ordered_input_ids if indegree[sid] == 0)
    ordered_ids: list[str] = []
    visited: set[str] = set()
    while queue:
        cur = queue.popleft()
        if cur in visited:
            continue
        visited.add(cur)
        ordered_ids.append(cur)
        for nxt in dependents_of[cur]:
            indegree[nxt] -= 1
            if indegree[nxt] <= 0 and nxt not in visited:
                queue.append(nxt)

    for sid in ordered_input_ids:
        if sid not in visited:
            ordered_ids.append(sid)

    order_pos = {sid: idx for idx, sid in enumerate(ordered_ids)}
    ordered_tuples = [(sid, by_id[sid]["origin"], by_id[sid]["url"]) for sid in ordered_ids]
    return ordered_tuples, dependents_of, order_pos


def reanalyze_project_or_site_sync(
    project_store: ProjectStore,
    *,
    project_id: str,
    analysis_cfg: AnalysisConfig,
    site_id: str | None = None,
    include_subdomains: bool = True,
) -> dict[str, Any]:
    """Re-analyze all JS/HTML documents in project (or site + same-domain subdomains)."""
    started_ts = time.monotonic()
    db_path = project_store.db_path(project_id)
    with db_session(db_path) as conn:
        target_domain = ""
        if site_id:
            row = conn.execute("SELECT origin FROM chrome_sites WHERE id = ?", (site_id,)).fetchone()
            if not row:
                raise FileNotFoundError(f"Site '{site_id}' not found")
            target_domain = site_domain(host_of(row["origin"]))

        rows = conn.execute(
            """
            SELECT sc.id, sc.site_id, sc.url, sc.source_kind, sc.content, s.origin, s.site_domain
            FROM chrome_scripts sc
            JOIN chrome_sites s ON s.id = sc.site_id
            """
        ).fetchall()
        raw_targets: list[dict[str, Any]] = []
        for r in rows:
            if site_id and str(r["site_domain"]) != target_domain:
                continue
            sc_url = str(r["url"] or "")
            sc_kind = str(r["source_kind"] or "js")
            content = str(r["content"] or "") if sc_kind == "js" else ""
            imp_urls = (
                {_resolve_import_url(sc_url, sp) for sp in _extract_relative_import_specifiers(content)}
                if sc_kind == "js" and content
                else set()
            )
            imp_urls.discard("")
            raw_targets.append(
                {
                    "id": str(r["id"]),
                    "site_id": str(r["site_id"]),
                    "origin": str(r["origin"]),
                    "url": sc_url,
                    "import_urls": imp_urls,
                }
            )

    targets, dependents_of, order_pos = _toposort_reanalyze_targets(raw_targets)
    sites_count = len({origin for _, origin, _ in targets})
    scope_label = "site" if site_id else "project"
    total = len(targets)
    analyzed = 0
    errors = 0
    refs_total = 0
    strings_total = 0

    _set_project_reanalyze_progress(
        project_id,
        status="running" if total > 0 else "done",
        scope=scope_label,
        processed=0,
        total=total,
        analyzed=0,
        errors=0,
        sites_count=sites_count,
        current_url=targets[0][2] if total > 0 else "",
        started_ts=started_ts,
    )

    target_by_id = {sc_id: (sc_origin, sc_url) for sc_id, sc_origin, sc_url in targets}
    cyclic_refresh_ids: list[str] = []
    cyclic_seen: set[str] = set()

    for idx, (sc_id, sc_origin, sc_url) in enumerate(targets):
        _set_project_reanalyze_progress(
            project_id,
            status="running",
            scope=scope_label,
            processed=idx,
            total=total,
            analyzed=analyzed,
            errors=errors,
            sites_count=sites_count,
            current_url=sc_url,
            started_ts=started_ts,
        )
        out = analyze_single_script_sync(
            project_store,
            project_id=project_id,
            script_id=sc_id,
            analysis_cfg=analysis_cfg,
            scope_origin=sc_origin,
            include_subdomains=include_subdomains,
            allow_dependent_refresh=False,
        )
        if out["status"] == "done":
            analyzed += 1
            refs_total += out["refs_added"]
            strings_total += out["strings_added"]
            if out.get("has_exports"):
                for dep_id in dependents_of.get(sc_id, ()):
                    if order_pos.get(dep_id, total) < idx and dep_id not in cyclic_seen:
                        cyclic_seen.add(dep_id)
                        cyclic_refresh_ids.append(dep_id)
        elif out["status"] == "error":
            errors += 1
        _set_project_reanalyze_progress(
            project_id,
            status="running",
            scope=scope_label,
            processed=idx + 1,
            total=total,
            analyzed=analyzed,
            errors=errors,
            sites_count=sites_count,
            current_url=sc_url,
            started_ts=started_ts,
        )

    for dep_id in cyclic_refresh_ids:
        dep_meta = target_by_id.get(dep_id)
        if not dep_meta:
            continue
        analyze_single_script_sync(
            project_store,
            project_id=project_id,
            script_id=dep_id,
            analysis_cfg=analysis_cfg,
            scope_origin=dep_meta[0],
            include_subdomains=include_subdomains,
            allow_dependent_refresh=False,
        )

    _set_project_reanalyze_progress(
        project_id,
        status="done",
        scope=scope_label,
        processed=total,
        total=total,
        analyzed=analyzed,
        errors=errors,
        sites_count=sites_count,
        current_url="",
        started_ts=started_ts,
    )

    return {
        "scripts_processed": total,
        "sites_count": sites_count,
        "analyzed": analyzed,
        "errors": errors,
        "refs_added": refs_total,
        "strings_added": strings_total,
    }
