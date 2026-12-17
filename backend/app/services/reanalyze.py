"""Full reanalysis orchestration for stored JS and HTML documents."""

from __future__ import annotations

import asyncio
import math
import threading
import time
from typing import Any
from urllib.parse import urlsplit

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
        html_page_id = upsert_page(
            conn,
            site_id=source_site_id,
            page_path=normalize_page_path(page_url),
            sample_url=page_url,
            menu_name=html_heading or html_title,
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


def analyze_single_script_sync(
    project_store: ProjectStore,
    *,
    project_id: str,
    script_id: str,
    analysis_cfg: AnalysisConfig,
    scope_origin: str = "",
    include_subdomains: bool = True,
) -> dict[str, Any]:
    """Run static analyzer on one stored script/HTML document and persist results."""
    db_path = project_store.db_path(project_id)
    started_ts = time.monotonic()
    with db_session(db_path) as conn:
        script = get_script_in_project(conn, script_id)
        if not script:
            return {"status": "missing", "refs_added": 0, "strings_added": 0}
        eff_scope = scope_origin or script["origin"]
        known_prefixes = collect_known_http_prefixes(conn, site_domain(host_of(eff_scope)))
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
        return {"status": "error", "error": str(exc), "refs_added": 0, "strings_added": 0}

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
            },
            error_text="",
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
    return {"status": "done", "limited": limited, **counts}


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
        if site_id:
            row = conn.execute("SELECT origin FROM chrome_sites WHERE id = ?", (site_id,)).fetchone()
            if not row:
                raise FileNotFoundError(f"Site '{site_id}' not found")
            target_domain = site_domain(host_of(row["origin"]))
            rows = conn.execute(
                """
                SELECT sc.id, sc.url, s.origin, s.site_domain
                FROM chrome_scripts sc
                JOIN chrome_sites s ON s.id = sc.site_id
                """
            ).fetchall()
            targets = [
                (str(r["id"]), str(r["origin"]), str(r["url"] or ""))
                for r in rows
                if str(r["site_domain"]) == target_domain
            ]
        else:
            rows = conn.execute(
                """
                SELECT sc.id, sc.url, s.origin
                FROM chrome_scripts sc
                JOIN chrome_sites s ON s.id = sc.site_id
                """
            ).fetchall()
            targets = [(str(r["id"]), str(r["origin"]), str(r["url"] or "")) for r in rows]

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
        )
        if out["status"] == "done":
            analyzed += 1
            refs_total += out["refs_added"]
            strings_total += out["strings_added"]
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
