"""Stored sites, routes, scripts, review persistence, and reanalysis API routes."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel

from ..services.reanalyze import (
    get_project_reanalyze_progress,
    get_script_progress,
    reanalyze_project_or_site_sync,
)
from ..store.page_store import (
    clear_site_pages,
    delete_page_route_link,
    delete_pages,
    list_pages_with_routes,
    reorganize_page_triggers,
    update_page_menu_name,
    update_page_route_trigger,
)
from ..store.route_store import (
    build_attack_surface_graph,
    clear_site_captures,
    compare_site_roles,
    compare_site_sessions,
    count_hidden_sites,
    delete_records,
    delete_routes,
    delete_site,
    get_route_detail,
    get_site,
    list_records,
    list_routes,
    list_site_capture_sessions,
    list_site_roles,
    list_sites,
    set_route_hidden,
    set_route_manual_tags,
    set_site_hidden,
    upsert_review,
)
from ..store.script_store import (
    extract_script_context,
    get_script_in_project,
    get_sourcemap_source_in_project,
    list_scripts,
    list_sourcemap_sources,
    list_sourcemaps,
    search_sourcemap_sources,
)
from ..store.sqlite_base import db_session
from ..store.ws_store import list_ws_connections, list_ws_frames

router = APIRouter(prefix="/api/v1/chrome", tags=["sites"])


class HiddenBody(BaseModel):
    hidden: bool


class ReviewBody(BaseModel):
    status: str = "todo"
    priority: str = "normal"
    note: str = ""


class ManualTagsBody(BaseModel):
    manual_tags: list[str] = []


class UpdatePageMenuBody(BaseModel):
    custom_menu_name: str = ""


class DeleteRecordsBody(BaseModel):
    record_ids: list[str] = []


class DeleteRoutesBody(BaseModel):
    route_ids: list[str] = []


class DeletePagesBody(BaseModel):
    page_ids: list[str] = []


class UpdatePageRouteTriggerBody(BaseModel):
    trigger_label: str = ""


class ReorganizePageTriggersBody(BaseModel):
    source_triggers: list[str] = []
    target_parent: str | None = None
    rename_to: str | None = None


def _resolve_db_path(request: Request, project_id: str):
    store = request.app.state.project_store
    try:
        db_path = store.db_path(project_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not db_path.is_file():
        raise HTTPException(status_code=404, detail=f"Project '{project_id}' not found")
    return db_path


@router.get("/sites")
def get_sites(
    request: Request,
    project_id: str = Query("default"),
    include_hidden: bool = Query(False),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        sites = list_sites(conn, include_hidden=include_hidden)
        hidden_cnt = count_hidden_sites(conn)
    return {"project_id": project_id, "sites": sites, "hidden_site_count": hidden_cnt}


@router.patch("/sites/{site_id}/hidden")
def patch_site_hidden(
    request: Request,
    site_id: str,
    body: HiddenBody,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        if not set_site_hidden(conn, site_id, body.hidden):
            raise HTTPException(status_code=404, detail="Site not found")
    return {"site_id": site_id, "hidden": body.hidden}


@router.delete("/sites/{site_id}")
def delete_site_route(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        if not delete_site(conn, site_id):
            raise HTTPException(status_code=404, detail="Site not found")
    return {"deleted": site_id}


@router.get("/sites/{site_id}/routes")
def get_site_routes(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
    source: str = Query("all"),
    method: str = Query(""),
    search: str = Query(""),
    include_hidden: bool = Query(False),
    hide_vendor: bool = Query(False),
    tag: str = Query(""),
    review_status: str = Query(""),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        routes = list_routes(
            conn,
            site_id,
            source_filter=source,
            method=method,
            search=search,
            include_hidden=include_hidden,
            hide_vendor=hide_vendor,
            tag=tag,
            review_status=review_status,
        )
    return {"site": site, "routes": routes}


@router.get("/sites/{site_id}/routes/{route_id}")
def get_site_route_detail(
    request: Request,
    site_id: str,
    route_id: str,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        detail = get_route_detail(conn, site_id, route_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Route not found")
    return detail


@router.patch("/sites/{site_id}/routes/{route_id}/hidden")
def patch_route_hidden(
    request: Request,
    site_id: str,
    route_id: str,
    body: HiddenBody,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        ok = set_route_hidden(conn, site_id, route_id, body.hidden)
    if not ok:
        raise HTTPException(status_code=404, detail="Route not found")
    return {"route_id": route_id, "hidden": body.hidden}


@router.delete("/sites/{site_id}/routes/{route_id}")
def delete_single_site_route(
    request: Request,
    site_id: str,
    route_id: str,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        res = delete_routes(conn, site_id, [route_id])
    if res["deleted_routes"] == 0:
        raise HTTPException(status_code=404, detail="Route not found")
    return {"deleted": route_id, **res}


@router.post("/sites/{site_id}/routes/delete")
def delete_site_routes_batch(
    request: Request,
    site_id: str,
    body: DeleteRoutesBody,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        if not get_site(conn, site_id):
            raise HTTPException(status_code=404, detail="Site not found")
        res = delete_routes(conn, site_id, body.route_ids)
    return {"site_id": site_id, **res}


@router.put("/sites/{site_id}/routes/{route_id}/review")
def put_route_review(
    request: Request,
    site_id: str,
    route_id: str,
    body: ReviewBody,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        review = upsert_review(
            conn,
            site_id,
            route_id,
            status=body.status,
            priority=body.priority,
            note=body.note,
        )
    if not review:
        raise HTTPException(status_code=404, detail="Route not found")
    return {"review": review}


@router.put("/sites/{site_id}/routes/{route_id}/tags")
def put_route_manual_tags(
    request: Request,
    site_id: str,
    route_id: str,
    body: ManualTagsBody,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        res = set_route_manual_tags(conn, site_id, route_id, body.manual_tags)
    if not res:
        raise HTTPException(status_code=404, detail="Route not found")
    return res


def _resolve_script_live_state(
    project_id: str,
    script_id: str,
    db_status: str,
) -> tuple[str, str, int, float | None]:
    prog = get_script_progress(project_id, script_id)
    if prog and not (db_status in ("done", "error") and prog["status"] not in ("done", "error")):
        return (
            prog["status"],
            prog["stage"],
            int(prog["progress"]),
            prog["elapsed_sec"],
        )
    if db_status == "done":
        return "done", "done", 100, (prog["elapsed_sec"] if prog else None)
    if db_status == "error":
        return "error", "error", 100, (prog["elapsed_sec"] if prog else None)
    if db_status == "running":
        return "running", "parsing", 25, None
    return "pending", "pending", 5, None


@router.get("/sites/{site_id}/records")
def get_site_records(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
    limit: int = Query(500, ge=1, le=2000),
    offset: int = Query(0, ge=0),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        records = list_records(conn, site_id, limit=limit, offset=offset)
        scripts = list_scripts(conn, site_id)

    for rec in records:
        sc_id = rec.get("script_id") or ""
        db_st = rec.get("analysis_status") or ""
        if sc_id and db_st:
            eff_st, eff_stage, eff_pct, eff_elapsed = _resolve_script_live_state(
                project_id, sc_id, db_st
            )
            rec["analysis_status"] = eff_st
            rec["analysis_stage"] = eff_stage
            rec["analysis_progress"] = eff_pct
            rec["analysis_elapsed_sec"] = eff_elapsed
        else:
            rec["analysis_stage"] = ""
            rec["analysis_progress"] = None
            rec["analysis_elapsed_sec"] = None

    done_cnt = 0
    running_cnt = 0
    pending_cnt = 0
    error_cnt = 0
    pct_sum = 0
    active_items: list[dict] = []
    for sc in scripts:
        eff_st, eff_stage, eff_pct, eff_elapsed = _resolve_script_live_state(
            project_id, str(sc["id"]), str(sc.get("analysis_status") or "pending")
        )
        pct_sum += eff_pct
        if eff_st == "done":
            done_cnt += 1
        elif eff_st == "error":
            error_cnt += 1
        elif eff_st == "running":
            running_cnt += 1
            active_items.append(
                {
                    "script_id": sc["id"],
                    "path": sc["path"],
                    "url": sc["url"],
                    "size_bytes": sc["size_bytes"],
                    "status": eff_st,
                    "stage": eff_stage,
                    "progress": eff_pct,
                    "elapsed_sec": eff_elapsed,
                }
            )
        else:
            pending_cnt += 1
            active_items.append(
                {
                    "script_id": sc["id"],
                    "path": sc["path"],
                    "url": sc["url"],
                    "size_bytes": sc["size_bytes"],
                    "status": eff_st,
                    "stage": eff_stage,
                    "progress": eff_pct,
                    "elapsed_sec": eff_elapsed,
                }
            )

    active_items.sort(key=lambda item: (0 if item["status"] == "running" else 1, -int(item["size_bytes"] or 0)))
    total_scripts = len(scripts)
    overall_pct = int(round(pct_sum / total_scripts)) if total_scripts > 0 else 100
    analysis_summary = {
        "total_scripts": total_scripts,
        "done": done_cnt,
        "running": running_cnt,
        "pending": pending_cnt,
        "error": error_cnt,
        "overall_percent": overall_pct,
        "active_items": active_items[:5],
    }
    return {"site": site, "records": records, "analysis_summary": analysis_summary}


@router.get("/sites/{site_id}/sessions")
def get_site_capture_sessions(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        sessions = list_site_capture_sessions(conn, site_id)
    return {"site": site, "sessions": sessions}


@router.get("/sites/{site_id}/sessions/diff")
def get_site_sessions_diff(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
    session_a: str = Query(...),
    session_b: str = Query(...),
) -> dict:
    if not session_a.strip() or not session_b.strip():
        raise HTTPException(status_code=400, detail="session_a and session_b are required")
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        diff = compare_site_sessions(conn, site_id, session_a.strip(), session_b.strip())
    return diff


@router.get("/sites/{site_id}/roles")
def get_site_roles(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        roles = list_site_roles(conn, site_id)
    return {"site_id": site_id, "site": site, "roles": roles}


@router.get("/sites/{site_id}/roles/diff")
def get_site_roles_diff(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
    role_a: str = Query(...),
    role_b: str = Query(...),
) -> dict:
    clean_a = role_a.strip()
    clean_b = role_b.strip()
    if not clean_a or not clean_b:
        raise HTTPException(status_code=400, detail="role_a and role_b are required")
    if clean_a == clean_b:
        raise HTTPException(status_code=400, detail="role_a and role_b must be different")
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        diff = compare_site_roles(conn, site_id, clean_a, clean_b)
    return diff


@router.get("/sites/{site_id}/scripts")
def get_site_scripts(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        scripts = list_scripts(conn, site_id=site_id)
    return {"site": site, "scripts": scripts}


@router.get("/scripts/{script_id}")
def get_project_script(
    request: Request,
    script_id: str,
    project_id: str = Query("default"),
) -> dict:
    """Retrieve script/HTML source within the project boundary (supports cross-subdomain jump)."""
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        script = get_script_in_project(conn, script_id)
    if not script:
        raise HTTPException(status_code=404, detail="Script not found in project")
    return {"script": script}


@router.get("/scripts/{script_id}/context")
def get_project_script_context(
    request: Request,
    script_id: str,
    project_id: str = Query("default"),
    line: int = Query(1, ge=1),
    start_offset: int = Query(0, ge=0),
    end_offset: int = Query(0, ge=0),
    radius: int = Query(15, ge=1, le=50),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        script = get_script_in_project(conn, script_id)
    if not script:
        raise HTTPException(status_code=404, detail="Script not found in project")
    return extract_script_context(
        script,
        line=line,
        start_offset=start_offset,
        end_offset=end_offset,
        radius=radius,
    )


@router.post("/sites/{site_id}/reanalyze")
async def reanalyze_site(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
) -> dict:
    _resolve_db_path(request, project_id)
    store = request.app.state.project_store
    cfg = request.app.state.config.analysis
    try:
        summary = await asyncio.to_thread(
            reanalyze_project_or_site_sync,
            store,
            project_id=project_id,
            analysis_cfg=cfg,
            site_id=site_id,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"site_id": site_id, "summary": summary}


@router.post("/reanalyze")
async def reanalyze_project(
    request: Request,
    project_id: str = Query("default"),
) -> dict:
    _resolve_db_path(request, project_id)
    store = request.app.state.project_store
    cfg = request.app.state.config.analysis
    summary = await asyncio.to_thread(
        reanalyze_project_or_site_sync,
        store,
        project_id=project_id,
        analysis_cfg=cfg,
        site_id=None,
    )
    return {"project_id": project_id, "summary": summary}


@router.get("/reanalyze/status")
def get_reanalyze_status(
    request: Request,
    project_id: str = Query("default"),
) -> dict:
    _resolve_db_path(request, project_id)
    return {"project_id": project_id, "progress": get_project_reanalyze_progress(project_id)}


@router.get("/sites/{site_id}/sourcemaps")
def get_site_sourcemaps(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        sourcemaps = list_sourcemaps(conn, site_id)
    return {"site": site, "sourcemaps": sourcemaps}


@router.get("/sourcemaps/{sourcemap_id}/sources")
def get_sourcemap_sources(
    request: Request,
    sourcemap_id: str,
    project_id: str = Query("default"),
    include_node_modules: bool = Query(False),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        sources = list_sourcemap_sources(
            conn, sourcemap_id, include_node_modules=include_node_modules
        )
    return {"sourcemap_id": sourcemap_id, "sources": sources}


@router.get("/sourcemaps/source/{source_id}")
def get_sourcemap_source_detail(
    request: Request,
    source_id: str,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        source = get_sourcemap_source_in_project(conn, source_id)
    if not source:
        raise HTTPException(status_code=404, detail="Source map entry not found in project")
    return {"source": source}


@router.get("/sites/{site_id}/sourcemaps/search")
def search_site_sourcemaps(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
    q: str = Query(""),
    include_node_modules: bool = Query(False),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        matches = search_sourcemap_sources(
            conn, site_id, q, include_node_modules=include_node_modules
        )
    return {"query": q, "matches": matches}


@router.get("/sites/{site_id}/ws-frames")
def get_site_ws_frames(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
    connection_id: str = Query(""),
    protocol: str = Query(""),
    direction: str = Query(""),
    search: str = Query(""),
    limit: int = Query(500, ge=1, le=2000),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        connections = list_ws_connections(conn, site_id)
        frames = list_ws_frames(
            conn,
            site_id,
            connection_id=connection_id,
            protocol=protocol,
            direction=direction,
            search=search,
            limit=limit,
        )
    return {"site": site, "connections": connections, "frames": frames}


@router.get("/sites/{site_id}/graph")
def get_site_graph(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
    mode: str = Query("js_surface", pattern="^(js_surface|screen_flow)$"),
    all_sites: bool = Query(True),
    include_string: bool = Query(False),
    include_vendor: bool = Query(False),
    high_risk_only: bool = Query(False),
    include_param_links: bool = Query(True),
    include_findings: bool = Query(True),
    max_nodes: int = Query(250, ge=20, le=400),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        try:
            graph = build_attack_surface_graph(
                conn,
                site_id=site_id,
                mode=mode,
                all_sites=all_sites,
                include_string=include_string,
                include_vendor=include_vendor,
                high_risk_only=high_risk_only,
                include_param_links=include_param_links,
                include_findings=include_findings,
                max_nodes=max_nodes,
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"site_id": site_id, **graph}


@router.get("/sites/{site_id}/pages")
def get_site_pages(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
    all_sites: bool = Query(True),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        pages = list_pages_with_routes(conn, site_id=site_id, all_sites=all_sites)
    return {"site_id": site_id, "pages": pages}


@router.post("/sites/{site_id}/records/delete")
def delete_site_records_batch(
    request: Request,
    site_id: str,
    body: DeleteRecordsBody,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        if not get_site(conn, site_id):
            raise HTTPException(status_code=404, detail="Site not found")
        counts = delete_records(conn, site_id, body.record_ids)
    return {"site_id": site_id, **counts}


@router.delete("/sites/{site_id}/records")
def delete_all_site_records(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        if not get_site(conn, site_id):
            raise HTTPException(status_code=404, detail="Site not found")
        counts = clear_site_captures(conn, site_id)
    return {"site_id": site_id, **counts}


@router.patch("/pages/{page_id}")
def patch_page_menu_name(
    request: Request,
    page_id: str,
    body: UpdatePageMenuBody,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        updated = update_page_menu_name(conn, page_id, body.custom_menu_name)
    if not updated:
        raise HTTPException(status_code=404, detail="Page not found")
    return {"page": updated}


@router.delete("/pages/{page_id}")
def delete_single_page(
    request: Request,
    page_id: str,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        res = delete_pages(conn, [page_id])
    if res["deleted_pages"] == 0:
        raise HTTPException(status_code=404, detail="Page not found")
    return {"deleted": page_id, **res}


@router.post("/sites/{site_id}/pages/delete")
def delete_site_pages_batch(
    request: Request,
    site_id: str,
    body: DeletePagesBody,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        if not get_site(conn, site_id):
            raise HTTPException(status_code=404, detail="Site not found")
        res = delete_pages(conn, body.page_ids)
    return {"site_id": site_id, **res}


@router.delete("/sites/{site_id}/pages")
def delete_all_site_pages(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        if not get_site(conn, site_id):
            raise HTTPException(status_code=404, detail="Site not found")
        res = clear_site_pages(conn, site_id)
    return {"site_id": site_id, **res}


@router.post("/pages/{page_id}/triggers/reorganize")
def post_reorganize_page_triggers(
    request: Request,
    page_id: str,
    body: ReorganizePageTriggersBody,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        exists = conn.execute("SELECT 1 FROM chrome_pages WHERE id = ?", (page_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Page not found")
        res = reorganize_page_triggers(
            conn,
            page_id,
            source_triggers=body.source_triggers,
            target_parent=body.target_parent,
            rename_to=body.rename_to,
        )
    return {"page_id": page_id, **res}


@router.patch("/page-routes/{link_id}")
def patch_page_route_trigger_label(
    request: Request,
    link_id: str,
    body: UpdatePageRouteTriggerBody,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        updated = update_page_route_trigger(conn, link_id, body.trigger_label)
    if not updated:
        raise HTTPException(status_code=404, detail="Page route link not found")
    return {"link": updated}


@router.delete("/page-routes/{link_id}")
def delete_single_page_route_link(
    request: Request,
    link_id: str,
    project_id: str = Query("default"),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        deleted = delete_page_route_link(conn, link_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Page route link not found")
    return {"deleted": link_id}
