"""Passive security audit API routes."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel

from ..analyzers.betterleaks import find_betterleaks_binary
from ..analyzers.http_privacy import presidio_available
from ..services.audit_service import run_site_audit_sync, run_target_audit_sync
from ..store.audit_store import list_audit_targets, list_findings, set_finding_triage, summarize_findings
from ..store.route_store import get_site
from ..store.sqlite_base import db_session

router = APIRouter(prefix="/api/v1/chrome", tags=["audit"])


def _resolve_db_path(request: Request, project_id: str):
    store = request.app.state.project_store
    try:
        db_path = store.db_path(project_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not db_path.is_file():
        raise HTTPException(status_code=404, detail=f"Project '{project_id}' not found")
    return db_path


@router.post("/sites/{site_id}/audit/run")
async def run_site_audit(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
) -> dict:
    _resolve_db_path(request, project_id)
    store = request.app.state.project_store
    cfg = request.app.state.config.analysis
    try:
        result = await asyncio.to_thread(
            run_site_audit_sync,
            store,
            project_id=project_id,
            site_id=site_id,
            analysis_cfg=cfg,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return result


class RunTargetAuditBody(BaseModel):
    target_kind: str
    target_id: str
    linked_script_id: str = ""
    linked_record_id: str = ""


@router.post("/sites/{site_id}/audit/target")
async def run_target_audit(
    request: Request,
    site_id: str,
    body: RunTargetAuditBody,
    project_id: str = Query("default"),
) -> dict:
    _resolve_db_path(request, project_id)
    store = request.app.state.project_store
    cfg = request.app.state.config.analysis
    try:
        result = await asyncio.to_thread(
            run_target_audit_sync,
            store,
            project_id=project_id,
            site_id=site_id,
            target_kind=body.target_kind,
            target_id=body.target_id,
            linked_script_id=body.linked_script_id,
            linked_record_id=body.linked_record_id,
            analysis_cfg=cfg,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return result


class AuditTriageBody(BaseModel):
    status: str
    note: str | None = None


@router.get("/sites/{site_id}/audit")
def get_site_audit(
    request: Request,
    site_id: str,
    project_id: str = Query("default"),
    category: str = Query("all"),
    severity: str = Query("all"),
    search: str = Query(""),
    include_vendor: bool = Query(False),
    include_ignored: bool = Query(False),
    triage_status: str = Query(""),
    limit: int = Query(500, ge=1, le=2000),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        findings = list_findings(
            conn,
            site_id,
            category=category,
            severity=severity,
            search=search,
            include_vendor=include_vendor,
            include_ignored=include_ignored,
            triage_status=triage_status,
            limit=limit,
        )
        summary = summarize_findings(
            conn,
            site_id,
            include_vendor=include_vendor,
            include_ignored=False,
        )
        target_info = list_audit_targets(conn, site_id, include_vendor=include_vendor)

    return {
        "site": site,
        "findings": findings,
        "summary": summary,
        "targets": target_info["targets"],
        "coverage": target_info["coverage"],
        "engines": {
            "pii": "presidio+builtin" if presidio_available() else "builtin",
            "secret": "betterleaks" if find_betterleaks_binary() else "builtin",
            "sast": "babel-ast",
            "http": "builtin",
        },
    }


@router.put("/sites/{site_id}/audit/{finding_id}/triage")
def put_audit_finding_triage(
    request: Request,
    site_id: str,
    finding_id: str,
    body: AuditTriageBody,
    project_id: str = Query("default"),
    include_vendor: bool = Query(False),
) -> dict:
    db_path = _resolve_db_path(request, project_id)
    with db_session(db_path) as conn:
        try:
            triage = set_finding_triage(
                conn,
                site_id,
                finding_id,
                status=body.status,
                note=body.note,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not triage:
            raise HTTPException(status_code=404, detail="Audit finding not found")
        summary = summarize_findings(
            conn,
            site_id,
            include_vendor=include_vendor,
            include_ignored=False,
        )
    return {"triage": triage, "summary": summary}
