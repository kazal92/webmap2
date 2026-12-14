"""Project lifecycle and export API routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from ..services.report_service import generate_markdown_report
from ..store.route_store import export_routes, export_routes_csv
from ..store.sqlite_base import db_session

router = APIRouter(prefix="/api/v1/projects", tags=["projects"])


class CreateProjectBody(BaseModel):
    id: str
    name: str | None = None


@router.get("")
def list_projects(request: Request) -> dict:
    store = request.app.state.project_store
    return {"projects": store.list_projects()}


@router.post("")
def create_project(request: Request, body: CreateProjectBody) -> dict:
    store = request.app.state.project_store
    try:
        project = store.create_project(body.id, body.name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"project": project}


@router.delete("/{project_id}")
def delete_project(request: Request, project_id: str) -> dict:
    store = request.app.state.project_store
    try:
        deleted = store.delete_project(project_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail="Project not found")
    return {"deleted": True, "project_id": project_id}


@router.get("/{project_id}/export")
def export_project_routes(
    request: Request,
    project_id: str,
    format: str = Query("json", pattern="^(json|csv|md)$"),
    site_id: str | None = Query(None),
    scope: str = Query("all", pattern="^(all|priority|reviewed)$"),
    include_audit: bool = Query(True),
    include_http: bool = Query(True),
    mask_sensitive: bool = Query(True),
    include_vendor: bool = Query(False),
):
    store = request.app.state.project_store
    try:
        db_path = store.db_path(project_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not db_path.is_file():
        raise HTTPException(status_code=404, detail="Project not found")

    with db_session(db_path) as conn:
        if format == "csv":
            csv_text = export_routes_csv(conn, site_id=site_id)
            return PlainTextResponse(
                csv_text,
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{project_id}-routes.csv"'},
            )
        if format == "md":
            try:
                report = generate_markdown_report(
                    conn,
                    project_id=project_id,
                    site_id=site_id,
                    scope=scope,
                    include_audit=include_audit,
                    include_http_samples=include_http,
                    mask_sensitive=mask_sensitive,
                    include_vendor=include_vendor,
                )
            except FileNotFoundError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            return PlainTextResponse(
                report["markdown"],
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{project_id}-report.md"'},
            )
        return {"project_id": project_id, "routes": export_routes(conn, site_id=site_id)}


@router.get("/{project_id}/report/preview")
def preview_project_report(
    request: Request,
    project_id: str,
    site_id: str | None = Query(None),
    scope: str = Query("priority", pattern="^(all|priority|reviewed)$"),
    include_audit: bool = Query(True),
    include_http: bool = Query(True),
    mask_sensitive: bool = Query(True),
    include_vendor: bool = Query(False),
) -> dict:
    store = request.app.state.project_store
    try:
        db_path = store.db_path(project_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not db_path.is_file():
        raise HTTPException(status_code=404, detail="Project not found")

    with db_session(db_path) as conn:
        try:
            report = generate_markdown_report(
                conn,
                project_id=project_id,
                site_id=site_id,
                scope=scope,
                include_audit=include_audit,
                include_http_samples=include_http,
                mask_sensitive=mask_sensitive,
                include_vendor=include_vendor,
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"project_id": project_id, **report}
