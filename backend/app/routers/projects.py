"""Project lifecycle and export API routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from ..services.report_service import generate_markdown_report
from ..store.page_store import export_menu_map_csv
from ..store.route_store import export_routes, export_routes_csv
from ..store.sqlite_base import db_session

router = APIRouter(prefix="/api/v1/projects", tags=["projects"])


class CreateProjectBody(BaseModel):
    id: str
    name: str | None = None


class UpdateProjectBody(BaseModel):
    new_id: str | None = None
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


@router.patch("/{project_id}")
def update_project(request: Request, project_id: str, body: UpdateProjectBody) -> dict:
    store = request.app.state.project_store
    mgr = request.app.state.session_manager
    clean_new_id = body.new_id.strip() if body.new_id is not None else ""
    wants_rename = bool(clean_new_id and clean_new_id != project_id)
    if wants_rename and mgr.has_busy_session(project_id):
        raise HTTPException(
            status_code=409,
            detail="캡처 또는 분석이 진행 중인 프로젝트의 ID는 변경할 수 없습니다. 먼저 캡처를 중지하세요.",
        )
    try:
        project = store.update_project(project_id, new_id=body.new_id, name=body.name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except FileExistsError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (PermissionError, OSError) as exc:
        raise HTTPException(
            status_code=409,
            detail=f"프로젝트 파일을 변경할 수 없습니다 (다른 프로세스가 사용 중인지 확인하세요): {exc}",
        ) from exc
    if project["id"] != project_id:
        mgr.rename_project_sessions(project_id, project["id"])
    return {"project": project, "previous_id": project_id}


@router.delete("/{project_id}")
def delete_project(request: Request, project_id: str) -> dict:
    store = request.app.state.project_store
    mgr = request.app.state.session_manager
    if mgr.has_busy_session(project_id):
        raise HTTPException(
            status_code=409,
            detail="캡처 또는 분석이 진행 중인 프로젝트는 삭제할 수 없습니다. 먼저 캡처를 중지하세요.",
        )
    try:
        deleted = store.delete_project(project_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (PermissionError, OSError) as exc:
        raise HTTPException(
            status_code=409,
            detail=f"프로젝트 파일을 삭제할 수 없습니다 (다른 프로세스가 사용 중인지 확인하세요): {exc}",
        ) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail="Project not found")
    mgr.remove_project_sessions(project_id)
    return {"deleted": True, "project_id": project_id}


@router.get("/{project_id}/export")
def export_project_routes(
    request: Request,
    project_id: str,
    format: str = Query("json", pattern="^(json|csv|md|menu_csv)$"),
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
        if format == "menu_csv":
            menu_csv = export_menu_map_csv(conn, site_id=site_id)
            return PlainTextResponse(
                menu_csv,
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{project_id}-menu-map.csv"'},
            )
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
