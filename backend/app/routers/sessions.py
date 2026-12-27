"""Capture session management API routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel

from ..services.capture_session import SessionNotFoundError, SessionStoppedError

router = APIRouter(prefix="/api/v1/chrome/sessions", tags=["sessions"])


class CreateSessionBody(BaseModel):
    project_id: str = "default"
    scope_origin: str
    include_subdomains: bool = True
    role_label: str = ""


class UpdateSessionRoleBody(BaseModel):
    role_label: str = ""


@router.post("")
def create_session(request: Request, body: CreateSessionBody) -> dict:
    mgr = request.app.state.session_manager
    try:
        sess = mgr.create_session(
            project_id=body.project_id,
            scope_origin=body.scope_origin,
            include_subdomains=body.include_subdomains,
            role_label=body.role_label,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"session": sess.to_dict(include_token=True)}


@router.get("")
def list_sessions(request: Request, project_id: str | None = Query(None)) -> dict:
    mgr = request.app.state.session_manager
    return {"sessions": mgr.list_sessions(project_id=project_id)}


@router.get("/{session_id}")
def get_session(request: Request, session_id: str) -> dict:
    mgr = request.app.state.session_manager
    try:
        sess = mgr.get_session(session_id)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"session": sess.to_dict(include_token=False)}


@router.post("/{session_id}/role")
def update_session_role(request: Request, session_id: str, body: UpdateSessionRoleBody) -> dict:
    mgr = request.app.state.session_manager
    try:
        sess = mgr.set_session_role(session_id, body.role_label)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SessionStoppedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"session": sess.to_dict(include_token=False)}


@router.post("/{session_id}/pause")
def pause_session(request: Request, session_id: str) -> dict:
    mgr = request.app.state.session_manager
    try:
        sess = mgr.pause_session(session_id)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SessionStoppedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"session": sess.to_dict(include_token=False)}


@router.post("/{session_id}/resume")
def resume_session(request: Request, session_id: str) -> dict:
    mgr = request.app.state.session_manager
    try:
        sess = mgr.resume_session(session_id)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SessionStoppedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"session": sess.to_dict(include_token=False)}


@router.post("/{session_id}/stop")
async def stop_session(request: Request, session_id: str) -> dict:
    mgr = request.app.state.session_manager
    try:
        sess = await mgr.stop_session(session_id)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"session": sess.to_dict(include_token=False)}


@router.post("/{session_id}/flush")
async def flush_session(request: Request, session_id: str) -> dict:
    mgr = request.app.state.session_manager
    try:
        await mgr.flush_session(session_id)
        sess = mgr.get_session(session_id)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"session": sess.to_dict(include_token=False)}
