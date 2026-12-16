"""Chrome extension capture ingestion API routes (HMAC + Origin + ClientDisconnect 499)."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response
from starlette.requests import ClientDisconnect

from ..services.capture_session import SessionNotFoundError, SessionStoppedError
from ..settings import is_loopback_client, is_valid_extension_origin, verify_browser_token

router = APIRouter(prefix="/api/v1/chrome/capture", tags=["capture"])


def _verify_extension_request(request: Request, session_id: str):
    client_host = request.client.host if request.client else None
    if not is_loopback_client(client_host):
        raise HTTPException(status_code=403, detail="Capture API allows loopback clients only")

    origin = request.headers.get("origin")
    if origin and not is_valid_extension_origin(origin):
        raise HTTPException(status_code=403, detail="Invalid extension origin")

    mgr = request.app.state.session_manager
    try:
        sess = mgr.get_session(session_id)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    token = request.headers.get("x-webmap-browser-token")
    if not verify_browser_token(sess.browser_token, token):
        raise HTTPException(status_code=401, detail="Invalid browser capture token")
    return mgr, sess


@router.get("/{session_id}/status")
def capture_status(request: Request, session_id: str) -> dict:
    _, sess = _verify_extension_request(request, session_id)
    return {"session": sess.to_dict(include_token=False)}


@router.post("/{session_id}/record")
async def record_capture(request: Request, session_id: str) -> Any:
    mgr, _ = _verify_extension_request(request, session_id)
    try:
        raw_body = await request.body()
    except ClientDisconnect:
        return Response(status_code=499, content="Client Disconnected")

    if not raw_body:
        raise HTTPException(status_code=400, detail="Empty capture payload")

    try:
        payload = json.loads(raw_body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Payload must be a JSON object")

    try:
        result = await mgr.ingest_record(session_id, payload)
    except SessionStoppedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return result


@router.post("/{session_id}/ws-frame")
async def record_ws_frame(request: Request, session_id: str) -> Any:
    mgr, _ = _verify_extension_request(request, session_id)
    try:
        raw_body = await request.body()
    except ClientDisconnect:
        return Response(status_code=499, content="Client Disconnected")

    if not raw_body:
        raise HTTPException(status_code=400, detail="Empty ws-frame payload")

    try:
        payload = json.loads(raw_body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Payload must be a JSON object")

    try:
        result = await mgr.ingest_ws_frame(session_id, payload)
    except SessionStoppedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return result


@router.post("/{session_id}/page-meta")
async def record_page_meta(request: Request, session_id: str) -> Any:
    mgr, _ = _verify_extension_request(request, session_id)
    try:
        raw_body = await request.body()
    except ClientDisconnect:
        return Response(status_code=499, content="Client Disconnected")

    if not raw_body:
        raise HTTPException(status_code=400, detail="Empty page-meta payload")

    try:
        payload = json.loads(raw_body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Payload must be a JSON object")

    try:
        result = await mgr.ingest_page_meta(session_id, payload)
    except SessionStoppedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return result
