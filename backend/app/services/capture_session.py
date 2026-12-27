"""Capture session state machine, ingestion pipeline, and background analysis queue."""

from __future__ import annotations

import asyncio
import hashlib
import secrets
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from ..analyzers.graphql import extract_graphql_operations, parse_sse_frames
from ..analyzers.resources import is_pure_static_js_route, is_static_asset_path, is_vendor_script
from ..analyzers.route_catalog import (
    classify_document_kind,
    extract_http_params,
    normalize_path_template,
)
from ..analyzers.sourcemap import extract_inline_sourcemap, parse_sourcemap_json
from ..launcher_config import AnalysisConfig
from ..settings import http_origin_of, in_capture_scope, normalize_origin, origin_of
from ..store.page_store import link_page_route, normalize_page_path, upsert_page
from ..store.project_store import ProjectStore
from ..store.route_store import ensure_site, insert_record, sanitize_role_label, upsert_route
from ..store.script_store import upsert_sourcemap, upsert_script
from ..store.sqlite_base import db_session, utc_now_iso
from ..store.ws_store import insert_ws_frame
from .reanalyze import analyze_single_script_async


class SessionNotFoundError(KeyError):
    pass


class SessionStoppedError(RuntimeError):
    pass


@dataclass
class CaptureSession:
    id: str
    project_id: str
    scope_origin: str
    include_subdomains: bool
    browser_token: str
    role_label: str = ""
    status: str = "active"  # active | paused | stopped
    created_at: str = field(default_factory=utc_now_iso)
    paused_at: str | None = None
    stopped_at: str | None = None
    captured: int = 0
    deduped: int = 0
    skipped_scope: int = 0
    skipped_static: int = 0
    queued_scripts: int = 0
    analyzed_scripts: int = 0
    analysis_errors: int = 0
    sourcemaps_captured: int = 0
    ws_frames: int = 0
    seq_counter: int = 0
    tasks: set[asyncio.Task[Any]] = field(default_factory=set)

    def to_dict(self, *, include_token: bool = False) -> dict[str, Any]:
        pending = sum(1 for t in self.tasks if not t.done())
        data: dict[str, Any] = {
            "id": self.id,
            "project_id": self.project_id,
            "scope_origin": self.scope_origin,
            "include_subdomains": self.include_subdomains,
            "role_label": self.role_label,
            "status": self.status,
            "created_at": self.created_at,
            "paused_at": self.paused_at,
            "stopped_at": self.stopped_at,
            "counters": {
                "captured": self.captured,
                "deduped": self.deduped,
                "skipped_scope": self.skipped_scope,
                "skipped_static": self.skipped_static,
                "queued_scripts": self.queued_scripts,
                "pending_analysis": pending,
                "analyzed_scripts": self.analyzed_scripts,
                "analysis_errors": self.analysis_errors,
                "sourcemaps_captured": self.sourcemaps_captured,
                "ws_frames": self.ws_frames,
            },
        }
        if include_token:
            data["browser_token"] = self.browser_token
        return data


class CaptureSessionManager:
    """Manages active/paused/stopped capture sessions and background analysis tasks."""

    def __init__(self, project_store: ProjectStore, analysis_cfg: AnalysisConfig) -> None:
        self.project_store = project_store
        self.analysis_cfg = analysis_cfg
        self._sessions: dict[str, CaptureSession] = {}

    def create_session(
        self,
        *,
        project_id: str,
        scope_origin: str,
        include_subdomains: bool = True,
        role_label: str = "",
    ) -> CaptureSession:
        norm_scope = normalize_origin(scope_origin)
        if not norm_scope:
            raise ValueError("scope_origin must be a valid http:// or https:// origin")
        self.project_store.ensure_project(project_id)
        sid = uuid.uuid4().hex[:16]
        token = secrets.token_hex(32)
        sess = CaptureSession(
            id=sid,
            project_id=project_id,
            scope_origin=norm_scope,
            include_subdomains=bool(include_subdomains),
            browser_token=token,
            role_label=sanitize_role_label(role_label),
        )
        self._sessions[sid] = sess
        return sess

    def set_session_role(self, session_id: str, role_label: str) -> CaptureSession:
        sess = self.get_session(session_id)
        if sess.status == "stopped":
            raise SessionStoppedError("Cannot update role of a stopped session")
        sess.role_label = sanitize_role_label(role_label)
        return sess

    def get_session(self, session_id: str) -> CaptureSession:
        sess = self._sessions.get(session_id)
        if not sess:
            raise SessionNotFoundError(f"Capture session '{session_id}' not found")
        return sess

    def list_sessions(self, project_id: str | None = None) -> list[dict[str, Any]]:
        items = list(self._sessions.values())
        if project_id:
            items = [s for s in items if s.project_id == project_id]
        items.sort(key=lambda s: s.created_at, reverse=True)
        return [s.to_dict(include_token=False) for s in items]

    def has_busy_session(self, project_id: str) -> bool:
        """Return True if project has active/paused sessions or pending background tasks."""
        for sess in self._sessions.values():
            if sess.project_id != project_id:
                continue
            if sess.status in {"active", "paused"}:
                return True
            if any(not t.done() for t in sess.tasks):
                return True
        return False

    def rename_project_sessions(self, old_id: str, new_id: str) -> None:
        """Update session project_id references after a project ID rename."""
        for sess in self._sessions.values():
            if sess.project_id == old_id:
                sess.project_id = new_id

    def remove_project_sessions(self, project_id: str) -> None:
        """Discard stopped/idle session records belonging to a deleted project."""
        to_remove = [
            sid for sid, sess in self._sessions.items() if sess.project_id == project_id
        ]
        for sid in to_remove:
            self._sessions.pop(sid, None)

    def pause_session(self, session_id: str) -> CaptureSession:
        sess = self.get_session(session_id)
        if sess.status == "stopped":
            raise SessionStoppedError("Cannot pause a stopped session")
        sess.status = "paused"
        sess.paused_at = utc_now_iso()
        return sess

    def resume_session(self, session_id: str) -> CaptureSession:
        sess = self.get_session(session_id)
        if sess.status == "stopped":
            raise SessionStoppedError("Cannot resume a stopped session")
        sess.status = "active"
        sess.paused_at = None
        return sess

    async def stop_session(self, session_id: str) -> CaptureSession:
        sess = self.get_session(session_id)
        sess.status = "stopped"
        sess.stopped_at = utc_now_iso()
        await self.flush_session(session_id)
        return sess

    async def flush_session(self, session_id: str) -> None:
        sess = self.get_session(session_id)
        pending = [t for t in sess.tasks if not t.done()]
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        sess.tasks = {t for t in sess.tasks if not t.done()}

    def _header_value(self, headers: dict[str, Any], name: str) -> str:
        target = name.lower()
        for k, v in headers.items():
            if str(k).lower() == target:
                if isinstance(v, list):
                    return ", ".join(str(x) for x in v)
                return str(v)
        return ""

    async def ingest_record(self, session_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        sess = self.get_session(session_id)
        if sess.status == "stopped":
            raise SessionStoppedError("Session is stopped")
        if sess.status == "paused":
            return {"accepted": False, "reason": "paused"}

        raw_url = str(payload.get("url") or "").strip()
        if not raw_url:
            raise ValueError("Missing record url")

        if not in_capture_scope(raw_url, sess.scope_origin, sess.include_subdomains):
            sess.skipped_scope += 1
            return {"accepted": False, "reason": "out_of_scope"}

        target_origin = origin_of(raw_url)
        parsed = urlsplit(raw_url)
        path = parsed.path or "/"
        method = str(payload.get("method") or "GET").upper()

        req_headers = payload.get("request_headers") or {}
        wire_headers = payload.get("wire_request_headers") or req_headers
        resp_headers = payload.get("response_headers") or {}
        req_body = str(payload.get("request_body") or "")
        resp_body = str(payload.get("response_body") or "")
        mime_type = str(
            payload.get("mime_type") or self._header_value(resp_headers, "content-type") or ""
        ).split(";", 1)[0].strip()

        is_map_path = path.lower().endswith(".map")
        max_bytes = max(self.analysis_cfg.max_body_bytes, 20 * 1024 * 1024) if is_map_path else self.analysis_cfg.max_body_bytes
        body_truncated = False
        if len(resp_body.encode("utf-8", errors="replace")) > max_bytes:
            resp_body = resp_body[: max_bytes // 2]
            body_truncated = True

        doc_kind = classify_document_kind(raw_url, mime_type, resp_body)
        if doc_kind is None and is_static_asset_path(path):
            sess.skipped_static += 1
            return {"accepted": False, "reason": "static_asset"}

        db_path = self.project_store.db_path(sess.project_id)

        # SourceMap (.map): parse & store in chrome_sourcemaps without polluting API route tree
        if doc_kind == "sourcemap":
            parsed_sm = parse_sourcemap_json(resp_body)
            with db_session(db_path) as conn:
                site = ensure_site(conn, target_origin)
                site_id = site["id"]
                if parsed_sm:
                    sm_sha = hashlib.sha256(resp_body.encode("utf-8", errors="replace")).hexdigest()
                    sm_id, created = upsert_sourcemap(
                        conn,
                        site_id=site_id,
                        script_id=None,
                        url=raw_url,
                        sha256=sm_sha,
                        file_name=parsed_sm["file_name"],
                        source_root=parsed_sm["source_root"],
                        raw_size_bytes=len(resp_body.encode("utf-8", errors="replace")),
                        sources=parsed_sm["sources"],
                    )
                    if created:
                        sess.sourcemaps_captured += 1
                    sess.captured += 1
                    return {
                        "accepted": True,
                        "deduped": not created,
                        "sourcemap_id": sm_id,
                        "site_id": site_id,
                        "site_origin": target_origin,
                        "source_count": parsed_sm["source_count"],
                    }
            return {"accepted": False, "reason": "invalid_sourcemap"}

        path_tpl = normalize_path_template(path)
        query_keys = sorted(
            extract_http_params(raw_url).get("query", [])
        )
        req_body_hash = hashlib.sha256(req_body.encode("utf-8", errors="replace")).hexdigest()[:16]
        status_code = payload.get("status")
        status_int = int(status_code) if status_code is not None else None

        req_ct = self._header_value(wire_headers, "content-type") or self._header_value(
            req_headers, "content-type"
        )
        resource_type = str(payload.get("resource_type") or "")
        page_ctx = payload.get("page_context") if isinstance(payload.get("page_context"), dict) else {}
        raw_page_url = str(page_ctx.get("page_url") or "").strip()
        if not raw_page_url:
            if resource_type in {"XHR", "Fetch"}:
                ref_hdr = self._header_value(wire_headers, "referer") or self._header_value(req_headers, "referer")
                if ref_hdr and in_capture_scope(ref_hdr, sess.scope_origin, sess.include_subdomains):
                    raw_page_url = ref_hdr
            elif doc_kind == "html" or resource_type == "Document":
                raw_page_url = raw_url
        if raw_page_url and not in_capture_scope(raw_page_url, sess.scope_origin, sess.include_subdomains):
            raw_page_url = ""
        page_menu_name = str(page_ctx.get("menu_name") or "").strip()
        page_title = str(page_ctx.get("page_title") or "").strip()
        page_heading = str(page_ctx.get("heading") or "").strip()
        page_breadcrumb = page_ctx.get("breadcrumb") if isinstance(page_ctx.get("breadcrumb"), list) else []
        trigger_label = str(page_ctx.get("trigger_label") or "").strip()
        trigger_kind = str(page_ctx.get("trigger_kind") or "load").strip()

        http_params = extract_http_params(raw_url, req_ct, req_body)
        gql_ops = extract_graphql_operations(raw_url, req_ct, req_body, method=method)

        script_id_to_analyze: str | None = None
        first_rec_id = ""
        first_route_id = ""
        any_new_record = False

        with db_session(db_path) as conn:
            site = ensure_site(conn, target_origin)
            site_id = site["id"]

            page_id_for_record: str | None = None
            if raw_page_url and doc_kind != "js" and resource_type != "Script":
                page_origin = origin_of(raw_page_url)
                if page_origin:
                    page_site = ensure_site(conn, page_origin)
                    page_path = normalize_page_path(raw_page_url)
                    is_doc_visit = (resource_type == "Document") or (doc_kind == "html")
                    page_id_for_record = upsert_page(
                        conn,
                        site_id=page_site["id"],
                        page_path=page_path,
                        sample_url=raw_page_url,
                        menu_name=page_menu_name,
                        page_title=page_title,
                        heading=page_heading,
                        breadcrumb=page_breadcrumb,
                        increment_visit=is_doc_visit,
                    )
                    upsert_route(
                        conn,
                        site_id=page_site["id"],
                        path_template=page_path,
                        method="GET",
                        source_flag="PAGE",
                        increment_hit=False,
                    )

            targets: list[tuple[str, dict[str, list[str]], list[str], str]] = []
            if gql_ops:
                for op in gql_ops:
                    op_tpl = f"{path_tpl}#{op['operation_name']}"
                    op_params = {k: list(v) for k, v in http_params.items()}
                    if op["variables_keys"]:
                        op_params["body"] = sorted(set(op_params.get("body", [])) | set(op["variables_keys"]))
                    targets.append((op_tpl, op_params, ["GQL"], op["operation_name"]))
            else:
                targets.append((path_tpl, http_params, [], ""))

            resp_body_hash = (
                hashlib.sha256(resp_body.encode("utf-8", errors="replace")).hexdigest()[:16]
                if resp_body
                else "empty"
            )
            effective_role = (
                sanitize_role_label(payload.get("role_label"))
                if "role_label" in payload
                else sess.role_label
            )
            url_no_hash = raw_url.split("#", 1)[0]
            for idx, (tpl, t_params, t_tags, op_label) in enumerate(targets):
                if doc_kind == "js":
                    dedupe_raw = f"js_asset|{method}|{url_no_hash}|{status_int}|{resp_body_hash}"
                else:
                    dedupe_raw = (
                        f"{sess.id}|{effective_role}|{method}|{target_origin}{tpl}|{','.join(query_keys)}|"
                        f"{status_int}|{req_body_hash}|{op_label}"
                    )
                dedupe_key = hashlib.sha256(dedupe_raw.encode("utf-8")).hexdigest()[:32]
                rec_id, was_deduped = insert_record(
                    conn,
                    site_id=site_id,
                    session_id=sess.id,
                    seq=0,
                    method=method,
                    url=raw_url,
                    path=path,
                    path_template=tpl,
                    query_string=parsed.query or "",
                    status=status_int,
                    mime_type=mime_type,
                    resource_type=resource_type,
                    request_headers=req_headers if isinstance(req_headers, dict) else {},
                    wire_request_headers=wire_headers if isinstance(wire_headers, dict) else {},
                    request_body=req_body,
                    response_headers=resp_headers if isinstance(resp_headers, dict) else {},
                    response_body=resp_body,
                    body_truncated=body_truncated,
                    redirect_chain=payload.get("redirect_chain") or [],
                    initiator_url=str(payload.get("initiator_url") or ""),
                    started_at=str(payload.get("started_at") or utc_now_iso()),
                    duration_ms=float(payload.get("duration_ms") or 0.0),
                    dedupe_key=dedupe_key,
                    page_url=raw_page_url,
                    menu_name=page_menu_name,
                    trigger_label=trigger_label,
                    role_label=effective_role,
                )
                route_id = ""
                if not (doc_kind == "js" and is_pure_static_js_route(method, tpl, t_params)):
                    route_id = upsert_route(
                        conn,
                        site_id=site_id,
                        path_template=tpl,
                        method=method,
                        source_flag="HTTP",
                        status=status_int,
                        params=t_params,
                        tags=t_tags,
                        increment_hit=not was_deduped,
                    )
                if page_id_for_record and route_id:
                    should_link = (
                        (raw_url.split("#", 1)[0] != raw_page_url.split("#", 1)[0])
                        or (method != "GET")
                        or (resource_type in {"XHR", "Fetch"})
                    )
                    if should_link:
                        link_page_route(
                            conn,
                            page_id=page_id_for_record,
                            route_id=route_id,
                            route_site_id=site_id,
                            trigger_label=trigger_label,
                            trigger_kind=trigger_kind,
                            source_kind="RUNTIME",
                            status=status_int,
                        )
                if idx == 0:
                    first_rec_id = rec_id
                    first_route_id = route_id
                if not was_deduped:
                    any_new_record = True
                    sess.seq_counter += 1
                    sess.captured += 1
                else:
                    sess.deduped += 1

            # Parse SSE response frames if text/event-stream
            if mime_type.lower() == "text/event-stream" and resp_body.strip():
                for sse in parse_sse_frames(resp_body):
                    insert_ws_frame(
                        conn,
                        site_id=site_id,
                        session_id=sess.id,
                        connection_id=f"sse-{first_rec_id[:12]}",
                        url=raw_url,
                        protocol="sse",
                        direction="received",
                        opcode=1,
                        event_type=sse["event_type"],
                        payload=sse["payload"],
                        timestamp_iso=str(payload.get("started_at") or utc_now_iso()),
                    )
                    sess.ws_frames += 1

            if doc_kind in {"js", "html"} and resp_body.strip():
                sha = hashlib.sha256(resp_body.encode("utf-8", errors="replace")).hexdigest()
                vendor = doc_kind == "js" and is_vendor_script(raw_url, resp_body)
                sc_id, created = upsert_script(
                    conn,
                    site_id=site_id,
                    url=raw_url,
                    path=path,
                    sha256=sha,
                    source_kind=doc_kind,
                    content=resp_body,
                    mime_type=mime_type,
                    is_vendor=vendor,
                )
                if created:
                    script_id_to_analyze = sc_id
                    sess.queued_scripts += 1

                if doc_kind == "js":
                    inline_sm_raw = extract_inline_sourcemap(resp_body)
                    if inline_sm_raw:
                        parsed_inline = parse_sourcemap_json(inline_sm_raw)
                        if parsed_inline:
                            sm_sha = hashlib.sha256(
                                inline_sm_raw.encode("utf-8", errors="replace")
                            ).hexdigest()
                            _, sm_created = upsert_sourcemap(
                                conn,
                                site_id=site_id,
                                script_id=sc_id,
                                url=f"{raw_url}#inline.map",
                                sha256=sm_sha,
                                file_name=parsed_inline["file_name"],
                                source_root=parsed_inline["source_root"],
                                raw_size_bytes=len(inline_sm_raw.encode("utf-8", errors="replace")),
                                sources=parsed_inline["sources"],
                            )
                            if sm_created:
                                sess.sourcemaps_captured += 1

        if script_id_to_analyze:
            self._schedule_script_analysis(sess, script_id_to_analyze)

        return {
            "accepted": True,
            "deduped": not any_new_record,
            "record_id": first_rec_id,
            "site_id": site_id,
            "site_origin": target_origin,
            "route_id": first_route_id,
            "script_queued": script_id_to_analyze is not None,
        }

    async def ingest_page_meta(self, session_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        sess = self.get_session(session_id)
        if sess.status == "stopped":
            raise SessionStoppedError("Session is stopped")
        if sess.status == "paused":
            return {"accepted": False, "reason": "paused"}

        raw_page_url = str(payload.get("page_url") or "").strip()
        if not raw_page_url:
            raise ValueError("Missing page_url")
        if not in_capture_scope(raw_page_url, sess.scope_origin, sess.include_subdomains):
            sess.skipped_scope += 1
            return {"accepted": False, "reason": "out_of_scope"}

        page_origin = origin_of(raw_page_url)
        if not page_origin:
            raise ValueError("Invalid page_url")

        page_path = normalize_page_path(raw_page_url)
        menu_name = str(payload.get("menu_name") or "").strip()
        page_title = str(payload.get("page_title") or "").strip()
        heading = str(payload.get("heading") or "").strip()
        raw_bc = payload.get("breadcrumb")
        breadcrumb = [str(x).strip() for x in raw_bc if str(x).strip()] if isinstance(raw_bc, list) else []
        is_navigation = bool(payload.get("is_navigation"))

        db_path = self.project_store.db_path(sess.project_id)
        with db_session(db_path) as conn:
            page_site = ensure_site(conn, page_origin)
            page_id = upsert_page(
                conn,
                site_id=page_site["id"],
                page_path=page_path,
                sample_url=raw_page_url,
                menu_name=menu_name,
                page_title=page_title,
                heading=heading,
                breadcrumb=breadcrumb,
                increment_visit=is_navigation,
            )
            upsert_route(
                conn,
                site_id=page_site["id"],
                path_template=page_path,
                method="GET",
                source_flag="PAGE",
                increment_hit=False,
            )

        return {
            "accepted": True,
            "page_id": page_id,
            "site_id": page_site["id"],
            "page_path": page_path,
        }

    async def ingest_ws_frame(self, session_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        sess = self.get_session(session_id)
        if sess.status == "stopped":
            raise SessionStoppedError("Session is stopped")
        if sess.status == "paused":
            return {"accepted": False, "reason": "paused"}

        raw_url = str(payload.get("url") or "").strip()
        if not raw_url:
            raise ValueError("Missing ws frame url")
        if not in_capture_scope(raw_url, sess.scope_origin, sess.include_subdomains):
            sess.skipped_scope += 1
            return {"accepted": False, "reason": "out_of_scope"}

        site_origin = http_origin_of(raw_url)
        if not site_origin:
            raise ValueError("Invalid ws frame url")

        raw_data = str(payload.get("payload") or "")
        max_ws_bytes = 262144
        truncated = False
        if len(raw_data.encode("utf-8", errors="replace")) > max_ws_bytes:
            raw_data = raw_data[: max_ws_bytes // 2]
            truncated = True

        db_path = self.project_store.db_path(sess.project_id)
        with db_session(db_path) as conn:
            site = ensure_site(conn, site_origin)
            frame_id = insert_ws_frame(
                conn,
                site_id=site["id"],
                session_id=sess.id,
                connection_id=str(payload.get("connection_id") or "default"),
                url=raw_url,
                protocol=str(payload.get("protocol") or "ws"),
                direction=str(payload.get("direction") or "received"),
                opcode=int(payload.get("opcode") or 1),
                event_type=str(payload.get("event_type") or ""),
                payload=raw_data,
                payload_truncated=truncated,
                timestamp_iso=str(payload.get("timestamp_iso") or utc_now_iso()),
            )
        sess.ws_frames += 1
        return {
            "accepted": True,
            "frame_id": frame_id,
            "site_id": site["id"],
            "site_origin": site_origin,
        }

    def _schedule_script_analysis(self, sess: CaptureSession, script_id: str) -> None:
        async def _runner() -> None:
            res = await analyze_single_script_async(
                self.project_store,
                project_id=sess.project_id,
                script_id=script_id,
                analysis_cfg=self.analysis_cfg,
                scope_origin=sess.scope_origin,
                include_subdomains=sess.include_subdomains,
            )
            if res.get("status") == "done":
                sess.analyzed_scripts += 1
            elif res.get("status") == "error":
                sess.analysis_errors += 1

        task = asyncio.create_task(_runner())
        sess.tasks.add(task)
        task.add_done_callback(lambda t: sess.tasks.discard(t))
