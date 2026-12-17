"""Passive security audit orchestration across HTTP records, JS/HTML, and SourceMaps."""

from __future__ import annotations

import json
from typing import Any

from ..analyzers.betterleaks import find_betterleaks_binary, scan_secrets
from ..analyzers.html_analyzer import analyze_html_document
from ..analyzers.http_audit import audit_http_record
from ..analyzers.http_privacy import presidio_available, scan_json_sensitive_fields, scan_pii
from ..analyzers.js_parser import analyze_js_code
from ..launcher_config import AnalysisConfig
from ..store.audit_store import (
    clear_site_findings,
    clear_target_findings,
    list_audit_targets,
    summarize_findings,
    upsert_finding,
)
from ..store.project_store import ProjectStore
from ..store.route_store import get_site
from ..store.sqlite_base import db_session, utc_now_iso
from .reanalyze import SAST_SCHEMA_VERSION


def _json_loads(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


def _prepare_sast_backfill(
    sc: dict[str, Any],
    cfg: AnalysisConfig,
) -> tuple[list[dict[str, Any]], dict[str, Any]] | None:
    parsed_meta = _json_loads(sc.get("analysis_json"), {})
    analysis_data = parsed_meta if isinstance(parsed_meta, dict) else {}
    try:
        current_sast_ver = int(analysis_data.get("sast_version") or 0)
    except (TypeError, ValueError):
        current_sast_ver = 0
    content_str = str(sc.get("content") or "")
    if current_sast_ver >= SAST_SCHEMA_VERSION or not content_str.strip():
        return None
    try:
        if sc.get("source_kind") == "html":
            res = analyze_html_document(
                content_str,
                page_url=str(sc["url"]),
                node_bin=cfg.node_bin,
                timeout_sec=cfg.timeout_sec,
                max_string_refs=cfg.max_js_url_strings,
            )
        else:
            res = analyze_js_code(
                content_str,
                url=str(sc["url"]),
                node_bin=cfg.node_bin,
                timeout_sec=cfg.timeout_sec,
                max_string_refs=cfg.max_js_url_strings,
            )
        updated_meta = {**analysis_data, "sast_version": SAST_SCHEMA_VERSION}
        return list(res.get("sast_hints", [])), updated_meta
    except Exception:
        return None


def _persist_sast_backfill(
    conn: Any,
    site_id: str,
    sc: dict[str, Any],
    hints: list[dict[str, Any]],
    updated_meta: dict[str, Any],
) -> None:
    sc_id = str(sc["id"])
    is_vendor = bool(sc["is_vendor"])
    clear_target_findings(conn, site_id, "script", sc_id, category="sast")
    for hint in hints:
        rule_id = str(hint.get("rule_id") or "sast_hint")
        upsert_finding(
            conn,
            site_id=site_id,
            category="sast",
            rule_id=rule_id,
            severity=str(hint.get("severity") or "medium"),
            title=str(hint.get("title") or "클라이언트 보안 힌트"),
            detail=str(hint.get("detail") or ""),
            target_kind="script",
            target_id=sc_id,
            target_url=str(sc["url"]),
            is_vendor=is_vendor,
            line=int(hint.get("line", 1)),
            col=int(hint.get("col", 0)),
            start_offset=int(hint.get("start_offset", 0)),
            end_offset=int(hint.get("end_offset", 0)),
            snippet=str(hint.get("snippet", "")),
            masked_value=rule_id,
            engine="babel-ast",
            metadata={"source_kind": sc.get("source_kind", "js")},
        )
    conn.execute(
        "UPDATE chrome_scripts SET analysis_json = ? WHERE id = ?",
        (json.dumps(updated_meta, ensure_ascii=False), sc_id),
    )


def _scan_record_row(
    conn: Any,
    site_id: str,
    r: dict[str, Any],
    *,
    betterleaks_bin: str | None,
    timeout_sec: int,
    pii_engine_used: str,
    secret_engine_used: str,
) -> tuple[str, str]:
    rec_dict = {
        "id": r["id"],
        "url": r["url"],
        "method": r["method"],
        "status": r["status"],
        "mime_type": r["mime_type"],
        "wire_request_headers": _json_loads(r["wire_request_headers_json"], {}),
        "request_headers": _json_loads(r["request_headers_json"], {}),
        "response_headers": _json_loads(r["response_headers_json"], {}),
        "request_body": r["request_body"],
        "response_body": r["response_body"],
    }
    for item in audit_http_record(rec_dict):
        upsert_finding(conn, site_id=site_id, **item)

    mime_l = str(r["mime_type"] or "").lower()
    if "javascript" not in mime_l and "html" not in mime_l:
        for body_kind, body_text in (
            ("req_body", str(r["request_body"] or "")),
            ("resp_body", str(r["response_body"] or "")),
        ):
            if not body_text.strip():
                continue
            pii_res = scan_pii(body_text)
            pii_engine_used = pii_res["engine"]
            for pf in pii_res["findings"]:
                upsert_finding(
                    conn,
                    site_id=site_id,
                    target_kind="record",
                    target_id=str(r["id"]),
                    target_url=str(r["url"]),
                    engine=pii_res["engine"],
                    metadata={"body_part": body_kind},
                    **pf,
                )
            sec_res = scan_secrets(body_text, binary_path=betterleaks_bin, timeout_sec=timeout_sec)
            secret_engine_used = sec_res["engine"]
            for sf in sec_res["findings"]:
                upsert_finding(
                    conn,
                    site_id=site_id,
                    target_kind="record",
                    target_id=str(r["id"]),
                    target_url=str(r["url"]),
                    engine=sec_res["engine"],
                    metadata={"body_part": body_kind},
                    **sf,
                )
            if body_kind == "resp_body":
                for jf in scan_json_sensitive_fields(body_text):
                    upsert_finding(
                        conn,
                        site_id=site_id,
                        target_kind="record",
                        target_id=str(r["id"]),
                        target_url=str(r["url"]),
                        engine="builtin",
                        metadata={"body_part": body_kind},
                        **jf,
                    )
    return pii_engine_used, secret_engine_used


def _scan_script_row(
    conn: Any,
    site_id: str,
    sc: dict[str, Any],
    *,
    betterleaks_bin: str | None,
    timeout_sec: int,
    pii_engine_used: str,
    secret_engine_used: str,
) -> tuple[str, str]:
    content = str(sc["content"] or "")
    if not content.strip():
        return pii_engine_used, secret_engine_used
    is_vendor = bool(sc["is_vendor"])
    sec_res = scan_secrets(content, binary_path=betterleaks_bin, timeout_sec=timeout_sec)
    secret_engine_used = sec_res["engine"]
    for sf in sec_res["findings"]:
        upsert_finding(
            conn,
            site_id=site_id,
            target_kind="script",
            target_id=str(sc["id"]),
            target_url=str(sc["url"]),
            is_vendor=is_vendor,
            engine=sec_res["engine"],
            **sf,
        )
    if not is_vendor:
        pii_res = scan_pii(content)
        pii_engine_used = pii_res["engine"]
        for pf in pii_res["findings"]:
            upsert_finding(
                conn,
                site_id=site_id,
                target_kind="script",
                target_id=str(sc["id"]),
                target_url=str(sc["url"]),
                is_vendor=False,
                engine=pii_res["engine"],
                **pf,
            )
    return pii_engine_used, secret_engine_used


def _scan_sourcemap_row(
    conn: Any,
    site_id: str,
    src: dict[str, Any],
    *,
    betterleaks_bin: str | None,
    timeout_sec: int,
    secret_engine_used: str,
) -> str:
    content = str(src["content"] or "")
    if not content.strip():
        return secret_engine_used
    src_url = f"{src['sourcemap_url']} -> {src['source_path']}"
    sec_res = scan_secrets(content, binary_path=betterleaks_bin, timeout_sec=timeout_sec)
    secret_engine_used = sec_res["engine"]
    for sf in sec_res["findings"]:
        upsert_finding(
            conn,
            site_id=site_id,
            target_kind="sourcemap_source",
            target_id=str(src["id"]),
            target_url=src_url,
            is_vendor=False,
            engine=sec_res["engine"],
            metadata={"source_path": src["source_path"]},
            **sf,
        )
    pii_res = scan_pii(content)
    for pf in pii_res["findings"]:
        upsert_finding(
            conn,
            site_id=site_id,
            target_kind="sourcemap_source",
            target_id=str(src["id"]),
            target_url=src_url,
            is_vendor=False,
            engine=pii_res["engine"],
            metadata={"source_path": src["source_path"]},
            **pf,
        )
    return secret_engine_used


def _stamp_audited_at(
    conn: Any,
    table: str,
    ids: list[str],
    now_iso: str,
    *,
    site_id: str | None = None,
) -> None:
    if not ids:
        return
    for start in range(0, len(ids), 200):
        batch = ids[start : start + 200]
        ph = ",".join("?" for _ in batch)
        if site_id:
            conn.execute(
                f"UPDATE {table} SET audited_at = ? WHERE site_id = ? AND id IN ({ph})",
                (now_iso, site_id, *batch),
            )
        else:
            conn.execute(
                f"UPDATE {table} SET audited_at = ? WHERE id IN ({ph})",
                (now_iso, *batch),
            )


def run_site_audit_sync(
    project_store: ProjectStore,
    *,
    project_id: str,
    site_id: str,
    analysis_cfg: AnalysisConfig | None = None,
) -> dict[str, Any]:
    """Run passive HTTP, PII, Secret, and SAST-backfill audits for `site_id`."""
    db_path = project_store.db_path(project_id)
    cfg = analysis_cfg or AnalysisConfig()
    timeout_sec = cfg.timeout_sec
    betterleaks_bin = find_betterleaks_binary()

    # Read phase: load rows into plain dicts before releasing DB connection
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise FileNotFoundError(f"Site '{site_id}' not found")

        rec_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM chrome_records WHERE site_id = ? ORDER BY created_at DESC LIMIT 1000",
                (site_id,),
            ).fetchall()
        ]
        script_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, url, path, source_kind, is_vendor, content, analysis_json FROM chrome_scripts WHERE site_id = ?",
                (site_id,),
            ).fetchall()
        ]
        sm_rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT src.id, src.source_path, src.content, sm.url AS sourcemap_url
                FROM chrome_sourcemap_sources src
                JOIN chrome_sourcemaps sm ON sm.id = src.sourcemap_id
                WHERE sm.site_id = ? AND src.is_node_modules = 0 AND src.has_content = 1
                """,
                (site_id,),
            ).fetchall()
        ]

    # SAST backfill phase (outside DB lock): analyze pre-Phase-3 scripts missing sast_version
    sast_backfills: list[tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]] = []
    for sc in script_rows:
        prepared = _prepare_sast_backfill(sc, cfg)
        if prepared is not None:
            hints, updated_meta = prepared
            sast_backfills.append((sc, hints, updated_meta))

    pii_engine_used = "presidio+builtin" if presidio_available() else "builtin"
    secret_engine_used = "betterleaks" if betterleaks_bin else "builtin"
    now_iso = utc_now_iso()

    # Write phase: persist SAST backfills + refresh HTTP, PII, and Secret findings
    with db_session(db_path) as conn:
        for sc, hints, updated_meta in sast_backfills:
            _persist_sast_backfill(conn, site_id, sc, hints, updated_meta)

        # Refresh HTTP, PII, and Secret findings cleanly while preserving Babel AST 'sast' findings
        clear_site_findings(
            conn,
            site_id,
            categories=["jwt", "cookie", "cors", "http_header", "pii", "secret"],
        )

        # 1. HTTP records (JWT / Cookie / CORS / Headers / PII / Secret)
        for r in rec_rows:
            pii_engine_used, secret_engine_used = _scan_record_row(
                conn,
                site_id,
                r,
                betterleaks_bin=betterleaks_bin,
                timeout_sec=timeout_sec,
                pii_engine_used=pii_engine_used,
                secret_engine_used=secret_engine_used,
            )

        # 2. Scripts & HTML documents (PII + Secrets)
        for sc in script_rows:
            pii_engine_used, secret_engine_used = _scan_script_row(
                conn,
                site_id,
                sc,
                betterleaks_bin=betterleaks_bin,
                timeout_sec=timeout_sec,
                pii_engine_used=pii_engine_used,
                secret_engine_used=secret_engine_used,
            )

        # 3. SourceMap app sources (Secrets + PII)
        for src in sm_rows:
            secret_engine_used = _scan_sourcemap_row(
                conn,
                site_id,
                src,
                betterleaks_bin=betterleaks_bin,
                timeout_sec=timeout_sec,
                secret_engine_used=secret_engine_used,
            )

        _stamp_audited_at(conn, "chrome_records", [str(r["id"]) for r in rec_rows], now_iso, site_id=site_id)
        _stamp_audited_at(conn, "chrome_scripts", [str(sc["id"]) for sc in script_rows], now_iso, site_id=site_id)
        _stamp_audited_at(conn, "chrome_sourcemap_sources", [str(src["id"]) for src in sm_rows], now_iso)

        summary = summarize_findings(conn, site_id, include_vendor=False)
        target_info = list_audit_targets(conn, site_id, include_vendor=False)

    return {
        "site_id": site_id,
        "audited_at": now_iso,
        "engines": {
            "pii": pii_engine_used,
            "secret": secret_engine_used,
            "sast": "babel-ast",
            "http": "builtin",
        },
        "scanned": {
            "records": len(rec_rows),
            "scripts": len(script_rows),
            "sourcemap_sources": len(sm_rows),
        },
        "summary": summary,
        "coverage": target_info["coverage"],
    }


def run_target_audit_sync(
    project_store: ProjectStore,
    *,
    project_id: str,
    site_id: str,
    target_kind: str,
    target_id: str,
    linked_script_id: str = "",
    linked_record_id: str = "",
    analysis_cfg: AnalysisConfig | None = None,
) -> dict[str, Any]:
    """Run passive audit on a single target (record, script, or sourcemap_source) without altering other targets."""
    kind = str(target_kind or "").strip().lower()
    if kind not in {"record", "script", "sourcemap_source"}:
        raise ValueError(f"Unsupported target_kind: {target_kind}")
    clean_id = str(target_id or "").strip()
    if not clean_id:
        raise ValueError("target_id is required")

    db_path = project_store.db_path(project_id)
    cfg = analysis_cfg or AnalysisConfig()
    timeout_sec = cfg.timeout_sec
    betterleaks_bin = find_betterleaks_binary()

    rec_row: dict[str, Any] | None = None
    sc_row: dict[str, Any] | None = None
    sm_row: dict[str, Any] | None = None

    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise FileNotFoundError(f"Site '{site_id}' not found")

        if kind == "record":
            row = conn.execute(
                "SELECT * FROM chrome_records WHERE site_id = ? AND id = ?",
                (site_id, clean_id),
            ).fetchone()
            if not row:
                raise FileNotFoundError(f"Record '{clean_id}' not found")
            rec_row = dict(row)
            linked_id = str(linked_script_id or "").strip()
            if linked_id:
                srow = conn.execute(
                    "SELECT id, url, path, source_kind, is_vendor, content, analysis_json FROM chrome_scripts WHERE site_id = ? AND id = ?",
                    (site_id, linked_id),
                ).fetchone()
                if srow:
                    sc_row = dict(srow)
        elif kind == "script":
            srow = conn.execute(
                "SELECT id, url, path, source_kind, is_vendor, content, analysis_json FROM chrome_scripts WHERE site_id = ? AND id = ?",
                (site_id, clean_id),
            ).fetchone()
            if not srow:
                raise FileNotFoundError(f"Script '{clean_id}' not found")
            sc_row = dict(srow)
            linked_rec = str(linked_record_id or "").strip()
            if linked_rec:
                rrow = conn.execute(
                    "SELECT * FROM chrome_records WHERE site_id = ? AND id = ?",
                    (site_id, linked_rec),
                ).fetchone()
                if rrow:
                    rec_row = dict(rrow)
        else:
            mrow = conn.execute(
                """
                SELECT src.id, src.source_path, src.content, sm.url AS sourcemap_url
                FROM chrome_sourcemap_sources src
                JOIN chrome_sourcemaps sm ON sm.id = src.sourcemap_id
                WHERE sm.site_id = ? AND src.id = ?
                """,
                (site_id, clean_id),
            ).fetchone()
            if not mrow:
                raise FileNotFoundError(f"SourceMap source '{clean_id}' not found")
            sm_row = dict(mrow)

    sast_backfill = _prepare_sast_backfill(sc_row, cfg) if sc_row is not None else None
    pii_engine_used = "presidio+builtin" if presidio_available() else "builtin"
    secret_engine_used = "betterleaks" if betterleaks_bin else "builtin"
    now_iso = utc_now_iso()

    with db_session(db_path) as conn:
        if rec_row is not None:
            clear_target_findings(conn, site_id, "record", str(rec_row["id"]))
            pii_engine_used, secret_engine_used = _scan_record_row(
                conn,
                site_id,
                rec_row,
                betterleaks_bin=betterleaks_bin,
                timeout_sec=timeout_sec,
                pii_engine_used=pii_engine_used,
                secret_engine_used=secret_engine_used,
            )
            _stamp_audited_at(conn, "chrome_records", [str(rec_row["id"])], now_iso, site_id=site_id)

        if sc_row is not None:
            sc_id = str(sc_row["id"])
            if sast_backfill is not None:
                hints, updated_meta = sast_backfill
                _persist_sast_backfill(conn, site_id, sc_row, hints, updated_meta)
            for cat in ("pii", "secret"):
                clear_target_findings(conn, site_id, "script", sc_id, category=cat)
            pii_engine_used, secret_engine_used = _scan_script_row(
                conn,
                site_id,
                sc_row,
                betterleaks_bin=betterleaks_bin,
                timeout_sec=timeout_sec,
                pii_engine_used=pii_engine_used,
                secret_engine_used=secret_engine_used,
            )
            _stamp_audited_at(conn, "chrome_scripts", [sc_id], now_iso, site_id=site_id)

        if sm_row is not None:
            sm_id = str(sm_row["id"])
            clear_target_findings(conn, site_id, "sourcemap_source", sm_id)
            secret_engine_used = _scan_sourcemap_row(
                conn,
                site_id,
                sm_row,
                betterleaks_bin=betterleaks_bin,
                timeout_sec=timeout_sec,
                secret_engine_used=secret_engine_used,
            )
            _stamp_audited_at(conn, "chrome_sourcemap_sources", [sm_id], now_iso)

        summary = summarize_findings(conn, site_id, include_vendor=False)
        target_info = list_audit_targets(conn, site_id, include_vendor=False)

    return {
        "site_id": site_id,
        "target_kind": kind,
        "target_id": clean_id,
        "audited_at": now_iso,
        "engines": {
            "pii": pii_engine_used,
            "secret": secret_engine_used,
            "sast": "babel-ast",
            "http": "builtin",
        },
        "summary": summary,
        "coverage": target_info["coverage"],
    }
